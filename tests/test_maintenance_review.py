"""No Proxmox actions, providers, credential files or network access."""
import io
import json
import signal
import threading
import time
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from crescendo import vm_chat_guest as guest
import pvem_maintenance_review as review

PROFILE = dict(provider="claude", template=191, guest_sha256="a" * 64)
SIM = ("Get:1 https://example.invalid/private\n"
       "Inst openssh-client:amd64 [1:9.0] (1:9.1 Debian:stable [amd64])\n"
       "Inst util-linux (2.37.4-1+deb12u2 private [amd64])\n"
       "Remv obsolete [2.0]\nConf util-linux (2.37.4-1+deb12u2)")
ARGS = dict(PROFILE, node="target", simulation=SIM, timeout=300)


class Plan(unittest.TestCase):
    def test_exact_schema_and_package_sampling(self):
        changes, prompt = review._plan(SIM)
        self.assertEqual(changes, ["remove obsolete 2.0", "openssh-client:amd64 1:9.0->1:9.1",
                                   "util-linux new->2.37.4-1+deb12u2"])
        self.assertTrue(all(item in prompt for item in changes))
        self.assertNotIn("private", prompt)
        self.assertNotIn("https", prompt)
        changes, prompt = review._plan("Inst routine (2)\n" * 100 + SIM)
        self.assertEqual(len(changes), 103)
        self.assertIn("remove obsolete", prompt)
        self.assertIn("openssh-client", prompt)
        self.assertIn(f"{len(changes) - prompt.count('->') - 1} omitted", prompt)
        self.assertLessEqual(len(prompt.encode()), 512)

    def test_unreviewable_or_sensitive_plan(self):
        for raw in ("", "Conf a", "Inst !! (1)", "Inst a (1+sk-" + "y" * 32 + ")",
                    SIM + "\nInst broken", "Inst a (1)\n" * 4097):
            with self.subTest(raw=raw[:32]), self.assertRaises(ValueError):
                review._plan(raw)

    def test_no_console_no_vm(self):
        with patch.object(review.os, "isatty", return_value=False), patch.object(review, "_profile") as profile, \
                redirect_stdout(io.StringIO()):
            self.assertFalse(review.review(**ARGS))
            profile.assert_not_called()
            self.assertFalse(review.console_available())

    def test_ssh_terminal_cannot_approve(self):
        with patch.dict(review.os.environ, SSH_TTY="example"), patch.object(review.os, "geteuid", return_value=0):
            self.assertFalse(review.console_available())

    def test_confirm_does_not_accept_a_plain_yes_or_old_code(self):
        with patch.object(review, "_console", return_value=123), patch.object(review.termios, "tcflush"), \
                patch.object(review.secrets, "token_hex", return_value="12345678"), \
                patch.object(review.select, "select", return_value=([0], [], [])), \
                patch.object(review.os, "read") as read, redirect_stdout(io.StringIO()):
            for raw in (b"y\n", b"SEND 12345678\n", b"CONTINUE abcdef00\n"):
                read.return_value = raw
                with self.assertRaises(ValueError):
                    review._confirm(123, "CONTINUE", time.monotonic() + 3)
            read.return_value = b"CONTINUE 12345678\n"
            review._confirm(123, "CONTINUE", time.monotonic() + 3)
            with self.assertRaises(ValueError):
                review._confirm(123, "CONTINUE", time.monotonic() - 3)


class OneShot(unittest.TestCase):
    def stub(self, obj, name, value=None):
        return self.enterContext(patch.object(obj, name, return_value=value))

    def setUp(self):
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.stub(review, "_console", 123)
        self.confirm = self.stub(review, "_confirm")
        self.allowed = self.stub(review.site, "local_policy_allows")
        self.stub(review.ai.pm, "discover", SimpleNamespace(local="reviewer"))
        conf = dict(max_session_hours=1)
        self.stub(review.ai, "load_conf", conf)
        self.env = SimpleNamespace(node=SimpleNamespace(name="reviewer", local=True),
                                   cluster=SimpleNamespace(local="reviewer"), template=191, conf=conf)
        self.stub(review.ai, "Env", self.env)
        self.record = self.stub(review.ai.hosts, "image_path", Mock()).return_value
        self.record.read_bytes.return_value = b'{"node":"reviewer","verified":true,"template":191}'
        self.stub(review.ai, "image_state", "ready")
        self.stub(review.site, "authorized_keys", "restricted")
        self.vm = Mock(vmid=192)
        self.create = self.stub(review.ai, "SessionVM", self.vm)
        self.verify = self.stub(review.site, "verify_guest")
        self.connect = self.stub(review.site, "connect")
        self.stub(review.ai, "image_ready", True)
        self.path = self.stub(review.ai, "vm_conf_path")

    def test_local_image_preflight(self):
        self.assertTrue(review.preflight(**PROFILE))
        for changes in (dict(provider="unknown"), dict(template=999), dict(guest_sha256="invalid")):
            self.assertFalse(review.preflight(**{**PROFILE, **changes}))
        self.env.node.local = False
        self.assertFalse(review.preflight(**PROFILE))
        self.env.node.local = True
        self.record.read_bytes.return_value = b'{"node":"reviewer","verified":false,"template":191}'
        self.assertFalse(review.preflight(**PROFILE))
        self.create.assert_not_called()
        self.connect.assert_not_called()

    def test_denied_provider_or_declined_send_never_starts_vm(self):
        self.allowed.side_effect = ValueError("diagnostic")
        self.assertFalse(review.review(**ARGS))
        self.assertNotIn("diagnostic", self.out.getvalue())
        self.confirm.assert_not_called()
        self.allowed.side_effect = None
        self.confirm.side_effect = ValueError()
        self.assertFalse(review.review(**ARGS))
        self.create.assert_not_called()

    def test_signal_during_open_aborts_and_cleans_up(self):
        old = signal.getsignal(signal.SIGTERM)
        self.vm.open.side_effect = lambda: signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        self.assertFalse(review.review(**ARGS))
        self.assertEqual(old, signal.getsignal(signal.SIGTERM))
        self.vm.close.assert_called_once()
        self.verify.assert_not_called()

    def test_wrong_guest_never_receives_prompt(self):
        self.verify.side_effect = ValueError()
        self.assertFalse(review.review(**ARGS))
        self.verify.assert_called_once_with(self.vm, dict(providers=["claude"], guest_sha256="a" * 64),
                                            "restricted")
        self.vm.close.assert_called_once()
        self.connect.assert_not_called()

    def test_expired_during_clone_does_not_send(self):
        clock = self.stub(review.time, "monotonic", 100)
        self.vm.open.side_effect = lambda: setattr(clock, "return_value", 401)
        self.assertFalse(review.review(**ARGS))
        self.vm.close.assert_called_once()
        self.connect.assert_not_called()

    def test_cleanup_must_be_confirmed_before_decision(self):
        self.stub(review, "_turn", "Evidence")
        self.path.return_value = object()
        self.assertFalse(review.review(**ARGS))
        self.assertNotIn("Evidence", self.out.getvalue())
        self.assertEqual(self.confirm.call_count, 1)

    def test_model_cannot_consent(self):
        self.stub(review, "_turn", "Approved")
        self.confirm.side_effect = [None, ValueError()]
        self.assertFalse(review.review(**ARGS))
        self.assertIn("Approved", self.out.getvalue())
        self.vm.inject.assert_not_called()
        self.vm.save_login.assert_not_called()
        self.vm.close.assert_called_once()

    def test_guest_one_turn_with_fake_claude(self):
        events = [
            dict(type="system", subtype="init", tools=[], mcp_servers=[], session_id="test"),
            dict(type="assistant", session_id="test", message=dict(role="assistant",
                 content=[dict(type="text", text="Inspect service state.")])),
            dict(type="result", session_id="test", subtype="success", is_error=False, result="Inspect service state.")
        ]
        request, = self.run_guest("claude", events)
        self.assertEqual(request["message"]["content"], review._plan(SIM)[1])

    def test_guest_one_turn_with_fake_codex(self):
        events = [
            dict(id=1, result={}),
            dict(id=2, result=dict(thread=dict(id="thread", ephemeral=True), approvalPolicy="untrusted",
                                   sandbox=dict(type="readOnly", networkAccess=False))),
            dict(id=3, result=dict(turn=dict(id="one"))),
            dict(method="item/completed", params=dict(threadId="thread", turnId="one",
                 item=dict(type="agentMessage", text="Inspect service state."))),
            dict(method="turn/completed", params=dict(threadId="thread", turn=dict(id="one", status="completed")))
        ]
        requests = self.run_guest("codex", events)
        turn, = [r["params"] for r in requests if r["method"] == "turn/start"]
        self.assertEqual(turn["input"], [dict(type="text", text=review._plan(SIM)[1])])
        self.assertEqual(turn["sandboxPolicy"], dict(type="readOnly", networkAccess=False))

    def run_guest(self, provider, events):
        process = Mock(stdin=io.BytesIO(), stdout=io.BytesIO(b"".join(map(review.vm_chat.line, events))))
        process.poll.return_value = None
        errors = []
        threads = []

        def run_guest(sock):
            with sock, sock.makefile("rb") as incoming, sock.makefile("wb") as outgoing:
                try:
                    guest.serve(provider, process, incoming, outgoing)
                except ValueError:
                    pass  # The v1 guest stops at EOF.
                except Exception as error:
                    errors.append(error)

        def connect(vm, provider, channel):
            thread = threading.Thread(target=run_guest, args=(channel.dup(),), daemon=True)
            thread.start()
            threads.append(thread)
            return process

        self.connect.side_effect = connect
        self.assertTrue(review.review(**dict(ARGS, provider=provider)), self.out.getvalue())
        threads[0].join(3)
        self.assertFalse(threads[0].is_alive())
        self.assertFalse(errors)
        self.assertEqual([call.args[1] for call in self.confirm.call_args_list], ["SEND", "CONTINUE"])
        self.assertNotIn(b"target", process.stdin.getvalue())
        self.assertIn("Inspect service state.", self.out.getvalue())
        self.vm.close.assert_called_once()
        self.vm.inject.assert_not_called()
        self.allowed.assert_called_with(provider)
        return [json.loads(line) for line in process.stdin.getvalue().splitlines()]

    def test_malformed_untrusted_or_unrelated_reply_blocks_review(self):
        for event, text, identity in (("tool", "attempt", "ok"), ("assistant", "\033[31m", "ok"),
                                      ("assistant", "ignored", "wrong"), ("assistant", "secret=value", "ok")):
            with self.subTest(event=event, text=text):
                self.confirm.reset_mock()
                proc = Mock()
                proc.poll.return_value = None
                stream = [dict(v=1, event="ready", provider="claude"), dict(v=1, event="accepted", id="ok"),
                          dict(v=1, event=event, id=identity, text=text)]
                client = MagicMock()
                client.recv.side_effect = list(map(review.vm_chat.line, stream))
                self.connect.return_value = proc
                with patch.object(review.socket, "socketpair", return_value=(MagicMock(), client)), \
                        patch.object(review.select, "select", return_value=([client], [], [])), \
                        patch.object(review.uuid, "uuid4", return_value="ok"):
                    self.assertFalse(review.review(**ARGS))
                client.sendall.assert_called_once()
                proc.kill.assert_called_once()
                self.assertEqual(self.confirm.call_count, 1)
                self.assertNotIn(text, self.out.getvalue())
