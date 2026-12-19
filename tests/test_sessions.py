"""Paired worker contract. All context, identity, VM I/O and state are disposable."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest.mock import patch

from crescendo import channel, context as ctx, pairing, session, session_broker as broker
from session_lab import Lab, public

LAB = Path(__file__).with_name("session_lab.py")


class Sessions(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lab = Lab(self.root)

    def call(self, op, **args):
        return self.lab.run(self.lab.request(op, **args))

    def start(self, provider="claude"):
        return self.call("start", confirm=True, provider=provider)["session"]["session_id"]

    def claim(self, sid):
        return self.call("claim", session_id=sid)["lease"]

    def test_reconnect_release_and_lease_fencing(self):
        self.assertEqual(self.call("list"), {"sessions": []})
        sid = self.start("codex")
        self.assertEqual(self.call("list")["sessions"], [
            dict(session_id=sid, provider="codex", state="ready", controlled=False)])
        self.assertFalse(self.call("watch", session_id=sid)["session"]["controlled"])
        token = self.claim(sid)
        self.assertTrue(self.call("watch", session_id=sid)["session"]["controlled"])
        with self.assertRaises(ValueError):
            self.claim(sid)
        for op in ("send", "release"):
            with self.assertRaises(ValueError):
                self.call(op, session_id=sid, lease="a"*32, **({"text": "hello"} if op == "send" else {}))
        self.assertFalse(self.call("release", session_id=sid, lease=token)["session"]["controlled"])
        second = self.claim(sid)
        self.assertNotEqual(second, token)
        for old in (token, second):
            if old == second:
                self.lab.now += 120
            with self.assertRaises(ValueError):
                self.call("send", session_id=sid, lease=old, text="ignored")
        self.assertNotEqual(self.claim(sid), second)
        self.assertEqual(self.lab.calls, ["start", "watch", "watch"])

    def test_simultaneous_claim_cannot_steal(self):
        sid = self.start()
        lock = next(self.root.glob("*.lock"))
        with lock.open("a") as peer:
            broker.fcntl.flock(peer, broker.fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.claim(sid)
        self.claim(sid)
        with self.assertRaises(ValueError):
            self.claim(sid)

    def test_no_data_persistence_or_prompt_echo(self):
        sid = self.start()
        token = self.claim(sid)
        prompt = "synthetic input sentinel"
        req = self.lab.request("send", session_id=sid, lease=token, text=prompt)
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            result = self.lab.run(req)
            self.assertNotIn(prompt, str(result))
            self.assertNotIn(token, str(result))
            self.assertTrue(result["session"]["controlled"])
            text = self.call("watch", session_id=sid)["text"]
            self.assertEqual(text, "Synthetic assistant reply.")
            with self.assertRaises(ValueError):
                self.lab.run(req)
        self.assertEqual(out.getvalue() + err.getvalue(), "")
        for path in self.root.iterdir():
            for secret in (prompt, token, text):
                self.assertNotIn(secret.encode(), path.read_bytes())
        self.assertEqual(self.lab.calls, ["start", "send", "watch"])

    def test_ambiguous_launch_no_replay_or_second_id(self):
        self.lab.scenario = "lost-start"
        req = self.lab.request("start", provider="claude", confirm=True)
        with self.assertRaises(TimeoutError):
            self.lab.run(req)
        self.lab.scenario = "ok"
        for attempted in (req, dict(req, id=str(uuid.uuid4()))):
            with self.assertRaises(ValueError):
                self.lab.run(attempted)
        item, = self.call("list")["sessions"]
        self.assertEqual(item["state"], "uncertain")
        with self.assertRaises(ValueError):
            self.claim(item["session_id"])
        self.assertEqual(self.call("watch", session_id=item["session_id"])["session"]["state"], "ready")
        self.assertEqual(self.lab.calls, ["start", "watch"])

    def test_ambiguous_send_burns_claim_and_request_id(self):
        sid = self.start()
        req = self.lab.request("send", session_id=sid, lease=self.claim(sid), text="test")
        self.lab.scenario = "lost-send"
        with self.assertRaises(TimeoutError):
            self.lab.run(req)
        self.lab.scenario = "ok"
        self.assertFalse(self.call("watch", session_id=sid)["session"]["controlled"])
        with self.assertRaises(ValueError):
            self.lab.run(dict(req, id=str(uuid.uuid4())))
        req["args"]["lease"] = self.claim(sid)
        with self.assertRaises(ValueError):
            self.lab.run(req)
        self.assertEqual(self.lab.calls.count("send"), 1)

    def test_starting_and_ended(self):
        self.lab.scenario = "starting"
        sid = self.start()
        self.assertEqual(self.call("watch", session_id=sid)["text"], "")
        with self.assertRaises(ValueError):
            self.claim(sid)
        self.lab.scenario = "ended"
        self.assertEqual(self.call("watch", session_id=sid)["session"]["state"], "ended")
        self.lab.scenario = "ok"
        self.assertNotEqual(self.start(), sid)
        with self.assertRaises(ValueError):
            self.call("watch", session_id=sid)

    def test_other_grants_named_path_and_other_verbs_denied(self):
        with patch.object(ctx, "protected_bytes", self.lab.protected):
            with self.assertRaises(ValueError):
                ctx.operator("lab", self.lab.revision, "alice")
        for method in ("fleet.read", "fleet.capacity", "agent.snapshot", "terraform.project", "terraform.plan",
                       "automation.status", "automation.check", "clone.propose", "clone.status", "session.exec",
                       "chat.attach", "session.login", "session.approve", "session.shell"):
            req = self.lab.request("list")
            req["method"] = method
            if method not in ("terraform.plan","automation.status","automation.check","clone.propose"):
                req.pop("args")
            with self.subTest(method=method), self.assertRaises(ValueError):
                self.lab.run(req)
        for grant in ("read", "propose"):
            self.lab.row.update(devices={"mac": grant}, controls={})
            self.lab.revision = ctx.digest(self.lab.row)
            self.lab.bind()
            for method in session.METHODS:
                with self.assertRaises(ValueError):
                    self.call(method.split(".")[1])
        self.assertFalse(self.lab.db.exists())

    def test_host_or_operator_must_match_exclusive_scope(self):
        for changes in (dict(operators=[]), dict(operators=["alice", "bob"]), dict(operators=["root"]),
                        dict(controls={}), dict(controls={"session_host":public(3)}), dict(provision={}),
                        dict(devices={"mac":"session","other":"session"}), dict(devices={"mac":"session","r":"read"})):
            with patch.dict(self.lab.row, changes):
                self.lab.revision = ctx.digest(self.lab.row)
                self.lab.bind()
                with self.assertRaises(ValueError):
                    self.call("list")
        self.assertFalse(self.lab.db.exists())

    def test_revoke_rotation_and_context_change(self):
        sid = self.start()
        for scenario in ("revoke-in-flight", "revoke-before-reply"):
            self.lab.scenario = scenario
            with self.assertRaises(ValueError):
                self.call("watch", session_id=sid)
            with self.assertRaises(ValueError):
                self.call("list")
            self.lab.bind()
        self.lab.scenario = "ok"
        for attr, value in (("authorized", self.lab.authorized.replace(public(2).encode(), public(3).encode())),
                            ("authorized", self.lab.authorized * 2), ("host", public(3)),
                            ("marker", "0"*32), ("now", self.lab.row["expires"])):
            with patch.object(self.lab, attr, value), self.assertRaises(ValueError):
                self.call("list")
        with patch.dict(self.lab.row, node="other"), self.assertRaises(ValueError):
            self.call("list")
        self.lab.marker = "c"*32
        self.lab.bind()
        self.assertEqual(self.call("list"), {"sessions":[]})
        with self.assertRaises(ValueError):
            self.call("watch", session_id=sid)

    def test_bad_arguments_and_frames(self):
        for args in (dict(confirm=False), dict(confirm=1), dict(provider="shell"), dict(node="edge-01"),
                     dict(operator="alice"), dict(issued_at=True), dict(issued_at=self.lab.now-31),
                     dict(issued_at=self.lab.now+6), dict(argv=[])):
            with self.assertRaises(ValueError):
                self.call("start", **{"provider":"claude","confirm":True, **args})
        raw = ctx.encode(self.lab.request("list"))
        for data in (raw, raw+b"\n\n", raw+b"\nx", b'{"v":1,'+raw[1:]+b"\n", b" "*2048+raw+b"\n"):
            with self.assertRaises(ValueError):
                self.lab.exchange(data)
        sid = self.start()
        token = self.claim(sid)
        for text in ("", " ", " /help", "!input", "\x1b[1m", "x\ny", "a\tb", "x\x00", "\u202e", "é"*257):
            with self.assertRaises(ValueError):
                self.call("send", text=text, session_id=sid, lease=token)
        with self.assertRaises(ValueError):
            self.call("watch", session_id=sid, text="ignored")
        self.assertEqual(self.lab.calls, ["start"])

    def test_untrusted_adapter_output_and_wrong_role(self):
        sid = self.start()
        req = self.lab.request("watch", session_id=sid)
        msg = dict(key="lab", device="mac", request=req, enrollment=self.lab.marker)
        with self.assertRaises(ValueError):
            channel.dispatch("session", "operator", msg)
        valid = dict(session_id=sid, provider="claude", id=req["id"], state="ready", text="OK")
        for change in (dict(text="\x1b[2J"), dict(stderr="private"), dict(text="a"*4097),
                       dict(text="Bearer synthetic-sentinel"), dict(text="api_key=synthetic"),
                       dict(id=str(uuid.uuid4())), dict(session_id=str(uuid.uuid4())), dict(provider="codex")):
            req["id"] = valid["id"] = str(uuid.uuid4())
            with patch.object(self.lab, "vm", return_value=dict(valid, **change)), self.assertRaises(ValueError):
                self.lab.run(req)
        with patch.object(self.lab, "call", return_value={"result":{"sessions":[], "private":1}}), self.assertRaises(ValueError):
            self.call("list")

    def test_one_shot_stdio_and_no_failed_output(self):
        def run(req, scenario="ok"):
            return subprocess.run([sys.executable, "-B", str(LAB), "--state", str(self.root), "--scenario", scenario],
                                  input=ctx.encode(req)+b"\n", capture_output=True, timeout=5)
        result = run(self.lab.request("start", provider="codex", confirm=True))
        self.assertEqual((result.returncode, result.stderr), (0, b""))
        item = ctx.decode(result.stdout)["result"]["session"]
        self.assertEqual(self.call("list")["sessions"], [item])
        sid = item["session_id"]
        token = self.claim(sid)
        for scenario in ("revoked","revoke-in-flight","revoke-before-reply","lost-send"):
            req = self.lab.request("send", session_id=sid, lease=token, text="private prompt")
            if scenario != "lost-send":
                req = self.lab.request("watch", session_id=sid)
            result = run(req, scenario)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual((result.stdout, result.stderr), (b"", b"Synthetic session request refused\n"))

    def test_signed_one_use_invitation_for_session_only(self):
        # Generate disposable public identities and sign only this test invitation.
        for name in ("host", "mac"):
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(self.root / name)],
                           check=True, capture_output=True, timeout=5)
        host = self.root / "host.pub"
        mac = pairing.public((self.root / "mac.pub").read_text())
        self.lab.row["controls"]["session_host"] = pairing.public(host.read_text())
        (self.root / "contexts").mkdir()
        (self.root / "contexts/lab.json").write_bytes(ctx.encode(self.lab.row))
        with (patch.object(ctx, "BASE", self.root), patch.object(pairing, "HOST", host),
              patch.object(ctx, "protected_bytes", lambda path, *args: path.read_bytes()),
              patch.object(os, "geteuid", return_value=0), patch.object(os, "isatty", return_value=True),
              contextlib.redirect_stdout(io.StringIO()) as output):
            pairing.manage("invite", "lab", "mac")
            invitation = ctx.decode(output.getvalue().splitlines()[-1].encode())
            self.assertEqual(invitation["grant"], "session")
            signature = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-q", "-f", str(self.root / "mac"),
                                        "-n", pairing.NS], input=ctx.encode(invitation), check=True,
                                       capture_output=True, timeout=5).stdout.decode()
            reply = dict(public=mac, signature=signature)
            with self.assertRaises(ValueError):
                pairing.verify(dict(invitation, grant="read"), reply)
            with patch("builtins.input", side_effect=[ctx.encode(reply).decode(), pairing.fingerprint(mac)]):
                pairing.manage("approve", "lab", "mac")
                with self.assertRaises(FileNotFoundError):
                    pairing.manage("approve", "lab", "mac")
            self.assertEqual(pairing.current("lab", "mac", invitation["revision"]), invitation["nonce"])
            with self.assertRaises(ValueError):
                pairing.manage("invite", "lab", "mac")
            pairing.manage("revoke", "lab", "mac")
            with self.assertRaises(ValueError):
                pairing.current("lab", "mac", invitation["revision"])

    def test_missing_or_wrong_vm_socket_never_falls_back(self):
        target = self.root / "wrong"
        with patch.object(broker, "VM_SOCKET", target), patch.object(broker.socket, "socket") as socket:
            with self.assertRaises(FileNotFoundError):
                broker.exchange({})
            target.write_text("no")
            with self.assertRaises(ValueError):
                broker.exchange({})
            socket.assert_not_called()

    def test_site_endpoint_contract_without_listener_guest_or_provider(self):
        from crescendo import vm_chat
        from unittest.mock import Mock
        supervisor = Mock()
        supervisor.recv.return_value = b"reserved"
        endpoint = vm_chat.Endpoint(supervisor)
        policy = dict(context="lab", revision=self.lab.revision, device="mac", enrollment=self.lab.marker,
                      device_fingerprint=pairing.fingerprint(public(2)),
                      template=191, providers=["claude", "codex"], guest_sha256="f"*64)
        protected = self.lab.protected

        def files(path, limit=65536):
            if path == ctx.BASE / "vm-chat.json":
                return ctx.encode(policy)
            return protected(path, limit)

        with (patch.object(self.lab, "vm", endpoint.handle), patch.object(self.lab, "protected", files),
              patch.object(ctx, "protected_bytes", files)):
            sid = self.start()
            self.assertEqual(self.call("list")["sessions"][0]["state"], "uncertain")
            guest = endpoint.guest = Mock()
            guest.recv.return_value = vm_chat.line(dict(v=1, event="ready", provider="claude"))
            endpoint.receive()
            self.assertEqual(self.call("watch", session_id=sid)["session"]["state"], "ready")
            guest.sendall.assert_not_called()
            req = self.lab.request("send", session_id=sid, lease=self.claim(sid), text="Example")
            ack = vm_chat.line(dict(v=1, event="accepted", id=req["id"]))
            guest.recv.side_effect = [bytes([b]) for b in ack]
            self.lab.run(req)
            guest.sendall.assert_called_once_with(vm_chat.line(dict(v=1, id=req["id"], text="Example")))
            self.assertEqual(endpoint.pending, req["id"])
            self.assertEqual(self.call("watch", session_id=sid)["text"], "")
            with self.assertRaises(ValueError):
                self.call("send", session_id=sid, lease=req["args"]["lease"], text="Second synthetic turn")
            guest.sendall.assert_called_once()
            self.assertEqual(endpoint.pending, req["id"])
            guest.recv.side_effect = None
            guest.recv.return_value = vm_chat.line(dict(v=1, event="assistant", id=req["id"], text="Reply"))
            endpoint.receive()
            self.assertEqual(self.call("watch", session_id=sid)["text"], "Reply")
            self.assertIsNone(endpoint.pending)
            guest.sendall.assert_called_once()
            supervisor.sendall.assert_called_once()
            policy["device"] = "different"
            with self.assertRaises(ValueError):
                self.call("watch", session_id=sid)
            policy["device"] = "mac"
            with (patch.object(vm_chat.select, "select", return_value=([supervisor], [], [])),
                  patch.object(vm_chat.socket, "recv_fds", create=True, return_value=(b"ended", [], 0, None))):
                ended = self.call("end", session_id=sid, lease=self.claim(sid), confirm=True)
            self.assertEqual(ended["session"]["state"], "ended")
            end_frame = ctx.decode(supervisor.sendall.call_args.args[0])
            self.assertEqual(end_frame["op"], "end")
            self.assertEqual(end_frame["session_id"], sid)
            self.assertEqual(set(end_frame), vm_chat.FIELDS)
            guest.sendall.assert_called_once()

    def test_release_leaves_session_and_end_needs_current_controller(self):
        sid = self.start()
        lease = self.claim(sid)
        args = dict(session_id=sid, lease=lease, confirm=True)
        for invalid in (dict(confirm=1), dict(confirm=False), dict(session_id=str(uuid.uuid4())),
                        dict(lease="0"*32), dict(vmid=191), dict(text="ignored"), dict(issued_at=self.lab.now-31)):
            with self.assertRaises(ValueError):
                self.call("end", **{**args, **invalid})
        for missing in ("confirm", "session_id", "lease"):
            with self.assertRaises(ValueError):
                self.call("end", **{k:v for k,v in args.items() if k != missing})
        with patch.object(self.lab, "authorized", b""), self.assertRaises(ValueError):
            self.call("end", **args)
        with patch.object(self.lab, "now", self.lab.row["expires"]), self.assertRaises(ValueError):
            self.call("end", **args)
        self.call("release", session_id=sid, lease=lease)
        self.assertEqual(self.call("list")["sessions"][0]["state"], "ready")
        with self.assertRaises(ValueError):
            self.call("end", **args)
        args["lease"] = self.claim(sid)
        self.lab.now += 120
        with self.assertRaises(ValueError):
            self.call("end", **args)
        self.assertEqual(self.lab.calls, ["start"])
        args["lease"] = self.claim(sid)
        req = self.lab.request("end", **args)
        ended = self.lab.run(req)["session"]
        self.assertEqual(ended, dict(session_id=sid, provider="claude", controlled=False, state="ended"))
        self.assertEqual(self.call("watch", session_id=sid), dict(session=ended, text=""))
        with self.assertRaises(ValueError):
            self.lab.run(req)
        self.assertEqual(self.lab.calls, ["start", "end"])
        new = self.start()
        with self.assertRaises(ValueError):
            self.call("end", session_id=sid, lease=self.claim(new), confirm=True)
        self.assertEqual(self.lab.calls.count("end"), 1)

    def test_ambiguous_end_irrevocably_fences_control_until_confirmed_cleanup(self):
        sid = self.start()
        req = self.lab.request("end", session_id=sid, lease=self.claim(sid), confirm=True)
        self.lab.scenario = "lost-end"
        result = self.lab.run(req)
        self.assertEqual(result["session"]["state"], "uncertain")
        self.assertFalse(result["session"]["controlled"])
        self.lab.scenario = "ok"
        self.assertEqual(self.call("list")["sessions"], [result["session"]])
        self.assertEqual(self.call("watch", session_id=sid), dict(result, text=""))
        for request in (req, dict(req, id=str(uuid.uuid4())), self.lab.request("claim", session_id=sid),
                        self.lab.request("start", confirm=True, provider="claude")):
            with self.assertRaises(ValueError):
                self.lab.run(request)
        self.lab.scenario = "ended"
        self.assertEqual(self.call("watch", session_id=sid)["session"]["state"], "ended")
        self.assertEqual(self.lab.calls, ["start", "end", "watch", "watch"])

    def test_end_cannot_report_mismatched_cleanup(self):
        sid = self.start()
        req = self.lab.request("end", session_id=sid, lease=self.claim(sid), confirm=True)
        wrong = dict(id=req["id"], session_id=str(uuid.uuid4()), provider="claude", state="ended")
        with patch.object(self.lab, "vm", return_value=wrong):
            self.assertEqual(self.lab.run(req)["session"]["state"], "uncertain")

    def test_native_fixture_fresh_example_in_isolated_interpreter(self):
        executable = "/usr/bin/python3" if sys.platform == "darwin" else sys.executable
        command = [executable, "-I", "-B", str(LAB), "--state", str(self.root), "--scenario", "ok"]
        opts = dict(env={"HOME":str(self.root), "TMPDIR":str(self.root), "PATH":"/usr/bin:/bin"},
                    capture_output=True, timeout=10, check=True)
        sample = subprocess.run(command + ["--example"], input=b"", **opts)
        request = ctx.decode(sample.stdout)
        self.assertEqual(request["revision"], self.lab.revision)
        self.assertEqual(request["method"], "session.list")
        reply = subprocess.run(command, input=sample.stdout, **opts)
        self.assertEqual(sample.stderr + reply.stderr, b"")
        self.assertEqual(ctx.decode(reply.stdout)["result"], {"sessions":[]})
