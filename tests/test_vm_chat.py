"""Disposable socket pairs and synthetic CLI children only. No listeners or site access."""
import io
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
from types import SimpleNamespace
from unittest.mock import Mock, patch

from session_lab import Lab, public
from crescendo import context as ctx, pairing, vm_chat as vm, vm_chat_guest as guest, vm_chat_site as site


def uid():
    return str(uuid.uuid4())


# Stdio-only fake clients. Treat any non-text input or restart as a test failure.
FAKE = '''
import json, sys
def emit(**frame):
    print(json.dumps(frame), flush=True)
i = 0
for line in sys.stdin:
    r = json.loads(line)
    if r.get("type") == "user":
        assert r["message"]["role"] == "user"
        i += 1
        emit(type="system", subtype="init", tools=[], mcp_servers=[], session_id="same")
        emit(type="assistant", session_id="same", message={"role":"assistant",
             "content":[{"type":"thinking","thinking":"private"}, {"type":"text","text":str(i)}]})
        emit(type="result", session_id="same", subtype="success", is_error=False, result=str(i))
    elif r["method"] == "initialize":
        emit(id=r["id"], result={})
    elif r["method"] == "initialized":
        pass
    elif r["method"] == "thread/start":
        assert r["params"]["ephemeral"] and r["params"]["approvalPolicy"] == "untrusted"
        emit(id=r["id"], result={"thread":{"id":"same","ephemeral":True},
             "approvalPolicy":"untrusted","sandbox":{"type":"readOnly","networkAccess":False}})
    elif r["method"] == "turn/start":
        assert r["params"]["threadId"] == "same"
        assert r["params"]["input"][0]["type"] == "text"
        i += 1
        emit(id=r["id"], result={"turn":{"id":str(i)}})
        emit(method="item/completed", params={"threadId":"same","turnId":str(i),
             "item":{"type":"agentMessage","text":str(i)}})
        emit(method="turn/completed", params={"threadId":"same","turn":{"id":str(i),"status":"completed"}})
    else:
        raise AssertionError
'''


class Chat(unittest.TestCase):
    def pair(self):
        pair = socket.socketpair()
        for sock in pair:
            self.enterContext(sock)
            sock.settimeout(3)
        return pair

    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.lab = Lab(self.root)
        self.policy = dict(context="lab", revision=self.lab.revision, device="mac", enrollment=self.lab.marker,
                           device_fingerprint=pairing.fingerprint(public(2)),
                           providers=["claude", "codex"], guest_sha256="c"*64, template=191)
        self.start = dict(v=1, op="start", id=uid(), issued_at=self.lab.now, provider="claude",
                          session_id=uid(), **{k: self.policy[k] for k in vm.SCOPE})
        before = self.lab.protected

        def protected(path, limit=65536):
            if path == ctx.BASE / "vm-chat.json":
                return ctx.encode(self.policy)
            return before(path, limit)

        self.lab.protected = protected
        self.enterContext(patch.object(ctx, "protected_bytes", protected))
        self.parent, child = self.pair()
        self.endpoint = vm.Endpoint(child)
        self.client, self.server = self.pair()

    def ipc(self, req):
        client, server = self.pair()
        client.sendall(ctx.encode(req) + b"\n")
        client.shutdown(socket.SHUT_WR)
        with patch.object(vm, "broker"):
            self.endpoint.exchange(server)
        server.close()
        with client.makefile("rb") as stream:
            return ctx.decode(stream.read(8193))

    def open(self, provider="claude"):
        self.parent.sendall(b"reserved")
        self.start["provider"] = provider
        self.assertEqual("starting", self.ipc(self.start)["state"])
        self.assertEqual(self.start, ctx.decode(self.parent.recv(4096)))
        socket.send_fds(self.parent, [b"stream"], [self.server.fileno()])
        self.endpoint.attach()
        self.addCleanup(self.endpoint.close_guest)
        self.server.close()
        self.client.sendall(vm.line(dict(v=1, event="ready", provider=provider)))
        self.endpoint.receive()

    def test_real_broker_reconnect_watch_and_claim(self):
        self.lab.vm = self.ipc

        def call(op, **kwargs):
            return self.lab.run(self.lab.request(op, **kwargs))

        self.parent.sendall(b"reserved")
        started = call("start", provider="codex", confirm=True)["session"]
        sid = started["session_id"]
        self.assertEqual(started["state"], "uncertain")
        self.assertEqual(ctx.decode(self.parent.recv(4096))["session_id"], sid)
        self.assertEqual(call("watch", session_id=sid)["text"], "")
        socket.send_fds(self.parent, [b"stream"], [self.server.fileno()])
        self.endpoint.attach()
        self.addCleanup(self.endpoint.close_guest)
        self.server.close()
        self.client.sendall(vm.line(dict(v=1, event="ready", provider="codex")))
        self.endpoint.receive()
        self.assertEqual(call("watch", session_id=sid)["session"]["state"], "ready")
        token = call("claim", session_id=sid)["lease"]
        req = self.lab.request("send", session_id=sid, text="Résumé", lease=token)
        self.client.sendall(vm.line(dict(v=1, event="accepted", id=req["id"])))
        self.lab.run(req)
        self.assertEqual(ctx.decode(self.client.recv(4096)), dict(v=1, text="Résumé", id=req["id"]))
        self.client.sendall(vm.line(dict(v=1, event="assistant", id=req["id"], text="Oui.\n🌎")))
        self.endpoint.receive()
        call("release", session_id=sid, lease=token)
        for _ in range(2):
            self.assertEqual(call("watch", session_id=sid)["text"], "Oui.\n🌎")
        self.assertNotEqual(call("claim", session_id=sid)["lease"], token)
        self.assertEqual(vm.select.select([self.client, self.parent], [], [], 0)[0], [])
        for path in self.root.iterdir():
            self.assertNotIn(b"Oui.", path.read_bytes())
            self.assertNotIn("Résumé".encode(), path.read_bytes())

    def test_frame_and_peer_refusal(self):
        for raw in (b'{"v":true}\n', b'{"v":1,"v":1}\n', b'{"v":1}', b'{"v":1}\n{}\n',
                    b'{"v":1}\n' + b' '*4096):
            with self.assertRaises(ValueError):
                vm.frame(raw, 4096)
        fake = Mock()
        with patch.object(socket, "SO_PEERCRED", 17, create=True), patch.object(vm.pwd, "getpwnam",
                  return_value=SimpleNamespace(pw_uid=101)):
            for who in (0, 102, 101):
                fake.getsockopt.return_value = vm.struct.pack("3i", 1, who, 101)
                if who == 101:
                    vm.broker(fake)
                else:
                    with self.assertRaises(ValueError):
                        vm.broker(fake)

    def test_binding_freshness_replay_and_no_watch_launch(self):
        for changes in (dict(op="watch"), dict(op="shell"), dict(v=True), dict(enrollment="a"*32),
                        dict(user="root"), dict(command="claude"), dict(provider="other"), dict(id="bad"),
                        dict(issued_at=self.lab.now-31), dict(issued_at=self.lab.now+10), dict(device="tablet"),
                        dict(revision="e"*64), dict(text="unexpected")):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.endpoint.handle({**self.start, "id": uid(), **changes})
        self.assertEqual(vm.select.select([self.parent], [], [], 0)[0], [])
        self.open()
        for changes in ({}, dict(id=uid()), dict(id=uid(), op="watch", provider="codex"),
                        dict(id=uid(), op="watch", session_id=uid())):
            with self.assertRaises(ValueError):
                self.endpoint.handle(dict(self.start, **changes))
        self.lab.host = public(3)
        with self.assertRaises(ValueError):
            self.endpoint.check()
        self.lab.host = public(1)
        self.lab.authorized = self.lab.authorized.replace(public(2).encode(), public(4).encode())
        with self.assertRaises(ValueError):
            self.endpoint.check()
        self.lab.authorized = b""
        with self.assertRaises(ValueError):
            self.endpoint.check()

    def test_lost_ack_fences_and_never_retries(self):
        self.open()
        for text in ("", " !x", " /login", "a\nb", "\x1b[31m", "é"*257):
            with self.assertRaises(ValueError):
                self.endpoint.handle(dict(self.start, op="send", text=text, id=uid()))
        req = dict(self.start, op="send", text="hello", id=uid())
        self.client.sendall(vm.line(dict(v=1, event="accepted", id=uid())))
        for attempt in (req, req, dict(req, id=uid())):
            with self.assertRaises(ValueError):
                self.endpoint.handle(attempt)
        self.assertEqual(self.parent.recv(16), b"stop")
        self.assertEqual(ctx.decode(self.client.recv(4096)), dict(v=1, id=req["id"], text="hello"))
        self.assertEqual(self.client.recv(1), b"")
        self.parent.sendall(b"ended")
        self.endpoint.attach()
        self.assertEqual(self.ipc(dict(self.start, op="watch", id=uid()))["state"], "ended")

    def test_wrong_turn_and_secret_not_displayed(self):
        for input_text in ("🌎"*1024, '"'*4096, "你"*1365):
            output_text = vm.bounded_display(input_text)
            self.assertTrue(input_text.startswith(output_text) and output_text)
            self.assertLessEqual(len(ctx.encode(output_text)), 7168)
        self.open()
        self.endpoint.pending = key = uid()
        for data in (dict(event="diagnostic", id=key, text="error"), dict(event="assistant", id=uid(), text="late"),
                     dict(event="assistant", id=key, text="\x1b]"), dict(event="assistant", id=key, text="api_key=test"),
                     dict(event="assistant", id=key, text="🌎"*1025)):
            self.client.sendall(vm.line(dict(v=1, **data)))
            with self.assertRaises(ValueError):
                self.endpoint.receive()
            self.assertEqual(self.endpoint.text, "")

    def test_durable_reservation_blocks_unknown_outcome(self):
        db = sqlite3.connect(self.root / "site.db")
        self.addCleanup(db.close)
        site.reserve(db, self.start)
        with self.assertRaises(ValueError):
            site.reserve(db, dict(self.start, id=uid(), session_id=uid()))
        with db:
            db.execute("UPDATE launches SET ended=1")
        for changes in (dict(id=uid()), dict(session_id=uid())):
            with self.assertRaises(sqlite3.IntegrityError):
                site.reserve(db, dict(self.start, **changes))

    def test_lifecycle_refuses_site_mismatch_and_cleans_up(self):
        env = SimpleNamespace(node=SimpleNamespace(local=True, name=self.lab.row["node"]),
                              cluster=SimpleNamespace(name="other", local=self.lab.row["node"]), template=191)
        ai = Mock()
        ai.Env.return_value = env
        ai.load_conf.return_value = dict(max_session_hours=1)
        ai.hosts.image_path.return_value.read_bytes.return_value = ctx.encode(dict(
            template=191, node=env.node.name, verified=True))
        ai.image_state.return_value = "ready"
        ai.SessionVM.return_value.env = env
        ai.SessionVM.return_value.vmid = 192
        ai.vm_conf_path.return_value = None
        def launch():
            site.lifecycle(self.start, self.policy, self.lab.row, self.parent, lambda: False)
        with patch.dict(sys.modules, pvem_ai=ai), patch.object(site, "authorized_keys", return_value="fixture"), \
             patch.object(site, "verify_guest"), patch.object(site, "connect") as connect:
            with self.assertRaises(ValueError):
                launch()
            ai.SessionVM.assert_not_called()
            env.cluster.name = self.lab.row["site"]
            instance = ai.SessionVM.return_value
            instance.open.side_effect = TimeoutError
            with self.assertRaises(TimeoutError):
                launch()
            instance.close.assert_called_once()
            connect.assert_not_called()
            instance.open.side_effect = None
            proc = connect.return_value
            def revoke():
                self.lab.authorized = b""
                return None
            proc.poll.side_effect = revoke
            launch()
            proc.kill.assert_called_once()
            self.assertEqual(instance.close.call_count, 2)
            self.assertEqual(instance.open.call_count, 2)
            instance.inject.assert_not_called()
            instance.save_login.assert_not_called()
            instance.harvest.assert_not_called()

    def test_fixed_non_interactive_ssh(self):
        clone = SimpleNamespace(ip="192.0.2.2", kh="/run/pvem-ai-192.known_hosts")
        with patch.object(subprocess, "Popen") as popen:
            site.connect(clone, "claude", self.client)
            args = popen.call_args.args[0]
            self.assertEqual(args[-1], "ai@192.0.2.2")
            for flag in ("-T", "-oBatchMode=yes", "-oStrictHostKeyChecking=yes", "-oIdentityAgent=none"):
                self.assertIn(flag, args)
            self.assertNotIn("shell", popen.call_args.kwargs)
            with self.assertRaises(ValueError):
                site.connect(clone, "shell", self.client)
            popen.assert_called_once()

    def test_end_requires_lease_confirmation_and_exact_session_until_readback(self):
        self.lab.vm = self.ipc
        def call(op, **kwargs):
            return self.lab.run(self.lab.request(op, **kwargs))

        self.parent.sendall(b"reserved")
        sid = call("start", provider="claude", confirm=True)["session"]["session_id"]
        start = ctx.decode(self.parent.recv(4096))
        socket.send_fds(self.parent, [b"stream"], [self.server.fileno()])
        self.endpoint.attach()
        self.addCleanup(self.endpoint.close_guest)
        self.server.close()
        self.client.sendall(vm.line(dict(v=1, event="ready", provider="claude")))
        self.endpoint.receive()
        call("watch", session_id=sid)
        lease = call("claim", session_id=sid)["lease"]
        args = dict(session_id=sid, lease=lease, confirm=True)
        for changes in (dict(lease="a"*32), dict(session_id=uid()), dict(confirm=False)):
            with self.assertRaises(ValueError):
                call("end", **dict(args, **changes))
        with self.assertRaises(ValueError):
            call("end", session_id=sid, confirm=True)
        self.assertEqual(vm.select.select([self.parent, self.client], [], [], 0)[0], [])
        with patch.object(vm.select, "select", return_value=([], [], [])):
            result = call("end", **args)
        self.assertEqual(result["session"]["state"], "uncertain")
        self.assertFalse(result["session"]["controlled"])
        raw = self.parent.recv(4096)
        self.assertTrue(site.matches_end(raw, start, self.policy))
        self.assertEqual(set(ctx.decode(raw)), vm.FIELDS)
        for changes in (dict(session_id=uid()), dict(enrollment="a"*32), dict(provider="codex"),
                        dict(issued_at=0), dict(vmid=192), dict(lease=lease), dict(text="no")):
            self.assertFalse(site.matches_end(ctx.encode(dict(ctx.decode(raw), **changes)), start, self.policy))
        with self.assertRaises(ValueError):
            call("end", **args)
        self.assertEqual("uncertain", call("watch", session_id=sid)["session"]["state"])
        self.assertEqual(vm.select.select([self.parent, self.client], [], [], 0)[0], [])
        self.parent.sendall(b"ended")
        self.endpoint.attach()
        self.assertEqual("ended", call("watch", session_id=sid)["session"]["state"])

    def test_supervisor_end_only_after_successful_cleanup_readback(self):
        env = SimpleNamespace(node=SimpleNamespace(local=True, name=self.lab.row["node"]),
                              cluster=SimpleNamespace(name=self.lab.row["site"], local=self.lab.row["node"]),
                              template=191)
        ai = Mock()
        ai.Env.return_value = env
        ai.load_conf.return_value = dict(max_session_hours=1)
        ai.hosts.image_path.return_value.read_bytes.return_value = ctx.encode(dict(
            template=191, node=env.node.name, verified=True))
        ai.image_state.return_value = "ready"
        ai.image_ready.return_value = True
        instance = ai.SessionVM.return_value
        instance.env, instance.vmid = env, 192
        end = dict(self.start, op="end", id=uid())
        for outcome in ("failed", "still-present", "removed"):
            db = sqlite3.connect(":memory:")
            self.addCleanup(db.close)
            control = Mock()
            control.recv.side_effect = [ctx.encode(self.start), ctx.encode(dict(end, session_id=uid())),
                                        ctx.encode(end), b""]
            instance.reset_mock()
            instance.close.side_effect = TimeoutError if outcome == "failed" else None
            ai.vm_conf_path.return_value = "existing" if outcome == "still-present" else None
            with patch.dict(sys.modules, pvem_ai=ai), patch.object(site, "authorized_keys", return_value="fixture"), \
                 patch.object(site, "verify_guest"), patch.object(site, "connect") as connect, \
                 patch.object(socket, "send_fds"), patch.object(site.select, "select", return_value=([control], [], [])):
                connect.return_value.poll.return_value = None
                if outcome == "removed":
                    site.supervise(control, db, lambda: False)
                else:
                    with self.assertRaises((TimeoutError, ValueError)):
                        site.supervise(control, db, lambda: False)
            instance.close.assert_called_once()
            self.assertGreaterEqual(control.recv.call_count, 3)
            sent = [c.args[0] for c in control.sendall.call_args_list]
            self.assertEqual(sent, [b"reserved", b"ended"] if outcome == "removed" else [b"reserved"])
            self.assertEqual(db.execute("SELECT ended FROM launches").fetchone()[0], int(outcome == "removed"))

    def test_guest_image_and_authorized_key_readback(self):
        node = SimpleNamespace(ip="192.0.2.1")
        keys = {Path(site.key(name) + ".pub"): public(n).encode() for n, name in
                enumerate(self.policy["providers"], 5)}
        with patch.object(ctx, "protected_bytes", side_effect=lambda path, _: keys[path]), \
             patch.object(Path, "lstat", return_value=SimpleNamespace(st_uid=0, st_mode=0o100600)):
            expected = site.authorized_keys(self.policy, node)
        self.assertEqual(expected.count('restrict,from="192.0.2.1",command="/usr/bin/python3 -I -B '), 2)
        clone = SimpleNamespace(vmid=192, kh="/run/pvem-ai-192.known_hosts", env=Mock())
        proof = self.policy["guest_sha256"] + "  " + site.GUEST + "\n" + expected
        with patch.object(ctx, "protected_bytes", return_value=("pvem-ai " + public(8) + "\n").encode()):
            for invalid in (proof + "admin\n", proof.replace("restrict,", ""), proof[1:]):
                clone.env.gmust.return_value = invalid
                with self.assertRaises(ValueError):
                    site.verify_guest(clone, self.policy, expected)
            clone.env.gmust.return_value = proof
            site.verify_guest(clone, self.policy, expected)

    def test_missing_policy_denies_before_reservation(self):
        with patch.object(ctx, "protected", side_effect=FileNotFoundError):
            with self.assertRaises(FileNotFoundError):
                self.endpoint.handle(self.start)
        self.assertEqual(vm.select.select([self.parent], [], [], 0)[0], [])

    def test_expired_grant_and_restricted_provider(self):
        self.policy["providers"] = ["codex"]
        with self.assertRaises(ValueError):
            vm.authorize(self.start)
        self.policy["providers"] = ["claude"]
        with patch.object(vm.time, "time", return_value=self.lab.row["expires"]):
            with self.assertRaises(ValueError):
                vm.authorize(self.start)

    def test_two_turns_one_process_both_protocols(self):
        for provider in ("claude", "codex"):
            incoming, outgoing = io.BytesIO(), io.BytesIO()
            for _ in range(2):
                guest.write(incoming, dict(v=1, text="A text prompt", id=uid()))
            incoming.seek(0)
            with subprocess.Popen([sys.executable, "-I", "-B", "-c", FAKE], cwd=self.root, env={},
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
                try:
                    with self.assertRaises(ValueError):  # EOF after the second turn
                        guest.serve(provider, proc, incoming, outgoing)
                finally:
                    proc.kill()
            events = [ctx.decode(raw) for raw in outgoing.getvalue().splitlines()]
            self.assertEqual([ev["event"] for ev in events], ["ready", "accepted", "assistant"] + ["accepted", "assistant"])
            self.assertEqual([ev["text"] for ev in events if "text" in ev], ["1", "2"])

    def test_paired_bridge_through_guest_and_back(self):
        # Only the OS peer identity, launch reservation, SSH and actual provider are simulated.
        self.lab.vm = self.ipc
        def call(op, **kwargs):
            return self.lab.run(self.lab.request(op, **kwargs))

        self.parent.sendall(b"reserved")
        sid = call("start", provider="codex", confirm=True)["session"]["session_id"]
        self.assertEqual(ctx.decode(self.parent.recv(4096))["session_id"], sid)
        socket.send_fds(self.parent, [b"stream"], [self.server.fileno()])
        self.endpoint.attach()
        self.server.close()
        self.endpoint.guest.settimeout(3)
        with subprocess.Popen([sys.executable, "-I", "-B", "-c", FAKE], cwd=self.root, env={},
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
            def respond():
                with self.client.makefile("rb") as src, self.client.makefile("wb") as dst:
                    try:
                        guest.serve("codex", proc, src, dst)
                    except ValueError:  # EOF at teardown
                        pass

            thread = threading.Thread(target=respond, daemon=True)
            thread.start()
            try:
                self.endpoint.receive()
                for turn in ("1", "2"):
                    self.assertEqual(call("watch", session_id=sid)["session"]["state"], "ready")
                    lease = call("claim", session_id=sid)["lease"]
                    call("send", session_id=sid, text="What turn is this?", lease=lease)
                    call("release", session_id=sid, lease=lease)
                    self.endpoint.guest.settimeout(3)
                    self.endpoint.receive()
                    self.assertEqual(call("watch", session_id=sid)["text"], turn)
                self.assertEqual(call("list")["sessions"][0]["session_id"], sid)
            finally:
                self.endpoint.close_guest()
                proc.kill()
                thread.join(3)
            self.assertFalse(thread.is_alive())

    def test_guest_no_approval_response(self):
        for msg in (dict(type="control_request", request={"subtype": "can_use_tool"}),
                    dict(type="system", subtype="init", tools=["Bash"], mcp_servers=[])):
            process = SimpleNamespace(stdin=io.BytesIO(), stdout=io.BytesIO(vm.line(msg)), poll=lambda: None)
            incoming = io.BytesIO(vm.line(dict(v=1, text="hello", id=uid())))
            outgoing = io.BytesIO()
            with self.assertRaises(ValueError):
                guest.serve("claude", process, incoming, outgoing)
            self.assertEqual(len(process.stdin.getvalue().splitlines()), 1)
            self.assertNotIn(b"assistant", outgoing.getvalue())
        with self.assertRaises(ValueError):
            guest.result(iter([{"id": 2, "method": "item/commandExecution/requestApproval"}]), 2)
