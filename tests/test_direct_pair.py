"""Synthetic loopback and PTY only. Never print codes, frames, keys or fingerprints."""
import base64
import contextlib
import fcntl
import hashlib
import os
from pathlib import Path
import re
import select
import socket
import ssl
import subprocess
import sys
import time
import unittest
from unittest.mock import Mock, patch

from crescendo import context as ctx, direct_pair as direct, enrollment_bundle as enrollment, pairing
import test_enrollment_bundle as fixtures

HOST = "127.0.0.1"

# Real subprocess and terminal. Only fixture ownership and the clock are simulated.
WORKER = """
import os, sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, sys.argv[1])
from crescendo import context as ctx, direct_pair, pairing
ctx.BASE = Path(sys.argv[2])
pairing.HOST = ctx.BASE / "host.pub"
real = Path.lstat
def metadata(p):
    info = real(p)
    fields = list(info)
    fields[4] = 0
    if p in ctx.BASE.parents:
        fields[0] &= ~0o022
    return os.stat_result(fields)
try:
    with patch.object(Path, 'lstat', metadata), patch.object(os, "geteuid", return_value=0), \\
            patch("syslog.syslog"), patch("time.time", return_value=1800000000):
        direct_pair.serve("127.0.0.1", int(sys.argv[3]), *sys.argv[4:], lab=True)
except BaseException:
    sys.exit(1)
"""


class DirectPair(unittest.TestCase):
    def setUp(self):
        self.lab = fixtures.EnrollmentBundle()
        self.addCleanup(self.lab.doCleanups)
        self.lab.setUp()
        self.root = self.lab.root

    def configure(self, mesh=False):
        for key, _ in fixtures.PAIRS:
            row = ctx.context(key)
            row["route"] = dict(host=HOST, kind="mesh" if mesh else "lan",
                                provider="netbird" if mesh else "office", port=2222)
            self.lab.write(key, row)

    def read_console(self, pattern):
        deadline = time.monotonic() + 12
        while not (match := re.search(pattern, self.console)):
            self.assertTrue(select.select([self.master], [], [], max(0, deadline-time.monotonic()))[0])
            self.console.extend(os.read(self.master, 4096))
            self.assertLess(len(self.console), 8192)
        return match

    def start(self, mesh=False, *, fresh=False):
        self.configure(mesh)
        if fresh:
            revisions = []
            for key, _ in fixtures.PAIRS:
                row = ctx.context(key)
                if key == "inventory":
                    row["operators"] = []
                row.update(dict.fromkeys(ctx.SCOPE))
                self.lab.write(key, row)
                revisions.append(ctx.digest(row))
            self.lab.keys.write_text(ctx.SCOPE_PREFIX + " ".join(revisions) + "\n")
        self.console = bytearray()
        with socket.socket() as reservation:
            reservation.bind((HOST, 0))
            self.port = reservation.getsockname()[1]
        self.master, slave = os.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, slave)
        cmd = [sys.executable, "-IB", "-c", WORKER, str(Path(__file__).resolve().parents[1]),
               str(self.root), str(self.port), *fixtures.ARGS]
        self.proc = subprocess.Popen(cmd, cwd=self.root, stdin=slave, stdout=slave, stderr=slave,
                                     env={"HOME": str(self.root), "PATH": "/usr/bin:/bin"})
        self.addCleanup(self.stop)
        version = b"CW2-" if fresh else b"CW1-"
        code = self.read_console(rb"Pairing code: " + version + rb"([A-Za-z0-9_-]{43})\r?\n").group(1)
        self.assertTrue(self.console.count(version) == 1)
        value = base64.urlsafe_b64decode(code + b"=")
        self.pin, self.nonce = value[:16], value[16:]

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
        self.proc.wait(timeout=5)

    def connect(self, version=ssl.TLSVersion.TLSv1_3):
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE
        client.minimum_version = client.maximum_version = version
        raw = self.enterContext(socket.socket())
        raw.settimeout(8)
        raw.connect((HOST, self.port))
        self.channel = self.enterContext(client.wrap_socket(raw))
        self.assertTrue(hashlib.sha256(self.channel.getpeercert(True)).digest()[:16] == self.pin)

    def hello(self, scope=None):
        version = b"CW1 " if scope is None else b"CW2 "
        labels = b"" if scope is None else b" " + b" ".join(s.encode() for s in scope)
        self.channel.sendall(version + base64.urlsafe_b64encode(self.nonce).rstrip(b"=") + labels + b"\n")
        frame = self.channel.recv(4098)
        self.assertTrue(frame.endswith(b"\n") and len(frame) <= 4097)
        inv = ctx.decode(frame[:-1])
        self.assertTrue(ctx.encode(inv) == frame[:-1])
        enrollment.validate(inv)
        self.assertEqual(inv["invitations"][0]["route"]["host"], HOST)
        return inv

    def submit(self, inv, queued=False):
        original = self.lab.keys.read_bytes() if self.lab.keys.exists() else None
        reply, review = self.lab.response(inv)
        if queued:
            os.write(self.master, b"APPROVE\n")
        self.channel.sendall(ctx.encode(reply) + b"\n")
        self.read_console(rb"Type APPROVE")
        self.assertTrue(self.console.count(b"Combined fingerprint " + review.encode()) == 1)
        self.assertFalse(any(value in self.console for value in (b"BEGIN SSH", b'"claims"', b'"nonce"', b"PRIVATE KEY")))
        self.assertTrue((self.lab.keys.read_bytes() if self.lab.keys.exists() else None) == original)

    def test_mac_selected_scope_over_pinned_tls_and_isolated_child(self):
        self.start(fresh=True)
        scope = ("Work_42", "Development", "Stack-B")
        self.connect()
        inv = self.hello(scope)
        for item in inv["invitations"]:
            self.assertEqual(tuple(item[k] for k in ctx.SCOPE), scope)
        self.submit(inv)
        self.assertTrue(b"Workspace Work_42 Environment Development Stack Stack-B" in self.console)
        os.write(self.master, b"APPROVE\n")
        self.assertTrue(self.channel.recv(32) == b"OK\n")
        self.assertEqual(self.proc.wait(timeout=8), 0)
        self.lab.assert_live(inv)

    def denied(self):
        self.assertEqual(self.proc.wait(timeout=8), 1)
        if hasattr(self, "channel"):
            with contextlib.suppress(ConnectionError, ssl.SSLError):
                self.assertTrue(self.channel.recv(10) in (b"", b"NO\n"))
        self.assertFalse(self.lab.keys.exists())
        self.assertFalse(any((self.lab.state / ctx.digest(pair)).exists() for pair in fixtures.PAIRS))

    def test_lan_mesh_explicit_review_and_independent_revoke(self):
        for mesh in (False, True):
            self.start(mesh)
            self.connect()
            inv = self.hello()
            self.submit(inv)
            os.write(self.master, b"APPROVE\n")
            self.assertTrue(self.channel.recv(32) == b"OK\n")
            self.assertEqual(self.proc.wait(timeout=8), 0)
            self.lab.assert_live(inv)
            pairing.manage("revoke", *fixtures.PAIRS[0])
            second = inv["invitations"][1]
            self.assertTrue(pairing.current(*fixtures.PAIRS[1], second["revision"]) == second["nonce"])
            enrollment.manage("revoke", *fixtures.ARGS)
            self.lab.keys.unlink()

    def test_queued_approval_and_explicit_decline(self):
        self.start()
        self.connect()
        self.submit(self.hello(), queued=True)
        os.write(self.master, b"no\n")
        self.denied()

    def test_changed_destination_after_review(self):
        self.start()
        self.connect()
        self.submit(self.hello())
        row = ctx.context("sessions")
        row["route"]["port"] += 1
        self.lab.write("sessions", row)
        os.write(self.master, b"APPROVE\n")
        self.denied()

    def test_replaced_pending_slot_survives_cleanup(self):
        self.start()
        self.connect()
        self.submit(self.hello())
        pairing.manage("invite", *fixtures.PAIRS[1])
        path = self.lab.state / ctx.digest(fixtures.PAIRS[1])
        before = path.read_bytes()
        os.write(self.master, b"APPROVE\n")
        self.assertEqual(self.proc.wait(timeout=8), 1)
        self.assertTrue(path.read_bytes() == before)
        self.assertFalse((self.lab.state / ctx.digest(fixtures.PAIRS[0])).exists())
        self.assertFalse(self.lab.keys.exists())

    def test_bad_nonce_no_invitation(self):
        self.start()
        self.connect()
        self.channel.sendall(b"CW1 " + b"x"*22 + b"\n")
        self.denied()

    def test_partial_or_extra_response(self):
        for raw in (b'{"v":1,"claims":[]}\n', b"x"*2049, b"{}\nextra\n", b"\xff\n"):
            self.start()
            self.connect()
            self.hello()
            self.channel.sendall(raw)
            self.denied()

    def test_disconnect_during_review(self):
        self.start()
        self.connect()
        self.submit(self.hello())
        self.channel.close()
        self.assertEqual(self.proc.wait(timeout=8), 1)
        self.assertFalse(self.lab.keys.exists())

    def test_tls12_denied(self):
        self.start()
        with self.assertRaises((ssl.SSLError, ConnectionError)):
            self.connect(ssl.TLSVersion.TLSv1_2)
        self.denied()

    def test_no_manual_approval_or_replacement(self):
        self.configure()
        store = enrollment.Enrollment(*fixtures.ARGS)
        inv = store.issue(direct=True)
        with self.assertRaises(enrollment.PendingConflict):
            store.issue()
        with self.assertRaises(ValueError):
            self.lab.approve(*self.lab.response(inv))
        store.discard_direct(inv)
        self.lab.invite()

    def test_bound_routes_and_no_lab_cli(self):
        route = dict(kind="lan", provider="office", host="10.10.2.3", port=22)
        self.assertFalse(direct._route(route, route["host"], 9443, False))
        mesh = dict(route, kind="mesh", provider="netbird", host="100.64.20.2")
        self.assertTrue(direct._route(mesh, mesh["host"], 9443, False, "100.64.20.3"))
        for peer in (None, HOST, "0.0.0.0", "8.8.8.8", mesh["host"], "100.64.20.03"):
            with self.assertRaises(ValueError):
                direct._route(mesh, mesh["host"], 9443, False, peer)
        with self.assertRaises(ValueError):
            direct._route(route, route["host"], 9443, False, "10.10.2.4")
        with self.assertRaises(ValueError):
            direct._route(dict(mesh, host=HOST), HOST, 9443, True, HOST)
        for host in (HOST, "::1", "0.0.0.0", "1.1.1.1", "192.0.2.4", "169.254.0.1", "100.64.20.2"):
            with self.assertRaises(ValueError):
                direct._route(dict(route, host=host), host, 9443, False)
        for change in (dict(kind="mesh"), dict(kind="vpn"), dict(port=9443), dict(host="10.10.2.4")):
            with self.assertRaises(ValueError):
                direct._route(dict(route, **change), route["host"], 9443, False)
        with self.assertRaises(ValueError):
            direct._route(route, route["host"], 9443, True)
        with self.assertRaises(SystemExit):
            direct.main(["--lab", "--bind", HOST, *fixtures.ARGS])

    def test_absolute_deadlines(self):
        inv = self.lab.invite()
        deadline = direct._Deadline(inv)
        with patch.object(time, "monotonic", return_value=deadline.stop), self.assertRaises(TimeoutError):
            deadline.left()
        with patch.object(time, "time", return_value=deadline.until), self.assertRaises(TimeoutError):
            deadline.left()

    def test_site_refusal_cleans_receipt_before_publication(self):
        self.configure()
        store = enrollment.Enrollment(*fixtures.ARGS)
        inv = store.issue(direct=True)
        reply, fp = self.lab.response(inv)
        check = Mock(side_effect=[None, TimeoutError()])
        with self.assertRaises(TimeoutError):
            store.commit(inv, reply, fp, direct_check=check, remaining=lambda: 1)
        self.assertEqual(check.call_count, 2)
        self.assertFalse(store.receipt.exists())
        self.assertFalse(self.lab.keys.exists())
        self.assertFalse(any(p.exists() for p in store.paths))

    def test_deadline_bounds_shared_lock_without_publish(self):
        self.configure()
        store = enrollment.Enrollment(*fixtures.ARGS)
        inv = store.issue(direct=True)
        reply, fp = self.lab.response(inv)
        with (store.state / "lock").open("a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            with self.assertRaises(TimeoutError):
                store.commit(inv, reply, fp, direct_check=lambda: None, remaining=lambda: .01)
            with self.assertRaises(TimeoutError):
                store.discard_direct(inv, timeout=.01)
        self.assertFalse(store.receipt.exists())
        self.assertFalse(self.lab.keys.exists())
        store.discard_direct(inv)

    def test_failed_grant_rename_discards_only_unpublished_receipt(self):
        self.configure()
        store = enrollment.Enrollment(*fixtures.ARGS)
        replace = os.replace

        def deny(source, path):
            if path == store.keys:
                raise OSError("synthetic refusal")
            replace(source, path)

        for previous in (None, b"# preserve\n"):
            if previous:
                store.keys.write_bytes(previous)
            inv = store.issue(direct=True)
            reply, fp = self.lab.response(inv)
            with patch.object(os, "replace", side_effect=deny), self.assertRaises(OSError):
                store.commit(inv, reply, fp, direct_check=lambda: None, remaining=lambda: 1)
            store.discard_direct(inv)
            self.assertFalse(store.receipt.exists())
            self.assertEqual(store.keys.read_bytes() if store.keys.exists() else None, previous)
        self.assertNotIn("bundle approve", str(self.lab.audit.call_args_list))

    def test_post_rename_sync_failure_preserves_live_receipt_and_revocation(self):
        self.configure()
        store = enrollment.Enrollment(*fixtures.ARGS)
        inv = store.issue(direct=True)
        reply, fp = self.lab.response(inv)
        sync = enrollment._sync

        def deny(path):
            if path == store.keys.parent:
                raise OSError("synthetic sync failure")
            sync(path)

        with patch.object(enrollment, "_sync", side_effect=deny), self.assertRaises(OSError):
            store.commit(inv, reply, fp, direct_check=lambda: None, remaining=lambda: 1)
        store.discard_direct(inv)
        self.assertTrue(store.receipt.exists())
        self.lab.assert_live(inv)
        enrollment.manage("revoke", *fixtures.ARGS)
        self.assertFalse(store.receipt.exists())
        self.assertEqual(pairing.authorized(), [])

    def test_deny_remote_or_split_console_before_issuing(self):
        self.configure()
        for devices, env in (((1, 1, 2), {}), ((1, 1, 1), {"SSH_TTY": "synthetic"}),
                             ((1, 1, 1), {"SSH_CONNECTION": "synthetic"})):
            with patch.object(os, "fstat", side_effect=lambda fd: Mock(st_rdev=devices[fd])), \
                    patch.dict(os.environ, env, clear=True), patch.object(direct, "_identity") as identity, \
                    self.assertRaises(ValueError):
                direct.serve(HOST, 9443, *fixtures.ARGS, lab=True)
            identity.assert_not_called()
            self.assertFalse(self.lab.state.exists())

    def test_peer_and_lan_discovery_with_no_network(self):
        deadline = direct._Deadline(self.lab.invite())
        with patch.object(socket, "socket") as factory, patch("crescendo.advertise.announce") as announce:
            listener = factory.return_value.__enter__.return_value
            conn = Mock()
            listener.accept.return_value = conn, ("100.64.10.3", 50000)
            with self.assertRaises(ValueError):
                direct._accept("100.64.10.1", 9443, True, False, deadline, "synthetic", "100.64.10.2")
            conn.close.assert_called_once()
            announce.assert_not_called()
            conn.getsockname.return_value = ("10.0.0.1", 9443)
            listener.accept.return_value = conn, ("10.0.0.2", 50000)
            announce.return_value = contextlib.nullcontext(False)
            direct._accept("10.0.0.1", 9443, False, False, deadline, "synthetic", None)
            announce.assert_called_once_with("10.0.0.1", 9443)
            self.assertIn("Bonjour unavailable", self.lab.out.getvalue())
