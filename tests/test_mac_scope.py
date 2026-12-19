"""CW2 transaction tests with disposable policy and in-memory transport only."""
import base64
from contextlib import nullcontext, redirect_stdout
import io
import os
import uuid
from unittest import TestCase
from unittest.mock import Mock, patch

from crescendo import context as ctx, direct_pair as direct, enrollment_bundle as enrollment, feature, pairing
from crescendo import session_broker, vm_chat
import test_site_setup as fixtures

ARGS = ("inventory", "mac-read", "sessions", "mac-session")
LABELS = ("Work_42", "Development", "Test-A")
SCOPE = " ".join(LABELS).encode()


class Scope(TestCase):
    def setUp(self):
        self.site = fixtures.SiteSetup()
        self.addCleanup(self.site.doCleanups)
        self.site.setUp()
        self.site.discovery.return_value = fixtures.LOCAL
        self.site.wizard(local=True)
        self.keys = ctx.BASE / "authorized_keys"
        self.original = self.keys.read_bytes()
        self.audit = self.enterContext(patch.object(enrollment.syslog, "syslog"))
        self.store = enrollment.Enrollment(*ARGS)
        self.verify = self.enterContext(patch.object(pairing, "verify_signature"))
        self.assignment = Mock()

    def response(self, bundle):
        claims = []
        for n, role in enumerate(enrollment.ROLES, 2):
            blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([n])*32
            claims.append(dict(grant=role, public="ssh-ed25519 " + base64.b64encode(blob).decode(),
                               signature="-----BEGIN SSH SIGNATURE-----\nAQ==\n-----END SSH SIGNATURE-----\n"))
        response = dict(v=1, claims=claims)
        signed = enrollment.signed_message(bundle, response)
        self.verify.side_effect = lambda key, ns, who, message, sig: ctx.require(
            ns == enrollment.NS and who == "device" and message == signed)
        return response, enrollment.fingerprint(signed)

    def assert_unbound(self):
        self.assertTrue(self.keys.read_bytes() == self.original)
        for key, _ in ctx.SITE_PAIRS:
            self.assertTrue(ctx.unbound(ctx.context(key, allow_unbound=True)))
            with self.assertRaises(ValueError):
                ctx.context(key)
        for path in self.store.paths:
            self.assertFalse(path.exists())

    def test_exact_hello_boundary_and_version_pinning(self):
        nonce = b"x" * 16
        proof = direct._url(nonce)
        hello = b"CW2 " + proof + b" "
        old = b"CW1 " + proof
        maximum = b" ".join([b"A"*48]*3)
        self.assertEqual(len(hello + maximum), 173)

        def read(frame, fresh=True):
            stream = Mock()
            stream.pending.return_value = 0
            stream.recv.return_value = frame + b"\n"
            with patch.object(direct.select, "select", return_value=([], [], [])):
                return direct._hello(stream, nonce, fresh, Mock())

        self.assertEqual(read(hello + maximum), maximum)
        self.assertIsNone(read(old, False))
        with self.assertRaises(ValueError):
            read(hello + SCOPE, False)
        for bad in (old, hello + maximum + b"x", hello + b"work  dev stack", hello + b"work dev stack ",
                    hello + b"work dev", hello + b"work dev ../test", hello + b"work dev _test",
                    hello + b"work dev \xc3\xa9", hello + SCOPE + b"\r", hello + SCOPE + b"\nextra",
                    b"CW2 " + proof[:-1] + b"B " + SCOPE, b"CW2 " + proof + b"= " + SCOPE):
            with self.assertRaises(ValueError):
                read(bad)

    def test_both_proofs_cover_scope_and_atomic_revoke_preserves_assignment(self):
        draft = self.store.issue(direct=True)
        bundle = enrollment.assign(draft, LABELS)
        reply, review = self.response(bundle)
        self.assertTrue(self.keys.read_bytes() == self.original)
        for index in range(3):
            altered = list(LABELS)
            altered[index] += "x"
            proposal = enrollment.assign(draft, altered)
            for left, right in zip(bundle["invitations"], proposal["invitations"]):
                self.assertNotEqual(left["revision"], right["revision"])
            with self.assertRaises(ValueError):
                enrollment.verify(proposal, reply)
        self.store.commit(bundle, reply, review, direct_check=lambda: None, draft=draft)
        self.assertEqual(len(pairing.authorized()), 3)
        for item in bundle["invitations"]:
            key, device, revision = item["context"], item["device"], item["revision"]
            row = ctx.context(key)
            self.assertEqual(tuple(row[k] for k in ctx.SCOPE), LABELS)
            self.assertEqual(ctx.digest(row), revision)
            self.assertEqual(pairing.current(key, device, revision), item["nonce"])
        before = self.keys.read_bytes()
        self.site.wizard()
        self.assertTrue(self.keys.read_bytes() == before)
        pairing.manage("revoke", *ctx.SITE_PAIRS[0])
        self.assertEqual(ctx.context("inventory")["workspace"], LABELS[0])
        enrollment.manage("revoke", *ARGS)
        self.assertEqual(len(pairing.authorized()), 1)
        self.assertFalse(ctx.unbound(self.store.issue(direct=True)["invitations"][0]))
        self.assertNotIn(LABELS[0], str(self.audit.call_args_list))

    def test_explicit_unbound_marker_and_no_manual_bypass(self):
        with self.assertRaises(ValueError):
            self.store.issue()
        with self.assertRaises(ValueError):
            pairing.manage("invite", "inventory", "mac-read")
        for invalid in (b"", self.original*2, self.original.rstrip() + b" a b\n",
                        self.original.replace(self.original.split()[2], b"0"*64)):
            self.site.put("authorized_keys", invalid)
            with self.assertRaises(ValueError):
                self.store.issue(direct=True)
        self.keys.unlink()
        with self.assertRaises(FileNotFoundError):
            self.store.issue(direct=True)

    def test_package_operator_through_broker_and_worker_without_a_login(self):
        draft = self.store.issue(direct=True)
        bundle = enrollment.assign(draft, LABELS)
        reply, review = self.response(bundle)
        self.store.commit(bundle, reply, review, direct_check=lambda: None, draft=draft)
        row = ctx.context("sessions")
        revision = ctx.digest(row)
        marker, public = pairing.enrolled_key("sessions", "mac-session", revision)
        self.assertEqual(row["operators"], ["pvem-cw-operator"])
        with self.assertRaises(ValueError):
            ctx.operator("sessions", revision, ctx.SESSION_OPERATOR)
        policy = dict(context="sessions", revision=revision, device="mac-session", enrollment=marker,
                      providers=["codex"], guest_sha256="a"*64, template=190,
                      device_fingerprint=pairing.fingerprint(public))
        self.site.put("vm-chat.json", ctx.encode(policy))
        supervisor = Mock()
        supervisor.recv.return_value = b"reserved"
        endpoint = vm_chat.Endpoint(supervisor)

        def call(method, **args):
            req = dict(v=1, method="session." + method, context="sessions", revision=revision,
                       id=str(uuid.uuid4()), args=dict(issued_at=fixtures.NOW, **args))
            return session_broker.handle("sessions", "mac-session", req, marker)

        self.site.locked.reset_mock()
        with (patch.object(os, "geteuid", return_value=983),
              patch.object(session_broker, "DATABASE", ctx.BASE / "broker.db"),
              patch.object(session_broker, "exchange", side_effect=endpoint.handle),
              patch.object(ctx, "login", side_effect=AssertionError("unexpected login"))):
            sid = call("start", provider="codex", confirm=True)["session"]["session_id"]
            supervisor.sendall.assert_called_once()
            endpoint.guest = Mock()
            endpoint.guest.recv.return_value = vm_chat.line(dict(v=1, event="ready", provider="codex"))
            endpoint.receive()
            self.assertEqual(call("watch", session_id=sid)["session"]["state"], "ready")
            self.assertTrue(call("claim", session_id=sid)["session"]["controlled"])
            self.site.user.pw_shell = "/bin/sh"
            with self.assertRaises(ValueError):
                call("list")
            with self.assertRaises(ValueError):
                endpoint.check()
        self.site.locked.assert_not_called()

    def test_conflict_cancellation_and_stale_cleanup(self):
        draft = self.store.issue(direct=True)
        with self.assertRaises(enrollment.PendingConflict):
            self.store.issue(direct=True)
        proposal = enrollment.assign(draft, LABELS)
        reply, review = self.response(proposal)
        enrollment.manage("revoke", *ARGS)
        self.assert_unbound()
        other = self.store.issue(direct=True)
        with self.assertRaises(ValueError):
            self.store.commit(proposal, reply, review, direct_check=lambda: None, draft=draft)
        self.store.discard_direct(draft)
        self.assertEqual(enrollment._pending(self.store.paths), {"direct": other})
        self.store.discard_direct(other)
        self.assert_unbound()

    def test_change_expiry_and_write_failure_before_commit(self):
        draft = self.store.issue(direct=True)
        bundle = enrollment.assign(draft, LABELS)
        reply, review = self.response(bundle)

        def commit():
            self.store.commit(bundle, reply, review, direct_check=lambda: None, draft=draft)

        with patch.object(enrollment.time, "time", return_value=fixtures.NOW + 301), self.assertRaises(ValueError):
            commit()
        path = ctx.BASE / "contexts" / "sessions.json"
        original = path.read_bytes()
        path.write_bytes(ctx.encode(dict(ctx.decode(original), operators=["someone"])))
        with self.assertRaises(ValueError):
            commit()
        path.write_bytes(original)
        before = set(ctx.BASE.iterdir())
        replace = os.replace

        def interrupt(source, destination):
            if destination == self.keys:
                raise OSError()
            replace(source, destination)

        with patch.object(os, "replace", side_effect=interrupt), self.assertRaises(OSError):
            commit()
        self.assertEqual(before, set(ctx.BASE.iterdir()))
        self.assertFalse(self.store.receipt.exists())
        self.assert_unbound()

    def run_console(self, confirmation, *, scope=SCOPE, lost=False):
        control = Mock()
        control.recv.return_value = scope + b"\n"

        def send(frame):
            if frame == b"Y":
                control.recv.return_value = b"" if lost else b"K"
                return
            bundle = ctx.decode(frame)
            reply, _ = self.response(bundle)
            control.recv.return_value = ctx.encode(reply) + b"\n"

        def accept(bind, port, mesh, lab, deadline, code, expected_peer):
            self.assertTrue(code.startswith("CW2-"))
            return nullcontext(Mock())

        def confirm(*args):
            self.assertTrue(self.keys.read_bytes() == self.original)
            output = self.site.out.getvalue()
            self.assertIn("Workspace Work_42 Environment Development Stack Test-A", output)
            self.assertIn("Combined fingerprint", output)
            return confirmation

        control.sendall.side_effect = send
        with (patch.object(direct, "_identity", return_value=(Mock(), b"x"*16)),
              patch.object(direct, "_accept", side_effect=accept),
              patch.object(direct, "_channel", return_value=nullcontext(control)),
              patch.object(direct.select, "select", side_effect=lambda fds, *_: ([0] if 0 in fds else [], [], [])),
              patch.object(os, "read", side_effect=confirm)):
            return direct.serve(fixtures.LAN, 9443, *ARGS, assignment=self.assignment)

    def test_console_review_rejects_cancel_invalid_child_and_stale_site(self):
        for value in (b"\n", b"yes\n"):
            with self.assertRaises(ValueError):
                self.run_console(value)
            self.assert_unbound()
        with self.assertRaises(ValueError):
            self.run_console(b"APPROVE\n", scope=b"work dev ../path")
        self.assignment.assert_not_called()
        self.assignment.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.run_console(b"APPROVE\n")
        self.assert_unbound()

    def test_lost_ack_recovers_same_approved_pair_without_replay(self):
        with self.assertRaises(ValueError):
            self.run_console(b"APPROVE\n", lost=True)
        row = ctx.context("inventory")
        pairing.current("inventory", "mac-read", ctx.digest(row))
        self.assertEqual(self.assignment.call_args.args, (True, ctx.digest(row)))
        with self.assertRaises(ValueError):
            self.store.issue(direct=True)
        self.assertFalse(any(path.exists() for path in self.store.paths))

    def connections(self):
        with (patch.object(feature, "_states", return_value=()), patch.object(feature, "_healthy", return_value=False),
              redirect_stdout(io.StringIO()) as out):
            self.assertEqual(feature.main(("connections",)), 0)
        return out.getvalue()

    def test_recovery_diagnostic_requires_both_slots_idle_without_writes(self):
        self.site.put("enabled", b"1\n")
        empty = "Both device slots empty"
        original = {p: (p.stat().st_ino, p.read_bytes()) for p in ctx.BASE.rglob("*") if p.is_file()}
        self.assertIn(empty, self.connections())
        self.assertEqual(original, {p: (p.stat().st_ino, p.read_bytes()) for p in ctx.BASE.rglob("*") if p.is_file()})
        with feature._exclusive():
            self.assertNotIn(empty, self.connections())
        with enrollment._locked(self.store.state):
            self.assertNotIn(empty, self.connections())
        read = pairing.authorized

        def replace_during_check():
            lines = read()
            pairing.save(self.keys, self.original, 0o644)
            return lines

        with patch.object(pairing, "authorized", side_effect=replace_during_check):
            self.assertNotIn(empty, self.connections())
        draft = self.store.issue(direct=True)
        self.assertNotIn(empty, self.connections())
        self.store.discard_direct(draft)
        for slot in self.store.paths:
            slot.write_bytes(b"untrusted expired record")
            report = self.connections()
            self.assertNotIn(empty, report)
            self.assertNotIn("untrusted", report)
            self.assertEqual(slot.read_bytes(), b"untrusted expired record")
            slot.unlink()
            slot.symlink_to(self.site.base / "absent")
            self.assertNotIn(empty, self.connections())
            slot.unlink()
        lock = self.store.state / "lock"
        lock.unlink()
        self.assertNotIn(empty, self.connections())
        self.assertFalse(lock.exists())

    def test_recovery_diagnostic_distinguishes_stale_present_and_revoked_keys(self):
        self.site.put("enabled", b"1\n")
        empty = "Both device slots empty"
        draft = self.store.issue(direct=True)
        bundle = enrollment.assign(draft, LABELS)
        reply, review = self.response(bundle)
        self.store.commit(bundle, reply, review, direct_check=lambda: None, draft=draft)
        original = self.keys.read_bytes()
        report = self.connections()
        self.assertNotIn(empty, report)
        self.assertIn("mac-read current grant", report)
        self.assertIn("mac-session current grant", report)
        self.assertTrue(self.keys.read_bytes() == original)
        marker, read, session = original.splitlines(keepends=True)
        for entry in (read, session):
            stale = entry.rsplit(b" ", 1)[0] + b" " + b"0"*64 + b"\n"
            self.keys.write_bytes(marker + stale)
            report = self.connections()
            self.assertEqual(report.count("no current grant"), 2)
            self.assertNotIn(empty, report)
            self.assertTrue(self.keys.read_bytes() == marker + stale)
        self.keys.write_bytes(original)
        pairing.manage("revoke", *ctx.SITE_PAIRS[0])
        self.assertNotIn(empty, self.connections())
        pairing.manage("revoke", *ctx.SITE_PAIRS[1])
        self.assertIn(empty, self.connections())
        self.assertTrue(self.store.receipt.exists())

    def test_inline_scope_recovery_rejects_unknown_or_missing_key_state(self):
        self.site.put("enabled", b"1\n")
        for key, _ in ctx.SITE_PAIRS:
            template = ctx.context(key, allow_unbound=True)
            template.update(zip(ctx.SCOPE, LABELS))
            self.site.put(f"contexts/{key}.json", ctx.encode(template))
        self.keys.write_bytes(b"")
        self.assertIn("Both device slots empty", self.connections())
        self.keys.write_bytes(b"untrusted diagnostic marker\n")
        report = self.connections()
        self.assertNotIn("Both device slots empty", report)
        self.assertNotIn("untrusted diagnostic marker", report)
        self.keys.unlink()
        self.assertNotIn("Both device slots empty", self.connections())
        self.assertFalse(self.keys.exists())
