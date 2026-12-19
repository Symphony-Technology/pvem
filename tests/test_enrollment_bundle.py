"""Offline public bundle rehearsal. No agent, Keychain, sshd, API or VM."""
import base64
import contextlib
import copy
import fcntl
import io
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import termios
import time
import unittest
import uuid
from unittest.mock import patch

from crescendo import context as ctx, enrollment_bundle as bundle, operations, pairing

PAIRS = (("inventory", "mac-read"), ("sessions", "mac-session"))
ARGS = PAIRS[0] + PAIRS[1]
NOW = 1800000000
SSH = "/usr/bin/ssh-keygen"


def ssh(*args, data=b""):
    return subprocess.run([SSH, *args], input=data, capture_output=True, check=True,
                          timeout=5, env={"PATH": "/usr/bin:/bin", "SSH_ASKPASS_REQUIRE": "never"}).stdout


class ConfirmationTTY(unittest.TestCase):
    """Use real line discipline on a disposable PTY. No keys or enrollment store."""

    def test_only_fresh_confirmation_counts(self):
        script = """
import sys, time
sys.path.insert(0, sys.argv[1])
from crescendo import enrollment_bundle as bundle
try:
    with bundle._hidden_input():
        if bundle._line("First prompt", 2048) != b"synthetic-response":
            sys.exit(4)
        bundle._confirm("SHA256:" + "A"*43, time.time() + 30)
except bundle._ConfirmationRefused:
    sys.exit(2)
except ValueError:
    sys.exit(3)
"""
        good, bad = b"SHA256:" + b"A"*43, b"wrong-comparison"
        for queued, fresh, expected in ((good, bad, 2), (bad, good, 0), (None, None, 3)):
            with self.subTest(expected=expected), tempfile.TemporaryDirectory() as tmp:
                master, slave = os.openpty()
                self.addCleanup(os.close, master)
                self.addCleanup(os.close, slave)
                original = termios.tcgetattr(slave)
                if queued is None:
                    original[3] &= ~termios.ICANON
                    termios.tcsetattr(slave, termios.TCSANOW, original)
                    original = termios.tcgetattr(slave)  # VMIN/VTIME have a different representation here.
                    self.assertFalse(original[3] & termios.ICANON)
                cmd = [sys.executable, "-IB", "-c", script, str(Path(__file__).resolve().parents[1])]
                with subprocess.Popen(cmd, cwd=tmp, env={"HOME": tmp}, stdin=slave, stdout=slave,
                                      stderr=slave) as proc:
                    try:
                        output = bytearray()
                        deadline = time.monotonic() + 5
                        if queued is not None:
                            for marker, value in ((b"First prompt", b"synthetic-response\n" + queued),
                                                  (b"full combined fingerprint from the Mac:", fresh)):
                                while marker not in output:
                                    self.assertTrue(select.select([master], [], [], max(0, deadline - time.monotonic()))[0])
                                    output.extend(os.read(master, 4096))
                                self.assertFalse(termios.tcgetattr(slave)[3] & termios.ECHO)
                                os.write(master, value + b"\n")
                        self.assertEqual(proc.wait(timeout=5), expected)
                        while select.select([master], [], [], 0)[0]:
                            output.extend(os.read(master, 4096))
                        self.assertNotIn(b"synthetic-response", output)
                        self.assertNotIn(bad, output)
                        self.assertEqual(output.count(good), int(queued is not None))
                        self.assertEqual(termios.tcgetattr(slave), original)
                    finally:
                        if proc.poll() is None:
                            proc.kill()


class EnrollmentBundle(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.keys = self.root / "authorized_keys"
        self.state = self.root / "pending"
        self.enterContext(patch.object(ctx, "BASE", self.root))
        self.enterContext(patch.object(pairing, "HOST", self.root / "host.pub"))
        self.enterContext(patch.object(bundle.time, "time", return_value=NOW))
        self.audit = self.enterContext(patch.object(bundle.syslog, "syslog"))
        self.flush_input = self.enterContext(patch.object(bundle.termios, "tcflush"))
        self.attrs = [0, 0, 0, termios.ICANON | termios.ECHO | termios.ECHONL, 0, 0, []]
        self.enterContext(patch.object(bundle.termios, "tcgetattr", return_value=self.attrs))
        self.set_attrs = self.enterContext(patch.object(bundle.termios, "tcsetattr"))
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        self.enterContext(patch.object(os, "isatty", return_value=True))
        self.out = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.err = self.enterContext(contextlib.redirect_stderr(io.StringIO()))
        # Simulate root ownership and secure ancestors only. Exercise the real
        # protected file reader, inode checks, modes, advisory lock and renames.
        original = Path.lstat

        def metadata(path):
            info = original(path)
            if path in self.root.parents or path.is_relative_to(self.root):
                fields = list(info)
                fields[4] = 0
                if path in self.root.parents:
                    fields[0] &= ~0o022
                return os.stat_result(fields)
            return info
        self.enterContext(patch.object(Path, "lstat", metadata))
        (self.root / "contexts").mkdir()
        self.public = {}
        for name in ("read", "session", "host"):
            ssh("-q", "-t", "ed25519", "-N", "", "-C", "fixture", "-f", str(self.root / name))
            self.public[name] = pairing.public((self.root / (name + ".pub")).read_text())
        for (key, device), role in zip(PAIRS, bundle.ROLES):
            row = dict(site="lab", workspace="work", environment="dev", stack="test", node="node1",
                       change=key, operators=["alice"], expires=NOW + 700, provision=None,
                       route=dict(host="host.example.test", port=22, kind="lan", provider="office"),
                       devices={device: role}, controls={"api": "e"*64} if role == "read" else
                       {"session_host": self.public["host"]})
            self.write(key, row)

    def write(self, key, row):
        (self.root / "contexts" / (key + ".json")).write_bytes(ctx.encode(row))

    def invite(self):
        bundle.manage("invite", *ARGS)
        return ctx.decode(self.out.getvalue().splitlines()[-1].encode())

    def unsigned(self):
        return dict(v=1, claims=[dict(grant=role, public=self.public[role], signature="")
                                 for role in bundle.ROLES])

    def response(self, inv, message=None, namespace=bundle.NS):
        reply = self.unsigned()
        message = message or bundle.signed_message(inv, reply)
        for claim in reply["claims"]:
            claim["signature"] = ssh("-Y", "sign", "-f", str(self.root / claim["grant"]),
                                     "-n", namespace, data=message).decode()
        return reply, bundle.fingerprint(message)

    def approve(self, reply, review):
        raw = reply if isinstance(reply, bytes) else ctx.encode(reply)
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw + b"\n" + review.encode() + b"\n"))):
            bundle.manage("approve", *ARGS)

    def assert_live(self, inv):
        for item in inv["invitations"]:
            pair = (item["context"], item["device"])
            self.assertEqual(pairing.enrolled_key(*pair, item["revision"]),
                             (item["nonce"], self.public[item["grant"]]))
            for method in ("fleet.read", "session.list", "clone.propose"):
                req = dict(v=1, id=str(uuid.uuid4()), context=pair[0], revision=item["revision"], method=method)
                if method == "session.list":
                    req["args"] = {"issued_at": NOW}
                if method == "clone.propose":
                    req["args"] = {}
                if method == {"read": "fleet.read", "session": "session.list"}[item["grant"]]:
                    operations.authorize(*pair, req, (method,))
                else:
                    with self.assertRaises(ValueError):
                        operations.authorize(*pair, req, (method,))

    def test_dual_approval_and_each_independent_revocation(self):
        for index in (0, 1):
            inv = self.invite()
            reply, review = self.response(inv)
            self.approve(reply, review)
            self.assert_live(inv)
            self.assertEqual(self.keys.stat().st_mode & 0o777, 0o644)
            with self.assertRaises(FileNotFoundError):
                self.approve(reply, review)
            pairing.manage("revoke", *PAIRS[index])
            for n, item in enumerate(inv["invitations"]):
                if index == n:
                    with self.assertRaises(ValueError):
                        pairing.current(*PAIRS[n], item["revision"])
                else:
                    self.assertEqual(pairing.current(*PAIRS[n], item["revision"]), item["nonce"])
            bundle.manage("revoke", *ARGS)
            self.assertEqual(pairing.authorized(), [])
        log = str(self.audit.call_args_list)
        for role in bundle.ROLES:
            self.assertIn("approve grant=" + role, log)
            self.assertNotIn(self.public[role], log)
        self.assertNotIn("PRIVATE KEY", self.out.getvalue())

    def test_cancel_and_revoke_both_preserve_unrelated_entries(self):
        self.keys.write_bytes(b"# unrelated\n")
        inv = self.invite()
        reply = self.response(inv)
        bundle.manage("revoke", *ARGS)
        with self.assertRaises(FileNotFoundError):
            self.approve(*reply)
        inv = self.invite()
        with self.assertRaises(ValueError):
            self.approve(*reply)
        self.approve(*self.response(inv))
        self.assert_live(inv)
        with patch.object(bundle.time, "time", return_value=NOW + 1000):
            bundle.manage("revoke", *ARGS)
        self.assertEqual(self.keys.read_bytes(), b"# unrelated\n")

    def test_active_single_in_either_slot_prevents_all_writes(self):
        paths = [self.state / ctx.digest(pair) for pair in PAIRS]
        for index, pair in enumerate(PAIRS):
            pairing.manage("invite", *pair)
            before = paths[index].read_bytes()
            with self.assertRaises(bundle.PendingConflict):
                self.invite()
            self.assertEqual(paths[index].read_bytes(), before)
            self.assertFalse(paths[1-index].exists())
            pairing.manage("revoke", *pair)
        self.invite()
        bundle.manage("revoke", *ARGS)
        pairing.manage("invite", *PAIRS[1])
        with patch.object(bundle.time, "time", return_value=NOW + 300):
            self.invite()

    def test_conflicting_bundle_keeps_original_approvable(self):
        inv = self.invite()
        response = self.response(inv)
        paths = [self.state / ctx.digest(pair) for pair in PAIRS]
        before = [p.read_bytes() for p in paths]
        with self.assertRaises(bundle.PendingConflict):
            self.invite()
        self.write("other", ctx.context("inventory"))
        with self.assertRaises(bundle.PendingConflict):
            bundle.manage("invite", "other", "mac-read", *PAIRS[1])
        self.assertFalse((self.state / ctx.digest(("other", "mac-read"))).exists())
        self.assertEqual([p.read_bytes() for p in paths], before)
        self.approve(*response)
        with self.assertRaises(ValueError):
            self.invite()
        self.assert_live(inv)

    def test_bundle_expiry_and_invalid_slot(self):
        first = self.invite()
        response = self.response(first)
        with patch.object(bundle.time, "time", return_value=NOW + 299), self.assertRaises(bundle.PendingConflict):
            self.invite()
        with patch.object(bundle.time, "time", return_value=NOW + 300):
            second = self.invite()
            self.assertNotEqual(first, second)
            with self.assertRaises(ValueError):
                self.approve(*response)
        bundle.manage("revoke", *ARGS)
        slot = self.state / ctx.digest(PAIRS[1])
        slot.write_bytes(b'{"until":false}')
        with self.assertRaises(ValueError):
            self.invite()
        self.assertEqual(slot.read_bytes(), b'{"until":false}')
        self.assertFalse((self.state / ctx.digest(PAIRS[0])).exists())

    def test_explicit_review_and_exact_wire(self):
        inv = self.invite()
        reply, fp = self.response(inv)
        r, s = reply["claims"]
        invalid = [
            dict(reply, v=True), dict(reply, v=1.0), dict(reply, v=2), dict(reply, nonce="x"),
            ctx.encode(reply).replace(b'"v":1', b'"v":1,"v":1'), b"x"*2049,
            *[dict(reply, claims=claims) for claims in (
                [], [s], [r, s, r], [s, r], [s, s], [r, dict(s, grant="propose")],
                [dict(r, extra=1), s], [dict(r, public=r["public"] + " extra"), s],
                [r, dict(s, public=self.public["host"])], [r, dict(s, public=r["public"])],
                [dict(r, signature=s["signature"]), s], [r, dict(s, signature="")],
                [dict(r, signature=r["signature"] + "junk"), s],
                [dict(r, public=s["public"]), dict(s, public=r["public"])])]]
        for bad in invalid:
            with self.assertRaises(ValueError):
                self.approve(bad, fp)
        with self.assertRaises(ValueError):
            self.approve(reply, pairing.fingerprint(r["public"]))
        with self.assertRaises(ValueError):
            self.approve(*self.response(inv, namespace=pairing.NS))
        self.assertFalse(self.keys.exists())
        self.approve(reply, fp)

    def test_hidden_second_confirmation_and_mismatch_guidance(self):
        inv = self.invite()
        reply, review = self.response(inv)
        paths = [self.state / ctx.digest(pair) for pair in PAIRS]
        before = [p.read_bytes() for p in paths]
        # Even the public response pasted a second time must fail without echo or retry.
        for entered in ("wrong-confirmation", pairing.fingerprint(self.public["host"]),
                        review[7:], review + " ", ctx.encode(reply).decode()):
            with self.subTest(length=len(entered)):
                self.flush_input.reset_mock()
                self.set_attrs.reset_mock()
                start = self.out.tell()
                error = self.err.tell()
                with self.assertRaises(bundle._ConfirmationRefused):
                    self.approve(reply, entered)
                shown = self.out.getvalue()[start:]
                warning = self.err.getvalue()[error:]
                self.assertIn("Compare the entire combined fingerprint", shown)
                self.assertIn("in Workspaces, including the SHA256: prefix", shown)
                self.assertIn("Do not use the host fingerprint or public response", shown)
                self.assertIn("press Return. Input is hidden.", shown)
                self.assertEqual(shown.count("full combined fingerprint from the Mac:"), 1)
                self.assertEqual(shown.count(review), 1)  # independent site display only
                self.assertNotIn("wrong-confirmation", shown)
                self.assertNotIn(ctx.encode(reply).decode(), shown)
                self.assertIn("Confirmation did not match", warning)
                self.assertNotIn(entered, warning)
                self.assertNotIn(review, warning)
                self.assertEqual([entry.args for entry in self.flush_input.call_args_list],
                                 [(0, bundle.termios.TCIFLUSH)] * 2)
                hide, restore = self.set_attrs.call_args_list
                self.assertEqual(hide.args[2][3] & (bundle.termios.ECHO | bundle.termios.ECHONL), 0)
                self.assertEqual(restore.args, (0, bundle.termios.TCSANOW, self.attrs))
                self.assertFalse(self.keys.exists())
                self.assertEqual([p.read_bytes() for p in paths], before)
                self.assertNotIn("approve grant=", str(self.audit.call_args_list))
        self.approve(reply, review)
        self.assert_live(inv)

    def test_expiry_during_confirmation(self):
        inv = self.invite()
        reply, review = self.response(inv)
        read_line = bundle._line

        def expire(prompt, limit):
            value = read_line(prompt, limit)
            if limit == 64:
                bundle.time.time.return_value = NOW + 300
            return value

        with patch.object(bundle, "_line", side_effect=expire), self.assertRaises(bundle._ConfirmationRefused):
            self.approve(reply, review)
        self.assertIn("expired during review", self.err.getvalue())
        self.assertNotIn("did not match", self.err.getvalue())
        self.assertNotIn(review, self.err.getvalue())
        self.assertFalse(self.keys.exists())
        self.assertTrue(all((self.state / ctx.digest(pair)).exists() for pair in PAIRS))

    def test_cli_refuses_missing_line_and_invalid_response_generically(self):
        inv = self.invite()
        reply, _ = self.response(inv)
        for raw in (b"invalid-response\n", ctx.encode(reply) + b"\n", ctx.encode(reply) + b"\npartial"):
            error = self.err.tell()
            with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))), patch.object(os, "umask"):
                self.assertEqual(bundle.main(["approve", *ARGS]), 1)
            self.assertEqual(self.err.getvalue()[error:],
                             "Bundle operation failed. Check current grants and pending invitations.\n")
            self.assertFalse(self.keys.exists())
        error = self.err.tell()
        raw = ctx.encode(reply) + b"\nwrong-confirmation\n"
        with patch.object(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw))), patch.object(os, "umask"):
            self.assertEqual(bundle.main(["approve", *ARGS]), 1)
        warning = self.err.getvalue()[error:]
        self.assertIn("Confirmation did not match", warning)
        self.assertNotIn("wrong-confirmation", warning)
        self.assertNotIn("Bundle operation failed", warning)
        self.assertFalse(self.keys.exists())

    def test_mixed_challenges_labels_and_legacy_slots(self):
        first = self.invite()
        old, _ = self.response(first)
        bundle.manage("revoke", *ARGS)
        second = self.invite()
        reply, fp = self.response(second)
        mixed = dict(reply, claims=[old["claims"][0], reply["claims"][1]])
        with self.assertRaises(ValueError):
            self.approve(mixed, fp)
        for field, value in (("change", "other"), ("nonce", "a"*32), ("revision", "f"*64),
                             ("device", "other"), ("until", NOW + 20), ("expires", NOW + 500)):
            different = copy.deepcopy(second)
            different["invitations"][1][field] = value
            with self.assertRaises(ValueError):
                bundle.verify(different, reply)
        # A real single-role signature is invalid over this namespace and wrapper.
        one = second["invitations"][0]
        proof = dict(public=self.public["read"], signature=ssh(
            "-Y", "sign", "-n", pairing.NS, "-f", str(self.root / "read"), data=ctx.encode(one)).decode())
        with patch("builtins.input", return_value=ctx.encode(proof).decode()), self.assertRaises(ValueError):
            pairing.manage("approve", *PAIRS[0])
        pairing.manage("invite", *PAIRS[0])
        with self.assertRaises(ValueError):
            self.approve(reply, fp)
        self.assertFalse(self.keys.exists())

    def test_incompatible_site_and_invalid_invitations(self):
        inv = self.invite()
        bundle.manage("revoke", *ARGS)
        a, b = inv["invitations"]
        for field, value in (("site", "other"), ("node", "other"), ("workspace", "other"),
                             ("stack", "other"), ("environment", "other"), ("context", a["context"]),
                             ("host", self.public["session"]), ("nonce", a["nonce"]),
                             ("revision", a["revision"]), ("route", dict(b["route"], port=23)),
                             ("until", True), ("expires", 0), ("until", NOW + 331), ("extra", 1)):
            with self.assertRaises(ValueError):
                bundle.validate(dict(inv, invitations=[a, dict(b, **{field: value})]))
        original = ctx.context("inventory")
        for change in (dict(devices={"mac-read": "propose"}), dict(site="other"),
                       dict(route=dict(a["route"], host="other.example.test")),
                       dict(controls={"terraform_signer": self.public["session"]})):
            self.write("inventory", dict(original, **change))
            with self.assertRaises(ValueError):
                self.invite()
        self.write("inventory", original)
        with self.assertRaises(ValueError):
            bundle.manage("invite", *PAIRS[1], *PAIRS[0])
        with self.assertRaises(ValueError):
            bundle.manage("invite", *PAIRS[0], *PAIRS[0])
        with patch.object(os, "isatty", return_value=False), self.assertRaises(ValueError):
            self.invite()

    def test_review_races_and_expiry(self):
        inv = self.invite()
        reply = self.response(inv)
        original = ctx.context("inventory")
        read_line = bundle._line

        def during_review(prompt, limit):
            line = read_line(prompt, limit)
            if limit == 64:
                with (self.state / "lock").open("a") as other:
                    fcntl.flock(other, fcntl.LOCK_EX | fcntl.LOCK_NB)
                change()
            return line

        for change in (lambda: self.write("inventory", dict(original, change="changed")),
                       lambda: pairing.HOST.write_text(self.public["session"]),
                       lambda: self.keys.write_text("# " + self.public["read"] + "\n"),
                       lambda: pairing.manage("revoke", *PAIRS[1])):
            with patch.object(bundle, "_line", side_effect=during_review), self.assertRaises((ValueError, OSError)):
                self.approve(*reply)
            self.write("inventory", original)
            pairing.HOST.write_text(self.public["host"])
            self.keys.unlink(missing_ok=True)
        pairing.manage("revoke", *PAIRS[0])
        inv = self.invite()
        reply = self.response(inv)
        with patch.object(bundle.time, "time", return_value=NOW + 300), self.assertRaises(ValueError):
            self.approve(*reply)
        self.assertEqual(pairing.authorized(), [])

    def test_atomic_failure_before_rename_and_stale_revoke(self):
        self.keys.write_bytes(b"# unrelated\n")
        inv = self.invite()
        reply = self.response(inv)
        replace = os.replace

        def fail(source, path):
            if path == self.keys:
                self.assertEqual(Path(source).read_text().count(pairing.PREFIX), 2)
                self.assertEqual(pairing.authorized(), ["# unrelated"])
                raise OSError("fixture")
            replace(source, path)
        with patch.object(os, "replace", side_effect=fail), self.assertRaises(OSError):
            self.approve(*reply)
        self.assertEqual(pairing.authorized(), ["# unrelated"])
        with self.assertRaises(FileNotFoundError):
            self.approve(*reply)
        inv = self.invite()
        self.approve(*self.response(inv))
        changed = self.keys.read_bytes().replace(inv["invitations"][0]["nonce"].encode(), b"e"*32)
        self.keys.write_bytes(changed)
        with self.assertRaises(ValueError):
            bundle.manage("revoke", *ARGS)
        self.assertEqual(self.keys.read_bytes(), changed)

    def test_protected_slots_and_shared_lock(self):
        inv = self.invite()
        reply = self.response(inv)
        path = self.state / ctx.digest(PAIRS[1])
        path.chmod(0o666)
        with self.assertRaises(ValueError):
            self.approve(*reply)
        path.chmod(0o600)
        path.unlink()
        path.symlink_to(self.state / ctx.digest(PAIRS[0]))
        with self.assertRaises(ValueError):
            self.approve(*reply)
        with (self.state / "lock").open("a") as held:
            fcntl.flock(held, fcntl.LOCK_EX)
            flock = fcntl.flock
            with patch.object(fcntl, "flock", side_effect=lambda fd, op: flock(fd, op | fcntl.LOCK_NB)), \
                    self.assertRaises(BlockingIOError):
                self.invite()
        self.assertFalse(self.keys.exists())

    def test_documented_vector(self):
        doc = (Path(__file__).resolve().parents[1] / "docs/crescendo/unified-enrollment.md").read_text()
        inv, reply = [ctx.decode(block.splitlines()[0].encode()) for block in doc.split("```json\n")[1:]]
        message = bundle.signed_message(inv, reply)
        self.assertEqual(len(message), 1243)
        self.assertEqual(bundle.fingerprint(message), "SHA256:yr70wMF065GxpPGBcjZweTsCRqWnbHNR0URkivA/0ds")
        self.assertIn(bundle.fingerprint(message), doc)
        lines = doc.split("```jsonl\n")[1].splitlines()[:2]
        inv, reply = [ctx.decode(line.encode()) for line in lines]
        self.assertEqual(bundle.verify(inv, reply), "SHA256:tX44wuYnL2/MlVEkUBqZbO6a7HWyf0InzvZwpMMlpXg")
        self.assertIn(pairing.fingerprint(inv["invitations"][0]["host"]), doc)
        reply["claims"].reverse()
        with self.assertRaises(ValueError):
            bundle.verify(inv, reply)

    @unittest.skipUnless(os.environ.get("PVEM_BUNDLE_SWIFT") == "1", "opt-in offline Mac Swift check")
    def test_swift_typed_encoding_signed_by_openssh(self):
        # Independent Mac serialization and review digest. Only public data enters Swift.
        script = self.root / "Review.swift"
        script.write_text(r"""
import CryptoKit
import Foundation

struct Route: Codable { let host, provider, kind: String; let port: Int }
struct Invitation: Codable {
    let change, context, device, environment, grant, host, node, nonce: String
    let revision, site, stack, workspace: String
    let expires, until: Int
    let route: Route
}
struct Claim: Codable { let grant, `public`: String }
struct Bundle: Decodable { let invitations: [Invitation]; let v: Int }
struct Response: Decodable { let claims: [Claim]; let v: Int }
struct Review: Encodable { let v: Int; let invitations: [Invitation]; let claims: [Claim] }
let decoder = JSONDecoder()
let bundle = try decoder.decode(Bundle.self, from: Data(readLine()!.utf8))
let reply = try decoder.decode(Response.self, from: Data(readLine()!.utf8))
let encoder = JSONEncoder()
encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
let bytes = try encoder.encode(Review(v: bundle.v, invitations: bundle.invitations, claims: reply.claims))
print(bytes.base64EncodedString())
print("SHA256:" + Data(SHA256.hash(data: bytes)).base64EncodedString().dropLast())
""")
        inv = self.invite()
        reply = self.unsigned()
        data = ctx.encode(inv) + b"\n" + ctx.encode(reply) + b"\n"
        env = dict(os.environ, HOME=str(self.root), TMPDIR=str(self.root), CFFIXED_USER_HOME=str(self.root))
        command = ["/usr/bin/xcrun", "swift", "-module-cache-path", str(self.root / "modules"), str(script)]
        result = subprocess.run(command, cwd=self.root, env=env, input=data, stdout=subprocess.PIPE,
                                check=True, timeout=90)
        encoded, review = result.stdout.splitlines()
        message = base64.b64decode(encoded, validate=True)
        self.assertEqual(message, bundle.signed_message(inv, reply))
        reply, expected = self.response(inv, message=message)
        self.assertEqual(review.decode(), expected)
        self.approve(reply, review.decode())
        self.assert_live(inv)
