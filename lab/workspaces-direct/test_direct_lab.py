"""Fixture guardrails and opt-in, isolated TLS transport checks. No operator output."""
import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import direct_lab as lab


class Fixture(unittest.TestCase):
    def test_server_half_close_does_not_wait_for_client_or_docker(self):
        src, sink = socket.socketpair()
        client, relay = socket.socketpair()
        with src, sink, client, relay:
            client.settimeout(1)
            relay.settimeout(1)
            src.sendall(b"\x00\x01O\x00\x02K\n\x00\x00")
            lab.forward_tls(sink, relay, threading.Event(), time.monotonic() + 2)
            with client.makefile("rb") as stream:
                self.assertEqual(stream.read(4), b"OK\n")
            client.sendall(b"still open")
            self.assertEqual(relay.recv(10), b"still open")

    def test_only_synthetic_profiles(self):
        with patch.object(lab, "staging") as staging:
            for kind in ("", "netbird", "public", "127.0.0.1", "any"):
                with self.assertRaises(RuntimeError), lab.running(kind):
                    self.fail("Unexpected route")
            staging.assert_not_called()

    def test_integrity_pins_and_attended_lab_exclusion(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp).resolve() / "copy"
            source.write_bytes(b"other")
            with self.assertRaises(RuntimeError):
                lab.pinned(source, lab.LAUNCHER_PIN)
            source.unlink()
            source.symlink_to(lab.BASE / "lab.py")
            with self.assertRaises(RuntimeError):
                lab.pinned(source, lab.LAUNCHER_PIN)
        stage = lab.staging()
        with patch.object(lab, "staging", return_value=stage), \
             patch.object(stage.Lab, "run", return_value=b"busy") as query, \
             patch.object(stage.Lab, "running") as start:
            with self.assertRaises(RuntimeError), lab.running("mesh"):
                self.fail("Unexpected start")
            query.assert_called_once_with("ps", "-aq", "--filter", "name=^/cw-lab-")
            start.assert_not_called()

    def test_code_and_combined_review_are_distinct_and_single_use(self):
        code = b"Pairing code: CW1-" + b"A"*43 + b"\r\n"
        for malformed in (code + code, code[:-3] + b"B\n", b"other " + code):
            with self.assertRaises(RuntimeError):
                lab.pairing_code(malformed)
        review = "SHA256:" + "A"*43
        prompt = b"Combined fingerprint " + review.encode() + b"\r\nType APPROVE to pair\r\n"
        for answer, display, valid in ((review, prompt, True), (review + " ", prompt, False),
                                       (review, prompt + prompt, False), ("SHA256:"+"B"*43, prompt, False)):
            proc = Mock()
            proc.wait.return_value = 0
            with patch.object(lab, "read_until", side_effect=[code, display]), \
                 patch.object(os, "write", return_value=8) as write:
                session = lab._Trial(Mock(port=50001), 50002, 100, proc)
                if valid:
                    session.approve(answer)
                else:
                    with self.assertRaises(RuntimeError):
                        session.approve(answer)
                with self.assertRaises(RuntimeError):
                    session.approve(review)
                write.assert_called_once_with(100, b"APPROVE\n" if valid else b"\n")
                self.assertIsNone(session.code)

    def test_require_exact_grants_after_every_decision(self):
        code = b"Pairing code: CW1-" + b"A"*43 + b"\n"
        review = "SHA256:" + "A"*43
        prompt = b"Combined fingerprint " + review.encode() + b"\nType APPROVE to pair\n"
        for first, survivor in (("read", "session"), ("session", "read")):
            for failure in (None, "both", survivor, "none"):
                instance, proc = Mock(port=50001, cid="fixture"), Mock()
                proc.wait.return_value = 0
                observed = []

                def status(*args):
                    self.assertEqual(args[:-1], ("exec", "fixture", *lab.DIRECT, "status"))
                    observed.append(args[-1])
                    if args[-1] == failure:
                        raise RuntimeError("Status mismatch")

                instance.run.side_effect = status
                with patch.object(lab, "read_until", side_effect=[code, prompt]), \
                     patch.object(os, "write", return_value=8), \
                     patch.object(lab, "console", side_effect=lambda *_: contextlib.nullcontext((0, proc))):
                    trial = lab._Trial(instance, 50002, 100, proc)
                    with self.assertRaises(RuntimeError):
                        trial.revoke_read()
                    expected = ["both", survivor, "none"]
                    with self.assertRaisesRegex(RuntimeError, "Status mismatch") if failure else contextlib.nullcontext():
                        trial.approve(review)
                        getattr(trial, "revoke_" + first)()
                        with self.assertRaises(RuntimeError):
                            getattr(trial, "revoke_" + first)()
                        getattr(trial, "revoke_" + survivor)()
                    self.assertEqual(observed, expected[:expected.index(failure)+1] if failure else expected)
                    with self.assertRaises(RuntimeError):
                        trial.revoke_read()
                    with self.assertRaises(RuntimeError):
                        trial.revoke_session()
                    self.assertEqual(instance.command.call_count, len(observed) - 1)


@unittest.skipUnless(os.getenv("PVEM_DIRECT_DOCKER_TEST") == "1", "opt-in disposable loopback only")
class Docker(unittest.TestCase):
    def check_transport(self, kind, wrong_nonce=False):
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.minimum_version = client.maximum_version = ssl.TLSVersion.TLSv1_3
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE  # Authenticate the exact leaf before sending the one-use proof.
        with contextlib.redirect_stdout(io.StringIO()) as output, lab.running(kind) as trial:
            self.assertTrue(trial.host == "127.0.0.1" and trial.port != trial.ssh_port)
            secret = base64.urlsafe_b64decode(trial.code[4:] + "=")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as raw:
                raw.settimeout(10)
                raw.connect((trial.host, trial.port))
                with client.wrap_socket(raw) as tls:
                    pin = hashlib.sha256(tls.getpeercert(binary_form=True)).digest()[:16]
                    self.assertTrue(hmac.compare_digest(pin, secret[:16]))
                    nonce = bytearray(secret[16:])
                    if wrong_nonce:
                        nonce[0] ^= 1
                    tls.sendall(b"CW1 " + base64.urlsafe_b64encode(nonce).rstrip(b"=") + b"\n")
                    if wrong_nonce:
                        try:
                            self.assertTrue(tls.recv(16) in (b"", b"NO\n"))
                        except ConnectionError:
                            pass
                    else:
                        with tls.makefile("rb") as stream:
                            frame = stream.readline(4098)
                        self.assertTrue(len(frame) <= 4097 and frame.endswith(b"\n"))
                        value = json.loads(frame)
                        self.assertTrue(json.dumps(value, sort_keys=True, separators=(",", ":")).encode() + b"\n" == frame)
                        items = value["invitations"]
                        self.assertTrue([item["grant"] for item in items] == ["read", "session"])
                        for item in items:
                            self.assertTrue(item["route"] == dict(host=trial.host, port=trial.ssh_port,
                                kind=kind, provider="lab" if kind == "lan" else "netbird"))
                            self.assertTrue((item["workspace"], item["environment"], item["stack"]) ==
                                            ("lab", "staging", "demo"))
                        # Deliberately disconnect before signing. Never send an operator decision.
            self.assertNotEqual(trial._process.wait(timeout=10), 0)
            instance = trial._lab
            lab.require_grants(instance, "none")
        self.assertTrue(not output.getvalue() and trial.code is None)
        self.assertIsNone(instance.owned())

    def test_lan_disconnect(self):
        self.check_transport("lan")

    def test_mesh_disconnect(self):
        self.check_transport("mesh")

    def test_wrong_proof(self):
        self.check_transport("lan", wrong_nonce=True)


if __name__ == "__main__":
    unittest.main()
