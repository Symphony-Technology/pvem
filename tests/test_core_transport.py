"""Temporary identities and a TLS socket pair. No DNS or external service."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, redirect_stdout
import hashlib
import http.client
import io
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from crescendo import core_transport as transport
from crescendo import context as ctx


class TransportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.identity = dict(core="FF530000-0000-4000-8000-000000000001",
                             worker="AB210000-0000-4000-B000-000000000002",
                             serverPin="a" * 64, side="worker")
        self.config = self.root / "config.json"
        self.config.write_bytes(ctx.encode(self.identity))
        self.target = transport.endpoint("Core.Example", 8443)
        # Simulate only root ownership and protected ancestors of the temporary tree.
        real = Path.lstat

        def metadata(path):
            fields = list(real(path))
            fields[4] = 0
            if path in self.root.parents:
                fields[0] &= ~0o022
            return os.stat_result(fields)

        self.enterContext(patch.object(Path, "lstat", metadata))

    def test_canonical_endpoint(self):
        self.assertEqual(self.target, {"host": "core.example", "port": 8443})
        self.assertEqual(transport.endpoint("10.1.0.28", 443)["host"], "10.1.0.28")
        self.assertEqual(transport.endpoint("FD00:0001::3", 443)["host"], "fd00:1::3")
        for value in ("", None, "core", "https://core.example", "core.example:443", "example.test/",
                      "localhost.example", "auth@core.test", "core.example\n", "-core.test", "c..test",
                      "c.localhost", "c.exämple", "127.0.0.1", "10.0.0.01", "0.0.0.0", "224.0.0.1",
                      "169.254.1.2", "fe80::1", "fd00::1%eth0", "::1", "::", "::ffff:10.1.0.28"):
            with self.subTest(host=value), self.assertRaises(transport.TransportError):
                transport.endpoint(value, 443)
        for port in (True, False, "443", 443.0, 0, 65536, -1):
            with self.subTest(port=port), self.assertRaises(transport.TransportError):
                transport.endpoint("core.example", port)

    def test_strict_binding(self):
        self.assertEqual(transport.load_identity(self.root), self.identity)
        for edit in (dict(side="core"), dict(worker=self.identity["core"]), dict(core="short"),
                     dict(worker=self.identity["worker"].lower()), dict(extra=True), dict(serverPin="A"*64),
                     dict(serverPin=[]), dict(endpoint=dict(host="core.example", port=True)),
                     dict(endpoint=dict(self.target, path="/"))):
            self.config.write_bytes(ctx.encode(dict(self.identity, **edit)))
            with self.subTest(edit=edit), self.assertRaises(transport.TransportError):
                transport.load_identity(self.root)
        self.config.write_bytes(b'{"side":"worker",' + ctx.encode(self.identity)[1:])
        with self.assertRaises(transport.TransportError):
            transport.load_identity(self.root)
        bound = dict(self.identity, endpoint=self.target)
        self.config.write_bytes(ctx.encode(bound))
        with patch.object(transport, "_tls") as tls:
            with self.assertRaises(transport.TransportError):
                transport.Client(self.root, self.identity, self.target)
            with self.assertRaises(transport.TransportError):
                transport.Client(self.root, bound, dict(self.target, port=443))
            tls.assert_not_called()

    def test_unsafe_identity_files(self):
        self.root.chmod(0o750)
        with self.assertRaises(transport.TransportError):
            transport.load_identity(self.root)
        self.root.chmod(0o700)
        self.config.chmod(0o620)
        with self.assertRaises(transport.TransportError):
            transport.load_identity(self.root)
        self.config.chmod(0o600)
        self.config.rename(self.root / "alternate")
        self.config.symlink_to("alternate")
        with self.assertRaises(transport.TransportError):
            transport.load_identity(self.root)

    def test_setup_preserves_existing_identity_including_invalid_files(self):
        prompt, confirm = Mock(), Mock()
        before = self.config.read_bytes()
        self.assertEqual(transport.prepare_identity(self.root, prompt, confirm), self.identity)
        self.assertEqual(self.config.read_bytes(), before)
        self.config.write_bytes(b"invalid")
        with self.assertRaises(transport.TransportError):
            transport.prepare_identity(self.root, prompt, confirm)
        self.assertEqual(self.config.read_bytes(), b"invalid")
        prompt.assert_not_called()
        confirm.assert_not_called()

    def test_setup_stages_files_generates_worker_and_checks_leaf(self):
        self.make_certs()
        directory = self.root / "new"
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert((self.root / "cert.pem").read_text())).hexdigest()
        answers = iter(["", self.identity["core"].lower(), "", self.identity["serverPin"].upper()])
        words = []

        def prompt(message):
            if "after staging" in message:
                self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
                for name in ("key.pem", "cert.pem", "ca.pem"):
                    (self.root / name).rename(directory / name)
            return next(answers)

        output = io.StringIO()
        with redirect_stdout(output):
            data = transport.prepare_identity(directory, prompt, words.append)
        self.assertEqual(words, ["CREATE", "SAVE"])
        self.assertRegex(data["worker"], r"^[0-9A-F-]{36}$")
        self.assertEqual(data, dict(self.identity, worker=data["worker"]))
        self.assertEqual(data, transport.load_identity(directory))
        self.assertEqual((directory / "config.json").stat().st_mode & 0o777, 0o600)
        self.assertIn(data["worker"], output.getvalue())
        self.assertIn(pin, output.getvalue())
        self.assertNotIn("PRIVATE KEY", output.getvalue())

    def test_setup_cancellation_and_missing_certificates(self):
        directory = self.root / "new"
        cancel = Mock(side_effect=KeyboardInterrupt)
        with redirect_stdout(io.StringIO()):
            with self.assertRaises(KeyboardInterrupt):
                transport.prepare_identity(directory, Mock(), cancel)
            self.assertFalse(directory.exists())
            self.config.unlink()
            prompt = Mock(return_value="")
            with self.assertRaises(transport.TransportError):
                transport.prepare_identity(self.root, prompt, Mock())
            prompt.assert_called_once()
            self.assertFalse(self.config.exists())

    def test_setup_review_and_exclusive_write(self):
        self.make_certs()
        self.config.unlink()
        answers = [self.identity["core"], self.identity["worker"].lower(), self.identity["serverPin"]]
        with redirect_stdout(io.StringIO()):
            for invalid in (["bad"], [answers[0], answers[0]], answers[:2] + ["invalid"]):
                with self.assertRaises(transport.TransportError):
                    transport.prepare_identity(self.root, Mock(side_effect=invalid), Mock())
            with self.assertRaises(KeyboardInterrupt):
                transport.prepare_identity(self.root, Mock(side_effect=answers), Mock(side_effect=KeyboardInterrupt))
            self.assertFalse(self.config.exists())
            with self.assertRaises(transport.TransportError):
                transport.prepare_identity(self.root, Mock(side_effect=answers),
                                           lambda word: self.config.write_bytes(b"concurrent"))
            self.assertEqual(self.config.read_bytes(), b"concurrent")
            self.config.unlink()
            data = transport.prepare_identity(self.root, Mock(side_effect=answers), Mock())
            self.assertEqual(data, self.identity)

    def test_response_framing_and_diagnostics(self):
        for raw in (b"302 Found\r\nLocation: https://example.test", b"403 private",
                    b"200 OK\r\nContent-Length: 3\r\nContent-Length: 3",
                    b"200 OK\r\nContent-Length: 8", b"200 OK\r\nContent-Length: 4097",
                    b"200 OK\r\nTransfer-Encoding: chunked", b"200 OK\r\nContent-Encoding: gzip",
                    b"200 OK\r\nContent-Type: text/xml\r\nContent-Length: 3"):
            stream = io.BytesIO(b"HTTP/1.1 " + raw + b"\r\nContent-Type: application/json\r\n\r\nabc")
            response = http.client.HTTPResponse(Mock(makefile=Mock(return_value=stream)))
            with response, self.assertRaises(transport.TransportError) as failure:
                response.begin()
                transport._response(response, "GET")
            self.assertNotIn("private", str(failure.exception))

    def make_certs(self):
        # Two independently trusted test leaves keep this fixture local and short.
        for cert, key, usage in (("ca.pem", "relay.key", "serverAuth"), ("cert.pem", "key.pem", "clientAuth")):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-out", cert, "-keyout", key, "-subj", "/CN=other.example",
                            "-addext", "subjectAltName=DNS:core.example", "-addext", "extendedKeyUsage=" + usage],
                           cwd=self.root, check=True, stdin=subprocess.DEVNULL,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        (self.root / "key.pem").chmod(0o600)
        cert = ssl.PEM_cert_to_DER_cert((self.root / "ca.pem").read_text())
        self.identity["serverPin"] = hashlib.sha256(cert).hexdigest()
        self.config.write_bytes(ctx.encode(self.identity))
        self.server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.server.load_cert_chain(self.root / "ca.pem", self.root / "relay.key")
        self.server.verify_mode = ssl.CERT_REQUIRED
        self.server.load_verify_locations(cafile=self.root / "cert.pem")

    @contextmanager
    def tls_pair(self, reply):
        left, right = socket.socketpair()
        left.settimeout(3)
        right.settimeout(3)
        observed = []

        def accept():
            try:
                with self.server.wrap_socket(left, server_side=True) as peer:
                    self.assertEqual(peer.version(), "TLSv1.3")
                    with peer.makefile("rb") as request:
                        line = request.readline()
                        if line:
                            headers = http.client.parse_headers(request)
                            observed.append((line, request.read(int(headers.get("Content-Length", 0)))))
                            peer.sendall(b"HTTP/1.1 " + reply)
            except (ssl.SSLError, ConnectionError):
                if reply:
                    raise

        def connect(http):
            self.assertTrue(0 < http.timeout <= 10)
            http.sock = right

        with left, right, ThreadPoolExecutor(1) as pool, patch.object(http.client.HTTPConnection, "connect", connect):
            task = pool.submit(accept)
            yield observed
            task.result(timeout=4)

    def test_mutual_tls_and_message_routes(self):
        self.make_certs()
        client = transport.Client(self.root, self.identity, self.target)
        path = b"/v1/cores/%s/workers/%s/as/worker/messages" % (
            self.identity["core"].encode(), self.identity["worker"].encode())
        data = b'{"version":1}'
        with self.tls_pair(b"201 Created\r\nContent-Length: 0\r\n\r\n") as wire:
            client.send(data)
        self.assertEqual(wire, [(b"POST " + path + b" HTTP/1.1\r\n", data)])
        with self.tls_pair(b"204 No Content\r\n\r\n"):
            self.assertIsNone(client.fetch())
        with self.tls_pair(b"200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n" + data) as wire:
            self.assertEqual(client.fetch(), data)
        self.assertEqual(wire, [(b"GET " + path + b" HTTP/1.1\r\n", b"")])
        with self.tls_pair(b"204 No Content\r\n\r\n") as wire:
            client.ack(data)
        token = hashlib.sha256(data).hexdigest().encode()
        self.assertEqual(wire, [(b"DELETE " + path + b"/" + token + b" HTTP/1.1\r\n", b"")])
        for bad in (b"", b"x" * 4097):
            with self.assertRaises(transport.TransportError):
                client.send(bad)
            with self.assertRaises(transport.TransportError):
                client.ack(bad)

    def test_no_request_before_san_ca_and_pin_checks(self):
        self.make_certs()
        client = transport.Client(self.root, self.identity, dict(self.target, host="other.example"))
        with self.tls_pair(None) as received:
            with self.assertRaises(transport.TransportError):
                client.fetch()
        self.assertEqual(received, [])
        ca = self.root / "ca.pem"
        saved = ca.read_bytes()
        ca.write_bytes((self.root / "cert.pem").read_bytes())
        client = transport.Client(self.root, self.identity, self.target)
        with self.tls_pair(None) as received:
            with self.assertRaises(transport.TransportError):
                client.fetch()
        self.assertEqual(received, [])
        ca.write_bytes(saved)
        self.identity["serverPin"] = "0" * 64
        self.config.write_bytes(ctx.encode(self.identity))
        client = transport.Client(self.root, self.identity, self.target)
        with self.tls_pair(None) as received:
            with self.assertRaisesRegex(transport.TransportError, "pin mismatch"):
                client.send(b"{}")
        self.assertEqual(received, [])
        (self.root / "key.pem").chmod(0o644)
        with self.assertRaises(transport.TransportError):
            transport.Client(self.root, self.identity, self.target)
