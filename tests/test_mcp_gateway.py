"""Offline MCP checks. No TCP listener, enrolled keys, guest or host commands."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_mcp as m


def request(method, params=None, modern=True):
    body = dict(params or {})
    if modern:
        body["_meta"] = {m.PREFIX + "clientInfo": dict(name="test", version="1"),
                         m.PREFIX + "clientCapabilities": {}, m.PREFIX + "protocolVersion": m.MODERN}
    return json.dumps(dict(jsonrpc="2.0", method=method, id=1, params=body)).encode() + b"\n"


class Gateway(unittest.TestCase):
    def setUp(self):
        self.addCleanup(os.umask, os.umask(0o077))
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = m.database(self.root)
        self.addCleanup(self.db.close)
        self.agent = dict(name="test", tools=["capacity"])
        self.config = dict(enabled=True, mode="local", address="127.0.0.1", port=8300,
                           agents={"a" * 64: self.agent})
        self.rpc = m.Session(self.root, self.db, self.agent).request

    def call(self, name, **args):
        return self.rpc(request("tools/call", dict(name=name, arguments=args)))

    def test_wizard_defaults_and_disable(self):
        with patch.object(sys.stdin, "isatty", return_value=True), patch.object(sys.stdout, "isatty", return_value=True), \
             patch("builtins.input", side_effect=["", "8300", "test", "a" * 64, "", "", "SAVE"]), \
             patch("builtins.print"):
            m.wizard(self.root)
        path = self.root / "config.json"
        self.assertEqual(m.read(path), dict(self.config, enabled=False))
        with self.assertRaises(ValueError):
            m.active(self.root, self.config)
        m.save(path, self.config)
        m.active(self.root, self.config)
        path.chmod(0o644)
        with self.assertRaises(ValueError):
            m.active(self.root, self.config)
        path.unlink()
        path.symlink_to(self.root / "inbox.sqlite")
        with self.assertRaises(ValueError):
            m.read(path)

    def test_network_and_policy(self):
        m.endpoint("network", "100.64.0.12", 8300)
        for ip in ("0.0.0.0", "::", "8.8.8.8", "localhost", "169.254.1.1", "127.0.0.1"):
            with self.assertRaises(ValueError):
                m.endpoint("network", ip, 8300)
        for opts in (dict(port=True), dict(enabled=1), dict(port=0), dict(port=65536),
                     dict(agents={}), dict(address="10.0.0.1"), dict(extra=True)):
            with self.assertRaises(ValueError):
                m.validate(dict(self.config, **opts))
        for grants in ([], ["apply"], ["capacity", "capacity"], "*"):
            self.agent["tools"] = grants
            with self.assertRaises(ValueError):
                m.validate(self.config)

    def test_legacy_handshake(self):
        listing = request("tools/list", modern=False)
        self.assertIn("error", self.rpc(listing))
        init = request("initialize", dict(protocolVersion=m.LEGACY, capabilities={},
                                          clientInfo=dict(name="test", version="1")), False)
        self.assertEqual(self.rpc(init)["result"]["protocolVersion"], m.LEGACY)
        self.assertIn("error", self.rpc(listing))
        self.assertIsNone(self.rpc(b'{"jsonrpc":"2.0","method":"notifications/initialized"}'))
        self.assertEqual(len(self.rpc(listing)["result"]["tools"]), 1)

    def test_grants_and_protocol(self):
        discovery = request("server/discover")
        self.assertEqual(self.rpc(discovery)["result"]["supportedVersions"], [m.MODERN])
        self.assertEqual(self.rpc(discovery.replace(m.MODERN.encode(), b"unknown"))["error"]["code"], -32022)
        result = self.rpc(request("tools/list"))["result"]
        self.assertEqual([t["name"] for t in result["tools"]], ["capacity"])
        self.assertEqual(set(self.call("capacity")["result"]["structuredContent"]), {"diskPercent", "cpus"})
        for name in ("apply", "approve", "request_maintenance", "request_sandbox", "run_command", m.STATUS):
            self.assertIn("error", self.call(name))
        self.assertIn("error", self.call("capacity", command="anything"))
        for bad in (b"{}", b"[]", b"\xff", b'{"a":1,"a":2}', b"[NaN]", b"[" * 16000, b" " * 17000):
            self.assertIn("error", self.rpc(bad))
        self.db.close()
        self.assertIn("error", self.call("capacity"))

    def test_summary_closed_schema_and_expiry(self):
        self.agent["tools"].append(m.STATUS)
        now = int(time.time())
        value = dict(at=now, state="active", nodes=3)
        path = self.root / "summary.json"
        self.assertIn("error", self.call(m.STATUS))
        for bad in (dict(value, extra="private"), dict(value, at=now-301), dict(value, at=now+60)):
            m.save(path, bad)
            self.assertIn("error", self.call(m.STATUS))
        m.save(path, value)
        self.assertEqual(self.call(m.STATUS)["result"]["structuredContent"], value)

    def test_inbox_atomic_bounded_and_review_only(self):
        self.agent["tools"] = list(m.TOOLS)
        for args in (dict(action="approve"), dict(action=m.MAINTENANCE[0], apply=True)):
            self.assertIn("error", self.call("request_maintenance", **args))
        self.assertIn("error", self.call("request_sandbox", task="capacity", prompt="extra"))
        self.assertIn("error", self.call("request_sandbox", task="shell"))
        row = self.call("request_maintenance", action=m.MAINTENANCE[0])["result"]["structuredContent"]
        self.assertEqual(row["status"], "pending_review")
        raw = request("tools/call", {"name": "request_sandbox", "arguments": {"task": "capacity"}})
        self.assertIsNone(self.rpc(raw.replace(b'"id": 1, ', b"")))
        self.assertEqual(self.db.execute("SELECT count(*) FROM inbox").fetchone(), (1,))
        self.db.execute("CREATE TRIGGER fail BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT, 'no'); END")
        self.assertIn("error", self.rpc(raw))
        self.assertEqual(self.db.execute("SELECT count(*) FROM inbox").fetchone(), (1,))
        self.db.execute("DROP TRIGGER fail")
        for _ in range(63):
            self.assertIn("result", self.rpc(raw))
        self.assertIn("error", self.rpc(raw))
        self.db.execute("UPDATE inbox SET at=0")
        self.assertIn("result", self.rpc(raw))
        with patch.object(sys.stdin, "isatty", return_value=True), patch.object(sys.stdout, "isatty", return_value=True), \
             patch("builtins.input", return_value="review"), patch("builtins.print") as output:
            m.review(self.db)
        self.assertEqual(set(json.loads(output.call_args.args[1])), {"ticket", "expires", "source", "cpus", "diskPercent"})
        self.assertEqual(self.db.execute("SELECT count(*) FROM inbox").fetchone(), (0,))

    def test_revoke_grant_on_open_connection(self):
        from unittest.mock import Mock
        self.config["agents"] = {hashlib.sha256(b"fixture").hexdigest(): self.agent}
        path = self.root / "config.json"
        m.save(path, self.config)
        stream = Mock()
        stream.getpeercert.side_effect = [b"fixture", {"notAfter": "Jan  1 00:00:00 2099 GMT"}]
        frame = request("tools/call", {"name": "capacity"})
        stream.makefile.return_value = io.BytesIO(frame + frame)
        stream.sendall.side_effect = lambda _: m.save(path, dict(self.config, enabled=False))
        with self.assertRaises(ValueError):
            m.connection(self.root, self.config, stream)
        stream.sendall.assert_called_once()
        self.assertEqual(self.db.execute("SELECT count(*) FROM audit").fetchone(), (1,))

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl for ephemeral TLS fixtures")
    def test_mtls_socketpair(self):
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=self.root, check=True, capture_output=True, timeout=15)
        openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                "-subj", "/CN=test", "-keyout", "test.key", "-out", "ca.pem")
        (self.root / "ext").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
        (self.root / "index").touch()
        (self.root / "serial").write_text("01\n")
        (self.root / "ca.cnf").write_text(
            "[ca]\ndefault_ca=test\n[test]\ndatabase=index\nserial=serial\nnew_certs_dir=.\n"
            "certificate=ca.pem\nprivate_key=test.key\ndefault_md=sha256\npolicy=names\n[names]\ncommonName=supplied\n")
        for folder in ("client", "server", "expired"):
            path = self.root / folder
            path.mkdir()
            shutil.copy(self.root / "ca.pem", path)
            openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=" + folder,
                    "-keyout", folder + "/key.pem", "-out", "test.csr")
            period = ["-startdate", "200101000000Z", "-enddate", "200102000000Z"] if folder == "expired" else ["-days", "1"]
            openssl("ca", "-batch", "-config", "ca.cnf", "-in", "test.csr", "-notext",
                    *period, "-extfile", "ext", "-out", folder + "/cert.pem")
        der = ssl.PEM_cert_to_DER_cert((self.root / "client/cert.pem").read_text())
        pin = hashlib.sha256(der).hexdigest()
        server = m.tls(self.root / "server", True)
        server_der = ssl.PEM_cert_to_DER_cert((self.root / "server/cert.pem").read_text())
        server_pin = hashlib.sha256(server_der).hexdigest()
        for case in ("plaintext", "untrusted-client", "ok", "wrong-pin", "unregistered", "missing", "wrong-ip", "untrusted", "expired", "expired-server"):
            config = dict(self.config, agents={pin: self.agent}) if case != "unregistered" else self.config
            m.save(self.root / "config.json", config)
            left, right = socket.socketpair()
            left.settimeout(3)
            right.settimeout(3)
            errors = []

            def worker():
                try:
                    with left, selected.wrap_socket(left, server_side=True) as stream:
                        m.connection(self.root, config, stream)
                except OSError as exc:
                    errors.append(exc)

            selected = m.tls(self.root / "expired", True) if case == "expired-server" else server
            if case == "untrusted-client":
                selected = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                selected.verify_mode = ssl.CERT_REQUIRED
                selected.load_cert_chain(self.root / "server/cert.pem", self.root / "server/key.pem")
            thread = threading.Thread(target=worker)
            thread.start()
            with right:
                if case == "plaintext":
                    right.sendall(request("tools/list"))
                    try:
                        self.assertFalse(right.recv(4096).startswith(b"{"))
                    except ConnectionResetError:
                        pass
                elif case in ("ok", "wrong-pin"):
                    (self.root / "client/server.sha256").write_text(server_pin if case == "ok" else pin)
                    with patch.object(socket, "create_connection", return_value=right), \
                         patch("sys.stdin", buffer=io.BytesIO(request("tools/list"))), \
                         patch("sys.stdout", buffer=io.BytesIO()) as out:
                        if case == "wrong-pin":
                            with self.assertRaises(ValueError):
                                m.connect(self.root / "client", "127.0.0.1", 8300)
                            self.assertFalse(out.buffer.getvalue())
                        else:
                            m.connect(self.root / "client", "127.0.0.1", 8300)
                            self.assertEqual(len(json.loads(out.buffer.getvalue())["result"]["tools"]), 1)
                else:
                    ctx = m.tls(self.root / "client", False)
                    if case == "expired":
                        ctx = m.tls(self.root / "expired", False)
                    if case == "untrusted":
                        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        ctx.load_cert_chain(self.root / "client/cert.pem", self.root / "client/key.pem")
                    if case == "missing":
                        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        ctx.load_verify_locations(str(self.root / "ca.pem"))
                    try:
                        with ctx.wrap_socket(right, server_hostname="127.0.0.2" if case == "wrong-ip" else "127.0.0.1") as stream:
                            stream.sendall(request("tools/list"))
                            self.assertEqual(stream.recv(4096), b"")
                    except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
                        pass
            thread.join(5)
            self.assertFalse(thread.is_alive())
            if case == "ok":
                self.assertTrue(all(isinstance(e, BrokenPipeError) for e in errors), errors)
            elif case not in ("unregistered", "wrong-pin"):
                self.assertTrue(any(isinstance(e, ssl.SSLError) for e in errors), case)
