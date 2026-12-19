"""CW-06 acceptance rehearsal. Local socket pairs and disposable identities only."""
import http.client
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
import time
import unittest
import uuid
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from crescendo import context as ctx
import direct

HOST = "pvem.example.test"


class Direct(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        cls.directory = directory = Path(cls.tmp.name)
        openssl = shutil.which("openssl")
        if Path("/opt/homebrew/opt/openssl@3/bin/openssl").is_file():
            openssl = "/opt/homebrew/opt/openssl@3/bin/openssl"

        def issue(*args):
            subprocess.run([openssl, *args], cwd=directory, capture_output=True, check=True, timeout=10)
        issue("req", "-x509", "-nodes", "-newkey", "ed25519", "-keyout", "ca.key", "-out", "ca.crt",
              "-days", "1", "-subj", "/CN=Temporary test CA", "-addext", "basicConstraints=critical,CA:TRUE",
              "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        for name in ("server", "device", "other"):
            issue("req", "-new", "-nodes", "-newkey", "ed25519", "-keyout", name + ".key",
                  "-out", "csr", "-subj", "/CN=" + name)
            extra = "serverAuth\nsubjectAltName=DNS:" + HOST if name == "server" else "clientAuth"
            (directory / "usage").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=" + extra + "\n")
            issue("x509", "-req", "-in", "csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
                  "-days", "1", "-out", name + ".crt", "-extfile", "usage")

    def pin(self, name):
        return direct.pin(ssl.PEM_cert_to_DER_cert((self.directory / (name + ".crt")).read_text()))

    def setUp(self):
        self.row = dict(site="lab", workspace="client", environment="dev", stack="web", change="CHG-7",
                        route=dict(kind="mesh", provider="netbird", host=HOST, port=8443), node="edge",
                        operators=[], expires=int(time.time()) + 120, devices={"mac":"read"}, provision=None)
        self.enterContext(patch.object(ctx, "protected", return_value=self.row))
        self.request = dict(v=1, id=str(uuid.uuid4()), context="demo", revision=ctx.digest(self.row), method="fleet.read")
        self.grants = {self.pin("device"): direct.Grant("demo", "mac", ctx.digest(self.row), uuid.uuid4())}
        self.calls = 0

    def read(self, row, request):
        self.calls += 1
        return {"synthetic": True, "node": row["node"]}

    def exchange(self, *, name="device", host=HOST, group=direct.GROUP, pin=None, read=None):
        client = direct.tls(self.directory, name)
        client.set_groups(group)
        server = direct.tls(self.directory, "server", server=True)
        a, b = socket.socketpair()
        a.settimeout(3)
        b.settimeout(3)
        with ThreadPoolExecutor(1) as pool, a, b:
            worker = pool.submit(direct.serve, a, server, self.grants.get, read or self.read)
            with client.wrap_socket(b, server_hostname=host) as stream:
                direct.verify(stream, pin or self.pin("server"))
                body = ctx.encode(self.request)
                stream.sendall(f"POST /v1/observe HTTP/1.1\r\nHost: {host}:8443\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
                reply = http.client.HTTPResponse(stream)
                reply.begin()
                data = reply.read(8193)
                self.assertLessEqual(len(data), 8192)
                self.assertTrue(worker.result())
                return ctx.decode(data)

    def test_paired(self):
        response = self.exchange()
        self.assertEqual(response["id"], self.request["id"])
        self.assertEqual(response["result"], {"synthetic": True, "node": "edge"})
        self.assertEqual(self.calls, 1)

    def test_identity_and_downgrade(self):
        for case in [dict(name=None), dict(name="other"), dict(group="X25519"), dict(host="other.example.test"),
                     dict(pin=self.pin("other"))]:
            with self.subTest(case=case), self.assertRaises((OSError, ValueError, http.client.HTTPException)):
                self.exchange(**case)
        self.assertEqual(self.calls, 0)

    def test_no_commands_changes_or_cross_context(self):
        original = self.request
        for change in [dict(method="clone.propose"), dict(method="shell"), dict(context="elsewhere"),
                       dict(revision="a"*64), dict(args={"node":"other"})]:
            self.request = dict(original, **change)
            with self.subTest(change=change), self.assertRaises((OSError, ValueError, http.client.HTTPException)):
                self.exchange()
        self.assertEqual(self.calls, 0)

    def test_revoke_during_read(self):
        def withdraw(row, request):
            self.grants.clear()
            return self.read(row, request)
        with self.assertRaises((OSError, ValueError, http.client.HTTPException)):
            self.exchange(read=withdraw)
        self.assertEqual(self.calls, 1)


if __name__ == "__main__":
    unittest.main()
