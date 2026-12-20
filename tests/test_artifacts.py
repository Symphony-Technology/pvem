"""In-memory S3 adapter, generated test key and tiny synthetic objects only."""
import hashlib
import io
from contextlib import redirect_stdout
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import pvem_artifacts as a
from crescendo import feature


class Store:
    def __init__(self):
        self.objects = {}
        self.calls = []

    def get_object(self, *, Bucket, Key):
        self.calls.append((Bucket, Key))
        data = self.objects[Key]
        return dict(ContentLength=len(data), Body=io.BytesIO(data))


class Artifacts(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.dist = self.base / "dist"
        self.root = self.base / "stage"
        self.root.mkdir()
        self.dist.mkdir()
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.store = Store()
        self.enterContext(patch.object(a, "BASE", self.base))
        self.enterContext(patch.object(a, "ROOT", self.root))
        self.enterContext(patch.object(a.ctx,"login",return_value="alice"))
        self.enterContext(patch.object(a.ctx,"protected_bytes",side_effect=lambda path,*args:path.read_bytes()))
        self.enterContext(patch.object(a,"directory"))
        self.enterContext(patch.object(a,"client",return_value=self.store))
        self.enterContext(patch.object(a,"BLOCK",3))
        self.enterContext(patch.object(a,"RESERVE",1))
        self.confirm = self.enterContext(patch.object(feature,"_confirm"))
        self.version = "1.0.0"
        self.prefix = "releases/" + self.version + "/"
        subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f","signer"],cwd=self.base,check=True)
        sums = []
        for name in ("fixture.qcow2","fixture.gguf"):
            data = ("fixture-" + name).encode()
            (self.dist / name).write_bytes(data)
            sums.append(hashlib.sha256(data).hexdigest() + "  " + name + "\n")
        (self.dist / "SHA256SUMS").write_text("".join(sums))
        self.digest = a.prepare(self.version,self.dist)
        self.config = dict(operator="alice",endpoint="https://store.invalid:9000",bucket="pvem-artifacts-lab",
                           region="us-east-1",version=self.version,manifest_sha256=self.digest)
        self.save()
        self.sign()

    def save(self):
        (self.base / "store.json").write_bytes(a.ctx.encode(self.config))

    def sign(self):
        for path in self.dist.iterdir():
            self.store.objects[self.prefix+path.name] = path.read_bytes()
        result = subprocess.run(["ssh-keygen","-Y","sign","-f","signer","-n",a.NS],cwd=self.base,
                                input=(self.dist / "manifest.json").read_bytes(),capture_output=True,check=True)
        self.store.objects[self.prefix+"manifest.json.sig"] = result.stdout

    def test_exact_release_and_repeat(self):
        def confirm(word):
            self.assertEqual(word,"STAGE " + self.digest)
            self.assertEqual(list(self.root.iterdir()),[])
            self.assertTrue(all(key.endswith(("manifest.json","manifest.json.sig")) for _,key in self.store.calls))
        self.confirm.side_effect = confirm
        a.stage()
        dest = self.root / self.version
        for path in dest.iterdir():
            self.assertEqual(path.read_bytes(),self.store.objects[self.prefix+path.name])
            self.assertEqual(path.stat().st_mode & 0o777,0o600)
        self.assertEqual(len(list(dest.iterdir())),5)
        # Only the production ownership check differs for a user-owned fixture.
        real = Path.lstat
        def info(path):
            st = real(path)
            if path.parent == dest:
                return SimpleNamespace(st_uid=0, st_mode=st.st_mode, st_size=st.st_size, st_nlink=st.st_nlink)
            return st
        with patch.object(Path,"lstat",info):
            a.stage()
            (dest / "fixture.gguf").write_bytes(b"corrupt")
            with self.assertRaises(ValueError):
                a.stage()
        self.confirm.assert_called_once()

    def test_no_acceptance_no_artifacts(self):
        self.confirm.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            a.stage()
        with patch.object(a.shutil,"disk_usage",return_value=SimpleNamespace(free=0)), self.assertRaises(ValueError):
            a.stage()
        self.confirm.assert_called_once()
        self.assertEqual(list(self.root.iterdir()),[])

    def test_untrusted_and_short_objects(self):
        for name in ("manifest.json","manifest.json.sig","fixture.qcow2","fixture.gguf","SHA256SUMS"):
            key = self.prefix + name
            for data in (self.store.objects[key][:len(self.store.objects[key])//2], b"x"*len(self.store.objects[key])):
                with self.subTest(name=name), patch.dict(self.store.objects,{key:data}), self.assertRaises(ValueError):
                    a.stage()
                self.assertEqual(list(self.root.iterdir()),[])
        with self.assertRaises(ValueError):
            a.copy_stream(io.BytesIO(b"short"), 99)

    def test_reject_bad_scope_and_changed_approval(self):
        for override in (dict(endpoint="http://bad.invalid"),dict(version="../x"),dict(bucket="state"),
                         dict(operator="mallory"),dict(manifest_sha256="a"*64)):
            with patch.dict(self.config,override),self.assertRaises(ValueError):
                self.save()
                a.stage()
        self.confirm.assert_not_called()
        self.save()
        self.confirm.side_effect = lambda _: (self.base/"store.json").write_bytes(b"{}")
        with self.assertRaises((ValueError, KeyError)):
            a.stage()
        self.assertEqual(list(self.root.iterdir()),[])
        with self.assertRaises(ValueError):
            a.names({"SHA256SUMS":{}, "../escape.gguf":{}, "valid.qcow2":{}})

    def test_bad_publisher_checksums(self):
        (self.dist / "fixture.gguf").write_bytes(b"bad")
        with self.assertRaises(ValueError):
            a.prepare(self.version,self.dist)
