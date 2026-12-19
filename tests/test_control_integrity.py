"""CW-09. All identities and transactions are local disposable fixtures."""
import copy
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

from crescendo import context as ctx, operations, pairing, planner, pve
from test_crescendo import ID, SITE, ARGS, FakePVE


class ControlIntegrity(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(ctx, "BASE", self.root))
        # Use temporary files in place of the installed, root-owned site policy.
        self.enterContext(patch.object(ctx, "protected_bytes", side_effect=lambda p, *args: p.read_bytes()))
        self.ca = self.root / "pve-ca.pem"
        self.ca.write_bytes(b"lab bundle")
        self.cfg = dict(host="edge.invalid", port=8006, reader="read@pve!r", executor="provision@pve!x")
        self.config = self.root / "api.json"
        self.config.write_bytes(ctx.encode(self.cfg))
        self.site = copy.deepcopy(SITE)
        self.site["controls"] = {"api": pve.destination()[2]}
        (self.root / "contexts").mkdir()
        (self.root / "authorized_keys").write_bytes(b"")

    def test_destination_pin_covers_both_identities_origin_and_ca(self):
        pin = self.site["controls"]["api"]
        for update in (dict(host="elsewhere.invalid"), dict(port=8443), dict(reader="new@pve!r"),
                       dict(executor="new@pve!x")):
            self.config.write_bytes(ctx.encode({**self.cfg, **update}))
            self.assertNotEqual(pin, pve.destination()[2])
        self.config.write_bytes(ctx.encode(self.cfg))
        self.ca.write_bytes(b"different bundle")
        self.assertNotEqual(pin, pve.destination()[2])

    def test_changed_destination_blocks_reads_and_pending_reviews(self):
        api = FakePVE()
        api.policy_digest = self.site["controls"]["api"]
        (self.root / "contexts/blog.json").write_bytes(ctx.encode(self.site))
        with patch.object(pairing, "current", return_value="binding"):
            db = sqlite3.connect(":memory:")
            self.addCleanup(db.close)
            queue = operations.Queue(db, api)
            req = dict(context="blog", revision=ctx.digest(self.site), id=ID, method="clone.propose", args=ARGS, v=1)
            proposal = queue.remote("blog", "mac", req, "binding")
            api.policy_digest = "0"*64
            with patch.object(api, "get", side_effect=AssertionError):
                for row in [self.site, dict(self.site, controls={})]:
                    with self.assertRaises(ValueError):
                        operations.inventory(api, row)
                with self.assertRaises(ValueError):
                    queue.approve("alice", ID, proposal["digest"])
            self.assertEqual(api.writes, [])

    def test_signed_policy(self):
        key = self.root / "release"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", str(key), "-N", ""], check=True)
        signer = pairing.public((self.root / "release.pub").read_text())
        self.site["controls"]["terraform_signer"] = signer
        release = self.root / "terraform.json"
        signature = self.root / "terraform.json.sig"
        policy = dict(context="blog", revision=ctx.digest(self.site), devices=["view"], project="dev",
                      pool="infra-lab", ids=[401, 402], commit="c"*40, files="d"*64,
                      endpoint="https://lab.invalid:8006/", expires=int(time.time()) + 300, serial=1)
        release.write_bytes(ctx.encode(policy))
        def sign(namespace):
            sig = subprocess.check_output(["ssh-keygen", "-Y", "sign", "-q", "-f", str(key), "-n", namespace],
                                          input=release.read_bytes())
            signature.write_bytes(sig)
        with patch.object(planner, "project_digest", return_value=policy["files"]):
            sign(planner.RELEASE_NS)
            self.assertEqual(planner.policy(self.site), policy)
            for update in [dict(endpoint="https://other.invalid:8006/"), dict(devices=["view","mac"]),
                           dict(pool="elsewhere"), dict(files="a"*64)]:
                release.write_bytes(ctx.encode({**policy, **update}))
                with self.assertRaises(ValueError):
                    planner.policy(self.site)
            release.write_bytes(ctx.encode(policy))
            with patch.object(time, "time", return_value=policy["expires"]), self.assertRaises(ValueError):
                planner.policy(self.site)
            with self.assertRaises(ValueError):
                planner.policy(dict(self.site, controls={}))
            sign(pairing.NS)
            with self.assertRaises(ValueError):
                planner.policy(self.site)
            sign(planner.RELEASE_NS)
            (self.root / "authorized_keys").write_text("restrict " + signer + " test\n")
            with self.assertRaises(ValueError):
                planner.policy(self.site)
            (self.root / "authorized_keys").write_text("")
            signature.unlink()
            with self.assertRaises(FileNotFoundError):
                planner.policy(self.site)

    def test_actual_inputs_and_destination_before_launch(self):
        env = dict(PROXMOX_VE_ENDPOINT="https://lab.invalid:8006/", PROXMOX_VE_API_TOKEN="synthetic")
        (self.root / "planner").write_bytes(ctx.encode(env))
        with patch.dict(os.environ, {"CREDENTIALS_DIRECTORY":str(self.root)}, clear=True), \
                patch.object(subprocess, "run", side_effect=AssertionError), \
                patch.object(planner, "project_digest", return_value="f"*64) as check:
            policy = dict(endpoint="https://different.invalid:8006/", files="d"*64, expires=4102444800)
            with self.assertRaises(ValueError):
                planner.execute(policy)
            check.assert_not_called()
            policy["endpoint"] = env["PROXMOX_VE_ENDPOINT"]
            with patch.object(ctx, "protected_bytes", return_value=b"changed"), self.assertRaises(ValueError):
                planner.execute(policy)
            self.assertEqual(check.call_args.args[0]["terraform.tfvars"], b"changed")


class ConfigFiles(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0 and Path("/pilot").exists(), "isolated root-owned fixture")
    def test_reject_unsafe_files_and_ancestors(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/pilot")))
        item = root / "config"
        item.write_bytes(b"{}")
        self.assertEqual(ctx.protected(item), {})
        link = root / "redirect"
        link.symlink_to(item)
        with self.assertRaises(ValueError):
            ctx.protected(link)
        os.link(item, root / "alias")
        with self.assertRaises(ValueError):
            ctx.protected(item)
        (root / "alias").unlink()
        item.chmod(0o666)
        with self.assertRaises(ValueError):
            ctx.protected(item)
        item.chmod(0o600)
        with self.assertRaises(ValueError):
            ctx.protected_bytes(item, 1)
        root.chmod(0o777)
        with self.assertRaises(ValueError):
            ctx.protected(item)

    @unittest.skipUnless(os.geteuid() == 0 and Path("/pilot").exists(), "isolated root-owned fixture")
    def test_signed_project_dispatch_from_protected_files(self):
        from crescendo import channel
        root = Path(self.enterContext(tempfile.TemporaryDirectory(dir="/pilot")))
        self.enterContext(patch.object(ctx, "BASE", root))
        self.enterContext(patch.object(planner, "ROOT", root / "terraform"))
        self.enterContext(patch.object(planner, "RELEASES", root / "releases.db"))
        self.enterContext(patch.object(planner, "BINARY", root / "fixture-terraform"))
        for name in ("site", "mac"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-f", str(root / name), "-N", ""], check=True)
        signer = pairing.public((root / "site.pub").read_text())
        mac = pairing.public((root / "mac.pub").read_text())
        row = dict(SITE, controls={"terraform_signer": signer})
        revision = ctx.digest(row)
        (root / "contexts").mkdir()
        (root / "contexts/blog.json").write_bytes(ctx.encode(row))
        binding = "a"*32
        (root / "authorized_keys").write_text(pairing.binding("blog", "view") + binding + '" ' + mac + ' ' + revision + '\n')
        planner.BINARY.write_bytes(b"synthetic")
        providers = planner.ROOT / ".terraform/providers"
        providers.mkdir(parents=True)
        (providers / "terraform-provider-proxmox_v0.111.1").write_bytes(b"synthetic")
        for name in planner.SOURCES:
            (planner.ROOT / name).write_bytes(b"fixture")
        policy = dict(context="blog", revision=revision, devices=["view"], project="dev",
                      pool="infra-lab", ids=[401], commit="c"*40, files=planner.project_digest(),
                      endpoint="https://lab.invalid:8006/", expires=int(time.time()) + 300, serial=1)
        def publish(key="site"):
            data = ctx.encode(policy)
            (root / "terraform.json").write_bytes(data)
            signed = subprocess.check_output(["ssh-keygen", "-Y", "sign", "-q", "-f", str(root / key),
                                               "-n", planner.RELEASE_NS], input=data)
            (root / "terraform.json.sig").write_bytes(signed)
        request = dict(context="blog", revision=revision, id=ID, method="terraform.project", v=1)
        def load():
            return channel.dispatch("planner", "pvem-bridge", dict(key="blog", device="view",
                                    request=request, enrollment=binding))
        publish("mac")
        with self.assertRaises(ValueError):
            load()
        publish()
        self.assertEqual(load()["digest"], ctx.digest(policy))
        policy["serial"] = 2
        publish()
        self.assertEqual(load()["digest"], ctx.digest(policy))
        policy["serial"] = 1
        publish()
        with self.assertRaises(ValueError):
            load()
        policy["serial"] = 3
        publish()
        (planner.ROOT / "terraform.tfvars").write_bytes(b"changed")
        with self.assertRaises(ValueError):
            load()
        (planner.ROOT / "terraform.tfvars").write_bytes(b"fixture")
        planner.BINARY.write_bytes(b"changed")
        with self.assertRaises(ValueError):
            load()
