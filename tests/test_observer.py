"""CW-04. Synthetic private ledger, policy, membership and runtime only."""
import datetime as dt
import os
import stat
import tempfile
import time
import unittest
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pve_maint as pm
from crescendo import context as ctx, observer as obs


class Observer(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.runtime = self.root / "run"
        self.cache = self.runtime / "blog.json"
        self.config = self.root / "observers/blog.json"
        self.context = self.root / "contexts/blog.json"
        self.ledger = pm.Ledger(self.root / "ledger")
        self.ledger.ensure()
        self.status = self.ledger.status_dir / "edge.json"
        for folder in (self.runtime, self.config.parent, self.context.parent):
            folder.mkdir()
            folder.chmod(0o750)
        self.row = dict(site="lab", workspace="client", environment="dev", stack="blog", change="CHG-7",
                        route=dict(kind="mesh", provider="netbird", host="ops.example.test", port=22),
                        node="edge", operators=[], expires=int(time.time()) + 600,
                        devices={"view": "read"}, provision=None)
        self.policy = dict(revision=ctx.digest(self.row), site_id=str(uuid.uuid4()),
                           reader="host", checks=["link"])
        self.members = dict(cluster=dict(name="lab", quorate=1), nodename="host",
                            nodelist={"host": dict(online=1), "edge": dict(online=1), "hidden": dict(online=1)})
        self.heartbeat = dict(node="edge", ts=pm.now_iso(), agent_version="2.9.0", signed_manifest=True)
        self.write(self.config, self.policy)
        self.write(self.context, self.row)
        self.write(self.status, self.heartbeat)
        self.request = str(uuid.uuid4())
        self.enterContext(patch.object(pm, "read_members", return_value=self.members))
        self.enterContext(patch.object(pm, "Ledger", return_value=self.ledger))
        self.enterContext(patch.object(ctx, "BASE", self.root))
        self.enterContext(patch.object(obs, "RUNTIME", self.runtime))
        # Simulate root ownership, trusted ancestors and the service's group,
        # retaining real file modes, types, link counts, sizes and contents.
        gid = self.runtime.stat().st_gid
        self.enterContext(patch.object(obs.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=gid)))
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        self.enterContext(patch.object(os, "getegid", return_value=gid))
        lstat = Path.lstat

        def synthetic(path):
            info = lstat(path)
            mode = info.st_mode if path.is_relative_to(self.root) else stat.S_IFDIR | 0o755
            return SimpleNamespace(st_uid=0, st_gid=info.st_gid, st_mode=mode, st_ino=info.st_ino, st_dev=info.st_dev,
                                   st_size=info.st_size, st_nlink=info.st_nlink)

        self.enterContext(patch.object(Path, "lstat", synthetic))

    def write(self, path, data):
        path.write_bytes(ctx.encode(data))
        path.chmod(0o640)

    def read(self):
        return obs.read("blog", self.row, self.request)

    def capture(self):
        obs.export("blog")
        return self.read()

    def test_projection_and_read_without_ledger(self):
        self.write(self.status, dict(self.heartbeat, errors=["private"], checks={
            "link": dict(ok=False, detail="private"), "hidden": dict(ok=False, fix="private")
        }))
        self.write(self.ledger.status_dir / "hidden.json", dict(node="hidden"))
        status = self.status.read_bytes()
        result = self.capture()
        self.assertEqual(self.status.read_bytes(), status)
        self.assertEqual(result["request_id"], self.request)
        self.assertEqual(result["site_id"], self.policy["site_id"])
        self.assertEqual(result["quorum"], "ok")
        self.assertEqual(result["rollout"], "idle")
        self.assertEqual(len(result["nodes"]), 1)
        node = result["nodes"][0]
        self.assertEqual((node["name"], node["health"], node["manifest"]), ("edge", "ALERT", "verified"))
        self.assertEqual(node["failed_checks"], ["link"])
        for term in ("private", "hidden", "operators", "devices", "route"):
            self.assertNotIn(term, str(result))
            self.assertNotIn(term.encode(), self.cache.read_bytes())
        self.assertEqual(self.cache.stat().st_mode & 0o777, 0o640)
        with patch.object(pm, "Ledger", side_effect=AssertionError):
            self.assertEqual(self.read(), result)

    def test_paired_channel_has_no_ledger_or_api_dependencies(self):
        from crescendo import channel

        expected = self.capture()
        request = dict(v=1, method="agent.snapshot", context="blog", id=self.request,
                       revision=ctx.digest(self.row))
        message = dict(key="blog", device="view", enrollment="bound", request=request)
        with (patch.object(channel.pairing, "current", return_value="bound"),
              patch.object(channel.pve, "Reader", side_effect=AssertionError),
              patch.object(pm, "Ledger", side_effect=AssertionError)):
            self.assertEqual(channel.dispatch("snapshot", "pvem-bridge", message), expected)
            with self.assertRaises(ValueError):
                channel.dispatch("snapshot", "pvem-bridge", dict(message, device="other"))

    def test_changed_publication_during_read(self):
        self.capture()
        original = obs._private

        def change_policy(path):
            sample = original(path)
            if path == self.cache:
                self.write(self.config, dict(self.policy, checks=[]))
            return sample

        with patch.object(obs, "_private", side_effect=change_policy), self.assertRaises(ValueError):
            self.read()

    def test_dashboard_health_precedence(self):
        now = dt.datetime.now(dt.timezone.utc)
        for fields, health in [
            ({}, "LIVE"), (dict(checks={"hidden": dict(ok=False)}), "ALERT"),
            (dict(node="hidden"), "INVALID"), (dict(agent_version="private"), "INVALID"),
            (dict(ts=(now - dt.timedelta(seconds=121)).isoformat()), "STALE"),
            (dict(ts=(now + dt.timedelta(seconds=90)).isoformat()), "INVALID"),
            (dict(simulated=True), "SIMULATED"), (dict(checks=[]), "INVALID"),
        ]:
            with self.subTest(health=health, fields=fields):
                self.write(self.status, dict(self.heartbeat, **fields))
                node = self.capture()["nodes"][0]
                self.assertEqual(node["health"], health)
                self.assertEqual(node["failed_checks"], [])
                self.assertEqual(node["manifest"], "verified" if health in obs.CURRENT else "unconfirmed")
        self.status.unlink()
        self.assertEqual(self.capture()["nodes"][0]["health"], "MISSING")
        self.members["nodelist"]["edge"]["online"] = 0
        self.assertEqual(self.capture()["nodes"][0]["health"], "OFFLINE")

    def test_rollout_validation(self):
        rollout = dict(id="test", status="paused", order=["edge"], gate="manual",
                       nodes={"edge": dict(state="failed", detail="private")}, options={})
        self.write(self.ledger.rollout_path, rollout)
        self.members["cluster"]["quorate"] = 0
        result = self.capture()
        self.assertEqual((result["quorum"], result["rollout"]), ("lost", "paused"))
        self.assertEqual(result["nodes"][0]["step"], "failed")
        self.assertEqual(result["nodes"][0]["health"], "ALERT")
        self.assertNotIn("private", str(result))
        rollout.update(order=["removed"], nodes={"removed": dict(state="pending")})
        self.write(self.ledger.rollout_path, rollout)
        result = self.capture()
        self.assertEqual(result["rollout"], "unavailable")
        self.assertIsNone(result["nodes"][0]["step"])

    def test_failed_capture_withdraws_previous_sample(self):
        self.capture()
        for item, key, value in [(self.members, "nodename", "hidden"),
                                 (self.members["cluster"], "name", "other")]:
            with patch.dict(item, {key: value}), self.assertRaises(ValueError):
                self.capture()
            self.assertFalse(self.cache.exists())
        self.capture()
        del self.members["nodelist"]["edge"]
        with self.assertRaises(ValueError):
            self.capture()
        self.assertFalse(self.cache.exists())

    def test_freshness_and_schema(self):
        self.capture()
        sample = ctx.decode(self.cache.read_bytes())
        for change in [dict(captured=int(time.time()) - 120), dict(captured=int(time.time()) + 90),
                       dict(node=dict(sample["node"], failed_checks=["private"])),
                       dict(node=dict(sample["node"], detail="private")),
                       dict(node=dict(sample["node"], name="other")),
                       dict(node=dict(sample["node"], age_seconds=119), captured=int(time.time()) - 3),
                       dict(scope="untrusted")]:
            self.write(self.cache, dict(sample, **change))
            with self.assertRaises(ValueError):
                self.read()

    def test_revocation_and_policy_binding(self):
        self.capture()
        self.write(self.config, dict(self.policy, checks=[]))
        with self.assertRaises(ValueError):
            self.read()
        self.write(self.config, self.policy)
        for change in [dict(route=dict(self.row["route"], port=2222)), dict(expires=0), dict(devices={})]:
            self.write(self.context, dict(self.row, **change))
            with self.assertRaises(ValueError):
                self.read()
        self.write(self.context, self.row)
        self.config.unlink()
        with self.assertRaises(FileNotFoundError):
            self.read()

    def test_private_files_and_invalid_records(self):
        self.status.write_text('{"node":"edge","node":"other"}')
        self.assertEqual(self.capture()["nodes"][0]["health"], "INVALID")
        for path in (self.config, self.cache, self.runtime):
            mode = stat.S_IMODE(path.stat().st_mode)
            path.chmod(0o777)
            with self.assertRaises(ValueError):
                self.read()
            path.chmod(mode)
        self.cache.unlink()
        self.cache.symlink_to(self.status)
        with self.assertRaises(ValueError):
            self.read()


if __name__ == "__main__":
    unittest.main()
