"""Disposable, tokenless inventory snapshots. No service account or PVE calls."""
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from crescendo import context as ctx, local_snapshot as reader

NOW = 1800000000
GID = 712
READ = "fleet.read"
CAPACITY = "fleet.capacity"


class LocalSnapshot(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.runtime = self.root / "pvem-local"
        self.runtime.mkdir()
        self.runtime.chmod(0o750)
        self.path = self.runtime / "snapshot.json"
        self.row = dict(site="fixture", node="edge", environment="dev", workspace="test", stack="lab",
                        change="inventory", devices={"mac-read": "read"}, operators=[], provision=None,
                        controls={"local": "pvem-host-v1"}, expires=NOW+800,
                        route=dict(kind="lan", provider="lab", host="10.10.2.4", port=2222))
        self.node = dict(cpu=0.2, maxcpu=8, mem=1024, maxmem=4096, uptime=10)
        self.inventory = dict(observed_at=NOW-2, quorate=1, online=1, node=self.node, visible_guests=3, running=1)
        self.capacity = dict(observed_at=NOW-1, site="fixture", node="edge", quorate=1, online=1, cpu=0.3,
                             maxcpu=8, mem=1024, maxmem=4096,
                             storage=[dict(storage="local", total=4000, used=500, avail=3000, shared=0)])
        self.sample = dict(revision=ctx.digest(self.row), inventory=self.inventory, capacity=self.capacity)
        self.publish(self.sample)
        self.enterContext(patch.object(reader, "RUNTIME", self.runtime))
        self.clock = self.enterContext(patch.object(reader.time, "time", return_value=NOW))
        self.group = self.enterContext(patch.object(reader.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=GID)))
        self.enterContext(patch("subprocess.Popen", side_effect=AssertionError("No local commands")))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("No connections")))

        # Keep actual modes, links, sizes, contents and inode comparisons.
        # Only ownership and writable ancestors above the fixture are simulated.
        lstat = Path.lstat
        self.owners = {}

        def metadata(path):
            self.assertTrue(path.is_relative_to(self.root) or path in self.root.parents)
            values = list(lstat(path))
            values[4], values[5] = self.owners.get(path, (0, GID))
            if path in self.root.parents:
                values[0] &= ~0o022
            return os.stat_result(values)

        self.enterContext(patch.object(Path, "lstat", metadata))

    def publish(self, value):
        self.path.write_bytes(ctx.encode(value))
        self.path.chmod(0o640)

    def denied(self, row=None):
        for method in (READ, CAPACITY):
            with self.assertRaises(ValueError):
                reader.read(self.row if row is None else row, method)

    def test_same_wire_shapes_and_original_times(self):
        before = self.path.read_bytes()
        self.assertEqual(reader.read(self.row, READ), self.inventory)
        self.assertEqual(reader.read(self.row, CAPACITY), self.capacity)
        self.group.assert_called_with("pvem-reader")
        self.clock.return_value = NOW+117.99
        self.assertEqual(reader.read(self.row, READ)["observed_at"], NOW-2)
        self.clock.return_value = NOW+118
        self.denied()
        self.assertEqual(self.path.read_bytes(), before)

    def test_unavailable_capacity_does_not_invent_metrics(self):
        for flags in (dict(online=0), dict(quorate=0), {}):
            inventory = dict(self.inventory, **flags)
            self.publish(dict(self.sample, inventory=inventory, capacity=None))
            self.assertEqual(reader.read(self.row, READ), inventory)
            with self.assertRaises(ValueError):
                reader.read(self.row, CAPACITY)
        self.publish(dict(self.sample, inventory=dict(self.inventory, online=0)))
        self.denied()

    def test_wrong_mode_or_method_does_not_touch_snapshot(self):
        with patch.object(reader, "_snapshot", side_effect=AssertionError("No read")):
            for change in (dict(controls={"api": "a"*64}), dict(controls={}),
                           dict(controls={"api": "a"*64, "local": "pvem-host-v1"}),
                           dict(controls={"local": "unknown"}), dict(devices={"other": "read"}),
                           dict(devices={"mac-read": "propose"}), dict(devices={"mac-read": "session"}),
                           dict(operators=["operator"]), dict(provision={}), dict(expires=NOW),
                           dict(expires=True), dict(route=None), dict(site="bad label"), dict(extra=True)):
                self.denied(dict(self.row, **change))
            for method in ("agent.logs", "agent.snapshot", "session.list", "fleet.read ", None):
                with self.assertRaises(ValueError):
                    reader.read(self.row, method)

    def test_scope_revision_is_not_interchangeable(self):
        for name in ("node", "site", "workspace", "environment", "stack", "change"):
            self.denied(dict(self.row, **{name: "other"}))
        self.denied(dict(self.row, route=dict(self.row["route"], port=2223)))
        self.denied(dict(self.row, expires=NOW+801))
        for data in ([], {}, dict(self.sample, revision="0"*64), dict(self.sample, extra={}),
                     dict(self.sample, inventory=None), dict(self.sample, capacity=False),
                     dict(self.sample, capacity=dict(self.capacity, node="other")),
                     dict(self.sample, capacity=dict(self.capacity, site="other")),
                     dict(self.sample, capacity=dict(self.capacity, observed_at=NOW-120)),
                     dict(self.sample, capacity=dict(self.capacity, observed_at=NOW+1)),
                     dict(self.sample, capacity=dict(self.capacity, storage=[])),
                     dict(self.sample, inventory=dict(self.inventory, extra=0))):
            self.publish(data)
            self.denied()

    def test_inventory_schema_integer_ranges_and_finite_values(self):
        def rejects(result):
            with self.assertRaises(ValueError):
                reader.validate(result, self.row, READ, NOW)
        for key in self.inventory:
            rejects({name: value for name, value in self.inventory.items() if name != key})
        for name, values in {
                "observed_at": [True, 0, float(NOW), NOW+1, NOW-120],
                "visible_guests": [-1, 0, 3.0, True, 2**63], "running": [4, -1, True, 1.0],
                "online": [2, True, 1.0], "quorate": [-1, False, "1"],
                "node": ["edge", {}, dict(self.node, extra=0)]}.items():
            for value in values:
                rejects(dict(self.inventory, **{name: value}))
        for name in self.node:
            bad = [True, None, -1, float("inf"), float("nan"), 2**63]
            bad += [1.01] if name == "cpu" else [1.0]
            if name in ("maxcpu", "maxmem"):
                bad.append(0)
            for value in bad:
                rejects(dict(self.inventory, node=dict(self.node, **{name: value})))
        rejects(dict(self.inventory, node=dict(self.node, mem=4097)))
        for now in (None, True, float("nan"), NOW+800):
            with self.assertRaises(ValueError):
                reader.validate(self.inventory, self.row, READ, now)

    def test_duplicate_fields_corruption_and_size_bound(self):
        raw = ctx.encode(self.sample)
        for bad in (raw[:-1], b"\xff", b'{"revision":"other",' + raw[1:], raw + b" "*8192,
                    raw.replace(b'"cpu":0.2', b'"cpu":1e400'), b"["*1200 + b"]"*1200):
            self.path.write_bytes(bad)
            self.denied()
        self.path.unlink()
        self.denied()

    def test_ownership_group_and_permissions(self):
        for path, mode, wrong in ((self.path, 0o640, (0o644, 0o660, 0o600)),
                                  (self.runtime, 0o750, (0o755, 0o770, 0o700)),
                                  (self.root, 0o700, (0o777,))):
            for value in wrong:
                path.chmod(value)
                self.denied()
            path.chmod(mode)
            self.owners[path] = (500, GID)
            self.denied()
            if path != self.root:
                self.owners[path] = (0, GID+1)
                self.denied()
            del self.owners[path]
        self.group.side_effect = KeyError()
        self.denied()

    def test_reject_aliases_and_special_files(self):
        other = self.root / "other"
        os.link(self.path, other)
        self.denied()
        self.path.unlink()
        self.path.symlink_to(other)
        self.denied()
        self.path.unlink()
        os.mkfifo(self.path, 0o640)
        self.denied()
        self.path.unlink()
        other.rename(self.path)
        moved = self.root / "moved"
        self.runtime.rename(moved)
        self.runtime.symlink_to(moved)
        self.denied()

    def test_refuse_replacement_or_expiry_during_read(self):
        protected = ctx.protected_bytes

        def replace(*args):
            raw = protected(*args)
            changed = self.root / "new"
            changed.write_bytes(raw)
            changed.chmod(0o640)
            changed.replace(self.path)
            return raw

        with patch.object(ctx, "protected_bytes", side_effect=replace):
            self.denied()
        self.clock.side_effect = [NOW, NOW+800]
        with self.assertRaises(ValueError):
            reader.read(self.row, READ)


if __name__ == "__main__":
    unittest.main()
