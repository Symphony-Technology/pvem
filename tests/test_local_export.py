"""No live inventory, pvesh, credentials or network. Real temporary files and reader."""
from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from crescendo import context as ctx, local_export as publisher, local_snapshot, site_discovery

NOW = 1800000000
GID = 713


class LocalExport(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.parent = root / "pvem-local"
        self.parent.mkdir()
        self.parent.chmod(0o711)
        self.runtime = self.parent / "reader"
        self.runtime.mkdir()
        self.runtime.chmod(0o750)
        self.snapshot = self.runtime / "snapshot.json"
        self.marker = root / "enabled"
        self.marker.write_bytes(b"1\n")
        self.marker.chmod(0o644)
        self.members = root / ".members"
        self.membership = dict(cluster=dict(name="lab", quorate=1), nodename="edge",
                               nodelist={"edge": {"online": 1}, "peer": {"online": 1}})
        self.members.write_bytes(ctx.encode(self.membership))
        self.policy = root / "contexts/inventory.json"
        self.policy.parent.mkdir()
        self.row = dict(site="lab", node="edge", workspace="desk", environment="test", stack="pve",
                        change="inventory", controls={"local": "pvem-host-v1"}, expires=NOW+300,
                        operators=[], provision=None, devices={"mac-read": "read"},
                        route=dict(kind="lan", provider="office", host="10.10.1.20", port=2222))
        self.policy.write_bytes(ctx.encode(self.row))
        self.enterContext(patch.object(ctx, "BASE", root))
        self.enterContext(patch.object(site_discovery, "MEMBERS", self.members))
        self.enterContext(patch.object(local_snapshot, "RUNTIME", self.runtime))
        self.enterContext(patch.object(publisher.sys, "platform", "linux"))
        self.enterContext(patch.object(publisher.sys, "argv", ["local_export.py"]))
        self.enterContext(patch.object(publisher.grp, "getgrnam", return_value=SimpleNamespace(gr_gid=GID)))
        self.clock = self.enterContext(patch.object(publisher.time, "time", return_value=NOW))
        self.uid = self.enterContext(patch.object(os, "geteuid", return_value=0))
        self.gid = self.enterContext(patch.object(os, "getegid", return_value=0))
        self.groups = self.enterContext(patch.object(os, "getgroups", return_value=[GID]))
        self.enterContext(patch("socket.socket", side_effect=AssertionError("no connections")))
        # Retain actual modes, bytes, sizes and device/inode checks.
        lstat, fstat = Path.lstat, os.fstat
        self.owners = {self.runtime.stat().st_ino: GID}

        def identity(st):
            fields = list(st)
            fields[4:6] = [0, self.owners.get(st.st_ino, 0)]
            return os.stat_result(fields)

        def assign(fd, uid, gid):
            self.assertEqual((uid, gid), (-1, GID))
            info = fstat(fd)
            self.assertNotEqual(info.st_ino, self.parent.stat().st_ino)
            self.owners[info.st_ino] = gid

        def metadata(path):
            self.assertTrue(path.is_relative_to(root) or path in root.parents)
            fields = list(identity(lstat(path)))
            if path in root.parents:
                fields[0] &= ~0o022
            return os.stat_result(fields)

        self.enterContext(patch.object(Path, "lstat", metadata))
        self.enterContext(patch.object(os, "fstat", side_effect=lambda fd: identity(fstat(fd))))
        self.chown = self.enterContext(patch.object(os, "fchown", side_effect=assign))
        self.status = dict(cpu=0.25, cpuinfo=dict(cpus=8), uptime=500, memory=dict(used=128, total=512),
                           unrelated="not-for-export")
        self.guests = [dict(node="edge", type="qemu", vmid=901, name="private-name", status="running"),
                       dict(node="peer", type="qemu", vmid=902, status="running"),
                       dict(node="edge", type="lxc", vmid=903, status="stopped")]
        # Explicit avail is a synthetic positive contract fixture. Stock
        # /cluster/resources normally omits it, covered separately below.
        self.store = dict(node="edge", type="storage", status="available", storage="pool",
                          maxdisk=1000, disk=600, avail=300, shared=0, path="private-path")
        self.stores = [self.store, dict(node="peer", type="storage", status="unknown")]
        self.spawn = self.enterContext(patch.object(subprocess, "Popen"))
        self.proc = self.spawn.return_value.__enter__.return_value
        self.proc.wait.return_value = self.proc.poll.return_value = 0
        self.ready = self.enterContext(patch.object(publisher.select, "select", return_value=([1], [], [])))
        self.on_storage = lambda: None

        def fake(args, **kwargs):
            self.assertEqual(os.getegid(), 0)
            self.assertEqual(kwargs, dict(shell=False, env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                                                            "LANG": "C", "LC_ALL": "C"},
                                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL))
            self.assertEqual(args[:3], ["/usr/bin/pvesh", "--noproxy", "get"])
            self.assertEqual(args[-2:], ["--output-format", "json"])
            query = tuple(args[3:-2])
            data = {("/nodes/edge/status",): self.status, ("/cluster/resources", "--type", "vm"): self.guests,
                    ("/cluster/resources", "--type", "storage"): self.stores}[query]
            if query[-1] == "storage":
                self.on_storage()
            self.proc.stdout = io.BytesIO(data if isinstance(data, bytes) else ctx.encode(data))
            return self.spawn.return_value

        self.spawn.side_effect = fake

    def test_root_ipc_and_private_reader_publication_across_activations(self):
        self.runtime.rmdir()
        self.owners.clear()
        publisher.export()
        self.assertEqual(self.chown.call_count, 2)
        self.assertEqual(self.parent.lstat().st_gid, 0)
        self.assertEqual(stat.S_IMODE(self.parent.stat().st_mode), 0o711)
        self.assertEqual(self.runtime.lstat().st_gid, GID)
        self.assertEqual(stat.S_IMODE(self.runtime.stat().st_mode), 0o750)
        self.assertEqual(self.snapshot.lstat().st_gid, GID)
        self.assertEqual(stat.S_IMODE(self.snapshot.stat().st_mode), 0o640)
        self.on_storage = lambda: self.assertEqual(local_snapshot.read(self.row, "fleet.read")["running"], 1)
        publisher.export()
        self.assertEqual(self.chown.call_count, 3)
        self.assertEqual(local_snapshot.read(self.row, "fleet.read")["running"], 1)
        self.snapshot.rename(self.parent / "snapshot.json")
        with self.assertRaises(ValueError):
            local_snapshot.read(self.row, "fleet.read")

    def test_upgrade_ignores_flat_snapshot_and_refuses_old_ipc_group(self):
        publisher.export()
        old = self.snapshot.rename(self.parent / "snapshot.json")
        original = old.read_bytes()
        self.runtime.rmdir()
        self.spawn.reset_mock()
        # The prior root:pvem-reader service failed pmxcfs authentication.
        self.gid.return_value = GID
        self.assertEqual(publisher.main(), 20)
        self.spawn.assert_not_called()
        self.gid.return_value = 0
        self.guests = []
        self.assertEqual(publisher.main(), 0)
        self.assertEqual(local_snapshot.read(self.row, "fleet.read")["visible_guests"], 0)
        self.assertEqual(old.read_bytes(), original)
        # Never forward pvesh's exit status as a PVEM code or reuse stale
        # inventory from either location on a later IPC failure.
        self.proc.wait.return_value = 107
        self.assertEqual(publisher.main(), 24)
        self.assertFalse(self.snapshot.exists())
        with self.assertRaises(ValueError):
            local_snapshot.read(self.row, "fleet.read")
        self.proc.wait.side_effect = [0, 107]
        self.assertEqual(publisher.main(), 26)
        self.assertFalse(self.snapshot.exists())

    def test_closed_schema_and_atomic_replacement_readable_by_the_real_reader(self):
        with self.assertRaises(FileNotFoundError):
            self.snapshot.stat()
        self.assertEqual(publisher.main(), 0)
        self.assertEqual(self.spawn.call_count, 3)
        expected = dict(cpu=0.25, maxcpu=8, uptime=500, mem=128, maxmem=512)
        self.assertEqual(local_snapshot.read(self.row, "fleet.read"),
                         dict(observed_at=NOW, node=expected, online=1, quorate=1, visible_guests=2, running=1))
        self.assertEqual(local_snapshot.read(self.row, "fleet.capacity")["storage"],
                         [dict(storage="pool", total=1000, used=600, avail=300, shared=0)])
        self.assertEqual(stat.S_IMODE(self.snapshot.stat().st_mode), 0o640)
        before = self.snapshot.read_bytes()
        for field in (b"peer", b"private", b"vmid", b"not-for-export", b"route", b"workspace"):
            self.assertNotIn(field, before)
        with self.snapshot.open("rb") as previous:
            self.clock.return_value += 30
            publisher.export()
            self.assertEqual(previous.read(), before)
            self.assertFalse(os.path.samestat(os.fstat(previous.fileno()), self.snapshot.stat()))
        self.assertEqual(list(self.runtime.iterdir()), [self.snapshot])

    def test_pending_snapshot_cannot_satisfy_approved_mac_revision(self):
        template = dict(self.row, **dict.fromkeys(ctx.SCOPE))
        self.policy.write_bytes(ctx.encode(template))
        marker = ctx.SCOPE_PREFIX + ctx.digest(template) + " " + "a"*64
        keys = ctx.BASE / "authorized_keys"
        keys.write_text(marker + "\n")
        publisher.export()
        self.assertEqual(ctx.decode(self.snapshot.read_bytes())["revision"], ctx.digest(template))
        with self.assertRaises(ValueError):
            local_snapshot.read(template, "fleet.read")
        self.assertEqual(local_snapshot.read(template, "fleet.read", allow_unbound=True)["running"], 1)
        keys.write_text(marker + " desk test pve\n")
        approved = ctx.context("inventory")
        with self.assertRaises(ValueError):
            local_snapshot.read(approved, "fleet.read")
        publisher.export()
        self.assertEqual(local_snapshot.read(approved, "fleet.read")["running"], 1)
        self.assertEqual(ctx.decode(self.snapshot.read_bytes())["revision"], ctx.digest(approved))

    def test_standard_cache_missing_available_or_other_partial_data_never_estimated(self):
        publisher.export()
        typical = {k: v for k, v in self.store.items() if k != "avail"}
        for entries in ([typical], [], [dict(self.store, status="unknown")], [dict(self.store, avail=401)],
                        [self.store, self.store], [self.store, dict(typical, storage="other")], b"not-json"):
            self.stores = entries
            publisher.export()
            self.assertIsNone(ctx.decode(self.snapshot.read_bytes())["capacity"])
            self.assertEqual(local_snapshot.read(self.row, "fleet.read")["running"], 1)
            with self.assertRaises(ValueError):
                local_snapshot.read(self.row, "fleet.capacity")

    def test_legacy_mixed_and_wrong_scopes_cannot_start_a_command(self):
        for changes in (dict(controls={"api": "a"*64}), dict(controls={"local": "pvem-host-v1", "api": "b"*64}),
                        dict(controls={}), dict(node="peer"), dict(site="other"), dict(node="../peer"),
                        dict(devices={"mac-read": "propose"}), dict(operators=["human"]), dict(expires=NOW),
                        dict(change="other"), dict(provision={})):
            self.policy.write_bytes(ctx.encode(dict(self.row, **changes)))
            self.snapshot.write_bytes(b"old")
            self.assertEqual(publisher.main(), 23 if changes.get("node") == "peer" or "site" in changes else 22)
            self.assertFalse(self.snapshot.exists())
        self.spawn.assert_not_called()

    def test_disable_and_membership_or_revision_change_during_collection_invalidate(self):
        for action in (lambda: self.marker.unlink(),
                       lambda: self.members.write_bytes(ctx.encode(dict(self.membership, nodename="peer"))),
                       lambda: self.members.write_bytes(ctx.encode(dict(self.membership, cluster=dict(name="other")))),
                       lambda: self.policy.write_bytes(ctx.encode(dict(self.row, workspace="different"))),
                       lambda: setattr(self.clock, "return_value", NOW+120)):
            self.marker.write_bytes(b"1\n")
            self.marker.chmod(0o644)
            self.members.write_bytes(ctx.encode(self.membership))
            self.policy.write_bytes(ctx.encode(self.row))
            self.snapshot.write_bytes(b"old")
            self.on_storage = action
            self.assertEqual(publisher.main(), 28)
            self.assertEqual(list(self.runtime.iterdir()), [])

    def test_lost_quorum_disables_capacity_without_faking_health(self):
        self.membership["cluster"]["quorate"] = 0
        self.members.write_bytes(ctx.encode(self.membership))
        publisher.export()
        self.assertEqual(self.spawn.call_count, 2)
        self.assertEqual(local_snapshot.read(self.row, "fleet.read")["quorate"], 0)
        self.assertIsNone(ctx.decode(self.snapshot.read_bytes())["capacity"])

    def test_unknown_guest_state_and_command_error_clear_previous_publication(self):
        publisher.export()
        self.guests[0]["status"] = "unknown"
        self.assertEqual(publisher.main(), 27)
        self.assertFalse(self.snapshot.exists())
        self.guests[0]["status"] = "running"
        publisher.export()
        self.proc.wait.return_value = 1
        self.assertEqual(publisher.main(), 24)
        self.assertFalse(self.snapshot.exists())

    def test_publish_failure_discards_staging_and_previous_publication(self):
        publisher.export()
        with patch.object(os, "replace", side_effect=OSError("fixture")):
            self.assertEqual(publisher.main(), 29)
        self.assertEqual(list(self.runtime.iterdir()), [])

    def test_bounded_and_failed_reads_never_reuse_old_data(self):
        for status in (dict(self.status, cpu=True), dict(self.status, node="peer"), b"{}{}",
                       b'{"cpu":1,"cpu":0}', b" "*(publisher._LIMIT+1)):
            self.status = status
            self.snapshot.write_bytes(b"old")
            self.assertEqual(publisher.main(), 24 if isinstance(status, bytes) else 25)
            self.assertFalse(self.snapshot.exists())
        self.ready.return_value = ([], [], [])
        self.proc.poll.return_value = None
        self.assertEqual(publisher.main(), 24)
        self.proc.kill.assert_called_once_with()

    def test_no_arguments_no_unprivileged_export_no_unsafe_directory(self):
        with patch.object(publisher.sys, "argv", ["local_export.py", "peer"]):
            self.assertEqual(publisher.main(), 20)
        self.uid.return_value = 1001
        self.assertEqual(publisher.main(), 20)
        self.uid.return_value = 0
        self.gid.return_value = GID
        self.assertEqual(publisher.main(), 20)
        self.gid.return_value = 0
        self.groups.return_value = []
        self.assertEqual(publisher.main(), 20)
        self.groups.return_value = [GID]
        self.parent.chmod(0o755)
        self.assertEqual(publisher.main(), 21)
        self.parent.chmod(0o711)
        self.owners[self.runtime.stat().st_ino] = 0
        self.assertEqual(publisher.main(), 21)
        self.owners[self.runtime.stat().st_ino] = GID
        self.runtime.chmod(0o770)
        self.assertEqual(publisher.main(), 21)
        self.runtime.chmod(0o750)
        self.marker.unlink()
        self.assertEqual(publisher.main(), 22)
        self.spawn.assert_not_called()

    def test_fixed_exit_codes_without_stderr_or_guest_data(self):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(out):
            self.guests = b"private guest detail"
            self.assertEqual(publisher.main(), 26)
            self.guests = []
            self.chown.side_effect = PermissionError("private file name")
            self.assertEqual(publisher.main(), 29)
            self.assertFalse(self.snapshot.exists())
            self.runtime.rmdir()
            self.assertEqual(publisher.main(), 21)
            self.assertFalse(self.runtime.exists())
        self.assertEqual(out.getvalue(), "")
