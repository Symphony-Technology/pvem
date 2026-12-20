"""Standalone nodes, quorate clusters and clusters without quorum. Synthetic membership only:
no /etc/pve, no pvecm, no SSH, nothing is rebooted or upgraded."""
import argparse
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from subprocess import CompletedProcess
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import bootstrap as b
import pve_maint as pm
import pvem_maintenance as gates
import pve_maint_agent as agent
import pvem_cli as cli
import pvem_dashboard as ui

STANDALONE = {"nodename": "pve-solo", "version": 3}
TWO_NODES = {"nodename": "pve-a", "version": 9,
             "cluster": {"name": "lab", "version": 2, "nodes": 2, "quorate": 1},
             "nodelist": {"pve-a": {"id": 1, "online": 1, "ip": "10.10.0.1"},
                          "pve-b": {"id": 2, "online": 1, "ip": "10.10.0.2"}}}
THREE_NODES = {"nodename": "pve-a", "version": 9,
               "cluster": {"name": "lab", "version": 3, "nodes": 3, "quorate": 1},
               "nodelist": {f"pve-{n}": {"id": i, "online": 1, "ip": f"10.10.0.{i}"}
                            for i, n in enumerate("abc", 1)}}


def pvecm(quorate, expected, total, quorum):
    return CompletedProcess([], 0, f"Quorum information\n------------------\nQuorate:          {quorate}\n\n"
                                   f"Votequorum information\n----------------------\nExpected votes:   {expected}\n"
                                   f"Highest expected: {expected}\nTotal votes:      {total}\nQuorum:           {quorum}\n", "")


NOT_A_CLUSTER = CompletedProcess([], 2, "", "Error: Corosync config '/etc/pve/corosync.conf' does not exist - "
                                            "is this node part of a cluster?\n")


class Topology(unittest.TestCase):
    """Writes a .members file and corosync configs into a temp dir and points pve_maint at them."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.members = self.root / ".members"
        self.corosync = self.root / "corosync.conf"
        self.enterContext(patch.object(pm, "MEMBERS_PATH", self.members))
        self.enterContext(patch.object(pm, "COROSYNC_CONFIGS", (self.corosync, self.root / "local-corosync.conf")))
        self.enterContext(patch.object(pm, "node_address", return_value="10.10.9.5"))
        self.sh = self.enterContext(patch.object(pm, "sh", return_value=NOT_A_CLUSTER))
        self.enterContext(patch.object(pm.out, "logfile", None))
        self.enterContext(patch.object(gates, "CONFIG", self.root / "maintenance.yml"))

    def use(self, members, quorum=None):
        self.members.write_text(json.dumps(members))
        if "cluster" in members or "nodelist" in members:
            self.corosync.write_text("totem {}\n")
        else:
            self.corosync.unlink(missing_ok=True)
        if quorum is not None:
            self.sh.return_value = quorum

    def no_quorum(self):
        m = json.loads(json.dumps(TWO_NODES))
        m["cluster"]["quorate"] = 0
        m["nodelist"]["pve-b"]["online"] = 0
        self.use(m, pvecm("No", 2, 1, 2))

    def cfg(self, **kw):
        return dict(pm.DEFAULTS, checks=[], log_patterns=[], **kw)

    # ------------------------------------------------------------ detection
    def test_standalone_node_is_a_one_node_cluster_that_is_always_quorate(self):
        self.use(STANDALONE)
        m = pm.read_members()
        self.assertTrue(m["standalone"])
        self.assertEqual(m["nodelist"], {"pve-solo": {"id": 1, "online": 1, "ip": "10.10.9.5"}})
        c = pm.discover()
        self.assertTrue(c.standalone)
        self.assertEqual(list(c.nodes), ["pve-solo"])
        self.assertTrue(c.nodes["pve-solo"].local and c.nodes["pve-solo"].online)
        q = pm.quorum_info()
        self.assertTrue(q["quorate"] and q["standalone"])
        self.sh.assert_not_called()  # pvecm status fails on a standalone node; it is never asked
        self.assertEqual(pm.topology(q), pm.STANDALONE)
        self.assertEqual(pm.online_map(), {"pve-solo": True})

    def test_quorate_cluster_unchanged(self):
        self.use(TWO_NODES, pvecm("Yes", 2, 2, 2))
        self.assertNotIn("standalone", pm.read_members())
        c = pm.discover()
        self.assertFalse(c.standalone)
        self.assertEqual(sorted(c.nodes), ["pve-a", "pve-b"])
        q = pm.quorum_info()
        self.assertEqual((q["quorate"], q["expected"], q["total"], q["quorum"], q["standalone"]), (True, 2, 2, 2, False))
        self.assertEqual(pm.topology(q), pm.QUORATE)
        pm.require_quorum("test", q)

    def test_cluster_without_quorum(self):
        self.no_quorum()
        q = pm.quorum_info()
        self.assertFalse(q["quorate"])
        self.assertEqual(pm.topology(q), pm.NO_QUORUM)
        with self.assertRaises(pm.Abort) as e:
            pm.require_quorum("reboot", q)
        msg = str(e.exception)
        for part in ("not quorate", "1/2 votes", "read-only", "never lowers expected votes"):
            self.assertIn(part, msg)

    def test_cluster_node_with_empty_membership_is_never_taken_for_standalone(self):
        # early boot / corosync down: pmxcfs lists nothing, but the corosync config exists
        self.use(STANDALONE)
        self.corosync.write_text("totem {}\n")
        self.assertNotIn("standalone", pm.read_members())
        q = pm.quorum_info()
        self.assertFalse(q["quorate"])
        self.assertEqual(pm.topology(q), pm.NO_QUORUM)
        (self.root / "local-corosync.conf").write_text("totem {}\n")
        self.corosync.unlink()
        self.assertNotIn("standalone", pm.read_members())

    def test_cli_cluster_lists_the_standalone_node(self):
        self.use(STANDALONE)
        with patch.object(cli, "MEMBERS", self.members), \
                patch.object(cli, "COROSYNC_CONFIGS", pm.COROSYNC_CONFIGS):
            c = cli.Cluster()
            self.assertEqual((c.name, c.nodes, c.online), ("standalone", ["pve-solo"], {"pve-solo"}))
            self.use(TWO_NODES)
            c = cli.Cluster()
            self.assertEqual((c.name, c.nodes), ("lab", ["pve-a", "pve-b"]))

    # ------------------------------------------------------------ reboots
    def test_reboot_safety_per_topology(self):
        cfg = self.cfg()
        self.use(STANDALONE)
        ok, why = pm.quorum_safe_without(pm.discover(), "pve-solo", cfg)
        self.assertTrue(ok)
        self.assertIn("standalone", why)
        self.use(THREE_NODES, pvecm("Yes", 3, 3, 2))
        self.assertEqual(pm.quorum_safe_without(pm.discover(), "pve-a", cfg)[0], True)
        self.use(TWO_NODES, pvecm("Yes", 2, 2, 2))  # two nodes without a QDevice: one alone is no quorum
        self.assertEqual(pm.quorum_safe_without(pm.discover(), "pve-a", cfg),
                         (False, "only 1 other node(s) online, quorum needs 2"))
        self.no_quorum()
        self.assertEqual(pm.quorum_safe_without(pm.discover(), "pve-a", cfg),
                         (False, "cluster is not quorate right now"))

    def test_migration_needs_a_second_node(self):
        self.use(STANDALONE)
        solo = pm.discover()
        pm.check_migration(self.cfg(), solo)
        pm.check_migration(self.cfg(guest_action="leave"), solo)
        with self.assertRaisesRegex(pm.Abort, "standalone node"):
            pm.check_migration(self.cfg(guest_action="migrate", migrate_target="pve-b"), solo)
        self.use(TWO_NODES, pvecm("Yes", 2, 2, 2))
        pm.check_migration(self.cfg(guest_action="migrate", migrate_target="pve-b"), pm.discover())

    def test_health_check_skips_corosync_only_on_a_standalone_node(self):
        for members, quorum, expect_corosync in ((STANDALONE, None, False), (THREE_NODES, pvecm("Yes", 3, 3, 2), True)):
            self.use(members, quorum)
            cluster = pm.discover()
            runner = pm.Runner(self.cfg(), cluster)
            node = cluster.nodes[cluster.local]
            with patch.object(runner, "run", return_value=CompletedProcess([], 0, "6.8.12-4-pve\nactive\n", "")) as run:
                self.assertTrue(pm.node_healthy(runner, node, "6.8.12-4-pve"))
            self.assertEqual("corosync" in run.call_args.args[1], expect_corosync)

    # ------------------------------------------------------------ gated writes
    def test_upgrade_gate(self):
        self.use(STANDALONE)
        pm.upgrade_quorum_gate(self.cfg())
        self.no_quorum()
        with self.assertRaisesRegex(pm.Abort, "--allow-no-quorum"):
            pm.upgrade_quorum_gate(self.cfg())
        with redirect_stdout(io.StringIO()) as out:
            pm.upgrade_quorum_gate(self.cfg(dry_run=True))
            pm.upgrade_quorum_gate(self.cfg(allow_no_quorum=True))
        self.assertIn("no node will be rebooted", out.getvalue())
        args = pm.parse_args(["upgrade", "--allow-no-quorum"])
        self.assertTrue(args.allow_no_quorum)

    def test_rollout_writes_refused_without_quorum_before_touching_the_ledger(self):
        self.no_quorum()
        cluster = pm.discover()
        ledger = Mock(on_pmxcfs=True)
        ledger.statuses.return_value = {}
        with patch.object(pm, "Ledger", return_value=ledger):
            for action in ("start", "pause", "resume", "abort"):
                args = argparse.Namespace(ledger_dir=None, action=action, target=None, gate="manual", force=False)
                with self.assertRaisesRegex(pm.Abort, f"rollout {action} refused: the cluster is not quorate"):
                    pm.cmd_rollout(self.cfg(assume_yes=True), cluster, pm.Runner(self.cfg(), cluster), args, "root")
        ledger.lock.assert_not_called()
        ledger.write_rollout.assert_not_called()

    def test_ledger_lock_explains_a_read_only_pmxcfs(self):
        ledger = pm.Ledger(self.root / "ledger")
        ledger.on_pmxcfs = True
        with patch.object(Path, "mkdir", side_effect=PermissionError(13, "Permission denied")):
            with self.assertRaisesRegex(pm.Abort, "read-only while the cluster is not quorate"):
                with ledger.lock():
                    self.fail("lock taken")

    def test_setup_preview_runs_without_quorum_but_apply_refuses(self):
        self.no_quorum()
        quiet = Mock()
        quiet.return_value.rollout_path.exists.return_value = False
        with patch.object(b.pm, "Ledger", quiet), redirect_stdout(io.StringIO()) as out:
            b.guard(apply=False)
            with self.assertRaisesRegex(pm.Abort, "PVEM setup refused"):
                b.guard()
        self.assertIn("Preview only", out.getvalue())
        self.use(STANDALONE)
        with patch.object(b.pm, "Ledger", quiet):
            b.guard()

    def test_topology_command(self):
        for members, quorum, rc, text in ((STANDALONE, None, 0, "standalone node pve-solo"),
                                          (TWO_NODES, pvecm("Yes", 2, 2, 2), 0, "cluster lab: quorate"),
                                          (None, None, 1, "never runs 'pvecm expected'")):
            if members is None:
                self.no_quorum()
            else:
                self.use(members, quorum)
            with redirect_stdout(io.StringIO()) as out:
                self.assertEqual(pm.cmd_topology(pm.discover()), rc)
            self.assertIn(text, out.getvalue())

    def test_dashboard_summary(self):
        self.use(STANDALONE)
        with patch.object(pm, "Ledger") as ledger, patch.object(ui.ai, "load_conf", return_value={}):
            ledger.return_value.statuses.return_value = {}
            ledger.return_value.read_rollout.return_value = None
            snap = ui.Snapshot()
        self.assertTrue(snap.summary.startswith("Standalone node   Online 1/1"))
        self.assertEqual(snap.quorum, "OK")

    # ------------------------------------------------------------ agent
    def agent(self, node):
        cfg = dict(agent.AGENT_DEFAULTS, ledger_dir=str(self.root / "ledger"), state_dir=str(self.root / "state"),
                   require_manifest=False)
        self.enterContext(patch.object(agent, "AI_POLICY", self.root / "no-ai-policy"))
        a = agent.Agent(cfg, simulate=True, node_name=node)
        a.ledger.ensure()
        return a

    def rollout(self, a, order):
        now = pm.now_iso()
        r = {"id": "20261219-000000-abc123", "created": now, "created_by": "operator:root@test", "status": "active",
             "gate": "auto", "order": order, "options": dict(pm.ROLLOUT_OPTIONS, settle_seconds=0), "history": [],
             "nodes": {n: {"state": "pending", "since": now} for n in order}}
        pm.validate_rollout(r, set(order))
        a.ledger.write_rollout(r)

    def test_agent_runs_a_one_node_rollout_on_a_standalone_node(self):
        self.use(STANDALONE)
        a = self.agent(None)
        self.assertEqual(a.node, "pve-solo")
        self.rollout(a, ["pve-solo"])
        with patch.object(pm, "upgrade_node", return_value=True), \
                patch.object(pm, "node_facts", return_value={"needs_reboot": False, "kernel": "6.8.12-4-pve"}), \
                patch.object(pm, "node_healthy", return_value=True), \
                patch.object(pm, "guests_on", return_value=[]), redirect_stdout(io.StringIO()):
            self.assertEqual(a.rollout_step(), "rebooting")  # a simulation always takes the reboot path
            self.assertEqual(a.rollout_step(), "signed-off")
        self.assertIsNone(a.ledger.read_rollout())
        archived = json.loads(next(a.ledger.archive_dir.glob("rollout-*.json")).read_text())
        self.assertEqual(archived["status"], "done")
        self.assertEqual(archived["history"][0]["event"], "turn started (standalone node, no cluster quorum to keep)")

    def test_agent_reboot_gate_failure_halts_rollout_before_signoff(self):
        self.use(STANDALONE)
        a = self.agent(None)
        self.rollout(a, ["pve-solo"])
        plan = gates.Plan(gates.parse((ROOT / "maintenance.example.yml").read_bytes()), "policy")
        with patch.object(gates, "load", return_value=plan), patch.object(pm, "upgrade_node", return_value=True), \
                patch.object(pm, "node_facts", return_value={"needs_reboot": True}), \
                patch.object(pm, "node_healthy", return_value=True), patch.object(pm, "guests_on", return_value=[]), \
                patch.object(gates.Plan, "run", side_effect=[None, gates.Refused("blocked"), None]) as run, \
                redirect_stdout(io.StringIO()):
            self.assertEqual(a.rollout_step(), "rebooting")
            self.assertEqual(a.rollout_step(), "failed")
            self.assertEqual([c.args[0] for c in run.call_args_list], ["before_reboot", "after_reboot"])
            r = a.ledger.read_rollout()
            self.assertEqual(r["status"], "halted")
            self.assertEqual(r["nodes"]["pve-solo"]["state"], "failed")
            self.assertIn("blocked", r["nodes"]["pve-solo"]["error"])
            retry = pm.parse_args(["rollout", "retry", "pve-solo", "--ledger-dir", str(self.root / "ledger")])
            self.assertEqual(pm.cmd_rollout(self.cfg(), pm.discover(), Mock(), retry, "root"), 0)
            self.assertEqual(a.ledger.read_rollout()["nodes"]["pve-solo"]["state"], "verifying")
            self.assertEqual(a.rollout_step(), "signed-off")
            self.assertEqual([c.args[0] for c in run.call_args_list], ["before_reboot", "after_reboot", "after_reboot"])

    def test_agent_waits_without_quorum_and_records_nothing(self):
        self.no_quorum()
        a = self.agent("pve-a")
        self.rollout(a, ["pve-a", "pve-b"])
        before = a.ledger.rollout_path.read_text()
        with patch.object(pm, "upgrade_node") as upgrade, redirect_stdout(io.StringIO()):
            self.assertEqual(a.rollout_step(), "waiting: cluster is not quorate right now")
        upgrade.assert_not_called()
        self.assertEqual(a.ledger.rollout_path.read_text(), before)


if __name__ == "__main__":
    unittest.main()
