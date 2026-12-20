"""Offline hook tests. No live package, cluster, VM, credential or systemd access."""
from contextlib import redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pve_maint as pm
import pvem_maintenance as gates
import pvem_maintenance_review as review

EXAMPLE = (ROOT / "maintenance.example.yml").read_bytes()
KUBE = b"""version: 1
hooks:
  - id: check-1
    type: kubernetes_ready
    kubeconfig: lab.conf
    phase: before_upgrade
    timeout: 31
"""
APT = "Inst package [1] (2 vendor)\nConf package (2 vendor)\n"


def result(stdout="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout, "")


class Maintenance(unittest.TestCase):
    def setUp(self):
        self.log = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(pm.out, "logfile", None))
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.config = self.directory / "maintenance.yml"
        self.enterContext(patch.object(gates, "CONFIG", self.config))
        self.commands = self.enterContext(patch.object(subprocess, "run", return_value=result()))
        self.node = pm.Node("lab-01", "192.0.2.1", 1, True, False)
        self.runner = Mock()
        self.runner.act.return_value = result()
        self.cfg = dict(pm.DEFAULTS, assume_yes=True, reboot="always", state_dir=str(self.directory))
        self.cluster = pm.Cluster("lab", self.node.name, {self.node.name: self.node})
        self.enterContext(patch.object(pm, "RESUME_UNIT", self.directory / "unit"))
        self.enterContext(patch.object(pm, "node_facts", return_value={"needs_reboot": True}))
        self.quorum = self.enterContext(patch.object(pm, "upgrade_quorum_gate"))
        self.reboot_ok = self.enterContext(patch.object(pm, "quorum_safe_without", return_value=(True, "yes")))

    def plan(self, data=KUBE):
        self.cfg["_maintenance"] = gates.Plan(gates.parse(data), "reviewed")
        self.enterContext(patch.object(gates, "_assets", return_value=Path("/usr/bin/kubectl")))

    def test_disabled_on_fresh_install(self):
        self.assertEqual(gates.load().hooks, ())
        self.runner.run.side_effect = [result(), result(APT), result()]
        self.assertTrue(pm.upgrade_node(self.cfg, self.runner, self.node))
        self.commands.assert_not_called()
        self.runner.act.assert_called_once()

    def test_examples_and_quoted_scalars(self):
        self.assertEqual(len(gates.parse(EXAMPLE)), 5)
        hook, = gates.parse(KUBE.replace(b"lab.conf", b"'lab.conf' # local only"))
        self.assertEqual(hook.options, {"kubeconfig": "lab.conf"})
        self.assertEqual(hook.timeout, 31)
        self.assertEqual(gates.parse(EXAMPLE)[1].options["template"], 191)

    def test_rejects_ambiguous_or_unsafe_yaml(self):
        for bad in [b"", b"version: 1\nhooks:", b"x" * 32769, b"\xff", KUBE + KUBE, KUBE + b"    id: repeated",
                    KUBE + b"    shell: no", KUBE + b"    on_failure: warn", KUBE + b"    script: check",
                    KUBE.replace(b"before_upgrade", b"on_upgrade"), KUBE.replace(b": 1", b": 2"),
                    EXAMPLE.replace(b"before_upgrade", b"after_reboot"),
                    EXAMPLE.replace(b"provider: codex", b"provider: unknown"),
                    EXAMPLE.replace(b"template: 191", b"template: 1"),
                    EXAMPLE.replace(b"a" * 64, b"short"), EXAMPLE.replace(b"b" * 64, b"x" * 64),
                    EXAMPLE.replace(b"script: check-host", b"script: ../absolute"),
                    EXAMPLE.replace(b"cluster-recovered", b"cluster-before")]:
            with self.subTest(data=bad[:200]), self.assertRaises(gates.Refused):
                gates.parse(bad)
        for value in [b"!!python", b"*secret", b"&anchor", b"|", b"../lab.conf", b"/file", b"x;run", b"a\tb"]:
            with self.assertRaises(gates.Refused):
                gates.parse(KUBE.replace(b"lab.conf", value))
        for value in [b"0", b"601", b"01", b"-1", b"true", b"1.5"]:
            with self.assertRaises(gates.Refused):
                gates.parse(KUBE.replace(b"31", value))

    def test_invalid_policy_blocks_before_apt_refresh(self):
        self.config.write_text("version: 2")
        with self.assertRaises(pm.Abort):
            pm.upgrade_node(self.cfg, self.runner, self.node)
        self.runner.run.assert_not_called()
        self.runner.act.assert_not_called()

    @unittest.skipUnless(os.geteuid() == 0, "requires trusted root-owned Linux checkout")
    def test_root_permissions_and_script_integrity(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory(dir=ROOT)))
        base.chmod(0o755)
        config = base / "maintenance.yml"
        config.write_bytes(EXAMPLE)
        config.chmod(0o600)
        script = base / "check-host"
        script.write_bytes(b"#!/bin/sh\nexit 0\n")
        script.chmod(0o755)
        with patch.object(gates, "CONFIG", config), patch.object(gates, "SCRIPTS", base):
            hook = gates.load().hooks[2]
            with self.assertRaisesRegex(gates.Refused, "digest"):
                gates._assets(hook)
            config.write_bytes(EXAMPLE.replace(b"b" * 64, hashlib.sha256(script.read_bytes()).hexdigest().encode()))
            hook = gates.load().hooks[2]
            self.assertEqual(gates._assets(hook), script)
            script.write_text("tampered")
            with self.assertRaisesRegex(gates.Refused, "digest"):
                gates._assets(hook)
            config.chmod(0o644)
            with self.assertRaises(gates.Refused):
                gates.load()
            config.chmod(0o600)
            base.chmod(0o777)
            with self.assertRaises(gates.Refused):
                gates.load()
            base.chmod(0o755)
            config.unlink()
            config.symlink_to(base / "missing")
            with self.assertRaises(gates.Refused):
                gates.load()

    def test_dry_upgrade_no_refresh_preflight_or_execution(self):
        self.plan(EXAMPLE)
        self.cfg["dry_run"] = True
        self.runner.run.return_value = result(APT)
        with patch.object(review, "review") as vm:
            pm.upgrade_node(self.cfg, self.runner, self.node)
            vm.assert_not_called()
        self.runner.run.assert_called_once_with(self.node, "apt-get -s dist-upgrade", 300)
        self.commands.assert_not_called()
        gates._assets.assert_not_called()
        self.assertIn("would require before_upgrade package-review", self.log.getvalue())

    def test_validate_preflights_without_running(self):
        plan = gates.Plan(gates.parse(EXAMPLE), "x")
        with patch.object(os, "geteuid", return_value=0), patch.object(gates, "load", return_value=plan), \
             patch.object(gates, "_assets") as checks, patch.object(review, "review") as vm:
            self.assertEqual(pm.main(["maintenance-check"]), 0)
            self.assertEqual(checks.call_count, 5)
            vm.assert_not_called()
        self.assertIn("after_reboot cluster-recovered", self.log.getvalue())
        self.commands.assert_not_called()

    def test_script_sandbox_and_timeout(self):
        script = Path("/usr/local/lib/pve-maint/hooks/check-host")
        hook = gates.parse(EXAMPLE)[2]
        self.commands.side_effect = [subprocess.TimeoutExpired("check", 5), result()]
        with self.assertRaises(subprocess.TimeoutExpired):
            gates._sandbox(hook, self.node.name, script)
        start, stop = self.commands.call_args_list
        argv = start.args[0]
        self.assertEqual(argv[-4:], ["--", str(script), "lab-01", "after_upgrade"])
        for flag in ("DynamicUser=yes", "PrivateNetwork=yes", "NoNewPrivileges=yes", "RuntimeMaxSec=30"):
            self.assertIn(flag, argv)
        self.assertNotIn("/bin/sh", argv)
        self.assertEqual(start.kwargs["stdout"], subprocess.DEVNULL)
        self.assertEqual(stop.args[0], ["/usr/bin/systemctl", "stop", argv[6].split("=")[1]])

    def test_review_before_apply_and_preserve_local_consent(self):
        self.plan(EXAMPLE)
        self.runner.run.side_effect = [result(), result(APT), result(APT), result()]
        def approve(**kwargs):
            self.runner.act.assert_not_called()
            self.assertEqual(kwargs["simulation"], APT)
            self.assertEqual(kwargs["template"], 191)
            self.assertEqual(self.commands.call_count, 1)
            return True
        with patch.object(review, "console_available", return_value=True), patch.object(review, "review", side_effect=approve) as vm:
            self.assertTrue(pm.upgrade_node(self.cfg, self.runner, self.node))
            vm.assert_called_once()
        self.runner.act.assert_called_once()
        self.assertEqual(self.commands.call_count, 2)
        args = self.commands.call_args_list[0].args[0]
        self.assertIn("LoadCredential=kubeconfig:/etc/pve-maint/kubeconfigs/lab.conf", args)
        self.assertEqual(args[-5:], ["wait", "--for=condition=Ready", "nodes", "--all", "--timeout=60s"])
        self.assertNotIn("PrivateNetwork=yes", args)
        self.assertNotIn(APT, self.log.getvalue())

    def test_no_agent_or_headless_vm_review(self):
        self.plan(EXAMPLE)
        with patch.object(review, "console_available", return_value=False), patch.object(review, "review") as vm:
            with self.assertRaisesRegex(pm.Abort, "interactive"):
                pm.maintenance(self.cfg, "before_upgrade", agent=True)
            with self.assertRaisesRegex(pm.Abort, "console"):
                pm.upgrade_node(self.cfg, self.runner, self.node)
            vm.assert_not_called()
        self.runner.run.assert_not_called()

    def test_refusal_even_with_yes(self):
        self.plan(EXAMPLE)
        self.runner.run.side_effect = [result(), result(APT)]
        with patch.object(review, "console_available", return_value=True), patch.object(review, "review", return_value=False):
            with self.assertRaisesRegex(pm.Abort, "package-review.*not approved"):
                pm.upgrade_node(self.cfg, self.runner, self.node)
        self.runner.act.assert_not_called()

    def test_simulation_failure_and_changed_plan_block_apply(self):
        self.plan()
        for results in ([result(), result(rc=1)], [result(), result(APT), result(rc=1)],
                        [result(), result(APT), result(APT + "Remv other\n")]):
            self.runner.run.side_effect = results
            with self.assertRaises(pm.Abort):
                pm.upgrade_node(self.cfg, self.runner, self.node)
        self.runner.act.assert_not_called()

    def test_removal_gate_still_runs_before_check(self):
        self.plan()
        self.runner.run.side_effect = [result(), result(APT + "Remv other")]
        self.assertFalse(pm.upgrade_node(self.cfg, self.runner, self.node))
        self.commands.assert_not_called()
        self.runner.act.assert_not_called()

    def test_stop_before_next_node_after_failed_post_check(self):
        self.plan(KUBE.replace(b"before_upgrade", b"after_upgrade"))
        self.commands.return_value = result("not for the log", 1)
        self.runner.run.side_effect = [result(), result(APT), result()]
        other = pm.Node("lab-02", "192.0.2.2", 2, True, False)
        with patch.object(pm, "select_nodes", return_value=[self.node, other]):
            with self.assertRaisesRegex(pm.Abort, "lab-01 after_upgrade check-1"):
                pm.cmd_upgrade(self.cfg, self.cluster, self.runner)
        self.runner.act.assert_called_once()
        self.assertNotIn("not for the log", self.log.getvalue())

    def test_pre_reboot_gate_and_fresh_quorum_before_evacuation(self):
        self.plan(KUBE.replace(b"before_upgrade", b"before_reboot"))
        with patch.object(pm, "guests_on", return_value=[]), patch.object(pm, "evacuate") as evacuate:
            self.commands.return_value = result(rc=1)
            with self.assertRaisesRegex(pm.Abort, "before_reboot"):
                pm.reboot_node(self.cfg, self.runner, self.cluster, self.node, set())
            self.commands.return_value = result()
            self.reboot_ok.side_effect = [(True, "ok"), (False, "lost")]
            with self.assertRaisesRegex(pm.Abort, "no longer safe"):
                pm.reboot_node(self.cfg, self.runner, self.cluster, self.node, set())
            evacuate.assert_not_called()
        self.runner.act.assert_not_called()

    def test_remote_post_reboot_check_after_guest_restore(self):
        self.plan(KUBE.replace(b"before_upgrade", b"after_reboot"))
        events = []
        self.commands.side_effect = lambda *a, **kw: events.append("check") or result()
        with patch.object(pm, "guests_on", return_value=[]), patch.object(pm, "wait_for", return_value=True), \
             patch.object(pm, "restore", side_effect=lambda *a: events.append("restored")):
            self.assertTrue(pm.reboot_node(self.cfg, self.runner, self.cluster, self.node, set()))
        self.assertEqual(events, ["restored", "check"])

    def test_remote_restore_failure_stops_before_post_check(self):
        self.plan(KUBE.replace(b"before_upgrade", b"after_reboot"))
        guest = {"vmid": 100, "type": "qemu", "name": "vm-100"}
        snapshots = [[dict(guest, status=status)] for status in ("running", "running", "stopped")]
        self.runner.act.side_effect = [result(), result(), result(rc=1)]
        with patch.object(pm, "wait_for", return_value=True), patch.object(pm, "guests_on", side_effect=snapshots):
            with self.assertRaisesRegex(pm.Abort, "start 100"):
                pm.reboot_node(self.cfg, self.runner, self.cluster, self.node, set())
        self.commands.assert_not_called()
        state = pm.state_path(self.cfg, self.node.name)
        self.assertEqual(json.loads(state.read_text())["running"], [guest])

    def test_failed_local_restore_retries_only_failed_commands_before_signoff(self):
        self.plan(KUBE.replace(b"before_upgrade", b"after_reboot"))
        self.node.local = True
        state = pm.state_path(self.cfg, self.node.name)
        guests = [{"vmid": n, "type": "qemu", "name": f"vm-{n}", "status": "stopped"} for n in (100, 101)]
        state.write_text(json.dumps(dict(running=guests, ha_maintenance=True, maintenance_digest="reviewed")))
        self.runner.act_local.return_value = result()
        self.runner.act.side_effect = [result(), result(rc=124), result()]
        with patch.object(pm, "wait_for", return_value=True), patch.object(pm, "guests_on", return_value=guests):
            with self.assertRaisesRegex(pm.Abort, "101"):
                pm.cmd_resume(self.cfg, self.cluster, self.runner)
            self.assertFalse(json.loads(state.read_text()).get("restored"))
            self.commands.assert_not_called()
            self.assertEqual(pm.cmd_resume(self.cfg, self.cluster, self.runner), 0)
        self.runner.act_local.assert_called_once()
        self.assertEqual([c.args[1] for c in self.runner.act.call_args_list],
                         ["qm start 100", "qm start 101", "qm start 101"])
        self.commands.assert_called_once()
        self.assertFalse(state.exists())

    def test_failed_ha_exit_and_return_migration_block_resume(self):
        self.node.local = True
        state = pm.state_path(self.cfg, self.node.name)
        moves = [{"vmid": n, "type": "lxc", "to": "lab-02"} for n in (102, 103)]
        state.write_text(json.dumps(dict(migrated=moves, ha_maintenance=True)))
        self.runner.cluster.nodes = {"lab-02": Mock()}
        self.runner.act_local.side_effect = [result(rc=1), result()]
        self.runner.act.side_effect = [result(rc=1), result(), result()]
        with patch.object(pm, "wait_for", return_value=True), patch.object(pm, "guests_on", return_value=[]):
            with self.assertRaisesRegex(pm.Abort, "HA.*102"):
                pm.cmd_resume(self.cfg, self.cluster, self.runner)
            self.assertFalse(json.loads(state.read_text()).get("restored"))
            self.assertEqual(pm.cmd_resume(self.cfg, self.cluster, self.runner), 0)
        self.assertEqual(self.runner.act_local.call_count, 2)
        self.assertEqual([c.args[1].split()[2] for c in self.runner.act.call_args_list], ["102", "103", "102"])
        self.assertFalse(state.exists())

    def test_local_resume_retries_after_failed_gate_without_repeating_restore(self):
        self.plan(KUBE.replace(b"before_upgrade", b"after_reboot"))
        self.node.local = True
        state = pm.state_path(self.cfg, self.node.name)
        with patch.object(pm, "guests_on", return_value=[]), patch.object(pm, "install_resume_unit"), \
             patch.object(pm, "wait_for", return_value=True), patch.object(pm, "restore") as restore:
            self.assertTrue(pm.reboot_node(self.cfg, self.runner, self.cluster, self.node, set()))
            self.commands.assert_not_called()
            self.assertEqual(json.loads(state.read_text())["maintenance_digest"], "reviewed")
            self.assertEqual(pm.cmd_resume(dict(self.cfg, dry_run=True), self.cluster, self.runner), 0)
            self.commands.assert_not_called()
            restore.assert_not_called()
            with patch.object(gates, "load", return_value=gates.Plan((), "")):
                with self.assertRaisesRegex(pm.Abort, "changed"):
                    pm.cmd_resume(dict(pm.DEFAULTS, state_dir=str(self.directory)), self.cluster, self.runner)
            self.assertTrue(state.exists())
            self.commands.side_effect = [result(rc=1), result()]
            with self.assertRaisesRegex(pm.Abort, "after_reboot"):
                pm.cmd_resume(self.cfg, self.cluster, self.runner)
            self.assertEqual(pm.cmd_resume(self.cfg, self.cluster, self.runner), 0)
            restore.assert_called_once()
            self.assertFalse(state.exists())


if __name__ == "__main__":
    unittest.main()
