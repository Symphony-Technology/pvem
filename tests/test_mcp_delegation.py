"""Simulated operator, disposable guest bridge and classifier. No live resources."""
import json
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_ai as ai
import pvem_mcp as gateway


class Delegation(unittest.TestCase):
    def setUp(self):
        self.task = dict(source="pvem", ticket="a"*32, expires=int(time.time())+600, cpus=4, diskPercent=51)
        env = SimpleNamespace(conf=dict(ai.DEFAULTS, jev_url="https://example.invalid/classify"),
                              cluster=SimpleNamespace(local="test", nodes={"test": SimpleNamespace(online=True)}))
        self.host = ai.Approver(ROOT / "Makefile", "fixture", env)
        self.host.delegation = (self.task, "claude")
        self.host.task_used = False
        self.host.log = Mock()
        self.host.run_cmd = Mock(return_value=(0, "Mem:  2400  1000  1000\nprivate"))
        self.policy = self.enterContext(patch.object(ai, "session_policy", return_value=("manual", "", [])))
        self.jev = self.enterContext(patch.object(ai.gate, "jev_classify"))
        self.low = dict(risk="low", mutates=False, touches_secrets=False, category="read", reasons=[])
        self.jev.return_value = self.low, "test"
        self.req = dict(kind="doc", target="capacity-task", params={}, id="1")

    def test_reject_every_other_guest_path_before_dispatch(self):
        for kind in ("cmd", "run", "operation", "api", "other"):
            req = dict(self.req, kind=kind, command="anything")
            self.assertFalse(self.host.needs_operator(req))
            self.assertEqual(self.host.handle(req)["decision"], "rejected")
        self.assertEqual(self.host.handle(dict(self.req, target="status"))["decision"], "rejected")
        self.task["expires"] = 0
        self.assertEqual(self.host.handle(self.req)["decision"], "rejected")
        self.jev.assert_not_called()
        self.host.run_cmd.assert_not_called()

    def test_only_fixed_sandboxed_read_once(self):
        result = self.host.handle(dict(self.req, command="anything", why="ignored"))
        self.assertEqual(json.loads(result["output"])["metrics"],
                         dict(cpus=4, diskPercent=51, localTotalMiB=2400, localUsedMiB=1000))
        self.policy.assert_called_once_with(self.host.conf, "claude", "manual")
        self.jev.assert_called_once_with(self.host.conf["jev_url"], "free -m", "test", "Capacity review", "low")
        self.assertEqual(self.host.handle(self.req)["decision"], "rejected")
        self.host.run_cmd.assert_called_once_with("test", "free -m", sandbox=True)

    def test_no_fallback_or_manual_override(self):
        for verdict in (None, dict(self.low, risk="high"), dict(self.low, mutates=True),
                        dict(self.low, touches_secrets=True)):
            self.host.task_used = False
            self.jev.return_value = verdict, "test"
            self.assertEqual(self.host.handle(self.req)["decision"], "rejected")
        self.jev.return_value = self.low, "test"
        with patch.object(ai.gate, "rules_floor", return_value=("deny", "test")):
            self.host.task_used = False
            self.assertEqual(self.host.handle(self.req)["decision"], "rejected")
        self.host.task_used = False
        self.host.conf["auto_read"] = False
        self.assertEqual(self.host.handle(self.req)["decision"], "rejected")
        self.host.run_cmd.assert_not_called()

    def test_external_snapshot_no_local_command(self):
        self.task["source"] = "vpsm"
        self.assertEqual(self.host.handle(self.req)["decision"], "answered")
        self.jev.assert_not_called()
        self.host.run_cmd.assert_not_called()

    def test_policy_denied_before_vm_or_read(self):
        self.policy.side_effect = ai.pm.Abort("test")
        with patch.object(ai, "need_tty"), patch.object(ai, "Env") as env:
            with self.assertRaises(ai.pm.Abort):
                ai.cmd_session({}, "claude", mode="manual", delegation=self.task)
            env.assert_not_called()
        with self.assertRaises(ai.pm.Abort):
            self.host.handle(self.req)
        self.jev.assert_not_called()

    def test_operator_session_input(self):
        with patch.object(ai.os, "geteuid", return_value=0), patch.object(ai, "need_tty"), \
             patch.object(ai, "say"), patch.object(ai, "cmd_session") as start, \
             patch.object(ai, "choose_session_host", return_value="test"), patch.object(ai, "load_conf", return_value={}):
            for bad in (dict(self.task, command="anything"), dict(self.task, expires=0), dict(self.task, cpus=True)):
                with patch("builtins.input", return_value=json.dumps(bad)), self.assertRaises(ai.pm.Abort):
                    ai.delegated_session("claude")
            with patch("builtins.input", side_effect=[json.dumps(self.task), ""]):
                ai.delegated_session("claude")
            start.assert_not_called()
            with patch("builtins.input", side_effect=[json.dumps(self.task), "START"]):
                ai.delegated_session("claude")
            start.assert_called_once_with({}, "claude", mode="manual", delegation=self.task)

    def test_export_excludes_node_and_history(self):
        rollout = dict(id="a"*32, status="active", order=["test"], nodes={"test": dict(state="pending")},
                       gate="manual", options={}, history=["private"])
        with patch.object(ai.pm, "Ledger") as ledger, patch.object(ai.os, "geteuid", return_value=0):
            path = ledger.return_value.rollout_path
            path.open.return_value.__enter__.return_value.read.return_value = json.dumps(rollout).encode()
            summary = gateway.summary(gateway.snapshot())
            self.assertEqual(set(summary), {"at", "state", "nodes"})
            self.assertEqual(summary["nodes"], 1)
