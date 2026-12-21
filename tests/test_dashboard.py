import datetime as dt
import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_dashboard as ui
from pvem_dashboard import ai, cli, pm


class Screen:
    def __init__(self, keys, height=24, width=80):
        self.keys = iter(keys)
        self.height = height
        self.width = width

    def getmaxyx(self):
        return self.height, self.width

    def erase(self):
        self.canvas = [" " * self.width for _ in range(self.height)]

    def addstr(self, y, x, text, style):
        assert 0 <= x < self.width and x + len(text) < self.width
        assert 0 <= y < self.height
        self.canvas[y] = self.canvas[y][:x] + text + self.canvas[y][x+len(text):]

    def refresh(self):
        pass

    def get_wch(self):
        return next(self.keys)


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.now = dt.datetime.now(dt.timezone.utc)
        self.members = self.enterContext(patch.object(pm, "read_members", return_value={
            "cluster": {"name": "demo", "quorate": 1}, "nodename": "dev",
            "nodelist": {"dev": {"online": 1}, "other": {"online": 1}}
        }))
        self.enterContext(patch.object(ai, "host_rows", return_value=[
            ("dev", dict(ai.DEFAULTS, _default="dev"), "ready", []),
            ("prod", dict(ai.DEFAULTS, _default="dev", max_sessions=2), "ready", [212]),
        ]))
        self.ledger = self.enterContext(patch.object(pm, "Ledger")).return_value
        self.ledger.read_rollout.return_value = None
        self.status = dict(node="dev", ts=self.now.isoformat(), signed_manifest=True,
                           checks={"link": {"ok": True, "last": self.now.isoformat()}})
        self.ledger.statuses.return_value = {"dev": self.status}
        self.enterContext(patch.object(ai, "load_conf", return_value=dict(ai.DEFAULTS)))
        self.enterContext(patch.object(ai.Approver, "log"))
        mk = ROOT / "Makefile"
        self.shell = cli.Shell(cli.Catalog(mk), cli.Docs(mk))
        self.shell.execute = Mock(return_value=0)
        self.view = ui.Dashboard(self.shell)

    def select(self, keys, h=24, w=80):
        screen = Screen(keys, h, w)
        def setup(win):
            self.view.win = win
            self.view.styles = {}
        with patch.object(self.view, "setup", setup):
            return self.view.navigate(screen)

    def test_heartbeat_states(self):
        old = (self.now - dt.timedelta(seconds=pm.HEARTBEAT_STALE+10)).isoformat()
        for fields, online, state in [
            ({}, True, "LIVE"), ({"ts": old}, True, "STALE"),
            ({"simulated": True}, True, "SIMULATED"), ({}, False, "OFFLINE"),
            ({"ts": "bad"}, True, "INVALID"), ({"node": "unknown"}, True, "INVALID"),
            ({"errors": ["extension failed"]}, True, "ALERT"),
            ({"checks": []}, True, "INVALID"),
        ]:
            self.assertEqual(ui.Node("dev", online, {**self.status, **fields}).health, state)
        self.assertEqual([n.health for n in self.view.snap.nodes], ["LIVE", "MISSING"])
        self.assertEqual(self.view.snap.signed, 1)

    def test_rollout_and_failure(self):
        self.ledger.read_rollout.return_value = dict(
            status="paused", order=["dev"], gate="manual", nodes={"dev": {"state": "failed"}})
        self.status["checks"]["link"].update(ok=False, fix="check cable")
        self.view.refresh()
        self.assertEqual(self.view.snap.rollout, "paused  0/1  manual")
        self.assertEqual(self.view.snap.alerts, 2)
        out = io.StringIO()
        with redirect_stdout(out):
            self.view.snapshot()
        self.assertIn("check cable", out.getvalue())
        self.assertIn("metric_history", out.getvalue())
        self.assertNotIn("\x1b", out.getvalue())
        self.shell.execute.assert_not_called()

    def test_missing_cluster(self):
        self.members.side_effect = pm.Abort("missing")
        self.ledger.read_rollout.side_effect = pm.Abort("bad")
        self.ledger.statuses.side_effect = OSError()
        self.assertEqual(self.select("2\r")[1].name, "agent-status")
        self.assertEqual(self.view.snap.quorum, "UNKNOWN")
        self.assertEqual(len(self.view.snap.warnings), 3)

    def test_catalog(self):
        commands, tools, guides = self.view.pages[1:]
        self.assertEqual({i.name for i in commands}, set(self.shell.cat.targets))
        self.assertEqual({i.name for i in tools}, set(self.view.schemas))
        self.assertEqual({i.name for i in guides}, set(self.shell.docs.topics) | set(self.shell.docs.params))
        for key, (tab, group) in ui.SHORTCUTS.items():
            self.assertEqual(self.select("1"+key+"\r")[1].group, group)
            self.assertEqual(self.view.tab, tab)
        self.shell.execute.assert_not_called()

    def test_keyboard(self):
        self.assertEqual(self.select("jv"), ("agent-verify", "other"))
        self.assertEqual(self.select("kl", 18, 58), ("agent-logs", "dev"))
        self.assertEqual(self.select("3/METRIC\r?", 35, 120), ("schema", "metric_history"))
        self.assertEqual(self.select("4/dashboard\r\r")[1].name, "dashboard")
        self.assertIsNone(self.select("q", 12, 42))
        self.shell.execute.assert_not_called()

    def test_sandbox_selection(self):
        self.view.perform(*self.select("5j\r"))
        self.shell.execute.assert_called_once_with(self.shell.cat.targets["ai"], {})
        self.shell.execute.reset_mock()
        action, item = self.select("5jx")
        self.assertEqual(action, "sandbox")
        self.assertEqual(item[1][0], "prod")
        with patch.object(self.shell, "confirm", return_value=False):
            self.view.perform(action, item)
            self.shell.execute.assert_not_called()
        with patch.object(self.shell, "confirm", return_value=True):
            self.view.perform(action, item)
            self.shell.execute.assert_called_once_with(self.shell.cat.targets["ai"], {"NODE":"prod","TOOL":"codex"})
        self.shell.execute.reset_mock()
        item[1][3].append(213)
        self.view.perform(action, item)
        self.shell.execute.assert_not_called()
        self.assertEqual(self.select("5?", 18, 58), ("guide","ai-hosts"))

    def test_login_preserves_host_and_allows_tool_choice(self):
        target = self.shell.cat.targets["ai-login"]
        self.assertEqual(target.risk, "change")
        self.assertIn("TOOL", target.optional())
        with patch.object(self.shell, "confirm", return_value=False):
            self.view.perform(*self.select("5jl"))
        self.shell.execute.assert_called_once_with(target, {"NODE": "prod"})

    def test_change_prompt(self):
        action, item = self.select("/agent-restart\r\r")
        self.assertEqual(item.badge, "change")
        with patch("builtins.input", side_effect=["NODES=dev", "n"]):
            self.view.perform(action, item)
        self.shell.execute.assert_called_once_with(self.shell.cat.targets[item.name], {"NODES":"dev"})
        self.shell.execute.reset_mock()
        with patch("builtins.input", return_value="APPLY=1"):
            self.view.perform(action, item)
        self.shell.execute.assert_not_called()

    def test_tool_decline(self):
        action, item = self.select("3/incident_record\r\r")
        with (patch("builtins.input", side_effect=["link", "", "check events", "", "investigate", "n"]),
              patch.object(ui.ops, "incidents") as write, patch.object(cli, "page") as page):
            self.view.perform(action, item)
            self.assertIn("operator declined", page.call_args.args[0])
            write.assert_not_called()

    def test_metric_tool(self):
        action, item = self.select("m\r")
        with (patch("builtins.input", side_effect=["dev", "", "", "hour", "cpu", ""]),
              patch.object(ai, "api_get", return_value=(0, '[{"time":1,"cpu":0},{"time":2,"cpu":1}]')) as api,
              patch.object(cli, "page") as page):
            self.view.perform(action, item)
            api.assert_called_once_with("/nodes/dev/rrddata", {"timeframe":"hour", "cf":"AVERAGE"})
            self.assertIn("▁█", page.call_args.args[0])

    def test_mcp_keeps_target_restrictions(self):
        action, item = self.select("3/pvem_run\r\r")
        with (patch("builtins.input", side_effect=["rollback", "", "test"]),
              patch.object(ai.Approver, "run_make") as run, patch.object(cli, "page") as page):
            self.view.perform(action, item)
            self.assertIn("rejected", page.call_args.args[0])
            run.assert_not_called()


if __name__ == "__main__":
    unittest.main()
