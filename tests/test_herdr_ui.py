"""Offline Herdr launcher tests. No real providers, cluster calls, installs or home directories."""

import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_herdr_ui as h


class Console(unittest.TestCase):
    def test_missing_launcher_stops_before_server_start(self):
        with (
            patch.object(h, "PANE", self.home / "missing"),
            self.assertRaisesRegex(h.ai.pm.Abort, "pane launcher"),
        ):
            h.Workspace.open()

    def test_herdr_filters_guest_terminal_metadata_and_keeps_color(self):
        stream = h.ai.EscapeFilter(herdr=True)
        self.assertEqual(stream.feed(b"safe\x1b]0;title"), b"safe")
        self.assertEqual(stream.feed(b"\x07\x1b[32mready"), b"\x1b[32mready")
        self.assertEqual(stream.feed(b"\x1b]7501;demo\x1b\\"), b"")
        self.assertEqual(h.ai.gate.rules_floor("ls /run/pvem-herdr/u0")[0], "deny")

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.app = h.Workspace(self.home, "pvem-aaaaaaaaaaaa")
        self.app.api = Mock(return_value={"tabs": []})
        self.session = self.enterContext(patch.object(h.ai, "cmd_session"))

    def test_verified_install_tamper_and_decline(self):
        source = self.home / "source"
        source.write_bytes(b"synthetic")
        binary = self.home / "bin" / "herdr"
        self.enterContext(patch.object(h, "BIN", binary))
        self.enterContext(patch.object(h.sys, "platform", "linux"))
        self.enterContext(patch.object(h.platform, "machine", return_value="test"))
        self.enterContext(patch.dict(h.HASHES, test=h.ex.sha(source.read_bytes())))
        self.enterContext(
            patch.object(
                h.ex,
                "secure_dir",
                side_effect=lambda path, **kwargs: path.mkdir(exist_ok=True),
            )
        )
        self.enterContext(
            patch.object(
                h.ctx, "protected_bytes", side_effect=lambda p, n: p.read_bytes()
            )
        )
        self.assertFalse(h.install(source, preview=True))
        self.assertFalse(binary.exists())
        with (
            patch.object(h.sys.stdin, "isatty", return_value=True),
            patch("builtins.input", return_value="n"),
        ):
            self.assertFalse(h.install(source))
        source.write_bytes(b"wrong")
        with self.assertRaises(h.ai.pm.Abort):
            h.install(source, yes=True)
        self.assertFalse(binary.exists())
        source.write_bytes(b"synthetic")
        self.assertTrue(h.install(source, yes=True))
        self.assertEqual(binary.stat().st_mode & 0o777, 0o700)
        binary.write_bytes(b"modified")
        with self.assertRaises(h.ai.pm.Abort):
            h.install()

    def test_menu_alias_and_legacy_args(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        with (
            patch.object(h.os, "geteuid", return_value=0),
            patch.object(h.ai, "need_tty"),
            patch.object(h, "install", return_value=True),
            patch.object(h.ex, "folders"),
            patch.object(h.Workspace, "open") as workspace,
            patch.object(h.subprocess, "call", return_value=0),
        ):
            self.assertEqual(h.main([]), 0)
            workspace.return_value.start.assert_not_called()
            h.main(["TOOL=codex", "PROJECT=alpha", "NODE=dev", "MODE=manual"])
            workspace.return_value.start.assert_called_once_with(
                "codex", "alpha", "dev", "manual"
            )
            with self.assertRaises(h.ai.pm.Abort):
                h.main(["both", "--project", "../invalid"])

    def test_plan_checks_both_policies_and_preserves_slots(self):
        with (
            patch.object(
                h.ai, "choose_session_host", side_effect=["dev", "prod"]
            ) as choose,
            patch.object(h.ai, "load_conf", return_value={}),
            patch.object(h.ai, "session_policy") as policy,
            patch.object(
                h.ai, "placement_probe", side_effect=["subscription", "sign-in needed"]
            ),
        ):
            with self.assertRaisesRegex(h.ai.pm.Abort, "ai-login codex"):
                self.app.start("both", "alpha")
            choose.assert_called_with("codex", "dev")
            self.assertEqual(policy.call_count, 2)
        self.app.api.assert_not_called()
        self.session.assert_not_called()

    def test_two_isolated_pane_launches_and_ticket_consumption(self):
        with patch.object(
            h, "plan", return_value=[("claude", "dev"), ("codex", "prod")]
        ):
            self.app.start("both", "alpha")
        tabs = [c.args for c in self.app.api.call_args_list if c.args[1] == "create"]
        self.assertEqual(len(tabs), 2)
        for i, tab in enumerate(tabs):
            self.assertEqual(tab[:3], ("tab", "create", "--label"))
            ticket = tab[tab.index("--env") + 1].split("=")[1]
            self.assertRegex(ticket, "^[a-f0-9]{24}$")
            with (
                patch.dict(h.os.environ, HERDR_TAB_ID="w1:t1", HERDR_SOCKET="never"),
                patch.object(
                    h.ctx,
                    "protected",
                    side_effect=lambda p: h.ctx.decode(p.read_bytes()),
                ),
                patch.object(h.handoffs, "operator", return_value=10),
                patch.object(h.ai, "load_conf", side_effect=lambda n: {"node": n}),
            ):
                self.app.agent(ticket)
                self.assertNotIn("HERDR_SOCKET", os.environ)
                self.assertNotIn("PVEM_HERDR_SESSION", os.environ)
                with self.assertRaises(FileNotFoundError):
                    self.app.agent(ticket)
            link = self.session.call_args.kwargs["herdr"]
            self.assertEqual(link.project, "alpha")
            self.assertEqual(link.tool, ("claude", "codex")[i])
            self.assertEqual(self.session.call_args.args[0]["node"], ("dev", "prod")[i])
        self.assertEqual(self.session.call_count, 2)

    def test_review_only_focuses_live_tab(self):
        self.app.api.return_value = {
            "tabs": [
                {"label": "PVEM"},
                {"label": "codex/test · 1 pending", "tab_id": "w1:t2"},
            ]
        }
        self.app.resume(review=True)
        self.app.api.assert_called_with("tab", "focus", "w1:t2")
        self.session.assert_not_called()
