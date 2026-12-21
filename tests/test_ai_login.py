"""Offline sign-in tests. No cluster, provider, or real login files."""

import io
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_ai as ai


class Login(unittest.TestCase):
    def setUp(self):
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.err = self.enterContext(redirect_stderr(io.StringIO()))
        self.enterContext(patch.object(ai.os, "geteuid", return_value=0))
        self.tty = self.enterContext(patch.object(sys.stdin, "isatty", return_value=True))
        self.enterContext(patch.object(sys.stdout, "isatty", return_value=True))
        self.conf = self.enterContext(patch.object(ai, "load_conf", return_value={"node": "prod"}))
        self.env = self.enterContext(patch.object(ai, "Env"))
        self.env.return_value.node.name = "prod"
        self.vm = self.enterContext(patch.object(ai, "SessionVM")).return_value
        self.login = self.enterContext(patch.object(ai, "passthrough", return_value=0))
        self.save = self.enterContext(patch.object(ai, "save_auth"))
        self.ask = self.enterContext(patch("builtins.input", side_effect=AssertionError("unexpected prompt")))

    def test_choose_tool_then_confirm(self):
        self.ask.side_effect = ["bad", "1", "Y"]
        self.assertEqual(ai.main(["login", "--node", "prod"]), 0)
        self.conf.assert_called_once_with("prod")
        self.assertIn("Continue?", self.ask.call_args.args[0])
        self.assertIn("login claude", self.env.return_value.ssh_vm.call_args.args)
        self.assertIn("paste the code", self.out.getvalue())
        self.vm.save_login.assert_called_once_with("claude", force=True)
        self.save.assert_called_once_with({"node": "prod"}, "claude", "subscription")
        self.vm.close.assert_called_once()

    def test_cancel_before_vm(self):
        for args, answers in [
            ([], ["q"]),
            ([], [EOFError]),
            (["codex"], [""]),
            (["TOOL=claude"], ["n"]),
            (["claude"], [EOFError]),
        ]:
            with self.subTest(args=args, answers=answers):
                self.ask.side_effect = answers
                self.assertEqual(ai.main(["login", *args]), 0)
        self.env.assert_not_called()
        self.save.assert_not_called()

    def test_preview_never_prompts(self):
        for args in [["--dry-run"], ["--dry-run", "claude"], ["TOOL=codex", "NODE=prod", "APPLY=0"]]:
            self.assertEqual(ai.main(["login", *args]), 0)
        self.conf.assert_called_with("prod")
        self.tty.return_value = False
        self.assertEqual(ai.main(["login", "claude"]), 0)
        self.assertEqual(self.out.getvalue().count("Dry run."), 4)
        self.assertEqual(ai.main(["login", "claude", "-y"]), 2)
        self.assertIn("interactive terminal", self.err.getvalue())
        self.env.assert_not_called()

    def test_yes_only_skips_consent(self):
        for flag in ("--apply", "--yes", "-y", "APPLY=1"):
            with self.subTest(flag=flag):
                self.assertEqual(ai.main(["login", "TOOL=codex", flag]), 0)
                self.login.assert_called_once()
                self.login.reset_mock()
        self.assertIn("enter the code", self.out.getvalue())
        self.ask.side_effect = ["codex"]
        self.assertEqual(ai.main(["login", "-y"]), 0)
        self.ask.assert_called_once()
        self.login.assert_called_once()

    def test_invalid_or_conflicting_modes(self):
        for args in [
            ["--dry-run", "-y"],
            ["--apply", "APPLY=0"],
            ["--dry-run", "APPLY=1"],
            ["--app"],
            ["TOOL=other"],
            ["claude", "codex"],
            ["APPLY=2"],
        ]:
            with self.subTest(args=args), self.assertRaises(SystemExit) as exit:
                ai.main(["login", *args])
            self.assertEqual(exit.exception.code, 2)
        self.env.assert_not_called()

    def test_failed_provider_does_not_overwrite_login(self):
        self.login.return_value = 1
        self.assertEqual(ai.main(["login", "codex", "-y"]), 1)
        self.vm.save_login.assert_not_called()
        self.save.assert_not_called()
        self.vm.close.assert_called_once()

    def test_missing_login_and_interrupt(self):
        self.vm.save_login.return_value = False
        self.assertEqual(ai.main(["login", "claude", "-y"]), 1)
        self.login.side_effect = KeyboardInterrupt
        self.assertEqual(ai.main(["login", "claude", "-y"]), 130)
        self.assertEqual(self.vm.close.call_count, 2)
        self.save.assert_not_called()
