"""Exercise the installed dispatch boundary without a TTY, sudo or a real site."""
from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from crescendo import feature
import pvem_features
import pvem_update


class Launcher(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(os.environ, {"RAW": "private", "SUDO_ASKPASS": "unused"}, clear=True))
        self.enterContext(patch.object(sys, "path", sys.path.copy()))
        self.enterContext(patch.object(pvem_features.resource, "setrlimit"))
        self.enterContext(patch.object(pvem_features.signal, "signal"))
        self.enterContext(patch.object(os, "umask"))
        self.uid = self.enterContext(patch.object(os, "geteuid", return_value=1000))
        self.tty = self.enterContext(patch.object(feature, "_console", return_value=True))
        self.exec = self.enterContext(patch.object(os, "execve", side_effect=SystemExit(0)))
        self.dispatch = self.enterContext(patch.object(feature, "main", return_value=0))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.errors = self.enterContext(redirect_stderr(io.StringIO()))

    def test_changes_reenter_only_installed_command_under_sudo(self):
        for command in (["enable", "crescendo"], ["disable", "crescendo"], ["setup", "crescendo"],
                        ["pair"], ["pair", "--netbird"], ["pair", "--netbird", "--peer", "100.64.0.2"],
                        ["crescendo", "logs", "enable"], ["crescendo", "logs", "disable"],
                        *[["pair", action, "inventory", "mac-read"] for action in ("invite", "approve", "revoke")]):
            with self.subTest(command=command), self.assertRaises(SystemExit):
                pvem_features.main(command)
            self.exec.assert_called_once_with(
                "/usr/bin/sudo", ["/usr/bin/sudo", "-u", "root", "--", "/usr/sbin/pvem", *command],
                {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
            self.exec.reset_mock()
        self.dispatch.assert_not_called()
        self.assertNotIn("private", self.errors.getvalue())

    def test_read_only_commands_and_checks_run_as_caller(self):
        for command in (["check"], ["features"], ["features", "--help"], ["pair", "--help"],
                        ["crescendo", "--help"], ["connections"], ["crescendo", "status"],
                        ["crescendo", "logs", "status"], ["crescendo", "logs"], ["crescendo", "logs", "--follow"]):
            self.assertEqual(pvem_features.main(command), 0)
            self.dispatch.assert_called_once_with(command)
            self.dispatch.reset_mock()
        self.exec.assert_not_called()
        for term in ("CW2", "CW1", "sudo /usr/sbin/pvem connections"):
            self.assertIn(term, self.output.getvalue())

    def test_root_dispatch_preserves_ssh_refusal_marker(self):
        self.uid.return_value = 0
        os.environ["SSH_TTY"] = "fixture"
        self.dispatch.return_value = 1
        self.assertEqual(pvem_features.main(["setup", "crescendo"]), 1)
        self.dispatch.assert_called_once_with(["setup", "crescendo"])
        self.assertEqual(os.environ["SSH_CONNECTION"], "remote")
        self.exec.assert_not_called()

    def test_root_uses_the_original_backend_once_without_sudo(self):
        self.uid.return_value = 0
        for args in (["setup", "crescendo"], ["pair"], ["crescendo", "logs", "enable"]):
            self.assertEqual(pvem_features.main(args), 0)
            self.dispatch.assert_called_once_with(args)
            self.dispatch.reset_mock()
        self.exec.assert_not_called()

    def test_no_sudo_on_ssh_redirect_or_split_terminal(self):
        for key in ("SSH_TTY", "SSH_CONNECTION", "SSH_CLIENT"):
            with patch.dict(os.environ, {key: ""}):
                self.assertEqual(pvem_features.main(["pair"]), 1)
        self.tty.return_value = False
        self.assertEqual(pvem_features.main(["enable", "crescendo"]), 1)
        self.exec.assert_not_called()
        self.dispatch.assert_not_called()

    def test_no_elevation_for_unknown_arguments_or_make_targets(self):
        for command in (["update", "APPLY=1"], ["shell"], ["pair", "other"], ["setup", "--help"],
                        ["pair", "core"], ["pair", "core", "core.example"], ["pair", "core", "sync", "--yes"],
                        ["enable", "crescendo", "EXTRA=x"], ["pair", "revoke", "invalid key", "mac-read"],
                        ["pair", "--netbird", "--peer", "8.8.8.8"], ["pair", "--netbird", "--peer", "private;id"],
                        ["crescendo", "logs", "enable", "--follow"]):
            pvem_features.main(command)
        self.exec.assert_not_called()
        self.assertNotIn("private;id", self.errors.getvalue())

    def test_unavailable_sudo_stops_before_dispatch(self):
        self.exec.side_effect = FileNotFoundError("secret")
        self.assertEqual(pvem_features.main(["setup", "crescendo"]), 1)
        self.assertIn("Ask root", self.errors.getvalue())
        self.assertNotIn("secret", self.errors.getvalue())
        self.dispatch.assert_not_called()

    def test_update_never_elevates_and_preserves_preview_guidance(self):
        for opts in ([], ["--preview"]):
            with patch.object(sys, "argv", ["pvem_update.py", *opts]), patch.object(pvem_update, "fetch") as fetch, \
                 self.assertRaises(pvem_update.pm.Abort) as error:
                pvem_update.main()
            expected = "sudo /usr/sbin/pvem update" + (" APPLY=0" if opts else "") + "."
            self.assertTrue(str(error.exception).endswith(expected))
            fetch.assert_not_called()
        self.exec.assert_not_called()
