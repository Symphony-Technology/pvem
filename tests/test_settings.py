"""The /settings menu in the pvem shell. Scripted answers stand in for the terminal and a fake
editor for nano; files live in a private root-owned directory. Nothing outside it is touched."""
import io
import json
import os
import sys
import tempfile
import tomllib
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pve_maint as pm          # noqa: E402
import pvem_cli as cli          # noqa: E402
import pvem_policy as policy    # noqa: E402
import pvem_settings as settings  # noqa: E402

ALLOW_BOTH = 'version = 1\n[ai_sandbox.permission_mode]\nvalue = "manual"\nallowed = ["manual", "bypass"]\n'
LOCK = 'version = 1\n[ai_sandbox.permission_mode]\nvalue = "manual"\nlocked = true\nreason = "site rule"\n'


class TomlEdits(unittest.TestCase):
    TEXT = '# site\nreboot = "never"   # old\n\n[users.alice]\nreboot = "always"\n\n[[checks]]\nid = "x"\n'

    def test_top_level_and_tables(self):
        new = settings.set_toml(self.TEXT, "reboot", "if-needed")
        self.assertIn('reboot = "if-needed"\n', new)
        self.assertIn("# site", new)
        self.assertEqual(tomllib.loads(new)["users"]["alice"]["reboot"], "always")
        new = settings.set_toml(self.TEXT, "boot_timeout", 600)
        self.assertLess(new.index("boot_timeout"), new.index("[users.alice]"))
        new = settings.set_toml(self.TEXT, "reboot", "never", "users.alice")
        self.assertEqual(tomllib.loads(new)["users"]["alice"]["reboot"], "never")
        self.assertEqual(tomllib.loads(new)["reboot"], "never")
        new = settings.set_toml(self.TEXT, "include_guests", True, "users.bob")
        self.assertIs(tomllib.loads(new)["users"]["bob"]["include_guests"], True)
        self.assertEqual(tomllib.loads(new)["checks"][0]["id"], "x")
        new = settings.set_toml("", "order", ["a", "b"])
        self.assertEqual(tomllib.loads(new)["order"], ["a", "b"])

    def test_multiline_value_refused(self):
        with self.assertRaises((policy.PolicyError, tomllib.TOMLDecodeError)):
            settings.set_toml('order = [\n  "a",\n  "b",\n]\n', "order", ["c"])

    def test_check_config(self):
        settings.check_config(self.TEXT.encode(), pm)
        for text, words in (('reboot = "sometimes"\n', "one of"), ("bogus = 1\n", "unknown setting"),
                            ('boot_timeout = "9"\n', "must be int"), ("include_guests = 1\n", "must be bool"),
                            ("[users.a]\nbad = 1\n", "users.a: unknown"), ("settle_seconds = -1\n", "negative"),
                            ("checks = 3\n", "[[checks]]")):
            with self.assertRaisesRegex(policy.PolicyError, words):
                settings.check_config(text.encode(), pm)


class MenuTests(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("files must be root-owned; run the suite as root")
        self.dir = Path(tempfile.mkdtemp(prefix=".settings-test-", dir=ROOT))
        self.addCleanup(self.cleanup)
        self.config, self.ai, self.log = self.dir / "config.toml", self.dir / "ai.toml", self.dir / "policy.log"
        self.cluster, self.node = self.dir / "policy.toml", self.dir / "node-policy.toml"
        for p, v in (("CLUSTER_POLICY", self.cluster), ("NODE_POLICY", self.node)):
            patcher = patch.object(policy, p, v)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.locks = 0

    def cleanup(self):
        for p in self.dir.iterdir():
            p.unlink()
        self.dir.rmdir()

    @contextmanager
    def lock(self):
        self.locks += 1
        yield

    def write(self, path, text):
        path.write_text(text)
        path.chmod(0o600)

    def menu(self, answers, root=True, editor=None):
        answers = list(answers)
        out = []
        m = settings.Menu(lambda _: answers.pop(0) if answers else None, user="tester", out=out.append,
                          config=self.config, ai_config=self.ai, log=self.log, cluster_lock=self.lock,
                          root=root, run=editor or (lambda argv: 0), env={"EDITOR": "fake"})
        return m, out

    def row(self, m, key):
        m.load()
        return next(r for r in m.rows if r.key == key)

    def test_rows_sources_and_locks(self):
        self.write(self.config, 'reboot = "never"\n')
        m, out = self.menu([])
        r = self.row(m, "reboot")
        self.assertEqual((r.value, r.source, r.kind, r.lock), ("never", str(self.config), "choice", ""))
        r = self.row(m, "permission_mode")
        self.assertEqual(r.value, "manual")
        self.assertIn("policy allows only manual", r.lock)
        self.assertIn("set in the policy", self.row(m, "tools").lock)
        m.render()
        text = "\n".join(out)
        self.assertIn("[locked]", text)
        self.assertIn("edit cluster policy", text)
        self.write(self.cluster, LOCK)
        self.assertIn("locked by policy (site rule)", self.row(m, "permission_mode").lock)
        self.write(self.cluster, "version = 9\n")
        r = self.row(m, "permission_mode")
        self.assertIn("version = 1", r.lock)

    def test_change_user_profile_and_audit(self):
        self.write(self.config, '# keep me\nreboot = "never"\n')
        m, out = self.menu(["always", "m", "y"])
        m.change(self.row(m, "reboot"))
        data = tomllib.loads(self.config.read_text())
        self.assertEqual((data["reboot"], data["users"]["tester"]["reboot"]), ("never", "always"))
        self.assertIn("# keep me", self.config.read_text())
        self.assertEqual(oct(self.config.stat().st_mode & 0o777), "0o600")
        entry = json.loads(self.log.read_text())
        self.assertEqual((entry["action"], entry["key"], entry["table"], entry["value"]),
                         ("config-set", "reboot", "users.tester", "always"))
        self.assertEqual(self.row(m, "reboot").value, "always")

    def test_change_refusals(self):
        m, out = self.menu(["sometimes"])
        m.change(self.row(m, "reboot"))
        self.assertIn("Not changed: choose one of", out[-1])
        m, out = self.menu(["false", "e", "n"])
        m.change(self.row(m, "require_all_online"))
        self.assertEqual(out[-1], "Unchanged.")
        self.assertFalse(self.config.exists())
        m, out = self.menu(["x"], root=False)
        m.change(self.row(m, "reboot"))
        self.assertIn("need root", out[-1])
        m, out = self.menu(["bypass"])
        m.change(self.row(m, "permission_mode"))
        self.assertIn("can't be changed here", out[-1])
        self.assertFalse(self.log.exists())

    def test_ai_permission_mode_within_policy(self):
        self.write(self.cluster, ALLOW_BOTH)
        m, out = self.menu(["bypass", "y"])
        m.change(self.row(m, "permission_mode"))
        self.assertIn("set up the sandbox first", out[-1])
        self.write(self.ai, 'node = "pve-a"\n')
        m, out = self.menu(["bypass", "y"])
        m.change(self.row(m, "permission_mode"))
        self.assertEqual(tomllib.loads(self.ai.read_text()), {"node": "pve-a", "permission_mode": "bypass"})
        self.assertEqual(self.locks, 1)
        r = self.row(m, "permission_mode")
        self.assertEqual((r.value, r.source), ("bypass", str(self.ai)))
        m, out = self.menu(["auto"])
        m.change(self.row(m, "permission_mode"))
        self.assertIn("choose one of manual, bypass", out[-1])

    def test_edit_config_validates(self):
        texts = ["bogus = 1\n", 'reboot = "always"\n']

        def editor(argv):
            Path(argv[-1]).write_text(texts.pop(0))
            return 0
        m, _ = self.menu(["e", "y"], editor=editor)
        with redirect_stdout(io.StringIO()) as o:
            m.edit_config()
        self.assertIn("unknown setting bogus", o.getvalue())
        self.assertEqual(tomllib.loads(self.config.read_text())["reboot"], "always")
        self.assertEqual(json.loads(self.log.read_text())["layer"], "config")

    def test_loop(self):
        self.write(self.config, "")
        m, out = self.menu([])
        m.load()
        number = str(next(i for i, r in enumerate(m.rows, 1) if r.key == "reboot"))
        m, out = self.menu([number, "never", "e", "y", "9999", "q"])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(m.loop(), 0)
        self.assertEqual(tomllib.loads(self.config.read_text())["reboot"], "never")
        self.assertIn("Pick a number", "\n".join(out))
        with patch.object(policy, "cmd_edit", return_value=0) as edit:
            m, _ = self.menu(["n", None])
            m.loop()
        edit.assert_called_once()
        self.assertTrue(edit.call_args.args[0])

    def test_shell_command(self):
        shell = cli.Shell.__new__(cli.Shell)
        shell.ask = lambda _: None
        with patch.object(settings, "Menu") as menu:
            self.assertTrue(shell.slash("/settings"))
        menu.return_value.loop.assert_called_once()
        self.assertIn("/settings", cli.SLASH)


if __name__ == "__main__":
    unittest.main()
