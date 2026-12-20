"""Exercise the prompt and pinned checkout against a disposable main branch."""
from contextlib import redirect_stdout
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_update as u
import pvem_ai as ai


class Update(unittest.TestCase):
    def setUp(self):
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.repo = base/"origin"
        self.review = base/"review"
        self.repo.mkdir()
        self.review.mkdir()
        self.out = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(sys.stdin, "isatty", return_value=True))
        self.enterContext(patch.object(sys.stdout, "isatty", return_value=True))
        u.git(self.repo, "init", "-b", "main")
        self.old = self.commit("2.9.0")
        self.new = self.commit("2.10.0")
        self.inventory = {"node1": ("2.9.0",self.old,[])}
        self.inspect = self.enterContext(patch.object(u,"inspect_cluster",return_value=self.inventory))
        self.enterContext(patch.object(u, "fetch", side_effect=self.fetch))

    def commit(self, version):
        (self.repo/"pve_maint.py").write_text(f'VERSION = "{version}"\nraise Exception("must not run")\n')
        (self.repo/"UPDATE.md").write_text(f"# PVEM {version}\n\nRelease text\x1b[2J\n")
        (self.repo/"bootstrap.py").write_text(
            'from pathlib import Path\nimport sys\nPath("ran").write_text(" ".join(sys.argv[1:]))\n')
        u.git(self.repo, "add", ".")
        u.git(self.repo, "-c", "user.email=test@example.invalid", "-c", "user.name=Test",
              "commit", "-m", f"publish version {version}")
        return u.git(self.repo,"rev-parse","HEAD")

    def fetch(self, folder):
        u.git(folder,"clone","--no-checkout","--no-tags","--single-branch","--branch","main",
              "--",str(self.repo),".")
        return u.git(folder,"rev-parse","refs/remotes/origin/main^{commit}")

    def run_review(self, *answers, preview=False):
        with patch("builtins.input",side_effect=answers) as prompt:
            u.update(self.review,preview)
        return prompt

    def test_preview_no_checkout(self):
        self.run_review(preview=True).assert_not_called()
        text = self.out.getvalue()
        for field in ("Release text","node1",self.new,"pve_maint.py","publish version 2.10.0"):
            self.assertIn(field,text)
        self.assertNotIn("\x1b",text)
        self.assertFalse((self.review/"bootstrap.py").exists())

    def test_noninteractive_cannot_apply(self):
        with patch.object(sys.stdin,"isatty",return_value=False):
            self.run_review("update").assert_not_called()
        self.assertFalse((self.review/"ran").exists())

    def test_diff_then_decline(self):
        self.run_review("d","yes")
        self.assertIn("diff --git",self.out.getvalue())
        self.assertFalse((self.review/"bootstrap.py").exists())

    def test_main_moves_during_confirmation(self):
        def answer(question):
            self.assertIn(self.new[:12],question)
            self.commit("2.11.0")
            return "update"
        with patch("builtins.input",side_effect=answer):
            u.update(self.review,False)
        self.assertEqual(u.git(self.review,"rev-parse","HEAD"),self.new)
        self.assertEqual((self.review/"ran").read_text(),f"--apply --upgrade {self.new} --nodes node1")

    def test_no_changes_no_prompt(self):
        self.inspect.return_value={"node1":("2.10.0",self.new,[])}
        self.run_review().assert_not_called()
        self.assertIn("Already up to date",self.out.getvalue())

    def test_resume_skips_completed_nodes(self):
        self.inventory["node2"]=("2.10.0",self.new,[])
        self.run_review("update")
        self.assertTrue((self.review/"ran").read_text().endswith("--nodes node1"))

    def test_changed_inventory_aborts(self):
        self.inspect.side_effect=[self.inventory,{}]
        with self.assertRaisesRegex(u.pm.Abort,"cluster changed"):
            self.run_review("update")
        self.assertFalse((self.review/"bootstrap.py").exists())

    def test_wrong_summary_version_aborts(self):
        (self.repo/"UPDATE.md").write_text("# PVEM 2.8.0\nOld notes")
        u.git(self.repo,"-c","user.name=Test","-c","user.email=test@example.invalid","commit","-am","wrong notes")
        with self.assertRaisesRegex(u.pm.Abort,"UPDATE.md"):
            self.run_review("update")
        self.inspect.assert_not_called()

    def test_unrelated_history_aborts(self):
        self.inspect.return_value={"node1":("2.9.0","f"*40,[])}
        with self.assertRaisesRegex(u.pm.Abort,"node1 was set up from ffffffffffff.*ROLLBACK.md section 4"):
            self.run_review("update")
        self.assertFalse((self.review/"ran").exists())

    def test_mcp_cannot_update(self):
        shell=ai.Approver(ROOT/"Makefile","test")
        target=shell.cat.targets["update"]
        self.assertEqual(target.risk,"change")
        self.assertIn("not available",shell.refusal(target,{}))

    def test_upgrade_guards(self):
        info = {"version":"2.10.0"}
        with self.assertRaisesRegex(u.pm.Abort,"downgrade"):
            u.setup.upgrade_guard(info, "a", "2.9.0")
        with patch.object(u.pm.Ledger, "statuses",return_value={"a":dict(
                signed_manifest=True, ts=u.pm.now_iso(), busy=True)}):
            with self.assertRaisesRegex(u.pm.Abort,"idle agent"):
                u.setup.upgrade_guard(info, "a", "2.10.0")
