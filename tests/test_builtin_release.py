"""Offline release checks. No target commands are executed."""
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import bootstrap as b
import pvem_cli
import pvem_update


class BuiltinRelease(unittest.TestCase):
    def show(self, folder, command, ref):
        self.assertEqual(command, "show")
        return (folder / ref.split(":")[1]).read_text()

    def test_release_matches_updater_and_signed_checks(self):
        with patch.object(pvem_update, "git", side_effect=self.show):
            version, notes = pvem_update.release(ROOT, "a" * 40)
        self.assertEqual(version, "2.16.0")
        self.assertEqual({b.pm.VERSION, pvem_cli.VERSION}, {version})
        for detail in ("maintenance.yml", "pvem maintenance-check", "pvem help maintenance"):
            self.assertIn(detail, notes)
            self.assertIn(detail, (ROOT / "README.md").read_text())
        # The installed agent refuses to import from a non-root checkout.
        self.assertIn(f'AGENT_VERSION = "{version}"', (ROOT / "pve_maint_agent.py").read_text().splitlines())
        for name in ("cluster", "degraded"):
            fixture = ROOT / "docs/crescendo/fixtures" / f"{name}.json"
            self.assertEqual(json.loads(fixture.read_text())["nodes"][0]["agent_version"], version, name)
        for command in ("enable", "disable", "status", "--follow"):
            self.assertIn(f"pvem crescendo logs {command}", notes)
        for command in ("pvem help crescendo core", "`pvem pair`", "Core IP or domain"):
            self.assertIn(command, notes)
        self.assertNotIn("pvem pair core", notes)
        for guidance in ("pvem-cw-operator", "private local console outside SSH", "CW2-", "CW1-",
                         "local export failed", "pvem enable crescendo", "20–29",
                         "sudo /usr/sbin/pvem update APPLY=0"):
            self.assertIn(guidance, " ".join(notes.split()))
        for name in ("README.md", "docs/crescendo/built-in.md"):
            guide = (ROOT / name).read_text()
            self.assertIn(f"**PVEM {version}.**", guide)
            self.assertIn("pvem help crescendo core", guide)
            self.assertIn("`pvem pair`", guide)
            self.assertNotIn("pvem pair core", guide)
            self.assertIn("local export failed", guide)
        for name, digest in b.CHECKS.items():
            self.assertEqual(b.sha((ROOT / "agent.d.examples" / (name + ".example")).read_bytes()), digest)

    def test_migration_preview_checks_version_without_installing(self):
        revision = "a" * 40
        node = b.pm.Node("edge", "192.0.2.1", 1, True, True)
        cluster = b.pm.Cluster("fixture", "edge", {"edge":node})
        info = dict(node="edge", python=[3, 11], version="2.13.1", standard=True, signed=True,
                    enrolled=True, pin=b.sha(b"fixture"), manifest=b.sha(b.MANIFEST), extensions=b.CHECKS,
                    local=True, bridge=True, stores=[], missing=[])
        with (patch.object(sys, "argv", ["bootstrap.py", "--upgrade", revision, "--nodes", "edge"]),
              patch.object(b.os, "geteuid", return_value=0), patch.object(b.os, "umask"),
              patch.object(b, "checkout_revision", return_value=revision) as checkout,
              patch.object(b, "KEY", Mock()), patch.object(b, "guard") as guard,
              patch.object(b, "public_key", return_value=b"fixture"), patch.object(b, "upgrade_guard") as check,
              patch.object(b.pm, "discover", return_value=cluster), patch.object(b.pm, "Runner"),
              patch.object(b, "execute", return_value=json.dumps(info)), patch.object(b, "bundle") as bundle,
              patch.object(b, "install") as install, patch.object(b, "record_setup") as record,
              redirect_stdout(io.StringIO()) as output):
            b.main()
            self.assertIn("Preview complete", output.getvalue())
            guard.assert_called_once_with(False)
            check.assert_called_once_with(info, "edge", "2.16.0")
            checkout.return_value = "b" * 40
            with self.assertRaisesRegex(b.pm.Abort, "exact reviewed checkout"):
                b.main()
        for operation in (bundle, install, record):
            operation.assert_not_called()

    def test_update_help_requires_explicit_authorization(self):
        target = pvem_cli.Target("update", "Review changes", "agent", "Makefile")
        text = pvem_cli.render_target(Mock(), Mock(targets={}), target)
        self.assertIn("sudo /usr/sbin/pvem update", " ".join(text.split()))
        self.assertIn("APPLY=0", text)

    def test_review_hands_only_pending_nodes_to_patch_bootstrap(self):
        checkout = Path(self.enterContext(tempfile.TemporaryDirectory()))
        base, target = "a" * 40, "b" * 40
        nodes = {"worker": ("2.14.0", base, []), "legacy": ("2.12.0", base, []),
                 "current": ("2.16.0", target, [])}

        def git(folder, command, *args):
            if command == "show":
                return self.show(ROOT, command, *args)
            if command == "rev-parse":
                return target
            self.assertIn(command, ("merge-base", "diff", "log", "checkout"))
            return ""

        with (patch.object(pvem_update, "fetch", return_value=target),
              patch.object(pvem_update, "git", side_effect=git) as repo,
              patch.object(pvem_update, "inspect_cluster", return_value=nodes) as inspect,
              patch.object(sys, "stdin", Mock()), redirect_stdout(io.StringIO()) as output,
              patch.object(output, "isatty", return_value=True), patch("builtins.input", return_value="update"),
              patch.object(subprocess, "run") as launch):
            pvem_update.update(checkout, preview=False)
        self.assertIn("2.14.0 (aaaaaaaaaaaa) -> 2.16.0", output.getvalue())
        self.assertEqual([c.args for c in inspect.call_args_list], [("2.16.0",), ("2.16.0",)])
        repo.assert_any_call(checkout, "merge-base", "--is-ancestor", base, target)
        repo.assert_any_call(checkout, "checkout", "--detach", target)
        launch.assert_called_once_with(
            [sys.executable, "-I", "-B", "bootstrap.py", "--apply", "--upgrade", target, "--nodes", "worker,legacy"],
            cwd=checkout, check=True)

    def query(self, stdout, code=0, stderr="", error=None):
        self.assertTrue(b.INSPECT.startswith(b.PACKAGE_PREFLIGHT))
        result = subprocess.CompletedProcess([], code, stdout, stderr)
        with patch.object(subprocess, "run", return_value=result, side_effect=error) as run:
            try:
                exec(b.PACKAGE_PREFLIGHT, {})
            finally:
                run.assert_called_once_with(
                    ["/usr/bin/dpkg-query", "-W", r"-f=${Package}\t${db:Status-Status}\n"],
                    text=True, capture_output=True, timeout=30)

    def test_absent_or_removed_packages_allow_upgrade(self):
        self.query("dpkg\tinstalled\npve-maint\tinstalled\n")
        self.query("dpkg\tinstalled\npvem-workspaces\tconfig-files\npvem-vm-chat\tnot-installed\n")

    def test_conflicts_include_partial_and_multiarch_installs(self):
        for name in ("pvem-workspaces", "pvem-vm-chat"):
            for state in ("installed", "half-installed", "unpacked", "half-configured",
                          "triggers-awaited", "triggers-pending"):
                with self.subTest(name=name, state=state), self.assertRaisesRegex(SystemExit, name):
                    self.query(f"dpkg\tinstalled\n{name}:amd64\t{state}\n")
        with self.assertRaisesRegex(SystemExit, "pvem-vm-chat, pvem-workspaces.*Back up"):
            self.query("dpkg\tinstalled\npvem-workspaces\tinstalled\npvem-vm-chat\tinstalled\n")

    def test_unverified_database_blocks_without_echoing_diagnostics(self):
        for options in (dict(stdout=""), dict(stdout="other\tinstalled\n"),
                        dict(stdout="dpkg\tinstalled\npvem-vm-chat\tunexpected\n"),
                        dict(stdout="dpkg\tinstalled\n", code=1), dict(stdout="dpkg\tinstalled\n", stderr="marker"),
                        dict(stdout="", error=OSError("marker")),
                        dict(stdout="", error=subprocess.TimeoutExpired("marker", 30))):
            with self.assertRaisesRegex(SystemExit, "Cannot verify") as caught:
                self.query(**options)
            self.assertNotIn("marker", str(caught.exception))

    def test_second_node_conflict_precedes_build_sign_and_install(self):
        revision = "a" * 40
        nodes = {name: b.pm.Node(name, "192.0.2.1", i, True, i == 2)
                 for i, name in enumerate(("a", "b"), 1)}
        cluster = b.pm.Cluster("fixture", "b", nodes)
        runner = Mock()
        runner.run.side_effect = [
            subprocess.CompletedProcess([], 0, json.dumps(dict(
                node="a", python=[3, 11], version="2.10.0", standard=True, signed=True,
                enrolled=True, pin=b.sha(b"fixture"), manifest=b.sha(b.MANIFEST), extensions=b.CHECKS,
                local=True, bridge=True, stores=[], missing=[])), ""),
            subprocess.CompletedProcess([], 1, "", "Standalone package conflict: pvem-vm-chat"),
        ]
        with (patch.object(sys, "argv", ["bootstrap.py", "--apply", "--upgrade", revision, "--nodes", "a,b"]),
              patch.object(b.os, "geteuid", return_value=0), patch.object(b.os, "umask"),
              patch.object(b, "checkout_revision", return_value=revision), patch.object(b, "KEY", Mock()),
              patch.object(b, "public_key", return_value=b"fixture"), patch.object(b, "guard"),
              patch.object(b, "upgrade_guard"), patch.object(b.pm, "discover", return_value=cluster),
              patch.object(b.pm, "Runner", return_value=runner), patch.object(b, "bundle") as bundle,
              patch.object(b, "install") as install, patch.object(subprocess, "run") as build,
              redirect_stdout(io.StringIO()), self.assertRaisesRegex(b.pm.Abort, "b: .*pvem-vm-chat")):
            b.main()
        self.assertEqual(runner.run.call_count, 2)
        for call in runner.run.call_args_list:
            self.assertIn("db:Status-Status", call.args[1])
        build.assert_not_called()
        bundle.assert_not_called()
        install.assert_not_called()

    def test_install_rechecks_before_changes(self):
        runner = Mock()
        runner.run.return_value = subprocess.CompletedProcess([], 1, "", "Standalone package conflict: pvem-workspaces")
        with patch.object(b, "guard"), self.assertRaisesRegex(b.pm.Abort, "a: .*pvem-workspaces"):
            b.install(runner, b.pm.Node("a", "192.0.2.1", 1, True, True), None, None, None, None, True)
        runner.run.assert_called_once()
        self.assertIn("db:Status-Status", runner.run.call_args.args[1])
        runner.put.assert_not_called()
