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
    def test_herdr_filters_guest_terminal_metadata_and_keeps_color(self):
        stream = h.ai.EscapeFilter(herdr=True)
        self.assertEqual(stream.feed(b"safe\x1b]0;title"), b"safe")
        self.assertEqual(stream.feed(b"\x07\x1b[32mready"), b"\x1b[32mready")
        self.assertEqual(stream.feed(b"\x1b]7501;demo\x1b\\"), b"")
        self.assertEqual(h.ai.gate.rules_floor("ls /run/pvem-herdr/u0")[0], "deny")

    def setUp(self):
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.app = h.Workspace("alpha")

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
        self.enterContext(patch.object(h.ctx, "protected_bytes", side_effect=lambda p, n: p.read_bytes()))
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
        self.assertEqual(binary.stat().st_mode & 0o777, 0o600)
        binary.write_bytes(b"modified")
        with self.assertRaises(h.ai.pm.Abort):
            h.install()

    def test_menu_alias_and_legacy_args(self):
        old = os.umask(0o077)
        self.addCleanup(os.umask, old)
        with (
            patch.object(h.os, "geteuid", return_value=0),
            patch.object(h.ai, "need_tty"),
            patch.object(h.ex, "folders"),
            patch("builtins.input", return_value="3"),
            patch.object(h, "launch", return_value=0) as launch,
        ):
            self.assertEqual(h.main([]), 0)
            launch.assert_called_once_with("both", None, None, None)
            h.main(["TOOL=codex", "PROJECT=alpha", "NODE=dev", "MODE=manual"])
            launch.assert_called_with("codex", "alpha", "dev", "manual")
            with self.assertRaises(h.ai.pm.Abort):
                h.main(["both", "--project", "../invalid"])

    def test_one_node_requires_both_credentials(self):
        with (
            patch.object(h.ai, "choose_session_host", return_value="dev") as choose,
            patch.object(h.ai, "load_conf", return_value={}),
            patch.object(h.ai, "placement_probe", side_effect=["subscription", "sign-in needed"]),
            patch.object(h.ai, "cmd_session") as session,
        ):
            with self.assertRaisesRegex(h.ai.pm.Abort, "ai-login codex --node dev"):
                h.launch("both", "alpha", None, None)
            choose.assert_called_once_with("both")
            session.assert_not_called()

    def session(self, action="both", deny=False, broken=False):
        env = Mock()
        env.node.name = "dev"
        env.cluster.local = "pve"
        self.enterContext(patch.object(h.ai, "Env", return_value=env))
        self.enterContext(patch.object(h.ai, "need_tty"))
        policy = self.enterContext(patch.object(h.ai, "session_policy", return_value=("manual", "", [])))
        if deny:
            policy.side_effect = [("manual", "", []), h.ai.pm.Abort("codex blocked")]
        cls = self.enterContext(patch.object(h.ai, "SessionVM"))
        vm = cls.return_value
        vm.vmid = 212
        vm.created = True
        vm.save_login.side_effect = [OSError(), True]
        vm.harvest.return_value = ""
        start = self.enterContext(patch.object(h.ai, "start_bridge"))
        start.return_value.poll.return_value = None
        self.enterContext(patch.object(h.ai, "updates_banner", return_value=""))
        self.enterContext(patch.object(h.ai.cli, "default_makefile", return_value=ROOT / "Makefile"))
        prep = self.enterContext(patch.object(self.app, "prepare"))
        self.enterContext(patch.object(h.ai, "passthrough", return_value=0))
        self.enterContext(patch("builtins.input", side_effect=["r", ""]))
        if broken:
            prep.side_effect = h.ai.pm.Abort("checksum mismatch")

        def launch():
            return h.ai.cmd_session(dict(h.ai.DEFAULTS), action, workspace=self.app)

        if deny or broken:
            with self.assertRaises(h.ai.pm.Abort):
                launch()
            start.assert_not_called()
            if deny:
                cls.assert_not_called()
            else:
                vm.close.assert_called_once()
                vm.inject.assert_not_called()
            return
        self.assertEqual(launch(), 0)
        cls.assert_called_once()
        vm.open.assert_called_once()
        vm.close.assert_called_once()
        prep.assert_called_once()
        start.assert_called_once()
        self.assertEqual(env.ssh_vm.call_args.args[4], "herdr")
        tools = h.ai.TOOLS if action == "both" else (action,)
        self.assertEqual(vm.guest_tools, tools)
        self.assertEqual([c.args[1] for c in policy.call_args_list], list(tools))
        for method in (vm.inject, vm.save_login):
            self.assertEqual([c.args[0] for c in method.call_args_list], list(tools))
        vm.harvest.assert_called_once()

    def test_one_vm_one_bridge_both_agents_and_reattach(self):
        self.session()

    def test_claude_only(self):
        self.session("claude")

    def test_codex_only(self):
        self.session("codex")

    def test_refusal_precedes_clone(self):
        self.session(deny=True)

    def test_setup_failure_destroys_single_clone(self):
        self.session(broken=True)

    def test_guest_digest_rechecked_before_transfer(self):
        vm = Mock()
        vm.env.gmust.return_value = "x86_64"
        with (
            patch.object(h.ctx, "protected_bytes", return_value=b"wrong"),
            self.assertRaisesRegex(h.ai.pm.Abort, "checksum"),
        ):
            self.app.prepare(vm, Mock())
        vm.env.ssh_vm.assert_not_called()
        vm.env.push.assert_not_called()

    def test_mcp_dispatch_requires_a_selected_provider(self):
        operator = h.ai.Approver(ROOT / "Makefile", "test")
        operator.log = Mock()
        operator.exchange = self.app
        queue = Mock(tool="claude")
        queue.submit.return_value = {"revision": "empty"}
        self.app.queues = {"claude": queue}
        request = {"kind": "operation", "target": "herdr_status", "args": {}}
        for provider in (None, "codex", "unknown", []):
            self.assertEqual(operator.handle(dict(request, provider=provider))["decision"], "error")
        queue.submit.assert_not_called()
        self.assertEqual(operator.handle(dict(request, provider="claude"))["decision"], "answered")
        queue.submit.assert_called_once_with("herdr_status", {})

    def test_review_selects_one_queue_on_host(self):
        self.app.queues = {t: Mock(jobs={"a": {"state": "pending"}}) for t in h.ai.TOOLS}
        with patch("builtins.input", return_value="2"):
            self.app.review()
        self.app.queues["codex"].review.assert_called_once()
        self.app.queues["claude"].review.assert_not_called()

    def test_restore_checks_scan_approval_and_revision(self):
        vm, approver, link = Mock(), Mock(), Mock()
        link.path = self.home / "test"
        link.call.return_value = {"project": "alpha", "revision": "old", "writer": "codex", "text": "test"}
        self.app.queues = {"claude": Mock(herdr=link), "codex": Mock()}
        with (
            patch.object(h.ex, "approve", side_effect=[False, True, True, False, True, True]),
            patch.object(h.ex, "scan_checkpoint", side_effect=[ValueError(), b"test", b"test"]),
        ):
            for _ in range(3):
                self.app.restore(vm, approver)
            link.snapshot.return_value = {"revision": "changed"}
            with self.assertRaises(ValueError):
                self.app.restore(vm, approver)
        vm.env.push.assert_not_called()

    def test_credential_revisions_do_not_collide(self):
        env = Mock(conf=dict(h.ai.DEFAULTS, auth_claude="subscription", auth_codex="subscription"))
        vm = h.ai.SessionVM(env, "test")
        vm.guest_tools = h.ai.TOOLS
        env.must.side_effect = ["a" * 64, "b" * 64]
        for t in vm.guest_tools:
            env.run.return_value.returncode = 0
            env.run.return_value.stdout = h.json.dumps({"out-data": "c" * 64 + "  " + h.ai.LOGIN_FILES[t][0]})
            vm.inject(t, None)
            self.assertIn("pvem-" + t, env.run.call_args.args[0])
        self.assertEqual(vm.vault_hash, {"claude": "a" * 64, "codex": "b" * 64})
        self.assertEqual(set(vm.cred_hash), {".claude/.credentials.json", ".codex/auth.json"})


if __name__ == "__main__":
    unittest.main()
