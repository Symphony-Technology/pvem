"""Feature policies: parsing, layering, decisions, AI settings rendering, the editor flow and
enforcement in AI sessions and Crescendo paired chats. Temporary root-owned files only: no
/etc/pve, no VM, no editor, nothing is installed outside the test directory."""
import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout, redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
import pvem_policy as policy   # noqa: E402
import pvem_ai as ai           # noqa: E402
import pve_maint as pm         # noqa: E402

VM = ROOT / "ai" / "vm"
LOCK_BYPASS = 'version = 1\n[ai_sandbox.permission_mode]\nvalue = "bypass"\nlocked = true\nreason = "lab"\n'
ALLOW_BOTH = 'version = 1\n[ai_sandbox.permission_mode]\nvalue = "manual"\nallowed = ["manual", "bypass"]\n'
CLAUDE_ONLY = 'version = 1\n[ai_sandbox]\ntools = ["claude"]\n'


class Files(unittest.TestCase):
    """Policy files in a private directory under the (root-owned) checkout, so the ownership
    checks see a trustworthy path. The suite must run as root from a root-owned path."""

    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("policy files must be root-owned; run the suite as root")
        self.dir = Path(tempfile.mkdtemp(prefix=".policy-test-", dir=ROOT))
        self.addCleanup(lambda: [p.unlink() for p in self.dir.iterdir()] and None or self.dir.rmdir())
        self.cluster, self.node, self.log = self.dir / "cluster.toml", self.dir / "node.toml", self.dir / "policy.log"

    def write(self, path, text, mode=0o600):
        path.write_text(text)
        path.chmod(mode)
        return path

    def load(self):
        return policy.load(self.cluster, self.node)


class Parsing(unittest.TestCase):
    def bad(self, text, words):
        with self.assertRaises(policy.PolicyError) as cm:
            policy.parse(text)
        self.assertIn(words, str(cm.exception))

    def test_valid_forms(self):
        self.assertEqual(policy.parse(LOCK_BYPASS)["ai_sandbox"]["permission_mode"],
                         {"value": "bypass", "locked": True, "reason": "lab"})
        short = policy.parse('version = 1\n[ai_sandbox]\npermission_mode = "manual"\ntools = ["codex", "claude"]\n')
        self.assertEqual(short["ai_sandbox"]["permission_mode"]["value"], "manual")
        self.assertEqual(short["ai_sandbox"]["tools"]["value"], ("claude", "codex"))
        self.assertEqual(policy.parse(ALLOW_BOTH)["ai_sandbox"]["permission_mode"]["allowed"], ("manual", "bypass"))
        self.assertEqual(policy.parse("version = 1\n"), {})

    def test_rejects(self):
        self.bad("", "version = 1")
        self.bad("version = 2\n", "version = 1")
        self.bad("version = 1\n[[x]]\n", "unknown section")
        self.bad("version = 1 x", "not valid TOML")
        self.bad('version = 1\n[maintenance]\nreboot = "never"\n', "reserved")
        self.bad('version = 1\n[crescendo]\n', "reserved")
        self.bad('version = 1\n[ai_sandbox]\nshell = true\n', "unknown setting")
        self.bad('version = 1\n[ai_sandbox]\npermission_mode = "auto"\n', "use one of")
        self.bad('version = 1\n[ai_sandbox.permission_mode]\nlocked = true\nallowed = ["manual"]\n', "locked needs a value")
        self.bad('version = 1\n[ai_sandbox.permission_mode]\nvalue = "bypass"\nallowed = ["manual"]\n', "not in allowed")
        self.bad('version = 1\n[ai_sandbox.permission_mode]\nallowed = []\n', "non-empty")
        self.bad('version = 1\n[ai_sandbox.permission_mode]\nlocked = "yes"\nvalue = "manual"\n', "true or false")
        self.bad('version = 1\n[ai_sandbox.permission_mode]\nvalue = "manual"\ncmd = "x"\n', "unknown key")
        self.bad('version = 1\n[ai_sandbox.permission_mode]\nreason = "x"\n', "set value, allowed or both")
        self.bad('version = 1\n[ai_sandbox]\ntools = ["claude", "claude"]\n', "distinct")
        self.bad('version = 1\n[ai_sandbox]\ntools = ["gemini"]\n', "unknown gemini")
        self.bad('version = 1\n[ai_sandbox.tools]\nallowed = ["claude"]\n', "give the list as value")


def layer(label, text):
    return (label, Path(f"/{label}"), policy.parse(text) if text else None, "0" * 64 if text else None)


class Resolution(unittest.TestCase):
    def eff(self, cluster=None, node=None):
        return policy.resolve([layer("cluster", cluster), layer("node", node)])

    def test_no_policy_is_built_in(self):
        e = self.eff()
        mode = e[("ai_sandbox", "permission_mode")]
        self.assertEqual((mode.value, mode.allowed, mode.locked), ("manual", ("manual",), False))
        self.assertEqual(e[("ai_sandbox", "tools")].value, ("claude", "codex"))
        self.assertFalse(policy.active([layer("cluster", None), layer("node", None)]))
        self.assertEqual(policy.digest([layer("cluster", None)]), "")

    def test_cluster_lock_and_allow(self):
        mode = self.eff(LOCK_BYPASS)[("ai_sandbox", "permission_mode")]
        self.assertEqual((mode.value, mode.allowed, mode.locked, mode.reason), ("bypass", ("bypass",), True, "lab"))
        mode = self.eff(ALLOW_BOTH)[("ai_sandbox", "permission_mode")]
        self.assertEqual((mode.value, mode.allowed, mode.locked), ("manual", ("manual", "bypass"), False))
        value_only = 'version = 1\n[ai_sandbox]\npermission_mode = "bypass"\n'
        mode = self.eff(value_only)[("ai_sandbox", "permission_mode")]
        self.assertEqual((mode.value, mode.allowed), ("bypass", ("manual", "bypass")))

    def test_node_only_narrows(self):
        node_bypass = 'version = 1\n[ai_sandbox]\npermission_mode = "bypass"\n'
        mode = self.eff(None, node_bypass)[("ai_sandbox", "permission_mode")]
        self.assertEqual((mode.value, mode.allowed), ("manual", ("manual",)))
        self.assertTrue(any("outside" in s for s in mode.sources))
        node_manual = 'version = 1\n[ai_sandbox.permission_mode]\nvalue = "manual"\nlocked = true\n'
        mode = self.eff(ALLOW_BOTH, node_manual)[("ai_sandbox", "permission_mode")]
        self.assertEqual((mode.value, mode.allowed, mode.locked), ("manual", ("manual",), True))
        mode = self.eff(ALLOW_BOTH, node_bypass)[("ai_sandbox", "permission_mode")]
        self.assertEqual((mode.value, mode.allowed), ("bypass", ("manual", "bypass")))
        tools = self.eff('version = 1\n[ai_sandbox]\ntools = ["codex"]\n', CLAUDE_ONLY)[("ai_sandbox", "tools")]
        self.assertEqual(tools.value, ())

    def test_conflicting_locks_fail_closed(self):
        node_manual = 'version = 1\n[ai_sandbox.permission_mode]\nvalue = "manual"\nlocked = true\n'
        e = self.eff(LOCK_BYPASS, node_manual)
        self.assertTrue(e[("ai_sandbox", "permission_mode")].error)
        with self.assertRaises(policy.PolicyError):
            policy.choose(e, "ai_sandbox", "permission_mode")

    def test_choose(self):
        e = self.eff()
        self.assertEqual(policy.choose(e, "ai_sandbox", "permission_mode"), ("manual", ""))
        self.assertEqual(policy.choose(e, "ai_sandbox", "permission_mode", requested="manual"), ("manual", ""))
        with self.assertRaisesRegex(policy.PolicyError, "limited to manual"):
            policy.choose(e, "ai_sandbox", "permission_mode", requested="bypass")
        value, note = policy.choose(e, "ai_sandbox", "permission_mode", configured="bypass")
        self.assertEqual(value, "manual")
        self.assertIn("outside the policy", note)
        e = self.eff(LOCK_BYPASS)
        with self.assertRaisesRegex(policy.PolicyError, r"locked to bypass \(lab\)"):
            policy.choose(e, "ai_sandbox", "permission_mode", requested="manual")
        self.assertEqual(policy.choose(e, "ai_sandbox", "permission_mode", configured="manual")[0], "bypass")
        e = self.eff(ALLOW_BOTH)
        self.assertEqual(policy.choose(e, "ai_sandbox", "permission_mode", configured="bypass"), ("bypass", ""))
        self.assertEqual(policy.choose(e, "ai_sandbox", "permission_mode", requested="manual",
                                       configured="bypass"), ("manual", ""))
        e = self.eff(None, CLAUDE_ONLY)
        policy.require_member(e, "ai_sandbox", "tools", "claude")
        with self.assertRaisesRegex(policy.PolicyError, "codex from x refused"):
            policy.require_member(e, "ai_sandbox", "tools", "codex", "x")


class Rendering(unittest.TestCase):
    def test_manual_is_byte_identical(self):
        files = policy.render_ai("manual", VM)
        self.assertEqual(files["/etc/claude-code/managed-settings.json"], (VM / "managed-settings.json").read_bytes())
        self.assertEqual(files["/etc/codex/managed_config.toml"], (VM / "codex-managed_config.toml").read_bytes())
        self.assertEqual(files["/etc/codex/requirements.toml"], (VM / "codex-requirements.toml").read_bytes())

    def test_bypass(self):
        import tomllib
        files = policy.render_ai("bypass", VM)
        perms = json.loads(files["/etc/claude-code/managed-settings.json"])["permissions"]
        self.assertEqual(perms, {"defaultMode": "bypassPermissions", "disableAutoMode": "disable"})
        shipped = json.loads((VM / "managed-settings.json").read_bytes())
        rendered = json.loads(files["/etc/claude-code/managed-settings.json"])
        self.assertEqual({k: v for k, v in rendered.items() if k != "permissions"},
                         {k: v for k, v in shipped.items() if k != "permissions"})
        config = tomllib.loads(files["/etc/codex/managed_config.toml"].decode())
        self.assertEqual((config["approval_policy"], config["sandbox_mode"]), ("never", "workspace-write"))
        self.assertIn("pvem", config["mcp_servers"])
        req = tomllib.loads(files["/etc/codex/requirements.toml"].decode())
        self.assertEqual(req["allowed_approval_policies"], ["never"])
        self.assertEqual(req["allowed_sandbox_modes"], ["read-only", "workspace-write"])
        with self.assertRaises(policy.PolicyError):
            policy.render_ai("auto", VM)

    def test_shape_change_refused(self):
        with tempfile.TemporaryDirectory() as d:
            for name in ("managed-settings.json", "codex-managed_config.toml", "codex-requirements.toml"):
                (Path(d) / name).write_bytes((VM / name).read_bytes())
            (Path(d) / "codex-requirements.toml").write_text('allowed_approval_policies = ["on-request"]\n')
            with self.assertRaisesRegex(policy.PolicyError, "changed shape"):
                policy.render_ai("bypass", Path(d))


class FileSafety(Files):
    def test_missing_files_mean_built_in(self):
        eff, ls = self.load()
        self.assertFalse(policy.active(ls))
        self.assertEqual(eff[("ai_sandbox", "permission_mode")].value, "manual")

    def test_unsafe_files_fail_closed(self):
        self.write(self.cluster, LOCK_BYPASS, 0o620)
        with self.assertRaisesRegex(policy.PolicyError, "writable by group"):
            self.load()
        self.cluster.unlink()
        target = self.write(self.dir / "real.toml", LOCK_BYPASS)
        self.cluster.symlink_to(target)
        with self.assertRaisesRegex(policy.PolicyError, "symlink"):
            self.load()
        self.cluster.unlink()
        os.link(target, self.cluster)
        with self.assertRaisesRegex(policy.PolicyError, "hard link"):
            self.load()
        self.cluster.unlink()
        target.unlink()
        self.write(self.node, "version = 1\n[ai_sandbox]\nbogus = 1\n")
        with self.assertRaisesRegex(policy.PolicyError, "unknown setting"):
            self.load()
        self.write(self.node, "x" * (policy.LIMIT + 1))
        with self.assertRaisesRegex(policy.PolicyError, "larger"):
            self.load()

    def test_show_and_check(self):
        self.write(self.cluster, LOCK_BYPASS)
        self.write(self.node, CLAUDE_ONLY)
        eff, ls = self.load()
        out = io.StringIO()
        policy.show(eff, ls, out)
        text = out.getvalue()
        self.assertIn("bypass  allowed: bypass  LOCKED  (looser than built-in)", text)
        self.assertIn("reason: lab", text)
        self.assertIn("ai_sandbox.tools             claude", text)
        self.assertEqual(len(policy.digest(ls)), 16)
        with patch.object(policy, "CLUSTER_POLICY", self.cluster), patch.object(policy, "NODE_POLICY", self.node):
            with redirect_stdout(io.StringIO()) as o:
                self.assertEqual(policy.main(["show", "--json"]), 0)
            data = json.loads(o.getvalue())
            self.assertEqual(data["settings"]["ai_sandbox.permission_mode"]["value"], "bypass")
            with redirect_stdout(io.StringIO()):
                self.assertEqual(policy.main(["check"]), 0)
                self.assertEqual(policy.main(["check", str(self.cluster)]), 0)
            self.write(self.node, 'version = 1\n[ai_sandbox.permission_mode]\nvalue = "manual"\nlocked = true\n')
            with redirect_stderr(io.StringIO()) as err, redirect_stdout(io.StringIO()):
                self.assertEqual(policy.main(["check"]), 1)
                self.assertEqual(policy.main(["show"]), 1)
            self.assertIn("leave no value", err.getvalue())


class Editing(Files):
    """`pvem policy edit` with a fake editor: a callable that rewrites the temporary copy."""

    def edit(self, contents, answers, node_layer=False, rc=0, locked=None):
        contents, answers = list(contents), list(answers)
        seen = []

        def editor(argv):
            path = Path(argv[-1])
            seen.append((argv, oct(path.stat().st_mode & 0o777), path.read_text()))
            if contents:
                path.write_text(contents.pop(0))
            return rc

        lock = locked or self.fake_lock
        with redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            code = policy.cmd_edit(node_layer, ask=lambda _: answers.pop(0), run=editor,
                                   env={"EDITOR": "fake-editor --flag"}, cluster=self.cluster, node=self.node,
                                   log=self.log, cluster_lock=lock)
        return code, out.getvalue() + err.getvalue(), seen

    @contextmanager
    def fake_lock(self):
        self.locked = getattr(self, "locked", 0) + 1
        yield

    def test_new_valid_file_installed_and_audited(self):
        code, out, seen = self.edit([LOCK_BYPASS], ["y"])
        self.assertEqual(code, 0, out)
        self.assertEqual(self.cluster.read_text(), LOCK_BYPASS)
        self.assertEqual(oct(self.cluster.stat().st_mode & 0o777), "0o600")
        self.assertEqual(seen[0][0][:2], ["fake-editor", "--flag"])
        self.assertEqual(seen[0][1], "0o600")
        self.assertIn("version = 1", seen[0][2])     # the commented template
        self.assertEqual(self.locked, 1)
        entry = json.loads(self.log.read_text())
        self.assertEqual((entry["action"], entry["layer"], entry["old_sha256"]), ("edit", "cluster", None))
        self.assertEqual(entry["new_sha256"], hashlib.sha256(LOCK_BYPASS.encode()).hexdigest())
        self.assertNotIn("bypass", self.log.read_text())   # hashes only, never the contents
        self.assertIn("LOCKED", out)
        self.assertEqual(list(self.dir.glob(".*tmp*")), [])

    def test_invalid_then_discard_leaves_file(self):
        self.write(self.cluster, ALLOW_BOTH)
        code, out, _ = self.edit(['version = 1\n[ai_sandbox]\npermission_mode = "auto"\n'], ["d"])
        self.assertEqual(code, 1)
        self.assertIn("Not installed", out)
        self.assertEqual(self.cluster.read_text(), ALLOW_BOTH)
        self.assertFalse(self.log.exists())

    def test_invalid_then_edit_again(self):
        code, out, seen = self.edit(["version = 1\n[updates]\n", CLAUDE_ONLY], ["e", "y"], node_layer=True)
        self.assertEqual(code, 0, out)
        self.assertEqual(len(seen), 2)
        self.assertIn("[updates]", seen[1][2])        # the second round reopens the broken text
        self.assertEqual(self.node.read_text(), CLAUDE_ONLY)
        self.assertFalse(self.cluster.exists())
        self.assertEqual(json.loads(self.log.read_text())["layer"], "node")

    def test_conflict_with_other_layer_caught(self):
        self.write(self.cluster, LOCK_BYPASS)
        manual = 'version = 1\n[ai_sandbox.permission_mode]\nvalue = "manual"\nlocked = true\n'
        code, out, _ = self.edit([manual], ["d"], node_layer=True)
        self.assertEqual(code, 1)
        self.assertIn("leave no value", out)
        self.assertFalse(self.node.exists())

    def test_declined_no_change_editor_error_and_no_terminal(self):
        self.write(self.cluster, ALLOW_BOTH)
        self.assertEqual(self.edit([LOCK_BYPASS], ["n"])[0], 1)
        self.assertEqual(self.cluster.read_text(), ALLOW_BOTH)
        code, out, _ = self.edit([], [])
        self.assertEqual((code, "No changes." in out), (0, True))
        self.assertEqual(self.edit([LOCK_BYPASS], [], rc=1)[0], 1)
        self.assertEqual(self.cluster.read_text(), ALLOW_BOTH)

        def eof(_):
            raise EOFError
        with redirect_stdout(io.StringIO()):
            code = policy.cmd_edit(False, ask=eof, run=lambda a: Path(a[-1]).write_text("bad") and 0,
                                   env={"EDITOR": "x"}, cluster=self.cluster, node=self.node, log=self.log,
                                   cluster_lock=self.fake_lock)
        self.assertEqual(code, 1)
        self.assertEqual(self.cluster.read_text(), ALLOW_BOTH)

    def test_concurrent_change_refused(self):
        self.write(self.cluster, ALLOW_BOTH)

        @contextmanager
        def racing_lock():
            self.write(self.cluster, CLAUDE_ONLY)       # someone else installed a change meanwhile
            yield
        code, out, _ = self.edit([LOCK_BYPASS], ["y"], locked=racing_lock)
        self.assertEqual(code, 1)
        self.assertIn("changed while you were editing", out)
        self.assertEqual(self.cluster.read_text(), CLAUDE_ONLY)

    def test_editor_choice(self):
        self.assertEqual(policy.editor_argv({"VISUAL": "code -w", "EDITOR": "vim"}), ["code", "-w"])
        self.assertEqual(policy.editor_argv({"EDITOR": "vim"}), ["vim"])
        with patch.object(policy.shutil, "which", side_effect=lambda n, path: None if n == "nano" else "/usr/bin/vi"):
            self.assertEqual(policy.editor_argv({}), ["/usr/bin/vi"])
        with patch.object(policy.shutil, "which", return_value=None):
            with self.assertRaises(policy.PolicyError):
                policy.editor_argv({})

    def test_cluster_layer_needs_quorum(self):
        with patch.object(pm, "quorum_info", return_value={"quorate": False, "raw_ok": False}), \
             redirect_stderr(io.StringIO()) as err:
            code = policy.cmd_edit(False, ask=lambda _: "y", run=Mock(), env={"EDITOR": "x"},
                                   cluster=self.cluster, node=self.node, log=self.log)
        self.assertEqual(code, 1)
        self.assertIn("not quorate", err.getvalue())


class Sessions(Files):
    """pvem ai session: the decision happens before any VM exists."""

    def decide(self, conf=None, tool="claude", mode=None, handoff=None):
        with patch.object(policy, "CLUSTER_POLICY", self.cluster), patch.object(policy, "NODE_POLICY", self.node):
            return ai.session_policy(conf or {}, tool, mode, handoff)

    def test_no_policy_keeps_todays_behaviour(self):
        mode, note, ls = self.decide()
        self.assertEqual((mode, note, policy.active(ls)), ("manual", "", False))
        with self.assertRaisesRegex(pm.Abort, "limited to manual.*No VM was created"):
            self.decide(mode="bypass")
        mode, note, _ = self.decide({"permission_mode": "bypass"})
        self.assertEqual(mode, "manual")
        self.assertIn("outside the policy", note)
        with self.assertRaisesRegex(pm.Abort, "permission_mode in"):
            self.decide({"permission_mode": "auto"})

    def test_locked_policy_wins(self):
        self.write(self.cluster, LOCK_BYPASS)
        self.assertEqual(self.decide()[0], "bypass")
        self.assertEqual(self.decide({"permission_mode": "manual"})[0], "bypass")
        with self.assertRaisesRegex(pm.Abort, "MODE"):
            self.decide(mode="manual")
        self.assertEqual(self.decide(handoff=("ctx", "rev"))[0], "bypass")

    def test_tools_and_broken_policy(self):
        self.write(self.node, CLAUDE_ONLY)
        with self.assertRaisesRegex(pm.Abort, "codex from the Crescendo handoff refused"):
            self.decide(tool="codex", handoff=("ctx", "rev"))
        self.write(self.node, "version = 3\n")
        with self.assertRaisesRegex(pm.Abort, "version = 1"):
            self.decide()

    def test_cmd_session_refuses_before_any_vm(self):
        self.write(self.cluster, LOCK_BYPASS)
        with patch.object(policy, "CLUSTER_POLICY", self.cluster), patch.object(policy, "NODE_POLICY", self.node), \
             patch.object(ai, "need_tty"), patch.object(ai, "Env") as env, patch.object(ai, "SessionVM") as vm:
            with self.assertRaises(pm.Abort):
                ai.cmd_session({}, "claude", mode="manual")
        env.assert_not_called()
        vm.assert_not_called()

    def test_apply_settings_reads_back(self):
        files = policy.render_ai("bypass", VM)
        good = "".join(f"{hashlib.sha256(d).hexdigest()}  {p}\n" for p, d in files.items())
        env = Mock()
        env.gmust.return_value = good
        vm = ai.SessionVM(env, "test")
        vm.vmid = 192
        vm.apply_settings(files)
        self.assertEqual([c.args[2] for c in env.push.call_args_list], list(files))
        self.assertTrue(all(c.args[3] == "0644" for c in env.push.call_args_list))
        env.gmust.return_value = good.replace(good[:8], "00000000")
        with self.assertRaisesRegex(pm.Abort, "do not match"):
            vm.apply_settings(files)

    def test_session_cli(self):
        with patch.object(ai, "load_conf", return_value={}), patch.object(ai, "cmd_session", return_value=0) as s, \
             patch.object(ai.os, "geteuid", return_value=0):
            ai.main(["session", "codex", "--node", "pve-a", "--mode", "bypass"])
            s.assert_called_with({}, "codex", mode="bypass")
            ai.main(["session", "claude", "--node", "pve-a"])
            s.assert_called_with({}, "claude")
            with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                ai.main(["session", "claude", "--node", "pve-a", "--mode", "auto"])


class PairedChat(Files):
    """A Crescendo paired chat never exceeds local policy, and a refusal reserves nothing."""

    def test_local_policy_checked_before_reserve(self):
        from crescendo import vm_chat_site as site
        with patch.object(policy, "CLUSTER_POLICY", self.cluster), patch.object(policy, "NODE_POLICY", self.node):
            site.local_policy_allows("codex")                   # no policy: as before
            self.write(self.node, CLAUDE_ONLY)
            site.local_policy_allows("claude")
            with self.assertRaises(ValueError):
                site.local_policy_allows("codex")
            self.write(self.node, "version = 1\n[updates]\n")
            with self.assertRaises(ValueError):
                site.local_policy_allows("claude")
            self.write(self.node, CLAUDE_ONLY)
            db = sqlite3.connect(":memory:")
            self.addCleanup(db.close)
            control = Mock()
            control.recv.return_value = b"{}"
            req = {"op": "start", "provider": "codex"}
            with patch.object(site.select, "select", return_value=([control], [], [])), \
                 patch.object(site.ctx, "decode", return_value=req), patch.object(site.vm_chat, "validate"), \
                 patch.object(site.vm_chat, "authorize", return_value=({}, {})), \
                 patch.object(site, "reserve") as reserve, patch.object(site, "lifecycle") as life:
                with self.assertRaises(ValueError):
                    site.supervise(control, db, lambda: False)
            reserve.assert_not_called()
            life.assert_not_called()
            control.sendall.assert_not_called()


if __name__ == "__main__":
    unittest.main()
