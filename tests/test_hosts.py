"""Exercise host selection and contention without touching the cluster."""
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_ai as ai
import pvem_hosts as hosts
import pvem_ops as ops
import pvem_cli as cli
import pve_maint as pm


class Hosts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.enterContext(patch.object(hosts, "ROOT", self.root))
        self.enterContext(patch.object(ai, "CONF", self.root/"base.toml"))
        self.enterContext(patch.object(ai, "vm_conf_path", return_value=None))
        self.enterContext(patch.object(ai, "base_conf", return_value=dict(ai.DEFAULTS, auth_codex="subscription")))
        self.enterContext(patch.object(pm.Ledger, "lock", return_value=nullcontext()))
        self.env = SimpleNamespace(node=SimpleNamespace(name="prod", ip="192.0.2.2"), runner=Mock())
        self.env.runner._argv.side_effect = lambda node, command: ["bash", "-c", command.replace("/run/", f"{self.root}/")]
        self.enterContext(patch.object(ai, "Env", return_value=self.env))
        self.args = SimpleNamespace(node="prod", vmid=211, storage="ssd-zfs", limit=2, apply=True)

    def test_profiles_isolate_signins_and_select_storage(self):
        self.args.apply = False
        ai.cmd_host(self.args)
        self.assertFalse(hosts.profile_path("prod").exists())
        self.args.apply = True
        ai.cmd_host(self.args)
        c = ai.load_conf("prod")
        self.assertEqual((c["node"], c["template"], c["first_slot"], c["storage"]), ("prod",211,212,"ssd-zfs"))
        self.assertEqual(ai.auth_mode(c, "codex"), "auto")
        ai.save_auth(c,"codex","key")
        self.assertEqual(ai.auth_mode(ai.load_conf("prod"),"codex"), "key")
        self.assertEqual(ai.auth_mode(ai.load_conf(),"codex"), "subscription")
        self.assertEqual(ai.load_conf()["node"],"pve-dev1")
        self.assertNotEqual(hosts.image_path(c),hosts.image_path(ai.load_conf()))
        self.assertIn(212, ai.load_conf()["_reserved"])
        with self.assertRaises(pm.Abort):
            ai.load_conf("unknown")

    def test_invalid_or_overlapping_profile(self):
        for vid, limit in [(191,2),(190,2),(195,1),(211,0),(211,5)]:
            self.args.vmid, self.args.limit = vid,limit
            with self.assertRaises(ValueError):
                ai.cmd_host(self.args)
        self.assertFalse(hosts.profile_path("prod").exists())
        with self.assertRaises(ValueError):
            hosts.profile_path("../other")

    def test_slot_locks_across_processes(self):
        with ai.host_lock(self.env,212) as first, ai.host_lock(self.env,213) as second:
            self.assertTrue(first and second)
            with ai.host_lock(self.env,212) as duplicate, ai.host_lock(self.env) as edit:
                self.assertFalse(duplicate or edit)
        with ai.host_lock(self.env) as edit, ai.host_lock(self.env,212) as blocked:
            self.assertTrue(edit)
            self.assertFalse(blocked)

    def test_reserved_across_hosts(self):
        ai.cmd_host(self.args)
        self.env.conf = ai.load_conf()
        self.env.cluster = SimpleNamespace(nodes={"prod":SimpleNamespace(online=True)})
        with patch.object(pm, "quorum_info", return_value={"quorate": True}):
            with self.assertRaisesRegex(ValueError, "reserved"):
                ops.plan("backup_create", dict(node="prod",vmid=213,storage="store",why="test"), self.env)

    def test_two_sessions_third_denied_and_failed_clone_releases(self):
        ai.cmd_host(self.args)
        self.env.conf = ai.load_conf("prod")
        self.env.template = self.env.conf["template"]
        (self.root / "firewall").mkdir()
        self.env.wait_agent = self.env.push = self.env.run = Mock()
        self.env.vm_ip = Mock(return_value="192.0.2.44")
        self.env.gmust = Mock(return_value="ssh-ed25519 test")
        self.env.must = Mock()
        self.enterContext(patch.object(ai, "image_ready", return_value=True))
        self.enterContext(patch.object(ai, "image_state", return_value="ready"))
        one, two, three = [ai.SessionVM(self.env,"test") for _ in range(3)]
        for vm in (one,two,three):
            self.addCleanup(vm.close)
        one.open()
        two.open()
        self.assertEqual([one.vmid,two.vmid],[212,213])
        with self.assertRaisesRegex(pm.Abort,"no free session"):
            three.open()
        one.close()
        self.env.must.side_effect = pm.Abort("clone failed")
        with self.assertRaisesRegex(pm.Abort,"clone failed"):
            three.open()
        three.close()
        self.assertFalse((self.root/"firewall/212.fw").exists())
        self.assertTrue((self.root/"firewall/213.fw").exists())
        with ai.host_lock(self.env,212) as released:
            self.assertTrue(released)

    def test_foreign_vm_never_destroyed(self):
        path = self.root/"prod"/"qemu-server"/"212.conf"
        path.parent.mkdir(parents=True)
        path.write_text("name: another-guest\n")
        vm = ai.SessionVM(self.env,"test")
        vm.vmid, vm.name = 212, "pvem-ai-s212-0000000000"
        self.env.must = Mock()
        with patch.object(ai,"vm_conf_path",return_value=path), self.assertRaisesRegex(pm.Abort,"ownership"):
            vm.close()
        self.env.must.assert_not_called()

    def test_session_flag_and_shell(self):
        ai.cmd_host(self.args)
        with patch.object(ai, "cmd_session",return_value=0) as session, patch.object(ai.os,"geteuid",return_value=0):
            self.assertEqual(ai.main(["session","codex","--node","prod"]),0)
            c, tool = session.call_args.args
            self.assertEqual((c["node"],tool),("prod","codex"))
        mk = ROOT / "Makefile"
        shell = cli.Shell(cli.Catalog(mk),cli.Docs(mk))
        with patch.object(shell,"execute",return_value=0) as run:
            shell.handle("/ai codex NODE=prod")
            self.assertEqual(run.call_args.args[1],{"NODE":"prod","TOOL":"codex"})
        for name in ("ai","ai-login","ai-logout","ai-key","ai-shell","ai-status","ai-cleanup","ai-verify"):
            self.assertIn("NODE",shell.cat.targets[name].params)
        self.assertEqual(shell.cat.targets["ai-host"].risk,"change")

    def test_concurrent_refresh_skips_changed_credentials(self):
        vm = ai.SessionVM(self.env, "test")
        vm.vmid = 212
        vm.vault_hash["codex"] = "a"*64
        self.env.gexec = Mock(side_effect=[(0, "b"*64 + "  .codex/auth.json",""),(0,"test","")])
        self.env.run = Mock(return_value=SimpleNamespace(returncode=75))
        self.assertFalse(vm.save_login("codex"))
        cmd = self.env.run.call_args.args[0]
        self.assertLess(cmd.index("flock"),cmd.index("sha256sum"))
        self.assertLess(cmd.index("sha256sum"),cmd.index("systemd-creds"))


if __name__ == "__main__":
    unittest.main()
