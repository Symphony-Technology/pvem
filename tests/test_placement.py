"""Host selection and key distribution without using cluster nodes or real credentials."""
import io
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, nullcontext
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_ai as ai
import pvem_hosts as hosts

GIB = 1024**3


class Placement(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(ai, "need_tty"))
        self.enterContext(patch.object(ai.os, "geteuid", return_value=0))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(ai, "vm_conf_path", return_value=None))
        self.enterContext(patch.object(hosts, "ROOT", Path(self.enterContext(tempfile.TemporaryDirectory()))))
        self.rows = []
        self.metrics = []
        for i, name in enumerate(("a", "b", "c")):
            conf = dict(ai.DEFAULTS, _default="a", node=name, first_slot=200+i*10, max_sessions=2)
            self.rows.append((name, conf, "ready", []))
            self.metrics.extend([
                dict(type="node", node=name, cpu=.1, mem=4*GIB, maxmem=16*GIB),
                dict(type="storage", node=name, storage=conf["storage"], disk=GIB, maxdisk=20*GIB),
            ])
        self.enterContext(patch.object(ai, "host_rows", return_value=self.rows))
        self.resources = self.enterContext(patch.object(ai.pm, "pvesh_json", return_value=self.metrics))
        self.probe = self.enterContext(patch.object(ai, "placement_probe", return_value="API key"))

    def order(self):
        return [name for rank, name, stats in ai.session_options("claude")[0]]

    def test_pressure_and_auth(self):
        self.assertEqual(self.order(), ["a","b","c"])
        self.metrics[0]["cpu"] = .8
        self.metrics[2]["mem"] = 8*GIB
        self.assertEqual(self.order(), ["c","b","a"])
        self.rows[2][3].append(220)
        self.assertEqual(self.order(), ["b","c","a"])
        self.probe.side_effect = lambda c,t: "subscription" if c["node"]=="a" else "sign-in needed"
        self.assertEqual(self.order()[0], "a")

    def test_dual_agent_uses_one_slot_and_prefers_both_signins(self):
        self.rows[0][1]["max_sessions"] = 1
        self.probe.side_effect = lambda c, t: "sign-in needed" if c["node"] == "a" and t == "codex" else "subscription"
        self.assertEqual([r[1] for r in ai.session_options("both")[0]], ["b", "c", "a"])
        self.assertEqual(self.probe.call_count, 6)

    def test_capacity_and_resources(self):
        self.rows[0][3].extend([200,201])
        self.metrics[2]["mem"] = 15*GIB
        self.metrics[5]["status"] = "unavailable"
        self.assertEqual(self.order(), [])
        self.probe.assert_not_called()
        with self.assertRaisesRegex(ai.pm.Abort, "no available"):
            ai.choose_session_host("claude")

    def test_foreign_guest_firewall_offline_and_unreachable(self):
        (hosts.ROOT/"firewall").mkdir()
        (hosts.ROOT/"firewall/200.fw").touch()
        self.rows[1] = ("b", {}, "offline", [])
        self.rows[2] = ("c", {}, "unverified", [])
        with patch.object(ai, "vm_conf_path", side_effect=lambda v: v==201):
            self.assertEqual(self.order(), [])
        self.probe.assert_not_called()
        self.probe.side_effect = ai.pm.Abort("offline")
        self.assertEqual(self.order(), [])

    def test_partial_metrics_and_mode(self):
        self.resources.side_effect = ai.pm.Abort("unavailable")
        self.assertEqual(self.order(), ["a","b","c"])
        for mode,key,login,expected in [("auto",1,1,"API key"),("subscription",1,1,"subscription"),
                                        ("subscription",1,0,"sign-in needed"),("key",0,1,"sign-in needed")]:
            self.assertEqual(ai.credential_mode(dict(auth_claude=mode),"claude",key,login),expected)

    def test_prompt_and_cancellation(self):
        for inputs, expected in [([""],"a"),(["bad","2"],"b"),(["c"],"c"),(["q"],None),([EOFError],None)]:
            with patch("builtins.input", side_effect=inputs), patch.object(ai, "cmd_session", return_value=0) as session, \
                 patch.object(ai, "load_conf", side_effect=lambda n: {"node":n}):
                self.assertEqual(ai.main(["session","codex"]),0)
                if expected:
                    session.assert_called_once_with({"node":expected},"codex")
                else:
                    session.assert_not_called()


class Keys(unittest.TestCase):
    def setUp(self):
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(ai, "CONF", root/"base.toml"))
        ai.CONF.touch()
        self.enterContext(patch.object(hosts, "ROOT", root))
        hosts.profile_path("prod").write_text('{"node":"prod","template":211,"first_slot":212,"storage":"ssd"}')
        self.enterContext(patch.object(ai.pm.Ledger,"lock",return_value=nullcontext()))
        self.enterContext(patch.object(ai, "need_tty"))
        self.enterContext(patch.object(ai.sys.stdin, "isatty", return_value=True))
        self.enterContext(patch.object(ai.sys.stdout, "isatty", return_value=True))
        self.key = self.enterContext(patch.object(ai.getpass, "getpass", return_value="sk-ant-synthetic"))
        self.run = Mock(return_value=SimpleNamespace(returncode=0))
        self.env = self.enterContext(patch.object(ai,"Env",side_effect=self.connect))

    def connect(self, conf):
        return SimpleNamespace(node=SimpleNamespace(name=conf["node"]),conf=conf,run=self.run)

    def test_vault_probe_does_not_read_operator_input(self):
        self.run.return_value = SimpleNamespace(returncode=0, stdout="key\n")
        self.assertEqual(ai.placement_probe(ai.load_conf(), "claude"), "API key")
        self.assertEqual(self.run.call_args.kwargs["input"], "")

    def test_one_prompt_all_hosts(self):
        with patch("builtins.input", return_value="y"):
            self.assertEqual(ai.cmd_key(None,"anthropic",False,True),0)
        self.key.assert_called_once()
        self.assertEqual(self.run.call_count,2)
        for call in self.run.call_args_list:
            self.assertNotIn("synthetic",call.args[0])
            self.assertEqual(call.kwargs["input"],"sk-ant-synthetic\n")
            self.assertLess(call.args[0].index("decrypt"),call.args[0].index("mv -fT"))
        self.assertNotIn("synthetic", self.output.getvalue())
        for node in ("prod","pve-dev1"):
            self.assertEqual(ai.auth_mode(ai.load_conf(node),"claude"),"key")
            self.assertNotIn("synthetic",hosts.profile_path(node).read_text())

    def test_preview_decline_and_empty(self):
        self.assertEqual(ai.cmd_key(None,"anthropic",False),0)
        with patch("builtins.input",return_value="n"):
            self.assertEqual(ai.cmd_key(None,"anthropic",False,True),0)
        self.key.assert_not_called()
        self.key.return_value = ""
        self.assertEqual(ai.cmd_key(None,"anthropic",True),0)
        self.run.assert_not_called()

    def test_partial_retry(self):
        self.run.side_effect=[SimpleNamespace(returncode=1,stderr="synthetic"),SimpleNamespace(returncode=0)]
        self.assertNotEqual(ai.cmd_key(None,"anthropic",True),0)
        self.assertEqual(ai.auth_mode(ai.load_conf("prod"),"claude"),"key")
        self.assertEqual(ai.auth_mode(ai.load_conf(),"claude"),"auto")
        self.assertNotIn("synthetic",self.output.getvalue())
        self.assertIn("NODE=pve-dev1",self.output.getvalue())
        self.run.side_effect=None
        self.assertEqual(ai.cmd_key("pve-dev1","anthropic",True),0)
        self.assertEqual(self.run.call_count,3)

    def test_offline(self):
        self.env.side_effect=lambda c: self.connect(c) if c["node"]=="prod" else self.offline()
        self.assertNotEqual(ai.cmd_key(None,"openai",True),0)
        self.run.assert_called_once()
        self.assertEqual(ai.auth_mode(ai.load_conf("prod"),"codex"),"key")

    def offline(self):
        raise ai.pm.Abort("offline")
