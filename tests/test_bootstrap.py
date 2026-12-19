import json
import sys
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import bootstrap as b
import pve_maint_agent as agent


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.dest=self.base/"bundle"
        self.dest.mkdir(mode=0o700)
        self.key=self.base/"private"/"key"
        self.info=dict(node="testnode",python=[3,11],version="",standard=True,pin=None,
                       manifest=None,extensions={},signed=False,enrolled=False,local=True,
                       bridge=True,stores=["local-lvm"],missing=["make"])

    def test_enrollment_files(self):
        pin=b.bundle(self.dest,self.key)
        self.assertEqual(self.key.stat().st_mode & 0o777,0o600)
        self.assertEqual(pin,b.bundle(self.dest,self.key))
        self.assertEqual({f.name for f in self.dest.iterdir()},set(b.PUBLIC))
        a=agent.Agent.__new__(agent.Agent)
        a.cfg=dict(agent.AGENT_DEFAULTS,extension_dir=str(self.dest),
                   manifest_public_key=str(self.dest/"manifest.pub"))
        a.check_state,a.task_state,a.collect_state={},{},{}
        a.load_extensions()
        self.assertFalse(a.ext_errors)
        self.assertEqual(len(a.extensions),4)
        self.assertEqual(agent.verified_manifest(self.dest,self.dest/"manifest.pub"),b.CHECKS)
        (self.dest/"20-network.toml").write_text("tampered")
        a.load_extensions()
        self.assertTrue(a.ext_errors)

    def test_conflicts_stop_before_install(self):
        self.assertFalse(b.validate(self.info,"testnode",None))
        for attrs in (dict(pin="foreign"),dict(manifest="foreign"),dict(extensions={"custom.toml":"abc"}),
                      dict(standard=False),dict(bridge=False),dict(stores=[]),dict(node="wrong")):
            with self.assertRaises(b.pm.Abort):
                b.validate(dict(self.info,**attrs),"testnode",None)

    def test_upgrade_sequence(self):
        pin=b.bundle(self.dest,self.key)
        info=dict(self.info,version="2.9.0",signed=True,pin=pin,enrolled=True,missing=[],
                  extensions=b.CHECKS,manifest=b.sha(b.MANIFEST))
        with self.assertRaisesRegex(b.pm.Abort,"pvem update"):
            b.validate(info,"testnode",pin)
        pkg=self.dest/"upgrade.deb"
        pkg.write_bytes(b"fixture")
        calls=[]
        def command(runner,node,*args,**opts):
            calls.append(args)
            if args[0]=="python3" and args[2]=="-c":
                return json.dumps(info)
            if args[0]=="mktemp":
                return "/var/tmp/pvem-install.12345678"
            if args[0]=="sha256sum":
                return b.sha((self.dest/Path(args[1]).name).read_bytes())
            return ""
        runner=Mock()
        runner.put.return_value.returncode=0
        with patch.object(b,"guard"),patch.object(b,"execute",side_effect=command),patch.object(b,"upgrade_guard") as guard:
            b.install(runner,b.pm.Node("testnode","192.0.2.1",1,True,True),self.dest,pkg,pin,None,True)
        guard.assert_called_once()
        self.assertIn(("dpkg","--force-confold","-i","/var/tmp/pvem-install.12345678/upgrade.deb"),calls)
        self.assertLess(calls.index(("pve-maint-agent","validate")),calls.index(("pvem","ai-setup","APPLY=1")))
        self.assertNotIn(str(self.key),str(runner.put.call_args_list))

    def test_fresh_heartbeat_required(self):
        now=b.pm.now_iso()
        status=dict(ts=now,agent_version=b.pm.VERSION,signed_manifest=True,ai_setup={"state":"ready"})
        with patch.object(b.pm.Ledger,"statuses",return_value={"a":status}), \
                patch.object(b.time,"sleep",side_effect=RuntimeError("still waiting")):
            with self.assertRaisesRegex(RuntimeError,"still waiting"):
                b.wait_ready(["a"],1,after=now)

    def test_first_node_install_sequence(self):
        pin=b.bundle(self.dest,self.key)
        pkg=self.dest/"test.deb"
        pkg.write_bytes(b"fixture")
        calls=[]
        def command(runner,node,*args,**opts):
            calls.append(args)
            if args[0]=="python3" and args[2]=="-c":
                return json.dumps(self.info)
            if args[0]=="mktemp":
                return "/var/tmp/pvem-install.12345678"
            if args[0]=="sha256sum":
                return b.sha((self.dest/Path(args[1]).name).read_bytes())
            return ""
        runner=Mock()
        runner.put.return_value.returncode=0
        with patch.object(b,"guard"),patch.object(b,"execute",side_effect=command):
            b.install(runner,b.pm.Node("testnode","192.0.2.1",1,True,True),self.dest,pkg,pin,2)
        self.assertEqual({c.args[1].name for c in runner.put.call_args_list},{pkg.name,*b.PUBLIC})
        self.assertTrue(any("enroll-manifest.py" in " ".join(a) and pin in a for a in calls))
        self.assertLess(calls.index(("pve-maint-agent","validate")),
                        calls.index(("pvem","ai-setup","LIMIT=2","APPLY=1")))
        self.assertNotIn(str(self.key),str(runner.put.call_args_list))


if __name__=="__main__":
    unittest.main()
