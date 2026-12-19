"""Fresh install, automated recovery and non-destructive guard tests."""
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
import json
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_ai_setup as setup
from pvem_ai_setup import ai, hosts, pm
import pve_maint_agent as agent

STORE = dict(active=1, type="zfspool", content="images,rootdir", avail=100*1024**3, storage="fast")


class Setup(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.args = SimpleNamespace(vmid=None,storage=None,limit=None,disable=False,apply=False)
        for obj, key, val in [(hosts,"ROOT",self.root),(ai,"CONF",self.root/"base.toml"),
                              (ai,"TOKEN_FILE",self.root/"token"),(ai,"CHAT_KEY",self.root/"chat"),
                              (ai,"SHELL_KEY",self.root/"shell"),(setup,"POLICY",self.root/"policy"),
                              (setup,"STATE",self.root/"state"), (agent,"AI_POLICY",self.root/"policy"),
                              (agent,"AI_STATE",self.root/"state")]:
            self.enterContext(patch.object(obj,key,val))
        self.enterContext(patch.object(agent,"insecure",return_value=None))
        self.ledger = pm.Ledger(self.root)
        self.enterContext(patch.object(pm,"Ledger",return_value=self.ledger))
        self.quorum = self.enterContext(patch.object(pm,"quorum_info",return_value={"quorate":True}))
        self.enterContext(patch.object(ai,"Env",return_value=Mock()))
        self.enterContext(patch.object(ai,"host_lock",return_value=nullcontext(True)))
        self.enterContext(patch.object(setup,"preflight",return_value=([STORE],["snippets"])))
        self.enterContext(patch.object(setup,"run",return_value="2.8.0"))
        self.build = self.enterContext(patch.object(ai,"build_image"))
        self.verify = self.enterContext(patch.object(ai,"cmd_verify",return_value=0))
        self.api = self.enterContext(patch.object(ai,"api_get",return_value=(0,"{}")))
        self.cmd = self.enterContext(patch.object(pm,"sh",return_value=SimpleNamespace(returncode=0)))
        for f in (ai.CHAT_KEY,ai.SHELL_KEY,ai.TOKEN_FILE):
            f.touch()

    def enroll(self):
        c,new=setup.plan("a",self.args,[STORE])
        self.assertTrue(new)
        ai.CONF.write_text('node = "a"\nstorage = "fast"\n')
        setup.POLICY.write_text(json.dumps(setup.pinned(c)))
        return c

    def test_storage_and_slot_discovery(self):
        old=self.enroll()
        c,new=setup.plan("b",self.args,[STORE])
        self.assertTrue(new)
        self.assertTrue(hosts.ids(old).isdisjoint(hosts.ids(c)))
        self.assertEqual(c["storage"],"fast")
        self.args.vmid=old["template"]
        with self.assertRaises(pm.Abort):
            setup.plan("b",self.args,[STORE])
        self.args.vmid=None
        with self.assertRaises(pm.Abort):
            setup.plan("b",self.args,[dict(STORE,avail=0)])

    def test_missing_build_then_verify(self):
        self.enroll()
        setup.reconcile("a")
        self.build.assert_called_once_with(ai.load_conf("a"),True,create_only=True)
        self.verify.assert_called_once()
        self.assertEqual(json.loads(setup.STATE.read_text())["state"],"ready")

    def test_ready_reused(self):
        self.enroll()
        with patch.object(ai,"image_state",return_value="ready"):
            setup.reconcile("a")
        self.build.assert_not_called()
        self.verify.assert_not_called()
        self.api.assert_called_once()

    def test_failed_check_never_ready(self):
        self.enroll()
        self.verify.return_value=1
        with patch.object(ai,"image_state",return_value="unverified"), self.assertRaises(pm.Abort):
            setup.reconcile("a")
        self.build.assert_not_called()
        self.assertNotEqual(json.loads(setup.STATE.read_text())["state"],"ready")

    def test_collisions_and_policy_drift(self):
        self.enroll()
        with patch.object(ai,"image_state",return_value="incomplete"), self.assertRaises(pm.Abort):
            setup.reconcile("a")
        setup.POLICY.write_text("{}")
        with self.assertRaisesRegex(pm.Abort, "enrollment"):
            setup.reconcile("a")
        self.build.assert_not_called()
        self.verify.assert_not_called()

    def test_defer_during_rollout_no_quorum_and_chat(self):
        self.enroll()
        self.ledger.rollout_path.touch()
        setup.reconcile("a")
        self.ledger.rollout_path.unlink()
        with patch.object(ai,"session_vms",return_value=[192]):
            setup.reconcile("a")
        self.quorum.return_value={"quorate":False}
        setup.reconcile("a")
        self.build.assert_not_called()
        self.verify.assert_not_called()
        self.assertEqual(json.loads(setup.STATE.read_text())["state"],"waiting")

    def test_nonblocking_agent(self):
        self.enroll()
        a=agent.Agent.__new__(agent.Agent)
        a.simulate=True
        a.members={"cluster":{"quorate":1}}
        a.ledger=self.ledger
        a.ai_next=0
        a.stop=a.busy_with=False
        a.ext_errors=[]
        a.maintain_ai()
        self.cmd.assert_not_called()
        a.simulate=False
        a.ext_errors=["signature failed"]
        a.maintain_ai()
        self.cmd.assert_not_called()
        a.ext_errors=[]
        a.maintain_ai()
        a.maintain_ai()
        self.cmd.assert_called_once_with(["systemctl","start","--no-block",setup.UNIT],timeout=10)
        a.ai_next=0
        setup.report("ready","verified")
        a.maintain_ai()
        self.assertEqual(a.ai_state["state"],"ready")
        self.assertEqual(self.cmd.call_count,1)

    def test_disable_preserves_template(self):
        self.enroll()
        self.args.disable=True
        setup.enroll("a",self.args)
        self.assertTrue(setup.POLICY.exists())
        self.args.apply=True
        setup.enroll("a",self.args)
        self.assertFalse(setup.POLICY.exists())
        self.assertTrue(ai.CONF.exists())
        self.build.assert_not_called()


if __name__=="__main__":
    unittest.main()
