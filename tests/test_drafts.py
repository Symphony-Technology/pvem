"""Exercise the actual MCP call adapter and approval bridge, with a synthetic console."""
import io
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import Mock, patch
from contextlib import redirect_stdout

import pvem_ai as ai
import pvem_drafts as drafts

ROOT = Path(__file__).resolve().parents[1]


class Drafts(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.base / "vm.json"
        self.enterContext(patch.object(drafts, "ROOT", self.base))
        self.enterContext(patch.object(drafts, "console", return_value="alice"))
        self.enterContext(patch.object(drafts, "directory", return_value=(self.base.stat().st_dev,self.base.stat().st_ino)))
        self.enterContext(patch.object(drafts.ctx, "protected_bytes", side_effect=self.read_file))
        self.agent = ai.Approver(ROOT / "Makefile", "fixture", Mock(conf={"auto_read": True, "permission_mode":"bypass"}))
        self.agent.log = Mock()
        self.agent.ask = Mock(return_value="y")
        self.mcp = runpy.run_path(str(ROOT / "ai/vm/pvem-mcp"))["call"]
        self.vm = dict(name="test-01", purpose="api", vm_id=401, template=9000, cores=4, memory_mb=8192, disk_gb=40)
        self.approve = self.enterContext(patch.object(drafts,"approve",return_value=True))

    @staticmethod
    def read_file(path, limit):
        drafts.ctx.require(path.is_file() and not path.is_symlink() and path.stat().st_nlink == 1)
        return path.read_bytes()

    def call(self, name, **args):
        def send(request, timeout):
            self.assertEqual(self.agent.needs_operator(request), name == "deployment_propose")
            return self.agent.handle(dict(request, id="fixture"))
        return self.mcp(name, args, send)

    def ticket(self, file="vm.json"):
        body, err = self.call("deployment_read", file=file)
        self.assertFalse(err,body)
        return json.loads(body)["ticket"]

    def propose(self, ticket, file="vm.json", document=None, **extra):
        _, err = self.call("deployment_propose", ticket=ticket, file=file, why="review draft",
                           document=json.dumps(document or self.vm), **extra)
        return not err

    def test_per_write_approval_and_replay(self):
        ticket = self.ticket()
        self.assertFalse(self.path.exists())
        self.approve.return_value = False
        self.assertFalse(self.propose(ticket))
        self.assertFalse(self.path.exists())
        self.approve.return_value = True
        self.assertFalse(self.propose(ticket))
        ticket = self.ticket()
        self.assertTrue(self.propose(ticket))
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(json.loads(self.path.read_bytes()), self.vm)
        self.assertFalse(self.propose(ticket, document=dict(self.vm,cores=8)))
        self.assertTrue(self.propose(self.ticket(), document=dict(self.vm,cores=8)))
        self.assertEqual(self.approve.call_count, 3)
        self.agent.ask.assert_not_called()
        self.assertNotIn("memory_mb", str(self.agent.log.call_args_list))

    def test_stale_before_and_during_review(self):
        self.assertTrue(self.propose(self.ticket()))
        ticket = self.ticket()
        changed = drafts.validate("vm.json", json.dumps(dict(self.vm,cores=6)).encode())
        self.path.write_bytes(changed)
        self.assertFalse(self.propose(ticket, document=dict(self.vm,cores=8)))
        self.approve.side_effect = lambda *_: self.path.write_bytes(changed)
        self.assertFalse(self.propose(self.ticket(), document=dict(self.vm,cores=8)))
        self.assertEqual(self.path.read_bytes(),changed)
        ticket = self.ticket()
        with patch.object(drafts.time,"monotonic",return_value=10**16):
            self.assertFalse(self.propose(ticket, document=dict(self.vm,cores=8)))

    def test_fail_closed(self):
        for file in ("../vm.json", "release.json", "guest.key", "/etc/shadow", "terraform.tfstate"):
            self.assertTrue(self.call("deployment_read",file=file)[1])
        self.assertFalse(self.propose(self.ticket(),approved=True))
        for change in (dict(cores=True),dict(template=401),dict(name="bad;command"),dict(secret="x")):
            self.assertFalse(self.propose(self.ticket(),document=dict(self.vm,**change)))
        self.assertFalse(self.propose(self.ticket("settings.json"),"settings.json",dict(PVEM_TOKEN="test")))
        self.approve.assert_not_called()
        self.assertTrue(self.propose(self.ticket("settings.json"),"settings.json",dict(PVEM_ROLE="api")))
        self.path.symlink_to(self.base/"settings.json")
        self.assertTrue(self.call("deployment_read",file="vm.json")[1])
        with patch.object(self.agent, "local", True):
            self.assertTrue(self.call("deployment_read",file="settings.json")[1])
        self.assertEqual(ai.gate.rules_floor("cat /etc/pve-maint/provision/planner.json")[0],"deny")

    def test_exact_diff_and_one_time_word(self):
        # Use the real prompt with a fixture TTY. A generic approval never suffices.
        self.approve.side_effect = self.real_approve
        with patch.object(drafts.termios,"tcgetattr",return_value=[0,0,0,drafts.termios.ICANON]), \
                patch.object(drafts.termios,"tcflush"), patch.object(drafts.secrets,"token_hex",return_value="a"*32), \
                patch.object(drafts.os,"read",side_effect=[b"y\n",b"WRITE " + b"a"*32 + b"\n"]), \
                redirect_stdout(io.StringIO()) as out:
            self.assertFalse(self.propose(self.ticket()))
            self.assertTrue(self.propose(self.ticket()))
        self.assertIn("+++ " + str(self.path),out.getvalue())
        self.assertIn('+"', out.getvalue().replace(" ", ""))
        self.assertIn('+  "cores": 4,',out.getvalue())

    real_approve = staticmethod(drafts.approve)
