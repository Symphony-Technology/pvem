"""CW-07. No backend, provider credentials, sockets or live operations."""
import copy
import tempfile
from pathlib import Path
import unittest
from unittest.mock import patch

from crescendo import channel, context as ctx, planner
from test_crescendo import ID, SITE


class Planner(unittest.TestCase):
    def setUp(self):
        state = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(planner, "RELEASES", state / "releases.db"))
        self.row = copy.deepcopy(SITE)
        self.policy = dict(context="blog", revision=ctx.digest(self.row), devices=["view"], project="dev",
                           commit="c"*40, pool="infra-lab", ids=[401, 402], files="d"*64,
                           endpoint="https://lab.invalid:8006/", expires=4102444800, serial=1)
        self.vm = dict(name="api-01", description="api", vm_id=401, node_name="edge", pool_id="infra-lab",
                       clone=[dict(vm_id=9000, full=True, node_name="edge", datastore_id="ssd")],
                       cpu=[dict(cores=2)], memory=[dict(dedicated=4096)], disk=[dict(size=40, datastore_id="ssd")],
                       network_device=[dict(bridge="vmbr0")], started=False, on_boot=False, private="omit")
        self.change = dict(actions=["create"], before=None, after=self.vm, after_sensitive={}, after_unknown={})
        self.resource = dict(mode="managed", type="proxmox_virtual_environment_vm", name="guest", index="api-01",
                             address='proxmox_virtual_environment_vm.guest["api-01"]', change=self.change,
                             provider_name="registry.terraform.io/bpg/proxmox")
        self.plan = dict(resource_changes=[self.resource], variables={"omit": "private"})
        self.enterContext(patch.object(ctx, "protected", return_value=self.row))
        self.enterContext(patch.object(channel.pairing, "current", return_value="abc"))
        self.enterContext(patch.object(planner, "policy", return_value=self.policy))
        self.runner = self.enterContext(patch.object(planner, "execute", return_value=(self.plan, "f"*64)))

    def dispatch(self, method="terraform.plan", device="view", **fields):
        request = dict(context="blog", revision=ctx.digest(self.row), id=ID, method=method, v=1)
        if method == "terraform.plan":
            request["args"] = dict(project=ctx.digest(self.policy))
        request.update(fields)
        return channel.dispatch("planner", "pvem-bridge", dict(key="blog", device=device, request=request, enrollment="abc"))

    def test_preview(self):
        project = self.dispatch("terraform.project")
        self.assertEqual(project["digest"], ctx.digest(self.policy))
        self.assertFalse(self.runner.called)
        receipt = self.dispatch()
        self.assertEqual(receipt["vms"][0]["purpose"], "api")
        self.assertEqual(receipt["vms"][0]["cores"], 2)
        self.assertNotIn("omit", str(receipt))
        self.assertEqual(receipt["plan"], "f"*64)
        self.assertEqual(self.runner.call_count, 1)

    def test_previous_and_equivocal_releases_stay_blocked(self):
        self.dispatch("terraform.project")
        with patch.dict(self.policy, {"serial": 2, "commit": "b"*40}):
            self.dispatch("terraform.project")
        for serial in [1, 2, True, 0, 2**63]:
            with patch.dict(self.policy, {"serial": serial}), self.assertRaises(ValueError):
                self.dispatch()
        self.runner.assert_not_called()
        with patch.dict(self.policy, {"serial":3}):
            self.dispatch()
        self.runner.assert_called_once()

    def test_denied(self):
        for overrides in [dict(method="terraform.apply"), dict(device="mac"), dict(args=dict(project="e"*64)),
                          dict(args=dict(project=ctx.digest(self.policy), command="apply")), dict(revision="b"*64)]:
            with self.subTest(overrides=overrides), self.assertRaises(ValueError):
                self.dispatch(**overrides)
        for override in [dict(ids=[311]), dict(pool="lab"), dict(revision="e"*64), dict(context="other")]:
            with patch.dict(self.policy, override), self.assertRaises(ValueError):
                self.dispatch()
        self.assertFalse(self.runner.called)

    def test_unknown_sensitive_or_destructive(self):
        for override in [dict(actions=["delete"]), dict(actions=["create", "delete"]),
                         dict(after_sensitive={"description": True}), dict(after_unknown={"cpu": [dict(cores=True)]})]:
            with patch.dict(self.change, override), self.assertRaises(ValueError):
                self.dispatch()
        for override in [dict(node_name="prod"), dict(vm_id=311), dict(pool_id="other"), dict(started=True)]:
            with patch.dict(self.vm, override), self.assertRaises(ValueError):
                self.dispatch()
        with patch.dict(self.resource, type="unrelated"), self.assertRaises(ValueError):
            self.dispatch()

    def test_revoked_before_release(self):
        with patch.object(channel.pairing, "current", side_effect=["abc", "abc", "expired"]), self.assertRaises(ValueError):
            self.dispatch()
        self.runner.assert_called_once()

    def test_planner_hands_only_verified_existing_guest_to_runner(self):
        from test_coordinator import LOCAL
        self.policy["automation"] = LOCAL
        def check(method, plan=None):
            args = dict(project=ctx.digest(self.policy))
            if plan is not None:
                args["plan"] = plan
            return self.dispatch(method=method, args=args)
        with patch.object(channel, "call", return_value={"result":{"stage":"ready"}}) as send:
            self.dispatch()
            self.assertEqual(check("automation.status")["stage"], "provision")
            with self.assertRaises(ValueError):
                check("automation.check", "f"*64)
            self.change.update(actions=["no-op"], before=copy.deepcopy(self.vm))
            self.runner.return_value = (self.plan, "e"*64)
            plan = self.dispatch()
            self.assertEqual(check("automation.status")["stage"], "available")
            with self.assertRaises(ValueError):
                check("automation.check", "f"*64)
            send.assert_not_called()
            result = check("automation.check", plan["plan"])
            self.assertEqual(result["stage"], "ready")
            self.assertEqual(result, check("automation.status"))
            send.assert_called_once()
