"""CW-10 contract. No live hosts, state, keys or imported jobs."""
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch

from crescendo import channel, context as ctx, coordinator as co, planner, runner
from test_crescendo import SITE

PIN = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
LOCAL = dict(mode="ansible", name="api-01", vmid=401, devices=["view"], host="lab.invalid", port=22,
             user="observer", host_key=PIN, machine="1"*64, playbook="4"*64)
EXTERNAL = dict(mode="awx", name="api-01", vmid=401, devices=["view"], host="awx.invalid", port=443,
                job=71, template=13, inventory=8, commit="5"*40, ca=hashlib.sha256(b"ca").hexdigest())


class Workflow(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(planner, "RELEASES", self.tmp / "test.db"))
        self.row = copy.deepcopy(SITE)
        self.policy = dict(context="blog", revision=ctx.digest(self.row), devices=["view"], project="dev", pool="infra",
                           commit="a"*40, ids=[401], files="b"*64, serial=1, endpoint="https://lab.invalid:8006/",
                           expires=4102444800, automation=copy.deepcopy(LOCAL))
        self.enterContext(patch.object(ctx, "protected", return_value=self.row))
        self.enterContext(patch.object(planner, "policy", return_value=self.policy))
        self.current = self.enterContext(patch.object(channel.pairing, "current", return_value="bound"))
        self.call = self.enterContext(patch.object(channel, "call", return_value={"result":{"stage":"ready"}}))
        self.plan = "d"*64
        self.vm = dict(name="api-01", vmid=401, action="no-op")

    def record(self):
        co.record("blog", "view", "bound", self.policy, self.plan, [self.vm])

    def request(self, method="automation.status", **extra):
        args = dict(project=ctx.digest(self.policy))
        if method == "automation.check":
            args["plan"] = self.plan
        args.update(extra)
        req = dict(v=1, context="blog", revision=ctx.digest(self.row), method=method, id=str(uuid.uuid4()), args=args)
        return channel.dispatch("planner", "pvem-bridge", dict(key="blog",device="view",enrollment="bound",request=req))

    def test_plan_is_no_provisioning_evidence(self):
        self.assertEqual(self.request()["stage"], "no-plan")
        self.vm["action"] = "create"
        self.record()
        self.assertEqual(self.request()["stage"], "provision")
        with self.assertRaises(ValueError):
            self.request("automation.check")
        self.call.assert_not_called()

    def test_handoff_and_replay(self):
        self.record()
        self.assertEqual(self.request()["stage"], "available")
        ready = self.request("automation.check")
        self.assertEqual(ready["stage"], "ready")
        self.assertEqual(ready, self.request())
        self.record()
        self.assertEqual(ready, self.request("automation.check"))
        self.call.assert_called_once()
        self.assertEqual(self.call.call_args.args[0], "ansible")
        self.assertNotIn("lab.invalid", str(ready))
        self.assertNotIn(PIN, str(ready))

    def test_uncertain_is_durable_and_no_duplicate(self):
        self.call.side_effect = TimeoutError
        self.record()
        self.assertEqual(self.request("automation.check")["stage"], "uncertain")
        self.assertEqual(self.request("automation.check")["stage"], "uncertain")
        self.call.assert_called_once()

    def test_wrong_site_plan_host_device_and_expiry(self):
        self.record()
        for overrides in (dict(plan="c"*64), dict(project="d"*64), dict(host="somewhere"), dict(command="run")):
            with self.assertRaises(ValueError):
                self.request("automation.check", **overrides)
        with patch.object(co.time, "time", return_value=4102444799):
            self.assertEqual(self.request()["stage"], "expired")
            with self.assertRaises(ValueError):
                self.request("automation.check")
        self.current.return_value = "revoked"
        with self.assertRaises(ValueError):
            self.request("automation.check")
        self.call.assert_not_called()

    def test_external_is_read_only(self):
        self.policy["automation"] = EXTERNAL.copy()
        self.record()
        self.call.return_value = {"result":{"stage":"external-running"}}
        self.assertEqual(self.request("automation.check")["stage"], "external-running")
        self.call.return_value = {"result":{"stage":"external-success"}}
        result = self.request("automation.check")
        self.assertEqual(result["external_id"], 71)
        self.assertEqual(result["stage"], "external-success")
        self.assertEqual(self.call.call_args.args[0], "awx")
        self.assertEqual(self.call.call_count, 2)

    def test_no_direct_runner_access_or_overrides(self):
        for role in ("ansible","awx"):
            with self.assertRaises(ValueError):
                channel.dispatch(role, "pvem-bridge", {})
        for update in (dict(user="root"),dict(vm_id=402),dict(devices=["elsewhere"]),dict(host="-option"),
                       dict(port=True),dict(machine="broken"),dict(mode="shell"),dict(name="api/01")):
            with patch.dict(self.policy["automation"], update), self.assertRaises(ValueError):
                self.request()
        self.call.assert_not_called()

class Connector(unittest.TestCase):
    def setUp(self):
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.access = self.temp / "access"
        self.access.write_text("synthetic_fixture_token")
        self.enterContext(patch.object(ctx, "protected_bytes", return_value=b"ca"))
        self.enterContext(patch.object(runner.ssl, "create_default_context"))
        self.connect = self.enterContext(patch.object(runner.http.client, "HTTPSConnection"))
        self.conn = self.connect.return_value
        self.resp = self.conn.getresponse.return_value
        self.resp.status = 200
        self.job = dict(id=71, type="job", inventory=8, job_template=13, scm_revision="5"*40,
                        status="successful", failed=False, stdout="must not cross the bridge")

    def fetch(self, **updates):
        self.resp.read.return_value = ctx.encode({**self.job, **updates})
        return runner.awx(EXTERNAL, self.access, 4102444800)

    def test_exact_get_and_summary(self):
        self.assertEqual(self.fetch(), "external-success")
        self.assertEqual(self.connect.call_args.args, ("awx.invalid",443))
        self.assertEqual(self.conn.request.call_args.args, ("GET","/api/v2/jobs/71/"))
        self.conn.close.assert_called_once()
        for status in ("pending","waiting","running","new"):
            self.assertEqual(self.fetch(status=status),"external-running")
        for status in ("failed","error","canceled"):
            self.assertEqual(self.fetch(status=status),"external-failed")

    def test_mismatch_redirect_or_unexpected_state(self):
        for change in [dict(id=99),dict(job_template=99),dict(inventory=4),dict(scm_revision="6"*40),
                       dict(status="unknown"),dict(type="workflow_job"),dict(failed=True)]:
            with self.assertRaises(ValueError):
                self.fetch(**change)
        self.conn.request.reset_mock()
        self.resp.status = 302
        with self.assertRaises(ValueError):
            self.fetch()
        self.conn.request.assert_called_once()
        self.connect.reset_mock()
        with patch.object(ctx, "protected_bytes", return_value=b"changed"), self.assertRaises(ValueError):
            self.fetch()
        self.connect.assert_not_called()
