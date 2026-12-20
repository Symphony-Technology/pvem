"""No external services, cluster, credentials or provider. Unix signature keys are disposable."""
import base64
from contextlib import closing, redirect_stdout
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch, Mock

import pvem_provision as provision
from crescendo import context as ctx, provision_job as job


class Console(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(provision, "STATE", self.tmp))
        self.enterContext(patch.object(provision, "BASE", self.tmp))
        self.db = self.enterContext(closing(provision.ledger()))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.p = dict(operator="alice", serial=1, expires=4102444800, files="a"*64, commit="b"*40,
                      site="lab", environment="dev", node="edge", endpoint="https://edge.invalid:8006/",
                      pool="lab", datastore="ssd", bridge="vmbr0", bucket="example-only", region="us-west-2",
                      name="test-01", purpose="api", template=9000, template_digest="f"*40,
                      vm_id=401, cores=4, memory_mb=8192, disk_gb=40)
        self.plan = hashlib.sha256(b"saved").hexdigest()
        self.saved = base64.b64encode(b"saved").decode()
        self.g = dict(operator="alice", serial=1, expires=4102444800, release=ctx.digest(self.p), plan=self.plan,
                      host="guest.invalid", port=22, user="observer", machine="f"*64, settings={"PVEM_ROLE":"api"},
                      host_key="ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0 " + b"x"*32).decode())
        self.enterContext(patch.object(ctx, "protected_bytes", side_effect=lambda f,*args: f.read_bytes()))
        self.enterContext(patch.object(ctx, "login", return_value="alice"))
        self.enterContext(patch.object(provision, "files_digest", return_value="a"*64))
        self.confirm = self.enterContext(patch.object(provision.feature, "_confirm"))
        self.preflight = self.enterContext(patch.object(provision, "preflight", return_value="vm-identity"))
        self.execute = self.enterContext(patch.object(provision, "isolated", side_effect=self.dispatch))
        subprocess.run(["ssh-keygen","-q","-t","ed25519","-N","","-f","signer"], cwd=self.tmp, check=True)
        self.sign("release.json", self.p)
        self.sign("guest.json", self.g)
        for role in ("planner", "executor"):
            self.write(role + ".json", ctx.encode(dict(PROXMOX_VE_API_TOKEN=role, AWS_ACCESS_KEY_ID=role,
                                                       AWS_SECRET_ACCESS_KEY="fixture-only")))
        self.write("guest.key", b"fixture-only")

    def write(self, name, data):
        path = self.tmp / name
        path.write_bytes(data)
        path.chmod(0o600)

    def sign(self, name, data):
        self.write(name, ctx.encode(data))
        result = subprocess.run(["ssh-keygen", "-Y", "sign", "-n", provision.NS, "-f", "signer"],
                                input=ctx.encode(data), cwd=self.tmp, check=True, capture_output=True)
        self.write(name + ".sig", result.stdout)

    def stage(self):
        row = self.db.execute("SELECT stage FROM jobs").fetchone()
        return tuple(row) if row else None

    def dispatch(self, **kw):
        if "guest" in kw:
            self.assertEqual(set(kw), {"guest", "key"})
            self.assertEqual(self.stage(), ("configure-uncertain",))
            return dict(changed=1)
        if "saved" in kw:
            self.assertEqual(self.stage(), ("apply-uncertain",))
            self.assertEqual(kw["saved"], self.saved)
            self.assertEqual(kw["credentials"]["PROXMOX_VE_API_TOKEN"], "executor")
            return dict(applied=self.plan)
        self.assertEqual(kw["credentials"]["PROXMOX_VE_API_TOKEN"], "planner")
        return dict(saved=self.saved, digest=self.plan)

    def run_job(self, action):
        provision.workflow(action, self.db)

    def test_lifecycle(self):
        self.run_job("plan")
        self.confirm.assert_not_called()
        self.assertIsNone(self.stage())
        with self.assertRaises(ValueError):
            self.run_job("configure")
        self.run_job("apply")
        self.confirm.assert_called_once_with("APPLY " + self.plan)
        self.assertEqual(self.stage(), ("created",))
        with self.assertRaises(ValueError):
            self.run_job("apply")
        self.run_job("configure")
        self.confirm.assert_called_with("CONFIGURE " + ctx.digest(self.g))
        self.assertEqual(self.stage(), ("configured",))
        with self.assertRaises(ValueError):
            self.run_job("configure")
        self.run_job("status")
        self.assertNotIn("fixture-only", self.output.getvalue())
        self.assertEqual(self.execute.call_count, 4)

    def test_uncertain_survives_reopen(self):
        self.execute.side_effect = [dict(saved=self.saved,digest=self.plan), TimeoutError()]
        with self.assertRaises(TimeoutError):
            self.run_job("apply")
        self.assertEqual(self.stage(), ("apply-uncertain",))
        self.sign("release.json", dict(self.p,serial=2))
        with closing(provision.ledger()) as db, self.assertRaises(ValueError):
            provision.workflow("apply", db)
        self.assertEqual(self.execute.call_count, 2)

    def test_closure_never_retries_or_adopts(self):
        self.execute.side_effect = [dict(saved=self.saved,digest=self.plan), TimeoutError()]
        with self.assertRaises(TimeoutError):
            self.run_job("apply")
        closure = dict(operator="alice", serial=1, expires=self.p["expires"], release=ctx.digest(self.p),
                       stage="apply-uncertain", plan=self.plan, guest=None)
        self.sign("closure.json", dict(closure, plan="0"*64))
        with self.assertRaises(ValueError):
            self.run_job("close")
        self.sign("closure.json", closure)
        self.run_job("close")
        for action in ("close", "configure", "apply"):
            with self.assertRaises(ValueError):
                self.run_job(action)
        self.assertEqual(self.stage(), ("closed",))
        self.assertEqual(self.execute.call_count, 2)

    def test_release_validation(self):
        for fields in (dict(files="0"*64),dict(vm_id=True),dict(operator="mallory"),dict(expires=0),
                       dict(flags="-destroy"),dict(name="../scope"),dict(cores=0),dict(template=401),
                       dict(memory_mb=1000),dict(endpoint="http://edge.invalid:8006/")):
            self.sign("release.json", dict(self.p, **fields))
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                self.run_job("plan")
        self.write("release.json", ctx.encode(self.p))
        with self.assertRaises(ValueError):
            self.run_job("apply")
        self.execute.assert_not_called()

    def test_guest_mismatch_or_injection(self):
        self.run_job("apply")
        for fields in (dict(plan="0"*64),dict(release="1"*64),dict(user="root"),dict(host_key="invalid"),
                       dict(settings={"PVEM_ARG":"{{ lookup() }}"}), dict(settings={"PATH":"bin"})):
            self.sign("guest.json", dict(self.g, **fields))
            with self.assertRaises(ValueError):
                self.run_job("configure")
        self.sign("guest.json", self.g)
        self.preflight.return_value = "other"
        with self.assertRaises(ValueError):
            self.run_job("configure")
        self.assertEqual(self.execute.call_count, 2)

    def test_cancel_or_revoke_before_apply(self):
        self.confirm.side_effect = KeyboardInterrupt
        with self.assertRaises(KeyboardInterrupt):
            self.run_job("apply")
        self.confirm.side_effect = lambda _: self.sign("release.json", dict(self.p, serial=2))
        with self.assertRaises(ValueError):
            self.run_job("apply")
        self.assertIsNone(self.stage())
        self.assertEqual(self.execute.call_count, 2)

    def test_local_preflight(self):
        reads = {"/cluster/resources": [dict(vmid=9000, template=1, node="edge", type="qemu", status="stopped")],
                 "/nodes/edge/storage": [dict(storage="ssd",active=1)], "/cluster/nextid":401,
                 "/nodes/edge/qemu/9000/config":dict(template=1,scsi0="disk",digest="f"*40)}
        pm = provision.pm
        cluster = Mock(local="edge", nodes={"edge":Mock(online=True)})
        with patch.object(pm, "discover", return_value=cluster), patch.object(pm,"Ledger") as ledger, \
                patch.object(pm, "quorum_info", return_value=dict(quorate=True)), \
                patch.object(provision.ai, "load_conf", return_value=provision.ai.DEFAULTS), \
                patch.object(pm, "pvesh_json", side_effect=lambda path,*args: reads[path]):
            ledger.return_value.rollout_path.exists.return_value = False
            self.actual_preflight(self.p)
            for fields in (dict(template_digest="0"*40), dict(vm_id=provision.ai.DEFAULTS["template"])):
                with self.assertRaises(ValueError):
                    self.actual_preflight(dict(self.p, **fields))

    actual_preflight = staticmethod(provision.preflight)

    def test_apply_only_saved_and_read_state(self):
        def run(args, **options):
            return Mock(stdout=b'{}')
        with patch.object(job,"project"), patch.object(job,"verify_plan") as check, \
                patch.object(job,"verify_state") as verify, patch.object(job.subprocess,"run",side_effect=run) as proc:
            result = job.terraform(self.tmp, self.p, {}, self.saved)
        self.assertEqual(result, dict(applied=self.plan))
        commands = [call.args[0][1:] for call in proc.call_args_list]
        self.assertEqual([a[0] for a in commands], ["init", "show", "apply", "show"])
        self.assertIn("-backend-config=key=pvem/lab/dev/edge/401.tfstate", commands[0])
        self.assertIn("-backend-config=use_lockfile=true", commands[0])
        self.assertEqual(commands[2][-1], "review.plan")
        check.assert_called_once()
        verify.assert_called_once()
