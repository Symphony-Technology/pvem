import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, Mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_ai as ai
import pvem_ops as ops
import pve_maint as pm
import pve_maint_agent as agent


class Release(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        for obj, key, value in [
            (ops, "DB", self.d / "notes.db"),
            (ai, "AUDIT_LOG", self.d / "audit.log"),
            (pm, "SIGNOFF_POLICY", self.d / "acl.json"),
        ]:
            self.enterContext(patch.object(obj, key, value))
        self.env = SimpleNamespace(
            conf=dict(ai.DEFAULTS),
            cluster=SimpleNamespace(nodes={"dev": SimpleNamespace(online=True)}),
            runner=Mock(),
        )
        self.bridge = ai.Approver(ROOT / "Makefile", "dev:operator", self.env)
        self.bridge.ask = Mock(return_value="n")

    def request(self, name, /, **kw):
        return self.bridge.handle({"id": "1", "kind": "operation", "target": name, "args": kw})

    def test_bridge_startup_retry(self):
        self.env.runner._argv.side_effect = [[sys.executable,"-c","pass"],
            [sys.executable,"-c","import sys;print('PVEM-BRIDGE-READY',flush=True);sys.stdin.read()"]]
        self.env.node = "dev"
        self.env.ssh_vm = Mock()
        with patch.object(ai.time,"sleep"):
            with ai.start_bridge(self.env, SimpleNamespace(ip="dev",kh="test")) as bridge:
                self.assertIsNone(bridge.poll())
                bridge.stdin.close()
        self.assertEqual(self.env.runner._argv.call_count,2)

    def test_mcp(self):
        out = subprocess.check_output(
            [sys.executable, "-I", str(ROOT / "ai/vm/pvem-mcp")],
            input='{"id":1,"method":"tools/list"}\n',
            text=True,
        )
        self.assertEqual(
            {t["name"] for t in json.loads(out)["result"]["tools"]},
            set(ops.TOOLS) | {"cluster_get", "pvem_doc", "pvem_targets", "pvem_run", "run_command"},
        )

    def test_case_survives_session(self):
        kw = dict(title="Network", note="link reset, token=private", why="handoff")
        self.assertEqual(self.request("incident_record", **kw)["decision"], "refused")
        self.assertFalse(ops.DB.exists())
        self.bridge.ask.return_value = "y"
        self.assertEqual(self.request("incident_record", **kw)["decision"], "approved")
        self.bridge = ai.Approver(ROOT / "Makefile", "second", self.env)
        self.assertNotIn("private", self.request("incident_get", id=1)["output"])
        self.bridge.ask = lambda q: "y"
        self.request("incident_record", id=1, state="closed", note="resolved", why="update")
        self.assertEqual(json.loads(self.request("incident_list", state="open")["output"]), [])
        self.assertEqual(len(json.loads(self.request("incident_get", id=1)["output"])["notes"]), 2)
        self.assertEqual(ops.DB.stat().st_mode & 0o777, 0o600)

    def test_metrics(self):
        with patch.object(
            ai, "api_get", return_value=(0, '[{"time":3,"cpu":2},{"time":1,"cpu":0},{"time":2,"cpu":null}]')
        ) as api:
            result = self.request(
                "metric_history", node="dev", vmid=105, kind="lxc", metric="cpu", timeframe="day"
            )
            self.assertEqual(json.loads(result["output"])["delta"], 2)
            api.assert_called_once_with("/nodes/dev/lxc/105/rrddata", {"timeframe": "day", "cf": "AVERAGE"})
            self.assertEqual(
                self.request("metric_history", node="dev", metric="cpu", timeframe="day", kind="qemu")[
                    "decision"
                ],
                "error",
            )

    def test_rollout_acl(self):
        # Supply the Linux audit identity explicitly, even on non-login CI hosts.
        loginuid = self.d / "loginuid"
        self.enterContext(patch.object(pm, "Path", side_effect=lambda path:
            loginuid if path == "/proc/self/loginuid" else Path(path)))
        loginuid.write_text("4294967295")
        with self.assertRaisesRegex(pm.Abort, "no authenticated login"):
            pm.rollout_authority(["dev"])
        loginuid.write_text("1000")
        pm.SIGNOFF_POLICY.write_text('{"alice":["dev"]}')
        with (
            patch.object(pm.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="alice")),
            patch.dict(os.environ, SUDO_USER="root"),
        ):
            self.assertIn("alice@", pm.rollout_authority(["dev"]))
            with self.assertRaises(pm.Abort):
                pm.rollout_authority(["dev", "prod"])
            pm.SIGNOFF_POLICY.write_text("[]")
            with self.assertRaises(pm.Abort):
                pm.rollout_authority(["dev"])

    def test_signature(self):
        d = self.d
        cfg = dict(agent.AGENT_DEFAULTS, extension_dir=str(d), manifest_public_key=str(d / "pub"))
        f = d / "check.toml"
        f.write_text('[[check]]\nid="demo"\ntitle="probe"\ncmd="true"\n')
        agent.write_manifest(dict(cfg, manifest_public_key=""))

        def ssl(*args):
            subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)

        ssl("genpkey", "-algorithm", "ED25519", "-out", "key")
        ssl("pkey", "-in", "key", "-pubout", "-out", "pub")
        ssl(
            "pkeyutl",
            "-sign",
            "-inkey",
            "key",
            "-rawin",
            "-in",
            "MANIFEST.sha256",
            "-out",
            "MANIFEST.sha256.sig",
        )
        a = agent.Agent.__new__(agent.Agent)
        a.cfg = cfg
        a.check_state, a.task_state, a.collect_state = {}, {}, {}
        a.load_extensions()
        self.assertTrue(a.extensions, a.ext_errors)
        with self.assertRaises(pm.Abort):
            agent.write_manifest(cfg)
        f.write_text(f.read_text() + "# changed")
        a.load_extensions()
        self.assertFalse(a.extensions)
        self.assertTrue(a.ext_errors)
        f.unlink()
        a.load_extensions()
        self.assertIn("list differs", a.ext_errors[0])
        (d / "MANIFEST.sha256.sig").write_bytes(bytes(64))
        a.load_extensions()
        self.assertIn("signature", a.ext_errors[0])

    def test_classifier(self):
        req = {"kind": "cmd", "target": "dev", "command": "uptime"}
        self.assertTrue(self.bridge.needs_operator(req))
        self.assertEqual(
            self.bridge.classify_cmd({"kind": "cmd", "target": "missing", "command": "uptime"})["action"],
            "deny",
        )
        verdict = dict(risk="low", mutates=False, category="read", touches_secrets=False)
        with patch.object(ai.gate, "jev_classify", return_value=(verdict, "test")):
            self.assertEqual(self.bridge.classify_cmd(dict(req))["action"], "auto")
            self.assertEqual(self.bridge.classify_cmd(dict(req, command="unknown"))["action"], "ask")

    @patch.object(pm, "quorum_info", return_value={"quorate": True})
    def test_change_paths(self, _):
        vol = "store:backup/vzdump-qemu-105-2026_12_17-01_00_00.vma.zst"

        def query(path, *args):
            if path == "/cluster/resources":
                return [
                    dict(vmid=v, node="dev", type="qemu", status="stopped", template=int(v == 106))
                    for v in (105, 106)
                ]
            if path.endswith("/storage"):
                return [{"storage": "store", "active": 1}]
            if path.endswith("/content"):
                return [{"volid": vol}]
            if path.endswith("/config"):
                return dict(
                    template=int("/106/" in path), onboot=0, scsi0="disk", digest="abc", cores=2, memory=1024
                )
            if path.endswith("/current"):
                return {"status": "stopped"}
            if path == "/cluster/nextid":
                return 107
            raise AssertionError(path)

        self.enterContext(patch.object(pm, "pvesh_json", side_effect=query))
        run = self.env.runner.run
        run.return_value = subprocess.CompletedProcess([], 0, "test", "")
        opts = dict(node="dev", vmid=107, kind="qemu", storage="store", archive=vol, why="test")
        for extra in [
            dict(vmid=105),
            dict(vmid=191),
            dict(kind="lxc"),
            dict(force=True),
            dict(archive="unknown:backup/other"),
            dict(vmid=True),
        ]:
            self.assertEqual(self.request("restore_test", **{**opts, **extra})["decision"], "error")
        self.assertEqual(self.request("restore_test", **opts)["decision"], "refused")
        run.assert_not_called()
        self.bridge.ask.return_value = "y"
        for name, fields in [
            ("restore_test", opts),
            (
                "vm_provision",
                dict(node="dev", vmid=107, template=106, storage="store", name="vm1", why="test"),
            ),
            ("backup_create", dict(node="dev", vmid=105, storage="store", why="test")),
            ("vm_configure", dict(node="dev", vmid=105, cores=2, memory_mib=1024, why="test")),
        ]:
            res = self.request(name, **fields)
            self.assertEqual(res["decision"], "approved", res)
        self.assertEqual(run.call_count, 4)
        self.assertIn("--onboot 0", run.call_args_list[0].args[1])
        self.assertIn("--remove 0", run.call_args_list[2].args[1])


if __name__ == "__main__":
    unittest.main()
