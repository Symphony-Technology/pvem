"""Offline checks. No cluster access and no live Terraform or Ansible jobs."""
import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

with patch.object(sys, "path", [str(Path(__file__).resolve().parent / "lab"), *sys.path]):
    from approval import ADDRESSES, HERE, claim, review, sign, validate_archive, verify


class WorkflowTests(unittest.TestCase):
    def test_one_use(self):
        binding = dict(cluster="lab", namespace="cw-vm-0123456789ab-dev", plan="a"*64, workflow="b"*64,
                       config="c"*64, terraform="d"*64, images=["test"])
        with tempfile.TemporaryDirectory() as d:
            folder = Path(d)
            with self.assertRaises(FileNotFoundError):
                claim(folder, binding)
            sign(folder, binding)
            raw = (folder / "approval.json").read_bytes()
            for field in binding:
                with self.subTest(field=field), self.assertRaises(ValueError):
                    claim(folder, {**binding, field: "changed"})
            with self.assertRaises(ValueError):
                verify(folder, binding, json.loads(raw)["expires"])
            (folder / "approval.json").write_bytes(raw.replace(b"test-signer", b"reviewed-plan"))
            with self.assertRaises(ValueError):
                claim(folder, binding)
            (folder / "approval.json").write_bytes(raw)
            self.assertEqual(claim(folder, binding), "test-signer")
            receipt = json.loads((folder / "used").read_bytes())
            self.assertEqual(verify(folder, receipt["binding"], receipt["consumed"]), "test-signer")
            with self.assertRaises(FileExistsError):
                claim(folder, binding)

    def test_exact_archive(self):
        with tempfile.TemporaryDirectory() as d:
            plan = Path(d) / "plan"
            with ZipFile(plan, "w") as z:
                for name in ["main.tf", "versions.tf"]:
                    z.write(HERE / "project" / name, "tfconfig/m-/" + name)
                z.write(HERE / "project/.terraform.lock.hcl", ".terraform.lock.hcl")
            validate_archive(plan)
            with ZipFile(plan, "a") as z:
                z.writestr("tfconfig/m-/override.tf", "")
            with self.assertRaises(ValueError):
                validate_archive(plan)

    def test_only_owned_resources(self):
        run = "0123456789ab"
        ns = "cw-vm-" + run + "-dev"
        doc = dict(variables={"run_id": {"value": run}, "config_path": {"value": "/test"}}, resource_changes=[])
        for address, label in ADDRESSES.items():
            meta = dict(labels={"crescendo-lab": run, "crescendo-workspaces": "runbooks-dev",
                                "pod-security.kubernetes.io/enforce": "restricted"},
                        name=ns if label == "namespace" else label, namespace=ns)
            doc["resource_changes"].append(dict(address=address, change=dict(actions=["create"],
                                                                             after=dict(metadata=[meta]))))
        self.assertEqual(review(doc, run, "/test"), ns)
        for field, value in [("actions", ["delete", "create"]), ("actions", ["update"])]:
            wrong = copy.deepcopy(doc)
            wrong["resource_changes"][1]["change"][field] = value
            with self.assertRaises(ValueError):
                review(wrong, run, "/test")
        wrong = copy.deepcopy(doc)
        wrong["resource_changes"][-1]["change"]["after"]["metadata"][0]["namespace"] = "default"
        with self.assertRaises(ValueError):
            review(wrong, run, "/test")
        with self.assertRaises(ValueError):
            review(doc, run, "/other")
        doc["resource_changes"].append(doc["resource_changes"][0])
        with self.assertRaises(ValueError):
            review(doc, run, "/test")

    def test_template_has_no_authority(self):
        self.assertEqual(json.loads((HERE / "workflow.json").read_bytes()),
                         dict(format="crescendo.workflow.v1", name="Provision VM",
                              steps=[dict(kind=kind) for kind in ("plan", "approval", "apply", "verifyGuest", "ansible")]))
