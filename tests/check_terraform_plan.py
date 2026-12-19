"""CW-07 integration test with a local provider mirror and disposable local state.

Usage: python3.12 -B tests/check_terraform_plan.py /absolute/terraform /absolute/provider-mirror
Requires the reviewed CLI and a filesystem mirror containing the locked provider.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crescendo import planner
from crescendo.context import require


def main(binary, mirror, edited=None):
    module = ROOT / "terraform/proxmox-vms"
    require(binary.is_absolute() and binary.is_file() and mirror.is_absolute() and mirror.is_dir())
    with tempfile.TemporaryDirectory() as tmp:
        job = Path(tmp)
        main_tf = (module / "main.tf").read_text()
        require(main_tf.count('backend "s3" {}') == 1)
        (job / "main.tf").write_text(main_tf.replace('backend "s3" {}', 'backend "local" { path = "fixture.tfstate" }'))
        shutil.copyfile(edited or module / "terraform.tfvars.example", job / "terraform.tfvars")
        shutil.copyfile(module / ".terraform.lock.hcl", job / ".terraform.lock.hcl")
        config = job / "terraform.rc"
        config.write_text("provider_installation {\n filesystem_mirror {\n  path = " + json.dumps(str(mirror)) + "\n }\n}\n")
        subprocess.run([binary, "init", "-lockfile=readonly", "-input=false", "-no-color"], cwd=job, check=True,
                       env=dict(PATH="/usr/bin:/bin", TF_CLI_CONFIG_FILE=str(config), CHECKPOINT_DISABLE="1"), timeout=30)
        (job / "planner").write_text(json.dumps(dict(PROXMOX_VE_ENDPOINT="https://lab.invalid:8006/",
            PROXMOX_VE_API_TOKEN="dry-run@pve!demo=00000000-0000-0000-0000-000000000000")))
        # The temporary mirror uses symlinks and user ownership. Exercise installed file
        # protections separately in the root-owned, network-disabled Linux fixture.
        with patch.object(planner, "ROOT", job), patch.object(planner, "BINARY", binary), \
                patch.object(planner.ctx, "protected_bytes", side_effect=lambda path, limit: path.read_bytes()), \
                patch.object(planner, "tool_hashes", return_value={str(binary): planner.checksum(binary)}), \
                patch.dict(os.environ, {"CREDENTIALS_DIRECTORY": str(job)}, clear=True):
            raw, digest = planner.execute(dict(endpoint="https://lab.invalid:8006/",
                                               files=planner.project_digest(), expires=4102444800))
        guests = planner.project_vms(dict(node="edge"), dict(pool="infra-lab", ids=[401, 402]), raw)
        require([(vm["name"], vm["purpose"], vm["action"]) for vm in guests] ==
                [("api-01", "api", "create"), ("queue-01", "message-broker", "create")])
        require(planner.HEX.fullmatch(digest))
        if edited:
            require([(vm["vmid"], vm["cores"]) for vm in guests] == [(401, 6), (402, 4)])
            print("PASS edited guest sizing and unchanged second guest")
        print("PASS two-guest Terraform plan and scoped projection. No apply.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]) if len(sys.argv) > 3 else None)
