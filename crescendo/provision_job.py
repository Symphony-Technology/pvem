"""Short-lived, unprivileged jobs. Only the local console owns the release and ledger."""
import base64
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

from . import context as ctx, planner, runner
from .context import require

MODULE = Path("/usr/share/pve-maint/terraform/proxmox-vms")
MIRROR = "/usr/local/share/pvem/providers"
BOOK = "guest-configure.yml"


def backend_key(p):
    return f'pvem/{p["site"]}/{p["environment"]}/{p["node"]}/{p["vm_id"]}.tfstate'


def project(root, p):
    for name in ("main.tf", ".terraform.lock.hcl"):
        (root / name).write_bytes(ctx.protected_bytes(MODULE / name))
    vm = {k: p[k] for k in ("purpose", "vm_id", "template", "cores", "memory_mb", "disk_gb")}
    variables = {k: p[k] for k in ("node", "pool", "datastore", "bridge")}
    (root / "terraform.tfvars.json").write_bytes(ctx.encode(dict(variables, vms={p["name"]: vm})))
    (root / "terraform.rc").write_text(
        'provider_installation {\n  filesystem_mirror {\n    path = "' + MIRROR + '"\n  }\n}\n')


def verify_plan(p, plan):
    require(plan["applyable"] is True and plan["complete"] is True and not plan["errored"])
    guests = planner.project_vms(p, dict(pool=p["pool"], ids=[p["vm_id"]]), plan)
    expected = {k: p[k] for k in ("purpose", "name", "bridge", "template", "cores", "memory_mb", "disk_gb")}
    require(guests == [dict(expected, action="create", vmid=p["vm_id"], storage=p["datastore"])])
    change = plan["resource_changes"][0]["change"]
    require(change["before"] is None and planner.field(change, "disk", "interface") == "scsi0")


def verify_state(p, state):
    module = state["values"]["root_module"]
    require(not module.get("child_modules"))
    resource, = module["resources"]
    require(resource["address"] == f'proxmox_virtual_environment_vm.guest["{p["name"]}"]')
    vm = resource["values"]
    require(vm["name"] == p["name"] and vm["vm_id"] == p["vm_id"] and vm["pool_id"] == p["pool"]
            and vm["node_name"] == p["node"] and vm["started"] is False and vm["on_boot"] is False)


def terraform(root, p, credentials, saved=None):
    project(root, p)
    env = dict(PATH="/usr/bin:/bin", HOME=str(root), TF_CLI_CONFIG_FILE=str(root / "terraform.rc"),
               CHECKPOINT_DISABLE="1", TF_IN_AUTOMATION="1", AWS_EC2_METADATA_DISABLED="true",
               PROXMOX_VE_ENDPOINT=p["endpoint"], **credentials)

    def run(*args, output=False):
        require(time.time() < p["expires"])
        result = subprocess.run([str(planner.BINARY), *args], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE if output else subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, check=True, timeout=1200 if args[0] == "apply" else 120)
        if output:
            require(0 < len(result.stdout) <= 16 * 1024 * 1024)
            return ctx.decode(result.stdout)

    run("init", "-input=false", "-lockfile=readonly", "-backend-config=encrypt=true",
        "-backend-config=use_lockfile=true", "-backend-config=bucket=" + p["bucket"],
        "-backend-config=region=" + p["region"], "-backend-config=key=" + backend_key(p))
    path = root / "review.plan"
    if saved is None:
        run("plan", "-input=false", "-lock-timeout=5s", "-out=review.plan")
    else:
        path.write_bytes(base64.b64decode(saved, validate=True))
    verify_plan(p, run("show", "-json", "review.plan", output=True))
    require(0 < path.stat().st_size <= 8 * 1024 * 1024)
    encoded = base64.b64encode(path.read_bytes()).decode()
    digest = planner.checksum(path)
    if saved is None:
        return dict(saved=encoded, digest=digest)
    require(encoded == saved)
    run("apply", "-input=false", "-lock-timeout=5s", "review.plan")
    verify_state(p, run("show", "-json", output=True))
    return dict(applied=digest)


def configure(root, guest, key):
    (root / "access").write_text(key)
    for name in (BOOK, "readiness-tasks.yml"):
        (root / name).write_bytes(ctx.protected_bytes(runner.BOOKS / name))
    env = runner.inventory(root, guest, root / "access", managed_environment=guest["settings"])
    # A second pass must converge. Identity checks run before each write.
    counts = []
    for _ in range(2):
        require(time.time() < guest["expires"])
        result = subprocess.run([runner.ANSIBLE, "-i", "inventory.yml", BOOK], cwd=root, env=env,
                                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, timeout=120)
        match = re.search(rb"^target\s*:\s*ok=[1-9]\d*\s+changed=([01])\s+unreachable=0\s+failed=0"
                          rb"\s+skipped=0\s+rescued=0\s+ignored=0\s*$", result.stdout, re.M)
        require(match and b"Verify managed environment" in result.stdout)
        counts.append(int(match[1]))
    require(counts[1] == 0)
    return dict(changed=counts[0])


def main():
    require(os.geteuid() != 0)
    os.umask(0o077)
    job = ctx.decode(sys.stdin.buffer.read())
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        if "guest" in job:
            result = configure(Path(tmp), **job)
        else:
            result = terraform(Path(tmp), **job)
    sys.stdout.buffer.write(ctx.encode(result))
