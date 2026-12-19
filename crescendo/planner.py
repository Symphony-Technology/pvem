"""CW-07. One operator-provisioned Terraform project per dedicated planning worker."""
import hashlib
from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import tempfile
import time

from . import context as ctx, operations, pairing
from .context import require

ROOT = Path("/etc/pvem-crescendo/terraform")
BINARY = Path("/usr/bin/terraform")
METHODS = ("terraform.project", "terraform.plan")
SOURCES = ("main.tf", "terraform.tfvars", ".terraform.lock.hcl", ".terraform/terraform.tfstate")
HEX = re.compile("[a-f0-9]{64}")
RELEASE_NS = "pvem-workspaces-terraform-v1"
RELEASES = Path("/var/lib/pvem-planner/releases.db")


def checksum(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def source_bytes():
    return {name: ctx.protected_bytes(ROOT / name, 4 * 1024 * 1024) for name in SOURCES}


def project_digest(sources=None):
    if sources is None:
        sources = source_bytes()
    require(set(sources) == set(SOURCES))
    hashes = {str(ROOT / name): hashlib.sha256(data).hexdigest() for name, data in sources.items()}
    hashes.update(tool_hashes())
    return ctx.digest(hashes)


def tool_hashes():
    files = [BINARY]
    providers = ROOT / ".terraform/providers"
    files.extend(sorted(providers.rglob("*")))
    require(any(path.name == "terraform-provider-proxmox_v0.111.1" for path in files))
    hashes = {}
    for path in files:
        for item in (path, *path.parents):
            info = item.lstat()
            require(info.st_uid == 0 and not info.st_mode & 0o022 and
                    (stat.S_ISDIR(info.st_mode) or item == path and stat.S_ISREG(info.st_mode)))
        if path.is_file():
            require(path.lstat().st_nlink == 1)
            hashes[str(path)] = checksum(path)
    return hashes


def signed_release(row):
    signer = row.get("controls", {}).get("terraform_signer")
    require(signer and not any(signer in line for line in pairing.authorized()))
    raw = ctx.protected_bytes(ctx.BASE / "terraform.json")
    signature = ctx.protected_bytes(ctx.BASE / "terraform.json.sig", 8192)
    pairing.verify_signature(signer, RELEASE_NS, "release", raw, signature)
    p = ctx.decode(raw)
    require(type(p["expires"]) is int and time.time() < p["expires"] <= row["expires"])
    require(re.fullmatch(r"https://[A-Za-z0-9.-]+:8006/?", p["endpoint"]))
    return p


def policy(row):
    p = signed_release(row)
    require(p["files"] == project_digest())
    return p


def remember_release(key, release):
    """A signed older release is still a downgrade. Keep one record per context."""
    serial = release["serial"]
    require(type(serial) is int and 0 < serial < 2**63)
    fingerprint = ctx.digest(release)
    with closing(sqlite3.connect(RELEASES)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS releases (context TEXT PRIMARY KEY, serial INTEGER, digest TEXT)")
        previous = db.execute("SELECT serial, digest FROM releases WHERE context=?", (key,)).fetchone()
        if previous:
            require(serial > previous[0] or previous == (serial, fingerprint))
            if serial == previous[0]:
                return
        db.execute("INSERT OR REPLACE INTO releases VALUES(?,?,?)", (key, serial, fingerprint))


def authorize(key, device, request, methods=METHODS):
    row = operations.authorize(key, device, request, methods)
    p = policy(row)
    require(set(p) - {"automation"} == {"context", "revision", "devices", "project", "commit", "pool", "ids", "files",
                       "endpoint", "expires", "serial"})
    require(p["context"] == key and p["revision"] == request["revision"])
    require(type(p["devices"]) is list and device in p["devices"])
    ctx.identifier(p["project"])
    ctx.identifier(p["pool"])
    require(re.fullmatch("[a-f0-9]{40}", p["commit"]) and HEX.fullmatch(p["files"]))
    ids = p["ids"]
    require(type(ids) is list and 0 < len(ids) <= 256 and all(type(x) is int and 100 <= x <= 999999999 for x in ids))
    manual = row["provision"]
    if manual is not None:
        require(p["pool"] != manual["pool"] and not set(ids).intersection(
            [*manual["ids"], *manual["reserved"], manual["template"]]))
    remember_release(key, p)
    return row, p


def field(change, block, name):
    for mask in ("after_sensitive", "after_unknown"):
        data = change[mask]
        if block:
            data, = data.get(block, [{}])
        require(data.get(name, False) is False)
    data = change["after"]
    if block:
        data, = data[block]
    return data[name]


def project_vms(row, p, plan):
    """Reject an incomplete plan or an unexpected change instead of showing a misleading subset."""
    require(1 <= len(plan["resource_changes"]) <= 12 and not plan.get("deferred_changes")
            and not plan.get("resource_drift") and not plan.get("errored") and plan.get("complete", True) is True)
    vms = []
    for resource in plan["resource_changes"]:
        require(resource["mode"] == "managed" and resource["name"] == "guest"
                and resource["type"] == "proxmox_virtual_environment_vm"
                and resource["provider_name"] == "registry.terraform.io/bpg/proxmox"
                and not resource.get("previous_address") and not resource.get("deposed"))
        change = resource["change"]
        require(change["actions"] in (["create"], ["update"], ["no-op"]) and not change.get("importing"))
        name = field(change, None, "name")
        require(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?", name))
        require(resource["index"] == name and resource["address"] == f'proxmox_virtual_environment_vm.guest["{name}"]')
        require(field(change, None, "node_name") == row["node"] and field(change, None, "pool_id") == p["pool"])
        require(field(change, None, "started") is False and field(change, None, "on_boot") is False)
        purpose = field(change, None, "description")
        require(re.fullmatch("[a-z][a-z0-9-]{0,47}", purpose))
        vmid = field(change, None, "vm_id")
        require(type(vmid) is int and vmid in p["ids"])
        if change["actions"] != ["create"]:
            before = change["before"]
            require(before["name"] == name and before["vm_id"] == vmid and before["pool_id"] == p["pool"]
                    and before["node_name"] == row["node"] and before["started"] is False)
        require(field(change, "clone", "full") is True and field(change, "clone", "node_name") == row["node"])
        storage = field(change, "disk", "datastore_id")
        bridge = field(change, "network_device", "bridge")
        require(field(change, "clone", "datastore_id") == storage)
        require(all(re.fullmatch("[a-zA-Z][a-zA-Z0-9_.-]{0,63}", label) for label in (storage, bridge)))
        values = dict(cores=field(change, "cpu", "cores"), memory_mb=field(change, "memory", "dedicated"),
                      disk_gb=field(change, "disk", "size"), template=field(change, "clone", "vm_id"))
        require(all(type(value) is int and 0 < value <= 999999999 for value in values.values()))
        require(values["template"] not in p["ids"])
        vms.append(dict(name=name, vmid=vmid, purpose=purpose, action=change["actions"][0],
                        storage=storage, bridge=bridge, **values))
    require(len({vm["vmid"] for vm in vms}) == len(vms) == len({vm["name"] for vm in vms}))
    return sorted(vms, key=lambda vm: vm["vmid"])


def execute(policy):
    """No init, shell, apply or client-provided inputs. Credentials come only from this systemd unit."""
    credentials = ctx.decode((Path(os.environ["CREDENTIALS_DIRECTORY"]) / "planner").read_bytes())
    require(set(credentials) <= {"PROXMOX_VE_API_TOKEN", "PROXMOX_VE_ENDPOINT", "AWS_ACCESS_KEY_ID",
                                "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_REGION"})
    require(all(type(v) is str and v for v in credentials.values()))
    require(re.fullmatch(r"https://[A-Za-z0-9.-]+:8006/?", credentials["PROXMOX_VE_ENDPOINT"]))
    require(credentials["PROXMOX_VE_API_TOKEN"])
    require(credentials["PROXMOX_VE_ENDPOINT"] == policy["endpoint"])
    sources = source_bytes()
    require(project_digest(sources) == policy["files"])
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        (work / ".terraform").mkdir()
        for name, content in sources.items():
            (work / name).write_bytes(content)
        (work / ".terraform/providers").symlink_to(ROOT / ".terraform/providers", target_is_directory=True)
        env = dict(PATH="/usr/bin:/bin", HOME=temp, TF_CLI_CONFIG_FILE="/dev/null", CHECKPOINT_DISABLE="1",
                   TF_IN_AUTOMATION="1", AWS_EC2_METADATA_DISABLED="true", **credentials)
        common = dict(cwd=temp, env=env, stdin=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
        saved = work / "review.plan"
        require(time.time() < policy["expires"])
        subprocess.run([str(BINARY), "plan", "-input=false", "-lock-timeout=3s", "-parallelism=2", "-out=review.plan"],
                       stdout=subprocess.DEVNULL, timeout=35, **common)
        with tempfile.TemporaryFile(dir=temp) as output:
            subprocess.run([str(BINARY), "show", "-json", "review.plan"], stdout=output, timeout=12, **common)
            require(0 < output.tell() <= 16 * 1024 * 1024)
            output.seek(0)
            return ctx.decode(output.read()), checksum(saved)


def handle(key, device, request, enrollment):
    row, p = authorize(key, device, request)
    info = dict(project=p["project"], commit=p["commit"], pool=p["pool"], digest=ctx.digest(p))
    if request["method"] == "terraform.project":
        return info
    require(request["args"] == {"project": info["digest"]})
    require(pairing.current(key, device, request["revision"]) == enrollment)
    plan, digest = execute(p)
    vms = project_vms(row, p, plan)
    require(authorize(key, device, request) == (row, p))
    require(pairing.current(key, device, request["revision"]) == enrollment)
    from .coordinator import record
    record(key, device, enrollment, p, digest, vms)
    return dict(**info, plan=digest, observed_at=int(time.time()), vms=vms)
