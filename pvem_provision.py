"""Local console only. A signed site release and a fresh operator decision are both required."""
import base64
from contextlib import closing
import fcntl
import hashlib
import os
from pathlib import Path
import re
import resource
import sqlite3
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
if __name__ == "__main__":
    sys.path[:0] = [str(HERE.parent / "pvem-workspaces"), str(HERE)]

from crescendo import context as ctx, feature, pairing, planner, provision_job as job, runner
from crescendo.context import require
import pve_maint as pm
import pvem_ai as ai
import pvem_ops as ops

BASE = Path("/etc/pve-maint/provision")
STATE = Path("/var/lib/pve-maint/provision")
NS = "pvem-provision-v1"
LABEL = r"[a-z][a-z0-9-]{0,47}"
HOST = r"[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?"


def files_digest():
    paths = (planner.BINARY, job.MODULE / "main.tf", job.MODULE / ".terraform.lock.hcl",
             Path(runner.ANSIBLE), runner.BOOKS / job.BOOK, runner.BOOKS / "readiness-tasks.yml")
    for path in paths:
        for item in [path, *path.parents]:
            st = item.lstat()
            require(st.st_uid == 0 and not st.st_mode & 0o022)
            require(stat.S_ISREG(st.st_mode) if item == path else stat.S_ISDIR(st.st_mode))
    return ctx.digest({str(path): planner.checksum(path) for path in paths})


def signed(name):
    signer = ctx.ed25519_public(ctx.protected_bytes(BASE / "signer.pub").decode("ascii"))
    raw = ctx.protected_bytes(BASE / name)
    pairing.verify_signature(signer, NS, "release", raw, ctx.protected_bytes(BASE / (name + ".sig")))
    data = ctx.decode(raw)
    require(type(data["expires"]) is int and time.time() < data["expires"])
    require(data["operator"] == ctx.login())
    require(type(data["serial"]) is int and 0 < data["serial"] < 2**63)
    return data


def release():
    p = signed("release.json")
    require(set(p) == set("operator serial expires files commit site environment node endpoint pool datastore "
                          "bridge bucket region name purpose template template_digest vm_id cores memory_mb disk_gb".split()))
    require(p["files"] == files_digest() and re.fullmatch("[0-9a-f]{40}", p["commit"]))
    require(re.fullmatch("[0-9a-f]{40}", p["template_digest"]))
    require(all(re.fullmatch(LABEL, p[k]) for k in ("site", "environment", "purpose", "region")))
    require(re.fullmatch(HOST, p["name"]) and re.fullmatch(r"https://[A-Za-z0-9.-]+:8006/?", p["endpoint"]))
    require(re.fullmatch("[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", p["bucket"])
            and not p["bucket"].startswith("pvem-artifacts-"))
    require(all(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,63}", p[k]) for k in ("pool", "bridge", "datastore")))
    require(all(type(p[k]) is int for k in ("vm_id", "template", "cores", "memory_mb", "disk_gb")))
    require(1 <= p["cores"] <= 256 and 512 <= p["memory_mb"] <= 1048576 and p["memory_mb"] % 128 == 0
            and 1 <= p["disk_gb"] <= 65536 and p["vm_id"] != p["template"])
    ops.validate("vm_provision", clone_args(p))
    return p


def clone_args(p):
    return dict(node=p["node"], name=p["name"], vmid=p["vm_id"], template=p["template"],
                storage=p["datastore"], why="Signed Terraform create")


def guest(p, plan):
    g = signed("guest.json")
    require(set(g) == set("operator serial expires release plan host port user host_key machine settings".split()))
    require(g["release"] == ctx.digest(p) and g["plan"] == plan)
    ctx.route(dict(kind="lan", provider="site", host=g["host"], port=g["port"]))
    require(re.fullmatch("[a-z_][a-z0-9_-]{0,31}", g["user"]) and g["user"] != "root")
    require(g["host_key"] == ctx.ed25519_public(g["host_key"]) and planner.HEX.fullmatch(g["machine"]))
    require(type(g["settings"]) is dict and 0 < len(g["settings"]) <= 32)
    for key, value in g["settings"].items():
        require(re.fullmatch("PVEM_[A-Z][A-Z0-9_]{0,47}", key) and re.fullmatch("[A-Za-z0-9_./:@+-]{1,256}", value))
    return g


def secret(name):
    path = BASE / name
    require(stat.S_IMODE(path.lstat().st_mode) == 0o600)
    return ctx.protected_bytes(path).decode()


def credentials(role):
    data = ctx.decode(secret(role + ".json").encode())
    require(set(data) - {"AWS_SESSION_TOKEN"} == {"PROXMOX_VE_API_TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"})
    require(all(isinstance(v, str) and v and v.isprintable() for v in data.values()))
    return data


def isolated(**payload):
    # Pipe secrets and plan bytes directly. Never pass either via argv, journal or unit properties.
    command = ["/usr/bin/systemd-run", "--quiet", "--wait", "--collect", "--pipe",
               "-p", "DynamicUser=yes", "-p", "PrivateTmp=yes", "-p", "PrivateDevices=yes",
               "-p", "ProtectSystem=strict", "-p", "ProtectHome=yes", "-p", "NoNewPrivileges=yes",
               "-p", "CapabilityBoundingSet=", "-p", "LimitCORE=0", "-p", "RuntimeMaxSec=1600",
               "-p", "MemoryMax=2G", "-p", "UMask=0077", "/usr/bin/python3", "-I", "-B", "-c",
               "import sys; sys.path.insert(0, '/usr/lib/pvem-workspaces'); "
               "from crescendo.provision_job import main; main()"]
    result = subprocess.run(command, input=ctx.encode(payload), capture_output=True, timeout=1620, check=True)
    return ctx.decode(result.stdout)


def preflight(p, expected=None):
    cluster = pm.discover()
    node = p["node"]
    require(cluster.local == node and cluster.nodes[node].online and pm.quorum_info()["quorate"])
    require(not pm.Ledger().rollout_path.exists())
    base = f"/nodes/{node}/qemu/"
    if expected is None:
        # Reuse the local manual-clone safety checks, never execute their command.
        ops.plan("vm_provision", clone_args(p), SimpleNamespace(cluster=cluster, conf=ai.load_conf()))
        cfg = pm.pvesh_json(base + str(p["template"]) + "/config")
        require(cfg["digest"] == p["template_digest"] and "scsi0" in cfg)
        return
    vm, = [v for v in pm.pvesh_json("/cluster/resources", "--type", "vm") if int(v["vmid"]) == p["vm_id"]]
    require(vm["node"] == node and vm["type"] == "qemu" and vm["pool"] == p["pool"]
            and vm["name"] == p["name"] and vm["status"] == expected and not vm.get("template"))
    cfg = pm.pvesh_json(base + str(p["vm_id"]) + "/config")
    require(not cfg.get("lock") and not cfg.get("onboot") and cfg["name"] == p["name"])
    require(re.search(r"(?:^|,)uuid=[a-fA-F0-9-]{36}(?:$|,)", cfg["smbios1"]))
    return ctx.digest(cfg["smbios1"])


def ledger():
    db = sqlite3.connect(STATE / "receipts.db")
    db.execute("""CREATE TABLE IF NOT EXISTS jobs (
        serial INTEGER PRIMARY KEY, release TEXT UNIQUE, actor TEXT, vmid INTEGER, plan TEXT,
        stage TEXT, machine TEXT, guest_serial INTEGER, guest TEXT, updated INTEGER)""")
    db.row_factory = sqlite3.Row
    return db


def reconcile(db, last):
    """Close an ambiguous claim without replaying it or adopting any VM."""
    require(last and last["stage"] in ("apply-uncertain", "configure-uncertain"))
    decision = signed("closure.json")
    require(set(decision) == {"operator", "expires", "serial", "release", "stage", "plan", "guest"})
    require(all(decision[k] == last[k] for k in ("serial", "release", "stage", "plan", "guest")))
    print(f'Close {last["stage"]} for VM {last["vmid"]}, plan {last["plan"]}. No retry or adoption.')
    feature._confirm("CLOSE " + ctx.digest(decision))
    require(signed("closure.json") == decision)
    stage = "closed" if last["stage"] == "apply-uncertain" else "configuration-reviewed"
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS closures (digest TEXT PRIMARY KEY, actor TEXT, updated INTEGER)")
        db.execute("INSERT INTO closures VALUES(?,?,?)", (ctx.digest(decision), decision["operator"], int(time.time())))
        db.execute("UPDATE jobs SET stage=?,updated=? WHERE serial=?", (stage, int(time.time()), last["serial"]))
    print("Closed. Previous approvals remain consumed.")


def workflow(action, db):
    last = db.execute("SELECT * FROM jobs ORDER BY serial DESC LIMIT 1").fetchone()
    if action == "status":
        print(ctx.encode(dict(last)).decode() if last else "No job.")
        return
    if action == "close":
        reconcile(db, last)
        return
    p = release()
    digest = ctx.digest(p)
    print(f'Release {digest}\nOperator {p["operator"]}  Commit {p["commit"]}  Expires {p["expires"]}')
    print(f'{p["endpoint"]}  {p["node"]}/{p["pool"]}  {p["name"]} VM {p["vm_id"]}  {p["purpose"]}')
    require(not last or last["stage"] not in ("apply-uncertain", "configure-uncertain"))
    if action == "configure":
        require(last and last["release"] == digest and last["stage"] in ("created", "configured", "configuration-reviewed"))
        plan, machine = last["plan"], last["machine"]
        g = guest(p, plan)
        require(g["serial"] > last["guest_serial"])
        require(preflight(p, "running") == machine)
        print(f'Plan {plan}\nConfigure {g["user"]}@{g["host"]}:{g["port"]}  {pairing.fingerprint(g["host_key"])}')
        print(f'Machine {g["machine"]}\nReplace /home/{g["user"]}/.pvem.env with {ctx.encode(g["settings"]).decode()}')
        feature._confirm("CONFIGURE " + ctx.digest(g))
        key = secret("guest.key")
        require(preflight(p, "running") == machine and release() == p and guest(p, plan) == g)
        with db:
            db.execute("UPDATE jobs SET stage='configure-uncertain',guest_serial=?,guest=?,updated=? WHERE release=?",
                       (g["serial"], ctx.digest(g), int(time.time()), digest))
        result = isolated(guest=dict(g, expires=min(p["expires"], g["expires"])), key=key)
        require(result["changed"] in (0, 1))
        with db:
            db.execute("UPDATE jobs SET stage='configured',updated=? WHERE release=?", (int(time.time()), digest))
        print(f'Configured. Changed {result["changed"]}, second pass unchanged.')
        return

    require(action in ("plan", "apply") and (not last or p["serial"] > last["serial"]))
    preflight(p)
    read = credentials("planner")
    print(f'Create stopped full clone of {p["template"]} on {p["datastore"]} via {p["bridge"]}. '
          f'{p["cores"]} cores, {p["memory_mb"]} MiB, {p["disk_gb"]} GiB. Autostart off.')
    print(f'State s3://{p["bucket"]}/{job.backend_key(p)}')
    print("Running isolated Terraform plan.", flush=True)
    preview = isolated(p=p, credentials=read)
    plan = hashlib.sha256(base64.b64decode(preview["saved"], validate=True)).hexdigest()
    require(plan == preview["digest"] and release() == p)
    print("Plan", plan)
    if action == "plan":
        print("Preview discarded.")
        return
    deadline = int(time.time()) + 600
    feature._confirm("APPLY " + plan)
    write = credentials("executor")
    require(all(write[k] != read[k] for k in ("PROXMOX_VE_API_TOKEN", "AWS_ACCESS_KEY_ID")))
    preflight(p)
    require(release() == p and time.time() < deadline)
    with db:
        db.execute("INSERT INTO jobs VALUES(?,?,?,?,?,'apply-uncertain',NULL,0,NULL,?)",
                   (p["serial"], digest, p["operator"], p["vm_id"], plan, int(time.time())))
    print("Applying approved plan and verifying state.", flush=True)
    applied = isolated(p=dict(p, expires=min(deadline, p["expires"])), credentials=write, saved=preview["saved"])
    require(applied == dict(applied=plan))
    machine = preflight(p, "stopped")
    with db:
        db.execute("UPDATE jobs SET stage='created',machine=?,updated=? WHERE release=?",
                   (machine, int(time.time()), digest))
    print("Verified stopped guest and Terraform state. Review boot separately before configuration.")


def main(args):
    require(os.geteuid() == 0 and feature._console() and not feature._remote())
    require(len(args) == 1 and args[0] in ("digest", "status", "stage", "plan", "apply", "configure", "close"))
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LANG="C.UTF-8")
    if args == ["digest"]:
        print(files_digest())
        return
    with open("/run/pvem-update.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args == ["stage"]:
            import pvem_artifacts
            pvem_artifacts.stage()
            return
        STATE.mkdir(mode=0o700, exist_ok=True)
        require(STATE.lstat().st_uid == 0 and STATE.lstat().st_mode == stat.S_IFDIR | 0o700)
        with closing(ledger()) as db:
            workflow(args[0], db)


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except (Exception, KeyboardInterrupt):
        sys.exit("Provisioning stopped. Check local console rights, signed inputs, tools and guest state. "
                 "Run pvem provision status and reconcile uncertain jobs before retrying. See pvem help provision.")
