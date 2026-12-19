"""CW-04. Optional host-local PVEM exporter and unprivileged snapshot reader."""
import datetime as dt
import grp
import os
import re
import stat
import sys
import tempfile
import time
import uuid
from pathlib import Path

if __name__ == "__main__":
    # Installed exporter only. The SSH reader never imports the dashboard.
    sys.path.insert(0, "/usr/lib/pvem-workspaces")

from crescendo import context as ctx
from crescendo.context import require

RUNTIME = Path("/run/pvem-observer")
TTL = 120
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}")
CHECK = re.compile(r"[a-z0-9][a-z0-9_.-]{0,47}")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
CURRENT = ("LIVE", "ALERT")
STEPS = ("pending", "upgrading", "rebooting", "verifying", "awaiting-signoff",
         "signed-off", "skipped", "failed")
ROLLOUTS = ("active", "paused", "halted", "done", "aborted")


def _directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o750)
    require(info.st_uid == 0 and info.st_gid == grp.getgrnam("pvem-reader").gr_gid)
    return info.st_gid


def _private(path):
    gid = _directory(path.parent)
    info = path.lstat()
    require(info.st_gid == gid and stat.S_IMODE(info.st_mode) == 0o640)
    require(info.st_nlink == 1 and info.st_size <= 4096)
    return ctx.protected(path)  # Also checks root, file type and all ancestors.


def _policy(key, row):
    p = _private(ctx.BASE / "observers" / (ctx.identifier(key) + ".json"))
    require(set(p) == {"revision", "site_id", "reader", "checks"})
    require(p["revision"] == ctx.digest(row) and row["expires"] > time.time())
    require(str(uuid.UUID(p["site_id"], version=4)) == p["site_id"])
    require(all(NAME.fullmatch(n) for n in (row["site"], row["node"], p["reader"])))
    checks = p["checks"]
    require(type(checks) is list and len(checks) == len(set(checks)) <= 32)
    require(all(CHECK.fullmatch(c) for c in checks))
    return p


def _status(path, limit):
    try:
        # Read only the approved member, never enumerate the status directory.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            require(stat.S_ISREG(os.fstat(fd).st_mode))
            raw = stream.read(limit + 1)
        require(len(raw) <= limit)
        data = ctx.decode(raw)
        require(type(data) is dict and data)
        return data
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, RecursionError):
        return {"error": True}


def _rollout(pm, ledger, members, name):
    try:
        info = ledger.rollout_path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_size <= pm.ROLLOUT_MAX_BYTES)
        rollout = ledger.read_rollout(set(members))
        if rollout:
            return rollout["status"], rollout["nodes"].get(name, {}).get("state")
    except FileNotFoundError:
        pass
    except (pm.Abort, OSError, TypeError, ValueError, AttributeError, KeyError, RecursionError):
        return "unavailable", None
    return "idle", None


def _capture(key, row, policy, ledger, membership):
    from pvem_dashboard import Node, pm

    captured = int(time.time())
    cluster, members = membership["cluster"], membership["nodelist"]
    name = row["node"]
    require(cluster["name"] == row["site"] and membership["nodename"] == policy["reader"])
    require(policy["reader"] in members and name in members)
    online = members[name]["online"]
    require(type(online) is int and online in (0, 1))
    quorum = cluster.get("quorate")
    rollout, step = _rollout(pm, ledger, members, name)
    status = _status(ledger.status_dir / (name + ".json"), pm.STATUS_MAX_BYTES)
    node = Node(name, bool(online), status, step or "")
    version = status.get("agent_version")
    if not isinstance(version, str) or len(version) > 24 or not VERSION.fullmatch(version):
        version = None
    health = "INVALID" if node.current and not version else node.health
    visible = health in (*CURRENT, "SIMULATED", "STALE")
    current = health in CURRENT
    return {
        "scope": ctx.digest([key, policy]), "captured": captured,
        "quorum": {0: "lost", 1: "ok"}.get(quorum, "unknown") if type(quorum) is int else "unknown",
        "rollout": rollout,
        "node": {
            "name": name, "step": step, "health": health,
            "age_seconds": max(0, int(node.age)) if visible else None,
            "agent_version": version if visible else None,
            "manifest": "verified" if current and node.signed else "unconfirmed",
            "failed_checks": sorted(set(policy["checks"]).intersection(node.failed)) if visible else [],
        },
    }


def _validate(key, row, policy, sample):
    require(set(sample) == {"scope", "captured", "quorum", "rollout", "node"})
    require(sample["scope"] == ctx.digest([key, policy]))
    captured = sample["captured"]
    require(type(captured) is int)
    elapsed = time.time() - captured
    require(0 <= elapsed < TTL)
    require(sample["quorum"] in ("ok", "lost", "unknown"))
    rollout = sample["rollout"]
    require(rollout in (*ROLLOUTS, "idle", "unavailable"))
    node = sample["node"]
    require(set(node) == {"name", "health", "age_seconds", "agent_version", "manifest", "failed_checks", "step"})
    require(node["name"] == row["node"])
    require(node["step"] is None or (rollout in ROLLOUTS and node["step"] in STEPS))
    health, age, version = node["health"], node["age_seconds"], node["agent_version"]
    require(health in (*CURRENT, "OFFLINE", "INVALID", "MISSING", "SIMULATED", "STALE"))
    require(node["manifest"] == "unconfirmed" or (health in CURRENT and node["manifest"] == "verified"))
    failed = node["failed_checks"]
    require(type(failed) is list and failed == sorted(set(failed)) and set(failed) <= set(policy["checks"]))
    require(version is None or (len(version) <= 24 and VERSION.fullmatch(version)))
    if health in ("INVALID", "MISSING", "OFFLINE"):
        require(age is None and version is None and not failed)
    else:
        require(type(age) is int and age >= 0)
        if health in CURRENT:
            require(version and age + elapsed < TTL)
            require(health != "LIVE" or (not failed and node["step"] != "failed"))
        elif health == "STALE":
            require(age >= TTL)


def read(key, row, request_id):
    """Called only after paired-device authorization. No probes or ledger access."""
    require(str(uuid.UUID(request_id, version=4)) == request_id)
    policy = _policy(key, row)
    sample = _private(RUNTIME / (key + ".json"))
    require(_policy(key, ctx.context(key)) == policy)
    _validate(key, row, policy, sample)
    observed = dt.datetime.fromtimestamp(sample["captured"], dt.timezone.utc)
    return {
        "v": 1, "request_id": request_id, "site_id": policy["site_id"],
        "observed_at": observed.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "cluster": row["site"], "reader": policy["reader"], "quorum": sample["quorum"],
        "rollout": sample["rollout"], "nodes": [sample["node"]],
    }


def export(key):
    """Local systemd oneshot only. Replace the filtered sample atomically."""
    require(os.geteuid() == 0 and os.getegid() == _directory(RUNTIME))
    path = RUNTIME / (ctx.identifier(key) + ".json")
    try:
        from pvem_dashboard import pm

        row = ctx.context(key)
        policy = _policy(key, row)
        sample = _capture(key, row, policy, pm.Ledger(), pm.read_members())
        require(_policy(key, ctx.context(key)) == policy)
        _validate(key, row, policy, sample)
        with tempfile.NamedTemporaryFile(dir=RUNTIME, delete=False) as out:
            temp = Path(out.name)
            try:
                out.write(ctx.encode(sample))
                out.flush()
                os.fchmod(out.fileno(), 0o640)
                os.replace(temp, path)
            finally:
                temp.unlink(missing_ok=True)
    except Exception:
        path.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    # Prefer dashboard and ledger from the same installed maintenance package.
    sys.path.insert(0, "/usr/lib/pve-maint")
    try:
        require(len(sys.argv) == 2)
        export(sys.argv[1])
    except Exception:
        sys.exit("PVEM observer unavailable. Check local membership, policy and permissions.")
