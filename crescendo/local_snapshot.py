"""Unprivileged local reads. No RPC, credentials, probes or exporter invocation."""
import grp
import os
from pathlib import Path
import stat
import time

from . import capacity, context as ctx
from .context import require

RUNTIME = Path("/run/pvem-local/reader")
_METHODS = ("fleet.read", "fleet.capacity")
_FIELDS = {"observed_at", "quorate", "online", "node", "visible_guests", "running"}
_METRICS = {"cpu", "maxcpu", "mem", "maxmem", "uptime"}
_MAX = 2**63 - 1


def _integer(value, minimum=0, maximum=_MAX):
    require(type(value) is int and minimum <= value <= maximum)


def _scope(row, method, now, allow_unbound):
    require(method in _METHODS and type(now) in (int, float) and 0 < now <= _MAX)
    require(type(row) is dict and set(row) == {*ctx.LABELS, "route", "expires", "controls",
                                              "devices", "operators", "provision"})
    require(ctx.local_inventory("inventory", row))
    _integer(row["expires"], 1)
    require(row["expires"] > now)
    # Only the exporter and local console preflight can use a template.
    template = allow_unbound and ctx.unbound(row) and row["change"] == "inventory"
    for field in ctx.LABELS:
        if template and field in ctx.SCOPE:
            continue
        ctx.identifier(row[field])
    require(type(row["route"]) is dict)
    ctx.route(row["route"])


def validate(result, row, method, now, *, allow_unbound=False):
    """Validate the same closed response on export, in the reader and at the bridge."""
    _scope(row, method, now, allow_unbound)
    if method == "fleet.capacity":
        capacity.validate(result, row, now)
        return
    require(type(result) is dict and set(result) == _FIELDS)
    _integer(result["observed_at"], 1)
    require(0 <= now - result["observed_at"] < capacity.TTL)
    for flag in ("quorate", "online"):
        _integer(result[flag], 0, 1)
    _integer(result["visible_guests"])
    _integer(result["running"], 0, result["visible_guests"])
    node = result["node"]
    require(type(node) is dict and set(node) == _METRICS)
    require(type(node["cpu"]) in (int, float) and 0 <= node["cpu"] <= 1)
    _integer(node["maxcpu"], 1)
    _integer(node["maxmem"], 1)
    _integer(node["mem"], 0, node["maxmem"])
    _integer(node["uptime"])


def _private(path, gid):
    directory = path.parent.lstat()
    require(stat.S_ISDIR(directory.st_mode) and stat.S_IMODE(directory.st_mode) == 0o750)
    require(directory.st_uid == 0 and directory.st_gid == gid)
    entry = path.lstat()
    require(stat.S_ISREG(entry.st_mode) and stat.S_IMODE(entry.st_mode) == 0o640)
    require(entry.st_uid == 0 and entry.st_gid == gid and entry.st_nlink == 1)
    return directory, entry


def _snapshot():
    gid = grp.getgrnam("pvem-reader").gr_gid
    _integer(gid, 1)
    path = RUNTIME / "snapshot.json"
    before = _private(path, gid)
    # Also check every ancestor, open without following links and reject
    # changes during the bounded read. Recheck the dedicated group and mode.
    data = ctx.protected_bytes(path, 8192)
    after = _private(path, gid)
    require(all(os.path.samestat(a, b) for a, b in zip(before, after)))
    return ctx.decode(data)


def read(row, method, *, allow_unbound=False):
    """The caller authorizes inventory/mac-read and rechecks enrollment on return."""
    _scope(row, method, time.time(), allow_unbound)
    try:
        sample = _snapshot()
        require(type(sample) is dict and set(sample) == {"revision", "inventory", "capacity"})
        require(sample["revision"] == ctx.digest(row))
        now = time.time()
        inventory, resources = sample["inventory"], sample["capacity"]
        validate(inventory, row, "fleet.read", now, allow_unbound=allow_unbound)
        if resources is not None:
            validate(resources, row, "fleet.capacity", now, allow_unbound=allow_unbound)
            require(inventory["online"] == inventory["quorate"] == 1)
        if method == "fleet.read":
            return inventory
        require(resources is not None)
        return resources
    except (OSError, ValueError, KeyError, RecursionError):
        raise ValueError("Local PVEM snapshot unavailable or invalid.") from None
