"""One bounded agent.logs snapshot. No journal text, cursor or client selectors."""
import hashlib
import os
import pwd
import re
import select
import subprocess
import time

from . import context as ctx
from .context import require

LIMIT = 40
TTL = 120
_LINES = 200
_BYTES = 512 * 1024
_SECONDS = 4
_CLI = {
    "enable": "enable", "disable": "disable", "setup": "setup", "pair": "pair",
    "legacy": "legacy", "sockets": "sockets", "dedicated SSH": "ssh",
    "verification": "verification", "pairing route": "route", "pairing exchange": "exchange",
}
_ACTIVITY = {
    "pvem-reader": (r"pvem-(?:reader|local)@[^/\s]+\.service", ("inventory", "capacity")),
    "pvem-session": (r"pvem-session@[^/\s]+\.service", ("session",)),
}
STAGES = frozenset((*_CLI.values(), "inventory", "capacity", "session", "maintenance"))
OUTCOMES = frozenset(("started", "complete", "cancelled", "failed", "warning"))
_COMMANDS = {f"{message} {outcome}": (stage, outcome)
             for message, stage in _CLI.items() for outcome in OUTCOMES - {"warning"}}
_AGENT = "pve-maint-agent.service"


def _scope(row):
    require(type(row) is dict)
    return ctx.identifier(row.get("site")), ctx.identifier(row.get("node"))


def validate(result, row, now):
    """Recheck the closed response schema against independent local scope."""
    site, node = _scope(row)
    require(type(result) is dict and set(result) == {"site", "node", "observed_at", "events"})
    require(type(result["site"]) is str and result["site"] == site)
    require(type(result["node"]) is str and result["node"] == node)
    observed = result["observed_at"]
    require(type(observed) is int and 0 < observed < 2**63)
    require(type(now) in (int, float) and 0 <= now - observed < TTL)
    events = result["events"]
    require(type(events) is list and len(events) <= LIMIT)
    previous, seen = 0, set()
    for event in events:
        require(type(event) is dict and set(event) == {"id", "time", "stage", "outcome"})
        key = event["id"]
        require(type(key) is str and re.fullmatch("[0-9a-f]{32}", key) and key not in seen)
        seen.add(key)
        stamp = event["time"]
        require(type(stamp) is int and 0 < stamp <= observed and stamp >= previous)
        previous = stamp
        require(type(event["stage"]) is str and event["stage"] in STAGES)
        require(type(event["outcome"]) is str and event["outcome"] in OUTCOMES)


def _journal(users):
    # Distinct disjunctions, each constrained by journald's trusted UID.
    args = ["/usr/bin/journalctl", "--no-pager", "--quiet", f"--lines={_LINES}", "--output=json",
            "--output-fields=_UID,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,MESSAGE",
            "_UID=0", "SYSLOG_IDENTIFIER=pvem-crescendo",
            "+", "_UID=0", "_SYSTEMD_UNIT=" + _AGENT]
    for uid in users:
        args.extend(("+", "_UID=" + uid, "SYSLOG_IDENTIFIER=pvem-activity"))
    deadline = time.monotonic() + _SECONDS
    data = bytearray()
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}) as proc:
        try:
            while True:
                left = deadline - time.monotonic()
                require(left > 0 and select.select([proc.stdout], [], [], left)[0])
                chunk = os.read(proc.stdout.fileno(), min(16384, _BYTES + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                require(len(data) <= _BYTES)
            require(proc.wait(timeout=max(0, deadline - time.monotonic())) == 0)
            require(time.monotonic() < deadline)
        finally:
            if proc.poll() is None:
                proc.kill()
    require(not data or data.endswith(b"\n"))
    require(data.count(b"\n") <= _LINES)
    return data.splitlines()


def _maintenance(message, node):
    # Only explicit rollout_step() messages from pve_maint_agent.py. Process
    # startup, extension counts and shutdown say nothing about rollout status.
    prefix = f"rollout: {node} "
    return {
        f"rollout: rebooting {node} in 10s": "started",
        prefix + "waiting - cluster is not quorate right now": "warning",
        prefix + "verifying - signed extension validation failed": "warning",
        prefix + "verifying - node not healthy (cluster services / quorum)": "warning",
        prefix + "FAILED - signed extension validation failed": "failed",
        prefix + "FAILED - node not healthy (cluster services / quorum)": "failed",
        prefix + "FAILED - package upgrade failed (see agent journal)": "failed",
        prefix + "FAILED - reboot was requested but this node never restarted": "failed",
        prefix + f"verified - run 'make rollout-signoff NODE={node}' to continue": "warning",
    }.get(message)


def _classify(record, users, node):
    uid, message = record.get("_UID"), record.get("MESSAGE")
    if type(uid) is not str or type(message) is not str or len(message) > 256:
        return None
    tag, unit = record.get("SYSLOG_IDENTIFIER"), record.get("_SYSTEMD_UNIT")
    if uid == "0":
        if unit == _AGENT:
            outcome = _maintenance(message, node)
            return ("maintenance", outcome) if outcome else None
        if tag == "pvem-crescendo":
            return _COMMANDS.get(message)
    elif uid in users and tag == "pvem-activity":
        pattern, stages = _ACTIVITY[users[uid]]
        if type(unit) is str and re.fullmatch(pattern, unit):
            for stage in stages:
                for outcome in ("complete", "failed"):
                    if message == f"{stage} {outcome}":
                        return stage, outcome
    return None


def _event(line, users, node, observed):
    if len(line) > 16384:
        return None
    try:
        record = ctx.decode(line)
    except (ValueError, RecursionError):
        return None
    if type(record) is not dict:
        return None
    category = _classify(record, users, node)
    cursor, stamp = record.get("__CURSOR"), record.get("__REALTIME_TIMESTAMP")
    if (not category or type(cursor) is not str or not re.fullmatch(r"[!-~]{1,1024}", cursor)
            or type(stamp) is not str or not re.fullmatch(r"[0-9]{1,20}", stamp)):
        return None
    micros = int(stamp)
    seconds = micros // 1_000_000
    if not 0 < seconds <= observed:
        return None
    key = hashlib.sha256(cursor.encode("ascii")).hexdigest()[:32]
    return micros, dict(id=key, time=seconds, stage=category[0], outcome=category[1])


def collect(row):
    """Read only the fixed local streams. Caller enforces the device grant."""
    site, node = _scope(row)
    try:
        users = {}
        for name in _ACTIVITY:
            uid = pwd.getpwnam(name).pw_uid
            require(type(uid) is int and uid > 0 and str(uid) not in users)
            users[str(uid)] = name
        lines = _journal(users)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError):
        raise ValueError("Agent log snapshot unavailable.") from None
    observed = int(time.time())
    by_id = {}
    for line in lines:
        item = _event(line, users, node, observed)
        if item:
            key = item[1]["id"]
            require(by_id.setdefault(key, item) == item)
    ordered = sorted(by_id.values(), key=lambda item: item[0])
    result = dict(site=site, node=node, observed_at=observed, events=[e for _, e in ordered[-LIMIT:]])
    validate(result, row, time.time())
    return result
