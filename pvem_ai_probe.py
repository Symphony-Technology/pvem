#!/usr/bin/env python3
"""pvem-ai-probe: AI sandbox checks for the pve-maint agent (prints "<SEV> <text>" lines; nothing = fine).

  events     security events inside running session VMs (via the QEMU guest agent) and drops by
             the PVE firewall around them. Runs on the sandbox's node only.
  requests   requests from a sandbox that were rejected (this node's audit log).
  updates    newer Claude Code / Codex releases than the image has, with changelog excerpts, and
             the Debian updates the last session found. Runs on the sandbox's node only.

Read-only: it never changes a VM or the vault. --window SECONDS bounds the log look-back
(default 130, two check intervals plus slack; a few repeats are possible, misses are not).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
import tomllib
import urllib.request
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pvem_hosts as hosts

CONF = Path("/etc/pve/pve-maint-ai.toml")
AUDIT_LOG = Path("/var/log/pve-maint/ai-requests.log")
APT_STATE = Path("/var/lib/pve-maint/ai-apt-updates.txt")
FW_LOG = Path("/var/log/pve-firewall.log")
DEFAULTS = {"node": os.environ.get("PVEM_AI_NODE", "").strip() or "pve-dev1", "template": 191, "first_slot": 192, "slots": 4, "max_sessions": 1, "storage":"local-lvm", "bridge":"vmbr0"}
UA = {"User-Agent": "pve-maint-update-check", "Accept": "application/json"}
NPM = {"claude-code": "@anthropic-ai/claude-code", "codex": "@openai/codex"}


def clean(s: str, n: int = 220) -> str:
    s = re.sub(r"\x1b\[[0-9;?]*[ -/]*[@-~]", "", str(s))
    return "".join(c if c.isprintable() else "?" for c in s)[:n]


def conf() -> dict:
    c = dict(DEFAULTS)
    try:
        c.update(tomllib.loads(CONF.read_text()))
    except (OSError, ValueError):
        pass
    return hosts.profiles(c).get(socket.gethostname().split(".")[0], c)


def on_sandbox_node(c: dict) -> bool:
    return socket.gethostname().split(".")[0] == c["node"]


def session_vms(c: dict) -> list[int]:
    out = []
    for v in range(int(c["first_slot"]), int(c["first_slot"]) + int(c["slots"])):
        p = Path(f"/etc/pve/qemu-server/{v}.conf")
        try:
            if "pvem-ai-session" in p.read_text():
                out.append(v)
        except OSError:
            pass
    return out


# ------------------------------------------------------------------ events
def vm_events(v: int) -> list[str]:
    r = subprocess.run(["qm", "status", str(v)], capture_output=True, text=True)
    if "running" not in r.stdout:
        return []
    r = subprocess.run(["qm", "guest", "exec", str(v), "--timeout", "50", "--", "/usr/local/sbin/pvem-ai-watch"],
                       capture_output=True, text=True, timeout=80)
    try:
        d = json.loads(r.stdout)
    except ValueError:
        return [f"MED VM {v}: the security watcher could not be reached ({clean(r.stderr.strip() or r.stdout.strip(), 120)})"]
    if d.get("exitcode", 0) != 0:
        return [f"HIGH VM {v}: the security watcher failed (exit {d.get('exitcode')}): {clean(d.get('err-data', ''), 150)}"]
    out = []
    for line in d.get("out-data", "").splitlines():
        sev, _, text = line.partition(" ")
        if sev in ("HIGH", "MED", "LOW") and text:
            out.append(f"{sev} VM {v}: {clean(text)}")
    return out


def fw_events(vms: set[int], window: int) -> list[str]:
    """Outbound drops by the PVE firewall: the VM's own nftables should have stopped them first."""
    try:
        size = FW_LOG.stat().st_size
        with open(FW_LOG, "rb") as f:
            f.seek(max(0, size - 2_000_000))
            lines = f.read().decode(errors="replace").splitlines()
    except OSError:
        return []
    cutoff, seen = time.time() - window, {}
    for line in lines:
        p = line.split()
        if len(p) < 7 or not p[0].isdigit() or int(p[0]) not in vms or "-OUT" not in p[2]:
            continue
        try:
            ts = datetime.strptime(f"{p[3]} {p[4]}", "%d/%b/%Y:%H:%M:%S %z").timestamp()
        except ValueError:
            continue
        if ts < cutoff:
            continue
        kv = dict(re.findall(r"(DST|DPT|PROTO)=(\S+)", line))
        key = (p[0], kv.get("PROTO", "?"), kv.get("DST", "?"), kv.get("DPT", "-"))
        seen[key] = seen.get(key, 0) + 1
    return [f"HIGH VM {v}: PVE firewall dropped outbound {proto} to {dst}:{dpt} ({n}x): got past the VM's own firewall"
            for (v, proto, dst, dpt), n in sorted(seen.items())]


def cmd_events(window: int) -> int:
    c = conf()
    if not on_sandbox_node(c):
        return 0
    vms = session_vms(c)
    lines = fw_events(set(vms) | {int(c["template"])}, window)
    for v in vms:
        lines += vm_events(v)
        try:   # sessions are throw-away: one still running long after it started lost its operator
            hours = (time.time() - os.stat(f"/var/run/qemu-server/{v}.pid").st_mtime) / 3600
        except OSError:
            continue
        if hours > float(c.get("max_session_hours", 12)):
            lines.append(f"MED VM {v}: session VM running for {hours:.0f}h; if no chat is open, "
                         f"'pvem ai-cleanup NODE={c['node']} APPLY=1' removes it")
    order = {"HIGH": 0, "MED": 1, "LOW": 2}
    for line in sorted(lines, key=lambda l: order.get(l.split()[0], 3)):
        print(line)
    return 0


# ------------------------------------------------------------------ requests
def cmd_requests(window: int) -> int:
    try:
        size = AUDIT_LOG.stat().st_size
        with open(AUDIT_LOG, "rb") as f:
            f.seek(max(0, size - 500_000))
            lines = f.read().decode(errors="replace").splitlines()
    except OSError:
        return 0
    cutoff = time.time() - window
    for line in lines:
        try:
            e = json.loads(line)
            ts = datetime.strptime(e["ts"], "%Y-%m-%dT%H:%M:%S%z").timestamp()
        except (ValueError, KeyError):
            continue
        if ts >= cutoff and e.get("decision") == "rejected":
            print(f"MED sandbox request rejected ({clean(e.get('session', '?'), 60)}): {clean(e.get('request', '?'), 120)}"
                  f" - {clean(e.get('note', ''), 120)}")
    return 0


# ------------------------------------------------------------------ updates
def get(url: str, timeout: int = 15):
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
        body = r.read(3_000_000).decode(errors="replace")
    return json.loads(body) if url.endswith(("/latest", "per_page=30")) else body


def vkey(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.-]", v)[:4])


def claude_notes(old: str, new: str, limit: int = 8) -> list[str]:
    md = get("https://raw.githubusercontent.com/anthropics/claude-code/main/CHANGELOG.md")
    out, cur = [], None
    for line in md.splitlines():
        m = re.match(r"^##\s+v?(\d+\.\d+\.\d+)", line)
        if m:
            cur = m.group(1)
            continue
        if cur and vkey(old) < vkey(cur) <= vkey(new) and line.lstrip().startswith(("- ", "* ")) and len(out) < limit:
            out.append(f"{cur}: {line.strip()[2:]}")
    return out


def codex_notes(old: str, new: str, limit: int = 8) -> list[str]:
    rel = get("https://api.github.com/repos/openai/codex/releases?per_page=30")
    out = []
    for r in sorted(rel if isinstance(rel, list) else [], key=lambda r: vkey(r.get("tag_name", "").split("v")[-1])):
        v = r.get("tag_name", "").split("v")[-1]
        if r.get("prerelease") or not (vkey(old) < vkey(v) <= vkey(new)):
            continue
        for line in (r.get("body") or "").splitlines():
            if line.lstrip().startswith(("- ", "* ")) and len(out) < limit:
                out.append(f"{v}: {line.strip()[2:]}")
    return out


def updates_text(c=None) -> str:
    """First line: one-line summary (used as a banner). Then details. Empty: nothing new."""
    try:
        c = c or conf()
        rec = json.loads(hosts.image_path(c).read_text())
    except (OSError, ValueError):
        return ""
    head, body = [], []
    for name, pkg in NPM.items():
        have = rec.get("versions", {}).get(name, "?")
        try:
            latest = get(f"https://registry.npmjs.org/{pkg}/latest")["version"]
        except Exception as e:   # noqa: BLE001 - an update check must never fail the agent
            body.append(f"{name}: could not check ({clean(e, 80)})")
            continue
        if have == "?" or vkey(latest) <= vkey(have):
            continue
        head.append(f"{name} {have} → {latest}")
        body.append(f"{name} {have} → {latest}:")
        try:
            notes = (claude_notes if name == "claude-code" else codex_notes)(have, latest)
        except Exception as e:   # noqa: BLE001
            notes = [f"(changelog unavailable: {clean(e, 80)})"]
        body += [f"  - {clean(n, 160)}" for n in notes] or ["  (no changelog entries found)"]
    try:
        apt = APT_STATE.read_text().strip() if on_sandbox_node(c) else ""
    except OSError:
        apt = ""
    if apt:
        head.append(clean(apt.splitlines()[0].replace("Debian: ", "Debian "), 100))
        body += [clean(l, 170) for l in apt.splitlines()]
    if not head:
        return ""
    return "; ".join(head) + "\n" + "\n".join(body) + "\n"


def cmd_updates() -> int:
    c = conf()
    if not on_sandbox_node(c):
        return 0
    txt = updates_text()
    if txt:
        lines = txt.splitlines()
        print(f"LOW sandbox image updates: {lines[0]} (rebuild: pvem ai-image NODE={c['node']} APPLY=1)")
        for line in lines[1:]:
            print("    " + line)
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="pvem-ai-probe", description=__doc__.split("\n\n")[0])
    ap.add_argument("what", choices=("events", "requests", "updates"))
    ap.add_argument("--window", type=int, default=130)
    a = ap.parse_args(argv)
    if a.what == "events":
        return cmd_events(a.window)
    if a.what == "requests":
        return cmd_requests(a.window)
    return cmd_updates()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
