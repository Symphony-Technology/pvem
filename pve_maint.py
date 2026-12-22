#!/usr/bin/env python3
"""pve-maint - coordinated maintenance for a Proxmox VE cluster.

Automates the process documented in RUNBOOK.md:

  status    cluster quorum, node reachability, guests, pending updates/reboots
  topology  standalone node, quorate cluster or cluster without quorum (read-only)
  logs      scan each node's journal for errors and map them to known fixes
  audit     security posture report (markdown + json)
  maintenance-check   validate the local maintenance.yml and preview required checks
  upgrade   apt dist-upgrade each node, one at a time, with safety checks
  reboot    rolling, quorum-safe reboots, one node at a time
  run       upgrade -> logs -> audit -> rolling reboot
  resume    finish a reboot of the node this script runs on (after it boots)
  inventory software NOT managed by apt (nodes + running containers) - never executed
  exec      run an operator-supplied command on nodes or inside a guest
  rollout   agent-driven rollout: start|status|signoff|reject|retry|pause|resume|abort
  agents    heartbeat, version, failing checks and rollout state reported by each agent
  deploy    copy + install the pve-maint .deb on nodes (verifies checksum, dpkg --verify)
  netbird   NetBird state per node; upgrade or change encryption on one node, with automatic restore
  config    print the effective configuration and where each value came from

Nodes are discovered from /etc/pve/.members, so renamed or new nodes need no
code change. SSH between nodes uses the cluster's own host keys
(/etc/pve/nodes/<node>/ssh_known_hosts + HostKeyAlias), like PVE itself does.

A standalone node (no cluster, pmxcfs in local mode) is handled as a one-node
cluster that is always quorate. In a cluster without quorum /etc/pve is
read-only: read-only commands keep working, and anything that writes /etc/pve or
migrates guests is refused with an explanation (see topology()).

Configuration precedence (later wins):
  built-in defaults
  < /etc/pve-maint/config.toml               (top-level keys)
  < [users.<user>] table in that same file   (per-operator policy)
  < ~<user>/.config/pve-maint/config.toml    (operator's own file)
  < command-line flags

<user> is --user, else $SUDO_USER, else the login user.
Extensions (see EXTENDING.md): [[checks]] and [[log_patterns]] tables in any of
the config files above, or in checks.d/*.toml drop-ins next to this script, next
to the system config, and in ~<user>/.config/pve-maint/. They accumulate; a later
entry with the same id overrides, `enabled = false` disables. --no-extensions
turns them all off.

Only the Python standard library is used (Python >= 3.11 for tomllib).
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
import tomllib
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "2.20.0"

DEFAULTS: dict = {
    "nodes": [],                 # empty = every cluster node
    "exclude": [],               # nodes never touched
    "order": [],                 # explicit processing order (others follow, local node last)
    "log_dir": "/var/log/pve-maint",
    "state_dir": "/var/lib/pve-maint",
    "remote_log": "/root/host-upgrade-{date}.log",
    "ssh_timeout": 10,
    "allow_removals": False,     # refuse an upgrade that would remove packages
    "include_guests": False,     # also apt-upgrade running Debian/Ubuntu containers
    "guest_snapshot": True,      # snapshot a container before upgrading it (if supported)
    "reboot": "if-needed",       # never | if-needed | always
    "guest_action": "shutdown",  # shutdown | migrate | leave
    "migrate_target": "",        # node to migrate guests to (guest_action=migrate)
    "migrate_back": True,
    "guest_shutdown_timeout": 180,
    "offline_timeout": 300,      # seconds to wait for a node to drop out
    "boot_timeout": 900,         # seconds to wait for a node to come back
    "settle_seconds": 60,        # pause between nodes
    "skip_unreachable": True,    # skip nodes SSH cannot reach instead of aborting
    "require_all_online": True,  # refuse to reboot while any other node is offline
    "allow_no_quorum": False,    # upgrade packages even when the cluster is not quorate (never reboots)
    "auto_resume": True,         # install a one-shot unit to resume after local reboot
    "log_since": "7 days ago",
    "assume_yes": False,
    "dry_run": False,
}
CHOICES = {
    "reboot": ("never", "if-needed", "always"),
    "guest_action": ("shutdown", "migrate", "leave"),
}
SYSTEM_CONFIG = Path("/etc/pve-maint/config.toml")
PROJECT_DIR = Path(__file__).resolve().parent
EXT_KEYS = ("checks", "log_patterns")   # list settings that ACCUMULATE across layers
SEVERITIES = ("high", "med", "low", "info")
CHECK_SCOPES = ("node", "guest", "cluster")
FAIL_WHEN = ("nonzero", "zero", "match", "nomatch", "output")
RESUME_UNIT = Path("/etc/systemd/system/pve-maint-resume.service")

# ----------------------------------------------------------------- output


class Out:
    def __init__(self) -> None:
        self.logfile = None
        self.color = sys.stdout.isatty()

    def open(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.logfile = open(path, "a", encoding="utf-8")

    def _w(self, level: str, msg: str, code: str) -> None:
        ts = dt.datetime.now().strftime("%H:%M:%S")
        line = f"{ts} {level:<5} {msg}"
        print(f"\033[{code}m{line}\033[0m" if self.color and code else line, flush=True)
        if self.logfile:
            self.logfile.write(line + "\n")
            self.logfile.flush()

    def info(self, m: str) -> None: self._w("INFO", m, "")
    def ok(self, m: str) -> None: self._w("OK", m, "32")
    def warn(self, m: str) -> None: self._w("WARN", m, "33")
    def err(self, m: str) -> None: self._w("ERROR", m, "31")
    def step(self, m: str) -> None: self._w("====", m, "1")


out = Out()


class Abort(Exception):
    pass

# ----------------------------------------------------------------- config


def resolve_user(cli_user: str | None) -> str:
    return cli_user or os.environ.get("SUDO_USER") or getpass.getuser()


def user_config_path(user: str) -> Path | None:
    try:
        home = Path(pwd.getpwnam(user).pw_dir)
    except KeyError:
        return None
    return home / ".config" / "pve-maint" / "config.toml"


def _load_toml(path: Path) -> dict:
    if not path or not path.is_file():
        return {}
    with open(path, "rb") as f:
        return tomllib.load(f)


def _merge(cfg: dict, src: dict, origin: str, sources: dict) -> None:
    for k, v in src.items():
        if k == "users":
            continue
        if k in EXT_KEYS:
            if not isinstance(v, list):
                out.warn(f"{origin}: '{k}' must be an array of tables ([[{k}]]); ignored")
                continue
            cfg.setdefault("_ext", {}).setdefault(k, []).extend(dict(e, _source=origin) for e in v)
            continue
        if k not in DEFAULTS:
            out.warn(f"{origin}: unknown setting '{k}' ignored")
            continue
        cfg[k] = v
        sources[k] = origin


def _resolve_extensions(ext: dict) -> tuple[list[dict], list[dict]]:
    """Validate [[checks]] / [[log_patterns]]; a later entry with the same id replaces
    an earlier one, and `enabled = false` switches an entry off."""
    resolved = {}
    for kind, required in (("checks", ("id", "title", "cmd")), ("log_patterns", ("id", "regex", "title"))):
        by_id: dict[str, dict] = {}
        for e in ext.get(kind, []):
            src = e.get("_source", "?")
            missing = [r for r in required if not e.get(r)]
            if missing:
                out.warn(f"{src}: {kind} entry {e.get('id', '?')!r} missing {missing}; skipped")
                continue
            e.setdefault("severity", "med")
            e.setdefault("fix", "")
            if e["severity"] not in SEVERITIES:
                out.warn(f"{src}: {e['id']}: severity must be one of {SEVERITIES}; skipped")
                continue
            if kind == "checks":
                e.setdefault("scope", "node")
                e.setdefault("fail_when", "nonzero")
                e.setdefault("timeout", 60)
                if e["scope"] not in CHECK_SCOPES or e["fail_when"] not in FAIL_WHEN:
                    out.warn(f"{src}: {e['id']}: scope must be {CHECK_SCOPES}, fail_when {FAIL_WHEN}; skipped")
                    continue
                if e["fail_when"] in ("match", "nomatch") and not e.get("pattern"):
                    out.warn(f"{src}: {e['id']}: fail_when={e['fail_when']} needs 'pattern'; skipped")
                    continue
            try:
                re.compile(e.get("regex") or e.get("pattern") or "")
            except re.error as err:
                out.warn(f"{src}: {e['id']}: bad regex ({err}); skipped")
                continue
            by_id[e["id"]] = e
        resolved[kind] = [e for e in by_id.values() if e.get("enabled", True)]
    return resolved["checks"], resolved["log_patterns"]


def build_config(args: argparse.Namespace) -> tuple[dict, dict, str]:
    user = resolve_user(args.user)
    cfg, sources = dict(DEFAULTS), {k: "default" for k in DEFAULTS}
    sys_path = Path(args.config) if args.config else SYSTEM_CONFIG
    upath = user_config_path(user)
    no_ext = getattr(args, "no_extensions", False)

    def drop_ins(d: Path) -> None:
        if no_ext or not d.is_dir():
            return
        for f in sorted(d.glob("*.toml")):
            try:
                _merge(cfg, _load_toml(f), str(f), sources)
            except tomllib.TOMLDecodeError as e:
                out.warn(f"{f}: invalid TOML ({e}); skipped")

    drop_ins(PROJECT_DIR / "checks.d")                     # shipped with the tool
    system = _load_toml(sys_path)
    _merge(cfg, system, str(sys_path), sources)
    drop_ins(sys_path.parent / "checks.d")                 # site-wide
    _merge(cfg, system.get("users", {}).get(user, {}), f"{sys_path} [users.{user}]", sources)
    if upath:
        _merge(cfg, _load_toml(upath), str(upath), sources)
        drop_ins(upath.parent / "checks.d")                # operator's own
    if no_ext:
        cfg.pop("_ext", None)
    cfg["checks"], cfg["log_patterns"] = _resolve_extensions(cfg.pop("_ext", {}))
    for k in DEFAULTS:  # CLI overrides
        v = getattr(args, k, None)
        if v is not None:
            cfg[k] = v
            sources[k] = "cli"
    for k, allowed in CHOICES.items():
        if cfg[k] not in allowed:
            raise Abort(f"{k}={cfg[k]!r} must be one of {allowed}")
    return cfg, sources, user

# ----------------------------------------------------------------- cluster


@dataclass
class Node:
    name: str
    ip: str
    nodeid: int
    online: bool
    local: bool
    reachable: bool | None = None
    note: str = ""


@dataclass
class Cluster:
    name: str
    local: str
    nodes: dict[str, Node] = field(default_factory=dict)
    standalone: bool = False


MEMBERS_PATH = Path("/etc/pve/.members")
# A clustered node always has a corosync config: pmxcfs's copy, or the local one when
# pmxcfs has not synced yet. Their absence is what makes a node standalone, so a cluster
# node whose membership is momentarily empty (corosync down, early boot) is never
# mistaken for one.
COROSYNC_CONFIGS = (Path("/etc/pve/corosync.conf"), Path("/etc/corosync/corosync.conf"))
STANDALONE, QUORATE, NO_QUORUM = "standalone", "cluster", "cluster-no-quorum"


def sh(cmd: list[str] | str, timeout: int = 120, input: str | None = None) -> subprocess.CompletedProcess:
    if isinstance(cmd, str):
        cmd = ["bash", "-c", cmd]
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=input)
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", f"timeout after {timeout}s")


def node_address(name: str) -> str:
    """The address PVE itself uses for a standalone node: its /etc/hosts entry."""
    try:
        infos = socket.getaddrinfo(name, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return ""
    for info in infos:
        ip = str(info[4][0])
        if not ip.startswith("127.") and ip != "::1":
            return ip
    return ""


def standalone_members(m: dict) -> bool:
    """True for a Proxmox node that is not part of a cluster."""
    return (isinstance(m, dict) and bool(m.get("nodename")) and not m.get("nodelist") and not m.get("cluster")
            and not any(p.exists() for p in COROSYNC_CONFIGS))


def read_members() -> dict:
    """/etc/pve/.members. On a standalone node pmxcfs runs in local mode: there is no
    cluster block or node list, /etc/pve is always writable and there is no quorum to
    lose. Such a node gets a one-node list of its own, marked "standalone", so every
    caller sees the same shape as on a cluster."""
    try:
        m = json.loads(MEMBERS_PATH.read_text())
    except (OSError, ValueError) as e:
        raise Abort(f"cannot read {MEMBERS_PATH} (is this a Proxmox VE node?): {e}")
    if standalone_members(m):
        name = m["nodename"]
        m = dict(m, standalone=True, cluster={"name": name, "nodes": 1, "quorate": 1},
                 nodelist={name: {"id": 1, "online": 1, "ip": node_address(name)}})
    return m


def discover() -> Cluster:
    m = read_members()
    c = Cluster(name=m.get("cluster", {}).get("name", "?"), local=m["nodename"], standalone=bool(m.get("standalone")))
    for name, n in m.get("nodelist", {}).items():
        c.nodes[name] = Node(name, n.get("ip", ""), n.get("id", 0), bool(n.get("online")), name == m["nodename"])
    return c


def is_standalone() -> bool:
    try:
        return bool(read_members().get("standalone"))
    except Abort:
        return False


def quorum_info() -> dict:
    if is_standalone():
        return {"quorate": True, "expected": 1, "total": 1, "quorum": 1, "raw_ok": True, "standalone": True}
    r = sh("pvecm status", timeout=20)
    q = {"quorate": False, "expected": 0, "total": 0, "quorum": 0, "raw_ok": r.returncode == 0, "standalone": False}
    for line in r.stdout.splitlines():
        if line.startswith("Quorate:"):
            q["quorate"] = "Yes" in line
        for key, label in (("expected", "Expected votes:"), ("total", "Total votes:"), ("quorum", "Quorum:")):
            if line.startswith(label):
                q[key] = int(re.findall(r"\d+", line)[0])
    return q


def topology(q: dict | None = None) -> str:
    """standalone (one node, no cluster), cluster (quorate) or cluster-no-quorum."""
    q = quorum_info() if q is None else q
    if q.get("standalone"):
        return STANDALONE
    return QUORATE if q["quorate"] else NO_QUORUM


def describe_topology(q: dict, cluster: Cluster) -> str:
    kind = topology(q)
    if kind == STANDALONE:
        return f"standalone node {cluster.local}: no cluster, /etc/pve is writable, nothing to migrate to"
    votes = f"votes={q['total']}/{q['expected']} quorum={q['quorum']}" if q.get("raw_ok") else "pvecm status failed"
    if kind == QUORATE:
        return f"cluster {cluster.name}: quorate, {votes}"
    return f"cluster {cluster.name}: NOT quorate ({votes}); /etc/pve is read-only"


def no_quorum_message(what: str, q: dict) -> str:
    votes = (f"{q['total']}/{q['expected']} votes, quorum needs {q['quorum']}" if q.get("raw_ok")
             else "pvecm status failed")
    return (f"{what} refused: the cluster is not quorate ({votes}), so /etc/pve is read-only and guests "
            "cannot be migrated. Read-only commands (status, topology, logs, audit, inventory, agents, "
            "rollout status) still work. Restore quorum first (RUNBOOK.md, 'Working without quorum'); "
            "pve-maint never lowers expected votes for you.")


def require_quorum(what: str, q: dict | None = None) -> dict:
    """Refuse an action that writes /etc/pve (or migrates) unless the cluster is quorate.
    A standalone node always passes."""
    q = quorum_info() if q is None else q
    if not q["quorate"]:
        raise Abort(no_quorum_message(what, q))
    return q


def online_map() -> dict[str, bool]:
    return {k: bool(v.get("online")) for k, v in read_members().get("nodelist", {}).items()}


def pvesh_json(path: str, *extra: str) -> list | dict:
    r = sh(["pvesh", "get", path, "--output-format", "json", *extra], timeout=30)
    if r.returncode != 0:
        raise Abort(f"pvesh get {path} failed: {r.stderr.strip()}")
    return json.loads(r.stdout or "null")


def guests_on(node: str) -> list[dict]:
    return [g for g in pvesh_json("/cluster/resources", "--type", "vm")
            if g.get("node") == node and not g.get("template")]


def ha_sids() -> set[str]:
    try:
        return {r["sid"] for r in pvesh_json("/cluster/ha/resources")}
    except Abort:
        return set()

# ----------------------------------------------------------------- execution


class Runner:
    def __init__(self, cfg: dict, cluster: Cluster) -> None:
        self.cfg, self.cluster = cfg, cluster

    def _argv(self, node: Node, cmd: str) -> list[str]:
        if node.local:
            return ["bash", "-c", cmd]
        kh = f"/etc/pve/nodes/{node.name}/ssh_known_hosts"
        return ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={self.cfg['ssh_timeout']}",
                "-o", "StrictHostKeyChecking=yes", "-o", f"HostKeyAlias={node.name}",
                "-o", f"UserKnownHostsFile={kh}", f"root@{node.ip}", cmd]

    def run(self, node: Node, cmd: str, timeout: int = 300, input: str | None = None) -> subprocess.CompletedProcess:
        """Read-only or explicitly-approved command; always executed."""
        return sh(self._argv(node, cmd), timeout=timeout, input=input)

    def act(self, node: Node, cmd: str, timeout: int = 1800, what: str = "") -> subprocess.CompletedProcess:
        """State-changing command; skipped (and printed) in dry-run mode."""
        label = what or cmd
        if self.cfg["dry_run"]:
            out.info(f"[dry-run] {node.name}: {label}")
            return subprocess.CompletedProcess([], 0, "", "")
        out.info(f"{node.name}: {label}")
        return self.run(node, cmd, timeout=timeout)

    def act_local(self, cmd: list[str], what: str, timeout: int = 300) -> subprocess.CompletedProcess:
        if self.cfg["dry_run"]:
            out.info(f"[dry-run] local: {what}")
            return subprocess.CompletedProcess([], 0, "", "")
        out.info(f"local: {what}")
        return sh(cmd, timeout=timeout)

    def put(self, node: Node, src: Path, dst: str) -> subprocess.CompletedProcess:
        """Copy a local file to node:dst (same host-key pinning as run())."""
        if self.cfg["dry_run"]:
            out.info(f"[dry-run] copy {src} -> {node.name}:{dst}")
            return subprocess.CompletedProcess([], 0, "", "")
        if node.local:
            shutil.copyfile(src, dst)
            os.chmod(dst, 0o600)
            return subprocess.CompletedProcess([], 0, "", "")
        kh = f"/etc/pve/nodes/{node.name}/ssh_known_hosts"
        return sh(["scp", "-q", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={self.cfg['ssh_timeout']}",
                   "-o", "StrictHostKeyChecking=yes", "-o", f"HostKeyAlias={node.name}",
                   "-o", f"UserKnownHostsFile={kh}", str(src), f"root@{node.ip}:{dst}"], timeout=300)

    def probe(self, node: Node) -> bool:
        r = self.run(node, "hostname", timeout=self.cfg["ssh_timeout"] + 5)
        node.reachable = r.returncode == 0 and r.stdout.strip() == node.name
        if not node.reachable:
            node.note = (r.stderr.strip().splitlines() or [r.stdout.strip() or "unreachable"])[-1]
        return node.reachable


def select_nodes(cfg: dict, cluster: Cluster, runner: Runner) -> list[Node]:
    names = cfg["nodes"] or list(cluster.nodes)
    unknown = [n for n in names + cfg["exclude"] + cfg["order"] if n not in cluster.nodes]
    if unknown:
        raise Abort(f"unknown node(s): {', '.join(unknown)}; cluster has {', '.join(cluster.nodes)}")
    names = [n for n in names if n not in cfg["exclude"]]
    ordered = [n for n in cfg["order"] if n in names] + sorted(n for n in names if n not in cfg["order"])
    # the node running this script is always handled last (rebooting it ends the run)
    ordered.sort(key=lambda n: cluster.nodes[n].local)
    selected = []
    for n in ordered:
        node = cluster.nodes[n]
        if not runner.probe(node):
            msg = f"{n} ({node.ip}) unreachable over SSH: {node.note}"
            if cfg["skip_unreachable"]:
                out.warn(msg + " - skipping")
                continue
            raise Abort(msg)
        selected.append(node)
    if not selected:
        raise Abort("no reachable nodes selected")
    return selected


def confirm(cfg: dict, prompt: str) -> bool:
    if cfg["assume_yes"] or cfg["dry_run"]:
        return True
    if not sys.stdin.isatty():
        raise Abort(f"'{prompt}' needs confirmation; re-run with --yes for non-interactive use")
    return input(f"{prompt} [y/N] ").strip().lower() in ("y", "yes")

# ----------------------------------------------------------------- status


def node_facts(runner: Runner, node: Node) -> dict:
    script = r"""
echo "kernel=$(uname -r)"
echo "newest=$(ls /boot/vmlinuz-*-pve 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1)"
echo "reboot_required=$([ -e /run/reboot-required ] && echo 1 || echo 0)"
echo "upgradable=$(apt list --upgradable 2>/dev/null | grep -vc '^Listing')"
echo "failed_units=$(systemctl --failed --no-legend --plain | awk '{print $1}' | paste -sd, -)"
echo "pveversion=$(pveversion | cut -d' ' -f1)"
echo "uptime=$(uptime -p)"
"""
    r = runner.run(node, script, timeout=60)
    facts = dict(line.split("=", 1) for line in r.stdout.splitlines() if "=" in line)
    facts["needs_reboot"] = (facts.get("reboot_required") == "1"
                             or (facts.get("newest") and facts.get("newest") != facts.get("kernel")))
    return facts


def cmd_status(cfg: dict, cluster: Cluster, runner: Runner) -> int:
    q = quorum_info()
    if q.get("standalone"):
        out.step(describe_topology(q, cluster))
    else:
        out.step(f"cluster {cluster.name}: quorate={q['quorate']} votes={q['total']}/{q['expected']} quorum={q['quorum']}")
        if not q["quorate"]:
            out.warn("no quorum: /etc/pve is read-only. Read-only commands work; upgrades, reboots, rollout "
                     "changes and migrations are refused until quorum is back (RUNBOOK.md, 'Working without quorum')")
    ha = ha_sids()
    for node in cluster.nodes.values():
        reach = runner.probe(node)
        flag = "local" if node.local else ("ssh-ok" if reach else f"ssh-FAIL ({node.note})")
        membership = "standalone" if q.get("standalone") else f"corosync={'online' if node.online else 'OFFLINE'}"
        out.info(f"{node.name:<12} {node.ip:<15} {membership} {flag}")
        if reach:
            f = node_facts(runner, node)
            out.info(f"    {f.get('pveversion')} kernel {f.get('kernel')} (newest {f.get('newest')}) "
                     f"upgradable={f.get('upgradable')} reboot-needed={'yes' if f['needs_reboot'] else 'no'}"
                     f"{' failed=' + f['failed_units'] if f.get('failed_units') else ''}")
        for g in guests_on(node.name):
            sid = f"{'ct' if g['type'] == 'lxc' else 'vm'}:{g['vmid']}"
            out.info(f"    {g['type']}/{g['vmid']} {g.get('name', '')} {g['status']}{' [HA]' if sid in ha else ''}")
    return 0

# ----------------------------------------------------------------- logs

LOG_PATTERNS = [
    # (key, regex, severity, title, fix)
    ("quorum", r"no quorum|not quorate|quorum_initialize failed", "high", "Cluster quorum lost",
     "Check corosync links (corosync-cfgtool -n), NIC/cable/switch; add a redundant corosync link (link1)."),
    ("knet", r"has no active links|link: \d+ is down", "high", "Corosync link flaps",
     "Inspect NIC + switch port for the corosync network; consider a dedicated/redundant ring."),
    ("nic", r"Link is Down|NIC Link is Down|link down", "high", "Physical NIC link down",
     "Reseat/replace the cable, check the switch port counters and the NIC driver/firmware."),
    ("dns", r"Temporary failure resolving|Could not resolve|Name or service not known", "high",
     "DNS resolution failing", "Fix /etc/resolv.conf via 'pvesh set /nodes/<node>/dns --dns1 <ip>'."),
    ("disk", r"I/O error|blk_update_request|Medium Error|ata\d+.*(error|failed)|nvme.*(timeout|reset)",
     "high", "Disk I/O errors", "Check SMART (smartctl -a), zpool status, replace failing disk."),
    ("oom", r"Out of memory|oom-kill|invoked oom-killer", "high", "Out-of-memory kills",
     "Review guest memory allocation / ZFS ARC limit (zfs_arc_max)."),
    ("zfs", r"zfs.*(error|fault)|DEGRADED|FAULTED", "high", "ZFS pool problems", "Run 'zpool status -v'."),
    ("backup", r"vzdump.*(failed|error)|backup.*failed", "high", "Backup failures",
     "Check the backup task log in the GUI / /var/log/vzdump."),
    ("pmxcfs", r"received write while not quorate|could not confirm the create|Permission denied.*/etc/pve",
     "med", "/etc/pve read-only during quorum loss", "Resolves with stable quorum (see quorum finding)."),
    ("auth", r"authentication failure", "med", "Authentication failures",
     "Review source IPs; ensure fail2ban covers pveproxy; enable TFA."),
    ("time", r"time.*(jump|skew)|clock.*unsynchronized|No suitable source", "med", "Clock problems",
     "Ensure chrony has reachable sources (needs working DNS)."),
    ("cert", r"certificate.*(expire|invalid)", "med", "Certificate problems", "pvecm updatecerts --force"),
    ("benign", r"inotify poll request in wrong process|SPCR|blocklayout|vanished client|Connection reset by peer",
     "info", "Known-benign noise", "No action needed."),
]


def normalize(msg: str) -> str:
    msg = re.sub(r"\[\d+\]", "[N]", msg)
    msg = re.sub(r"\b0x[0-9a-f]+\b|\b\d+\b", "N", msg)
    return msg[:160]


def analyze_logs(runner: Runner, node: Node, since: str, extra: list[dict] | None = None) -> dict:
    q = shlex.quote(since)
    keywords = "err|crit|fail|denied|quorum|link|resolv|oom|i/o|timeout"
    prefilter = "" if extra else f" | grep -E -i '{keywords}'"   # custom regexes see every line
    cmds = {
        "journal": f"journalctl -p warning --since {q} --no-pager -o short-iso -q{prefilter} | tail -n 20000",
        "failed": "systemctl --failed --no-legend --plain",
        "zpool": "command -v zpool >/dev/null && zpool status -x || true",
    }
    res = {k: runner.run(node, c, timeout=180).stdout for k, c in cmds.items()}
    findings: dict[str, dict] = {}
    other: dict[str, int] = {}
    for line in res["journal"].splitlines():
        body = line.split(" ", 2)[-1] if line.count(" ") >= 2 else line
        patterns = [(e["id"], e["regex"], e["severity"], e["title"], e["fix"]) for e in (extra or [])] + LOG_PATTERNS
        for key, rx, sev, title, fix in patterns:
            if re.search(rx, body, re.I):
                f = findings.setdefault(key, {"severity": sev, "title": title, "fix": fix, "count": 0,
                                              "first": line[:25], "last": "", "sample": body[:200]})
                f["count"] += 1
                f["last"] = line[:25]
                break
        else:
            if re.search(r"\b(error|crit|fail)", body, re.I):
                k = normalize(body)
                other[k] = other.get(k, 0) + 1
    if res["failed"].strip():
        findings["failed_units"] = {"severity": "high", "title": "Failed systemd units", "count": 1,
                                    "sample": res["failed"].strip()[:300], "first": "", "last": "",
                                    "fix": "systemctl status <unit>; journalctl -u <unit>"}
    if res["zpool"].strip() and "all pools are healthy" not in res["zpool"]:
        findings["zpool"] = {"severity": "high", "title": "ZFS pool not healthy", "count": 1,
                             "sample": res["zpool"][:300], "first": "", "last": "", "fix": "zpool status -v"}
    return {"findings": findings, "other": sorted(other.items(), key=lambda x: -x[1])[:15]}


def cmd_logs(cfg: dict, cluster: Cluster, runner: Runner, report_dir: Path, stamp: str) -> int:
    nodes = select_nodes(cfg, cluster, runner)
    md = [f"# Log review - {cluster.name} - {stamp}\n", f"Window: since {cfg['log_since']}\n"]
    rank = {"high": 0, "med": 1, "low": 2, "info": 3}
    data = {}
    for node in nodes:
        out.step(f"logs: {node.name}")
        a = analyze_logs(runner, node, cfg["log_since"], cfg["log_patterns"])
        data[node.name] = a
        md.append(f"\n## {node.name}\n\n| Sev | Issue | Count | First | Last | Fix |\n|---|---|---|---|---|---|")
        for key, f in sorted(a["findings"].items(), key=lambda kv: rank[kv[1]["severity"]]):
            (out.warn if f["severity"] in ("high", "med") else out.info)(
                f"  [{f['severity']}] {f['title']} x{f['count']} -> {f['fix']}")
            md.append(f"| {f['severity']} | {f['title']} | {f['count']} | {f['first']} | {f['last']} | {f['fix']} |")
        if not a["findings"]:
            out.ok("  no known issues")
            md.append("| - | none | | | | |")
        if a["other"]:
            md.append("\nUnclassified errors (top):\n")
            md += [f"- `{msg}` x{n}" for msg, n in a["other"]]
    for name in cluster.nodes:
        if name not in data and name not in cfg["exclude"]:
            md.append(f"\n## {name}\n\nNot reviewed: node unreachable over SSH.")
    path = report_dir / f"logs-{stamp}.md"
    path.write_text("\n".join(md) + "\n")
    (report_dir / f"logs-{stamp}.json").write_text(json.dumps(data, indent=2))
    out.ok(f"log report: {path}")
    return 0

# ----------------------------------------------------------------- audit

AUDIT_PROBE = r"""
sshd -T 2>/dev/null | grep -Ei '^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|x11forwarding|maxauthtries) ' | sed 's/ /=/' | sed 's/^/sshd_/'
echo "fw=$(pve-firewall status 2>/dev/null | grep -o 'enabled/running' || echo off)"
echo "fail2ban=$(systemctl is-active fail2ban 2>/dev/null)"
echo "timesync=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"
echo "timezone=$(timedatectl show -p Timezone --value 2>/dev/null)"
echo "dns_ok=$(getent hosts download.proxmox.com >/dev/null && echo yes || echo no)"
echo "vuln=$(grep -l Vulnerable /sys/devices/system/cpu/vulnerabilities/* 2>/dev/null | xargs -r -n1 basename | paste -sd, -)"
echo "smt=$(cat /sys/devices/system/cpu/smt/control 2>/dev/null)"
echo "apparmor=$(aa-enabled 2>/dev/null || echo no)"
echo "rpcbind=$(ss -Hltn 2>/dev/null | grep -c ':111 ')"
echo "unattended=$(dpkg -l unattended-upgrades 2>/dev/null | grep -c ^ii)"
echo "security_updates=$(apt list --upgradable 2>/dev/null | grep -c -- '-security')"
echo "upgradable=$(apt list --upgradable 2>/dev/null | grep -vc '^Listing')"
echo "kernel=$(uname -r)"
echo "newest=$(ls /boot/vmlinuz-*-pve 2>/dev/null | sed 's#.*/vmlinuz-##' | sort -V | tail -1)"
echo "cert_days=$(( ( $(date -d "$(openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -enddate | cut -d= -f2)" +%s) - $(date +%s) ) / 86400 ))"
echo "ceph_repo=$(grep -rhoE 'ceph-[a-z]+' /etc/apt/sources.list.d/ 2>/dev/null | sort -u | paste -sd, -)"
echo "secret_files=$( { find /root -maxdepth 2 -type f \( -iname '*password*' -o -iname '*secret*' -o -iname '*.key' -o -iname '*.env' \) ! -iname '*.py' ! -iname '*.sh' 2>/dev/null | grep -vE '/\.[^/]+/'; for f in $(find /root -maxdepth 3 -type f -path '*mc*/config.json' 2>/dev/null); do grep -E '"accessKey": *"[^"]+"' "$f" | grep -vqE 'YOUR-|Q3AM3UQ867SPQQA43P2F' && echo "$f"; done; } | paste -sd, -)"
"""


def audit_cluster(cluster: Cluster) -> list[dict]:
    F: list[dict] = []

    def add(sev, scope, title, detail, fix):
        F.append({"severity": sev, "scope": scope, "title": title, "detail": detail, "fix": fix})

    jobs = Path("/etc/pve/jobs.cfg")
    has_jobs = jobs.is_file() and "vzdump:" in jobs.read_text()
    cron = Path("/etc/pve/vzdump.cron")
    has_cron = cron.is_file() and any(l.strip() and not l.startswith(("#", "PATH")) for l in cron.read_text().splitlines())
    guests = pvesh_json("/cluster/resources", "--type", "vm")
    if guests and not (has_jobs or has_cron):
        add("high", "cluster", "No backup jobs configured", f"{len(guests)} guest(s) unprotected",
            "pvesh create /cluster/backup --schedule 02:30 --storage <store> --all 1 --mode snapshot")
    try:
        tfa = json.loads(Path("/etc/pve/priv/tfa.cfg").read_text()).get("users", {})
    except (OSError, ValueError):
        tfa = {}
    for u in pvesh_json("/access/users"):
        if u.get("enable", 1) and u["userid"] not in tfa and "!" not in u["userid"]:
            add("high" if u["userid"] == "root@pam" else "med", "cluster", f"No TFA for {u['userid']}",
                "account can log in with password only", "Datacenter > Permissions > Two Factor > Add TOTP/WebAuthn")
    ucfg = Path("/etc/pve/user.cfg").read_text() if Path("/etc/pve/user.cfg").is_file() else ""
    for line in ucfg.splitlines():
        if line.startswith("token:"):
            parts = line.split(":")
            if len(parts) > 2 and parts[2] in ("", "0"):
                add("low", "cluster", f"API token {parts[1]} never expires", line.strip(),
                    "pveum user token modify <user> <token> --expire <epoch>  (or remove if unused)")
    node_ips = {n.ip for n in cluster.nodes.values()}
    cfw = Path("/etc/pve/firewall/cluster.fw")
    text = cfw.read_text() if cfw.is_file() else ""
    if not re.search(r"^enable:\s*1", text, re.M):
        add("high", "cluster", "Cluster firewall disabled", str(cfw), "Enable in Datacenter > Firewall > Options")
    m = re.search(r"\[IPSET management\](.*?)(?=^\[|\Z)", text, re.S | re.M)
    if m:
        listed = {re.sub(r"/32$", "", l.split()[0]) for l in m.group(1).splitlines() if l.strip() and not l.startswith("#")}
        missing = node_ips - listed
        if missing:
            add("med", "cluster", "Cluster node(s) missing from management IPSET", ", ".join(sorted(missing)),
                "pvesh create /cluster/firewall/ipset/management --cidr <ip>/32")
    guest_ips = set()
    for g in guests:
        r = sh(["pvesh", "get", f"/nodes/{g['node']}/{g['type']}/{g['vmid']}/interfaces", "--output-format", "json"], 15)
        if r.returncode == 0:
            for iface in json.loads(r.stdout or "[]"):
                for key in ("inet", "ip-address"):
                    if iface.get(key):
                        guest_ips.add(iface[key].split("/")[0])
    for n in cluster.nodes:
        hf = Path(f"/etc/pve/nodes/{n}/host.fw")
        if not hf.is_file():
            continue
        for line in hf.read_text().splitlines():
            ms = re.search(r"IN ACCEPT.*-source (\S+?)(?:/32)?\s", line + " ")
            if ms and ms.group(1) not in node_ips:
                sev = "high" if ms.group(1) in guest_ips else "med"
                why = "a GUEST address" if sev == "high" else "not a cluster node"
                add(sev, n, f"host.fw allows {ms.group(1)} ({why})", line.strip(),
                    f"Remove the rule from /etc/pve/nodes/{n}/host.fw")
    for g in guests:
        conf = Path(f"/etc/pve/nodes/{g['node']}/{'lxc' if g['type'] == 'lxc' else 'qemu-server'}/{g['vmid']}.conf")
        c = conf.read_text() if conf.is_file() else ""
        c = c.split("\n[", 1)[0]  # ignore snapshot sections
        if g["type"] == "lxc" and not re.search(r"^unprivileged:\s*1", c, re.M):
            add("high", g["node"], f"CT {g['vmid']} is privileged", str(conf), "Recreate as unprivileged")
        if re.search(r"^net\d+:", c, re.M) and not re.search(r"^net\d+:.*firewall=1", c, re.M):
            add("low", g["node"], f"{g['type']} {g['vmid']} NIC without firewall=1", str(conf), "Enable firewall on the NIC")
    if len(cluster.nodes) == 2:
        add("med", "cluster", "Two-node cluster without QDevice", "", "Add a corosync QDevice")
    return F


def audit_node(runner: Runner, node: Node) -> tuple[list[dict], dict]:
    r = runner.run(node, AUDIT_PROBE, timeout=90)
    f = dict(l.split("=", 1) for l in r.stdout.splitlines() if "=" in l)
    F: list[dict] = []

    def add(sev, title, detail, fix):
        F.append({"severity": sev, "scope": node.name, "title": title, "detail": detail, "fix": fix})

    if f.get("sshd_passwordauthentication") == "yes":
        add("high", "SSH password authentication enabled", "", "PasswordAuthentication no")
    if f.get("sshd_permitrootlogin") == "yes":
        add("med", "SSH root login with password allowed", "", "PermitRootLogin prohibit-password")
    if f.get("sshd_x11forwarding") == "yes":
        add("low", "SSH X11Forwarding enabled", "", "X11Forwarding no; systemctl reload ssh")
    if f.get("fw") != "enabled/running":
        add("high", "PVE firewall not running", f.get("fw", ""), "pve-firewall start; enable in host options")
    if f.get("fail2ban") != "active":
        add("med", "fail2ban not active", "", "apt install fail2ban + /etc/fail2ban/jail.d/proxmox-host.local")
    if f.get("timesync") != "yes":
        add("med", "Clock not NTP-synchronised", "", "Check chrony sources / DNS")
    if f.get("dns_ok") != "yes":
        add("high", "DNS resolution broken", "cannot resolve download.proxmox.com", "pvesh set /nodes/<n>/dns --dns1 <ip>")
    if f.get("vuln"):
        add("med", "CPU vulnerabilities not mitigated", f"{f['vuln']} (smt={f.get('smt')})",
            "Update microcode; consider mitigations=auto,nosmt")
    if f.get("apparmor") != "Yes":
        add("med", "AppArmor not enabled", f.get("apparmor", ""), "Enable AppArmor")
    if f.get("rpcbind", "0") != "0":
        add("low", "rpcbind listening", "port 111", "systemctl disable --now rpcbind.socket rpcbind (if no NFS)")
    if f.get("security_updates", "0") != "0":
        add("high", "Security updates pending", f"{f['security_updates']} package(s)", "pve-maint upgrade")
    elif f.get("upgradable", "0") != "0":
        add("low", "Updates pending", f"{f['upgradable']} package(s)", "pve-maint upgrade")
    if f.get("newest") and f.get("newest") != f.get("kernel"):
        add("med", "Reboot needed for new kernel", f"running {f.get('kernel')}, installed {f.get('newest')}",
            "pve-maint reboot")
    try:
        if int(f.get("cert_days", "999")) < 30:
            add("high", "Node certificate expires soon", f"{f['cert_days']} days", "pvecm updatecerts --force")
    except ValueError:
        pass
    if f.get("unattended") == "0":
        add("low", "No automatic security updates", "", "Policy decision: unattended-upgrades for -security only")
    if f.get("secret_files"):
        add("med", "Secrets stored as plaintext files", f["secret_files"], "Cold secrets: password manager, then make secret-retire. In-use secrets: make secret-seal + LoadCredentialEncrypted=. See SECRETS.md")
    return F, f


def _check_failed(check: dict, r: subprocess.CompletedProcess) -> bool:
    text = r.stdout
    mode = check["fail_when"]
    if mode == "nonzero":
        return r.returncode != 0
    if mode == "zero":
        return r.returncode == 0
    if mode == "output":
        return bool(text.strip())
    hit = re.search(check["pattern"], text, re.M) is not None
    return hit if mode == "match" else not hit


def run_custom_checks(cfg: dict, cluster: Cluster, runner: Runner, nodes: list[Node]) -> list[dict]:
    """[[checks]] from config / checks.d. Commands should be read-only; they run as root."""
    F = []
    local = cluster.nodes[cluster.local]
    for c in cfg["checks"]:
        targets: list[tuple[str, Node, str]] = []
        if c["scope"] == "cluster":
            targets.append(("cluster", local, c["cmd"]))
        elif c["scope"] == "node":
            targets += [(n.name, n, c["cmd"]) for n in nodes]
        else:  # guest: running containers on scanned nodes
            for n in nodes:
                for g in guests_on(n.name):
                    if g["type"] == "lxc" and g["status"] == "running":
                        targets.append((f"CT {g['vmid']} ({g.get('name', '')}) on {n.name}", n,
                                        f"pct exec {g['vmid']} -- sh -c {shlex.quote(c['cmd'])}"))
        for scope, node, cmd in targets:
            r = runner.run(node, cmd, timeout=int(c["timeout"]))
            if r.returncode == 124:
                F.append({"severity": "low", "scope": scope, "title": f"check {c['id']} timed out",
                          "detail": c["_source"], "fix": "raise 'timeout' or simplify the check"})
            elif _check_failed(c, r):
                detail = " / ".join((r.stdout.strip() or r.stderr.strip()).splitlines()[:3])[:300]
                F.append({"severity": c["severity"], "scope": scope, "title": c["title"],
                          "detail": detail, "fix": c["fix"], "check": c["id"]})
    return F


def cmd_audit(cfg: dict, cluster: Cluster, runner: Runner, report_dir: Path, stamp: str, user: str) -> int:
    findings = audit_cluster(cluster)
    facts = {}
    for node in cluster.nodes.values():
        if node.name in cfg["exclude"]:
            continue
        if not runner.probe(node):
            findings.append({"severity": "high", "scope": node.name, "title": "Node unreachable for audit",
                             "detail": node.note, "fix": "Check host firewall / management IPSET / console"})
            continue
        nf, facts[node.name] = audit_node(runner, node)
        findings += nf
    scanned = [n for n in cluster.nodes.values() if n.name in facts]
    findings += inventory_findings(collect_inventory(cfg, cluster, runner, scanned))
    findings += run_custom_checks(cfg, cluster, runner, scanned)
    for key, label in (("timezone", "timezones"), ("ceph_repo", "Ceph repositories"), ("sshd_x11forwarding", "sshd X11 settings")):
        vals = {n: f.get(key, "") for n, f in facts.items()}
        if len(set(vals.values())) > 1:
            findings.append({"severity": "low", "scope": "cluster", "title": f"Inconsistent {label} across nodes",
                             "detail": ", ".join(f"{n}={v}" for n, v in vals.items()), "fix": "Standardise"})
    q = quorum_info()
    if not q["quorate"]:
        findings.append({"severity": "high", "scope": "cluster", "title": "Cluster NOT quorate", "detail": "", "fix": "pvecm status"})
    rank = {"high": 0, "med": 1, "low": 2}
    findings.sort(key=lambda x: (rank.get(x["severity"], 3), x["scope"]))
    counts = {s: sum(1 for x in findings if x["severity"] == s) for s in rank}
    md = [f"# Security posture - {cluster.name} - {stamp}\n",
          f"Run by `{user}` with pve-maint {VERSION}. Quorate: {q['quorate']} ({q['total']}/{q['expected']} votes).\n",
          f"**{counts['high']} high, {counts['med']} medium, {counts['low']} low**\n",
          "| # | Sev | Scope | Finding | Detail | Fix |", "|---|---|---|---|---|---|"]
    for i, x in enumerate(findings, 1):
        md.append(f"| {i} | {x['severity']} | {x['scope']} | {x['title']} | {x['detail'].replace('|', '/')} | `{x['fix']}` |")
        (out.warn if x["severity"] == "high" else out.info)(f"[{x['severity']}] {x['scope']}: {x['title']} {x['detail']}")
    path = report_dir / f"audit-{stamp}.md"
    path.write_text("\n".join(md) + "\n")
    (report_dir / f"audit-{stamp}.json").write_text(json.dumps({"findings": findings, "facts": facts}, indent=2))
    out.ok(f"audit report: {path} ({counts['high']} high / {counts['med']} med / {counts['low']} low)")
    return 1 if counts["high"] else 0

# ----------------------------------------------------------------- inventory
# Lists software that apt does not manage, so `upgrade` will never update it.
# Generic on purpose: no knowledge of what is installed; files are only
# stat'ed and looked up in the dpkg database, never executed.

UNMANAGED_PROBE = r"""
if ! command -v dpkg-query >/dev/null 2>&1; then echo "nodpkg|"; exit 0; fi
owned() { dpkg -S "$1" >/dev/null 2>&1 || dpkg -S "$(readlink -f "$1")" >/dev/null 2>&1; }
for f in /usr/local/bin/* /usr/local/sbin/* /opt/*/bin/* /opt/*; do
  [ -f "$f" ] && [ -x "$f" ] || continue
  owned "$f" || echo "bin|$f|$(stat -c %Y "$f")"
done
for d in /opt/*/; do
  [ -d "$d" ] || continue
  owned "${d%/}" || echo "dir|${d%/}|$(stat -c %Y "${d%/}")"
done
for d in /usr/local/lib/python3*/dist-packages /usr/local/lib/python3*/site-packages; do
  [ -d "$d" ] || continue
  for i in "$d"/*.dist-info; do [ -d "$i" ] && echo "pip|$(basename "$i" .dist-info)|$(stat -c %Y "$i")"; done
done
for m in /usr/local/lib/node_modules/*; do [ -d "$m" ] && echo "npm|$(basename "$m")|$(stat -c %Y "$m")"; done
for t in docker podman snap flatpak; do command -v $t >/dev/null 2>&1 && echo "runtime|$t|"; done
true
"""
KIND_LABEL = {"bin": "binary", "dir": "/opt dir", "pip": "pip pkg", "npm": "npm pkg", "runtime": "runtime"}


def _parse_inventory(text: str) -> tuple[list[dict], bool]:
    items, nodpkg, now = [], False, time.time()
    for line in text.splitlines():
        parts = line.split("|")
        if parts[0] == "nodpkg":
            nodpkg = True
        elif parts[0] in KIND_LABEL and len(parts) >= 2:
            age = int((now - int(parts[2])) / 86400) if len(parts) > 2 and parts[2].isdigit() else None
            items.append({"kind": parts[0], "path": parts[1], "age_days": age})
    return items, nodpkg


def collect_inventory(cfg: dict, cluster: Cluster, runner: Runner, nodes: list[Node]) -> list[dict]:
    """One entry per scanned target (node or running container)."""
    targets = []
    for node in nodes:
        r = runner.run(node, UNMANAGED_PROBE, timeout=180)
        items, nodpkg = _parse_inventory(r.stdout)
        targets.append({"scope": node.name, "items": items, "nodpkg": nodpkg, "ok": r.returncode == 0})
        for g in guests_on(node.name):
            if g["type"] != "lxc" or g["status"] != "running":
                continue
            r = runner.run(node, f"pct exec {g['vmid']} -- sh -c {shlex.quote(UNMANAGED_PROBE)}", timeout=180)
            items, nodpkg = _parse_inventory(r.stdout)
            targets.append({"scope": f"CT {g['vmid']} ({g.get('name', '')}) on {node.name}",
                            "items": items, "nodpkg": nodpkg, "ok": r.returncode == 0})
    return targets


def inventory_findings(targets: list[dict]) -> list[dict]:
    F = []
    for t in targets:
        if t["nodpkg"]:
            F.append({"severity": "low", "scope": t["scope"], "title": "Not a dpkg-based system",
                      "detail": "inventory skipped", "fix": "Update with that distro's own tools"})
        if not t["items"]:
            continue
        oldest = max((i["age_days"] or 0) for i in t["items"])
        sev = "med" if any(i["kind"] in ("bin", "dir") for i in t["items"]) else "low"
        detail = ", ".join(f"{i['path']}" + (f" ({i['age_days']}d)" if i["age_days"] is not None else "")
                           for i in t["items"][:12]) + (" ..." if len(t["items"]) > 12 else "")
        F.append({"severity": sev, "scope": t["scope"],
                  "title": f"{len(t['items'])} item(s) not managed by apt - upgrades never touch them",
                  "detail": f"oldest {oldest}d: {detail}",
                  "fix": "Prefer a vendor apt repo/.deb; otherwise track + update manually (pve_maint.py inventory)"})
    return F


def cmd_inventory(cfg: dict, cluster: Cluster, runner: Runner, report_dir: Path, stamp: str) -> int:
    nodes = select_nodes(cfg, cluster, runner)
    targets = collect_inventory(cfg, cluster, runner, nodes)
    md = [f"# Software not managed by apt - {cluster.name} - {stamp}\n",
          "Found by file lookup in the dpkg database; nothing was executed. "
          "`pve_maint.py upgrade` does not update any of this.\n"]
    for t in targets:
        out.step(t["scope"])
        md.append(f"\n## {t['scope']}\n")
        if t["nodpkg"]:
            out.warn("  not dpkg-based; skipped")
            md.append("Not dpkg-based; skipped.")
            continue
        if not t["items"]:
            out.ok("  everything is apt-managed")
            md.append("Everything is apt-managed.")
            continue
        md += ["| Kind | Path / name | Age (days) |", "|---|---|---|"]
        for i in t["items"]:
            out.warn(f"  {KIND_LABEL[i['kind']]:<9} {i['path']}  age={i['age_days']}d")
            md.append(f"| {KIND_LABEL[i['kind']]} | `{i['path']}` | {i['age_days'] if i['age_days'] is not None else '-'} |")
    path = report_dir / f"inventory-{stamp}.md"
    path.write_text("\n".join(md) + "\n")
    (report_dir / f"inventory-{stamp}.json").write_text(json.dumps(targets, indent=2))
    out.ok(f"inventory report: {path}")
    return 0

# ----------------------------------------------------------------- link events
LINK_PROBE = r"""
journalctl --since {since} -q --no-pager -o short-unix -t kernel 2>/dev/null \
  | grep -iE ': (nic |)(copper |)link is (down|up)' | sed 's/^/E /'
journalctl --list-boots -o json --no-pager 2>/dev/null | sed 's/^/B /'
true
"""
LINK_RE = re.compile(r"^E (\d+(?:\.\d+)?) .*?\s(\S+): (?:NIC )?(?:Copper )?Link is (down|up)", re.I)
VIRTUAL_IF = re.compile(r"^(tap|veth|fwbr|fwpr|fwln|vmbr|wt|lo$|docker|br-|virbr)")


def collect_link_events(cfg: dict, runner: Runner, nodes: list) -> tuple[list[dict], dict]:
    """Physical NIC link up/down events per node, plus each node's boot windows."""
    events, boots = [], {}
    probe = LINK_PROBE.format(since=shlex.quote(cfg["log_since"]))
    for n in nodes:
        r = runner.run(n, probe, timeout=120)
        boots[n.name] = []
        for line in r.stdout.splitlines():
            if line.startswith("B "):
                try:
                    for b in json.loads(line[2:]):
                        boots[n.name].append((b["first_entry"] / 1e6, b["last_entry"] / 1e6))
                except (ValueError, KeyError, TypeError):
                    pass
                continue
            m = LINK_RE.match(line)
            if m and not VIRTUAL_IF.match(m.group(2)):
                events.append({"node": n.name, "ts": float(m.group(1)), "iface": m.group(2),
                               "state": m.group(3).lower()})
    return events, boots


def near_reboot(ts: float, windows: list[tuple[float, float]], margin: float = 120) -> bool:
    """True if ts falls in the last/first `margin` seconds of a boot (a node's own shutdown or start)."""
    return any(last - margin <= ts <= last + margin or first - 5 <= ts <= first + margin
               for first, last in windows)


def cmd_link_events(cfg: dict, cluster: Cluster, runner: Runner, window: int) -> int:
    nodes = select_nodes(cfg, cluster, runner)
    events, boots = collect_link_events(cfg, runner, nodes)
    downs = sorted((e for e in events if e["state"] == "down"), key=lambda e: e["ts"])
    for e in downs:
        e["reboot"] = near_reboot(e["ts"], boots.get(e["node"], []))
    groups: list[list[dict]] = []
    for e in downs:
        if groups and e["ts"] - groups[-1][-1]["ts"] <= window:
            groups[-1].append(e)
        else:
            groups.append([e])
    out.step(f"physical link-down events since {cfg['log_since']} on {', '.join(n.name for n in nodes)} "
             f"(same event = within {window}s)")
    counts = {"multi": 0, "single": 0, "reboot": 0}
    for g in groups:
        when = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(g[0]["ts"]))
        seen: dict[str, int] = {}
        for e in g:
            seen[f"{e['node']} {e['iface']}"] = seen.get(f"{e['node']} {e['iface']}", 0) + 1
        where = " · ".join(k + (f" (x{c})" if c > 1 else "") for k, c in seen.items())
        real = [e for e in g if not e["reboot"]]
        if not real:
            counts["reboot"] += 1
            out.info(f"{when}  reboot       {where}")
        elif len({e["node"] for e in real}) > 1:
            counts["multi"] += 1
            out.warn(f"{when}  MULTI-NODE   {where}   <- several nodes at once: shared switch / power?")
        else:
            counts["single"] += 1
            out.info(f"{when}  single node  {where}")
    if not groups:
        out.ok("no physical link-down events")
        return 0
    msg = (f"{len(downs)} link-down event(s) in {len(groups)} incident(s): {counts['multi']} multi-node, "
           f"{counts['single']} single-node, {counts['reboot']} during a node's own reboot")
    (out.warn if counts["multi"] else out.ok)(msg)
    return 0


# ----------------------------------------------------------------- exec


def cmd_exec(cfg: dict, cluster: Cluster, runner: Runner, args: argparse.Namespace) -> int:
    """Run exactly what the operator typed. --change routes it through dry-run handling."""
    if not args.cmd:
        raise Abort("exec needs --cmd '<command>'")
    jobs: list[tuple[Node, str, str]] = []
    if args.vmid:
        g = next((x for x in pvesh_json("/cluster/resources", "--type", "vm") if str(x["vmid"]) == str(args.vmid)), None)
        if not g:
            raise Abort(f"no guest with VMID {args.vmid}")
        node = cluster.nodes[g["node"]]
        if not runner.probe(node):
            raise Abort(f"{node.name} (owner of {args.vmid}) unreachable: {node.note}")
        if args.in_guest:
            if g["type"] == "lxc":
                cmd = f"pct exec {args.vmid} -- sh -c {shlex.quote(args.cmd)}"
            else:
                cmd = f"qm guest exec {args.vmid} -- sh -c {shlex.quote(args.cmd)}"
            jobs.append((node, cmd, f"{g['type']} {args.vmid} ({g.get('name', '')})"))
        else:
            tool = "pct" if g["type"] == "lxc" else "qm"
            cmd = args.cmd.replace("{vmid}", str(args.vmid)).replace("{tool}", tool)
            jobs.append((node, cmd, f"{node.name} ({g['type']} {args.vmid})"))
    else:
        jobs = [(n, args.cmd, n.name) for n in select_nodes(cfg, cluster, runner)]
    if args.change and not quorum_info()["quorate"]:
        out.warn("cluster NOT quorate: /etc/pve is read-only, so commands that change guests or cluster "
                 "configuration will fail. pve-maint runs exactly what you typed.")
    rc = 0
    for node, cmd, label in jobs:
        out.step(label)
        if args.change:
            r = runner.act(node, cmd, timeout=args.timeout, what=cmd)
        else:
            out.info(f"$ {cmd}")
            r = runner.run(node, cmd, timeout=args.timeout)
        if r.stdout:
            print(r.stdout.rstrip())
            if out.logfile:
                out.logfile.write(r.stdout)
        if r.stderr.strip():
            out.warn(r.stderr.strip()[-2000:])
        if r.returncode != 0:
            out.err(f"{label}: exit {r.returncode}")
            rc = 1
    return rc

# ----------------------------------------------------------------- maintenance gates


def maintenance(cfg, *phases, node=None, simulation=None, expected=None, agent=False, validating=False):
    """Prepare the local policy once per command, or enforce a specific node boundary."""
    # The packaged launcher uses Python isolated mode. Snapshot-only builds
    # also import this engine and never need the maintenance modules.
    if str(PROJECT_DIR) not in sys.path:
        sys.path.insert(0, str(PROJECT_DIR))
    import pvem_maintenance as gates

    try:
        if "_maintenance" not in cfg:
            cfg["_maintenance"] = gates.load()
        plan = cfg["_maintenance"]
        if expected is not None and expected != plan.digest:
            raise Abort("maintenance.yml changed during reboot. Restore the reviewed policy and retry.")
        if node is None:
            prepared = cfg.setdefault("_prepared_phases", set())
            remaining = set(phases or gates.PHASES) - prepared
            plan.prepare(remaining, out, dry=cfg["dry_run"], agent=agent, validating=validating)
            prepared.update(remaining)
        elif plan.hooks:
            plan.run(phases[0], node.name, out, dry=cfg["dry_run"], simulation=simulation)
        return plan
    except gates.Refused as e:
        raise Abort(f"maintenance checks: {e}") from None


def before_reboot(cfg: dict, cluster: Cluster, node: Node) -> str:
    plan = maintenance(cfg, "before_reboot", node=node)
    # A check may take several minutes. Never evacuate on a stale quorum reading.
    if plan.hooks and not cfg["dry_run"]:
        ok, why = quorum_safe_without(cluster, node.name, cfg)
        if not ok:
            raise Abort(f"{node.name}: no longer safe to reboot: {why}")
    return plan.digest


# ----------------------------------------------------------------- upgrade


def upgrade_guests(cfg: dict, runner: Runner, node: Node) -> None:
    for g in guests_on(node.name):
        if g["type"] != "lxc" or g["status"] != "running":
            continue
        vmid = g["vmid"]
        if runner.run(node, f"pct exec {vmid} -- test -x /usr/bin/apt-get", 30).returncode != 0:
            out.info(f"  CT {vmid}: not apt-based, skipped")
            continue
        if cfg["guest_snapshot"]:
            snap = "pvemaint" + dt.datetime.now().strftime("%Y%m%d%H%M")
            r = runner.act(node, f"pct snapshot {vmid} {snap} --description 'pve-maint pre-upgrade'",
                           600, f"snapshot CT {vmid} as {snap}")
            if r.returncode != 0:
                out.warn(f"  CT {vmid}: snapshot unavailable ({(r.stderr or r.stdout).strip()}); "
                         "skipping upgrade (use --no-guest-snapshot to upgrade anyway)")
                continue
        r = runner.act(node, f"pct exec {vmid} -- sh -c 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive "
                             f"apt-get -y -o Dpkg::Options::=--force-confold dist-upgrade'", 1800,
                       f"apt dist-upgrade inside CT {vmid} ({g.get('name', '')})")
        (out.ok if r.returncode == 0 else out.err)(f"  CT {vmid}: upgrade exit {r.returncode}")


def upgrade_node(cfg: dict, runner: Runner, node: Node) -> bool:
    out.step(f"upgrade: {node.name}")
    maintenance(cfg, "before_upgrade", "after_upgrade")
    if cfg["dry_run"]:
        out.info("[dry-run] simulating from current package lists without refreshing them")
    else:
        r = runner.run(node, "apt-get update 2>&1", 600)
        errs = [l for l in r.stdout.splitlines() if l.startswith(("E:", "W:", "Err"))]
        for e in errs:
            out.warn(f"  {e}")
        if r.returncode != 0 or any("resolv" in e for e in errs):
            out.err(f"{node.name}: apt-get update failed (DNS/repo problem?) - not upgrading")
            return False
    result = runner.run(node, "apt-get -s dist-upgrade", 300)
    if result.returncode:
        raise Abort(f"{node.name}: package simulation failed, upgrade blocked")
    sim = result.stdout
    inst = [l.split()[1] for l in sim.splitlines() if l.startswith("Inst ")]
    remv = [l.split()[1] for l in sim.splitlines() if l.startswith("Remv ")]
    out.info(f"  {len(inst)} to install/upgrade, {len(remv)} to remove")
    if remv:
        out.warn(f"  removals: {' '.join(remv)}")
        if not cfg["allow_removals"]:
            out.err(f"{node.name}: upgrade would remove packages; re-run with --allow-removals after review")
            return False
    plan = maintenance(cfg, "before_upgrade", node=node, simulation=sim if inst else None)
    if not cfg["dry_run"] and any(h.phase == "before_upgrade" for h in plan.hooks):
        upgrade_quorum_gate(cfg)
        if inst:
            # Confirm the package changes are still the ones the operator reviewed.
            fresh = runner.run(node, "apt-get -s dist-upgrade", 300)
            def changes(text):
                return sorted(line for line in text.splitlines() if line.startswith(("Inst ", "Remv ", "Conf ")))
            if fresh.returncode or changes(fresh.stdout) != changes(sim):
                raise Abort(f"{node.name}: package plan changed during maintenance checks. Review again.")
    if not inst:
        out.ok(f"{node.name}: already up to date")
    else:
        log = cfg["remote_log"].format(date=dt.date.today().strftime("%Y%m%d"), node=node.name)
        r = runner.act(node, f"DEBIAN_FRONTEND=noninteractive apt-get -y -o Dpkg::Options::=--force-confdef "
                             f"-o Dpkg::Options::=--force-confold dist-upgrade >> {shlex.quote(log)} 2>&1",
                       3600, f"apt dist-upgrade ({len(inst)} packages, log {log})")
        if r.returncode != 0:
            tail = runner.run(node, f"tail -20 {shlex.quote(log)}").stdout
            out.err(f"{node.name}: dist-upgrade failed (exit {r.returncode}):\n{tail}")
            return False
    if not cfg["dry_run"]:
        f = node_facts(runner, node)
        if f.get("upgradable") not in ("0", None):
            out.warn(f"  still {f['upgradable']} upgradable (held back?)")
        if f.get("failed_units"):
            out.warn(f"  failed units: {f['failed_units']}")
        kl = runner.run(node, "command -v proxmox-boot-tool >/dev/null && proxmox-boot-tool kernel list 2>/dev/null || true").stdout
        if f.get("newest") and kl and f["newest"] not in kl:
            out.warn(f"  newest kernel {f['newest']} not in proxmox-boot-tool list; run 'proxmox-boot-tool refresh'")
        out.ok(f"{node.name}: upgrade done; reboot needed: {'yes' if f['needs_reboot'] else 'no'}")
    if cfg["include_guests"]:
        upgrade_guests(cfg, runner, node)
    maintenance(cfg, "after_upgrade", node=node)
    return True


def upgrade_quorum_gate(cfg: dict) -> None:
    """Package upgrades don't write /etc/pve themselves, but some package scripts do, and a
    node that lost quorum is usually better fixed first. So a cluster without quorum needs
    an explicit --allow-no-quorum. Dry runs only report."""
    q = quorum_info()
    if q["quorate"]:
        return
    if cfg["dry_run"]:
        out.warn(no_quorum_message("upgrade", q) + " (dry run continues; a real run needs --allow-no-quorum)")
        return
    if not cfg["allow_no_quorum"]:
        raise Abort(no_quorum_message("upgrade", q) + " To upgrade packages anyway, re-run with --allow-no-quorum "
                    "(packages only: no reboot, no /etc/pve changes by pve-maint).")
    out.warn("cluster NOT quorate: upgrading packages anyway (--allow-no-quorum). Package scripts that write "
             "/etc/pve may fail; no node will be rebooted while quorum is lost.")


def cmd_upgrade(cfg: dict, cluster: Cluster, runner: Runner) -> int:
    upgrade_quorum_gate(cfg)
    nodes = select_nodes(cfg, cluster, runner)
    if not confirm(cfg, f"Upgrade packages on {', '.join(n.name for n in nodes)}?"):
        return 1
    failed = []
    for n in nodes:
        if not upgrade_node(cfg, runner, n):
            failed.append(n.name)
            if cfg.get("_maintenance") and cfg["_maintenance"].hooks:
                break
    if failed:
        out.err(f"upgrade failed/skipped on: {', '.join(failed)}")
        return 1
    return 0

# ----------------------------------------------------------------- reboot


def quorum_safe_without(cluster: Cluster, target: str, cfg: dict) -> tuple[bool, str]:
    q = quorum_info()
    if q.get("standalone"):
        return True, "standalone node, no cluster quorum to keep"
    if not q["quorate"]:
        return False, "cluster is not quorate right now"
    online = online_map()
    others_online = [n for n, o in online.items() if o and n != target]
    offline = [n for n, o in online.items() if not o and n != target]
    if offline and cfg["require_all_online"]:
        return False, f"other node(s) offline: {', '.join(offline)} (override: --allow-degraded)"
    if len(others_online) < q["quorum"]:
        return False, f"only {len(others_online)} other node(s) online, quorum needs {q['quorum']}"
    return True, f"{len(others_online)} other node(s) online, quorum {q['quorum']}"


def wait_for(pred, timeout: int, every: int = 10, what: str = "") -> bool:
    end = time.time() + timeout
    while time.time() < end:
        if pred():
            return True
        time.sleep(every)
    out.err(f"timed out after {timeout}s waiting for {what}")
    return False


def state_path(cfg: dict, node: str) -> Path:
    return Path(cfg["state_dir"]) / f"reboot-{node}.json"


def evacuate(cfg: dict, runner: Runner, node: Node, ha: set[str]) -> dict:
    """Stop/migrate guests that are running on node. Returns state for restore()."""
    st = {"node": node.name, "running": [], "migrated": [], "ha_maintenance": False,
          "started": dt.datetime.now().isoformat()}
    running = [g for g in guests_on(node.name) if g["status"] == "running"]
    has_ha = any(f"{'ct' if g['type'] == 'lxc' else 'vm'}:{g['vmid']}" in ha for g in running)
    if has_ha:
        runner.act_local(["ha-manager", "crm-command", "node-maintenance", "enable", node.name],
                         f"HA maintenance mode on {node.name}")
        st["ha_maintenance"] = True
    for g in running:
        sid = f"{'ct' if g['type'] == 'lxc' else 'vm'}:{g['vmid']}"
        if sid in ha:
            continue  # HA moves it
        tool = "pct" if g["type"] == "lxc" else "qm"
        st["running"].append({"vmid": g["vmid"], "type": g["type"], "name": g.get("name", "")})
        if cfg["guest_action"] == "leave":
            continue
        if cfg["guest_action"] == "migrate":
            tgt = cfg["migrate_target"]
            if not tgt or tgt == node.name:
                raise Abort("guest_action=migrate needs --migrate-target <other node>")
            mode = "--restart --timeout 120" if tool == "pct" else "--online"
            r = runner.act(node, f"{tool} migrate {g['vmid']} {tgt} {mode}", 3600, f"migrate {g['type']} {g['vmid']} -> {tgt}")
            if r.returncode == 0:
                st["migrated"].append({"vmid": g["vmid"], "type": g["type"], "to": tgt})
                continue
            out.warn(f"migration of {g['vmid']} failed ({r.stderr.strip()[-200:]}); shutting it down instead")
        t = cfg["guest_shutdown_timeout"]
        r = runner.act(node, f"{tool} shutdown {g['vmid']} --timeout {t}" + " --forceStop 1",
                       t + 60, f"shutdown {g['type']} {g['vmid']} ({g.get('name', '')})")
        if r.returncode != 0:
            raise Abort(f"could not shut down {g['vmid']}: {r.stderr.strip()}")
    return st


def restore(cfg: dict, runner: Runner, node: Node, st: dict, checkpoint: Path | None = None) -> None:
    # Direct reboots persist outstanding work. Agents have their own verification loop.
    failed = []
    retry = dict(st, ha_maintenance=False, running=[], migrated=[])
    if st.get("ha_maintenance"):
        r = runner.act_local(["ha-manager", "crm-command", "node-maintenance", "disable", node.name],
                             f"HA maintenance mode off on {node.name}")
        if r.returncode:
            failed.append(f"exit HA maintenance (exit {r.returncode})")
            retry["ha_maintenance"] = True
    if cfg["guest_action"] != "leave":
        status = {g["vmid"]: g["status"] for g in guests_on(node.name)}
        for g in st.get("running", []):
            if status.get(g["vmid"]) == "stopped":
                tool = "pct" if g["type"] == "lxc" else "qm"
                r = runner.act(node, f"{tool} start {g['vmid']}", 300, f"start {g['type']} {g['vmid']} ({g['name']})")
                if r.returncode:
                    failed.append(f"start {g['vmid']} (exit {r.returncode})")
                    retry["running"].append(g)
    if cfg["migrate_back"]:
        for g in st.get("migrated", []):
            src = runner.cluster.nodes[g["to"]]
            tool = "pct" if g["type"] == "lxc" else "qm"
            mode = "--restart --timeout 120" if tool == "pct" else "--online"
            r = runner.act(src, f"{tool} migrate {g['vmid']} {node.name} {mode}", 3600,
                           f"migrate {g['vmid']} back to {node.name}")
            if r.returncode:
                failed.append(f"migrate back {g['vmid']} (exit {r.returncode})")
                retry["migrated"].append(g)
    if failed and checkpoint is not None:
        write_json_atomic(checkpoint, retry, ROLLOUT_MAX_BYTES)
        raise Abort(f"{node.name}: restore failed: {', '.join(failed)}")


def node_healthy(runner: Runner, node: Node, expect_kernel: str | None) -> bool:
    if not online_map().get(node.name):
        return False
    if not node.local and not runner.probe(node):
        return False
    # a standalone node runs no corosync
    services = "pve-cluster pvedaemon pveproxy pvestatd" if runner.cluster.standalone else \
        "pve-cluster corosync pvedaemon pveproxy pvestatd"
    r = runner.run(node, f"uname -r; systemctl is-active {services} | sort -u", 30)
    lines = r.stdout.split()
    if r.returncode != 0 or not lines or set(lines[1:]) != {"active"}:
        return False
    if expect_kernel and lines[0] != expect_kernel:
        out.warn(f"{node.name} booted {lines[0]}, expected {expect_kernel}")
    return quorum_info()["quorate"]


def install_resume_unit(cfg: dict) -> None:
    script = Path(sys.argv[0]).resolve()
    unit = (f"[Unit]\nDescription=pve-maint: resume after local reboot\n"
            f"After=pve-cluster.service pve-guests.service network-online.target\nWants=network-online.target\n\n"
            f"[Service]\nType=oneshot\nExecStart={sys.executable} -I {script} resume --yes\n\n"
            f"[Install]\nWantedBy=multi-user.target\n")
    if cfg["dry_run"]:
        out.info(f"[dry-run] would install {RESUME_UNIT}")
        return
    RESUME_UNIT.write_text(unit)
    sh("systemctl daemon-reload && systemctl enable pve-maint-resume.service")


def reboot_node(cfg: dict, runner: Runner, cluster: Cluster, node: Node, ha: set[str]) -> bool:
    out.step(f"reboot: {node.name}")
    facts = node_facts(runner, node)
    if cfg["reboot"] == "never":
        out.info(f"{node.name}: reboot=never, skipping")
        return True
    if cfg["reboot"] == "if-needed" and not facts["needs_reboot"]:
        out.ok(f"{node.name}: running newest kernel {facts.get('kernel')}, no reboot needed")
        return True
    ok, why = quorum_safe_without(cluster, node.name, cfg)
    if not ok:
        out.err(f"{node.name}: not safe to reboot: {why}")
        return False
    out.info(f"  quorum check: {why}; kernel {facts.get('kernel')} -> {facts.get('newest')}")
    guests = guests_on(node.name)
    gdesc = ", ".join(f"{g['vmid']}({g.get('name', '')}:{g['status']})" for g in guests) or "none"
    if not confirm(cfg, f"Reboot {node.name} now? guests: {gdesc}; guest action: {cfg['guest_action']}"):
        out.warn(f"{node.name}: skipped by operator")
        return True
    digest = before_reboot(cfg, cluster, node)
    st = evacuate(cfg, runner, node, ha)
    st["maintenance_digest"] = digest
    st["expect_kernel"] = facts.get("newest")
    sp = state_path(cfg, node.name)
    if not cfg["dry_run"]:
        sp.parent.mkdir(parents=True, exist_ok=True)
        sp.write_text(json.dumps(st, indent=2))
    if node.local:
        if cfg["auto_resume"]:
            install_resume_unit(cfg)
        out.warn(f"{node.name} is the node running this script; rebooting it now. "
                 + ("pve-maint-resume.service will finish the job after boot."
                    if cfg["auto_resume"] else "Run 'pve_maint.py resume' after it boots."))
        runner.act(node, "systemd-run --on-active=5 --unit=pve-maint-reboot systemctl reboot", 30, "reboot (local, in 5s)")
        return True
    runner.act(node, "systemd-run --on-active=3 --unit=pve-maint-reboot systemctl reboot", 30, "reboot")
    if cfg["dry_run"]:
        restore(cfg, runner, node, st)
        return True
    if not wait_for(lambda: not online_map().get(node.name), cfg["offline_timeout"], 5, f"{node.name} to go offline"):
        return False
    out.info(f"  {node.name} is down; waiting up to {cfg['boot_timeout']}s for it to return")
    if not wait_for(lambda: node_healthy(runner, node, st["expect_kernel"]), cfg["boot_timeout"], 15, f"{node.name} to come back healthy"):
        return False
    out.ok(f"{node.name} back online, cluster quorate")
    restore(cfg, runner, node, st, sp)
    maintenance(cfg, "after_reboot", node=node)
    sp.unlink(missing_ok=True)
    return True


def check_migration(cfg: dict, cluster: Cluster) -> None:
    if cfg["guest_action"] != "migrate":
        return
    if cluster.standalone or len(cluster.nodes) < 2:
        raise Abort("guest_action=migrate needs another node to migrate to, and this is a standalone node. "
                    "Use --guest-action shutdown (default) or leave.")


def cmd_reboot(cfg: dict, cluster: Cluster, runner: Runner) -> int:
    check_migration(cfg, cluster)
    if cfg["reboot"] != "never":
        maintenance(cfg, "before_reboot", "after_reboot")
    nodes = select_nodes(cfg, cluster, runner)
    ha = ha_sids()
    out.info(f"rolling reboot order: {' -> '.join(n.name for n in nodes)} (reboot={cfg['reboot']})")
    for i, node in enumerate(nodes):
        if not reboot_node(cfg, runner, cluster, node, ha):
            out.err(f"stopping rolling reboot at {node.name}; remaining nodes untouched")
            return 1
        if i < len(nodes) - 1 and not node.local and not cfg["dry_run"]:
            out.info(f"settling {cfg['settle_seconds']}s before next node")
            time.sleep(cfg["settle_seconds"])
    return 0


def cmd_resume(cfg: dict, cluster: Cluster, runner: Runner) -> int:
    node = cluster.nodes[cluster.local]
    sp = state_path(cfg, node.name)
    if not sp.is_file():
        out.info("nothing to resume")
    else:
        st = json.loads(sp.read_text())
        if cfg["dry_run"]:
            maintenance(cfg, "after_reboot", expected=st.get("maintenance_digest"))
            out.info("[dry-run] would restore guests and complete resume")
            return 0
        if not wait_for(lambda: node_healthy(runner, node, st.get("expect_kernel")), cfg["boot_timeout"], 15, "local node healthy"):
            return 1
        # Restore guests even when a changed or missing hook must block sign-off.
        if not st.get("restored"):
            restore(cfg, runner, node, st, sp)
            write_json_atomic(sp, dict(st, restored=True), ROLLOUT_MAX_BYTES)
        maintenance(cfg, "after_reboot", node=node, expected=st.get("maintenance_digest"))
        sp.unlink()
        out.ok(f"{node.name}: resume complete")
    if RESUME_UNIT.exists() and not cfg["dry_run"]:
        sh("systemctl disable pve-maint-resume.service")
        RESUME_UNIT.unlink()
        sh("systemctl daemon-reload")
    return 0

# ----------------------------------------------------------------- ledger
# Cluster-wide coordination state for agent-driven rollouts. It lives in
# /etc/pve/priv (pmxcfs): replicated to every node, root-only (0700), and
# read-only whenever the cluster is not quorate - so no node can advance a
# rollout without quorum. The ledger holds STATE ONLY, never commands or code:
# agents act on fixed, built-in transitions and on extension ids that must
# already exist (manifest-verified) on their own node.

LEDGER_DIR = Path("/etc/pve/priv/pve-maint")
PMXCFS_LOCK_DIR = Path("/etc/pve/priv/lock")
NODE_STATES = ("pending", "upgrading", "rebooting", "verifying", "awaiting-signoff", "signed-off", "skipped", "failed")
DONE_STATES = ("signed-off", "skipped")
GATES = ("auto", "manual", "auto+manual")
ROLLOUT_STATUSES = ("active", "paused", "halted", "done", "aborted")
ROLLOUT_OPTIONS = {                     # the ONLY options a rollout may carry (type-checked)
    "upgrade": True, "reboot": "if-needed", "guest_action": "shutdown", "include_guests": False,
    "allow_degraded": False, "allow_removals": False, "boot_timeout": 900, "verify_timeout": 600,
    "guest_shutdown_timeout": 180, "settle_seconds": 60,
}
NAME_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]{0,62}$")
ID_RX = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,47}$")
STATUS_MAX_BYTES = 48 * 1024
ROLLOUT_MAX_BYTES = 256 * 1024
HEARTBEAT_STALE = 120


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def age_seconds(iso: str) -> float:
    try:
        return (dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(iso)).total_seconds()
    except (TypeError, ValueError):
        return float("inf")


def write_json_atomic(path: Path, data, limit: int) -> None:
    blob = json.dumps(data, indent=1, sort_keys=True)
    if len(blob) > limit:
        raise Abort(f"{path}: {len(blob)} bytes exceeds limit {limit}")
    tmp = path.with_name(f".{path.name}.tmp{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(blob)
    os.replace(tmp, path)


class Ledger:
    def __init__(self, base: Path = LEDGER_DIR) -> None:
        self.base = Path(base)
        self.on_pmxcfs = str(self.base).startswith("/etc/pve/")
        self.lockdir = PMXCFS_LOCK_DIR / "pve-maint" if self.on_pmxcfs else self.base / ".lock"

    rollout_path = property(lambda self: self.base / "rollout.json")
    status_dir = property(lambda self: self.base / "status")
    requests_dir = property(lambda self: self.base / "requests")
    archive_dir = property(lambda self: self.base / "archive")

    def ensure(self) -> None:
        for d in (self.base, self.status_dir, self.requests_dir, self.archive_dir):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)

    @contextmanager
    def lock(self, timeout: int = 30):
        """Cluster-wide mutex. On pmxcfs, mkdir in priv/lock is atomic across the
        cluster and utime(0,0) asks pmxcfs to drop the lock if it has expired (120s),
        the same protocol PVE's own cfs_lock uses. Hold it only for short
        read-modify-write transactions."""
        end = time.time() + timeout
        try:
            self.lockdir.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        except OSError as e:
            raise self.read_only(e) from e
        while True:
            try:
                self.lockdir.mkdir(mode=0o700)
                break
            except FileExistsError:
                try:
                    if self.on_pmxcfs:
                        os.utime(self.lockdir, (0, 0))
                    elif time.time() - self.lockdir.stat().st_mtime > 120:
                        self.lockdir.rmdir()
                except OSError:
                    pass
                if time.time() > end:
                    raise Abort("could not acquire the rollout lock (another operator or agent is writing)")
                time.sleep(0.5)
            except OSError as e:
                raise self.read_only(e) from e
        try:
            yield
        finally:
            try:
                self.lockdir.rmdir()
            except OSError:
                pass

    def read_only(self, e: OSError) -> Abort:
        hint = (" /etc/pve is read-only while the cluster is not quorate; nothing was changed."
                if self.on_pmxcfs else "")
        return Abort(f"cannot take the rollout lock in {self.lockdir.parent}: {e.strerror or e}.{hint}")

    def read_rollout(self, members: set[str] | None = None) -> dict | None:
        try:
            r = json.loads(self.rollout_path.read_text())
        except FileNotFoundError:
            return None
        except ValueError as e:
            raise Abort(f"{self.rollout_path}: corrupt JSON ({e}); inspect it, then 'rollout abort'")
        validate_rollout(r, members)
        return r

    def write_rollout(self, r: dict) -> None:
        r["history"] = r.get("history", [])[-400:]
        write_json_atomic(self.rollout_path, r, ROLLOUT_MAX_BYTES)

    def archive(self, r: dict) -> Path:
        dst = self.archive_dir / f"rollout-{r['id']}.json"
        write_json_atomic(dst, r, ROLLOUT_MAX_BYTES)
        self.rollout_path.unlink(missing_ok=True)
        return dst

    def statuses(self) -> dict[str, dict]:
        res = {}
        if self.status_dir.is_dir():
            for f in sorted(self.status_dir.glob("*.json")):
                try:
                    res[f.stem] = json.loads(f.read_text())
                except (OSError, ValueError):
                    res[f.stem] = {"error": "unreadable status file"}
        return res


def validate_rollout(r: dict, members: set[str] | None = None) -> None:
    """Strict schema check: anything unexpected stops the rollout instead of being guessed at."""
    def bad(msg):
        raise Abort(f"rollout ledger rejected: {msg}")
    allowed = {"id", "created", "created_by", "status", "gate", "order", "options", "nodes", "history"}
    if not isinstance(r, dict) or set(r) - allowed or not {"id", "status", "gate", "order", "nodes", "options"} <= set(r):
        bad("unexpected or missing top-level keys")
    if not ID_RX.match(str(r["id"])):
        bad("bad id")
    if r["status"] not in ROLLOUT_STATUSES or r["gate"] not in GATES:
        bad("bad status/gate")
    order = r["order"]
    if not isinstance(order, list) or not order or len(set(order)) != len(order):
        bad("order must be a non-empty list of unique node names")
    for n in order:
        if not isinstance(n, str) or not NAME_RX.match(n):
            bad(f"bad node name {n!r}")
        if members is not None and n not in members:
            bad(f"node {n!r} is not a cluster member")
    if set(r["nodes"]) != set(order):
        bad("nodes must match order")
    for n, ns in r["nodes"].items():
        if not isinstance(ns, dict) or ns.get("state") not in NODE_STATES:
            bad(f"bad state for {n}")
    opts = r["options"]
    if not isinstance(opts, dict) or set(opts) - set(ROLLOUT_OPTIONS):
        bad("unknown option(s)")
    for k, v in opts.items():
        if type(v) is not type(ROLLOUT_OPTIONS[k]):
            bad(f"option {k} has wrong type")
    if opts.get("reboot", "if-needed") not in CHOICES["reboot"] or opts.get("guest_action", "shutdown") not in ("shutdown", "leave"):
        bad("bad reboot/guest_action option (agents never migrate)")


def rollout_event(r: dict, actor: str, event: str, node: str = "") -> None:
    r.setdefault("history", []).append({"t": now_iso(), "actor": actor, "node": node, "event": event})


def node_turn(r: dict, node: str) -> bool:
    """True when every node before `node` in the order has signed off (or was skipped)."""
    for n in r["order"]:
        if n == node:
            return True
        if r["nodes"][n]["state"] not in DONE_STATES:
            return False
    return False


def transition(ledger: Ledger, node: str, expect: tuple[str, ...], new: str, actor: str,
               event: str, members: set[str] | None = None, **fields) -> dict:
    """Atomic, validated state change of one node (under the cluster lock)."""
    with ledger.lock():
        r = ledger.read_rollout(members)
        if r is None:
            raise Abort("no rollout in progress")
        ns = r["nodes"].get(node)
        if ns is None:
            raise Abort(f"{node} is not part of rollout {r['id']}")
        if ns["state"] not in expect:
            raise Abort(f"{node} is '{ns['state']}', expected one of {expect}")
        ns.update(fields)
        ns["state"], ns["since"] = new, now_iso()
        rollout_event(r, actor, event, node)
        if new == "failed":
            r["status"] = "halted"
            rollout_event(r, actor, "rollout halted", node)
        if all(r["nodes"][n]["state"] in DONE_STATES for n in r["order"]):
            r["status"] = "done"
            rollout_event(r, actor, "rollout complete")
        ledger.write_rollout(r)
        if r["status"] == "done":
            ledger.archive(r)
        return r


SIGNOFF_POLICY = LEDGER_DIR / "rollout-operators.json"


def rollout_authority(nodes: list[str]) -> str:
    """Use the audit login, never --user, SUDO_USER, or a custom ledger path."""
    try:
        uid = int(Path("/proc/self/loginuid").read_text())
        if not 0 <= uid < 4294967295:
            raise ValueError("no authenticated login")
        login = pwd.getpwuid(uid).pw_name
        try:
            st = SIGNOFF_POLICY.lstat()
        except FileNotFoundError:
            rules = {"root": ["*"]}
        else:
            if st.st_uid or st.st_mode & 0o022 or SIGNOFF_POLICY.is_symlink() or not SIGNOFF_POLICY.is_file():
                raise ValueError("unsafe rollout policy")
            rules = json.loads(SIGNOFF_POLICY.read_text())
        if not isinstance(rules, dict) or not all(
                isinstance(grants, list) and all(isinstance(n, str) for n in grants)
                for grants in rules.values()):
            raise ValueError("expected a mapping from login names to lists of nodes")
    except (OSError, KeyError, ValueError, OverflowError) as e:
        raise Abort(f"cannot establish rollout permissions: {e}") from e
    allowed = rules.get(login, [])
    if not nodes or ("*" not in allowed and not set(nodes).issubset(allowed)):
        raise Abort(f"{login} is not authorized to approve these nodes")
    return operator_id(login)


def operator_id(user: str) -> str:
    return f"operator:{user}@{os.uname().nodename}"


def print_rollout(r: dict, statuses: dict) -> None:
    out.step(f"rollout {r['id']}  status={r['status']}  gate={r['gate']}  created {r.get('created', '?')} "
             f"by {r.get('created_by', '?')}")
    out.info(f"options: {json.dumps(r['options'])}")
    for i, n in enumerate(r["order"], 1):
        ns = r["nodes"][n]
        hb = statuses.get(n, {}).get("ts")
        agent = "agent ok" if age_seconds(hb) < HEARTBEAT_STALE else "AGENT SILENT"
        extra = f" signed off by {ns['signed_off_by']}" if ns.get("signed_off_by") else ""
        err = f"  error: {ns['error']}" if ns.get("error") else ""
        out.info(f"  {i}. {n:<12} {ns['state']:<17} since {ns.get('since', '-')}  [{agent}]{extra}{err}")
    for h in r.get("history", [])[-12:]:
        out.info(f"     {h['t']}  {h['actor']:<28} {h['node']:<10} {h['event']}")


def cmd_rollout(cfg: dict, cluster: Cluster, runner: Runner, args: argparse.Namespace, user: str) -> int:
    ledger = Ledger(Path(args.ledger_dir) if args.ledger_dir else LEDGER_DIR)
    members = set(cluster.nodes)
    action, target = args.action or "status", args.target
    actor = operator_id(user)
    statuses = ledger.statuses()
    if action == "status":
        r = ledger.read_rollout(members)
        if not r:
            out.info("no rollout in progress")
            arch = sorted(ledger.archive_dir.glob("rollout-*.json")) if ledger.archive_dir.is_dir() else []
            if arch:
                out.info(f"last finished: {arch[-1]}")
            return 0
        print_rollout(r, statuses)
        return 0
    if action == "start":
        require_quorum("rollout start")
        names = cfg["nodes"] or list(cluster.nodes)
        names = [n for n in names if n not in cfg["exclude"]]
        order = [n for n in cfg["order"] if n in names] + [n for n in names if n not in cfg["order"]]
        unknown = [n for n in order if n not in members]
        if unknown:
            raise Abort(f"unknown node(s): {unknown}")
        if args.gate == "auto":
            actor = rollout_authority(order)
        silent = [n for n in order if age_seconds(statuses.get(n, {}).get("ts")) > HEARTBEAT_STALE]
        if silent and not args.force:
            raise Abort(f"no live agent on: {', '.join(silent)} (deploy/enable it, or --force to start anyway)")
        if cfg["guest_action"] == "migrate":
            raise Abort("agent rollouts support guest_action shutdown|leave only")
        opts = dict(ROLLOUT_OPTIONS, reboot=cfg["reboot"], guest_action=cfg["guest_action"],
                    include_guests=bool(cfg["include_guests"]), allow_degraded=not cfg["require_all_online"],
                    allow_removals=bool(cfg["allow_removals"]), boot_timeout=int(cfg["boot_timeout"]),
                    guest_shutdown_timeout=int(cfg["guest_shutdown_timeout"]), settle_seconds=int(cfg["settle_seconds"]))
        rid = dt.datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        r = {"id": rid, "created": now_iso(), "created_by": actor, "status": "active", "gate": args.gate,
             "order": order, "options": opts, "history": [],
             "nodes": {n: {"state": "pending", "since": now_iso()} for n in order}}
        rollout_event(r, actor, f"rollout created: order {' -> '.join(order)}, gate {args.gate}")
        validate_rollout(r, members)
        out.info(f"rollout {rid}: {' -> '.join(order)}  gate={args.gate}  options={json.dumps(opts)}")
        if cfg["dry_run"]:
            out.info("[dry-run] ledger not written")
            return 0
        if not confirm(cfg, f"Start rollout over {', '.join(order)} (gate {args.gate})?"):
            return 1
        ledger.ensure()
        with ledger.lock():
            existing = ledger.read_rollout(members)
            if existing:
                raise Abort(f"rollout {existing['id']} is {existing['status']}; finish or 'rollout abort' it first")
            ledger.write_rollout(r)
        out.ok(f"rollout {rid} started; agents take it from here. Watch: pve_maint.py rollout status")
        return 0
    if action in ("signoff", "reject", "retry", "skip"):
        if not target:
            raise Abort(f"rollout {action} needs a node name")
        if action in ("signoff", "skip"):
            actor = rollout_authority([target])
        if cfg["dry_run"]:
            out.info(f"[dry-run] would {action} {target}")
            return 0
        if ledger.on_pmxcfs:
            require_quorum(f"rollout {action}")
        if action == "signoff":
            r = transition(ledger, target, ("awaiting-signoff",), "signed-off", actor, "signed off (manual)",
                           members, signed_off_by=actor)
        elif action == "reject":
            r = transition(ledger, target, ("awaiting-signoff", "verifying"), "failed", actor,
                           "rejected by operator", members, error=f"rejected by {actor}")
        elif action == "skip":
            if not confirm(cfg, f"Skip {target} entirely in this rollout?"):
                return 1
            r = transition(ledger, target, ("pending", "failed"), "skipped", actor, "skipped by operator", members)
        else:  # retry
            with ledger.lock():
                r = ledger.read_rollout(members)
                if not r or r["nodes"].get(target, {}).get("state") != "failed":
                    raise Abort(f"{target} is not in state 'failed'")
                ns = r["nodes"][target]
                if ns.get("retry_verification") is True and ns.get("boot_id"):
                    # Starting over could skip the failed post-reboot check once
                    # the target kernel is current. Keep its original policy binding.
                    ns.pop("error", None)
                    ns.update(state="verifying", since=now_iso())
                else:
                    r["nodes"][target] = {"state": "pending", "since": now_iso()}
                r["status"] = "active"
                rollout_event(r, actor, "retry requested; rollout resumed", target)
                ledger.write_rollout(r)
        out.ok(f"{target}: {action} recorded")
        return 0
    if action in ("pause", "resume", "abort"):
        if cfg["dry_run"]:
            out.info(f"[dry-run] would {action} the rollout")
            return 0
        if ledger.on_pmxcfs:
            require_quorum(f"rollout {action}")
        with ledger.lock():
            r = ledger.read_rollout(members)
            if not r:
                raise Abort("no rollout in progress")
            if action == "pause":
                r["status"] = "paused"
            elif action == "resume":
                if any(r["nodes"][n]["state"] == "failed" for n in r["order"]):
                    raise Abort("a node is failed: fix it, then 'rollout retry <node>' (or 'rollout skip <node>')")
                r["status"] = "active"
            else:
                busy = [n for n in r["order"] if r["nodes"][n]["state"] in ("upgrading", "rebooting")]
                if busy and not args.force:
                    raise Abort(f"{busy} mid-upgrade/reboot; wait, or --force (agents then stop at the next step)")
                r["status"] = "aborted"
            rollout_event(r, actor, f"rollout {action}d" if action != "abort" else "rollout aborted")
            ledger.write_rollout(r)
            if action == "abort":
                out.info(f"archived to {ledger.archive(r)}")
        out.ok(f"rollout {action}: done")
        return 0
    raise Abort(f"unknown rollout action {action!r}")


def cmd_agents(cfg: dict, cluster: Cluster, args: argparse.Namespace, user: str) -> int:
    ledger = Ledger(Path(args.ledger_dir) if args.ledger_dir else LEDGER_DIR)
    if args.action == "task":
        # Only an id travels through the ledger; the agent runs it only if that task
        # exists in its own manifest-verified extensions.
        node, task = args.target, args.task or ""
        if node not in cluster.nodes or not ID_RX.match(task):
            raise Abort("usage: agents task <node> --task <task-id>")
        req = {"task": task, "requested_by": operator_id(user), "ts": now_iso()}
        if cfg["dry_run"]:
            out.info(f"[dry-run] would request task {task} on {node}")
            return 0
        if ledger.on_pmxcfs:
            require_quorum("agents task")
        if not confirm(cfg, f"Request task '{task}' on {node}?"):
            return 1
        d = ledger.requests_dir / node
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
        write_json_atomic(d / f"{dt.datetime.now().strftime('%Y%m%d%H%M%S')}-{uuid.uuid4().hex[:6]}.json", req, 4096)
        out.ok(f"requested task {task} on {node}; result appears in 'agents' output")
        return 0
    if args.action == "install-ext":
        # Push one extension file to nodes, validate it THERE, and only then add it to that
        # node's manifest. A file that fails validation is removed again.
        src = Path(args.file or "")
        if not src.is_file() or src.suffix != ".toml" or not re.fullmatch(r"[A-Za-z0-9_.-]+\.toml", src.name):
            raise Abort("agents install-ext needs --file <name>.toml")
        runner = Runner(cfg, cluster)
        nodes = select_nodes(cfg, cluster, runner)
        if not confirm(cfg, f"Install extension {src.name} on {', '.join(n.name for n in nodes)}?"):
            return 1
        dst = f"/etc/pve-maint/agent.d/{src.name}"
        for node in nodes:
            out.step(f"install-ext {src.name}: {node.name}")
            stage = f"/var/lib/pve-maint/incoming/{src.name}"
            runner.act(node, "install -d -m 0700 /var/lib/pve-maint/incoming", 30, "create staging dir")
            if runner.put(node, src, stage).returncode != 0:
                raise Abort(f"{node.name}: copy failed")
            if cfg["dry_run"]:
                out.info(f"[dry-run] {node.name}: validate staged copy, install {dst}, update manifest")
                continue
            # validate the staged copy BEFORE it enters agent.d (the manifest is not involved yet)
            v = runner.run(node, f"pve-maint-agent validate --file {shlex.quote(stage)}")
            if v.returncode:
                runner.run(node, f"rm -f {shlex.quote(stage)}")
                raise Abort(f"{node.name}: {src.name} rejected:\n{(v.stdout + v.stderr).strip()}")
            out.ok(f"{node.name}: " + next((l for l in v.stdout.splitlines() if l.startswith("OK ")), "valid"))
            r = runner.act(node, f"install -o root -g root -m 0644 {shlex.quote(stage)} {shlex.quote(dst)} && rm -f {shlex.quote(stage)}",
                           60, f"install {dst}")
            if r.returncode:
                raise Abort(f"{node.name}: install failed: {r.stderr.strip()}")
            r = runner.run(node, "pve-maint-agent manifest")
            if r.returncode:
                raise Abort(f"{node.name}: manifest update failed: {r.stderr.strip()}")
            out.ok(f"{node.name}: {src.name} installed, validated, added to manifest (agent reloads it next tick)")
        return 0
    if args.action == "detail":
        s = ledger.statuses().get(args.target or "")
        print(json.dumps(s, indent=2) if s else f"no status for {args.target!r}")
        return 0 if s else 1
    st = ledger.statuses()
    rc = 0
    for n in cluster.nodes:
        s = st.get(n)
        if not s:
            out.warn(f"{n:<12} no agent status (not deployed / never ran)")
            rc = 1
            continue
        age = age_seconds(s.get("ts"))
        state = "ok" if age < HEARTBEAT_STALE else f"STALE ({int(age)}s)"
        failing = {k: v for k, v in s.get("checks", {}).items() if not v.get("ok")}
        (out.ok if state == "ok" and not failing else out.warn)(
            f"{n:<12} agent {s.get('agent_version', '?'):<7} heartbeat {state:<10} kernel {s.get('kernel', '?')} "
            f"ext={s.get('extensions', 0)} checks {len(s.get('checks', {})) - len(failing)}/{len(s.get('checks', {}))} ok"
            f"{' rollout=' + s['rollout_state'] if s.get('rollout_state') else ''}"
            f"{' ai=' + s['ai_setup']['state'] if s.get('ai_setup') else ''}")
        for k, v in failing.items():
            out.warn(f"    FAIL [{v.get('severity')}] {k}: {v.get('title', '')} {v.get('detail', '')[:160]}")
        for e in s.get("errors", [])[:5]:
            out.warn(f"    agent error: {e}")
        if state != "ok" or failing:
            rc = 1
    return rc


def cmd_deploy(cfg: dict, cluster: Cluster, runner: Runner, args: argparse.Namespace) -> int:
    deb = Path(args.deb or "")
    if not deb.is_file() or deb.suffix != ".deb":
        raise Abort("deploy needs --deb path/to/pve-maint_<ver>_all.deb (build it with: make deb)")
    if args.ai_setup and Ledger().rollout_path.exists():
        raise Abort("finish the active rollout before enrolling sandbox hosts")
    if args.ai_setup and not cfg["dry_run"]:
        require_quorum("deploy --ai-setup")  # enrollment writes host profiles in /etc/pve
    digest = hashlib.sha256(deb.read_bytes()).hexdigest()
    nodes = select_nodes(cfg, cluster, runner)
    out.info(f"{deb.name} sha256 {digest}")
    if args.ai_setup:
        out.info("AI setup will install missing make/curl dependencies, enable the agent, register a local "
                 "template, enable local snippets if needed and build/verify missing sandbox images.")
    if not confirm(cfg, f"Install {deb.name} on {', '.join(n.name for n in nodes)}"
                        f"{' and enable the agent' if args.enable else ''}?"):
        return 1
    stage = "/var/lib/pve-maint/incoming"
    for node in nodes:
        out.step(f"deploy: {node.name}")
        runner.act(node, f"install -d -m 0700 {stage}", 30, f"create {stage}")
        dst = f"{stage}/{deb.name}"
        r = runner.put(node, deb, dst)
        if r.returncode != 0:
            out.err(f"{node.name}: copy failed: {r.stderr.strip()}")
            return 1
        if not cfg["dry_run"]:
            remote = runner.run(node, f"sha256sum {shlex.quote(dst)}").stdout.split()[:1]
            if remote != [digest]:
                out.err(f"{node.name}: checksum mismatch after copy ({remote}); not installing")
                return 1
        steps = [(f"dpkg -i {shlex.quote(dst)}", "install package"),
                 ("dpkg --verify pve-maint", "verify installed files against package checksums"),
                 (f"rm -f {shlex.quote(dst)}", "remove staged package")]
        if args.ai_setup:
            steps.insert(0, ("if ! command -v make >/dev/null || ! command -v curl >/dev/null; then "
                             "DEBIAN_FRONTEND=noninteractive apt-get --no-remove -y install make curl; fi",
                             "ensure sandbox dependencies"))
            steps.append(("python3 -I -B /usr/lib/pve-maint/pvem_ai_setup.py --apply",
                          "enroll sandbox host and enable agent"))
        elif args.enable:
            steps.append(("systemctl enable --now pve-maint-agent.service && systemctl is-active pve-maint-agent.service",
                          "enable + start agent"))
        for cmd, what in steps:
            r = runner.act(node, cmd, 600, what)
            if r.returncode != 0:
                out.err(f"{node.name}: {what} failed: {(r.stderr or r.stdout).strip()[-400:]}")
                return 1
        out.ok(f"{node.name}: {'would be deployed (dry run)' if cfg['dry_run'] else 'deployed'}")
    return 0

# ----------------------------------------------------------------- cli


def cmd_topology(cluster: Cluster) -> int:
    """Read-only: what kind of Proxmox setup this is and what pve-maint will do here."""
    q = quorum_info()
    kind = topology(q)
    out.step(describe_topology(q, cluster))
    online = sum(n.online for n in cluster.nodes.values())
    out.info(f"topology={kind} nodes={len(cluster.nodes)} online={online}")
    if kind == STANDALONE:
        out.info("Every command works on this one node. Reboots take its guests down with it "
                 "(guest action shutdown or leave; migrate needs a second node). No HA, no corosync.")
    elif kind == QUORATE:
        out.info("Every command works. Reboots and rollouts keep quorum: a node is only rebooted "
                 "when the others still form a quorum.")
    else:
        out.warn("Read-only commands work (status, topology, logs, audit, inventory, linkevents, agents, "
                 "rollout status). Refused until quorum is back: reboot, rollout changes, agent tasks, "
                 "deploy --ai-setup, bootstrap/update --apply. Upgrade needs --allow-no-quorum.")
        out.warn("pve-maint never runs 'pvecm expected'. Lowering expected votes is a manual, "
                 "last-resort step: RUNBOOK.md, 'Working without quorum'.")
    return 0 if q["quorate"] else 1


def cmd_netbird(cfg: dict, cluster: Cluster, runner: Runner, args: argparse.Namespace) -> int:
    if str(PROJECT_DIR) not in sys.path:    # isolated mode, see maintenance()
        sys.path.insert(0, str(PROJECT_DIR))
    import pvem_netbird
    return pvem_netbird.command(sys.modules[__name__], cfg, cluster, runner, args)


def cmd_config(cfg: dict, sources: dict, user: str) -> int:
    print(f"# effective configuration for user '{user}'")
    for k in DEFAULTS:
        print(f"{k:<24} = {json.dumps(cfg[k]):<30} # {sources[k]}")
    for kind in EXT_KEYS:
        print(f"\n# {kind}: {len(cfg[kind])} active")
        for e in cfg[kind]:
            extra = f"scope={e['scope']} fail_when={e['fail_when']}" if kind == "checks" else ""
            print(f"  {e['id']:<24} [{e['severity']}] {extra:<32} # {e['_source']}")
    return 0


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="pve_maint.py", description=__doc__.split("\n\n")[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter,
                                epilog="Run 'pve_maint.py config' to see effective settings and their source.")
    p.add_argument("command", choices=["status", "logs", "audit", "inventory", "upgrade", "reboot", "run",
                                       "resume", "exec", "config", "rollout", "agents", "deploy",
                                       "linkevents", "topology", "maintenance-check", "netbird"])
    p.add_argument("action", nargs="?", help="rollout: start|status|signoff|reject|retry|skip|pause|resume|abort; "
                                              "agents: [detail <node> | task <node> --task <id> | install-ext --file F]; "
                                              "netbird: [status | upgrade <node> --to V | mode <node> --encryption E | restore <node>]")
    p.add_argument("target", nargs="?", help="rollout signoff/reject/retry/skip, netbird upgrade/mode/restore: node name")
    p.add_argument("--version", action="version", version=VERSION)
    g = p.add_argument_group("who / where")
    g.add_argument("--user", help="operator whose profile to apply (default: $SUDO_USER or login user)")
    g.add_argument("--config", help=f"system config file (default {SYSTEM_CONFIG})")
    g.add_argument("--log-dir", dest="log_dir")
    g.add_argument("--state-dir", dest="state_dir")
    g.add_argument("--no-extensions", action="store_true",
                   help="ignore checks.d drop-ins and [[checks]]/[[log_patterns]] (core behaviour only)")
    s = p.add_argument_group("node selection")
    s.add_argument("-n", "--nodes", type=lambda v: v.split(","), help="comma list of nodes (default: all)")
    s.add_argument("-x", "--exclude", type=lambda v: v.split(","), help="comma list of nodes to skip")
    s.add_argument("--order", type=lambda v: v.split(","), help="processing order (local node always last)")
    s.add_argument("--fail-unreachable", dest="skip_unreachable", action="store_false", default=None,
                   help="abort instead of skipping nodes SSH cannot reach")
    u = p.add_argument_group("upgrade")
    u.add_argument("--allow-removals", dest="allow_removals", action="store_true", default=None)
    u.add_argument("--include-guests", dest="include_guests", action="store_true", default=None,
                   help="also upgrade running apt-based containers")
    u.add_argument("--no-include-guests", dest="include_guests", action="store_false", default=None)
    u.add_argument("--no-guest-snapshot", dest="guest_snapshot", action="store_false", default=None)
    u.add_argument("--allow-no-quorum", dest="allow_no_quorum", action="store_true", default=None,
                   help="upgrade packages even though the cluster is not quorate (never reboots)")
    r = p.add_argument_group("reboot")
    r.add_argument("--reboot", choices=CHOICES["reboot"])
    r.add_argument("--no-reboot", dest="reboot", action="store_const", const="never")
    r.add_argument("--guest-action", dest="guest_action", choices=CHOICES["guest_action"])
    r.add_argument("--migrate-target", dest="migrate_target")
    r.add_argument("--no-migrate-back", dest="migrate_back", action="store_false", default=None)
    r.add_argument("--guest-shutdown-timeout", dest="guest_shutdown_timeout", type=int)
    r.add_argument("--boot-timeout", dest="boot_timeout", type=int)
    r.add_argument("--settle", dest="settle_seconds", type=int)
    r.add_argument("--allow-degraded", dest="require_all_online", action="store_false", default=None,
                   help="allow reboot while another node is offline (still requires quorum)")
    r.add_argument("--no-auto-resume", dest="auto_resume", action="store_false", default=None)
    e = p.add_argument_group("exec")
    e.add_argument("--cmd", help="command to run (exec)")
    e.add_argument("--vmid", help="run on the node that owns this guest; {vmid} and {tool} (pct|qm) in --cmd are substituted")
    e.add_argument("--in-guest", action="store_true", help="run inside the guest (pct exec / qm guest exec)")
    e.add_argument("--change", action="store_true", help="command changes state: honour --dry-run")
    e.add_argument("--timeout", type=int, default=600)
    a = p.add_argument_group("rollout / agents / deploy")
    a.add_argument("--gate", choices=GATES, default="auto+manual",
                   help="rollout sign-off gate (default auto+manual: checks pass, then an operator signs off)")
    a.add_argument("--ledger-dir", help=f"ledger location (default {LEDGER_DIR}; tests only)")
    a.add_argument("--force", action="store_true", help="rollout start without live agents / abort mid-step")
    a.add_argument("--deb", help="package for deploy")
    a.add_argument("--task", help="agents task: id of a task defined on that node")
    a.add_argument("--file", help="agents install-ext: extension .toml to push")
    a.add_argument("--enable", action="store_true", help="deploy: enable + start the agent")
    a.add_argument("--ai-setup", action="store_true", help="deploy: enroll each host for automatic AI setup")
    b = p.add_argument_group("netbird")
    b.add_argument("--to", help="netbird upgrade: the NetBird version to install, e.g. 0.85.2")
    b.add_argument("--encryption", help="netbird mode: rosenpass-off|mlkem-off|mlkem-permissive|mlkem-strict")
    b.add_argument("--peers", help="netbird: peers that must pass traffic afterwards (name or name:port, comma list; "
                                   "default: every peer that answers a ping before the change)")
    b.add_argument("--allow", help="netbird: accept a refused risk: netbird-session,k3s,unprotected-peers,mlkem-port")
    o = p.add_argument_group("behaviour")
    o.add_argument("--since", dest="log_since", help="log window for 'logs' and 'linkevents' (journalctl --since syntax)")
    o.add_argument("--window", type=int, default=5, help="linkevents: seconds within which drops count as one incident")
    o.add_argument("-y", "--yes", dest="assume_yes", action="store_true", default=None, help="no prompts")
    o.add_argument("--dry-run", dest="dry_run", action="store_true", default=None,
                   help="show every change without making it")
    return p.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    try:
        cfg, sources, user = build_config(args)
        if args.command == "config":
            return cmd_config(cfg, sources, user)
        if os.geteuid() != 0:
            raise Abort("must run as root on a cluster node")
        if args.command == "maintenance-check":
            plan = maintenance(dict(cfg, dry_run=False), validating=True)
            out.ok(f"{len(plan.hooks)} maintenance checks configured. No hooks executed." if plan.hooks else
                   "No /etc/pve-maint/maintenance.yml. Maintenance hooks disabled.")
            return 0
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        report_dir = Path(cfg["log_dir"])
        report_dir.mkdir(parents=True, exist_ok=True)
        out.open(report_dir / f"{args.command}-{stamp}-{user}.log")
        cluster = discover()
        runner = Runner(cfg, cluster)
        where = "standalone node" if cluster.standalone else f"cluster {cluster.name}"
        out.info(f"pve-maint {VERSION} '{args.command}' by {user} on {cluster.local} "
                 f"({where}){' [DRY RUN]' if cfg['dry_run'] else ''}")
        overrides = {k: cfg[k] for k, s in sources.items() if s != "default"}
        if overrides:
            out.info(f"non-default settings: {json.dumps(overrides)}")
        if args.command == "status":
            return cmd_status(cfg, cluster, runner)
        if args.command == "topology":
            return cmd_topology(cluster)
        if args.command == "logs":
            return cmd_logs(cfg, cluster, runner, report_dir, stamp)
        if args.command == "audit":
            return cmd_audit(cfg, cluster, runner, report_dir, stamp, user)
        if args.command == "rollout":
            return cmd_rollout(cfg, cluster, runner, args, user)
        if args.command == "agents":
            return cmd_agents(cfg, cluster, args, user)
        if args.command == "deploy":
            return cmd_deploy(cfg, cluster, runner, args)
        if args.command == "inventory":
            return cmd_inventory(cfg, cluster, runner, report_dir, stamp)
        if args.command == "linkevents":
            return cmd_link_events(cfg, cluster, runner, max(1, args.window))
        if args.command == "netbird":
            return cmd_netbird(cfg, cluster, runner, args)
        if args.command == "exec":
            return cmd_exec(cfg, cluster, runner, args)
        if args.command == "upgrade":
            return cmd_upgrade(cfg, cluster, runner)
        if args.command == "reboot":
            return cmd_reboot(cfg, cluster, runner)
        if args.command == "resume":
            return cmd_resume(cfg, cluster, runner)
        if args.command == "run":
            check_migration(cfg, cluster)
            if cfg["reboot"] != "never":
                maintenance(cfg)
            rc = cmd_upgrade(cfg, cluster, runner)
            if rc:
                out.err("upgrade stage failed; not rebooting")
                return rc
            # reports first: a reboot of the local node ends this process
            cmd_logs(cfg, cluster, runner, report_dir, stamp)
            cmd_audit(cfg, cluster, runner, report_dir, stamp, user)
            return cmd_reboot(cfg, cluster, runner)
    except Abort as e:
        out.err(str(e))
        return 2
    except KeyboardInterrupt:
        out.err("interrupted; check 'pve_maint.py status' and state files before re-running")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
