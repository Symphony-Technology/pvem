#!/usr/bin/env python3
"""pve-maint-agent - per-node agent for coordinated rollouts, monitoring and maintenance.

Runs on every cluster node, or on a standalone node (systemd: pve-maint-agent.service).
Each tick it:

  1. runs due extensions from its OWN node:  [[collector]] data collection,
     [[check]] monitoring (alerts on state change), [[task]] maintenance
  2. serves on-demand task requests that name an existing local task id
  3. advances its own node in the active rollout, if it is this node's turn
  4. publishes a small status/heartbeat for `pve_maint.py agents`

Security model (details in AGENT.md):
  * No listening sockets, no API tokens, no agent-to-agent SSH. Coordination is
    only through /etc/pve/priv/pve-maint (pmxcfs: root-only, replicated,
    read-only without quorum). A standalone node's pmxcfs runs in local mode and
    is always writable; pve_maint.read_members() lists it as a one-node cluster.
  * The shared ledger carries state and ids only - never commands or code.
  * Extensions are read only from the local extension dir. Every file and its
    parent directories must be root-owned and not group/world-writable, and
    (by default) must match MANIFEST.sha256. Unknown keys are rejected.
  * Every extension command runs in a transient systemd unit with sandboxing
    and resource limits; full-root ("none") requires allow_unsandboxed=true in
    the node's local agent.toml.
  * Rollout actions follow fixed transitions. An optional root-owned local
    maintenance.yml adds Kubernetes checks or digest-pinned sandboxed scripts.
    No hook definition, path or argument is accepted from the ledger.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import signal
import stat
import shlex
import subprocess
import sys
import time
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
AGENT_VERSION = "2.16.0"
DEFAULT_CONFIG = Path("/etc/pve-maint/agent.toml")
AI_POLICY = Path("/etc/pve-maint/ai-managed.json")
AI_STATE = Path("/var/lib/pve-maint/ai-setup.json")
AI_UNIT = "pve-maint-ai-ensure.service"


def insecure(path: Path, kind: str = "file") -> str | None:
    """Return why `path` is unsafe to trust as root, or None.
    It must exist, not be a symlink, and it and every parent directory must be
    owned by root and not writable by group/others."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return f"{path}: missing"
    if stat.S_ISLNK(st.st_mode):
        return f"{path}: is a symlink"
    if kind == "file" and not stat.S_ISREG(st.st_mode):
        return f"{path}: not a regular file"
    for p in (path, *path.parents):
        s = os.stat(p)
        if s.st_uid != 0:
            return f"{p}: not owned by root"
        if s.st_mode & 0o022:
            return f"{p}: writable by group/others"
    return None


# The agent imports the engine from its own directory, but only after checking
# that nobody but root can have placed or changed it (python -I does not add it).
for _f in (HERE / "pve_maint.py", HERE / "pvem_maintenance.py", Path(__file__).resolve()):
    _why = insecure(_f)
    if _why:
        sys.exit(f"refusing to start: {_why}")
sys.path.insert(0, str(HERE))
import pve_maint as pm  # noqa: E402

AGENT_DEFAULTS = {
    "tick_seconds": 15,
    "ledger_dir": str(pm.LEDGER_DIR),
    "extension_dir": "/etc/pve-maint/agent.d",
    "require_manifest": True,
    "manifest_public_key": "",
    "state_dir": "/var/lib/pve-maint/agent",
    "participate_in_rollouts": True,
    "allow_unsandboxed": False,      # permit sandbox = "none" extensions on THIS node
    "max_output_bytes": 65536,
    "publish_bytes": 1024,
    "alert_mail": "",                # e.g. "root"; empty = journal only
    "alert_interval": 3600,          # min seconds between repeat alerts per item
    "ssh_timeout": 10,
}

SANDBOXES = ("strict", "readonly", "none")
# peer watchdog: how long another node may sit in a state before peers mark it failed
# (only when it is ALSO offline in corosync or its agent heartbeat is stale)
WATCHDOG_GRACE = 120
UPGRADE_LIMIT = 3600
FAIL_WHEN = ("nonzero", "zero", "output", "match", "nomatch")
EXT_SCHEMA = {
    "collector": {"required": ("id", "cmd"),
                  "defaults": {"title": "", "interval": 300, "timeout": 30, "sandbox": "readonly",
                               "network": False, "publish": False, "scope": "node", "format": "text"}},
    "check": {"required": ("id", "cmd", "title"),
              "defaults": {"interval": 120, "timeout": 30, "sandbox": "readonly", "network": False,
                           "fail_when": "nonzero", "pattern": "", "severity": "med", "signoff": False,
                           "alert": True, "scope": "node", "fix": "", "realert": False, "detail_lines": 3}},
    "task": {"required": ("id", "cmd"),
             "defaults": {"title": "", "interval": 0, "timeout": 600, "sandbox": "readonly",
                          "network": False, "scope": "node"}},
}

# systemd properties per sandbox level (applied to every extension command)
COMMON_PROPS = ["UMask=0077", "MemoryMax=512M", "TasksMax=128", "CPUQuota=100%", "OOMPolicy=kill"]
HARDEN = ["ProtectSystem=strict", "PrivateTmp=yes", "NoNewPrivileges=yes", "ProtectKernelModules=yes",
          "ProtectKernelTunables=yes", "ProtectKernelLogs=yes", "ProtectClock=yes", "ProtectHostname=yes",
          "RestrictSUIDSGID=yes", "RestrictRealtime=yes", "LockPersonality=yes",
          "SystemCallArchitectures=native"]
SANDBOX_PROPS = {
    "strict": HARDEN + ["DynamicUser=yes", "ProtectHome=yes", "PrivateDevices=yes", "ProtectControlGroups=yes",
                        "RestrictNamespaces=yes", "MemoryDenyWriteExecute=yes", "CapabilityBoundingSet=",
                        "SystemCallFilter=@system-service"],
    "readonly": HARDEN + ["ProtectHome=read-only",
                          "CapabilityBoundingSet=~CAP_SYS_BOOT CAP_SYS_MODULE CAP_SYS_TIME CAP_SYS_PTRACE "
                          "CAP_SETPCAP CAP_MAC_ADMIN CAP_MAC_OVERRIDE CAP_LINUX_IMMUTABLE"],
    "none": [],
}


def log(level: str, msg: str) -> None:
    """stdout -> journal; <N> prefixes set the syslog priority (SyslogLevelPrefix)."""
    prio = {"err": 3, "warn": 4, "notice": 5, "info": 6}[level]
    print(f"<{prio}>{msg}", flush=True)


def verified_manifest(d: Path, key: Path) -> dict[str, str]:
    mf, sig = d / "MANIFEST.sha256", d / "MANIFEST.sha256.sig"
    for path in (key, mf, sig):
        why = insecure(path)
        if why:
            raise ValueError(why)
    raw = mf.read_bytes()
    if not raw or len(raw) > 131072 or sig.stat().st_size != 64:
        raise ValueError("invalid manifest or Ed25519 signature size")
    # Verify precisely the bytes parsed below. Ed25519 needs a seekable input.
    with tempfile.TemporaryFile() as data:
        data.write(raw)
        data.seek(0)
        result = subprocess.run(["openssl","pkeyutl","-verify","-rawin","-pubin","-inkey",str(key),
                                 "-sigfile",str(sig),"-in",f"/proc/self/fd/{data.fileno()}"],
                                pass_fds=(data.fileno(),), capture_output=True, timeout=10)
    if result.returncode:
        raise ValueError("invalid extension manifest signature")
    entries = {}
    for line in raw.decode("ascii").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  ([A-Za-z0-9_.-]+[.]toml)", line)
        if not match or match[2] in entries:
            raise ValueError("malformed or duplicate manifest entry")
        entries[match[2]] = match[1]
    if set(entries) != {f.name for f in d.glob("*.toml")}:
        raise ValueError("signed file list differs from the extension directory")
    return entries


class Agent:
    def __init__(self, cfg: dict, simulate: bool = False, node_name: str | None = None) -> None:
        self.cfg = cfg
        self.simulate = simulate
        self.members = pm.read_members()
        self.node = node_name or self.members["nodename"]
        if self.node not in self.members.get("nodelist", {}):
            raise pm.Abort(f"{self.node} is not a cluster member")
        self.ledger = pm.Ledger(Path(cfg["ledger_dir"]))
        self.state_dir = Path(cfg["state_dir"])
        self.state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.extensions: dict[str, dict] = {}
        self.ext_errors: list[str] = []
        self.last_run: dict[str, float] = {}
        self.check_state: dict[str, dict] = {}
        self.collect_state: dict[str, dict] = {}
        self.task_state: dict[str, dict] = {}
        self.last_alert: dict[str, float] = {}
        self.ext_mtime = None
        self.busy_with: str | None = None
        self.ai_state = {}
        self.ai_next = 0
        self.stop = False

    # ------------------------------------------------------------ extensions
    def load_extensions(self) -> None:
        self.extensions = {}
        try:
            self._load_extensions()
        except (OSError, ValueError, subprocess.SubprocessError) as e:
            self.ext_errors = [f"extension verification failed: {e}"]
        if self.cfg["manifest_public_key"] and self.ext_errors:
            self.extensions = {}
            self.check_state.clear()
            self.collect_state.clear()
            self.task_state.clear()
            log("err", self.ext_errors[0])

    def _load_extensions(self) -> None:
        d = Path(self.cfg["extension_dir"])
        errors: list[str] = []
        exts: dict[str, dict] = {}
        if not d.exists() and not self.cfg["manifest_public_key"]:
            self.extensions, self.ext_errors = {}, []
            return
        why = insecure(d, "dir")
        if why:
            self.extensions, self.ext_errors = {}, [f"extension dir rejected: {why}"]
            return
        manifest: dict[str, str] = {}
        if self.cfg["manifest_public_key"]:
            manifest = verified_manifest(d, Path(self.cfg["manifest_public_key"]))
        elif self.cfg["require_manifest"]:
            mf = d / "MANIFEST.sha256"
            why = insecure(mf)
            if why:
                self.extensions, self.ext_errors = {}, [f"manifest rejected: {why} (run: pve-maint-agent manifest)"]
                return
            for line in mf.read_text().splitlines():
                parts = line.split()
                if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
                    manifest[parts[1]] = parts[0]
        for f in sorted(d.glob("*.toml")):
            why = insecure(f)
            if why:
                errors.append(f"skipped {f.name}: {why}")
                continue
            raw = f.read_bytes()
            if (self.cfg["require_manifest"] or self.cfg["manifest_public_key"]) and manifest.get(f.name) != hashlib.sha256(raw).hexdigest():
                errors.append(f"skipped {f.name}: not in MANIFEST.sha256 or hash mismatch")
                continue
            try:
                doc = tomllib.loads(raw.decode())
            except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
                errors.append(f"skipped {f.name}: invalid TOML ({e})")
                continue
            unknown_top = set(doc) - set(EXT_SCHEMA)
            if unknown_top:
                errors.append(f"{f.name}: unknown section(s) {sorted(unknown_top)} ignored")
            for kind, spec in EXT_SCHEMA.items():
                if not isinstance(doc.get(kind, []), list):
                    errors.append(f"{f.name}: invalid {kind} table")
                    continue
                for e in doc.get(kind, []):
                    item, err = self.validate(kind, spec, e, f.name)
                    if err:
                        errors.append(err)
                    elif item["key"] in exts:
                        errors.append(f"{f.name}: duplicate {kind} id {item['id']!r} ignored")
                    else:
                        exts[item["key"]] = item
        self.extensions, self.ext_errors = exts, errors
        for e in errors:
            log("warn", e)
        log("info", f"loaded {len(exts)} extension item(s) from {d}")

    def check_file(self, path: Path) -> list[str]:
        """Validate one extension file's contents, ignoring the manifest (used before installing)."""
        try:
            doc = tomllib.loads(path.read_bytes().decode())
        except (OSError, tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
            return [f"{path.name}: invalid TOML ({e})"]
        errors = [f"{path.name}: unknown section(s) {sorted(set(doc) - set(EXT_SCHEMA))}"] if set(doc) - set(EXT_SCHEMA) else []
        ids: set[str] = set()
        known = {k for k, v in self.extensions.items() if v["source"] != path.name}
        for kind, spec in EXT_SCHEMA.items():
            entries = doc.get(kind, [])
            if not isinstance(entries, list):
                errors.append(f"{path.name}: '{kind}' must be an array of tables ([[{kind}]])")
                continue
            for e in entries:
                item, err = self.validate(kind, spec, e, path.name)
                if err:
                    errors.append(err)
                elif item["key"] in ids or item["key"] in known:
                    errors.append(f"{path.name}: duplicate {kind} id {item['id']!r}")
                else:
                    ids.add(item["key"])
        if not ids and not errors:
            errors.append(f"{path.name}: no [[check]], [[collector]] or [[task]] entries")
        return errors

    def validate(self, kind: str, spec: dict, e: dict, src: str) -> tuple[dict, str | None]:
        if not isinstance(e, dict):
            return {}, f"{src}: {kind} entry is not a table"
        ident = e.get("id", "?")
        unknown = set(e) - set(spec["required"]) - set(spec["defaults"])
        if unknown:
            return {}, f"{src}: {kind} {ident!r}: unknown key(s) {sorted(unknown)} (typo?) - rejected"
        missing = [k for k in spec["required"] if not e.get(k)]
        if missing:
            return {}, f"{src}: {kind} {ident!r}: missing {missing}"
        item = dict(spec["defaults"], **e, kind=kind, source=src)
        for k, v in spec["defaults"].items():
            if type(item[k]) is not type(v):
                return {}, f"{src}: {kind} {ident!r}: '{k}' must be {type(v).__name__}"
        if not isinstance(item["cmd"], str) or not pm.ID_RX.match(item["id"]):
            return {}, f"{src}: {kind} {ident!r}: bad id (lowercase a-z0-9_.-) or cmd"
        if item["sandbox"] not in SANDBOXES:
            return {}, f"{src}: {kind} {ident!r}: sandbox must be one of {SANDBOXES}"
        if item["sandbox"] == "none" and not self.cfg["allow_unsandboxed"]:
            return {}, f"{src}: {kind} {ident!r}: sandbox='none' needs allow_unsandboxed=true in local agent.toml"
        if not (1 <= item["timeout"] <= 3600):
            return {}, f"{src}: {kind} {ident!r}: timeout must be 1..3600"
        if item["interval"] and item["interval"] < 30:
            return {}, f"{src}: {kind} {ident!r}: interval must be >= 30 (or 0 = on demand, tasks only)"
        if kind != "task" and item["interval"] == 0:
            return {}, f"{src}: {kind} {ident!r}: interval 0 is only for on-demand tasks"
        if item["scope"] not in ("node", "guest") or (kind == "task" and item["scope"] != "node"):
            return {}, f"{src}: {kind} {ident!r}: scope must be node|guest (tasks: node)"
        if kind == "check":
            if item["fail_when"] not in FAIL_WHEN or item["severity"] not in pm.SEVERITIES:
                return {}, f"{src}: check {ident!r}: bad fail_when/severity"
            if item["fail_when"] in ("match", "nomatch"):
                try:
                    re.compile(item["pattern"])
                except re.error as err:
                    return {}, f"{src}: check {ident!r}: bad pattern ({err})"
                if not item["pattern"]:
                    return {}, f"{src}: check {ident!r}: fail_when={item['fail_when']} needs pattern"
        item["key"] = f"{kind}:{item['id']}"
        return item, None

    def maybe_reload(self) -> None:
        d = Path(self.cfg["extension_dir"])
        try:
            files = [d, *sorted(d.iterdir())]
            if self.cfg["manifest_public_key"]:
                files.append(Path(self.cfg["manifest_public_key"]))
            m = tuple((str(f), f.lstat().st_ctime_ns) for f in files)
        except OSError:
            m = 0.0
        if m != self.ext_mtime or self.ext_errors:
            self.ext_mtime = m
            self.load_extensions()

    # ------------------------------------------------------------ sandboxed execution
    def run_sandboxed(self, item: dict, cmd: str) -> subprocess.CompletedProcess:
        props = list(COMMON_PROPS) + SANDBOX_PROPS[item["sandbox"]] + [f"RuntimeMaxSec={item['timeout']}"]
        if item["sandbox"] != "none" and not item["network"]:
            props += ["PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX"]
        if item.get("_guest"):
            # pct exec needs the lxc runtime dirs and to enter the container's namespaces
            props = [p for p in props if not p.startswith(("RestrictNamespaces", "PrivateNetwork",
                                                            "RestrictAddressFamilies", "DynamicUser"))]
            props += ["ReadWritePaths=/run /var/lock /var/lib/lxc"]
        unit = f"pve-maint-{item['kind']}-{item['id'].replace('.', '_')}-{secrets.token_hex(4)}"
        argv = ["systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--service-type=exec",
                f"--unit={unit}", f"--description=pve-maint {item['kind']} {item['id']} ({item['source']})"]
        for p in props:
            argv += ["-p", p]
        argv += ["/bin/sh", "-c", cmd]
        try:
            r = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                               timeout=item["timeout"] + 30, stdin=subprocess.DEVNULL)
        except subprocess.TimeoutExpired:
            subprocess.run(["systemctl", "kill", unit], capture_output=True)
            return subprocess.CompletedProcess(argv, 124, "", "timeout")
        cap = self.cfg["max_output_bytes"]
        return subprocess.CompletedProcess(argv, r.returncode, r.stdout[:cap], r.stderr[:cap])

    def targets(self, item: dict) -> list[tuple[str, str]]:
        """(label, command) pairs: the node itself, or every running container."""
        if item["scope"] == "node":
            return [(self.node, item["cmd"])]
        res = []
        for g in pm.guests_on(self.node):
            if g["type"] == "lxc" and g["status"] == "running":
                res.append((f"ct{g['vmid']}", f"pct exec {int(g['vmid'])} -- /bin/sh -c {shlex.quote(item['cmd'])}"))
        return res

    @staticmethod
    def failed(item: dict, r: subprocess.CompletedProcess) -> bool:
        if r.returncode == 124:
            return True
        mode = item["fail_when"]
        if mode == "nonzero":
            return r.returncode != 0
        if mode == "zero":
            return r.returncode == 0
        if mode == "output":
            return bool(r.stdout.strip())
        hit = re.search(item["pattern"], r.stdout, re.M) is not None
        return hit if mode == "match" else not hit

    def execute(self, item: dict) -> list[tuple[str, subprocess.CompletedProcess]]:
        results = []
        for label, cmd in self.targets(item):
            it = dict(item, _guest=item["scope"] == "guest")
            results.append((label, self.run_sandboxed(it, cmd)))
        return results

    def run_check(self, item: dict) -> bool:
        ok_all = True
        for label, r in self.execute(item):
            key = f"{item['id']}@{label}" if item["scope"] == "guest" else item["id"]
            bad = self.failed(item, r)
            nl = max(1, min(int(item.get("detail_lines", 3)), 60))
            detail = " / ".join((r.stdout.strip() or r.stderr.strip()).splitlines()[:nl])[:300 if nl <= 3 else 6000]
            prev = self.check_state.get(key, {})
            now = pm.now_iso()
            since = prev.get("since", now) if prev.get("ok") == (not bad) else now
            self.check_state[key] = {"ok": not bad, "severity": item["severity"], "title": item["title"],
                                     "detail": detail if bad else "", "since": since, "last": now,
                                     "fix": item["fix"], "signoff": item["signoff"]}
            if bad:
                ok_all = False
                if item["alert"] and (prev.get("ok", True) or (item.get("realert") and detail != prev.get("detail"))):
                    self.alert(key, f"[{item['severity']}] {self.node}: {item['title']} ({label}): {detail}")
            elif prev and not prev.get("ok"):
                log("notice", f"recovered: {key} on {self.node}")
        return ok_all

    def run_collector(self, item: dict) -> None:
        for label, r in self.execute(item):
            key = f"{item['id']}@{label}" if item["scope"] == "guest" else item["id"]
            out_dir = self.state_dir / "collect"
            out_dir.mkdir(mode=0o700, exist_ok=True)
            body = r.stdout
            if item["format"] == "json":
                try:
                    json.loads(body)
                except ValueError:
                    body, r = "", subprocess.CompletedProcess(r.args, 65, "", "output is not valid JSON")
            fd = os.open(out_dir / f"{key}.out", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(body)
            st = {"ts": pm.now_iso(), "rc": r.returncode}
            if item["publish"]:
                st["summary"] = body[: self.cfg["publish_bytes"]]
            if r.returncode:
                st["error"] = r.stderr.strip()[:200]
            self.collect_state[key] = st

    def run_task(self, item: dict, requested_by: str = "schedule") -> None:
        log("notice", f"task {item['id']} starting (requested by {requested_by})")
        for label, r in self.execute(item):
            self.task_state[item["id"]] = {"ts": pm.now_iso(), "rc": r.returncode, "by": requested_by,
                                           "output": (r.stdout + r.stderr).strip()[-500:]}
            (log("notice", f"task {item['id']} ok") if r.returncode == 0
             else self.alert(f"task:{item['id']}", f"{self.node}: task {item['id']} failed rc={r.returncode}"))

    def run_due(self) -> None:
        now = time.time()
        for key, item in sorted(self.extensions.items()):
            if self.stop or not item["interval"]:
                continue
            last = self.last_run.get(key)
            if last is None:  # spread first runs so nodes don't all fire at once
                self.last_run[key] = now - item["interval"] + (hash((self.node, key)) % max(1, item["interval"] // 4))
                continue
            if now - last < item["interval"]:
                continue
            self.last_run[key] = now
            try:
                {"check": self.run_check, "collector": self.run_collector, "task": self.run_task}[item["kind"]](item)
            except Exception as e:  # an extension must never take the agent down
                log("err", f"{key}: {e!r}")

    def serve_requests(self) -> None:
        d = self.ledger.requests_dir / self.node
        if not d.is_dir():
            return
        for f in sorted(d.glob("*.json")):
            try:
                req = json.loads(f.read_text())
                f.unlink()
            except (OSError, ValueError):
                continue
            tid = str(req.get("task", ""))
            item = self.extensions.get(f"task:{tid}")
            who = str(req.get("requested_by", "?"))[:80]
            if not item:
                log("warn", f"request for unknown task {tid!r} by {who} refused")
                self.task_state[tid[:48] or "?"] = {"ts": pm.now_iso(), "rc": -1, "by": who,
                                                    "output": "refused: no such local task"}
                continue
            self.run_task(item, requested_by=who)

    # ------------------------------------------------------------ alerts / status
    def alert(self, key: str, msg: str) -> None:
        log("err", msg)
        if not self.cfg["alert_mail"] or self.simulate:
            return
        if time.time() - self.last_alert.get(key, 0) < self.cfg["alert_interval"]:
            return
        self.last_alert[key] = time.time()
        body = f"To: {self.cfg['alert_mail']}\nSubject: [pve-maint] {msg[:120]}\n\n{msg}\n"
        subprocess.run(["/usr/sbin/sendmail", "-t"], input=body, text=True, capture_output=True, timeout=30)

    def boot_id(self) -> str:
        if self.simulate:
            f = self.state_dir / f"sim-boot-id-{self.node}"
            if not f.exists():
                f.write_text(secrets.token_hex(16))
            return f.read_text().strip()
        return Path("/proc/sys/kernel/random/boot_id").read_text().strip()

    def publish(self, rollout_state: str = "") -> None:
        st = {"node": self.node, "agent_version": AGENT_VERSION, "ts": pm.now_iso(), "boot_id": self.boot_id(),
              "signed_manifest": bool(self.cfg["manifest_public_key"]) and not self.ext_errors,
              "kernel": os.uname().release, "extensions": len(self.extensions), "errors": self.ext_errors[:10],
              "checks": self.check_state, "collectors": self.collect_state, "tasks": self.task_state,
              "rollout_state": rollout_state, "busy": self.busy_with or "", "simulated": self.simulate}
        if self.ai_state:
            st["ai_setup"] = self.ai_state
        try:
            self.ledger.status_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            try:
                pm.write_json_atomic(self.ledger.status_dir / f"{self.node}.json", st, pm.STATUS_MAX_BYTES)
            except pm.Abort:
                for c in st["collectors"].values():
                    c.pop("summary", None)
                st["tasks"] = {k: dict(v, output="") for k, v in st["tasks"].items()}
                pm.write_json_atomic(self.ledger.status_dir / f"{self.node}.json", st, pm.STATUS_MAX_BYTES)
        except (OSError, pm.Abort) as e:  # e.g. no quorum -> /etc/pve read-only
            log("warn", f"cannot publish status: {e}")

    # ------------------------------------------------------------ rollout state machine
    def engine_cfg(self, opts: dict) -> dict:
        cfg = dict(pm.DEFAULTS)
        cfg.update(dry_run=self.simulate, assume_yes=True, reboot=opts["reboot"],
                   guest_action=opts["guest_action"], include_guests=opts["include_guests"],
                   require_all_online=not opts["allow_degraded"], allow_removals=opts["allow_removals"],
                   boot_timeout=opts["boot_timeout"], guest_shutdown_timeout=opts["guest_shutdown_timeout"],
                   ssh_timeout=self.cfg["ssh_timeout"], auto_resume=False)
        return cfg

    def actor(self) -> str:
        return f"agent:{self.node}" + ("(sim)" if self.simulate else "")

    def system_stopping(self) -> bool:
        """True while this node is already shutting down/rebooting (e.g. an operator ran
        `reboot` by hand). The agent must not race that shutdown or record failures it causes."""
        if self.simulate:
            return False
        r = subprocess.run(["systemctl", "is-system-running"], capture_output=True, text=True)
        return r.stdout.strip() == "stopping"

    def fail(self, reason: str, expect: tuple[str, ...], *, retry_verification=False) -> None:
        if self.system_stopping():
            log("warn", f"rollout: not recording failure ({reason}) - this node is shutting down")
            return
        self.alert(f"rollout:{self.node}", f"rollout: {self.node} FAILED - {reason}")
        try:
            pm.transition(self.ledger, self.node, expect, "failed", self.actor(), f"failed: {reason}",
                          set(self.members["nodelist"]), error=reason[:300],
                          **({"retry_verification": True} if retry_verification else {}))
        except pm.Abort as e:
            log("err", f"could not record failure: {e}")

    def signoff_checks(self) -> list[str]:
        problems = []
        for item in self.extensions.values():
            if item["kind"] == "check" and item["signoff"]:
                if not self.run_check(item):
                    problems.append(item["id"])
        return problems

    def watchdog(self, r: dict) -> None:
        """Mark OTHER nodes failed when they are stuck past their window and silent.
        A node that never comes back cannot report its own failure."""
        if r["status"] != "active":
            return
        opts = r["options"]
        limits = {"rebooting": opts["boot_timeout"] + WATCHDOG_GRACE,
                  "verifying": opts["verify_timeout"] + WATCHDOG_GRACE,
                  "upgrading": UPGRADE_LIMIT}
        online = {k: bool(v.get("online")) for k, v in self.members.get("nodelist", {}).items()}
        statuses = self.ledger.statuses()
        for n in r["order"]:
            ns = r["nodes"][n]
            if n == self.node or ns["state"] not in limits:
                continue
            stuck = pm.age_seconds(ns.get("since"))
            silent = (not online.get(n)) or pm.age_seconds(statuses.get(n, {}).get("ts")) > pm.HEARTBEAT_STALE
            if stuck > limits[ns["state"]] and silent:
                reason = (f"watchdog ({self.node}): {n} stuck in '{ns['state']}' for {int(stuck)}s "
                          f"(limit {limits[ns['state']]}s), {'offline in corosync' if not online.get(n) else 'agent silent'}")
                try:
                    pm.transition(self.ledger, n, (ns["state"],), "failed", self.actor(), reason,
                                  set(self.members["nodelist"]), error=reason[:300])
                    self.alert(f"watchdog:{n}", f"rollout: {reason} - rollout halted")
                except pm.Abort:
                    pass  # another agent recorded it first, or the node moved on

    def rollout_step(self) -> str:
        if not self.cfg["participate_in_rollouts"]:
            return ""
        if self.system_stopping():
            return "node-shutting-down"
        members = set(self.members["nodelist"])
        try:
            r = self.ledger.read_rollout(members)
        except pm.Abort as e:
            log("err", str(e))
            return "ledger-invalid"
        if not r:
            return ""
        self.watchdog(r)
        r = self.ledger.read_rollout(members)
        if not r or self.node not in r["nodes"]:
            return ""
        ns = r["nodes"][self.node]
        state = ns["state"]
        if r["status"] != "active" or state in pm.DONE_STATES + ("failed", "awaiting-signoff"):
            return state
        if self.cfg["manifest_public_key"] and self.ext_errors and state in ("pending", "upgrading"):
            self.fail("signed extension validation failed", (state,))
            return "failed"
        opts = r["options"]
        cfg = self.engine_cfg(opts)
        cluster = pm.discover()
        if self.simulate:  # act as the simulated node, but every change is a dry run
            for n in cluster.nodes.values():
                n.local = n.name == self.node and n.name == self.members["nodename"]
        runner = pm.Runner(cfg, cluster)
        me = cluster.nodes[self.node]
        tr = lambda exp, new, ev, **kw: pm.transition(self.ledger, self.node, exp, new, self.actor(), ev, members, **kw)

        if state == "pending":
            if not self.simulate and AI_POLICY.exists():
                unit = pm.sh(["systemctl", "show", "-p", "ActiveState", "--value", AI_UNIT], timeout=10)
                if unit.returncode or unit.stdout.strip() not in ("inactive", "failed"):
                    return "waiting for AI setup"
            if not pm.node_turn(r, self.node):
                return "waiting"
            prev = [n for n in r["order"][: r["order"].index(self.node)]]
            if prev:
                last = r["nodes"][prev[-1]]
                if pm.age_seconds(last.get("since")) < opts["settle_seconds"]:
                    return "settling"
            ok, why = pm.quorum_safe_without(cluster, self.node, cfg)
            if not ok:
                log("warn", f"rollout: {self.node} waiting - {why}")
                return "waiting: " + why
            tr(("pending",), "upgrading", f"turn started ({why})")
            state = "upgrading"
        if state == "upgrading":
            self.busy_with = "upgrade"
            self.publish("upgrading")
            phases = []
            if opts["upgrade"]:
                phases.extend(("before_upgrade", "after_upgrade"))
            if opts["reboot"] != "never":
                phases.extend(("before_reboot", "after_reboot"))
            try:
                if phases:
                    pm.maintenance(cfg, *phases, agent=True)
                ok = not opts["upgrade"] or pm.upgrade_node(cfg, runner, me)
            except pm.Abort as e:
                self.fail(str(e), ("upgrading",))
                return "failed"
            finally:
                self.busy_with = None
            if not ok:
                self.fail("package upgrade failed (see agent journal)", ("upgrading",))
                return "failed"
            facts = pm.node_facts(runner, me)
            need = opts["reboot"] == "always" or (opts["reboot"] == "if-needed" and facts["needs_reboot"])
            if self.simulate and opts["reboot"] != "never":
                need = True  # exercise the full path in simulation
            if not need:
                tr(("upgrading",), "verifying", "no reboot needed", expect_kernel=facts.get("kernel", ""))
                return "verifying"
            ha = pm.ha_sids()
            try:
                digest = pm.before_reboot(cfg, cluster, me)
                st = pm.evacuate(cfg, runner, me, ha)
            except pm.Abort as e:
                self.fail(f"pre-reboot step failed: {e}", ("upgrading",))
                return "failed"
            tr(("upgrading",), "rebooting", f"rebooting into {facts.get('newest')}",
               boot_id=self.boot_id(), expect_kernel=facts.get("newest", ""), maintenance_digest=digest,
               running_guests=st["running"], ha_maintenance=st["ha_maintenance"])
            # the ledger entry is committed (quorum-replicated) before the reboot is triggered
            if self.simulate:
                (self.state_dir / f"sim-boot-id-{self.node}").write_text(secrets.token_hex(16))
                log("notice", f"[sim] {self.node} rebooted")
            else:
                log("notice", f"rollout: rebooting {self.node} in 10s")
                subprocess.run(["systemd-run", "--on-active=10", "--unit=pve-maint-reboot",
                                "systemctl", "reboot"], capture_output=True)
            return "rebooting"
        if state == "rebooting":
            if self.boot_id() == ns.get("boot_id"):
                if pm.age_seconds(ns.get("since")) > opts["boot_timeout"] + 120:
                    self.fail("reboot was requested but this node never restarted", ("rebooting",))
                    return "failed"
                return "rebooting"
            tr(("rebooting",), "verifying", f"booted (boot id {self.boot_id()[:8]})")
            ns = dict(ns, state="verifying", since=pm.now_iso())
            state = "verifying"
        if state == "verifying":
            problems = ["signed extension validation failed"] if self.cfg["manifest_public_key"] and self.ext_errors else []
            expect = None if self.simulate else ns.get("expect_kernel") or None
            if not pm.node_healthy(runner, me, expect):
                problems.append("node not healthy (cluster services / quorum)")
            elif expect and os.uname().release != expect:
                problems.append(f"booted {os.uname().release}, expected {expect}")
            else:
                st = {"running": ns.get("running_guests", []), "migrated": [],
                      "ha_maintenance": ns.get("ha_maintenance", False)}
                pm.restore(cfg, runner, me, st)
                if not self.simulate:
                    status = {g["vmid"]: g["status"] for g in pm.guests_on(self.node)}
                    down = [g["vmid"] for g in st["running"] if status.get(g["vmid"]) != "running"]
                    if down and opts["guest_action"] != "leave":
                        problems.append(f"guests not running again: {down}")
                problems += [f"sign-off check failed: {c}" for c in self.signoff_checks()]
            if problems:
                if pm.age_seconds(ns.get("since")) > opts["verify_timeout"]:
                    self.fail("; ".join(problems), ("verifying",))
                    return "failed"
                log("warn", f"rollout: {self.node} verifying - {'; '.join(problems)}")
                return "verifying"
            if ns.get("boot_id"):
                try:
                    pm.maintenance(cfg, "after_reboot", node=me, expected=ns.get("maintenance_digest"))
                except pm.Abort as e:
                    self.fail(str(e), ("verifying",), retry_verification=True)
                    return "failed"
            if r["gate"] == "auto":
                tr(("verifying",), "signed-off", "all automatic checks passed", signed_off_by=self.actor())
                return "signed-off"
            tr(("verifying",), "awaiting-signoff", "automatic checks passed; waiting for operator sign-off")
            self.alert(f"rollout-wait:{self.node}",
                       f"rollout: {self.node} verified - run 'make rollout-signoff NODE={self.node}' to continue")
            return "awaiting-signoff"
        return state

    # ------------------------------------------------------------ main loop
    def maintain_ai(self):
        self.ai_state = {}
        if self.simulate or not AI_POLICY.exists():
            return
        if insecure(AI_POLICY) or self.ext_errors:
            self.ai_state = {"state":"blocked", "note":"check enrollment and extension integrity"}
            return
        try:
            state = json.loads(AI_STATE.read_text())
            if not isinstance(state, dict):
                raise ValueError("invalid AI status")
        except (OSError, ValueError):
            state = {}
        self.ai_state = state or {"state":"queued"}
        now = time.time()
        if (self.ledger.rollout_path.exists() or self.busy_with or self.stop
                or self.members.get("cluster", {}).get("quorate") != 1):
            return
        retry = state.get("retry", 0)
        if not isinstance(retry, (float, int)):
            retry = 0
        if state.get("state") in ("building", "verifying"):
            unit = pm.sh(["systemctl", "show", "-p", "ActiveState", "--value", AI_UNIT], timeout=10)
            if unit.stdout.strip() in ("failed", "inactive"):
                retry = 0
        if now < max(self.ai_next, retry):
            return
        self.ai_next = now + 60
        r = pm.sh(["systemctl", "start", "--no-block", AI_UNIT], timeout=10)
        if r.returncode:
            self.ai_state = {"state":"failed", "note":"unable to start " + AI_UNIT}
            log("err", f"{AI_UNIT}: {r.stderr.strip()[:180]}")

    def tick(self) -> None:
        try:
            self.members = pm.read_members()
        except pm.Abort as e:
            log("warn", f"membership unavailable: {e}")
        self.maybe_reload()
        self.run_due()
        try:
            self.serve_requests()
        except OSError as e:
            log("warn", f"requests: {e}")
        try:
            self.maintain_ai()
        except Exception as exc:
            self.ai_state = {"state":"failed", "note":"see agent journal"}
            log("err", f"AI maintenance: {exc!r}")
        state = ""
        try:
            state = self.rollout_step()
        except pm.Abort as e:
            log("err", f"rollout: {e}")
        except Exception as e:
            log("err", f"rollout step crashed: {e!r}")
        self.publish(state)

    def run(self, once: bool = False) -> None:
        signal.signal(signal.SIGTERM, lambda *_: setattr(self, "stop", True))
        log("notice", f"pve-maint-agent {AGENT_VERSION} on {self.node}"
                      f"{' [SIMULATION: all changes are dry runs]' if self.simulate else ''}")
        while not self.stop:
            self.tick()
            if once:
                return
            for _ in range(self.cfg["tick_seconds"]):
                if self.stop:
                    break
                time.sleep(1)
        log("notice", "stopping")


def load_config(path: Path) -> dict:
    cfg = dict(AGENT_DEFAULTS)
    if path.exists():
        why = insecure(path)
        if why:
            raise pm.Abort(f"config rejected: {why}")
        doc = tomllib.loads(path.read_text())
        unknown = set(doc) - set(AGENT_DEFAULTS)
        if unknown:
            raise pm.Abort(f"{path}: unknown setting(s) {sorted(unknown)}")
        for k, v in doc.items():
            if type(v) is not type(AGENT_DEFAULTS[k]):
                raise pm.Abort(f"{path}: '{k}' must be {type(AGENT_DEFAULTS[k]).__name__}")
            cfg[k] = v
    if cfg["manifest_public_key"] and (not cfg["require_manifest"] or not Path(cfg["manifest_public_key"]).is_absolute()):
        raise pm.Abort("signed mode requires require_manifest=true and an absolute public key path")
    if cfg["tick_seconds"] < 5:
        raise pm.Abort("tick_seconds must be >= 5")
    return cfg


def write_manifest(cfg: dict) -> int:
    if cfg["manifest_public_key"]:
        raise pm.Abort("signed mode requires a new signed manifest from the signing host")
    d = Path(cfg["extension_dir"])
    why = insecure(d, "dir")
    if why:
        raise pm.Abort(why)
    lines = []
    for f in sorted(d.glob("*.toml")):
        why = insecure(f)
        if why:
            raise pm.Abort(f"not adding {f.name}: {why}")
        lines.append(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}")
        print(lines[-1])
    mf = d / "MANIFEST.sha256"
    fd = os.open(mf.with_suffix(".tmp"), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write("\n".join(lines) + ("\n" if lines else ""))
    os.replace(mf.with_suffix(".tmp"), mf)
    print(f"wrote {mf} ({len(lines)} file(s)); review each file before trusting it")
    return 0


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="pve-maint-agent", description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=["run", "validate", "manifest", "version"])
    ap.add_argument("--config", default=str(DEFAULT_CONFIG))
    ap.add_argument("--once", action="store_true", help="run a single tick and exit")
    ap.add_argument("--file", help="validate: check this one file's contents (manifest not required)")
    ap.add_argument("--simulate", action="store_true", help="every change is a dry run; reboots are simulated")
    ap.add_argument("--node", help="act as this node (only with --simulate)")
    args = ap.parse_args(argv)
    if args.command == "version":
        print(AGENT_VERSION)
        return 0
    if os.geteuid() != 0:
        print("must run as root", file=sys.stderr)
        return 2
    try:
        if args.node and not args.simulate:
            raise pm.Abort("--node is only allowed together with --simulate")
        cfg = load_config(Path(args.config))
        if args.command == "manifest":
            return write_manifest(cfg)
        agent = None
        for attempt in range(60):  # at boot, pmxcfs/corosync may not have membership yet
            try:
                agent = Agent(cfg, simulate=args.simulate, node_name=args.node)
                break
            except pm.Abort as e:
                if args.command != "run" or attempt == 59 or "not a cluster member" not in str(e) and "members" not in str(e):
                    raise
                log("warn", f"{e}; waiting for cluster membership (attempt {attempt + 1}/60)")
                time.sleep(10)
        if args.command == "validate" and args.file:
            if cfg["manifest_public_key"]:
                raise pm.Abort("signed mode requires a complete signed extension set")
            agent.load_extensions()
            errs = agent.check_file(Path(args.file))
            for e in errs:
                print(f"FAIL {e}")
            if not errs:
                print(f"OK   {Path(args.file).name}: valid")
            return 1 if errs else 0
        if args.command == "validate":
            agent.load_extensions()
            for k, v in sorted(agent.extensions.items()):
                print(f"OK   {k:<40} sandbox={v['sandbox']:<8} interval={v['interval']:<5} {v['source']}")
            for e in agent.ext_errors:
                print(f"FAIL {e}")
            return 1 if agent.ext_errors else 0
        agent.run(once=args.once)
        return 0
    except pm.Abort as e:
        log("err", str(e))
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
