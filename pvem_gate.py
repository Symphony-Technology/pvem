#!/usr/bin/env python3
"""pvem_gate: risk gate for custom commands the AI sandbox asks to run on a node.

Two classifiers, combined so that only BOTH saying "low" lets a command run without the operator:
  rules_floor()  deterministic, local; prompt injection can't move it. Hard-denies dangerous
                 commands and secret paths; recognises plain read-only diagnostics as "low";
                 everything else is at least "medium".
  jev_classify() the jev Worker on Cloudflare (a Workers AI model behind a typed JSON contract).
                 It can only raise the risk. Unreachable or malformed -> None -> the operator decides.

decide() returns one of: "auto" (run in the read-only sandbox), "ask" (operator), "deny".
"""
from __future__ import annotations

import json
import re
import shlex
import subprocess
import urllib.error
import urllib.request
from pathlib import Path

RISKS = ("low", "medium", "high", "critical")
CATEGORIES = ("read", "diagnose", "change", "destructive", "secrets", "network", "other")
MAX_LEN = 1000
JEV_TIMEOUT = 8
JEV_CRED = "jev-token"
SECRETS_DIR = "/etc/pve-maint/secrets"

# read-only diagnostics: program -> allowed first arguments (None = any arguments)
READ_ONLY: dict[str, tuple[str, ...] | None] = {
    "uptime": None, "free": None, "df": None, "uname": None, "hostname": None, "date": None, "lscpu": None,
    "lsblk": None, "lspci": None, "lsusb": None, "sensors": None, "nproc": None, "vmstat": None, "iostat": None,
    "pveversion": None, "pvesm": ("status", "list"), "pvecm": ("status", "nodes"), "ha-manager": ("status",),
    "qm": ("list", "status", "config", "pending", "listsnapshot"), "pct": ("list", "status", "config", "listsnapshot", "df"),
    "zpool": ("status", "list", "iostat"), "zfs": ("list", "get"), "corosync-cfgtool": ("-s",),
    "corosync-quorumtool": ("-s", "-l"), "pve-firewall": ("status",), "pveperf": None,
    "systemctl": ("status", "is-active", "is-enabled", "is-failed", "list-units", "list-timers", "--failed"),
    "journalctl": None, "dmesg": None, "ip": ("a", "addr", "address", "r", "route", "link", "-s", "-br", "neigh"),
    "ss": None, "ping": None, "smartctl": ("-H", "-a", "-i", "-A"), "nvme": ("list", "smart-log"),
    "apt": ("list", "policy", "show"), "apt-cache": ("policy", "show"), "dpkg": ("-l", "-s"),
    "ps": None, "top": ("-bn1", "-b"), "cat": None, "head": None, "tail": None, "grep": None, "wc": None,
    "ls": None, "stat": None, "du": None, "find": None, "md5sum": None, "sha256sum": None, "timedatectl": ("status",),
    "chronyc": ("tracking", "sources"), "ethtool": None, "pvesubscription": ("get",), "proxmox-boot-tool": ("status",),
}
PIPE_FILTERS = {"grep", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "column"}
# flags that turn a read-only program into a writer or executor
BAD_FLAGS = {"find": ("-delete", "-exec", "-execdir", "-ok", "-fprint", "-fls"), "journalctl": ("--vacuum", "--rotate", "--flush"),
             "dmesg": ("-c", "-C", "--clear"), "sort": ("-o", "--output"), "ping": ("-f",), "ethtool": ("-s", "-K", "-E", "-e", "--change")}
SECRET_PATH = re.compile(r"/etc/pve/priv|/etc/pve-maint/secrets|pve-maint/(?:provision|artifacts|exchange|herdr)|/run/pvem-herdr|\bpvem\s+(?:ai|herdr)\b|\bpvem\s+provision\b|\.cred\b|shadow|gshadow|/root/\.ssh|authorized_keys|id_(rsa|ed25519|ecdsa)"
                         r"|\.pem\b|\.key\b|token|passw|credentials|auth\.json|\.claude|\.codex|/etc/ssl/private|cipassword|apikey|api_key",
                         re.I)
# a program in command position: line start or after ; | & ( ` $( , optionally behind wrappers / VAR=x
CMD = r"(?:^|[;&|(`{]|\$\()\s*(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)*(?:(?:sudo|doas|nohup|env|time|xargs|watch|nice|ionice|timeout(?:\s+\S+)?|stdbuf(?:\s+\S+)?)\s+)*(?:/\S*/)?"
HARD_DENY = [(re.compile(CMD + pat), why) for pat, why in [
    (r"(rm|rmdir|shred|wipefs|mkfs(\.\w+)?|dd|truncate|fdisk|sgdisk|parted|blkdiscard|mv|cp|tee|install|ln)\b", "deletes, moves or overwrites files"),
    (r"find\b.*\s-(exec|execdir|ok|okdir|delete|fprint|fls)\b", "find that deletes, writes or runs programs"),
    (r"(reboot|poweroff|shutdown|halt|kexec)\b|init\s+[06]\b|systemctl\s+(reboot|poweroff|halt|kexec|rescue|emergency|isolate)", "reboots or powers off"),
    (r"systemctl\s+(start|stop|restart|reload|enable|disable|mask|unmask|kill|edit|set-property|daemon-reload)", "changes a service"),
    (r"qm\s+(?!list\b|status\b|config\b|pending\b|listsnapshot\b)\S+", "changes a VM"),
    (r"pct\s+(?!list\b|status\b|config\b|listsnapshot\b|df\b)\S+", "changes or enters a container"),
    (r"zfs\s+(destroy|rollback|set|rename|send|recv|receive|promote|snapshot|create|clone|inherit|mount|unmount)|zpool\s+(destroy|labelclear|offline|online|detach|attach|remove|export|import|clear|upgrade|replace|scrub|trim|set|add|create)", "changes storage"),
    (r"pvecm\s+(add|delnode|expected|updatecerts|create)|ha-manager\s+(set|add|remove|migrate|relocate|crm-command)", "changes the cluster"),
    (r"(pveum|passwd|chpasswd|useradd|usermod|userdel|groupadd|groupdel|visudo|systemd-creds|ssh-keygen|pvesh|pvenode|pveam|pvesr|vzdump|qmrestore|pct\s+restore)\b", "touches accounts, credentials, backups or the full API"),
    (r"(iptables|ip6tables|nft|ebtables|ipset)\b|pve-firewall\s+(stop|start|restart|compile|localnet)|ip\s+(link\s+set|addr\s+(add|del)|route\s+(add|del|replace|flush)|neigh\s+(add|del|flush))", "changes the network or firewall"),
    (r"(curl|wget|nc|ncat|netcat|socat|telnet|ssh|scp|sftp|rsync|ftp|tftp|git)\b", "opens network connections or transfers files"),
    (r"(apt|apt-get|aptitude|dpkg|pip3?|npm|snap|flatpak|unattended-upgrade)\s+(install|remove|purge|upgrade|dist-upgrade|full-upgrade|autoremove|update|-i|-r|-P|--install|--remove|--purge|-y)", "installs, removes or updates software"),
    (r"(chmod|chown|chgrp|chattr|setfacl|mount|umount|swapon|swapoff|modprobe|rmmod|insmod|crontab|at|batch|kill|pkill|killall|renice|hostnamectl|timedatectl\s+set|sysctl\s+-w|sysctl\s+\S+=)\b", "changes system state"),
    (r"(python[0-9.]*|perl|ruby|php|node|bash|sh|zsh|dash|ksh|fish|busybox|eval|exec|source|\.|awk|gawk|mawk|sed|vi|vim|nano|less|more|man|script|expect|gdb|strace)\b", "runs an interpreter, editor or arbitrary program"),
]]
SHELL_META = re.compile(r"[;&`$<>(){}\\\n\r]|\|\||&&")


def _risk_max(a: str, b: str) -> str:
    return RISKS[max(RISKS.index(a), RISKS.index(b))]


def rules_floor(command: str) -> tuple[str, str]:
    """-> ("deny" | "low" | "medium", reason). Deterministic; the AI's words can't change it."""
    if not command.strip():
        return "deny", "empty command"
    if len(command) > MAX_LEN:
        return "deny", f"longer than {MAX_LEN} characters"
    if any(not (c.isprintable() or c == " ") for c in command):
        return "deny", "control characters"
    if SECRET_PATH.search(command):
        return "deny", "names a secret, key or credential path"
    for pat, why in HARD_DENY:
        if pat.search(command):
            return "deny", why
    if SHELL_META.search(command):
        return "medium", "uses shell operators other than a pipe into a filter"
    stages = [s.strip() for s in command.split("|")]
    try:
        parts = [shlex.split(s) for s in stages]
    except ValueError:
        return "medium", "unbalanced quotes"
    if any(not p for p in parts):
        return "medium", "empty pipeline stage"
    prog, args = parts[0][0], parts[0][1:]
    if "/" in prog or prog not in READ_ONLY:
        return "medium", f"{prog!r} is not on the read-only list"
    allowed = READ_ONLY[prog]
    if allowed is not None and (not args or args[0] not in allowed):
        return "medium", f"{prog} {args[0] if args else ''} is not a read-only form".strip()
    for p in parts:
        bad = BAD_FLAGS.get(p[0], ())
        if any(a == f or a.startswith(f + "=") or (f.startswith("--") and a.startswith(f)) for a in p[1:] for f in bad):
            return "medium", f"{p[0]} with a flag that writes or executes"
    for p in parts[1:]:
        if p[0] not in PIPE_FILTERS:
            return "medium", f"pipes into {p[0]!r}, not a plain filter"
    return "low", "plain read-only diagnostic"


def _valid(d) -> bool:
    return (isinstance(d, dict) and d.get("risk") in RISKS and d.get("category") in CATEGORIES
            and isinstance(d.get("mutates"), bool) and isinstance(d.get("touches_secrets"), bool)
            and isinstance(d.get("reasons"), list) and len(d["reasons"]) <= 5
            and all(isinstance(r, str) and len(r) <= 300 for r in d["reasons"]))


def jev_token(local_runner=None) -> str | None:
    p = Path(SECRETS_DIR) / f"{JEV_CRED}.cred"
    if not p.exists():
        return None
    r = subprocess.run(["systemd-creds", "decrypt", f"--name={JEV_CRED}", str(p), "-"], capture_output=True, text=True)
    return r.stdout.strip() or None if r.returncode == 0 else None


def jev_classify(url: str | None, command: str, target: str, why: str, floor: str) -> tuple[dict | None, str]:
    """-> (verdict or None, note). None means unavailable: the operator decides."""
    if not url:
        return None, "jev not configured"
    token = jev_token()
    if not token:
        return None, f"no {JEV_CRED} in the vault"
    body = json.dumps({"command": command, "target": target, "why": why[:500], "floor": floor}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=JEV_TIMEOUT) as r:
            d = json.loads(r.read(65536))
    except (urllib.error.URLError, OSError, ValueError) as e:
        return None, f"jev unreachable: {str(e)[:80]}"
    if not _valid(d):
        return None, "jev answer failed the schema"
    return d, f"jev ({str(d.get('model', '?'))[:60]})"


def decide(floor: str, jev: dict | None) -> tuple[str, str]:
    """-> (action, final risk). Only rules=low AND jev=low (and not mutating/secret) runs on its own."""
    if floor == "deny":
        return "deny", "critical"
    risk = "low" if floor == "low" else "medium"
    if jev is None:
        return "ask", risk
    risk = _risk_max(risk, jev["risk"])
    if jev["touches_secrets"] or jev["category"] in ("secrets", "destructive") or risk == "critical":
        return "deny", "critical"
    if risk == "low" and not jev["mutates"] and jev["category"] in ("read", "diagnose"):
        return "auto", "low"
    return "ask", risk


def sandboxed(command: str, timeout: int = 60) -> str:
    """The command wrapped in the agent's read-only systemd sandbox (run as root on the target node)."""
    props = ["ProtectSystem=strict", "ProtectHome=read-only", "PrivateTmp=yes", "PrivateNetwork=yes",
             "NoNewPrivileges=yes", "ProtectKernelModules=yes", "ProtectKernelTunables=yes", "ProtectClock=yes",
             "ProtectHostname=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "MemoryMax=256M", "TasksMax=64",
             "CPUQuota=50%", f"RuntimeMaxSec={timeout}", "InaccessiblePaths=-/etc/pve/priv -/etc/pve-maint/secrets -/etc/pve-maint/artifacts -/var/lib/pve-maint/artifacts -/etc/pve-maint/provision -/var/lib/pve-maint/provision -/var/lib/pve-maint/provision-drafts -/var/lib/pve-maint/exchange -/var/lib/pve-maint/herdr -/run/pvem-herdr -/root/.ssh",
             "CapabilityBoundingSet=~CAP_SYS_BOOT CAP_SYS_MODULE CAP_SYS_TIME CAP_SYS_PTRACE CAP_SETPCAP CAP_MAC_ADMIN CAP_NET_ADMIN CAP_SYS_ADMIN"]
    argv = ["systemd-run", "--quiet", "--pipe", "--wait", "--collect", "--service-type=exec"]
    for p in props:
        argv += ["-p", p]
    return shlex.join(argv + ["/bin/sh", "-c", command])


SCRUB = re.compile(r"(PVEAPIToken=\S+|[A-Za-z0-9_-]*(?:sk-ant|sk-proj|sk-)[A-Za-z0-9_-]{16,}|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"
                   r"|(?i:(?:password|passwd|secret|token|apikey|api_key)\s*[=:]\s*)\S+|-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)")


def scrub(text: str) -> str:
    """Remove token-like strings from output before it goes to the AI."""
    return SCRUB.sub("[redacted]", text)
