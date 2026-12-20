"""Local, opt-in maintenance gates. Never execute commands from the rollout ledger."""
from __future__ import annotations

import hashlib
import re
import secrets
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

CONFIG = Path("/etc/pve-maint/maintenance.yml")
SCRIPTS = Path("/usr/local/lib/pve-maint/hooks")
PROFILES = CONFIG.parent / "kubeconfigs"
KUBECTL = (Path("/usr/bin/kubectl"), Path("/usr/local/bin/kubectl"))
PHASES = ("before_upgrade", "after_upgrade", "before_reboot", "after_reboot")
SCHEMA = {
    "kubernetes_ready": {"kubeconfig"},
    "script": {"script", "sha256"},
    "vm_chat_review": {"provider", "template", "guest_sha256"},
}
NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,62}")
DIGEST = re.compile(r"[0-9a-f]{64}")
# Only ordinary ASCII scalar tokens are legal. No YAML tags, aliases, flow
# collections, multiline scalars, implicit conversions or general-purpose loader.
FIELD = re.compile(r"""(  - |    )([a-z][a-z0-9_]*): +(['"]?)([a-zA-Z0-9][a-zA-Z0-9_.-]*)\3""")


class Refused(Exception):
    """Only fixed diagnostics and validated hook names are suitable for logs."""


def _require(ok, message):
    if not ok:
        raise Refused(message)


@dataclass(frozen=True)
class Hook:
    id: str
    phase: str
    kind: str
    timeout: int
    options: dict


def _hook(entry):
    ident, phase, kind = (entry.get(k, "") for k in ("id", "phase", "type"))
    _require(NAME.fullmatch(ident), "invalid or missing maintenance hook id")
    _require(phase in PHASES and kind in SCHEMA, f"{ident} needs a supported phase and type")
    options = {k: v for k, v in entry.items() if k not in ("id", "phase", "type", "timeout")}
    _require(set(options) == SCHEMA[kind], f"{ident} expects only {', '.join(sorted(SCHEMA[kind]))}")
    seconds = entry.get("timeout", "300" if kind == "vm_chat_review" else "60")
    _require(re.fullmatch("[1-9][0-9]{0,2}", seconds) and int(seconds) <= 600,
             f"{ident} timeout must be 1..600 seconds")
    if kind == "vm_chat_review":
        _require(phase == "before_upgrade" and options["provider"] in ("codex", "claude")
                 and DIGEST.fullmatch(options["guest_sha256"])
                 and re.fullmatch("[1-9][0-9]{2,8}", options["template"]),
                 f"{ident} requires before_upgrade, a supported provider, guest_sha256 and template ID")
        options["template"] = int(options["template"])
    elif kind == "script":
        _require(NAME.fullmatch(options["script"]) and DIGEST.fullmatch(options["sha256"]),
                 f"{ident} requires a script basename and lowercase SHA-256")
    else:
        _require(NAME.fullmatch(options["kubeconfig"]), f"{ident} requires a kubeconfig basename")
    return Hook(ident, phase, kind, int(seconds), options)


def parse(data: bytes) -> tuple[Hook, ...]:
    """Bounded YAML profile documented in docs/MAINTENANCE.md."""
    _require(len(data) <= 32768, "maintenance.yml exceeds 32 KiB")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Refused("maintenance.yml must be UTF-8") from None
    entries = []
    headers = iter(("version: 1", "hooks:"))
    for number, raw in enumerate(text.split("\n"), 1):
        issue = f"unsupported maintenance.yml syntax on line {number}"
        body, comment, _ = raw.removesuffix("\r").partition("#")
        _require(not comment or not body or body.endswith(" "), issue)
        line = body.rstrip(" ")
        if not line:
            continue
        header = next(headers, None)
        if header:
            _require(line == header, issue)
            continue
        match = FIELD.fullmatch(line)
        _require(match is not None, issue)
        indent, key, _, value = match.groups()
        if indent == "  - ":
            _require(len(entries) < 32, "maintenance.yml permits at most 32 hooks")
            entries.append({})
        _require(entries and key not in entries[-1], issue)
        entries[-1][key] = value
    _require(entries, "maintenance.yml needs version 1 and a nonempty hooks list")
    hooks = tuple(map(_hook, entries))
    _require(len({h.id for h in hooks}) == len(hooks), "duplicate maintenance hook id")
    _require(sum(h.kind == "vm_chat_review" for h in hooks) <= 1, "choose one VM Chat review per upgrade")
    return hooks


def _protected(path, *, executable=False):
    """Check the complete chain before reading a private file or using an executable."""
    for parent in path.parents:
        st = parent.lstat()
        _require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
                 "untrusted parent of a maintenance file")
        if executable:
            _require(st.st_mode & 0o001, "sandbox cannot traverse executable path")
    st = path.lstat()
    modes = (0o755, 0o555) if executable else (0o600, 0o400)
    _require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) in modes
             and st.st_nlink == 1 and st.st_size > 0,
             "maintenance files must be root-owned regular files without links, private or executable as documented")
    return st.st_size


def _assets(hook):
    if hook.kind == "vm_chat_review":
        import pvem_maintenance_review as vm
        _require(vm.preflight(**hook.options), "VM Chat prerequisites are unavailable")
        return
    if hook.kind == "script":
        path = SCRIPTS / hook.options["script"]
        _require(_protected(path, executable=True) <= 1024 * 1024, "script exceeds 1 MiB")
        _require(hashlib.sha256(path.read_bytes()).hexdigest() == hook.options["sha256"],
                 "script digest changed")
        return path
    profile = PROFILES / hook.options["kubeconfig"]
    _require(_protected(profile) <= 1024 * 1024, "kubeconfig exceeds 1 MiB")
    for path in KUBECTL:
        try:
            _protected(path, executable=True)
        except FileNotFoundError:
            continue
        return path
    raise Refused("kubectl is unavailable")


def _sandbox(hook, node, path):
    """Run in a transient unprivileged service with no inherited console or provider output."""
    unit = f"pve-maint-hook-{secrets.token_hex(8)}.service"
    props = ["DynamicUser=yes", "NoNewPrivileges=yes", "PrivateTmp=yes", "PrivateDevices=yes",
             "ProtectSystem=strict", "ProtectHome=yes", "ProtectKernelTunables=yes",
             "ProtectControlGroups=yes", "RestrictNamespaces=yes", "CapabilityBoundingSet=",
             "TasksMax=32", "MemoryMax=256M", "TimeoutStopSec=5", f"RuntimeMaxSec={hook.timeout}"]
    if hook.kind == "script":
        props.extend(["PrivateNetwork=yes", "RestrictAddressFamilies=AF_UNIX"])
        args = [str(path), node, hook.phase]
    else:
        props.extend(["RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
                      f"LoadCredential=kubeconfig:{PROFILES / hook.options['kubeconfig']}"])
        args = [str(path), f"--kubeconfig=/run/credentials/{unit}/kubeconfig", "--cache-dir=/tmp/cache",
                "wait", "--for=condition=Ready", "nodes", "--all", f"--timeout={hook.timeout}s"]
    argv = ["/usr/bin/systemd-run", "--quiet", "--wait", "--collect", "--pipe",
            "--service-type=exec", f"--unit={unit}"]
    for prop in props:
        argv.extend(["-p", prop])
    io = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        result = subprocess.run([*argv, "--", *args], timeout=hook.timeout + 10, **io)
    except (subprocess.TimeoutExpired, KeyboardInterrupt):
        # RuntimeMaxSec remains in force if the system bus is unavailable.
        try:
            subprocess.run(["/usr/bin/systemctl", "stop", unit], timeout=10, **io)
        except (OSError, subprocess.TimeoutExpired):
            pass
        raise
    _require(result.returncode == 0, f"check failed or timed out (exit {result.returncode})")


@dataclass(frozen=True)
class Plan:
    hooks: tuple[Hook, ...]
    digest: str

    def prepare(self, phases, log, *, dry=False, agent=False, validating=False):
        for phase in PHASES:
            if phase not in phases:
                continue
            for h in self.hooks:
                if phase != h.phase:
                    continue
                label = f"{phase} {h.id} ({h.kind}, {h.timeout}s)"
                log.info(("[dry-run] would require " if dry else "Required check ") + label)
                if not dry:
                    _require(not (agent and h.kind == "vm_chat_review"),
                             f"{label} needs an interactive upgrade on a private console")
                    _checked_asset(h, label)
                    if h.kind == "vm_chat_review" and not validating:
                        import pvem_maintenance_review as vm
                        _require(vm.console_available(), f"{label} needs a private local console")

    def run(self, phase, node, log, *, dry=False, simulation=None):
        if dry:
            return
        _require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}", node), "invalid maintenance target")
        for h in self.hooks:
            if h.phase != phase:
                continue
            label = f"{node} {phase} {h.id}"
            if h.kind == "vm_chat_review" and simulation is None:
                log.info(f"{label} skipped (no host packages to install)")
                continue
            log.info(f"{label} started")
            path = _checked_asset(h, label)
            try:
                if h.kind == "vm_chat_review":
                    import pvem_maintenance_review as vm
                    _require(vm.review(node=node, simulation=simulation, timeout=h.timeout, **h.options),
                             "review not approved")
                else:
                    _sandbox(h, node, path)
            except Refused as exc:
                raise Refused(f"{label} blocked maintenance: {exc}") from None
            except Exception:
                raise Refused(f"{label} could not complete, maintenance blocked") from None
            log.ok(f"{label} passed")


def _checked_asset(h, label):
    try:
        return _assets(h)
    except Refused as exc:
        raise Refused(f"{label} unavailable: {exc}") from None
    except Exception:
        raise Refused(f"{label} unavailable, check local prerequisites and permissions") from None


def load() -> Plan:
    try:
        try:
            CONFIG.lstat()
        except FileNotFoundError:
            return Plan((), "")
        _require(_protected(CONFIG) <= 32768, "maintenance.yml exceeds 32 KiB")
        data = CONFIG.read_bytes()
    except OSError:
        raise Refused("cannot read protected maintenance.yml") from None
    return Plan(parse(data), hashlib.sha256(data).hexdigest())
