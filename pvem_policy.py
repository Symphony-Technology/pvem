#!/usr/bin/python3 -IB
"""Agent-side feature policies: what an operator, a config file or a remote request may choose.

Two root-owned TOML layers (see docs/POLICY.md):

  /etc/pve/priv/pve-maint/policy.toml   cluster-wide: replicated by pmxcfs, root-only, read-only without quorum
  /etc/pve-maint/policy.toml            this node only: can narrow the cluster policy, never widen it

With neither file present every feature behaves exactly as before policies existed.
A file that exists but is unsafe or invalid fails closed: the features it governs refuse to start.

  pvem_policy.py show [--json]       effective policy and where each value came from
  pvem_policy.py check [FILE]        validate a file (default: both layers) without changing anything
  pvem_policy.py edit [--node]       edit in $VISUAL/$EDITOR (nano, then vi); validated before it is installed
"""
import argparse
import hashlib
import io
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import tomllib
from contextlib import nullcontext
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
CLUSTER_POLICY = Path("/etc/pve/priv/pve-maint/policy.toml")
NODE_POLICY = Path("/etc/pve-maint/policy.toml")
AUDIT_LOG = Path("/var/log/pve-maint/policy.log")
LIMIT = 65536
VERSION = 1

# Feature sections that are reserved for later slices. A file that sets them is rejected,
# so nobody mistakes an unenforced section for an enforced one.
RESERVED = {"maintenance", "updates", "crescendo"}


class PolicyError(Exception):
    """A policy file is unsafe or invalid, or a request exceeds the effective policy."""


@dataclass(frozen=True)
class Setting:
    kind: str                       # "choice": one value, "set": a subset of the domain
    domain: tuple
    default: object                 # value with no policy file
    default_allowed: tuple          # what may be chosen with no policy file
    summary: str


SCHEMA = {
    "ai_sandbox": {
        "permission_mode": Setting(
            "choice", ("manual", "bypass"), "manual", ("manual",),
            "how the AI tools in the sandbox VM handle their own tool permissions: manual asks before "
            "each file edit or command (Claude Code default mode, Codex untrusted); bypass runs them "
            "without asking (Claude Code bypassPermissions, Codex never). Cluster changes always go "
            "through the pvem approval gate either way"),
        "tools": Setting(
            "set", ("claude", "codex"), ("claude", "codex"), ("claude", "codex"),
            "which AI tools may start a sandbox session, locally or from a Crescendo request; [] disables the sandbox"),
    },
}

# Values that loosen a feature compared with the built-in behaviour. Shown in `pvem policy` output.
LOOSER = {("ai_sandbox", "permission_mode"): {"bypass"}}


@dataclass
class Effective:
    feature: str
    name: str
    value: object
    allowed: tuple
    locked: bool = False
    sources: list = field(default_factory=list)       # human-readable "where it came from"
    reason: str = ""
    error: str = ""

    def as_dict(self) -> dict:
        v = list(self.value) if isinstance(self.value, tuple) else self.value
        return {"value": v, "allowed": list(self.allowed), "locked": self.locked,
                "sources": self.sources, "reason": self.reason, "error": self.error}


# ------------------------------------------------------------------ reading and validation
def unsafe(path: Path) -> str | None:
    """Why `path` cannot be trusted as root policy, or None. Regular file, one link, not a symlink,
    root-owned and not group/world-writable, and the same for every parent directory."""
    try:
        st = path.lstat()
    except FileNotFoundError:
        return None
    except PermissionError:
        return f"{path}: permission denied (policies are readable by root only)"
    if stat.S_ISLNK(st.st_mode):
        return f"{path} is a symlink"
    if not stat.S_ISREG(st.st_mode):
        return f"{path} is not a regular file"
    if st.st_nlink != 1:
        return f"{path} has more than one hard link"
    if st.st_size > LIMIT:
        return f"{path} is larger than {LIMIT} bytes"
    for p in (path, *path.parents):
        s = os.stat(p)
        if s.st_uid != 0:
            return f"{p} is not owned by root"
        if s.st_mode & 0o022:
            return f"{p} is writable by group or others"
    return None


def read_bytes(path: Path) -> bytes | None:
    """The file's bytes, None when it does not exist. Raises PolicyError when it is unsafe."""
    why = unsafe(path)
    if why:
        raise PolicyError(why)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as e:
        raise PolicyError(f"cannot read {path}: {e.strerror}") from None
    with os.fdopen(fd, "rb") as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise PolicyError(f"{path} is larger than {LIMIT} bytes")
    return data


def _list(v, what):
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v) or len(set(v)) != len(v):
        raise PolicyError(f"{what} must be a list of distinct strings")
    return v


def parse(text: str, where: str = "policy") -> dict:
    """Validate one layer. Returns {feature: {setting: {"value"?, "allowed"?, "locked", "reason"}}}."""
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise PolicyError(f"{where}: not valid TOML: {e}") from None
    if data.get("version") != VERSION:
        raise PolicyError(f"{where}: needs version = {VERSION} at the top")
    out = {}
    for feature, body in data.items():
        if feature == "version":
            continue
        if feature in RESERVED:
            raise PolicyError(f"{where}: [{feature}] is reserved for a later release and is not enforced yet; remove it")
        if feature not in SCHEMA:
            raise PolicyError(f"{where}: unknown section [{feature}] (known: {', '.join(SCHEMA)})")
        if not isinstance(body, dict):
            raise PolicyError(f"{where}: {feature} must be a section")
        out[feature] = {}
        for name, raw in body.items():
            s = SCHEMA[feature].get(name)
            key = f"{feature}.{name}"
            if s is None:
                raise PolicyError(f"{where}: unknown setting {key} (known: {', '.join(SCHEMA[feature])})")
            rule = raw if isinstance(raw, dict) else {"value": raw}
            extra = set(rule) - {"value", "allowed", "locked", "reason"}
            if extra:
                raise PolicyError(f"{where}: {key}: unknown key {', '.join(sorted(extra))}")
            if not isinstance(rule.get("locked", False), bool):
                raise PolicyError(f"{where}: {key}.locked must be true or false")
            if not isinstance(rule.get("reason", ""), str) or len(rule.get("reason", "")) > 200:
                raise PolicyError(f"{where}: {key}.reason must be text of at most 200 characters")
            r = {"locked": rule.get("locked", False), "reason": rule.get("reason", "")}
            if s.kind == "choice":
                if "value" in rule:
                    if rule["value"] not in s.domain:
                        raise PolicyError(f"{where}: {key} = {rule['value']!r}: use one of {', '.join(s.domain)}")
                    r["value"] = rule["value"]
                if "allowed" in rule:
                    allowed = _list(rule["allowed"], f"{where}: {key}.allowed")
                    bad = [a for a in allowed if a not in s.domain]
                    if bad or not allowed:
                        raise PolicyError(f"{where}: {key}.allowed: use a non-empty list of {', '.join(s.domain)}")
                    if "value" in r and r["value"] not in allowed:
                        raise PolicyError(f"{where}: {key}: value {r['value']!r} is not in allowed")
                    r["allowed"] = tuple(a for a in s.domain if a in allowed)
                if r["locked"] and "value" not in r:
                    raise PolicyError(f"{where}: {key}: locked needs a value")
                if "value" not in r and "allowed" not in r:
                    raise PolicyError(f"{where}: {key}: set value, allowed or both")
            else:
                if "allowed" in rule:
                    raise PolicyError(f"{where}: {key}: give the list as value (allowed is for single choices)")
                if "value" not in rule:
                    raise PolicyError(f"{where}: {key}: needs a value list")
                values = _list(rule["value"], f"{where}: {key}")
                bad = [v for v in values if v not in s.domain]
                if bad:
                    raise PolicyError(f"{where}: {key}: unknown {', '.join(bad)} (use {', '.join(s.domain)})")
                r["value"] = tuple(v for v in s.domain if v in values)
            out[feature][name] = r
    return out


def layers(cluster: Path | None = None, node: Path | None = None) -> list:
    """[(label, path, parsed or None, sha256 or None)], cluster first. Raises PolicyError if any
    existing file is unsafe or invalid."""
    cluster, node = cluster or CLUSTER_POLICY, node or NODE_POLICY
    out = []
    for label, path in (("cluster", cluster), ("node", node)):
        raw = read_bytes(path)
        if raw is None:
            out.append((label, path, None, None))
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise PolicyError(f"{path}: not UTF-8") from None
        out.append((label, path, parse(text, str(path)), hashlib.sha256(raw).hexdigest()))
    return out


def resolve(parsed_layers) -> dict:
    """Combine the layers. Only the cluster layer can allow more than the built-in choices; the
    node layer can only narrow what is left; the most specific layer picks the default among the
    allowed values; a lock in any layer fixes the value; layers that leave nothing are an error."""
    result = {}
    for feature, settings in SCHEMA.items():
        for name, s in settings.items():
            e = Effective(feature, name, s.default, s.default_allowed, sources=["built-in default"])
            mentioned = [(label, d[feature][name]) for label, _, d, _ in parsed_layers
                         if d and name in d.get(feature, {})]
            if s.kind == "choice":
                allowed = None
                for label, r in mentioned:
                    if r["locked"]:
                        mine = (r["value"],)
                    elif "allowed" in r:
                        mine = r["allowed"]
                    else:          # a value alone widens the built-in choices by exactly that value
                        mine = tuple(v for v in s.domain if v in s.default_allowed or v == r["value"])
                    if label == "cluster":
                        allowed = mine
                    else:      # the node layer only narrows what the cluster (or built-in) allows
                        base = allowed if allowed is not None else s.default_allowed
                        allowed = tuple(v for v in base if v in mine)
                    e.locked = e.locked or r["locked"]
                    e.reason = r["reason"] or e.reason
                    e.sources.append(f"{label} policy" + (" (locked)" if r["locked"] else ""))
                    if "value" in r and r["value"] not in allowed:
                        e.sources.append(f"{label} value {r['value']} is outside what the layers above allow")
                if allowed is not None:
                    e.allowed = allowed
                if not e.allowed:
                    e.error = "the cluster and node policies leave no value; fix one of them"
                    e.value = None
                else:
                    wanted = [r["value"] for _, r in reversed(mentioned) if "value" in r] + [s.default]
                    e.value = next((v for v in wanted if v in e.allowed), e.allowed[0])
            else:
                value = s.default
                for label, r in mentioned:
                    value = tuple(v for v in value if v in r["value"])
                    e.locked = e.locked or r["locked"]
                    e.reason = r["reason"] or e.reason
                    e.sources.append(f"{label} policy")
                e.value = e.allowed = value
            result[(feature, name)] = e
    return result


def load(cluster: Path | None = None, node: Path | None = None):
    """(effective settings, layers). Raises PolicyError on an unsafe or invalid file."""
    ls = layers(cluster, node)
    return resolve(ls), ls


def active(ls) -> bool:
    return any(d is not None for _, _, d, _ in ls)


def digest(ls) -> str:
    """One hash over the layers in force, for audit records ('' with no policy files)."""
    parts = [f"{label}:{sha}" for label, _, _, sha in ls if sha]
    return hashlib.sha256("\n".join(parts).encode()).hexdigest()[:16] if parts else ""


# ------------------------------------------------------------------ decisions
def choose(eff: dict, feature: str, name: str, requested=None, configured=None, who="the command line"):
    """Pick a choice setting. `requested` (a flag, a remote request) must fit the policy or it is
    refused. `configured` (a config-file default) is used when it fits, else the policy wins with a
    note. Returns (value, note)."""
    e = eff[(feature, name)]
    key = f"{feature}.{name}"
    if e.error:
        raise PolicyError(f"{key}: {e.error}")
    why = f" ({e.reason})" if e.reason else ""
    if requested is not None:
        if requested not in e.allowed:
            what = f"locked to {e.value}" if e.locked else f"limited to {', '.join(e.allowed)}"
            raise PolicyError(f"{key} = {requested} from {who} refused: policy has it {what}{why}. See pvem policy")
        return requested, ""
    if configured is not None:
        if configured in e.allowed:
            return configured, ""
        return e.value, f"{key} = {configured} in the config is outside the policy; using {e.value}{why}"
    return e.value, ""


def require_member(eff: dict, feature: str, name: str, item: str, who="this request"):
    e = eff[(feature, name)]
    if item not in e.value:
        why = f" ({e.reason})" if e.reason else ""
        allowed = ", ".join(e.value) or "nothing"
        raise PolicyError(f"{feature}.{name}: {item} from {who} refused: policy allows {allowed}{why}. See pvem policy")


# ------------------------------------------------------------------ AI sandbox rendering
def render_ai(mode: str, src: Path) -> dict:
    """{path in the VM: bytes} for the tools' enforced settings in `mode`. manual returns the
    shipped files byte for byte."""
    if mode not in SCHEMA["ai_sandbox"]["permission_mode"].domain:
        raise PolicyError(f"unknown permission mode {mode!r}")
    claude = (src / "managed-settings.json").read_bytes()
    config = (src / "codex-managed_config.toml").read_bytes()
    req = (src / "codex-requirements.toml").read_bytes()
    if mode == "bypass":
        settings = json.loads(claude)
        perms = settings["permissions"]
        perms["defaultMode"] = "bypassPermissions"
        perms.pop("disableBypassPermissionsMode", None)
        perms["disableAutoMode"] = "disable"
        claude = (json.dumps(settings, indent=2) + "\n").encode()
        config = _swap(config, b'approval_policy = "untrusted"',
                       b'# pvem policy: ai_sandbox.permission_mode = "bypass"\napproval_policy = "never"')
        req = _swap(req, b'allowed_approval_policies = ["untrusted"]',
                    b'# pvem policy: ai_sandbox.permission_mode = "bypass"\nallowed_approval_policies = ["never"]')
    return {"/etc/claude-code/managed-settings.json": claude,
            "/etc/codex/managed_config.toml": config,
            "/etc/codex/requirements.toml": req}


def _swap(text: bytes, old: bytes, new: bytes) -> bytes:
    lines = text.split(b"\n")
    if lines.count(old) != 1:
        raise PolicyError(f"shipped AI settings changed shape: expected one line {old.decode()!r}")
    return b"\n".join(new if line == old else line for line in lines)


# ------------------------------------------------------------------ audit
def login() -> str:
    try:
        uid = int(Path("/proc/self/loginuid").read_text())
        if 0 <= uid < 4294967295:
            import pwd
            return pwd.getpwuid(uid).pw_name
    except (OSError, ValueError, KeyError):
        pass
    return os.environ.get("SUDO_USER") or "root"


def audit(entry: dict, log: Path | None = None) -> None:
    """Append one JSON line. Never holds the policy contents, only hashes."""
    import datetime as dt
    log = log or AUDIT_LOG
    entry = {"ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
             "node": os.uname().nodename, "login": login(), **entry}
    log.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
    fd = os.open(log, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "a") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")


# ------------------------------------------------------------------ show / check
def show(eff: dict, ls, out=None) -> None:
    out = out or sys.stdout
    for label, path, d, sha in ls:
        state = f"in force (sha256 {sha[:12]})" if d is not None else "not present"
        print(f"{label:8} {path}  {state}", file=out)
    if not active(ls):
        print("No policy files: every feature behaves as built in.", file=out)
    print(file=out)
    for (feature, name), e in eff.items():
        key = f"{feature}.{name}"
        if e.error:
            print(f"{key:28} ERROR: {e.error}", file=out)
            continue
        value = ", ".join(e.value) or "(none)" if isinstance(e.value, tuple) else e.value
        allowed = "" if SCHEMA[feature][name].kind == "set" else f"  allowed: {', '.join(e.allowed)}"
        lock = "  LOCKED" if e.locked else ""
        loose = "  (looser than built-in)" if e.value in LOOSER.get((feature, name), ()) else ""
        print(f"{key:28} {value}{allowed}{lock}{loose}", file=out)
        print(f"{'':28} from: {' < '.join(e.sources)}" + (f"; reason: {e.reason}" if e.reason else ""), file=out)


def cmd_show(as_json: bool) -> int:
    try:
        eff, ls = load()
    except PolicyError as e:
        print(f"pvem policy: {e}", file=sys.stderr)
        print("Policy-governed features refuse to start until this is fixed (pvem policy edit).", file=sys.stderr)
        return 1
    if as_json:
        print(json.dumps({"layers": [{"layer": l, "path": str(p), "present": d is not None, "sha256": s}
                                     for l, p, d, s in ls],
                          "settings": {f"{f}.{n}": e.as_dict() for (f, n), e in eff.items()}}, indent=1))
    else:
        show(eff, ls)
    return 1 if any(e.error for e in eff.values()) else 0


def cmd_check(path: str | None) -> int:
    try:
        if path:
            data = Path(path).read_text()
            parse(data, path)
            print(f"{path}: valid")
        else:
            eff, ls = load()
            bad = [f"{f}.{n}: {e.error}" for (f, n), e in eff.items() if e.error]
            if bad:
                raise PolicyError("; ".join(bad))
            print("policy: valid" if active(ls) else "policy: no files (built-in behaviour)")
    except (PolicyError, OSError, UnicodeDecodeError) as e:
        print(f"pvem policy: {e}", file=sys.stderr)
        return 1
    return 0


# ------------------------------------------------------------------ edit
TEMPLATE = """\
# pvem feature policy. Docs: docs/POLICY.md, pvem doc policy.
# Saved changes are validated before they are installed; a broken file is never put in place.
version = 1

# [ai_sandbox.permission_mode]
# value = "manual"                 # manual | bypass
# allowed = ["manual"]             # what operators, config and remote requests may choose
# locked = true                    # fix the value: config, MODE= and Crescendo cannot change it
# reason = "site rule: AI tools ask before every command"

# [ai_sandbox.tools]
# value = ["claude", "codex"]      # [] disables the AI sandbox
"""


def editor_argv(env=os.environ) -> list:
    for var in ("VISUAL", "EDITOR"):
        value = env.get(var, "").strip()
        if value:
            return shlex.split(value)
    for candidate in ("nano", "vi"):
        found = shutil.which(candidate, path="/usr/bin:/bin")
        if found:
            return [found]
    raise PolicyError("no editor found: set EDITOR or install nano")


def install(path: Path, data: bytes, expected_sha: str | None, mode: int = 0o600) -> None:
    """Atomically replace `path` if it still has `expected_sha` (None: must not exist)."""
    current = read_bytes(path)
    current_sha = hashlib.sha256(current).hexdigest() if current is not None else None
    if current_sha != expected_sha:
        raise PolicyError(f"{path} changed while you were editing; nothing was installed")
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        if not str(path).startswith("/etc/pve/"):     # pmxcfs sets its own modes
            os.fchmod(fd, mode & ~0o022)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    if read_bytes(path) != data:
        raise PolicyError(f"{path}: read-back after install differs; check it with pvem policy")


def _ask(ask, prompt: str) -> str:
    try:
        return ask(prompt).strip().lower()
    except EOFError:            # no terminal: never install, never loop
        return ""


def edit_file(target: Path, check, *, template: bytes = b"", label: str = "", ask=input,
              run=subprocess.call, env=os.environ, log: Path | None = None, lock=None,
              done: str = "", prog: str = "pvem policy edit") -> int:
    """Edit a private copy of `target`, call check(data) on save (it raises PolicyError, or returns
    text to show before the install question), and install only a valid file the operator
    confirms: atomically, under `lock`, only if nobody changed it meanwhile. Audited with hashes."""
    try:
        original = read_bytes(target)
        mode = stat.S_IMODE(target.stat().st_mode) & ~0o022 if original is not None else 0o600
        expected = hashlib.sha256(original).hexdigest() if original is not None else None
        editor = editor_argv(env)
    except (PolicyError, OSError) as e:
        print(f"{prog}: {e}", file=sys.stderr)
        return 1
    start = original if original is not None else template
    with tempfile.TemporaryDirectory(prefix="pvem-edit-") as tmpdir:
        os.chmod(tmpdir, 0o700)
        work = Path(tmpdir) / target.name
        fd = os.open(work, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(start)
        while True:
            if run([*editor, str(work)]) != 0:
                print("The editor exited with an error. Nothing was changed.")
                return 1
            data = work.read_bytes()
            if data == start and original is not None:
                print("No changes.")
                return 0
            try:
                if len(data) > LIMIT:
                    raise PolicyError(f"the file is larger than {LIMIT} bytes")
                summary = check(data)
            except (PolicyError, UnicodeDecodeError, tomllib.TOMLDecodeError) as e:
                print(f"\nNot installed: {e}")
                if _ask(ask, "[e]dit again or [d]iscard? ").startswith("e"):
                    continue
                print(f"Discarded. {target} is unchanged.")
                return 1
            if summary:
                print(summary)
            if not _ask(ask, "\nInstall it? [y/N] ").startswith("y"):
                print(f"Not installed. {target} is unchanged.")
                return 1
            try:
                with (lock() if lock is not None else nullcontext()):
                    install(target, data, expected, mode)
            except (PolicyError, OSError) as e:
                print(f"{prog}: {e}", file=sys.stderr)
                return 1
            audit({"action": "edit", "layer": label, "path": str(target), "old_sha256": expected,
                   "new_sha256": hashlib.sha256(data).hexdigest()}, log)
            print(f"Installed {target}." + (f" {done}" if done else ""))
            return 0


def cluster_lock_or_abort(what: str):
    """Quorum check and the cluster-wide pmxcfs lock, for files under /etc/pve."""
    sys.path.insert(0, str(HERE))
    import pve_maint as pm
    try:
        pm.require_quorum(what)
    except pm.Abort as e:
        raise PolicyError(str(e)) from None
    return pm.Ledger().lock


def cmd_edit(node_layer: bool, ask=input, run=subprocess.call, env=os.environ,
             cluster: Path | None = None, node: Path | None = None, log: Path | None = None,
             cluster_lock=None) -> int:
    """Edit one policy layer. The other layer is taken into account, so a node file that
    conflicts with the cluster policy is caught before install."""
    if os.geteuid() != 0:
        print("pvem policy edit: run as root", file=sys.stderr)
        return 2
    cluster, node = cluster or CLUSTER_POLICY, node or NODE_POLICY
    target = node if node_layer else cluster
    label = "node" if node_layer else "cluster"
    if not node_layer and cluster_lock is None:
        try:
            cluster_lock = cluster_lock_or_abort("editing the cluster policy")
        except PolicyError as e:
            print(f"pvem policy edit: {e}", file=sys.stderr)
            return 1

    def check(data: bytes) -> str:
        text = data.decode("utf-8")
        parsed = parse(text, f"{label} policy")
        other = [(l, p, d, s) for l, p, d, s in layers(cluster, node) if l != label]
        ordered = sorted([*other, (label, target, parsed, hashlib.sha256(data).hexdigest())],
                         key=lambda x: x[0] != "cluster")
        eff = resolve(ordered)
        bad = [f"{f}.{n}: {e.error}" for (f, n), e in eff.items() if e.error]
        if bad:
            raise PolicyError("; ".join(bad))
        out = io.StringIO()
        show(eff, ordered, out)
        return f"\nEffective policy after this change ({label} layer {target}):\n\n{out.getvalue().rstrip()}"

    return edit_file(target, check, template=TEMPLATE.encode(), label=label, ask=ask, run=run, env=env,
                     log=log, lock=cluster_lock, done="New AI sessions use it; running sessions keep their settings.")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="pvem policy", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("show", help="effective policy and sources")
    s.add_argument("--json", action="store_true")
    c = sub.add_parser("check", help="validate without changing anything")
    c.add_argument("file", nargs="?")
    e = sub.add_parser("edit", help="edit in $VISUAL/$EDITOR (nano), validate, then install")
    e.add_argument("--node", action="store_true", help="edit this node's layer instead of the cluster policy")
    args = ap.parse_args(sys.argv[1:] if argv is None else argv)
    if args.cmd in (None, "show"):
        return cmd_show(getattr(args, "json", False))
    if args.cmd == "check":
        return cmd_check(args.file)
    return cmd_edit(args.node)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
