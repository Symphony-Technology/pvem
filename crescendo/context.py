"""Site-local, operator-managed context for chat handoffs and change receipts."""

import base64
import hashlib
import json
import os
import re
import stat
import time
from pathlib import Path

BASE = Path("/etc/pvem-crescendo")
IDENT = r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,47}"
LABELS = ("site", "workspace", "environment", "stack", "change", "node")
SCOPE = ("workspace", "environment", "stack")
SCOPE_PREFIX = "# pvem-scope-v1 "
SCOPE_LINE = re.compile(SCOPE_PREFIX + r"([0-9a-f]{64}) ([0-9a-f]{64})(?:"
                        + "".join([f" ({IDENT})"] * 3) + r")?")
SITE_PAIRS = (("inventory", "mac-read"), ("sessions", "mac-session"))
SESSION_OPERATOR = "pvem-cw-operator"
OPERATOR_DESCRIPTION = "PVEM restricted session operator"
OPERATOR_RECORD = Path("/var/lib/pvem-cw-operator/identity")


def require(ok):
    if not ok:
        raise ValueError("invalid or unauthorized request")


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(IDENT, value))
    return value


def ed25519_public(text):
    key = " ".join(text.strip().split()[:2])
    match = re.fullmatch(r"ssh-ed25519 ([A-Za-z0-9+/]{68})", key)
    require(match)
    blob = base64.b64decode(match[1], validate=True)
    require(blob.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20") and len(blob) == 51)
    return key


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(obj):
    return hashlib.sha256(encode(obj)).hexdigest()


def decode(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(pairs) == len(result))
        return result
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=lambda _: require(False))


def protected_bytes(path, limit=65536):
    """Read only the regular file we inspected, never an alternate link or device."""
    require(path.is_absolute() and ".." not in path.parts)
    for p in [path, *path.parents]:
        st = p.lstat()
        require(st.st_uid == 0 and not st.st_mode & 0o022)
        require(stat.S_ISREG(st.st_mode) if p == path else stat.S_ISDIR(st.st_mode))
        if p == path:
            expected = st
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(os.path.samestat(expected, before) and stat.S_ISREG(before.st_mode))
        require(before.st_nlink == 1 and before.st_size <= limit and not before.st_mode & 0o022)
        data = stream.read(limit + 1)
        after = os.fstat(stream.fileno())
        require(len(data) == before.st_size and before.st_ctime_ns == after.st_ctime_ns)
        require(os.path.samestat(after, path.lstat()))
        return data


def protected(path):
    return decode(protected_bytes(path))


def operator_identity():
    """Public checks shared by setup, the forced bridge, broker and VM worker."""
    import pwd
    import grp
    user = pwd.getpwnam(SESSION_OPERATOR)
    group = grp.getgrnam(SESSION_OPERATOR)
    uid, gid = user.pw_uid, user.pw_gid
    require(100 <= uid < 1000 and 100 <= gid < 1000)
    require(user.pw_name == group.gr_name == SESSION_OPERATOR and group.gr_gid == gid)
    require(pwd.getpwuid(uid) == user and grp.getgrgid(gid) == group)
    require(user.pw_dir == "/nonexistent" and user.pw_shell == "/usr/sbin/nologin")
    require(user.pw_gecos == OPERATOR_DESCRIPTION and user.pw_passwd == "x")
    require(not group.gr_mem and set(os.getgrouplist(SESSION_OPERATOR, gid)) == {gid})
    return f"{SESSION_OPERATOR} {uid} {gid}\n".encode("ascii")


def check_session_operator():
    require(protected_bytes(OPERATOR_RECORD, 128) == operator_identity())
    require(stat.S_IMODE(OPERATOR_RECORD.lstat().st_mode) == 0o644)
    require(stat.S_IMODE(OPERATOR_RECORD.parent.lstat().st_mode) == 0o755)


def local_inventory(key, row):
    """The local backend is explicit and cannot share a context with another grant."""
    pins = row.get("controls", {})
    require(type(pins) is dict)
    if "local" not in pins:
        return False
    require(key == "inventory" and pins == {"local": "pvem-host-v1"})
    require(row["devices"] == {"mac-read": "read"} and row["operators"] == [] and row["provision"] is None)
    return True


def unbound(row):
    return all(field in row and row[field] is None for field in SCOPE)


def _resolve(key, row, allow_unbound):
    # The marker and both grants share one atomic authorized_keys replacement.
    # It is a comment to sshd. Revoking either or both keys preserves scope.
    require(key in ("inventory", "sessions") and row["change"] == key and row["provision"] is None)
    if key == "inventory":
        require(row["devices"] == {"mac-read": "read"} and row["operators"] == [])
        require(local_inventory(key, row) or set(row["controls"]) == {"api"})
    else:
        require(row["devices"] == {"mac-session": "session"})
    lines = protected_bytes(BASE / "authorized_keys", 1048576).decode("ascii").splitlines()
    markers = [line for line in lines if line.startswith(SCOPE_PREFIX)]
    require(len(markers) == 1)
    match = SCOPE_LINE.fullmatch(markers[0])
    require(match and match[1 if key == "inventory" else 2] == digest(row))
    if match[3] is None:
        require(allow_unbound)
        return
    row.update(zip(SCOPE, match.groups()[2:]))


def context(key, *, allow_unbound=False):
    row = protected(BASE / "contexts" / (identifier(key) + ".json"))
    require(set(row) - {"controls"} == {*LABELS, "expires", "operators", "devices", "provision", "route"})
    pins = row.get("controls", {})
    if not local_inventory(key, row):
        require(set(pins) <= {"api", "terraform_signer", "session_host"})
    if "api" in pins:
        require(re.fullmatch("[a-f0-9]{64}", pins["api"]))
    if "terraform_signer" in pins:
        require(ed25519_public(pins["terraform_signer"]) == pins["terraform_signer"])
    route(row["route"])
    if unbound(row):
        _resolve(key, row, allow_unbound)
    for field in LABELS:
        if allow_unbound and field in SCOPE and unbound(row):
            continue
        identifier(row[field])
    require(type(row["expires"]) is int and row["expires"] > time.time())
    require(type(row["operators"]) is list and type(row["devices"]) is dict)
    for name in row["operators"]:
        identifier(name)
    for device, grant in row["devices"].items():
        identifier(device)
        require(grant in ("read", "propose", "session"))
    if "session" in row["devices"].values() or "session_host" in pins:
        require(list(row["devices"].values()) == ["session"] and row["provision"] is None)
        require(len(row["operators"]) == 1 and row["operators"][0] != "root")
        require(set(pins) == {"session_host"} and ed25519_public(pins["session_host"]) == pins["session_host"])
    if SESSION_OPERATOR in row["operators"]:
        require(key == row["change"] == "sessions" and row["devices"] == {"mac-session": "session"})
        check_session_operator()
    return row


def summary(key, row):
    return {"context": key, "revision": digest(row), "route": row["route"], **{k: row[k] for k in LABELS}}


def operator(key, revision, name):
    row = context(key)
    require("session" not in row["devices"].values())
    require(name in row["operators"] and name != "root" and digest(row) == revision)
    return row


def login():
    """Require a named Linux login even when the administrator invokes sudo."""
    import pwd
    uid = int(Path("/proc/self/loginuid").read_text())
    require(0 < uid < 4294967295 and os.getuid() in (0, uid))
    return pwd.getpwuid(uid).pw_name


def route(data):
    import ipaddress
    require(set(data) == {"kind", "provider", "host", "port"})
    require(data["kind"] in ("lan", "vpn", "mesh", "cloud"))
    identifier(data["provider"])
    host = data["host"]
    require(type(data["port"]) is int and 0 < data["port"] < 65536)
    require(isinstance(host, str) and len(host) <= 253 and "%" not in host)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        require(not re.fullmatch(r"[0-9.]+", host))
        require(all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", part)
                    for part in host.split(".")))
    else:
        require(not address.is_unspecified and not address.is_multicast)
    return data
