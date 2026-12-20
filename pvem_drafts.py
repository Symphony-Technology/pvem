"""Per-session, one-use review of two nonsecret deployment drafts on the operator host."""
import difflib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import termios
import time

from crescendo import context as ctx
from crescendo.context import require
import pvem_gate as gate

ROOT = Path("/var/lib/pve-maint/provision-drafts")
FILES = ("vm.json", "settings.json")
LIMIT = 2048
WINDOW = 300


def console():
    require(os.geteuid() == 0 and not any(k in os.environ for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")))
    require(all(os.isatty(i) for i in range(3)) and len({os.fstat(i).st_rdev for i in range(3)}) == 1)
    require(os.tcgetpgrp(0) == os.getpgrp())
    return ctx.login()


def validate(name, raw):
    require(name in FILES and len(raw) <= LIMIT)
    data = ctx.decode(raw)
    require(type(data) is dict)
    if name == "vm.json":
        require(set(data) == {"name", "purpose", "vm_id", "template", "cores", "memory_mb", "disk_gb"})
        require(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?", data["name"]))
        require(re.fullmatch("[a-z][a-z0-9-]{0,47}", data["purpose"]))
        require(all(type(data[k]) is int for k in ("vm_id", "template", "cores", "memory_mb", "disk_gb")))
        require(100 <= data["vm_id"] <= 999999999 and 100 <= data["template"] <= 999999999
                and data["vm_id"] != data["template"] and 1 <= data["cores"] <= 256
                and 512 <= data["memory_mb"] <= 1048576 and data["memory_mb"] % 128 == 0
                and 1 <= data["disk_gb"] <= 65536)
    else:
        require(0 < len(data) <= 4)
        for key, value in data.items():
            require(isinstance(value, str))
            if key == "PVEM_ROLE":
                require(re.fullmatch("[a-z][a-z0-9-]{0,47}", value))
            elif key == "PVEM_MODEL_PATH":
                require(re.fullmatch(r"/srv/models/[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,120}\.gguf", value)
                        and ".." not in value)
            else:
                require(key in ("PVEM_PORT", "PVEM_THREADS") and re.fullmatch("[1-9][0-9]{0,4}", value))
                require(int(value) <= (65535 if key == "PVEM_PORT" else 256))
    canonical = (json.dumps(data, sort_keys=True, indent=2) + "\n").encode("ascii")
    require(gate.scrub(canonical.decode()) == canonical.decode())
    return canonical


def directory():
    for path in (*ROOT.parents, ROOT):
        st = path.lstat()
        require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022)
    require(stat.S_IMODE(st.st_mode) == 0o700)
    return st.st_dev, st.st_ino


def snapshot(name):
    require(name in FILES)
    identity = directory()
    path = ROOT / name
    try:
        info = path.lstat()
    except FileNotFoundError:
        return identity, None, b""
    require(stat.S_IMODE(info.st_mode) == 0o600)
    body = ctx.protected_bytes(path, LIMIT)
    require(body == validate(name, body))
    return identity, (info.st_dev, info.st_ino, info.st_ctime_ns), body


def approve(path, original, proposed):
    require(termios.tcgetattr(0)[3] & termios.ICANON)
    diff = difflib.unified_diff(original.decode().splitlines(True), proposed.decode().splitlines(True),
                                fromfile=str(path) if original else "/dev/null", tofile=str(path))
    word = "WRITE " + secrets.token_hex(6)
    print("\033[0m\nPVEM local draft review. No signing or deployment.\n" + "".join(diff), flush=True)
    termios.tcflush(0, termios.TCIFLUSH)
    print(f"Type {word} to write this draft once, or Return to decline.", flush=True)
    try:
        return os.read(0, 64) == (word + "\n").encode()
    except KeyboardInterrupt:
        return False


def write(name, previous, proposed, actor, deadline):
    fd = os.open(ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        require((os.fstat(fd).st_dev, os.fstat(fd).st_ino) == previous[0])
        with tempfile.NamedTemporaryFile(dir=ROOT, delete=False) as tmp:
            path = Path(tmp.name)
            try:
                tmp.write(proposed)
                tmp.flush()
                os.fsync(tmp.fileno())
                require(console() == actor and snapshot(name) == previous and time.monotonic() < deadline)
                os.replace(path.name, name, src_dir_fd=fd, dst_dir_fd=fd)
                os.fsync(fd)
            finally:
                path.unlink(missing_ok=True)
    finally:
        os.close(fd)


def handle(bridge, name, args, entry):
    require(bridge.env is not None and not bridge.local and not bridge.handoff)
    actor = console()
    file = args["file"]
    previous = snapshot(file)
    original = previous[2]
    entry.update(file=file, actor=actor, before=hashlib.sha256(original).hexdigest())
    if name == "deployment_read":
        ticket = secrets.token_hex(16)
        bridge.draft_ticket = (ticket, actor, file, previous, time.monotonic() + WINDOW)
        return "answered", dict(file=file, document=original.decode(), ticket=ticket)
    require(name == "deployment_propose" and bridge.draft_ticket is not None)
    ticket, bridge.draft_ticket = bridge.draft_ticket, None
    require(ticket[:4] == (args["ticket"], actor, file, previous) and time.monotonic() < ticket[4])
    proposed = validate(file, args["document"].encode())
    require(proposed != original)
    entry.update(after=hashlib.sha256(proposed).hexdigest())
    if not approve(ROOT / file, original, proposed):
        return "refused", dict(reason="operator declined")
    bridge.log(dict(entry, decision="approved-start"))
    write(file, previous, proposed, actor, ticket[4])
    return "approved", dict(file=file, sha256=entry["after"])
