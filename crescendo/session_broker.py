"""Private paired-session broker. No shell, VM privileges, transcript or credential store."""
import fcntl
import grp
import secrets
import socket
import sqlite3
import stat
import struct
import time
import uuid
from contextlib import closing
from pathlib import Path

from . import context as ctx, operations, pairing, session
from .context import require

DATABASE = Path("/var/lib/pvem-session/broker.db")
VM_SOCKET = Path("/run/pvem-vm-chat.sock")


def exchange(frame):
    """One bounded, non-retrying call to the site VM adapter."""
    info = VM_SOCKET.lstat()
    require(stat.S_ISSOCK(info.st_mode) and stat.S_IMODE(info.st_mode) == 0o660)
    require(info.st_uid == 0 and info.st_gid == grp.getgrnam("pvem-session").gr_gid)
    wire = ctx.encode(frame) + b"\n"
    require(len(wire) <= 4096)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(str(VM_SOCKET))
        _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        require(uid == 0)
        sock.sendall(wire)
        sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as stream:
            data = stream.read(8193)
    require(len(data) <= 8192 and data.endswith(b"\n") and data.count(b"\n") == 1)
    return ctx.decode(data)


def adapter(scope, req, item):
    op = req["method"].removeprefix("session.")
    require(op in ("start", "watch", "send", "end"))
    identity = dict(id=req["id"], session_id=item["session_id"], provider=item["provider"])
    frame = dict(scope, v=1, op=op, issued_at=req["args"]["issued_at"], **identity)
    if op == "send":
        frame["text"] = req["args"]["text"]
    reply = exchange(frame)
    fields = {*identity, "state"}
    if op == "watch":
        fields.add("text")
    require(type(reply) is dict and set(reply) == fields)
    require(all(reply[k] == v for k, v in identity.items()))
    if op == "end":
        require(reply["state"] in ("ended", "uncertain"))
    else:
        require(reply["state"] in ("ready", "starting", "ended"))
    if op == "send":
        require(reply["state"] == "ready")
    if op == "watch":
        require(item["state"] != "ready" or reply["state"] != "starting")
        require(item["state"] != "ended" or reply["state"] == "ended")
        session.display(reply["text"])
        require(reply["state"] == "ready" or not reply["text"])
    return reply


def check(scope, req, device_key):
    key, device = scope["context"], scope["device"]
    row = operations.authorize(key, device, req, session.METHODS)
    require(pairing.enrolled_key(key, device, scope["revision"]) == (scope["enrollment"], device_key))
    require(device_key != row["controls"]["session_host"])
    return row["expires"]


def reserve(db, owner, device_key, req, expires):
    # Never store input, output, a hash of a prompt or a reusable lease.
    db.execute("""CREATE TABLE IF NOT EXISTS requests (
        owner TEXT, id TEXT, expires INTEGER, PRIMARY KEY(owner,id))""")
    db.execute("CREATE INDEX IF NOT EXISTS deadlines ON requests(expires)")
    db.execute("CREATE TABLE IF NOT EXISTS bindings (owner TEXT PRIMARY KEY, fingerprint TEXT)")
    db.execute("""CREATE TABLE IF NOT EXISTS sessions (
        owner TEXT PRIMARY KEY, session_id TEXT UNIQUE, provider TEXT, state TEXT,
        lease_hash TEXT, lease_expires INTEGER)""")
    with db:
        pin = pairing.fingerprint(device_key)
        db.execute("INSERT OR IGNORE INTO bindings VALUES(?,?)", (owner, pin))
        require(db.execute("SELECT fingerprint FROM bindings WHERE owner=?", (owner,)).fetchone() == (pin,))
        db.execute("DELETE FROM requests WHERE expires <= ?", (int(time.time()),))
        cursor = db.execute("INSERT OR IGNORE INTO requests VALUES(?,?,?)", (owner, req["id"], expires))
        require(cursor.rowcount == 1)


def run(db, scope, req, device_key):
    expires = check(scope, req, device_key)
    owner = ctx.digest(scope)
    reserve(db, owner, device_key, req, expires)
    method, args = req["method"], req["args"]
    row = db.execute("SELECT session_id,provider,state,lease_hash,lease_expires FROM sessions WHERE owner=?",
                     (owner,)).fetchone()
    item = None
    ending = False
    token_hash, until = None, 0
    if row:
        sid, provider, state, token_hash, until = row
        ending = state == "ending"
        item = dict(session_id=sid, provider=provider, state="uncertain" if ending else state,
                    controlled=until > time.time())
        session.summary(item)
    if method == "session.list":
        return {"sessions": [item] if item else []}

    if method == "session.start":
        require(not item or item["state"] == "ended")
        item = dict(session_id=str(uuid.uuid4()), provider=args["provider"], state="uncertain", controlled=False)
        with db:
            db.execute("""INSERT INTO sessions VALUES(?,?,?,'uncertain',NULL,0)
                          ON CONFLICT(owner) DO UPDATE SET session_id=excluded.session_id,
                          provider=excluded.provider,state='uncertain',lease_hash=NULL,lease_expires=0""",
                       (owner, item["session_id"], item["provider"]))
    else:
        require(item and item["session_id"] == args["session_id"])
    result = {"session": item}
    if method == "session.watch" and item["state"] == "ended":
        return dict(result, text="")
    if method == "session.claim":
        require(item["state"] == "ready" and not item["controlled"])
        token = secrets.token_hex(16)
        until = min(expires, int(time.time()) + session.LEASE_SECONDS)
        with db:
            db.execute("UPDATE sessions SET lease_hash=?,lease_expires=? WHERE owner=?",
                       (ctx.digest(token), until, owner))
        item["controlled"] = True
        return dict(result, lease=token, lease_expires=until)

    if method in ("session.send", "session.release", "session.end"):
        require(item["controlled"] and secrets.compare_digest(token_hash, ctx.digest(args["lease"])))
        if method == "session.release":
            with db:
                db.execute("UPDATE sessions SET lease_hash=NULL,lease_expires=0 WHERE owner=?", (owner,))
            item["controlled"] = False
            return result
        # An ambiguous send requires a watch and fresh claim. An end intent
        # permanently fences control, even if a late watch still sees ready.
        ending = method == "session.end"
        with db:
            db.execute("UPDATE sessions SET state=?,lease_hash=NULL,lease_expires=0 WHERE owner=?",
                       ("ending" if ending else "uncertain", owner))
    check(scope, req, device_key)
    if method in ("session.send", "session.end"):
        require(until > time.time())
    try:
        reply = adapter(scope, req, item)
    except (OSError, ValueError, KeyError, TypeError):
        if method != "session.end":
            raise
        # No authoritative cleanup acknowledgement. The durable fence stays
        # in place. handle() still rechecks the pairing before replying.
        item.update(state="uncertain", controlled=False)
        return result
    check(scope, req, device_key)
    if ending and reply["state"] != "ended":
        item.update(state="uncertain", controlled=False)
        if method == "session.watch":
            result["text"] = ""
        return result
    item["state"] = "uncertain" if reply["state"] == "starting" else reply["state"]
    if method == "session.watch":
        result["text"] = reply["text"]
    if item["state"] != "ready" or until <= time.time():
        token_hash, until = None, 0
    item["controlled"] = bool(until)
    with db:
        db.execute("UPDATE sessions SET state=?,lease_hash=?,lease_expires=? WHERE owner=?",
                   (item["state"], token_hash, until, owner))
    return result


def handle(key, device, req, enrollment):
    scope = dict(context=key, revision=req["revision"], device=device, enrollment=enrollment)
    _, device_key = pairing.enrolled_key(key, device, req["revision"])
    check(scope, req, device_key)
    # Serialize the decision through the acknowledgement, across socket workers.
    # Distinct grants need not block each other. Never wait to take control.
    with DATABASE.with_name(ctx.digest(scope) + ".lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with closing(sqlite3.connect(DATABASE, timeout=1)) as db:
            result = run(db, scope, req, device_key)
        session.validate_result(req, result, check(scope, req, device_key))
        return result
