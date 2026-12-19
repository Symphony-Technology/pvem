"""One framed request per SSH forced command or systemd Unix socket."""
import os
import pwd
import signal
import socket
import sqlite3
import struct
import sys
import syslog
import time
from contextlib import closing, contextmanager
from pathlib import Path

from . import context as ctx
from . import operations as ops
from . import capacity, pve, pairing, session
from .context import require

SOCKETS = {"ansible": "/run/pvem-ansible.sock", "awx": "/run/pvem-awx.sock",
           "session": "/run/pvem-session.sock", "logs": "/run/pvem-logs.sock",
           "planner": "/run/pvem-planner.sock", "local": "/run/pvem-local.sock",
           "snapshot": "/run/pvem-snapshot.sock", "reader": "/run/pvem-reader.sock", "executor": "/run/pvem-provision.sock"}
USERS = {"ansible": "pvem-ansible", "awx": "pvem-awx",
         "session": "pvem-session", "logs": "pvem-logs",
         "planner": "pvem-planner", "local": "pvem-reader",
         "snapshot": "pvem-reader", "reader": "pvem-reader", "executor": "pvem-provision", "bridge": "pvem-bridge"}
DATABASE = Path("/var/lib/pvem-provision/operations.db")


def read(stream, limit=4096):
    line = stream.readline(limit + 1)
    require(len(line) <= limit and line.endswith(b"\n"))
    value = ctx.decode(line)
    require(type(value) is dict)
    return value


def call(service, message):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10 if service in ("local", "logs") else 65)
        sock.connect(SOCKETS[service])
        sock.sendall(ctx.encode(message) + b"\n")
        if service in ("local", "logs"):
            sock.shutdown(socket.SHUT_WR)
        with sock.makefile("rb") as stream:
            reply = read(stream, 8192)
            if service in ("local", "logs"):
                require(stream.read(1) == b"")
            return reply


def bridge(key, device, enrollment):
    require(pwd.getpwuid(os.getuid()).pw_name == USERS["bridge"])
    require(not os.environ.get("SSH_ORIGINAL_COMMAND") and not sys.stdin.isatty())
    signal.alarm(75)
    req = read(sys.stdin.buffer, 2048)
    methods = ("automation.status", "automation.check", "terraform.project", "terraform.plan",
               "fleet.read", "fleet.capacity", "agent.snapshot", "agent.logs", "clone.propose", "clone.status", *session.METHODS)
    row = ops.authorize(key, device, req, methods)
    require(pairing.current(key, device, req["revision"]) == enrollment)
    reader = "local" if ctx.local_inventory(key, row) else "reader"
    service = {"automation.status":"planner", "automation.check":"planner",
               **dict.fromkeys(session.METHODS, "session"),
               "terraform.project": "planner", "terraform.plan": "planner",
               "agent.logs": "logs",
               "fleet.read": reader, "fleet.capacity": reader, "agent.snapshot": "snapshot"}.get(req["method"], "executor")
    if service in ("session", "logs", "local"):
        require(sys.stdin.buffer.read(1) == b"")
    result = call(service, {"key": key, "device": device, "enrollment": enrollment, "request": req})
    row = ops.authorize(key, device, req, methods)
    require(pairing.current(key, device, req["revision"]) == enrollment and "result" in result)
    if service == "local":
        from . import local_snapshot
        require(ctx.local_inventory(key, row))
        local_snapshot.validate(result["result"], row, req["method"], time.time())
    elif req["method"] == "fleet.capacity":
        capacity.validate(result["result"], row, time.time())
    reply = {"v": 1, "id": req["id"], "context": key, "revision": req["revision"], "result": result["result"]}
    if service in ("session", "logs", "local"):
        require(set(result) == {"result"} and len(ctx.encode(reply)) < 8192)
    if service == "logs":
        from . import log_events
        log_events.validate(result["result"], row, time.time())
    if service == "session":
        session.validate_result(req, result["result"], row["expires"])
    return reply


def peer(sock):
    pid, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    name = pwd.getpwuid(uid).pw_name
    if name not in (USERS["bridge"], USERS["planner"]):
        require(uid > 0 and name not in USERS.values())
        require(int(Path(f"/proc/{pid}/loginuid").read_text()) == uid)
    return name


@contextmanager
def _activity(stage):
    """Only accepted operations emit a fixed event. Never affect their outcome."""
    require(stage in ("inventory", "capacity", "session"))
    outcome = "failed"
    try:
        yield
        outcome = "complete"
    finally:
        try:
            syslog.openlog("pvem-activity", 0, syslog.LOG_AUTHPRIV)
            try:
                syslog.syslog(syslog.LOG_NOTICE, stage + " " + outcome)
            finally:
                syslog.closelog()
        except (OSError, RuntimeError):
            pass


def dispatch(role, principal, message):
    if role in ("ansible", "awx"):
        require(principal == USERS["planner"])
        from .runner import handle
        return handle(role, message)
    require(principal != USERS["planner"])
    if principal == USERS["bridge"]:
        require(set(message) == {"key", "device", "request", "enrollment"})
        key, device, req = message["key"], message["device"], message["request"]
        require(pairing.current(key, device, req["revision"]) == message["enrollment"])
        if role == "logs":
            row = ops.authorize(key, device, req, ("agent.logs",))
            from . import log_events
            result = log_events.collect(row)
            row = ops.authorize(key, device, req, ("agent.logs",))
            require(pairing.current(key, device, req["revision"]) == message["enrollment"])
            log_events.validate(result, row, time.time())
            require(len(ctx.encode({"result": result})) < 8192)
            return result
        if role == "session":
            from . import session_broker
            ops.authorize(key, device, req, session.METHODS)
            with _activity("session"):
                return session_broker.handle(key, device, req, message["enrollment"])
        if role == "planner":
            from . import coordinator, planner
            if req["method"] in coordinator.METHODS:
                return coordinator.handle(key, device, req, message["enrollment"])
            return planner.handle(key, device, req, message["enrollment"])
        if role == "snapshot":
            from . import observer
            row = ops.authorize(key, device, req, ("agent.snapshot",))
            return observer.read(key, row, req["id"])
        if role in ("reader", "local"):
            methods = ("fleet.read", "fleet.capacity")
            row = ops.authorize(key, device, req, methods)
            require(ctx.local_inventory(key, row) == (role == "local"))
            method = req["method"]
            with _activity("capacity" if method == "fleet.capacity" else "inventory"):
                if role == "local":
                    from . import local_snapshot
                    result = local_snapshot.read(row, method)
                    row = ops.authorize(key, device, req, methods)
                    require(ctx.local_inventory(key, row))
                    require(pairing.current(key, device, req["revision"]) == message["enrollment"])
                    local_snapshot.validate(result, row, method, time.time())
                    require(len(ctx.encode({"result": result})) < 8192)
                    return result
                if method == "fleet.capacity":
                    return capacity.collect(pve.Reader(), row)
                return ops.inventory(pve.Reader(), row)
        if role == "executor":
            # Refuse a mismatched grant before opening any state or API credential.
            ops.authorize(key, device, req, ("clone.propose", "clone.status"))
    else:
        require(role == "executor" and set(message) in ({"review"}, {"review", "approve"}))
    require(role == "executor")
    with closing(sqlite3.connect(DATABASE)) as db:
        queue = ops.Queue(db, pve.Executor())
        if principal == USERS["bridge"]:
            return queue.remote(key, device, req, message["enrollment"])
        if "approve" in message:
            return queue.approve(principal, message["review"], message["approve"])
        return queue.review(principal, message["review"])


def serve(role):
    require(pwd.getpwuid(os.geteuid()).pw_name == USERS[role])
    with socket.fromfd(0, socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(10)
        principal = peer(sock)
        with sock.makefile("rb") as stream:
            request = read(stream)
            if role in ("local", "logs"):
                require(principal == USERS["bridge"] and stream.read(1) == b"")
        result = dispatch(role, principal, request)
        sock.sendall(ctx.encode({"result": result}) + b"\n")


def review(job):
    require(sys.stdin.isatty() and sys.stdout.isatty())
    ctx.login()
    plan = call("executor", {"review": job})["result"]
    require(plan["id"] == job)
    sha = ctx.digest(plan)
    print(ctx.encode(plan).decode())
    print("Create one full stopped clone with autostart disabled. Plan", sha)
    if input("Enter the first 12 digest characters to authorize once, or Return to cancel: ") != sha[:12]:
        return {"state": "cancelled"}
    return call("executor", {"review": job, "approve": sha})["result"]
