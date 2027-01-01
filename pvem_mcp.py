"""Foreground-only MCP gateway. No host execution or unattended approval."""
import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import stat
import sys
import tempfile
import threading
import time

APP = "pvem"
MODERN = "2026-07-28"
LEGACY = "2025-11-25"
PREFIX = "io.modelcontextprotocol/"
INFO = {"name": APP, "version": "1"}
LIMIT = 16384
PRIVATE = tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")))
STATUS = "rollout"
MAINTENANCE = ["upgrade_review", "reboot_review"]
TOOLS = {
    "review_receipts": ("Read recent non-authorizing review decisions for this agent name.", {}),
    "capacity": ("Inspect local root filesystem usage and CPU count.", {}),
    STATUS: ("Inspect an operator-published summary up to five minutes old.", {}),
    "request_maintenance": ("Queue a suggestion for local review. Never executes it.",
                            {"action": MAINTENANCE}),
    "request_sandbox": ("Request operator-mediated capacity analysis in a disposable sandbox.",
                        {"task": ["capacity"]}),
}


def require(condition):
    if not condition:
        raise ValueError("invalid or unavailable")


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def decode(raw):
    require(0 < len(raw) <= LIMIT)
    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                      parse_constant=lambda _: require(False))


def private(path, directory=False):
    st = path.lstat()
    require(st.st_uid == os.geteuid())
    require(stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1)
    require(stat.S_IMODE(st.st_mode) == (0o700 if directory else 0o600))
    return path


def save(path, value):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(json.dumps(value, allow_nan=False).encode())
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def read(path):
    with private(path).open("rb") as f:
        return decode(f.read(LIMIT + 1))


def endpoint(mode, address, port):
    require(type(port) is int and 1024 <= port <= 65535)
    require(isinstance(address, str))
    ip = ipaddress.IPv4Address(address)
    require((mode == "local" and address == "127.0.0.1") or
            (mode == "network" and any(ip in net for net in PRIVATE)))
    return address, port


def validate(config):
    require(set(config) == {"enabled", "mode", "address", "port", "agents"})
    require(type(config["enabled"]) is bool)
    endpoint(config["mode"], config["address"], config["port"])
    agents = config["agents"]
    require(isinstance(agents, dict) and 1 <= len(agents) <= 32)
    names = set()
    for pin, agent in agents.items():
        require(re.fullmatch("[0-9a-f]{64}", pin) and set(agent) == {"name", "tools"})
        name, grants = agent["name"], agent["tools"]
        require(re.fullmatch("[a-z][a-z0-9_-]{0,31}", name) and name not in names)
        names.add(name)
        require(isinstance(grants, list) and len(set(grants)) == len(grants)
                and set(grants) <= TOOLS.keys() and grants)
    return config


def wizard(root):
    require(sys.stdin.isatty() and sys.stdout.isatty())
    mode = input("Access [local] or network (private interface): ").strip() or "local"
    address = "127.0.0.1" if mode == "local" else input("Exact private interface IPv4: ").strip()
    port = int(input("Port (1024-65535): "))
    endpoint(mode, address, port)
    agents = {}
    while True:
        name = input("Agent label: ").strip()
        pin = input("Client certificate SHA-256 hex: ").strip().lower().replace(":", "")
        require(pin not in agents)
        for key, (description, _) in TOOLS.items():
            print(key, description)
        grants = input("Space-separated grants [capacity]: ").split() or ["capacity"]
        agents[pin] = dict(name=name, tools=grants)
        config = validate(dict(enabled=False, mode=mode, address=address, port=port, agents=agents))
        if input("Enroll another agent [y/N]? ") != "y":
            break
    print(json.dumps(config, indent=2))
    if input("Type SAVE to replace all grants, disabled: ") == "SAVE":
        save(root / "config.json", config)
        print("Saved disabled. Enable separately after reviewing the certificate files.")


def tls(root, server):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(private(root / "ca.pem")))
    ctx.load_cert_chain(private(root / "cert.pem"), private(root / "key.pem"), password=b"")
    if server:
        ctx.num_tickets = 0
    return ctx


def capacity():
    size, used, _ = shutil.disk_usage("/")
    require(size > 0)
    return {"diskPercent": int(100 * used // size), "cpus": min(os.cpu_count() or 1, 65535)}


def snapshot():
    import pve_maint as pm
    require(os.geteuid() == 0)
    path = pm.Ledger().rollout_path
    require(path.parent.is_dir())
    try:
        with path.open("rb") as f:
            raw = f.read(pm.ROLLOUT_MAX_BYTES + 1)
    except FileNotFoundError:
        return dict(at=int(time.time()), state="none", nodes=0)
    require(len(raw) <= pm.ROLLOUT_MAX_BYTES)
    rollout = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    pm.validate_rollout(rollout)
    return dict(at=int(time.time()), state=rollout["status"], nodes=len(rollout["nodes"]))


def summary(value):
    require(isinstance(value, dict) and type(value.get("at")) is int
            and 0 <= time.time() - value["at"] <= 300)
    require(set(value) == {"at", "state", "nodes"} and type(value["nodes"]) is int
            and value["state"] in ("none", "active", "paused", "halted", "done", "aborted")
            and 0 <= value["nodes"] <= 4096 and (value["state"] == "none") == (value["nodes"] == 0))
    return value


def database(root):
    path = root / "inbox.sqlite"
    if path.exists() or path.is_symlink():
        private(path)
    db = sqlite3.connect(path, timeout=2, isolation_level=None)
    db.execute("PRAGMA max_page_count=4096")
    db.execute("CREATE TABLE IF NOT EXISTS audit (at INTEGER, agent TEXT, tool TEXT, event TEXT, id TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS inbox (id TEXT PRIMARY KEY, at INTEGER, agent TEXT, "
               "tool TEXT, choice TEXT, data TEXT)")
    return db


def audit(db, agent, tool, event, ticket=None):
    db.execute("INSERT INTO audit VALUES (?,?,?,?,?)",
               (int(time.time()), agent, tool if tool in TOOLS else "-", event, ticket))


def invoke(root, db, agent, name, args):
    if name not in agent["tools"]:
        audit(db, agent["name"], name, "denied")
        raise ValueError()
    spec = TOOLS[name][1]
    if not isinstance(args, dict) or args.keys() != spec.keys() or any(
            args[k] not in choices for k, choices in spec.items()):
        audit(db, agent["name"], name, "invalid")
        raise ValueError()
    if not spec:
        audit(db, agent["name"], name, "read")
        if name == "review_receipts":
            return receipt_list(db, agent)
        return capacity() if name == "capacity" else summary(read(root / "summary.json"))
    ticket = secrets.token_hex(16)
    now = int(time.time())
    data = capacity() if name == "request_sandbox" else {}
    with db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("DELETE FROM inbox WHERE at <= ?", (now - 900,))
        require(db.execute("SELECT count(*) FROM inbox").fetchone()[0] < 64)
        db.execute("INSERT INTO inbox VALUES (?,?,?,?,?,?)",
                   (ticket, now, agent["name"], name, next(iter(args.values())), json.dumps(data)))
        audit(db, agent["name"], name, "queued", ticket)
    return {"ticket": ticket, "status": "pending_review", "expires": now + 900}


def review_list(db):
    """Only return bounded labels and action identifiers. No callback addresses or execution."""
    now = int(time.time())
    rows = db.execute("SELECT id,at,agent,tool,choice,data FROM inbox WHERE at>? AND at<=? ORDER BY at,id LIMIT 64",
                      (now-900, now)).fetchall()
    entries = []
    for ticket, at, agent, tool, choice, raw in rows:
        require(re.fullmatch("[a-f0-9]{32}", ticket) and re.fullmatch("[a-z][a-z0-9_-]{0,31}", agent))
        require((tool == "request_maintenance" and choice in MAINTENANCE) or
                (tool == "request_sandbox" and choice == "capacity"))
        data = json.loads(raw)
        if tool == "request_sandbox":
            require(set(data) == {"diskPercent","cpus"} and all(type(v) is int for v in data.values())
                    and 0 <= data["diskPercent"] <= 100 and 1 <= data["cpus"] <= 65535)
        else:
            require(data == {})
        item = dict(source=APP, ticket=ticket, agent=agent, tool=tool, choice=choice, expires=at+900, data=data)
        item["digest"] = hashlib.sha256(json.dumps(item,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        entries.append(item)
    return entries


def respond(db, packet):
    require(type(packet) is dict and set(packet)=={"source","ticket","digest","decision"})
    require(packet["source"]==APP and packet["decision"] in ("reviewed","dismissed"))
    with db:
        db.execute("BEGIN IMMEDIATE")
        item = next((r for r in review_list(db) if r["ticket"]==packet["ticket"]),None)
        require(item and packet["digest"]==item["digest"] and time.time()<item["expires"])
        require(db.execute("DELETE FROM inbox WHERE id=?", (item["ticket"],)).rowcount==1)
        audit(db,item["agent"],item["tool"],packet["decision"],item["ticket"])
    return dict(packet,executed=False)


def receipt_list(db, agent):
    rows = db.execute("SELECT id,event FROM audit WHERE agent=? AND at>? AND event IN "
                      "('reviewed','dismissed','review','dismiss') ORDER BY rowid DESC LIMIT 20",
                      (agent["name"],int(time.time())-900)).fetchall()
    return {"receipts":[dict(ticket=k, decision="reviewed" if v in ("review","reviewed") else "dismissed",
                             executed=False) for k,v in rows]}


def review(db):
    require(sys.stdin.isatty() and sys.stdout.isatty())
    for ticket, at, agent, tool, choice, data in db.execute("SELECT * FROM inbox ORDER BY at").fetchall():
        print(json.dumps(dict(ticket=ticket, agent=agent, tool=tool, choice=choice,
                              expires=at + 900, data=json.loads(data))))
        action = input("Enter to skip, dismiss or review (no execution): ")
        if action not in ("dismiss", "review"):
            continue
        with db:
            db.execute("BEGIN IMMEDIATE")
            if time.time() >= at + 900:
                action = "expired"
            require(db.execute("DELETE FROM inbox WHERE id=?", (ticket,)).rowcount == 1)
            audit(db, agent, tool, action, ticket)
        if action == "review" and tool == "request_sandbox":
            print("PVEM operator handoff:", json.dumps(dict(source=APP, ticket=ticket,
                  expires=at + 900, **json.loads(data)), separators=(",", ":")))
        elif action == "review":
            print("Reviewed suggestion only. Use the normal operator workflow separately.")


def schema(name):
    description, fields = TOOLS[name]
    props = {k: {"type": "string", "enum": choices} for k, choices in fields.items()}
    return dict(name=name, description=description, inputSchema=dict(
        type="object", properties=props, required=list(props), additionalProperties=False),
        annotations={"readOnlyHint": not fields, "destructiveHint": False, "openWorldHint": False})


class Session:
    def __init__(self, root, db, agent):
        self.root, self.db, self.agent = root, db, agent
        self.phase = "new"

    def request(self, raw):
        try:
            msg = decode(raw)
        except (ValueError, RecursionError):
            return self.error(None, -32700)
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or not isinstance(msg.get("method"), str):
            return self.error(None, -32600)
        method, rid, params = msg["method"], msg.get("id"), msg.get("params", {})
        if "id" not in msg:
            if method == "notifications/initialized" and self.phase == "init" and isinstance(params, dict):
                self.phase = "ready"
            return None
        if type(rid) not in (str, int) or set(msg) - {"jsonrpc", "method", "id", "params"}:
            return self.error(None, -32600)
        try:
            require(isinstance(params, dict))
            meta = params.pop("_meta", {})
            require(isinstance(meta, dict))
            modern = PREFIX + "protocolVersion" in meta
            if modern:
                version = meta[PREFIX + "protocolVersion"]
                require(isinstance(version, str))
                if version != MODERN:
                    return self.error(rid, -32022, dict(supported=[MODERN], requested=version))
                client = meta.get(PREFIX + "clientInfo")
                require(isinstance(client, dict) and isinstance(client.get("name"), str)
                        and isinstance(client.get("version"), str)
                        and isinstance(meta.get(PREFIX + "clientCapabilities"), dict))
            elif method == "initialize" and self.phase == "new":
                require(isinstance(params.get("protocolVersion"), str)
                        and isinstance(params.get("capabilities"), dict)
                        and isinstance(params.get("clientInfo"), dict))
                self.phase = "init"
                return dict(jsonrpc="2.0", id=rid, result=dict(protocolVersion=LEGACY,
                            serverInfo=INFO, capabilities={"tools": {}}))
            elif self.phase != "ready" and method != "ping":
                return self.error(rid, -32600)
            if modern and method == "server/discover" and not params:
                result = dict(supportedVersions=[MODERN], capabilities={"tools": {}})
            elif method == "ping" and not params:
                result = {}
            elif method == "tools/list" and not params:
                result = {"tools": [schema(k) for k in self.agent["tools"]]}
            elif method == "tools/call":
                require(set(params) <= {"name", "arguments"} and isinstance(params.get("name"), str))
                try:
                    data = invoke(self.root, self.db, self.agent, params["name"], params.get("arguments", {}))
                    result = dict(content=[dict(type="text", text=json.dumps(data))], structuredContent=data)
                except (OSError, sqlite3.Error, RecursionError):
                    return self.error(rid, -32603)
            else:
                return self.error(rid, -32601)
            if modern:
                result.update(resultType="complete", _meta={PREFIX + "serverInfo": INFO})
            return dict(jsonrpc="2.0", id=rid, result=result)
        except (TypeError, ValueError, KeyError):
            return self.error(rid, -32602)

    @staticmethod
    def error(rid, code, data=None):
        err = dict(code=code, message="Unsupported protocol version" if code == -32022 else "Request refused")
        if data:
            err["data"] = data
        return dict(jsonrpc="2.0", id=rid, error=err)


def active(root, config):
    require(config["enabled"] and validate(read(private(root, True) / "config.json")) == config)


def connection(root, config, stream):
    pin = hashlib.sha256(stream.getpeercert(binary_form=True)).hexdigest()
    agent = config["agents"].get(pin)
    expires = ssl.cert_time_to_seconds(stream.getpeercert()["notAfter"])
    db = database(root)
    try:
        if not agent:
            audit(db, "-", "-", "unknown certificate")
            return
        session = Session(root, db, agent)
        deadline = time.monotonic() + 600
        with stream.makefile("rb") as lines:
            for _ in range(256):
                raw = lines.readline(LIMIT + 1)
                if not raw:
                    break
                active(root, config)
                require(time.time() < expires and time.monotonic() < deadline and len(raw) <= LIMIT and raw.endswith(b"\n"))
                reply = session.request(raw)
                if reply is not None:
                    stream.sendall(json.dumps(reply).encode() + b"\n")
    finally:
        db.close()


def serve(root, config):
    active(root, config)
    ctx = tls(root, True)
    slots = threading.BoundedSemaphore(8)

    def worker(sock):
        try:
            with sock:
                sock.settimeout(5)
                with ctx.wrap_socket(sock, server_side=True) as stream:
                    stream.settimeout(120)
                    connection(root, config, stream)
        except (OSError, ValueError, TypeError, sqlite3.Error, RecursionError):
            print("MCP connection closed", file=sys.stderr)
        finally:
            slots.release()

    with socket.socket() as listener:
        listener.bind((config["address"], config["port"]))
        listener.listen(8)
        listener.settimeout(2)
        while True:
            active(root, config)
            try:
                sock, _ = listener.accept()
            except socket.timeout:
                continue
            if slots.acquire(blocking=False):
                threading.Thread(target=worker, args=(sock,), daemon=True).start()
            else:
                sock.close()


def connect(root, address, port):
    """Forward complete stdio frames over a single authenticated TLS connection."""
    mode = "local" if address == "127.0.0.1" else "network"
    peer = endpoint(mode, address, port)
    ctx = tls(root, False)
    with private(root / "server.sha256").open("rb") as f:
        expected = f.read(128).strip().decode("ascii")
    require(re.fullmatch("[0-9a-f]{64}", expected))
    with socket.create_connection(peer, timeout=5) as sock:
        with ctx.wrap_socket(sock, server_hostname=address) as stream:
            require(hashlib.sha256(stream.getpeercert(binary_form=True)).hexdigest() == expected)
            expires = ssl.cert_time_to_seconds(stream.getpeercert()["notAfter"])
            stream.settimeout(130)
            # The server handles calls serially and never initiates a request.
            with stream.makefile("rb") as replies:
                while True:
                    raw = sys.stdin.buffer.readline(LIMIT + 1)
                    if not raw:
                        return
                    require(len(raw) <= LIMIT and raw.endswith(b"\n"))
                    msg = decode(raw)
                    require(isinstance(msg, dict) and msg.get("jsonrpc") == "2.0"
                            and isinstance(msg.get("method"), str))
                    require(time.time() < expires)
                    stream.sendall(raw)
                    if "id" in msg:
                        reply = replies.readline(4 * LIMIT)
                        require(reply.endswith(b"\n"))
                        sys.stdout.buffer.write(reply)
                        sys.stdout.buffer.flush()


def main(argv):
    parser = argparse.ArgumentParser(prog=APP + " mcp", description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("setup", "enable", "disable", "serve", "review", "snapshot", "import", "inbox", "respond"):
        commands.add_parser(name)
    client = commands.add_parser("connect")
    client.add_argument("address")
    client.add_argument("port", type=int)
    sandbox = commands.add_parser("sandbox")
    sandbox.add_argument("provider", choices=("claude", "codex"))
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        if args.command == "snapshot":
            print(json.dumps(summary(snapshot())))
            return 0
        if args.command == "sandbox":
            import pvem_ai
            return pvem_ai.delegated_session(args.provider)
        require(os.getuid() == os.geteuid() != 0)
        user = pwd.getpwuid(os.getuid())
        root = Path(user.pw_dir) / ("." + APP + "-mcp")
        if args.command == "connect":
            require(user.pw_name != APP + "-mcp")
            connect(private(root, True), args.address, args.port)
            return 0
        require(user.pw_name == APP + "-mcp" and os.getgid() == user.pw_gid
                and set(os.getgroups()) <= {user.pw_gid})
        if args.command == "setup":
            root.mkdir(mode=0o700, exist_ok=True)
            wizard(private(root, True))
            return 0
        path = private(root, True) / "config.json"
        config = validate(read(path))
        if args.command == "serve":
            serve(root, config)
        elif args.command in ("inbox","respond"):
            require(config["enabled"])
            db = database(root)
            try:
                result = review_list(db) if args.command=="inbox" else respond(db,decode(sys.stdin.buffer.read(LIMIT+1)))
                print(json.dumps(result, separators=(",",":")))
            finally:
                db.close()
        elif args.command == "review":
            db = database(root)
            try:
                review(db)
            finally:
                db.close()
        elif args.command == "import":
            save(root / "summary.json", summary(decode(sys.stdin.buffer.read(LIMIT + 1))))
        else:
            if args.command == "enable":
                require(sys.stdin.isatty() and sys.stdout.isatty())
                tls(root, True)
                print(json.dumps(config, indent=2))
                require(input("Type ENABLE to authorize this listener: ") == "ENABLE")
            config["enabled"] = args.command == "enable"
            save(path, config)
        return 0
    except (Exception, KeyboardInterrupt):
        print("MCP stopped. Check account, private files, policy, endpoint and input.", file=sys.stderr)
        return 1
