"""Unprivileged site endpoint for the paired-session broker. No VM authority."""
import json
import pwd
import re
import select
import socket
import struct
import time

from . import context as ctx, pairing, session, vm_chat_guest
from .context import require

SCOPE = ("context", "revision", "device", "enrollment")
FIELDS = {*SCOPE, "v", "id", "op", "issued_at", "provider", "session_id"}


def validate(req):
    require(type(req) is dict and req["op"] in ("start", "send", "watch", "end"))
    require(set(req) == (FIELDS | {"text"} if req["op"] == "send" else FIELDS))
    require(type(req["v"]) is int and req["v"] == 1 and req["provider"] in session.PROVIDERS)
    session.session_id(req["id"])
    session.session_id(req["session_id"])
    ctx.identifier(req["context"])
    ctx.identifier(req["device"])
    require(re.fullmatch("[a-f0-9]{32}", req["enrollment"]) and re.fullmatch("[a-f0-9]{64}", req["revision"]))
    require(type(req["issued_at"]) is int and -5 <= int(time.time()) - req["issued_at"] <= 30)
    if req["op"] == "send":
        text = req["text"]
        require(type(text) is str and text.isprintable() and len(text.encode()) <= 512)
        require(text.strip() and not text.lstrip().startswith(("/", "!")))


def authorize(req):
    """Re-evaluate public, protected state even while nobody is watching."""
    policy = ctx.protected(ctx.BASE / "vm-chat.json")
    require(set(policy) == {*SCOPE, "template", "providers", "guest_sha256", "device_fingerprint"})
    require(all(policy[k] == req[k] for k in SCOPE))
    allowed = policy["providers"]
    require(type(allowed) is list and set(allowed) <= set(session.PROVIDERS) and req["provider"] in allowed)
    require(type(policy["template"]) is int and policy["template"] >= 100)
    require(re.fullmatch("[a-f0-9]{64}", policy["guest_sha256"]))
    key, device, revision = req["context"], req["device"], req["revision"]
    row = ctx.context(key)
    require(ctx.digest(row) == revision and row["devices"] == {device: "session"})
    require(len(row["operators"]) == 1 and row["operators"][0] != "root" and row["expires"] > time.time())
    require(pairing.host_key(row) == row["controls"]["session_host"])
    marker, public = pairing.enrolled_key(key, device, revision)
    require(marker == req["enrollment"] and public != row["controls"]["session_host"])
    require(pairing.fingerprint(public) == policy["device_fingerprint"])
    return policy, row


def frame(data, limit):
    require(len(data) <= limit and data.endswith(b"\n") and data.count(b"\n") == 1)
    obj = ctx.decode(data)
    require(type(obj) is dict and type(obj.get("v")) is int and obj["v"] == 1)
    return obj


def line(value):
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"


def bounded_display(text):
    session.display(text)
    text = vm_chat_guest.display(text)
    # The broker and bridge re-encode with ASCII escapes. Reserve room for
    # the largest v1 envelope without splitting a Unicode code point.
    if len(ctx.encode(text)) <= 7168:
        return text
    lo, hi = 0, len(text)
    while lo + 1 < hi:
        mid = (lo + hi) // 2
        if len(ctx.encode(text[:mid])) <= 7168:
            lo = mid
        else:
            hi = mid
    return text[:lo]


def broker(sock):
    _, uid, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
    require(uid > 0 and uid == pwd.getpwnam("pvem-session").pw_uid)


class Endpoint:
    """One event loop, one scoped clone, one outstanding turn. Polling never writes to it."""

    def __init__(self, supervisor):
        self.supervisor = supervisor
        self.start = self.policy = self.guest = self.pending = None
        self.text = ""
        self.state = "ended"
        self.seen = set()
        self.deadline = None
        self.buffer = b""

    def check(self):
        require(authorize(self.start)[0] == self.policy)

    def close_guest(self):
        if self.guest is not None:
            self.guest.close()
        self.guest = self.pending = self.deadline = None
        self.text, self.buffer = "", b""

    def stop(self):
        self.close_guest()
        if self.state not in ("stopping", "ended"):
            self.state = "stopping"
            self.supervisor.sendall(b"stop")

    def receive(self):
        # A partial frame or a slow guest must never prevent revocation checks.
        raw = self.guest.recv(8193 - len(self.buffer))
        require(raw)
        self.buffer += raw
        require(len(self.buffer) <= 8192)
        if b"\n" not in self.buffer:
            return
        msg = frame(self.buffer, 8192)
        self.buffer = b""
        self.check()
        if self.state == "starting":
            require(msg == dict(v=1, event="ready", provider=self.start["provider"]))
            self.state = "ready"
        else:
            require(self.pending and msg == dict(v=1, event="assistant", id=self.pending, text=msg["text"]))
            self.text = bounded_display(msg["text"])
            self.pending = None
        self.deadline = None

    def attach(self):
        data, fds, flags, _ = socket.recv_fds(self.supervisor, 32, 1)
        if data == b"ended" and not fds:
            self.close_guest()
            self.state = "ended"
            return
        require(data == b"stream" and len(fds) == 1 and not flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
        stream = socket.socket(fileno=fds[0])
        if self.state == "stopping":
            stream.close()
            return
        require(self.state == "starting" and self.guest is None)
        self.guest = stream
        self.deadline = time.monotonic() + 60

    def send(self, req):
        require(self.state == "ready" and not self.pending and self.guest and not self.buffer)
        try:
            self.guest.settimeout(4)
            self.check()
            validate(req)
            self.guest.sendall(line(dict(v=1, id=req["id"], text=req["text"])))
            # Read exactly through LF. The final result may already be queued.
            end = time.monotonic() + 4
            ack = bytearray()
            while not ack.endswith(b"\n"):
                self.guest.settimeout(end - time.monotonic())
                byte = self.guest.recv(1)
                require(byte and len(ack) < 128)
                ack.extend(byte)
            require(frame(ack, 128) == dict(v=1, event="accepted", id=req["id"]))
            self.guest.settimeout(None)
            self.pending, self.text = req["id"], ""
            self.deadline = time.monotonic() + 300
            self.check()
        except Exception:
            self.stop()
            raise

    def end(self, req):
        # The broker has consumed the confirmed lease. Do not close the guest
        # stream as a proxy for cleanup. Only the owner can acknowledge it.
        require(self.state == "ready" and self.guest is not None)
        self.check()
        validate(req)
        self.state = "stopping"
        self.supervisor.sendall(ctx.encode(req))
        if select.select([self.supervisor], [], [], 5)[0]:
            self.attach()
            require(self.state == "ended")

    def handle(self, req):
        validate(req)
        policy, _ = authorize(req)
        require(req["id"] not in self.seen)
        self.seen.add(req["id"])
        if req["op"] == "start":
            require(self.state == "ended")
            self.start, self.policy, self.state = req, policy, "starting"
            self.supervisor.sendall(ctx.encode(req))
            # Wait for durable reservation only, never VM startup.
            require(self.supervisor.recv(32) == b"reserved")
        else:
            require(self.start and all(req[k] == self.start[k] for k in (*SCOPE, "session_id", "provider")))
            require(self.state != "stopping" or req["op"] == "watch")
            if req["op"] == "send":
                self.send(req)
            if req["op"] == "end":
                self.end(req)
        self.check()
        state = self.state
        if state == "stopping":
            state = "uncertain" if req["op"] == "end" else "starting"
        result = dict(id=req["id"], session_id=req["session_id"], provider=req["provider"], state=state)
        if req["op"] == "watch":
            result["text"] = self.text if self.state == "ready" else ""
        return result

    def exchange(self, sock):
        broker(sock)
        data = bytearray()
        end = time.monotonic() + 3
        while True:
            sock.settimeout(end - time.monotonic())
            raw = sock.recv(4097 - len(data))
            if not raw:
                break
            data.extend(raw)
            require(len(data) <= 4096)
        reply = line(self.handle(frame(data, 4096)))
        require(len(reply) <= 8192)
        sock.settimeout(1)
        sock.sendall(reply)

    def run(self, listener):
        self.supervisor.settimeout(3)
        while True:
            readers = [listener, self.supervisor]
            if self.guest and self.state != "stopping":
                readers.append(self.guest)
            ready = select.select(readers, [], [], 1)[0]
            if self.supervisor in ready:
                self.attach()
            if self.state in ("starting", "ready"):
                try:
                    self.check()
                    require(self.deadline is None or self.deadline > time.monotonic())
                    if self.guest and self.guest in ready:
                        self.receive()
                except Exception:
                    self.stop()
            if listener in ready:
                with listener.accept()[0] as client:
                    try:
                        self.exchange(client)
                    except Exception:
                        pass  # Denials and unknown outcomes close silently.
