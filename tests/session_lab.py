"""Offline one-shot Mac transport fixture. Uses no actual SSH, adapter or site files."""
import argparse
import base64
import io
import os
import sys
import tempfile
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from crescendo import channel, context as ctx, pairing, session_broker as broker
from crescendo.context import require


def public(index):
    return "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([index])*32).decode()


class Lab:
    key, device, marker = "lab", "mac", "b"*32

    def __init__(self, directory, scenario="ok"):
        self.db = Path(directory) / "synthetic.db"
        self.scenario = scenario
        self.row = dict(site="northwind-lab", node="edge-01", workspace="lab", environment="test",
                        stack="demo", change="fixture", expires=4102444800, operators=["alice"],
                        route=dict(kind="lan", provider="lab", host="session.example.invalid", port=22),
                        devices={"mac": "session"}, provision=None, controls={"session_host": public(1)})
        self.host = public(1)
        self.revision = ctx.digest(self.row)
        self.bind()
        self.calls = []
        self.now = int(time.time())

    def bind(self):
        self.authorized = (pairing.binding(self.key, self.device) + self.marker + '" ' +
                           public(2) + " " + self.revision + "\n").encode()
        if self.scenario == "revoked":
            self.authorized = b""

    def request(self, op, **args):
        return dict(v=1, context=self.key, revision=self.revision, id=str(uuid.uuid4()),
                    method="session." + op, args={"issued_at": self.now, **args})

    def protected(self, path, limit=65536):
        data = {ctx.BASE / "contexts/lab.json": ctx.encode(self.row), pairing.HOST: self.host.encode(),
                ctx.BASE / "authorized_keys": self.authorized}[path]
        require(len(data) <= limit)
        return data

    def vm(self, frame):
        op = frame["op"]
        self.calls.append(op)
        fields = {"context","revision","device","enrollment","id","issued_at","session_id","provider","v","op"}
        require(op in ("start", "watch", "send", "end") and set(frame) == fields | ({"text"} if op == "send" else set()))
        if self.scenario == "lost-" + op:
            raise TimeoutError("private adapter failure")
        if self.scenario == "revoke-in-flight":
            self.authorized = b""
        state = self.scenario if self.scenario in ("starting", "ended") else "ready"
        if op == "end":
            state = "uncertain" if self.scenario == "pending-end" else "ended"
        result = dict(id=frame["id"], session_id=frame["session_id"], provider=frame["provider"], state=state)
        if op == "watch":
            result["text"] = "Synthetic assistant reply." if state == "ready" else ""
        return result

    def call(self, role, message):
        require(role == "session")
        wire = channel.read(io.BytesIO(ctx.encode(message) + b"\n"))
        result = channel.dispatch(role, channel.USERS["bridge"], wire)
        if self.scenario == "revoke-before-reply":
            self.authorized = b""
        return channel.read(io.BytesIO(ctx.encode({"result": result}) + b"\n"), 8192)

    def exchange(self, raw):
        source = SimpleNamespace(buffer=io.BytesIO(raw), isatty=lambda: False)
        with (patch.object(ctx, "protected_bytes", self.protected),
              patch.object(channel.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="pvem-bridge")),
              patch.object(channel.signal, "alarm"),
              patch.object(sys, "stdin", source),
              patch.object(channel, "call", self.call),
              patch.object(time, "time", return_value=self.now),
              patch.object(broker, "DATABASE", self.db),
              patch.object(broker, "exchange", self.vm)):
            return channel.bridge(self.key, self.device, self.marker)

    def run(self, req):
        return self.exchange(ctx.encode(req) + b"\n")["result"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, help="private temporary directory shared across fixture invocations")
    parser.add_argument("--scenario", choices=("ok", "revoked", "revoke-in-flight", "revoke-before-reply",
                                               "lost-start", "lost-send", "lost-end", "pending-end",
                                               "starting", "ended"), default="ok")
    parser.add_argument("--example", action="store_true", help="print a fresh list request instead")
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as scratch:
        directory = args.state or Path(scratch)
        require(directory.is_dir() and not directory.is_symlink() and directory.stat().st_uid == os.getuid()
                and not directory.stat().st_mode & 0o077)
        lab = Lab(directory, args.scenario)
        if args.example:
            print(ctx.encode(lab.request("list")).decode())
            return
        frame = sys.stdin.buffer.read(2049)
        require(len(frame) <= 2048)
        print(ctx.encode(lab.exchange(frame)).decode())


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Synthetic session request refused")
