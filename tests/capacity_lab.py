"""One-shot offline stdio peer for Mac transport tests. Never install this file."""
import argparse
import base64
import io
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from crescendo import channel, context as ctx, pairing, pve
from crescendo.context import require

NODES = ("edge-01", "edge-02")
FIXED_TIME = 1797521400
GIB = 1 << 30


class Lab:
    """Substitute only lab identity, local I/O, clock and the PVE HTTPS origin."""

    def __init__(self, node, scenario="ok", api_pin="b" * 64, grant="read"):
        index = NODES.index(node) + 1
        self.key = "lab-" + node
        self.device = "mac-" + node
        self.marker = str(index) * 32
        self.row = dict(site="northwind-lab", node=node, workspace="lab", environment="test",
                        stack="demo", change="fixture", expires=4102444800, operators=[],
                        route=dict(kind="lan", provider="lab", host="reader.example.invalid", port=22),
                        devices={self.device: grant}, provision=None, controls={"api": api_pin} if api_pin else {})
        self.request = dict(v=1, method="fleet.capacity", context=self.key, revision=ctx.digest(self.row),
                            id=f"2da9f71b-04e7-4408-8045-07d56d1600f{index}")
        # Public-only placeholder for the already authenticated forced command.
        blob = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([index]) * 32
        public = "ssh-ed25519 " + base64.b64encode(blob).decode()
        self.authorized = (pairing.binding(self.key, self.device) + self.marker + '" ' +
                           public + " " + self.request["revision"] + "\n").encode()
        if scenario == "revoked":
            self.authorized = b""
        self.scenario = scenario
        self.paths = []
        self.data = {
            "/cluster/status": [dict(type="cluster", name=self.row["site"], quorate=1),
                                *[dict(type="node", name=name, online=1) for name in NODES]],
            f"/nodes/{node}/status": dict(cpu=0.125 * index, cpuinfo=dict(cpus=8 * index),
                                          memory=dict(used=9 * index * GIB, total=32 * index * GIB),
                                          unrelated="private"),
            f"/nodes/{node}/storage": [
                dict(storage="pool", active=1, enabled=1, shared=1, total=256 * GIB,
                     used=96 * GIB, avail=160 * GIB, path="/private"),
                dict(storage="local", active=1, enabled=1, shared=0, total=128 * index * GIB,
                     used=32 * index * GIB, avail=90 * index * GIB, content="private")],
        }

    def protected(self, path, limit=65536):
        data = {ctx.BASE / "contexts" / (self.key + ".json"): ctx.encode(self.row),
                ctx.BASE / "authorized_keys": self.authorized}[path]
        require(len(data) <= limit)
        return data

    def call(self, service, message):
        require(service == "reader")
        wire = channel.read(io.BytesIO(ctx.encode(message) + b"\n"))
        result = channel.dispatch(service, channel.USERS["bridge"], wire)
        if self.scenario == "revoke-in-flight":
            self.authorized = b""
        if self.scenario == "grant-changed":
            self.row["devices"][self.device] = "propose"
        if self.scenario == "stale":
            result["observed_at"] -= 120
        if self.scenario == "wrong-node":
            result["node"] = next(n for n in NODES if n != result["node"])
        return channel.read(io.BytesIO(ctx.encode({"result": result}) + b"\n"), 8192)

    def exchange(self, frame, now=None):
        require(len(frame) <= 2048 and frame.count(b"\n") == 1 and frame.endswith(b"\n"))
        require(ctx.decode(frame)["method"] == "fleet.capacity")
        source = SimpleNamespace(buffer=io.BytesIO(frame), isatty=lambda: False)
        origin = SimpleNamespace(pw_name=channel.USERS["bridge"])
        clock = now if now is not None else time.time()
        with (patch.object(ctx, "protected_bytes", self.protected),
              patch.object(channel.pwd, "getpwuid", return_value=origin),
              patch.object(channel.signal, "alarm"),
              patch.object(sys, "stdin", source),
              patch.object(channel, "call", self.call),
              patch.object(time, "time", return_value=clock),
              patch.object(pve, "Reader", LabReader),
              patch.object(pve, "destination", return_value=({}, None, "b" * 64)),
              patch.object(pve.http.client, "HTTPSConnection") as https):
            def request(method, path, body, headers):
                require(method == "GET" and body is None and path.startswith("/api2/json/"))
                self.paths.append(path.removeprefix("/api2/json"))
                return None
            conn = https.return_value
            conn.request.side_effect = request
            conn.getresponse.return_value.status = 200
            conn.getresponse.return_value.read.side_effect = lambda limit: ctx.encode({"data": self.data[self.paths[-1]]})
            reply = channel.bridge(self.key, self.device, self.marker)
        wire = ctx.encode(reply) + b"\n"
        require(len(wire) <= 8192)
        return wire


class LabReader(pve.Reader):
    def __init__(self):
        # Do not load any endpoint, CA, systemd credential or environment variable.
        self.host, self.port = "reader.example.invalid", 443
        self.policy_digest = "b" * 64
        self.auth, self.tls = "", None


def fixture():
    samples = []
    for node in NODES:
        lab = Lab(node)
        reply = lab.exchange(ctx.encode(lab.request) + b"\n", now=FIXED_TIME)
        samples.append(dict(site=lab.row["site"], node=node, request=lab.request, response=ctx.decode(reply)))
    return samples


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("node", choices=(*NODES, "fixture"))
    parser.add_argument("--scenario", choices=("ok", "revoked", "revoke-in-flight", "stale", "wrong-node"),
                        default="ok")
    args = parser.parse_args()
    try:
        if args.node == "fixture":
            print(ctx.encode(fixture()).decode())
        else:
            sys.stdout.buffer.write(Lab(args.node, args.scenario).exchange(sys.stdin.buffer.readline(2049)))
    except Exception:
        sys.exit("Synthetic capacity read refused")
