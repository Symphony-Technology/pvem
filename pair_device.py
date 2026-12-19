#!/usr/bin/env python3
"""Crescendo Mac pairing reference client. Run from a trusted checkout."""
import argparse
import os
import subprocess
import sys
import time
import uuid
from pathlib import Path
from crescendo import capacity, context as ctx, pairing

BASE = Path.home() / "Library/Application Support/Crescendo Workspaces/PVEM"
KEYS = Path.home() / ".ssh/pvem"
PROFILE = Path(__file__).resolve().parent / "packaging/crescendo/ssh-client.conf.example"


def profile_path(key):
    return BASE / "Networks" / (ctx.identifier(key) + ".json")


def save_network(key, kind, provider, name):
    profile = {"id": ctx.identifier(key), "kind": kind, "provider": ctx.identifier(provider), "name": name}
    ctx.require(kind in ("lan", "vpn", "mesh", "cloud") and name.isprintable() and 0 < len(name) <= 60)
    path = profile_path(key)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(ctx.encode(profile))


def network(key, route):
    profile = ctx.decode(profile_path(key).read_bytes())
    ctx.require(profile["id"] == key and set(profile) == {"kind", "provider", "id", "name"})
    ctx.route(route)
    ctx.require(all(profile[k] == route[k] for k in ("kind", "provider")))
    return profile


def pair(profile_id):
    invitation = ctx.decode(input("Paste the invitation: ").encode())
    ctx.require(set(invitation) == {*ctx.LABELS, "context", "revision", "host", "nonce",
                                    "expires", "device", "grant", "until", "route"})
    profile = network(profile_id, invitation["route"])
    ctx.require(time.time() < invitation["until"] <= time.time() + 330)
    host = pairing.public(invitation["host"])
    print("Saved profile", ctx.encode(profile).decode())
    print(ctx.encode(invitation).decode())
    print("Host", pairing.fingerprint(host))
    ctx.require(input("Enter the independently verified host fingerprint: ").strip() == pairing.fingerprint(host))
    ctx.require(invitation["until"] > time.time())
    KEYS.mkdir(mode=0o700, parents=True, exist_ok=True)
    identity = KEYS / ctx.identifier(invitation["device"])
    identity.mkdir(mode=0o700)
    key = identity / "device"
    subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-a", "64", "-f", str(key)], check=True)
    pub = pairing.public(key.with_suffix(".pub").read_text())
    signed = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "sign", "-f", str(key), "-n", pairing.NS],
                            input=ctx.encode(invitation), stdout=subprocess.PIPE, check=True)
    ctx.require(invitation["until"] > time.time())
    (identity / "known_hosts").write_text("cw-paired-host " + host + "\n")
    binding = {"profile_id": profile_id, "profile_revision": ctx.digest(profile), "invite": invitation}
    (identity / "binding.json").write_bytes(ctx.encode(binding))
    print("Local directory", identity)
    print("Device", pairing.fingerprint(pub))
    print(ctx.encode({"public": pub, "signature": signed.stdout.decode("ascii")}).decode())


def connection(device):
    folder = KEYS / ctx.identifier(device)
    binding = ctx.decode((folder / "binding.json").read_bytes())
    inv = binding["invite"]
    route = inv["route"]
    profile = network(binding["profile_id"], route)
    ctx.require(ctx.digest(profile) == binding["profile_revision"])
    ctx.require(inv["device"] == device and time.time() < inv["expires"])
    ctx.require((folder / "known_hosts").read_text() == "cw-paired-host " + pairing.public(inv["host"]) + "\n")
    # Command-line values take precedence over the example profile defaults.
    return inv, ["/usr/bin/ssh", "-F", str(PROFILE), "-T", "-oBatchMode=no", "-oConnectTimeout=10",
                 "-oHostKeyAlias=cw-paired-host", "-oHostName=" + route["host"], "-p", str(route["port"]),
                 "-oUserKnownHostsFile=~/.ssh/pvem/" + device + "/known_hosts",
                 "-oIdentitiesOnly=yes", "-i", str(folder / "device"), "cw-paired"]


def read(device, method="fleet.read"):
    ctx.require(method in ("fleet.read", "fleet.capacity", "agent.snapshot"))
    inv, command = connection(device)
    if method == "fleet.capacity":
        ctx.require(inv["grant"] == "read")
    req = {"v": 1, "method": method, "id": str(uuid.uuid4()),
           "context": inv["context"], "revision": inv["revision"]}
    proc = subprocess.run(command, input=ctx.encode(req) + b"\n", stdout=subprocess.PIPE, check=True, timeout=80)
    ctx.require(len(proc.stdout) <= 8192)
    reply = ctx.decode(proc.stdout)
    ctx.require(set(reply) == {"id", "context", "revision", "v", "result"})
    ctx.require(all(reply[k] == req[k] for k in ("id", "context", "revision", "v")))
    if method == "fleet.capacity":
        ctx.require(type(reply["v"]) is int and proc.stdout.endswith(b"\n") and proc.stdout.count(b"\n") == 1)
        now = time.time()
        ctx.require(now < inv["expires"])
        capacity.validate(reply["result"], inv, now)
    if method == "agent.snapshot":
        result = reply["result"]
        ctx.require(result["v"] == 1 and result["request_id"] == req["id"] and result["cluster"] == inv["site"])
        ctx.require([n["name"] for n in result["nodes"]] == [inv["node"]])
    print(ctx.encode(reply["result"]).decode())


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    save = commands.add_parser("save-network")
    save.add_argument("id")
    save.add_argument("kind", choices=("lan", "vpn", "mesh", "cloud"))
    save.add_argument("provider")
    save.add_argument("name")
    commands.add_parser("networks")
    commands.add_parser("pair").add_argument("network")
    commands.add_parser("snapshot").add_argument("device")
    commands.add_parser("capacity").add_argument("device")
    commands.add_parser("read").add_argument("device")
    args = parser.parse_args()
    if args.command == "save-network":
        save_network(args.id, args.kind, args.provider, args.name)
    elif args.command == "networks":
        for path in sorted((BASE / "Networks").glob("*.json")):
            print(ctx.encode(ctx.decode(path.read_bytes())).decode())
    elif args.command == "pair":
        pair(args.network)
    else:
        read(args.device, {"snapshot": "agent.snapshot", "read": "fleet.read", "capacity": "fleet.capacity"}[args.command])


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        print("Check the profile, endpoint, grant, expiry and verified fingerprints. No fallback attempted.", file=sys.stderr)
        sys.exit(1)
