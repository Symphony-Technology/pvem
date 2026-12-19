"""Private to a network-none fixture. No installation or operator entry point."""
import os
from pathlib import Path
import select
import socket
import sys
import time

LAB = Path("/lab")
# Docker Desktop also lists dormant kernel tunnel interfaces under --network=none.
# Require loopback to be the only interface with Linux IFF_UP set.
def active_interfaces():
    return {name for _, name in socket.if_nameindex()
            if int((Path("/sys/class/net") / name / "flags").read_text(), 16) & 1}


if (not Path("/.dockerenv").is_file() or Path.cwd() != LAB or os.getenv("CW_ISOLATED_LAB") != "1"
        or len(Path("/proc/net/route").read_text().splitlines()) > 1
        or active_interfaces() != {"lo"}):
    sys.exit(1)

# Run the extracted development worker without installing or modifying it.
sys.path.insert(0, str(LAB / "worker/usr/lib/pvem-workspaces"))
from crescendo import context as ctx, pairing
from crescendo.context import require

HOST = "127.0.0.1"
ARGS = ("inventory", "lab-read", "sessions", "lab-session")


def relay(port):
    """Pass opaque TLS from docker exec to the one local worker, never a caller-supplied route."""
    require(not os.isatty(0) and not os.isatty(1))
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as peer:
        peer.settimeout(5)
        peer.connect((HOST, port))
        readers = [peer, 0]
        until = time.monotonic() + 300
        remaining = 128 * 1024
        while True:
            readable = select.select(readers, [], [], max(0, until - time.monotonic()))[0]
            require(readable)
            for source in readable:
                data = peer.recv(16384) if source is peer else os.read(0, 16384)
                remaining -= len(data)
                require(remaining >= 0)
                if source is peer:
                    # Private pipe framing only. A zero-sized block reports server
                    # EOF even if Docker is still waiting for standard input.
                    sys.stdout.buffer.write(len(data).to_bytes(2, "big") + data)
                    sys.stdout.buffer.flush()
                    if not data:
                        return
                elif data:
                    peer.sendall(data)
                else:
                    readers.remove(0)
                    peer.shutdown(socket.SHUT_WR)


def configure(kind):
    require(kind in ("lan", "mesh") and pairing.authorized() == [])
    for key in ARGS[::2]:
        row = ctx.context(key)
        route = row["route"]
        require(route["host"] == HOST and route["kind"] == "lan" and route["provider"] == "lab")
        if kind == "mesh":
            route.update(kind="mesh", provider="netbird")
            pairing.save(ctx.BASE / "contexts" / (key + ".json"), ctx.encode(row), 0o644)


def status(expected):
    # Exit status only. A stale/duplicate/unrelated entry also fails the count.
    roles = {"none": (), "read": ("read",), "session": ("session",), "both": ("read", "session")}[expected]
    require(len(pairing.authorized()) == len(roles))
    for role, key, device in zip(("read", "session"), ARGS[::2], ARGS[1::2]):
        if role in roles:
            row = ctx.context(key)
            require(row["devices"] == {device: role})
            pairing.current(key, device, ctx.digest(row))


def pair(port):
    from crescendo import direct_pair

    require(all(os.isatty(fd) for fd in (0, 1, 2)))
    require(ctx.context("inventory")["route"]["port"] != port)
    require(direct_pair.serve(HOST, port, *ARGS, lab=True) == 0)
    # The synthetic VM adapter needs the same enrollment-bound policy as the
    # staging fixture. It never participates in verification or publication.
    pairing.current(*ARGS[:2], ctx.digest(ctx.context("inventory")))
    revision = ctx.digest(ctx.context("sessions"))
    marker, public = pairing.enrolled_key(*ARGS[2:], revision)
    policy = dict(context="sessions", revision=revision, device="lab-session", enrollment=marker,
                  device_fingerprint=pairing.fingerprint(public), template=191,
                  providers=["claude", "codex"], guest_sha256="a"*64)
    pairing.save(ctx.BASE / "vm-chat.json", ctx.encode(policy), 0o644)


if __name__ == "__main__":
    try:
        os.umask(0o077)
        action, arg = sys.argv[1:]
        if action == "configure":
            configure(arg)
        elif action == "status":
            status(arg)
        else:
            port = int(arg)
            require(1024 <= port <= 65535)
            {"pair": pair, "relay": relay}[action](port)
    except Exception:
        sys.exit(1)
