"""Local membership and optional setup hints. Never grant access."""
from collections import Counter
import ipaddress
import os
from pathlib import Path
import stat
import sys

from . import advertise, context as ctx, direct_pair

MEMBERS = Path("/etc/pve/.members")
LIMIT = 65536


def _members():
    # pmxcfs generates this file on read. Its advertised size need not match
    # the returned bytes. Bound the read itself and never follow a link.
    for parent in MEMBERS.parents:
        info = parent.lstat()
        ctx.require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    before = MEMBERS.lstat()
    ctx.require(stat.S_ISREG(before.st_mode) and before.st_uid == 0 and not before.st_mode & 0o022)
    with os.fdopen(os.open(MEMBERS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        ctx.require(os.path.samestat(before, os.fstat(stream.fileno())))
        data = stream.read(LIMIT + 1)
        ctx.require(len(data) <= LIMIT and os.path.samestat(before, MEMBERS.lstat()))
    return ctx.decode(data)


def _addresses():
    # Mirror the wizard's endpoint checks on a single kernel snapshot.
    # Count all assignments, including down interfaces, before filtering.
    rows = advertise._interfaces()
    counts = Counter(packed for _, _, packed, _ in rows)
    candidates = []
    for name, flags, packed, mask in rows:
        if (not name or type(flags) is not int or flags < 0 or type(packed) is not bytes
                or type(mask) is not bytes or counts[packed] != 1
                or not flags & advertise._UP or flags & advertise._LOOPBACK):
            continue
        try:
            ip = ipaddress.IPv4Address(packed)
            direct_pair._address(str(ip), mesh=True, lab=False)
            subnet = ipaddress.IPv4Network((ip, str(ipaddress.IPv4Address(mask))), strict=False)
            if subnet.netmask.packed != mask:
                continue
            if subnet.prefixlen >= 31 or ip not in (subnet.network_address, subnet.broadcast_address):
                candidates.append(ip)
        except ValueError:
            continue
    return [str(ip) for ip in sorted(candidates)]


def membership():
    """Read the local identity without any interface discovery or defaults."""
    members = _members()
    ctx.require(type(members) is dict)
    node = ctx.identifier(members["nodename"])
    rows = members["nodelist"]
    ctx.require(type(rows) is dict and node in rows)
    # Do not display a partial cluster or guess between case variants.
    nodes = sorted(ctx.identifier(name) for name in rows)
    ctx.require(len({name.lower() for name in nodes}) == len(nodes))
    ctx.require(all(type(row) is dict for row in rows.values()))
    return members


def _inventory(addresses):
    members = membership()
    node, rows = members["nodename"], members["nodelist"]
    hints = dict(node=node, nodes=sorted(rows))
    if "cluster" in members:
        hints["site"] = ctx.identifier(members["cluster"]["name"])

    # Suggest a literal IP only when both the local PVE mapping and kernel
    # agree. Never choose a peer, resolve a name or infer a default route.
    ip = rows[node].get("ip")
    if ip in addresses and sum(row.get("ip") == ip for row in rows.values()) == 1:
        hints["host"] = ip
    return hints


def discover() -> dict:
    """Return optional site, node, nodes, host and addresses for human review.

    The list of nodes conveys no authorization. Shared-space addresses are
    candidates for NetBird only. The selected route still needs validation.
    """
    if sys.platform != "linux":
        return {}
    hints = {}
    try:
        addresses = _addresses()
        if addresses:
            hints["addresses"] = addresses
    except (OSError, ValueError, TypeError, AttributeError):
        pass
    try:
        hints.update(_inventory(hints.get("addresses", [])))
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        pass
    return hints
