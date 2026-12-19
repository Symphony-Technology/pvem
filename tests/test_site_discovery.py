"""Synthetic pmxcfs file and interface snapshot. No actual site or network."""
import importlib
import ipaddress
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from crescendo import advertise, context as ctx, site_discovery as discovery

LOCAL = "10.10.7.4"
REMOTE = "10.10.7.5"


def interface(ip, flags=1, prefix=24):
    mask = ipaddress.IPv4Network((0, prefix)).netmask.packed
    return b"fixture", flags, ipaddress.IPv4Address(ip).packed, mask


class Discovery(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.path = root / ".members"
        self.enterContext(patch.object(discovery, "MEMBERS", self.path))
        self.enterContext(patch.object(discovery.sys, "platform", "linux"))
        self.interfaces = self.enterContext(patch.object(advertise, "_interfaces", return_value=[interface(LOCAL)]))
        for owner, name in ((socket, "socket"), (socket, "getaddrinfo"), (socket, "gethostname"),
                            (socket, "gethostbyname"), (subprocess, "Popen")):
            self.enterContext(patch.object(owner, name, side_effect=AssertionError(name)))
        self.members = dict(cluster=dict(name="lab", quorate=1), nodename="edge-b",
                            nodelist={"edge-b": dict(ip=LOCAL, online=1), "edge-a": dict(ip=REMOTE, online=0)})
        self.write()
        # Simulate root ownership only. Retain real file types, modes and inodes.
        self.owner = 0
        lstat = Path.lstat

        def metadata(path):
            info = list(lstat(path))
            if path in self.path.parents:
                info[0] &= ~0o022
                info[4] = 0
            elif path == self.path:
                info[4] = self.owner
            return os.stat_result(info)

        self.enterContext(patch.object(Path, "lstat", metadata))

    def write(self):
        self.path.write_bytes(ctx.encode(self.members))
        self.path.chmod(0o640)

    def test_exact_projection_local_host_and_informational_offline_peer(self):
        self.members["unrelated"] = {"private": "ignored"}
        self.write()
        with patch.dict(os.environ, {"HOSTNAME": "wrong", "PVE_NODE": "wrong"}, clear=True):
            self.assertEqual(discovery.discover(), dict(site="lab", node="edge-b", nodes=["edge-a", "edge-b"],
                                                       host=LOCAL, addresses=[LOCAL]))
        self.interfaces.assert_called_once_with()

    def test_addresses_sorted_by_ip_no_route_selection(self):
        self.interfaces.return_value += [interface("100.64.12.3", 17, 32), interface("172.20.1.2"),
                                         interface("10.0.2.1", 1, 31)]
        self.assertEqual(discovery.discover()["addresses"], ["10.0.2.1", LOCAL, "100.64.12.3", "172.20.1.2"])

    def test_no_public_unassigned_duplicate_loopback_or_unusable_addresses(self):
        self.interfaces.return_value += [
            interface(LOCAL, 0), interface("172.18.1.5", 9), interface("10.20.0.2", 0),
            interface("10.0.2.0"), interface("10.0.2.255"), interface("127.0.0.1"),
            interface("169.254.1.2"), interface("100.128.0.1"), interface("192.0.2.1"),
            interface("224.0.0.1"), interface("0.0.0.0"), interface("8.8.8.8"),
            (*interface(REMOTE)[:3], bytes([255, 0, 255, 0])), (*interface("10.0.2.6")[:3], bytes([0, 0, 0, 255])),
        ]
        self.assertEqual(discovery.discover(), dict(site="lab", node="edge-b", nodes=["edge-a", "edge-b"]))

    def test_api_host_requires_a_unique_local_node_mapping(self):
        for value in (None, 1, {}, "edge-b", "edge-b.example.test", "10.7.0.8", LOCAL + "\n", "127.0.0.1"):
            with self.subTest(value=value):
                self.members["nodelist"]["edge-b"]["ip"] = value
                self.write()
                self.assertNotIn("host", discovery.discover())
        self.members["nodelist"]["edge-b"]["ip"] = LOCAL
        self.members["nodelist"]["edge-a"]["ip"] = LOCAL
        self.write()
        self.assertNotIn("host", discovery.discover())

    def test_malformed_inventory_does_not_supply_partial_or_ambiguous_scope(self):
        nodes = self.members["nodelist"]
        for change in (dict(nodename="missing"), dict(nodename=[]), dict(cluster=None), dict(nodelist=[]),
                       dict(cluster={"name": "bad\x1b[0m"}), dict(cluster={"name": "x"*49}),
                       dict(nodelist={**nodes, "invalid/name": {}}), dict(nodelist={**nodes, "EDGE-B": {}}),
                       dict(nodelist={**nodes, "extra": None})):
            with self.subTest(change=change):
                self.path.write_bytes(ctx.encode(dict(self.members, **change)))
                self.assertEqual(discovery.discover(), {"addresses": [LOCAL]})

    def test_unreadable_malformed_oversized_or_duplicate_json(self):
        for data in (b"", b"\xff", b"[]", b"{" + b" " * discovery.LIMIT + ctx.encode(self.members)[1:],
                     b'{"nodename":"edge-b",' + ctx.encode(self.members)[1:], b"[" * 2000 + b"]" * 2000):
            self.path.write_bytes(data)
            self.assertEqual(discovery.discover(), {"addresses": [LOCAL]})
        self.path.unlink()
        self.assertEqual(discovery.discover(), {"addresses": [LOCAL]})

    def test_unsafe_inventory_is_never_opened(self):
        with patch.object(os, "open", side_effect=AssertionError("unsafe file opened")):
            self.owner = 1000
            self.assertEqual(discovery.discover(), {"addresses": [LOCAL]})
            self.owner = 0
            self.path.chmod(0o666)
            self.assertEqual(discovery.discover(), {"addresses": [LOCAL]})
            self.path.unlink()
            self.path.symlink_to(self.path.parent / "missing")
            self.assertEqual(discovery.discover(), {"addresses": [LOCAL]})

    def test_failures_are_independent_no_cached_defaults(self):
        self.assertIn("host", discovery.discover())
        self.interfaces.side_effect = OSError("unavailable")
        self.assertEqual(discovery.discover(), dict(site="lab", node="edge-b", nodes=["edge-a", "edge-b"]))
        self.path.unlink()
        self.assertEqual(discovery.discover(), {})

    def test_non_linux_never_uses_linux_abi(self):
        with patch.object(discovery.sys, "platform", "darwin"), patch.object(discovery, "_members") as read:
            self.assertEqual(discovery.discover(), {})
        self.interfaces.assert_not_called()
        read.assert_not_called()

    def test_no_discovery_at_import(self):
        with patch.object(Path, "lstat", side_effect=AssertionError("inspected inventory")), \
                patch.object(os, "open", side_effect=AssertionError("opened file")):
            importlib.reload(discovery)
        self.interfaces.assert_not_called()
