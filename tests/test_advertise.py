"""No DNS, system bus, service browser, live interfaces or multicast traffic."""
import ctypes as c
import ipaddress
import socket
import sys
import threading
import unittest
from unittest.mock import patch

from crescendo import advertise as ad

IP = "10.10.9.17"
LAN = (b"fixture0", 0x1001, ipaddress.IPv4Address(IP).packed, bytes((255, 255, 255, 0)))
GROUP = b"/Client7/EntryGroup9"


class FakeBus:
    def __init__(self):
        self.calls = []
        self.closed = threading.Event()
        self.fail = None
        self.state = 2

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.closed.set()

    def call(self, path, method, signature="", *args):
        self.calls.append((path, method, signature, *args))
        if method == self.fail:
            raise OSError()
        return {b"EntryGroupNew": GROUP, b"GetState": self.state}.get(method)


class Publication(unittest.TestCase):
    def setUp(self):
        self.bus = FakeBus()
        self.enterContext(patch.object(ad.sys, "platform", "linux"))
        self.local = self.enterContext(patch.object(ad, "_interfaces", return_value=[LAN]))
        self.index = self.enterContext(patch.object(ad.socket, "if_nametoindex", return_value=17))
        self.connect = self.enterContext(patch.object(ad, "_Bus", return_value=self.bus))
        self.enterContext(patch.object(ad.socket, "socket", side_effect=AssertionError("unexpected socket")))

    def test_one_ipv4_interface_random_host_no_txt_then_free(self):
        names = []
        for _ in range(2):
            self.bus.calls.clear()
            with ad.announce(IP, 9443) as ok:
                self.assertTrue(ok)
                name = self.bus.calls[2][6]
                names.append(name)
                self.assertRegex(name, r"^cw-pvem-[0-9a-f]{12}$")
                self.assertEqual(self.bus.calls, [
                    (b"/", b"EntryGroupNew", ""),
                    (GROUP, b"AddAddress", "iiuss", 17, 0, 272, name + ".local", IP),
                    (GROUP, b"AddService", "iiussssq", 17, 0, 288, name, "_cw-pvem._tcp",
                     "local", name + ".local", 9443),
                    (GROUP, b"Commit", ""),
                    (GROUP, b"GetState", ""),
                ])
            self.assertEqual(self.bus.calls[-1], (GROUP, b"Free", ""))
            self.assertTrue(self.bus.closed.is_set())
        self.assertNotEqual(*names)
        self.index.assert_called_with("fixture0")

    def test_no_multicast_on_unselected_routes(self):
        for address in ("0.0.0.0", "127.0.0.1", "100.64.40.1", "::1", "169.254.1.1", "8.8.8.8",
                        "224.0.0.251", "10.0.0.1%en0", "site.local", 1234):
            with ad.announce(address, 9443) as published:
                self.assertFalse(published)
        for port in (True, "9443", 0, -1, 22, 9444, 65536):
            with ad.announce(IP, port) as published:
                self.assertFalse(published)
        self.local.assert_not_called()
        self.connect.assert_not_called()

    def test_reject_ambiguous_down_loop_tunnel_unicast_and_broadcast(self):
        for rows in ([], [LAN, LAN], *[[(LAN[0], flag, *LAN[2:])] for flag in (0x1000, 0x1009, 0x1011, 1)]):
            self.local.return_value = rows
            with ad.announce(IP, 9443) as published:
                self.assertFalse(published)
        for ip in ("10.4.0.0", "10.4.0.255"):
            self.local.return_value = [(LAN[0], LAN[1], ipaddress.IPv4Address(ip).packed, LAN[3])]
            with ad.announce(ip, 9443) as published:
                self.assertFalse(published)
        self.connect.assert_not_called()

    def test_no_commit_if_bound_address_moves_before_publication(self):
        self.local.side_effect = [[LAN], []]
        with ad.announce(IP, 9443) as published:
            self.assertFalse(published)
        self.assertNotIn(b"Commit", [c[1] for c in self.bus.calls])
        self.assertEqual(self.bus.calls[-1][1], b"Free")

    def test_early_withdrawal_on_interface_change(self):
        with ad.announce(IP, 9443) as published:
            self.assertTrue(published)
            self.index.return_value = 29
            self.assertTrue(self.bus.closed.wait(2))
        self.assertEqual(self.bus.calls[-1][1], b"Free")
        self.connect.assert_called_once()

    def test_missing_facilities_and_collision_leave_manual_address_available(self):
        self.connect.side_effect = OSError()
        with ad.announce(IP, 9443) as published:
            self.assertFalse(published)
        self.connect.side_effect = None
        self.bus.state = 3
        with ad.announce(IP, 9443) as published:
            self.assertFalse(published)
        self.assertTrue(self.bus.closed.is_set())
        self.assertEqual(self.bus.calls[-1][1], b"Free")

    def test_failure_during_add_or_cleanup_does_not_mask_worker_failure(self):
        self.bus.fail = b"AddService"
        with ad.announce(IP, 9443) as published:
            self.assertFalse(published)
        self.assertTrue(self.bus.closed.is_set())
        self.assertEqual(self.bus.calls[-1][1], b"Free")
        self.bus.closed.clear()
        self.bus.fail = b"Free"
        with self.assertRaisesRegex(OSError, "listener closed"):
            with ad.announce(IP, 9443) as published:
                self.assertTrue(published)
                raise OSError("listener closed")
        self.assertTrue(self.bus.closed.is_set())

    def test_deadline_withdraws_without_waiting_for_the_caller(self):
        self.assertLessEqual(ad._LIFETIME, 300)
        with patch.object(ad, "_LIFETIME", 0.1), ad.announce(IP, 9443) as ok:
            self.assertTrue(ok)
            self.assertTrue(self.bus.closed.wait(1))
        self.assertEqual(self.bus.calls[-1][1], b"Free")


@unittest.skipUnless(sys.platform == "linux", "Linux sd-bus ABI")
class MessageEncoding(unittest.TestCase):
    def test_marshals_exact_avahi_signatures_without_activating_any_service(self):
        # Bind libsystemd to an anonymous, disconnected-from-the-system
        # UNIX socket pair. Intercept calls before a single method is sent.
        try:
            bus = ad._Bus()
        except (AttributeError, OSError):
            self.skipTest("Optional local sd-bus library unavailable")
        lib = bus.lib
        lib.sd_bus_set_fd.argtypes = [c.c_void_p, c.c_int, c.c_int]
        lib.sd_bus_message_get_signature.argtypes = [c.c_void_p, c.c_int]
        lib.sd_bus_message_get_signature.restype = c.c_char_p
        lib.sd_bus_message_get_auto_start.argtypes = [c.c_void_p]
        observed = []

        def capture(_, msg, timeout, error, reply):
            self.assertLessEqual(timeout, 400_000)
            self.assertEqual(lib.sd_bus_message_get_auto_start(msg), 0)
            observed.append(lib.sd_bus_message_get_signature(msg, 1))
            return 1

        client, peer = socket.socketpair()
        with client, peer:
            fd = client.detach()
            with patch.object(lib, "sd_bus_set_address", lambda b, _: lib.sd_bus_set_fd(b, fd, fd)), \
                    patch.object(lib, "sd_bus_call", capture), bus:
                bus.call(GROUP, b"AddAddress", "iiuss", 7, 0, 272, "fixture.local", IP)
                bus.call(GROUP, b"AddService", "iiussssq", 7, 0, 288, "fixture", ad.SERVICE,
                         "local", "fixture.local", 9443)
                bus.call(GROUP, b"Commit")
                bus.call(GROUP, b"Free")
        self.assertEqual(observed, [b"iiuss", b"iiussssqaay", b"", b""])


if __name__ == "__main__":
    unittest.main()
