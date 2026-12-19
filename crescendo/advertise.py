"""Temporary IPv4 LAN publication for the direct pairing window.

Call only for a selected LAN route, inside the listener's expiry scope. The
existing local Avahi daemon owns mDNS. Nothing here listens, browses, starts
a service or joins a multicast group. A false result means use the exact IP.
"""
import ctypes as c
import ipaddress
import re
import secrets
import socket
import sys
import sysconfig
import threading
import time
from contextlib import contextmanager

SERVICE = "_cw-pvem._tcp"
_LAN = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
# Linux net/if.h, Avahi common/defs.h and common/address.h.
_UP, _LOOPBACK, _POINT_TO_POINT, _MULTICAST = 1, 8, 16, 4096
_INET, _NO_REVERSE, _NO_COOKIE, _USE_MULTICAST = 0, 16, 32, 256
_AVAHI = b"org.freedesktop.Avahi"
_GROUP = b"org.freedesktop.Avahi.EntryGroup"
_LIFETIME = 300


class _Address(c.Structure):
    _fields_ = [("family", c.c_ushort), ("port", c.c_ushort), ("ip", c.c_ubyte * 4), ("pad", c.c_byte * 8)]


class _Interface(c.Structure):
    pass


_Interface._fields_ = [("next", c.POINTER(_Interface)), ("name", c.c_char_p), ("flags", c.c_uint),
                       ("address", c.POINTER(_Address)), ("mask", c.POINTER(_Address)),
                       ("other", c.c_void_p), ("data", c.c_void_p)]


def _interfaces():
    """Local kernel addresses only. Do not infer a route from a default interface."""
    libc = c.CDLL(None)
    head = c.POINTER(_Interface)()
    libc.getifaddrs.argtypes = [c.POINTER(type(head))]
    libc.freeifaddrs.argtypes = [type(head)]
    libc.freeifaddrs.restype = None
    if libc.getifaddrs(c.byref(head)) != 0:
        raise OSError()
    rows = []
    try:
        entry = head
        while entry:
            row = entry.contents
            if row.address and row.mask and row.address.contents.family == socket.AF_INET:
                rows.append((row.name, row.flags, bytes(row.address.contents.ip), bytes(row.mask.contents.ip)))
            entry = row.next
    finally:
        libc.freeifaddrs(head)
    return rows


def _interface(ip):
    matches = [r for r in _interfaces() if r[2] == ip.packed]
    if len(matches) != 1:
        return None
    name, flags, _, mask = matches[0]
    if flags & (_LOOPBACK | _POINT_TO_POINT) or (flags & (_UP | _MULTICAST)) != (_UP | _MULTICAST):
        return None
    subnet = ipaddress.IPv4Network((ip, str(ipaddress.IPv4Address(mask))), strict=False)
    if ip in (subnet.network_address, subnet.broadcast_address):
        return None
    index = socket.if_nametoindex(name.decode("ascii"))
    return (index, name) if index > 0 else None


def _ok(rc):
    if rc < 0:
        raise OSError("Local DNS-SD unavailable")
    return rc


class _Bus:
    """Private libsystemd sd-bus connection to Avahi, never the user bus.

    Use only fixed-signature functions. The sole array is an empty TXT list.
    The client connection owns the entry group and closing it also withdraws
    the group when an explicit Free fails.
    """
    def __init__(self):
        arch = sysconfig.get_config_var("MULTIARCH") or ""
        if not re.fullmatch(r"[a-zA-Z0-9_-]+", arch):
            raise OSError()
        self.lib = c.CDLL("/usr/lib/" + arch + "/libsystemd.so.0")
        ptr, string, byte, integer = c.c_void_p, c.c_char_p, c.c_char, c.c_int
        out = c.POINTER(ptr)
        for name, args in (
                ("new", [out]), ("set_address", [ptr, string]), ("set_bus_client", [ptr, integer]),
                ("start", [ptr]), ("message_new_method_call", [ptr, out, string, string, string, string]),
                ("message_set_auto_start", [ptr, integer]), ("message_append_basic", [ptr, byte, ptr]),
                ("message_open_container", [ptr, byte, string]), ("message_close_container", [ptr]),
                ("call", [ptr, ptr, c.c_uint64, ptr, out]), ("message_read_basic", [ptr, byte, ptr]),
                ("message_unref", [ptr]), ("close_unref", [ptr])):
            function = getattr(self.lib, "sd_bus_" + name)
            function.argtypes = args
            function.restype = ptr if name.endswith("unref") else integer
        self.bus = ptr()

    def __enter__(self):
        api = self.lib
        _ok(api.sd_bus_new(c.byref(self.bus)))
        try:
            _ok(api.sd_bus_set_address(self.bus, b"unix:path=/run/dbus/system_bus_socket"))
            _ok(api.sd_bus_set_bus_client(self.bus, 1))
            _ok(api.sd_bus_start(self.bus))
            return self
        except BaseException:
            api.sd_bus_close_unref(self.bus)
            raise

    def __exit__(self, *_):
        self.lib.sd_bus_close_unref(self.bus)

    def call(self, path, method, signature="", *args):
        api = self.lib
        msg, reply = c.c_void_p(), c.c_void_p()
        interface = b"org.freedesktop.Avahi.Server" if path == b"/" else _GROUP
        _ok(api.sd_bus_message_new_method_call(self.bus, c.byref(msg), _AVAHI, path, interface, method))
        try:
            _ok(api.sd_bus_message_set_auto_start(msg, 0))
            types = {"i": c.c_int32, "u": c.c_uint32, "q": c.c_uint16}
            for kind, value in zip(signature, args, strict=True):
                arg = c.c_char_p(value.encode("ascii")) if kind == "s" else c.byref(types[kind](value))
                _ok(api.sd_bus_message_append_basic(msg, kind.encode("ascii"), arg))
            if method == b"AddService":
                _ok(api.sd_bus_message_open_container(msg, b"a", b"ay"))
                _ok(api.sd_bus_message_close_container(msg))
            _ok(api.sd_bus_call(self.bus, msg, 400_000, None, c.byref(reply)))
            if method in (b"EntryGroupNew", b"GetState"):
                kind, result = (b"o", c.c_char_p()) if method == b"EntryGroupNew" else (b"i", c.c_int32())
                if api.sd_bus_message_read_basic(reply, kind, c.byref(result)) != 1:
                    raise OSError()
                return result.value
        finally:
            api.sd_bus_message_unref(reply)
            api.sd_bus_message_unref(msg)


def _publish(ip, port, selected, ready, stop, expires):
    try:
        with _Bus() as bus:
            group = bus.call(b"/", b"EntryGroupNew")
            if not group or group == b"/":
                return
            try:
                instance = "cw-pvem-" + secrets.token_hex(6)
                host = instance + ".local"
                index, _ = selected
                bus.call(group, b"AddAddress", "iiuss", index, _INET, _NO_REVERSE | _USE_MULTICAST, host, str(ip))
                bus.call(group, b"AddService", "iiussssq", index, _INET, _NO_COOKIE | _USE_MULTICAST,
                         instance, SERVICE, "local", host, port)
                if stop.is_set() or _interface(ip) != selected:
                    return
                bus.call(group, b"Commit")
                while not stop.is_set() and time.monotonic() < expires:
                    state = bus.call(group, b"GetState")
                    if state == 2:  # AVAHI_ENTRY_GROUP_ESTABLISHED
                        break
                    if state not in (0, 1):
                        return
                    stop.wait(.1)
                else:
                    return
                if _interface(ip) == selected:
                    ready.set()
                while _interface(ip) == selected:
                    remaining = expires - time.monotonic()
                    if remaining <= 0 or stop.wait(min(1, remaining)):
                        break
            finally:
                bus.call(group, b"Free")
    except (AttributeError, OSError, ValueError, c.ArgumentError):
        pass  # Discovery is optional. Do not log interface or D-Bus data.
    finally:
        stop.set()
        ready.set()


@contextmanager
def announce(bind, port):
    """Yield whether the selected IPv4 LAN service was established at entry.

    Caller must skip mesh and lab routes and exit on the invitation deadline,
    approval, cancellation or listener failure. No credential is accepted here.
    """
    thread = None
    ready, stop = threading.Event(), threading.Event()
    try:
        try:
            if sys.platform == "linux" and type(bind) is str and type(port) is int and port == 9443:
                ip = ipaddress.IPv4Address(bind)
                selected = _interface(ip) if str(ip) == bind and any(ip in net for net in _LAN) else None
                if selected:
                    job = threading.Thread(target=_publish, name="pvem-dns-sd", daemon=True,
                                           args=(ip, port, selected, ready, stop, time.monotonic() + _LIFETIME))
                    job.start()
                    thread = job
        except (AttributeError, OSError, RuntimeError, ValueError, c.ArgumentError):
            pass
        active = thread is not None and ready.wait(3) and not stop.is_set()
        if not active:
            stop.set()
        yield active
    finally:
        stop.set()
        if thread:
            thread.join()
