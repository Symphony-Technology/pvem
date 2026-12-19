"""One local-console invitation, one pinned TLS connection, one operator decision."""
import argparse
import base64
import hashlib
import ipaddress
import os
from pathlib import Path
import pwd
import resource
import secrets
import select
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import termios
import time
from contextlib import contextmanager, nullcontext

from . import context as ctx, enrollment_bundle as enrollment
from .context import require

PORT = 9443
SCOPE_LIMIT = 3 * 48 + 2
_PRIVATE = tuple(map(ipaddress.IPv4Network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")))
_SHARED = ipaddress.IPv4Network("100.64.0.0/10")


def _address(host, mesh, lab):
    address = ipaddress.IPv4Address(host)
    require(str(address) == host)
    if lab:
        require(host == "127.0.0.1")
    else:
        require(any(address in network for network in _PRIVATE) or mesh and address in _SHARED)


def _route(route, bind, port, lab, peer=None):
    mesh = route["kind"] == "mesh" and route["provider"] == "netbird"
    require(route["kind"] == "lan" or mesh)
    require(route["host"] == bind and type(lab) is bool and type(port) is int)
    require((1024 <= port <= 65535 if lab else port == PORT) and port != route["port"])
    _address(bind, mesh, lab)
    if mesh and not lab:
        require(type(peer) is str and peer != bind)
        _address(peer, True, False)
    else:
        require(peer is None)
    return mesh


class _Deadline:
    def __init__(self, bundle):
        self.until = min(i["until"] for i in bundle["invitations"])
        self.stop = time.monotonic() + min(300, self.until - time.time())

    def left(self, cap=300):
        remaining = min(self.until - time.time(), self.stop - time.monotonic(), cap)
        if remaining <= 0:
            raise TimeoutError()
        return remaining


def _identity(lab):
    # Only the SSL context survives setup. Never load a machine certificate or
    # take TLS logging settings, config or a password from the environment.
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.minimum_version = server.maximum_version = ssl.TLSVersion.TLSv1_3
    server.num_tickets = 0
    with tempfile.TemporaryDirectory(dir=None if lab else "/run") as tmp:
        key, cert = Path(tmp) / "tls.key", Path(tmp) / "tls.crt"
        subprocess.run(["/usr/bin/openssl", "req", "-new", "-x509", "-nodes", "-newkey", "rsa:2048",
                        "-sha256", "-days", "1", "-subj", "/CN=cw-pvem", "-keyout", str(key), "-out", str(cert)],
                       cwd=tmp, env={"PATH": "/usr/bin:/bin", "HOME": tmp}, timeout=10, check=True,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server.load_cert_chain(cert, key, password=b"")
        der = ssl.PEM_cert_to_DER_cert(cert.read_text("ascii"))
    return server, hashlib.sha256(der).digest()[:16]


def _url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=")


def _read(sock, limit, deadline, seconds=300):
    """One bounded printable ASCII frame, including a single final LF."""
    stop = time.monotonic() + seconds
    data = bytearray()
    while len(data) <= limit:
        sock.settimeout(deadline.left(stop - time.monotonic()))
        chunk = sock.recv(limit + 1 - len(data))
        require(chunk)
        data.extend(chunk)
        if b"\n" in chunk:
            require(data.endswith(b"\n") and all(32 <= c <= 126 for c in data[:-1]))
            return bytes(data[:-1])
    raise ValueError()


def _quiet(sock):
    require(not sock.pending() and not select.select([sock], [], [], 0)[0])


def _labels(raw):
    parts = raw.decode("ascii").split(" ")
    require(len(parts) == 3)
    return tuple(ctx.identifier(value) for value in parts)


def _hello(tls, nonce, fresh, deadline):
    proof = _url(nonce)
    if not fresh:
        require(secrets.compare_digest(_read(tls, 26, deadline, 8), b"CW1 " + proof))
        _quiet(tls)
        return None
    raw = _read(tls, 27 + SCOPE_LIMIT, deadline, 8)
    require(secrets.compare_digest(raw[:27], b"CW2 " + proof + b" "))
    _quiet(tls)
    _labels(raw[27:])
    return raw[27:]


def _exchange(conn, control, server, nonce, bundle, deadline):
    conn.settimeout(deadline.left(8))
    with server.wrap_socket(conn, server_side=True) as tls:
        scope = _hello(tls, nonce, ctx.unbound(bundle["invitations"][0]), deadline)
        if scope is not None:
            control.settimeout(deadline.left(5))
            control.sendall(scope + b"\n")
            bundle = ctx.decode(_read(control, enrollment.INVITE_LIMIT, deadline, 8))
            enrollment.validate(bundle)
            _quiet(tls)
        tls.settimeout(deadline.left(5))
        tls.sendall(ctx.encode(bundle) + b"\n")
        raw = _read(tls, enrollment.REPLY_LIMIT, deadline)
        _quiet(tls)
        # Only send a bounded, schema-checked, signed public response to the console.
        enrollment.verify(bundle, ctx.decode(raw))
        control.settimeout(deadline.left(5))
        control.sendall(raw + b"\n")
        # Reject extra data and disconnects throughout operator review.
        ready, _, _ = select.select([control, tls], [], [], deadline.left())
        require(ready == [control] and control.recv(1) == b"Y")
        _quiet(tls)
        tls.settimeout(deadline.left(3))
        tls.sendall(b"OK\n")
        control.sendall(b"K")


def _isolate(conn, control, lab):
    """Drop console descriptors and privileges before parsing any network bytes."""
    os.setsid()
    signal.signal(signal.SIGTERM, signal.SIG_DFL)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.chdir("/")
    os.environ.clear()
    lo, hi = sorted((conn.fileno(), control.fileno()))
    os.closerange(0, lo)
    os.closerange(lo + 1, hi)
    os.closerange(hi + 1, os.sysconf("SC_OPEN_MAX"))
    for fd in range(3):
        require(os.open(os.devnull, os.O_RDWR) == fd)
    if os.getuid() == 0 or not lab:
        user = pwd.getpwnam("nobody")
        require(user.pw_uid > 0 and user.pw_gid > 0)
        os.setgroups([])
        os.setgid(user.pw_gid)
        os.setuid(user.pw_uid)
        require(os.getresuid() == (user.pw_uid,) * 3 and not os.getgroups())
        tempfile.tempdir = "/tmp"


@contextmanager
def _channel(conn, server, nonce, bundle, deadline, lab):
    # The one-shot child has no terminal or site access. It cannot publish grants.
    parent, child = socket.socketpair()
    with parent, child:
        pid = os.fork()
        if not pid:
            try:
                parent.close()
                _isolate(conn, child, lab)
                _exchange(conn, child, server, nonce, bundle, deadline)
                os._exit(0)
            finally:
                os._exit(1)
        child.close()
        conn.close()
        try:
            yield parent
        finally:
            parent.close()
            try:
                os.kill(pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


def _accept(bind, port, mesh, lab, deadline, code, expected_peer):
    if not mesh and not lab:
        from .advertise import announce
        announcement = announce(bind, port)
    else:
        announcement = nullcontext()
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((bind, port))
        listener.listen(1)
        with announcement as published:
            if not mesh and not lab and not published:
                print("Bonjour unavailable. Enter the approved LAN address in Workspaces:", bind)
            listener.settimeout(deadline.left())
            print("Pairing code:", code, flush=True)
            conn, peer = listener.accept()
    try:
        _address(peer[0], mesh, lab)
        require(expected_peer is None or peer[0] == expected_peer)
        require(conn.getsockname() == (bind, port))
        print("Connecting peer", peer[0], flush=True)
        return conn
    except BaseException:
        conn.close()
        raise


def _review(control, bundle, deadline):
    reply = ctx.decode(_read(control, enrollment.REPLY_LIMIT, deadline))
    review = enrollment.verify(bundle, reply)
    enrollment.show_scope(bundle, reply)
    print("Combined fingerprint", review)
    print("Verify both grants and the entire fingerprint on the Mac. Stop if anything differs.")
    with enrollment._hidden_input():
        termios.tcflush(0, termios.TCIFLUSH)
        print("Type APPROVE to pair, or press Return to cancel.", flush=True)
        ready, _, _ = select.select([0, control], [], [], deadline.left())
        require(ready == [0] and os.read(0, 9) == b"APPROVE\n")
    return reply, review


def serve(bind, port, read_context, read_device, session_context, session_device, *,
          lab=False, peer=None, assignment=None):
    store = enrollment.Enrollment(read_context, read_device, session_context, session_device)
    require(all(os.isatty(fd) for fd in (0, 1, 2)))
    require(len({os.fstat(fd).st_rdev for fd in (0, 1, 2)}) == 1)
    require(not any(key in os.environ for key in ("SSH_CONNECTION", "SSH_TTY")))
    row = ctx.context(read_context, allow_unbound=True)
    fresh = ctx.unbound(row)
    require(lab or fresh == (assignment is not None))
    require(not fresh or store.pairs == ctx.SITE_PAIRS)
    mesh = _route(row["route"], bind, port, lab, peer)
    server, pin = _identity(lab)
    reservation = store.issue(direct=True)
    try:
        inv = reservation["invitations"][0]
        require(ctx.digest(row) == inv["revision"] and fresh == ctx.unbound(inv))
        require(_route(inv["route"], bind, port, lab, peer) == mesh)
        deadline = _Deadline(reservation)
        nonce = secrets.token_bytes(16)
        code = ("CW2-" if fresh else "CW1-") + _url(pin + nonce).decode("ascii")
        if fresh:
            print("Select workspace, environment and stack on the Mac. Review them here before approval.")
        print("Enter this private code only in Workspaces on the intended Mac. Do not share it.")
        with _accept(bind, port, mesh, lab, deadline, code, peer) as conn, \
                _channel(conn, server, nonce, reservation, deadline, lab) as control:
            bundle = reservation
            if fresh:
                labels = _labels(_read(control, SCOPE_LIMIT, deadline))
                bundle = enrollment.assign(reservation, labels)
                control.settimeout(deadline.left(5))
                control.sendall(ctx.encode(bundle) + b"\n")
            reply, review = _review(control, bundle, deadline)

            def check():
                deadline.left()
                require(not select.select([control], [], [], 0)[0])

            if fresh and assignment is not None:
                assignment(False, inv["revision"])
            store.commit(bundle, reply, review, direct_check=check, remaining=deadline.left,
                         draft=reservation if fresh else None)
            if fresh and assignment is not None:
                assignment(True, bundle["invitations"][0]["revision"])
            control.settimeout(deadline.left(4))
            control.sendall(b"Y")
            require(control.recv(1) == b"K")
        print("Site approval complete. Verify both grants in Workspaces.", flush=True)
        return 0
    finally:
        store.discard_direct(reservation)


def main(argv=None):
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True)
    parser.add_argument("--port", type=int, default=PORT)
    parser.add_argument("--peer", help="Approved Mac IPv4 address, required only for NetBird")
    for field in ("read_context", "read_device", "session_context", "session_device"):
        parser.add_argument(field)
    args = parser.parse_args(argv)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    signal.signal(signal.SIGHUP, signal.default_int_handler)
    try:
        return serve(**vars(args))
    except enrollment.PendingConflict:
        print("Cancel the existing invitation or wait for expiry.", file=sys.stderr)
    except (Exception, KeyboardInterrupt):
        print("Pairing stopped. Check saved grants before starting again.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
