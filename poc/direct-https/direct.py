"""CW-06 transport experiment. No listener, daemon, SSH, commands or API credentials."""
from dataclasses import dataclass
import hashlib
import hmac
import re
import socket
import ssl
from uuid import UUID

from crescendo import context as ctx, operations
from crescendo.context import require

GROUP = "X25519MLKEM768"


@dataclass(frozen=True)
class Grant:
    context: str
    device: str
    revision: str
    enrollment: UUID


def pin(der):
    require(der)
    return hashlib.sha256(der).digest()


def tls(directory, identity, *, server=False):
    profile = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    profile.minimum_version = ssl.TLSVersion.TLSv1_3
    profile.set_groups(GROUP)
    profile.set_alpn_protocols(["http/1.1"])
    profile.verify_mode = ssl.CERT_REQUIRED
    profile.load_verify_locations(cafile=directory / "ca.crt")
    if server:
        profile.num_tickets = 0
    else:
        profile.hostname_checks_common_name = False
    if identity:
        profile.load_cert_chain(directory / (identity + ".crt"), directory / (identity + ".key"))
    return profile


def verify(stream, expected=None):
    require(stream.version() == "TLSv1.3" and stream.group() == GROUP)
    require(stream.selected_alpn_protocol() == "http/1.1" and not stream.session_reused)
    fingerprint = pin(stream.getpeercert(binary_form=True))
    if expected is not None:
        require(hmac.compare_digest(fingerprint, expected))
    else:
        require(stream.server_side)
    return fingerprint


def serve(connection, profile, lookup, read):
    """One fixed fixture request over an in-process socket pair. No public interface."""
    require(connection.family == socket.AF_UNIX)
    with profile.wrap_socket(connection, server_side=True) as stream:
        fingerprint = verify(stream)
        grant = lookup(fingerprint)
        require(isinstance(grant, Grant))
        row = ctx.context(grant.context)
        require(grant.revision == ctx.digest(row))
        route = row["route"]
        with stream.makefile("rb") as source:
            # This is the exact test fixture framing. A real server needs a maintained HTTP stack.
            require(source.readline(128) == b"POST /v1/observe HTTP/1.1\r\n")
            require(source.readline(512) == f'Host: {route["host"]}:{route["port"]}\r\n'.encode())
            require(source.readline(64) == b"Content-Type: application/json\r\n")
            size = re.fullmatch(rb"Content-Length: ([1-9][0-9]{0,3})\r\n", source.readline(48))
            require(size and int(size[1]) <= 2048)
            require(source.readline(64) == b"Connection: close\r\n" and source.readline(4) == b"\r\n")
            body = source.read(int(size[1]))
            require(len(body) == int(size[1]))
            request = ctx.decode(body)
        methods = ("agent.snapshot", "fleet.read")
        require(request["revision"] == grant.revision)
        row = operations.authorize(grant.context, grant.device, request, methods)
        result = read(row, request)
        payload = ctx.encode(dict(v=1, context=grant.context, revision=grant.revision,
                                  id=request["id"], result=result))
        require(len(payload) <= 8192 and lookup(fingerprint) == grant)
        operations.authorize(grant.context, grant.device, request, methods)
        stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\n"
                       + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode() + payload)
        return True
