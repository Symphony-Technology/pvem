"""Outbound worker mailbox. No listener, discovery, proxy, redirects or automatic retries."""
from contextlib import closing
import hashlib
import hmac
import http.client
import ipaddress
import os
import re
import ssl
import stat
import tempfile
import uuid

from . import context as ctx

LIMIT = 4096
_ADDRESS = "Enter the Core domain or IP and a separate port from 1 to 65535."
_CONFIG = "Check the private Core configuration, installation IDs and relay certificate pin."
_TLS = "Check the worker certificate, private key, site CA and file permissions."
_PROTOCOL = "Unexpected Core relay response. Check the endpoint and pairing protocol."


class TransportError(Exception):
    """Only fixed diagnostics may be shown to the operator."""


def endpoint(host, port):
    """Normalize the console input to the v1 Core endpoint representation."""
    if (type(port) is not int or not 1 <= port <= 65535 or not isinstance(host, str)
            or not host.isascii() or not 1 <= len(host) <= 253 or "%" in host):
        raise TransportError(_ADDRESS)
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        host = host.lower()
        labels = host.split(".")
        if (len(labels) < 2 or not labels[-1][:1].isalpha() or "localhost" in (labels[0], labels[-1])
                or any(not re.fullmatch(r"[a-z0-9-]{1,63}", s) or s.startswith("-") or s.endswith("-")
                       for s in labels)):
            raise TransportError(_ADDRESS) from None
    else:
        if (ip.is_loopback or ip.is_link_local or ip.is_multicast
                or (ip.version == 4 and not 1 <= ip.packed[0] < 224)
                or (ip.version == 6 and (ip.ipv4_mapped or int(ip) < 2**32))):
            raise TransportError(_ADDRESS)
        host = str(ip)
    return {"host": host, "port": port}


def _canonical(value):
    return (type(value) is dict and set(value) == {"host", "port"}
            and endpoint(value["host"], value["port"]) == value)


def load_identity(directory):
    """Read the non-secret binding even when the TLS identity needs replacement."""
    try:
        data = ctx.decode(ctx.protected_bytes(directory / "config.json", LIMIT))
        ctx.require(stat.S_IMODE(directory.lstat().st_mode) == 0o700)
        required = {"worker", "core", "side", "serverPin"}
        ctx.require(type(data) is dict and set(data) in (required, required | {"endpoint"}))
        for key in ("core", "worker"):
            value = data[key]
            ctx.require(isinstance(value, str) and str(uuid.UUID(value)).upper() == value)
        ctx.require(data["side"] == "worker" and data["worker"] != data["core"])
        ctx.require(re.fullmatch("[0-9a-f]{64}", data["serverPin"]))
        ctx.require("endpoint" not in data or _canonical(data["endpoint"]))
        return data
    except (OSError, ValueError, TypeError, RecursionError, TransportError):
        raise TransportError(_CONFIG) from None


def _tls(directory):
    try:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.minimum_version = ssl.TLSVersion.TLSv1_3
        tls.hostname_checks_common_name = False
        tls.load_verify_locations(cadata=ctx.protected_bytes(directory / "ca.pem", 1048576).decode("ascii"))
        # load_cert_chain requires paths. Check the protected tree and regular
        # files first and refuse if either file changes during the load.
        cert, key = directory / "cert.pem", directory / "key.pem"
        before = [ctx.protected_bytes(path) for path in (cert, key)]
        ctx.require(stat.S_IMODE(key.lstat().st_mode) == 0o600)
        tls.load_cert_chain(cert, key, password=b"")
        ctx.require(before == [ctx.protected_bytes(path) for path in (cert, key)])
        return tls
    except (OSError, ValueError):
        raise TransportError(_TLS) from None


def _trusted_parent(directory):
    ctx.require(directory.is_absolute() and ".." not in directory.parts)
    for parent in directory.parents:
        info = parent.lstat()
        ctx.require(stat.S_ISDIR(info.st_mode) and not info.st_uid and not info.st_mode & 0o022)


def _worker_pin(directory):
    info = directory.lstat()
    ctx.require(stat.S_ISDIR(info.st_mode) and not info.st_uid and stat.S_IMODE(info.st_mode) == 0o700)
    _tls(directory)  # Check the CA, leaf, matching private key and file protections without connecting.
    chain = ctx.protected_bytes(directory / "cert.pem").decode("ascii")
    leaf, end, _ = chain.partition("-----END CERTIFICATE-----")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(leaf + end)).hexdigest()


def _installation(value):
    if not re.fullmatch(r"[0-9A-Fa-f]{8}(-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", value):
        raise TransportError("Use a full installation UUID with hyphens.")
    return value.upper()


def prepare_identity(directory, prompt, confirm):
    """Create a first binding on the trusted console. Never replace an existing one."""
    path = directory / "config.json"
    try:
        _trusted_parent(directory)
        try:
            info = directory.lstat()
        except FileNotFoundError:
            print("Create /etc/pvem-crescendo/core for the worker's private identity (root, 0700).")
            confirm("CREATE")
            _trusted_parent(directory)
            directory.mkdir(mode=0o700)
            info = directory.lstat()
        ctx.require(stat.S_ISDIR(info.st_mode) and not info.st_uid and stat.S_IMODE(info.st_mode) == 0o700)
        try:
            path.lstat()
        except FileNotFoundError:
            pass
        else:
            return load_identity(directory)

        try:
            for name in ("cert.pem", "key.pem", "ca.pem"):
                (directory / name).lstat()
        except FileNotFoundError:
            print("Stage the site-issued worker certificate chain in /etc/pvem-crescendo/core/cert.pem "
                  "(leaf first), its matching key.pem (0600) and the relay CA in ca.pem.")
            print("Use root-owned regular files. Never paste a private key into this prompt.")
            if prompt("Press Return after staging the three files, or type anything to cancel."):
                raise KeyboardInterrupt()
        pin = _worker_pin(directory)
        core = _installation(prompt("Core installation UUID:"))
        worker = _installation(prompt("Worker installation UUID [Return to generate]:") or str(uuid.uuid4()))
        if core == worker:
            raise TransportError("Use separate Core and worker installation UUIDs.")
        print("Ask the Core operator to allowlist this worker UUID and client certificate fingerprint.")
        print("Worker UUID", worker)
        print("Worker certificate SHA-256", pin)
        print("Verify the relay server certificate fingerprint with the operator over an independent channel.")
        server = prompt("Verified relay server SHA-256 (64 hex digits):")
        if not re.fullmatch("[0-9a-fA-F]{64}", server) or server.lower() == pin:
            raise TransportError("Enter the relay's 64-digit SHA-256 fingerprint, distinct from this worker's.")
        identity = dict(core=core, worker=worker, side="worker", serverPin=server.lower())
        print("Save the local worker identity for Core", core, "and relay pin", identity["serverPin"])
        confirm("SAVE")
        ctx.require(_worker_pin(directory) == pin)
        # Publish only a complete, durable record. A concurrent config wins.
        with tempfile.NamedTemporaryFile(dir=directory) as out:
            out.write(ctx.encode(identity))
            out.flush()
            os.fsync(out.fileno())
            os.link(out.name, path)
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        return load_identity(directory)
    except (OSError, ValueError):
        raise TransportError("Cannot set up Core identity. Check /etc/pvem-crescendo/core and its protected files.") from None


def _response(response, method):
    lengths = response.headers.get_all("Content-Length", [])
    if "Transfer-Encoding" in response.headers or "Content-Encoding" in response.headers:
        raise TransportError(_PROTOCOL)
    if response.status == 204 and method in ("DELETE", "GET") and not lengths:
        return None
    if method == "POST" and response.status in (200, 201) and lengths == ["0"]:
        return None
    if method == "GET" and response.status == 200:
        if (response.headers.get_all("Content-Type") != ["application/json"]
                or len(lengths) != 1 or not re.fullmatch("[1-9][0-9]{0,3}", lengths[0])
                or int(lengths[0]) > LIMIT):
            raise TransportError(_PROTOCOL)
        data = response.read(int(lengths[0]))
        if len(data) == int(lengths[0]):
            return data
    failures = {
        403: "Relay denied this worker. Verify its certificate and installation IDs.",
        409: "Pairing state conflicts with the relay. Reconcile with the Core operator.",
        410: "Pairing expired or clocks differ. Check both clocks and the review window.",
        507: "Relay storage is full. Contact the Core operator.",
    }
    raise TransportError(failures.get(response.status, _PROTOCOL))


class Client:
    def __init__(self, directory, identity, endpoint_dict):
        config = load_identity(directory)
        if (config != identity or not _canonical(endpoint_dict)
                or config.get("endpoint", endpoint_dict) != endpoint_dict):
            raise TransportError("Core binding changed or endpoint differs. Check the configured destination.")
        self._host, self._port = endpoint_dict["host"], endpoint_dict["port"]
        self._path = "/v1/cores/{core}/workers/{worker}/as/worker/messages".format(**config)
        self._pin = config["serverPin"]
        self._context = _tls(directory)

    def _exchange(self, method, data=None):
        path = self._path
        headers = {"Connection": "close"}
        if method != "GET":
            if type(data) is not bytes or not 1 <= len(data) <= LIMIT:
                raise TransportError("Invalid pairing message size.")
            if method == "DELETE":
                path += "/" + hashlib.sha256(data).hexdigest()
                data = None
            else:
                headers["Content-Type"] = "application/json"
        try:
            connection = http.client.HTTPSConnection(self._host, self._port, timeout=8, context=self._context)
            with closing(connection) as conn:
                # HTTPSConnection would normally open the socket on first send.
                # No HTTP request may leave before the leaf pin check.
                conn.auto_open = False
                conn.connect()
                leaf = conn.sock.getpeercert(binary_form=True)
                if not leaf or not hmac.compare_digest(hashlib.sha256(leaf).hexdigest(), self._pin):
                    raise TransportError("Relay certificate pin mismatch. Verify it independently.")
                conn.request(method, path, body=data, headers=headers)
                with conn.getresponse() as response:
                    return _response(response, method)
        except ssl.SSLError:
            raise TransportError("Core TLS failed. Check the address, certificates and system clock.") from None
        except (OSError, ValueError, http.client.HTTPException):
            raise TransportError("Relay exchange interrupted. Check connectivity and retry the same step.") from None

    def send(self, data):
        self._exchange("POST", data)

    def fetch(self):
        return self._exchange("GET")

    def ack(self, data):
        self._exchange("DELETE", data)
