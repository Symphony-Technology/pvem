"""Reviewed local configuration for the built-in reader and paired session service."""
import hashlib
import ipaddress
import os
from pathlib import Path
import pwd
import re
import ssl
import stat
import tempfile
import termios
import time
from contextlib import contextmanager
from datetime import datetime, timezone

from . import advertise, context as ctx, direct_pair, enrollment_bundle as enrollment, pairing, pve
from . import site_discovery, site_operator, site_ssh

PAIRS = ctx.SITE_PAIRS
LOCAL = {"local": "pvem-host-v1"}
UNUSED_EXECUTOR = "pvem-unused@pve!disabled"
TOKEN_ID = r"[A-Za-z0-9_.-]+@pve![A-Za-z0-9_.-]+"
CLUSTER_CA = Path("/etc/pve/pve-root-ca.pem")
CA_LIMIT = 1048576


class SetupError(RuntimeError):
    """Safe to display locally. Never include raw input or platform diagnostics."""


def _need(ok, reason):
    if not ok:
        raise SetupError(reason)


@contextmanager
def _step(reason):
    try:
        yield
    except SetupError:
        raise
    except EOFError:
        raise SetupError("Setup cancelled.") from None
    except Exception:
        raise SetupError(reason) from None


def _exists(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def _directories():
    for path in (ctx.BASE, ctx.BASE / "contexts"):
        for parent in (path, *path.parents):
            info = parent.lstat()
            _need(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                  "Check ownership and permissions on the Crescendo configuration directories.")
        _need(path.lstat().st_mode & 0o001, "The bridge and services need directory traversal access.")


def _public(path, limit=65536):
    data = ctx.protected_bytes(path, limit)
    _need(path.lstat().st_mode & 0o004, "The services need read access to the public configuration files.")
    return data


def _host():
    with _step("Install the protected Ed25519 SSH host public key before setup."):
        return pairing.public(_public(pairing.HOST, 4096).decode("ascii"))


def _cluster_ca():
    # pmxcfs publishes a public certificate with cluster-managed ownership.
    # Treat it as untrusted input until the operator approves its digest.
    source = CLUSTER_CA.resolve(strict=True)
    ctx.require(source.is_relative_to(CLUSTER_CA.parent.resolve(strict=True)))
    before = source.lstat()
    ctx.require(stat.S_ISREG(before.st_mode) and not before.st_mode & 0o022)
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        ctx.require(os.path.samestat(before, os.fstat(stream.fileno())))
        ca = stream.read(CA_LIMIT + 1)
        ctx.require(len(ca) <= CA_LIMIT and os.fstat(stream.fileno()).st_ctime_ns == before.st_ctime_ns)
        return ca


def _ca(files=None):
    with _step("Check /etc/pve/pve-root-ca.pem or install a verified /etc/pvem-crescendo/pve-ca.pem."):
        path = ctx.BASE / "pve-ca.pem"
        if files is not None and not _exists(path):
            ca = _cluster_ca()
            files["pve-ca.pem"] = (ca, 0o644)
            print("Proposed CA source", CLUSTER_CA)
        else:
            ca = _public(path, CA_LIMIT)
        ctx.require(re.fullmatch(rb"(?:\s*-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+"
                                 rb"-----END CERTIFICATE-----\s*)+", ca))
        trust = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        trust.load_verify_locations(cadata=ca.decode("ascii"))
        now = time.time()
        ctx.require(any(ssl.cert_time_to_seconds(c["notBefore"]) <= now < ssl.cert_time_to_seconds(c["notAfter"])
                        for c in trust.get_ca_certs()))
        return hashlib.sha256(ca).hexdigest()


def _token(raw):
    _need(re.fullmatch(rb"[A-Za-z0-9_-]{16,256}\n?", raw),
          "Use only the reader token secret, without an ID, prefix or surrounding spaces.")
    return raw


def _saved_token():
    with _step("Check /etc/pvem-crescendo/reader.token. It must be a protected root-only file."):
        path = ctx.BASE / "reader.token"
        _need(stat.S_IMODE(path.lstat().st_mode) in (0o400, 0o600),
              "Set reader.token to root ownership and mode 0600 or 0400.")
        return _token(ctx.protected_bytes(path, 257))


def _enter_token():
    with _step("Use a private canonical terminal or preinstall a root-only reader.token."):
        with enrollment._hidden_input():
            termios.tcflush(0, termios.TCIFLUSH)
            print("Read-only PVE token secret (hidden, Return cancels) ", end="", flush=True)
            raw = os.read(0, 258)
            print()
        _need(raw.endswith(b"\n") and raw != b"\n", "Reader token entry cancelled or too long.")
        return _token(raw)


def _origin(host, port):
    ctx.route(dict(kind="lan", provider="pve", host=host, port=port))
    ctx.require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", host))


def _api(config, ca_hash):
    with _step("Check the HTTPS host, port and distinct reader and executor token IDs in api.json."):
        ctx.require(type(config) is dict and set(config) == {"host", "port", "reader", "executor"})
        _origin(config["host"], config["port"])
        for role in ("reader", "executor"):
            ctx.require(re.fullmatch(TOKEN_ID, config[role]))
        ctx.require(config["reader"].split("!")[0] != config["executor"].split("!")[0])
        return ctx.digest({"api": config, "ca_sha256": ca_hash})


def _saved_api(ca_hash):
    with _step("Check the protected api.json and PVE CA bundle."):
        _public(ctx.BASE / "api.json")
        config, _, digest = pve.destination()
        ctx.require(_api(config, ca_hash) == digest)
        return config


def _operator(name):
    if name == ctx.SESSION_OPERATOR:
        with _step(site_operator.ERROR):
            site_operator.check()
            return name
    with _step("Check the saved non-root operator and login shell. Existing settings were retained."):
        ctx.identifier(name)
        account = pwd.getpwnam(name)
        ctx.require(account.pw_name == name and account.pw_uid > 0 and name not in ("root", "pvem-bridge"))
        shell = Path(account.pw_shell)
        ctx.require(shell.is_absolute() and shell.name not in ("nologin", "false", "ssh-bridge", ""))
        return name


def _assigned(ip, interfaces):
    matches = [r for r in interfaces if r[2] == ip.packed]
    _need(len(matches) == 1, "The selected IPv4 must belong to exactly one local worker interface.")
    name, flags, _, mask = matches[0]
    ctx.require(flags & advertise._UP and not flags & advertise._LOOPBACK)
    subnet = ipaddress.IPv4Network((ip, str(ipaddress.IPv4Address(mask))), strict=False)
    ctx.require(subnet.prefixlen >= 31 or ip not in (subnet.network_address, subnet.broadcast_address))
    return name, flags


def _endpoint(route):
    with _step("Use LAN or NetBird on an assigned private IPv4 and an SSH port of 1024–65535 except 9443."):
        ctx.route(route)
        mesh = route["kind"] == "mesh" and route["provider"] == "netbird"
        ctx.require(route["kind"] == "lan" or mesh)
        ctx.require(route["port"] >= 1024 and route["port"] != direct_pair.PORT)
        direct_pair._address(route["host"], mesh, False)
        _assigned(ipaddress.IPv4Address(route["host"]), advertise._interfaces())
        return route["kind"], route["host"]


def _contexts(host):
    with _step("Check both protected contexts, their expiry, read and session roles, source and SSH pins."):
        rows = []
        for (name, device), grant in zip(PAIRS, enrollment.ROLES):
            _public(ctx.BASE / "contexts" / (name + ".json"))
            row = ctx.context(name, allow_unbound=True)
            ctx.require(row["devices"] == {device: grant} and row["provision"] is None)
            rows.append(row)
        read, session = rows
        ctx.require(read["operators"] == [])
        ctx.require(ctx.local_inventory("inventory", read) or set(read["controls"]) == {"api"})
        ctx.require(session["controls"] == {"session_host": host} and pairing.host_key(session) == host)
        _operator(session["operators"][0])
        ctx.require(all(read[k] == session[k] for k in ("site", "workspace", "stack", "environment", "node", "route")))
        _endpoint(read["route"])
        return rows


def _check_local(read):
    with _step("The selected worker does not match local PVEM membership. Check the cluster and node."):
        members = site_discovery.membership()
        ctx.require(read["change"] == "inventory" and read["site"] == members["cluster"]["name"]
                    and read["node"] == members["nodename"] and read["node"] in members["nodelist"])


def _saved(expected=None):
    _directories()
    host = _host()
    rows = _contexts(host)
    _need(expected is None or rows == expected, "Site configuration changed during review. Verify it and start again.")
    read = rows[0]
    if read["controls"] == LOCAL:
        _check_local(read)
        return host, None, None, rows, None
    ca_hash = _ca()
    config = _saved_api(ca_hash)
    _need(read["controls"] == {"api": _api(config, ca_hash)}, "The saved HTTPS policy has changed.")
    return host, ca_hash, config, rows, _saved_token()


def _ssh(route, *, configure):
    operation = site_ssh.configure if configure else site_ssh.check
    with _step("Check the dedicated Crescendo SSH configuration, host keys and installed sshd."):
        try:
            operation(route["host"], route["port"])
        except site_ssh.SSHError as exc:
            raise SetupError(str(exc)) from None


def ready() -> tuple[str, str]:
    """Read-only validation. No network calls, prompts, service changes or VM prerequisites."""
    with _step("Check the protected Crescendo setup and dedicated SSH configuration."):
        _, _, _, rows, _ = _saved()
        route = rows[0]["route"]
        _ssh(route, configure=False)
        return route["kind"], route["host"]


def _ask(prompt, default=""):
    value = input(prompt + (f" [{default}]" if default else "") + " ").strip() or default
    _need(value, "A required setup value was omitted.")
    return value


def _label(prompt, default=""):
    with _step("Use 1–48 letters, digits, hyphens or underscores, starting with a letter or digit."):
        return ctx.identifier(_ask(prompt, default))


def _number(prompt, default):
    raw = _ask(prompt, str(default))
    _need(re.fullmatch("[0-9]{1,5}", raw), "Enter a positive whole number.")
    return int(raw)


def _membership(facts):
    if type(facts) is not dict:
        return None
    site, node = facts.get("site"), facts.get("node")
    if not all(type(value) is str and re.fullmatch(ctx.IDENT, value) for value in (site, node)):
        return None
    if "nodes" in facts and (type(facts["nodes"]) is not list or facts["nodes"].count(node) != 1):
        return None
    return site, node


def _suggestions():
    # Local mode requires verified membership. Interface suggestions are optional.
    try:
        facts = site_discovery.discover()
    except (OSError, ValueError):
        return {}
    if type(facts) is not dict:
        return {}

    def label(value):
        return type(value) is str and re.fullmatch(ctx.IDENT, value)

    hints = {"membership": _membership(facts)}
    members = facts.get("nodes")
    if type(members) is list:
        names = list(dict.fromkeys(n for n in members if label(n)))
        if names:
            print("Detected members (reference only)", ", ".join(names[:16]), "…" if len(names) > 16 else "")
    addresses = facts.get("addresses")
    if type(addresses) is list and addresses:
        try:
            interfaces = advertise._interfaces()
        except OSError:
            interfaces = []
        candidates = {}
        for raw in addresses:
            if type(raw) is not str:
                continue
            try:
                direct_pair._address(raw, True, False)
                name, flags = _assigned(ipaddress.IPv4Address(raw), interfaces)
            except (ValueError, SetupError):
                continue
            if type(name) is not bytes or not re.fullmatch(rb"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", name):
                continue
            if name.startswith((b"docker", b"br-", b"virbr", b"veth", b"fwbr", b"cni", b"tap")):
                continue
            candidates[raw] = (name.decode("ascii"), flags)
        hints["addresses"] = candidates
    return hints


def _worker_ip(addresses, mesh):
    # A Proxmox management IP can be on a bridge. Require an explicit
    # choice for bridges and when more than one route is plausible.
    options = []
    for raw, (name, flags) in addresses.items():
        likely_mesh = name.startswith(("wt", "netbird")) or ipaddress.IPv4Address(raw) in direct_pair._SHARED
        if mesh != likely_mesh or not mesh and flags & advertise._POINT_TO_POINT:
            continue
        options.append(raw)
        print(f"  {len(options)}. {name}   {raw}")
    if not options:
        return _ask("Private IPv4 on this worker reachable from the Mac")
    default = ""
    if len(options) == 1 and not addresses[options[0]][0].startswith(("vmbr", "br")):
        default = options[0]
    choice = _ask("Choose the interface reachable from the Mac by number or enter a worker IPv4", default)
    if re.fullmatch(r"[0-9]{1,5}", choice):
        _need(1 <= int(choice) <= len(options), "Choose a listed interface number or enter the worker IPv4.")
        return options[int(choice) - 1]
    return choice


def _new_api():
    print("Use the independently verified HTTPS address of the remote Proxmox API.")
    host = _ask("Proxmox HTTPS host (name or IPv4 only)")
    port = _number("Proxmox HTTPS port", 8006)
    with _step("Enter the verified HTTPS host without a scheme or path, and a port from 1 to 65535."):
        _origin(host, port)
    print("Use a privilege-separated read-only token. Verify audit-only rights for both user and token.")
    print("Enter only the ID here. The secret prompt is hidden. Never use an administrator or AI token.")
    reader = _ask("Reader token ID (user@pve!token)")
    _need(re.fullmatch(TOKEN_ID, reader)
          and reader.split("@")[0].lower() not in ("pvem-unused", "pvem-ai", "root", "admin", "administrator"),
          "Use a dedicated read-only user@pve!token ID. Administrator, AI and reserved accounts are excluded.")
    return dict(host=host, port=port, reader=reader, executor=UNUSED_EXECUTOR)


def _new_source(hints, files):
    print("\n1. Inventory source")
    if hints.get("membership"):
        site, node = hints["membership"]
        print("Verified local cluster", site, "· Worker", node)
        print("Every 30 seconds, PVEM publishes this node's CPU and RAM usage, uptime and aggregate guest counts.")
        print("Storage capacity may be unavailable if the Proxmox cache lacks free-space data.")
        _need(_ask("Use local PVEM snapshots on this worker? (yes or no)", "yes").lower() == "yes",
              "Local setup cancelled.")
        return LOCAL.copy(), None, None, None

    print("Cannot verify this worker's local cluster and node. Check /etc/pve/.members before retrying.")
    print("Advanced HTTPS setup is only for a separate worker outside the cluster.")
    _need(input("Type HTTPS for a separate remote worker, or press Return to cancel ") == "HTTPS",
          "Setup cancelled. Local PVEM membership is required for on-host setup.")
    ca_hash = _ca(files)
    if _exists(ctx.BASE / "api.json"):
        config = ctx.decode(_public(ctx.BASE / "api.json"))
    else:
        config = _new_api()
        files["api.json"] = (ctx.encode(config), 0o644)
    digest = _api(config, ca_hash)
    print(f"Reader {config['reader']} on https://{config['host']}:{config['port']}")
    if _exists(ctx.BASE / "reader.token"):
        token = _saved_token()
        print("Reusing the protected reader token.")
    else:
        token = _enter_token()
        files["reader.token"] = (token, 0o600)
    return {"api": digest}, ca_hash, config, token


def _new_rows(host, controls, hints):
    if controls == LOCAL:
        site, node = hints["membership"]
    else:
        site, node = _label("Remote cluster name"), _label("Remote Proxmox node name")
    labels = dict(site=site, node=node)
    print("\n2. Mac connection")
    print("Choose how the Mac reaches this worker for pairing and SSH.")
    network = _ask("Network (lan or netbird)", "lan").lower()
    _need(network in ("lan", "netbird"), "Select lan or netbird.")
    mesh = network == "netbird"
    route = dict(kind="mesh" if mesh else "lan",
                 provider="netbird" if mesh else _label("LAN provider ID on the Mac", "lan"),
                 host=_worker_ip(hints.get("addresses", {}), mesh), port=_number("Dedicated Crescendo SSH port", 2222))
    _endpoint(route)
    labels.update(dict.fromkeys(ctx.SCOPE))
    print("\n3. Grant lifetime")
    operator = _operator(ctx.SESSION_OPERATOR)
    days = _number("Grant lifetime in days", 30)
    _need(days > 0, "Grant lifetime must be positive.")
    shared = dict(labels, route=route, expires=int(time.time()) + days * 86400, provision=None)
    return [dict(shared, change="inventory", devices={"mac-read": "read"}, operators=[], controls=controls),
            dict(shared, change="sessions", devices={"mac-session": "session"}, operators=[operator],
                 controls={"session_host": host})]


def _review(host, ca_hash, config, rows, create, keys):
    read, session = rows
    route = read["route"]
    if read["controls"] == LOCAL:
        _check_local(read)
    print("\nReview Crescendo setup for this worker only")
    print("Cluster", read["site"], "· Proxmox node", read["node"])
    if ctx.unbound(read):
        print("Choose workspace, environment and stack on the Mac during pairing.")
        print("Both roles stay unavailable until you review that scope here and approve both grants.")
    else:
        print("Mac workspace", read["workspace"], "· Environment", read["environment"], "· Stack", read["stack"])
    print("Network", "NetBird" if route["kind"] == "mesh" else "LAN", "· Provider", route["provider"])
    print(f"Dedicated SSH {route['host']}:{route['port']}   Temporary pairing {route['host']}:9443")
    print("Host Ed25519", pairing.fingerprint(host))
    if read["controls"] == LOCAL:
        print("Source · Local PVEM inventory for this node only")
        print("Includes CPU and RAM usage, uptime and aggregate guest counts.")
        print("Storage capacity may be unavailable if the Proxmox cache lacks free-space data.")
        print("Inventory template SHA256" if ctx.unbound(read) else "Inventory revision SHA256", ctx.digest(read))
        print("Allow the local snapshot service and its 30-second timer when enabled.")
    else:
        print(f"Source · HTTPS https://{config['host']}:{config['port']}   Reader ID {config['reader']}")
        print("CA bundle SHA256", ca_hash)
        print("API policy SHA256", read["controls"]["api"])
        print("Verify the origin, CA digest and read-only permissions independently.")
    for (key, device), row in zip(PAIRS, rows):
        expiry = datetime.fromtimestamp(row["expires"], timezone.utc).isoformat()
        print(key, "· Device", device, "· Access", row["devices"][device], "· Expires", expiry)
        if row["change"] != key:
            print("  Saved change label", row["change"])
    print("Session operator", session["operators"][0])
    if session["operators"] == [ctx.SESSION_OPERATOR]:
        print("This restricted package account identifies paired sessions. It has no login or administrator role.")
    if keys:
        print("Existing SSH entries retained", sum(line.startswith(pairing.PREFIX.encode()) for line in keys.splitlines()))
    print("New files", ", ".join(create) or "none in the site policy")
    print("The dedicated SSH policy will be created or checked at /etc/pvem-crescendo/sshd_config.")
    print("Verify the worker host key independently. Confirm the Mac scope when pairing.")
    print("Allow the dedicated SSH listener and local reader and session sockets when enabled.")
    print("Host SSH stays unchanged. Setup grants no keys and starts no AI, VM or provisioning job.")
    termios.tcflush(0, termios.TCIFLUSH)
    print("Type APPLY to confirm this worker and its dedicated SSH configuration, or Return to cancel ",
          end="", flush=True)
    _need(os.read(0, 7) == b"APPLY\n",
          "Setup cancelled.")


def _unused():
    if _exists(ctx.BASE / "authorized_keys"):
        prefixes = (ctx.SCOPE_PREFIX, *(pairing.PREFIX + key + " " for key, _ in PAIRS))
        _need(not any(line.startswith(prefixes) for line in pairing.authorized()),
              "Existing device grants need operator review before creating these contexts.")
    for pair in PAIRS:
        _need(not _exists(ctx.BASE / "pending" / ctx.digest(pair)),
              "Resolve outstanding invitations before creating these contexts.")


def _install(files, checked):
    # Publish complete files with create-only hard links. Both pairing paths use
    # this lock. On failure remove only inodes installed by this transaction.
    created = {}
    with tempfile.TemporaryDirectory(dir=ctx.BASE, prefix=".setup-") as tmp:
        try:
            for name, (data, mode) in files.items():
                path = ctx.BASE / name
                staged = Path(tmp) / path.name
                with staged.open("xb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fchmod(stream.fileno(), mode)
                    os.fsync(stream.fileno())
                    info = os.fstat(stream.fileno())
                os.link(staged, path, follow_symlinks=False)
                created[path] = info
                staged.unlink()
                enrollment._sync(path.parent)
            checked()
        except BaseException:
            for path, info in reversed(created.items()):
                if _exists(path) and os.path.samestat(info, path.lstat()):
                    path.unlink()
            for parent in {path.parent for path in created}:
                enrollment._sync(parent)
            raise


def setup() -> None:
    """Review on a private root console. Never replace existing site policy."""
    with _step("Setup failed. Check protected site files and the dedicated SSH configuration."):
        _need(os.geteuid() == 0 and all(os.isatty(i) for i in (0, 1, 2)) and
              len({os.fstat(i).st_rdev for i in (0, 1, 2)}) == 1 and
              not any(k in os.environ for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")),
              "Run setup on a private local root terminal.")
        _need(termios.tcgetattr(0)[3] & termios.ICANON, "Use a private terminal with line input.")
        _directories()
        print("Crescendo setup applies to this worker only. Set up and pair each additional worker separately.")
        files = {}
        saved = [_exists(ctx.BASE / "contexts" / (k + ".json")) for k, _ in PAIRS]
        if any(saved):
            _need(all(saved), "Only one context exists. Review both before rerunning setup.")
            print("Checking saved settings. Existing device grants will be retained.")
            host, ca_hash, config, rows, token = _saved()
        else:
            _unused()
            print("Press Return to accept a value in brackets, or type a replacement.")
            hints = _suggestions()
            host = _host()
            controls, ca_hash, config, token = _new_source(hints, files)
            rows = _new_rows(host, controls, hints)
            for (key, _), row in zip(PAIRS, rows):
                files["contexts/" + key + ".json"] = (ctx.encode(row), 0o644)
        keys = ctx.BASE / "authorized_keys"
        key_file = _exists(keys)
        reviewed_keys = _public(keys, 1048576) if key_file else b""
        expected_keys = reviewed_keys
        if not any(saved):
            marker = ctx.SCOPE_PREFIX + " ".join(ctx.digest(row) for row in rows)
            expected_keys = (marker + "\n").encode("ascii") + reviewed_keys
            _need(len(expected_keys) <= 1048576, "No room for the pairing marker in authorized_keys.")
        if not key_file:
            files["authorized_keys"] = (expected_keys, 0o644)
        _review(host, ca_hash, config, rows, files, reviewed_keys)

        def finish():
            changed = "Site configuration changed during review. Verify it and start again."
            update_keys = key_file and expected_keys != reviewed_keys
            if update_keys:
                _need(_public(keys, 1048576) == reviewed_keys, changed)
                mode = stat.S_IMODE(keys.lstat().st_mode)
                _need(mode in (0o644, 0o444), "Check permissions on the protected authorized_keys file.")
                pairing.save(keys, expected_keys, mode)
            try:
                _need(_public(keys, 1048576) == expected_keys
                      and _saved(expected=rows) == (host, ca_hash, config, rows, token), changed)
                if update_keys:
                    enrollment._sync(keys.parent)
                _ssh(rows[0]["route"], configure=True)
            except BaseException:
                if update_keys and _public(keys, 1048576) == expected_keys:
                    pairing.save(keys, reviewed_keys, mode)
                    enrollment._sync(keys.parent)
                raise

        with enrollment._locked(ctx.BASE / "pending", timeout=5):
            _directories()
            if not any(saved):
                _unused()
                if rows[0]["controls"] == LOCAL:
                    _check_local(rows[0])
            if files:
                _install(files, finish)
            else:
                finish()
