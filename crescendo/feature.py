"""Built-in Crescendo lifecycle. Opt in from a root console. Never change host SSH."""
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import fcntl
import json
import os
import re
import stat
import subprocess
import sys
import syslog
import tempfile
import termios
from typing import NamedTuple

from . import context as ctx, direct_pair, enrollment_bundle, log_access, pairing

SOCKETS = ("pvem-reader.socket", "pvem-session.socket")
SSH = "pvem-crescendo-ssh.service"
UNITS = (*SOCKETS, SSH)
LOCAL_SOCKETS = ("pvem-local.socket", "pvem-session.socket")
TIMER = "pvem-local-export.timer"
EXPORTER = "pvem-local-export.service"
_EXPORT_QUERY = ("show", "--property=ExecMainCode,Result,ExecMainStatus", EXPORTER)
_EXPORT_FAILURES = {
    "20": "Local export failed during invocation or service identity checks (20).",
    "21": "Local export failed during runtime directory or lock checks (21).",
    "22": "Local export failed during enable marker or inventory context checks (22).",
    "23": "Local export failed during local membership or node checks (23).",
    "24": "Local export failed while running the node status command or decoding its JSON (24).",
    "25": "Local export failed during node metrics validation (25).",
    "26": "Local export failed while running the guest resource command or decoding its JSON (26).",
    "27": "Local export failed during guest inventory validation (27).",
    "28": "Local export failed during the final scope or freshness check (28).",
    "29": "Local export failed during snapshot publication or cleanup (29).",
}
_EXPORT_UNKNOWN = ("Local export failed without a recognized service result. "
                   "Check systemctl show pvem-local-export.service -p Result -p ExecMainCode -p ExecMainStatus.")
_SNAPSHOT_FAILED = "Local inventory unavailable. Snapshot validation failed. Check pvem-local-export.service and its timer."
MANAGED = (*UNITS, LOCAL_SOCKETS[0], TIMER)
# Deliberately outside UNITS. Only explicit host-wide log consent starts it.
LOG_SOCKET = ("pvem-logs.socket",)
PAIRS = ("inventory", "mac-read", "sessions", "mac-session")
ENV = {"PATH": "/usr/bin:/bin", "LANG": "C"}
TAG = "pvem-crescendo"
EVENTS = frozenset(
    f"{stage} {result}"
    for stage in ("enable", "disable", "setup", "pair", "legacy", "sockets", "dedicated SSH",
                  "verification", "pairing route", "pairing exchange", "logs enable", "logs disable",
                  "local export", "core enrollment", "core status", "core revoke")
    for result in ("started", "complete", "cancelled", "failed")
) | frozenset((*_EXPORT_FAILURES.values(), _EXPORT_UNKNOWN, _SNAPSHOT_FAILED))
USAGE = """Crescendo is optional. Choose Core enrollment or direct Mac pairing at the local console.
Usage
  pvem features
  pvem enable crescendo | pvem disable crescendo
  pvem pair                    Guided Core or Mac pairing, status and withdrawal
  pvem help crescendo core
  pvem setup crescendo
  pvem connections
  pvem pair --netbird [--peer IPv4]
  pvem pair invite|approve|revoke KEY DEVICE
  pvem crescendo status | pvem crescendo logs [--follow]
  pvem crescendo logs enable|disable|status"""
DISABLED = "Crescendo is disabled. Run pvem enable crescendo at the local console."
INCOMPLETE = "Setup is incomplete or expired. Run pvem setup crescendo and check dedicated SSH."
BAD_MARKER = "Unsafe Crescendo enable marker. Check root ownership, mode 0644 and contents before continuing."
SERVICE_ERROR = "Crescendo service verification failed. Check pvem crescendo status and pvem crescendo logs."


class Refused(Exception):
    """Only fixed operator messages constructed here may be shown."""


class _ExportFailure(Refused):
    """Keep a fixed export diagnostic even if service cleanup also fails."""


class _Config(NamedTuple):
    kind: str
    bind: str
    port: int
    local: bool
    revision: str
    unbound: bool = False

    @property
    def source(self):
        return "Local PVEM snapshots" if self.local else "Existing HTTPS reader"


def _console():
    return (all(os.isatty(fd) for fd in (0, 1, 2))
            and len({os.fstat(fd).st_rdev for fd in (0, 1, 2)}) == 1)


def _remote():
    return any(k in os.environ for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"))


def _prompt(message):
    if not termios.tcgetattr(0)[3] & termios.ICANON:
        raise Refused("Use a local console with line input.")
    termios.tcflush(0, termios.TCIFLUSH)
    print(message, end=" ", flush=True)
    raw = os.read(0, 256)
    if not raw.endswith(b"\n"):
        raise Refused("No complete confirmation received.")
    return raw[:-1].decode("ascii")


def _confirm(word):
    if _prompt(f"Type {word} to continue, or press Return to cancel.") != word:
        raise KeyboardInterrupt()


def _event(message):
    if message not in EVENTS:
        raise ValueError()
    syslog.openlog(TAG, 0, syslog.LOG_AUTHPRIV)
    try:
        syslog.syslog(syslog.LOG_NOTICE, message)
    finally:
        syslog.closelog()


def _logs(follow):
    # Never relay raw journal records, even from a process using the same tag.
    args = ["/usr/bin/journalctl", "--no-pager", "--quiet", "--lines=100", "--output=json",
            "--output-fields=MESSAGE", "_UID=0", "SYSLOG_IDENTIFIER=" + TAG]
    if follow:
        args.insert(1, "--follow")
    with subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=ENV) as proc:
        try:
            for record in proc.stdout:
                try:
                    obj = json.loads(record)
                    message = obj["MESSAGE"]
                    if message not in EVENTS:
                        continue
                    stamp = datetime.fromtimestamp(int(obj["__REALTIME_TIMESTAMP"]) / 1_000_000, timezone.utc)
                except (ValueError, KeyError, TypeError, OverflowError, OSError):
                    continue
                print(stamp.astimezone().strftime("%Y-%m-%d %H:%M:%S %z"), message, flush=True)
            if proc.wait(timeout=5):
                raise Refused("Crescendo journal unavailable. Check local journal access.")
        finally:
            if proc.poll() is None:
                proc.kill()


def enabled():
    path = ctx.BASE / "enabled"
    try:
        data = ctx.protected_bytes(path, 2)
        if data != b"1\n" or stat.S_IMODE(path.lstat().st_mode) != 0o644:
            raise ValueError()
        return True
    except FileNotFoundError:
        return False
    except (ValueError, OSError):
        raise Refused(BAD_MARKER) from None


@contextmanager
def _exclusive():
    # The package owns this directory, including while the marker is absent.
    # Never lock the replaceable marker or block a second operator at a prompt.
    for path in (ctx.BASE, *ctx.BASE.parents):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid or info.st_mode & 0o022:
            raise Refused("Check the root-owned Crescendo configuration directory.")
    fd = os.open(ctx.BASE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("Crescendo is busy. Finish or cancel the active setup or pairing first.") from None
        ctx.require(os.path.samestat(os.fstat(fd), ctx.BASE.lstat()))
        yield fd
    finally:
        os.close(fd)


def _mark(fd, value):
    if enabled() == value:
        return
    path = ctx.BASE / "enabled"
    if value:
        with tempfile.NamedTemporaryFile(dir=ctx.BASE, delete=False) as tmp:
            try:
                tmp.write(b"1\n")
                tmp.flush()
                os.fchmod(tmp.fileno(), 0o644)
                os.fsync(tmp.fileno())
                os.replace(tmp.name, path)
            finally:
                try:
                    os.unlink(tmp.name)
                except FileNotFoundError:
                    pass
    else:
        path.unlink()
    os.fsync(fd)
    if enabled() != value:
        raise Refused(BAD_MARKER)


def _systemctl(*args):
    timeout = 30 if args == ("start", EXPORTER) else 20
    if args == _EXPORT_QUERY:
        timeout = 3  # Diagnostics must not hold up rollback.
    try:
        return subprocess.run(["/usr/bin/systemctl", "--no-pager", "--no-ask-password", *args],
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              env=ENV, check=True, timeout=timeout, text=True).stdout
    except (OSError, subprocess.SubprocessError):
        raise Refused(SERVICE_ERROR) from None


def _states(units=MANAGED):
    result = []
    for unit in units:
        raw = _systemctl("show", "--property=LoadState,UnitFileState,ActiveState,SubState", unit)
        state = dict(line.split("=", 1) for line in raw.splitlines() if "=" in line)
        if state.get("LoadState") != "loaded":
            raise Refused(SERVICE_ERROR)
        values = tuple(state.get(k) for k in ("UnitFileState", "ActiveState", "SubState"))
        if unit == EXPORTER:
            # A static oneshot normally returns to inactive after each run.
            result.append("off" if values[1:] == ("inactive", "dead") else "busy or failed")
        elif values[:2] == ("enabled", "active") and values[2] in _running(unit):
            result.append(values[2])
        elif values == ("disabled", "inactive", "dead"):
            result.append("off")
        else:
            result.append("needs attention")
    return tuple(result)


def _running(unit):
    if unit == TIMER:
        return ("waiting", "running")
    return ("running",) if unit == SSH else ("listening",)


def _healthy(config, states):
    wanted = (*LOCAL_SOCKETS, TIMER, SSH) if config.local else UNITS
    return all(state in (_running(unit) if unit in wanted else ("off",))
               for unit, state in zip(MANAGED, states, strict=True))


def _switch(units, start, restart=False):
    stage = "dedicated SSH" if units == (SSH,) else "sockets"

    def matches(states):
        return len(states) == len(units) and all(
            state in (_running(unit) if start else ("off",)) for unit, state in zip(units, states))

    try:
        try:
            current = _states(units)
        except Refused:
            if start:
                raise
            # A failed status query cannot prevent a requested shutdown.
            current = ()
        if matches(current) and not restart:
            return
        _event(stage + " started")
        if restart and matches(current):
            _systemctl("restart", *units)
        else:
            _systemctl("enable" if start else "disable", "--now", *units)
        if not matches(_states(units)):
            raise Refused(SERVICE_ERROR)
    except (Exception, KeyboardInterrupt):
        _event(stage + " failed")
        raise
    _event(stage + " complete")


def _stop_logs():
    # Revocation and listener shutdown must each run even if the other fails.
    try:
        log_access.disable()
    finally:
        _switch(LOG_SOCKET, False)


def _stop_local():
    try:
        _switch((TIMER, LOCAL_SOCKETS[0]), False)
    finally:
        try:
            idle = _states((EXPORTER,)) == ("off",)
        except Refused:
            idle = False
        if not idle:
            _systemctl("stop", EXPORTER)
            if _states((EXPORTER,)) != ("off",):
                raise Refused(SERVICE_ERROR)


def _stop():
    # Stop ingress first. Run all remaining cleanup even when a unit fails.
    with ExitStack() as cleanup:
        cleanup.callback(_stop_logs)
        cleanup.callback(_stop_local)
        cleanup.callback(_switch, SOCKETS, False)
        _switch((SSH,), False)


def _ready():
    from . import site_setup
    try:
        kind, bind = site_setup.ready()
        ctx.require(kind in ("lan", "mesh"))
        direct_pair._address(bind, kind == "mesh", False)
        row = ctx.context("inventory", allow_unbound=True)
        route = row["route"]
        ctx.require(route["kind"] == kind and route["host"] == bind)
        port = route["port"]
        ctx.require(type(port) is int and 1024 <= port <= 65535 and port != 9443)
        controls = row["controls"]
        local = ctx.local_inventory("inventory", row)
        if not local:
            ctx.require(set(controls) == {"api"} and re.fullmatch("[a-f0-9]{64}", controls["api"]))
        return _Config(kind, bind, port, local, ctx.digest(row), ctx.unbound(row))
    except site_setup.SetupError as exc:
        raise Refused(str(exc) + " Run pvem setup crescendo.") from None
    except Exception:
        raise Refused(INCOMPLETE) from None


def _log_reader():
    if not enabled():
        raise Refused(DISABLED)
    _ready()
    try:
        row = ctx.context("inventory")
        ctx.require(row["devices"] == {"mac-read": "read"})
        revision = ctx.digest(row)
        marker, public = pairing.enrolled_key("inventory", "mac-read", revision)
        return revision, marker, pairing.fingerprint(public)
    except Exception:
        raise Refused("Pair the current inventory/mac-read device before sharing agent logs.") from None


def _enable_logs():
    reviewed = _log_reader()
    print("Share host-wide filtered agent logs with the Mac paired as inventory/mac-read.")
    print("Reader key", reviewed[2])
    print("The Mac can read the last 40 approved events, including history before consent,")
    print("and future events across all workspaces on this host, including maintenance and session activity.")
    print("Only site, node, timestamps, event IDs, stages and outcomes are shared.")
    print("No raw journal text, prompts or credentials are shared.")
    _confirm("ENABLE")
    if _log_reader() != reviewed:
        raise Refused("The reader changed during review. Check pvem connections before enabling logs.")
    try:
        log_access.enable(reviewed)
        if not log_access.allowed():
            raise Refused("Could not verify log consent for the reviewed reader.")
        _switch(LOG_SOCKET, True)
        if not log_access.allowed() or _log_reader() != reviewed:
            raise Refused("The approved reader or log permission changed during activation.")
    except (Exception, KeyboardInterrupt):
        _stop_logs()
        raise
    print("Remote agent logs enabled for the current inventory/mac-read grant.")


def _log_status():
    consent = enabled() and log_access.allowed()
    state, = _states(LOG_SOCKET)
    print("Remote agent logs", "enabled" if consent and state == "listening" else "disabled")
    print("Current inventory/mac-read permission", "valid" if consent else "not granted")
    print(LOG_SOCKET[0], state)
    if not consent:
        print("Pairing alone does not grant logs. After pairing, run pvem crescendo logs enable to opt in.")
    elif state != "listening":
        print("Check pvem-logs.socket. Run pvem crescendo logs disable to withdraw consent.")


def _snapshot(config):
    # The template preflight and the approved scope have distinct revisions.
    try:
        from . import local_snapshot
        row = ctx.context("inventory", allow_unbound=config.unbound)
        ctx.require(config.revision == ctx.digest(row))
        local_snapshot.read(row, "fleet.read", allow_unbound=config.unbound)
    except Exception:
        raise _ExportFailure(_SNAPSHOT_FAILED) from None


def _export_failure():
    # Query before stop clears the result. Linux CLD_EXITED is 1. A signal
    # number or a stale status on another kind of failure is not an exit code.
    try:
        lines = _systemctl(*_EXPORT_QUERY).splitlines()
        if len(lines) == 3:
            values = dict(line.split("=", 1) for line in lines)
            if values.get("Result") == "exit-code" and values.get("ExecMainCode") == "1":
                return _EXPORT_FAILURES.get(values.get("ExecMainStatus"), _EXPORT_UNKNOWN)
    except (Refused, ValueError):
        pass
    return _EXPORT_UNKNOWN


def _publish(config):
    _event("local export started")
    try:
        try:
            _systemctl("start", EXPORTER)
        except Refused:
            raise _ExportFailure(_export_failure()) from None
        _snapshot(config)
    except (Exception, KeyboardInterrupt) as exc:
        if isinstance(exc, _ExportFailure):
            _event(str(exc))
        _event("local export failed")
        raise
    _event("local export complete")


def _activate(fd, *, reviewed=None, previous=None):
    try:
        config = _ready()
        if reviewed is not None and config != reviewed:
            raise Refused("Reviewed destination changed. Repeat setup.")
        _mark(fd, True)
        if config.local:
            _switch((SOCKETS[0],), False)
            _publish(config)
            _switch((TIMER,), True)
            _switch(LOCAL_SOCKETS, True)
        else:
            _stop_local()
            _switch(SOCKETS, True)
        if ctx.digest(ctx.context("inventory", allow_unbound=True)) != config.revision:
            raise Refused("Inventory configuration changed. Repeat setup.")
        _switch((SSH,), True, restart=reviewed is None and previous != config)
        if not _healthy(config, _states()):
            raise Refused(SERVICE_ERROR)
    except (Exception, KeyboardInterrupt) as exc:
        _event("verification failed")
        try:
            try:
                _mark(fd, False)
            finally:
                _stop()
        except Exception:
            if isinstance(exc, _ExportFailure):
                raise Refused(f"{exc} Rollback could not be verified. Check pvem crescendo status.") from None
            raise
        raise
    print(config.source + ", session and dedicated SSH verified. Host SSH is unchanged.")
    print("To pair, run pvem pair" + (" --netbird" if config.kind == "mesh" else ""))


def _report_empty_slots(config):
    """Give recovery guidance only for a stable, idle, verifiably empty pair."""
    from . import site_ssh

    # Match the order used by setup and enrollment. Never create the state
    # directory or its lock, and never wait for another console to finish.
    with _exclusive():
        state = ctx.BASE / "pending"
        directory = state.lstat()
        ctx.require(stat.S_ISDIR(directory.st_mode) and directory.st_uid == 0 and not directory.st_mode & 0o077)
        lock = state / "lock"
        ctx.protected_bytes(lock, 0)
        with os.fdopen(os.open(lock, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
            fcntl.flock(stream, fcntl.LOCK_SH | fcntl.LOCK_NB)
            ctx.require(os.path.samestat(os.fstat(stream.fileno()), lock.lstat()))
            for pair in ctx.SITE_PAIRS:
                try:
                    (state / ctx.digest(pair)).lstat()
                except FileNotFoundError:
                    continue
                # Even an expired, partial or unreadable reservation needs review.
                raise Refused("A device slot has a pending pairing record.")

            # A failed revision check alone cannot establish absence. Inspect
            # the actual restricted entries, including stale or mismatched keys.
            keys = ctx.BASE / "authorized_keys"
            before = keys.lstat()
            marker = False
            for line in pairing.authorized():
                scope = ctx.SCOPE_LINE.fullmatch(line)
                if scope:
                    ctx.require(not marker and (scope[3] is None) == config.unbound)
                    marker = True
                    continue
                entry = site_ssh.KEY_LINE.fullmatch(line)
                ctx.require(entry)
                ctx.ed25519_public(entry[1])
                key, device, _ = line.removeprefix(pairing.PREFIX).split(" ", 2)
                ctx.require(key not in PAIRS[::2] and device not in PAIRS[1::2])
            ctx.require(marker or not config.unbound)
            read, session = (ctx.context(key, allow_unbound=True) for key, _ in ctx.SITE_PAIRS)
            ctx.require(ctx.digest(read) == config.revision and read["devices"] == {"mac-read": "read"}
                        and session["devices"] == {"mac-session": "session"})
            ctx.require(all(read[k] == session[k] for k in (*ctx.SCOPE, "site", "node", "route")))
            after, pending = keys.lstat(), state.lstat()
            ctx.require(enabled() and os.path.samestat(before, after) and before.st_ctime_ns == after.st_ctime_ns
                        and os.path.samestat(directory, pending) and directory.st_ctime_ns == pending.st_ctime_ns
                        and os.path.samestat(os.fstat(stream.fileno()), lock.lstat()))
            print("Both device slots empty")


def _status(connections):
    active = enabled()
    print("Crescendo", "enabled" if active else "disabled")
    print("For outbound Core enrollment and status, run pvem pair.")
    states = _states()
    for unit, state in zip(MANAGED, states):
        print(unit, state)
    if not active:
        print(DISABLED)
        return
    if os.geteuid() != 0:
        print("Run as root to verify configuration and device grants.")
        return
    try:
        config = _ready()
    except Refused as exc:
        print(exc)
        return
    print("Configured for", "NetBird" if config.kind == "mesh" else "LAN", f"at {config.bind}:{config.port}")
    print("Inventory source", config.source)
    if config.unbound:
        print("Awaiting Mac scope. Select workspace, environment and stack on the Mac during pairing.")
    else:
        row = ctx.context("inventory")
        if all(k in row for k in ctx.SCOPE):
            print("Workspace", row["workspace"], "Environment", row["environment"], "Stack", row["stack"])
    if connections:
        current = False
        for key, device in zip(PAIRS[::2], PAIRS[1::2]):
            try:
                pairing.current(key, device, ctx.digest(ctx.context(key)))
                result = "current grant"
                current = True
            except (ValueError, FileNotFoundError):
                result = "no current grant"
            print(key, device, result)
        if not current:
            try:
                _report_empty_slots(config)
            except (Refused, OSError, ValueError, KeyError, TypeError):
                print("Cannot confirm empty slots. Check pending pairing operations and existing device entries.")
        if not log_access.allowed():
            print("Remote logs not granted. After pairing, use pvem crescendo logs enable to opt in.")
    if not _healthy(config, states):
        print("Run pvem enable crescendo to reconcile the services.")
    else:
        if config.local:
            try:
                _snapshot(config)
            except Refused as exc:
                print(exc)
                return
        print("To pair, run pvem pair" + (" --netbird" if config.kind == "mesh" else ""))


def _pair(args):
    try:
        config = _ready()
        kind, bind = config.kind, config.bind
        if not _healthy(config, _states()):
            raise Refused(SERVICE_ERROR)
        if config.local:
            _snapshot(config)
    except Refused:
        _event("verification failed")
        raise
    if bool(args) != (kind == "mesh"):
        _event("pairing route failed")
        raise Refused("Route mismatch. Use pvem pair for LAN or pvem pair --netbird for NetBird.")
    peer = None
    if kind == "mesh":
        peer = args[2] if len(args) == 3 else _prompt("Enter the approved Mac NetBird IPv4 address.")
        try:
            direct_pair._address(peer, True, False)
            ctx.require(peer != bind)
        except ValueError:
            _event("pairing route failed")
            raise Refused("Enter a distinct private Mac NetBird IPv4 address.") from None
    _event("pairing exchange started")

    def assignment(published, revision):
        # Only the local operator's APPROVE reaches this point. No network
        # input becomes a service argument. Refresh only after atomic grant publication.
        current = _ready()
        expected = config._replace(unbound=False, revision=revision) if published else config
        if not enabled() or current != expected or current.revision != revision or not _healthy(current, _states()):
            raise Refused("Worker settings changed. Check pvem connections before continuing.")
        if published and current.local:
            _publish(current)

    try:
        options = {"assignment": assignment} if config.unbound else {}
        if direct_pair.serve(bind, 9443, *PAIRS, peer=peer, **options) != 0:
            raise ValueError()
    except enrollment_bundle.PendingConflict:
        _event("pairing exchange failed")
        raise Refused("Cancel the existing invitation or wait for expiry.") from None
    except _ExportFailure as exc:
        _event("pairing exchange failed")
        raise Refused(f"{exc} Check pvem connections before trying again.") from None
    except Exception:
        _event("pairing exchange failed")
        raise Refused("Pairing stopped. Check pvem connections before trying again.") from None
    _event("pairing exchange complete")


def _pair_choice():
    print("Pair this PVEM worker")
    print("  1  Crescendo Core    Start or resume outbound pairing")
    print("  2  Mac               Direct pairing over LAN or NetBird")
    print("  3  Core status       Inspect the saved pairing offline")
    print("  4  Revoke Core       Withdraw a pairing or retry delivery")
    choice = _prompt("Choose 1–4, or press Return to cancel.")
    if not choice:
        raise KeyboardInterrupt()
    if choice not in ("1", "2", "3", "4"):
        raise Refused("Choose a listed pairing option.")
    return choice


def _guided_pair(fd):
    choice = _pair_choice()
    if choice in ("1", "2") and not enabled():
        print("Crescendo is disabled. Review enablement first. Existing direct Mac services may resume.")
        _change("enable", (), fd, guided=True)
    if choice == "2":
        try:
            route = _ready()
        except Refused as issue:
            print(issue)
            if _prompt("Type SETUP to review direct Mac service setup, or press Return to stop.") != "SETUP":
                raise
            _change("setup", (), fd)
            route = _ready()
        return _pair(("--netbird",) if route.kind == "mesh" else ())

    from . import core_pair, core_transport
    action = {"1": "enrollment", "3": "status", "4": "revoke"}[choice]
    _event("core " + action + " started")
    try:
        core_pair.run(action, ctx.BASE / "core", ctx.BASE / "core-pairing",
                      _prompt, _confirm, online=enabled())
    except KeyboardInterrupt:
        _event("core " + action + " cancelled")
        raise
    except (core_pair.PairingError, core_transport.TransportError) as exc:
        _event("core " + action + " failed")
        raise Refused(f"{exc} Run pvem pair to review or resume.") from None
    _event("core " + action + " complete")


def _change(action, args, fd, *, guided=False):
    if action == "pair" and not args:
        _guided_pair(fd)
    elif action == "logs enable":
        _enable_logs()
    elif action == "logs disable":
        print("Revoke remote agent log access and stop its socket. Device grants stay paired.")
        _confirm("DISABLE")
        _stop_logs()
        print("Remote agent logs disabled.")
    elif action == "disable":
        print("Stop dedicated SSH, local exports and all Crescendo sockets.")
        print("Revoke log sharing and keep paired devices and setup.")
        _confirm("DISABLE")
        try:
            _mark(fd, False)
        finally:
            _stop()
        print("Crescendo disabled. Log sharing revoked. Saved device grants and setup retained.")
    elif action == "enable":
        active = enabled()
        try:
            reviewed = _ready()
        except Refused as exc:
            if not guided:
                print(exc)
            print("Enable Crescendo without starting services or opening a network listener.")
            _confirm("ENABLE")
            if active:
                _mark(fd, False)
            _stop()
            _mark(fd, True)
            print("Crescendo enabled." if guided else
                  "Crescendo enabled. Run pvem setup crescendo to configure the dedicated services.")
            return
        print("Inventory source", reviewed.source)
        if reviewed.local:
            print("Publish local inventory now and every 30 seconds without a Proxmox API token.")
        print(f"Enable the reader and session sockets and dedicated SSH on {reviewed.bind}:{reviewed.port}.")
        print("Existing grants will be usable again if still valid.")
        _confirm("ENABLE")
        _activate(fd, reviewed=reviewed)
    elif not enabled():
        raise Refused(DISABLED)
    elif action == "setup":
        from . import site_setup
        try:
            before = _ready()
        except Refused:
            before = None
        try:
            site_setup.setup()
        except site_setup.SetupError as exc:
            raise Refused(str(exc)) from None
        _activate(fd, previous=before)
    elif action == "legacy":
        command, key, device = args
        if command != "approve":
            _confirm(command.upper())
        pairing.manage(command, key, device)
    else:
        _pair(args)


def _parse(argv):
    args = tuple(argv)
    if args in (("crescendo", "logs", "enable"), ("crescendo", "logs", "disable")):
        return "logs " + args[2], ()
    if args in (("enable", "crescendo"), ("disable", "crescendo"), ("setup", "crescendo")):
        return args[0], ()
    if args in (("pair",), ("pair", "--netbird")) or len(args) == 4 and args[:3] == ("pair", "--netbird", "--peer"):
        return "pair", args[1:]
    if len(args) == 4 and args[:2] in (("pair", "invite"), ("pair", "approve"), ("pair", "revoke")):
        ctx.identifier(args[2])
        ctx.identifier(args[3])
        return "legacy", args[1:]
    raise Refused(USAGE)


def main(argv):
    args = tuple(argv)
    try:
        if args == ("check",):
            if not enabled():
                raise Refused(DISABLED)
        elif args in (("features", "--help"), ("crescendo", "--help"), ("pair", "--help")):
            print(USAGE)
        elif args == ("features",):
            print("crescendo", "enabled" if enabled() else "disabled")
            print(USAGE)
        elif args in (("connections",), ("crescendo", "status")):
            _status(args == ("connections",))
        elif args == ("crescendo", "logs", "status"):
            _log_status()
        elif args in (("crescendo", "logs"), ("crescendo", "logs", "--follow")):
            try:
                _logs(len(args) == 3)
            except KeyboardInterrupt:
                return 0
        else:
            action, params = _parse(args)
            if os.geteuid() != 0 or not _console() or _remote():
                raise Refused("Use a trusted local root console outside SSH for Crescendo changes.")
            with _exclusive() as fd:
                _event(action + " started")
                try:
                    _change(action, params, fd)
                except KeyboardInterrupt:
                    _event(action + " cancelled")
                    raise
                except Exception:
                    _event(action + " failed")
                    raise
                _event(action + " complete")
        return 0
    except (Exception, KeyboardInterrupt) as error:
        if args != ("check",) or (_console() and not _remote()):
            if isinstance(error, (Refused, log_access.AccessError)):
                message = str(error)
            elif isinstance(error, KeyboardInterrupt):
                message = ("Cancelled. Run pvem pair to review or resume." if args == ("pair",)
                           else "Cancelled. Check pvem crescendo status before retrying.")
            else:
                message = "Crescendo operation failed. Check setup and pvem crescendo logs."
            print(message, file=sys.stderr)
        return 1
