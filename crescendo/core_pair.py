"""Operator-driven WorkerManualExchange v1 enrollment. No listeners or access grants."""
import os
import re
import stat
import tempfile
import time
import uuid

from . import context as ctx, core_transport as transport

EPOCH = 978307200  # Foundation Date uses seconds since 2001-01-01 UTC.
WINDOW = 600
PENDING = {"requestPending": "requested", "confirmationPending": "awaitingReceipt",
           "withdrawalPending": "revoked"}
CLOSED = {"withdrawalPending", "revoked"}
REVIEWED = {"confirmationPending", "awaitingReceipt", "paired"}


class PairingError(Exception):
    """Only fixed console diagnostics. Never echo network or file contents."""


def _now():
    return int(time.time()) - EPOCH


def _uuid(value):
    ctx.require(isinstance(value, str) and str(uuid.UUID(value)).upper() == value)
    return value


def _request(value):
    ctx.require(type(value) is dict and set(value) == {"core", "worker", "id", "issued", "endpoint"})
    ctx.require(_uuid(value["core"]) != _uuid(value["worker"]))
    _uuid(value["id"])
    ctx.require(type(value["issued"]) is int and 0 <= value["issued"] < 10**11)
    dest = value["endpoint"]
    ctx.require(type(dest) is dict and set(dest) == {"host", "port"})
    ctx.require(transport.endpoint(dest["host"], dest["port"]) == dest)


def _validate(state):
    ctx.require(type(state) is dict and set(state) == {"version", "phase", "request", "review", "identity"})
    ctx.require(type(state["version"]) is int and state["version"] == 1)
    ctx.require(re.fullmatch("[0-9a-f]{64}", state["identity"]))
    _request(state["request"])
    phase = state["phase"]
    ctx.require(phase in {"requestPending", "requested"} | CLOSED | REVIEWED)
    if phase in REVIEWED or (phase in CLOSED and state["review"] is not None):
        _uuid(state["review"])
    else:
        ctx.require(state["review"] is None)


def _load(directory):
    path = directory / "pairing.json"
    try:
        try:
            info = directory.lstat()
        except FileNotFoundError:
            return None
        ctx.require(stat.S_ISDIR(info.st_mode) and not info.st_uid and stat.S_IMODE(info.st_mode) == 0o700)
        try:
            record = path.lstat()
        except FileNotFoundError:
            return None
        ctx.require(stat.S_IMODE(record.st_mode) == 0o600)
        state = ctx.decode(ctx.protected_bytes(path, 4096))
        _validate(state)
        return state
    except (OSError, TypeError, ValueError, RecursionError, transport.TransportError):
        raise PairingError("Cannot verify private Core pairing state. Check ownership and recover it before retrying.") from None


def _save(directory, state, phase):
    # feature._exclusive serializes all console changes, including feature disable.
    # Journal the exact request/review before POST. An interrupted retry uses the same bytes.
    next_state = dict(state, phase=phase)
    _validate(next_state)
    directory.mkdir(mode=0o700, exist_ok=True)
    info = directory.lstat()
    ctx.require(stat.S_ISDIR(info.st_mode) and not info.st_uid and stat.S_IMODE(info.st_mode) == 0o700)
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as out:
        try:
            out.write(ctx.encode(next_state))
            out.flush()
            os.fsync(out.fileno())
            os.replace(out.name, directory / "pairing.json")
            fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            try:
                os.unlink(out.name)
            except FileNotFoundError:
                pass
    state.update(next_state)


def _active(request):
    return request["issued"] <= _now() < request["issued"] + WINDOW


def _review(request, review):
    return {"request": request, "reviewID": review}


def _outgoing(state):
    req = state["request"]
    if state["phase"] == "withdrawalPending":
        msg = {"withdrawn": {"_0": req, "by": "worker"}}
    elif state["phase"] == "requestPending":
        msg = {"request": {"_0": req}}
    else:
        msg = {"confirmed": {"_0": _review(req, state["review"])}}
    return ctx.encode({"version": 1, "message": msg})


def _incoming(data, req):
    """Validate the whole frame, including direction, before changing or acknowledging anything."""
    try:
        ctx.require(0 < len(data) <= 4096)
        frame = ctx.decode(data)
        msg = frame["message"]
        ctx.require(type(msg) is dict and len(msg) == 1)
        kind, payload = next(iter(msg.items()))
        if kind == "withdrawn":
            _request(payload["_0"])
            expected = {"_0": payload["_0"], "by": "core"}
            review = None
        else:
            ctx.require(kind in ("approved", "receipt"))
            review = _uuid(payload["_0"]["reviewID"])
            expected = {"_0": _review(req, review)}
        # JSON comparison also distinguishes booleans from integers.
        ctx.require(ctx.encode(frame) == ctx.encode({"version": 1, "message": {kind: expected}}))
        return kind, review, payload["_0"] if kind == "withdrawn" else req
    except (KeyError, IndexError, TypeError, ValueError, RecursionError, transport.TransportError):
        raise PairingError("Unexpected Core message or target. Reconcile the pairing with the Core operator.") from None


def _describe(req, review=None):
    dest = req["endpoint"]
    print("Core", req["core"], "at", dest["host"], "port", dest["port"])
    print("Worker", req["worker"], "request", req["id"])
    if review:
        print("Review", review)


def _status(state):
    if state is None:
        print("No outbound Core pairing. Choose 1 in pvem pair to start.")
        return
    req, phase = state["request"], state["phase"]
    _describe(req, state["review"])
    if phase not in CLOSED | {"paired"} and not _active(req):
        print("Pairing expired or clocks differ. Verify clocks and choose 1 in pvem pair.")
    elif phase == "paired":
        print("Last recorded state: paired. No access granted. Choose 1 in pvem pair to check for withdrawal.")
    elif phase == "revoked":
        print("Core pairing revoked.")
    elif phase == "withdrawalPending":
        print("Revoked locally. Notify the Core operator. Choose 4 in pvem pair to retry delivery.")
    else:
        print("Pairing state:", phase, "— choose 1 in pvem pair to resume within ten minutes of starting.")


def _client(directory, state):
    identity = transport.load_identity(directory)
    if state["identity"] != ctx.digest(identity):
        raise PairingError("Core identity configuration changed. Restore the reviewed settings or revoke locally.")
    return transport.Client(directory, identity, state["request"]["endpoint"])


def _send(client, directory, state):
    if state["phase"] != "withdrawalPending" and not _active(state["request"]):
        raise PairingError("The Core review window closed. Check clocks and start a new pairing.")
    client.send(_outgoing(state))
    _save(directory, state, PENDING[state["phase"]])


def _start(identity_dir, directory, old, prompt, confirm):
    if old and old["phase"] != "revoked":
        if old["phase"] == "withdrawalPending":
            print("Previous withdrawal was not delivered. Verify revocation at the old Core before replacing it.")
            confirm("REPLACE")
        elif old["phase"] == "paired" or _now() < old["request"]["issued"] + WINDOW:
            raise PairingError("A pairing already exists. Choose 1 to resume or 4 to revoke.")
    print("Enter the advertised address reachable from this worker. No URL scheme or path.")
    host = prompt("Crescendo Core IP or domain (without scheme or port):")
    port = prompt("Core relay port [8443]:") or "8443"
    if not re.fullmatch("[0-9]{1,5}", port):
        raise PairingError("Enter a decimal port from 1 to 65535.")
    dest = transport.endpoint(host, int(port))
    identity = transport.prepare_identity(identity_dir, prompt, confirm)
    if identity.get("endpoint", dest) != dest:
        raise PairingError("Address differs from the approved Core endpoint.")
    req = {"core": identity["core"], "worker": identity["worker"], "id": str(uuid.uuid4()).upper(),
           "endpoint": dest, "issued": _now()}
    state = {"version": 1, "phase": "requestPending", "request": req,
             "identity": ctx.digest(identity), "review": None}
    _describe(req)
    print("Verify both IDs and the address with the Core operator before sending.")
    print("The review expires after ten minutes. Pairing grants no resource access.")
    confirm("PAIR")
    client = _client(identity_dir, state)
    req["issued"] = _now()
    _save(directory, state, "requestPending")
    _send(client, directory, state)


def _receive(client, directory, state, data, confirm):
    req, phase = state["request"], state["phase"]
    kind, review, received = _incoming(data, req)
    if kind == "withdrawn":
        if received == req:
            _save(directory, state, "revoked")
        elif (received["core"] == req["core"] and received["worker"] == req["worker"]
              and received["issued"] < req["issued"] and received["id"] != req["id"]):
            # The relay retains withdrawals even after another request supersedes the old one.
            print("Withdrawal for an older request. Compare these details with the Core before clearing it.")
            _describe(received)
            confirm("ACKNOWLEDGE")
        else:
            raise PairingError("Unrecognized withdrawal. Verify the request with the Core operator.")
    elif phase in CLOSED or (phase != "paired" and not _active(req)):
        raise PairingError("This request is closed or expired. Choose 3 in pvem pair for status.")
    elif kind == "approved" and phase == "requested":
        _describe(req, review)
        print("Independently compare the request and review IDs with the Core operator before confirming.")
        confirm("CONFIRM")
        if not _active(req):
            raise PairingError("Core review expired. Start again.")
        state["review"] = review
        _save(directory, state, "confirmationPending")
        _send(client, directory, state)
    elif review != state["review"]:
        raise PairingError("Review ID mismatch. Check the request with the Core operator.")
    elif kind == "receipt" and phase in ("awaitingReceipt", "paired"):
        if phase != "paired":
            _save(directory, state, "paired")
    elif kind == "approved" and phase == "confirmationPending":
        _send(client, directory, state)
    elif kind != "approved" or phase != "awaitingReceipt":
        raise PairingError("Unexpected Core reply. Check pairing status on both sides.")
    # Durable state always precedes delivery acknowledgement. Duplicate deliveries are safe.
    client.ack(data)


def _sync(identity_dir, directory, state, confirm):
    client = _client(identity_dir, state)
    if state["phase"] in ("requestPending", "withdrawalPending"):
        _send(client, directory, state)
        return
    data = client.fetch()
    if data is not None:
        _receive(client, directory, state, data, confirm)
    elif state["phase"] == "confirmationPending":
        _send(client, directory, state)


def _wait():
    time.sleep(3)


def _enroll(identity_dir, directory, state, prompt, confirm):
    if state and state["phase"] == "paired":
        print("Checking for a Core withdrawal. No new pairing will be created.")
        _sync(identity_dir, directory, state, confirm)
        return _status(state)
    if not state or state["phase"] in CLOSED or _now() >= state["request"]["issued"] + WINDOW:
        _start(identity_dir, directory, state, prompt, confirm)
        state = _load(directory)
    else:
        print("Resuming the saved Core request.")
        _describe(state["request"], state["review"])
        if not _active(state["request"]):
            raise PairingError("Check the worker clock before resuming.")
        _sync(identity_dir, directory, state, confirm)
    if state["phase"] not in CLOSED | {"paired"}:
        print("Stay at this console. Ctrl-C pauses the exchange. Run pvem pair and choose 1 to resume.")
    previous = None
    deadline = time.monotonic() + WINDOW
    while state["phase"] not in CLOSED | {"paired"}:
        if previous != state["phase"]:
            previous = state["phase"]
            if previous == "requested":
                print("Request sent. Ask the Core operator to review it and send approval.", flush=True)
            else:
                print("Confirmation sent. Waiting for the Core operator to send the receipt.", flush=True)
        _wait()
        if not _active(state["request"]) or time.monotonic() >= deadline:
            raise PairingError("Core review expired. Verify clocks before starting again.")
        _sync(identity_dir, directory, state, confirm)
    _status(state)


def run(action, identity_dir, state_dir, prompt, confirm, *, online=True):
    """The guided console owns polling. Standalone transitions never imply consent."""
    state = _load(state_dir)
    if action == "status":
        return _status(state)
    if action == "revoke":
        if not state or state["phase"] == "revoked":
            return _status(state)
        _describe(state["request"])
        confirm("REVOKE")
        _save(state_dir, state, "withdrawalPending")
        if not online:
            return _status(state)
        print("Revoked locally. Sending withdrawal to the Core. Verify delivery with the Core operator.")
    if not online:
        raise PairingError("Enable Crescendo to reach the Core.")
    if action == "enrollment":
        return _enroll(identity_dir, state_dir, state, prompt, confirm)
    if action == "start":
        _start(identity_dir, state_dir, state, prompt, confirm)
        return _status(_load(state_dir))
    if action not in ("revoke", "sync") or not state:
        raise PairingError("Start with pvem pair.")
    _sync(identity_dir, state_dir, state, confirm)
    _status(state)
