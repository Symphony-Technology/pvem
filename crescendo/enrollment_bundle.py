"""Local, two-role public enrollment over the existing Workspaces pairing store."""
import argparse
import base64
import fcntl
import hashlib
import os
import re
import secrets
import stat
import sys
import syslog
import termios
import time
from contextlib import contextmanager

from . import context as ctx, pairing
from .context import require

NS = "pvem-workspaces-bundle-v1"
ROLES = ("read", "session")
SAME = ("site", "workspace", "environment", "stack", "node", "route", "host")
INVITE_LIMIT, REPLY_LIMIT = 4096, 2048
INVITE_FIELDS = {*ctx.LABELS, "context", "revision", "route", "device",
                 "grant", "host", "nonce", "until", "expires"}


class PendingConflict(ValueError):
    """An operator must cancel the existing invitation or let it expire."""


class _LineTooLong(ValueError):
    pass


class _ConfirmationRefused(ValueError):
    """The operator has already received a fixed, non-sensitive explanation."""


def _items(obj, field):
    require(type(obj) is dict and set(obj) == {"v", field})
    require(type(obj["v"]) is int and obj["v"] == 1)
    items = obj[field]
    require(type(items) is list and len(items) == 2)
    for item, role in zip(items, ROLES):
        require(type(item) is dict and item.get("grant") == role)
    return items


def validate(bundle):
    invitations = _items(bundle, "invitations")
    require(len(ctx.encode(bundle)) <= INVITE_LIMIT)
    now = time.time()
    for inv in invitations:
        require(set(inv) == INVITE_FIELDS)
        for field in (*ctx.LABELS, "context", "device"):
            ctx.identifier(inv[field])
        require(type(inv["route"]) is dict)
        ctx.route(inv["route"])
        require(type(inv["host"]) is str and inv["host"] == pairing.public(inv["host"]))
        for field, length in (("nonce", 32), ("revision", 64)):
            require(type(inv[field]) is str and re.fullmatch("[0-9a-f]{%d}" % length, inv[field]))
        require(type(inv["until"]) is int and type(inv["expires"]) is int)
        require(now < inv["until"] <= min(inv["expires"], now + 330))
    read, session = invitations
    require(all(read[k] == session[k] for k in SAME))
    require(all(read[k] != session[k] for k in ("context", "nonce", "revision")))
    return invitations


def signed_message(bundle, reply):
    """The two proofs and the operator comparison cover these exact bytes."""
    invitations = validate(bundle)
    claims = _items(reply, "claims")
    require(len(ctx.encode(reply)) <= REPLY_LIMIT)
    seen = {invitations[0]["host"]}
    public = []
    for claim in claims:
        require(set(claim) == {"grant", "public", "signature"})
        key = claim["public"]
        require(type(key) is str and key == pairing.public(key) and key not in seen)
        require(type(claim["signature"]) is str)
        seen.add(key)
        public.append(dict(grant=claim["grant"], public=key))
    return ctx.encode(dict(v=1, invitations=invitations, claims=public))


def fingerprint(message):
    return "SHA256:" + base64.b64encode(hashlib.sha256(message).digest()).decode().rstrip("=")


def verify(bundle, reply):
    message = signed_message(bundle, reply)
    for claim in reply["claims"]:
        signature = claim["signature"]
        require(re.fullmatch(r"-----BEGIN SSH SIGNATURE-----\n[A-Za-z0-9+/=\n]+"
                             r"\n-----END SSH SIGNATURE-----\n?", signature))
        pairing.verify_signature(claim["public"], NS, "device", message, signature.encode("ascii"))
    return fingerprint(message)


def _check_site(bundle, pairs):
    for inv, (key, device) in zip(validate(bundle), pairs):
        row = ctx.context(key)
        # A signer pin can enable planner and automation operations for a reader.
        require("terraform_signer" not in row.get("controls", {}))
        expected = dict(ctx.summary(key, row), device=device, grant=row["devices"][device],
                        host=pairing.host_key(row), expires=row["expires"],
                        nonce=inv["nonce"], until=inv["until"])
        require(ctx.encode(inv) == ctx.encode(expected))


def _draft(pairs):
    """Reserve nonce and expiry only. Null scope cannot pass validate() or be signed."""
    if pairs != ctx.SITE_PAIRS:
        return None
    rows = [ctx.context(key, allow_unbound=True) for key, _ in pairs]
    if not any(ctx.unbound(row) for row in rows):
        return None
    require(all(ctx.unbound(row) for row in rows))
    until = min(int(time.time()) + 300, *(row["expires"] for row in rows))
    return dict(v=1, invitations=[
        dict(ctx.summary(key, row), device=device, grant=row["devices"][device], host=pairing.host_key(row),
             expires=row["expires"], nonce=secrets.token_hex(16), until=until)
        for (key, device), row in zip(pairs, rows)
    ])


def assign(draft, labels):
    """Derive both signed revisions from current templates at fixed local paths."""
    require(len(labels) == len(ctx.SCOPE))
    scope = dict(zip(ctx.SCOPE, (ctx.identifier(label) for label in labels)))
    invitations = []
    for (key, device), inv in zip(ctx.SITE_PAIRS, _items(draft, "invitations")):
        row = ctx.context(key, allow_unbound=True)
        require(ctx.unbound(row) and inv["revision"] == ctx.digest(row))
        require(inv["context"] == key and inv["device"] == device and inv["grant"] == row["devices"][device])
        require(inv["host"] == pairing.host_key(row) and inv["expires"] == row["expires"])
        invitations.append(dict(inv, **ctx.summary(key, dict(row, **scope))))
    bundle = dict(v=1, invitations=invitations)
    validate(bundle)
    return bundle


@contextmanager
def _locked(state, *, timeout=None):
    for directory in (ctx.BASE, *ctx.BASE.parents):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
    state.mkdir(mode=0o700, exist_ok=True)
    info = state.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o077)
    lock = state / "lock"
    with os.fdopen(os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600), "r+") as f:
        ctx.protected_bytes(lock)
        if timeout is None:
            fcntl.flock(f, fcntl.LOCK_EX)
        else:
            stop = time.monotonic() + timeout
            while True:
                try:
                    fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    left = stop - time.monotonic()
                    if left <= 0:
                        raise TimeoutError() from None
                    time.sleep(min(left, .05))
        require(os.path.samestat(os.fstat(f.fileno()), lock.lstat()))
        yield


def _sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _pending(paths):
    first, second = (ctx.protected_bytes(p, INVITE_LIMIT) for p in paths)
    require(first == second)
    bundle = ctx.decode(first)
    require(first == ctx.encode(bundle))
    return bundle


def _check_available(path, pair):
    # Under pending/lock. A bundle ceases to be approvable at its first deadline.
    try:
        raw = ctx.protected_bytes(path, INVITE_LIMIT)
    except FileNotFoundError:
        return
    record = ctx.decode(raw)
    require(type(record) is dict and raw == ctx.encode(record))
    if set(record) == {"direct"}:
        record = record["direct"]
        require(type(record) is dict and "invitations" in record)
    items = _items(record, "invitations") if "invitations" in record else [record]
    require(all(set(i) == INVITE_FIELDS and type(i["until"]) is int for i in items))
    require(any((i["context"], i["device"]) == pair for i in items))
    if min(i["until"] for i in items) > time.time():
        raise PendingConflict()


@contextmanager
def _hidden_input():
    attrs = termios.tcgetattr(0)
    # Canonical line discipline keeps a pasted second line in the terminal
    # queue where TCIFLUSH can discard it, outside Python's input buffer.
    require(attrs[3] & termios.ICANON)
    hidden = attrs.copy()
    hidden[3] &= ~(termios.ECHO | termios.ECHONL)
    try:
        termios.tcsetattr(0, termios.TCSANOW, hidden)
        yield
    finally:
        # Discard stray pasted input without waiting for a terminal reader to drain output.
        try:
            termios.tcflush(0, termios.TCIFLUSH)
        finally:
            termios.tcsetattr(0, termios.TCSANOW, attrs)


def _line(prompt, limit):
    print(prompt, end=" ", flush=True)
    raw = sys.stdin.buffer.readline(limit + 2)
    print(flush=True)
    if len(raw) > limit + 1:
        raise _LineTooLong()
    require(raw.endswith(b"\n"))
    return raw[:-1]


def _review(bundle, pairs):
    _check_site(bundle, pairs)
    reply = ctx.decode(_line("Paste the public response:", REPLY_LIMIT))
    review = verify(bundle, reply)
    show_scope(bundle, reply)
    _confirm(review, min(inv["until"] for inv in bundle["invitations"]))
    return reply, review


def show_scope(bundle, reply):
    worker = bundle["invitations"][0]
    print("Worker", worker["site"], worker["node"], ctx.encode(worker["route"]).decode())
    print("Workspace", worker["workspace"], "Environment", worker["environment"], "Stack", worker["stack"])
    for inv, claim in zip(bundle["invitations"], reply["claims"]):
        print(inv["grant"], "Context", inv["context"], "Device", inv["device"], "Change", inv["change"])
        print("  Revision", inv["revision"], "Approve before", inv["until"], "Expires", inv["expires"])
        print("  Device key", pairing.fingerprint(claim["public"]))


def _confirm(review, deadline):
    print("Combined fingerprint", review)
    print("Compare the entire combined fingerprint above with the one in Workspaces. Stop if they differ.")
    print("If they match, select and copy the full combined fingerprint in Workspaces, including the SHA256: prefix.")
    print("Do not use the host fingerprint or public response. Paste below and press Return. Input is hidden.")
    # A second line pasted with a response must not provide its own confirmation.
    termios.tcflush(0, termios.TCIFLUSH)
    try:
        confirmation = _line("Review read + session and enter the full combined fingerprint from the Mac:", 64)
        matches = confirmation == review.encode("ascii")
    except _LineTooLong:
        matches = False
    # Embedded consoles call manage() directly and collapse exceptions to a generic refusal.
    if time.time() >= deadline:
        print("The invitation expired during review. Check site status before requesting a new invitation.",
              file=sys.stderr, flush=True)
        raise _ConfirmationRefused()
    if not matches:
        print("Confirmation did not match. Check the full combined fingerprint in Workspaces for missing or extra characters.",
              file=sys.stderr, flush=True)
        raise _ConfirmationRefused()


def _audit(action, pairs, review, removed=None):
    for grant, (key, device) in zip(ROLES, pairs):
        if removed is not None and (key, device) not in removed:
            continue
        syslog.syslog(syslog.LOG_AUTHPRIV | syslog.LOG_NOTICE,
                      f"pvem bundle {action} grant={grant} context={key} device={device} review={review}")


def _publish(keys, rows):
    data = "".join(line + "\n" for line in rows).encode("ascii")
    require(len(data) <= 1048576)
    pairing.save(keys, data, 0o644)
    _sync(keys.parent)


def _revoke(keys, rows, prefixes, receipt, paths, pairs):
    remaining = [r for r in rows if not r.startswith(prefixes)]
    if len(remaining) == len(rows):
        pending = _pending(paths)
        invitations = _items(pending["direct"] if set(pending) == {"direct"} else pending, "invitations")
        require(tuple((i["context"], i["device"]) for i in invitations) == pairs)
        for path in paths:
            path.unlink()
        _sync(receipt.parent)
        _audit("cancel", pairs, "-")
        return
    # Match the original lines even after context edits or independent revocation.
    # Never remove a newer enrollment or a pending single-role invitation.
    record = ctx.protected(receipt)
    require(record["pairs"] == [list(pair) for pair in pairs])
    require(re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", record["review"]))
    removed = []
    for pair, prefix, digest in zip(pairs, prefixes, record["lines"], strict=True):
        matched = [r for r in rows if r.startswith(prefix)]
        require(not matched or len(matched) == 1 and ctx.digest(matched[0]) == digest)
        if matched:
            removed.append(pair)
    _publish(keys, remaining)
    _audit("revoke", pairs, record["review"], removed)
    receipt.unlink()


class Enrollment:
    """The console owns site state. Never hold the pairing lock over interactive I/O."""

    def __init__(self, read_context, read_device, session_context, session_device):
        require(os.geteuid() == 0 and os.isatty(0) and os.isatty(1))
        require(read_context != session_context)
        self.pairs = ((read_context, read_device), (session_context, session_device))
        self.prefixes = tuple(pairing.binding(*pair) for pair in self.pairs)
        self.state = ctx.BASE / "pending"
        self.paths = tuple(self.state / ctx.digest(pair) for pair in self.pairs)
        self.receipt = self.state / ("bundle-" + ctx.digest(self.pairs))
        self.keys = ctx.BASE / "authorized_keys"

    def rows(self):
        rows = pairing.authorized() if self.keys.exists() or self.keys.is_symlink() else []
        require(not any(r.startswith(self.prefixes) for r in rows))
        return rows

    def issue(self, *, direct=False):
        with _locked(self.state, timeout=5 if direct else None):
            self.rows()
            for path, pair in zip(self.paths, self.pairs):
                _check_available(path, pair)
            bundle = _draft(self.pairs) if direct else None
            if bundle is None:
                bundle = dict(v=1, invitations=[pairing.invite(*pair) for pair in self.pairs])
                _check_site(bundle, self.pairs)
            # A direct exchange cannot be approved through the manual CLI.
            data = ctx.encode({"direct": bundle} if direct else bundle)
            require(len(data) <= INVITE_LIMIT)
            try:
                for path in self.paths:
                    pairing.save(path, data, 0o600)
                _sync(self.state)
                _audit("invite", self.pairs, "-")
            except BaseException:
                self._discard(data)
                raise
            return bundle

    def _discard(self, data):
        for path in self.paths:
            try:
                if ctx.protected_bytes(path, INVITE_LIMIT) == data:
                    path.unlink()
            except FileNotFoundError:
                pass
        _sync(self.state)

    def discard_direct(self, bundle, timeout=1):
        with _locked(self.state, timeout=timeout):
            self._discard(ctx.encode({"direct": bundle}))

    def commit(self, bundle, reply, review, *, direct_check=None, remaining=None, draft=None):
        # Verify the exact response again outside the lock after operator review.
        require(verify(bundle, reply) == review)
        with _locked(self.state, timeout=min(5, remaining()) if remaining else None):
            rows = self.rows()
            expected = {"direct": draft if draft is not None else bundle} if direct_check else bundle
            require(ctx.encode(_pending(self.paths)) == ctx.encode(expected))
            retained = rows
            if draft is not None:
                require(direct_check and self.pairs == ctx.SITE_PAIRS)
                labels = [bundle["invitations"][0][k] for k in ctx.SCOPE]
                revisions = [item["revision"] for item in draft["invitations"]]
                marker = ctx.SCOPE_PREFIX + " ".join(revisions)
                require([line for line in rows if line.startswith(ctx.SCOPE_PREFIX)] == [marker])
                retained = [line if line != marker else marker + " " + " ".join(labels) for line in rows]

            def check_site():
                if draft is None:
                    _check_site(bundle, self.pairs)
                else:
                    require(ctx.encode(assign(draft, labels)) == ctx.encode(bundle))

            lines = []
            for prefix, inv, claim in zip(self.prefixes, bundle["invitations"], reply["claims"]):
                key = claim["public"]
                require(not any(key in r for r in rows))
                lines.append(prefix + inv["nonce"] + '" ' + key + " " + inv["revision"])
            check_site()
            for path in self.paths:
                path.unlink()
            _sync(self.state)
            check_site()
            if direct_check:
                direct_check()
            record = dict(pairs=self.pairs, review=review, lines=[ctx.digest(line) for line in lines])
            pairing.save(self.receipt, ctx.encode(record), 0o600)
            try:
                _sync(self.state)
                check_site()
                if direct_check:
                    direct_check()
                if draft is not None:
                    require(self.rows() == rows)
                _publish(self.keys, retained + lines)
            except BaseException:
                # The rename can succeed even if directory sync then fails.
                # Remove only a definitely unpublished receipt, under the lock.
                # Preserve evidence on ambiguous or unreadable grant state.
                try:
                    current = pairing.authorized()
                except FileNotFoundError:
                    current = []
                if current == rows:
                    self.receipt.unlink()
                    _sync(self.state)
                raise
            _audit("approve", self.pairs, review)


def manage(action, read_context, read_device, session_context, session_device):
    require(action in ("invite", "approve", "revoke"))
    store = Enrollment(read_context, read_device, session_context, session_device)
    if action == "invite":
        bundle = store.issue()
        print("Host", pairing.fingerprint(bundle["invitations"][0]["host"]))
        print(ctx.encode(bundle).decode())
        return
    if action == "approve":
        with _locked(store.state):
            bundle = _pending(store.paths)
        with _hidden_input():
            reply, review = _review(bundle, store.pairs)
        store.commit(bundle, reply, review)
    else:
        with _locked(store.state):
            rows = pairing.authorized() if store.keys.exists() or store.keys.is_symlink() else []
            _revoke(store.keys, rows, store.prefixes, store.receipt, store.paths, store.pairs)
    print(action, read_context, read_device, session_context, session_device)


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("invite", "approve", "revoke"))
    for name in ("read_context", "read_device", "session_context", "session_device"):
        parser.add_argument(name)
    args = parser.parse_args(argv)
    try:
        manage(**vars(args))
    except PendingConflict:
        print("An invitation is still pending. Cancel it explicitly or wait for expiry.", file=sys.stderr)
        return 1
    except _ConfirmationRefused:
        return 1
    except Exception:
        print("Bundle operation failed. Check current grants and pending invitations.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
