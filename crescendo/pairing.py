"""Public-only device enrollment. Use OpenSSH signatures, never a custom cipher."""
import base64
import fcntl
import hashlib
import os
import re
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

from . import context as ctx
from .context import require, ed25519_public as public

NS = "pvem-workspaces-pair-v1"
HOST = Path("/etc/ssh/ssh_host_ed25519_key.pub")
PREFIX = 'restrict,command="pvem-bridge '


def fingerprint(key):
    raw = base64.b64decode(public(key).split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def host_key(row):
    if "session" in row["devices"].values():
        host = public(ctx.protected_bytes(HOST, 4096).decode("ascii"))
        require(host == row["controls"]["session_host"])
        return host
    return public(HOST.read_text())


def invite(key, device):
    row = ctx.context(key)
    require(device in row["devices"])
    return {**ctx.summary(key, row), "device": device, "grant": row["devices"][device],
            "nonce": secrets.token_hex(16), "until": min(row["expires"], int(time.time()) + 300),
            "host": host_key(row), "expires": row["expires"]}


def verify(inv, reply):
    require(set(reply) == {"public", "signature"})
    key = public(reply["public"])
    verify_signature(key, NS, "device", ctx.encode(inv), reply["signature"].encode("ascii"))
    return key


def verify_signature(key, namespace, principal, message, signature):
    require(key == public(key))
    with tempfile.TemporaryDirectory() as tmp:
        allowed = Path(tmp) / "signers"
        allowed.write_text(principal + " " + key + "\n")
        sig = Path(tmp) / "signature"
        sig.write_bytes(signature)
        result = subprocess.run(["/usr/bin/ssh-keygen", "-Y", "verify", "-f", str(allowed),
                                 "-I", principal, "-n", namespace, "-s", str(sig)],
                                input=message, capture_output=True, timeout=5)
        require(result.returncode == 0)


def binding(key, device):
    return PREFIX + ctx.identifier(key) + " " + ctx.identifier(device) + " "


def authorized():
    return ctx.protected_bytes(ctx.BASE / "authorized_keys", 1048576).decode("ascii").splitlines()


def enrolled_key(key, device, revision):
    prefix = binding(key, device)
    keys = authorized()
    lines = [line for line in keys if line.startswith(prefix)]
    require(len(lines) == 1)
    marker, sep, public_key = lines[0][len(prefix):].partition('" ')
    require(sep and re.fullmatch("[a-f0-9]{32}", marker))
    pub = public(public_key)
    require(public_key == pub + " " + revision)
    require(sum(pub in line for line in keys) == 1)
    return marker, pub


def current(key, device, revision):
    return enrolled_key(key, device, revision)[0]


def save(path, data, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        try:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(), mode)
            os.fsync(stream.fileno())
            os.replace(stream.name, path)
        finally:
            Path(stream.name).unlink(missing_ok=True)


def manage(action, key, device):
    require(os.geteuid() == 0 and os.isatty(0) and os.isatty(1))
    prefix = binding(key, device)
    state = ctx.BASE / "pending"
    state.mkdir(mode=0o700, exist_ok=True)
    pending = state / ctx.digest([key, device])
    keys = ctx.BASE / "authorized_keys"
    if action == "approve":
        invitation = ctx.protected(pending)
        print(ctx.encode(invitation).decode())
        reply = ctx.decode(input("Paste the public response: ").encode())
        pub = verify(invitation, reply)
        print("Device", fingerprint(pub))
        require(input("Compare on the Mac and enter the full device fingerprint: ").strip() == fingerprint(pub))
    with (state / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        rows = authorized() if keys.exists() else []
        if action == "revoke":
            pending.unlink(missing_ok=True)
            rows = [r for r in rows if not r.startswith(prefix)]
        else:
            require(not any(r.startswith(prefix) for r in rows))
            if action == "invite":
                inv = invite(key, device)
                save(pending, ctx.encode(inv), 0o600)
                print("Host", fingerprint(inv["host"]))
                print(ctx.encode(inv).decode())
                return
            require(action == "approve" and ctx.protected(pending) == invitation)
            row = ctx.context(key)
            require(invitation["until"] > time.time() and host_key(row) == invitation["host"])
            require(invitation["context"] == key and invitation["device"] == device
                    and invitation["grant"] == row["devices"][device] and pub != invitation["host"])
            require(ctx.digest(row) == invitation["revision"])
            require(pub != row.get("controls", {}).get("terraform_signer"))
            require(not any(pub in line for line in rows))
            pending.unlink()
            rows.append(prefix + invitation["nonce"] + '" ' + pub + " " + invitation["revision"])
        save(keys, "".join(r + "\n" for r in rows).encode(), 0o644)
        print(action, key, device)
