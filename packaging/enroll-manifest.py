#!/usr/bin/python3 -I
"""Pin a reviewed key and enroll the existing extensions on one PVEM node."""

import argparse
import hashlib
import os
import subprocess
import tempfile
import tomllib
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("bundle", type=Path)
parser.add_argument("--fingerprint", required=True, help="expected SHA256 of the public PEM")
parser.add_argument("--apply", action="store_true")
args = parser.parse_args()
os.umask(0o077)
base = Path("/etc/pve-maint")
config = base / "agent.toml"
key = base / "manifest.pub"
extensions = base / "agent.d"
sig = extensions / "MANIFEST.sha256.sig"
manifest = extensions / "MANIFEST.sha256"
pub = args.bundle / key.name
signature = args.bundle / sig.name
if hashlib.sha256(pub.read_bytes()).hexdigest() != args.fingerprint:
    raise SystemExit("unexpected signing key")
if key.exists() and key.read_bytes() != pub.read_bytes():
    raise SystemExit("different key already pinned")
if (Path("/etc/pve/priv/pve-maint/rollout.json")).exists():
    raise SystemExit("rollout present")
subprocess.run(
    [
        "openssl",
        "pkeyutl",
        "-verify",
        "-rawin",
        "-pubin",
        "-inkey",
        pub,
        "-in",
        manifest,
        "-sigfile",
        signature,
    ],
    check=True,
)
if not args.apply:
    print("signature matches this manifest, use --apply to validate and activate")
    raise SystemExit()
with tempfile.TemporaryDirectory(dir=base) as tmp:
    stage = Path(tmp)
    initial = config.read_bytes()
    cfg = tomllib.loads(initial.decode())
    if cfg.get("extension_dir", str(extensions)) != str(extensions) or not cfg.get("require_manifest", True):
        raise SystemExit("nonstandard extension configuration")
    if "manifest_public_key" in cfg and cfg["manifest_public_key"] != str(key):
        raise SystemExit("unexpected signing configuration")
    updated = (
        initial
        if "manifest_public_key" in cfg
        else b'manifest_public_key = "/etc/pve-maint/manifest.pub"\n' + initial
    )
    backup = base / "agent.toml.before-signing"
    if initial != updated:
        if backup.exists() and backup.read_bytes() != initial:
            raise SystemExit("prior backup differs")
        if not backup.exists():
            backup.write_bytes(initial)

    def replace(path, data):
        t = stage / path.name
        t.write_bytes(data)
        os.replace(t, path)

    old_sig = sig.read_bytes() if sig.exists() else None
    old_key = key.exists()
    try:
        replace(key, pub.read_bytes())
        replace(sig, signature.read_bytes())
        candidate = stage / "candidate.toml"
        candidate.write_bytes(updated)
        subprocess.run(["pve-maint-agent", "validate", "--config", candidate], check=True)
        replace(config, updated)
    except BaseException:
        if old_sig is None:
            sig.unlink(missing_ok=True)
        else:
            replace(sig, old_sig)
        if not old_key:
            key.unlink(missing_ok=True)
        raise
print("signed configuration validated, restart the agent to activate")
