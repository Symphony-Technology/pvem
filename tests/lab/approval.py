"""One-shot test receipts for the fixed dev VM rehearsal. No site keys or worker privileges."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import zipfile

HERE = Path(__file__).resolve().parent
DOMAIN = "crescendo-dev-rehearsal-v1"
ADDRESSES = {"kubernetes_namespace_v1.lab": "namespace", "kubernetes_network_policy_v1.isolate": "deny-all",
             "kubernetes_pod_v1.rehearsal": "rehearsal"}


def check(condition, reason):
    if not condition:
        raise ValueError(reason)


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def review(data, run, config, action="create"):
    check(re.fullmatch("[0-9a-f]{12}", run), "invalid lab id")
    ns = f"cw-vm-{run}-dev"
    values = data["variables"]
    check(values == {"run_id": {"value": run}, "config_path": {"value": str(config)}}, "wrong inputs")
    changes = data["resource_changes"]
    check(len(changes) == 3 and {c["address"] for c in changes} == ADDRESSES.keys(), "unexpected scope")
    for item in changes:
        change = item["change"]
        check(change["actions"] == [action], "unexpected operation")
        resource = change["after" if action == "create" else "before"]
        meta, = resource["metadata"]
        name = ADDRESSES[item["address"]]
        check(meta["labels"]["crescendo-lab"] == run and
              meta["labels"]["crescendo-workspaces"] == "runbooks-dev", "wrong owner")
        if name == "namespace":
            check(meta["name"] == ns and meta["labels"]["pod-security.kubernetes.io/enforce"] == "restricted",
                  "wrong namespace")
        else:
            check(meta["name"] == name and meta["namespace"] == ns, "wrong resource")
    return ns


def validate_archive(plan):
    with zipfile.ZipFile(plan) as archive:
        files = [name for name in archive.namelist() if name.startswith("tfconfig/") and name != "tfconfig/modules.json"]
        check(sorted(files) == ["tfconfig/m-/main.tf", "tfconfig/m-/versions.tf"], "unexpected module")
        for name in files + [".terraform.lock.hcl"]:
            check(archive.read(name) == (HERE / "project" / Path(name).name).read_bytes(), "project mismatch")


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sign(folder, binding, kind="test-signer"):
    """A temporary lab signer records the decision. This never impersonates a site operator."""
    check(kind in ("test-signer", "reviewed-plan"), "unknown decision")
    now = int(time.time())
    body = encode(dict(binding=binding, approval=kind, issued=now, expires=now+600))
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        key = Path(temp) / "fixture"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "lab", "-f", key], check=True)
        signed = subprocess.check_output(["ssh-keygen", "-Y", "sign", "-q", "-f", key, "-n", DOMAIN], input=body)
        with (folder / "allowed").open("xb") as stream:
            stream.write(b"fixture " + key.with_suffix(".pub").read_bytes())
        with (folder / "approval.sig").open("xb") as stream:
            stream.write(signed)
    with (folder / "approval.json").open("xb") as stream:
        stream.write(body)


def verify(folder, binding, now=None):
    raw = (folder / "approval.json").read_bytes()
    proc = subprocess.run(["ssh-keygen", "-Y", "verify", "-q", "-n", DOMAIN, "-I", "fixture",
                           "-f", folder / "allowed", "-s", folder / "approval.sig"],
                          input=raw, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    check(proc.returncode == 0, "invalid receipt signature")
    decision = json.loads(raw)
    check(binding == decision["binding"], "reviewed inputs changed")
    check(decision["issued"] <= (time.time() if now is None else now) < decision["expires"], "stale approval")
    return decision["approval"]


def claim(folder, binding):
    consumed = time.time()
    kind = verify(folder, binding, now=consumed)
    # A crash after this point requires state inspection. Never retry a lost apply.
    with (folder / "used").open("xb") as stream:
        stream.write(encode(dict(binding=binding, consumed=consumed)))
        stream.flush()
        os.fsync(stream.fileno())
    return kind
