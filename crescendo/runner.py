"""Fixed site-local check or an optional read of one existing AWX job. No shell dispatch."""
import hashlib
import http.client
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import time

from . import context as ctx, coordinator, operations, pairing, planner
from .context import require

BOOKS = Path("/usr/lib/pvem-workspaces/ansible")
ANSIBLE = "/usr/bin/ansible-playbook"


def playbook():
    files = {name: ctx.protected_bytes(BOOKS / name)
             for name in ("guest-readiness.yml", "readiness-tasks.yml")}
    return ctx.digest({name: hashlib.sha256(body).hexdigest() for name, body in files.items()}), files


def inventory(root, a, credential, **variables):
    known = root / "known"
    address = a["host"] if a["port"] == 22 else f'[{a["host"]}]:{a["port"]}'
    known.write_text(address + " " + a["host_key"] + "\n")
    # Only generated keys are interpreted as Ansible inventory variables.
    host = dict(ansible_host=a["host"], ansible_port=a["port"], ansible_connection="ssh",
                ansible_user=a["user"], approved_machine_sha256=a["machine"],
                ansible_ssh_private_key_file=str(credential),
                ansible_ssh_common_args=f"-F /dev/null -o UserKnownHostsFile={known} "
                                        "-o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes "
                                        "-o IdentityAgent=none -o UpdateHostKeys=no")
    host.update(variables)
    inventory = {"all":{"children":{"crescendo_guest":{"hosts":{"target":host}}}}}
    (root / "inventory.yml").write_bytes(ctx.encode(inventory))
    (root / "ansible.cfg").write_text("[defaults]\nhost_key_checking=True\nretry_files_enabled=False\n")
    env = dict(PATH="/usr/bin:/bin:/usr/local/bin", HOME=str(root), ANSIBLE_CONFIG=str(root / "ansible.cfg"),
               ANSIBLE_NOCOLOR="1", ANSIBLE_HOST_KEY_CHECKING="True", ANSIBLE_HOME=str(root / ".ansible"))
    return env


def ansible(a, credential, expires):
    digest, files = playbook()
    require(digest == a["playbook"])
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        root = Path(tmp)
        for name, body in files.items():
            (root / name).write_bytes(body)
        env = inventory(root, a, credential)
        with tempfile.TemporaryFile(dir=tmp) as log:
            require(time.time() < expires)
            run = subprocess.run([ANSIBLE, "--check", "-i", "inventory.yml", "guest-readiness.yml"],
                                 cwd=tmp, env=env, stdin=subprocess.DEVNULL, stdout=log,
                                 stderr=subprocess.DEVNULL, timeout=35)
            require(log.tell() <= 65536)
            log.seek(0)
            summary = log.read()
            passed = run.returncode == 0 and b"Confirm the guest is reachable" in summary and re.search(
                rb"^target\s*:\s*ok=[1-9]\d*\s+changed=0\s+unreachable=0\s+failed=0\s+skipped=0\s+rescued=0\s+ignored=0\s*$",
                summary, re.M)
            return "ready" if passed else "failed"


def awx(a, credential, expires):
    ca = ctx.protected_bytes(ctx.BASE / "awx-ca.pem", 1048576)
    require(hashlib.sha256(ca).hexdigest() == a["ca"])
    tls = ssl.create_default_context(cadata=ca.decode("ascii"))
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    token = credential.read_text().strip()
    require(re.fullmatch(r"[A-Za-z0-9._~-]{16,1024}", token))
    conn = http.client.HTTPSConnection(a["host"], a["port"], context=tls, timeout=8)
    try:
        require(time.time() < expires)
        conn.request("GET", f'/api/v2/jobs/{a["job"]}/',
                     headers={"Authorization": "Bearer " + token, "Accept": "application/json"})
        response = conn.getresponse()
        require(response.status == 200)
        data = response.read(262145)
        require(len(data) <= 262144)
        job = ctx.decode(data)
        for field, value in (("id", "job"), ("job_template", "template"), ("inventory", "inventory")):
            require(type(job[field]) is int and job[field] == a[value])
        require(job["scm_revision"] == a["commit"] and job["type"] == "job")
        state = job["status"]
        if state in ("new", "pending", "waiting", "running"):
            return "external-running"
        if state in ("failed", "error", "canceled"):
            return "external-failed"
        require(state == "successful" and job["failed"] is False)
        return "external-success"
    finally:
        conn.close()


def handle(role, message):
    require(set(message) == {"key", "device", "enrollment", "request", "expires"})
    key, device, request = message["key"], message["device"], message["request"]
    row = operations.authorize(key, device, request, ("automation.check",))
    policy = planner.signed_release(row)
    require(policy["context"] == key and policy["revision"] == request["revision"])
    args = request["args"]
    require(set(args) == {"project", "plan"} and args["project"] == ctx.digest(policy)
            and planner.HEX.fullmatch(args["plan"]))
    a = coordinator.target(policy, device)
    require(a["mode"] == role)
    expiry = message["expires"]
    require(type(expiry) is int and time.time() < expiry <= policy["expires"])
    require(pairing.current(key, device, request["revision"]) == message["enrollment"])
    credential = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "access"
    stage = (ansible if role == "ansible" else awx)(a, credential, expiry)
    return {"stage": stage}
