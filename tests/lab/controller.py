"""Disposable dev pod controller. Only its public key crosses into the guest launcher."""
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time

from crescendo import context as ctx, pairing, runner
from crescendo.context import require


WORK = Path("/work")
LAB = Path("/lab")


def publish_client(key):
    require(not (WORK / "client.pub").exists() and not (WORK / "evidence.json").exists())
    subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-C", "lab", "-N", "", "-f", key],
                   check=True, timeout=10, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    public = pairing.public(key.with_suffix(".pub").read_text())
    pairing.save(WORK / "client.pub", (public + "\n").encode("ascii"), 0o644)
    return public


def guest_evidence():
    path = WORK / "evidence.json"
    deadline = time.monotonic() + 560
    while not path.exists():
        require(time.monotonic() < deadline)
        time.sleep(1)
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_uid == 65534 and not st.st_mode & 0o022)
        require(st.st_nlink == 1 and 0 < st.st_size <= 1024)
        raw = stream.read(1025)
        require(len(raw) == st.st_size and st.st_ctime_ns == os.fstat(stream.fileno()).st_ctime_ns)
    evidence = ctx.decode(raw)
    require(set(evidence) == {"host_key", "machine"})
    require(evidence["host_key"] == pairing.public(evidence["host_key"]))
    require(re.fullmatch("[a-f0-9]{64}", evidence["machine"]) and evidence["machine"] != "0" * 64)
    return evidence


def inventory(root, key, evidence):
    # Generate all connection settings locally. The serial channel supplies only pins.
    known = root / "known"
    known.write_text("[127.0.0.1]:2222 " + evidence["host_key"] + "\n")
    target = dict(ansible_host="127.0.0.1", ansible_port=2222, ansible_user="observer",
                  ansible_connection="ssh", ansible_ssh_private_key_file=str(key),
                  ansible_python_interpreter="/usr/bin/python3",
                  approved_machine_sha256=evidence["machine"],
                  ansible_ssh_common_args=f"-F /dev/null -o UserKnownHostsFile={known} "
                      "-o GlobalKnownHostsFile=/dev/null -o IdentitiesOnly=yes "
                      "-o IdentityAgent=none -o UpdateHostKeys=no")
    hosts = {"crescendo_guest": {"hosts": {"target": target}}}
    (root / "inventory.yml").write_bytes(ctx.encode({"all": {"children": hosts}}))
    (root / "ansible.cfg").write_text("[defaults]\nhost_key_checking=True\nretry_files_enabled=False\n")
    (root / "configure.yml").write_bytes(ctx.protected_bytes(LAB / "configure.yml"))


def configure(root, changed):
    env = dict(PATH="/usr/bin:/bin:/usr/local/bin", HOME=str(root), ANSIBLE_NOCOLOR="1",
               ANSIBLE_CONFIG=str(root / "ansible.cfg"), ANSIBLE_HOST_KEY_CHECKING="True",
               ANSIBLE_HOME=str(root / ".ansible"))
    with tempfile.TemporaryFile(dir=root) as log:
        run = subprocess.run([runner.ANSIBLE, "-i", "inventory.yml", "configure.yml"],
                             cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=log,
                             stderr=subprocess.DEVNULL, timeout=65)
        require(run.returncode == 0 and log.tell() < 65536)
        log.seek(0)
        recap = log.read()
    require(b"Verify the fixed role marker" in recap)
    require(re.search(rb"^target\s*:\s*ok=6\s+changed=" + str(changed).encode() +
                      rb"\s+unreachable=0\s+failed=0\s+skipped=0\s+rescued=0\s+ignored=0\s*$",
                      recap, re.M))


def rehearse():
    phase = "setup"
    try:
        require(os.geteuid() == 10001)
        os.umask(0o077)
        runner.BOOKS = LAB / "ansible"
        runner.ANSIBLE = shutil.which("ansible-playbook")
        require(runner.ANSIBLE and os.path.isabs(runner.ANSIBLE))
        digest, _ = runner.playbook()
        with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
            root = Path(tmp)
            key = root / "client"
            phase = "client-key"
            client = publish_client(key)
            print("LAB_WAIT serial-evidence", flush=True)
            phase = "serial-evidence"
            evidence = guest_evidence()
            require(evidence["host_key"] != client)
            target = dict(host="127.0.0.1", port=2222, user="observer", playbook=digest, **evidence)
            for phase, pins, expected in (
                ("baseline", {}, "ready"),
                ("wrong-machine", {"machine": "0" * 64}, "failed"),
                ("wrong-host", {"host_key": client}, "failed"),
                ("verified-guest", {}, "ready"),
            ):
                require(runner.ansible({**target, **pins}, key, time.time() + 40) == expected)
                print(f"LAB_CHECK {phase} {expected}", flush=True)
            phase = "inventory"
            inventory(root, key, evidence)
            for phase, changed in (("configure", 1), ("repeat", 0)):
                configure(root, changed)
                print(f"LAB_CHECK {phase} marker=verified changed={changed}", flush=True)
            phase = "cleanup"
        print("LAB_PASS", flush=True)
    except Exception:
        # Never send raw exceptions, SSH material, guest output or playbook logs to Kubernetes.
        print(f"LAB_FAIL {phase}", flush=True)


def stop(signum, frame):
    raise SystemExit(0)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGALRM, stop)
    signal.alarm(900)
    rehearse()
    # Terraform reads the outcome from logs before it removes this disposable pod.
    while True:
        signal.pause()
