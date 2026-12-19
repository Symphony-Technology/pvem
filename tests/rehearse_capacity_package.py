"""Build and exercise the current Workspaces preview with no site inputs."""
import hashlib
import io
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IMAGE = "pvem-ssh-test:local"
VERSION = "0.1.0~preview8"
PACKAGE = f"pvem-workspaces_{VERSION}_all.deb"
# Send only the package sources and offline checks. Never mount the working tree.
INPUTS = [
    "crescendo_cli.py", "pvem_ops.py", "pve_maint.py", "pvem_gate.py", "pair_device.py",
    "packaging/build-workspaces-deb.sh", "packaging/crescendo/*.json",
    "packaging/crescendo/*.service", "packaging/crescendo/*.socket", "packaging/crescendo/*.timer",
    "packaging/crescendo/pvem-workspaces.conf", "packaging/crescendo/pvem-workspaces-enroll", "packaging/crescendo/ssh-*",
    "ansible/guest-readiness.yml", "ansible/readiness-tasks.yml",
    "docs/crescendo/fixtures/capacity.json", "tests/capacity_lab.py", "tests/check_capacity_ssh.py",
    "tests/check_hybrid_ssh.py", "tests/test_pairing.py", "tests/test_crescendo.py", "tests/test_capacity.py",
    *["crescendo/" + module + ".py" for module in
      "__init__ capacity channel chat context coordinator enrollment_bundle observer operations pairing planner pve runner session session_broker".split()],
    *["docs/crescendo/" + doc + ".md" for doc in
      "spec quickstart observer control-integrity automation guest-readiness coordinator terraform capacity operator-chat paired-sessions unified-enrollment".split()],
]
SCRIPT = """
set -eu
cd /lab
tar -xf -
export SOURCE_DATE_EPOCH=1797521400 PYTHONDONTWRITEBYTECODE=1
mkdir -p /run/sshd
{
  ssh -V
  bash packaging/build-workspaces-deb.sh
  deb=dist/@PACKAGE@
  test "$(dpkg-deb -f "$deb" Package)" = pvem-workspaces
  test "$(dpkg-deb -f "$deb" Version)" = @VERSION@
  test "$(dpkg-deb -f "$deb" Architecture)" = all
  dpkg-deb --info "$deb"
  dpkg-deb --extract "$deb" payload
  test "$(stat -c %a payload)" = 755
  diff -r crescendo payload/usr/lib/pvem-workspaces/crescendo
  test ! -e payload/etc/pvem-crescendo/authorized_keys
  test -x payload/usr/lib/pvem-workspaces/ssh-bridge
  test -x payload/usr/bin/pvem-workspaces
  python3 -B -m unittest discover -s tests -p test_capacity.py -v
  python3 -B -m unittest discover -s tests -p test_pairing.py -k test_quickstart_sshd_policy -v
  python3 -B tests/check_hybrid_ssh.py
  python3 -IB tests/check_capacity_ssh.py
  sha256sum "$deb"
} >&2
cat "$deb"
""".replace("@PACKAGE@", PACKAGE).replace("@VERSION@", VERSION)


def main():
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for pattern in INPUTS:
            for path in sorted(ROOT.glob(pattern)):
                if not path.is_file() or path.resolve() != path:
                    raise ValueError("Unexpected build input")
                tar.add(path, arcname=str(path.relative_to(ROOT)))
    command = ["docker", "run", "--rm", "--pull=never", "--network=none", "--security-opt=no-new-privileges",
               "--cpus=1", "--pids-limit=64", "--memory=256m", "-i", "--workdir=/lab", "--entrypoint=/usr/bin/nice",
               IMAGE, "-n", "15", "timeout", "45", "bash", "-c", SCRIPT]
    artifact = subprocess.check_output(command, input=archive.getvalue(), timeout=60)
    if not artifact.startswith(b"!<arch>\n"):
        raise ValueError("Invalid Debian archive")
    path = ROOT / "dist" / PACKAGE
    path.parent.mkdir(exist_ok=True)
    digest = hashlib.sha256(artifact).hexdigest()
    for dest, data in [(path, artifact), (path.with_name(PACKAGE + ".sha256"), f"{digest}  {PACKAGE}\n".encode())]:
        if dest.exists() and dest.read_bytes() == data:
            continue
        with dest.open("xb") as stream:
            stream.write(data)
    print("Verified", path, hashlib.sha256(path.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
