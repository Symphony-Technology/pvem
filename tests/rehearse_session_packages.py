"""Offline, network-none verification of both optional packages. Installs nothing."""
import hashlib
import io
from pathlib import Path
import subprocess
import tarfile

from rehearse_capacity_package import IMAGE, INPUTS, PACKAGE, ROOT, VERSION

SITE = f"pvem-vm-chat_{VERSION}_all.deb"
# The last separate pve-maint package. A unified build intentionally owns
# the same files as the previews and cannot serve as their collision baseline.
LEGACY = "d609681647f4c17565b7fb4b3aa1c4e3747b6972"
EXTRA = [
    "packaging/build-vm-chat-deb.sh", "packaging/vm-chat/pvem-vm-chat.*",
    "crescendo/vm_chat.py", "crescendo/vm_chat_site.py", "crescendo/vm_chat_guest.py",
    "docs/crescendo/vm-chat-adapter.md", "tests/check_workspaces_package.py",
    "tests/session_lab.py", "tests/test_sessions.py", "tests/test_vm_chat.py", "tests/test_enrollment_bundle.py",
]
SCRIPT = """
set -eu
cd /lab
tar -xf -
export SOURCE_DATE_EPOCH=1797521400 PYTHONDONTWRITEBYTECODE=1
worker=dist/@WORKER@
site=dist/@SITE@
{
  bash packaging/build-workspaces-deb.sh
  bash packaging/build-vm-chat-deb.sh
  bash legacy/packaging/build-deb.sh baseline
  dpkg-deb -x "$worker" payload
  dpkg-deb -x "$site" site
  dpkg-deb -x baseline/pve-maint_*.deb maintenance
  test "$(dpkg-deb -f "$worker" Package)" = pvem-workspaces
  test "$(dpkg-deb -f "$site" Package)" = pvem-vm-chat
  for deb in "$worker" "$site"; do
    test "$(dpkg-deb -f "$deb" Version)" = @VERSION@
    test "$(dpkg-deb -f "$deb" Architecture)" = all
    dpkg-deb -I "$deb" postinst | grep -Eq 'systemctl (enable|restart|start)' && exit 1
    sha256sum "$deb"
  done
  test -x payload/usr/bin/pvem-workspaces-enroll
  python3 -IB payload/usr/bin/pvem-workspaces-enroll --help
  python3 -IB payload/usr/lib/pvem-workspaces/crescendo_cli.py serve --help
  PVEM_DISPOSABLE_PACKAGE_TEST=1 python3 -IB tests/check_workspaces_package.py
  PYTHONPATH=tests python3 -B -m unittest -q test_sessions test_vm_chat test_enrollment_bundle test_capacity
} >&2
tar -cf - "$worker" "$site"
""".replace("@WORKER@", PACKAGE).replace("@SITE@", SITE).replace("@VERSION@", VERSION)


def inputs():
    archive = io.BytesIO()
    # The baseline contains placeholder content under the tracked filenames.
    # Only its builder and version declaration need real bytes for a path comparison.
    paths = subprocess.check_output(
        ["git", "ls-tree", "-r", "--name-only", "-z", LEGACY], cwd=ROOT
    ).decode().split("\0")
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for pattern in INPUTS + EXTRA:
            for path in sorted(ROOT.glob(pattern)):
                if not path.is_file() or path.resolve() != path:
                    raise ValueError("Unexpected build input")
                tar.add(path, arcname=str(path.relative_to(ROOT)))
        for path in paths:
            if path in ("packaging/build-deb.sh", "pve_maint.py"):
                data = subprocess.check_output(["git", "show", f"{LEGACY}:{path}"], cwd=ROOT)
                entry = tarfile.TarInfo("legacy/" + path)
                entry.size = len(data)
                tar.addfile(entry, io.BytesIO(data))
            elif path and ("/" not in path or path.startswith(("ai/", "packaging/", "docs.d/",
                                                               "agent.d.examples/", "targets.d/", "checks.d/",
                                                               "crescendo/"))):
                tar.addfile(tarfile.TarInfo("legacy/" + path))
    return archive.getvalue()


def main():
    command = ["docker", "run", "--rm", "--pull=never", "--network=none",
               "--security-opt=no-new-privileges", "--cpus=1", "--pids-limit=64", "--memory=256m",
               "--tmpfs=/etc/ssh:rw,noexec,nosuid,nodev,mode=0755,size=1m",
               "-i", "--workdir=/lab", "--entrypoint=/usr/bin/nice", IMAGE,
               "-n", "15", "timeout", "60", "sh", "-ec", SCRIPT]
    snapshot = inputs()
    out = subprocess.check_output(command, input=snapshot, timeout=75)
    if snapshot != inputs():
        raise RuntimeError("Package inputs changed during the rehearsal. Rerun against the final checkout.")
    with tarfile.open(fileobj=io.BytesIO(out)) as archive:
        for filename in (PACKAGE, SITE):
            member = archive.getmember("dist/" + filename)
            if not member.isfile():
                raise ValueError("Unexpected package object")
            data = archive.extractfile(member).read()
            if not data.startswith(b"!<arch>\n"):
                raise ValueError("Invalid Debian archive")
            digest = hashlib.sha256(data).hexdigest()
            path = ROOT / "dist" / filename
            path.parent.mkdir(exist_ok=True)
            for dest, content in [(path, data), (path.with_suffix(".deb.sha256"), f"{digest}  {filename}\n".encode())]:
                if dest.exists() and dest.read_bytes() == content:
                    continue
                with dest.open("xb") as stream:
                    stream.write(content)
            print("Verified", filename, digest)


if __name__ == "__main__":
    main()
