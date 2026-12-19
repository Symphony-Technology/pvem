"""Build the dev-only direct-pairing packages in an offline, disposable container."""
import argparse
import hashlib
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile

from rehearse_capacity_package import INPUTS, ROOT

IMAGE = "sha256:ec03c888e0e458b12c5118dcd0a033db0f31ec14351cf288050308d491231360"
BASE = "bdb40971ddce4bb3a4ecdb5d7bfd4c39a5fa8db7"
SOURCES = [p for p in INPUTS if not p.startswith("tests/") and p != "pair_device.py"]
SOURCES += ["packaging/build-vm-chat-deb.sh", "packaging/vm-chat/pvem-vm-chat.*",
            "crescendo/vm_chat.py", "crescendo/vm_chat_site.py", "crescendo/vm_chat_guest.py",
            "docs/crescendo/vm-chat-adapter.md"]
DIRECT = ["crescendo/advertise.py", "crescendo/direct_pair.py", "docs/crescendo/direct-pairing.md"]
PACKAGES = ["pvem-workspaces_0.1.0~preview9_all.deb", "pvem-vm-chat_0.1.0~preview9_all.deb"]

SCRIPT = r"""
set -euo pipefail
tar -xf -
export SOURCE_DATE_EPOCH=1797521400
deb=dist/pvem-workspaces_0.1.0~preview9_all.deb
site=dist/pvem-vm-chat_0.1.0~preview9_all.deb
{
  mkdir original
  tar -xf original.tar -C original
  cp packaging/build-{workspaces,vm-chat}-deb.sh original/packaging/
  bash original/packaging/build-workspaces-deb.sh
  bash original/packaging/build-vm-chat-deb.sh
  old=original/dist/pvem-workspaces_0.1.0~preview8_all.deb
  oldsite=original/dist/pvem-vm-chat_0.1.0~preview8_all.deb
  echo "698bc4b6a921306da814f10cbe64436551c9fe479bb0cecac6ea8f8f56fcc775  $old" | sha256sum -c -
  echo "158da2052e3767c0114f605dd541561e723e569c75e88473dd9d79359b01a442  $oldsite" | sha256sum -c -
  dpkg-deb -x "$old" baseline
  for name in workspaces vm-chat; do
    bash "packaging/build-$name-deb.sh" --preview9
    bash "packaging/build-$name-deb.sh" --preview9 repeat
    file=pvem-${name}_0.1.0~preview9_all.deb
    cmp "dist/$file" "repeat/$file"
    test "$(dpkg-deb -f "dist/$file" Package)" = "pvem-$name"
    test "$(dpkg-deb -f "dist/$file" Version)" = 0.1.0~preview9
    test "$(dpkg-deb -f "dist/$file" Architecture)" = all
    for hook in postinst prerm; do
      cmp <(dpkg-deb -I "original/dist/${file/preview9/preview8}" "$hook") <(dpkg-deb -I "dist/$file" "$hook")
    done
  done
  dpkg-deb -f "$site" Depends | grep -Fq 'pvem-workspaces (= 0.1.0~preview9)'
  dpkg-deb -f "$deb" Depends | grep -wq openssl
  dpkg-deb -f "$deb" Suggests | grep -wq avahi-daemon
  dpkg-deb -x "$site" adapter
  dpkg-deb -x "$oldsite" oldadapter
  diff -r oldadapter adapter
  dpkg-deb -x "$deb" payload
  test -x /usr/bin/openssl
  test -x /usr/bin/ssh-keygen
  diff -r baseline/usr/lib/systemd payload/usr/lib/systemd
  test ! -e /usr/lib/pvem-workspaces
  ln -s /lab/payload/usr/lib/pvem-workspaces /usr/lib/pvem-workspaces
  python3 -IB - <<'CHECK'
import os
from pathlib import Path
import subprocess
import sys

def files(root):
    return {p.relative_to(root).as_posix() for p in Path(root).rglob("*") if not p.is_dir()}

before, after = files("baseline"), files("payload")
added = {
    "usr/bin/pvem-workspaces-pair",
    "usr/lib/pvem-workspaces/crescendo/direct_pair.py",
    "usr/lib/pvem-workspaces/crescendo/advertise.py",
    "usr/share/doc/pvem-workspaces/direct-pairing.md",
}
assert (Path("docs/crescendo/direct-pairing.md").read_bytes()
        == Path("payload/usr/share/doc/pvem-workspaces/direct-pairing.md").read_bytes())
assert before <= after and after - before == added
assert not after.intersection(files("adapter"))
for path in Path("payload/usr/lib/pvem-workspaces/crescendo").glob("*.py"):
    assert path.read_bytes() == (Path("crescendo") / path.name).read_bytes()
cli = "/lab/payload/usr/bin/pvem-workspaces-pair"
assert os.stat(cli).st_mode & 0o7777 == 0o755
assert Path(cli).read_bytes().startswith(b"#!/usr/bin/python3 -IB\n")
# The offline Python image supplies /usr/local/bin/python3 instead of Debian's path.
interpreter = [] if Path("/usr/bin/python3").is_file() else [sys.executable, "-IB"]
denied = b"Pairing requires a local root console."
proc = subprocess.run([*interpreter, cli, "--help"], stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
assert proc.returncode == 1 and not proc.stdout and proc.stderr.strip() == denied

def terminal(*args, uid=0, redirect=False, prefix=interpreter, **env):
    master, slave = os.openpty()
    try:
        proc = subprocess.run([*prefix, cli, *args], env=env, stdin=slave, stderr=slave, user=uid,
                              stdout=subprocess.PIPE if redirect else slave, timeout=5)
        assert not proc.stdout
        os.set_blocking(master, False)
        return proc.returncode, os.read(master, 8192).strip()
    finally:
        os.close(master)
        os.close(slave)

for options in (dict(uid=65534), dict(redirect=True), dict(SSH_CONNECTION="synthetic")):
    assert terminal("--help", **options) == (1, denied)
status, help_text = terminal("--help")
assert status == 0 and all(flag in help_text for flag in (b"--bind", b"--port", b"--peer"))
assert b"--lab" not in help_text
# Run the packaged parser and entry point with a substitute for the listener.
probe = [sys.executable, "-IB", "-c", '''
import runpy, sys
sys.path.insert(0, "/usr/lib/pvem-workspaces")
from crescendo import direct_pair
def check(bind, port, read_context, read_device, session_context, session_device, *, peer=None):
    assert (read_context, read_device, session_context, session_device) == ("a", "b", "c", "d")
    assert bind == "127.0.0.1" and port == 9443 and peer in (None, "127.0.0.2")
    print("mesh" if peer else "lan")
    return 0
direct_pair.serve = check
sys.argv = sys.argv[1:]
runpy.run_path(sys.argv[0], run_name="__main__")
''']
args = ["--bind", "127.0.0.1", "--port", "9443", "a", "b", "c", "d"]
assert terminal(*args, prefix=probe) == (0, b"lan")
assert terminal("--peer", "127.0.0.2", *args, prefix=probe) == (0, b"mesh")
assert terminal("--lab", *args, prefix=probe)[0] == 2
print("PASS preview9 payload, unchanged units/hooks, console dispatch and refusal checks")
CHECK
} >&2
tar -cf - "$deb" "$site"
"""


def inputs():
    original = subprocess.check_output(["git", "archive", "--format=tar", BASE, "--", *SOURCES], cwd=ROOT)
    buf = io.BytesIO()
    with tarfile.open(mode="w", fileobj=buf) as archive:
        entry = tarfile.TarInfo("original.tar")
        entry.size = len(original)
        archive.addfile(entry, io.BytesIO(original))
        for pattern in SOURCES + DIRECT:
            paths = sorted(ROOT.glob(pattern))
            if not paths:
                raise FileNotFoundError(pattern)
            for path in paths:
                if not path.is_file() or path.resolve() != path:
                    raise ValueError("Unexpected package input")
                archive.add(path, arcname=path.relative_to(ROOT), recursive=False)
    return buf.getvalue()


def run(snapshot):
    with tempfile.TemporaryDirectory(prefix="preview9-") as tmp:
        docker = ["/usr/local/bin/docker", "--config", tmp, "--host",
                  "unix://" + str(Path.home() / ".docker/run/docker.sock")]
        env = dict(HOME=tmp, PATH="/usr/local/bin:/usr/bin:/bin", TMPDIR=tmp)
        image = subprocess.check_output([*docker, "image", "inspect", IMAGE, "--format",
                                         '{{.Id}} {{json (index .Config "Volumes")}}'], env=env, timeout=10)
        if image.decode().strip() != IMAGE + " null":
            raise ValueError("Expected the cached lab image without volumes")
        cmd = [*docker, "run", "--rm", "--pull=never", "--network=none", "--security-opt=no-new-privileges",
               "--cpus=1", "--pids-limit=64", "--memory=256m", "-i", "--workdir=/lab",
               "--entrypoint=/usr/bin/nice", IMAGE, "-n", "15", "timeout", "45", "bash", "-c", SCRIPT]
        return subprocess.check_output(cmd, input=snapshot, env=env, timeout=60)


def export(filename, data):
    digest = hashlib.sha256(data).hexdigest()
    path = ROOT / "dist" / filename
    path.parent.mkdir(exist_ok=True)
    for dest, blob in [(path, data), (path.with_suffix(".deb.sha256"), f"{digest}  {filename}\n".encode())]:
        if dest.is_file() and not dest.is_symlink() and dest.read_bytes() == blob:
            continue
        with dest.open("xb") as stream:
            stream.write(blob)
    print("Verified", path, digest)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--export", action="store_true", help="Write verified archives and checksums to dist/")
    args = parser.parse_args()
    snapshot = inputs()
    output = run(snapshot)
    if snapshot != inputs():
        raise RuntimeError("Package inputs changed during rehearsal")
    with tarfile.open(fileobj=io.BytesIO(output)) as archive:
        for filename in PACKAGES:
            obj = archive.getmember("dist/" + filename)
            if not obj.isfile() or obj.size > 2_000_000:
                raise ValueError("Unexpected Debian archive")
            data = archive.extractfile(obj).read()
            if not data.startswith(b"!<arch>\n"):
                raise ValueError("Invalid Debian archive")
            if args.export:
                export(filename, data)
            else:
                print("Verified without export", filename, hashlib.sha256(data).hexdigest())


if __name__ == "__main__":
    main()
