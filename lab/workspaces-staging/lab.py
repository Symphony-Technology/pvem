#!/usr/bin/env python3
"""Foreground Staging pairing console. No Docker port publication or host mounts."""
import argparse
import contextlib
import hashlib
import io
import os
from pathlib import Path
import re
import secrets
import select
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

HERE = Path(__file__).resolve().parent
IMAGE = "sha256:ec03c888e0e458b12c5118dcd0a033db0f31ec14351cf288050308d491231360"
PACKAGES = {
    "worker": ("pvem-workspaces", "698bc4b6a921306da814f10cbe64436551c9fe479bb0cecac6ea8f8f56fcc775"),
    "adapter": ("pvem-vm-chat", "158da2052e3767c0114f605dd541561e723e569c75e88473dd9d79359b01a442"),
}
DURATION = 1800
LABEL = "org.pvem.workspaces.lab-owner"
SITE = ["python3", "-IB", "/lab/site.py"]
SAFE = dict(PATH="/usr/local/bin:/usr/bin:/bin", LC_ALL="C", SSH_ASKPASS_REQUIRE="never")


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def payload():
    buf = io.BytesIO()
    with tarfile.open(mode="w", fileobj=buf) as archive:
        for label, (name, pin) in PACKAGES.items():
            path = HERE.parents[1] / "dist" / (name + "_0.1.0~preview8_all.deb")
            check(path.is_file() and not path.is_symlink(), "Missing " + path.name)
            blob = path.read_bytes()
            check(hashlib.sha256(blob).hexdigest() == pin, "Unexpected digest for " + path.name)
            entry = tarfile.TarInfo(label + ".deb")
            entry.size = len(blob)
            archive.addfile(entry, io.BytesIO(blob))
        source = HERE / "site.py"
        check(source.resolve() == source and source.is_file(), "Unexpected fixture path")
        archive.add(source, "site.py", recursive=False)
    return buf.getvalue()


class Lab:
    def __init__(self, scratch):
        self.name = "cw-lab-" + secrets.token_hex(5)
        self.owner = secrets.token_hex(16)
        self.attempted = False
        self.env = dict(SAFE, HOME=str(scratch), TMPDIR=str(scratch))
        self.docker = ["/usr/local/bin/docker", "--config", str(scratch),
                       "--host", "unix://" + str(Path.home() / ".docker/run/docker.sock")]
        self.cid = None
        self.done = threading.Event()
        self.workers = set()

    def run(self, *args, data=b"", timeout=15):
        result = subprocess.run([*self.docker, *args], env=self.env, input=data, capture_output=True, timeout=timeout)
        if result.returncode:
            stage = "SETUP" if "setup" in args else "DOCKER"
            if stage == "SETUP":
                for reason in (b"ISOLATION", b"ARCHIVE", b"IDENTITY", b"HOST", b"CONFIG", b"POLICY"):
                    if result.stderr.rstrip().endswith(b"LAB_" + reason):
                        stage = reason.decode()
                        break
            raise RuntimeError(f"LAB_{stage} status={result.returncode}")
        return result.stdout.strip()

    def create(self):
        archive = payload()
        check(b"mlkem768x25519-sha256" in subprocess.check_output(
            ["/usr/bin/ssh", "-Q", "kex"], env=self.env).splitlines(), "Mac SSH lacks required hybrid KEX")
        image = self.run("image", "inspect", IMAGE, "--format", '{{.Id}} {{json (index .Config "Volumes")}}')
        check(image.decode() == IMAGE + " null", "Cached image mismatch or image declares a volume")
        options = ["--network=none", "--pull=never", "--rm", "--detach", "--name", self.name,
                   "--hostname", self.name, "--log-driver=none", "--security-opt=no-new-privileges",
                   "--cpus=1", "--memory=256m", "--pids-limit=64", "--ulimit=core=0:0",
                   "--cap-drop=ALL", "--no-healthcheck", "--env=CW_ISOLATED_LAB=1", "--workdir=/lab"]
        options += ["--cap-add=" + c for c in ("CHOWN","DAC_OVERRIDE","FOWNER","SETGID","SETUID","SYS_CHROOT","KILL")]
        for path in ("/etc/ssh", "/etc/pvem-crescendo", "/var/lib/pvem-session", "/var/lib/pvem-vm-chat", "/run", "/tmp"):
            mode = "1777" if path == "/tmp" else "0755"
            options += [f"--tmpfs={path}:rw,nosuid,nodev,noexec,mode={mode},size=4m"]
        options += ["--label", LABEL + "=" + self.owner]
        self.attempted = True
        self.cid = self.run("run", *options, "--entrypoint=/usr/bin/nice", IMAGE,
                            "-n", "15", "sleep", str(DURATION)).decode()
        check(re.fullmatch("[a-f0-9]{64}", self.cid), "Missing disposable container ID")
        self.deadline = time.monotonic() + DURATION - 5
        self.run("exec", "-i", self.cid, "tar", "-xf", "-", data=archive)
        self.run("exec", self.cid, *SITE, "setup", str(self.port), self.name)
        self.run("exec", "-d", self.cid, "/usr/bin/nice", "-n", "15", *SITE, "serve")
        self.run("exec", self.cid, "python3", "-IB", "-c",
                 "import os,time\nfor _ in range(50):\n if os.path.isfile('/run/count'): break\n time.sleep(.1)\nelse: raise SystemExit(1)")
        self.status()

    def status(self):
        print(self.run("exec", self.cid, *SITE, "status").decode(), flush=True)

    def command(self, action):
        check(action in ("approve", "invite", "revoke", "revoke-read", "revoke-session"), "Unknown console action")
        return [*self.docker, "exec", "-it", self.cid, *SITE, action]

    def relay(self, client):
        # One fixed process per connection. Raw encrypted SSH travels only on
        # its stdin and stdout. No request bytes form options or command lines.
        argv = [*self.docker, "exec", "-i", self.cid, "/usr/bin/nice", "-n", "15", "timeout", "22",
                "/usr/sbin/sshd", "-i", "-f", "/lab/sshd_config"]
        with client:
            try:
                subprocess.run(argv, env=self.env, stdin=client, stdout=client, stderr=subprocess.DEVNULL,
                               timeout=25)
            except (OSError, subprocess.TimeoutExpired):
                pass

    def accept(self):
        while not self.done.is_set() and time.monotonic() < self.deadline:
            try:
                conn, addr = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self.workers = {t for t in self.workers if t.is_alive()}
            if addr[0] != "127.0.0.1" or len(self.workers) >= 4:
                conn.close()
                continue
            conn.setblocking(True)
            worker = threading.Thread(target=self.relay, args=(conn,), daemon=True)
            self.workers.add(worker)
            worker.start()
        self.listener.close()

    @contextlib.contextmanager
    def running(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as self.listener:
            for _ in range(32):
                self.port = 49152 + secrets.randbelow(16384)
                try:
                    self.listener.bind(("127.0.0.1", self.port))
                    break
                except OSError:
                    continue
            else:
                raise RuntimeError("Could not bind a private loopback port")
            thread = None
            try:
                self.create()
                self.listener.listen(4)
                self.listener.settimeout(0.5)
                thread = threading.Thread(target=self.accept, daemon=True)
                thread.start()
                print(f"Staging · LAN · provider lab · staging · 127.0.0.1:{self.port}", flush=True)
                yield self
            finally:
                self.done.set()
                self.listener.close()
                if thread:
                    thread.join(2)
                if self.attempted:
                    self.cleanup()
                for t in self.workers:
                    t.join(timeout=2)

    def owned(self):
        # A lost run reply might still have created a container. Match the
        # random name AND label, then inspect all three immutable identifiers.
        cid = self.run("ps", "-aq", "--no-trunc", "--filter", "name=^/" + self.name + "$",
                       "--filter", "label=" + LABEL + "=" + self.owner).decode()
        if not cid:
            return None
        check(re.fullmatch("[a-f0-9]{64}", cid), "Ambiguous lab ownership")
        if self.cid and re.fullmatch("[a-f0-9]{64}", self.cid):
            check(cid == self.cid, "Lab ID changed")
        format = '{{.Id}} {{.Name}} {{.Image}} {{index .Config.Labels "' + LABEL + '"}}'
        actual = self.run("container", "inspect", "--format", format, cid).decode()
        check(actual == f"{cid} /{self.name} {IMAGE} {self.owner}", "Lab ownership mismatch")
        return cid

    def cleanup(self):
        attempts = 1 if self.cid and re.fullmatch("[a-f0-9]{64}", self.cid) else 10
        for _ in range(attempts):
            cid = self.owned()
            if cid:
                self.run("stop", "--time=1", cid)
                for _ in range(30):
                    if not self.run("ps", "-aq", "--filter", "id=" + cid):
                        print("Stopped and removed", self.name, flush=True)
                        return
                    time.sleep(.2)
                raise RuntimeError("LAB_CLEANUP_INCOMPLETE")
            time.sleep(.3)

    def console(self):
        print("Synthetic only. Expires in 30 minutes. Keep this console attended.")
        while time.monotonic() < self.deadline:
            print("invite / approve / status / revoke / revoke-read / revoke-session / stop > ", end="", flush=True)
            if not select.select([sys.stdin], [], [], max(0, self.deadline-time.monotonic()))[0]:
                return
            line = sys.stdin.readline()
            if not line or line.strip() == "stop":
                return
            action = line.strip()
            if action == "status":
                self.status()
            elif action in ("invite", "approve", "revoke", "revoke-read", "revoke-session"):
                result = subprocess.run(self.command(action), env=self.env,
                                        timeout=max(1, min(310, self.deadline-time.monotonic())))
                if result.returncode:
                    print("Request refused. Check status before continuing.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "rehearse"))
    args = parser.parse_args()
    if args.action == "start":
        check(sys.stdin.isatty() and sys.stdout.isatty(), "Use an attended local terminal")
    os.umask(0o077)
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, signal.default_int_handler)
    with tempfile.TemporaryDirectory(prefix="cw-lab-") as temporary:
        scratch = Path(temporary)
        with Lab(scratch).running() as lab:
            if args.action == "rehearse":
                sys.path.insert(0, str(HERE))
                from rehearsal import verify
                verify(lab, scratch)
            else:
                lab.console()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, subprocess.SubprocessError, RuntimeError) as error:
        sys.exit(str(error) if isinstance(error, RuntimeError) else "LAB_UNAVAILABLE")
