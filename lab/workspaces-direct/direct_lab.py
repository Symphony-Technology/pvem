"""Isolated native-pairing test fixture. No standalone console or real-site mode."""
import base64
import contextlib
import hashlib
import hmac
import io
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import tarfile
import tempfile
import threading
import time
import types

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "workspaces-staging"
DIST = HERE.parents[1] / "dist"
HOST = "127.0.0.1"
WORKER_PIN = "f43afcfa7a13c04d3db5058d453e8fac8abfa59245f6c74edc753a0388da7892"
LAUNCHER_PIN = "b24d200d345766f7648ed003c8dda0f544f45e226df476d1847580e5510d1a2e"
SITE_PIN = "3f3f1808c744e6efe76ae93ade58d3874f5262753642daf113c78e81acc9e7b4"
ADAPTER_PIN = "16bb1b30a91202c2c9bdd0a167d537ab3162bf9203b20f6df61ce90c95cd942b"
WORKER_SCRIPT_PIN = "1f9cdd000ad314431b3f41c9ad8815bbce2575a28ea61a6f74757883a91f5010"
DIRECT = ["/usr/bin/nice", "-n", "15", "python3", "-IB", "/lab/direct_worker.py"]
CODE = re.compile(rb"^Pairing code: (CW1-[A-Za-z0-9_-]{43})\r*\n", re.MULTILINE)
REVIEW = re.compile(rb"^Combined fingerprint (SHA256:[A-Za-z0-9+/]{43})\r*\n", re.MULTILINE)


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def pinned(path, digest):
    check(path.resolve() == path and path.is_file(), "Missing or linked fixture input")
    data = path.read_bytes()
    check(hashlib.sha256(data).hexdigest() == digest, "Unexpected fixture digest")
    return data


def payload():
    # Use the staging setup's extraction layout without changing either Debian archive.
    inputs = {
        "worker.deb": pinned(DIST / "pvem-workspaces_0.1.0~preview9_all.deb", WORKER_PIN),
        "adapter.deb": pinned(DIST / "pvem-vm-chat_0.1.0~preview9_all.deb", ADAPTER_PIN),
        "site.py": pinned(BASE / "site.py", SITE_PIN),
        "direct_worker.py": pinned(HERE / "direct_worker.py", WORKER_SCRIPT_PIN),
    }
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as archive:
        for name, blob in inputs.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(blob)
            archive.addfile(entry, io.BytesIO(blob))
    return buf.getvalue()


def staging():
    # Execute the exact bytes verified above, in a private module so the attended
    # launcher, its package selections and its console remain untouched.
    path = BASE / "lab.py"
    source = pinned(path, LAUNCHER_PIN)
    module = types.ModuleType("_direct_staging")
    module.__file__ = str(path)
    exec(compile(source, str(path), "exec"), module.__dict__)
    module.payload = payload
    module.DURATION = 480
    module.print = lambda *args, **kwargs: None
    return module


@contextlib.contextmanager
def console(argv, env):
    """Private, bounded PTY. A rejected command never returns its output."""
    master, slave = os.openpty()
    try:
        with subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, env=env) as process:
            try:
                yield master, process
            finally:
                if process.poll() is None:
                    process.kill()
    finally:
        os.close(master)
        os.close(slave)


def read_until(fd, process, pattern):
    deadline = time.monotonic() + 18
    data = bytearray()
    while not pattern.search(data):
        check(process.poll() is None and len(data) < 8192, "Pairing console unavailable")
        check(select.select([fd], [], [], max(0, deadline - time.monotonic()))[0], "Pairing console timed out")
        chunk = os.read(fd, 8192 - len(data))
        check(chunk, "Pairing console closed")
        data.extend(chunk)
    return bytes(data)


def pairing_code(data):
    values = CODE.findall(data)
    check(len(values) == 1, "Pairing code unavailable")
    encoded = values[0][4:]
    raw = base64.urlsafe_b64decode(encoded + b"=")
    check(len(raw) == 32 and base64.urlsafe_b64encode(raw) == encoded + b"=", "Invalid pairing code")
    return values[0].decode("ascii")


def match_review(data, fingerprint):
    values = REVIEW.findall(data)
    return (type(fingerprint) is str and fingerprint.isascii() and len(values) == 1
            and hmac.compare_digest(values[0], fingerprint.encode("ascii")))


def forward_tls(pipe, client, stopped, deadline):
    """Terminate the server half immediately on the private pipe's EOF marker."""
    pending = bytearray()
    remaining = 128 * 1024
    while not stopped.is_set() and time.monotonic() < deadline:
        if not select.select([pipe], [], [], 0.1)[0]:
            continue
        block = os.read(pipe.fileno(), 16386)
        if not block:
            return
        pending.extend(block)
        while len(pending) >= 2:
            length = int.from_bytes(pending[:2], "big")
            if not length:
                client.shutdown(socket.SHUT_WR)
                return
            if length > min(16384, remaining):
                return
            if len(pending) < length + 2:
                break
            client.sendall(pending[2:length + 2])
            del pending[:length + 2]
            remaining -= length


@contextlib.contextmanager
def tls_pipe(lab, listener, port, deadline, worker):
    """One local TCP client, one private docker exec, no container port mapping."""
    stopped = threading.Event()
    listener.settimeout(0.25)
    listener.listen(1)

    def accept_one():
        while not stopped.is_set() and time.monotonic() < deadline and worker.poll() is None:
            try:
                return listener.accept()
            except socket.timeout:
                continue

    def relay():
        try:
            with listener:
                connection = accept_one()
            if not connection:
                return
            client, addr = connection
            with client:
                if addr[0] != HOST or time.monotonic() >= deadline or worker.poll() is not None:
                    return
                client.setblocking(True)
                cmd = [*lab.docker, "exec", "-i", lab.cid, *DIRECT, "relay", str(port)]
                with subprocess.Popen(cmd, env=lab.env, stdin=client, stdout=subprocess.PIPE,
                                      stderr=subprocess.DEVNULL) as proc:
                    try:
                        forward_tls(proc.stdout, client, stopped, deadline)
                    finally:
                        if proc.poll() is None:
                            proc.kill()
        except OSError:
            return  # The client sees EOF. Never surface Docker exceptions or TLS bytes.

    thread = threading.Thread(target=relay, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stopped.set()
        listener.close()
        thread.join(3)
        check(not thread.is_alive(), "Pairing relay failed to stop")


def require_grants(lab, expected):
    lab.run("exec", lab.cid, *DIRECT, "status", expected)


class _Trial:
    host = HOST

    def __init__(self, lab, port, fd, process):
        self._lab = lab
        self.port = port
        self.ssh_port = lab.port
        self._fd, self._process = fd, process
        self._attempted = self._approved = False
        self._remaining = set()
        self.code = pairing_code(read_until(fd, process, CODE))

    def approve(self, fingerprint):
        """Synthetic only. Require the Mac's own independent comparison, once."""
        check(not self._attempted, "Confirmation already attempted")
        self._attempted = True
        self.code = None
        data = read_until(self._fd, self._process, re.compile(rb"^Type APPROVE[^\n]*\n", re.MULTILINE))
        if not match_review(data, fingerprint):
            os.write(self._fd, b"\n")
            raise RuntimeError("Combined fingerprint mismatch")
        check(os.write(self._fd, b"APPROVE\n") == 8, "Incomplete operator decision")
        check(self._process.wait(timeout=12) == 0, "Unconfirmed operator decision")
        require_grants(self._lab, "both")
        self._remaining = {"read", "session"}
        self._approved = True

    def _revoke(self, action):
        role = action.removeprefix("revoke-")
        check(self._approved and action == "revoke-" + role and role in self._remaining,
              "No approved synthetic grant")
        self._approved = False
        with console(self._lab.command(action), self._lab.env) as (_, proc):
            check(proc.wait(timeout=10) == 0, "Revocation failed")
        self._remaining.remove(role)
        require_grants(self._lab, next(iter(self._remaining), "none"))
        self._approved = bool(self._remaining)

    def revoke_session(self):
        self._revoke("revoke-session")

    def revoke_read(self):
        self._revoke("revoke-read")


@contextlib.contextmanager
def running(kind):
    check(kind in ("lan", "mesh"), "Unsupported synthetic route")
    stage = staging()

    class Direct(stage.Lab):
        def status(self):
            # Invoked after setup and before the SSH accept loop starts.
            mode = self.run("container", "inspect", "--format", "{{.HostConfig.NetworkMode}}", self.cid)
            check(mode == b"none", "Container network isolation unavailable")
            self.run("exec", self.cid, *DIRECT, "configure", kind)
            require_grants(self, "none")

    with tempfile.TemporaryDirectory(prefix="cw-direct-") as directory:
        lab = Direct(Path(directory))
        lab.name = lab.name.replace("cw-lab-", "cw-direct-", 1)
        check(not lab.run("ps", "-aq", "--filter", "name=^/cw-lab-"), "Wait for attended lab teardown")
        with lab.running(), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind((HOST, 0))
            port = listener.getsockname()[1]
            deadline = time.monotonic() + 300
            cmd = [*lab.docker, "exec", "-it", lab.cid, *DIRECT, "pair", str(port)]
            with console(cmd, lab.env) as (fd, proc):
                trial = _Trial(lab, port, fd, proc)
                try:
                    with tls_pipe(lab, listener, port, deadline, proc):
                        yield trial
                finally:
                    trial.code = None
                    trial._attempted = True
                    trial._approved = False
