"""Disposable acceptance tests only. Never use real identities or expose this pipe."""
import contextlib
import io
import json
import os
from pathlib import Path
import pty
import re
import select
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from lab import Lab, check


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def console(lab, action, response=None, fingerprint=None):
    """Exercise the real site TTY. The test provides the independent Mac comparison."""
    if action == "approve":
        raw = encode(response)
        check(len(raw) <= 2048 and re.fullmatch("SHA256:[A-Za-z0-9+/]{43}", fingerprint), "Invalid test proof")
    master, slave = pty.openpty()
    try:
        with subprocess.Popen(lab.command(action), env=lab.env, stdin=slave, stdout=slave,
                              stderr=subprocess.DEVNULL) as proc:
            deadline = time.monotonic() + 12
            output = bytearray()

            def receive(marker=None):
                while marker is None or marker not in output:
                    check(time.monotonic() < deadline and len(output) < 8192, "Site review timeout")
                    if not select.select([master], [], [], 0.1)[0]:
                        if proc.poll() is not None:
                            break
                        continue
                    output.extend(os.read(master, 4096))
                check(marker is None or marker in output, "Site review refused")

            try:
                if action == "approve":
                    receive(b"Paste the public response:")
                    os.write(master, raw + b"\n")
                    receive(b"full combined fingerprint from the Mac:")
                    os.write(master, fingerprint.encode() + b"\n")
                receive()
                check(proc.wait(timeout=2) == 0, "Site review rejected")
            finally:
                if proc.poll() is None:
                    proc.kill()
    finally:
        os.close(master)
        os.close(slave)
    if action == "invite":
        lines = bytes(output).splitlines()
        host = next(x for x in lines if x.startswith(b"Host ")).split()[1].decode()
        bundle = json.loads(next(x for x in lines if x.startswith(b'{"invitations":')))
        return dict(v=1, host_fingerprint=host, bundle=bundle)


def main():
    check(not sys.stdin.isatty() and not sys.stdout.isatty(), "Use a private test pipe")
    os.umask(0o077)
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, signal.default_int_handler)
    output = sys.stdout.buffer

    def send(value):
        output.write(encode(value) + b"\n")
        output.flush()

    stopping = False
    with contextlib.redirect_stdout(io.StringIO()), tempfile.TemporaryDirectory(prefix="cw-swift-") as scratch:
        with Lab(Path(scratch)).running() as lab:
            send(console(lab, "invite"))
            deadline = time.monotonic() + 240
            while True:
                signal.alarm(max(1, int(deadline-time.monotonic())))
                raw = sys.stdin.buffer.readline(4097)
                signal.alarm(0)
                if not raw:
                    return
                check(raw.endswith(b"\n") and len(raw) <= 4096 and time.monotonic() < deadline, "Invalid input")
                command = json.loads(raw)
                if command == {"action":"stop"}:
                    stopping = True
                    break
                if command == {"action":"revoke"}:
                    console(lab, "revoke")
                elif command in ({"action":"revoke","role":"session"}, {"action":"revoke","role":"read"}):
                    console(lab, "revoke-" + command["role"])
                else:
                    check(set(command) == {"action","response","fingerprint"} and command["action"] == "approve",
                          "Unknown action")
                    console(lab, "approve", command["response"], command["fingerprint"])
                send(dict(ok=True))
    if stopping:
        send(dict(ok=True))


if __name__ == "__main__":
    signal.signal(signal.SIGALRM, signal.default_int_handler)
    try:
        main()
    except (Exception, KeyboardInterrupt):
        print('{"ok":false}', flush=True)
        sys.exit(1)
