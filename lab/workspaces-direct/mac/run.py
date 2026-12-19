"""Disposable DEV integration check. Native Swift TLS, SSH and Docker, with no installed app."""
import argparse
import contextlib
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import runpy
import select
import signal
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
PVEM = HERE.parents[2]
LAB = HERE.parent
OUTPUT = ROOT / "Builds/Crescendo/DirectPairingQA"
NATIVE = Path("Packages/CrescendoProviders/Sources/CrescendoLocalWorkspace")
GUARD = ROOT / "docs/crescendo-shell-design/phase-0/run-verification.py"
OWNER = ROOT / ".agent-bus/locks/collective-heavy/owner"
FILES = """NetworkProfileStore WorkspaceDistribution PVEMDeviceStore PVEMWire PVEMSSH
           PVEMAutomation PVEMTerraform PVEMCapacity PVEMManagedSession PVEMEnrollmentBundle
           PVEMEnrollmentBundleStore PVEMOperatorPlan StackTerminalConnection PVEMPairChannel
           PVEMAgentDiscovery""".split()
FAILURES = {b"failed-" + phase for phase in
            b"inputs connect scope separation sign unapproved submit dual-read capacity first-revoke last-revoke".split()}


def check(condition):
    if not condition:
        raise ValueError()


def digest(path):
    check(path.resolve(strict=True) == path and path.is_file())
    return hashlib.sha256(path.read_bytes()).hexdigest()


def head(repo):
    rev = subprocess.check_output(["/usr/bin/git", "-C", str(repo), "rev-parse", "HEAD"],
                                  stderr=subprocess.DEVNULL, text=True).strip()
    check(re.fullmatch("[0-9a-f]{40}", rev))
    return rev


def inputs(action, mac):
    # New development files can still be uncommitted. Hash the actual build inputs.
    snapshot = {
        "mac_base": head(mac),
        "native": {name: digest(mac / NATIVE / (name + ".swift")) for name in FILES},
        "driver": {name: digest(HERE / name) for name in ("run.py", "DirectRehearsal.swift")},
    }
    if action == "exercise":
        snapshot["pvem_base"] = head(PVEM)
        snapshot["lab"] = {p.name: digest(p) for p in sorted(LAB.glob("*.py"))}
        packages = ("pvem-workspaces", "pvem-vm-chat")
        snapshot["preview9_sha256"] = {
            name: digest(PVEM / "dist" / (name + "_0.1.0~preview9_all.deb")) for name in packages
        }
    return snapshot


def compile_swift(work, snapshot, mac):
    build_env = dict(PATH="/usr/bin:/bin", DEVELOPER_DIR="/Applications/Xcode.app/Contents/Developer",
                     HOME=str(work), CFFIXED_USER_HOME=str(work), TMPDIR=str(work), LC_ALL="C")
    source = work / "src"
    source.mkdir()
    files = [mac / NATIVE / (name + ".swift") for name in FILES] + [HERE / "DirectRehearsal.swift"]
    for original in files:
        copy = source / original.name
        copy.write_bytes(original.read_bytes())
        expected = snapshot["native"].get(original.stem, snapshot["driver"]["DirectRehearsal.swift"])
        check(digest(copy) == expected)
    binary = work / "native"
    command = ["/usr/bin/xcrun", "swiftc", "-swift-version", "6", "-Onone", "-j", "1",
               "-target", os.uname().machine + "-apple-macosx14.0", "-whole-module-optimization",
               "-parse-as-library", "-module-cache-path", str(work / "Modules"),
               "-D", "CRESCENDO_DIRECT", "-D", "PVEM_PAIRING_LAB", "-o", str(binary)]
    subprocess.run(command + [str(p) for p in sorted(source.glob("*.swift"))],
                   stdin=subprocess.DEVNULL, env=build_env, cwd=work, check=True, timeout=150)
    return binary, build_env


@contextlib.contextmanager
def client(binary, env):
    with subprocess.Popen([str(binary)], cwd=binary.parent, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0) as process:
        try:
            yield process
            check(process.wait(timeout=10) == 0)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()


def send(process, frame):
    check(b"\n" not in frame and len(frame) <= 64)
    check(process.stdin.write(frame + b"\n") == len(frame) + 1)


def receive(process, report):
    deadline = time.monotonic() + 100
    line = bytearray()
    while len(line) <= 64:
        check(select.select([process.stdout], [], [], max(0, deadline - time.monotonic()))[0])
        char = process.stdout.read(1)
        check(char)
        if char == b"\n":
            result = bytes(line)
            if result in FAILURES:
                report("native " + result.decode("ascii"))
                raise ValueError()
            return result
        line.extend(char)
    raise ValueError()


def exercise(lab, kind, binary, env, report):
    check(lab.host == "127.0.0.1")
    check(type(lab.port) is int and 1024 <= lab.port <= 65535)
    check(type(lab.ssh_port) is int and 49152 <= lab.ssh_port <= 65535)
    check(lab.port != lab.ssh_port)
    check(type(lab.code) is str and re.fullmatch(r"CW1-[A-Za-z0-9_-]{43}", lab.code))
    with client(binary, env) as swift:
        for value in (kind, lab.port, lab.ssh_port, lab.code):
            send(swift, str(value).encode("ascii"))
        fingerprint = receive(swift, report)
        check(re.fullmatch(rb"SHA256:[A-Za-z0-9+/]{43}", fingerprint))
        report(kind + " signed, both roles refused before approval")
        # This fixture compares the exact fingerprint to the worker's private
        # PTY before authorizing. No bundle or response passes through us.
        report(kind + " submit and private operator comparison")
        check(lab.approve(fingerprint.decode("ascii")) is not False)
        report(kind + " operator approval confirmed")
        check(receive(swift, report) == b"channel-closed")
        report(kind + " native acknowledgement and close confirmed")
        send(swift, b"fixture-ready")
        check(receive(swift, report) == b"verified")
        report(kind + " inventory, session list and synthetic capacity passed")
        roles = ("read", "session") if kind == "lan" else ("session", "read")
        for role in roles:
            check(receive(swift, report) == b"revoke-" + role.encode("ascii"))
            revoke = lab.revoke_read if role == "read" else lab.revoke_session
            check(revoke() is not False)
            send(swift, b"revoked")
        check(receive(swift, report) == b"done")
    report(kind + " independent revocation passed")
    return {"route": kind, "first_revoked": roles[0], "checks": [
        "discovery", "scope", "separate-roles", "resume", "preapproval-denied", "fingerprint-compared",
        "inventory", "session-list", "synthetic-capacity", "surviving-role", "both-denied",
    ]}


def inner(scratch, action, mac):
    check(scratch == Path.cwd() and scratch.parent == Path("/private/tmp") and
          scratch.name.startswith("cw-direct-") and "owner=" + scratch.name in OWNER.read_text().splitlines())
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, signal.default_int_handler)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    snapshot = inputs(action, mac)
    with tempfile.TemporaryDirectory(dir=scratch) as temporary:
        binary, env = compile_swift(Path(temporary), snapshot, mac)
        check(inputs(action, mac) == snapshot)
        if action == "check":
            subprocess.run([str(binary), "--check"], cwd=temporary, env=env, stdin=subprocess.DEVNULL,
                           check=True, timeout=15)
            return
        check(action == "exercise" and "direct_lab.py" in snapshot["lab"])
        # Suppress lab/child output at descriptor level before handling any
        # operator material. Only fixed stage labels reach the guard log.
        with os.fdopen(os.dup(1), "w", buffering=1) as status, open(os.devnull, "wb") as sink:
            os.dup2(sink.fileno(), 1)
            os.dup2(sink.fileno(), 2)
            report = lambda label: print(label, file=status, flush=True)
            report("native Swift built")
            sys.path.insert(0, str(LAB))
            import direct_lab
            check(Path(direct_lab.__file__) == LAB / "direct_lab.py")
            check(snapshot["preview9_sha256"] == {
                "pvem-workspaces": direct_lab.WORKER_PIN, "pvem-vm-chat": direct_lab.ADAPTER_PIN,
            })
            results = []
            for kind in ("lan", "mesh"):
                report(kind + " starting")
                with direct_lab.running(kind) as lab:
                    results.append(exercise(lab, kind, binary, env, report))
                report(kind + " lab closed")
            check(len(results) == 2 and inputs(action, mac) == snapshot)
    receipt = {"completed_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
               "scope": "DEV synthetic loopback only", "inputs": snapshot, "routes": results}
    with (scratch / "result.json").open("x") as file:
        json.dump(receipt, file, sort_keys=True, indent=2)
        file.write("\n")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "exercise"))
    parser.add_argument("--mac-repo", type=Path, required=True, help="Root of the Crescendo Mac checkout")
    parser.add_argument("--wait", type=int, default=240)
    parser.add_argument("--inner", type=Path, help=argparse.SUPPRESS)
    opts = parser.parse_args()
    if opts.inner:
        try:
            inner(opts.inner, opts.action, opts.mac_repo)
        except BaseException:
            # Never render subprocess errors, frame values or tracebacks.
            return 1
        return 0
    mac = opts.mac_repo.resolve(strict=True)
    check((mac / NATIVE).is_dir() and GUARD.is_file())
    scratch = Path(tempfile.mkdtemp(prefix="cw-direct-", dir="/private/tmp"))
    print("Private QA directory", scratch, flush=True)
    job = ["/usr/bin/nice", "-n", "15", "/usr/bin/python3", "-IB", str(HERE / "run.py"),
           opts.action, "--mac-repo", str(mac), "--inner", str(scratch)]
    code = runpy.run_path(str(GUARD))["run_job"]("direct-pair", (scratch, job), scratch, opts.wait)
    if code:
        return code
    if opts.action == "check":
        print("Swift build and offline decoder checks passed")
        return 0
    receipt = scratch / "result.json"
    check(receipt.is_file())
    check(OUTPUT.resolve() == OUTPUT)
    OUTPUT.mkdir(mode=0o700, parents=True, exist_ok=True)
    result = OUTPUT / (scratch.name + ".json")
    with result.open("xb") as file:
        file.write(receipt.read_bytes())
    print("Both synthetic routes passed", result, flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
