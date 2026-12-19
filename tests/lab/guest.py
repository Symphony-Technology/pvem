"""Run the disposable Debian ARM64 guest in the rehearsal pod, never on the host."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import signal
import subprocess
import tempfile
import time


DISK = Path("/disk/base.qcow2")
WORK = Path("/work")
# debian-13-genericcloud-arm64-20261217-2695.qcow2
SHA512 = (
    "d9edec26f04bb196caa6d49e351be5b2b1e34db01cfb954b4a70da605b4c64e2"
    "128b7520c8ca25e226da2c504ca56c35df186c3ee62368aa62b5a615c283135c"
)
MAC = "52:54:00:12:34:56"
STOP = False


def stop(signum, frame):
    global STOP
    STOP = True


def public_key(line):
    # Only the validated key goes into the seed. Never copy SSH options or comments.
    match = re.fullmatch(rb"ssh-ed25519 ([A-Za-z0-9+/]{68})(?:[ \t][ -~]*)?\r?\n?", line)
    if not match or not base64.b64decode(match[1], validate=True).startswith(
            b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"):
        raise ValueError("Expected one Ed25519 public key")
    return "ssh-ed25519 " + match[1].decode("ascii")


def seed_iso(folder, client, nonce):
    (folder / "meta-data").write_text(
        f"instance-id: rehearsal-{nonce}\nlocal-hostname: rehearsal-vm\n")
    # Configure only our virtio NIC in user-data. No DHCP, DNS or default route.
    (folder / "network-config").write_text("version: 2\nethernets: {}\n")
    (folder / "user-data").write_text(f"""#!/bin/sh
set -eu
trap 'echo LAB_FAILED_{nonce} >/dev/console' EXIT
test "$(cat /var/lib/cloud/data/instance-id)" = 'rehearsal-{nonce}'
test "$(uname -m)" = aarch64
nic=
for device in /sys/class/net/*; do
    if [ "$(cat "$device/address")" = '{MAC}' ]; then nic=$(basename "$device"); fi
done
test -n "$nic"
ip link set "$nic" up
ip -4 address replace 10.0.2.15/24 dev "$nic"
useradd -m -U -s /bin/sh observer
install -d -m 700 -o observer -g observer /home/observer/.ssh
printf '%s\\n' '{client}' >/home/observer/.ssh/authorized_keys
chown observer:observer /home/observer/.ssh/authorized_keys
chmod 600 /home/observer/.ssh/authorized_keys
cat >/etc/ssh/sshd_config <<'SSH'
HostKey /etc/ssh/ssh_host_ed25519_key
AllowUsers observer
PermitRootLogin no
UsePAM yes
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
DisableForwarding yes
PermitUserRC no
Subsystem sftp internal-sftp
SSH
systemctl restart ssh.service
systemctl is-active --quiet ssh.service
grep -Eq '^[a-f0-9]{{32}}$' /etc/machine-id
machine=$(sha256sum /etc/machine-id | cut -d' ' -f1)
host=$(cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub)
printf 'LAB_READY_{nonce} %s %s END\\n' "$host" "$machine" >/dev/console
trap - EXIT
""")
    subprocess.run(["genisoimage", "-quiet", "-output", "seed.iso", "-volid", "cidata",
                    "-joliet", "-rock", "user-data", "meta-data", "network-config"],
                   cwd=folder, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                   check=True, timeout=10)
    return folder / "seed.iso"


def qemu(seed):
    return [
        "qemu-system-aarch64", "-machine", "virt", "-accel", "tcg", "-cpu", "max",
        "-bios", "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd", "-m", "704M", "-smp", "1",
        "-nodefaults", "-nographic", "-monitor", "none", "-serial", "stdio", "-no-reboot",
        "-device", "virtio-rng-pci",
        "-netdev", "user,id=lab,restrict=on,hostfwd=tcp:127.0.0.1:2222-:22",
        "-device", f"virtio-net-pci,netdev=lab,mac={MAC}",
        "-drive", f"file={DISK},format=qcow2,snapshot=on,if=none,id=main",
        "-device", "virtio-blk-pci,drive=main,bootindex=1",
        "-drive", f"file={seed},format=raw,readonly=on,if=none,id=seed",
        "-device", "virtio-blk-pci,drive=seed",
    ]


def observe(proc, nonce):
    """Pin identity using the private serial pipe before the sidecar opens SSH."""
    marker = re.compile(b"LAB_READY_" + nonce.encode() +
                        rb" (ssh-ed25519 [A-Za-z0-9+/]{68}) ([a-f0-9]{64}) END")
    failed = b"LAB_FAILED_" + nonce.encode()
    started = time.monotonic()
    progress = 30
    ready = False
    tail = b""
    with selectors.DefaultSelector() as selector:
        selector.register(proc.stdout, selectors.EVENT_READ)
        while not STOP:
            elapsed = int(time.monotonic() - started)
            if proc.poll() is not None:
                raise RuntimeError("Unexpected QEMU exit")
            if elapsed >= 900 or (not ready and elapsed >= 480):
                raise TimeoutError("Guest lifetime or startup limit reached")
            if not ready and elapsed >= progress:
                print(f"Booting guest ({elapsed}s)", flush=True)
                progress += 30
            if not selector.select(1):
                continue
            data = os.read(proc.stdout.fileno(), 8192)
            if not data:
                raise RuntimeError("Guest serial pipe closed")
            if ready:
                continue
            tail += data
            if failed in tail:
                raise RuntimeError("Guest initialization failed")
            match = marker.search(tail)
            if match:
                evidence = {"host_key": public_key(match[1]), "machine": match[2].decode("ascii")}
                with tempfile.NamedTemporaryFile(mode="w", dir=WORK, delete=False) as out:
                    json.dump(evidence, out)
                    os.fchmod(out.fileno(), 0o644)
                os.replace(out.name, WORK / "evidence.json")
                print(f"Guest SSH ready, identity captured from serial ({elapsed}s)", flush=True)
                ready = True
            tail = tail[-256:]


def main():
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    if os.geteuid() != 65534 or (WORK / "evidence.json").exists():
        raise RuntimeError("Expected a fresh unprivileged pod")
    with DISK.open("rb") as stream:
        if hashlib.file_digest(stream, "sha512").hexdigest() != SHA512:
            raise ValueError("Unexpected Debian image")
    print("Verified Debian ARM64 disk, waiting for observer key", flush=True)
    deadline = time.monotonic() + 120
    while not (WORK / "client.pub").is_file():
        if STOP:
            return
        if time.monotonic() >= deadline:
            raise TimeoutError("Missing observer key")
        time.sleep(0.25)
    with (WORK / "client.pub").open("rb") as stream:
        data = stream.read(1025)
        if len(data) > 1024:
            raise ValueError("Oversized observer key")
        client = public_key(data)
    nonce = secrets.token_hex(16)
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        seed = seed_iso(Path(tmp), client, nonce)
        if STOP:
            return
        print("Starting disposable guest", flush=True)
        with subprocess.Popen(qemu(seed), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL) as proc:
            try:
                observe(proc, nonce)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
                print("Guest stopped", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, TimeoutError) as exc:
        raise SystemExit(str(exc)) from None
    except (OSError, subprocess.SubprocessError):
        raise SystemExit("Unable to prepare or start the disposable guest") from None
