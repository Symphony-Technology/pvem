"""Offline OpenSSH negotiation rehearsal. No network, user keys or login."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT / "packaging/crescendo/ssh-client.conf.example"
HYBRID = "mlkem768x25519-sha256"


def negotiate(root, kex, host):
    # sshd -i speaks SSH over the child's standard streams. No listening port.
    proxy = f"/usr/sbin/sshd -i -f /dev/null -h {root}/{host} -oKexAlgorithms={kex}"
    result = subprocess.run(["/usr/bin/ssh", "-vv", "-F", str(PROFILE),
        "-oProxyCommand=" + proxy, "-oIdentityAgent=none", "-oIdentityFile=none",
        "-oUserKnownHostsFile=" + str(root / "known"), "-oPubkeyAuthentication=no",
        "cw-lab-reader"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
    if result.returncode == 0:
        raise AssertionError("the fixture should never authenticate")
    return result.stderr


def main():
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("first", "other"):
            subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(root / name)], check=True)
        (root / "known").write_text("pve.example.invalid " + (root / "first.pub").read_text())
        cases = [(HYBRID, "first", ("kex: algorithm: " + HYBRID, "is known and matches", "SSH2_MSG_NEWKEYS received")),
                 ("curve25519-sha256", "first", ("no matching key exchange method",)),
                 (HYBRID, "other", ("Host key verification failed",))]
        for kex, host, evidence in cases:
            trace = negotiate(root, kex, host)
            if not all(value in trace for value in evidence):
                raise AssertionError(trace[-1000:])
            print("OK", *evidence)


if __name__ == "__main__":
    main()
