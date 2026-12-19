"""Run ONLY inside the disposable, network-none capacity package rehearsal."""
import contextlib
import io
import os
import pwd
import socket
import subprocess
import sys
import time
import uuid
from pathlib import Path
from unittest.mock import patch

ROOT = Path("/lab")
LIB = ROOT / "payload/usr/lib/pvem-workspaces"
if not Path("/.dockerenv").exists() or Path.cwd() != ROOT or not LIB.is_dir():
    sys.exit("Requires isolated package rehearsal")
sys.path[:0] = [str(LIB), str(ROOT / "tests")]
from crescendo import capacity, channel, context as ctx, pairing, pve
from capacity_lab import Lab, NODES

PROFILE = ROOT / "packaging/crescendo/ssh-client.conf.example"


def reader(node):
    # Substitute the upstream origin only. Exercise the actual peer check, reader
    # entry point, context, current enrollment, membership check and projection.
    class Fixture:
        policy_digest = "b" * 64

        def get(self, path):
            return Lab(node).data[path]

    with patch.object(pve, "Reader", Fixture):
        channel.serve("reader")


def enroll(lab):
    key = ROOT / lab.device
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key], check=True)
    public = pairing.public(key.with_suffix(".pub").read_text())
    (ctx.BASE / "contexts" / (lab.key + ".json")).write_bytes(ctx.encode(lab.row))
    with contextlib.redirect_stdout(io.StringIO()) as out:
        pairing.manage("invite", lab.key, lab.device)
    invitation = ctx.decode(out.getvalue().splitlines()[-1].encode())
    signature = subprocess.check_output(["ssh-keygen", "-q", "-Y", "sign", "-f", key, "-n", pairing.NS],
                                        input=ctx.encode(invitation))
    reply = ctx.encode(dict(public=public, signature=signature.decode())).decode()
    with patch("builtins.input", side_effect=[reply, pairing.fingerprint(public)]):
        pairing.manage("approve", lab.key, lab.device)
    return key


def run(lab, key, *, accepted, pin="known"):
    # Inetd mode communicates only over the child's stdio. No listening SSH port.
    proxy = "/usr/sbin/sshd -i -f /lab/sshd_config"
    command = ["ssh", "-vv", "-F", PROFILE, "-T", "-oProxyCommand=" + proxy,
               "-oIdentityAgent=none", "-oBatchMode=yes", "-oHostKeyAlias=cw-paired-host",
               "-oUserKnownHostsFile=/lab/" + pin, "-i", key, "cw-paired"]
    request = dict(lab.request, id=str(uuid.uuid4()))
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as ssh:
        if accepted:
            ssh.stdin.write(ctx.encode(request) + b"\n")
            ssh.stdin.close()
            ssh.stdin = None
            try:
                conn, _ = listener.accept()
            except TimeoutError:
                _, trace = ssh.communicate(timeout=5)
                raise AssertionError(trace.decode()[-1300:]) from None
            account = pwd.getpwnam("pvem-reader")
            with conn:
                subprocess.run([sys.executable, "-IB", __file__, lab.row["node"]], stdin=conn,
                               user=account.pw_uid, group=account.pw_gid, extra_groups=[], check=True, timeout=8)
        wire, trace = ssh.communicate(input=None if accepted else ctx.encode(request) + b"\n", timeout=10)
    assert b"kex: algorithm: mlkem768x25519-sha256" in trace
    if not accepted:
        assert ssh.returncode != 0 and not wire
        assert (b"Host key verification failed" if pin != "known" else b"Permission denied") in trace
        return
    assert ssh.returncode == 0 and b"using \"publickey\"" in trace and len(wire) <= 8192
    response = ctx.decode(wire)
    assert set(response) == {"id", "v", "revision", "context", "result"}
    assert all(response[k] == request[k] for k in ("id", "v", "context", "revision"))
    capacity.validate(response["result"], lab.row, time.time())


if len(sys.argv) == 2:
    reader(sys.argv[1])
    sys.exit(0)

assert os.getuid() == 0 and len(Path("/proc/net/route").read_text().splitlines()) <= 1
assert not ctx.BASE.exists() and not Path(channel.SOCKETS["reader"]).exists()
(ctx.BASE / "contexts").mkdir(parents=True)
pairing.HOST = ROOT / "host.pub"
for name in ("host", "wrong"):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", ROOT / name], check=True)
    (ROOT / ("known" if name == "host" else "mismatch")).write_text(
        "cw-paired-host " + (ROOT / (name + ".pub")).read_text())

# Relocate the two absolute executable paths in test copies only. The Debian
# payload is extracted without installation, symlinks or maintainer scripts.
for source, dest in ((LIB / "ssh-bridge", "shell"), (ROOT / "payload/usr/bin/pvem-workspaces", "worker")):
    text = source.read_text().replace("/usr/bin/pvem-workspaces", "/lab/worker")
    text = text.replace("/usr/lib/pvem-workspaces", str(LIB)).replace("/usr/bin/python3", sys.executable)
    (ROOT / dest).write_text(text)
    (ROOT / dest).chmod(0o755)
for user, shell in (("pvem-reader", "/usr/sbin/nologin"), ("pvem-bridge", "/lab/shell")):
    subprocess.run(["useradd", "-m", "-p", "*", "-s", shell, user], check=True)
Path("/run/sshd").mkdir(exist_ok=True)
(ROOT / "sshd_config").write_text("""HostKey /lab/host
KexAlgorithms mlkem768x25519-sha256
AllowUsers pvem-bridge
AuthenticationMethods publickey
AuthorizedKeysFile /etc/pvem-crescendo/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
DisableForwarding yes
PermitTTY no
PermitUserRC no
PermitUserEnvironment no
UsePAM no
""")
with socket.socket(socket.AF_UNIX) as listener:
    path = channel.SOCKETS["reader"]
    listener.bind(path)
    os.chown(path, pwd.getpwnam("pvem-bridge").pw_uid, -1)
    os.chmod(path, 0o600)
    listener.listen(1)
    listener.settimeout(4)
    for node in NODES:
        lab = Lab(node)
        with patch.object(os, "isatty", return_value=True), contextlib.redirect_stdout(io.StringIO()):
            key = enroll(lab)
        run(lab, key, accepted=False, pin="mismatch")
        run(lab, ROOT / "wrong", accepted=False)
        run(lab, key, accepted=True)
        with patch.object(os, "isatty", return_value=True), contextlib.redirect_stdout(io.StringIO()):
            pairing.manage("revoke", lab.key, lab.device)
        run(lab, key, accepted=False)
        print(node, "hybrid SSH, pin rejection, unknown key rejection, paired capacity and revocation passed")
