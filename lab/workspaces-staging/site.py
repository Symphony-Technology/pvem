"""Container-only lab fixture. Never install on a site or run on the Mac."""
import os
from pathlib import Path
import pwd
import select
import socket
import subprocess
import sys
import termios
import time

LAB = Path("/lab")
if (not Path("/.dockerenv").is_file() or Path.cwd() != LAB or os.getenv("CW_ISOLATED_LAB") != "1"
        or len(Path("/proc/net/route").read_text().splitlines()) > 1):
    sys.exit("LAB_ISOLATION")

ACTION = sys.argv[1]
WORKER = LAB / "worker/usr/lib/pvem-workspaces"
ADAPTER = LAB / "adapter/usr/lib/pvem-vm-chat"
PYTHON = [sys.executable, "-IB", "/lab/site.py"]
if ACTION == "setup":
    for name in ("worker", "adapter"):
        if subprocess.run(["dpkg-deb", "-x", name + ".deb", name], capture_output=True).returncode:
            sys.exit("LAB_ARCHIVE")
sys.path.insert(0, str(ADAPTER if ACTION == "supervisor" else WORKER))
from crescendo import context as ctx, pairing
from crescendo.context import require

if ACTION == "supervisor":
    from crescendo import vm_chat_site
else:
    from crescendo import channel, enrollment_bundle, session_broker

ARGS = ("inventory", "lab-read", "sessions", "lab-session")
BASE = ctx.BASE
GIB = 1024**3


def account(name):
    user = pwd.getpwnam(name)
    require(user.pw_uid > 0)
    return dict(user=user.pw_uid, group=user.pw_gid, extra_groups=[], umask=0o077)


REASON = "LAB_REFUSED"


def setup():
    global REASON
    REASON = "LAB_IDENTITY"
    port, name = int(sys.argv[2]), ctx.identifier(sys.argv[3])
    require(49152 <= port <= 65535)
    # The pinned fixture image supplies Python under /usr/local. Relocate
    # just the paths in a copy of the package login shell, without a shell
    # interpreter or client-supplied arguments.
    source = (WORKER / "ssh-bridge").read_text()
    source = source.replace("/usr/bin/python3 -I", sys.executable + " -I")
    old = 'os.execve("/usr/bin/pvem-workspaces", ["pvem-workspaces", "bridge", *match.groups()],'
    require(source.count(old) == 1)
    source = source.replace(old, f'os.execve(sys.executable, [sys.executable, "-IB", "{WORKER}/crescendo_cli.py", "bridge", *match.groups()],')
    shell = LAB / "bridge"
    shell.write_text(source)
    shell.chmod(0o755)
    for user in ("pvem-bridge", "pvem-reader", "pvem-session", "pvem-vm-chat", "lab-guest"):
        login = str(shell) if user == "pvem-bridge" else "/usr/sbin/nologin"
        subprocess.run(["useradd", "--system", "--user-group", "--create-home", "-p", "*", "-s", login, user],
                       check=True, capture_output=True)
    broker = account("pvem-session")
    state = session_broker.DATABASE.parent
    state.mkdir(exist_ok=True)
    state.chmod(0o700)
    os.chown(state, broker["user"], broker["group"])
    Path("/var/lib/pvem-vm-chat").chmod(0o700)
    Path("/run/sshd").mkdir(exist_ok=True)
    REASON = "LAB_HOST"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-C", name, "-N", "",
                    "-f", str(pairing.HOST.with_suffix(""))], check=True)
    REASON = "LAB_CONFIG"
    (LAB / "sshd_config").write_text("""HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms mlkem768x25519-sha256
HostKeyAlgorithms ssh-ed25519
PubkeyAcceptedAlgorithms ssh-ed25519
AllowUsers pvem-bridge
AuthenticationMethods publickey
AuthorizedKeysFile /etc/pvem-crescendo/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
DisableForwarding yes
PermitTTY no
PermitUserRC no
PermitUserEnvironment no
UsePAM no
UseDNS no
MaxSessions 1
MaxAuthTries 2
LoginGraceTime 10
LogLevel QUIET
""")
    subprocess.run(["/usr/sbin/sshd", "-t", "-f", "/lab/sshd_config"], check=True)
    REASON = "LAB_POLICY"
    (BASE / "contexts").mkdir()
    base = dict(site=name, node="edge-01", workspace="lab", environment="staging", stack="demo",
                expires=int(time.time()) + 1800, operators=["lab-operator"], provision=None,
                route=dict(kind="lan", provider="lab", host="127.0.0.1", port=port))
    for key, device, grant, controls in [
            ("inventory", "lab-read", "read", {"api": "b"*64}),
            ("sessions", "lab-session", "session", {"session_host": pairing.public(pairing.HOST.read_text())})]:
        row = dict(base, change=key, devices={device: grant}, controls=controls)
        pairing.save(BASE / "contexts" / (key + ".json"), ctx.encode(row), 0o644)
    pairing.save(BASE / "authorized_keys", b"", 0o644)


def operator():
    # Keep public proofs out of terminal scrollback. The stock bundle manager
    # reads a second, independent confirmation after signature verification.
    attrs = termios.tcgetattr(0)
    hidden = termios.tcgetattr(0)
    hidden[3] &= ~termios.ECHO
    try:
        if ACTION == "approve":
            termios.tcsetattr(0, termios.TCSANOW, hidden)
        enrollment_bundle.manage(ACTION, *ARGS)
    finally:
        termios.tcsetattr(0, termios.TCSANOW, attrs)
    if ACTION == "approve":
        row = ctx.context("sessions")
        revision = ctx.digest(row)
        marker, public = pairing.enrolled_key("sessions", "lab-session", revision)
        policy = dict(context="sessions", revision=revision, device="lab-session", enrollment=marker,
                      device_fingerprint=pairing.fingerprint(public), template=191,
                      providers=["claude", "codex"], guest_sha256="a"*64)
        pairing.save(BASE / "vm-chat.json", ctx.encode(policy), 0o644)


def status():
    row = ctx.context("inventory")
    grants = []
    for key, device in zip(ARGS[::2], ARGS[1::2]):
        try:
            pairing.current(key, device, ctx.digest(ctx.context(key)))
            grants.append(key)
        except ValueError:
            pass
    pending = BASE / "pending" / ctx.digest(ARGS[:2])
    print("Site", row["site"], "· Host", pairing.fingerprint(pairing.HOST.read_text()))
    print("Active grants", ", ".join(grants) or "none", "· Invitation record", "present" if pending.exists() else "none")
    print("Synthetic requests served", Path("/run/count").read_text())


class Proxmox:
    policy_digest = "b"*64

    def get(self, path):
        row = ctx.context("inventory")
        node = row["node"]
        return {
            "/cluster/status": [dict(type="cluster", name=row["site"], quorate=1),
                                dict(type="node", name=node, online=1)],
            "/cluster/resources?type=node": [dict(node=node, cpu=0.125, maxcpu=8, mem=6*GIB,
                                                  maxmem=32*GIB, uptime=3600)],
            "/cluster/resources?type=vm": [dict(node=node, vmid=101, status="running"),
                                            dict(node=node, vmid=102, status="stopped")],
            "/nodes/edge-01/status": dict(cpu=0.125, cpuinfo=dict(cpus=8), memory=dict(used=6*GIB, total=32*GIB)),
            "/nodes/edge-01/storage": [dict(active=1, enabled=1, storage="lab", shared=0, total=256*GIB,
                                              used=64*GIB, avail=192*GIB)],
        }[path]


def guest():
    require(os.getuid() == pwd.getpwnam("lab-guest").pw_uid)
    # No provider, model, login, tool, shell or command parser. Never echo
    # the supplied message. Only a bounded counter appears in the response.
    for turn in range(1, 101):
        raw = sys.stdin.buffer.readline(4097)
        if not raw:
            return
        require(len(raw) <= 4096 and raw.endswith(b"\n"))
        msg = ctx.decode(raw)
        require(set(msg) == {"v","id","text"} and msg["v"] == 1)
        del msg["text"], raw
        print(ctx.encode(dict(msg, event="accepted")).decode(), flush=True)
        print(ctx.encode(dict(msg, event="assistant",
                              text=f"Staging lab response {turn}. No AI provider or real VM was used.")).decode(), flush=True)


def synthetic(req, policy, row, control, stopping):
    worker, peer = socket.socketpair()
    with worker, peer:
        socket.send_fds(control, [b"stream"], [worker.fileno()])
        worker.close()
        peer.sendall(ctx.encode(dict(v=1, event="ready", provider=req["provider"])) + b"\n")
        proc = subprocess.Popen([*PYTHON, "guest"], stdin=peer, stdout=peer, **account("lab-guest"))
        peer.close()
        try:
            while not stopping() and proc.poll() is None:
                if select.select([control], [], [], 0.2)[0]:
                    data = control.recv(4097)
                    if not data or data == b"stop" or vm_chat_site.matches_end(data, req, policy):
                        break
        finally:
            if proc.poll() is None:
                proc.terminate()
            proc.wait(timeout=3)


def supervisor():
    fd = int(sys.argv[2])
    os.dup2(fd, 3)
    if fd != 3:
        os.close(fd)
    os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS="1")
    sys.argv = [vm_chat_site.__file__]
    vm_chat_site.lifecycle = synthetic
    vm_chat_site.main()


def listen(path, owner, mode):
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(path))
    os.chown(path, owner, account("pvem-session")["group"])
    os.chmod(path, mode)
    sock.listen(4)
    return sock


def serve():
    adapter = listen(session_broker.VM_SOCKET, 0, 0o660)
    fd = adapter.fileno()
    proc = subprocess.Popen([*PYTHON, "supervisor", str(fd)], pass_fds=(fd,))
    adapter.close()
    uid = account("pvem-bridge")["user"]
    sockets = {listen(channel.SOCKETS[k], uid, 0o600): k for k in ("reader", "session")}
    count = 0
    Path("/run/count").write_text("0")
    while proc.poll() is None:
        for sock in select.select(list(sockets), [], [], 1)[0]:
            role = sockets[sock]
            with sock.accept()[0] as conn:
                try:
                    result = subprocess.run([*PYTHON, role], stdin=conn, timeout=12, **account(channel.USERS[role]))
                    count += result.returncode == 0
                    Path("/run/count").write_text(str(count))
                except subprocess.TimeoutExpired:
                    pass


def main():
    if ACTION == "setup":
        setup()
    elif ACTION in ("invite", "approve", "revoke"):
        operator()
    elif ACTION in ("revoke-read", "revoke-session"):
        offset = 0 if ACTION == "revoke-read" else 2
        pairing.manage("revoke", *ARGS[offset:offset+2])
    elif ACTION == "status":
        status()
    elif ACTION == "serve":
        serve()
    elif ACTION == "supervisor":
        supervisor()
    elif ACTION == "guest":
        guest()
    else:
        require(ACTION in ("reader", "session"))
        channel.pve.Reader = Proxmox
        channel.serve(ACTION)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(REASON)
