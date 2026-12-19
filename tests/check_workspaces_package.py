"""Disposable Linux package acceptance only. No SSH, real keys, VM or systemd activation."""
import base64
import configparser
import os
import pwd
import socket
import stat
import select
from contextlib import contextmanager
import subprocess
import sys
import time
import uuid
from pathlib import Path

LAB = Path("/lab")
PAYLOAD = LAB / "payload"
LIB = PAYLOAD / "usr/lib/pvem-workspaces"
if (not Path("/.dockerenv").exists() or Path.cwd() != LAB or not LIB.is_dir()
        or os.environ.get("PVEM_DISPOSABLE_PACKAGE_TEST") != "1" or os.getuid() != 0
        or len(Path("/proc/net/route").read_text().splitlines()) > 1):
    sys.exit("Requires a disposable network-disabled Linux package test")
if sys.argv[1:2] == ["supervisor"]:
    sys.path.insert(0, str(LAB / "site/usr/lib/pvem-vm-chat"))
    from crescendo import context as ctx, vm_chat_site
else:
    sys.path.insert(0, str(LIB))
    from crescendo import channel, context as ctx, pairing, session_broker as broker


def unit(name, section, root=PAYLOAD):
    config = configparser.ConfigParser(interpolation=None, strict=True)
    config.read(root / "usr/lib/systemd/system" / name)
    return config[section]


def check_units():
    listener = unit("pvem-session.socket", "Socket")
    assert listener["ListenStream"] == channel.SOCKETS["session"]
    assert listener["SocketUser"] == channel.USERS["bridge"]
    assert listener["SocketMode"] == "0600" and listener["Accept"] == "yes"
    service = unit("pvem-session@.service", "Service")
    assert service["ExecStart"] == "/usr/bin/pvem-workspaces serve session"
    assert service["User"] == service["Group"] == channel.USERS["session"] == "pvem-session"
    assert service["StandardInput"] == "socket" and service["StandardOutput"] == service["StandardError"] == "null"
    assert service["RestrictAddressFamilies"] == "AF_UNIX" and service["PrivateNetwork"] == "yes"
    assert service["NoNewPrivileges"] == "yes" and service["CapabilityBoundingSet"] == ""
    assert service["ProtectSystem"] == "strict" and service["ProtectHome"] == "yes"
    assert service["LimitCORE"] == "0" and service["UMask"] == "0077"
    assert not any("credential" in key.lower() for key in service)
    assert service["StateDirectoryMode"] == "0700"
    assert broker.DATABASE == Path("/var/lib") / service["StateDirectory"] / "broker.db"
    assert not list(PAYLOAD.rglob("*.wants/*"))
    users = (PAYLOAD / "usr/lib/sysusers.d/pvem-workspaces.conf").read_text().splitlines()
    assert sum(line.startswith("u pvem-session ") and line.endswith(" /nonexistent /usr/sbin/nologin")
               for line in users) == 1


def public(index):
    raw = b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + bytes([index]) * 32
    return "ssh-ed25519 " + base64.b64encode(raw).decode()


def setup():
    # All filesystem and UID changes are confined to the disposable image.
    for path in (ctx.BASE, pairing.HOST, broker.DATABASE.parent):
        assert not path.exists(), f"Pre-existing fixture path: {path}"
    for role in ("bridge", "session"):
        subprocess.run(["useradd", "--system", "--user-group", "--no-create-home",
                        "--shell", "/usr/sbin/nologin", channel.USERS[role]], check=True)
    account = pwd.getpwnam(channel.USERS["session"])
    broker.DATABASE.parent.mkdir(mode=0o700)
    os.chown(broker.DATABASE.parent, account.pw_uid, account.pw_gid)
    pairing.HOST.parent.mkdir(exist_ok=True)
    pairing.HOST.write_text(public(1) + "\n")
    (ctx.BASE / "contexts").mkdir(parents=True)
    row = dict(site="lab", node="edge", workspace="fixture", environment="test", stack="example",
               change="offline", expires=int(time.time()) + 300, operators=["human"],
               route=dict(kind="lan", provider="lab", host="worker.example.invalid", port=22),
               devices={"mac": "session"}, provision=None, controls={"session_host": public(1)})
    (ctx.BASE / "contexts/lab.json").write_bytes(ctx.encode(row))
    marker = "a" * 32
    record = pairing.binding("lab", "mac") + marker + '" ' + public(2) + " " + ctx.digest(row) + "\n"
    (ctx.BASE / "authorized_keys").write_text(record)
    return marker, ctx.digest(row)


def process(role, *args, stdin, stdout):
    user = pwd.getpwnam(channel.USERS[role])
    return subprocess.Popen([sys.executable, "-IB", LIB / "crescendo_cli.py", *args],
                            user=user.pw_uid, group=user.pw_gid, extra_groups=[], umask=0o077,
                            stdin=stdin, stdout=stdout, stderr=subprocess.DEVNULL)


def listener(path, role):
    user = pwd.getpwnam(channel.USERS[role])
    sock = socket.socket(socket.AF_UNIX)
    sock.bind(str(path))
    os.chown(path, user.pw_uid if role == "bridge" else 0, user.pw_gid)
    os.chmod(path, 0o600 if role == "bridge" else 0o660)
    sock.listen(1)
    sock.settimeout(5)
    return sock


def check_manifests():
    roots = (PAYLOAD, LAB / "site", LAB / "maintenance")
    worker, site, maintenance = [
        {p.relative_to(root) for p in root.rglob("*") if p.is_file() or p.is_symlink()} for root in roots]
    assert worker and site and maintenance
    assert not (worker & site or worker & maintenance or site & maintenance)
    assert not any(p.name.startswith("vm_chat") for p in worker)
    assert not any(p.name in ("session_broker.py", "authorized_keys", "vm-chat.json") for p in site)
    assert not any(p.name == "vm-chat.json" or p.suffix in (".db", ".token") for p in worker)
    assert (PAYLOAD / "usr/bin/pvem-workspaces-enroll").is_file()
    assert (LIB / "crescendo/enrollment_bundle.py").is_file()
    for base in (LIB, LAB / "site/usr/lib/pvem-vm-chat"):
        for source in (base / "crescendo").glob("*.py"):
            assert source.read_bytes() == (LAB / "crescendo" / source.name).read_bytes()
    enrollment = subprocess.run([sys.executable, "-IB", PAYLOAD / "usr/bin/pvem-workspaces-enroll",
                                 "invite", "inventory", "reader", "sessions", "client"],
                                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
    assert enrollment.returncode == 1 and not enrollment.stdout and b"Bundle operation failed" in enrollment.stderr
    assert not (LAB / "site/usr/lib/pve-maint").exists()
    print("PASS no path overlap between Workspaces, VM chat and maintenance manifests",
          len(worker), len(site), len(maintenance), flush=True)


def check_site():
    root = LAB / "site"
    sock = unit("pvem-vm-chat.socket", "Socket", root)
    assert sock["ListenStream"] == str(broker.VM_SOCKET) and sock["Accept"] == "no"
    assert sock["SocketUser"] == "root" and sock["SocketGroup"] == "pvem-session"
    assert sock["SocketMode"] == "0660"
    svc = unit("pvem-vm-chat.service", "Service", root)
    assert svc["ExecStart"] == "/usr/bin/python3 -I -B /usr/lib/pvem-vm-chat/crescendo/vm_chat_site.py"
    assert svc["User"] == "root" and svc["Restart"] == "no" and svc["KillMode"] == "mixed"
    assert svc["StandardInput"] == svc["StandardOutput"] == svc["StandardError"] == "null"
    assert svc["StateDirectoryMode"] == "0700" and svc["TimeoutStopSec"] == "25min"
    assert svc["UMask"] == "0077" and svc["LimitCORE"] == "0"
    users = (root / "usr/lib/sysusers.d/pvem-vm-chat.conf").read_text()
    assert "u pvem-vm-chat " in users and users.strip().endswith("/usr/sbin/nologin")
    assert not list(root.rglob("*.wants/*"))


def fake_lifecycle(req, policy, row, control, stopping):
    """Only the VM lifecycle is substituted. No SSH command or provider is available."""
    guest, channel_fd = socket.socketpair()
    with guest, channel_fd:
        socket.send_fds(control, [b"stream"], [channel_fd.fileno()])
        channel_fd.close()
        guest.sendall(ctx.encode(dict(v=1, event="ready", provider=req["provider"])) + b"\n")
        with guest.makefile("rb") as stream:
            line = ctx.decode(stream.readline(4097))
        assert set(line) == {"v", "id", "text"} and line["text"] == "Synthetic prompt"
        guest.sendall(ctx.encode(dict(v=1, event="accepted", id=line["id"])) + b"\n")
        guest.sendall(ctx.encode(dict(v=1, event="assistant", id=line["id"], text="Synthetic display")) + b"\n")
        while not stopping():
            if select.select([control], [], [], 0.1)[0]:
                assert vm_chat_site.matches_end(control.recv(4097), req, policy)
                return


@contextmanager
def supervisor(sock, marker, revision):
    subprocess.run(["useradd", "--system", "--user-group", "--no-create-home",
                    "--shell", "/usr/sbin/nologin", "pvem-vm-chat"], check=True)
    Path("/var/lib/pvem-vm-chat").mkdir(mode=0o700)
    policy = dict(context="lab", revision=revision, device="mac", enrollment=marker,
                  device_fingerprint=pairing.fingerprint(public(2)),
                  template=111, providers=["claude"], guest_sha256="a"*64)
    (ctx.BASE / "vm-chat.json").write_bytes(ctx.encode(policy))
    with subprocess.Popen([sys.executable, "-IB", __file__, "supervisor", str(sock.fileno())],
                          pass_fds=(sock.fileno(),), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL) as proc:
        try:
            yield
        finally:
            proc.terminate()
            assert proc.wait(timeout=6) == 0


def check():
    check_units()
    check_manifests()
    check_site()
    marker, revision = setup()
    with (listener(channel.SOCKETS["session"], "bridge") as inbound,
          listener(broker.VM_SOCKET, "session") as adapter, supervisor(adapter, marker, revision)):
        def call(op, **args):
            req = dict(v=1, context="lab", revision=revision, id=str(uuid.uuid4()), method="session." + op,
                       args=dict(issued_at=int(time.time()), **args))
            with process("bridge", "bridge", "lab", "mac", marker,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE) as client:
                client.stdin.write(ctx.encode(req) + b"\n")
                client.stdin.close()
                conn, _ = inbound.accept()
                # Emulate systemd's Accept=yes and StandardInput=socket. No stdout reply path.
                with conn, process("session", "serve", "session", stdin=conn, stdout=subprocess.DEVNULL) as worker:
                    assert worker.wait(timeout=5) == 0
                assert client.wait(timeout=5) == 0
                response = channel.read(client.stdout, 8192)
                assert client.stdout.read(1) == b"" and response["id"] == req["id"]
                return response["result"]

        assert call("list") == {"sessions": []}
        sid = call("start", provider="claude", confirm=True)["session"]["session_id"]
        for _ in range(5):
            if call("watch", session_id=sid)["session"]["state"] == "ready":
                break
        else:
            raise AssertionError("Synthetic guest did not reach ready")
        lease = call("claim", session_id=sid)["lease"]
        assert call("send", session_id=sid, lease=lease, text="Synthetic prompt")["session"]["controlled"]
        for _ in range(5):
            if call("watch", session_id=sid)["text"] == "Synthetic display":
                break
        else:
            raise AssertionError("Synthetic guest response did not reach the bridge")
        released = call("release", session_id=sid, lease=lease)["session"]
        assert released == dict(session_id=sid, provider="claude", controlled=False, state="ready")
        assert call("list")["sessions"] == [released]
        assert call("watch", session_id=sid)["text"] == "Synthetic display"
        end_lease = call("claim", session_id=sid)["lease"]
        assert end_lease != lease
        finished = call("end", session_id=sid, lease=end_lease, confirm=True)["session"]
        assert finished == dict(released, state="ended")
        assert call("list")["sessions"] == [finished]
        assert call("watch", session_id=sid) == dict(session=finished, text="")
        assert stat.S_IMODE(broker.DATABASE.stat().st_mode) == 0o600
        assert all(value not in broker.DATABASE.read_bytes() for value in
                   (lease.encode(), end_lease.encode(), b"Synthetic prompt", b"Synthetic display"))
        print("PASS packaged bridge, accepted fd 0, broker UID, adapter peer, seven methods and private state")


if __name__ == "__main__":
    if sys.argv[1:2] == ["supervisor"]:
        fd = int(sys.argv[2])
        os.dup2(fd, 3)
        if fd != 3:
            os.close(fd)
        os.environ.update(LISTEN_PID=str(os.getpid()), LISTEN_FDS="1")
        sys.argv = [vm_chat_site.__file__]
        vm_chat_site.lifecycle = fake_lifecycle
        vm_chat_site.main()
    else:
        check()
