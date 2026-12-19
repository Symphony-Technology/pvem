"""Optional site supervisor. The privileged process never handles a broker socket or prompt."""
import fcntl
import grp
import ipaddress
import os
from pathlib import Path
import pwd
import select
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import time
from contextlib import closing

if __name__ == "__main__":
    sys.path[:0] = [str(Path(__file__).resolve().parents[1]), "/usr/lib/pve-maint"]

from crescendo import context as ctx, vm_chat
from crescendo.context import require

SOCKET = Path("/run/pvem-vm-chat.sock")
STATE = Path("/var/lib/pvem-vm-chat")
GUEST = "/usr/local/libexec/pvem-vm-chat.py"


class Revoked(Exception):
    """A known stop condition, including site shutdown or maximum lifetime."""


def reserve(db, req):
    """Fence uncertain creation across crashes. Never infer cleanup from a dead process."""
    db.execute("""CREATE TABLE IF NOT EXISTS launches (
                   sid TEXT PRIMARY KEY, request TEXT UNIQUE, scope TEXT, ended INTEGER)""")
    with db:
        require(not db.execute("SELECT 1 FROM launches WHERE ended=0").fetchone())
        db.execute("INSERT INTO launches VALUES(?,?,?,0)", (
            req["session_id"], req["id"], ctx.digest({k: req[k] for k in (*vm_chat.SCOPE, "provider")})))


def key(provider):
    require(provider in ("claude", "codex"))
    return str(ctx.BASE / ("vm-chat-" + provider))


def authorized_keys(policy, node):
    require(policy["providers"] and len(set(policy["providers"])) == len(policy["providers"]))
    lines = []
    for provider in policy["providers"]:
        path = key(provider)
        public = ctx.ed25519_public(ctx.protected_bytes(Path(path + ".pub"), 4096).decode("ascii"))
        st = Path(path).lstat()
        require(st.st_uid == 0 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o077)
        command = f"/usr/bin/python3 -I -B {GUEST} {provider}"
        lines.append(f'restrict,from="{ipaddress.IPv4Address(node.ip)}",command="{command}" {public}\n')
    require(len({line.split()[-1] for line in lines}) == len(lines))
    return "".join(lines)


def verify_guest(vm, policy, expected):
    # Constant read-only checks on the disposable image. Never pass a request to the guest agent.
    script = ("set -eu; test ! -s /etc/ssh/authorized_keys/pvembridge; "
              "test -d /var/empty/pvem-chat; "
              f"/usr/bin/sha256sum {GUEST}; /usr/bin/cat /etc/ssh/authorized_keys/ai")
    data = vm.env.gmust(vm.vmid, script, "verify paired guest")
    require(data == policy["guest_sha256"] + "  " + GUEST + "\n" + expected)
    require(vm.kh == f"/run/pvem-ai-{vm.vmid}.known_hosts")
    raw = ctx.protected_bytes(Path(vm.kh), 4096).decode("ascii")
    parts = raw.strip().split()
    require(len(raw.splitlines()) == 1 and parts[0] == "pvem-ai")
    ctx.ed25519_public(" ".join(parts[1:]))


def connect(vm, provider, channel):
    ip = ipaddress.IPv4Address(vm.ip)
    require(not (ip.is_unspecified or ip.is_loopback or ip.is_multicast))
    # No remote argv. Only the image's forced command for this one provider can run.
    argv = ["/usr/bin/ssh", "-F", "/dev/null", "-T", "-e", "none", "-i", key(provider),
            "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none", "-oClearAllForwardings=yes",
            "-oHostKeyAlias=pvem-ai", "-oStrictHostKeyChecking=yes", "-oGlobalKnownHostsFile=/dev/null",
            "-oHostKeyAlgorithms=ssh-ed25519", "-oUpdateHostKeys=no", "-oUserKnownHostsFile=" + vm.kh,
            "-oConnectTimeout=10", "-oConnectionAttempts=1", "ai@" + str(ip)]
    return subprocess.Popen(argv, stdin=channel, stdout=channel, stderr=subprocess.DEVNULL,
                            env={"PATH": "/usr/bin:/bin", "LANG": "C"})


def matches_end(raw, start, policy):
    # A malformed, stale or unrelated frame must not unwind the owner loop.
    try:
        require(len(raw) <= 4096)
        end = ctx.decode(raw)
        vm_chat.validate(end)
        require(end["op"] == "end" and end["id"] != start["id"])
        require(all(end[k] == start[k] for k in (*vm_chat.SCOPE, "session_id", "provider")))
        return vm_chat.authorize(end)[0] == policy
    except Exception:
        return False


def chat(vm, req, policy, control, deadline, stopping):
    def active():
        try:
            require(not stopping() and time.monotonic() < deadline)
            require(vm_chat.authorize(req)[0] == policy)
        except Exception:
            raise Revoked from None

    expected = authorized_keys(policy, vm.env.node)
    active()
    vm_chat.validate(req)
    vm.open()
    active()
    verify_guest(vm, policy, expected)
    active()
    server, client = socket.socketpair()
    with server, client:
        proc = connect(vm, req["provider"], server)
        try:
            server.close()
            active()
            socket.send_fds(control, [b"stream"], [client.fileno()])
            client.close()
            while proc.poll() is None:
                active()
                if select.select([control], [], [], 1)[0]:
                    raw = control.recv(4097)
                    if not raw or raw == b"stop" or matches_end(raw, req, policy):
                        break
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)


def local_policy_allows(provider):
    """A remote request never exceeds the site's own pvem policy. Checked before the launch is
    reserved, so a refusal leaves no fenced launch behind. An unsafe or invalid policy refuses."""
    import pvem_policy
    try:
        eff, _ = pvem_policy.load()
        pvem_policy.require_member(eff, "ai_sandbox", "tools", provider, "a Crescendo paired chat")
    except pvem_policy.PolicyError:
        require(False)


def lifecycle(req, policy, row, control, stopping):
    import pvem_ai as ai

    conf = ai.load_conf(row["node"])
    env = ai.Env(conf)
    require(env.node.local and env.cluster.local == env.node.name == row["node"])
    require(env.cluster.name == row["site"] and env.template == policy["template"])
    require(type(conf["max_session_hours"]) is int and conf["max_session_hours"] > 0)
    record = ctx.decode(ai.hosts.image_path(conf).read_bytes())
    require(record["verified"] is True and record["template"] == env.template and record["node"] == env.node.name)
    require(ai.image_state(conf) == "ready")
    deadline = time.monotonic() + min(row["expires"] - time.time(), conf["max_session_hours"] * 3600)
    vm = ai.SessionVM(env, "paired text chat")
    try:
        chat(vm, req, policy, control, deadline, stopping)
    except Revoked:
        pass
    finally:
        # SessionVM checks the local VM name and slot ownership even after a partial open.
        slot = vm.vmid
        vm.close()
        if slot is not None:
            require(ai.image_ready(conf) and ai.vm_conf_path(slot) is None)


def supervise(control, db, stopping):
    while not stopping():
        if not select.select([control], [], [], 1)[0]:
            continue
        raw = control.recv(4097)
        if not raw:
            return
        if raw == b"stop":  # Late close while destruction was already underway.
            continue
        require(len(raw) <= 4096)
        req = ctx.decode(raw)
        require(req["op"] == "start")
        vm_chat.validate(req)
        policy, row = vm_chat.authorize(req)
        local_policy_allows(req["provider"])
        reserve(db, req)
        control.sendall(b"reserved")
        lifecycle(req, policy, row, control, stopping)
        with db:
            db.execute("UPDATE launches SET ended=1 WHERE sid=?", (req["session_id"],))
        control.sendall(b"ended")


def listener():
    require(os.environ["LISTEN_PID"] == str(os.getpid()) and os.environ["LISTEN_FDS"] == "1")
    sock = socket.socket(fileno=3)
    require(sock.family == socket.AF_UNIX and sock.type == socket.SOCK_STREAM)
    require(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) and sock.getsockname() == str(SOCKET))
    st = SOCKET.lstat()
    require(stat.S_ISSOCK(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o660)
    require(st.st_uid == 0 and st.st_gid == grp.getgrnam("pvem-session").gr_gid)
    return sock


def worker(sock, control):
    user = pwd.getpwnam("pvem-vm-chat")
    require(user.pw_uid > 0 and user.pw_gid > 0 and user.pw_uid != pwd.getpwnam("pvem-session").pw_uid)
    os.setgroups([])
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)
    require(os.getresuid() == (user.pw_uid,) * 3 and not os.getgroups())
    os.environ.clear()
    vm_chat.Endpoint(control).run(sock)


def main():
    require(len(sys.argv) == 1 and os.getuid() == os.geteuid() == 0)
    os.umask(0o077)
    st = STATE.lstat()
    require(st.st_uid == 0 and stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode) == 0o700)
    sock = listener()
    parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    pid = os.fork()
    if pid == 0:
        parent.close()
        try:
            worker(sock, child)
        finally:
            os._exit(1)
    sock.close()
    child.close()
    stopping = False

    def shutdown(*_):
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    try:
        with parent, (STATE / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with closing(sqlite3.connect(STATE / "launches.db", timeout=1)) as db:
                supervise(parent, db, lambda: stopping)
    finally:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit(1)
