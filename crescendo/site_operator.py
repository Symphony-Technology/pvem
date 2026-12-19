"""Package-only provisioning and root checks for paired-session attribution."""
import grp
import os
import pwd
import re
import stat
import subprocess
import sys

if __name__ == "__main__":
    sys.path.insert(0, "/usr/lib/pvem-workspaces")
from crescendo import context as ctx

ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
SYSUSERS = "/usr/bin/systemd-sysusers"
ERROR = ("Check the pvem-cw-operator system account, private group and package identity record. "
         "Resolve any name conflict before reconfiguring pve-maint.")


def _locked():
    # Never read a password hash. Only the privileged package and setup paths
    # need the status check, including the dedicated sshd startup preflight.
    result = subprocess.run(["/usr/bin/passwd", "-S", ctx.SESSION_OPERATOR], env=ENV,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=5, check=True)
    ctx.require(result.stdout.split()[:2] == [ctx.SESSION_OPERATOR.encode(), b"L"])


def check():
    ctx.check_session_operator()
    _locked()


def _declaration():
    result = subprocess.run([SYSUSERS, "--version"], env=ENV, stdin=subprocess.DEVNULL,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=5, check=True)
    match = re.match(rb"systemd ([0-9]+)\b", result.stdout)
    ctx.require(match and int(match[1]) >= 252)
    kind = "u!" if int(match[1]) >= 257 else "u"
    return (f'{kind} {ctx.SESSION_OPERATOR} - "{ctx.OPERATOR_DESCRIPTION}" '
            '/nonexistent /usr/sbin/nologin\n').encode("ascii")


def provision():
    """Called only by postinst. Never repair, reuse or modify a foreign account."""
    ctx.require(os.getuid() == os.geteuid() == 0)
    path = ctx.OPERATOR_RECORD
    for parent in path.parent.parents:
        st = parent.lstat()
        ctx.require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022 and st.st_mode & 1)
    try:
        path.parent.mkdir(mode=0o755)
    except FileExistsError:
        pass
    else:
        path.parent.chmod(0o755)
    st = path.parent.lstat()
    ctx.require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and stat.S_IMODE(st.st_mode) == 0o755)
    try:
        path.lstat()
    except FileNotFoundError:
        pass
    else:
        check()
        return
    # A deleted login can leave an older named grant behind. Do not change
    # the meaning of that saved operator even if NSS now reports it absent.
    session = ctx.BASE / "contexts/sessions.json"
    try:
        session.lstat()
    except FileNotFoundError:
        pass
    else:
        ctx.require(ctx.SESSION_OPERATOR not in ctx.protected(session)["operators"])
    for lookup in (pwd.getpwnam, grp.getgrnam):
        try:
            lookup(ctx.SESSION_OPERATOR)
        except KeyError:
            continue
        raise ValueError(ERROR)
    # Supply a single fixed declaration over stdin so boot-time sysusers
    # cannot create this user independently of the collision checks.
    subprocess.run([SYSUSERS, "-"], input=_declaration(), env=ENV,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30, check=True)
    identity = ctx.operator_identity()
    _locked()
    with path.open("xb") as record:
        record.write(identity)
        record.flush()
        os.fchmod(record.fileno(), 0o644)
        os.fsync(record.fileno())
    check()


if __name__ == "__main__":
    try:
        ctx.require(len(sys.argv) == 1)
        provision()
    except Exception:
        sys.exit(ERROR)
