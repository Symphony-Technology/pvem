"""Validate and publish the dedicated SSH configuration. Never edit host sshd."""
import hashlib
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile

if __name__ == "__main__":
    # systemd startup preflight. Recheck the reviewed contexts and current
    # local interface before the daemon can bind, including after a reboot.
    try:
        sys.path.insert(0, "/usr/lib/pvem-workspaces")
        from crescendo import site_setup
        site_setup.ready()
    except Exception:
        sys.exit("Crescendo SSH setup is invalid. Review the site with pvem setup crescendo.")
    sys.exit(0)

from . import context as ctx, direct_pair, pairing

SSHD = "/usr/sbin/sshd"
SHELL = Path("/usr/lib/pvem-workspaces/ssh-bridge")
SHELL_SHA256 = "3d334888f87eff49a4527904b1bf7db36d4161a0a5850ee486956699c00bbb06"
USER = "pvem-bridge"
CONFIG_ERROR = "Review /etc/pvem-crescendo/sshd_config and its permissions. Setup never replaces an existing file."
KEY_LINE = re.compile(re.escape(pairing.PREFIX) + ctx.IDENT + " " + ctx.IDENT +
                      r' [a-f0-9]{32}" (ssh-ed25519 [A-Za-z0-9+/]{68}) [a-f0-9]{64}')


class SSHError(RuntimeError):
    """Safe to display at the local console."""


def _policy(bind, port):
    try:
        ctx.require(type(bind) is str and type(port) is int and 1024 <= port <= 65535
                    and port != direct_pair.PORT)
        direct_pair._address(bind, mesh=True, lab=False)
    except ValueError:
        raise SSHError("Choose a private IPv4 and a dedicated SSH port from 1024 to 65535 except 9443.") from None
    # Debian PAM performs account checks for the locked sysusers account.
    # Only a public key may authenticate. Each restricted key supplies the
    # command and the pinned account shell rejects every other invocation.
    return f"""AddressFamily inet
Port {port}
ListenAddress {bind}
PidFile /run/pvem-crescendo-ssh.pid
HostKey {pairing.HOST.with_suffix("")}
HostKeyAlgorithms ssh-ed25519
PubkeyAcceptedAlgorithms ssh-ed25519
KexAlgorithms mlkem768x25519-sha256
AllowUsers {USER}
UsePAM yes
AuthenticationMethods publickey
PubkeyAuthentication yes
AuthorizedKeysFile {ctx.BASE}/authorized_keys
StrictModes yes
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
HostbasedAuthentication no
PermitEmptyPasswords no
DisableForwarding yes
AllowTcpForwarding no
AllowAgentForwarding no
AllowStreamLocalForwarding no
X11Forwarding no
PermitTunnel no
PermitTTY no
PermitUserRC no
PermitUserEnvironment no
PrintMotd no
UseDNS no
MaxSessions 1
MaxAuthTries 2
LoginGraceTime 10
LogLevel ERROR
""".encode("ascii")


def _bridge():
    try:
        account = pwd.getpwnam(USER)
        ctx.require(account.pw_name == USER and account.pw_uid > 0 and account.pw_gid > 0
                    and account.pw_dir == "/nonexistent" and account.pw_shell == str(SHELL))
        body = ctx.protected_bytes(SHELL, 4096)
        mode = SHELL.stat().st_mode
        ctx.require(hashlib.sha256(body).hexdigest() == SHELL_SHA256 and mode & 0o005 == 0o005
                    and not mode & (stat.S_ISUID | stat.S_ISGID))
    except (KeyError, OSError, ValueError):
        raise SSHError("Check the pvem-bridge system account and the packaged ssh-bridge login shell.") from None
    try:
        path = ctx.BASE / "authorized_keys"
        data = ctx.protected_bytes(path, 1048576).decode("ascii")
        ctx.require(path.stat().st_mode & 0o004)
        if not data:
            return
        marker = False
        for line in data.removesuffix("\n").split("\n"):
            if ctx.SCOPE_LINE.fullmatch(line):
                ctx.require(not marker)
                marker = True
                continue
            match = KEY_LINE.fullmatch(line)
            ctx.require(match)
            ctx.ed25519_public(match[1])
    except (OSError, ValueError):
        raise SSHError("Check the protected Crescendo authorized_keys file. Only restricted bridge entries are allowed.") from None


def _verify(path, policy):
    # Only OpenSSH handles the host private key. Never relay diagnostics,
    # which may include paths, key data or site-specific configuration.
    try:
        for flag in ("-t", "-T"):
            result = subprocess.run([SSHD, flag, "-f", str(path)], check=True, timeout=5,
                                    env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        effective = {}
        for line in result.stdout.decode("ascii").splitlines():
            name, _, value = line.partition(" ")
            effective.setdefault(name.lower(), []).append(value)
        required = {name.lower(): value for name, value in
                    (line.split(" ", 1) for line in policy.decode("ascii").splitlines())}
        required["listenaddress"] += ":" + required["port"]
        # A global ForceCommand would override the per-key device binding.
        required.update(forcecommand="none", authorizedkeyscommand="none", trustedusercakeys="none",
                        authorizedprincipalscommand="none", hostkeyagent="none")
        ctx.require(all(effective.get(name) == [value] for name, value in required.items()))
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SSHError("Check OpenSSH server availability, its runtime directory, Ed25519 host key and "
                       "mlkem768x25519-sha256 support. Dedicated SSH policy validation failed.") from None


def _validate(bind, port, create):
    if os.geteuid() != 0:
        raise SSHError("Run the Crescendo SSH configuration check as root.")
    policy = _policy(bind, port)
    _bridge()
    target = ctx.BASE / "sshd_config"
    try:
        try:
            target.lstat()
        except FileNotFoundError:
            if not create:
                raise SSHError("Run pvem setup crescendo to configure dedicated SSH.") from None
        else:
            ctx.require(ctx.protected_bytes(target, 4096) == policy)
            _verify(target, policy)
            ctx.require(ctx.protected_bytes(target, 4096) == policy)
            return

        # Publish complete, checked bytes, atomically and without replacing
        # a file that appeared while sshd was checking the temporary copy.
        with tempfile.TemporaryDirectory(dir=ctx.BASE, prefix=".ssh-") as tmp:
            staged = Path(tmp) / "sshd_config"
            with staged.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(policy)
                stream.flush()
                os.fsync(stream.fileno())
                info = os.fstat(stream.fileno())
            _verify(staged, policy)
            os.link(staged, target, follow_symlinks=False)
            try:
                staged.unlink()
                ctx.require(ctx.protected_bytes(target, 4096) == policy)
                directory = os.open(ctx.BASE, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            except BaseException:
                if os.path.samestat(info, target.lstat()):
                    target.unlink()
                raise
    except (OSError, ValueError):
        raise SSHError(CONFIG_ERROR) from None


def configure(bind: str, port: int) -> None:
    _validate(bind, port, True)


def check(bind: str, port: int) -> None:
    _validate(bind, port, False)
