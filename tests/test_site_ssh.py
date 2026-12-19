"""Offline checks for the dedicated SSH service. No listeners or site identities."""
import base64
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crescendo import context as ctx, pairing, site_ssh as ssh

LAN = ("10.10.5.4", 2222)
MESH = ("100.64.14.3", 65535)
PUBLIC = "ssh-ed25519 " + base64.b64encode(b"\0\0\0\x0bssh-ed25519\0\0\0\x20" + b"A"*32).decode()
ENTRY = pairing.binding("inventory", "mac-read") + "a"*32 + '" ' + PUBLIC + " " + "b"*64 + "\n"


class SiteSSH(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.target = self.root / "sshd_config"
        self.keys = self.root / "authorized_keys"
        self.keys.write_bytes(b"")
        self.keys.chmod(0o644)
        self.shell = self.root / "ssh-bridge"
        shutil.copyfile(ROOT / "packaging/crescendo/ssh-bridge", self.shell)
        self.shell.chmod(0o755)
        self.account = SimpleNamespace(pw_name="pvem-bridge", pw_uid=700, pw_gid=700,
                                       pw_dir="/nonexistent", pw_shell=str(self.shell))

        def protected(path, size):
            # These synthetic files belong to the test user. No site paths.
            self.assertIn(path, (self.target, self.keys, self.shell))
            info = path.lstat()
            ctx.require(stat.S_ISREG(info.st_mode) and not info.st_mode & 0o022
                        and info.st_nlink == 1 and info.st_size <= size)
            return path.read_bytes()

        for obj, name, value in ((ctx, "BASE", self.root), (ctx, "protected_bytes", protected),
                                 (pairing, "HOST", self.root / "ephemeral.pub"), (ssh, "SHELL", self.shell)):
            self.enterContext(patch.object(obj, name, value))
        self.uid = self.enterContext(patch.object(ssh.os, "geteuid", return_value=0))
        self.lookup = self.enterContext(patch.object(ssh.pwd, "getpwnam", return_value=self.account))

    def _effective(self, endpoint=LAN):
        bind, port = endpoint
        return (ssh._policy(*endpoint).replace(f"ListenAddress {bind}".encode(),
                                             f"ListenAddress {bind}:{port}".encode())
                + b"ForceCommand none\nAuthorizedKeysCommand none\nTrustedUserCAKeys none\n"
                  b"AuthorizedPrincipalsCommand none\nHostKeyAgent none\n")

    def test_single_listener_and_repeated_setup(self):
        with patch.object(subprocess, "run", return_value=SimpleNamespace(stdout=self._effective())) as run:
            with self.assertRaises(ssh.SSHError):
                ssh.check(*LAN)
            self.assertFalse(self.target.exists())
            ssh.configure(*LAN)
            self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
            previous = self.target.stat()
            self.keys.write_text(ENTRY)
            self.target.chmod(0o640)
            ssh.configure(*LAN)
            ssh.check(*LAN)
            self.assertEqual(self.target.stat().st_ino, previous.st_ino)
            self.assertEqual(self.keys.read_text(), ENTRY)
            self.assertEqual([args.args[0][1] for args in run.call_args_list], ["-t", "-T"] * 3)
            for call in run.call_args_list:
                cmd = call.args[0]
                self.assertEqual((cmd[0], cmd[2], len(cmd)), ("/usr/sbin/sshd", "-f", 4))
                self.assertTrue(Path(cmd[3]).is_relative_to(self.root))
                self.assertIs(call.kwargs["stderr"], subprocess.DEVNULL)
                self.assertIs(call.kwargs["stdin"], subprocess.DEVNULL)
                self.assertTrue(call.kwargs["check"])
            with self.assertRaises(ssh.SSHError):
                ssh.configure(*MESH)
            self.assertEqual(self.target.read_bytes(), ssh._policy(*LAN))

    def test_single_strict_scope_comment_alongside_restricted_keys(self):
        marker = ctx.SCOPE_PREFIX + "a"*64 + " " + "b"*64
        for line in (marker, marker + " Work_1 dev Test-A"):
            self.keys.write_text(line + "\n" + ENTRY)
            ssh._bridge()
        for invalid in (marker + " Work dev", marker + " ../path dev test",
                        marker + "\n" + marker, marker + " work dev test extra", "# arbitrary"):
            self.keys.write_text(invalid + "\n" + ENTRY)
            with self.assertRaises(ssh.SSHError):
                ssh._bridge()

    def test_scope_enforced_before_validation(self):
        with patch.object(subprocess, "run") as run:
            for endpoint in [("0.0.0.0", 2222), ("127.0.0.1", 2222), ("8.8.8.8", 2222), ("::", 2222),
                             ("site", 2222), ("10.0.0.1\nPort 22", 2222), (1, 2222), (LAN[0], "2222"),
                             (LAN[0], True), (LAN[0], 1023), (LAN[0], 65536), (LAN[0], 9443)]:
                with self.subTest(endpoint=endpoint), self.assertRaises(ssh.SSHError):
                    ssh.configure(*endpoint)
            self.uid.return_value = 501
            with self.assertRaises(ssh.SSHError):
                ssh.configure(*MESH)
            run.assert_not_called()

    def test_dedicated_policy_and_service(self):
        self.assertEqual(ssh.USER, "pvem-bridge")
        for host, port in (LAN, MESH, ("10.1.0.2", 1024)):
            lines = ssh._policy(host, port).decode().splitlines()
            self.assertEqual([s for s in lines if s.startswith("ListenAddress ")], [f"ListenAddress {host}"])
            self.assertTrue(all(not s.startswith(("Include ", "Match ", "Subsystem ", "ForceCommand ")) for s in lines))
            for setting in (f"Port {port}", "AddressFamily inet", "AllowUsers pvem-bridge", "UsePAM yes",
                            "AuthenticationMethods publickey", "PermitRootLogin no", "PasswordAuthentication no",
                            "KbdInteractiveAuthentication no", "DisableForwarding yes", "PermitUserEnvironment no",
                            "PermitTTY no", "PermitUserRC no", "StrictModes yes", "PermitTunnel no",
                            "HostKeyAlgorithms ssh-ed25519", "PubkeyAcceptedAlgorithms ssh-ed25519",
                            "KexAlgorithms mlkem768x25519-sha256", f"AuthorizedKeysFile {self.keys}"):
                self.assertEqual(lines.count(setting), 1, setting)
        unit = (ROOT / "packaging/builtin/pvem-crescendo-ssh.service").read_text()
        self.assertIn("ConditionPathExists=/etc/pvem-crescendo/enabled\n", unit)
        self.assertIn("ExecCondition=/usr/bin/python3 -I -B /usr/lib/pvem-workspaces/pvem_features.py check\n", unit)
        self.assertIn("ExecStartPre=/usr/bin/python3 -I -B /usr/lib/pvem-workspaces/crescendo/site_ssh.py\n", unit)
        self.assertIn("ExecStart=/usr/sbin/sshd -D -e -f /etc/pvem-crescendo/sshd_config\n", unit)
        self.assertNotIn("ssh.service", unit)
        self.assertNotIn("systemctl", unit)

    def test_service_revalidates_site_before_starting(self):
        for failure in (None, ValueError("unsafe diagnostic")):
            ready = Mock(side_effect=failure)
            with patch.object(sys, "path", sys.path.copy()), \
                 patch("crescendo.site_setup", SimpleNamespace(ready=ready), create=True), \
                 patch.object(subprocess, "run") as run, self.assertRaises(SystemExit) as result:
                runpy.run_path(ssh.__file__, run_name="__main__")
            ready.assert_called_once_with()
            run.assert_not_called()
            self.assertEqual(result.exception.code == 0, failure is None)
            self.assertNotIn("unsafe diagnostic", str(result.exception))

    def test_bad_accounts_shell_and_unrestricted_keys(self):
        with patch.object(subprocess, "run") as run:
            for field, value in (("pw_name", "other"), ("pw_uid", 0), ("pw_gid", 0),
                                 ("pw_dir", "/root"), ("pw_shell", "/bin/sh")):
                with patch.object(self.account, field, value), self.assertRaises(ssh.SSHError):
                    ssh.configure(*LAN)
            with patch.object(self.lookup, "side_effect", KeyError("private")), self.assertRaises(ssh.SSHError):
                ssh.configure(*LAN)
            for entry in (PUBLIC, ENTRY.replace("restrict,", ""), ENTRY.replace("pvem-bridge", "other"),
                          ENTRY + "plain", ENTRY.replace("mac-read", "name;"), ENTRY.replace(" ", "\r", 1)):
                self.keys.write_text(entry)
                with self.assertRaises(ssh.SSHError):
                    ssh.configure(*LAN)
            self.keys.write_bytes(b"")
            self.shell.write_text("changed")
            with self.assertRaises(ssh.SSHError):
                ssh.configure(*LAN)
            run.assert_not_called()

    def test_no_replacement_of_untrusted_files(self):
        with patch.object(subprocess, "run") as run:
            self.target.symlink_to(self.keys)
            with self.assertRaises(ssh.SSHError):
                ssh.configure(*LAN)
            self.assertTrue(self.target.is_symlink())
            self.target.unlink()
            for data, mode in ((b"unknown", 0o600), (ssh._policy(*LAN), 0o666)):
                self.target.write_bytes(data)
                self.target.chmod(mode)
                for op in (ssh.check, ssh.configure):
                    with self.assertRaises(ssh.SSHError):
                        op(*LAN)
                self.assertEqual(self.target.read_bytes(), data)
            run.assert_not_called()

    def test_reject_effective_policy_changes_and_private_diagnostics(self):
        good = self._effective()
        for bad in (b"", good + b"ListenAddress 0.0.0.0:2222\n", good + b"AllowUsers root\n",
                    good.replace(b"PasswordAuthentication no", b"PasswordAuthentication yes"),
                    good.replace(b"UsePAM yes", b"UsePAM no"), good.replace(b"mlkem768", b"other"),
                    good.replace(b"ForceCommand none", b"ForceCommand other"),
                    good.replace(b"TrustedUserCAKeys none", b"TrustedUserCAKeys elsewhere")):
            with patch.object(subprocess, "run", return_value=SimpleNamespace(stdout=bad)), self.assertRaises(ssh.SSHError):
                ssh.configure(*LAN)
            self.assertFalse(self.target.exists())
        for error in (FileNotFoundError("private"), subprocess.TimeoutExpired("private", 5),
                      subprocess.CalledProcessError(1, "private", stderr=b"private")):
            with patch.object(subprocess, "run", side_effect=error), self.assertRaises(ssh.SSHError) as failure:
                ssh.configure(*LAN)
            self.assertNotIn("private", str(failure.exception))
            self.assertFalse(self.target.exists())

    def test_publication_race_and_rollback(self):
        def race(*args, **kwargs):
            self.target.write_bytes(b"concurrent")
            return SimpleNamespace(stdout=self._effective())

        with patch.object(subprocess, "run", side_effect=race), self.assertRaises(ssh.SSHError):
            ssh.configure(*LAN)
        self.assertEqual(self.target.read_bytes(), b"concurrent")
        self.target.unlink()
        with patch.object(subprocess, "run", return_value=SimpleNamespace(stdout=self._effective())), \
             patch.object(ssh.os, "fsync", side_effect=[None, OSError()]), self.assertRaises(ssh.SSHError):
            ssh.configure(*LAN)
        self.assertFalse(self.target.exists())
        self.assertFalse(list(self.root.glob(".ssh-*")))
        self.target.write_bytes(ssh._policy(*LAN))
        with patch.object(subprocess, "run", side_effect=race), self.assertRaises(ssh.SSHError):
            ssh.check(*LAN)
        self.assertEqual(self.target.read_bytes(), b"concurrent")

    @unittest.skipUnless(Path("/usr/sbin/sshd").is_file() and Path("/usr/bin/ssh-keygen").is_file()
                         and (sys.platform == "darwin" or Path("/run/sshd").is_dir()), "Local sshd required")
    def test_local_openssh_config_only_with_ephemeral_host_key(self):
        env = {"PATH": "/usr/bin:/bin", "HOME": str(self.root), "LC_ALL": "C"}
        key = self.root / "ephemeral"
        self.assertEqual(pairing.HOST.with_suffix(""), key)
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-C", "fixture",
                        "-f", str(key)], check=True, env=env, timeout=5, capture_output=True)
        ssh.configure(*MESH)
        ssh.check(*MESH)
        self.assertNotIn(b"/etc/ssh/", self.target.read_bytes())


if __name__ == "__main__":
    unittest.main()
