"""Offline package lifecycle. NSS, uid and every executable are synthetic."""
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from crescendo import context as ctx, site_operator as op


class SiteOperator(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.record = self.root / "state/identity"
        self.enterContext(patch.object(ctx, "OPERATOR_RECORD", self.record))
        self.enterContext(patch.object(ctx, "BASE", self.root / "site"))
        self.enterContext(patch.object(os, "getuid", return_value=0))
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        self.version = b"systemd 257 (257.9-1~deb13u1)\n"
        self.status = b"pvem-cw-operator L 01/01/2025 0 99999 7 -1\n"
        self.user = SimpleNamespace(pw_name="pvem-cw-operator", pw_uid=990, pw_gid=989, pw_passwd="x",
                                    pw_gecos="PVEM restricted session operator", pw_dir="/nonexistent",
                                    pw_shell="/usr/sbin/nologin")
        self.group = SimpleNamespace(gr_name="pvem-cw-operator", gr_gid=989, gr_mem=[])
        self.users, self.groups = {}, {}
        self.enterContext(patch.object(op.pwd, "getpwnam", side_effect=self.users.__getitem__))
        self.enterContext(patch.object(op.grp, "getgrnam", side_effect=self.groups.__getitem__))
        self.uid = self.enterContext(patch.object(op.pwd, "getpwuid", return_value=self.user))
        self.gid = self.enterContext(patch.object(op.grp, "getgrgid", return_value=self.group))
        self.memberships = self.enterContext(patch.object(os, "getgrouplist", return_value=[989]))
        self.run = self.enterContext(patch.object(op.subprocess, "run", side_effect=self.command))
        self.creations = []
        original = Path.lstat

        def metadata(path):
            self.assertTrue(path.is_relative_to(self.root) or path in self.root.parents)
            fields = list(original(path))
            fields[4] = 0
            if path in self.record.parent.parents:
                fields[0] = stat.S_IFDIR | 0o755
            return os.stat_result(fields)

        self.enterContext(patch.object(Path, "lstat", metadata))

    def command(self, argv, **options):
        self.assertTrue(options["check"])
        self.assertNotIn("shell", options)
        self.assertEqual(options["stderr"], op.subprocess.DEVNULL)
        if argv == ["/usr/bin/systemd-sysusers", "--version"]:
            return SimpleNamespace(stdout=self.version)
        if argv == ["/usr/bin/systemd-sysusers", "-"]:
            self.creations.append(options["input"])
            self.users[ctx.SESSION_OPERATOR] = self.user
            self.groups[ctx.SESSION_OPERATOR] = self.group
            return
        self.assertEqual(argv, ["/usr/bin/passwd", "-S", "pvem-cw-operator"])
        return SimpleNamespace(stdout=self.status)

    def test_creation_and_repeat_upgrade(self):
        op.provision()
        self.assertEqual(self.creations, [
            b'u! pvem-cw-operator - "PVEM restricted session operator" /nonexistent /usr/sbin/nologin\n'])
        self.assertEqual(self.record.read_bytes(), b"pvem-cw-operator 990 989\n")
        self.assertEqual(stat.S_IMODE(self.record.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(self.record.parent.stat().st_mode), 0o755)
        before = self.record.stat()
        op.provision()
        self.assertEqual(len(self.creations), 1)
        self.assertEqual(self.record.stat().st_ctime_ns, before.st_ctime_ns)
        self.run.reset_mock()
        with patch.object(os, "geteuid", return_value=950):
            ctx.check_session_operator()
            with self.assertRaises(ValueError):
                op.provision()
        self.run.assert_not_called()

    def test_bookworm_creation_then_trixie_preserves_identity_and_named_policy(self):
        session = ctx.BASE / "contexts/sessions.json"
        session.parent.mkdir(parents=True)
        session.write_bytes(ctx.encode(dict(operators=["named-human"])))
        before = session.stat()
        self.version = b"systemd 252 (252.38-1~deb12u1)\n"
        op.provision()
        self.assertEqual(self.creations, [
            b'u pvem-cw-operator - "PVEM restricted session operator" /nonexistent /usr/sbin/nologin\n'])
        self.version = b"systemd 257\n"
        op.provision()
        self.assertEqual(len(self.creations), 1)
        self.assertEqual(session.stat().st_ctime_ns, before.st_ctime_ns)
        self.assertEqual(ctx.protected(session)["operators"], ["named-human"])

    def test_never_adopt_an_existing_user_group_or_stale_named_grant(self):
        for accounts, record in ((self.users, self.user), (self.groups, self.group)):
            accounts[ctx.SESSION_OPERATOR] = record
            with self.assertRaises(ValueError):
                op.provision()
            accounts.clear()
        session = ctx.BASE / "contexts/sessions.json"
        session.parent.mkdir(parents=True)
        session.write_bytes(ctx.encode(dict(operators=[ctx.SESSION_OPERATOR])))
        with self.assertRaises(ValueError):
            op.provision()
        self.run.assert_not_called()
        self.assertFalse(self.record.exists())

    def test_no_silent_fallback_or_record_on_failed_creation(self):
        self.version = b"unknown\n"
        with self.assertRaises(ValueError):
            op.provision()
        self.assertFalse(self.creations)
        self.version = b"systemd 257\n"
        self.status = b"pvem-cw-operator P"
        with self.assertRaises(ValueError):
            op.provision()
        self.assertFalse(self.record.exists())
        with self.assertRaises(ValueError):
            op.provision()
        self.assertEqual(len(self.creations), 1)

    def test_drift_never_repaired_or_accepted(self):
        op.provision()
        for obj, change in (
                (self.user, dict(pw_uid=0)), (self.user, dict(pw_gid=0)), (self.user, dict(pw_uid=1000)),
                (self.user, dict(pw_uid=991)), (self.user, dict(pw_name="root")),
                (self.user, dict(pw_gecos="someone")), (self.user, dict(pw_dir="/home/human")),
                (self.user, dict(pw_shell="/bin/sh")), (self.user, dict(pw_passwd="")),
                (self.group, dict(gr_gid=0)), (self.group, dict(gr_name="sudo")),
                (self.group, dict(gr_mem=["other"])), (self.memberships, dict(return_value=[989, 27])),
                (self.uid, dict(return_value=object())), (self.gid, dict(return_value=object()))):
            with self.subTest(change=change), patch.multiple(obj, **change), self.assertRaises(ValueError):
                op.provision()
        for status in (b"pvem-cw-operator NP", b"other L", b""):
            self.status = status
            with self.assertRaises(ValueError):
                op.provision()
        self.users.clear()
        with self.assertRaises(KeyError):
            op.provision()
        self.assertEqual(len(self.creations), 1)

    def test_unsafe_or_unreadable_record(self):
        op.provision()
        self.record.chmod(0o600)
        with self.assertRaises(ValueError):
            op.provision()
        self.record.chmod(0o644)
        self.record.parent.chmod(0o700)
        with self.assertRaises(ValueError):
            op.provision()
        self.record.parent.chmod(0o755)
        target = self.record.rename(self.record.parent / "elsewhere")
        self.record.symlink_to(target)
        with self.assertRaises(ValueError):
            op.provision()
        self.assertEqual(len(self.creations), 1)
