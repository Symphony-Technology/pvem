"""Offline setup with a synthetic root tree, user, interfaces, trust and SSH backend."""
import contextlib
import hashlib
import io
import ipaddress
import os
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from crescendo import advertise, context as ctx, pairing, pve, site_setup as setup, site_ssh

CA = b"-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
HOST = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
TOKEN = b"synthetic_secret_123456"
API = dict(host="node.example.test", port=8006, reader="reader@pve!audit", executor="pvem-unused@pve!disabled")
LAN = "10.10.1.20"
MESH = "100.64.12.3"
NOW = 1800000000
LOCAL = dict(site="local-site", node="node2", nodes=["node1", "node2"], host=LAN, addresses=[MESH, LAN])
PUBLIC = ("api.json", "pve-ca.pem", "authorized_keys", "contexts/inventory.json", "contexts/sessions.json")


class SiteSetup(unittest.TestCase):
    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.base = root / "site"
        self.base.mkdir()
        (self.base / "contexts").mkdir()
        for path in (self.base, self.base / "contexts"):
            path.chmod(0o755)
        self.host = root / "host.pub"
        self.host.write_text(HOST + " mock-worker\n")
        self.host.chmod(0o644)
        self.source = root / "cluster" / "pve-root-ca.pem"
        self.source.parent.mkdir()
        self.source.write_bytes(CA)
        self.source.chmod(0o640)
        self.enterContext(patch.object(ctx, "BASE", self.base))
        self.enterContext(patch.object(pairing, "HOST", self.host))
        self.enterContext(patch.object(setup, "CLUSTER_CA", self.source))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        self.enterContext(patch.object(os, "isatty", return_value=True))
        self.enterContext(patch.object(setup.time, "time", return_value=NOW))
        self.enterContext(patch.object(setup.termios, "tcflush"))
        self.enterContext(patch.object(setup.termios, "tcgetattr", return_value=[0, 0, 0, setup.termios.ICANON]))
        self.enterContext(patch.object(setup.enrollment, "_hidden_input", contextlib.nullcontext))
        self.discovery = self.enterContext(patch.object(setup.site_discovery, "discover", return_value={}))
        self.members = self.enterContext(patch.object(setup.site_discovery, "_members", side_effect=self.membership))
        self.prompts = []
        self.out = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(contextlib.redirect_stderr(self.out))
        self.legacy = SimpleNamespace(pw_name="alice", pw_uid=1001, pw_shell="/bin/sh")
        self.user = SimpleNamespace(pw_name=ctx.SESSION_OPERATOR, pw_uid=989, pw_gid=989, pw_passwd="x",
                                    pw_gecos=ctx.OPERATOR_DESCRIPTION, pw_dir="/nonexistent",
                                    pw_shell="/usr/sbin/nologin")
        group = SimpleNamespace(gr_name=ctx.SESSION_OPERATOR, gr_gid=989, gr_mem=[])
        self.enterContext(patch.object(setup.pwd, "getpwnam", side_effect={
            "alice": self.legacy, ctx.SESSION_OPERATOR: self.user}.__getitem__))
        self.enterContext(patch.object(setup.pwd, "getpwuid", return_value=self.user))
        self.enterContext(patch.object(setup.site_operator.grp, "getgrnam", return_value=group))
        self.enterContext(patch.object(setup.site_operator.grp, "getgrgid", return_value=group))
        self.enterContext(patch.object(os, "getgrouplist", return_value=[989]))
        self.locked = self.enterContext(patch.object(setup.site_operator, "_locked"))
        self.enterContext(patch.object(ctx, "OPERATOR_RECORD",
                                       self.put("session-operator", b"pvem-cw-operator 989 989\n")))
        self.interfaces = self.enterContext(patch.object(advertise, "_interfaces", return_value=[
            (b"lan", 1, ipaddress.IPv4Address(LAN).packed, b"\xff\xff\xff\x00"),
            (b"mesh", 17, ipaddress.IPv4Address(MESH).packed, b"\xff"*4)]))
        trust = self.enterContext(patch.object(setup.ssl, "SSLContext"))
        self.trust = trust.return_value
        self.trust.get_ca_certs.return_value = [dict(notBefore="Jan  1 00:00:00 2020 GMT",
                                                    notAfter="Jan  1 00:00:00 2035 GMT")]
        self.ssh = Mock(spec=["check", "configure"])
        self.ssh.SSHError = site_ssh.SSHError
        self.enterContext(patch.object(setup, "site_ssh", self.ssh))
        self.enterContext(patch.object(pve, "Reader", side_effect=AssertionError("unexpected API call")))
        self.unsafe = set()
        actual_lstat = Path.lstat
        actual_fstat = os.fstat

        def metadata(path):
            info = actual_lstat(path)
            if path == self.host or path in self.base.parents or path.is_relative_to(self.base):
                fields = list(info)
                fields[4] = 777 if path in self.unsafe else 0
                if path in self.base.parents:
                    fields[0] &= ~0o022
                return os.stat_result(fields)
            return info

        self.enterContext(patch.object(Path, "lstat", metadata))
        self.enterContext(patch.object(os, "fstat", side_effect=lambda fd:
                                     SimpleNamespace(st_rdev=42) if fd < 3 else actual_fstat(fd)))

    def membership(self):
        info = self.discovery.return_value
        return dict(cluster={"name": info["site"]}, nodename=info["node"],
                    nodelist={name: {} for name in info["nodes"]})

    def put(self, name, data, mode=0o644):
        path = self.base / name
        path.write_bytes(data)
        path.chmod(mode)
        return path

    def preinstall(self):
        self.put("reader.token", TOKEN, 0o600)
        self.put("pve-ca.pem", CA)
        self.put("api.json", ctx.encode(API))

    def wizard(self, *, mesh=False, host=None, port="", days="", confirm="APPLY",
               secret=TOKEN, before=None, reader=API["reader"], origin=API["host"], site="cluster", node="node1",
               local=False, source=None):
        values = []
        if not (self.base / "contexts/inventory.json").exists():
            values.append(source if source is not None else ("" if local else "HTTPS"))
            if not local:
                if not (self.base / "api.json").exists():
                    values.extend([origin, "", reader])
                values.extend([site, node])
            values.extend(["netbird"] if mesh else ["lan", "office"])
            values.extend([host if host is not None else (MESH if mesh else LAN), port, days])

        def prompt(text):
            self.prompts.append(text)
            return values.pop(0)

        def answer(fd, size):
            self.assertEqual(fd, 0)
            if size == 258:
                return secret + b"\n"
            self.assertEqual(size, 7)
            if before:
                before()
            return confirm.encode() + b"\n"

        with patch("builtins.input", side_effect=prompt), patch.object(os, "read", side_effect=answer) as read:
            setup.setup()
            self.assertEqual(values, [])
            return read.call_count - 1

    def clean(self):
        self.assertFalse(any((self.base / name).exists() for name in (*PUBLIC, "reader.token")))
        self.assertFalse(list(self.base.glob(".setup-*")))

    def test_lan_review_and_ready(self):
        def before():
            self.clean()
            self.ssh.configure.assert_not_called()
            text = self.out.getvalue()
            self.assertIn(f"{LAN}:2222", text)
            self.assertIn(hashlib.sha256(CA).hexdigest(), text)
            self.assertIn(pairing.fingerprint(HOST), text)
            self.assertIn(API["reader"], text)

        def configure(host, port):
            self.assertEqual((host, port), (LAN, 2222))
            self.assertEqual(len(pairing.authorized()), 1)
            self.assertIsNone(ctx.SCOPE_LINE.fullmatch(pairing.authorized()[0])[3])
            self.assertEqual(ctx.context("inventory", allow_unbound=True)["controls"], {"api": pve.destination()[2]})

        self.ssh.configure.side_effect = configure
        self.assertEqual(self.wizard(before=before), 1)
        self.assertNotIn(TOKEN.decode(), self.out.getvalue())
        self.assertFalse(any("workspace" in prompt.lower() or "stack" in prompt.lower()
                             or "environment" in prompt.lower() for prompt in self.prompts))
        for key, _ in ctx.SITE_PAIRS:
            self.assertTrue(ctx.unbound(ctx.context(key, allow_unbound=True)))
            with self.assertRaises(ValueError):
                ctx.context(key)
        self.assertEqual(setup.ready(), ("lan", LAN))
        self.ssh.check.assert_called_once_with(LAN, 2222)
        self.assertEqual(pve.destination()[:2], (API, CA))
        for file in PUBLIC:
            self.assertEqual(stat.S_IMODE((self.base / file).stat().st_mode), 0o644)
        token = self.base / "reader.token"
        self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o600)
        self.assertTrue(token.read_bytes().strip() == TOKEN)
        read, session = ctx.context("inventory", allow_unbound=True), ctx.context("sessions", allow_unbound=True)
        self.assertEqual(read["devices"], {"mac-read": "read"})
        self.assertEqual(session["devices"], {"mac-session": "session"})
        self.assertEqual(session["controls"], {"session_host": HOST})
        self.assertEqual(read["operators"], [])
        self.assertEqual(session["operators"], ["pvem-cw-operator"])
        self.assertEqual(read["expires"], NOW + 30 * 86400)
        self.assertIsNone(read["provision"])
        self.assertIsNone(session["provision"])
        self.assertFalse((self.base / "executor.token").exists())
        self.assertFalse((self.base / "vm-chat.json").exists())

    def test_local_default_requires_no_api_or_reader_credentials(self):
        self.discovery.return_value = LOCAL
        self.source.unlink()
        with (patch.object(setup, "_enter_token") as prompt, patch.object(setup, "_saved_token") as token,
              patch.object(setup, "_ca") as ca, patch.object(pve, "destination") as api):
            self.assertEqual(self.wizard(local=True, mesh=True, host=""), 0)
            self.assertEqual(setup.ready(), ("mesh", MESH))
            self.assertEqual(self.wizard(local=True), 0)
            for operation in (prompt, token, ca, api):
                operation.assert_not_called()
        row = ctx.context("inventory", allow_unbound=True)
        self.assertEqual((row["site"], row["node"]), ("local-site", "node2"))
        self.assertEqual(row["controls"], {"local": "pvem-host-v1"})
        self.assertEqual(row["devices"], {"mac-read": "read"})
        self.assertEqual(row["operators"], [])
        self.assertIsNone(row["provision"])
        self.assertEqual(row["route"]["host"], MESH)
        session = ctx.context("sessions", allow_unbound=True)
        self.assertEqual(session["controls"], {"session_host": HOST})
        self.assertEqual(session["devices"], {"mac-session": "session"})
        self.assertEqual(session["operators"], ["pvem-cw-operator"])
        self.assertIn("Session operator pvem-cw-operator", self.out.getvalue())
        self.assertFalse(any("operator" in p.lower() or "login" in p.lower() for p in self.prompts))
        self.locked.assert_called()
        self.ssh.configure.assert_called_with(MESH, 2222)
        text = self.out.getvalue()
        for expected in ("this worker only", "node1, node2", f"{MESH}:2222", ctx.digest(row),
                         "Local PVEM inventory", "mac-read", "mac-session", "local-site", "node2"):
            self.assertIn(expected, text)
        for unexpected in ("executor", "token", "HTTPS", "CA bundle", "Reader ID", TOKEN.decode()):
            self.assertNotIn(unexpected, text + " ".join(self.prompts))
        for name in ("api.json", "reader.token", "pve-ca.pem"):
            self.assertFalse((self.base / name).exists())
        self.assertNotIn("node1", ctx.encode(row).decode())
        self.assertEqual({p.name for p in (self.base / "contexts").iterdir()}, {"inventory.json", "sessions.json"})

    def test_local_does_not_switch_to_existing_https_or_ignore_membership_changes(self):
        self.preinstall()
        self.discovery.return_value = LOCAL
        self.wizard(local=True, host="")
        self.assertEqual(setup.ready(), ("lan", LAN))
        previous = [(p, p.stat().st_ino, p.read_bytes()) for p in self.base.rglob("*") if p.is_file()]
        with patch.object(pve, "destination") as api:
            for bad in ({}, dict(LOCAL, site="other"), dict(LOCAL, node="node1"), dict(LOCAL, nodes=["node1"])):
                self.discovery.return_value = bad
                with self.assertRaisesRegex(setup.SetupError, "membership"):
                    setup.ready()
                with self.assertRaisesRegex(setup.SetupError, "membership"):
                    self.wizard()
            api.assert_not_called()
        for path, inode, data in previous:
            self.assertEqual(path.stat().st_ino, inode)
            self.assertTrue(path.read_bytes() == data)

    def test_local_membership_checked_before_review_and_on_confirmation(self):
        changed = dict(LOCAL, node="node1")
        self.discovery.return_value = LOCAL
        self.members.side_effect = OSError("private marker")
        with self.assertRaisesRegex(setup.SetupError, "membership"):
            self.wizard(local=True)
        self.assertNotIn("Type APPLY", self.out.getvalue())
        self.members.side_effect = self.membership
        with self.assertRaisesRegex(setup.SetupError, "membership"):
            self.wizard(local=True, before=lambda: setattr(self.discovery, "return_value", changed))
        self.clean()
        self.ssh.configure.assert_not_called()

    def test_missing_membership_requires_explicit_remote_opt_in(self):
        with patch.object(setup, "_ca") as ca, patch.object(setup, "_enter_token") as secret:
            for source in ("", "local", "yes", "https"):
                with self.assertRaisesRegex(setup.SetupError, "membership"):
                    self.wizard(source=source)
            self.discovery.return_value = LOCAL
            for source in ("no", "HTTPS", "node1"):
                with self.assertRaisesRegex(setup.SetupError, "cancelled"):
                    self.wizard(local=True, source=source)
            ca.assert_not_called()
            secret.assert_not_called()
        self.clean()

    def test_saved_https_never_switches_to_local(self):
        self.wizard()
        self.discovery.return_value = LOCAL
        self.discovery.reset_mock()
        self.assertEqual(setup.ready(), ("lan", LAN))
        self.assertEqual(self.wizard(), 0)
        (self.base / "reader.token").unlink()
        with self.assertRaises(setup.SetupError):
            setup.ready()
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.discovery.assert_not_called()
        self.members.assert_not_called()
        self.assertEqual(ctx.context("inventory", allow_unbound=True)["controls"], {"api": pve.destination()[2]})

    def test_saved_local_source_swap_during_review_stops_before_reading_api(self):
        self.discovery.return_value = LOCAL
        self.wizard(local=True)
        row = ctx.context("inventory", allow_unbound=True)
        changed = dict(row, controls={"api": "a" * 64})
        self.ssh.configure.reset_mock()
        with patch.object(setup, "_ca") as ca, self.assertRaises(setup.SetupError):
            self.wizard(before=lambda: self.put("contexts/inventory.json", ctx.encode(changed)))
        ca.assert_not_called()
        self.ssh.configure.assert_not_called()
        self.assertEqual(ctx.protected(self.base / "contexts/inventory.json"), changed)

    def test_invalid_local_controls_do_not_trigger_https(self):
        self.discovery.return_value = LOCAL
        self.wizard(local=True)
        read = ctx.context("inventory", allow_unbound=True)
        for change in (dict(controls={"local": "pvem-host-v2"}), dict(controls={}),
                       dict(controls=dict(local="pvem-host-v1", api="a" * 64)),
                       dict(change="other"), dict(devices={"other": "read"}),
                       dict(operators=["alice"]), dict(provision={})):
            self.put("contexts/inventory.json", ctx.encode(dict(read, **change)))
            with patch.object(setup, "_ca") as ca, self.assertRaises(setup.SetupError):
                setup.ready()
            ca.assert_not_called()

    def test_numbered_addresses_and_manual_overrides(self):
        other = "10.10.1.21"
        self.interfaces.return_value.extend([
            (b"vmbr0", 1, ipaddress.IPv4Address(other).packed, b"\xff\xff\xff\x00"),
            (b"docker0", 1, ipaddress.IPv4Address("172.17.0.1").packed, b"\xff\xff\x00\x00")])
        self.discovery.return_value = dict(host=LAN,
                                           addresses=[LAN, other, "172.17.0.1", MESH, "10.10.1.99"])
        with self.assertRaises(setup.SetupError):
            self.wizard(host="")
        self.clean()
        with self.assertRaises(setup.SetupError):
            self.wizard(host="3")
        self.clean()
        self.wizard(host="2")
        text = self.out.getvalue()
        self.assertIn(f"1. lan   {LAN}", text)
        self.assertIn(f"2. vmbr0   {other}", text)
        for invalid in ("docker0", "172.17.0.1", MESH, "10.10.1.99"):
            self.assertNotIn(invalid, text)
        self.assertEqual(pve.destination()[0], API)
        row = ctx.context("inventory", allow_unbound=True)
        self.assertEqual((row["site"], row["node"], row["route"]["host"]), ("cluster", "node1", other))

    def test_no_silent_bridge_or_peer_and_no_unsafe_hints(self):
        self.interfaces.return_value = [(b"vmbr0", *self.interfaces.return_value[0][1:])]
        unsafe = "marker\x1b[31m"
        self.discovery.return_value = dict(site=unsafe, node=unsafe, nodes=["peer", unsafe],
                                           host=unsafe, addresses=[LAN, unsafe])
        with self.assertRaises(setup.SetupError):
            self.wizard(host="")
        self.clean()
        with self.assertRaises(setup.SetupError):
            self.wizard(node="")
        self.clean()
        self.wizard(host="1")
        self.assertNotIn("marker", self.out.getvalue() + " ".join(self.prompts))
        self.assertEqual(ctx.context("inventory", allow_unbound=True)["node"], "node1")

    def test_new_reader_exclusions_and_existing_policy(self):
        with self.assertRaises(setup.SetupError):
            self.wizard(reader=" ")
        for name in ("root", "admin", "Administrator", "pvem-ai", "pvem-unused"):
            with self.assertRaises(setup.SetupError):
                self.wizard(reader=name + "@pve!audit")
            self.clean()
        self.preinstall()
        previous = dict(API, executor="legacy@pve!task")
        self.put("api.json", ctx.encode(previous))
        self.assertEqual(self.wizard(), 0)
        self.assertEqual(pve.destination()[0], previous)

    def test_mesh_preinstalled_and_idempotent_reuse_of_grants(self):
        self.preinstall()
        self.source.unlink()
        previous = (self.base / "reader.token").stat().st_ino
        self.assertEqual(self.wizard(mesh=True, port="2200", days="2"), 0)
        self.assertEqual(setup.ready(), ("mesh", MESH))
        self.ssh.check.assert_called_with(MESH, 2200)
        self.assertEqual((self.base / "reader.token").stat().st_ino, previous)
        row = ctx.context("inventory", allow_unbound=True)
        self.assertEqual(row["route"]["provider"], "netbird")
        self.assertEqual(row["expires"], NOW + 172800)
        # Simulate an earlier installation with inline scope and no marker.
        for key, _ in ctx.SITE_PAIRS:
            policy = ctx.context(key, allow_unbound=True)
            if key == "sessions":
                policy["operators"] = ["alice"]
            self.put(f"contexts/{key}.json", ctx.encode(dict(policy, workspace="ws", environment="dev", stack="old")))
        row = ctx.context("inventory")
        line = pairing.binding("inventory", "mac-read") + "a"*32 + '" ' + HOST + " " + ctx.digest(row)
        self.put("authorized_keys", (line + "\n").encode())
        before = [(p, p.stat().st_ino, p.read_bytes()) for p in self.base.rglob("*") if p.is_file()]
        self.discovery.reset_mock()
        self.locked.reset_mock()
        self.assertEqual(self.wizard(), 0)
        self.assertEqual(setup.ready(), ("mesh", MESH))
        self.assertEqual(ctx.context("sessions")["operators"], ["alice"])
        self.locked.assert_not_called()
        self.discovery.assert_not_called()
        for p, inode, data in before:
            self.assertEqual(p.stat().st_ino, inode)
            self.assertTrue(p.read_bytes() == data)
        self.legacy.pw_shell = "/usr/sbin/nologin"
        with self.assertRaises(setup.SetupError):
            setup.ready()

    def test_decline_and_console_requirements(self):
        with self.assertRaises(setup.SetupError):
            self.wizard(confirm="yes")
        for guard in (patch.object(os, "geteuid", return_value=10), patch.object(os, "isatty", return_value=False),
                      patch.dict(os.environ, SSH_TTY="synthetic"), patch.dict(os.environ, SSH_CLIENT="synthetic")):
            with guard, self.assertRaises(setup.SetupError):
                setup.setup()
        self.clean()
        self.ssh.configure.assert_not_called()

    def test_untrusted_inputs(self):
        for kwargs in (dict(host="0.0.0.0"), dict(host="127.0.0.1"), dict(host="10.10.1.21"),
                       dict(host="8.8.8.8"), dict(host=MESH), dict(port="22"), dict(port="9443"),
                       dict(port="65536"), dict(days="0"), dict(secret=b"short"),
                       dict(reader="reader@pve!audit=secret"), dict(reader="pvem-unused@pve!audit")):
            with self.assertRaises(setup.SetupError):
                self.wizard(**kwargs)
            self.clean()
        self.user.pw_uid = 0
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.user.pw_uid = 989
        self.user.pw_shell = "/bin/sh"
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.clean()

    def test_operator_drift_during_review_and_on_recheck(self):
        self.discovery.return_value = LOCAL
        with self.assertRaises(setup.SetupError):
            self.wizard(local=True, before=lambda: setattr(self.user, "pw_uid", 988))
        self.clean()
        self.ssh.configure.assert_not_called()
        self.user.pw_uid = 989
        self.wizard(local=True)
        self.locked.side_effect = ValueError
        with self.assertRaises(setup.SetupError):
            setup.ready()

    def test_protected_secret_and_ca_fail_closed(self):
        self.preinstall()
        file = self.base / "reader.token"
        file.chmod(0o640)
        with self.assertRaises(setup.SetupError):
            self.wizard()
        file.chmod(0o600)
        self.unsafe.add(file)
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.unsafe.clear()
        file.unlink()
        file.symlink_to(self.host)
        with self.assertRaises(setup.SetupError):
            self.wizard()
        file.unlink()
        self.put("reader.token", TOKEN, 0o400)
        self.put("pve-ca.pem", b"bad cert")
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.put("pve-ca.pem", CA)
        self.trust.get_ca_certs.return_value = []
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.ssh.configure.assert_not_called()

    def test_ca_source_and_host_links_not_followed_outside_scope(self):
        self.source.unlink()
        self.source.symlink_to(self.host)
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.host.unlink()
        self.host.symlink_to(self.source)
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.clean()

    def test_no_orphan_or_partial_context_overwrite(self):
        self.put("contexts/inventory.json", b"{}")
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.assertEqual((self.base / "contexts/inventory.json").read_bytes(), b"{}")
        (self.base / "contexts/inventory.json").unlink()
        orphan = self.put("authorized_keys", (pairing.binding("sessions", "old") + "fixture").encode())
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.assertTrue(orphan.exists())
        orphan.unlink()
        (self.base / "pending").mkdir(mode=0o700)
        self.put("pending/" + ctx.digest(["inventory", "mac-read"]), b"{}")
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.clean()

    def test_no_clobber_on_interleaved_write_or_late_failure(self):
        def race():
            self.put("contexts/sessions.json", b"changed")
        with self.assertRaises(setup.SetupError):
            self.wizard(before=race)
        self.assertEqual((self.base / "contexts/sessions.json").read_bytes(), b"changed")
        (self.base / "contexts/sessions.json").unlink()
        self.clean()
        self.ssh.configure.side_effect = RuntimeError(TOKEN.decode())
        with self.assertRaises(setup.SetupError) as result:
            self.wizard()
        self.assertNotIn(TOKEN.decode(), str(result.exception) + self.out.getvalue())
        self.clean()

    def test_preserves_preinstalled_policy_and_rolls_back_new_files(self):
        self.preinstall()
        self.ssh.configure.side_effect = ValueError()
        with self.assertRaises(setup.SetupError):
            self.wizard()
        self.assertEqual(ctx.protected(self.base / "api.json"), API)
        self.assertTrue((self.base / "reader.token").read_bytes() == TOKEN)
        self.assertFalse((self.base / "authorized_keys").exists())
        self.assertEqual(list((self.base / "contexts").iterdir()), [])
        self.assertEqual((self.base / "pve-ca.pem").read_bytes(), CA)

    def test_ready_detects_changed_pins_routes_roles_and_expiry(self):
        self.wizard()
        read = ctx.context("inventory", allow_unbound=True)
        for change in (dict(operators=["alice"]), dict(devices={"mac-read": "propose"}),
                       dict(provision={}), dict(stack="other"), dict(expires=NOW),
                       dict(controls=dict(api="a"*64)), dict(route=dict(read["route"], port=2223))):
            self.put("contexts/inventory.json", ctx.encode(dict(read, **change)))
            with self.assertRaises(setup.SetupError):
                setup.ready()
        self.put("contexts/inventory.json", ctx.encode(read))
        self.put("api.json", ctx.encode(dict(API, host="changed.invalid")))
        with self.assertRaises(setup.SetupError):
            setup.ready()
        self.put("api.json", ctx.encode(API))
        self.interfaces.return_value = []
        with self.assertRaises(setup.SetupError):
            setup.ready()
        self.assertFalse(self.ssh.check.called)

    def test_revalidate_ssh_without_writes(self):
        self.wizard()
        self.ssh.check.side_effect = RuntimeError("synthetic detail")
        with self.assertRaises(setup.SetupError):
            setup.ready()
        self.ssh.configure.assert_called_once()
        self.ssh.check.assert_called_once()

    def test_dedicated_ssh_policy_publish_and_refuse_drift(self):
        with patch.object(setup, "site_ssh", site_ssh), patch.object(site_ssh, "_bridge"), \
                patch.object(site_ssh, "_verify") as verify:
            self.wizard()
            policy = self.base / "sshd_config"
            self.assertIn(f"ListenAddress {LAN}\n", policy.read_text())
            self.assertIn("Port 2222\n", policy.read_text())
            self.assertEqual(setup.ready(), ("lan", LAN))
            self.assertEqual(verify.call_count, 2)
            policy.write_bytes(b"changed")
            with self.assertRaisesRegex(setup.SetupError, "sshd_config"):
                self.wizard()
            self.assertEqual(policy.read_bytes(), b"changed")

    def test_preserves_preexisting_key_file_and_refuses_interleaved_grant(self):
        path = self.put("authorized_keys", b"")
        inode = path.stat().st_ino
        with self.assertRaisesRegex(setup.SetupError, "changed during review"):
            self.wizard(before=lambda: path.write_bytes(b"other writer"))
        self.assertEqual(path.read_bytes(), b"other writer")
        self.assertEqual(path.stat().st_ino, inode)
        self.assertFalse((self.base / "reader.token").exists())
        self.ssh.configure.assert_not_called()
