"""Synthetic records and a mocked journal only. No account, site or API access."""
import base64
import io
import os
from pathlib import Path
import stat
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from crescendo import channel, context as ctx, log_access, log_events, operations, pairing, pve, session_broker

NOW = 1800000000
ID = "78b982b5-a626-45b8-94d9-529050817f77"
KEY, DEVICE = "inventory", "mac-read"
NONCE = "a" * 32


def public(value):
    raw = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + value * 32
    return "ssh-ed25519 " + base64.b64encode(raw).decode()


class Access(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.policy = self.base / "log-access.json"
        self.keys = self.base / "authorized_keys"
        self.enterContext(patch.object(ctx, "BASE", self.base))
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(channel.time, "time", return_value=NOW))
        self.enterContext(patch.object(channel.signal, "alarm"))
        self.enterContext(patch.object(channel.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="pvem-bridge")))
        self.enterContext(patch.object(pve, "Reader", side_effect=AssertionError("No upstream API")))
        self.openlog = self.enterContext(patch.object(channel.syslog, "openlog"))
        self.syslog = self.enterContext(patch.object(channel.syslog, "syslog"))
        self.enterContext(patch.object(channel.syslog, "closelog"))
        self.event = dict(id="1" * 32, time=NOW - 2, stage="pair", outcome="complete")
        self.result = dict(site="lab", node="node", observed_at=NOW, events=[self.event])
        self.collect = self.enterContext(patch.object(log_events, "collect", return_value=self.result))

        # Simulate root ownership without bypassing the protected-file checks.
        original = Path.lstat
        def metadata(path):
            info = original(path)
            if path in self.base.parents or path.is_relative_to(self.base):
                attrs = list(info)
                attrs[4] = 0
                if path in self.base.parents:
                    attrs[0] &= ~0o022
                return os.stat_result(attrs)
            return info
        self.enterContext(patch.object(Path, "lstat", metadata))
        (self.base / "contexts").mkdir()
        (self.base / "enabled").write_bytes(b"1\n")
        (self.base / "enabled").chmod(0o644)
        (self.base / "api.json").write_bytes(ctx.encode(dict(host="fixture.invalid", port=8006,
            reader="reader@pve!fixture", executor="unused@pve!fixture")))
        (self.base / "pve-ca.pem").write_bytes(b"synthetic")
        self.row = dict(site="lab", node="node", change="test", stack="stack", workspace="team",
                        environment="dev", route=dict(kind="lan", provider="test", host="10.0.0.3", port=2222),
                        devices={DEVICE: "read"}, operators=[], expires=NOW + 600, provision=None,
                        controls={"api": pve.destination()[2]})
        self.revision = ctx.digest(self.row)
        self.review = self.enroll()
        self.req = dict(method="agent.logs", v=1, id=ID, context=KEY, revision=self.revision)
        self.msg = dict(request=self.req, key=KEY, device=DEVICE, enrollment=NONCE)

    def enroll(self, row=None, nonce=NONCE, pub=None):
        row = row or self.row
        pub = pub or public(b"b")
        (self.base / "contexts/inventory.json").write_bytes(ctx.encode(row))
        revision = ctx.digest(row)
        self.keys.write_text(pairing.binding(KEY, DEVICE) + nonce + '" ' + pub + " " + revision + "\n")
        return revision, nonce, pairing.fingerprint(pub)

    def dispatch(self, **kwargs):
        return channel.dispatch("logs", "pvem-bridge", dict(self.msg, **kwargs))

    def bridge(self, call, suffix=b""):
        stdin = SimpleNamespace(isatty=lambda: False, buffer=io.BytesIO(ctx.encode(self.req) + b"\n" + suffix))
        with patch.object(sys, "stdin", stdin), patch.object(channel, "call", side_effect=call):
            return channel.bridge(KEY, DEVICE, NONCE)

    def test_default_denial_explicit_opt_in_and_disable(self):
        self.assertFalse(log_access.allowed())
        with self.assertRaises(ValueError):
            self.dispatch()
        self.collect.assert_not_called()
        original = self.keys.read_bytes()
        log_access.enable(self.review)
        log_access.enable(self.review)
        self.assertTrue(log_access.allowed())
        self.assertEqual(stat.S_IMODE(self.policy.stat().st_mode), 0o644)
        self.assertRegex(self.policy.read_bytes(), rb'^\{"digest":"[0-9a-f]{64}"\}$')
        self.assertEqual(self.revision, ctx.digest(ctx.context(KEY)))
        self.assertEqual(self.dispatch(), self.result)
        log_access.disable()
        log_access.disable()
        self.assertFalse(log_access.allowed())
        self.assertFalse(self.policy.exists())
        self.assertEqual(original, self.keys.read_bytes())
        self.syslog.assert_not_called()

    def test_consent_cannot_follow_changes_during_confirmation(self):
        for params in (dict(nonce="d"*32), dict(pub=public(b"e")), dict(row=dict(self.row, stack="other"))):
            self.enroll(**params)
            with self.assertRaises(log_access.AccessError):
                log_access.enable(self.review)
            self.assertFalse(self.policy.exists())
        self.keys.unlink()
        with self.assertRaises(log_access.AccessError):
            log_access.enable(self.review)

    def test_enable_and_disable_require_root(self):
        with patch.object(os, "geteuid", return_value=501), self.assertRaises(log_access.AccessError):
            log_access.enable(self.review)
        log_access.enable(self.review)
        with patch.object(os, "geteuid", return_value=501), self.assertRaises(log_access.AccessError):
            log_access.disable()
        self.assertTrue(log_access.allowed())

    def test_permission_and_link_failures(self):
        log_access.enable(self.review)
        for mode in (0o600, 0o666, 0o664):
            self.policy.chmod(mode)
            self.assertFalse(log_access.allowed())
            with self.assertRaises(log_access.AccessError):
                log_access.enable(self.review)
        self.policy.chmod(0o644)
        other = self.base / "other"
        self.policy.rename(other)
        self.policy.symlink_to(other)
        self.assertFalse(log_access.allowed())
        with self.assertRaises(log_access.AccessError):
            log_access.disable()
        self.policy.unlink()
        self.policy.hardlink_to(other)
        self.assertFalse(log_access.allowed())
        other.unlink()
        self.policy.write_bytes(self.policy.read_bytes() + b"\n")
        self.assertFalse(log_access.allowed())

    def test_replacement_and_expiry_clear_authority(self):
        log_access.enable(self.review)
        for params in (dict(nonce="d"*32), dict(pub=public(b"e")), dict(row=dict(self.row, stack="other"))):
            self.enroll(**params)
            self.assertFalse(log_access.allowed())
        self.enroll()
        with patch.object(channel.time, "time", return_value=self.row["expires"]):
            self.assertFalse(log_access.allowed())
        self.keys.unlink()
        self.assertFalse(log_access.allowed())
        log_access.disable()
        self.assertFalse(self.policy.exists())

    def test_bad_scope_pin_or_device(self):
        for delta in (dict(devices={DEVICE: "propose"}), dict(devices={DEVICE: "read", "other": "read"}),
                      dict(controls={}), dict(controls={"api": "0"*64}), dict(provision={"enabled": True})):
            review = self.enroll(row=dict(self.row, **delta))
            with self.assertRaises(log_access.AccessError):
                log_access.enable(review)
        self.enroll()
        log_access.enable(self.review)
        (self.base / "pve-ca.pem").write_bytes(b"changed")
        self.assertFalse(log_access.allowed())
        with self.assertRaises(ValueError):
            self.dispatch()
        self.collect.assert_not_called()

    def test_closed_request_and_dedicated_role(self):
        log_access.enable(self.review)
        self.assertEqual(channel.SOCKETS["logs"], "/run/pvem-logs.sock")
        self.assertEqual(channel.USERS["logs"], "pvem-logs")
        for role, principal in (("reader", "pvem-bridge"), ("logs", "operator"), ("logs", "pvem-planner"),
                                ("logs", "pvem-logs"), ("session", "pvem-bridge")):
            with self.assertRaises(ValueError):
                channel.dispatch(role, principal, self.msg)
        for delta in (dict(method="fleet.read"), dict(args={}), dict(cursor="private"), dict(v=True),
                      dict(context="other"), dict(revision="0"*64), dict(id="bad")):
            with self.assertRaises(ValueError):
                self.dispatch(request=dict(self.req, **delta))
        for delta in (dict(enrollment="b"*32), dict(device="mac-session"), dict(extra="private")):
            with self.assertRaises(ValueError):
                self.dispatch(**delta)
        self.collect.assert_not_called()
        self.syslog.assert_not_called()

    def test_revoke_during_collection_or_after_dispatch(self):
        log_access.enable(self.review)
        def revoke(row):
            log_access.disable()
            return self.result
        self.collect.side_effect = revoke
        with self.assertRaises(ValueError):
            self.dispatch()
        self.collect.side_effect = None
        log_access.enable(self.review)
        def re_pair(service, msg):
            result = channel.dispatch(service, "pvem-bridge", msg)
            self.enroll(nonce="9"*32)
            return dict(result=result)
        with self.assertRaises(ValueError):
            self.bridge(re_pair)
        self.syslog.assert_not_called()

    def test_validated_bridge_and_worker_no_extra_output(self):
        log_access.enable(self.review)
        def forward(service, msg):
            self.assertEqual(service, "logs")
            return dict(result=channel.dispatch(service, "pvem-bridge", msg))
        expected = {k: v for k, v in self.req.items() if k != "method"}
        self.assertEqual(self.bridge(forward), dict(expected, result=self.result))
        with self.assertRaises(ValueError):
            self.bridge(forward, b"{}\n")
        for delta in (dict(node="other"), dict(site="other"), dict(observed_at=NOW-120),
                      dict(events=[dict(self.event, raw="private")]), dict(events=[self.event]*41)):
            malformed = dict(self.result, **delta)
            self.collect.return_value = malformed
            with self.assertRaises(ValueError):
                self.dispatch()
            with self.assertRaises(ValueError):
                self.bridge(lambda *_: dict(result=malformed))
        with self.assertRaises(ValueError):
            self.bridge(lambda *_: dict(result=self.result, raw="private"))
        self.syslog.assert_not_called()

    def test_fixed_activity_only_after_authorization(self):
        with patch.object(pve, "Reader", return_value=object()), \
             patch.object(operations, "inventory", return_value={}), \
             patch.object(channel.capacity, "collect", side_effect=RuntimeError("private")):
            for method in ("fleet.read", "fleet.capacity"):
                msg = dict(self.msg, request=dict(self.req, method=method))
                if method == "fleet.read":
                    channel.dispatch("reader", "pvem-bridge", msg)
                else:
                    with self.assertRaises(RuntimeError):
                        channel.dispatch("reader", "pvem-bridge", msg)
        row = dict(self.row, devices={DEVICE: "session"}, controls={"session_host": public(b"h")}, operators=["test"])
        revision = self.enroll(row=row)[0]
        req = dict(self.req, method="session.list", revision=revision, args={"issued_at": NOW})
        with patch.object(pairing, "host_key", return_value=public(b"h")), \
             patch.object(session_broker, "handle", return_value=dict(sessions=[])):
            channel.dispatch("session", "pvem-bridge", dict(self.msg, request=req))
        self.assertEqual([c.args[1] for c in self.syslog.call_args_list],
                         ["inventory complete", "capacity failed", "session complete"])
        self.assertTrue(all(c.args[0] == "pvem-activity" for c in self.openlog.call_args_list))

    def test_worker_or_policy_change_during_enable_never_grants(self):
        self.enroll()
        original = pairing.enrolled_key
        def changing(*args):
            saved = original(*args)
            self.enroll(nonce="8"*32)
            return saved
        with patch.object(pairing, "enrolled_key", side_effect=changing), self.assertRaises(log_access.AccessError):
            log_access.enable(self.review)
        self.assertFalse(self.policy.exists())
        self.enroll()
        with patch.object(log_access.enrollment_bundle, "_sync", side_effect=OSError("private")), \
             self.assertRaises(log_access.AccessError) as exc:
            log_access.enable(self.review)
        self.assertNotIn("private", str(exc.exception))
        self.assertFalse(self.policy.exists())
        log_access.enable(self.review)
        (self.base / "enabled").unlink()
        self.assertFalse(log_access.allowed())
        with self.assertRaises(log_access.AccessError):
            self.dispatch()
        log_access.disable()
        self.assertFalse(self.policy.exists())

    def test_logs_socket_half_closes_and_refuses_additional_frames(self):
        log_access.enable(self.review)
        response = ctx.encode({"result": self.result}) + b"\n"
        request = ctx.encode(self.msg) + b"\n"
        for tail in (b"", b"{}\n"):
            with patch.object(channel.socket, "socket") as factory:
                sock = factory.return_value.__enter__.return_value
                sock.makefile.return_value = io.BytesIO(response + tail)
                if tail:
                    with self.assertRaises(ValueError):
                        channel.call("logs", self.msg)
                else:
                    self.assertEqual(channel.call("logs", self.msg), {"result": self.result})
                sock.connect.assert_called_once_with("/run/pvem-logs.sock")
                sock.sendall.assert_called_once_with(request)
                sock.shutdown.assert_called_once_with(channel.socket.SHUT_WR)
            with patch.object(channel.socket, "fromfd") as factory, \
                 patch.object(channel, "peer", return_value="pvem-bridge"), \
                 patch.object(channel.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="pvem-logs")):
                sock = factory.return_value.__enter__.return_value
                sock.makefile.return_value = io.BytesIO(request + tail)
                if tail:
                    with self.assertRaises(ValueError):
                        channel.serve("logs")
                    sock.sendall.assert_not_called()
                else:
                    channel.serve("logs")
                    sock.sendall.assert_called_once_with(response)
        self.syslog.assert_not_called()

    def test_failed_log_sink_cannot_change_reader_outcome(self):
        self.syslog.side_effect = OSError("private")
        request = dict(self.req, method="fleet.read")
        with patch.object(pve, "Reader", return_value=object()), patch.object(operations, "inventory", return_value={}):
            self.assertEqual(channel.dispatch("reader", "pvem-bridge", dict(self.msg, request=request)), {})
        self.syslog.assert_called_once_with(channel.syslog.LOG_NOTICE, "inventory complete")

    def test_local_logs_have_separate_consent_and_never_load_api_policy(self):
        log_access.enable(self.review)
        local = dict(self.row, controls={"local": "pvem-host-v1"})
        reviewed = self.enroll(row=local)
        self.req["revision"] = reviewed[0]
        (self.base / "api.json").unlink()
        (self.base / "pve-ca.pem").unlink()
        with patch.object(pve, "destination", side_effect=AssertionError("Unexpected API policy read")):
            self.assertFalse(log_access.allowed())
            with self.assertRaises(ValueError):
                self.dispatch()
            self.collect.assert_not_called()
            with self.assertRaises(log_access.AccessError):
                log_access.enable(self.review)
            log_access.enable(reviewed)
            self.assertTrue(log_access.allowed())
            def forward(role, msg):
                self.assertEqual(role, "logs")
                return {"result": channel.dispatch(role, "pvem-bridge", msg)}
            self.assertEqual(self.bridge(forward)["result"], self.result)
            self.syslog.assert_not_called()
            log_access.disable()
            with self.assertRaises(ValueError):
                self.bridge(forward)

    def test_local_consent_cannot_authorize_legacy_https(self):
        reviewed = self.enroll(row=dict(self.row, controls={"local": "pvem-host-v1"}))
        log_access.enable(reviewed)
        self.enroll()
        self.assertFalse(log_access.allowed())
        with self.assertRaises(ValueError):
            self.dispatch()
        self.collect.assert_not_called()
