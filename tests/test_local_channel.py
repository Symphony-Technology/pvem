"""Local and HTTPS dispatch isolation. Synthetic data only, no PVE or sockets."""
import io
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import crescendo
from crescendo import channel, context as ctx, local_snapshot, operations, pairing, pve

NOW = 1800000000
KEY, DEVICE, MARKER = "inventory", "mac-read", "c" * 32
LOCAL = {"local": "pvem-host-v1"}
HTTPS = {"api": "f" * 64}


class LocalChannel(unittest.TestCase):
    def setUp(self):
        self.row = dict(site="synthetic", node="edge", workspace="lab", environment="dev", stack="demo",
                        change="check", expires=NOW + 300, devices={DEVICE: "read"}, operators=[],
                        provision=None, controls=LOCAL,
                        route={"host": "10.0.0.2", "port": 2222, "provider": "lab", "kind": "lan"})
        self.enterContext(patch.dict(channel.os.environ, {}, clear=True))
        self.enterContext(patch.object(ctx, "protected", side_effect=lambda _: dict(self.row)))
        self.enterContext(patch.object(channel.time, "time", return_value=NOW))
        self.enterContext(patch.object(channel.signal, "alarm"))
        self.enterContext(patch.object(channel.pwd, "getpwuid", return_value=SimpleNamespace(pw_name="pvem-bridge")))
        self.enterContext(patch.object(pve, "Executor", side_effect=AssertionError("Unexpected executor")))
        self.enterContext(patch.object(channel.sqlite3, "connect", side_effect=AssertionError("Unexpected database")))
        self.enterContext(patch.object(pve, "destination", side_effect=AssertionError("Unexpected API destination")))
        self.reader = self.enterContext(patch.object(pve, "Reader", side_effect=AssertionError("Unexpected API reader")))
        self.current = self.enterContext(patch.object(pairing, "current", return_value=MARKER))
        self.journal = self.enterContext(patch.object(channel, "syslog"))
        self.call = self.enterContext(patch.object(channel, "call", side_effect=self.forward))
        self.snapshot = self.enterContext(patch.object(crescendo, "local_snapshot", Mock(), create=True))
        self.snapshot.read.return_value = {"observed_at": NOW}
        self.req = dict(method="fleet.read", id="bfc0668f-5b6c-48da-a7c6-3b5964ef6e1e",
                        v=1, context=KEY, revision=ctx.digest(self.row))

    def forward(self, role, msg):
        return {"result": channel.dispatch(role, "pvem-bridge", msg)}

    def bridge(self, extra=b""):
        source = SimpleNamespace(buffer=io.BytesIO(ctx.encode(self.req) + b"\n" + extra), isatty=lambda: False)
        with patch.object(sys, "stdin", source):
            return channel.bridge(KEY, DEVICE, MARKER)

    def dispatch(self, role="local", principal="pvem-bridge"):
        msg = dict(key=KEY, device=DEVICE, enrollment=MARKER, request=self.req)
        return channel.dispatch(role, principal, msg)

    def test_exact_inventory_shape_required(self):
        self.assertEqual(ctx.context(KEY), self.row)
        with self.assertRaises(ValueError):
            ctx.context("other")
        for delta in (dict(controls={"local": "other"}), dict(controls={**LOCAL, **HTTPS}),
                      dict(controls={**LOCAL, "session_host": "invalid"}), dict(operators=["operator"]),
                      dict(devices={"another": "read"}), dict(devices={DEVICE: "propose"}),
                      dict(devices={DEVICE: "session"}), dict(devices={DEVICE: "read", "other": "read"}),
                      dict(provision={}), dict(expires=NOW)):
            with self.subTest(delta=delta), patch.dict(self.row, delta), self.assertRaises(ValueError):
                ctx.context(KEY)

    def test_closed_local_method_set(self):
        for method in ("agent.snapshot", "terraform.project", "terraform.plan", "automation.check",
                       "automation.status", "clone.propose", "clone.status", *channel.session.METHODS):
            req = dict(self.req, method=method)
            if method in (*channel.session.METHODS, "terraform.plan", "automation.check", "automation.status", "clone.propose"):
                req["args"] = {}
            with self.subTest(method=method), self.assertRaises(ValueError):
                operations.authorize(KEY, DEVICE, req, (method,))
        self.assertFalse(self.snapshot.mock_calls)
        self.reader.assert_not_called()

    def test_only_local_socket_and_revalidate_at_both_boundaries(self):
        self.assertEqual(channel.USERS["local"], "pvem-reader")
        self.assertEqual(channel.SOCKETS["local"], "/run/pvem-local.sock")
        for method in ("fleet.read", "fleet.capacity"):
            self.req["method"] = method
            self.assertEqual(self.bridge()["result"], self.snapshot.read.return_value)
            self.assertEqual(self.call.call_args.args[0], "local")
            self.snapshot.read.assert_called_once_with(self.row, method)
            self.assertEqual(self.snapshot.validate.call_count, 2)
            self.snapshot.validate.assert_called_with(self.snapshot.read.return_value, self.row, method, NOW)
            self.snapshot.reset_mock()
        self.assertEqual([c.args[1] for c in self.journal.syslog.call_args_list],
                         ["inventory complete", "capacity complete"])
        self.reader.assert_not_called()

    def test_no_cross_role_or_argument_escape(self):
        for role in ("reader", "logs", "planner", "executor", "session", "snapshot"):
            with self.subTest(role=role), self.assertRaises(ValueError):
                self.dispatch(role)
        for principal in ("operator", "pvem-reader", "pvem-planner"):
            with self.assertRaises(ValueError):
                self.dispatch(principal=principal)
        with patch.dict(self.req, args={}), self.assertRaises(ValueError):
            self.bridge()
        with self.assertRaises(ValueError):
            self.bridge(b"{}\n")
        self.call.assert_not_called()
        self.journal.syslog.assert_not_called()
        self.assertFalse(self.snapshot.mock_calls)

    def test_no_fallback_after_snapshot_error_or_invalid_reply(self):
        self.snapshot.read.side_effect = FileNotFoundError()
        with self.assertRaises(FileNotFoundError):
            self.bridge()
        self.assertEqual(self.call.call_count, 1)
        self.journal.syslog.assert_called_once_with(self.journal.LOG_NOTICE, "inventory failed")
        self.snapshot.read.side_effect = None
        self.snapshot.validate.side_effect = ValueError()
        with self.assertRaises(ValueError):
            self.dispatch()
        self.call.side_effect = lambda *_: {"result": {"private": "unexpected"}}
        with self.assertRaises(ValueError):
            self.bridge()
        self.snapshot.validate.side_effect = None
        self.call.side_effect = lambda *_: {"result": {}, "raw": "unexpected"}
        with self.assertRaises(ValueError):
            self.bridge()
        self.reader.assert_not_called()

    def test_revocation_and_context_replacement_interrupt_inflight(self):
        self.current.return_value = "a" * 32
        with self.assertRaises(ValueError):
            self.bridge()
        self.call.assert_not_called()
        self.current.return_value = MARKER
        def revoke(*args):
            self.current.return_value = "d" * 32
            return {}
        self.snapshot.read.side_effect = revoke
        with self.assertRaises(ValueError):
            self.dispatch()
        self.current.return_value = MARKER
        self.call.side_effect = lambda *_: {"result": revoke()}
        with self.assertRaises(ValueError):
            self.bridge()
        self.current.return_value = MARKER
        for delta in (dict(site="different"), dict(node="different"), dict(controls=HTTPS)):
            with patch.dict(self.row):
                self.snapshot.read.side_effect = lambda *_: self.row.update(delta) or {}
                with self.assertRaises(ValueError):
                    self.dispatch()
        self.reader.assert_not_called()

    def test_legacy_revision_stays_https_even_on_failure(self):
        self.row["controls"] = HTTPS
        with self.assertRaises(ValueError):
            self.bridge()
        self.call.assert_not_called()
        self.req["revision"] = ctx.digest(self.row)
        with self.assertRaises(ValueError):
            self.dispatch("local")
        self.reader.side_effect = None
        with patch.object(operations, "inventory", return_value={"observed_at": NOW}) as inventory:
            self.assertEqual(self.bridge()["result"], {"observed_at": NOW})
            inventory.assert_called_once_with(self.reader.return_value, self.row)
        self.reader.side_effect = OSError()
        with self.assertRaises(OSError):
            self.bridge()
        self.assertEqual([call.args[0] for call in self.call.call_args_list], ["reader", "reader"])
        self.assertFalse(self.snapshot.mock_calls)

    def test_real_snapshot_reader_and_wire_validation_without_api(self):
        inventory = dict(observed_at=NOW, online=1, quorate=1, visible_guests=3, running=2,
                         node=dict(cpu=0.25, maxcpu=4, mem=1, maxmem=2, uptime=10))
        capacity = dict(observed_at=NOW, site="synthetic", node="edge", online=1, quorate=1, cpu=0.25,
                        maxcpu=4, mem=1, maxmem=2, storage=[dict(storage="lab", total=2, used=1, avail=1, shared=0)])
        sample = dict(revision=self.req["revision"], inventory=inventory, capacity=capacity)
        with patch.object(crescendo, "local_snapshot", local_snapshot), \
             patch.object(local_snapshot, "_snapshot", return_value=sample):
            for method, result in (("fleet.read", inventory), ("fleet.capacity", capacity)):
                self.req["method"] = method
                self.assertEqual(self.bridge(), dict(v=1, context=KEY, id=self.req["id"],
                                                     revision=self.req["revision"], result=result))
            with patch.dict(sample, capacity=None), self.assertRaises(ValueError):
                self.bridge()
            self.req["method"] = "fleet.read"
            with patch.dict(sample, capacity=None):
                self.assertEqual(self.bridge()["result"], inventory)
            for delta in (dict(revision="0"*64), dict(inventory=dict(inventory, observed_at=NOW-120)),
                          dict(capacity=dict(capacity, node="another")), dict(inventory=dict(inventory, extra=True))):
                with patch.dict(sample, delta), self.assertRaises(ValueError):
                    self.bridge()
            self.call.side_effect = lambda *_: {"result": dict(inventory, extra=True)}
            with self.assertRaises(ValueError):
                self.bridge()
        self.reader.assert_not_called()
