"""Exercise guided worker enrollment against an in-memory v1 mailbox."""
from contextlib import redirect_stdout
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
import uuid

from crescendo import core_pair as pair, core_transport as transport, context as ctx


class CorePair(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.identity = self.root / "core"
        self.identity.mkdir(mode=0o700)
        self.config = self.identity / "config.json"
        self.config.write_bytes(ctx.encode(dict(core=str(uuid.uuid4()).upper(), worker=str(uuid.uuid4()).upper(),
                                                side="worker", serverPin="a" * 64)))
        self.directory = self.root / "core-pairing"
        self.record = self.directory / "pairing.json"
        self.clock = self.enterContext(patch.object(pair, "_now", return_value=765432100))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.wire = Mock()
        self.wire.fetch.return_value = None
        self.client = self.enterContext(patch.object(transport, "Client", return_value=self.wire))
        self.prompt = Mock(side_effect=["Core.Example", ""])
        self.confirm = Mock()
        self.pause = self.enterContext(patch.object(pair, "_wait", side_effect=AssertionError("Unexpected poll")))
        self.review = str(uuid.uuid4()).upper()
        original = Path.lstat

        def metadata(path):
            # The synthetic temp tree simulates root ownership and protected ancestors.
            fields = list(original(path))
            if path in self.root.parents or path.is_relative_to(self.root):
                fields[4] = 0
                if path in self.root.parents:
                    fields[0] &= ~0o022
            return os.stat_result(fields)

        self.enterContext(patch.object(Path, "lstat", metadata))

    def act(self, action="enrollment", **options):
        pair.run(action, self.identity, self.directory, self.prompt, self.confirm, **options)

    @property
    def saved(self):
        return json.loads(self.record.read_bytes())

    def inbound(self, kind, *, req=None, review=None):
        req = req or self.saved["request"]
        payload = ({"_0": req, "by": "core"} if kind == "withdrawn" else
                   {"_0": {"request": req, "reviewID": review or self.review}})
        return ctx.encode({"version": 1, "message": {kind: payload}})

    def test_complete_guided_command_no_grants_and_withdrawal(self):
        self.pause.side_effect = [None, None, None]
        # The request ID is only known once the operator has accepted the request.
        inbox = iter([None, "approved", "receipt"])
        self.wire.fetch.side_effect = lambda: self.inbound(kind) if (kind := next(inbox)) else None
        self.act()
        self.assertEqual(self.saved["phase"], "paired")
        self.assertEqual(self.saved["review"], self.review)
        self.assertEqual(self.directory.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.record.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("a" * 64, self.record.read_text())
        self.assertEqual([c.args[0] for c in self.confirm.call_args_list], ["PAIR", "CONFIRM"])
        request = self.saved["request"]
        self.assertEqual(request["issued"], 765432100)
        self.assertEqual(request["endpoint"], {"host": "core.example", "port": 8443})
        self.assertEqual(self.wire.send.call_args_list[0].args[0],
                         ctx.encode({"message": {"request": {"_0": request}}, "version": 1}))
        self.assertEqual(self.wire.send.call_args_list[1].args[0], self.inbound("confirmed"))
        self.assertEqual([c.args[0] for c in self.wire.ack.call_args_list],
                         [self.inbound("approved"), self.inbound("receipt")])
        self.assertEqual(list(self.directory.iterdir()), [self.record])
        self.clock.return_value += 700
        self.wire.fetch.side_effect = None
        self.wire.fetch.return_value = self.inbound("withdrawn")
        self.act()
        self.assertEqual(self.saved["phase"], "revoked")
        self.assertEqual(self.wire.send.call_count, 2)

    def test_no_dispatch_on_cancel_or_bad_destination(self):
        for address, port in [("https://core.example", ""), ("core.example", "0"), ("core.example", "-1")]:
            self.prompt.side_effect = [address, port]
            with self.assertRaises(pair.PairingError if port == "-1" else transport.TransportError):
                self.act()
        self.prompt.side_effect = ["core.example", "8443"]
        self.confirm.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.act()
        self.assertFalse(self.record.exists())
        self.client.assert_not_called()

    def test_no_auto_approval_after_pause_or_expiry(self):
        self.act("start")
        self.wire.fetch.return_value = self.inbound("approved")
        self.confirm.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.act()
        self.assertEqual(self.saved["phase"], "requested")
        self.confirm.side_effect = lambda word: setattr(self.clock, "return_value", self.clock.return_value + 600)
        with self.assertRaises(pair.PairingError):
            self.act()
        self.assertEqual(self.saved["phase"], "requested")
        self.wire.ack.assert_not_called()
        self.assertEqual(self.wire.send.call_count, 1)

    def test_timeout_and_resume_never_start_a_second_exchange(self):
        self.pause.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.act()
        initial = self.saved
        self.pause.side_effect = lambda: setattr(self.clock, "return_value", self.clock.return_value + 600)
        with self.assertRaises(pair.PairingError):
            self.act()
        self.assertEqual(self.saved, initial)
        self.assertEqual(self.wire.send.call_count, 1)

    def test_reject_wrong_target_direction_review_and_malformed_frame(self):
        self.act("start")
        req = self.saved["request"]
        for message in [self.inbound("receipt"), self.inbound("confirmed"),
                        self.inbound("approved", req=dict(req, worker=req["core"])),
                        self.inbound("approved", req=dict(req, issued=float(req["issued"]))),
                        self.inbound("approved", req=dict(req, endpoint=dict(req["endpoint"], port=443))),
                        self.inbound("withdrawn", req=dict(req, core=req["worker"])),
                        self.inbound("approved").replace(b'"version":1', b'"version":1,"version":1'),
                        b"bad", b"{}", b"x"*4097]:
            self.wire.fetch.return_value = message
            with self.assertRaises(pair.PairingError):
                self.act("sync")
        self.wire.ack.assert_not_called()
        self.assertEqual(self.saved["phase"], "requested")
        self.wire.fetch.return_value = self.inbound("approved")
        self.act("sync")
        self.wire.fetch.return_value = self.inbound("receipt", review=str(uuid.uuid4()).upper())
        with self.assertRaises(pair.PairingError):
            self.act("sync")
        self.assertEqual(self.saved["phase"], "awaitingReceipt")
        self.assertEqual(self.wire.ack.call_count, 1)

    def test_retry_exact_bytes_after_lost_send_and_ack(self):
        lost = transport.TransportError("offline")
        self.wire.send.side_effect = [lost, None, lost, None]
        with self.assertRaises(transport.TransportError):
            self.act()
        self.assertEqual(self.saved["phase"], "requestPending")
        self.act("sync")
        self.wire.fetch.return_value = self.inbound("approved")
        with self.assertRaises(transport.TransportError):
            self.act("sync")
        self.assertEqual(self.saved["phase"], "confirmationPending")
        self.wire.ack.side_effect = [lost, None, lost, None]
        with self.assertRaises(transport.TransportError):
            self.act("sync")
        self.act("sync")
        self.wire.fetch.return_value = self.inbound("receipt")
        with self.assertRaises(transport.TransportError):
            self.act("sync")
        self.assertEqual(self.saved["phase"], "paired")
        self.act("sync")
        calls = self.wire.send.call_args_list
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0], calls[1])
        self.assertEqual(calls[2], calls[3])
        self.assertEqual(self.confirm.call_count, 2)

    def test_local_status_and_revoke_work_offline_before_delivery(self):
        self.act("start")
        self.client.reset_mock()
        self.act("status", online=False)
        self.act("revoke", online=False)
        self.client.assert_not_called()
        self.assertEqual(self.saved["phase"], "withdrawalPending")
        self.act("revoke")
        self.assertEqual(self.saved["phase"], "revoked")
        withdrawal = self.inbound("withdrawn").replace(b'"by":"core"', b'"by":"worker"')
        self.assertEqual(self.wire.send.call_args.args[0], withdrawal)

    def test_late_withdrawal_is_reviewed_without_revoking_new_request(self):
        self.act("start")
        original = self.saved["request"]
        older = dict(original, id=str(uuid.uuid4()).upper(), issued=original["issued"] - 1)
        self.wire.fetch.return_value = self.inbound("withdrawn", req=older)
        self.confirm.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.act("sync")
        self.wire.ack.assert_not_called()
        self.confirm.side_effect = None
        self.act("sync")
        self.confirm.assert_called_with("ACKNOWLEDGE")
        self.wire.ack.assert_called_once_with(self.wire.fetch.return_value)
        self.assertEqual(self.saved["phase"], "requested")

    def test_withdrawal_survives_delivery_failure_and_cannot_be_silently_replaced(self):
        self.act("start")
        self.wire.send.side_effect = transport.TransportError("offline")
        with self.assertRaises(transport.TransportError):
            self.act("revoke")
        self.assertEqual(self.saved["phase"], "withdrawalPending")
        self.confirm.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.act()
        self.confirm.assert_called_with("REPLACE")
        self.assertEqual(self.saved["phase"], "withdrawalPending")
        self.assertEqual(self.wire.send.call_count, 2)

    def test_identity_drift_and_corrupt_or_exposed_state_fail_closed(self):
        self.act("start")
        self.client.reset_mock()
        self.config.write_bytes(self.config.read_bytes().replace(b"a"*64, b"b"*64))
        with self.assertRaises(pair.PairingError):
            self.act("sync")
        self.record.chmod(0o644)
        with self.assertRaises(pair.PairingError):
            self.act()
        self.record.chmod(0o600)
        self.record.write_bytes(b"{}")
        with self.assertRaises(pair.PairingError):
            self.act()
        self.client.assert_not_called()
