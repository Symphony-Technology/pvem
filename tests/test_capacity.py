"""Paired capacity from synthetic records through the real bridge and API reader."""
import contextlib
import io
import subprocess
import sys
import time
import unittest
import uuid
from pathlib import Path
from unittest.mock import patch

from capacity_lab import FIXED_TIME, Lab, NODES, fixture
from crescendo import capacity, channel, context as ctx
import pair_device as client

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "tests/capacity_lab.py"


def frame(req):
    return ctx.encode(req) + b"\n"


class Capacity(unittest.TestCase):
    def setUp(self):
        self.lab = Lab(NODES[0])
        self.req = self.lab.request

    def test_fixtures_match_real_read_path_and_export_no_upstream_details(self):
        saved = ctx.decode((ROOT / "docs/crescendo/fixtures/capacity.json").read_bytes())
        self.assertEqual(fixture(), saved)
        for sample in saved:
            lab = Lab(sample["node"])
            wire = lab.exchange(frame(sample["request"]), FIXED_TIME)
            self.assertEqual(ctx.decode(wire), sample["response"])
            self.assertNotIn(b"private", wire)
            self.assertNotIn(b"Authorization", wire)
            base = "/nodes/" + sample["node"]
            self.assertEqual(lab.paths, ["/cluster/status", base + "/status", base + "/storage"])
            self.assertEqual([s["storage"] for s in sample["response"]["result"]["storage"]], ["local", "pool"])

    def test_reference_client_via_disposable_stdio_peer(self):
        for node in NODES:
            lab = Lab(node)
            inv = {**lab.row, "context": lab.key, "revision": lab.request["revision"], "grant": "read"}
            command = [sys.executable, "-B", str(LAB), node]
            with patch.object(client, "connection", return_value=(inv, command)), \
                    contextlib.redirect_stdout(io.StringIO()) as output:
                client.read(lab.device, "fleet.capacity")
            capacity.validate(ctx.decode(output.getvalue().encode()), inv, time.time())

    def test_refused_stdio_has_no_response(self):
        for scenario in ("revoked", "revoke-in-flight", "stale", "wrong-node"):
            with self.subTest(scenario=scenario):
                proc = subprocess.run([sys.executable, "-B", str(LAB), NODES[0], "--scenario", scenario],
                                      input=frame(self.req), capture_output=True, timeout=5)
                self.assertNotEqual(proc.returncode, 0)
                self.assertEqual(proc.stdout, b"")
                self.assertEqual(proc.stderr, b"Synthetic capacity read refused\n")

    def test_unapproved_device_context_route_and_expiry_stop_before_http(self):
        for change in (dict(context="lab-edge-02"), dict(revision="0"*64),
                       dict(args={"node": "edge-02"}), dict(v=True), dict(id="invalid")):
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.lab.exchange(frame(dict(self.req, **change)))
        for attr, value in (("marker", "0"*32), ("device", "unapproved"), ("authorized", b"")):
            with patch.object(self.lab, attr, value), self.assertRaises(ValueError):
                self.lab.exchange(frame(self.req))
        with self.assertRaises(ValueError):
            self.lab.exchange(frame(self.req), now=self.lab.row["expires"])
        self.lab.row["route"]["host"] = "other.example.invalid"
        with self.assertRaises(ValueError):
            self.lab.exchange(frame(self.req))
        self.assertFalse(self.lab.paths)

    def test_capacity_requires_explicit_api_read_at_bridge_and_dispatch(self):
        for lab in (Lab(NODES[0], grant="propose"), Lab(NODES[0], api_pin=None)):
            with self.assertRaises(ValueError):
                lab.exchange(frame(lab.request))
            self.assertFalse(lab.paths)
            msg = dict(key=lab.key, device=lab.device, request=lab.request, enrollment=lab.marker)
            with patch.object(ctx, "protected_bytes", lab.protected), patch.object(channel.pve, "Reader") as api:
                with self.assertRaises(ValueError):
                    channel.dispatch("reader", "pvem-bridge", msg)
                api.assert_not_called()
                for method in ("fleet.read", "agent.snapshot"):
                    channel.ops.authorize(lab.key, lab.device, dict(lab.request, method=method), (method,))
        changed = Lab(NODES[0], scenario="grant-changed")
        with self.assertRaises(ValueError):
            changed.exchange(frame(changed.request))
        self.assertEqual(len(changed.paths), 3)
        with patch.object(client, "connection", return_value=({"grant": "propose"}, [])), \
                patch.object(client.subprocess, "run") as run:
            with self.assertRaises(ValueError):
                client.read("lab", "fleet.capacity")
            run.assert_not_called()

    def test_wrong_principal_or_reader_role(self):
        msg = dict(key=self.lab.key, device=self.lab.device, request=self.req, enrollment=self.lab.marker)
        with patch.object(ctx, "protected_bytes", self.lab.protected), patch.object(channel.pve, "Reader") as api:
            for role, principal in (("reader", "operator"), ("reader", "pvem-planner"), ("snapshot", "pvem-bridge")):
                with self.assertRaises(ValueError):
                    channel.dispatch(role, principal, msg)
            api.assert_not_called()

    def test_pin_or_membership_failure_stops_before_node_reads(self):
        other = Lab(NODES[0], api_pin="f" * 64)
        with self.assertRaises(ValueError):
            other.exchange(frame(other.request))
        self.assertEqual(other.paths, [])
        for idx, change in ((0, dict(name="wrong")), (0, dict(quorate=0)), (1, dict(online=0)),
                            (1, dict(name="missing")), (1, dict(online=True))):
            lab = Lab(NODES[0])
            lab.data["/cluster/status"][idx].update(change)
            with self.assertRaises(ValueError):
                lab.exchange(frame(lab.request))
            self.assertEqual(lab.paths, ["/cluster/status"])

    def test_bad_upstream_storage_or_missing_metrics_fail_closed(self):
        for change in (dict(active=0), dict(enabled=0), dict(shared=True), dict(used=-1),
                       dict(total=0), dict(avail=2**63), dict(storage="local"), dict(storage="/private")):
            lab = Lab(NODES[0])
            lab.data["/nodes/edge-01/storage"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                lab.exchange(frame(lab.request))
        for change in (dict(cpu=True), dict(cpu=1.01), dict(cpu=None), dict(cpuinfo={"cpus": 0}),
                       dict(memory={"used": 9, "total": 5})):
            lab = Lab(NODES[0])
            lab.data["/nodes/edge-01/status"].update(change)
            with self.assertRaises(ValueError):
                lab.exchange(frame(lab.request))
        for size in (0, 33):
            lab = Lab(NODES[0])
            path = "/nodes/edge-01/storage"
            lab.data[path] = [dict(lab.data[path][0], storage=f"pool{i}") for i in range(size)]
            with self.assertRaises(ValueError):
                lab.exchange(frame(lab.request))

    def test_client_rejects_wrong_identity_scope_time_and_extra_output(self):
        inv = {**self.lab.row, "context": self.lab.key, "revision": self.req["revision"], "grant": "read"}
        good = ctx.decode(self.lab.exchange(frame(self.req), FIXED_TIME))
        result = good["result"]
        capacity.validate(result, inv, FIXED_TIME + 119)
        bad = [dict(good, id=str(uuid.uuid4())), dict(good, context="other"), dict(good, v=True)]
        for change in (dict(observed_at=FIXED_TIME - 120), dict(observed_at=FIXED_TIME + 1),
                       dict(node=NODES[1]), dict(site="other"), dict(extra="private"),
                       dict(storage=result["storage"][::-1])):
            bad.append(dict(good, result={**result, **change}))
        with (patch.object(client, "connection", return_value=(inv, [])),
              patch.object(client.uuid, "uuid4", return_value=self.req["id"]),
              patch.object(client.time, "time", return_value=FIXED_TIME),
              patch.object(client.subprocess, "run") as run,
              contextlib.redirect_stdout(io.StringIO()) as output):
            for wire in [frame(reply) for reply in bad] + [frame(good) + b"\n", ctx.encode(good)]:
                run.return_value.stdout = wire
                with self.assertRaises(ValueError):
                    client.read(self.lab.device, "fleet.capacity")
            self.assertEqual(output.getvalue(), "")
