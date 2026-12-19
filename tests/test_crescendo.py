"""CW-01 acceptance tests. Never contact a PVE node."""
import copy
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from crescendo import context as ctx, operations as ops

ID = "e255e0a9-41b8-4712-bd4c-c7afffd0b042"
SITE = dict(site="lab", workspace="client", environment="dev", stack="blog", change="CHG-7",
            route=dict(kind="mesh", provider="netbird", host="ops.example.test", port=22),
            node="edge", operators=["alice"], expires=4102444800,
            devices={"mac": "propose", "view": "read"}, controls={"api": "b"*64},
            provision=dict(template=901, source_digest="a"*40, pool="lab", storage="ssd",
                           ids=[311, 312], reserved=[192, 193], min_free_bytes=2000000000))
ARGS = dict(template=901, node="edge", storage="ssd", vmid=311, name="test-vm", why="CHG-7")


class FakePVE:
    policy_digest = "b"*64

    def __init__(self):
        self.reads = {
            "/cluster/status": [dict(type="cluster", name="lab", quorate=1),
                                dict(type="node", name="edge", online=1)],
            "/cluster/resources?type=vm": [dict(node="edge", vmid=901, type="qemu", template=1,
                                                status="stopped", description="private")],
            "/cluster/resources?type=node": [dict(node="edge", status="online", cpu=0.31),
                                             dict(node="other", status="online", cpu=0.1)],
            "/cluster/nextid?vmid=311": 311,
            "/nodes/edge/qemu/901/config": dict(template=1, digest="a"*40, scsi0="ssd:disk"),
            "/nodes/edge/storage/ssd/status": dict(active=1, enabled=1, avail=5000000000, content="images"),
        }
        self.writes = []

    def get(self, path):
        return self.reads[path]

    def clone(self, args, pool):
        self.writes.append((args, pool))
        return "UPID:edge:1234:0000:0000:qmclone:901:operator@pve:"


class Contract(unittest.TestCase):
    def setUp(self):
        self.row = copy.deepcopy(SITE)
        self.enterContext(patch.object(ctx, "protected", side_effect=lambda _: copy.deepcopy(self.row)))
        self.pair = self.enterContext(patch.object(ops.pairing, "current", return_value="test"))
        self.api = FakePVE()
        d = self.enterContext(tempfile.TemporaryDirectory())
        self.db = sqlite3.connect(Path(d) / "jobs")
        self.addCleanup(self.db.close)
        self.queue = ops.Queue(self.db, self.api)
        self.request = dict(context="blog", revision=ctx.digest(self.row), id=ID,
                            method="clone.propose", args=ARGS, v=1)

    def submit(self):
        return self.queue.remote("blog", "mac", self.request, "test")

    def test_C1_identity_and_expiry(self):
        with self.assertRaises(ValueError):
            ctx.context("../outside")
        self.row["environment"] = "prod"
        with self.assertRaises(ValueError):
            self.submit()
        self.row["expires"] = 0
        with self.assertRaises(ValueError):
            ctx.context("blog")

    def test_C3_scope(self):
        result = ops.inventory(self.api, self.row)
        self.assertEqual(result["node"]["cpu"], 0.31)
        self.assertIsNone(result["node"]["mem"])
        self.assertNotIn("private", str(result))
        self.assertNotIn("other", str(result))
        for method in ("clone.propose", "approve", "shell", "chat.attach", "vm.delete"):
            with self.assertRaises(ValueError):
                self.queue.remote("blog", "view", dict(self.request, method=method), "test")

    def test_CW04_snapshot_routing_and_revocation(self):
        from crescendo import channel
        request = {k: v for k, v in self.request.items() if k != "args"}
        request["method"] = "agent.snapshot"
        msg = dict(key="blog", device="view", request=request, enrollment="test")
        with patch("crescendo.observer.read", return_value={"request_id": ID}) as read, \
                patch.object(channel.pve, "Reader", side_effect=AssertionError):
            self.assertEqual(channel.dispatch("snapshot", "pvem-bridge", msg), {"request_id": ID})
            with self.assertRaises(ValueError):
                channel.dispatch("reader", "pvem-bridge", msg)
            read.assert_called_once_with("blog", self.row, ID)
            with self.assertRaises(ValueError):
                channel.dispatch("snapshot", "pvem-bridge", dict(msg, enrollment="revoked"))
            with self.assertRaises(ValueError):
                channel.dispatch("snapshot", "pvem-bridge", dict(msg, request=dict(request, args={})))
            with self.assertRaises(ValueError):
                ops.authorize("blog", "view", request, ("clone.propose", "clone.status"))
            self.row["change"] = "CHG-8"
            with self.assertRaises(ValueError):
                channel.dispatch("snapshot", "pvem-bridge", msg)
            self.assertEqual(read.call_count, 1)

    def test_C4_refuse_unsafe_clone(self):
        for override in [dict(node="other"), dict(pool="other"), dict(vmid=192), dict(vmid=True),
                         dict(storage="elsewhere"), dict(template=902), dict(why="CHG-8")]:
            with self.assertRaises(ValueError):
                self.queue.remote("blog", "mac", dict(self.request, args={**ARGS, **override}), "test")
        for path, change in [
            ("/cluster/status", lambda x: x[0].update(quorate=0)),
            ("/cluster/resources?type=vm", lambda x: x.append(dict(type="lxc", vmid=311))),
            ("/nodes/edge/storage/ssd/status", lambda x: x.update(avail=1)),
            ("/nodes/edge/qemu/901/config", lambda x: x.update(onboot=1)),
            ("/nodes/edge/qemu/901/config", lambda x: x.update(digest="b"*40)),
        ]:
            self.api = self.queue.api = FakePVE()
            change(self.api.reads[path])
            with self.assertRaises(ValueError):
                self.submit()
        self.assertFalse(self.api.writes)

    def test_C5_drift_revocation_and_wrong_approver(self):
        plan = self.submit()
        for actor, sha in [("bob", plan["digest"]), ("alice", "0"*64), ("pvem-bridge", plan["digest"])]:
            with self.assertRaises(ValueError):
                self.queue.approve(actor, ID, sha)
        self.row["devices"].pop("mac")
        with self.assertRaises(ValueError):
            self.queue.approve("alice", ID, plan["digest"])
        self.row = copy.deepcopy(SITE)
        self.api.reads["/nodes/edge/qemu/901/config"]["lock"] = "backup"
        with self.assertRaises(ValueError):
            self.queue.approve("alice", ID, plan["digest"])
        self.assertFalse(self.api.writes)

    def test_C6_lost_reply_is_not_replayed(self):
        plan = self.submit()
        with patch.object(self.api, "clone", side_effect=TimeoutError) as send:
            receipt = self.queue.approve("alice", ID, plan["digest"])
            self.assertEqual(receipt["state"], "uncertain")
            self.assertEqual(self.submit()["state"], "uncertain")
            with self.assertRaises(ValueError):
                self.queue.approve("alice", ID, plan["digest"])
            send.assert_called_once()

    def test_C6_submit_once_and_confirm_success(self):
        plan = self.submit()
        self.assertEqual(plan, self.submit())
        self.assertEqual(plan["state"], "pending")
        self.assertEqual(self.queue.review("alice", ID)["args"], ARGS)
        self.assertFalse(self.api.writes)
        pending = self.queue.approve("alice", ID, plan["digest"])
        self.assertEqual(pending["state"], "submitted")
        with self.assertRaises(ValueError):
            self.queue.approve("alice", ID, plan["digest"])
        self.assertEqual(self.api.writes, [(ARGS, "lab")])
        self.api.reads.update({
            "/nodes/edge/tasks/UPID:edge:1234:0000:0000:qmclone:901:operator@pve:/status":
                dict(status="stopped", exitstatus="OK"),
            "/nodes/edge/qemu/311/config": dict(name="test-vm", scsi0="ssd:vm-311-disk-0"),
            "/nodes/edge/qemu/311/status/current": dict(status="stopped")})
        self.api.reads["/cluster/resources?type=vm"].append(
            dict(node="edge", vmid=311, pool="lab", type="qemu", status="stopped"))
        req = {k:v for k,v in self.request.items() if k != "args"}
        req["method"] = "clone.status"
        self.assertEqual(self.queue.remote("blog", "mac", req, "test")["state"], "verified")
        self.assertNotIn("operator@", json.dumps(self.submit()))

    def test_C1_session_bound_to_context_and_named_operator(self):
        from types import SimpleNamespace
        from crescendo import chat
        name = f"cw-blog-codex-{ctx.digest(SITE)}-abcdef012345"
        args = SimpleNamespace(action="attach", session=name)
        for item in [patch.object(chat.os, "geteuid", return_value=1000),
                     patch.object(ctx, "login", return_value="alice"),
                     patch.object(chat.sys.stdin, "isatty", return_value=True),
                     patch.object(chat.sys.stdout, "isatty", return_value=True)]:
            self.enterContext(item)
        sessions = self.enterContext(patch.object(chat, "sessions", return_value={name: 1}))
        call = self.enterContext(patch.object(chat.subprocess, "call"))
        with self.assertRaises(ValueError):
            chat.run(args)
        sessions.return_value = {name: 0}
        self.row["change"] = "CHG-8"
        with self.assertRaises(ValueError):
            chat.run(args)
        call.assert_not_called()
        self.row = copy.deepcopy(SITE)
        chat.run(args)
        self.assertIn("attach-session -t =" + name, call.call_args.args[0])

    def test_C3_framing_and_roles(self):
        from io import BytesIO
        from crescendo import channel
        for msg in [b'{"a":1,"a":2}\n', b'{}', b'[]\n', b'{"a":NaN}\n', b' '*4096+b'{}\n']:
            with self.assertRaises(ValueError):
                channel.read(BytesIO(msg))
        with self.assertRaises(ValueError):
            channel.dispatch("executor", "pvem-bridge", {"review": ID, "approve": "0"*64})
        with self.assertRaises(ValueError):
            channel.dispatch("reader", "alice", {"review": ID})
        req = dict(v=1, context="blog", revision=ctx.digest(SITE), id=ID, method="fleet.read")
        msg = {"key":"blog", "device":"view", "enrollment":"test", "request":req}
        with patch.object(channel.pve, "Reader", return_value=self.api):
            self.assertEqual(channel.dispatch("reader", "pvem-bridge", msg)["visible_guests"], 1)
            with self.assertRaises(ValueError):
                channel.dispatch("reader", "pvem-bridge", dict(msg, device="revoked"))

    def test_C5_expiry_and_id_reuse(self):
        plan = self.submit()
        with self.assertRaises(ValueError):
            self.queue.remote("blog", "mac", dict(self.request, args={**ARGS, "name":"other"}), "test")
        with patch.object(ctx.time, "time", return_value=plan["expires"]):
            with self.assertRaises(ValueError):
                self.queue.approve("alice", ID, plan["digest"])
        self.assertFalse(self.api.writes)

    def test_C7_https_get_only_no_redirects(self):
        from crescendo.pve import Reader, Executor
        from http.client import HTTPSConnection
        from urllib.parse import parse_qs
        api = Reader.__new__(Reader)
        api.host, api.port, api.tls, api.auth = "pve.test", 8006, object(), "fixture"
        api.policy_digest = "b"*64
        dest = self.enterContext(patch("crescendo.pve.destination", return_value=({}, b"ca", api.policy_digest)))
        with patch("http.client.HTTPSConnection", spec=HTTPSConnection) as conn:
            resp = conn.return_value.getresponse.return_value
            resp.status = 302
            with self.assertRaises(ValueError):
                api.get("/cluster/status")
            self.assertEqual(conn.call_count, 1)
            conn.return_value.close.assert_called_once()
            with self.assertRaises(ValueError):
                api._request("/clone", {"full":1})
            writer = Executor.__new__(Executor)
            writer.__dict__.update(api.__dict__)
            resp.status = 200
            resp.read.return_value = b'{"data":"ok"}'
            self.assertEqual(writer.clone(ARGS, "lab"), "ok")
            method, path, body, _ = conn.return_value.request.call_args.args
            self.assertEqual((method, path), ("POST", "/api2/json/nodes/edge/qemu/901/clone"))
            self.assertEqual(parse_qs(body), {"newid":["311"], "name":["test-vm"], "full":["1"],
                                              "pool":["lab"], "storage":["ssd"]})
            dest.return_value = ({}, b"changed", "d"*64)
            conn.reset_mock()
            with self.assertRaises(ValueError):
                writer.clone(ARGS, "lab")
            conn.assert_not_called()
