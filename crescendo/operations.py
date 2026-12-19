"""Authorize scoped requests and keep PVE mutations on the reviewed HTTPS path."""

import re
import time
import uuid
from urllib.parse import quote

from . import context as ctx
from . import pairing, session
from .context import digest, encode, decode, require


def authorize(key, device, req, methods):
    require(isinstance(req, dict) and req["method"] in methods)
    fields = {"context", "revision", "id", "method", "v"}
    paired = req["method"] in session.METHODS
    if paired or req["method"] in ("clone.propose", "terraform.plan", "automation.status", "automation.check"):
        fields.add("args")
    require(set(req) == fields and type(req["v"]) is int and req["v"] == 1)
    require(str(uuid.UUID(req["id"], version=4)) == req["id"])
    row = ctx.context(key)
    require(req["context"] == key and digest(row) == req["revision"])
    require(device in row["devices"])
    local = ctx.local_inventory(key, row)
    if local:
        require(req["method"] in ("fleet.read", "fleet.capacity", "agent.logs"))
    require((row["devices"][device] == "session") == paired)
    if paired:
        session.validate_request(req)
        pairing.host_key(row)
        return row
    if req["method"] == "agent.logs":
        from . import log_access
        require(row["devices"][device] == "read")
        log_access.authorize(key, device, row)
    elif req["method"] == "fleet.capacity":
        require(row["devices"][device] == "read" and (local or row.get("controls", {}).get("api")))
    elif req["method"] not in ("fleet.read", "agent.snapshot", "terraform.project", "terraform.plan", "automation.status", "automation.check"):
        require(row["devices"][device] == "propose" and row["provision"] is not None)
    return row


def check_destination(api, row):
    pin = row.get("controls", {}).get("api")
    require(pin and pin == api.policy_digest)


def membership(api, row):
    check_destination(api, row)
    members = api.get("/cluster/status")
    clusters = [x for x in members if x["type"] == "cluster"]
    require(len(clusters) == 1 and clusters[0]["name"] == row["site"])
    nodes = [x for x in members if x["type"] == "node" and x["name"] == row["node"]]
    require(len(nodes) == 1)
    return clusters[0].get("quorate"), nodes[0].get("online")


def inventory(api, row):
    quorum, online = membership(api, row)
    visible = api.get("/cluster/resources?type=node")
    nodes = [x for x in visible if x["node"] == row["node"]]
    require(len(nodes) == 1)
    metrics = {k: nodes[0].get(k) for k in ("cpu", "maxcpu", "mem", "maxmem", "uptime")}
    require(all(v is None or type(v) in (float, int) and v >= 0 for v in metrics.values()))
    guests = [x for x in api.get("/cluster/resources?type=vm") if x.get("node") == row["node"]]
    return {"observed_at": int(time.time()), "quorate": quorum, "online": online,
            "node": metrics, "visible_guests": len(guests),
            "running": sum(g.get("status") == "running" for g in guests)}


def preflight(api, row, args):
    # Paired session requests never use the provisioning or maintenance stack.
    import pvem_ops
    pvem_ops.validate("vm_provision", args)
    cfg = row["provision"]
    require(set(cfg) == {"template", "source_digest", "pool", "storage", "ids", "reserved", "min_free_bytes"})
    ctx.identifier(cfg["pool"])
    require(args["node"] == row["node"] and args["template"] == cfg["template"]
            and args["storage"] == cfg["storage"] and args["why"] == row["change"])
    require(all(isinstance(cfg[k], list) and all(type(v) is int for v in cfg[k]) for k in ("ids", "reserved")))
    vid, src = args["vmid"], args["template"]
    require(vid in cfg["ids"] and vid != src and not {vid, src}.intersection(cfg["reserved"]))
    require(membership(api, row) == (1, 1))
    guests = api.get("/cluster/resources?type=vm")
    require(all(int(g["vmid"]) != vid for g in guests))
    require(int(api.get(f"/cluster/nextid?vmid={vid}")) == vid)
    sources = [g for g in guests if int(g["vmid"]) == src]
    require(len(sources) == 1)
    g = sources[0]
    require(g["node"] == row["node"] and g["type"] == "qemu" and g["status"] == "stopped" and g["template"] == 1)
    base = "/nodes/" + row["node"]
    source = api.get(f"{base}/qemu/{src}/config")
    require(source["template"] == 1 and not source.get("lock") and not source.get("onboot"))
    require(re.fullmatch("[a-f0-9]{40}", cfg["source_digest"]) and source["digest"] == cfg["source_digest"])
    store = api.get(base + "/storage/" + cfg["storage"] + "/status")
    require(store["active"] == 1 and store["enabled"] == 1 and "images" in store["content"].split(","))
    require(type(cfg["min_free_bytes"]) is int and store["avail"] >= cfg["min_free_bytes"] > 0)
    return {"api": api.policy_digest, "pool": cfg["pool"], "source_digest": source["digest"], "min_free_bytes": cfg["min_free_bytes"]}


def completion(api, plan, upid):
    args = plan["args"]
    base = "/nodes/" + args["node"]
    task = api.get(base + "/tasks/" + quote(upid, safe=":@") + "/status")
    if task["status"] == "running":
        return "submitted"
    require(task["status"] == "stopped" and task.get("exitstatus") == "OK")
    vid = args["vmid"]
    rows = [r for r in api.get("/cluster/resources?type=vm") if int(r["vmid"]) == vid]
    require(len(rows) == 1 and rows[0]["node"] == args["node"] and rows[0]["type"] == "qemu"
            and rows[0]["pool"] == plan["target"]["pool"])
    config = api.get(f"{base}/qemu/{vid}/config")
    require(not config.get("lock") and not config.get("template") and not config.get("onboot"))
    require(config["name"] == args["name"] and api.get(f"{base}/qemu/{vid}/status/current")["status"] == "stopped")
    disks = [v for k, v in config.items() if re.fullmatch(r"(scsi|virtio|sata|ide)\d+", k)
             and "media=cdrom" not in str(v)]
    require(disks and all(v.startswith(args["storage"] + ":") for v in disks))
    return "verified"


class Queue:
    """Single coordinator. Commit the claim before POST. Never reclaim uncertain IDs."""

    def __init__(self, db, api):
        self.db, self.api = db, api
        db.execute("""CREATE TABLE IF NOT EXISTS jobs (
            id TEXT PRIMARY KEY, plan BLOB NOT NULL, state TEXT NOT NULL,
            reviewer TEXT, upid TEXT, updated INTEGER NOT NULL)""")

    def load(self, job):
        row = self.db.execute("SELECT plan, state, upid FROM jobs WHERE id=?", (job,)).fetchone()
        require(row)
        return decode(row[0]), row[1], row[2]

    def receipt(self, job):
        plan, state, _ = self.load(job)
        if state == "pending" and time.time() >= plan["expires"]:
            state = "expired"
        return {"id": job, "state": state, "digest": digest(plan), "expires": plan["expires"]}

    def remote(self, key, device, req, enrollment):
        row = authorize(key, device, req, ("clone.propose", "clone.status"))
        require(pairing.current(key, device, req["revision"]) == enrollment)
        check_destination(self.api, row)
        job = req["id"]
        if req["method"] == "clone.propose":
            if not self.db.execute("SELECT 1 FROM jobs WHERE id=?", (job,)).fetchone():
                target = preflight(self.api, row, req["args"])
                now = int(time.time())
                plan = {**ctx.summary(key, row), "device": device, "enrollment": enrollment, "id": job,
                        "args": req["args"], "target": target, "created": now,
                        "expires": min(row["expires"], now + 300)}
                with self.db:
                    self.db.execute("INSERT OR IGNORE INTO jobs VALUES(?,?,'pending',NULL,NULL,?)",
                                    (job, encode(plan), now))
        plan, state, upid = self.load(job)
        require(plan["enrollment"] == enrollment)
        require(plan["context"] == key and plan["device"] == device and plan["revision"] == req["revision"])
        if "args" in req:
            require(encode(req["args"]) == encode(plan["args"]))
        elif state == "submitted":
            try:
                result = completion(self.api, plan, upid)
            except (ValueError, KeyError, TypeError):
                result = "uncertain"
            with self.db:
                self.db.execute("UPDATE jobs SET state=?,updated=? WHERE id=? AND state='submitted'",
                                (result, int(time.time()), job))
        return self.receipt(job)

    def review(self, actor, job):
        plan, state, _ = self.load(job)
        row = ctx.operator(plan["context"], plan["revision"], actor)
        require(pairing.current(plan["context"], plan["device"], plan["revision"]) == plan["enrollment"])
        check_destination(self.api, row)
        require(plan["target"]["api"] == self.api.policy_digest)
        require(row["devices"].get(plan["device"]) == "propose")
        require(state == "pending" and time.time() < plan["expires"])
        return plan

    def approve(self, actor, job, sha):
        plan = self.review(actor, job)
        require(sha == digest(plan))
        row = ctx.operator(plan["context"], plan["revision"], actor)
        require(preflight(self.api, row, plan["args"]) == plan["target"])
        # Serialize claims for the same site and VMID, including different request IDs.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            require(self.review(actor, job) == plan)
            for (raw,) in self.db.execute("SELECT plan FROM jobs WHERE state IN ('uncertain','submitted')"):
                other = decode(raw)
                require(other["site"] != plan["site"] or other["args"]["vmid"] != plan["args"]["vmid"])
            self.db.execute("UPDATE jobs SET state='uncertain',reviewer=?,updated=? WHERE id=?",
                            (actor, int(time.time()), job))
        # Even SIGKILL here leaves a durable uncertainty marker. No automatic retry.
        try:
            upid = self.api.clone(plan["args"], plan["target"]["pool"])
            require(isinstance(upid, str) and upid.startswith("UPID:" + plan["node"] + ":")
                    and re.fullmatch(r"[a-zA-Z0-9@_:!.-]{12,512}", upid))
        except (OSError, ValueError, TypeError, KeyError):
            return self.receipt(job)
        with self.db:
            self.db.execute("UPDATE jobs SET state='submitted', upid=?, updated=? WHERE id=?",
                            (upid, int(time.time()), job))
        return self.receipt(job)
