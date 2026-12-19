"""CW-10. The planning worker owns a small receipt ledger, never guest credentials."""
from contextlib import closing
import re
import sqlite3
import time
import uuid

from . import context as ctx, pairing, planner
from .context import require

METHODS = ("automation.status", "automation.check")
TTL = 900
OUTCOMES = {"ansible": {"ready", "failed"},
            "awx": {"external-running", "external-success", "external-failed"}}


def target(policy, device):
    a = policy.get("automation")
    common = {"mode", "name", "vmid", "devices", "host", "port"}
    require(type(a) is dict and a["mode"] in OUTCOMES)
    require(type(a["devices"]) is list and device in a["devices"] and set(a["devices"]) <= set(policy["devices"]))
    require(type(a["vmid"]) is int and a["vmid"] in policy["ids"])
    require(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,46}[a-z0-9])?", a["name"]))
    ctx.route(dict(kind="lan", provider="site", host=a["host"], port=a["port"]))
    if a["mode"] == "ansible":
        require(set(a) == common | {"user", "host_key", "machine", "playbook"})
        require(re.fullmatch("[a-z_][a-z0-9_-]{0,31}", a["user"]) and a["user"] != "root")
        require(a["host_key"] == pairing.public(a["host_key"]))
        require(planner.HEX.fullmatch(a["machine"]) and planner.HEX.fullmatch(a["playbook"]))
    else:
        require(set(a) == common | {"job", "template", "inventory", "commit", "ca"})
        require(all(type(a[k]) is int and 0 < a[k] < 2**63 for k in ("job", "template", "inventory")))
        require(re.fullmatch("[a-f0-9]{40}", a["commit"]) and planner.HEX.fullmatch(a["ca"]))
    return a


def scope(key, device, enrollment, policy):
    return ctx.digest([key, device, enrollment, ctx.digest(policy)])


def ledger():
    db = sqlite3.connect(planner.RELEASES)
    db.execute("""CREATE TABLE IF NOT EXISTS workflows (
        scope TEXT, plan TEXT, job TEXT, stage TEXT, updated INTEGER, expires INTEGER,
        PRIMARY KEY(scope, plan))""")
    db.execute("CREATE TABLE IF NOT EXISTS latest (scope TEXT PRIMARY KEY, plan TEXT)")
    return db


def record(key, device, enrollment, policy, digest, vms):
    automation = policy.get("automation")
    if automation is None or device not in automation["devices"]:
        return
    a = target(policy, device)
    require(planner.HEX.fullmatch(digest))
    vm = next((v for v in vms if v["vmid"] == a["vmid"] and v["name"] == a["name"]), None)
    stage = "available" if vm and vm["action"] in ("no-op", "update") else "provision"
    sid = scope(key, device, enrollment, policy)
    now = int(time.time())
    with closing(ledger()) as db, db:
        db.execute("INSERT OR IGNORE INTO workflows VALUES(?,?,?,?,?,?)",
                   (sid, digest, str(uuid.uuid4()), stage, now, min(now + TTL, policy["expires"])))
        db.execute("INSERT OR REPLACE INTO latest VALUES(?,?)", (sid, digest))


def receipt(db, sid, p, a):
    row = db.execute("""SELECT plan,job,stage,updated,expires FROM workflows
                         JOIN latest USING(scope,plan) WHERE scope=?""", (sid,)).fetchone()
    plan, job, stage, updated, expires = row or ("", "", "no-plan", 0, 0)
    if stage in ("available", "external-running") and time.time() >= expires:
        stage = "expired"
    return dict(project=ctx.digest(p), plan=plan, job=job, stage=stage, updated=updated, expires=expires,
                name=a["name"], vmid=a["vmid"], mode=a["mode"], external_id=a.get("job", 0))


def handle(key, device, request, enrollment):
    from . import channel
    _, policy = planner.authorize(key, device, request, METHODS)
    a = target(policy, device)
    sid = scope(key, device, enrollment, policy)
    project = ctx.digest(policy)
    require(pairing.current(key, device, request["revision"]) == enrollment)
    with closing(ledger()) as db:
        if request["method"] == "automation.status":
            require(request["args"] == {"project": project})
            return receipt(db, sid, policy, a)
        with db:
            db.execute("BEGIN IMMEDIATE")
            job = receipt(db, sid, policy, a)
            require(job["plan"] and request["args"] == {"project": project, "plan": job["plan"]})
            require(job["stage"] not in ("expired", "provision"))
            if job["stage"] not in ("available", "external-running"):
                return job
            # Disconnects and crashes cannot turn a submitted check back into a runnable one.
            db.execute("UPDATE workflows SET stage='uncertain',updated=? WHERE scope=? AND plan=?",
                       (int(time.time()), sid, job["plan"]))
        message = dict(key=key, device=device, enrollment=enrollment, request=request, expires=job["expires"])
        try:
            reply = channel.call(a["mode"], message)["result"]
            require(set(reply) == {"stage"} and reply["stage"] in OUTCOMES[a["mode"]])
        except (OSError, KeyError, ValueError, TypeError):
            return receipt(db, sid, policy, a)
        require(planner.authorize(key, device, request, METHODS)[1] == policy)
        require(pairing.current(key, device, request["revision"]) == enrollment)
        with db:
            db.execute("UPDATE workflows SET stage=?,updated=? WHERE scope=? AND plan=? AND stage='uncertain'",
                       (reply["stage"], int(time.time()), sid, job["plan"]))
        return receipt(db, sid, policy, a)
