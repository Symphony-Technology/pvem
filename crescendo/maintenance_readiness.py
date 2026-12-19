"""Offline review of one planned host stop. No execution or approval path."""
import datetime as dt
import uuid

from .context import identifier, require
from .maintenance import Reading, project
from .observer import NAME, TTL


CHECKS = ("votes", "control-planes", "workloads", "management", "restore",
          "capacity", "durable-state", "backup")
_FIELDS = {"kind", "scope", "observed_at", "reference", "verified"}


def _check(row, scope, now, voters):
    fields = _FIELDS
    if row["kind"] == "votes":
        fields = fields | {"model", "online_votes", "quorum"}
    if set(row) != fields:
        return "malformed"
    if row["scope"] != scope:
        return "wrong-scope"
    try:
        identifier(row["reference"])
        stamp = row["observed_at"]
        require(type(stamp) is str and len(stamp) == 20)
        observed = dt.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
        require(observed.strftime("%Y-%m-%dT%H:%M:%SZ") == stamp)
    except ValueError:
        return "malformed"
    age = (now - observed).total_seconds()
    if age < 0:
        return "future"
    if age >= TTL:
        return "stale"
    if row["verified"] is not True:
        return "unverified"
    if row["kind"] == "votes":
        # Require the independently observed online vote map, including the target.
        weights = row["online_votes"]
        if (row["model"] != "equal-majority" or type(weights) is not dict or type(voters) is not dict
                or weights.keys() != voters.keys()
                or any(type(v) is not int or v != 1 for v in weights.values())
                or type(row["quorum"]) is not int or row["quorum"] != len(voters) // 2 + 1):
            return "vote-mismatch"
    return None


def evaluate(*, scope: dict, agent: str, action: str, now: dt.datetime,
             voters: dict[str, Reading | None] | None = None, evidence: list | None = None) -> dict:
    """Submit a local request or hold. The caller supplies independently trusted scope,
    agent identity, full roster, clock and authenticated owner observations.
    """
    require(type(scope) is dict and set(scope) == {
        "workspace", "environment", "stack", "site_id", "cluster", "target", "review_id"})
    for key in ("workspace", "environment", "stack"):
        identifier(scope[key])
    for key in ("site_id", "review_id"):
        value = scope[key]
        require(type(value) is str and str(uuid.UUID(value, version=4)) == value)
    for name in (agent, scope["cluster"], scope["target"]):
        require(type(name) is str and NAME.fullmatch(name))
    require(action in ("request", "hold"))
    require(isinstance(now, dt.datetime) and now.utcoffset() is not None)
    now = now.astimezone(dt.timezone.utc)
    holds = {}
    result = {"scope": scope.copy(), "agent": agent, "action": action, "assessed_at": now.isoformat(),
              "assessment": "hold", "holds": holds, "references": {}}
    if action == "hold":
        holds["agent"] = "requested-hold"
        return result

    if evidence is None:
        evidence = []
    if type(evidence) is not list:
        holds["evidence"] = "malformed"
        evidence = []
    seen = set()
    for row in evidence:
        if type(row) is not dict or row.get("kind") not in CHECKS:
            holds["evidence"] = "unexpected"
            continue
        kind = row["kind"]
        if kind in seen:
            holds[kind] = "duplicate"
            continue
        seen.add(kind)
        reason = _check(row, scope, now, voters)
        if reason:
            holds[kind] = reason
        else:
            result["references"][kind] = row["reference"]
    for kind in CHECKS:
        if kind not in seen:
            holds[kind] = "missing"

    try:
        view = project(site_id=scope["site_id"], cluster=scope["cluster"], target=scope["target"],
                       voters=voters, now=now, equal_votes_only="votes" not in holds)
    except ValueError:
        holds["members"] = "missing" if voters is None else "invalid-snapshot-or-roster"
    else:
        if view["holds"]:
            holds["members"] = view["holds"]
        elif view["assessment"] != "review-only":
            holds.setdefault("votes", "insufficient-margin")
    if holds:
        result["references"] = {}
    else:
        result["assessment"] = "review-only"
    return result
