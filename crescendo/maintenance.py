"""Offline presentation of authorized CW-04 snapshots. No authority or transport."""
import datetime as dt
import uuid
from dataclasses import dataclass

from .context import require
from .observer import CURRENT, NAME, ROLLOUTS, STEPS, TTL, VERSION


@dataclass(frozen=True)
class Reading:
    """Expected reader and request ID come from the local request, never the reply."""
    reader: str
    request_id: str
    snapshot: dict


def _uuid(value):
    require(type(value) is str and str(uuid.UUID(value, version=4)) == value)


def _member(reading, name, site_id, cluster, now):
    # Accept one already-authorized, protocol-validated result per voter. Recheck the
    # correlation fields even though the caller owns transport and grant validation.
    data = reading.snapshot
    require(type(data) is dict and set(data) == {
        "v", "request_id", "site_id", "observed_at", "cluster", "reader", "quorum", "rollout", "nodes"})
    require(type(data["v"]) is int and data["v"] == 1)
    require(data["site_id"] == site_id and data["cluster"] == cluster)
    require(data["request_id"] == reading.request_id and data["reader"] == reading.reader)
    require(type(data["nodes"]) is list and len(data["nodes"]) == 1)
    node = data["nodes"][0]
    require(type(node) is dict and set(node) == {
        "name", "health", "age_seconds", "agent_version", "manifest", "failed_checks", "step"})
    require(node["name"] == name and type(node["failed_checks"]) is list)
    require(data["quorum"] in ("ok", "lost", "unknown"))
    require(data["rollout"] in (*ROLLOUTS, "idle", "unavailable"))
    require(node["step"] is None or (data["rollout"] in ROLLOUTS and node["step"] in STEPS))
    require(node["manifest"] in ("verified", "unconfirmed"))
    health = node["health"]
    require(health in (*CURRENT, "STALE", "OFFLINE", "MISSING", "SIMULATED", "INVALID"))
    version, age = node["agent_version"], node["age_seconds"]
    require(version is None or (type(version) is str and len(version) <= 24 and VERSION.fullmatch(version)))
    require(type(data["observed_at"]) is str and len(data["observed_at"]) == 20)
    observed = dt.datetime.strptime(data["observed_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    elapsed = (now - observed).total_seconds()
    require(elapsed >= 0)
    if elapsed >= TTL:
        return {"health": "EXPIRED", "observed_at": data["observed_at"]}
    if health in CURRENT:
        require(type(age) is int and age >= 0 and version)
        if age + elapsed >= TTL:
            health = "STALE"
        elif node["failed_checks"] or node["step"] == "failed":
            health = "ALERT"
    return {"health": health, "observed_at": data["observed_at"], "agent_version": version,
            "manifest": node["manifest"] if health in CURRENT else "unconfirmed",
            "quorum": data["quorum"], "rollout": data["rollout"], "step": node["step"]}


def project(*, site_id: str, cluster: str, target: str, voters: dict[str, Reading | None],
            now: dt.datetime, equal_votes_only: bool = False) -> dict:
    """Review a single hypothetical stop. The caller supplies the entire approved voter roster.

    A None reading means no evidence for that voter. The optional model assumes exactly one
    vote per listed member, ordinary majority and no other votes or quorum overrides.
    """
    _uuid(site_id)
    require(type(cluster) is str and NAME.fullmatch(cluster))
    require(type(voters) is dict and 2 <= len(voters) <= 64 and target in voters)
    require(all(type(name) is str and NAME.fullmatch(name) for name in voters))
    require(len({name.lower() for name in voters}) == len(voters))
    require(type(equal_votes_only) is bool and isinstance(now, dt.datetime) and now.utcoffset() is not None)
    seen, nodes, holds = set(), {}, {}
    for name, reading in voters.items():
        if reading is None:
            nodes[name] = {"health": "UNOBSERVED"}
        else:
            require(isinstance(reading, Reading) and type(reading.reader) is str and NAME.fullmatch(reading.reader))
            _uuid(reading.request_id)
            require(reading.request_id not in seen)
            seen.add(reading.request_id)
            nodes[name] = _member(reading, name, site_id, cluster, now)
        row = nodes[name]
        reasons = []
        if row["health"] != "LIVE":
            reasons.append(row["health"].lower())
        if row.get("manifest") == "unconfirmed":
            reasons.append("manifest-unconfirmed")
        if row.get("quorum") != "ok":
            reasons.append("quorum-" + row.get("quorum", "unknown"))
        if row.get("rollout") != "idle":
            reasons.append("rollout-" + row.get("rollout", "unknown"))
        if reasons:
            holds[name] = reasons

    # Agent health is never converted into vote weight. Only illustrate the stated
    # topology if every voter has current, consistent evidence and the operator opted in.
    model = None
    if equal_votes_only and not holds:
        required = len(voters) // 2 + 1
        remaining = len(voters) - 1
        model = {"required": required, "remaining": remaining, "margin": remaining - required}
    return {
        "target": target, "nodes": nodes, "holds": holds, "equal_vote_scenario": model,
        "assessment": "review-only" if model and model["margin"] >= 0 else "hold",
        "guest_readiness": "unknown", "etcd_readiness": "unknown",
    }
