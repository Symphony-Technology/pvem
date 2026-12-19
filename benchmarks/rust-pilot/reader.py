"""Minimal benchmark projection. Only the deterministic inputs in bench.py are supported."""
import datetime as dt
import json
import sys
import time


def project(blob):
    sample = json.loads(blob)
    now = dt.datetime.fromisoformat(sample["now"])
    out = []
    for row in sample["members"]:
        data = row["status"]
        try:
            age = (now - dt.datetime.fromisoformat(data["ts"])).total_seconds()
        except (ValueError, KeyError):
            age = None
        checks = data.get("checks", {})
        invalid = not isinstance(checks, dict) or not all(isinstance(c, dict) for c in checks.values())
        failed = [] if invalid else sorted(k for k, v in checks.items() if v.get("ok") is not True)
        if row["online"] is False:
            health = "OFFLINE"
        elif not data:
            health = "MISSING"
        elif invalid or data.get("error") or data.get("node") != row["name"] or age is None or age < -5:
            health = "INVALID"
        elif data.get("simulated"):
            health = "SIMULATED"
        elif age >= 120:
            health = "STALE"
        elif failed or row["step"] == "failed" or data.get("errors") or (
            data.get("ai_setup", {}).get("state") in ("failed", "blocked")
        ):
            health = "ALERT"
        else:
            health = "LIVE"
        signed = health in ("ALERT", "LIVE") and data.get("signed_manifest") is True
        out.append([row["name"], health, signed, failed])
    return json.dumps(out, separators=(",", ":")).encode()


if __name__ == "__main__":
    with open(sys.argv[1], "rb") as source:
        raw = source.read()
    count = int(sys.argv[2])
    first = project(raw)
    start = time.perf_counter_ns()
    for _ in range(count):
        project(raw)
    print(time.perf_counter_ns() - start)
    print(first.decode())
