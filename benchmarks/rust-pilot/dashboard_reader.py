"""Exercise PVEM's actual Node, freezing the observer clock only."""
import datetime as dt
import json
import sys
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import pvem_dashboard as dashboard


class Frozen(dt.datetime):
    @classmethod
    def now(cls, tz=None):
        return cls.observed


def project(blob):
    sample = json.loads(blob)
    Frozen.observed = dt.datetime.fromisoformat(sample["now"])
    previous = dashboard.pm.dt
    dashboard.pm.dt = SimpleNamespace(datetime=Frozen, timezone=dt.timezone)
    try:
        nodes = [dashboard.Node(x["name"], x["online"], x["status"], x["step"]) for x in sample["members"]]
        rows = [[n.name, n.health, n.current and n.signed, sorted(n.failed)] for n in nodes]
    finally:
        dashboard.pm.dt = previous
    return json.dumps(rows, separators=(",", ":")).encode()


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
