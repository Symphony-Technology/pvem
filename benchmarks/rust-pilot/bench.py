"""Run after building the Rust peer. Synthetic fixtures only, no PVE reads or writes."""
import datetime as dt
import json
import math
import os
import platform
import statistics
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import dashboard_reader

NOW = dt.datetime(2026, 12, 17, 15, 30, tzinfo=dt.timezone.utc)
NAMES = ("dashboard", "py", "rs")


def fixture(n):
    rows = []
    for i in range(n):
        name = f"lab-{i:02}"
        kind = i % 16
        age = {0: 119, 1: 120, 6: -5, 7: -6, 13: 600}.get(kind, 12)
        ts = (NOW - dt.timedelta(seconds=age)).isoformat()
        status = {
            "node": name, "agent_version": "2.9.0", "ts": ts, "kernel": "test-kernel",
            "signed_manifest": i % 3 != 2, "errors": [], "simulated": kind == 13,
            "busy": "", "collectors": {}, "tasks": {}, "rollout_state": "",
            "checks": {f"check-{j}": {"ok": not (kind == 2 and j in (2, 5)), "last": ts}
                       for j in reversed(range(8))},
        }
        if kind == 4:
            status = {}
        elif kind == 5:
            status["node"] = "mismatch"
        elif kind == 8:
            status["checks"] = {"bad": None}
        elif kind == 9:
            status["ai_setup"] = {"state": "blocked"}
        elif kind == 10:
            status["errors"] = ["sample alert"]
        elif kind == 11:
            status["ts"] = "invalid"
        elif kind == 14:
            status["error"] = "sample error"
        rows.append({"name": name, "online": kind != 3, "status": status,
                     "step": "failed" if kind == 12 else ""})
    return {"now": NOW.isoformat(), "members": rows}


def run(command, fixture_path, count, expected):
    # wait4 isolates peak RSS and CPU of the single spawned worker. Avoid forking
    # this process with its extra dashboard imports or sharing a rolling RSS peak.
    with tempfile.TemporaryFile() as out:
        args = [*command, str(fixture_path), str(count)]
        redirect = [(os.POSIX_SPAWN_DUP2, out.fileno(), 1)]
        start = time.perf_counter_ns()
        pid = os.posix_spawn(args[0], args, os.environ, file_actions=redirect)
        _, status, usage = os.wait4(pid, 0)
        ms = (time.perf_counter_ns() - start) / 1e6
        if status:
            raise RuntimeError(f"{command[0]} failed with status {status}")
        out.seek(0)
        ns = int(out.readline())
        if json.loads(out.readline()) != expected:
            raise ValueError(f"{command[0]} diverged from dashboard")
    peak = usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024)
    cpu = (usage.ru_utime + usage.ru_stime) * 1e6
    return ms, peak, ns, cpu


def main():
    commands = {"dashboard": [sys.executable, "-I", "-B", str(HERE / "dashboard_reader.py")],
                "py": [sys.executable, "-I", "-B", str(HERE / "reader.py")],
                "rs": [str(Path(sys.argv[1]).resolve())]}
    print(platform.system(), platform.machine(), platform.python_version())
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / "sample.json"
        for n, loops in [(3, 5000), (64, 250)]:
            sample = fixture(n)
            path.write_text(json.dumps(sample, separators=(",", ":")))
            expected = json.loads(dashboard_reader.project(path.read_bytes()))
            if n == 64 and len({n[1] for n in expected}) != 7:
                raise ValueError("incomplete state coverage")
            print(f"{n} nodes, {path.stat().st_size} bytes, {loops} repeats")
            for cmd in commands.values():
                run(cmd, path, 0, expected)
            results = {kind: {key: [] for key in NAMES} for kind in ("fresh", "batch")}
            for kind, repeats, count in [("fresh", 31, 0), ("batch", 9, loops)]:
                for i in range(repeats):
                    offset = i % len(NAMES)
                    for key in NAMES[offset:] + NAMES[:offset]:
                        results[kind][key].append(run(commands[key], path, count, expected))
            median = statistics.median
            for key in NAMES:
                fresh, peak, _, cold_cpu = zip(*results["fresh"][key])
                _, _, batch_ns, batch_cpu = zip(*results["batch"][key])
                print(key, {
                    "fresh_p50_ms": round(median(fresh), 3),
                    "fresh_p95_ms": round(sorted(fresh)[math.ceil(.95 * len(fresh)) - 1], 3),
                    "fresh_peak_MiB": round(median(peak), 2),
                    "warm_wall_us": round(median(batch_ns) / loops / 1000, 2),
                    "warm_cpu_us_est": round((median(batch_cpu) - median(cold_cpu)) / loops, 2),
                })


if __name__ == "__main__":
    main()
