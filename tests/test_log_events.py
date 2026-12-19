"""Synthetic journal snapshots only. Never invoke journalctl or look up host users."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from crescendo import context as ctx, log_events as logs

NOW = 1800000000
ROW = {"site": "lab", "node": "edge-01"}
AGENT = {"_UID": "0", "_SYSTEMD_UNIT": "pve-maint-agent.service", "SYSLOG_IDENTIFIER": "pve-maint-agent"}
READER = {"_UID": "701", "_SYSTEMD_UNIT": "pvem-reader@1-42.service", "SYSLOG_IDENTIFIER": "pvem-activity"}
SESSION = dict(READER, _UID="702", _SYSTEMD_UNIT="pvem-session@8-5.service")


def record(index, message="pair complete", **fields):
    item = dict(__CURSOR=f"fixture-{index}", __REALTIME_TIMESTAMP=str((NOW - 500 + index) * 1000000),
                SYSLOG_IDENTIFIER="pvem-crescendo", _UID="0", MESSAGE=message)
    item.update(fields)
    return item


def identity(index):
    return hashlib.sha256(f"fixture-{index}".encode()).hexdigest()[:32]


class Snapshot(unittest.TestCase):
    def setUp(self):
        self.launch = self.enterContext(patch.object(logs.subprocess, "Popen"))
        self.proc = self.launch.return_value.__enter__.return_value
        self.proc.wait.return_value = self.proc.poll.return_value = 0
        self.users = {"pvem-reader": 701, "pvem-session": 702}
        self.enterContext(patch.object(logs.pwd, "getpwnam", side_effect=lambda n: SimpleNamespace(pw_uid=self.users[n])))
        self.enterContext(patch.object(logs.time, "time", return_value=NOW + .25))

    def collect(self, records=(), raw=None):
        with tempfile.TemporaryFile() as stream:
            if raw is None:
                raw = b"".join(ctx.encode(r) + b"\n" for r in records)
            stream.write(raw)
            stream.seek(0)
            self.proc.stdout = stream
            return logs.collect(ROW)

    def test_empty_and_fixed_selectors(self):
        self.assertEqual(self.collect(), dict(ROW, observed_at=NOW, events=[]))
        self.launch.assert_called_once()
        command = self.launch.call_args.args[0]
        self.assertEqual(command, [
            "/usr/bin/journalctl", "--no-pager", "--quiet", "--lines=200", "--output=json",
            "--output-fields=_UID,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,MESSAGE",
            "_UID=0", "SYSLOG_IDENTIFIER=pvem-crescendo",
            "+", "_UID=0", "_SYSTEMD_UNIT=pve-maint-agent.service",
            "+", "_UID=701", "SYSLOG_IDENTIFIER=pvem-activity",
            "+", "_UID=702", "SYSLOG_IDENTIFIER=pvem-activity",
        ])
        opts = self.launch.call_args.kwargs
        self.assertEqual(opts["stdin"], subprocess.DEVNULL)
        self.assertEqual(opts["stderr"], subprocess.DEVNULL)
        self.assertEqual(opts["env"], {"PATH": "/usr/bin:/bin", "LC_ALL": "C"})
        self.assertFalse(opts.get("shell"))
        self.assertLessEqual(self.proc.wait.call_args.kwargs["timeout"], 4)

    def test_service_roles_and_exact_cli_tokens(self):
        messages = ("enable started", "disable complete", "setup cancelled", "pair failed",
                    "legacy started", "sockets complete", "dedicated SSH failed", "verification complete",
                    "pairing route failed", "pairing exchange complete")
        records = [record(i, text) for i, text in enumerate(messages)]
        records += [record(10, "inventory complete", **READER), record(11, "capacity failed", **READER),
                    record(12, "session complete", **SESSION)]
        events = self.collect(records)["events"]
        self.assertEqual([e["stage"] for e in events], ["enable", "disable", "setup", "pair", "legacy",
                          "sockets", "ssh", "verification", "route", "exchange", "inventory", "capacity", "session"])
        self.assertEqual([e["outcome"] for e in events], [r["MESSAGE"].split()[-1] for r in records])

    def test_local_reader_accepts_only_same_uid_and_fixed_reader_outcomes(self):
        local = dict(READER, _SYSTEMD_UNIT="pvem-local@4-3.service")
        allowed = ["inventory complete", "inventory failed", "capacity complete", "capacity failed"]
        denied = ["session failed", "capacity started", "inventory warning", "inventory complete extra",
                  "enable complete", "capacity cancelled", "inventory complete\n"]
        records = [record(i, text, **local) for i, text in enumerate(allowed + denied)]
        for unit in ("pvem-local-export.service", "pvem-local-export@1.service", "pvem-local@.service",
                     "pvem-local@4-3.socket", "pvem-local.service", "pvem-session@4-3.service",
                     "other-pvem-local@1.service", "pvem-local@1.service\n", "pvem-local@4/3.service"):
            records.append(record(len(records), "inventory complete", **dict(local, _SYSTEMD_UNIT=unit)))
        for uid in ("0", "702", "703"):
            records.append(record(len(records), "capacity complete", **dict(local, _UID=uid)))
        records.append(record(len(records), "inventory failed", **dict(local, SYSLOG_IDENTIFIER="other")))
        events = self.collect(records)["events"]
        self.assertEqual([event["id"] for event in events], [identity(i) for i in range(4)])
        self.assertEqual([e["stage"] + " " + e["outcome"] for e in events], allowed)

    def test_maintenance_has_no_free_text_or_untrusted_scope(self):
        messages = ["rollout: rebooting edge-01 in 10s",
                    "rollout: edge-01 waiting - cluster is not quorate right now",
                    "rollout: edge-01 verifying - signed extension validation failed",
                    "rollout: edge-01 verifying - node not healthy (cluster services / quorum)",
                    "rollout: edge-01 verified - run 'make rollout-signoff NODE=edge-01' to continue",
                    "rollout: edge-01 FAILED - signed extension validation failed",
                    "rollout: edge-01 FAILED - node not healthy (cluster services / quorum)",
                    "rollout: edge-01 FAILED - package upgrade failed (see agent journal)",
                    "rollout: edge-01 FAILED - reboot was requested but this node never restarted",
                    "rollout: edge-01 FAILED - arbitrary details", "rollout: rebooting edge-02 in 10s",
                    "rollout: rebooting edge-01 in 10s (extra)", "task hidden ok", "private output"]
        events = self.collect([record(i, text, **AGENT) for i, text in enumerate(messages)])["events"]
        self.assertEqual([(e["stage"], e["outcome"]) for e in events],
                         [("maintenance", o) for o in ["started"] + ["warning"]*4 + ["failed"]*4])

    def test_agent_lifecycle_cannot_report_rollout_status(self):
        messages = ["pve-maint-agent 2.12.0 on edge-01", "stopping",
                    "loaded 4 extension item(s) from /etc/pve-maint/agent.d"]
        self.assertEqual(self.collect([record(i, text, **AGENT) for i, text in enumerate(messages)])["events"], [])

    def test_reject_spoofed_or_unrecognized_records(self):
        ignored = [
            record(0, _UID="701"), record(1, SYSLOG_IDENTIFIER="pvem-activity"),
            record(2, "rollout: rebooting edge-01 in 10s", **dict(AGENT, _UID="701")),
            record(3, "inventory complete", **SESSION), record(4, "session complete", **READER),
            record(5, "session failed", **dict(SESSION, _SYSTEMD_UNIT="other.service")),
            record(6, "capacity complete", **dict(READER, SYSLOG_IDENTIFIER="other")),
            record(7, "pair complete\nextra"), record(8, "pair complete "), record(9, "ssh failed"),
            record(10, "pair warning"), record(11, "inventory failed"), record(12, "pair complete", _UID=0),
            record(13, "inventory complete", **dict(READER, _UID="703")),
            record(14, "session failed", **dict(SESSION, _SYSTEMD_UNIT=None)),
        ]
        self.assertEqual(self.collect(ignored)["events"], [])

    def test_output_contains_only_fixed_fields_and_hash(self):
        result = self.collect([record(1, "pairing exchange complete", site="other", node="sensitive",
                                      _HOSTNAME="unrelated", _CMDLINE="never send", EXTRA="private")])
        self.assertEqual(result, dict(ROW, observed_at=NOW, events=[
            dict(id=identity(1), time=NOW - 499, stage="exchange", outcome="complete")]))
        self.assertNotIn(b"fixture-", ctx.encode(result))

    def test_newest_forty_sorted_deduplicated_and_stable(self):
        records = [record(i) for i in reversed(range(60))]
        first = self.collect(records + [records[0]])["events"]
        self.assertEqual([e["id"] for e in first], [identity(i) for i in range(20, 60)])
        self.assertEqual(first[1:], self.collect(records + [record(60)])["events"][:-1])
        self.assertLess(len(ctx.encode(first)), 8192)
        with self.assertRaises(ValueError):
            self.collect([record(1), record(1, "pair failed")])

    def test_subsecond_order_and_equal_time(self):
        a, b = record(1), record(2)
        a["__REALTIME_TIMESTAMP"] = str(int(b["__REALTIME_TIMESTAMP"]) + 1)
        events = self.collect([a, b])["events"]
        self.assertEqual([e["id"] for e in events], [identity(2), identity(1)])
        self.assertEqual(events[0]["time"], events[1]["time"])

    def test_ignore_invalid_records_and_future_timestamps(self):
        malformed = [record(1, **{field: value}) for field, values in {
            "_UID": [0, ["0"]], "__CURSOR": [None, "", "bad\n", "a"*1025],
            "MESSAGE": [0, ["pair complete"], "a"*300], "SYSLOG_IDENTIFIER": [None, ["pvem-crescendo"]],
            "__REALTIME_TIMESTAMP": ["0", "1.2", "999999", "9"*200, str((NOW + 1)*1000000), True],
        }.items() for value in values]
        raw = b'not-json\nnull\n[]\n{"a":1,"a":2}\n' + b"".join(ctx.encode(r)+b"\n" for r in malformed)
        raw += ctx.encode(record(2)) + b"\n"
        self.assertEqual([e["id"] for e in self.collect(raw=raw)["events"]], [identity(2)])

    def test_distinct_trusted_service_uids_required(self):
        for uid in (0, 701, -1, True, "702", None):
            self.users["pvem-session"] = uid
            with self.assertRaises(ValueError):
                self.collect()
        del self.users["pvem-session"]
        with self.assertRaises(ValueError):
            self.collect()
        self.launch.assert_not_called()

    def test_bounds_exit_and_timeouts_fail_closed(self):
        self.proc.poll.return_value = None
        for data in (b"a" * (logs._BYTES + 1), b"{}\n" * 201, ctx.encode(record(1))):
            with self.assertRaises(ValueError):
                self.collect(raw=data)
        with patch.object(logs.select, "select", return_value=([], [], [])), self.assertRaises(ValueError):
            self.collect([record(1)])
        self.proc.wait.return_value = 1
        with self.assertRaises(ValueError):
            self.collect([record(1)])
        self.proc.wait.side_effect = subprocess.TimeoutExpired("fixture", 4)
        with self.assertRaises(ValueError):
            self.collect([record(1)])
        self.assertTrue(self.proc.kill.called)
        self.launch.side_effect = OSError("private details")
        with self.assertRaisesRegex(ValueError, "^Agent log snapshot unavailable[.]$"):
            self.collect()


class Validation(unittest.TestCase):
    def test_closed_schema_scope_and_age(self):
        event = dict(id="a"*32, time=10, stage="maintenance", outcome="warning")
        result = dict(ROW, observed_at=NOW, events=[event])
        logs.validate(result, ROW, NOW + 119.99)
        for now in (NOW + 120, NOW - .1, "now", None, True, float("nan")):
            with self.assertRaises(ValueError):
                logs.validate(result, ROW, now)
        for item in [None, [], {}, dict(result, site="other"), dict(result, node="other"),
                     dict(result, extra="x"), dict(result, observed_at=True), dict(result, observed_at=float(NOW)),
                     dict(result, events=()), dict(result, events=[event, event]),
                     dict(result, events=[dict(event, id=f"{i:032x}") for i in range(41)]),
                     dict(result, events=[event, dict(event, id="b"*32, time=9)])]:
            with self.assertRaises(ValueError):
                logs.validate(item, ROW, NOW)
        for row in (None, {}, dict(ROW, site="invalid\n")):
            with self.assertRaises(ValueError):
                logs.validate(result, row, NOW)

    def test_event_fields_and_tokens(self):
        event = dict(id="a"*32, time=10, stage="maintenance", outcome="warning")
        for change in (dict(id="f"*31), dict(id="A"*32), dict(id="0"*32+"\n"), dict(id=True),
                       dict(time=0), dict(time=NOW+1), dict(time=1.0), dict(time=True),
                       dict(stage=[]), dict(stage="unknown"), dict(outcome="ok"), dict(outcome=None),
                       dict(message="unexpected")):
            with self.assertRaises(ValueError):
                logs.validate(dict(ROW, observed_at=NOW, events=[dict(event, **change)]), ROW, NOW)


if __name__ == "__main__":
    unittest.main()
