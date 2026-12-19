"""One synthetic voter-only peer and two possible workload host losses."""
import copy
import datetime as dt
import json
import unittest
import uuid
from pathlib import Path

from crescendo.maintenance import Reading
from crescendo.maintenance_readiness import evaluate


class MaintenanceReadiness(unittest.TestCase):
    def setUp(self):
        sample = Path(__file__).resolve().parents[1] / "docs/crescendo/fixtures/cluster.json"
        cluster = json.loads(sample.read_text())
        self.now = dt.datetime.fromisoformat(cluster["observed_at"])
        self.scope = dict(workspace="lab", environment="test", stack="demo",
                          site_id=cluster["site_id"], cluster=cluster["cluster"],
                          target="edge-01", review_id=str(uuid.uuid4()))
        self.voters = {}
        for node in cluster["nodes"]:
            request = str(uuid.uuid4())
            snapshot = dict(cluster, request_id=request, nodes=[node])
            self.voters[node["name"]] = Reading(cluster["reader"], request, snapshot)
        self.rows = [
            dict(kind=kind, reference="proof-" + kind, scope=self.scope.copy(),
                 observed_at=cluster["observed_at"], verified=True)
            for kind in ("votes", "control-planes", "workloads", "management",
                         "restore", "capacity", "durable-state", "backup")
        ]
        self.rows[0].update(model="equal-majority", online_votes=dict.fromkeys(self.voters, 1), quorum=2)

    def submit(self, **changes):
        args = dict(scope=self.scope, agent="planner", action="request", now=self.now,
                    voters=self.voters, evidence=self.rows)
        return evaluate(**{**args, **changes})

    def assert_hold(self, key, reason, **changes):
        result = self.submit(**changes)
        self.assertEqual(result["assessment"], "hold")
        self.assertEqual(result["holds"][key], reason)
        self.assertEqual(result["references"], {})

    def test_each_loss_requires_its_own_continuity_even_with_three_votes(self):
        original = copy.deepcopy((self.scope, self.rows, self.voters))
        for target in ("edge-01", "edge-02"):
            scope = dict(self.scope, target=target, review_id=str(uuid.uuid4()))
            rows = [dict(row, scope=scope.copy()) for row in self.rows]
            with self.subTest(target=target):
                self.assert_hold("workloads", "missing", scope=scope, evidence=rows[:1])
                self.assert_hold("votes", "wrong-scope", scope=scope, evidence=self.rows)
                rows[1]["verified"] = False
                self.assert_hold("control-planes", "unverified", scope=scope, evidence=rows)
                rows[1]["verified"] = True
                result = self.submit(scope=scope, evidence=rows)
                self.assertEqual(result["scope"], scope)
                self.assertEqual(result["assessment"], "review-only")
                self.assertEqual(result["holds"], {})
                self.assertEqual(result["references"], {r["kind"]: r["reference"] for r in rows})
                self.assertNotIn("approved", result)
        self.assertEqual(original, (self.scope, self.rows, self.voters))

    def test_no_check_can_be_omitted_or_self_promoted_by_truthiness(self):
        for index, row in enumerate(self.rows):
            with self.subTest(kind=row["kind"]):
                self.assert_hold(row["kind"], "missing", evidence=self.rows[:index] + self.rows[index+1:])
                for status in (False, "unknown", 1, None):
                    rows = self.rows.copy()
                    rows[index] = dict(row, verified=status)
                    self.assert_hold(row["kind"], "unverified", evidence=rows)

    def test_every_check_expires_independently(self):
        for row in self.rows:
            stamp = row["observed_at"]
            for seconds, reason in ((-120, "stale"), (1, "future")):
                row["observed_at"] = (self.now + dt.timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
                self.assert_hold(row["kind"], reason)
            row["observed_at"] = stamp
        self.rows[-1]["observed_at"] = "2026-12-17T15:28:01Z"
        self.assertEqual(self.submit()["assessment"], "review-only")
        self.rows[-1]["observed_at"] = "2026-12-17T15:30:00"
        self.assert_hold("backup", "malformed")

    def test_one_foreign_row_blocks_the_entire_request(self):
        for key in self.scope:
            with self.subTest(key=key):
                other = {"target": "edge-02", "site_id": str(uuid.uuid4()), "review_id": str(uuid.uuid4())}
                self.rows[-1]["scope"] = {**self.scope, key: other.get(key, "other")}
                self.assert_hold("backup", "wrong-scope")

    def test_current_vote_map_must_match_and_survive_the_stop(self):
        for change in (dict(model="unknown"), dict(quorum=1), dict(quorum=True),
                       dict(online_votes={"edge-01": 1, "edge-02": 1, "foreign": 1}),
                       dict(online_votes={"edge-01": 1, "edge-02": 1}),
                       dict(online_votes=dict.fromkeys(self.voters, True)),
                       dict(online_votes=dict.fromkeys(self.voters, 2))):
            self.assert_hold("votes", "vote-mismatch", evidence=[{**self.rows[0], **change}, *self.rows[1:]])
        del self.voters["edge-03"]
        del self.rows[0]["online_votes"]["edge-03"]
        self.assert_hold("votes", "insufficient-margin")

    def test_owner_reports_cannot_override_member_projection(self):
        member = self.voters["edge-03"]
        self.voters["edge-03"] = None
        self.assertIn("unobserved", self.submit()["holds"]["members"]["edge-03"])
        self.voters["edge-03"] = member
        member.snapshot["quorum"] = "lost"
        self.assertIn("quorum-lost", self.submit()["holds"]["members"]["edge-03"])
        member.snapshot["quorum"] = "ok"
        member.snapshot["nodes"][0]["age_seconds"] = 120
        self.assertIn("stale", self.submit()["holds"]["members"]["edge-03"])
        member.snapshot["request_id"] = str(uuid.uuid4())
        self.assert_hold("members", "invalid-snapshot-or-roster")

    def test_malformed_duplicate_or_unexpected_reports_hold(self):
        self.assert_hold("votes", "missing", voters=None, evidence=None)
        self.assert_hold("evidence", "malformed", evidence={})
        self.assert_hold("evidence", "unexpected", evidence=self.rows + [dict(kind="override")])
        self.assert_hold("backup", "duplicate", evidence=self.rows + [dict(self.rows[-1], verified=False)])
        self.rows[-1]["extra"] = "private"
        self.assert_hold("backup", "malformed")
        self.assertNotIn("private", str(self.submit()))
        del self.rows[-1]["reference"]
        del self.rows[-1]["extra"]
        self.assert_hold("backup", "malformed")

    def test_agent_can_hold_unconditionally_and_cannot_approve(self):
        self.assert_hold("agent", "requested-hold", action="hold")
        self.assert_hold("agent", "requested-hold", action="hold", evidence=None, voters=None)
        for change in (dict(action="approve"), dict(agent=""), dict(scope={}), dict(now=self.now.replace(tzinfo=None))):
            with self.assertRaises(ValueError):
                self.submit(**change)
