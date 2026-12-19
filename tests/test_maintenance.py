"""Offline advisory scenarios. No ledger, machine, network or rollout access."""
import copy
import datetime as dt
import json
import unittest
import uuid
from pathlib import Path

from crescendo.maintenance import Reading, project


class MaintenanceProjection(unittest.TestCase):
    def setUp(self):
        path = Path(__file__).resolve().parents[1] / "docs/crescendo/fixtures/cluster.json"
        fixture = json.loads(path.read_text())
        self.now = dt.datetime.fromisoformat(fixture["observed_at"])
        self.site_id = fixture["site_id"]
        self.cluster = fixture["cluster"]
        self.target = "edge-03"
        self.voters = {}
        # CW-04 publishes one authorized node per request. Split the synthetic
        # cluster example into separate results with distinct local request bindings.
        for node in fixture["nodes"]:
            request = str(uuid.uuid4())
            data = dict(fixture, request_id=request, nodes=[node])
            self.voters[node["name"]] = Reading(fixture["reader"], request, data)

    def view(self, **changes):
        args = dict(site_id=self.site_id, cluster=self.cluster, target=self.target,
                    voters=self.voters, now=self.now, equal_votes_only=True)
        return project(**{**args, **changes})

    def test_three_voters_same_consequence_for_any_role(self):
        original = copy.deepcopy(self.voters)
        for target in self.voters:
            result = self.view(target=target)
            self.assertEqual(result["equal_vote_scenario"], {"required": 2, "remaining": 2, "margin": 0})
            self.assertEqual(result["assessment"], "review-only")
            self.assertEqual(result["guest_readiness"], "unknown")
            self.assertEqual(result["etcd_readiness"], "unknown")
            self.assertEqual(result["holds"], {})
            self.assertNotIn("approved", result)
        self.assertEqual(original, self.voters)

    def test_no_vote_assumptions_or_automatic_majority(self):
        result = project(site_id=self.site_id, cluster=self.cluster, target=self.target,
                         voters=self.voters, now=self.now)
        self.assertIsNone(result["equal_vote_scenario"])
        self.assertEqual(result["assessment"], "hold")
        del self.voters["edge-02"]
        result = self.view()
        self.assertEqual(result["equal_vote_scenario"]["margin"], -1)
        self.assertEqual(result["assessment"], "hold")

    def test_missing_silent_or_offline_differ_even_with_quorum(self):
        member = self.voters["edge-02"]
        self.voters["edge-02"] = None
        self.assertIn("unobserved", self.view()["holds"]["edge-02"])
        self.voters["edge-02"] = member
        node = member.snapshot["nodes"][0]
        for health in ("OFFLINE", "ALERT", "MISSING", "STALE", "INVALID", "SIMULATED"):
            with self.subTest(health=health):
                node.update(health=health, failed_checks=[], manifest="unconfirmed")
                result = self.view()
                self.assertEqual(result["nodes"]["edge-02"]["quorum"], "ok")
                self.assertIn(health.lower(), result["holds"]["edge-02"])
                self.assertIsNone(result["equal_vote_scenario"])
                self.assertEqual(result["assessment"], "hold")

    def test_no_promotion_of_stale_or_future_evidence(self):
        member = self.voters["edge-01"].snapshot
        member["nodes"][0]["age_seconds"] = 119
        stale = self.view(now=self.now + dt.timedelta(seconds=1))
        self.assertIn("stale", stale["holds"]["edge-01"])
        self.assertEqual(stale["nodes"]["edge-01"]["manifest"], "unconfirmed")
        expired = self.view(now=self.now + dt.timedelta(seconds=120))
        self.assertIn("expired", expired["holds"]["edge-01"])
        self.assertNotIn("quorum", expired["nodes"]["edge-01"])
        with self.assertRaises(ValueError):
            self.view(now=self.now - dt.timedelta(seconds=1))

    def test_live_does_not_override_site_or_signing_evidence(self):
        member = self.voters["edge-02"].snapshot
        for quorum in ("unknown", "lost"):
            member["quorum"] = quorum
            self.assertIn("quorum-" + quorum, self.view()["holds"]["edge-02"])
        member["quorum"] = "ok"
        node = member["nodes"][0]
        node["manifest"] = "unconfirmed"
        self.assertIn("manifest-unconfirmed", self.view()["holds"]["edge-02"])
        node.update(manifest="verified", failed_checks=["hidden-check"])
        result = self.view()
        self.assertIn("alert", result["holds"]["edge-02"])
        self.assertNotIn("hidden-check", str(result))

    def test_rollout_in_progress_paused_or_unavailable_requires_hold(self):
        member = self.voters["edge-01"].snapshot
        for rollout, step in (("active", "awaiting-signoff"), ("active", "signed-off"),
                              ("paused", "rebooting"), ("halted", "failed"), ("unavailable", None)):
            member["rollout"] = rollout
            member["nodes"][0]["step"] = step
            result = self.view()
            self.assertIn("rollout-" + rollout, result["holds"]["edge-01"])
            self.assertEqual(result["nodes"]["edge-01"]["step"], step)
            self.assertIsNone(result["equal_vote_scenario"])

    def test_correlation_and_schema_fail_closed(self):
        for change in ({"site_id": str(uuid.uuid4())}, {"cluster": "other"}, {"reader": "other"},
                       {"request_id": str(uuid.uuid4())}, {"v": True}, {"nodes": []}, {"output": "private"}):
            voters = copy.deepcopy(self.voters)
            voters["edge-01"].snapshot.update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.view(voters=voters)
        for change in ({"name": "other"}, {"age_seconds": False}, {"step": "rebooting"}, {"command": "extra"}):
            voters = copy.deepcopy(self.voters)
            voters["edge-01"].snapshot["nodes"][0].update(change)
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.view(voters=voters)
        with self.assertRaises(ValueError):
            self.view(target="unapproved")
        first, second = self.voters["edge-01"], self.voters["edge-02"]
        second.snapshot["request_id"] = first.request_id
        self.voters["edge-02"] = Reading(second.reader, first.request_id, second.snapshot)
        with self.assertRaises(ValueError):
            self.view()
