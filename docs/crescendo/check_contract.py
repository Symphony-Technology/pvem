"""Check the desktop proposal against examples and PVEM constants, fully offline."""

import ast
import json
import unittest
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

HERE = Path(__file__).resolve().parent
SCHEMA = json.loads((HERE / "snapshot.schema.json").read_text())
VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())


def fixture(name):
    return json.loads((HERE / "fixtures" / (name + ".json")).read_text())


def accepts(value, role):
    """Layer direction, size, correlation and membership checks over the schema."""
    if not VALIDATOR.is_valid(value):
        return False
    size = len(json.dumps(value, separators=(",", ":")).encode()) + 1
    if role == "request":
        return "method" in value and size <= 1024
    req = fixture("request")
    if "method" in value or size > 128 * 1024:
        return False
    if any(value[k] != req[k] for k in ("request_id", "site_id")):
        return False
    if "error" in value:
        return True
    if value["cluster"] != "northwind-lab" or value["reader"] != "edge-01":
        return False
    names = [row["name"] for row in value["nodes"]]
    if len(set(names)) != len(names) or set(names) - {"edge-01", "edge-02", "edge-03"}:
        return False
    if value["rollout"] in ("idle", "unavailable") and any(row["step"] for row in value["nodes"]):
        return False
    return all(row["failed_checks"] == sorted(row["failed_checks"]) for row in value["nodes"])


def constants(filename, names):
    # Do not import or execute the privileged tools on a developer machine.
    module = ast.parse((HERE.parents[1] / filename).read_text())
    return {
        stmt.targets[0].id: ast.literal_eval(stmt.value)
        for stmt in module.body
        if isinstance(stmt, ast.Assign) and isinstance(stmt.targets[0], ast.Name)
        and stmt.targets[0].id in names
    }


class Contract(unittest.TestCase):
    def test_examples(self):
        Draft202012Validator.check_schema(SCHEMA)
        self.assertTrue(accepts(fixture("request"), "request"))
        for name in ("cluster", "degraded", "denied"):
            self.assertTrue(accepts(fixture(name), "response"), name)

    def test_version_and_fields(self):
        req = fixture("request")
        self.assertFalse(accepts(req, "response"))
        for patch in ({"v": 2}, {"command": "status"}, {"method": "backup_create"}, {"node": "edge-01"}):
            self.assertFalse(accepts({**req, **patch}, "request"))
        for patch in ({"error": "denied"}, {"token": "example"}, {"observed_at": "invalid"},
                      {"quorum": True}, {"cluster": "other"}, {"reader": "edge-02"},
                      {"site_id": req["request_id"]}, {"request_id": req["site_id"]}):
            self.assertFalse(accepts({**fixture("cluster"), **patch}, "response"), patch)

    def test_node_scope_and_freshness(self):
        for patch in ({"name": "edge-02"}, {"name": "unbound"}, {"output": "example"},
                      {"age_seconds": 120}, {"age_seconds": -1}, {"age_seconds": None},
                      {"health": "SIMULATED"}, {"failed_checks": ["site-time-sync"]},
                      {"step": "rebooting"}, {"health": "unexpected"}):
            response = fixture("cluster")
            response["nodes"][0].update(patch)
            self.assertFalse(accepts(response, "response"), patch)
        response = fixture("degraded")
        response["nodes"][1]["age_seconds"] = 120
        self.assertTrue(accepts(response, "response"))
        response["nodes"][1]["manifest"] = "verified"
        self.assertFalse(accepts(response, "response"))

    def test_pvem_constants(self):
        pm = constants("pve_maint.py", {"NODE_STATES", "ROLLOUT_STATUSES", "HEARTBEAT_STALE"})
        defs = SCHEMA["$defs"]
        self.assertEqual(set(defs["node"]["properties"]["step"]["enum"]), {None, *pm["NODE_STATES"]})
        self.assertEqual(set(defs["snapshot"]["properties"]["rollout"]["enum"]),
                         {"idle", "unavailable", *pm["ROLLOUT_STATUSES"]})
        self.assertEqual(pm["HEARTBEAT_STALE"], 120)
        version = constants("pve_maint_agent.py", {"AGENT_VERSION"})["AGENT_VERSION"]
        self.assertEqual(fixture("cluster")["nodes"][0]["agent_version"], version)


if __name__ == "__main__":
    unittest.main()
