"""pvem ai-verify's /cluster/status check: standalone node, quorate cluster, cluster without
quorum and API errors. Synthetic API answers only: no token, no HTTP, no Proxmox node."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pvem_ai as ai

# Shapes as PVE returns them from GET /cluster/status (the "data" member).
STANDALONE = [{"type": "node", "id": "node/pve-solo", "name": "pve-solo", "nodeid": 0, "online": 1,
               "local": 1, "ip": "192.0.2.10", "level": ""}]
QUORATE = [{"type": "cluster", "id": "cluster", "name": "lab", "nodes": 2, "quorate": 1, "version": 2},
           {"type": "node", "id": "node/pve-a", "name": "pve-a", "nodeid": 1, "online": 1, "local": 1},
           {"type": "node", "id": "node/pve-b", "name": "pve-b", "nodeid": 2, "online": 1, "local": 0}]
NOT_QUORATE = [dict(QUORATE[0], quorate=0), QUORATE[1], dict(QUORATE[2], online=0)]


def answer(data):
    return json.dumps(data, indent=2, sort_keys=True)   # what api_get returns on success


class ClusterStatus(unittest.TestCase):
    def test_standalone_node_passes(self):
        self.assertEqual(ai.cluster_status_ok(answer(STANDALONE), True), (True, "standalone node"))

    def test_quorate_cluster_passes(self):
        self.assertEqual(ai.cluster_status_ok(answer(QUORATE), False), (True, "cluster quorate"))

    def test_cluster_without_quorum_fails(self):
        ok, why = ai.cluster_status_ok(answer(NOT_QUORATE), False)
        self.assertFalse(ok)
        self.assertIn("NOT quorate", why)

    def test_cluster_entry_without_quorum_field_fails(self):
        data = [{k: v for k, v in QUORATE[0].items() if k != "quorate"}, *QUORATE[1:]]
        self.assertFalse(ai.cluster_status_ok(answer(data), False)[0])

    def test_cluster_node_answering_without_cluster_entry_fails(self):
        # pve-maint sees a cluster, but the API shows no cluster: never pass as standalone
        ok, why = ai.cluster_status_ok(answer(STANDALONE), False)
        self.assertFalse(ok)
        self.assertIn("in a cluster", why)

    def test_standalone_with_unexpected_nodes_fails(self):
        self.assertFalse(ai.cluster_status_ok(answer([]), True)[0])
        self.assertFalse(ai.cluster_status_ok(answer(STANDALONE + [dict(STANDALONE[0], name="x")]), True)[0])

    def test_cluster_entry_wins_over_standalone_flag(self):
        self.assertFalse(ai.cluster_status_ok(answer(NOT_QUORATE), True)[0])

    def test_api_errors_and_bad_answers_fail(self):
        for out in ("HTTP 401 authentication failure", "API error: [Errno 111] Connection refused",
                    "no API token (pvem ai-image APPLY=1)", "null", answer({"quorate": 1}), answer(["x"])):
            for standalone in (True, False):
                with self.subTest(out=out, standalone=standalone):
                    self.assertFalse(ai.cluster_status_ok(out, standalone)[0])


if __name__ == "__main__":
    unittest.main()
