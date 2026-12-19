# Review a planned host reboot offline

**Integration pending.** The [evaluator](../../crescendo/maintenance_readiness.py) returns either `hold` or `review-only`. Neither authorizes a reboot. It has no transport, storage, scheduler or connection to the rollout engine. An agent hold here cannot pause a running operation. No installed version or site condition has been verified.

In a cluster with two workload hosts and one voter-only peer, losing either workload host can leave two of three Proxmox votes and still remove a guest majority or the only usable copy of data. Review loss of A with B surviving, then loss of B with A surviving. Use a fresh review ID and separate evidence for each. Never count a voter-only member as workload capacity, guest witness, recovery storage or a management path. A third vote does not settle either review.

## Submit a request or a hold

Run this synthetic example from the PVEM checkout with Python 3.12. All three members report healthy and the vote report matches. Missing workload evidence still forces a hold.

```python
import datetime as dt
import json
import uuid
from pathlib import Path

from crescendo.maintenance import Reading
from crescendo.maintenance_readiness import evaluate

sample = json.loads(Path("docs/crescendo/fixtures/cluster.json").read_text())
now = dt.datetime.fromisoformat(sample["observed_at"])
scope = dict(workspace="lab", environment="test", stack="demo",
             site_id=sample["site_id"], cluster=sample["cluster"],
             target="edge-01", review_id=str(uuid.uuid4()))
voters = {}
for node in sample["nodes"]:
    request = str(uuid.uuid4())
    reply = dict(sample, request_id=request, nodes=[node])
    voters[node["name"]] = Reading(sample["reader"], request, reply)

votes = dict(kind="votes", scope=scope.copy(), observed_at=sample["observed_at"],
             reference="lab-votes", verified=True, model="equal-majority",
             online_votes={"edge-01": 1, "edge-02": 1, "edge-03": 1}, quorum=2)

request = evaluate(scope=scope, agent="planner", action="request", now=now,
                   voters=voters, evidence=[votes])
assert request["assessment"] == "hold"
assert request["holds"]["workloads"] == "missing"

stop = evaluate(scope=scope, agent="planner", action="hold", now=now)
assert stop["holds"] == {"agent": "requested-hold"}
```

## Verify the subject and evidence

1. Obtain the approved scope, exact physical target, agent identity, full voter roster and clock independently. Only the fixture derives them from sample data. Bind the UUIDv4 `review_id` to one change, including its service set, placement, policy revision and recovery plan. Invalidate the review on changes or revocation. Use an aware clock at review time.
2. Supply a [bound Reading](maintenance.md#input-contract) per approved member, including the voter-only peer. Use `None` for an unseen member. The existing projection checks reader, request ID, site, cluster, node, heartbeat age, manifest, quorum and rollout state. A member snapshot describes its own node. Every additional evidence row describes the **host being removed**, even when its owner checked the survivor.
3. Obtain one observation per row below. Each uses the exact fields `kind`, `scope` (all seven fields), `observed_at` (UTC seconds in `YYYY-MM-DDTHH:MM:SSZ`), `reference` (opaque receipt identifier) and `verified` (only boolean true passes). Only `votes` adds the three fields shown above. Use the original check time. A check expires at 120 seconds, matching the observer. A recent backup status check must still establish the recovery point's age and coverage under site policy.
4. The caller must authenticate sources, validate receipt contents and authority, and preserve original scope and timestamps. The evaluator compares supplied observations. It cannot establish that a receipt exists, verify a signature or independently measure recovery. Leave unverifiable rows missing. Never stamp old evidence with a new review ID.

| Required kind | What the responsible owner verifies for this loss |
| --- | --- |
| `votes` | Current online vote weights match the full approved roster by name. Each has one vote, the actual threshold is ordinary majority and that majority survives the stop. Extra voters, weighting, QDevice and overrides fall outside this model. |
| `control-planes` | Actual guest placement and each required cluster's current membership, surviving etcd majority and reachable API, or a separately proven replacement control plane. |
| `workloads` | Required replicas, dependencies, routing and disruption budgets can sustain the change across all affected environments. No competing disruption is in progress. |
| `management` | Independent access, monitoring and recovery controls remain usable with the subject absent. |
| `restore` | Isolated restore tests cover the required services, copies, keys, replay and agreed downtime and data loss limits in this direction. |
| `capacity` | Measured survivor CPU, memory, storage, I/O and recovery scratch cover required workloads and recovery together. |
| `durable-state` | Required volumes, replication, writer identity, fencing and durable acknowledgements survive or have a verified safe handoff. |
| `backup` | Fresh pre-change captures, required destinations and ongoing protection are verified. Gaps, partial runs or conflicting transfers require a hold. |

## Operator handoff

Forward the scope, agent, action, assessment time, assessment and hold reasons or successful receipt references for human review. Missing, duplicate, unknown, malformed, future, stale, wrong-scope and unverified observations block review. Member failures appear under `holds["members"]`. Invalid request identity, action or clock raises `ValueError`. Treat any rejection or inability to evaluate as a hold.

A future integration needs authenticated submissions, persistent holds with explicit resolution, revalidation before disruption and separate operator authorization. A later request cannot resolve an earlier hold here. Verify complete recovery before considering another host. The [fixture tests](../../tests/test_maintenance_readiness.py) exercise both directions and include a complete synthetic review. Run both suites with `python3.12 -B -m unittest discover -s tests -p 'test_maintenance*.py'`.
