# Reviewing a proposed Proxmox maintenance window

**Offline projection · 18 December 2026** · [CW-04 observations](observer.md) · [Existing rollout engine](../../AGENT.md) · [Adapter](../../crescendo/maintenance.py) · [Tests](../../tests/test_maintenance.py)

Use the projection to answer two questions before asking an operator to review maintenance. Does any reported condition warrant a hold? Under an explicitly confirmed equal-vote model, how much margin would remain after taking one member out? The result carries no grant. It cannot start, resume, sign off, skip or retry a rollout.

## Example with three voters

Suppose two production members and one development member each contribute one vote, with ordinary majority and no extra voter, QDevice, weighting or override. The development role still contributes a vote.

| Observation | Projection | What the reviewer still needs |
| --- | --- | --- |
| Three current, healthy, signed observations, each reporting quorum and an idle ledger | Two votes would remain after one stop. Two are required. **Zero spare votes**. Review only. | Verify actual membership and quorum at the site, then independently check guest placement and workload availability. |
| A peer is offline, stale, hidden, simulated or missing, even if quorum currently reads OK | Hold. The peer's reason stays visible. No margin is shown. | Resolve the missing evidence or restore the peer. A silent agent alone cannot prove a machine outage. |
| A step awaits sign-off, or the ledger is paused, halted or unreadable | Hold. Show the published rollout state and selected step. | Reconcile the existing rollout at its owner. A pause can coexist with an in-flight step. |
| Voting configuration is unconfirmed | Hold. No vote estimate. | Obtain the actual vote configuration. Never derive it from the number of visible agents. |

**Independent checks matter.** Two guest control-plane members on one physical host could disappear together. PVEM's heartbeat and count of running guests give no etcd membership, leader, quorum or application readiness evidence. The adapter always returns `unknown` for guest and etcd readiness. Check current guest-to-host placement, the actual etcd voter distribution, available replicas, disruption budgets, backups and restore options with their respective owners. Confirm recovery after each host before considering another.

## Input contract

`crescendo.maintenance.project` accepts a reviewed site UUID, cluster, target member, timezone-aware review time and the full approved voter roster. Pass a dictionary keyed by member name. Each value is a `Reading(reader, request_id, snapshot)` or `None` when evidence is unavailable. The result is a local dictionary for a future inspector. No CLI, socket, network method, scheduler, persistence or Mac UI is added here.

- The caller owns authentication, authorization, wire validation and scope isolation. Use one approved workspace, environment, stack, site and review session. Bind each result to its independently recorded reader and fresh request ID. Never copy these expected values from a reply. Never omit an unobserved voter to improve the estimate. If the operator cannot see the full roster, leave modeling off.
- Each [observer](../../crescendo/observer.py) currently publishes a single member. The adapter accepts only these single-member results, checks site, cluster, reader, request ID and node, and rejects repeated request IDs, malformed shapes and future captures. Invalid input raises `ValueError`. Discard the projection on rejection, revocation or scope change.
- Recompute at display time. A capture expires at 120 seconds. An otherwise current heartbeat may become stale sooner as its age at capture plus elapsed time reaches 120 seconds. Alerts remain visible even when all failed check names are withheld. The output omits individual checks.
- `equal_votes_only` defaults to false. Set it only after independent review of the exact voting assumptions in the example. A model requires current LIVE heartbeats, verified extension manifests, site quorum OK and an idle rollout for **every** member. These conservative display conditions do not alter the engine's own rules. A negative margin is a hold. The strongest outcome is `review-only`.

## What PVEM already enforces

The checked-out [engine](../../pve_maint.py), [agent](../../pve_maint_agent.py) and [CLI](../../pvem_cli.py) identify as 2.9.0. The [optional Workspaces package](../../packaging/build-workspaces-deb.sh) has a separate version, 0.1.0~preview5. Neither establishes a deployed version. The snapshot protocol is v1.

| Source | Existing behavior |
| --- | --- |
| [Rollout creation and operator decisions](../../pve_maint.py#L1526) | Start checks current quorum and recent selected heartbeats, with an explicit override for silent agents. The default gate is automatic checks plus manual sign-off. Automatic mode, manual sign-off and skip check site authority. A second ledger cannot replace an existing one. |
| [Turn and transition](../../pve_maint.py#L1440) · [Agent turn](../../pve_maint_agent.py#L594) | Earlier members must be signed off or skipped. The agent waits for settling, then checks [quorum without the target](../../pve_maint.py#L1088) before entering upgrade. It compares other online **node count** with the live quorum threshold and normally requires all peers online. This is not a general weighted-vote simulation. |
| [Guest handling](../../pve_maint.py#L1116) · [Verification](../../pve_maint_agent.py#L690) | Agent rollouts allow shutdown or leave. HA guests are handled separately. The shutdown path can force a stop after timeout. An agent records reboot state before scheduling a reboot. Verification checks cluster services, kernel when specified, quorum, tracked guest return where applicable and configured sign-off checks. |
| [Watchdog](../../pve_maint_agent.py#L568) · [Failure handling](../../pve_maint.py#L1450) | A peer can mark an over-time, offline or silent in-progress member failed. A failed transition halts the rollout. Signed-off and skipped are distinct outcomes. |

A successful projection cannot establish rollout order, voting policy, live operator authority, elapsed settling time or health at the moment of a reboot. These remain site checks. The [fixture suite](../../tests/test_maintenance.py) uses synthetic snapshots and an injected clock. Run it from the repository root with `python3.12 -B -m unittest discover -s tests -p 'test_maintenance.py'`.
