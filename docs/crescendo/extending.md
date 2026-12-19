# Extend PVEM for Crescendo

[Roadmap](README.md) · [Proposed observer contract](protocol.md) · [Existing PVEM extensions](../../EXTENDING.md) · [Agent security and signing](../../AGENT.md)

## Choose the smallest extension

| Need | Existing home | Desktop path to add |
| --- | --- | --- |
| Host condition, for example time sync | `agent.d/*.toml` with `[[check]]` on the customer node | Publish a reviewed check ID and map it to a bundled guide. No new transport. |
| New measurement | `[[collector]]` on the agent, or the existing PVE RRD API and `pvem_ops.history` | Prefer RRD for existing metrics. For a collector define units, scope, validity and a bounded numeric schema in a new read method. Never pass an arbitrary summary through. |
| Fixed local maintenance procedure | `[[task]]` in a signed agent manifest | An on-demand task uses interval zero. Offer a reviewed ID with pinned version and input policy. Never send the task body from a Mac. |
| Operator-only target, audit rule or log classification | `targets.d/*.mk`, `checks.d/*.toml`, `docs.d/*.toml` | Keep these in the local CLI. The target description, help text and risk badge are documentation, never authorization to run a command. |
| Typed infrastructure change | [pvem_ops.py](../../pvem_ops.py) and host review in [pvem_ai.py](../../pvem_ai.py) | Add a reviewed host operation and a dedicated confirmation view. The v1 reader cannot invoke this. |
| A new technology such as Swarm | A separate provider or worker adapter | Reuse the connection lifecycle, receipt, window scope and review UI. Keep platform-specific credentials, checks and actions separate. |

### Example A · publish a time-sync failure

1. Review [the inactive example](fixtures/site-time-sync.toml.example). The target node must support the time query inside the strict sandbox. Failure includes an unavailable query. It does not establish clock drift or its cause.
2. Exercise the check in a disposable environment with both successful and failed results. Follow [the signed extension procedure](../../OPERATIONS.md) for the complete set on each selected node. Roll out to one lab member first. No install or change to an existing signed set is part of this proposal.
3. Add `site-time-sync` to the observer publication allowlist and scope the device to that node. Map only approved node check IDs into `failed_checks`. The agent also emits per-container keys with an @ suffix. Exclude those from v1 until a resource-scoped extension can represent them safely.
4. Decode [the alert fixture](fixtures/degraded.json) on the Mac. A current heartbeat and failing check give **Alert**. The runbook shows **Confirm node time**, the node name, time source, timestamp, expected synchronization and how to verify recovery. No shell command comes from the response.
5. Test the ID absent, unrecognized, stale, disabled and recovered. An alert without a visible check ID must still say **Alert**. A missing check never establishes that the check passed. Refresh after recovery. Only a current healthy agent clears the agent warning.
6. To withdraw the feature, remove the publication mapping, withdraw the desktop guide binding and restore the preceding verified set on the host. The generic agent state still works.

## Example B · one reviewed guest backup

The following object is an input example for the **existing** `pvem_ops.validate("backup_create", args)`. It is deliberately invalid on the desktop v1 read channel.

```json
{"node":"edge-02","vmid":208,"storage":"lab-backups","why":"Before the scheduled guest upgrade"}
```

PVEM already validates basic types and checks membership, online state, quorum, sandbox IDs, guest ownership and storage compatibility. Its backup uses snapshot mode without pruning. Its apply path computes the plan again. A matching command alone cannot establish that the guest, attached disks, storage or approval are unchanged.

The current planner receives an AI environment. Extract a smaller operation context with cluster, runner and a validated reservation set before calling it from a desktop service. Handle a confirmed absence of sandbox profiles separately from an unreadable reservation policy. Refuse writes on uncertain reservations. No AI login, model or template should be needed to back up a guest.

**Proposed change service.** Use a separate host-controlled request queue and authorization policy. The observer account cannot write there. Start with approval at the customer's operator console. A Mac session or a model may propose a change only under a separate grant. Never auto-answer an interactive prompt. Keep the approval decision on the host until named operator identity, revocation and audit binding are independently verified for remote review.

```mermaid
sequenceDiagram
    participant M as Mac
    participant H as PVEM coordinator
    actor O as Site operator
    participant P as Proxmox
    M->>H: Propose typed operation with unique operation ID
    H->>P: Check resource identity, ownership, disks, tasks and storage
    H-->>M: Redacted preview, digest, expiry and warnings
    H->>O: Review exact target, cost, impact and exclusions
    alt Declined or expired
        H-->>M: Closed without execution
    else Approved by an authorized operator
        H->>H: Rebuild plan and check permission, lock and digest
        alt Evidence changed
            H-->>M: New review required
        else Same approved intent
            H->>P: Submit once
            H-->>M: Durable receipt and task reference when available
            H->>P: Reconcile completion and archive evidence
            H-->>M: Verified result or needs investigation
        end
    end
```

### Required implementation boundaries

- **Schema.** Add the verb to an explicit desktop allowlist. Define fixed types, bounds, risk, allowed scope, reason, cancellation semantics, proof of success and a recovery guide. Reuse `pvem_ops.TOOLS`, `validate`, `plan` and `apply` where appropriate. Validate every request on the host. No arbitrary API paths, CLI strings, Make variables or remote scripts. Do not expose every MCP tool automatically.
- **Preview.** Resolve the current cluster, node, guest kind, identity, owner and configuration digest. Check lock, quorum, data freshness, capacity, sandbox reservations across all host profiles, competing jobs and maintenance state. Enumerate included, excluded and unattached disks and any external mounts. A store visible on a different member may be unavailable to this one. Block if backup coverage cannot be established for the claimed scope.
- **Approval.** Bind a single-use approval to actor, device, site, resource identity, normalized inputs, evidence digest, expiry and operation ID. Recheck immediately before submission. A changed owner, VMID reuse, expired grant or altered configuration invalidates the approval. Do not let labels supplied by the Mac replace Linux audit identity or the current rollout operator policy.
- **Operator identity.** In particular, [rollout_authority](../../pve_maint.py) checks the Linux audit login. A background service with an unset login UID cannot sign off. Keep sign-off in an authenticated host console. A dedicated observer user cannot represent several different humans for this decision.
- **Execution.** Add a durable host journal before enabling writes. Serialize per resource and atomically reserve the operation ID and digest. A duplicate returns the existing receipt. A different digest with the same ID fails. On a crash between submission and journaling, mark the outcome unknown, reconcile against PVE task and archive evidence, and block resubmission. Do not fail over writes to another coordinator. Never hold a pmxcfs transaction lock over a long job.
- **Receipt.** Store a safe summary, operation ID, timestamps, operator reference, outcome and PVE task ID when available. The existing synchronous backup result does not guarantee a task ID. Collect one explicitly if required. Confirm an archive exists on the expected storage and record its coverage. A verified backup archive and a tested application recovery are different outcomes.
- **Recovery.** If the Mac closes, the host owns the task. On reconnect, query the original coordinator by operation ID. A timeout does not signal cancellation. For a separate `restore_test` confirm a free nonreserved ID, capacity, retained copy, disabled onboot and stopped state. A boot test, network attachment and deletion each need their own review.

### Subsequent capabilities

| Next capability | Reuse and guardrail |
| --- | --- |
| History and incidents | Use `metric_history` with bounded samples. Incident data in `pvem_ops` is local to one coordinator. Treat notes as untrusted content, authorize each read and write, and avoid database initialization on a read path. |
| Provision and resize | Preserve the stopped-guest and template checks in `vm_provision` and `vm_configure`. Surface existing VMID collisions for both QEMU and LXC. Add power operations separately with an impact and service check. |
| Host updates | Present agents' rollout order, gates and per-node states. Keep the current watchdog, quorum checks, guest handling and local sign-off rules. A paused rollout can still have an active step. Never trigger a manual reboot through this UI. |
| Agent lab | Reuse [host placement](../../pvem_hosts.py), reservation and cleanup logic. Show capacity and the selected execution site. Keep the VM's MCP bridge private. Do not relay AI provider keys, session files or [JEV](../../jev/README.md) requests via Crescendo. Remote recommendations need a separate disclosure and opt-in. |
| Node onboarding | Build a preflight report for hostname and IP ownership, time, route, quorum, QDevice, version, trust, existing guests, conflicts, network bridges, backups and storage mappings. Refer to [PVE membership guidance](https://github.com/proxmox/pve-docs/blob/master/pvecm.adoc). A report cannot authorize a join, guest deletion, forced override or firewall edit. |

For Terraform-managed VM creation and AWX playbooks, see [Provision and configure a guest through PVEM](automation.md). It describes a proposed write path separate from the v1 reader.

## Pull request checklist

- Add a synthetic success, refusal, stale observation and scope mismatch. Define the minimum client, protocol, provider and host versions and how an older installation behaves.
- Add Python schema and state tests, Swift decoding and window-switch tests, and a runbook with symptoms, impact, logs, verification and rollback. Check that exported templates and logs contain no real credentials.
- Add any new installed module explicitly to [the Debian builder](../../packaging/build-deb.sh). Keep the observer optional and out of the AI guest image. Include the linked desktop documentation in a future packaging change if distributed offline.
- Test with the app offline from STS, a revoked grant, a failed agent, a moved guest, duplicate requests and a lost reply after submission. Roll back the new capability without uninstalling the maintenance agent.
