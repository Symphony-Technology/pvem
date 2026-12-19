# Connect Crescendo Workspaces to Proxmox with PVEM

**Proposal · 17 December 2026** · Reviewed PVEM 2.9.0 and Crescendo Workspaces 0.14 on the desktop feature branch. See the [operator quickstart](quickstart.md) for the implemented CLI preview, SSH device enrollment and separately approved clone pilot. [Acceptance spec](spec.md) · [Rust pilot](rust-pilot.md). The sections below describe the broader desktop target. The [single-node heartbeat](observer.md) is available as an opt-in preview. The Direct Mac client is developed separately from this repository.

[Disposable VM workflow rehearsal](workflow-lab.md) · [Automation coordinator](coordinator.md) · [Control integrity and migration](control-integrity.md) · [Guest identity and readiness](guest-readiness.md) · [One worker and isolated runners](automation.md) · [Terraform VM definitions and plan runner](terraform.md) · [SSH-free experiment and plugin decision](direct-api.md) · [Read protocol and examples](protocol.md) · [Add a capability](extending.md) · [Existing agent](../../AGENT.md) · [Operations](../../OPERATIONS.md)

[Review one proposed maintenance window from scoped snapshots](maintenance.md) · Offline advisory only.

## The first useful connection

An operator adds one customer endpoint to a stack, sees which machines host its guests and can tell whether the cluster, a node or just the PVEM agent needs attention. A missing heartbeat should lead to the appropriate runbook without suggesting that a running VM has stopped.

**Recommendation.** Use the Proxmox VE (PVE) HTTPS API for inventory. Give PVEM a small, optional read interface for things only it knows, including signed checks and maintenance progress. Later, send typed change requests to PVEM for local review and execution. Keep working when Crescendo's online services are unavailable. The operator supplies the route via LAN, NetBird, Tailscale or another private network.

| User chooses | What the Mac connects to | What works |
| --- | --- | --- |
| Console | Reviewed HTTPS origin in the browser | Existing provider UI and user sign-in. Never inject API credentials. |
| Standalone node | One verified PVE endpoint with scoped API access | Visible host, QEMU and LXC guests, storage and tasks. Quorum and coordinated rollouts are inapplicable. |
| Cluster | One verified member plus optional individually verified alternates | Cluster membership, quorum and permitted resources. No per-node login just to list guests. |
| Cluster with PVEM | Above, plus a scoped reader on an explicitly enrolled member | Agent age, signed-check status, failed check IDs and rollout progress for the permitted members. Agents can be deployed incrementally. |

The first PVEM release targets clusters. A standalone observer would need a local state source and explicit lifecycle tests. Do not install the current cluster bootstrap on a standalone machine merely to display it.

## Ownership and data flow

```mermaid
flowchart LR
    subgraph Mac["Crescendo Workspaces · no Crescendo account required"]
        UI["Stack and resource inspector"]
        API["CrescendoProxmox"]
        Client["PVEM client"]
        Keys["Keychain references"]
        UI --> API
        UI --> Client
        Keys -.-> API
        Keys -.-> Client
    end
    subgraph Site["Customer network"]
        PVE["PVE HTTPS API"]
        Reader["Proposed read-only SSH command"]
        Safe["Sanitized local snapshot"]
        Exporter["Proposed PVEM exporter"]
        Shared["pmxcfs membership and private ledger"]
        Agents["Existing per-node agents"]
        Operator["Customer operator"]
        Actions["Future reviewed operations"]
        Reader --> Safe
        Exporter --> Safe
        Exporter --> Shared
        Agents <--> Shared
        Operator --> Actions
        Actions --> Agents
    end
    API -->|"HTTPS 8006 by default"| PVE
    Client -->|"SSH without a terminal"| Reader
    Client -.->|"Later · separate permission"| Actions
```

| Area | Current evidence | Proposed change |
| --- | --- | --- |
| Node health | [Agent.publish](../../pve_maint_agent.py) writes status, [Ledger](../../pve_maint.py) reads the cluster files, [Snapshot and Node](../../pvem_dashboard.py) interpret them | Extract a pure status projection shared with the dashboard. Preserve its handling of offline, stale, invalid and simulated results. Never parse curses output. |
| Host access | The CLI and [bootstrap](../../bootstrap.py) assume privileged cluster administration. The agent coordinates through pmxcfs without a listening port. | Package a separate opt-in exporter and restricted reader. No root SSH login from the app, network listener, site-wide file share or new firewall rule. |
| Proxmox inventory | [pvesh_json and discover](../../pve_maint.py) run on the host. Workspaces currently offers console routing and a guest availability guide. | Add a Swift PVE client for fixed read endpoints and a separate PVEM client. Both return typed observations. |
| Operations | [pvem_ops](../../pvem_ops.py) implements schemas, plans and postconditions. [Approver.operation](../../pvem_ai.py) currently performs interactive review. | Share the operation rules with a future host-side review path. Keep SSH interactive commands, Make, AI and operator approvals separate. |
| AI | [PVEM AI](../../pvem_ai.py) runs disposable guests with its own bridge and [placement rules](../../pvem_hosts.py). Workspaces currently runs Docker Sandboxes locally. | Show the chosen runtime and its authority. Offer bounded status to an explicitly granted AI session only after the native path works. |

### First-run sequence

```mermaid
sequenceDiagram
    actor User
    participant Mac as Workspaces
    participant PVE as PVE API
    participant Site as Customer operator
    participant R as PVEM reader
    User->>Mac: Choose stack, origin and trust source
    Mac->>PVE: Verify TLS identity, then authenticate read-only
    PVE-->>Mac: Version, members, permitted inventory
    Mac-->>User: Review identity, scope and gaps
    opt Add PVEM health
        Mac-->>Site: Display device public key and requested scope
        Site-->>Mac: Approve key, site ID, eligible members and SSH host fingerprint
        Mac->>R: Verify host, request one status snapshot
        R-->>Mac: Scoped snapshot with site, member and capture time
        Mac->>Mac: Match identities, reject stale or unrelated results
    end
    User->>Mac: Save local bindings
```

A **connection** saves a view on this Mac. **Join cluster** changes Corosync membership, node trust and configuration. They must never be the same button. A connection creates no guests, installs no agent and requests no AI provider keys.

## Read inventory first

- Test the exact origin and server name with system trust or a customer CA authenticated independently. Stop before sending a token on a TLS mismatch. Never follow a redirect with credentials, auto-connect to a returned address or silently accept a new CA.
- Use an expiring, privilege-separated PVE token and a dedicated user with only the required audit grants on the selected paths. Both need the appropriate ACLs. Test visible nodes, VMs and storage independently. No default root login, administrator token, PVEM AI token or cross-customer credential reuse.
- Read the PVE JSON envelope's `data` on a fixed origin under `/api2/json`. Check the installed version against its [API viewer](https://pve.proxmox.com/pve-docs/api-viewer/). Start with the following candidate calls and test them on the supported server builds.

| Screen | Requests | Incomplete response |
| --- | --- | --- |
| Connect | GET `/version`, `/cluster/status`, `/nodes` | Confirm standalone only from positive evidence and operator intent. A failed membership read means unknown mode. |
| Environment | GET `/cluster/resources` for `type=node`, `vm`, `storage` | Label counts as visible. Hidden guests, inaccessible stores and missing metrics remain unknown. |
| Inspector | GET `/nodes/{node}/storage`, `/nodes/{node}/tasks`, `/nodes/{node}/{kind}/{vmid}/status/current` | Show observation time and source for each panel. Do not request unrestricted task logs. |
| History | Selected node or guest `/rrddata` with a fixed window and consolidation function | Preserve sample gaps. Never turn missing memory or CPU into zero. |

Nodes need appropriate `Sys.Audit` grants, guests `VM.Audit` and stores `Datastore.Audit`. Exact endpoint privileges and scope depend on PVE version. If a view needs broader permissions, degrade that view and explain why. Use a separate interactive web login for console access. See [Proxmox token and ACL rules](https://github.com/proxmox/pve-docs/blob/master/pveum.adoc).

### Identity and lifecycle decisions

1. **Local binding.** Key the connection by workspace, environment, stack, resource and a new connection UUID. Bind endpoints to a verified trust record. Names, IP addresses and VMIDs alone are insufficient. Keep per-window request IDs and a selection generation. Cancel and discard late responses when either changes.
2. **Resource matching.** Scope node identity to the binding and confirmed membership. Track guest kind, VMID, current owner and available guest identity or configuration evidence. A moved guest needs a fresh owner check. Recreated IDs, renamed members and changed certificates require review before reusing privileges. Never reuse a pin or approval by matching a name.
3. **Two trust paths.** Bind a customer-created site UUID and SSH host pin to the reviewed PVE origin through the operator. Require membership agreement before overlaying results. Compare only authorized members. Discovery never grants access. A read grant and a PVE token can each be revoked independently.
4. **Limited failover.** Retry safe reads only on operator-approved members of the same site with their own trust records. Fail closed on an authentication or identity error. Revoke old bindings on removal. Do not fail over an unconfirmed write or present a different host's incident journal as the same history.
5. **Local data.** Retain endpoint metadata and Keychain references locally. Transfer templates contain placeholders only. Rebind trust, access and secrets on import. Keep operational replies in memory by default. Exclude raw bodies, credentials, console history and customer identifiers from analytics and crash attachments.
6. **Release isolation.** Ship the desktop bridge as a separate optional component. Existing Debian installs, signed extensions, launch behavior and command-line output must continue to work unchanged. Do not make the AI template installer a prerequisite for observation.

## Delivery sequence

| Order | Owner and deliverable | Exit test |
| --- | --- | --- |
| 1 · Read PVE | Desktop provider and Profiles. Build the stack wizard, pinned trust, API reads, inspector and browser handoff. | A standalone lab node and a cluster work with Crescendo offline. A restricted token, invalid certificate, stack switch and unavailable node each produce the correct state. No mutations or SSH required. |
| 2 · Observe PVEM | PVEM and Connectivity. Add the exporter, SSH reader, grant enrollment and decoder against the [shared examples](protocol.md). | A customer can approve, observe and revoke one Mac. A missing extension, expired grant, bad frame, stale agent and quorum loss appear distinctly. Legacy CLI behavior stays intact. |
| 3 · Operate | PVEM and Runbooks. Start with a reviewed backup of one disposable guest. Add restore verification separately, then stopped-VM changes, incident notes and rollout controls. | A moved guest, drifted plan, existing destination ID and duplicate submit all fail safely. A connection drop produces one job with a recoverable receipt. |
| 4 · Extend | Agent lab and Updates. Add placement summaries, signed extension health and an optional PVEM guest session with explicit grants. | Observe a session, reconnect or mark it interrupted, block unapproved tools, verify cleanup. Never claim background continuity without a host-owned session. |
| 5 · Membership | Separate infrastructure proposal. Start with a read-only join assessment, then an operator-run maintenance procedure. | Rehearse recovery on disposable nodes. Require independent backups and verified restores before touching guest definitions. No automatic joins in phases 1–4. |

**First pull requests.** The Mac team can start the PVE adapter and fixture-driven inspector in parallel with the PVEM team's pure projection and contract tests. Next, exercise the restricted reader on a disposable cluster before exposing enrollment in the wizard. Ship both behind separate feature flags. An inventory-only customer should never be prompted for SSH.

## Pilot and rollback

Use a disposable lab first. Include a standalone node, a three-member cluster, one VM, one container, a partially visible storage pool and one missing agent. Record versions, permission paths, outcomes and sanitized request IDs. Check that connections still work with STS unavailable. Verify that unpairing stops reads, another Mac's grant still works and a second window cannot receive the first window's data.

For the customer pilot, start with one explicitly verified endpoint and read-only access. Treat historical names such as `pve2` and `pve-dev1` as possible aliases until the operator confirms current membership and trust.

Roll back by disabling the affected desktop capability, stopping polling and revoking the device grant on each enrolled endpoint. Revoke the API token separately if leaving the site. Remove only the optional reader and exporter when no clients remain. Existing agents finish their work under local policy. Reconcile an in-flight operation on the host before any retry. Unpairing never removes a node from Proxmox.

## Decisions to revisit after the pilot

- Can a limited audit role expose enough task evidence on each supported PVE minor release? Collect the exact missing permissions from a lab token.
- Does the sandboxed Mac build support the chosen SSH key provider and negotiated algorithms? If key authentication is unavailable, keep API-only mode. Verify the negotiated algorithms before showing any post-quantum claim.
- Do operators need a second enrolled reader for failover? Begin with one. Test rotation, independently pinned alternates and revocation before enabling automatic read failover.

## Evidence from the design review

On 17 December 2026, all four [offline contract tests](check_contract.py) passed. The six synthetic agent rows matched the existing dashboard classifier. PVEM's input validator accepted the backup example and the Linux agent's file validator accepted the example TOML. Neither example was executed on a host.

In an isolated Python 3.12 Linux container, 46 of 47 upstream tests passed. The existing `test_rollout_acl` expects an authenticated Linux audit login. The container had none, and PVEM correctly denied permission. The same test passed separately with a synthetic audit UID. No production permission check was changed. Require a real authenticated-login test for sign-off before exposing that capability. These results cover no live node, Mac SSH bridge, or production rollout.

## Feature branch verification and distribution

The optional CLI preview adds device pairing, saved network references, limited PVE metrics, same-operator chat handoff and a locally reviewed full-clone pilot. The current [quickstart](quickstart.md) takes precedence over roadmap sequencing. The isolated Linux run passed all 60 unit and terminal tests, including a real tmux session with a synthetic program. The audit-login test supplies a synthetic login UID and explicitly tests refusal on an unset login. Both Debian builds and systemd unit verification passed. A separate isolated OpenSSH negotiation check accepted the expected pinned hybrid connection and rejected a changed host key and a classical-only peer. No live Proxmox resources, customer mesh or genuine operator session were involved.

Distribute PVEM as a Crescendo-maintained Debian integration using the public API. I found no supported general-purpose PVE management tab extension point. The [discussion with Proxmox staff](https://forum.proxmox.com/threads/supported-way-to-extend-the-pve-web-ui-for-a-third-party-package.185017/) covers storage-specific work. Keep the stock UI and server files intact. Before claiming official Proxmox status, confirm eligibility directly with the [Solution Provider program](https://newsletter.proxmox.com/archive/3d18950c-c827-498c-a3f7-bee38a843ca1). A native feature could be proposed through the [upstream contribution process](https://www.proxmox.com/en/about/open-source/developers).
