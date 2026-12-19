# One Mac pairing for selected Proxmox nodes

**PVEM 2.11.0 (`61f5de7`) configures one worker and one target node.**
PVEM 2.12 added tokenless inventory on the worker itself. In 2.13, a fresh
worker uses the restricted `pvem-cw-operator` service identity. The human
still approves the Mac's scope at the private console. See the
[built-in guide](built-in.md) for current setup and sudo requirements.
One pairing for selected nodes remains a proposal.

## What ships in 2.11

- [Setup](../../crescendo/site_setup.py) validates local settings. It cannot
  verify API reachability or permissions. [Direct pairing](../../crescendo/enrollment_bundle.py)
  requires exactly two grants, `inventory/mac-read` and `sessions/mac-session`
  in the built-in flow. Both must match site, node, workspace, environment,
  stack, route and SSH host key. Each has its own device key and revision.
- The [reader](../../crescendo/pve.py) uses one verified HTTPS origin, CA
  and systemd-supplied audit token. A single token can serve multiple nodes
  only where both the user and privilege-separated token have the necessary
  visibility. Check cluster status, node `Sys.Audit`, approved store
  `Datastore.Audit` and guest `VM.Audit` only where guest counts are intended.
  A hidden guest or store can make an apparently successful read incomplete.
- [Inventory](../../crescendo/operations.py) checks `/cluster/status` and
  filters cluster resource lists to the context node. [Capacity](../../crescendo/capacity.py)
  checks membership, quorum and online status, then reads that node's status
  and storage. Neither method accepts a target argument. One worker can
  already serve [separately enrolled read contexts](capacity-enrollment.md)
  with distinct keys. The wizard and `pvem connections` cover only the built-in pair.
- The [maintenance CLI](../../pve_maint.py) has privileged cluster SSH.
  [Agents](../../pve_maint_agent.py) publish heartbeats and coordinate local
  rollout steps through the root-only pmxcfs ledger. Cluster root trust,
  package updates and rollout sign-off confer no Mac privileges.

## Identity decision in 2.11

**Why ask for a token on a Proxmox host?** Pairing authenticates the Mac to
the worker. The [HTTPS reader](../../packaging/crescendo/pvem-reader@.service)
also needs to authenticate to Proxmox, even on the same host. The token
lets Proxmox enforce the reader's ACLs on those requests. The proposed
local publisher instead relies on the host's own authority.

| Identity | Responsibility |
| --- | --- |
| Local Linux root | Reviews setup and approves pairing at the worker console. |
| Proxmox API reader | Uses a scoped audit token. Its secret stays on the worker. |
| Session operator | An existing non-root Linux login identifies the responsible person. No password is requested. |
| [AI sandbox](../../pvem_ai.py) | Reserves `pvem-ai@pve!sandbox` for its own host-side reads. Never reuse it for Crescendo. |
| Mac | Holds distinct device keys. It receives no Proxmox credential or root login. |

The on-host path skips token selection. A separate HTTPS worker takes a
manual reader ID. Even a local list of `pvem-read@pve` token IDs could
neither recover the secret nor verify effective rights.
Creating a dedicated reader is a future option requiring explicit site
owner approval of the account, ACLs, expiry and revocation plan.

## What can run without a Proxmox token

**Heartbeat.** The existing [observer](../../crescendo/observer.py) can
publish one approved member per context, including a peer. Publication
applies to every enrolled read or propose device in that context.
A scheduled root exporter reads membership, heartbeat and rollout state locally.
`agent.snapshot` serves the filtered file through an unprivileged Unix
socket. It reports quorum, rollout and node step, health, heartbeat age,
agent version, manifest status and approved failed-check IDs. It provides
no CPU, memory, guest counts or store capacity. Keep the ledger private.

**Logs and sessions.** Local lifecycle logs and the session broker's
listing need no Proxmox API call. The development-only `agent.logs` service
filters host-wide journal events without a token. Consent separately binds
the current `inventory/mac-read` key, enrollment and revision. HTTPS mode
also checks the API policy pin.

**Packaging and setup gap.** The [standalone package](../../packaging/build-workspaces-deb.sh)
ships the observer and units but only suggests `pve-maint`. Export imports
`pvem_dashboard` from `/usr/lib/pve-maint`, which also pulls in the AI,
CLI and operations modules. The [built-in package](../../packaging/build-deb.sh)
supplies those modules. Its 2.11 wizard enables the reader and session sockets
and dedicated SSH. It leaves observer policy, timer and snapshot socket
unconfigured. Setup, direct pairing readiness and [SSH startup](../../crescendo/site_ssh.py)
all require the saved API configuration, CA and reader token. **2.11 has
no built-in tokenless onboarding path.**

## Tokenless on-host inventory in development

On first setup, confirm the local cluster and node from `/etc/pve/.members`.
Pin `pvem-host-v1` in the inventory revision. Peer names are informational.
Membership must fit 64 KiB and include a named cluster and an unambiguous
node list with valid identifiers. Publication requires integer quorum and
local online flags. A standalone host without this cluster record cannot
use this path.
Keep the existing two-key pairing, dedicated SSH, non-root session operator
and separate session socket. Leave the HTTPS reader socket off. Preserve
existing HTTPS setups. Never change sources automatically on failure.

| Method | Scope of one local snapshot |
| --- | --- |
| `fleet.read` | Observation time, quorum, online state, node CPU, memory, uptime and aggregate visible and running guest counts. No guest identities. |
| `fleet.capacity` | Site, node, time, online and quorate state, CPU, memory and 1–32 stores with name, total, used, available and shared flag. Capacity can be unavailable while inventory works. |

**Collection.** Activation starts a root export. A timer repeats it every
30 seconds independently of Mac requests and enrollment. `local_export.py`
checks the enabled marker, unexpired context, local membership and flags
before collection and again before atomic publication. It runs fixed
`pvesh --noproxy get` reads of local node status and the cached cluster VM
and storage lists. Root can see peer records during filtering. Only the
selected local node contributes to the result. Each read has a five-second
deadline and 4 MiB limit. The 120-second freshness window starts at
collection and cannot establish the age of the underlying cache.

**Capacity is conditional.** Pairing checks inventory alone. Standard
cached storage rows can omit `avail`. One missing value, an unavailable
local store, loss of quorum or an offline node withholds all capacity.
Show capacity as unavailable. Do not infer free bytes from total minus
used or probe live storage, which can activate a backend.

**Privilege boundary.** The exporter runs as root with primary group
`root` for local Proxmox cluster access. Its supplementary group
`pvem-reader` allows it to set the group on the private snapshot directory
and file. The exporter keeps only `CAP_DAC_READ_SEARCH`, a read-only
system tree with a runtime write exception, closed device policy and
Unix sockets for host IPC. It masks
the worker's credential files. Root can still read broadly and contact
local services. Validate the fixed commands under these unit restrictions.
Check cold boot with delayed pmxcfs. Dedicated SSH rechecks membership
before startup and needs a recovery path if that check runs too early.

**Delivery.** The 0600 Unix socket checks the `pvem-bridge` identity. Its
handler runs as `pvem-reader` without capabilities. It reads at most 8192
bytes from `/run/pvem-local/reader/snapshot.json`. Systemd manages
`/run/pvem-local` as root:root with mode 0711. The private `reader`
directory and file are root:pvem-reader with modes 0750 and 0640
respectively. The bridge and handler recheck enrollment and revision. Reject
future samples and ages of 120 seconds or more. A device revoke stops
delivery. Disable the feature to stop collection. The Mac cannot supply
a command, target or path, trigger collection, or use this grant for
`agent.snapshot` or actions.

## Proposed multi-node API pairing

1. **Confirm local facts.** Suggest cluster, local node and candidates from
   `/etc/pve/.members`. Confirm assigned SSH address, PVE HTTPS name, CA
   and host fingerprint separately. Preserve saved policy. Ask “Which nodes
   may this Mac inspect through this worker?” Preselect only a verified local
   member. Leave new peers unselected.
2. **Approve a bounded read set.** Add a versioned, read-only bundle to
   worker and Mac. Keep v1 unchanged. Enforce a protected per-node allowlist
   of `fleet.read` and `fleet.capacity`. Show targets, methods, expected
   stores and expiry on both screens. Bind the complete ordered
   list, scopes, revisions, API policy digest, route, host key, nonces and
   distinct Mac public keys into the signed exchange and fingerprint check.
   Commit all approved grants atomically after local confirmation. Never
   broaden an existing pairing. Reconcile a lost reply before retrying.
3. **Verify each node.** Reuse the pinned forced-command [bridge](../../crescendo/channel.py)
   and one request per context. Recheck grant and revision before returning
   data. Require matching request and target, expected stores and capacity
   age under 120 seconds with no future timestamps. Show gaps independently.
   Never sum shared storage without checking its backing.

No additional shared secret, executor credential or peer listener is needed
for these reads. Never distribute credentials through pmxcfs or forward
root SSH. Keep [sessions](paired-sessions.md) separately paired to each
serving worker. Remote journal sharing is absent in 2.11. Future peer logs
or actions require target-local consent, a pinned authenticated transport
and authorization at the destination. Keep maintenance and provisioning
outside this flow.

## Failure, withdrawal and offline tests

If the coordinator or its sole API origin fails, mark dependent reads
unavailable and clear current status. Preserve original observation times.
No automatic failover. An independent reader needs its own verified binding.

Extend [per-grant revocation](../../crescendo/pairing.py) with a list of all
issued grants and a whole-pairing withdrawal. Revoke at the issuer, cancel
pending invitations and reject in-flight replies. If unreachable, show
withdrawal pending until confirmed. Disabling 2.11 retains grants. Record
UTC time, actor, request ID, grant ID, revision, node, method and outcome
locally. Exclude secrets, pairing codes and payloads.

1. Test discovery with synthetic membership, ambiguous interfaces, saved
   policy and missing facts. Confirm cancellation leaves state unchanged.
   Exercise the installed observer import chain in an isolated package tree.
   With no API files, test initial export, expiry, disable and restart.
   Exercise missing stores, stale or oversized files, changed membership
   and mismatched revisions. Deny API fallback, sessions with the inventory
   key and logs without separate consent.
2. Test v1 compatibility, partial ACL visibility, wrong-site replies,
   changed membership, duplicate keys, reordered bundles and atomic rollback.
3. Simulate coordinator loss, one offline peer, expiry, revocation during
   a read and restart. Verify independent denial, audit redaction and no
   fallback to privileged operations.
