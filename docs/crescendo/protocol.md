# PVEM desktop read protocol · v1 draft

[Integration plan](README.md) · [Extend the bridge](extending.md) · [Schema](snapshot.schema.json) · [Example](fixtures/cluster.json) · [Failure](fixtures/denied.json)

The [CW-04 preview](observer.md) implements the single-node result shape below. Its wire request uses the existing Workspaces envelope with `v`, `id`, `context`, `revision` and `method` set to `agent.snapshot`. The result echoes `id` as `request_id`. The site UUID is published metadata. The host key, signed context and enrollment bind the connection. The separate multi-node request format, site UUID enrollment, structured refusals and size limits below remain design targets. See the [operator guide](quickstart.md) for the deployed framing.

## Host design

1. Extract the read logic from [the dashboard](../../pvem_dashboard.py). A root-owned exporter on one enrolled cluster member reads membership, validated rollout data and agent status. Use the same classification rules as the CLI. No probes, Make targets, extension commands or guest actions run on refresh.
2. Project allowlisted fields into a private, atomic, bounded local snapshot outside pmxcfs. Use local files on a protected runtime directory. Never grant the SSH user read access to the original ledger. Produce a new capture at most once per agent tick by default. Preserve the capture time even if the reader serves a cached copy. If the exporter fails, return unavailable or visibly old evidence.
3. The operator independently checks the Mac's public-key fingerprint, names the site, establishes a random site UUID, and approves a specific device, scope, node list and expiration. Reuse that site UUID only for explicitly enrolled readers for this site. Bind the grant to the public key on the host. Default deny. Issue a fresh device key per connection, stored through the Mac's approved local key provider. Never import a shared cluster root key.
4. An unprivileged, dedicated observer account exposes a fixed SSH forced command with [restricted key options](https://man.openbsd.org/sshd.8). No PTY, shell, password login, arbitrary arguments, startup hooks, port, X11 or agent forwarding. Do not interpret the original SSH command. The host selects a protected grant record based on the authenticated key. The client cannot select an account, policy file, node or target through the payload. Resolve revocation and expiry on every call. A key alone without a matching grant grants nothing.
5. Return only site-wide quorum and rollout state explicitly covered by the grant, and only the intersection of member names allowed by the grant and current membership. If the caller lacks the required site summary rights, deny the request. Never expose unauthorized nodes, backup names, raw task output, prompts, incident notes, usernames, paths, environment values or collector summaries. Checks require a publication allowlist. Unpublished failures can still produce ALERT without naming the check.
6. Record the request ID, authenticated device reference, time, method, policy decision and outcome locally. Do not log the payload. Revocation removes the device authorization on all enrolled endpoints. Expiry, inaccessible policy or a missing grant always deny. A stopped SSH session confers no continuing right to read.

The existing SSH terminal uses password authentication and a PTY. Implement a separate authenticated SSH exec channel. On the Direct Mac build, a user-approved system SSH transport is an alternative if it can enforce the same fixed destination, host verification, key, no forwarding, no shell and bounded I/O. Never send commands into a user's terminal. Do not claim that stock PVEM accepts the Connections Lab worker protocol.

**Grant boundary.** Provision an isolated OS identity or equivalent isolation per entitlement set. Give it access only to the prefiltered snapshot for its scope. A device key must never be able to select a broader snapshot. Store the mapping outside user-writable directories. Test removal of a member, changes to the publication allowlist and expiry during a read. Recheck the grant revision before sending the response.

## One request per SSH channel

Proposed capability `agent.snapshot` is the only method. No free-text input. One UTF-8 JSON object followed by LF on stdin, then EOF. One response with LF on stdout, no banners. No other protocol on this channel. No server-supplied path or command is executed. Stderr is diagnostic only and never shown verbatim.

```json
{"v":1,"method":"agent.snapshot","request_id":"f7530879-91c2-4ba0-ae2c-05f8d5362a63","site_id":"bbffcdca-68ea-43e7-9a05-69ddf125e381"}
```

Use [the schema](snapshot.schema.json) for request and response alternatives. Require a fresh random UUID per attempt. The server compares the requested site with its own enrollment. The Mac matches both identifiers to the outstanding attempt and matches the authenticated SSH endpoint to the enrolled reader. Neither identifier is a credential. The local request also retains its workspace, environment, stack, resource, connection, window generation and credential revision. Never serialize this local context to PVEM.

The [healthy](fixtures/cluster.json), [degraded](fixtures/degraded.json) and [denied](fixtures/denied.json) examples are alternative responses to the [same synthetic request](fixtures/request.json). Serialize a single compact line for the wire. A mismatch error echoes the supplied identifiers without revealing the expected site. Validate direction as well as shape. A valid request is never a response.

- Reject duplicate JSON keys, invalid UTF-8, extra fields, unsupported versions, incomplete lines, multiple responses and trailing bytes. Enforce limits **before** buffering. Initial budgets are 1 KiB request, 128 KiB response including LF, 64 nodes, 32 reported check IDs per node and a 10-second wall deadline. Return `too_large` instead of silently omitting authorized nodes or failures. Larger deployments can narrow the approved scope.
- A successful response or a recognized, well-formed application error uses exit zero. A truncated or invalid frame, missing usable request ID, timeout or nonzero process exit yields no trusted payload. Display a safe local message. Never retry a denied or mismatched identity automatically.
- Reject unknown schemas. Negotiate a future version through an explicit client upgrade or separately specified capability. A v1 reader cannot silently introduce a write method. Agent package version and protocol version evolve independently.

## How to compute and display state

| Field | Source and rule |
| --- | --- |
| `observed_at` | UTC when the host sampled the inputs. Keep the Mac receipt time separately. Reject unreasonable future dates. Expire the display even if polling stops. |
| `quorum` | Map membership to `ok`, `lost` or `unknown`. A missing cluster record cannot prove standalone operation. Disagreement with PVE blocks sensitive actions. |
| `reader`, `cluster`, `nodes[].name` | Match the reviewed origin, grant and current PVE membership. Reject duplicate nodes or mismatched sites. Do not attach a record to an unverified hostname or reuse a historical IP. |
| `health` | Use [Node](../../pvem_dashboard.py) precedence. OFFLINE for a member known down, MISSING for no heartbeat, INVALID for corrupt data, node mismatch or invalid clock, SIMULATED for test data, STALE at 120 seconds, otherwise ALERT for failed checks, errors or failed rollout step, else LIVE. The 120-second threshold comes from [HEARTBEAT_STALE](../../pve_maint.py). |
| `age_seconds` | Whole seconds at capture. Clamp minor negative skew to zero. Over five seconds in the future is invalid. Add elapsed time since capture to decide freshness at display. Never promote old evidence to LIVE after reconnect. |
| `manifest` | Only a current record with `signed_manifest == true` can show verified extension signing. This is separate from SSH host trust, cluster health and the customer's approval. Unconfirmed can include an unsigned installation. |
| `failed_checks` | Only published check IDs, in stable sorted order. Filter all detail and fix strings. A check's previous result is historical once the heartbeat is stale. |
| `rollout`, `step` | Use [Ledger.read_rollout](../../pve_maint.py) with actual membership validation. Missing rollout means idle, unreadable or inconsistent means unavailable. Copy only the allowed members' step values. No sign-off action is implied. |

Initially refresh on demand and at 30-second intervals while the inspector is visible, with one read in flight per connection and bounded backoff. Expire an old capture at 120 seconds even if individual nodes looked current at capture. On failure retain any *same-scope* prior observation with a visible timestamp and stale label. Clear cached details on revocation, mismatch, access reduction, selection change or disconnect. An SSH fault need not hide current PVE inventory. Show the two sources and times separately.

| Condition | Operator experience |
| --- | --- |
| `denied` or `expired` | Clear prior overlay, stop automatic reads, request a new local grant. |
| `site_mismatch` or pin mismatch | Stop before displaying unrelated data. Verify identity independently. Never offer a trust bypass. |
| `unavailable` or transport failure | Preserve inventory, show the last permitted observation as historical, offer the recovery guide. |
| `unsupported` or `too_large` | Explain reader compatibility or grant scope. Keep the native PVE view. |
| Simulated, stale or unknown state | Show an explicit badge. Never count this as a healthy production agent. |

## Offline checks

Run in a development environment with Python 3.9+ and `jsonschema[format]>=4.18,<5`. This is documentation tooling only. The installed PVEM package has no new dependency.

```sh
python3 docs/crescendo/check_contract.py
```

The checker validates the schema, synthetic request, healthy and degraded cluster examples, denial response, negative cases and source constants. It neither imports PVEM nor contacts a host. Reuse the same files in the Swift test bundle. Before shipping, test the actual exporter against fixture-backed dashboard inputs, the real SSH restrictions, grant expiry, cross-site rejection, clock skew and split responses. A passing fixture test alone proves no live authentication or deployment.
