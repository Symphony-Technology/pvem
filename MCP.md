# Proposal for an opt-in MCP boundary

## Crescendo Plan Reviews

The enabled gateway supports two terminal operations under the dedicated `pvem-mcp` identity. Its SSH login stays disabled. An already authorized operator can invoke `/usr/bin/sudo -n -u pvem-mcp -- /usr/sbin/pvem mcp inbox` or the corresponding `respond` operation on that host. Do not grant an agent sudo, SSH access, or a general shell for this. Absent prior worker authorization, the Mac displays a hold.

The CLI fetches a snapshot of at most 64 active requests over the pinned SSH profile. Each item has an originating tool, ticket, agent label, supported action, expiration, bounded capacity data if requested, and a digest. A response on stdin carries only the origin, ticket, digest and a reviewed or dismissed disposition. The worker matches the live request under a write lock, enforces its 15-minute lifetime, and records the decision in the same transaction that removes the item. No callback URL, executable action, grant or approval is accepted. If acknowledgement is lost, refresh instead of assuming execution.

The optional `review_receipts` grant returns the requesting agent's last 20 dispositions within 15 minutes, by unique configured agent label. Keep labels stable across certificate rotation and never reuse one for a different principal. The receipt always carries `executed=false`. This is a decision on a suggestion only. Any actual maintenance or sandbox session remains an independent attended operation.

## Scope and threat model

Treat an authenticated agent, its prompts, all tool arguments and all handoffs as untrusted.
A dedicated, unprivileged account runs the foreground service. Keep it separate from the
operator, clients, execution accounts and secrets. It can measure local capacity and
read a short-lived, explicitly exported summary. It cannot read private host ledgers,
use operator credentials, run jobs or speak directly to a guest. A compromised client
can exhaust a bounded queue or delay other clients. Restrict access at the firewall too.

Use the [MCP transport rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports),
[version negotiation](https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning)
and [tool contract](https://modelcontextprotocol.io/specification/2026-07-28/server/tools).
Offer a stdio client adapter over a custom newline-framed mutual TLS connection. Support
modern per-request discovery and the 2025-11-25 handshake. No HTTP endpoint, bearer token
or ambient network trust. Bind only to the selected loopback or private IPv4 address and
port, including overlay addresses. Verify both certificate chains, server IP and pinned
client leaf fingerprints. Filter discovery and reauthorize each call. Deny unknown inputs,
unavailable policy, unauditable calls and expired summaries. Store only bounded decision
metadata and typed tickets. Never return paths, logs, names of machines or credentials.

Maintenance requests are suggestions in a private inbox. A human reviews them locally,
then starts any real change separately with the normal CLI. No approval, apply, signoff,
rollback, command, arbitrary prompt or privileged session token can cross this API.
All existing MFA, review, environment, audit and recovery controls remain in force.

For sandbox work, let an operator carry a short-lived, fixed-format capacity question
to the existing PVEM guest MCP bridge. Allow only the selected question in a dedicated
manual-mode session. Restrict live diagnostics to a fixed local read with both the
host rules and jev in agreement. Keep results with the operator. The handoff conveys
no authority. Future Crescendo Core integration should bind identity, audience,
expiry and revision to a signed request, then repeat grants and host policy checks
at execution. Never map a Core identity directly to host operator privileges.

## Migration and reversal

Ship code and documentation only. No existing config, service, package version or
startup behavior changes automatically. Test offline first, enroll one inspection-only
client on loopback, test refusals, then separately review any broader grants and private
interface exposure. Stop the foreground process before changing enrollment or releases.
Retain the private decision log per local policy. Disable access and retire certificates
before returning to the previous reviewed package. No pending ticket is executable.

## PVEM integration

Add the module and CLI entry to the Debian build. Export just the validated rollout
state and counts. Keep the guest server private. Restrict the host Approver for a
delegated session before any normal API, operation, target or command handling.
Recheck the selected provider and manual mode, use the normal disposable VM lifecycle
and keep the host decision log. Never send agent-supplied text to the classifier.

## Operator guide

This is a foreground service. It has no installer hook, supervisor, default port,
implicit trust in a VPN peer or public bind option. The commands below describe
a separately approved deployment. Use Python 3.11+ with SQLite and TLS 1.3.

### Enroll peers

1. Provision a dedicated unprivileged `pvem-mcp` user with a private home, its own
   primary group and no supplementary groups. Disable login and grant no sudo,
   job credentials or operator permissions. Operators use their existing administrative channel to run the
   service commands as that user. Keep the service directory under the account's
   actual home, not a caller-selected environment path.
2. As that user, run `pvem mcp setup` in a terminal. Choose local for loopback
   (`127.0.0.1`) or network for a specific local RFC 1918 or shared-space IPv4 address
   such as the address assigned to your NetBird interface. Enter a port from 1024
   through 65535. The listener binds by IP. Verify the interface assignment,
   restrict the exact destination and port to intended peers in host and mesh ACLs,
   and stop on address reassignment. Do not forward the port publicly.
3. For each agent use a separate OS account or isolated client environment, a unique
   label, key pair and short-lived clientAuth certificate. Use a separate serverAuth
   key and certificate for each service, with the exact connection IP as an **IP SAN**
   (including loopback for local use). Keep the issuing private keys offline. Use a
   dedicated trust anchor for each direction where possible. Verify the CA fingerprint
   and both leaf fingerprints with the administrator over an independently authenticated
   channel, for example a pre-established console. Never bootstrap trust from the
   connection being enrolled. Compare the complete SHA-256 fingerprint of the DER
   certificate, e.g. `openssl x509 -in cert.pem -noout -fingerprint -sha256`.
4. Enter each verified **client** leaf fingerprint and space-separated grants in
   the wizard. A blank grant entry selects only `capacity`. Enter `SAVE` to replace
   the entire roster and leave it disabled. Keep labels unique across audit history.
5. On **each** side, provision `~/.pvem-mcp/` (0700), and regular files `ca.pem`
   (peer CA bundle), `cert.pem` (own leaf followed by intermediates) and `key.pem`
   (own unencrypted private key) with mode 0600, owned by the respective account.
   The client also needs `server.sha256` containing the independently verified
   server leaf digest as 64 lowercase hex digits without separators, mode 0600.
   Never copy the service key to clients. No certificate material belongs in Git.
6. Run `pvem mcp enable` as the service user, review the full roster and address,
   and type `ENABLE`. Run `pvem mcp serve` under the same account. Configure a
   stdio MCP client with the absolute installed CLI as executable and separate
   arguments `mcp`, `connect`, the verified IPv4 address and the port. The adapter
   may also run from the matching reviewed source tree via
   `python3 -I -B pvem_cli.py mcp connect ADDRESS PORT`. Never launch it as root.
   A local agent still needs its own credentials.

The adapter uses [Python TLS verification](https://docs.python.org/3/library/ssl.html#ssl.PROTOCOL_TLS_CLIENT)
and [IP identity matching](https://www.rfc-editor.org/rfc/rfc9525.html#section-6.4).
Both ends require valid chains, validity dates and matching leaf pins. No anonymous
or plaintext retry. Each request rechecks the complete enabled configuration and
the authenticated client's grants. Client metadata never selects an identity.
Only this custom TLS framing and its stdio adapter are supported. Each UTF-8 JSON-RPC
message ends in LF. Use one request at a time. Disconnect to abandon the stream.
Notifications have no side effects beyond legacy initialization. A disconnect does
not undo a queued ticket. Check the review inbox before resubmitting.

### Inspect and review

| Grant | Arguments | Result |
| --- | --- | --- |
| `capacity` | none | CPU count and percent used on the root filesystem |
| `rollout` | none | Summary timestamp, rollout state and node count |
| `request_maintenance` | `action` equal to `upgrade_review` or `reboot_review` | Expiring review ticket |
| `request_sandbox` | `task` equal to `capacity` | Review ticket containing local CPU and disk figures in the private inbox |

For the rollout tool, run `pvem mcp snapshot` as the local root operator on a node with the rollout ledger. Pipe its stdout directly
to `pvem mcp import` running as the service account through your normal local user
switching mechanism. Never let the service initiate this operation. The summary
expires after five minutes. Treat it as advisory, verify fresh state in the host CLI
before acting, and never use it to authorize a change.

Run `pvem mcp review` as the service account in a private terminal. Skip, dismiss
or review each ticket. Review consumes the suggestion. Use the normal maintenance dry run, approvals, rollout and signoff separately.
No agent can inspect the queue or supply targets, paths, environment, commands or text.
No maintenance operation runs from this service.

For sandbox analysis, verify the reviewed ticket against the local audit and carry
the printed JSON over a trusted operator channel to a PVEM installation with the
matching handoff feature. In a private PVEM operator terminal run
`pvem mcp sandbox claude` or `pvem mcp sandbox codex`, paste the JSON at the prompt,
check the source and figures, then explicitly authorize a disposable manual session.
The JSON is unsigned advisory input. It cannot authenticate a source or authorize
execution. Do not reuse it. Re-entry would require another local confirmation.
Ask the agent to call `pvem_doc` with `name=capacity-task` and summarize. End the session
after review. The host permits one task read per session and rejects other bridge
requests. VPSM supplies numbers only. For a PVEM ticket the operator also authorizes
a fixed memory check on **the receiving operator node**. Use the originating node.
This requires automatic reads enabled, available budget, local low risk and a valid
low-risk jev verdict. Only numeric totals reach the guest. An unavailable classifier,
a required prompt, revoked provider or prohibited manual mode stops the read.
Results stay in the session. There is no autonomous dispatch or callback.

### Limits, rotation and recovery

- Limit input to 16 KiB per message. Reconnect after 256 messages, ten minutes
  or a two-minute idle timeout. Eight connections, 32 enrolled clients and 64
  pending tickets maximum. Tickets expire after 15 minutes. Rate-limit at ingress.
- Protect `inbox.sqlite` with the same private account. Its audit table records
  local decisions and tool access by label. Unknown pins are denied. TLS failures
  occur before tool dispatch. The service user can modify this log. Keep the existing host audit. Archive the database securely while stopped
  before its 4096-page limit. Database write failure denies tool access.
- For revocation, run `pvem mcp disable`, terminate the foreground service and
  any affected adapter, remove the peer from network ACLs, dismiss its tickets
  and revoke its certificate with the issuer. End any related operator session
  separately. Run setup again with only retained pins. Enable and restart only
  after verifying the new roster. An in-flight call may already have queued a
  suggestion. There is no online CRL or OCSP lookup.
- Rotate with fresh key pairs and short-lived leaves before expiry. Stop first,
  independently reverify chains and pins, replace files privately on both ends,
  then re-enroll. A server rotation requires updating every client's server pin.
  After CA compromise replace the entire affected trust chain. Never turn off
  verification to recover connectivity.

### Offline checks

Run `python3 -B -m unittest discover -s tests -p 'test_mcp*.py'` with OpenSSL
available. The transport tests generate temporary identities and use socket pairs.
They exercise positive and negative TLS paths without binding an interface.
