# Proposal for an opt-in MCP boundary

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
