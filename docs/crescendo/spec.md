# CW-01 · Operator handoff and scoped operations

**Feature branch acceptance spec · 17 December 2026.** The first client is the existing Workspaces SSH terminal. A separate machine channel runs over an SSH forced command. No new TCP listener or shared cloud relay. Ordinary PVEM sessions and the administrator CLI retain their current lifecycle.

| ID | Given | When | Required outcome |
| --- | --- | --- | --- |
| C1 | A protected local catalog with a versioned site, workspace, environment, stack and change ID | An operator opens a chat or requests an operation | Resolve one explicit context. Bind the same revision to the session, audit identity and plan. Missing, expired, tampered or changed policy fails closed. No last-selected global context. |
| C2 | A named operator starts a handoff chat | The operator detaches and opens the same coordinator through Workspaces | List and attach to the same chat and process. Do not replay input or create another VM. Only an explicit detach allows takeover. End the chat to run normal PVEM cleanup. Do not capture a transcript or sign-in data in a context file. |
| C3 | A noninteractive bridge key scoped to one context | A read is authorized | Return a bounded summary of visible PVE resources, with missing metrics distinct from zero. No shell, credentials, guest configuration, raw errors or interactive session attachment. Keep the existing PVEM agent dashboard available independently. |
| C4 | A separate change grant on an explicitly enabled lab context | A device proposes one stopped full clone | Reuse PVEM argument validation. Enforce the approved node, audited template digest, destination pool, storage and disposable VMID range. Require confirmed cluster identity, quorum, capacity, no collisions and no sandbox reservations. Journal before dispatch. |
| C5 | A local named reviewer inspects a proposal | The reviewer approves the exact digest before expiry | Recheck policy, device authority and remote evidence. Submit once using the executor's own PVE token. The remote bridge cannot approve. No power, deletion, shell, arbitrary paths or fallback to root. |
| C6 | A response is lost, a task fails or verification is incomplete | The caller reconnects | Return the existing receipt. Never retry a write. Mark an ambiguous outcome for reconciliation. Verify completion against the task, stopped guest, owner, destination and disk before reporting success. |
| C7 | Optional services are installed | An operator has supplied no credentials or grants | No sockets enabled, no changes to SSH or PVE ACLs, no root service and no new ability to sign off rollouts. The reader never receives the executor credential. |

## Release gates

Automate contract tests for C1–C7, including mismatched contexts, unauthorized review, drift, replay, partial inventory and malformed inputs. Rehearse terminal detach and reattach with a harmless program. Check packaged permissions and unit files in Linux. Test with synthetic data before any customer deployment. A live lab is a separate gate for PVE ACLs, SSH enrollment, a real chat VM, verification after an interrupted clone and the Mac terminal.

## Deferred

The UI for fleet-wide agent freshness, Terraform provider, AWX, preexisting non-detachable sessions, and moving transcripts between machines are separate work. A device grant never entitles a caller to use an administrator chat.

## CW-02 · Device onboarding and transport

- P1. The customer issues a five-minute invitation for one configured device, scope, revision and host public key. The Mac verifies the host fingerprint independently, creates a fresh local identity and signs the invitation. Only a public key and proof return. No private key, passphrase or provider token enters the invitation or response.
- P2. The site verifies proof, expiry, operator and the device fingerprint through a trusted console. Enrollment is single-use. Reject a substituted key, altered context, replay or duplicate enrollment. Revoke a pairing without touching other devices. Existing proposals cannot survive revocation and re-enrollment.
- P3. A strict OpenSSH profile requires hybrid ML-KEM/X25519 and a pinned host. A classical-only peer and a changed host key must both fail. Key exchange and signature assurance have separate labels. This profile applies only to the Mac-to-coordinator hop.
- P4. The Mac wizard must show both fingerprints, active context, expiry and exact permissions before enrollment. Keep private identity and trust decisions off portable templates. No silent downgrade to the current embedded SSH engine.

## CW-03 · Network selection

Select a saved network or save a new LAN, VPN, mesh or cloud profile before pairing. Each profile has a stable local ID, name, route kind and provider. Each agent enrollment references a profile and binds a separate endpoint, port, key and signed context. Reject a route mismatch, deleted profile or changed profile revision before opening SSH. No automatic VPN switch, tunnel or proxy. The CLI client is the reference implementation. See the Direct Mac build for the native Saved Profiles picker.

## CW-04 · Agent heartbeat

[Scoped publication and acceptance criteria](observer.md). A reader must require both a current device enrollment and an explicit publication for that context. The bridge must never send a snapshot request to the executor. The restricted reader must serve the saved capture without loading the PVE API credential into a client or triggering collection.

## CW-05 · Direct Mac client

- Pair from the selected stack and saved network. Show both local and site scopes, transport, grant and expiry before asking for independent host verification. Reject mismatched networks, malformed or expired invitations and ambiguous fields. The site verifies the Mac proof over the exact canonical invitation. Keep a dedicated local identity outside stack and network exports. Losing an approval response must not grant access.
- Use a fresh strict OpenSSH channel per operation. Require a pinned Ed25519 host and hybrid key exchange. Reject a changed network, scope, identity, request ID or policy revision. An unavailable metric stays unknown. A heartbeat and inventory must retain separate sample times.
- For a propose grant only, collect the VM name, ID, template and storage. Fill the node and change ID from the binding. Show the request before sending and save its ID before network I/O. Recover by polling that ID without resubmitting. Approval remains local to the named reviewer. Never expose a chat or shell through a machine identity.
- Interactive chat uses the operator’s separate SSH identity. Reattach only to explicitly detached handoff sessions. Never put private keys, operator transcripts or approval actions in an export.

## CW-07 through CW-10 · Infrastructure automation

- [Terraform acceptance criteria](terraform.md#acceptance-criteria) cover the plan-only worker and separate clone ownership.
- [Guest readiness criteria](guest-readiness.md#acceptance-criteria) cover the read-only Ansible check and isolated SSH rehearsal.
- [Control integrity criteria](control-integrity.md#acceptance-criteria) cover destination binding, signed releases and rejection of stale or changed configuration.
- [Coordinator acceptance criteria](coordinator.md#acceptance-criteria) cover signed, explicit follow-ups, receipt recovery and separate runner credentials.
