# Paired disposable AI sessions · v1

Integration contract for PVEM and Crescendo. Same signed invitation with grant `session`, pinned host, unique device key, one forced-command request per channel. Context defines exactly one non-root operator and one session device. Server derives operator, node and enrollment. Client never selects a host, guest, account or command. No other grants or methods interoperate.

Compact UTF-8 JSON + LF, max 2048 request and 8192 response bytes including LF, exact keys throughout. Fresh canonical lowercase UUIDv4 `id` per request. All methods include `args.issued_at` (integer epoch seconds, server accepts age 0–30s with 5s future skew). Never retry a mutation on failure. Read list/watch with fresh IDs to reconcile. An invalid request, denial, missing adapter or uncertain outcome fails closed. An authorized end with no confirmed cleanup returns uncertain if the bridge remains connected.

```json
{"v":1,"id":"9dce52d7-01b5-4267-a485-6539b8884577","context":"lab","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","method":"session.start","args":{"issued_at":1800000000,"provider":"claude","confirm":true}}
```

| Method | Additional args | Exact result keys |
| --- | --- | --- |
| session.list | none | sessions (array of 0 or 1 session objects) |
| session.start | provider (claude or codex), confirm (true only) | session |
| session.watch | session_id | session, text |
| session.claim | session_id | session, lease, lease_expires |
| session.send | session_id, lease, text | session |
| session.release | session_id, lease | session |
| session.end | session_id, lease, confirm (true only) | session |

```json
{"v":1,"id":"9dce52d7-01b5-4267-a485-6539b8884577","context":"lab","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","result":{"session":{"session_id":"ac41a32b-5e35-45ed-af13-e8596a549f7e","provider":"claude","state":"ready","controlled":false}}}
```

Session IDs are server UUIDv4. States are ready, uncertain or ended. Only ready sessions allow claim or send. An exclusive fixed 120s claim returns a 32-character lowercase hex lease and integer epoch lease_expires capped by context expiry. Never persist the lease on Mac. Watch is read-only, returns latest display-safe AI text (up to 4096 UTF-8 bytes, LF allowed). Send is a single nonblank printable line up to 512 UTF-8 bytes, no leading / or ! after trimming whitespace. No escape/control sequences or terminal input. Never log frames. Use explicit human confirmation for creation and explicit claim for control.

## Waiting for an answer

A send acknowledgement means the guest accepted the structured prompt. It does not prove the provider completed the turn. While an answer is pending, watch shows empty text and the site refuses a second prompt. Wait for the assistant reply before sending another message. If the acknowledgement is lost, prior text cannot tell you whether the new prompt arrived. An unchanged answer, an empty display or a ready state cannot establish delivery. Do not replay the prompt. Use a fresh read-only watch to check the session and claim again explicitly if control was lost.

## End a disposable session

Closing the pane or releasing control leaves the session running. To end the disposable session show the selected paired site, context, provider and session ID. Require a separate human confirmation while holding its active lease. Send exactly one request. Synthetic example

```json
{"v":1,"id":"87b2f60f-a6ad-41f3-a4eb-7b53bbdc8a56","context":"lab","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","method":"session.end","args":{"issued_at":1800000000,"session_id":"ac41a32b-5e35-45ed-af13-e8596a549f7e","lease":"00000000000000000000000000000000","confirm":true}}
```

A valid result has only `session`, with the same identity and provider, `controlled:false` and state `ended` or `uncertain`. Only the site supervisor can confirm cleanup. The broker records end intent and consumes the lease before dispatch. Missing, malformed, late or mismatched acknowledgements cannot confirm cleanup. On loss use list and watch with fresh UUIDs. Never resend end. A pending end blocks claim, send, another end and new starts until matching cleanup is observed. A watch while cleanup remains unresolved may fail or show uncertain with empty text. Site reconciliation is required if the operator cannot confirm cleanup. No adoption of existing terminals, forced takeover, guest selector or generic delete exists.

## Local interface handoff · v1

Package owner includes `crescendo/session.py` and `crescendo/session_broker.py` in pvem-workspaces alongside the existing channel modules. Add dedicated nologin sysuser/group `pvem-session`, disabled Accept=yes `pvem-session.socket` at `/run/pvem-session.sock` with SocketUser=pvem-bridge, SocketMode=0600. Per-connection `pvem-session@.service` runs `/usr/bin/pvem-workspaces serve session` as pvem-session with StandardInput=socket, StandardOutput=null, StandardError=null, StateDirectory=pvem-session, StateDirectoryMode=0700, UMask=0077, RestrictAddressFamilies=AF_UNIX, no credentials, privileges, network, home or core dumps. No automatic activation. State is `/var/lib/pvem-session/broker.db`. Retain through upgrades. Restrict to a single coordinator with `controls.session_host` equal to its canonical ssh-ed25519 public key without comment. Exactly one device with grant session, one non-root operator, provision null and no other controls.

VM owner supplies the **separate site-only Unix stream server** `/run/pvem-vm-chat.sock`. Socket owned by root, group pvem-session, mode 0660, protected /run parent. VM server verifies SO_PEERCRED user pvem-session only. Client verifies root-owned socket and peer UID 0 (systemd listener). No TCP. One compact UTF-8 JSON + LF then EOF each direction, 4096 request and 8192 response bytes including LF, 10s timeout. Accept quickly and perform slow VM work asynchronously. No CLI arguments, logs, stderr or PTY. No role in the paired bridge. Exact IPC request example

```json
{"v":1,"op":"start","context":"lab","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","device":"mac","enrollment":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","session_id":"ac41a32b-5e35-45ed-af13-e8596a549f7e","provider":"claude","id":"9dce52d7-01b5-4267-a485-6539b8884577","issued_at":1800000000}
```

Exact op values `start`, `watch`, `send`, `end`. End uses the same fields as watch. Confirmation and lease validation stay at the broker. Only send adds `text` with the same bounds as above. All fields shown required each time. id and issued_at come from the current Mac request. Broker creates session_id. VM owner must independently load protected context, derive operator/site/node/expiry, check device grant session, local host pin via pairing.host_key(row), context digest, pairing.current(context,device,revision) == enrollment and freshness before action. Bind VM to the full scope including provider and session_id. Never restart on watch, reject duplicate launch, send or end, clean up on expiry/revocation. Broker exclusively owns list, claim and release. No lease crosses IPC.

Exact response echoes id, session_id and provider, adds state (ready, starting or ended). For end accept only ended after exact cleanup or uncertain while unconfirmed. Only watch adds text (empty unless ready), from assistant display only. No raw terminal, prompts, diagnostics, credentials or logs. Example watch result

```json
{"id":"9dce52d7-01b5-4267-a485-6539b8884577","session_id":"ac41a32b-5e35-45ed-af13-e8596a549f7e","provider":"claude","state":"ready","text":"Ready."}
```

Close without a response for any refusal or uncertain outcome. Broker projects starting as uncertain until a read-only watch confirms ready. Send requires ready acknowledgment. No retry on ambiguous outcomes.

## Native one-shot test peer

Use [tests/session_lab.py](../../tests/session_lab.py) in the checkout only. The fixture supports the system Python 3.9 on the Mac. The packaged worker still requires Python 3.11+. No SSH, running agent, host files or AI account are involved. Each invocation reads one UTF-8 JSON line and EOF on stdin and returns one line on stdout. Invoke `python3 -B tests/session_lab.py --example` for a fresh list request containing the fixture revision. Then use `python3 -B tests/session_lab.py --state DIRECTORY` once per request, reusing a private empty mode-0700 temporary directory owned by the caller for the duration of one scenario. Omitting --state gives a new independent fixture per call.

Verified invocation from the pvem checkout, with an isolated interpreter and a fresh synthetic list request

```sh
/usr/bin/python3 -I -B tests/session_lab.py --example | /usr/bin/python3 -I -B tests/session_lab.py
```

For the paired Mac interop tests set `PVEM_SESSION_LAB` to the absolute path of `tests/session_lab.py`. Each test creates a private temporary directory and invokes `/usr/bin/python3 -I -B "$PVEM_SESSION_LAB" --state "$directory" --scenario ok` with the same directory across requests. Append `--example` on the first invocation to obtain context and revision. No pass-through environment variables or dependency installation are needed.

- Use context `lab`, device `mac`, revision `9cee337fdc7e44b6ac899c81225ae7de9b6d4345374b796a93f106194dcc49be`, current integer epoch seconds, and fresh UUIDs. Send list, start, watch, claim, send, watch, release and list. Capture the server-generated session_id from start and the short-lived lease from claim in memory. Both claude and codex use synthetic data. Watch returns `Synthetic assistant reply.` while ready.
- Add `--scenario starting` on start and use normal watch to demonstrate asynchronous readiness. Use `--scenario ended` on watch to mark the VM finished. Starting another VM always requires a new explicit confirmation.
- To test end after release, claim again and send a confirmed end with the new lease. The default end fixture reports confirmed cleanup. `--scenario lost-end` simulates missing adapter acknowledgement and `--scenario pending-end` reports pending cleanup. Both return uncertain, consume control and require observation. Follow with `--scenario ended` on watch to confirm synthetic cleanup.
- For denials use `--scenario revoked`, `revoke-in-flight`, `revoke-before-reply`, `lost-start` or `lost-send` on the applicable request. Expect nonzero exit, empty stdout and one static error line. A failure scenario affects only this process. Never retry submissions. On ambiguous start, list finds the original uncertain session. On ambiguous send the broker invalidates the lease before dispatch. A successful watch can confirm readiness, then control requires another explicit claim. If only the outbound SSH response was lost, the worker may already have recorded success. Never infer delivery from readiness.
- Close stdin after the line. Discard the entire response on failed exit, extra bytes or a mismatched envelope. Delete the disposable directory after the scenario. Never install this fixture or route real credentials, inputs or personal sessions to it.

## Enrollment and recovery

Use the [existing pairing ceremony](quickstart.md) with an independent device key and isolated protected context per grant. Keep the existing v1 invitation fields, OpenSSH signature namespace and independent host and device fingerprint comparisons. `pvem-workspaces pair invite KEY DEVICE`, `approve` and `revoke` are site setup actions only. Grant selection occurs in protected policy, never in the paired payload. List is scoped to the enrollment and shows only the last known state. Use watch to check current VM readiness. It cannot launch a VM, claim, renew or deliver a prompt. Lease expiry or explicit release allows another deliberate claim. Changing context, operator, route, host pin or device requires fresh pairing. Re-enrollment gets no access to the former session.

The broker checks context digest, host, device, grant, enrollment marker and expiry at entry, before VM dispatch and before release of the response. It serializes one request per enrollment and commits mutation intent before contacting the adapter. SQLite retains replay IDs through grant expiry, a device fingerprint, opaque binding digest, session metadata and a hashed lease. Never delete or roll back broker or adapter state under an active grant. Stop access and reconcile with the site operator if state is missing, a VM cannot be identified, or uncertainty persists. Revoke and re-pair before using replacement state. A revocation blocks new access and suppresses pending responses, but cannot undo an already delivered prompt. Keep clocks synchronized and unique host keys per coordinator.

The optional [VM adapter](vm-chat-adapter.md) and its qualified prompt-only image are a separate deployment gate. Missing, malformed, unavailable or mismatched adapters fail closed. No named administrator, tmux, local Docker provider, cluster tool or MCP fallback exists. No listener is activated by these tests.
