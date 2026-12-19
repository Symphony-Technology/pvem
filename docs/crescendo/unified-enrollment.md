# Unified site enrollment v1

One public invitation for one Mac and one worker. The only role order is **read, session**. Either role alone uses existing single-role pairing. No account, shell, agent forwarding or additional grants.

## Wire contract for Mac and worker

Use compact single-line UTF-8 JSON. All keys in the examples are required and exhaustive at every depth. Reject duplicate keys, wrong types (including booleans or floats as integers), unknown fields, unsupported versions, extra or missing items, duplicate or reordered roles. At most 4096 bytes for the invitation and 2048 for the response, excluding line terminator. Examples use synthetic public keys and symbolic signatures. Substitute ASCII armored SSHSIG strings with newlines escaped in JSON.

Worker to Mac, exactly two existing pairing invitations

```json
{"invitations":[{"change":"inventory","context":"inventory","device":"mac-read","environment":"dev","expires":1800090000,"grant":"read","host":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB","node":"node1","nonce":"11111111111111111111111111111111","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","route":{"host":"lab.example.test","kind":"mesh","port":22,"provider":"netbird"},"site":"lab","stack":"pve","until":1800000300,"workspace":"ops"},{"change":"sessions","context":"sessions","device":"mac-session","environment":"dev","expires":1800090000,"grant":"session","host":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB","node":"node1","nonce":"22222222222222222222222222222222","revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","route":{"host":"lab.example.test","kind":"mesh","port":22,"provider":"netbird"},"site":"lab","stack":"pve","until":1800000300,"workspace":"ops"}],"v":1}
```

Mac to worker

```json
{"claims":[{"grant":"read","public":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgIC","signature":"READ_SSHSIG"},{"grant":"session","public":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP//////////////////////////////////////////","signature":"SESSION_SSHSIG"}],"v":1}
```

**Both keys sign the identical message** using the existing Ed25519 OpenSSH SSHSIG primitive, namespace `pvem-workspaces-bundle-v1`, verifier principal `device`. Build the object with exactly three fields, `v` (integer 1), `invitations` (the full original array), and `claims` (response array with only `signature` removed from each object). Canonicalize recursively with ascending ASCII object keys, original array order, compact separators, decimal integers, unescaped slashes, UTF-8, no BOM, spaces outside strings or final newline. All data in this message is printable ASCII. Python uses `context.encode`. Swift can use JSONEncoder with [.sortedKeys, .withoutEscapingSlashes] on typed models.

The **combined review fingerprint** is `"SHA256:" + base64(SHA256(messageBytes))` with standard Base64 and trailing "=" removed. Hash those same canonical message bytes once. Do not include signatures. Verify the worker once out of band with its usual OpenSSH public key fingerprint. Review both roles and compare the complete combined fingerprint once. Keep pending until independent, pinned, typed reads succeed for both roles (`fleet.read` and `session.list`).

For the examples above at time `1800000000`, the canonical signed message has **1243 bytes** and the combined review fingerprint is `SHA256:yr70wMF065GxpPGBcjZweTsCRqWnbHNR0URkivA/0ds`. The host fingerprint is `SHA256:RXm/ruZ0eTzRXKwi1AQEDynB0VgHQ2ac9KPSFdf/YnA`. These fixed strings test serialization only. Never enroll the synthetic keys.

Use existing identifier and route rules. Match site, workspace, environment, stack, node, route (all four fields) and canonical host key exactly. Contexts, revisions (64 lowercase hex) and nonces (32 lowercase hex) must differ. Device identifiers are scoped to context. Change labels and expiration can differ. Each integer epoch deadline must satisfy now < until <= expires and until <= now + 330. Worker issues at most five minutes. Host and both device keys must be three distinct canonical `ssh-ed25519 BASE64` strings without comments.

## Local operator interface and package handoff

From a trusted checkout on the issuing worker use the dedicated module entry point as root on a local TTY. The package can call `crescendo.enrollment_bundle.manage(action, read_context, read_device, session_context, session_device)` with these same five positional arguments after parsing the command. Include `crescendo/enrollment_bundle.py` alongside `pairing.py`.

```sh
python3 -m crescendo.enrollment_bundle invite inventory mac-read sessions mac-session
python3 -m crescendo.enrollment_bundle approve inventory mac-read sessions mac-session
python3 -m crescendo.enrollment_bundle revoke inventory mac-read sessions mac-session
```

To revoke **only one** role, use the existing `pvem-workspaces pair revoke inventory mac-read` or `pvem-workspaces pair revoke sessions mac-session`. The other approved role retains its own enrollment and expiry.

The separate packaged console entry point is `/usr/bin/pvem-workspaces-enroll`. It takes the same five arguments, with no bridge or chat subcommand.

```sh
pvem-workspaces-enroll invite inventory mac-read sessions mac-session
pvem-workspaces-enroll approve inventory mac-read sessions mac-session
pvem-workspaces-enroll revoke inventory mac-read sessions mac-session
```

1. Use the existing [reader](quickstart.md#configure-a-read-only-lab) and [session](paired-sessions.md) policies on one worker. The selected reader device must have grant `read`. Exclude a Terraform signer pin because it can enable planning or automation. The session context has one session device, one non-root operator, null provision and only the matching `controls.session_host` pin. Verify physical placement and the site-approved network independently. Matching identifiers and pins cannot attest placement.
2. Run invite and deliver the JSON line through an authenticated channel. Verify the displayed host fingerprint independently on the Mac. Save separate device-only identities and return only the public response line. No private key, token or password crosses this interface.
3. Run approve with the same names. Paste the response. Review both labels, roles, deadlines, destinations and device fingerprints. Enter the full combined fingerprint shown on the Mac once. Refuse differences. Approval enables the existing restricted worker channels. The Mac must still verify both channels before showing acceptance. Do not start a session as a verification step.
4. Use revoke with the original names to withdraw both grants or cancel a pending bundle. Use single-role revoke above for an individual grant, including after context expiry. If either device has been independently replaced, withdraw the intended bindings individually. Removing a device locally does not revoke site access.

## Atomicity and recovery

Bundle invite checks both slots before writing either. An active single-role invitation or bundle in either slot blocks issuance. Keep the original invitation, wait for expiry, or explicitly cancel the pending single role with its original `pair revoke` command or the pending bundle with `pvem-workspaces-enroll revoke` and its original four names. A bundle expires at the earlier of its two approval deadlines. Expiry of the invitation never removes an approved grant. Legacy single-role invite retains its existing replacement behavior.

The two existing protected pending slots each hold the same envelope. A single-role approval cannot consume a bundle. Replacing or cancelling either slot invalidates the combined approval. Both slots, the host pin, current context revisions, deadlines and key uniqueness are checked under the existing `pending/lock` after interactive review. Only a single atomic replacement of `authorized_keys` publishes both restricted entries. Each forced command retains its own nonce and revision. Every channel still checks the current enrollment and current context.

Pending records are consumed before publication. On interruption check actual site grants first. A failure before the rename may require fresh invitations. An interruption after the rename may leave both grants installed. Never retry approval blindly. Protected `pending/bundle-*` receipts contain binding names, a review fingerprint and hashes of the exact authorized lines. A receipt grants no access. It prevents a stale bundle revoke from removing a replacement key. The console emits separate local authpriv notices by role for completed bundle actions. Existing single-role commands retain their own behavior. Preserve the protected directory and audit logs through upgrades.

## Signed offline fixture

Use a fixed clock of `1800000000` seconds, host fingerprint `SHA256:XFBZnuoL4vGYEAVkpMA5edLtHaXBFdZ2w9gj5893/aY` and combined review fingerprint `SHA256:tX44wuYnL2/MlVEkUBqZbO6a7HWyf0InzvZwpMMlpXg`. These public test vectors use disposable Ed25519 identities and actual OpenSSH signatures over the canonical message. The private files were discarded. The following two lines are the invitation and response respectively. No live worker is involved.

```jsonl
{"invitations":[{"change":"inventory","context":"inventory","device":"mac-read","environment":"dev","expires":1800090000,"grant":"read","host":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK4VIUtPV674NdHwAokzfIwzer6RL5HS3n9hZ8mTyxGk","node":"node1","nonce":"11111111111111111111111111111111","revision":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","route":{"host":"lab.example.test","kind":"mesh","port":22,"provider":"netbird"},"site":"lab","stack":"pve","until":1800000300,"workspace":"ops"},{"change":"sessions","context":"sessions","device":"mac-session","environment":"dev","expires":1800090000,"grant":"session","host":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK4VIUtPV674NdHwAokzfIwzer6RL5HS3n9hZ8mTyxGk","node":"node1","nonce":"22222222222222222222222222222222","revision":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","route":{"host":"lab.example.test","kind":"mesh","port":22,"provider":"netbird"},"site":"lab","stack":"pve","until":1800000300,"workspace":"ops"}],"v":1}
{"claims":[{"grant":"read","public":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKI6eteaVd60bPxcpr3L+HxQAkhVStgGx+EYwkaNGXmN","signature":"-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgojp615pV3rRs/Fymvcv4fFACSF\nVK2AbH4RjCRo0ZeY0AAAAZcHZlbS13b3Jrc3BhY2VzLWJ1bmRsZS12MQAAAAAAAAAGc2hh\nNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAEACSo+DHWQQfsr7Gldkz3ufwh0h0ZhFhB0B8k\nui3ztZvnIY2+hvUl0kA5UfUswMYJd3wIQYIH256sVXybmPcJcA\n-----END SSH SIGNATURE-----\n"},{"grant":"session","public":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFSeoGE2lJ8QV62xs2w04a1NXfoNWDaOE1QbYzLWECzj","signature":"-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAgVJ6gYTaUnxBXrbGzbDThrU1d+g\n1YNo4TVBtjMtYQLOMAAAAZcHZlbS13b3Jrc3BhY2VzLWJ1bmRsZS12MQAAAAAAAAAGc2hh\nNTEyAAAAUwAAAAtzc2gtZWQyNTUxOQAAAECqUto/pVzdaKfNIhTZdFy35IrPoI+Kr3YlGB\nCTO6O9yx+gBnU6u/3gVZOydBQ1slm7G922f8LfWBGuaSZAptMI\n-----END SSH SIGNATURE-----\n"}],"v":1}
```

## Offline verification

Run `python3 -B -m unittest discover -s tests -p 'test_enrollment_bundle*.py' -v` from the PVEM checkout with Python 3.11+ and OpenSSH. Under the shared Mac verification guard set `PVEM_BUNDLE_SWIFT=1` to include the standalone Swift Foundation and CryptoKit comparison. That check signs the Swift-encoded bytes with two disposable OpenSSH identities and exercises worker approval. The tests simulate site ownership, console input and syslog, with no Keychain, live SSH service or site access.
