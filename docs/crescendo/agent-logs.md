# Share PVEM agent events with a paired Mac

**PVEM 2.13.0.** Use a matching Workspaces Direct build. The 2.11 worker
supports local diagnostics only. Finish
[pairing and verification](built-in.md) first. Existing pairings receive
no automatic access.

The default on-host reader needs no PVE API token. Existing 2.11 HTTPS
readers keep their scoped API credentials on the worker. Both paths need
separate approval for logs. The session account and the Mac's session
key confer no log access.

**Events are host-wide.** The approved Mac can see timing, stage and
outcome for eligible events on the whole worker, including older activity
from before consent and activity outside the selected workspace. On a
separate HTTPS management VM, these events come from the VM's own
journal. Leave sharing off if that scope is too broad.

## Grant, view and withdraw

1. Use the worker's private local console outside SSH as root or with
   an authorized regular login such as `main`. Changes use existing sudo
   permissions. Read commands keep the caller's privileges. For full
   checks, use `pvem connections` as root or `sudo /usr/sbin/pvem connections`
   as an authorized regular user. Check `pvem crescendo logs status`.
   Verify the current `inventory` /
   `mac-read` enrollment and scope. A read grant by itself is insufficient.
2. Run `pvem crescendo logs enable`. Check the displayed reader fingerprint
   against the approved device record. Review the host-wide disclosure.
   Type `ENABLE` to bind consent to this enrollment and context revision.
   Recheck status for valid permission and a listening socket.
3. On the Mac choose **Proxmox → Logs** or the **Logs** tab in
   **PVEM workers**. Select the paired Mac reader under **Read device**.
   Choose **Refresh** once or **Live** to poll every five seconds while active.
   The Mac shows up to 40 eligible events, newest first. **Severity**
   and **Search stage or outcome** filter this window locally. Events
   can fall out between polls. An empty window is valid.
4. **Pause** stops polling and keeps the current snapshot until expiry.
   **Done** closes the view. Switching workers or leaving the active
   view clears the snapshot and stops polling. Consent remains in place.
5. Run `pvem crescendo logs disable`, confirm `DISABLE` and check
   `pvem crescendo logs status`. Verify a new read is refused. Inventory
   and session grants remain intact. Revoke them separately when retiring
   a Mac. Disabling Crescendo also withdraws log sharing. Re-enabling it,
   changing the context revision or pairing again requires fresh consent.

The local `pvem-logs.socket` starts `pvem-logs@.service` on demand as
`pvem-logs`. Only the unit grants supplementary `systemd-journal` access.
That local permission is broader than the result sent over SSH. Never
add the bridge or reader to the journal group. No additional network
port, raw journal text, terminal output or AI integration is involved.

## If the view is unavailable

Check both builds, the selected stack and worker, pinned network, SSH
host identity, clocks, context expiry, read grant and log consent.
After a refusal, polling stops. Resolve the cause before choosing **Refresh**.
Never fall back to an administrator shell or another device.
`pvem crescendo logs` and `pvem crescendo logs --follow` remain local
lifecycle diagnostics. Neither grants access. The Mac can also receive
filtered maintenance, inventory, capacity and session events. A single
event describes one step. Check rollout status separately.

## Developer contract v1

Use one compact UTF-8 JSON line per direction over the paired SSH forced
command. Limits including LF are 2048 request bytes and 8192 reply bytes.
Request only `v` (integer 1), fresh canonical UUIDv4 `id`, `context`,
`revision` and `method` (`agent.logs`). Omit `args`, filters and cursors.
The reply echoes `v`, `id`, `context`, `revision` and adds only `result`.
Require a current read context, a matching reader policy and exact consent.
Reject session and propose grants, wrong bindings, extra or duplicate fields,
wrong types and unsuccessful exits. No automatic retry or fallback.
The worker checks the approval in `/etc/pvem-crescendo/log-access.json`
against the context revision, enrollment and reader key before and after
collection. The log service uses no PVE token or API request.

- Result fields are `site` and `node` (strings matching the enrollment),
  `observed_at` (integer UTC epoch seconds) and `events` (0–40 entries).
  Capture age must be at least zero and less than 120 seconds. Older
  individual events are allowed.
- Each event has only `id`, `time`, `stage` and `outcome`. IDs are unique
  within a snapshot and stable across polls. Use the first 32 lowercase
  hexadecimal characters of SHA-256 of the journal cursor. Never send
  the cursor. Event times are positive integer UTC epoch seconds, oldest
  first, nondecreasing and no later than `observed_at`.
- Stages are `enable`, `disable`, `setup`, `pair`, `legacy`, `sockets`,
  `ssh`, `verification`, `route`, `exchange`, `maintenance`, `session`,
  `inventory` and `capacity`. Outcomes are `started`, `complete`,
  `cancelled`, `failed` and `warning`. Reject unknown wire tokens.
  Never forward unrecognized source messages.

## Acceptance before rollout

Use separate isolated fixtures for a new local reader without credentials
and an existing 2.11 HTTPS reader. In each, confirm pairing alone leaves
sharing off. Check empty results, more than 40 synthetic events, equal
timestamps, stable IDs and excluded private text. Reject stale or future
captures, duplicate IDs, scope changes and revocation during a read.
Confirm no raw fields leave the worker.

For a separately authorized manual pilot on one test worker, verify
denial before consent, one read after consent and polling only during
**Live**. Switch workers and close the view to check that polling ends.
Withdraw consent while watching and confirm polling stops on refusal.
Verify ordinary inventory still works. Leave sharing disabled. Record
only pass or fail and sanitized timings.
