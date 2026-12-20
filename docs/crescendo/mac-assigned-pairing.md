# Choose Mac scope during direct pairing

This protocol extends [direct pairing](direct-pairing.md) on the
built-in worker. A fresh worker uses **CW2**. A worker with an existing scope
keeps **CW1**, even after either or both grants are revoked. Both versions use
the same signed v1 enrollment bundle and the same pinned SSH verification.

## Operator sequence

Use a private local console outside SSH. Sign in as root or with your regular
login such as `main`. Crescendo changes request root through existing sudo
permissions. If sudo is missing, use root. For every full `pvem connections`
check below, authorized non-root users should run `sudo /usr/sbin/pvem connections`.

1. Run `pvem enable crescendo` and `pvem setup crescendo`. A fresh setup
   uses the restricted `pvem-cw-operator` service account for sessions.
   Your console login remains separate. Setup skips the Linux login question.
   Review the source, worker identity, route, SSH key and port, session account and
   lifetime. Type `APPLY` only if correct. A new setup leaves the Mac scope
   unassigned. It creates no grant. Existing configurations keep their
   original scope, reader source and device policy.
2. Run `pvem connections` and check for **Awaiting Mac scope**. Start
   `pvem pair` and select **2** for direct Mac pairing on the configured
   LAN or NetBird route. The `pvem pair --netbird` shortcut also works on
   an approved mesh.
   Only this attended built-in flow can assign a new scope. Keep the console
   private. Never record the code, response or fingerprints.
3. On a CW2-capable Mac select or enter the intended workspace, environment
   and stack during pairing. Labels are case-sensitive. Each contains 1–48
   ASCII letters, digits, underscores or hyphens and begins with a letter
   or digit. Verify the worker identity, route, expiry and **both** roles.
4. At the worker, compare all three labels, the site and node, both grants and
   the entire combined fingerprint with the Mac. If everything matches, type
   `APPROVE`. Press Return to decline or interrupt the waiting command with
   Ctrl-C. The window lasts at most five minutes, including both reviews.
5. Verify both roles on the Mac with the saved SSH host pin and the two
   separate device keys. Approval alone cannot prove access. A local reader
   needs a fresh inventory snapshot for the approved revision. Storage capacity
   may be unavailable. Log sharing still requires separate consent.

## Wire contract

Select the version from the private pairing code before connecting. No
negotiation, retry, fallback to another version or HTTP proxy is permitted.
The listener, peer restriction, one-use nonce, TLS 1.3 certificate check,
advertisement and deadlines are unchanged.

| Worker state | Private code prefix | First client line after pin verification |
| --- | --- | --- |
| Existing scoped pair | `CW1-` | `CW1 <nonce>\n` |
| Explicit fresh templates | `CW2-` | `CW2 <nonce> <workspace> <environment> <stack>\n` |

Both codes carry the same 43 unpadded base64url characters encoding 32 bytes.
Verify the first 16 bytes against SHA-256 of the TLS leaf certificate DER
before sending any proof or label. Encode the remaining 16 bytes as the
canonical 22-character unpadded base64url nonce. Use single ASCII spaces and
one LF, with no CR, padding, escapes, trimming or normalization. Limits before
LF are 26 bytes for CW1 and 173 for CW2. The exact label grammar is
`[A-Za-z0-9][A-Za-z0-9_-]{0,47}`.

The isolated TLS child validates the CW2 proof and bounded fields. The
console process independently validates the three labels and derives both
revisions from the protected templates. The server returns the ordinary
canonical v1 invitation bundle (up to 4096 bytes plus LF). The Mac must
compare all three labels in **both** invitations with its own intended
selection, along with the existing destination, grant and expiry checks,
before preparing keys or signing. Both device proofs and the combined
fingerprint cover the exact ordered invitations and public claims in
`pvem-workspaces-bundle-v1`. The signed public v1 reply is at most 2048 bytes
plus LF. The success line remains `OK\n`.

## Persistence, concurrency and recovery

- Only the fixed `inventory/mac-read` and `sessions/mac-session` templates
  support CW2. All three scope fields are JSON null in each template.
  A single restricted `authorized_keys` comment identifies them by their
  two exact template digests. Missing, malformed, duplicate or mismatched
  markers cannot create a fresh assignment. A template alone grants no
  authority. Labels are data and never become paths, command arguments or
  service names.
- Before review, pending reservations contain the template revisions,
  random challenges and deadline. Proposed labels remain in memory.
  The operator lock serializes built-in changes. Both slots are reserved
  and checked under the pairing lock without holding it over interactive
  review. A competing or cancelled reservation cannot commit. Expired
  reservations can be replaced. Cleanup matches the exact original bytes.
- After local approval the worker verifies both proofs again, checks the
  reviewed destination and reconstructs both revisions under the pairing
  lock. A single atomic replacement of `authorized_keys` appends the three
  labels to the comment and publishes both restricted grants. The template
  files remain unchanged. All readers resolve the same approved labels
  before checking the enrolled revision. Earlier inline contexts keep
  their original digests. No assignment resets a prior grant or adds log
  access.
- Before publication, cancellation, disconnect, expiry or refusal leaves
  the site unassigned. To cancel a stranded direct reservation, check that
  neither grant exists and run `pvem-workspaces-enroll revoke inventory mac-read sessions mac-session`
  at the trusted site, or wait for expiry. That command can also revoke
  an approved bundle, so verify the state first.
- The atomic replacement is the commit point. A lost acknowledgement,
  directory sync failure after replacement or interrupted snapshot refresh
  can leave a **committed pair**. Check `pvem connections`, the local export
  timer and the saved pairing. Verify both reads without resending the
  response. Wait for the next export if necessary. Never infer failure
  solely from a missing acknowledgement.
- Before discarding an unverified saved pair on the Mac, confirm that
  pairing has ended and run `pvem connections` on the intended worker.
  Require the exact line **Both device slots empty**. Two `no current grant`
  lines can also mean stale or mismatched entries. If the explicit empty
  confirmation is absent, keep the saved pair and reconcile the worker's
  grants and pending invitations first. This check changes no records.
- To revoke a single role use `pvem pair revoke inventory mac-read` or
  `pvem pair revoke sessions mac-session`. Revocation preserves the binding.
  The next direct enrollment after both grants are removed requires the
  original scope. Scope reassignment is outside this protocol.
