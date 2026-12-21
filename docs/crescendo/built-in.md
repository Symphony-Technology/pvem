# Crescendo Workspaces in PVEM

Reopen this guide with `pvem help crescendo`. One `pve-maint` package
includes Workspaces and the VM chat adapter. Installation creates service
accounts and opens no Crescendo listener. Opt in on the chosen worker only.

**PVEM 2.19.0.** Run `pvem pair` at the private local administrator
console. Review any prompt to enable Crescendo, especially if the worker
already has a Mac configuration that could reactivate services.

1. **Pair or resume with a Core.** Read `pvem help crescendo core` for
   relay and certificate setup. Enter the Core IP or domain and port.
   On first use without a saved configuration, supply the Core UUID,
   worker UUID and independently verified relay certificate pin.
   PVEM can generate a new worker UUID. Keep the console open during
   operator review, confirmation and receipt. Run `pvem pair` again
   to resume. This pairing grants no resource access and opens no
   worker listener.
2. **Pair a Mac directly.** Follow sections 2–7 for CW2 and CW1.
   Direct pairing uses a separate connection and its own permissions.
3. **Check Core status.** Inspect the local pairing record.
4. **Revoke Core pairing.** Confirm withdrawal with the Core operator.
   Local status and withdrawal remain available while disabled.

On a verified Proxmox member,
new setup uses local inventory snapshots. **No PVE API token is needed.**
Setup configures only the current worker. A cluster update
can deliver files to other nodes but grants no Mac access to them.

**Already configured?** Keep the saved workspace, environment, stack,
reader settings, session assignment, device grants and any existing log
consent. This includes the HTTPS reader, CA and token from 2.11. Check
`pvem crescendo status` and `pvem connections`, then verify saved access
on the Mac. An upgrade does not require a new pairing.

## 1. Update on the original signing host

Finish rollouts, close sandbox sessions and check quorum, signed
agent readiness and repository read access.

- As root, preview with `pvem update APPLY=0`. Run `pvem update` interactively.
  From an authorized regular login, use `sudo /usr/sbin/pvem update APPLY=0`
  and `sudo /usr/sbin/pvem update`. Updates require explicit elevation.
  Review the main revision, summary, version and node order. Type `d` for
  the diff, `update` to approve or press Return to cancel.
- From 2.10, the new package check runs after confirmation and before
  installation. Standalone `pvem-workspaces` and `pvem-vm-chat` previews
  conflict. Back up policy, keys and revocation records. Review removal
  before retrying. Avoid purges, forced overwrites and preview SSH changes.
- The package reserves `pvem-cw-operator` for a locked system account
  and private group. If either name is already in use outside PVEM,
  stop and have the administrator resolve the conflict before retrying.
  If installation stopped after creating the account or group but before
  saving `/var/lib/pvem-cw-operator/identity`, have an administrator inspect
  the partial installation before retrying. PVEM never automatically
  adopts or deletes an unrecorded account or group.
- PVEM updates and restarts the signoff-capable `pve-maint-agent.service`
  on each node and reruns standard AI setup, which may build templates.
  Check `pvem agent-status` and `pvem ai-hosts`. Completed nodes stay
  updated on failure. Fix the reported issue and rerun `pvem update`.

## 2. Prepare the worker and Mac

Use a private local console outside SSH. Keep recording off. Avoid scripts
and redirection. Synchronize clocks.

- **Root** runs the commands directly.
- **Regular login** such as `main` uses the same commands. For Crescendo
  changes, the launcher requests root through the site's existing sudo
  policy. Only sudo handles its authentication prompt. If sudo is missing
  or access is denied, have an administrator run the commands as root.
  PVEM grants no sudo privileges.
- **Direct status and connection checks** run as the caller. For the full
  scope, grant and recovery checks, use `pvem connections` as root or
  `sudo /usr/sbin/pvem connections` from an authorized regular login.
  Service status alone cannot establish whether a grant exists.

Before enabling the worker, confirm the following prerequisites.

- On a fresh worker, use a Mac build that supports `CW2-` codes. Choose
  the workspace, environment and stack on the Mac. Each identifier needs
  1–48 ASCII letters, digits, hyphens or underscores, starting with a
  letter or digit. For saved settings, match all three exactly, including
  case. Check `pvem connections` for the worker's current scope.
- Choose one private worker IPv4 on an active interface. LAN uses RFC 1918.
  An existing NetBird mesh can also use 100.64.0.0/10. The site controls
  routing and ingress. No Crescendo relay is involved.
- Restrict access to the intended Mac. Allow TCP 9443 during pairing only.
  Dedicated SSH defaults to TCP 2222 (1024–65535 except 9443). Verify the
  worker's Ed25519 host key independently and confirm OpenSSH supports
  `mlkem768x25519-sha256` at both ends.

## 3. Enable and configure on the worker

Run one command at a time. Check existing policy before enabling.

```sh
pvem features
pvem enable crescendo
pvem setup crescendo
pvem crescendo status
pvem connections
```

Confirm `ENABLE`. Without valid setup, services stay off. Re-enabling
valid settings can reactivate retained grants.

For a new worker, check each bracketed default before pressing Return.
Valid saved settings are reviewed and reused.

1. **Inventory source.** Verify the detected cluster and local node.
   Accept `yes` for local PVEM snapshots. No API credentials are requested.
   Detected peers are for reference only. If membership cannot be verified
   on a Proxmox host, cancel and check local membership before retrying.
   Section 7 covers the separate HTTPS path.
2. **Mac connection.** Choose `lan` and match the Mac's LAN provider ID,
   or choose `netbird`. Enter a listed interface number or the worker's
   private IPv4 reachable from the Mac. Confirm the dedicated SSH port.
   LAN and NetBird both support local snapshots.
3. **Grant lifetime.** Select the lifetime in days (default 30). Review
   the restricted `pvem-cw-operator` service identity for paired sessions.
   Your console login stays separate. Fresh setup skips the Linux login
   question. You must still approve pairing at the private console.

Local snapshots can expose node metrics, guest counts and storage IDs
across this node, even for guests outside the Mac workspace. Review that
scope, the source, SSH fingerprint, expiry, bind address and ports.
Type `APPLY` only on a match. Press Return at final review to cancel.

Under `/etc/pvem-crescendo/contexts/`, `inventory.json` reserves `mac-read`
for inventory and capacity. `sessions.json` reserves `mac-session` for
paired sessions. On a new worker, `pvem connections` shows **Awaiting Mac
scope** until you approve both grants during pairing. Setup grants no
keys, enables no provisioning and starts no guest, AI session or VM chat
adapter.

For **Local PVEM snapshots**, activation runs `pvem-local-export.service`
as root and checks the first capture. The exporter uses fixed local
`pvesh` reads. Expect `pvem-local.socket` and `pvem-session.socket` to show
`listening` and `pvem-local-export.timer` to show `waiting` or `running`.
The timer schedules a refresh every 30 seconds. The unprivileged reader
rejects captures aged 120 seconds or more. Mac requests cannot start the
exporter. The HTTPS reader socket stays off.

Check that `pvem-crescendo-ssh.service` shows `running`.
Dedicated SSH validates `/etc/pvem-crescendo/sshd_config`
with OpenSSH. It permits only restricted key commands for `pvem-bridge`,
with no root login, shell, PTY or forwarding. Host SSH stays unchanged.

## 4. Watch the manual test

Run `pvem crescendo logs --follow` in a second console with access to the
system journal. If your regular login lacks access, use root. Stop with
Ctrl-C. Use `pvem crescendo logs` for recent events. Both filter the local
systemd journal for `pvem-crescendo` lifecycle events, including setup,
sockets, dedicated SSH and pairing exchange. Times are local with a numeric
UTC offset. Mac verification reads do not appear in this filtered log.
Check their result on the Mac.

[Remote agent logs](agent-logs.md) require separate
consent after pairing. Events are host-wide and can include older activity
from before consent. Run `pvem help crescendo logs` for details or
`pvem crescendo logs status` to check sharing. On the Mac choose
**Proxmox → Logs** and select the paired reader.

Record only version, step, time with offset, result and sanitized error.
Keep codes, fingerprints, identities, addresses and console output private.

For a disposable test worker, check the local source, first capture and
timer before pairing. Confirm the setup asked for no API credentials.
After step 5, compare node metrics and guest counts with the test worker.
Check capacity separately. Confirm log sharing stays off until approved.
In a separate 2.11 upgrade test, check that the HTTPS reader and saved
grants still work without re-pairing. Leave each worker with sharing off.

## 5. Pair once and verify both roles

Check `pvem connections` first. If both grants are current, verify saved
access on the Mac. Start a new pairing only when both device slots are free.
For the [pairing protocol and recovery steps](mac-assigned-pairing.md),
run `pvem help crescendo pairing`.

In Workspaces Direct choose **Connections → Proxmox → Pair agent** or
**Manage → Manage pairing…**. If needed, choose **Add network**, select
**LAN** with the site's provider or **Mesh** with provider `netbird`,
then **Save network** and **Use for this stack**.

- LAN — Run `pvem pair` and select **2**.
  Choose **Nearby → Search this LAN** on the Mac.
  If Avahi or Bonjour is unavailable, use **Enter address** with the
  approved private worker IPv4.
- NetBird — Select **2** in `pvem pair` on a NetBird worker or run
  `pvem pair --netbird`. Enter the expected Mac NetBird
  IPv4 or use `pvem pair --netbird --peer IPv4` with that address.
  **Check direct peers** reads local NetBird status. Select the connected
  P2P worker. Mesh has no manual override. The worker checks the source
  IP. P2P checks are point-in-time only. Routes can change afterward,
  including to a provider relay.

1. Confirm the worker address and selected Mac workspace, environment
   and stack. Enter the worker's private console code in
   **One-time pairing code** on the Mac. Choose **Review agent**. The
   Mac pins the temporary TLS certificate before sending proof. The
   listener accepts one connection. Approval expires within five minutes.
   - **`CW2-`** means the worker is awaiting scope. The Mac proposes all
     three identifiers for both roles. They take effect together on approval.
   - **`CW1-`** means the worker already has a scope. Use that exact
     selection on the Mac. Never change the code prefix.
2. Verify site, node, SSH fingerprint, all three identifiers, expiry and
   both grants. Choose **Pair** and keep the window open.
3. At the worker, check the peer, workspace, environment, stack and both
   grants. Compare the entire combined fingerprint with the Mac. Press
   Return to cancel on any mismatch. Only on a full match type `APPROVE`
   and press Return.
4. Check `pvem connections` for `current grant` on both rows. On the Mac
   choose **Verify both roles**. Expect **Both roles verified** after
   inventory and session listing over pinned SSH. These reads claim no
   control. Session starts require separate VM chat policy and activation.

## 6. Recover or withdraw access

### Retry after a local export failure

In 2.13.0, `local export failed` followed by `verification failed` during
activation can leave Crescendo disabled with the approved configuration
still saved. Exit status 1 alone does not identify the failed step.
In 2.13.0 the exporter's primary group could prevent local Proxmox reads
even when the same command succeeded at a root console. The 2.13.1
exporter uses root as its primary group and publishes the snapshot under
`/run/pvem-local/reader/`. The reader still runs as `pvem-reader` with
no access to run the exporter.
Update using section 1. Keep the contexts and keys intact.

1. At the private worker console, run `pvem enable crescendo`. Confirm
   `ENABLE` only if the saved source, address and port match your review.
   If PVEM offers to enable without starting services, cancel and review
   the setup error. Do not reset the configuration.
2. Check `pvem crescendo status` and `pvem connections`. If the worker
   is awaiting Mac scope, continue with section 5. If grants are already
   present, verify saved access before considering a new pairing.
3. If activation fails again, read `pvem crescendo logs` locally. Report
   only the fixed stage and code. The reader remains unprivileged.

| Code | Export stage |
| --- | --- |
| 20 | Invocation or service identity |
| 21 | Runtime directory or lock |
| 22 | Enable marker or inventory context |
| 23 | Cluster membership or local node match |
| 24 | Node status command or JSON decoding |
| 25 | Node metrics validation |
| 26 | Guest resource command or JSON decoding |
| 27 | Guest inventory validation |
| 28 | Final scope or freshness check |
| 29 | Snapshot publication or cleanup |

A separate snapshot validation message means the CLI could not verify the
capture. If the CLI cannot identify an export code, check
`systemctl show pvem-local-export.service -p Result -p ExecMainCode -p ExecMainStatus`.
Rollback can clear the service result. The filtered local log retains any
stage recorded before rollback.

### Other recovery steps

- Incomplete setup — Check file protection, address, port and clocks.
  Review partial or expired contexts with the site owner. Setup preserves
  existing policy and cannot renew grants.
- Local read unavailable — Verify cluster and node membership in
  `/etc/pve/.members`, then check the export timer and local socket.
  Allow a fresh capture before retrying. Never supply an API token to
  work around a missing snapshot.
- Inventory works but capacity is unavailable — Check quorum, node status
  and cached storage data. Missing available-space or sharing information
  can prevent a capacity result. Treat it as unknown. Inventory and
  session verification can still succeed.
- Service failure — Check `pvem crescendo status` and logs. If the policy
  remains valid, use `pvem enable crescendo` to reconcile the services.
  Never create the marker manually or weaken host SSH.
- No candidate — Check the pairing window, profile, network permission
  and ingress policy. Restore direct NetBird connectivity before retrying.
- Lost reply or failed read — Do not repeat approval. The worker may have
  saved the scope and both grants before a snapshot refresh or reply
  failed. Check `pvem connections`. If both grants exist, check SSH,
  reader status and expiry. Choose **Use saved pairing** and **Verify
  saved access**. Otherwise reconcile site and Mac state first. Device IDs
  are fixed. Do not overwrite keys.
- Before discarding an unverified pairing on the Mac, confirm that pairing
  has ended and `pvem connections` on this worker says **Both device slots
  empty**. Two `no current grant` lines alone can mean stale entries.
  Keep the saved pair if the worker cannot confirm both slots are empty.
- Revoke while enabled — Use `pvem pair revoke inventory mac-read` or
  `pvem pair revoke sessions mac-session`. Confirm `REVOKE` per role.
  Check `pvem connections` and verify denial. The worker keeps the approved
  scope even after both grants are revoked. A later pairing uses `CW1-`.
  Preserve the scope comment in `/etc/pvem-crescendo/authorized_keys`
  with the context files. Hiding the sidebar tool or forgetting local keys
  leaves grants intact.
- Disable — Finish or cancel pending operations. Run
  `pvem disable crescendo`, confirm `DISABLE` and check
  `pvem crescendo status`. This stops dedicated SSH, local exports and
  the Crescendo sockets. Settings and device grants remain. The
  command also revokes remote log sharing. Check existing
  workloads separately.

## 7. Advanced HTTPS reader

Use this path for a separate management VM outside the cluster or an
existing HTTPS configuration. On a new separate worker only, type
`HTTPS` when offered. Press Return to cancel. Existing 2.11 workers
reuse their protected settings and skip new credential entry.

1. Verify the remote Proxmox HTTPS host and certificate. Prepare the
   trusted PEM CA bundle at `/etc/pvem-crescendo/pve-ca.pem` (root-owned,
   0644). Confirm the displayed CA digest using a trusted copy.
2. In **Datacenter → Permissions → Users**, choose a dedicated reader
   in the `pve` realm. In **API Tokens**, use an expiring token with
   privilege separation enabled. Check the effective audit rights of both
   user and token. Confirm cluster status visibility, `Sys.Audit` on the
   node, `VM.Audit` on approved guests and `Datastore.Audit` on approved
   storage. Rule out write access.
3. Enter the verified host without a scheme or path, port (default 8006)
   and full reader ID (`user@pve!token`). Enter the secret only at the
   hidden prompt or preinstall `/etc/pvem-crescendo/reader.token` as a
   root-owned regular file (0600 or 0400). Never use administrator or AI
   credentials or paste secrets into chat, shell arguments or logs.
4. Enter the remote cluster and target node names. Continue with the Mac
   connection and session settings in section 3. A fresh HTTPS worker also
   gets its scope during pairing in section 5. The Mac connects
   to the worker's private address. Only the worker uses the HTTPS token.
   Check `pvem-reader.socket` instead of the local export timer and socket.
   Setup validates local policy. Use the paired Mac to verify inventory.
