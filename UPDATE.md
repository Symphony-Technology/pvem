# PVEM 2.19.0

## Herdr inside the sandbox

Close 2.18.0 Herdr workspaces and exit active agents before updating.
Use `pvem ai both --project homelab` for one VM with Herdr and two agents.
Both sign-ins must be ready on the same node. Check `pvem ai-hosts`.
The guest needs sudo for a restricted switch between unprivileged accounts.
Rebuild older templates missing sudo. The operator host only caches the
pinned binary. Existing 2.18.0 checkpoints are compatible.

Run `pvem ai-exchange check` before restoring context. Verify the proposed
summary and approve delivery to the selected agents. They share files in
/home/ai/work. Ctrl-] opens host review. Ctrl-b then q returns to the
operator prompt for reattachment or cleanup. See `pvem help herdr`.

## Optional maintenance checks

Before upgrading, review any existing /etc/pve-maint/maintenance.yml on the
coordinator and rollout agents. A missing policy keeps hooks disabled. An
invalid policy blocks host maintenance. No policy is installed by this update.
See `pvem help maintenance` and run `pvem maintenance-check` before the next
window. Review script digests and Kubernetes credentials. VM Chat reviews
require a qualified template and a private console for two human decisions.
Keep policy files unchanged through reboot and resume.

## Optional outbound Core pairing

The update adds guided pairing. It sets up no relay or worker identity,
opens no new listener and starts no pairing or polling. Direct Mac grants stay
unchanged. Finish pending exchanges before upgrading.

Read `pvem help crescendo core` for the relay and worker certificates.
Prepare ca.pem, cert.pem and key.pem in /etc/pvem-crescendo/core.
On a private local console outside SSH, run `pvem pair`. Choose 1 to pair
with a Core or resume. Review any prompt to enable Crescendo. Enter the
Core IP or domain and port. For first-time setup provide the Core UUID,
worker UUID and independently verified server certificate pin. PVEM can
generate the worker UUID. Keep the console open for review, confirmation
and receipt within ten minutes. Pairing grants no resource access.

Run `pvem pair` again for direct Mac pairing (2), local Core status (3)
or revocation (4). Verify withdrawal with the Core operator. Local status
and withdrawal remain available with Crescendo disabled.

## Review before updating

Review CHANGELOG.md and site configuration, especially the AI node and
repository defaults. A recorded revision from before the Git history
replacement requires the one-time migration in docs/ROLLBACK.md section 4.
Use the new trusted checkout for both the upgrade preview and installation.
Ordinary updates still require a common history and refuse downgrades.

API token checks need `https://127.0.0.1:8006` on each node. If a firewall
rule drops 8006 outside the mesh VPN (`! -i wt0`), accept `lo` before it.

## Optional node provisioning

Check `pvem provision status` and reconcile pending jobs before upgrading.
Updates never run the guest provisioning workflow. Read
`pvem help provision stage` for signed MinIO or S3 staging and
`pvem help provision` for reviewed drafts, Terraform and Ansible.
The site provides tools, credentials, isolated state and signed inputs.
Each draft write and deployment step still needs separate local approval.
See PROVISION.md and ROLLBACK.md for recovery.

## Retry an approved local setup

For a 2.13.0 `local export failed` error, preserve approved contexts.
After updating, run `pvem enable crescendo` on the private worker console,
review the source and confirm. Existing grants can resume. Check
`pvem crescendo status` and `pvem crescendo logs` (export codes 20–29).
Do not reset the worker or delete keys. See README.md for details.

## Worker console and direct Mac pairing

Use a private local console outside SSH. Sign in as root or with your
regular account, such as `main`. Crescendo changes request root through
the site's existing sudo policy. If sudo is missing or denies access,
have the administrator run the commands as root. PVEM grants no sudo rights.

The package creates a locked `pvem-cw-operator` service account for new
session assignments. Your console login stays separate. Setup skips the
Linux login question. A human must still approve pairing at the private
console. If a user or group already owns the reserved name, stop and
resolve the conflict with the administrator before retrying.

Existing workers retain their session assignment, reader settings,
grants and log permissions. Select the
workspace, environment and stack on the Mac during first pairing.

## Direct Mac setup on the current Proxmox node

On a verified Proxmox member, new setup defaults to local inventory
snapshots. This path needs no PVE API token.
Activation runs a local export as root, then schedules it every 30 seconds.
The paired Mac reads the snapshot through an unprivileged service.
Review disclosure of node metrics and guest counts before approval.
Capacity can be unavailable when local storage data is incomplete.

Existing 2.11 HTTPS settings and device grants are preserved. Keep the
approved HTTPS origin, CA and scoped reader token. Advanced HTTPS setup
is for separate management VMs. If local membership verification fails on
a Proxmox node, cancel setup and check membership before retrying.

- Run `pvem features`, `pvem enable crescendo` and `pvem setup crescendo`.
  Review the node, network, ports, session account and expiry. Setup
  applies to this worker only. Expect `Awaiting Mac scope` until approval.
- In `pvem pair` choose 2 for the configured LAN or NetBird route.
  The `pvem pair --netbird` shortcut remains available.
  A fresh worker displays a `CW2-` code. Choose the workspace,
  environment and stack on a compatible Mac. Check all three on the worker
  along with both roles and the full fingerprint before typing `APPROVE`.
  Verify inventory and session listing on the Mac. This starts no guest
  and grants no log access. See `pvem help crescendo`.
- On a configured worker, check `pvem crescendo status` and `pvem connections`.
  These checks run as the caller. For full checks as an authorized
  regular user, run `sudo /usr/sbin/pvem connections`.
  Verify saved access on the Mac before considering a new pairing. Saved
  scope stays fixed and uses `CW1-` for subsequent pairing. Preserve the
  contexts and `authorized_keys` together when backing up site policy.

## Optional remote agent logs

Upgrading or pairing grants no new access to logs. After pairing, a local
administrator can share up to 40 recent Crescendo events with the current
`inventory/mac-read` enrollment. Events are host-wide and can include activity
from before opt-in. The Mac receives site, node, observation time and fixed
event metadata only (opaque ID, time, stage and outcome). Raw journal text
stays on the worker.

Only the restricted `pvem-logs@.service` process gets `systemd-journal` as a
supplementary group. Sharing uses the existing paired SSH connection.

- Run `pvem crescendo logs enable` at the worker console to approve the
  current enrollment and context revision. A changed enrollment or revision
  requires fresh approval.
- Check `pvem crescendo logs status`. Run `pvem crescendo logs disable` to stop
  remote access to these events.
- Local monitoring remains available with `pvem crescendo logs --follow`.

## Updating

Close active sandbox sessions before updating. On the original signing
host, review `pvem update` as root. With an authorized login, run
`sudo /usr/sbin/pvem update APPLY=0` to preview and
`sudo /usr/sbin/pvem update` to review and confirm. Updates never request
sudo automatically. Setup checks for conflicting standalone Workspaces and VM chat
packages, restarts agents and reruns sandbox setup one node at a time.
Check `pvem agent-status` and `pvem ai-hosts` after the update.
If a node fails, resolve the reported issue and retry from the signing
host. Completed nodes stay updated. To stop Crescendo on a worker, use
`pvem disable crescendo`. This retains device grants and settings and
withdraws log sharing.
