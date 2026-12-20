# PVEM 2.14.0

## Review before updating

This version includes standalone and no-quorum handling, AI sandbox
policies, the shell settings menu and the standalone AI verification fix.
Review CHANGELOG.md and site configuration, especially the AI node and
repository defaults. A recorded revision from before the Git history
replacement requires the one-time migration in docs/ROLLBACK.md section 4.
Use the new trusted checkout for both the upgrade preview and installation.
Ordinary updates still require a common history and refuse downgrades.

API token checks need `https://127.0.0.1:8006` on each node. If a firewall
rule drops 8006 outside the mesh VPN (`! -i wt0`), accept `lo` before it.

## Optional node provisioning

For optional MinIO or S3 staging, see `pvem help provision stage`.
Provide python3-boto3, a separate read-only identity, CA, public signer,
dedicated bucket and version pin. `pvem provision stage` requires local
approval before writing a verified release. No import or boot follows.

The embedded AI can read and propose edits only in an explicitly prepared
deployment draft directory. See `pvem help provision`. Each write requires
a fresh local code after review of the full path and diff. Signing and
deployment stay manual. Check CPU, RAM, MAC, firewall and cloud-init
on the stopped clone before approving boot.

Read `pvem help provision` on the destination node. The package adds a
local controller, Terraform module and provider lock, and a fixed Ansible
playbook. Updates install no Terraform binary, provider, Ansible Core,
deployment credentials, signed site inputs or new service. They never
run this workflow. Complete or reconcile pending jobs before upgrading.

Use a named private console login with approved sudo. After staging the
reviewed tools, isolated S3 backend, scoped identities and signed release,
`pvem provision plan` previews a stopped full clone. `pvem provision apply`
requires approval of a fresh plan. Review boot separately. Only after
independent guest verification and a signed guest handoff can
`pvem provision configure` install a non-root environment file and check
convergence. There is no remote apply or automatic service start.

For recovery, check `pvem provision status`. Stop on uncertain results,
preserve receipts and reconcile the VM, state and guest file. Withdraw
access by removing the site approvals and revoking the dedicated credentials.
An update cannot undo VM changes. See PROVISION.md and ROLLBACK.md.

## Earlier Crescendo guidance

## Retry an approved local setup

PVEM 2.13.0 could report `local export failed` and `verification failed`
after setup approval. Activation then stops the services and removes the
enable marker. The approved contexts stay on disk. Exit status 1 alone
cannot identify the cause. The 2.13.0 exporter ran local Proxmox commands
with `pvem-reader` as its primary group, which could prevent access to
cluster data. In 2.13.1 the root exporter uses the root primary group
and publishes a private snapshot readable by `pvem-reader`.

After updating, use the private worker console to run `pvem enable crescendo`.
Review the saved source, address and port before confirming `ENABLE`.
Do not reset the worker or delete keys. Check `pvem crescendo status` and
`pvem connections` before pairing. Enabling can restore existing grants.

If activation fails, `pvem crescendo logs` shows the export stage for
recognized codes 20–29. The CLI reports snapshot validation separately.
See section 6 of `pvem help crescendo` for the code list. Diagnostics
exclude command output and guest details. Reader privileges are unchanged.

## Worker console and pairing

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

## Crescendo on the current Proxmox node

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
- Pair with `pvem pair` on LAN or `pvem pair --netbird` on the approved
  mesh. A fresh worker displays a `CW2-` code. Choose the workspace,
  environment and stack on a compatible Mac. Check all three on the worker
  along with both roles and the full fingerprint before typing `APPROVE`.
  Verify inventory and session listing on the Mac. This starts no guest
  and grants no log access. See `pvem help crescendo`.
- On a configured worker, check `pvem crescendo status` and `pvem connections`.
  Read commands run as the caller. For full checks as an authorized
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
