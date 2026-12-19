# CW-10 · Site automation coordinator

## Acceptance criteria

1. Preserve plan-only operation by default. A site may add exactly one signed follow-up for an explicitly authorized subset of project devices and one named VMID. A new or absent VM cannot be checked. Never infer provisioning, boot or configuration from a plan.
2. Record the last matching plan per context, enrolled device and signed project in the site's private ledger. Expose the guest name, VMID, plan and project digests, stage, timestamps and job reference. Keep credentials, inventory and raw output at the site.
3. Only an explicit request for that exact current plan may invoke the fixed Ansible guest-readiness check. Use a separate OS account, socket and credential. Recheck signed inputs, enrollment and expiry. Do not accept playbook paths, inventory, variables, hostnames, options or credentials over the bridge.
4. Commit a durable claim before dispatch. Retrying or reconnecting must never start a second check on that plan. Report an ambiguous outcome for reconciliation. Require a new plan for another attempt.
5. Offer a separate, optional AWX job status reader. Use a pinned origin and CA and a scoped read token. Check the exact external job, template, inventory and SCM revision. Expose only bounded state, with no relaunch or approval. AWX success alone never attests to guest health.
6. A changed policy or pairing must block use of old receipts. Exercise the Mac wire format, isolation and recovery paths using disposable fixtures only.

## Operator walkthrough

**Preview 5 is opt-in.** The planner process also coordinates one follow-up per signed release. The SSH bridge, planner, Ansible runner, AWX reader and clone executor have separate Linux identities. Local Ansible Core works without AWX. There is no additional network listener or vendor relay.

1. Use a dedicated lab worker. Complete [pairing and trust setup](control-integrity.md) and prepare the [signed Terraform project](terraform.md). Omit the optional `automation` field for plan-only sites. To enable a follow-up, add one of the objects below under `automation` in terraform.json. Increase the serial, re-sign the whole release, then stage the policy and detached signature. The operator must verify the mapping between site, project, guest name, VMID and approved target independently.
2. In Crescendo Workspaces open **Environments → Proxmox → Run Terraform**. Select the paired device and load the project. Verify the project, pool and Git commit. Run a plan, then choose **Automation → Load status**. The same controls are available through the Terraform runbook.
3. A matching existing guest with an update or no-op action is eligible for review. The check measures the current guest. It cannot establish that a planned update has been applied. A create or missing guest stops at **Provisioning required**. Finish provisioning and verifying identity through a separate approved site procedure before staging a new signed release and running a new plan.
4. The example Terraform module keeps guests stopped and the projection refuses a running source guest. A stopped guest needs a separate approved boot and confirmed reachability before SSH. Keep the same approved target. If anything in its identity or scope changes, stop and review again. There is no automatic boot, apply, configuration or rollback.
5. Choose **Check guest readiness** and confirm the site and VM, or **Read AWX job status** for an existing external job. The window lasts at most 15 minutes from the plan and closes sooner at release expiry. The worker never accepts raw scripts, paths, target addresses or inventory from the app.

## Ansible Core on the worker

Install the locally reviewed Ansible Core and OpenSSH client packages. The runner expects /usr/bin/ansible-playbook. Check the two bundled task files independently, then run `pvem-workspaces readiness-digest`. Use a fresh SSH identity for a dedicated non-root user on the one guest. Stage its private key as a root-only file /etc/pvem-crescendo/guest.key readable through systemd LoadCredential. Do not reuse the Mac identity or a hypervisor credential. The worker never receives the release signing key.

Example value of the signed automation field. Replace all placeholders. The guest machine digest and SSH host key must come from independent provisioning evidence. See [guest verification](guest-readiness.md).

```json
{
  "mode": "ansible", "devices": ["studio-one"], "name": "api-01", "vmid": 401,
  "host": "api-01.lab.invalid", "port": 22, "user": "observer",
  "host_key": "ssh-ed25519 <public data without comment>",
  "machine": "<SHA-256 of exact machine-id bytes>",
  "playbook": "<64 lowercase hex from readiness-digest>"
}
```

Only enable pvem-ansible.socket for this backend. The planning account alone can open the local runner socket. The runner rechecks the signed release and current grant. It builds a single-host inventory, pins the host key and runs only the bundled check in a temporary directory. A successful recap must show an executed readiness task, no changes, no skipped or rescued steps and no errors. Ansible may use transient remote files. This does not check application health.

## Optional AWX reader

Use only for an existing [AWX job](https://docs.ansible.com/projects/awx/en/24.6.1/userguide/jobs.html). No AWX installation or launch is included. Bind one existing job and the exact template, inventory and playbook project commit to the signed release. This association is a site assertion. An AWX job may have run on several hosts or at an earlier time. Its success never becomes a guest readiness check.

```json
{
  "mode": "awx", "devices": ["studio-one"], "name": "api-01", "vmid": 401,
  "host": "awx.lab.invalid", "port": 443, "job": 71, "template": 13,
  "inventory": 8, "commit": "<40 lowercase hex AWX project revision>",
  "ca": "<SHA-256 of the exact AWX PEM bundle>"
}
```

Stage a root-only, scoped read token in /etc/pvem-crescendo/awx.token. Give pvem-awx read access to the verified root-owned /etc/pvem-crescendo/awx-ca.pem. Enable pvem-awx.socket only for this backend. The reader sends one HTTPS GET to /api/v2/jobs/{job}/ and refuses redirects, unknown states and mismatched fields. It exposes the job number and a normalized outcome. **Refresh status** reads the site ledger. Use **Read AWX job status** again to refresh a pending external job. The connector has no POST operation. Validate compatibility with your installed version in a lab.

## Permissions, receipts and recovery

Both modes require the planner socket. Give the selected runner read access to the context, public authorized keys and signed policy files. Restrict write access to root. With systemd, credentials for Ansible, AWX and Terraform belong to different units. Restrict each runner's network egress to approved destinations at the site. Protect the site OS, installed tools, host clock and /var/lib/pvem-planner. The coordinator shares the planner's OS identity and database. It is not an independent enforcement boundary against a compromised planner.

The existing framed bridge accepts `automation.status` with just the project digest and `automation.check` with that digest and a plan digest. Planning records an eligible or blocked receipt keyed by context, device, enrollment, signed project and plan digest. Only the current plan can be used. A claim is committed to SQLite before dispatch. Repeating a completed local request returns its saved receipt. Expired, revoked, superseded and cross-device requests cannot launch the check. Preserve the database across restarts. A new device or release cannot recover an old receipt.

After a lost connection, reload the same project and choose **Load status** before starting anything else. A stored **Outcome unknown** requires local investigation. A signed plan is never retried automatically. To repeat an Ansible check after reconciliation, use a fresh plan digest. Stop the relevant socket to prevent new jobs. Revocation cannot recall a dispatched check. The ledger stores opaque scope, plan and job identifiers, timestamps and stages. It retains historical entries locally and currently has no automatic retention policy.

## Lab verification

From the repository root, with the images described in [the fixture guide](guest-readiness.md#reproduce-the-lab), run `bash ansible/tests/loopback.sh --coordinator`. The controller and disposable guest share only loopback. The rehearsal supplies a synthetic Terraform receipt and fixture ownership, uses real disposable signatures, generates the inventory, and invokes Ansible over SSH. It tests success, a wrong machine digest, a wrong host key and repeated checks. The harness invokes the same dispatch functions in process. It does not test systemd activation or live AWX. The separate Linux suite covers the planning handoff, stale receipts, expiry, revocation and simulated AWX responses.
