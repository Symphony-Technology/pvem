# Crescendo worker, Terraform and Ansible

**Architecture proposal · 17 December 2026** · [Existing operations](../../OPERATIONS.md) · [Change approval and receipt rules](extending.md) · [Read-only channel](protocol.md)

## Accepted deployment direction

Install one Crescendo worker on a customer-managed management VM by default. Pair Workspaces with the coordinator over a customer-controlled private route. Run the PVEM adapter, Terraform and Ansible with separate identities, job directories and credential scopes. A shared host is convenient for small installations. When separation of duties, availability or workload size calls for it, move either runner to an independently authenticated host or use an existing AWX controller. Keep the same scoped job and receipt contract across both layouts.

**Current preview.** [CW-07](terraform.md) runs a plan for a preinstalled, reviewed Terraform project. Its preview file is discarded. The Mac cannot apply it. [Manual clone proposals](quickstart.md) remain separate from Terraform ownership. The Direct Mac preview can edit and review local VM variables. [Signed releases](control-integrity.md) protect planning. [Guest readiness](guest-readiness.md) runs as an independent site playbook. The [preview coordinator](coordinator.md) can dispatch the fixed guest check or read an existing AWX job. The bridge cannot apply or configure. PVEM 2.14.0 adds a separate [node console procedure](../PROVISION.md) with its own signed inputs, fresh plan and fixed guest configuration. Automated Git checkout, arbitrary configuration workflows and AWX launch remain outside this interface.

## Operator workflow

1. Start in **Environments → Proxmox** or the matching runbook. Choose **Edit VM definitions** to prepare a local .tfvars diff with the builder or literal HCL editor. Commit through the customer's Git review process. No repository write is implicit in opening a project.
2. The site coordinator resolves the approved immutable commit and pins the module, provider lock, runner and state backend. The Mac sends a scoped job request. The Ansible runner never receives Terraform code or state.
3. The Terraform runner plans with read-only infrastructure access. A future apply path must retain a protected saved plan and verify approval for its exact digest, target, revision, expiry and device grant. Separate the planning and applying identities. Git review cannot replace apply approval.
4. Record the provider receipt and confirm the Terraform state write. Verify guest identity, approved boot and reachability before dispatching a fixed playbook. A purpose label guides selection. It cannot authorize a playbook or expand inventory.
5. Start an isolated Ansible job or a fixed AWX template. Return a redacted step result, external job ID and service-readiness evidence. No site or application is installed by default.

Retain the workspace, environment, stack, change ID, context revision, enrollment, approval record and durable job ID at the coordinator. A disconnected Mac can reconnect to the same job. Pause at the next approval boundary. Reconcile an ambiguous outcome before dispatching anything else.

## Who holds what

| Component | Authority | Explicit limit |
| --- | --- | --- |
| Mac | A device identity, local drafts, Git diffs, profile references and sanitized receipts | No cluster administrator key, raw state, direct code uploads to the runner or free-form commands |
| Site coordinator | Validate device and named operator, select pinned templates, issue scoped job grants, journal decisions and results | Cannot approve its own request. No shell from the Mac. The v1 observer cannot submit changes. |
| Isolated Terraform job | One environment’s state and a dedicated provider identity, or a restricted PVEM provider grant | No guest login. Planning has no infrastructure mutation grant. Use one lifecycle owner per VM. |
| PVEM | Verify consent and current cluster conditions, execute a fixed local operation, verify the outcome | Reject undeclared changes, scope mismatches, stale plans and repeat execution |
| Isolated Ansible runner or AWX | Approved playbook or job template, isolated inventory and a guest-specific credential | Cannot change the hypervisor, Terraform state, target inventory or operator approvals |

## Separate the Linux service from the Proxmox API identity

**Migration decision.** Keep the operator CLI local. The [current maintenance agent](../../pve_maint_agent.py) needs the root-only cluster ledger. The [CLI runner](../../pve_maint.py) can act as root across nodes, and the [guest operations](../../pvem_ops.py) call local tools such as `pvesh` and `qm`. [Proxmox limits pvesh to root](https://github.com/proxmox/pve-docs/blob/master/pvesh.adoc). Changing the systemd user alone would break the current path. Do not expose the CLI over a web endpoint or give a service account passwordless sudo to run it.

| Proposed identity | Location and scope | Exclusions |
| --- | --- | --- |
| `pvem-bridge` | Dedicated unprivileged Linux service user on a customer management VM. Authenticate each paired device and forward only validated proposals to a local queue. | No interactive login, sudo, hypervisor keys, Proxmox write token, deployment scripts or approval rights |
| `pvem-read@pve` | PVE realm user with a separate expiring, privilege-separated API token per reader. Grant only the required audit rights on selected nodes, guests and stores. | No write grants, no reuse of the existing AI auditor token. Restricted inventory may omit guests. |
| `pvem-provision` and `pvem-provision@pve` | Isolated Linux executor with its own PVE realm identity and expiring API token. Allow only the approved source template, disposable destination pool and designated datastore as supported by the installed release. | No human login, host root access, cluster-wide administrator grant, direct client access to the token or generic API forwarding |
| Named site operator | Review the exact plan on a trusted console, independently of the bridge. The executor verifies approval against a protected record. | Never translate a device name, unverified request field or daemon UID into a human sign-off |

Use the [Proxmox permission model](https://github.com/proxmox/pve-docs/blob/master/pveum.adoc) and [API viewer](https://pve.proxmox.com/pve-docs/api-viewer/) for the target release. A privilege-separated token receives the intersection of user and token permissions. Check both including inherited roles. Test the clone API and task-status calls with a disposable template and destination. Verify the endpoint's exact ACL checks before granting access. Do not broaden scope to the cluster root to make a failed check pass.

**Important residual risk.** Proxmox `VM.Allocate` covers creation and removal. A token with that privilege cannot be described as create-only. Keep it confined to disposable targets and held only by the isolated executor. The executor accepts one approved clone operation and has no delete method. A stolen executor token can bypass application checks within its PVE rights. If that exposure is unacceptable, keep provisioning disabled or require operator execution. A filtered inventory cannot prove an ID is free. Require an authoritative availability check and handle collisions at submission without retrying against a different ID.

**Implementation sequence**

1. Add a PVE HTTPS backend behind the existing typed plan and verification logic. Verify server identity. Keep the operator-only CLI backend separate. Never retry a denied API call as root. The private ledger stays behind a filtered, read-only local exporter.
2. Start with a reader. Test that it cannot create, change, power on or delete, and that revoking one token leaves unrelated connections intact. Use protected per-service credentials on the customer site. Never place tokens in arguments, logs, exported profiles or Terraform state.
3. Add a separately deployed change executor only after expiry, revocation, changed plans and replay are tested. Verify out-of-scope templates, storage, guest IDs and targets are denied in a disposable lab. Test the executor's refusal to delete separately from the underlying token's actual privileges. Keep node upgrades, cluster joins and root-only work on the existing operator path.

## Optional PVEM-mediated provider flow

This diagram covers sites that require every infrastructure change to pass through PVEM. It uses a proposed provider and shows AWX as the optional external Ansible runner. The current bpg/proxmox preview instead plans directly against the approved provider endpoint.

~~~mermaid
sequenceDiagram
    actor O as Site operator
    participant M as Workspaces
    participant C as Customer coordinator
    participant T as Terraform runner
    participant P as PVEM
    participant A as AWX
    M->>C: Request approved blueprint and bounded inputs
    C->>T: Plan pinned module in isolated workspace
    T->>P: Read identity and preview one clone
    P-->>T: Verified evidence and normalized operation
    T-->>C: Protected plan reference, digest and safe diff
    C->>O: Review exact operation at site
    O-->>C: Approve once with expiry or decline
    opt Authorized and unchanged
        C->>T: Apply exact plan under one-job grant
        T->>P: Request approved operation with durable ID
        P-->>T: Confirm stopped clone and resource identity
        T-->>C: Persist state, record receipt
        C-->>M: Stopped and verified, boot pending
    end
    opt Boot approved and guest identity verified separately
        C->>A: Launch fixed playbook for this guest
        A-->>C: Job ID and verification result
        C-->>M: Report outcome and recovery guide
    end
~~~

### Terraform ownership

**Preview update.** [CW-07](terraform.md) supports the existing bpg/proxmox ownership model with a dedicated plan-only worker. The PVEM-provider workflow below remains a separate design for sites requiring PVEM to perform every mutation. The preview does not apply plans.

The existing [bpg/proxmox provider](https://github.com/bpg/terraform-provider-proxmox) targets Proxmox directly. It is appropriate where Terraform has its own scoped Proxmox identity. That design would place enforcement on the runner and Proxmox. For a mandatory PVEM gate, implement a small [Terraform provider](https://developer.hashicorp.com/terraform/plugin/framework/resources/create) for a PVEM-managed clone and a separate authenticated PVEM change service. Do not allow two tools to own the same VM lifecycle.

1. Pilot the native PVEM operation in a disposable lab first. [Current code](../../pvem_ops.py) supports a full same-node clone from an unlocked stopped QEMU template with onboot disabled. It checks online membership, quorum, reserved and occupied IDs, and storage compatibility. Verify stopped state and disk presence afterward. Resizing is a separate operation. The initial pilot ends before boot.
2. For the provider, define create and refresh against a durable PVEM resource identity. Track site, creation receipt, guest identity and VMID. A reused VMID must never bind an unrelated guest. Fail closed on update, destroy, replacement and import until each has a dedicated policy and test. Limit the first plan to one create from an audited template with approved inherited devices and network configuration. Reject unknown security-relevant fields.
3. Pin the module revision, provider hashes and runner image. Use a clean job and fixed backend. Disallow arbitrary providers, provisioners, hooks and external programs. Keep [plans and state](https://developer.hashicorp.com/terraform/language/manage-sensitive-data) encrypted with environment-specific access and [state locking](https://developer.hashicorp.com/terraform/language/state/locking). Keep raw plans and debug logs off the desktop. Do not hold a cluster lock while waiting for review.
4. Bind consent to the authenticated operator, site, device, job, saved plan digest, normalized PVEM operation, target, source template digest, policy revision and expiry. The runner verifies the saved artifact before [applying that plan](https://developer.hashicorp.com/terraform/cli/commands/apply). PVEM independently checks the authorized operation and current evidence under a resource lock. A changed plan, quota, identity, reservation or source requires a new review. A command string comparison alone is insufficient.
5. If the connection drops after submission, reconcile the existing receipt with the Proxmox task and Terraform state. A VM created before a state-write failure requires operator reconciliation. Never silently retry, destroy or adopt a matching number.

### Ansible runbooks

Use the [single-guest readiness playbook](guest-readiness.md) in a disposable lab before designing a guest baseline. Existing controller checks and Terraform wrappers do not perform guest setup. A playbook may also be a standalone diagnostic job.

For local execution, pin the container image and playbook revision. Give the job only the approved inventory and short-lived guest credential. Do not mount Terraform state, hypervisor credentials or the host container socket. Independently verify service readiness and preserve failed guests for repair.

Keep diagnosis, logs, targets, safety limits, recovery and verification instructions readable even when AWX is offline. Link a specific step to an [AWX job template](https://docs.ansible.com/projects/awx/en/24.6.1/userguide/job_templates.html) with a reviewed project revision, playbook, execution image, credentials and inventory. Offer a standalone diagnostic job without requiring Terraform or a deployment pipeline.

- Grant the coordinator [execution rights](https://docs.ansible.com/projects/awx/en/24.6.1/userguide/rbac.html) only for eligible templates. Prevent launch-time project branches, arbitrary variables, inventory overrides, credentials, host patterns and playbook paths. Accept only validated fields from a fixed survey. Confirm the actual job revision and effective target. Restrict sensitive task output and redact receipts.
- A stopped clone needs separately approved network and boot steps. Before configuration, use trusted provisioning evidence to bind its SSH host identity to the creation receipt. Stop if identity cannot be established. A recycled address or an inventory label is insufficient. Constrain the job to that guest and use a distinct, limited guest identity.
- If separate human approval is required, enforce it at the site. Test the installed [AWX approval roles](https://docs.ansible.com/projects/awx/en/24.6.1/userguide/workflow_templates.html) before relying on them for separation of duties. An execution identity must never satisfy its own approval requirement.
- If configuration fails, retain the guest, record the failed step, and offer a reviewed repair or isolation procedure. No automatic destruction. Service readiness must be verified independently of the AWX job result.

**Lab acceptance.** Prove an occupied LXC ID blocks the QEMU request, a modified plan cannot apply, revocation blocks the next dispatch, a dropped response creates at most one guest, and a changed SSH host key prevents Ansible from running. A successful first demonstration creates one stopped, verified clone with no site credentials returned to the Mac.
