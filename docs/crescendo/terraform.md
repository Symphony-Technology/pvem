# CW-07 · Terraform-owned Proxmox VMs

**Decision.** Terraform can own a set of VMs. Define each guest by a stable map key, purpose, VMID, template, placement, CPU, memory, disk and bridge. The map lives in the site's reviewed source project. Keep state isolated by site and environment. An operator can still use PVEM's manual clone action for a different pool and disjoint VMID range. Never clone or adopt a Terraform-managed guest through this second path.

## Acceptance criteria

1. Define two distinct guests in one project. A change in one guest must leave the other address stable. Plans must preserve the declared purpose and placement. Reject invalid sizing, names, duplicate IDs and a template reused as a target.
2. Open the same **Proxmox** view in Environments or from the Proxmox and Terraform runbooks. Make the distinction between manual VM proposals and Terraform plans explicit. Show guest purpose, action, placement, resources, source revision and plan digest. Keep unknown and destructive changes visible or refuse the entire result.
3. Only paired devices authorized for this project and the current site revision may request a plan. Accept no path, flags, code, variables, arbitrary commands or target overrides over the bridge. Bind the project to an explicitly reviewed module and lockfile. Keep plan files, backend credentials, provider output and state at the site.
4. The worker may run a locked Terraform plan. It cannot apply, destroy, provision or take over a manual VM. Do not synthesize a manual clone from a Terraform plan. Block on an unexpected resource type, owner, sensitive field, unresolved target or lost approval. The Mac must never be able to approve a change.
5. Test the module with the pinned Terraform CLI and mocked Proxmox provider. Verify the request and response contract with synthetic state. A real backend plan and changes require their own disposable lab.

## Define guests in Git

Start with [main.tf](../../terraform/proxmox-vms/main.tf), its [provider lock](../../terraform/proxmox-vms/.terraform.lock.hcl) and the [two-guest example](../../terraform/proxmox-vms/terraform.tfvars.example). In the site's reviewed project, use a separate state key for each environment. Select the node, pool, datastore and bridge at project level. Give each VM a stable map key. The purpose label becomes its Proxmox description and tag. A purpose such as `message-broker` describes intent. Ansible or a separate configuration step still installs the workload.

```hcl
vms = {
  api-01 = {
    purpose = "api", vm_id = 401, template = 9000
    cores = 2, memory_mb = 4096, disk_gb = 40
  }
}
```

Use a reviewed stopped template with a compatible boot disk on scsi0. The module defines full clones with boot and autostart off. Review inherited devices, networking, available storage and image hygiene at the site. Terraform owns the guest lifecycle. An operator maintains the non-overlap rule across *all* other contexts, tools and clusters. The worker enforces disjoint IDs and pool against this pairing's local clone policy.

## Verify without infrastructure

Use Terraform 1.14.8 and the locked bpg/proxmox provider 0.111.1. In a fresh copy of the module, use a trusted provider mirror or the registry to initialize. All [Terraform tests](../../terraform/proxmox-vms/tests/vms.tftest.hcl) use a [mock provider](https://developer.hashicorp.com/terraform/language/tests/mocking) and plan mode.

```sh
terraform init -backend=false -lockfile=readonly -input=false
terraform validate
terraform test
```

## Opt in on a dedicated planning worker

The optional `pvem-workspaces` package, version `0.1.0~preview5`, adds a disabled Unix socket. No new external listener is required. The NB-03 images contain preview2. Upgrade the optional package on a disposable worker before trying this feature. Keep one reviewed project and one credential boundary per worker. There is no shared global runner. Runbooks and Environments both open the same screen in the Direct Mac build.

1. Add the independently verified [release signer](control-integrity.md) to the context before [site pairing](quickstart.md). Prepare a dedicated VM. Install the verified Terraform binary as a root-owned regular file at `/usr/bin/terraform`. Verify the provider against your independently reviewed lock file. The package does not download tools or providers.
2. Place the approved `main.tf`, `terraform.tfvars` and `.terraform.lock.hcl` under `/etc/pvem-crescendo/terraform`. In a controlled staging process, initialize the module's S3 backend with its own bucket, environment-specific key, region, encryption and locking. Supply the resulting nonsecret `.terraform/terraform.tfstate` backend **metadata** and `.terraform/providers` tree. Never stage real state at the project root. Use a local copy of the provider, with no symlinks, writable ancestors or user-owned files. Make the tree root-owned and readable only by root and the `pvem-planner` group. Maintain a separate approval process for module, provider, backend or credentials changes. Never accept untrusted infrastructure code on this runner.
3. Set up a **read-only** PVE API identity and read-only state access with rights only for acquiring and releasing this state key's lock. Provide `/etc/pvem-crescendo/planner-credentials.json` as a root-owned mode 0600 JSON object through site secret management. Only the keys `PROXMOX_VE_ENDPOINT` (verified HTTPS host on 8006), `PROXMOX_VE_API_TOKEN`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN` and `AWS_REGION` are accepted. Limit egress to the approved endpoints. Never put secrets in HCL, project inputs, backend metadata, CLI arguments, Git or the Mac. The site must verify the endpoint matches the context. The worker cannot establish that from a hostname alone.
4. Read the revision with `pvem-workspaces context blog`. After verifying the exact reviewed project, compute its files digest using `pvem-workspaces terraform-digest`. This hashes the binary, approved sources, backend metadata and installed provider files. The commit field is an operator assertion. The digest protects the actual files. Use a root-owned, non-writable-by-others file `/etc/pvem-crescendo/terraform.json` readable by the planner. Replace the example placeholders before enabling it.

```json
{
  "context": "blog",
  "revision": "<64 lowercase hex context digest>",
  "devices": ["studio-one"],
  "project": "dev",
  "endpoint": "https://pve.example.invalid:8006/",
  "serial": 1,
  "expires": 0,
  "commit": "<40 lowercase hex reviewed Git commit>",
  "pool": "infra-lab",
  "ids": [401, 402],
  "files": "<64 lowercase hex files digest>"
}
```

5. Set the exact credential endpoint including any trailing slash, a future expiry within the context lifetime and a rising serial. Follow the [signing and activation procedure](control-integrity.md#authorize-a-plan) for each release. A stale serial, missing signature or mismatched release blocks planning. Enable only `pvem-planner.socket` for the Terraform feature. Stop it to withdraw access. A device needs a matching pair **and** an explicit project grant. The planner receives no executor token. A planning request checks the selected digest before running and rechecks the context, grant, enrollment and files before returning. Update the files digest and review the policy again after every source or tool upgrade.
6. In **Environments → Proxmox → Run Terraform**, select a paired worker, choose **Load project** and verify the pool and commit. **Run terraform plan** requests a [locked plan](https://developer.hashicorp.com/terraform/cli/commands/plan). The same flow is available in **Runbooks → Terraform · Proxmox VM plan**. Only a fixed, bounded [plan summary](https://developer.hashicorp.com/terraform/internals/json-format) crosses the bridge. A plan may hold a backend lock and read live resources. Never treat it as an offline operation on a configured site.

The operator should expect refusal on an unapproved module, project mismatch, drift, deletes or replacements, unsupported resource types, unknown or sensitive projected values, scope mismatch, timeout or loss of enrollment. A successful result lists at most twelve create, update or unchanged actions. The plan file stays in a temporary worker directory and is discarded. The digest identifies this preview only. The deployment system must create, review and apply its own saved plan. This preview never applies a plan, boots a VM or converts Terraform changes into manual clone operations.

## Optional follow-up

The [coordinator](coordinator.md) accepts a single signed automation field before release signing. Without it the project stays plan-only.

## Repeat the worker CLI rehearsal

The optional [planner integration test](../../tests/check_terraform_plan.py) uses a fresh copy of the reviewed example, the pinned provider from a local filesystem mirror, temporary local state, a reserved invalid endpoint and synthetic credentials. It runs Terraform plan and the worker’s JSON projection. It substitutes the root-ownership and installed tool checks for the user-owned fixture. The Linux suite exercises file protection, release signatures and dispatch separately. It does not test S3, live refresh, SSH dispatch or production identities. Supply absolute paths.

```sh
python3.12 -B tests/check_terraform_plan.py /path/to/terraform /path/to/provider-mirror
```
