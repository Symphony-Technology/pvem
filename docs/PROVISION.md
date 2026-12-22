# PVEM 2.20.0 operator guide for Terraform and Ansible

Use a named Linux login at the destination node's private console with
existing sudo rights and a working audit login UID. Direct root login,
SSH and noninteractive launches cannot authorize jobs. Run one handoff at
a time per node. Only the latest applied release can be configured.
This workflow is independent of the Crescendo preview, pairing, AI tools,
agent tasks and updates. None can approve, start or resume a deployment.

## 1. Update and prepare the site

On the original signing host, review `pvem update APPLY=0` and then
`pvem update`. For nodes on the old history, use ROLLBACK.md section 4
from the newly reviewed checkout. Finish or reconcile jobs on every node
before starting an update. Check the agent status and package version.
On the destination, run `pvem help provision`. The package supplies
the following files.

- `/usr/lib/pve-maint/pvem_provision.py` handles local decisions.
- `/usr/lib/pvem-workspaces/crescendo/provision_job.py` runs isolated jobs.
- `/usr/share/pve-maint/terraform/proxmox-vms/` contains main.tf,
  .terraform.lock.hcl and terraform.tfvars.example. The console generates
  its own single-guest variables. It accepts no HCL, paths or flags.
- `/usr/lib/pvem-workspaces/ansible/` contains guest-configure.yml and
  readiness-tasks.yml. The existing remote check stays read-only.

The site supplies the following prerequisites. Test on a disposable site
before production use.

1. Install independently verified Terraform **1.14.8** at
   `/usr/bin/terraform`, Debian Ansible Core at `/usr/bin/ansible-playbook`
   and OpenSSH. Use regular root-owned files and protected ancestors.
   Stage the reviewed **bpg/proxmox 0.111.1** packed filesystem mirror at
   `/usr/local/share/pvem/providers/registry.terraform.io/bpg/proxmox/terraform-provider-proxmox_0.111.1_linux_amd64.zip`
   for amd64. Keep it root-controlled and readable by transient users.
   Terraform checks the package against the installed lock. No registry
   fallback. Ensure systemd can run dynamic users with private temporary
   storage. Limit network egress to the approved services.
2. Create `/etc/pve-maint/provision/` as root with mode 0700. All inputs
   below live there as root-owned regular files, mode 0600. Use a dedicated
   release signer. Install only its independently verified Ed25519 public
   key in `signer.pub`. Keep the signing key off the worker and separate
   from node enrollment, Mac pairing and guest SSH.
3. Provision separate, least-privileged `planner.json` and `executor.json`
   via site secret management. Each JSON object has string keys
   `PROXMOX_VE_API_TOKEN`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
   and optionally `AWS_SESSION_TOKEN`. Use different PVE and AWS identities.
   The planner needs PVE audit access. The executor needs template clone
   rights and allocation/configuration only for the designated pool,
   destination and storage. PVE allocation rights can also permit removal.
   Verify ACLs in a lab. Do not grant cluster administrator privileges.
   Use a trusted HTTPS origin on port 8006 for this exact local cluster.
4. Prepare a private versioned S3 bucket, with encryption and native lock
   files. State uses `pvem/<site>/<environment>/<node>/<vm_id>.tfstate`.
   Give both roles the necessary bucket listing, state read and lock-file
   read/write/delete permissions, scoped to that environment. Only the
   executor can write state. Initialize the empty state key under site control first if required
   by your backend. Verify planner access in staging. Reserve the VMID and pool exclusively for
   Terraform, disjoint from other sites, manual clones and sandbox IDs.
   Review the local AI profiles, including the cluster configuration file,
   so all reservations are visible to the console.

## Optional AI-assisted draft review

On the operator host, explicitly opt in with
`sudo install -d -o root -g root -m 0700 /var/lib/pve-maint/provision-drafts`.
Run `sudo /usr/sbin/pvem ai codex` or `sudo /usr/sbin/pvem ai claude`
from a named, private console login. The tools are refreshed for each new
sandbox session. Keep these drafts suitable for disclosure to the selected
AI provider. Do not put secrets or customer data in them.

Ask the assistant to read `vm.json` and propose a particular edit, for
example increasing cores to 4. MCP `deployment_read` returns the draft and
one five-minute session ticket. A missing file starts empty.
`deployment_propose` accepts the file, ticket, compact replacement JSON
string in `document` and a reason in `why`. The host pauses the chat,
displays the exact local path and unified diff, and requires the displayed
`WRITE <random code>` on that terminal for **each write**. Return declines.
Never send the code to the AI. A generic yes, prior approval, changed file
or expired ticket cannot authorize a write. Read again before another
proposal. AI bypass mode cannot approve a draft.

Only two root-owned mode 0600 files in that directory are supported.
PVEM writes sorted, two-space indented JSON with a final newline. Use new
files or retain that canonical format. Other paths, shell commands,
credentials, signed inputs and state are outside the interface.

- `vm.json` contains exactly the seven fields below. Review and transfer
  these fields into the site release on the signing station.
- `settings.json` contains one or more of `PVEM_ROLE`, `PVEM_MODEL_PATH`
  (a GGUF directly under /srv/models), `PVEM_PORT` and `PVEM_THREADS`
  as strings. Review and transfer this object into `guest.json` as
  `settings` only after confirming identity.

```json
{"name":"inference-01","purpose":"inference","vm_id":401,"template":9000,"cores":4,"memory_mb":8192,"disk_gb":40}
```

End the sandbox session. Independently review the drafts with the site
owner and follow the signing steps below. No draft is automatically
promoted or executed. Preserve previous drafts outside the directory if
needed. Undo a change with another reviewed proposal. The host audit log
records file names and content hashes. Removing access to the directory
disables this workflow.

## 2. Hand off an image and sign a release

If the image and model are in a dedicated MinIO or S3 artifact bucket,
see `pvem help provision stage` (ARTIFACTS.md). Stage and verify the
versioned release before import. Reserve the `pvem-artifacts-` bucket
prefix for this channel. Such buckets cannot hold deployment state.

For a prepared Debian amd64 image, verify the QCOW2 checksum, provenance,
boot mode, minimum disk size, network assumptions and CPU requirements.
Import it through the site's approved Proxmox procedure on the destination
node. Attach the boot disk as scsi0, use VirtIO networking, disable
autostart, remove per-instance identities and secrets, and convert to a
stopped QEMU template. Check inherited disks, devices and boot order.
Confirm first boot generates unique machine and SSH identities. Record
the template VMID and the PVE configuration digest from a read of
`/nodes/<node>/qemu/<template>/config`. The digest covers configuration.
Verify the image bytes separately. PVEM does not import or distribute images.

Run `sudo /usr/sbin/pvem provision digest` and independently review the
installed tools, module, lock and playbooks before accepting this hash.
Prepare `release.json` using the reviewed site commit, named console
operator, increasing node-wide serial and a short Unix expiry that leaves
time for boot and guest verification. Replace all example values. The
following example intentionally expires in the past.

```json
{
  "operator": "alice", "serial": 1, "expires": 0,
  "files": "<64 hex from digest>", "commit": "<40 hex site commit>",
  "site": "lab", "environment": "dev", "node": "edge",
  "endpoint": "https://edge.example.invalid:8006/",
  "pool": "inference", "datastore": "ssd", "bridge": "vmbr0",
  "bucket": "example-site-state", "region": "us-west-2",
  "name": "inference-01", "purpose": "inference",
  "template": 9000, "template_digest": "<40 hex PVE config digest>",
  "vm_id": 401, "cores": 4, "memory_mb": 8192, "disk_gb": 40
}
```

On the signing station, sign the exact bytes with
`ssh-keygen -Y sign -f /path/to/site-signing-key -n pvem-provision-v1 release.json`.
Stage `release.json` and `release.json.sig` together. The commit identifies
the reviewed handoff. PVEM never fetches the site project. No credentials,
provider state, model or enrollment keys belong in the signed files.

## 3. Review and provision

```sh
sudo /usr/sbin/pvem provision plan
sudo /usr/sbin/pvem provision apply
sudo /usr/sbin/pvem provision status
```

The preview reads live infrastructure and can lock remote state. It discards
its plan. Apply builds a fresh plan under the planner identity. Compare
the printed release, target, pool, resources, state key and plan digest to
the handoff. Only one new full clone with boot and autostart off is
eligible. Existing guests, updates, drift, replacements and deletes stop
the operation. Type `APPLY <full plan digest>` within ten minutes or press
Return to cancel. PVEM checks the release, local quorum, rollout, sandbox
reservations, storage, free ID and stopped template again. A separate job
applies the exact saved bytes and checks remote state. PVEM also checks
the stopped guest, pool and name locally. Preserve the release and plan
digests shown by status. No automatic boot or destroy follows.

## 4. Boot, verify identity and configure

**Keep the clone stopped until site acceptance.** Compare its actual
configuration against the reviewed image contract. Never assume inherited
values. Check scsi0 and boot order, CPU model and required instruction
sets (including host passthrough where required), vCPU count, fixed memory
and ballooning, unique MAC and DHCP reservation, bridge, VLAN and firewall
rules, cloud-init drive, data source, keys and per-instance networking.
The bundled module sets cores, dedicated memory, disk size and VirtIO
bridge. It does not guarantee CPU passthrough, ballooning policy, MAC,
firewall or cloud-init. If anything differs, stop and resolve it through
the approved Terraform owner before boot. PVEM does not apply corrections.
An operator must explicitly approve first boot outside this command. Use a trusted console to verify the new guest's name and VMID,
obtain its unique SSH Ed25519 host public key and run
`sha256sum /etc/machine-id` on the guest. Hash the file including any
newline. Provision Python 3, a dedicated non-root login with a writable
`/home/<user>` and a unique SSH key. Stage the corresponding private
key on the node as `guest.key`. Grant no sudo or privileged group access.

If using NetBird, enroll each clone separately through the site's approved
one-time flow. Confirm peer identity, connected status, DNS and ACLs from
the approved network. Allow SSH only on the approved route. A mesh address
alone cannot establish guest identity. For a model-serving image, stage the
separate GGUF at the image's reviewed path, verify its checksum, permissions
and available storage, and confirm the service's CPU and memory requirements.
PVEM handles neither enrollment nor model delivery.

Sign `guest.json` with the same command as above, replacing the filename.
Stage it and `guest.json.sig` while the release is still valid. Example
settings are nonsecret strings. Use only variables consumed by your image.

```json
{
  "operator": "alice", "serial": 1, "expires": 0,
  "release": "<64 hex release from status>", "plan": "<64 hex plan from status>",
  "host": "inference-01.example.invalid", "port": 22, "user": "workload",
  "host_key": "ssh-ed25519 <public key without comment>",
  "machine": "<64 hex SHA-256>", "settings": {
    "PVEM_ROLE": "inference", "PVEM_MODEL_PATH": "/srv/models/model.gguf"
  }
}
```

Run `sudo /usr/sbin/pvem provision configure`. Check the host fingerprint,
machine digest and full settings before typing `CONFIGURE <guest digest>`.
PVEM checks the recorded VM identity and running state. Ansible pins the
SSH host key, verifies machine identity and Linux readiness, **replaces**
`/home/<user>/.pvem.env` with mode 0600, checks the contents and requires
a second pass with zero changes. Only simple `PVEM_*` string assignments
are accepted. Use a higher guest serial for a newly approved configuration.
The image must explicitly consume this file. Service installation, restart,
health checks, inference testing and verification of restricted NetBird
reachability remain site steps. Do not declare readiness from this receipt.

## Recovery and rollback

Use `sudo /usr/sbin/pvem provision status` after any interruption. Protect
`/var/lib/pve-maint/provision/receipts.db` and back it up alongside state.
An uncertain dispatch blocks new work. Inspect PVE tasks, VM ownership,
the S3 state version and lock, and the guest file before recovery. Never
replay a saved plan, delete receipts, force unlock an active job or assume
a timeout means nothing happened. Preserve evidence and involve the site
administrator for manual reconciliation. A successful newer apply ends
the previous guest's configuration window.

Once an independent operator verifies that no job is active and reconciles
the actual outcome, sign `closure.json` with the same namespace. Include
exactly `serial`, `release`, `stage`, `plan` and `guest` from status
(including a JSON null for an absent guest digest), the approving
`operator` and fresh `expires`. Stage the file and `closure.json.sig`.
Run `sudo /usr/sbin/pvem provision close` and confirm `CLOSE <digest>`.
This records an acknowledgement only. An uncertain apply stays ineligible
for configuration or replay, even after closure. A new apply requires a
higher release serial and a free VMID. After a configuration closure, a
still-valid release can accept a newly signed, higher guest serial.

To withdraw approval remove the signed inputs and revoke the dedicated
credentials. This cannot recall a dispatched job. Restore any previous
guest file from a site backup under separate approval. Handle removal of
a VM through its reviewed Terraform owner and reconcile state separately.
PVEM has no destroy or package downgrade command. For a software rollback,
review a forward revert with a higher version and matching UPDATE.md,
preserving site state and receipts. No update reverses a deployment.
