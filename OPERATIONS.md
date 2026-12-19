# PVEM 2.5 operations

The new host bridge refreshes the MCP server, schemas and assistant guide in each disposable
clone at startup. Existing chats keep their original tool list. Use `pvem doc operations`
for tool arguments and `pvem doc ai-sandbox` for session controls.

## Investigation records and trends

`incident_record` opens a case with a title and note or appends a note to a numeric id.
An operator reviews each write. `incident_list` shows up to 50 recent cases and `incident_get`
reads up to 100 recent notes. Data persists in a root-only SQLite database at
`/var/lib/pve-maint/incidents.sqlite3` on the operator node. There is no automatic expiry.
Sessions launched on that same node share the history. Keep credentials and raw logs out of
notes. The notes are untrusted data.

`metric_history` uses the audit token to read Proxmox RRD data. Example arguments
`{"node":"pve-dev1","metric":"cpu","timeframe":"day","cf":"AVERAGE"}`. Pass kind and vmid
together for guests. Results use native units, epoch seconds and the available observations.
Delta compares the last and first observations.

## Guest operations

The operator reviews the exact proposed command after a read-only preflight. PVEM repeats the
preflight before execution. A request cannot supply approval flags or additional CLI options.
The command timeout is 25 minutes. Check Proxmox tasks before retrying a timed-out operation.

| MCP tool | Inputs plus a reason in why | Result |
|---|---|---|
| backup_create | node, vmid, storage | One snapshot-mode vzdump backup without pruning. Bind mounts need separate protection. |
| restore_test | node, unused vmid, kind, archive, storage | Restores a listed backup to a new stopped guest, disables onboot and checks for an unlocked configuration and disk. LXC uses an unprivileged container. |
| vm_provision | node, template, unused vmid, storage, name | Creates a full stopped clone of a QEMU template with onboot disabled. |
| vm_configure | node, vmid, cores, memory_mib | Updates a stopped QEMU VM using the config digest. |

A restore test retains the copy for inspection. It consumes storage. Inspect networking, guest
identity, mounts and startup hooks before any manual boot. No application or boot validation
is implied. Plan cleanup separately. The VM template and session slots are reserved.

## Rollout permissions

The default permits the Linux root login only. Set a cluster-wide policy at
`/etc/pve/priv/pve-maint/rollout-operators.json` to replace that default. Example contents
`{"root":["*"],"alex":["pve-dev1"]}`. Values are exact node names or a wildcard for all nodes.
Use a regular file owned by root without group or world write permissions. A malformed policy
or missing audit identity prevents approval. Sign-off, skip and starting an automatic rollout
use the original Linux login UID. A CLI display label grants no authority. This control cannot
constrain a compromised root account.

## Host signing and enrollment

For a host-held key, run the signing steps on the coordinator. Store signing.key in a
root-only directory outside the repository. On this cluster the key is
`/root/.local/share/pve-maint/signing/manifest.key` on pve-prod1. Do not copy it to agents.
For subsequent signatures, use the existing key and omit key generation. Review the complete
extension set before signing. A compromised signing host can sign new extensions.

The enrollment utility takes a bundle directory with manifest.pub and MANIFEST.sha256.sig.
Supply the SHA256 of the expected public PEM from a trusted source. The utility verifies
the signature against the node's existing manifest. With --apply it also validates every
extension, saves agent.toml.before-signing and pins the public key. Restart the agent after
enrollment. To revert to 2.4, restore the saved agent configuration before the downgrade.

```sh
python3 -I /usr/share/pve-maint/enroll-manifest.py /path/to/bundle --fingerprint PUBLIC_PEM_SHA256 --apply
```

## Offline signing

Start with the exact reviewed TOML set and MANIFEST.sha256. On a trusted offline machine
verify the hashes, review the files and sign the manifest bytes. Keep the private key offline.
Generate the key only for initial enrollment.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out signing.key
openssl pkey -in signing.key -pubout -out manifest.pub
sha256sum -c MANIFEST.sha256
openssl pkeyutl -sign -rawin -inkey signing.key -in MANIFEST.sha256 -out MANIFEST.sha256.sig
openssl pkeyutl -verify -rawin -pubin -inkey manifest.pub -in MANIFEST.sha256 -sigfile MANIFEST.sha256.sig
```

Return only manifest.pub and MANIFEST.sha256.sig to the coordinator. Authenticate the public
key fingerprint independently. On each node install the pinned public key in
`/etc/pve-maint/manifest.pub` and the signature beside `/etc/pve-maint/agent.d/MANIFEST.sha256`.
Set `manifest_public_key = "/etc/pve-maint/manifest.pub"` in `/etc/pve-maint/agent.toml` and
keep `require_manifest = true`. Validate with `pve-maint-agent validate` before restarting
`pve-maint-agent.service`. Check the signed_manifest field in `pvem agent-detail NODE=...`.
Updates require a newly signed complete set. Install during a maintenance window with no
rollout in progress. Single-file installs and local manifest regeneration are refused in
signed mode. Invalid sets disable extensions and block rollout progress. Restore the last
verified set if validation fails.

## JEV

The Worker uses the SHA256 digest of a random 256-bit bearer token. See the source tree's
jev/README.md. Without the service every eligible custom diagnostic requires operator review.
The agent needs no Worker credentials. The operator bridge uses a locally sealed credential.
