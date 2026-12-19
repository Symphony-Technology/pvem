# CW-09 · Control configuration integrity

## Acceptance criteria

1. Bind the Proxmox origin, both API identities and the trusted CA bytes to the context used during enrollment. No inventory or clone operation may contact Proxmox with missing or mismatched pins. Check again when reviewing and submitting a clone. Preserve the ability to use a heartbeat-only context.
2. Require a separate site release signature over the exact Terraform policy bytes. Verify the signer in the paired context, a purpose-specific namespace, signed expiry, scoped project, device, revision and exact destination before planning. No fallback to unsigned policies. A paired Mac cannot sign releases using its enrolled device key.
3. Read configuration through bounded regular files under root-controlled paths. Reject links, unsafe permissions, duplicate fields and changed inputs. Hash the Terraform inputs that will actually be staged. Send neither private keys nor configuration contents to the client.
4. Exercise valid and altered fixtures, stale approvals, wrong destinations, invalid signatures, expired releases and key rotation without using a real worker, cluster or credentials. Keep clone replay protection intact. Failures before dispatch make no infrastructure request.

## Prepare a site

Preview 4 changes the enrollment requirements for the Proxmox API and Terraform. Existing heartbeat-only and operator chat contexts need no new fields. Older API grants and unsigned projects fail closed. Stage this in a lab and retain a separate recovery console.

1. Keep control files under /etc/pvem-crescendo. Use root-owned regular files with one link, root-controlled directories and no group or world write permission. Keep private credentials separate. Allow the appropriate service accounts to read only their required policy and public material.
2. For inventory and clone access, independently verify the PVE origin, both token identifiers and CA chain. Run `pvem-workspaces api-digest` on the site. This hashes the normalized API configuration and exact CA bundle without reading any tokens. Set `controls.api` in the context to this digest. The client checks the bound context revision. The worker uses the same CA bytes for TLS and rechecks the destination before every API request.
3. For Terraform, designate a separate release approver with an Ed25519 key held outside the worker. Independently confirm the public fingerprint. Set `controls.terraform_signer` to the public key type and base64 data only. Never reuse a device key, login key or host identity. Omit a control to keep its operation closed.
4. Review the context, revoke any obsolete enrollment and [pair again](quickstart.md). Recompute dependent context revisions including observer policies. A change to the CA, API identity, endpoint or release signer requires explicit review and fresh pairing. A new Terraform revision signed under the same context does not.

Example fragment with placeholders that intentionally fail validation

```json
{
  "controls": {
    "api": "<64 lowercase hex from api-digest>",
    "terraform_signer": "ssh-ed25519 <public data without comment>"
  }
}
```

## Authorize a plan

Prepare the [complete policy](terraform.md) with the reviewed files digest, immutable source commit, allowed devices and IDs, exact provider endpoint, a short future Unix expiry no later than the context expiry, and a positive serial greater than the last accepted serial for that context. Independently review the source and tool hashes. A digest supplied by an untrusted staging system alone is insufficient.

Sign the final file on the approver's trusted machine using [OpenSSH file signatures](https://man.openbsd.org/ssh-keygen.1#Y). The command takes a local key reference and creates terraform.json.sig beside the file.

```sh
ssh-keygen -Y sign -f "$RELEASE_SIGNING_KEY" -n pvem-workspaces-terraform-v1 terraform.json
```

Stage only terraform.json and terraform.json.sig in /etc/pvem-crescendo through the site's controlled deployment process. Keep the service stopped while changing an active release. Any byte change, including a trailing newline, requires a new signature. The signature allows planning and, only with an explicit [automation grant](coordinator.md), one type of read-only follow-up. There is no remote signing, arbitrary command input or apply endpoint.

The first authorized project read or plan records the release serial and policy digest in /var/lib/pvem-planner/releases.db. A transaction rejects older serials and different content at the current serial. To restore an older project, review and sign it with a higher serial. Preserve this directory across upgrades. The ledger contains no credentials or Terraform state. If missing or rolled back, stop planning, verify the latest accepted release independently and restore trusted state before reopening access. A fresh installation cannot infer earlier serials.

## Boundaries and recovery

On refusal, check enrollment, effective context, destination fingerprint, signer, serial, expiry, file permissions and digests through the local operator console. Keep secrets out of support logs. Never automatically repin or submit a clone again. An uncertain clone requires reconciliation in Proxmox. Revoke the device or stop the applicable socket to prevent new dispatches.

This design trusts the site OS, clock, installed programs, protected enrollment records and durable local ledger. It cannot establish the integrity of a compromised root account, offline signing key or restored disk. It does not validate the semantics of approved Terraform code, prove that a commit produced a given artifact, or eliminate races with external infrastructure. Use independently reviewed artifacts and freeze installed tools for the duration of planning. The release signature is classical Ed25519. Hybrid SSH key exchange on the Mac hop is a separate control.
