# One VM Chat review before an upgrade

Use this optional [maintenance hook](MAINTENANCE.md) when the person
running a host package upgrade wants a second opinion on the simulated
changes. The operator must be at a private local root console outside
SSH. Unattended rollouts cannot answer the prompts. The AI cannot
approve an upgrade or run maintenance commands.

## Prepare the coordinator

1. Qualify a dedicated local PVEM sandbox template on the coordinator.
   Follow the [VM Chat image qualification guide](crescendo/vm-chat-adapter.md)
   for the guest, isolation, network and key requirements. The package
   installs that guide at `/usr/share/doc/pvem-vm-chat/vm-chat-adapter.md`.
   Verify the signed guest release independently and record the SHA-256
   of the installed `/usr/local/libexec/pvem-vm-chat.py`. The local AI
   profile and its verified image record must name this node and template.
   A normal interactive `pvem ai` image alone cannot satisfy this check.
2. Qualify exactly one provider for this template, either `codex` or
   `claude`. Use its matching restricted VM Chat key under
   `/etc/pvem-crescendo/vm-chat-<provider>` and adjacent public key.
   The template must accept only that forced guest command for the AI user.
   The immutable site wrapper `/usr/local/libexec/pvem-vm-codex` or
   `/usr/local/libexec/pvem-vm-claude` must supply noninteractive provider
   access isolated from the model and disable tools, persistence and
   transcript logging. PVEM does not inject personal logins, credentials
   from the interactive vault or an MCP connection into this review.
3. Allow the provider under the effective `ai_sandbox.tools` policy.
   The hook uses the local VM Chat guest protocol. It neither starts
   the paired-session service nor uses a Mac's paired-session grant.
4. Add one entry to the coordinator's root-owned
   `/etc/pve-maint/maintenance.yml` under `hooks`. Replace the example
   template ID and digest with the values verified in step 1.

```yaml
version: 1
hooks:
  - id: apt-review
    phase: before_upgrade
    type: vm_chat_review
    provider: codex
    template: 191
    guest_sha256: REPLACE_WITH_64_LOWERCASE_HEX_DIGITS
    timeout: 300
```

Run `pvem maintenance-check` to verify the host policy, profile, template
record and key files. It creates no VM and sends no prompt. Only a real
review can verify the running guest and provider response.

## Review a change

For each target node with host packages to install or upgrade, PVEM shows
the simulated package names and versions locally, followed by the exact
prompt. The provider may be remote. Check the prompt for private package
metadata before typing the one-time `SEND` code. Press Return to stop.

The VM Chat v1 prompt fits 512 bytes. PVEM lists removals first, then
common virtualization, kernel, storage, authentication and system packages,
then other changes that fit. The prompt counts omitted changes. It excludes
node names, repository locations, raw command output and credentials.
Review every omitted change yourself. The check covers host package
changes only. It cannot verify installed binaries, guest upgrades or
current advisories.

After one answer, PVEM closes the channel, destroys the clone and checks
that the slot is free. Read the answer as untrusted advice. Only the
operator can enter the fresh `CONTINUE` code to let the remaining checks
proceed. The maintenance log records the outcome without the transcript.

The timeout includes both human decisions and the VM lifecycle. An
in-flight Proxmox operation and cleanup can take longer to settle. A
timeout, refusal, invalid reply, unverified guest or uncertain cleanup
blocks the upgrade. Check VM ownership and cleanup before retrying.
