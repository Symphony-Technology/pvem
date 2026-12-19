# Workspaces preview · operator guide

**Opt-in lab release.** Use the Direct Mac preview or the reference client in this repository. The two channels have separate identities. A paired device cannot take over an administrator chat.

**Preview 4 migration.** Read [control integrity](control-integrity.md) before enabling inventory, clones or Terraform. These operations require new context pins and fresh pairing. Heartbeat-only workers and operator chats can keep existing contexts.

**Preview 5.** The [optional coordinator](coordinator.md) adds a read-only Ansible follow-up or an existing AWX job lookup. Nothing starts automatically.

## Start with the smallest installation

Build in a clean Linux checkout using Python 3.11 or newer, Bash and dpkg. Run `bash packaging/build-workspaces-deb.sh` for the optional package. Also run `bash packaging/build-deb.sh` for the coordinator CLI with the new chat and context commands. Keep these preview artifacts separate from release packages. Nothing here installs on a live host automatically.

- **Operator chat** requires the updated PVEM and optional package on the existing coordinator, tmux and an existing named administrator login with permission to run the AI session through sudo. The helper does not grant sudo or provision AI credentials.
- **Machine access** needs the optional package, a verified PVE API endpoint, systemd and SSH on a customer management host. No tmux, AI sandbox or direct root SSH is required. System users are created at package configuration. No socket is enabled, SSH policy changed or Proxmox permission granted.
- **Mac** requires system OpenSSH supporting the selected key exchange and Python 3 for the reference client. Run the client from a trusted checkout. Do not distribute verification files containing real credentials.

Copy the example context from `/usr/share/doc/pvem-workspaces/context.example.json` to `/etc/pvem-crescendo/contexts/blog.json` on the coordinator. Use root ownership, readable by the service accounts, and no group or other write permission on the file or ancestors. Set the exact cluster and node, workspace, environment, stack, change ID, route and a short future Unix expiry. Add named administrator logins to `operators`. Keep the context free of secrets. The example expires immediately and grants nobody access.

## Continue an operator chat from Workspaces

See [operator chat control and viewing](operator-chat.md) for the preview7 watch picker, handoff checks and remaining manual setup. A paired capacity reader has no operator chat grant.

As an individually authenticated administrator on the coordinator, use the same Linux login on both terminals. Check the displayed site and change reference. The system must record an audit login UID. Shared root sessions and the bridge user are ineligible.

```sh
pvem context blog
pvem chat start blog codex
```

Use `claude` for the other supported tool. Wait until the chat has started. **Ctrl-B, then d** detaches. In the Direct Mac preview open **Terminal → PVEM chat**. Use the coordinator’s Ed25519 host public line and the public line of an independent named operator identity already loaded in the Mac SSH agent. Compare the fingerprint independently. Choose list or resume. The server selects a detached session for this login and rechecks the context. Switching away closes the local PTY. Detach deliberately before leaving.

From a separately verified operator terminal on the coordinator, the equivalent commands are below.

```sh
pvem chat list
pvem chat attach
```

Choose the session number or pass the full session name to `attach`. Exit the chat normally to run the existing VM cleanup. Live tmux history remains on the coordinator while the session exists. There is no transcript export. A non-detachable chat started with ordinary `pvem ai` cannot be retrofitted. The host must allow user processes to survive SSH disconnects. A reboot or a killed tmux server is not a resumable handoff. Context expiry or revocation ends the managed chat and requests normal cleanup. Check for a leftover VM after a forced interruption.

This is **administrator access**. Anyone controlling that Linux account can see the chat and answer manual prompts. Keep the existing AI trust boundary and use individual logins. The context records the purpose of the session. It does not narrow an administrator's existing PVEM rights. Do not hand this login to automation. The regular `pvem dashboard` shows agent health and maintenance independently of device pairing.

## Choose a saved network

From the trusted checkout on the Mac, choose one existing route. All network identifiers are local. The network record holds only an ID, display name, kind and provider. The signed enrollment contains the endpoint and port for one worker.

```sh
python3 pair_device.py save-network office lan office "Office LAN"
python3 pair_device.py save-network tunnel vpn wireguard "Development VPN"
python3 pair_device.py save-network team mesh netbird "Team NetBird"
python3 pair_device.py save-network west cloud aws "Private VPC"
python3 pair_device.py networks
```

If your coordinator already runs NetBird, set its route to the existing peer DNS name or IP, with `kind` set to `mesh`, `provider` to `netbird` and the SSH port. Check the [NetBird access policy](https://docs.netbird.io/manage/access-control) permits the Mac to reach that port. There is no need to add a subnet router to reach that peer itself. A NetBird identity establishes network reachability. SSH host verification and the device grant are independent requirements.

For a VPN, connect the approved client first. For a cloud site, use a reachable private endpoint or an independently managed local forward with host pinning. An endpoint is never discovered from a public address automatically. The helper records the chosen route and checks its binding. It cannot attest which interface the OS actually used. Enforce routes and ingress using the customer's network policy. No VPN switching, public listener or Crescendo relay is introduced. Selecting a new route requires fresh review.

The CLI stores network records under `~/Library/Application Support/Crescendo Workspaces/PVEM/Networks`. Agent bindings use the saved ID and a content digest. Removing or editing a referenced profile blocks the reference client. It does not revoke the key at the site. Keys stay in per-device directories under `~/.ssh/pvem`. Choose a unique device label per enrollment. Reuse a network profile across agents, never the private key.

## Configure a read-only lab

Use an isolated, dedicated management host first. Check for pre-existing service user names before installing. Review the installed systemd units, network policy and the actual PVE ACLs.

1. Install the optional package. Configure `/etc/pvem-crescendo/api.json` from `api.example.json` with a verified management origin and separate token identifiers for two different PVE realm users. An unused executor label requires no token issuance. Store the authenticated CA bundle in `pve-ca.pem` there. Root must own the configuration and CA, with no group or other write permissions.
2. Issue an expiring privilege-separated audit token only for the allowed resources. Put only its secret in `/etc/pvem-crescendo/reader.token`, owned by root with mode 0600. The service reads a systemd credential. Keep the AI auditor and all admin keys separate. Check the identity can read cluster status, node metrics and permitted guests. Require a negative write test before promotion.
3. Enable only `pvem-reader.socket` on the lab host. It is a Unix socket. Limit egress to the approved PVE API and required DNS. The service rejects unverified TLS, redirects, unbounded responses and cross-cluster results.
4. After verifying the endpoint, API identities and CA independently, set `controls.api` to the result of `pvem-workspaces api-digest`. Include any Terraform signer before pairing. In the context set `devices` to `{"studio-one":"read"}` and leave `provision` null. Confirm the new account's shell is `/usr/lib/pvem-workspaces/ssh-bridge`. Limit SSH to a dedicated, root-controlled keys file and the approved route. The following is a review example for this specific account. Keep an independent recovery console and test the effective policy before applying any host changes.

```text
Match User pvem-bridge
    AuthenticationMethods publickey
    AuthorizedKeysFile /etc/pvem-crescendo/authorized_keys
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    DisableForwarding yes
    PermitTTY no
    PermitUserRC no
Match all
```

Verify the global effective setting for `PermitUserEnvironment` is `no`. This directive cannot be placed inside a Match block. Check that no external key lookup, trusted user CA or shared SSH policy authorizes additional identities for this account. The generated entry uses a restricted, fixed command with a context, device and enrollment identifier. The custom login shell accepts only this format. Send no client command. The bridge role sees no PVE token. Do not give it sudo or allow it to write the policy directory.

## Pair a device

Run `pvem-workspaces pair invite blog studio-one` as administrator on the site's trusted console. Send the invitation through an authenticated channel. Independently compare the full Ed25519 host fingerprint. The coordinator must present the same host key over SSH. The invitation expires within five minutes. Generating a replacement invalidates the previous invitation.

In **Saved profiles → Networks**, add or pin the matching provider and route to the selected stack. Open **PVEM workers**, paste the exact JSON line, review both contexts, and enter the independently obtained host fingerprint. The Direct client creates a dedicated Ed25519 key, signs the invitation and saves the identity in the local device-only Keychain. Choose **Copy public response**. This does not authorize the device. The Mac uses short-lived mode 0600 identity files for system OpenSSH under a private temporary directory. Normal completion removes the directory. A hard process termination may interrupt cleanup. Stack exports carry no keys or site trust.

For a separate CLI enrollment run `python3 pair_device.py pair team` and paste the invitation. Check the displayed scope, permission, provider, host and expiry. Enter the independently verified host fingerprint. Choose a strong passphrase for the new local identity. OpenSSH signs the challenge in a dedicated namespace. Return only the displayed public response to the operator.

On site run `pvem-workspaces pair approve blog studio-one`. Paste the response. Compare the device fingerprint independently with the Mac. Enter the entire matching fingerprint. Approval verifies the signature, current context and host key, and consumes the challenge. The pairing file is managed exclusively by this tool. Do not use it as a general authorized keys file.

Select **Node and agent → Read node** or run `python3 pair_device.py read studio-one` for a CLI enrollment. The result is a point-in-time summary for the selected node, including CPU fraction, logical CPU count, memory bytes, uptime seconds, quorum and visible guests. A missing number stays null. This is PVE resource data. For independent health and rollout evidence, enable [scoped heartbeat publication](observer.md) on a cluster member, then select **Read agent** or run `python3 pair_device.py snapshot studio-one`. The snapshot socket requires no PVE API credential. The management VM alone has no access to a cluster member’s private ledger.

To withdraw access run `pvem-workspaces pair revoke blog studio-one` on the site. This removes pending and installed keys for that device. Pending approvals from the old enrollment cannot be reused. Revocation does not undo an already submitted job or end an independently authenticated administrator chat. If a device is lost, review all its grants. Changing any context field, including network, requires re-enrollment. Never restore an obsolete authorization file from backup without reviewing revocations.

For a paired device on a compatible worker, [read node and storage capacity](capacity.md) with `python3 pair_device.py capacity studio-one`. This separate method has no guest queries. Check that each selected node has its own binding and that the existing reader may see all required stores.

## Transport assurance

The client requires `mlkem768x25519-sha256`, a pinned SSH host, public key authentication and no connection multiplexing. See the [OpenSSH post-quantum guidance](https://www.openssh.com/pq.html) and [OpenSSH signatures](https://man.openbsd.org/ssh-keygen). The hybrid exchange addresses recorded-session confidentiality. Host and device authentication here use classical Ed25519. No assurance about the worker-to-PVE TLS exchange or mesh internals is inherited. The client requires hybrid key exchange for its own connection. If a site must enforce it for every client, use a separately administered SSH endpoint with its own policy. Do not change cluster-wide SSH defaults for this feature.

The [SSH example](../../packaging/crescendo/ssh-client.conf.example) contains a separate administrator profile for chat. Replace all example values and independently provision its known-hosts entry. Use system OpenSSH with that reviewed file for strict mode. The existing embedded Swift SSH library has not demonstrated hybrid key exchange. Do not claim post-quantum protection for an embedded chat connection. The separate offline [negotiation rehearsal](../../tests/check_hybrid_ssh.py) tests key exchange and pinning only.

## Optional clone pilot

Keep this disabled outside a disposable lab. Read the [permissions and recovery model](automation.md) first. A PVE allocation permission can include removal. The executor offers a single clone action but theft of its token can expose the wider underlying rights. Use a separate privilege-separated service token limited to an approved template, disposable destination, storage and necessary network resources. Verify effective ACLs on the target release.

Only enable `pvem-provision.socket` after provisioning `provision.token` with root-only permissions and adding authorized, named reviewers to the local `pvem-review` group and the context's operators list. Add an explicit `propose` device grant before pairing. In `provision` supply the audited template VMID, exact PVE configuration digest, pool, storage, allowed destination IDs, reserved sandbox IDs and minimum available storage bytes. This illustrative policy is inert until replaced with real lab values.

```json
{"template":901,"source_digest":"0000000000000000000000000000000000000000","pool":"lab","storage":"ssd","ids":[311],"reserved":[191,192,193,194,195],"min_free_bytes":107374182400}
```

The operator owns the reservation list and minimum storage budget. Reconcile them against all sandbox hosts and the template's actual full-clone needs. Freeze the source and reservation policy throughout the review window. A preflight cannot atomically prevent an external change between validation and the PVE clone request. This preview has no live reservation feed or automatic capacity planner.

A machine key sends one line of UTF-8 JSON, at most 2048 bytes, through its noninteractive SSH channel. Use the context revision from enrollment. The operation ID is a fresh lowercase UUID v4. The proposed name, destination and reason are fixed by the reviewed request. The reason must equal the context's change ID.

```json
{"v":1,"id":"e255e0a9-41b8-4712-bd4c-c7afffd0b042","context":"blog","revision":"replace-with-context-digest","method":"clone.propose","args":{"node":"edge-01","template":901,"vmid":311,"storage":"ssd","name":"lab-blog","why":"CHG-104"}}
```

With a propose grant, open **Clone requests** in the Direct client. Supply the approved template ID, VMID, storage and name. Review the node and change reference before sending. Workspaces saves the ID under Application Support before I/O. Use **Check status** after any ambiguity. A missing receipt does not prove a request was discarded.

Use `pvem-workspaces review <id>` as a named operator at the site without sudo. Inspect the complete plan and confirm its digest within five minutes. Return cancels this review prompt. Unapproved proposals expire. Poll with the same envelope and ID, method `clone.status` and no args. The local SQLite journal is stored under `/var/lib/pvem-provision`. A second submission with the original ID and identical arguments returns its receipt. An uncertain outcome blocks further proposals from executing against that VMID. Inspect the PVE tasks, guest configuration and journal before any manual resolution. Never automatically retry or delete. One coordinator owns each destination pool. A verified result means a stopped, unlocked clone with autostart disabled and the expected disks. Boot and application readiness are outside this operation.

## Remove or suspend

Revoke device keys first. Stop accepting proposals by disabling the executor socket. Review outstanding tasks and retain receipts. Withdraw any [observer publications](observer.md), disable the reader socket and revoke the corresponding PVE tokens. Remove any SSH configuration added for the bridge and verify previous access no longer works. Remove the optional package when no monitored jobs or handoff sessions remain. Do not remove customer machines, network peers or credentials used by other tools.
