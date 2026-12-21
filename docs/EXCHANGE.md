# Reviewed sandbox requests

During an interactive `pvem ai` chat, **press Ctrl-] in the operator terminal**
to open the host queue. Select a ticket by number. Return at the selection
prompt leaves requests pending. At a step prompt, type the fresh code shown
by PVEM to continue or press Return to deny the entire request. Never give
the code to a model. Verify the host, VM, tool, ticket, direction and planned
changes. The agent's reason and all submitted text are untrusted.

MCP can list public component IDs, submit proposals, check its own ticket
status and collect a single approved Herdr read. Only the operator keyboard opens review. Session bypass mode,
`--apply`, `-y` and API arguments cannot approve steps. The host records
the proposal hash, steps, decisions and receipts in
`/var/log/pve-maint/ai-requests.log`. File contents and codes stay out of
receipts and this log. Protect terminal output and recordings separately.

A session holds up to eight pending requests and 64 tickets in total. Tickets
expire after 30 minutes and vanish at disconnect. Denial, expiry, a missing
dependency or a failed check stops release. Submit a fresh request after
fixing the cause. Dashboard MCP actions and automated handoffs cannot use
this queue. The operator host is the machine running `pvem ai`, even if
`NODE=` places the VM elsewhere.

## Prepare the operator host

Use a trusted Proxmox operator host with systemd. Install `clamav` and
`clamav-freshclam` and keep the official database current. VM builds also
need `python3-guestfs`, the libguestfs appliance dependencies and a readable
kernel for an unprivileged appliance. Plan free space on both the exchange
volume and the worker's temporary volume for copies, unpacking and scanning.
PVEM 2.17.1 creates the private exchange directories during package setup.
As root, run the following on the operator host. Skip the installation
command if ClamAV and its updater are already installed.

```sh
apt install clamav clamav-freshclam
pvem ai-exchange setup
pvem ai-exchange check
```

`setup` only creates missing directories. It preserves files and refuses
symlinks, wrong ownership and unsafe permissions. Each exchange directory
must be root-owned with mode 0700. Inspect any path reported by the check
before changing its permissions. Do not recursively change the parent tree.
For 2.17.0, use these commands in place of `pvem ai-exchange setup` on a
fresh installation with no existing exchange directory.

```sh
cd /var/lib/pve-maint && mkdir -m 0700 exchange &&
  cd exchange && mkdir -m 0700 inbox outbox library images memory
```

Wait for the first official signature download. Check the updater with
`systemctl status clamav-freshclam` and `journalctl -u clamav-freshclam -n 30`
if the scanner reports a database failure. Stale signatures (over three
days), an incomplete report or a failed worker block exchange. Retry
`pvem ai-exchange check` after fixing the reported prerequisite.

The check runs a synthetic text scan through the isolated worker. It does
not build a VM or verify a bootloader. Test with disposable data first.
PVEM uses systemd dynamic users, a private network, read-only staged inputs
and fixed worker commands. No Docker socket, registry credentials, or host
folder is mounted into the chat VM.

## Files

A sandbox user places an export in `~/work/exchange/`. An operator places an
import in `/var/lib/pve-maint/exchange/outbox/` as a root-owned single-link
file with mode 0600. The other endpoints are the host's `inbox/` and the
guest's `~/work/exchange/`. Only one filename is accepted. Use UTF-8 text
up to 256 KiB, lines up to 4096 characters, and the extensions txt, md,
json, csv, log, yaml, yml or toml. Agent instruction names are blocked.
No overwrite, arbitrary paths, directories or archives.

Example MCP inputs for `file_transfer_request`

```json
{"direction":"to_host","filename":"report.md","why":"Review the deployment summary"}
{"direction":"to_sandbox","filename":"sample.json","why":"Inspect the approved fixture"}
```

First approve taking a private snapshot, then the checks. After they pass,
review the quoted contents, size and SHA-256 before releasing exactly those
bytes. The host uses the QEMU guest agent to run the file helper as the
unprivileged AI user. File bytes never travel as MCP arguments or results.
A delivered copy can be read or changed by the recipient. The agent can
send sandbox files to its provider. Never transfer credentials.

## VM and OCI images

Place independently verified base images and components in `library/` under
short lowercase IDs, each root-owned, mode 0600, a regular file with one
link. Pin their SHA-256 digests in root-owned `/etc/pve-maint/exchange.json`
with mode 0600. Replace the placeholders with 64 lowercase hexadecimal
digits verified against your trusted source. Only IDs and kinds are public
to the sandbox.

```json
{
  "debian-disk": {"kind":"vm","sha256":"<verified raw disk digest>"},
  "linux-root": {"kind":"oci","sha256":"<verified root filesystem tar digest>"},
  "server": {"kind":"app","sha256":"<verified executable digest>"},
  "settings": {"kind":"data","sha256":"<verified config digest>"}
}
```

Ask the agent to call `image_catalog`, then `image_request` with one recipe.

```json
{"format":"vm","name":"demo-v1","base":"debian-disk","components":"server,settings","why":"Prepare a test disk"}
{"format":"oci","name":"demo-v1","base":"linux-root","components":"server,settings","why":"Prepare an offline container"}
```

Review the pinned base and each addition individually, approve offline
assembly, authorize inspection and scanning, then confirm the exact output
digest. Apps get mode 0755 and data gets 0644 under `/pvem/ID`. The host
rejects a preexisting `/pvem` tree. Up to eight components, at most 128 MiB
each. No URLs, package scripts, Dockerfiles or agent-supplied commands.

- **VM** starts from a bootable raw Linux disk up to 8 GiB with a single
  ext4 partition. The appliance adds files offline and reopens the result
  read-only for inspection. It preserves the base boot setup. No service
  is enabled. The result is `images/NAME.raw` for separate Proxmox import.
- **OCI** starts from a plain, uncompressed Linux amd64 root filesystem tar
  up to 8 GiB. Use a minimal root with ordinary files and directories,
  no special nodes, absolute links, parent traversal, whiteouts or setuid
  files. The first component must be an app. It becomes the entrypoint as
  UID/GID 65534. Supply its runtime dependencies in the base. The result
  is `images/NAME.oci.tar`, an OCI layout archive.

No image is booted, tagged in a registry, imported into the cluster or used
to replace the active sandbox template. Saving never overwrites a file.

## Native PVEM Herdr sessions

Use `pvem ai` on the operator host. Choose 3 to launch both agents or run
`pvem ai both --project homelab`. The project is linked automatically.
Both tabs use one VM. Ctrl-] opens host review for pending requests from
either agent. The selected agents share files in /home/ai/work. PVEM can
scan and inject a saved summary into the next sandbox with fresh approval.
See [Herdr setup](HERDR.md)
or run `pvem help herdr`. This path requires no Mac or SSH forwarding.

## Optional Mac Herdr sessions

Use Herdr Context 1.1 on the Mac and a PVEM package with `ai-herdr` on the
trusted operator host. Set up the scanner above and sign in once per provider
with `pvem ai-login`. Use an existing SSH alias for root or `root@host` with
a verified host key. The server must permit remote Unix socket forwarding
and create a private root-owned socket under `/run`. Keep forwarding
restrictions in place on restricted accounts.

1. In a local Herdr space, open **Context Vault** and unlock the Mac app.
   Use **Start Claude Code in PVEM** or **Start Codex in PVEM**. Enter the
   host and project name, for example `design-kit`. Use the same name across
   tabs. A project has 1–32 lowercase letters, digits or hyphens and starts
   with a letter. Each tab runs a separate disposable VM.
2. Press **Ctrl-]** on the host to see the provider, project and comparison
   code. In the vault choose **Review connection…**, match all three and
   choose **Link session**. Link each tab separately. The trusted host now
   has read and replace access to one project handoff until lock or revocation.
   The relay cannot list or select your imported notes.
3. The sandbox briefing asks the agent to call `herdr_status` on startup.
   With an existing handoff, the agent requests a recall. At a checkpoint
   it can propose an updated paragraph with decisions, progress, owners
   and open questions. Press **Ctrl-]** for each proposal. Approve the scan,
   inspect the exact quoted text and approve or deny its release or save.
   A model may need a reminder to request a checkpoint before you exit.
4. The next agent gets approved text over MCP without handling a file.
   Each recall permits one `herdr_read` within two minutes. A newer grant
   supersedes the old one. A change to the version or connection invalidates
   pending work. After the Mac vault locks, unlock it, press **Ctrl-]** and
   link the new connection. Recheck status before requesting another handoff.

The Mac keeps the latest approved paragraph per project, up to 4096 UTF-8
bytes. A writer must read the current version before replacing another
writer's work. An outdated publish fails even if another tab saved during
review. Reconcile with the new version first. Delete the handoff in the Mac
vault to clear it. Previously delivered copies can remain with providers.
No transcript or provider sign-in sync runs. No general vault socket or
SSH agent is forwarded by the launcher. The host stages plaintext briefly
for scanning. Use trusted operator hosts and review every release.

## Separate host-local project memory

Use the same operator host, Linux login identity and project slug for
multiple Claude or Codex sessions. Put a short, nonsecret summary in
`~/work/exchange/context-demo.md`. Keep facts, decisions and outstanding
questions separate from instructions. The agent submits `memory_request`.

```json
{"action":"save","project":"demo","why":"Preserve reviewed deployment decisions"}
{"action":"recall","project":"demo","why":"Resume the approved project in Codex"}
```

Approval saves a single encrypted snapshot up to 16 KiB under `memory/`
using systemd-creds. A new session needs a separate approved recall.
Recall writes a new Markdown file. To update, edit that file and include
the prior receipt's SHA-256 as `previous` on save. Concurrent stale updates
are refused. No transcript, provider session, login token or full home
directory is synchronized. Sharing a Linux login shares its project scope.

```sh
pvem ai-exchange list
pvem ai-exchange export demo
pvem ai-exchange import demo
pvem ai-exchange forget demo
```

Export writes a reviewed plaintext `inbox/context-demo.md`. For the other
direction, place a selected Markdown excerpt in `outbox/context-demo.md`
and import it into an unused project. Imports and exports are scanned and
require approval. Direct Herdr sessions do not use these files. Forget removes the
encrypted host copy after confirmation. Backups and previously delivered
files remain. Remove plaintext staging copies when no longer needed.

## What checks cover

The worker checks file structure, component hashes, common agent control
filenames and patterns associated with instruction overrides. It scans
nonempty regular files with ClamAV, requires matching scan counts and
rejects missing, stale or failed scans. A tar member path never becomes a
host extraction path. The VM scan covers exported filesystem content.
It does not inspect boot sectors, unused disk space or firmware. Text
checks are heuristic and can miss disguised, compressed or multilingual
instructions. Malware scans can miss new threats. Keep inputs curated,
review independently and test artifacts in isolation before deployment.

References include the [libguestfs security guidance](https://libguestfs.org/guestfs-security.1.html),
[ClamAV scan options](https://manpages.debian.org/trixie/clamav/clamscan.1.en.html),
[OCI layout](https://specs.opencontainers.org/image-spec/image-layout/) and
[OWASP prompt injection guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html).
