# PVEM Herdr console

Start on the PVEM operator host from a trusted terminal or SSH connection.

```sh
pvem ai both --project homelab
```

PVEM creates **one disposable VM** on one node. Herdr runs there as the
unprivileged guest user `ai`. Claude Code and Codex open in separate tabs
with private home directories and a shared working directory, `/home/ai/work`.
Choose the agents you trust to work on the same files. Either agent may
read or change shared work. A single sandbox is a shared trust boundary.

## First run

Use `pvem ai-hosts` to choose an enrolled node with a verified template,
enough RAM for your tools and one free slot. Each provider needs its own
sign-in or configured API key on that node. For example, if the enrolled
node is named dev, sign in to the missing services there.

```sh
pvem ai-login claude --node dev
pvem ai-login codex --node dev
pvem ai-exchange check
pvem ai both --project homelab --node dev
```

If the exchange check reports missing directories, use
`pvem ai-exchange setup`. Install ClamAV and clamav-freshclam on the
operator host and wait for official signatures before sharing context.
See `pvem help ai-exchange`.

PVEM offers to cache the [Linux Herdr TUI v0.9.5](https://github.com/herdrdev/herdr/releases/tag/v0.9.5)
on first use. Review the source and checksum first. PVEM checks the pinned
SHA-256 on the operator host and again in the VM before enabling execution
in the guest. A matching 2.18.0 cache is reusable. The package update
downloads nothing. Use `pvem herdr install --dry-run` to preview or
`pvem herdr install --file /path/to/binary` to supply the official Linux
binary offline. Only caching accepts `-y` or `--apply`.

A restricted guest sudo rule allows Herdr to launch a fixed command as each
selected provider account. Neither provider has sudo privileges. Older
templates missing sudo need a rebuild with `pvem ai-image`. Check
`pvem doc ai-image` before rebuilding. The guest gets only the selected
provider sign-ins and project data. The vault and host approval interface
remain on PVEM.

## Using the workspace

`pvem ai` and `pvem herdr` open the same host selection menu. Choose
**1** for Claude, **2** for Codex, **3** for both, **4** for a saved
project, **5** to inspect or forget a summary, or **6** to check the scanner.

```sh
pvem ai claude --project homelab
pvem herdr codex --project homelab
pvem herdr resume --project homelab
pvem herdr list
pvem herdr forget --project homelab
```

- Press **Ctrl-b**, release it, then **1** for the guest control tab.
  Use **Ctrl-b** then **2** or **3** for the numbered agent tabs.
- Press **Ctrl-]** from any tab for private PVEM review. Select a provider
  if both have requests. The operator decides about file transfers, image
  builds and checkpoint operations. The guest cannot approve requests.
- **Ctrl-b** then **q** detaches. At the connected host prompt type
  **r** to reattach or press Return to destroy the whole VM. Close agents
  normally first. Closing a tab ends that agent. A dropped operator
  connection ends the session and triggers cleanup.
- The VM, local files and terminal history are temporary. Before leaving,
  request a checkpoint and review any files you want to keep.

## Context between sessions

PVEM stores one approved summary per operator login UID and project on
the operator host. The summary is limited to 4096 UTF-8 bytes and sealed
using systemd-creds under `/var/lib/pve-maint/exchange/memory`. Shared
root logins use the same project store. Existing PVEM 2.18.0 checkpoints
remain available. The optional Mac relay and file exchange are separate.

Start with the same project or choose Resume. PVEM asks before scanning
the saved revision. Review its quoted text, then approve delivery to the
selected agents. PVEM copies that revision into the fresh VM as read-only
JSON at `/opt/pvem-herdr/context.json`. Decline to start without the summary.
Automatic transcript or entire home directory synchronization is disabled.

During the session, ask either agent to propose a checkpoint with decisions,
progress and next tasks. Review it on PVEM with **Ctrl-]**. The other agent
can check `herdr_status` or use `herdr_wait` for new revision metadata and
request one approved read. Read grants expire after two minutes. A newer
write invalidates stale proposals and grants. A provider needs the current
revision before replacing an existing summary.

Check every summary and file. Scans can miss unsafe content. Deletion
cannot retract copies already delivered to a provider or kept in backups.
