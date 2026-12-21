# PVEM Herdr console

Run `pvem ai` or `pvem herdr` at the terminal on the Proxmox operator host.
Herdr runs there. Claude Code and Codex each get a disposable sandbox VM,
their own provider sign-in and a separate Herdr tab. You can connect over
SSH from any terminal. No desktop app or forwarded vault connection is needed.

## First run

Use a trusted root terminal. Review the release, download and checksum
before accepting installation. The package itself downloads nothing.
On first use PVEM offers to install the [Linux Herdr TUI v0.9.5](https://github.com/herdrdev/herdr/releases/tag/v0.9.5)
from GitHub. It checks the pinned SHA-256 for x86_64 or aarch64 before
installing to /var/lib/pve-maint/herdr. For disconnected hosts supply the
matching official binary with `pvem herdr install --file /path/to/binary`.
`pvem herdr install --dry-run` previews the install. Only the installation
accepts `-y` or `--apply`. The binary runs with operator privileges.

Check the installed sandbox templates and sign in on the nodes where each
tool will run. Skip sign-in for tools already configured. For sharing, install
ClamAV and wait for its official signatures. See `pvem help ai-exchange`.

```sh
pvem ai-hosts
pvem ai-login claude
pvem ai-login codex
apt install clamav clamav-freshclam
pvem ai-exchange check
pvem ai
```

Choose **3** to start both. Enter the project name once, then choose a
host for each agent. You can also run the following commands individually.

```sh
pvem ai both --project homelab
pvem herdr claude --project homelab --node dev
pvem ai codex PROJECT=homelab NODE=dev
pvem herdr resume --project homelab
pvem herdr review
pvem herdr list
pvem herdr forget --project homelab
```

Running both needs two free VM slots in total. You can use different nodes.
With one enrolled node, check available RAM, the reserved VM IDs and the
configured limit. If the idle node named dev needs a higher limit, preview
`pvem ai-host NODE=dev LIMIT=2` and review before repeating with `APPLY=1`.
PVEM never changes the limit automatically. Each provider is checked against
site policy. An explicit MODE=manual or MODE=bypass still requires that
policy to permit the requested mode.

## Using the workspace

- Press **Ctrl-b**, release it, then **1** for the PVEM control tab. Use
  **Ctrl-b** then **2** or **3** for the numbered provider tabs. Use **Ctrl-b**
  then **?** for Herdr's key guide.
- Option 4 focuses a live project or starts new agents using saved context.
  Option 5 shows saved summaries and lets you delete a specific revision.
  Option 6 finds pending tabs. In the provider tab press **Ctrl-]** to open
  the actual operator queue. Only this queue can approve requests.
- **Ctrl-b** then **q** detaches. Live VMs and their terminal buffers remain
  active while the server runs. Run `pvem ai` again from the same login and
  operator host to reconnect. End each provider normally to clean up its VM.
  Choose **q** in the control tab after closing the agents to end Herdr.
  Close workspaces before a PVEM update. Do not rely on detach across a host
  reboot, a systemd login scope teardown or a sandbox timeout.

## Sharing a project

Ask Claude to record progress, decisions and Codex's next task. Review the
proposed checkpoint with **Ctrl-]**. After the scan, verify the quoted text
and approve it. Codex checks `herdr_status` and can call `herdr_wait` once
for a change. These return metadata only. In Codex's tab review the recall
and grant one read. Codex can now build on the work and propose an update.
The assistant may need a reminder to request a handoff before you exit.

The latest approved paragraph per project (4096 UTF-8 bytes) is sealed
using systemd-creds on the operator host under /var/lib/pve-maint/exchange/memory.
The scope is the Linux login UID and the project. Shared root logins share
a workspace. Separate login identities and project names keep their own
checkpoints. The old Mac link and file-based exchange use separate stores.
No transcript sync or cross-provider credential sharing takes place.

New sessions must recall the current version before replacing it. A newer
write invalidates stale proposals and read grants. Reads expire after two
minutes. Scanner failures block sharing. Scans can miss unsafe content, so
check all text before accepting. Deleting a summary cannot recall copies
already sent to a provider or kept in backups.

PVEM uses an isolated Herdr home in /run per login. Herdr's automatic
version and manifest checks, native agent restore and saved pane history
are disabled for this workspace. The operator and host root can see live
tabs, session metadata and terminal output. Keep operator access private.
The sandbox receives its project name and the PVEM MCP tools. It gets
no Herdr control socket or host terminal access.
