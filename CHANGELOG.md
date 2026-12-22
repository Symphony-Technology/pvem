# Changelog

## PVEM 2.20.0

- Show [NetBird on every node](README.md#netbird-on-the-nodes) with
  `pvem netbird`: version, connection, encryption mode, handshake age per
  peer and the daemon's memory.
- Upgrade NetBird on one node with `pvem netbird-upgrade`, or change its
  encryption with `pvem netbird-mode` (Rosenpass off, ML-KEM off,
  permissive or strict). The node tests real traffic afterwards and puts
  the old settings and package back by itself if a checked peer goes
  silent, the job is killed or the node reboots halfway.
- Refuse these changes by default over a NetBird connection, on a host
  with k3s, and in strict mode while a peer is not shown to run ML-KEM.
  Before ML-KEM is turned on, check that the node's firewall accepts its
  key renewals on UDP 51833.

## PVEM 2.19.0

- Run [Herdr](docs/HERDR.md), Claude Code and Codex together in one
  disposable sandbox. Both agents use a single slot on one enrolled node.
  Each has a private home and MCP queue alongside a shared work directory.
- Keep encrypted checkpoints on the operator host. Review and scan a saved
  revision before injecting it into a fresh sandbox as read-only JSON.
  Refresh each provider sign-in independently in its node's vault.
- Cache the verified Herdr binary as data. Only the guest executes it.
  Detach to reattach or end the VM from the connected PVEM terminal.

## PVEM 2.18.0

- Open the [Linux Herdr workspace](docs/HERDR.md) with `pvem ai` or
  `pvem herdr`. Use the dashboard's sandbox page or `pvem ai both` to
  coordinate Claude Code and Codex in two separate disposable VMs.
- Share reviewed, encrypted project checkpoints on the PVEM operator host.
  Agents can wait for change metadata and request one approved read. The
  optional Mac bridge remains separate.
- First use offers a pinned Herdr TUI installation. The package update
  starts no workspace and downloads no third-party executable.

## PVEM 2.17.1

- Create missing private sandbox exchange directories during package
  configuration or with `pvem ai-exchange setup`. Preserve existing data.
- Report missing prerequisites, unsafe permissions, isolated worker
  failures and ClamAV errors in `pvem ai-exchange check`. See
  [operator setup](docs/EXCHANGE.md#prepare-the-operator-host).

## PVEM 2.17.0

- Added interactive `pvem ai-login` with a provider picker, `--dry-run`,
  `-y` and `--apply`. Existing `TOOL=`, `NODE=` and `APPLY=` forms still work.
- Added the [operator review queue](docs/EXCHANGE.md) for sandbox MCP
  proposals. Press Ctrl-] to approve or deny individual steps for text
  transfers, encrypted project memory and VM or OCI image builds.
  Publication requires content checks and a successful malware scan.
- Herdr Context 1.1 tabs can pass a reviewed summary between Claude Code
  and Codex through MCP. Project scope, revision checks and one-time
  reads protect handoffs across disposable sessions.

## PVEM 2.16.0

- Added [optional checks](docs/MAINTENANCE.md) before and after package
  upgrades and rolling reboots, including local resume and agent sign-off.
  Validate a root-owned `maintenance.yml` with `pvem maintenance-check`.
- Wait for Kubernetes node readiness, run an approved script in a transient
  service, or request a [one-turn VM Chat review](docs/MAINTENANCE-REVIEW.md)
  before installing host packages. AI review requires a human at the console.
- Dry runs use existing package lists and launch no checks. After pre-upgrade
  checks, a changed package plan requires a fresh review.
- Direct reboots stop before the final check if a guest restore command
  fails. Local resume retries only outstanding restore commands.

## PVEM 2.15.0

- Run `pvem pair` at a private worker console for guided
  [outbound Core pairing](docs/crescendo/core-pairing.md), direct Mac
  pairing, Core status or withdrawal. See `pvem help crescendo core`.
- The worker connects to the Core IP or domain over mutual TLS and
  checks the relay certificate pin. The console waits for approval,
  confirmation and receipt. Run `pvem pair` again to resume.
- Installing or updating opens no new listener and initiates no pairing.
  Core pairing grants no resource access and preserves existing Mac
  pairings. This feature is available only in the combined package.

## PVEM 2.14.0

### Node provisioning

- Added optional [private artifact staging](docs/ARTIFACTS.md) from
  MinIO or S3. A pinned signer, version and manifest digest bind the
  QCOW2, GGUF and checksums. Local approval precedes staged writes.
  Site artifact identities and buckets are separate from Terraform state.

- Added `deployment_read` and `deployment_propose` to the embedded AI MCP
  tools. Opt in on a private console to edit VM and guest settings drafts.
  Each write requires a fresh ticket, exact diff and human confirmation.
  Draft approval grants no signing or deployment authority.

- Added [local Terraform and Ansible provisioning](docs/PROVISION.md) to
  `pve-maint`. A named operator can preview and approve a single stopped
  clone from a signed release, then separately approve a pinned guest
  configuration after boot. The private ledger records dispatch before
  mutation. Uncertain outcomes block retries.
- Shipped the module, provider lock, example, playbook, console commands and
  help. The site provides tools, an offline provider mirror, credentials,
  approval keys and isolated state. Existing Mac and agent permissions stay
  unchanged. No job is enabled by an update.
- Enabled an exact-revision upgrade preview for the
  [history migration](docs/ROLLBACK.md#4-updates-after-the-history-was-replaced).
  Standard updates still check ancestry and refuse downgrades.
- Included the standalone AI cluster-status verification fix and the
  following changes already on main since 2.13.1.
- `pvem update`: a node whose recorded setup commit is not in the history of
  `main` now stops with a message that names the node and points to the
  history migration, instead of `git merge-base failed`.
- Docs: PVEM's read-only API token calls `https://127.0.0.1:8006` on each
  node (`pvem ai-verify`, the AI setup health check). A host firewall rule
  that drops port 8006 outside the mesh VPN, such as
  `! -i wt0 --dport 8006 -j DROP`, also drops loopback, so accept `lo`
  before it. Noted in README, RUNBOOK and UPDATE. README also covers
  standalone installs, `PVEM_REPO` under `sudo`, quorum for updates and how
  to confirm an update worked; the stale 2.9.0 first-upgrade note is gone.

### Feature policies (AI sandbox first)

Agent-side policies say what operators, config files and remote requests may
choose for a feature, and can lock a value. With no policy file nothing
changes. Design: [docs/POLICY.md](docs/POLICY.md). To undo this change, see
section 6 of [docs/ROLLBACK.md](docs/ROLLBACK.md).

### New
- `pvem_policy.py` and `pvem policy`: cluster policy in
  `/etc/pve/priv/pve-maint/policy.toml` (replicated, root-only, read-only
  without quorum) and an optional node policy in `/etc/pve-maint/policy.toml`
  that can only narrow it. Root-owned regular files only; an unsafe or invalid
  file fails closed.
- Settings: `ai_sandbox.permission_mode` (`manual` | `bypass`, built-in
  `manual` only) and `ai_sandbox.tools` (`claude`, `codex`). Each can have a
  default, an allowed list, a lock and a reason. `[maintenance]`, `[updates]`
  and `[crescendo]` are reserved and rejected until they are enforced.
- `pvem ai MODE=manual|bypass` (`pvem_ai.py session --mode`). A mode or tool
  outside the policy is refused before any VM exists. A config value
  (`permission_mode` in `/etc/pve/pve-maint-ai.toml`) outside the policy is
  ignored with a note. A locked policy wins over both.
- When a policy file is in force, each session installs Claude Code and Codex
  managed settings rendered for the chosen mode into the disposable VM and
  reads them back by SHA-256. `bypass` = Claude Code `bypassPermissions`
  (auto mode still disabled) and Codex approval policy `never`. The pvem
  approval gate for cluster changes is the same in every mode.
- Crescendo: handoff chats take their mode from local policy and can't choose
  one; paired text chats are refused before the launch is reserved when the
  provider isn't in `ai_sandbox.tools`.
- `pvem policy check [FILE]` / `pvem policy-check FILE=` validates without
  changing anything.
- `pvem policy edit [--node]` / `pvem policy-edit LAYER=node` opens a private
  copy in `$VISUAL`, `$EDITOR`, nano or vi, validates it with the other layer
  on save, offers to edit again or discard, and installs only a valid file you
  confirm: atomically, under the cluster lock, only if nobody changed it
  meanwhile, and read back. Installs are logged to
  `/var/log/pve-maint/policy.log` (login, layer, old and new SHA-256, no
  contents). Session decisions go to the AI request log with the policy hash.

- `/settings` in the interactive shell (`pvem shell`, `pvem_settings.py`):
  every maintenance setting and the AI sandbox policy settings with their
  value and source. Change a value for everyone (top of
  `/etc/pve-maint/config.toml`) or only for yourself (`[users.<you>]`), or the
  AI sandbox's default permission mode (`/etc/pve/pve-maint-ai.toml`, needs
  quorum) within the policy. Locked or narrowed values are marked with the
  reason and can't be changed there. The menu also shows and edits the policy
  and opens the config file in the editor. Single-value edits keep the file's
  other lines and comments; every write is validated (unknown keys, wrong
  types and bad choices are errors), installed atomically with the file's own
  mode, and logged to `/var/log/pve-maint/policy.log` as `config-set`. Needs
  root; non-interactive commands are unchanged.

### Docs
- `docs/AGENT-SPLIT.md` (design proposal, no code): keep the root agent on
  each node small, move the Terraform planner, Ansible runner and AWX reader
  to the Crescendo worker VM under their own users, hand jobs off from the
  root CLI with the same commands, operator roles with root as break-glass,
  a `[crescendo]` policy section, migration steps and open questions.

### Tests
- `tests/test_settings.py`: TOML edits that keep comments, strict config
  validation, menu rows and locks, profile and site writes with audit,
  refusals (locked, invalid, not root, declined), the AI default within
  policy, the config editor with a fake editor, the menu loop and `/settings`.
- `tests/test_policy.py`: parsing, layering, locks and conflicts, refusals,
  byte-for-byte rendering of today's settings, bypass rendering, unsafe files,
  the editor flow with a fake editor (install, discard, edit again, conflicts,
  concurrent change, no terminal, quorum), session refusals before any VM,
  settings read-back, and the paired-chat check before reservation.

### Standalone nodes and clusters without quorum

pve-maint now detects what it runs on and behaves accordingly. Behavior on a
quorate cluster is unchanged. To undo this change, see section 5 of
[docs/ROLLBACK.md](docs/ROLLBACK.md).

### Standalone nodes (one Proxmox host, no cluster)
- `read_members()` lists a standalone node as a one-node cluster marked
  `standalone`. A node is standalone only when `/etc/pve/.members` has no
  cluster and no node list **and** neither `/etc/pve/corosync.conf` nor
  `/etc/corosync/corosync.conf` exists, so a cluster node with a briefly empty
  membership is never mistaken for one.
- `quorum_info()` reports a standalone node as quorate without calling
  `pvecm` (which fails there).
- Reboots: no quorum to keep; health checks after boot don't expect
  `corosync`; `--guest-action migrate` is refused (no second node).
- Agents start on a standalone node (they used to stop with "not a cluster
  member") and can run a one-node rollout. `bootstrap.py`, `pvem update`, the
  dashboard and the interactive shell show the node as standalone.

- `pvem ai-verify`: the "read-only API token reads /cluster/status" check
  passes on a standalone node. It used to look for a `quorate` field, which
  only a cluster reports, so it failed on every standalone node. It now passes
  when the token reads `/cluster/status` and the answer shows a quorate
  cluster, or (when pve-maint also sees the node as standalone) exactly one
  node and no cluster entry. It still fails for a cluster without quorum, a
  cluster node whose answer has no cluster entry, and any API error, and the
  line now says which of these it saw.

### Clusters without quorum
- Read-only commands keep working: `status`, `topology`, `logs`, `audit`,
  `inventory`, `linkevents`, `agents`, `rollout status`.
- Refused with a message that says why (instead of a write error):
  `rollout start|signoff|reject|retry|skip|pause|resume|abort`, `agents task`,
  `deploy --ai-setup`, `bootstrap.py --apply` and so `pvem update`. Reboots
  were already refused and still are.
- `upgrade` (and `run`) now refuse unless you pass the new
  `--allow-no-quorum` flag (config key `allow_no_quorum`, default false).
  It upgrades packages only; no node is rebooted without quorum. Dry runs
  still run and warn.
- Previews (`bootstrap.py` without `--apply`, `pvem update APPLY=0`) run and
  warn instead of stopping.
- `exec --change` warns and runs as typed.
- The rollout lock reports a read-only `/etc/pve` as an error message instead
  of a traceback. Agents keep waiting until quorum is back.
- pve-maint never lowers expected votes (`pvecm expected`). RUNBOOK.md has a
  new "Working without quorum" section for the manual steps.

### New
- `pve_maint.py topology` / `pvem topology`: standalone node, quorate cluster
  or cluster without quorum, and what pve-maint will do there. Exit 1 when the
  cluster isn't quorate. `pvem quorum` shows it before `pvecm status`, and
  `pvem links` skips corosync on a standalone node.

### Tests
- `tests/test_topology.py`: detection, reboot safety, migration, health
  checks, the upgrade gate, rollout refusals, setup previews, the dashboard,
  and an agent rollout on a standalone node and a waiting agent without
  quorum. All synthetic; nothing touches `/etc/pve`.

## Public release preparation (on top of 2.13.1)

The code and its behavior are those of 2.13.1. This release removes details of
the original private deployment and moves deployment-specific values into
environment variables and config files. To undo any of it, see
[docs/ROLLBACK.md](docs/ROLLBACK.md).

### History
- The repository history was squashed into one initial commit. Earlier commits
  are not part of the public repository.

### New environment variables (documented in `.env.example`)
- `PVEM_REPO`: the repository `pvem update` fetches from (`host/owner/name.git`).
  It is validated before use. The default is unchanged.
- `PVEM_UPDATE_BASELINE`: the commit to review updates from on nodes installed
  before setup revisions were recorded (2.9.0 era). It used to be a built-in
  commit from the private history and is now empty by default, so such nodes
  are refused until you review them by hand.
- `PVEM_AI_NODE`: the node that hosts the AI sandbox when
  `/etc/pve/pve-maint-ai.toml` sets no `node`. Default `pve-dev1`.
- `PVEM_PROBE_MESH_DNS`, `PVEM_PROBE_ROUTER`: extra addresses that
  `pvem ai-verify` checks the sandbox cannot reach. They used to be built in;
  unset, those two probes are skipped. The internet and every cluster node are
  still always checked.
- `PVEM_LAB_K3S_CONTAINER`: the Docker container that runs the local K3s server
  for `tests/lab`. Default `k3s-server-1`.
- `.env`, `.env.*` and `*.env` are now ignored by Git; `.env.example` is kept.

### Removed files
- `FIXES-2026-12-16.md` (a dated change log of one cluster) and
  `FUTURE-PLAN.md` (that cluster's backlog). Keep notes like these privately.
- The `plan` and `changes` topics in `docs.d/00-core.toml` that pointed to them.

### Documentation
- `SECRETS.md`: the per-host secrets inventory is replaced by guidance to keep
  your own inventory outside the repository. Host-specific TPM, MinIO and DNS
  zone details are now general advice.
- `RUNBOOK.md`: the node table uses example names and RFC 5737 addresses.
  Steps that named specific guests are now general.
- `README.md`: the cluster name and "Notes for this cluster" are now general;
  the clone URL uses a placeholder; `.env.example` is listed.
- Node names in docs, examples and help text are now the generic `pve-dev1`,
  `pve-prod1` and `pve-prod2`. Real node names are discovered at run time, so
  this changes no behavior.
- `docs/crescendo/workflow-lab.md` uses `PVEM_LAB_K3S_CONTAINER`.

### Tests
- Test fixtures use placeholder addresses (10.10.x.x for LAN, 100.64.x.x for
  mesh) and build interface fixtures from those constants.
- `tests/test_hosts.py` and `tests/test_placement.py` follow the node rename.
