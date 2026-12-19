# Changelog

## Unreleased: standalone nodes and clusters without quorum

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
