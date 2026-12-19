# Changelog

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
