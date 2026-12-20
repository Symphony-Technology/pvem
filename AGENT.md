# pve-maint-agent

A small agent runs on every cluster node. It does three jobs:

1. **Coordinated rollouts.** Nodes upgrade and reboot strictly one at a time.
   A node doesn't start until the previous node has **signed off**.
2. **Monitoring and data collection.** Extension checks raise alerts when they
   start failing, and collectors gather data.
3. **Maintenance tasks.** Scheduled, or on request from an operator.

It ships as a Debian package (`pve-maint`), so dpkg tracks its files
(`dpkg --verify pve-maint`) and apt can remove it cleanly.

## How a rollout works

```
operator: make rollout-start NODES=pve-dev1,pve-prod2,pve-prod1 GATE=auto+manual APPLY=1
                │ writes /etc/pve/priv/pve-maint/rollout.json  (replicated to all nodes)
                ▼
pve-dev1 agent:  pending → upgrading → rebooting ─(reboot)→ verifying → awaiting-signoff
operator:       make rollout-signoff NODE=pve-dev1 APPLY=1          → signed-off
pve-prod2 agent: (was waiting) pending → upgrading → … → awaiting-signoff
operator:       make rollout-signoff NODE=pve-prod2 APPLY=1
pve-prod1 agent: …                                                  → signed-off → rollout done (archived)
```

Each node's agent drives **only its own node**. Its turn comes when every
node before it in the order is `signed-off` or `skipped`, the cluster stays
quorate without it, and (unless `allow_degraded`) every other node is online.

| State | What the agent does |
|---|---|
| `upgrading` | `apt-get update`, simulate, refuse removals, `dist-upgrade` (with `include_guests`, containers too, after a snapshot) |
| `rebooting` | records its boot id, the expected kernel and its running guests in the ledger, turns on HA maintenance if needed, shuts guests down cleanly, then reboots 10s **after** the ledger write has been replicated |
| `verifying` | after boot: core services and quorum OK, booted the expected kernel, guests restarted, every extension check with `signoff = true` passes. Retries until `verify_timeout`, then `failed` |
| `awaiting-signoff` | `GATE=auto+manual` (default) or `manual`: waits for `make rollout-signoff`. `GATE=auto` signs off by itself |
| `failed` | **halts the whole rollout** and alerts. Fix the cause, then `make rollout-retry NODE=x` or `rollout-skip` |

`rollout-pause` / `rollout-resume` stop and continue the rollout between
steps. `rollout-abort` cancels and archives it. `rollout-status` shows every
node, its agent's heartbeat, who signed off, and the recent history. Finished
rollouts are kept in `/etc/pve/priv/pve-maint/archive/`.

### Safety nets added after the first real rollout (2.1.x)
- **Peer watchdog:** a node that never comes back can't report its own
  failure. Any other agent marks it `failed` (which halts the rollout) and
  alerts when it has been stuck longer than its window (rebooting:
  `boot_timeout`+120s; verifying: `verify_timeout`+120s; upgrading: 1h) **and**
  is offline in corosync or its agent is silent. The transition happens under
  the cluster lock, so only one agent records it.
- **Membership wait:** at boot the agent waits for cluster membership instead
  of exiting.
- **Shutdown guard:** while the node itself is shutting down (e.g. a manual
  `reboot`), the agent takes no step and records no failure.
- **Operator rule:** don't reboot nodes by hand during an active rollout.
  Run `make rollout-pause APPLY=1` first.

### Standalone nodes and lost quorum
- **Standalone node:** the agent runs on a Proxmox host that isn't in a
  cluster. Its pmxcfs runs in local mode, so the ledger in
  `/etc/pve/priv/pve-maint` is always writable and the node counts as a
  one-node cluster that is always quorate. A rollout of that one node works
  like any other (upgrade, guest shutdown, reboot, verify, sign-off); after
  boot it doesn't expect `corosync`. There are no peers, so there is no peer
  watchdog.
- **Cluster without quorum:** agents keep publishing what they can, take no
  turn (`waiting - cluster is not quorate right now`) and record no progress.
  Operator changes (`rollout start`, `signoff`, `pause`, `abort`, ...,
  `agents task`) are refused with a clear message instead of a write error.
  `rollout status` and `agents` still read the ledger. Nothing lowers expected
  votes for you (see RUNBOOK.md, "Working without quorum").

## Security model

| Threat / concern | Mitigation |
|---|---|
| Network attack surface | **None added.** The agent opens no sockets and uses no API tokens or agent-to-agent SSH. Coordination happens only through `/etc/pve/priv/pve-maint`: pmxcfs, replicated by corosync (authenticated and encrypted), root-only `0700`, and not visible through the PVE API or web UI |
| Split brain / partitions | pmxcfs is read-only without quorum, so no node can claim a turn or record progress unless the cluster is quorate. State changes are atomic under the cluster-wide pmxcfs lock (`/etc/pve/priv/lock`, same protocol as PVE's `cfs_lock`). A node is only treated as standalone when it has no corosync config at all, so a cluster node that briefly lost its membership is never mistaken for one |
| Shared state used to run code on all nodes | The ledger holds **state and ids only**. Rollout options come from a fixed, type-checked list, and an unknown key **rejects the whole ledger** (tested: an injected `cmd` option is refused). Task requests carry only a task id that must already exist locally |
| Malicious or tampered extensions | Extensions are read **only from the node's own** `/etc/pve-maint/agent.d`. Every file and parent directory must be root-owned and not group/world-writable, must not be a symlink, and must match `MANIFEST.sha256` (tested: tampered, unlisted and group-writable files are refused) |
| Typos that silently change behaviour | Unknown keys reject the entry. Types, ids, intervals (≥30s), timeouts (≤1h), regexes, scopes and severities are all validated |
| Extension commands doing damage | Every command runs in its **own transient systemd unit**: `readonly` (default: read-only filesystem, no reboot/module/time/ptrace caps, `NoNewPrivileges`, private /tmp), `strict` (adds an unprivileged dynamic user, no capabilities, no devices, a syscall filter and W^X memory), plus `PrivateNetwork` unless `network = true`, and limits on memory, tasks, CPU and runtime. `sandbox = "none"` loads only if that node's **local** `agent.toml` sets `allow_unsandboxed = true` |
| Code injection into the agent itself | It runs as `python3 -I` (ignores `PYTHON*` variables and user site-packages) and refuses to start if its own files or directory aren't root-owned and non-writable by others. Files are dpkg-tracked (`make agent-verify`) |
| A failing component causing harm | Fail-safe: any error halts the rollout. A crashing extension can't stop the agent. The agent doesn't restart itself on package upgrade (`KillMode=process` keeps a running apt alive), and the package never starts the agent by itself |
| Accountability | Every transition is recorded with an actor (`agent:<node>` or `operator:<user>@<host>`) and a UTC time. Agents log to the journal (`make agent-logs`), and alerts can also go to mail |

**Known limits.**
- Root on any cluster node is already root on every node (shared
  `/etc/pve`, cluster SSH keys). The agent doesn't change that, and it
  doesn't defend against a compromised root.
- With the default SHA256 manifest, local root approves file hashes. For offline Ed25519
  signing, see [the signing procedure](OPERATIONS.md). A failed signature disables extensions
  and blocks rollout verification in signed mode.
- Sign-off, skip and starting an automatic rollout check the Linux audit login against
  `/etc/pve/priv/pve-maint/rollout-operators.json`. When the file is absent, only a root login
  qualifies. An unset login UID is refused. Example policy `{"root":["*"],"alex":["pve-dev1"]}`.
  OPERATOR and SUDO_USER only affect display labels. Root can change policy and the ledger.

## Optional maintenance gates

An administrator can install a separate root-owned
[`maintenance.yml` policy](docs/MAINTENANCE.md) on each rollout agent.
Validate it locally with `pvem maintenance-check`. It supplements the
signed `agent.d` checks. The extension manifest does not cover this local
policy. Script digests are pinned in the policy itself. Never copy the
scripts, kubeconfigs or policy into the rollout ledger.

Kubernetes readiness uses outbound API access from a transient unprivileged
service with a dedicated read-only credential. Custom scripts run in a
network-isolated service. A failed gate halts the rollout. Retrying a failed
post-reboot gate repeats verification against the original policy before
sign-off. A required VM Chat review blocks unattended upgrades on that agent.
Use a private console for interactive reviews.

## Extensions

Extension files go in `/etc/pve-maint/agent.d/*.toml` on each node. The
example pack is `/usr/share/pve-maint/agent.d.examples/10-health.toml.example`.

```toml
[[check]]                       # monitoring; alerts on pass -> fail; optional rollout gate
id = "dns"                      # lowercase a-z0-9_.- ; unique per node
title = "DNS resolution failing"
cmd = "getent hosts deb.debian.org"
interval = 300                  # seconds, >= 30
timeout = 30                    # seconds, 1..3600
sandbox = "readonly"            # strict | readonly | none
network = true                  # default false = no network inside the sandbox
fail_when = "nonzero"           # nonzero | zero | output | match | nomatch (+ pattern)
severity = "high"               # high | med | low | info
signoff = true                  # must pass before a rollout signs this node off
alert = true
scope = "node"                  # node | guest (runs inside every running container)
fix = "check /etc/resolv.conf"

[[collector]]                   # data collection -> /var/lib/pve-maint/agent/collect/<id>.out
id = "zpool-usage"
cmd = "zpool list -H -o name,size,alloc,free,cap,health"
interval = 900
publish = true                  # share the first publish_bytes in the cluster status
format = "text"                 # text | json (validated)

[[task]]                        # maintenance: interval > 0 = scheduled, 0 = on request only
id = "fstrim"
cmd = "fstrim -av"
sandbox = "none"                # needs allow_unsandboxed = true on that node
```

Workflow (from the coordinator):

```bash
make agent-ext-install FILE=my-checks.toml NODES=pve-dev1 APPLY=1   # copy, validate on node, add to manifest
make agent-status                       # see results / failing checks per node
make agent-detail NODE=pve-dev1          # full published status (checks, collectors, tasks)
make task-run NODE=pve-dev1 TASK=fstrim APPLY=1
```

On a node directly:
- `pve-maint-agent validate`: shows what would load and why anything is
  rejected.
- `pve-maint-agent manifest`: approves the current files.

The agent reloads changed extensions on its next tick.

## Install, upgrade, remove

```bash
make deb                                          # build dist/pve-maint_<ver>_all.deb
make agent-deploy NODES=pve-dev1 APPLY=1           # install only (dry run without APPLY)
make agent-deploy NODES=pve-dev1 ENABLE=1 APPLY=1  # install + enable + start
make agent-verify                                 # dpkg --verify + extension validation
make agent-restart NODES=pve-dev1 APPLY=1          # after an upgrade of the package
apt purge pve-maint                               # removal (stops and disables the agent)
```

Recommended order: deploy to **pve-dev1** first and watch `make agent-status`
and `make agent-logs` for a day. Then deploy to pve-prod2 and pve-prod1, and
only then start the first real rollout.

## Testing without touching anything

```bash
pve-maint-agent run --once --simulate --node <name> --config <test agent.toml>
```

`--simulate` makes every change a dry run and fakes reboots by changing a
simulated boot id. The real read-only checks still run: quorum, apt
simulation, node health. With a test `ledger_dir`, a complete multi-node
rollout can be stepped through on one machine (this is how 2.0.0 was tested:
gate, sign-off, rejection, retry, pause, concurrency refusal, tamper
rejection, abort).


## Agent-managed AI templates

Run `pvem ai-setup` for a preview on the current host. Add `NODE=host` to
target another installed host. Repeat with `APPLY=1` to enroll. During
package deployment, `AI_SETUP=1` enrolls the selected hosts and installs
make and curl if missing. Enrollment enables the agent and restarts an
outdated idle agent. Installing the Debian package alone creates no VM.

A fresh host needs a quorate Proxmox cluster, a Linux bridge (default
`vmbr0`), working DHCP, access to Debian and npm downloads, and storage
supporting linked clones. Setup prefers local-lvm then the largest eligible
active pool. Set `STORAGE=`, `VMID=` or `LIMIT=` to override automatic
selection on a new host. It reserves the template and four session IDs by
default, with a concurrency limit of one. Cloud-init uses local storage at
`/var/lib/vz`. Enrollment adds the snippets content type if needed.

The local root-owned file `/etc/pve-maint/ai-managed.json` pins the node,
storage, IDs, network and image resources. The agent checks enrollment on
each tick and starts `pve-maint-ai-ensure.service` asynchronously when due.
The worker validates extensions, checks for active sessions, quorum and
rollouts, and uses the host's image lock. It builds a missing image from
the checked Debian download, initializes the read-only API token when
missing and verifies a new image in a disposable VM. Existing healthy
templates are reused. Automatic setup does not upgrade or replace them.
Use `pvem ai-image NODE=host` to review a deliberate rebuild.

Check `pvem ai-hosts`, `pvem ai-status NODE=host` or
`journalctl -u pve-maint-ai-ensure.service` on the host. Normal checks run
every five minutes. Busy hosts retry after one minute, failures after
30 minutes. If an interrupted build leaves a VM, a conflicting firewall
file or missing SSH keys, inspect the host before retrying. PVEM leaves
conflicting resources in place. Run setup again to refresh enrollment
after reviewing a configuration change.

Use `pvem ai-setup NODE=host ENABLE=0 APPLY=1` to disable future automatic
runs. The current job can finish. This preserves the agent, templates,
profiles and vault. Subscription sign-in and API key entry remain interactive.
