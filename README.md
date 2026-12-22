# pve-maint

Since **PVEM 2.11.0**, Crescendo Workspaces and the VM chat adapter ship in
one `pve-maint` package. [Review the update](#review-and-update-pvem) on the
signing host, then [set up Crescendo](docs/crescendo/built-in.md) on the
chosen worker. Crescendo is off by default. See [OPERATIONS.md](OPERATIONS.md)
and `pvem doc operations` for cluster maintenance.

[Desktop integration plan](docs/crescendo/README.md) · [Proposed read protocol](docs/crescendo/protocol.md) · [Extension guide](docs/crescendo/extending.md) · [Acceptance spec](docs/crescendo/spec.md) · [Rust benchmark](docs/crescendo/rust-pilot.md)

Coordinated maintenance for a Proxmox VE cluster: updates,
rolling quorum-safe reboots, log review and a security-posture audit.
It automates the manual process in [RUNBOOK.md](RUNBOOK.md).

- Python standard library only (PVE 9 ships Python 3.13). Use the combined
  package or a complete checkout so the maintenance modules are available.
- Run it **as root on any cluster node**, or on a **standalone node** (a
  Proxmox host that isn't in a cluster). Nodes are discovered from
  `/etc/pve/.members`, so renames (e.g. `pve2` -> `pve-dev1`) and new nodes
  need no changes. See
  [Standalone nodes and clusters without quorum](#standalone-nodes-and-clusters-without-quorum).
- SSH between nodes uses the cluster's own host keys
  (`/etc/pve/nodes/<node>/ssh_known_hosts` + `HostKeyAlias`), with strict
  host-key checking.
- Every run writes a log named `<command>-<timestamp>-<user>.log` to `log_dir`
  (default `/var/log/pve-maint`). Reports are written as markdown and JSON.

## Optional upgrade and reboot checks

Start from [maintenance.example.yml](maintenance.example.yml). Install only
the checks you want in `/etc/pve-maint/maintenance.yml` (root, mode `0600`).
Run `pvem maintenance-check` to validate without running a hook. Checks can
run before and after a host upgrade or reboot. A failed check stops progress
to the next step. It cannot undo changes already made.

- [Kubernetes readiness and custom scripts](docs/MAINTENANCE.md) run on the
  coordinator for direct commands, or locally on each configured rollout agent.
- [VM Chat review](docs/MAINTENANCE-REVIEW.md) sends a bounded package summary
  only with console consent. The operator decides whether to proceed.
  Unattended upgrades cannot satisfy this check.

See `pvem help maintenance` for the accepted YAML fields, timeouts, script
digests and recovery. The package installs an example and leaves hooks off.

## Install from a fresh clone

On one root console in a working, quorate Proxmox VE 9 cluster, or on a
single standalone Proxmox VE 9 host, use a trusted checkout. The account cloning the repository needs GitHub access.
Run these commands on the node that will keep the cluster signing key.

```bash
git clone https://github.com/<owner>/pvem.git      # or your fork
cd pvem
python3 -I -B bootstrap.py
python3 -I -B bootstrap.py --apply
```

The first invocation previews every node. The second builds the Debian
package locally, installs the CLI and agent, signs the four standard network
and sandbox checks, enrolls each host and waits for signed, ready agents.
PVEM defaults to root-only rollout sign-off. The private signing key stays
in `/root/.local/share/pve-maint/signing/manifest.key` on the coordinator.
Back it up securely. Never commit or distribute it.

Use `--nodes dev,prod` to restrict installation or choose the default AI
host (first in the list, otherwise the local host). Use `--limit 2` to
allow two sessions on each new host if it has enough memory. The default
is one. Use `--wait 0` to return after enrollment while the agents finish.
Rerun from the original signing host after resolving a prerequisite error.
Conflicting extensions, signing keys or rollout policies require review.
Use `pvem update` for reviewed upgrades of the standard signed installation.

The installer expects working root SSH between members using Proxmox host
keys, Python 3.11+, Debian package sources, a local directory store at
`/var/lib/vz`, bridge `vmbr0`, DHCP and an active LVM-thin, ZFS, RBD or
Btrfs image pool with at least 20 GiB free per new host. Allow sufficient
RAM for a 2 GiB disposable VM per concurrent session. The host and guest
need outbound access for Debian and npm downloads. Configure Proxmox
firewall enforcement and management access for your own network. PVEM
does not change the cluster-wide firewall policy or reproduce another
site's guests, identities, VLANs, storage layout, or credentials.

Keep `https://127.0.0.1:8006` reachable on every node: PVEM's read-only API
token uses it for `pvem ai-verify` and the AI setup health check. If a host
firewall rule limits port 8006 to a mesh VPN interface, for example
`iptables -A INPUT ! -i wt0 -p tcp --dport 8006 -j DROP`, accept loopback
before it with `iptables -I INPUT -i lo -j ACCEPT`.

Once the agents are ready, run `pvem ai-hosts`. Sign in on each host you
want to use, for example on a host named `dev`:

```bash
pvem ai-login codex --node dev
pvem ai codex NODE=dev
```

## Review and update PVEM

Run on the original signing host. The commands below assume root. From
an authorized regular login such as `main`, preview with
`sudo /usr/sbin/pvem update APPLY=0` and review with
`sudo /usr/sbin/pvem update`. Updates require explicit elevation.
Updates come from `main` of the repository named by `PVEM_REPO` (see
`.env.example`; unset means the public repository). `sudo` drops that
variable, so set it in root's login shell if you use a fork. Git needs read
access to it. PVEM uses the dedicated GitHub SSH identity
`/root/.ssh/pvem_github_ed25519` when present and Git HTTPS credentials otherwise.
On a cluster the update needs quorum; a standalone node always has it.

```bash
pvem update APPLY=0
pvem update
```

The first command previews. The second fetches main in a private temporary
directory, leaving existing checkouts untouched. Review the commit, [operator
summary](UPDATE.md), node order, commit subjects and changed files. Type
`d` for the full diff. Type `update` to install the displayed revision.
Enter, EOF or any other response cancels. Noninteractive runs only preview.
Even `APPLY=1 YES=1` cannot skip the operator prompt. Do not approve a
revision you do not trust. Its setup scripts will run as root.

Close active sandbox sessions and finish any rollout first. All nodes need
a live, idle signed agent and standard AI enrollment. Setup keeps the
original signing identity and existing vaults, checks the package, validates
the extensions, and runs AI setup one host at a time, coordinator last.
A failure stops further updates. Fix the reported issue and retry the command.
Successful nodes record their commit in `/var/lib/pve-maint/setup-revision`
and are skipped on retry. A recorded revision must be an ancestor of the
reviewed commit. For a missing revision, review the installation manually
before setting an explicit `PVEM_UPDATE_BASELINE`. For a pre-squash record,
follow [the one-time history migration](docs/ROLLBACK.md#4-updates-after-the-history-was-replaced).
A baseline cannot override a recorded revision. Downgrades are refused.

To confirm an update worked, run `pvem update APPLY=0` again: every node
should show the new version as `current`, followed by `Already up to date.`
Then check `pvem agent-status` and `pvem ai-hosts`.

### Writing the operator summary

Keep `UPDATE.md` at the repository root. Start with `# PVEM X.Y.Z` matching
`VERSION` in `pve_maint.py`. Summarize changes since the last release,
operator actions, service impact and recovery steps in at most 8192 characters.
Update it alongside each change to main. A missing or mismatched summary
blocks installation. The updater also generates the commit list and file
statistics independently of the summary.

## Provision a guest with Terraform and Ansible

PVEM includes an opt-in, local console workflow for **one new VM per
signed release**. Read [the complete setup and recovery guide](docs/PROVISION.md)
or run `pvem help provision`. The update supplies the controller, pinned
module and playbook. A site administrator must provision the tools, provider
mirror, isolated S3 state, signer, limited credentials and stopped template.
No provisioning job runs at install or update time.

For optional [private MinIO or S3 staging](docs/ARTIFACTS.md), run
`pvem help provision stage`. A separate read-only identity fetches a
signed, version-pinned image and model after approval. Template import,
boot and service activation remain manual.

Optionally use [AI draft review](docs/PROVISION.md#optional-ai-assisted-draft-review)
in `pvem ai`. MCP `deployment_read` and `deployment_propose` operate only
on two nonsecret drafts. Every write requires review of the exact path and
diff and a fresh confirmation code at the local console. Signing, applying
and configuring each remain separate operator actions.

1. On the destination node, use a named local login with authorized sudo.
   Run `sudo /usr/sbin/pvem provision plan` to preview a full clone.
2. `sudo /usr/sbin/pvem provision apply` builds a fresh plan. Review the
   placement, resources and digest before confirming. The guest stays stopped.
3. Review boot separately. After boot, independently verify the guest,
   sign the guest settings and run `sudo /usr/sbin/pvem provision configure`.
   Ansible verifies identity and writes a non-root workload environment file.
   Check `sudo /usr/sbin/pvem provision status` before any retry.

The paired Mac remains limited to existing previews and readiness checks.
Provisioning needs no Mac pairing, listener, remote approvals or agent extension.
See the [changelog](CHANGELOG.md) and [operator summary](UPDATE.md).

## Connect Crescendo Workspaces

The update delivers the files across the cluster. Opt in only on the chosen
worker. If a standalone preview is installed, stop for migration review before
updating. Its packages conflict with the bundled files.

**PVEM 2.20.0.** Run `pvem pair` at the private worker console. Choose
**1** to pair with a Crescendo Core or resume a request, **2** for direct
Mac pairing, **3** for Core status or **4** to revoke the Core pairing.

For outbound pairing, follow the [Core setup guide](docs/crescendo/core-pairing.md)
or run `pvem help crescendo core`. Prepare the relay and worker certificates
first. Enter the Core IP or domain and port. On first use, PVEM can save
the Core ID, worker ID and independently verified relay certificate pin.
Keep the console open while both operators review the request and complete
the exchange within ten minutes. Pairing alone grants no resource access.
The outbound exchange opens no listener on the worker.

**Direct Mac pairing.** On a verified Proxmox member,
new setup uses local inventory snapshots. **No PVE API token is needed.**
Capacity depends on complete local storage data.

If 2.13.0 reported `local export failed` after you approved setup, keep
the saved configuration. After updating, retry `pvem enable crescendo`
at the private worker console. Review the address and port before
confirming. Check `pvem crescendo status` and `pvem crescendo logs`.
The [recovery guide](docs/crescendo/built-in.md#6-recover-or-withdraw-access)
explains the export stages. The snapshot reader stays unprivileged.

Upgrading preserves existing 2.11 HTTPS settings and grants. Advanced
HTTPS setup for a separate management VM still requires a verified API
origin, CA and audit token.

Setup configures this worker only. The
[cluster onboarding plan](docs/crescendo/cluster-onboarding.md) proposes
one Mac pairing for several selected nodes.

From a private local console outside SSH, use root or your regular login
such as `main`. Run `pvem help crescendo` for the
[setup prerequisites](docs/crescendo/built-in.md). Crescendo changes
use the site's existing sudo policy for non-root callers. If sudo is
unavailable or denied, have an administrator run the commands as root.
`pvem connections` runs as the caller. Use
`sudo /usr/sbin/pvem connections` for full grant checks
when authorized.

```sh
pvem features
pvem enable crescendo
pvem setup crescendo
pvem connections
pvem crescendo status
```

For a Mac on the same LAN, confirm the detected cluster and node, accept
local snapshots and choose `lan`. Select the worker IP reachable from the
Mac. New setup assigns the restricted `pvem-cw-operator` service account
without asking for a Linux login. Your console login stays separate.
Existing session assignments stay in place. The same
local reader also works over a NetBird route.

Initial enable on an unconfigured worker opens no listener. Confirming setup
activates local reader and session sockets and dedicated restricted SSH on
the approved private address (default TCP 2222). Enabling a previously
configured worker can restore access. Host SSH settings stay unchanged.

A fresh worker shows **Awaiting Mac scope** in the full connection check.
In Workspaces Direct on the Mac, open **Connections → Proxmox → Pair agent**
and choose or create the workspace, environment and stack. Run `pvem pair`
and choose **2** for the configured LAN or NetBird route. The shortcut
`pvem pair --netbird` remains available. The temporary listener uses
TCP 9443. Enter the `CW2-` code on a compatible Mac. Compare all three
identifiers, both grants and the full fingerprint on both screens before
typing `APPROVE` at the worker. Verify inventory and session listing on
the Mac. Verification starts no guest.

Workers with a saved scope keep it, even if both grants are revoked.
Verify existing access on the Mac first. If a new pairing is needed,
these workers use `CW1-` and require the same scope.

Use `pvem crescendo logs` for recent events or `pvem crescendo logs --follow`
to watch during manual testing. Keep the pairing console private. Use
`pvem disable crescendo` to stop access while retaining setup and grants.
For permanent withdrawal, revoke the device grants while enabled.

[Remote agent logs](docs/crescendo/agent-logs.md)
require separate consent for the paired reader. Events are host-wide
and can include older activity from before consent.
See `pvem help crescendo logs`.

## Commands

| Command | Changes anything? | What it does |
|---|---|---|
| `status` | no | Quorum, votes, per-node SSH reachability, kernel vs newest installed, pending updates, failed units, guests (HA marked) |
| `topology` | no | Standalone node, quorate cluster or cluster without quorum, and what pve-maint will and won't do there. Exit 1 when the cluster isn't quorate |
| `logs` | no | Scans `journalctl` (default last 7 days) on every node, classifies known problems (quorum loss, corosync link flaps, NIC down, DNS, disk I/O, OOM, ZFS, backups, auth failures...) and attaches the fix. Writes `logs-<ts>.md/.json` |
| `audit` | no | Security posture: backups, TFA, API tokens, firewall/IPSET coverage, host.fw rules admitting guest IPs, privileged CTs, sshd, fail2ban, NTP, DNS, CPU vulns, rpcbind, pending security updates, pending reboots, cert expiry, plaintext secrets, cross-node drift. Writes `audit-<ts>.md/.json`; exit 1 if any high finding |
| `upgrade` | yes | Per node, one at a time: `apt-get update`, simulate, **refuse if packages would be removed**, `dist-upgrade` (log `/root/host-upgrade-YYYYMMDD.log` on the node), verify nothing pending, no failed units, new kernel registered with `proxmox-boot-tool`. Optional container upgrades (snapshot first) |
| `reboot` | yes | Rolling reboot, one node at a time, **local node last**. See below |
| `run` | yes | `upgrade` -> `logs` -> `audit` -> `reboot` |
| `resume` | yes | Finishes a reboot of the node the script runs on (normally run automatically by `pve-maint-resume.service`) |
| `inventory` | no | Lists software **apt doesn't manage**, so `upgrade` never updates it: executables in `/usr/local` and `/opt/*` that no package owns, `/opt` directories, pip and npm global installs, container runtimes. Covers nodes and running containers. Files are looked up in the dpkg database and **never executed**. The results also appear in `audit` |
| `exec` | only with `--change` | Runs an operator-supplied `--cmd` on the selected nodes, on the node that owns `--vmid`, or inside a guest (`--in-guest`). `--change` makes it respect `--dry-run`. Used by the make library |
| `rollout` | yes | Agent-driven rollout: `start`, `status`, `signoff`, `reject`, `retry`, `skip`, `pause`, `resume`, `abort` (see [AGENT.md](AGENT.md)) |
| `agents` | `task` / `install-ext` only | Heartbeat, version, failing checks and rollout state of every node's agent. `detail <node>`, `task <node> --task id`, `install-ext --file x.toml` |
| `deploy` | yes | Copies the `pve-maint` .deb to nodes, checks its checksum, installs it, then `dpkg --verify`; `--enable` also starts the agent |
| `netbird` | `upgrade` / `mode` / `restore` only | NetBird version, connection, encryption mode, handshake ages and memory per node. `upgrade <node> --to V`, `mode <node> --encryption E`. See [NetBird on the nodes](#netbird-on-the-nodes) |
| `config` | no | Prints effective settings, active extension checks and log patterns, and the source of each |

## Make command library

`make help` lists every target, grouped into: overview, health and logs,
security, updates, reboots, guests, node maintenance, backups (read-only),
ad hoc and setup.

- Read-only targets run immediately.
- **Targets that change anything are a dry run unless `APPLY=1`.** The
  script's own prompts still ask unless `YES=1`. `rollback` always needs
  `APPLY=1 YES=1`.
- Targets take parameters (`NODES=`, `EXCLUDE=`, `NODE=`, `VMID=`, `NAME=`,
  `TARGET=`, `CMD=`, `SINCE=`, `OPERATOR=`, `ARGS=`) and never hard-code
  nodes, guests or installed software.

```bash
make status                         make pending
make audit && make report           make upgrade                 # dry run
make inventory                      make upgrade APPLY=1         # for real (asks first)
make links errors failed            make reboot-node NODE=pve-dev1 APPLY=1
make exec CMD='zpool list'          make snapshot VMID=100 NAME=before-x APPLY=1
make guest-exec VMID=100 CMD='df -h'   make window NODES=pve-dev1 APPLY=1 YES=1
```

GNU make is installed on pve-prod1 (run the library from there). Without make, every target is a
one-line `pve_maint.py` call (see the Makefile), so nothing depends on make.

## NetBird on the nodes

See, upgrade and change the encryption of NetBird on the Proxmox hosts.

```bash
pvem netbird                                    # every node, changes nothing
pvem netbird NODES=pve-dev1

pvem netbird-upgrade NODE=pve-dev1 VERSION=0.85.2            # preview
pvem netbird-upgrade NODE=pve-dev1 VERSION=0.85.2 APPLY=1    # asks, then upgrades

pvem netbird-mode NODE=pve-dev1 ENCRYPTION=rosenpass-off APPLY=1
pvem netbird-mode NODE=pve-dev1 ENCRYPTION=mlkem-permissive APPLY=1
pvem netbird-mode NODE=pve-dev1 ENCRYPTION=mlkem-strict PEERS=pve-prod1,laptop APPLY=1
```

`pvem netbird` prints the version, the connection, the encryption mode, the
daemon's memory, and for each peer the age of its last handshake. A handshake
older than three minutes is marked: NetBird can say Connected while no traffic
passes.

**How a change runs.** One node at a time. PVEM prints the plan and you type the
node's name to confirm. `YES=1` does not skip that. The change then runs on the
node as the systemd unit `pve-maint-netbird`, so it goes on if your connection
drops. It saves the NetBird profile, and for an upgrade it first downloads the
installed package too. The node's NetBird is cut for up to a minute. Afterwards
the checked peers must answer through the tunnel for six minutes, which spans
several key renewals. If one goes silent, if the job is killed or if the node
reboots halfway, the node puts the old settings and package back. The result
stays visible in `pvem netbird`.

If the node cannot put everything back, for example because another package job
holds the lock for more than ten minutes, `pvem netbird` says so. The node tries
again at its next boot, or now with `pvem netbird-restore NODE=x APPLY=1`. New
changes are refused until then.

**Which peers are checked.** Every peer that answers a ping before the change.
Use `PEERS=` to name the ones that matter, or to fix a node where none answers
now. For a peer that blocks ping, add a TCP
port that is open there: `PEERS=laptop:22`.

**Refused unless you accept it:**

| Refused when | Accept with |
|---|---|
| A login or web console reaches the node through NetBird. The change cuts it. Use the LAN address or the local console | `ALLOW=netbird-session` |
| The node has k3s. A NetBird restart can add firewall rules that crash it | `ALLOW=k3s` |
| ML-KEM is turned on, and the loaded firewall rules do not show for certain that UDP 51833 is accepted on the NetBird interface | `ALLOW=mlkem-port` |
| Strict mode, and a peer is not shown to run ML-KEM. The peers are named. Without `PEERS=` this counts every peer, offline ones too | `ALLOW=unprotected-peers` |

These are always refused: ML-KEM on NetBird older than 0.85.0, ML-KEM while the
node's firewall drops UDP 51833 on the NetBird interface, a downgrade, an
upgrade that touches other packages, a package that could not be put back, a
signed-out node, and a change during a rollout or while another node's NetBird
change runs.

**Moving from Rosenpass to ML-KEM:**

1. Upgrade every node and device to 0.85.0 or later.
2. Set each one to `mlkem-permissive`. Peers without ML-KEM keep working.
   This also clears the saved Rosenpass setting.
3. Check `pvem netbird`. Every peer should show `post-quantum: yes`.
4. Only then use `mlkem-strict`, if you want it.

ML-KEM renews its keys over UDP port 51833 on the NetBird interface, about every
two minutes. When both ends run ML-KEM, NetBird passes no traffic without a key,
in permissive mode too. NetBird opens the port in its own rules only. The Proxmox
firewall drops incoming traffic by default once it is on, so the host may need
`IN ACCEPT -i wt0 -p udp -dport 51833`. PVEM reads the rules loaded on the node
you change. Some cannot be read in full, such as Proxmox's connection tracking
rules. PVEM then says so and leaves the decision to you. It cannot check the
firewall of the other end.

If a peer goes silent after Rosenpass is turned off, that peer may still run
Rosenpass or hold a stale key. The node restores itself. Change the peer or
restart its NetBird, or leave it out of the check with `PEERS=`, and try again.
A strict Rosenpass peer cannot talk to a node without Rosenpass.

Limits: PVEM cannot see a peer's NetBird version. A mode forced by the NetBird
account or the daemon's environment wins over the one you choose here. The check
notices that and the node goes back. `pvem upgrade` also upgrades NetBird when a
newer package is available, without these checks. To prevent that, run
`apt-mark hold netbird` on the node, and `apt-mark unhold netbird` before
`pvem netbird-upgrade`. See also the
[NetBird guide](https://docs.netbird.io/client/post-quantum-cryptography).

## Agent and coordinated rollouts

Each node can run `pve-maint-agent`, installed from the `pve-maint` .deb. It:
- upgrades and reboots its node **only when the previous node has signed off**;
- runs sandboxed, manifest-verified extension checks, collectors and tasks;
- reports a heartbeat.

The agents coordinate only through `/etc/pve/priv` (no network listeners), and
a rollout can't advance without quorum. Architecture, security model and
extension format are in **[AGENT.md](AGENT.md)**.

```bash
make deb && make agent-deploy NODES=pve-dev1 ENABLE=1 APPLY=1
make agent-status
make rollout-start NODES=pve-dev1,pve-prod2,pve-prod1 APPLY=1    # GATE=auto+manual by default
make rollout-status
make rollout-signoff NODE=pve-dev1 APPLY=1
```

## Extending

Site- or operator-specific targets, audit checks and log patterns go into
drop-in files (`targets.d/*.mk`, `checks.d/*.toml`) at project, site
(`/etc/pve-maint`) or operator (`~/.config/pve-maint`) level. The core is
never edited for them. See **[EXTENDING.md](EXTENDING.md)**. Examples ship
inactive as `*.example`. `make extensions` shows what is loaded, and
`NOEXT=1` / `--no-extensions` turns all extensions off.

## Layout

```
pve_maint.py              core engine (stdlib Python)
pve_maint_agent.py        per-node agent (rollouts, checks, collectors, tasks)
packaging/                build-deb.sh, systemd unit, default agent.toml
agent.d.examples/         example agent extensions (*.example = inactive)
dist/                     built .deb packages
AGENT.md                  agent architecture, security model, extension format
Makefile                  command library (generic)
config.example.toml       settings + per-user profiles
targets.d/*.mk            drop-in make targets   (*.example = inactive)
checks.d/*.toml           drop-in audit checks / log patterns
RUNBOOK.md                the manual process
EXTENDING.md              how to add targets, checks, patterns
.env.example              environment variables (copy to .env, never commit it)
pvem_policy.py            feature policies: pvem policy show|check|edit (docs/POLICY.md)
pvem_netbird.py           NetBird status, upgrades and encryption changes with automatic restore
pvem_settings.py          /settings menu in the interactive shell
```

## Standalone nodes and clusters without quorum

pve-maint finds out what kind of setup it runs on. `pve_maint.py topology`
(or `pvem topology`) shows it.

| Setup | How it's detected | What works |
|---|---|---|
| **Standalone node** | `/etc/pve/.members` lists no cluster and no nodes, and there is no `/etc/pve/corosync.conf` or `/etc/corosync/corosync.conf` | Everything, on that one node. It counts as a one-node cluster that is always quorate (pmxcfs runs in local mode and `/etc/pve` is always writable). Setup, updates, agents and one-node rollouts work. `pvecm` isn't used |
| **Quorate cluster** | corosync config present, `pvecm status` says `Quorate: Yes` | Everything, exactly as before |
| **Cluster without quorum** | corosync config present, not quorate (or `pvecm status` fails) | Read-only commands only. See below |

On a standalone node:
- A reboot takes the node's guests down with it. `--guest-action shutdown`
  (default) shuts them down and starts them again after boot; `leave` leaves
  them to PVE's own shutdown. `--guest-action migrate` is refused because there
  is no other node.
- Health checks after a reboot don't expect `corosync`, and there is no HA.
- A cluster node whose membership is briefly empty (early boot, corosync down)
  still has its corosync config, so it is never mistaken for a standalone node.

In a cluster without quorum `/etc/pve` is read-only and guests can't be
migrated. pve-maint then:
- runs `status`, `topology`, `logs`, `audit`, `inventory`, `linkevents`,
  `agents` and `rollout status` as usual (`status` and `audit` flag the lost
  quorum);
- refuses `reboot`, `rollout start|signoff|reject|retry|skip|pause|resume|abort`,
  `agents task`, `deploy --ai-setup` and `bootstrap.py --apply` (and so
  `pvem update`), with a message that says why. Previews (`bootstrap.py`
  without `--apply`, `pvem update APPLY=0`, `--dry-run`) still run and warn;
- refuses `upgrade` unless you pass `--allow-no-quorum`
  (`make upgrade ARGS=--allow-no-quorum APPLY=1`). That upgrades packages only;
  no node is rebooted while quorum is lost;
- runs `exec --change` as typed, with a warning;
- keeps agents waiting: they don't claim a turn or record progress until
  quorum is back.

pve-maint **never** runs `pvecm expected 1` or otherwise lowers expected votes.
That is a manual, last-resort step with a split-brain risk: see
[RUNBOOK.md, Working without quorum](RUNBOOK.md#working-without-quorum).

A two-node cluster without a QDevice has a quorum of 2, so pve-maint never
reboots either node: the other one alone wouldn't be quorate. Add a QDevice
(a third vote) to get rolling reboots on two nodes.

### Rolling reboot safety

For each node:

1. Skip it if no reboot is needed. With `--reboot if-needed`, that means it already runs the newest installed kernel and has no `/run/reboot-required`.
2. Refuse the reboot unless the cluster is quorate **and** the remaining online nodes still form a quorum. By default it also refuses when any other node is offline; `--allow-degraded` relaxes that. A standalone node has no quorum to keep and passes this step.
3. Ask for confirmation, listing the node's guests. `--yes` skips the prompt.
4. Put the node in HA maintenance mode if it has HA-managed guests. Then shut down, migrate or leave its other running guests (`--guest-action`).
5. Reboot, wait for the node to leave and rejoin corosync, then wait until `pve-cluster`, `corosync`, `pvedaemon`, `pveproxy` and `pvestatd` are active and the cluster is quorate (a standalone node runs no `corosync`). It warns if the node didn't boot the expected kernel.
6. Turn HA maintenance off, start the guests that were running, and migrate guests back if they were moved. Wait `settle_seconds`, then go to the next node.
7. If any node fails, stop. The remaining nodes are left untouched.

The node running the script reboots last. Its saved state goes in
`/var/lib/pve-maint/reboot-<node>.json`, and a one-shot
`pve-maint-resume.service` finishes the job after boot.

## Overrides and user profiles

```
pve_maint.py config                        # what would apply to me?
pve_maint.py config --user alice           # ...to alice?
```

Settings are applied in this order, and later ones win:

1. Built-in defaults.
2. The top-level keys in `/etc/pve-maint/config.toml`.
3. The `[users.<name>]` table in that same file.
4. `~<name>/.config/pve-maint/config.toml`.
5. CLI flags.

`<name>` is `--user`, otherwise `$SUDO_USER`, otherwise the login user. See
[config.example.toml](config.example.toml). Profiles are convenience defaults,
not access control.

Common flags:

```
-n/--nodes a,b        only these nodes        -x/--exclude a     skip nodes
--order a,b,c         processing order        --fail-unreachable abort if SSH fails
--dry-run             print every change      -y/--yes           no prompts
--reboot never|if-needed|always               --no-reboot
--guest-action shutdown|migrate|leave         --migrate-target NODE  --no-migrate-back
--include-guests      upgrade containers      --no-guest-snapshot
--allow-removals      permit apt removals     --allow-degraded
--boot-timeout S  --settle S  --guest-shutdown-timeout S  --since "3 days ago"
```

## Typical use

```bash
cd /root/pve-maint
./pve_maint.py status
./pve_maint.py logs && ./pve_maint.py audit           # reports in /var/log/pve-maint
./pve_maint.py upgrade --dry-run                      # see what would change
./pve_maint.py upgrade                                # prompts once
./pve_maint.py reboot --dry-run                       # see order + guest handling
./pve_maint.py reboot -n pve-dev1                      # test on dev first
./pve_maint.py reboot                                 # pve-prod2, then pve-prod1 (local, last)
./pve_maint.py run --order pve-dev1,pve-prod2 --include-guests   # full window
```

### Notes for your cluster

- Guests on a node's local storage can't be live-migrated, so use the default
  `--guest-action shutdown`. Expect a short outage of anything they serve (for
  example a DNS container) while that node reboots.
- Containers with a host-mounted data directory can't be snapshotted. With
  `--include-guests` they are skipped unless you pass `--no-guest-snapshot`.
  Make sure a vzdump backup exists first.
- Run the script from a prod node so the dev node is never the coordinator.

## Running targets from any directory: `pvem`

Plain `make` reads only `./Makefile`, so `make agent-status` works only inside
`/root/pve-maint`. The package (2.1.2+) installs `pvem`, which runs the
packaged Makefile (`/usr/share/pve-maint/Makefile`) from any directory:

```bash
pvem                    # list targets
pvem agent-status       # same as `make agent-status` in /root/pve-maint
pvem rollout-status
```

`pvem` needs GNU make on that node. Without it, `pvem` says so and exits 127.
Call the tool directly instead (`pve-maint agents`, `pve-maint rollout status`),
or install make there.

See **SECRETS.md** for where secrets belong and the `pvem secret-*` targets.


## AI sandbox (`pvem ai`)

Run **`pvem ai`** or **`pvem herdr`** from the PVEM operator terminal.
The [Herdr console](docs/HERDR.md) runs inside a single disposable VM
with Claude Code, Codex or both. No Mac is required.

```sh
pvem ai both --project homelab
```

Choose one enrolled node with a free slot and the selected sign-ins.
The agents share a work directory and have separate private homes.
PVEM keeps encrypted project checkpoints on the operator host. Review and
approve a saved revision to inject it into the new VM. Ctrl-b then q
returns to the host prompt to reconnect or destroy the sandbox.

### Reviewed sandbox requests

During a chat, press **Ctrl-]** on the operator terminal to review proposed
file transfers, VM or OCI image builds, and encrypted project handoffs
between Claude and Codex. Each step requires fresh operator consent.
Use the same project and operator login. PVEM seals the latest approved
summary on the operator host.
The next sandbox can request it over MCP without importing or exporting files.
See [setup, scanning limits and Herdr handoff](docs/EXCHANGE.md) or run
`pvem help ai-exchange` before the first request.

### Subscription sign-in

Run `pvem ai-login` in a terminal, choose Claude Code or Codex, and confirm the host.
Open the link on your phone or computer. For Claude, paste the code back into
the terminal. For Codex, enter the displayed code in your browser.

```bash
pvem ai-login                          # choose a tool and confirm
pvem ai-login claude --dry-run         # preview without a VM or prompts
pvem ai-login codex --node pve-prod2   # use a specific host
pvem ai-login claude --apply           # skip the confirmation
```

`-y`, `--yes` and `--apply` skip only the PVEM confirmation. You still sign in
through the provider. On success, PVEM replaces that tool’s login in the
selected host’s vault and uses the subscription for future sessions.
Without a terminal the command previews by default.

`TOOL=`, `NODE=`, `APPLY=0` (preview) and `APPLY=1` (skip confirmation) still
work. The Make target `make ai-login` still previews unless you add `APPLY=1`.

## Feature policies (`pvem policy`)

A feature policy says what operators, config files and remote requests may choose, and can lock a
value. The first settings cover the AI sandbox: `ai_sandbox.permission_mode` (`manual`, the default,
or `bypass`) and `ai_sandbox.tools`. Without a policy file nothing changes.

```bash
pvem policy                     # effective policy and where each value comes from
pvem policy edit                # cluster policy in $EDITOR (nano by default); installed only if valid
pvem policy edit --node         # this node's layer, which can only narrow the cluster policy
pvem ai MODE=bypass             # only where the policy allows it
pvem shell, then /settings      # menu: config and policy with sources and locks, change values within policy
```

```toml
# /etc/pve/priv/pve-maint/policy.toml
version = 1

[ai_sandbox.permission_mode]
value = "manual"
locked = true
reason = "site rule: AI tools ask before every command"
```

A locked value wins over config files, `MODE=` and Crescendo requests; anything outside the policy is
refused before a VM is created. Bypass applies only inside the throw-away VM: cluster changes always
need your yes. Design, precedence, audit and the plan for signed cloud policies: [docs/POLICY.md](docs/POLICY.md).

## Automatic AI sandbox setup (2.8.0+)

On an installed node, run `pvem ai-setup` to preview, then
`pvem ai-setup APPLY=1`. Use `NODE=host` to enroll another node with
2.8 installed. From the dashboard press **5**, select the host and press **e**.

To install and enroll a fresh node directly from the source tree, run

```bash
make deb
make agent-deploy NODES=pve-dev1 AI_SETUP=1
make agent-deploy NODES=pve-dev1 AI_SETUP=1 APPLY=1
pvem ai-hosts
```

The agent checks the image in a background service, builds it if missing
and verifies it in a disposable clone. Wait for the **AGENT** column to
show **ready**. Sign in once per host with `pvem ai-login codex --node pve-dev1`.
Use `pvem ai codex NODE=pve-dev1` to launch.

For prerequisites, retry behavior and disabling automatic setup, see
[Agent-managed AI templates](AGENT.md#agent-managed-ai-templates).

## One API key and a recommended host (2.9.0+)

Run these from an interactive terminal on any updated operator node.

```bash
pvem ai-key NAME=anthropic
pvem ai
```

Review the enrolled hosts, confirm, then paste the key at the hidden prompt.
Each available host encrypts and verifies its own copy, replaces any previous
key for that provider and switches the tool to API key mode. This gives each
of those hosts access to the key. Use `NODE=pve-dev1` to limit storage to one
host. Use `APPLY=0` for a preview. A partial update returns an error and lists
retry commands. Successful writes remain in place. Repeat for new hosts.
For Codex use `NAME=openai` and `pvem ai codex`. Subscription logins stay local.

The launch prompt lists hosts with a ready template and free capacity.
PVEM prefers hosts with a stored credential for the selected tool. It checks
storage and RAM, prefers complete metrics, then averages slot utilization,
CPU load and projected RAM utilization. The configured default breaks ties.
Press Enter to accept, type an available host name or number, or press **q**
to cancel. No VM starts until you choose. Use `NODE=host` to launch directly.

## Multiple sandbox hosts (2.7.0+)

Run `pvem ai-hosts` or press **5** in the dashboard. Choose a host and press
**l** to sign in, **Enter** for Herdr, **b** for both agents, **x** for Codex, **c** for Claude, **s** for
status or **v** to verify the template. Subscription sign-in is per host.

```bash
pvem ai-hosts
pvem ai-login codex --node pve-prod2
pvem ai codex NODE=pve-prod2
pvem ai-status NODE=pve-prod2
```

For status and subscription login, omitting NODE uses the configured default. Separate
terminals can start sessions up to each host's limit. Every session holds a
lock on its host and releases it at exit. Sign-ins, verification and shells
share that capacity. A concurrent token refresh cannot overwrite a newer
vault entry. If a provider revokes shared sign-ins, sign in again after
closing the sessions.

For manual control of a new host, preview both steps below and repeat each with `APPLY=1` after
review. Reserve unused consecutive IDs and choose storage that supports
linked clones. These examples use template 211 and reserve IDs 212–215.

```bash
pvem ai-host NODE=pve-prod2 VMID=211 STORAGE=local-lvm LIMIT=2
pvem ai-image NODE=pve-prod2
```

Profiles are stored in `/etc/pve/pve-maint-ai-host-<node>.json`. Each host
has its own template and vault. Update the PVEM package on all operator
hosts before using NODE, since older CLI versions may ignore the selection.

## Interactive dashboard (2.6.0+)

Run `pvem` in a terminal to open the dashboard. The overview refreshes every
five seconds from published cluster data. Browsing runs no maintenance actions.

| Key | View | What you can do |
| --- | --- | --- |
| 1 | Overview | Inspect quorum, rollout progress, heartbeats, signed manifests and check results. Select a node and press Enter for details, `l` for logs or `v` to verify. |
| 2 | Commands | Search targets and extensions, check scope and risk, then enter parameters. Change targets keep their dry run and approval prompts. |
| 3 | MCP tools | Read the API, chart metrics, investigate incidents or review backup and VM requests through the operator bridge. No AI chat is required. |
| 4 | Guides | Read built-in topics and parameter references. |
| 5 | AI hosts | Choose a sandbox host, sign in and open a session. |

Use Tab to switch views, `/` to filter, Enter to finish filtering and Enter
again to open. Press `?` for documentation or a tool schema, `Esc` to go back,
`:` for one command and `q` to exit. On Overview try `e` for agent commands
or `m` for a metric chart. Selecting a node only scopes its detail, log and
verification shortcuts. Check the scope in other command prompts.

```bash
pvem dashboard --once     # plain snapshot and catalog for pipes and logs
pvem doc dashboard        # keyboard shortcuts and a CPU history example
pvem shell                # original prompt with history and completion
```

Bare `pvem` still lists targets when piped. The full screen needs a terminal
of at least 58 columns and 18 rows. Set `NO_COLOR=1` for monochrome.

## Interactive prompt and built-in docs

In `pvem shell`, use `/dashboard` to open the dashboard and `q` to return.

```
› reboot-node                  asks for NODE (shows the choices), dry run, then "Apply?"
› ? rollback                   full docs for a target
› /set NODES=pve-prod2,pve-dev1  session default
› !uptime                      run a command on the selected nodes, after confirmation
```

- **Tab completion:** target names, `PARAM=` for the target you're typing, node names, VM IDs, file paths.
- **History:** Up/Down and Ctrl-R, kept in `~/.local/state/pve-maint/pvem_history`.
- **Changes always run as a dry run first**, then the shell asks. Destructive targets (`rollback`, `secret-retire`) make you type the target's name.
- **Badges** show what each target does: `[read]`, `[change]`, `[DESTRUCTIVE]`, `[as-typed]`. They're worked out from the Makefile, so drop-in targets get them too.

Docs, without the shell (they work even where make isn't installed):

```bash
pvem doc                  # index: topics + targets by section
pvem doc reboot-node      # one target: usage, parameters, safety, examples, what it runs
pvem doc NODES            # one parameter, and which targets use it
pvem doc safety           # topics: start, safety, shell, secrets, agent, runbook, ...
pvem search snapshot      # find targets
pvem help reboot-node     # same as pvem doc reboot-node
pvem doc --check          # every target and parameter documented? (part of `make check`)
```

Docs live in `docs.d/*.toml` (installed to `/usr/share/pve-maint/docs.d`). Add your own in
`/etc/pve-maint/docs.d/` or `~/.config/pve-maint/docs.d/`; see `pvem doc extending-docs`.
