# Extending pve-maint

For agent checks, desktop capabilities, or a reviewed operation in Crescendo Workspaces, start with [Extending the Proxmox integration](docs/crescendo/extending.md). Local targets and audit checks stay local unless a separate capability is explicitly reviewed.

For required checks around upgrades and reboots, use the separate
[maintenance policy](docs/MAINTENANCE.md). This root-owned YAML file can
require Kubernetes readiness, reviewed scripts or a VM Chat review.
The drop-in switches below do not override maintenance gates.

The core (`pve_maint.py` + `Makefile`) stays generic. It knows nothing about
what is installed on the machines. Anything site-specific goes into
**drop-in files**, so the core can be upgraded without merge conflicts, and
any extension can be switched off on its own or all at once (`NOEXT=1` /
`--no-extensions`).

There are two kinds of extension:

| You want... | Add a... | File type |
|---|---|---|
| a new maintenance command (`make something`) | target | `targets.d/*.mk` |
| a new audit finding or log classification | check / log pattern | `checks.d/*.toml` or the config file |

## Where drop-ins are loaded from

Drop-ins load in this order. Inside each folder, files load sorted by name
(use `10-`, `50-`, `90-` prefixes).

| Layer | Targets | Checks / log patterns | Use for |
|---|---|---|---|
| 1. Shipped with the tool | `<project>/targets.d/*.mk` | `<project>/checks.d/*.toml` | generic, reviewed extensions |
| 2. Site | `/etc/pve-maint/targets.d/*.mk` | `/etc/pve-maint/config.toml`, then `/etc/pve-maint/checks.d/*.toml` | this cluster's policy |
| 3. Per-user section | - | `[users.<name>]` in `/etc/pve-maint/config.toml` | per-operator policy |
| 4. Operator's own | `~<user>/.config/pve-maint/targets.d/*.mk` | `~<user>/.config/pve-maint/config.toml`, then `checks.d/*.toml` | personal helpers |

`<user>` is `OPERATOR=` / `--user`, otherwise `$SUDO_USER`, otherwise the login user.

To see what is loaded:

```bash
make extensions            # target files, active checks/patterns + where each came from
./pve_maint.py config      # same for checks/patterns, plus all settings
```

Files named `*.example` are never loaded. Copy or rename one to turn it on.

## Adding a make target

Create e.g. `/etc/pve-maint/targets.d/60-site.mk`:

```make
##@ Site (extension)
site-ntp-peers: ## show chrony sources on every node (read-only)
> $(RUN) 'chronyc sources'

site-restart-netbird: ## restart netbird on NODES= (change: APPLY=1)
> $(NCHG) 'systemctl restart netbird'$(DONE)

site-ct-df: ## disk usage inside a container: VMID=n
> $(call need,VMID)
> $(PM) exec $(ONE) --vmid $(VMID) --in-guest --cmd 'df -h /'
```

Rules:
- Recipe lines start with `>`, not a TAB, because the library sets `.RECIPEPREFIX`.
- `## text` after the target name puts it in `make help`. `##@ Heading`
  starts a new section.
- Prefix target names (`site-`, `hw-`, your team) so they don't collide with
  core targets. `make extensions` warns about duplicates; if one occurs, the
  last definition wins.
- Read-only targets use `RUN` or `GRUN`. Anything that changes state **must**
  use `NCHG` or `CHG` and end with `$(DONE)`. That's how it gets the
  dry-run-unless-`APPLY=1` behaviour and the per-user log trail.

Helper API (stable):

| Helper | Runs | On |
|---|---|---|
| `$(RUN) '<cmd>'` | read-only | every selected node (`NODES=`, `EXCLUDE=`) |
| `$(NCHG) '<cmd>'$(DONE)` | change (dry run unless `APPLY=1`) | every selected node |
| `$(GRUN) '<cmd>'` | read-only | the node owning `VMID=` (`{vmid}`, `{tool}` = pct/qm substituted) |
| `$(CHG) '<cmd>'$(DONE)` | change | the node owning `VMID=` |
| `$(PM) <subcommand> $(SEL)` | any pve_maint.py command | selected nodes |
| `$(call need,VAR)` | stop unless `VAR=` was given | - |
| `$(SEL)` / `$(ONE)` | node selection + operator + log dir flags / operator + log dir only | - |

Inside `'...'` a `$` that should reach the remote shell is written `$$`
(make syntax). Commands typed in `CMD=` on the command line are passed
verbatim.

## Adding an audit check

Create `/etc/pve-maint/checks.d/60-site.toml`:

```toml
[[checks]]
id = "zfs-arc-limit"
title = "ZFS ARC size not limited"
scope = "node"                       # node | guest | cluster
cmd = "cat /etc/modprobe.d/zfs.conf 2>/dev/null"
fail_when = "nomatch"                # nonzero | zero | output | match | nomatch
pattern = "zfs_arc_max"
severity = "low"                     # high | med | low | info
fix = "echo 'options zfs zfs_arc_max=<bytes>' > /etc/modprobe.d/zfs.conf; update-initramfs -u"
```

| `fail_when` | The finding is reported when... |
|---|---|
| `nonzero` (default) | the command exits non-zero |
| `zero` | the command exits zero (e.g. "this bad thing exists") |
| `output` | the command prints anything (e.g. a list of offenders) |
| `match` / `nomatch` | stdout does / doesn't match `pattern` |

- `scope = "node"` runs on every reachable node. `"guest"` runs inside every
  running container (with `sh`). `"cluster"` runs once on the node running
  the tool.
- To override a check, define the same `id` in a later layer. To switch it
  off, add `enabled = false`.
- **Checks run as root on production.** Keep them read-only and quick
  (`timeout`, default 60s). Review check files the way you review code.

## Adding a log pattern

```toml
[[log_patterns]]
id = "nic-tx-timeout"
regex = "NETDEV WATCHDOG|transmit queue \\d+ timed out"
title = "NIC transmit timeouts"
severity = "high"
fix = "Check NIC firmware/driver, cable and switch port"
```

Custom patterns are checked **before** the built-in ones, so they can also
re-classify lines the core already knows. Once any custom pattern exists, the
journal pre-filter is turned off, so your regex sees every warning-level line.

## Extending the core itself

If a change makes sense for every cluster, add it to `pve_maint.py`:

- `LOG_PATTERNS`: a built-in log classification.
- `AUDIT_PROBE` + `audit_node()`: a built-in node check.
- `audit_cluster()`: a cluster-level check.
- A new subcommand: a `cmd_<name>()` function, the `choices` list in
  `parse_args`, and the dispatch in `main()`.

Afterwards run `make check`. Bump `VERSION`.

## Safety switches

- `make <target> NOEXT=1` / `pve_maint.py --no-extensions`: core behaviour only.
- Every run (core or extension) is logged to `LOG_DIR` as
  `<command>-<timestamp>-<user>.log`.


## Documenting your targets (pvem docs)

A target you add in `targets.d/*.mk` shows up in `pvem` straight away:
- its **section** comes from a `##@ Section name` line in your file;
- its **one-line summary** comes from the `## ` text after the target name;
- its **required parameters** come from `$(call need,VAR)`;
- its **risk badge** is worked out from the recipe:
  - `[change]` if it uses `$(DRY)`, `$(NCHG)`/`$(CHG)` or `APPLY`;
  - `[DESTRUCTIVE]` if it stops with `$(error ...)` unless `YES=1`;
  - `[as-typed]` if it runs `$$CMD`.

Targets without a `## ` summary are treated as internal and hidden.

For a full page, add `/etc/pve-maint/docs.d/50-site.toml` (or `~/.config/pve-maint/docs.d/`):

```toml
[targets.hw-smart]
details  = "Reads SMART health of every disk on the selected nodes."
examples = ["pvem hw-smart NODES=pve-prod1"]
notes    = ["Needs smartmontools on the node."]
see_also = ["disks"]
params   = { NODES = "nodes whose disks to read" }
confirm  = "optional: a question the interactive shell asks before running"
```

Later files override earlier ones field by field, so you can also extend the shipped entries.
`pvem doc --check` lists targets and parameters that still lack docs.
