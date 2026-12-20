# Maintenance gates

Install a local policy to require extra checks during host package upgrades and rolling reboots. No policy is installed by default. The package ships an inert [example](../maintenance.example.yml) at `/usr/share/pve-maint/maintenance.example.yml`.

## Start with one check

1. Choose the machine that runs the checks. For direct commands this is the coordinator where you run PVEM, even for remote targets. For agent rollouts install a policy separately on each participating node. The rollout ledger never distributes scripts, credentials or configuration.
2. Prepare a private kubeconfig as described below. Save the following file as `/etc/pve-maint/maintenance.yml`, owned by root with mode `0600`.

```yaml
version: 1
hooks:
  - id: cluster-ready
    phase: before_reboot
    type: kubernetes_ready
    kubeconfig: lab.conf
    timeout: 90
```

3. Run `pvem maintenance-check` to validate the file, local references and permissions. It lists the required checks. It runs no hooks and cannot confirm remote health or provider availability.
4. Preview with `pvem reboot-node NODE=lab-01 FORCE=1` or `pvem upgrade NODES=lab-01`. Dry runs list the gates without launching services or VMs. Upgrade previews use the current package lists.
5. Review the preview, then use the usual `APPLY=1` only during an approved window. Remove the policy or move it aside between windows to disable all gates. A missing file means no gates. An empty or invalid file blocks the operation. Never edit the policy or its files mid-window.

## Boundaries

| Phase | When it runs on each selected target |
| --- | --- |
| `before_upgrade` | After apt simulation and removal checks, before installing host packages or upgrading guests |
| `after_upgrade` | After the host upgrade step and any requested guest upgrade attempts |
| `before_reboot` | After quorum and operator checks, before HA maintenance or guest evacuation |
| `after_reboot` | After node health and guest restoration, before proceeding to another node or signing off |

These stages apply to `upgrade`, `upgrade-guests`, `reboot`, `reboot-node`, `window` and the corresponding phases of agent rollouts. A skipped reboot runs neither reboot gate. A host with no packages to install still runs the upgrade checks except VM Chat. The policy does not run during package installation, an ordinary OS boot, `pvem update`, or commands outside these flows. `--no-extensions` and `YES=1` cannot bypass the required checks.

The coordinator validates prerequisites before starting the applicable operation. Each check runs in file order within its phase. Any failure, timeout or declined review stops progression. Earlier changes stay in place. Inspect the node and the operator log in `/var/log/pve-maint` or the agent journal before retrying. Check names and results are logged. Keep IDs public-safe. Hook output is discarded.

For direct reboots, a failed command to leave HA maintenance, start a guest or migrate a guest back stops the operation before the final check. Inspect the actual guest locations and health, especially after a timeout. Local resume retains failed commands for retry and skips completed ones. A remote failure needs investigation on the coordinator. `pvem resume` only handles the local node.

For local reboots, `pve-maint-resume.service` runs the final check after restoring guests. If the policy changed or the gate failed, restore the reviewed file and run `pvem resume` to preview, then `pvem resume APPLY=1` to retry. The coordinator retains local resume state until the check passes. A remote reboot runs its final check on the coordinator. Investigate any failure before opening a new window. Agents check their own policy before signing off. Keep checks repeatable and leave time for them in rollout watchdog budgets.

## Types

### Kubernetes readiness

Use a dedicated, trusted kubeconfig in `/etc/pve-maint/kubeconfigs/` with a single active context, inline trust and credentials, and read-only access to get, list and watch nodes. Avoid executable authentication plugins, references to other files and administrator credentials. The profile must be a root-owned regular file with mode `0600`. Use its basename as `kubeconfig`. Install a root-owned regular `kubectl` executable at `/usr/bin/kubectl` or `/usr/local/bin/kubectl`.

The check passes the profile as a [systemd credential](https://manpages.debian.org/bookworm/systemd/systemd.exec.5.en.html#CREDENTIALS) to an unprivileged transient service. It waits for all nodes returned by the Kubernetes API to report `Ready`. It cannot establish expected cluster size, workload availability, disruption budgets or etcd quorum. Add separate checks for those requirements.

### Custom script

Install a reviewed executable such as the following at `/usr/local/lib/pve-maint/hooks/check-host`. Use ownership `root:root`, mode `0755` and a shebang with an absolute path. It receives the target node name as its first argument and phase as its second. This example checks available disk space **on the coordinator**. Use it in agent rollouts to check each node locally.

```sh
#!/bin/sh
set -eu
free=$(df -Pk / | awk 'NR == 2 { print $4 }')
test "$free" -ge 1048576
```

Run `sha256sum /usr/local/lib/pve-maint/hooks/check-host` and use the actual lowercase digest in your hook. Replace the example value before installing.

```yaml
  - id: free-space
    phase: before_upgrade
    type: script
    script: check-host
    sha256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
    timeout: 15
```

Exit zero to proceed. Scripts run as a temporary unprivileged user in a systemd service with a read-only system, private temporary storage and isolated network. No inline commands, arguments from YAML, prompts or root execution are supported. Scripts must not require secrets, host writes, network access or a terminal. Only install code you trust. Both script and Kubernetes services have a 256 MiB memory limit and a 32-task limit.

### VM Chat review

Use at most one `vm_chat_review` in `before_upgrade`. See [VM Chat review](MAINTENANCE-REVIEW.md) or run `pvem help maintenance review` for provider, template, digest and consent requirements. This is a private-console advisory for host package changes. Automated agent upgrades with a required VM review stop before applying any packages. Use an interactive coordinator for those upgrades.

## File format and permissions

PVEM reads a restricted YAML subset using only Python's standard library. Use UTF-8, `version: 1` then `hooks:`, with two spaces before each dash and four spaces before continuation fields. Use plain ASCII scalar tokens or enclose a token in matching single or double quotes. Comments begin with `#` on their own line or after a space. No tabs, anchors, tags, nested data, flow syntax or multiline strings. Keep the file within 32 KiB and 32 hooks.

Each item needs a unique `id`, `phase`, `type` and the fields for that type. Identifiers and basenames use 1–63 lowercase letters, digits, dots, underscores or hyphens, starting with a letter or digit. `timeout` is 1–600 seconds, default 60 or 300 for VM Chat. Leave time for service startup and cleanup. Unknown or duplicate fields are rejected.

Use root-owned directories without group or other write access. No symlinks or hard-linked files. Private files can also use `0400`. Executables can also use `0555` and their parents must allow traversal. Kubeconfig files and scripts are each limited to 1 MiB. Never commit the live configuration, credentials or private scripts to the public repository.
