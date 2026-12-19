# Keeping the node agent small: runners on the worker, operators with roles

Status: design proposal, 19 December 2026. Nothing in pvem changes until this is agreed. Builds on
[POLICY.md](POLICY.md) and the existing [Crescendo automation design](crescendo/automation.md),
which already names a separate management VM as the default home for Terraform and Ansible.

## Decisions to confirm

1. **The node agent stays small.** On each Proxmox node, root runs only maintenance, health checks,
   policy enforcement and a narrow, fixed-operation interface. No Terraform, Ansible or AWX code
   runs on a node.
2. **Runners move to the Crescendo worker VM.** The Terraform planner, the Ansible runner and the
   AWX reader run there under their own service users (`pvem-planner`, `pvem-ansible`, `pvem-awx`)
   with their own credentials. The node package stops shipping them.
3. **The CLI stays the same.** You keep running `pvem ...` as root on a node. When a command needs
   a runner, root hands a typed job to the worker and shows the receipt. Root never runs Terraform or
   Ansible itself and never holds runner credentials.
4. **One agent install per node, one worker per site.** Several people share them. Each operator
   has their own identity (Linux login on the node, a device grant in Crescendo), their own config
   profile and a role in the policy: `admin`, `operator` or `read_only`.
5. **Root is break-glass.** A direct root login can do anything, as today, and every such action is
   recorded as break-glass. Operators who use `sudo` are held to their role through their audit
   login.
6. **A `[crescendo]` policy section** lists which remote actions a node accepts at all. A remote
   request outside it is refused, like any request outside policy.

## Where things are today

Facts from the current `main`, not plans:

| Piece | Where it runs | Notes |
|---|---|---|
| Maintenance agent `pve_maint_agent.py` | every node, root | rollouts, checks, collectors, tasks; coordinates through pmxcfs |
| CLI `pvem`, `pve_maint.py` | any node, root | SSH between nodes with the cluster's host keys |
| AI sandbox | its own throw-away VM per chat | reached from the node through the guest agent and a forced SSH command |
| Crescendo built-ins (logs, local export, SSH bridge for pairing) | node | opt-in, separate units |
| Terraform planner, Ansible runner, AWX reader, clone executor | **shipped on every node** | the `pve-maint` package embeds the Workspaces preview, so `systemd-sysusers` creates `pvem-planner`, `pvem-ansible`, `pvem-awx`, `pvem-provision` on each node. Nothing starts on install; an operator enables the sockets |
| Separate `pvem-workspaces` package | a management VM | conflicts with `pve-maint`, so it can't share a host with the node package |

The runners are already well isolated (separate users, socket activation, `ProtectSystem=strict`,
`NoNewPrivileges`, `LoadCredential`). The issue is where they can run: enabled on a node, a
Terraform or Ansible bug runs next to the hypervisor, and the node holds guest SSH keys and
provider credentials it doesn't need.

## Target layout

```
 Proxmox node (each)                      Crescendo worker VM (one per site)        Sandbox VM (per chat)
 ─────────────────────                    ──────────────────────────────────        ─────────────────────
 root: pve-maint agent                    pvem-bridge     paired devices in         ai user: Claude/Codex
       maintenance, health, policy        coordinator     journal, job grants       only the pvem MCP
 root: pvem CLI ──── typed job ─────────▶ pvem-planner    terraform plan only
       (same commands)  ◀── receipt ───── pvem-ansible    fixed readiness check
 pvem-local / exporter: filtered reads    pvem-awx        read one AWX job
 vm-chat site supervisor (needs qm)       pvem-provision  scoped clone via API
```

### On the node (root-level attack surface, kept minimal)

- The maintenance agent, unchanged.
- Policy enforcement (`pvem_policy.py`), unchanged.
- The narrow interface the worker may use:
  - **reads** through the existing filtered local exporter and log sharing, never the raw ledger;
  - **fixed operations** that already exist as typed requests (snapshot, logs). Each is checked
    against local policy on the node, never trusted because the worker sent it.
- The paired text chat supervisor stays on the sandbox node, because it creates VMs with `qm`.

### On the worker (no hypervisor access beyond scoped API tokens)

- The SSH bridge, coordinator and journal that are in the Workspaces package today.
- `pvem-planner`: Terraform plan with a read-only provider token. Signed releases, serials and
  `releases.db` move with it.
- `pvem-ansible`: the fixed guest-readiness playbook, with the guest key in `LoadCredential`.
- `pvem-awx`: reads one AWX job with a pinned CA.
- `pvem-provision`: the clone executor with its own scoped PVE token (already designed to live on a
  management VM).

A runner bug or a bad playbook on the worker can reach what that runner's credential allows, but
not the hypervisor's root. The worker can be rebuilt from its package and backed-up state without
touching any node.

## How root on the CLI hands off a job

You keep typing the same commands as root on a node. Underneath:

1. `pvem` validates the request locally: arguments, then policy (`[crescendo]` and your role).
2. It sends a **typed job** to the worker: method, scope and the IDs it needs. Never a path, command,
   playbook, variable or credential. Transport: SSH from the node with a dedicated key whose
   `authorized_keys` entry on the worker forces the bridge's job command, the same pattern as the
   chat key in the sandbox. Small sites that run the worker on the same host use the existing unix
   socket instead.
3. The worker's coordinator journals the job, the runner does the work under its own user, and a
   **receipt** comes back: stage, outcome, digests, job ID. No raw output, state or keys.
4. `pvem` shows the receipt and records it in the node's audit log next to the policy hash.

What root keeps:

- Sets up the worker (`pvem worker setup` proposed: enrolls the node's job key on the worker).
- Edits policy and config on the node.
- Reads every node log; reads worker logs through the worker's own admin login.
- Stops or resets a runner with fixed control jobs (`stop`, `reset`), never a shell on the worker.

What root no longer does: run `terraform` or `ansible-playbook`, or hold the provider token, guest
key or AWX token.

## Several operators, one agent

**Identity.**

- On a node: the audit login UID (`/proc/self/loginuid`), as rollout sign-off already does. It
  survives `sudo`, so an operator who runs `sudo pvem ...` is still known by name. `SUDO_USER` and
  `--user` stay display labels only.
- From Crescendo: the named operator in the paired context and the device grant, as today.
- Config: the existing `[users.<name>]` profiles in `/etc/pve-maint/config.toml` and each user's own
  file keep working for defaults.

**Roles (proposed policy section, not implemented):**

```toml
[roles]
admin     = ["alice"]
operator  = ["bob", "ops-automation"]
read_only = ["carol"]
```

| Role | May do |
|---|---|
| `read_only` | status, logs, audits, dashboard, docs, `pvem policy` |
| `operator` | change targets and AI sessions within policy, rollout sign-off where `rollout-operators.json` allows, Crescendo jobs within `[crescendo]` |
| `admin` | operator, plus `pvem policy edit`, config changes, worker setup and enrollment |
| root login | break-glass: anything, recorded as `break-glass` in the audit log and alerted by the agent |

Rules:

- Roles live in the cluster policy layer only. The node layer can't grant a role.
- A login with no role gets `read_only` once a `[roles]` section exists. With no section,
  behaviour stays as today.
- A Crescendo operator name maps to a role the same way. A device grant never adds rights the
  operator's role lacks.
- `rollout-operators.json` keeps working. Later it can move into the policy as a per-node scope for
  the `operator` role.

**Why not one agent per person:** each agent is a root process on the same nodes. Several would race
on the same ledger, each would need its own credentials, and there would be no single audit trail.
One agent with per-person identities gives one ledger, one policy and one log.

**Honest limit:** on a node, root can edit any file. A locked policy stops mistakes and holds
`sudo` operators to their role; it doesn't stop someone who logs in as root. That's acceptable for
your own clusters. For customer sites, operators use Crescendo and `sudo`, and the root login
stays the recorded break-glass account.

## Proposed `[crescendo]` policy section

Reuses the policy model from [POLICY.md](POLICY.md): a set setting narrows, and a request outside it
is refused before anything runs.

```toml
[crescendo.remote_actions]
value = ["fleet.read", "fleet.capacity", "agent.snapshot", "agent.logs",
         "session.start", "terraform.project", "terraform.plan"]

[crescendo.max_grant_hours]
value = 8

[crescendo.runners]
value = "worker"          # worker | node (legacy, for small sites; reported as looser)
```

The method names are the ones the worker accepts today: `fleet.read`, `fleet.capacity`,
`agent.snapshot`, `agent.logs`, the `session.*` methods, `terraform.project`, `terraform.plan`,
`automation.status`, `automation.check`, `clone.propose` and `clone.status`. With no `[crescendo]`
section, every method behaves as today. Grouping (for example `session` for all `session.*`
methods) is an open question.

## Migration from today's layout

Each step can be undone on its own.

1. **Inventory.** On each node, `systemctl list-sockets 'pvem-*'` shows which runner sockets are
   enabled. Nodes with none enabled need nothing but the package change in step 6.
2. **Build the worker.** A Debian VM on the management network, with `pvem-workspaces` installed.
   Firewall: it reaches the PVE API on the nodes and the guests it checks, and nothing else.
3. **Move the inputs.** The signed Terraform project and its signature, the release signer's public
   key, `releases.db` (keep the serials), the guest key, and the AWX CA and token. Then delete them
   from the nodes.
4. **Re-pair.** Pair the Mac with the worker and revoke the node pairings used for runner work.
   Read pairings for logs and snapshots stay on the nodes.
5. **Switch over in a lab first.** Enable the runner sockets on the worker, disable them on the
   nodes, then run one plan and one readiness check. Check the receipts.
6. **Slim the node package.** Stop embedding the planner, runner, AWX reader and clone executor in
   `pve-maint`, and stop creating their users on nodes. The built-in log sharing, local export and
   the paired-chat supervisor stay.
7. **Add the CLI hand-off.** Add the job key, `pvem worker setup` and the receipt display.
8. **Then policy.** Add the `[crescendo]` section, then `[roles]`, each in its own reviewed change.

Rollback: re-enable the sockets on a node and restore the inputs from step 3. The node package from
before step 6 still has the runners.

## Open questions

- One worker per data center, or one per cluster where a data center has several?
- Node-to-worker transport: SSH with a forced job command (proposed), or the worker pulling jobs from
  a queue in pmxcfs so nodes never open a connection?
- Should small sites keep `runners = "node"` permanently, or only during migration?
- Does the clone executor move now with the others, or after its own lab tests?
- How should roles map to Crescendo operators: by name in `[roles]`, or by a role field in the
  paired context?
- Should a break-glass root action raise an agent alert every time, or only for change targets and
  policy edits?
- Where do worker backups go, so `releases.db` serials survive a rebuild?
