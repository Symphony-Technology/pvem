# Feature policies

Status: design, with a first slice implemented (`ai_sandbox`). The cloud part is design only.

pvem already has settings (`/etc/pve-maint/config.toml`, `/etc/pve/pve-maint-ai.toml`, command-line
flags) and several single-purpose policies (`rollout-operators.json`, Crescendo's protected context
files). Settings are convenience defaults: anyone running pvem as root can override them on the
command line. A **feature policy** is different. It says what operators, config files and remote
requests may choose for a feature at all, and it can fix a value so nothing on the node can change
it. Policies are defined on the agent first, so they work offline and on standalone nodes. Later the
same model can be delivered as signed policies for cloud-enabled agents.

## Model

A policy file is TOML with a version and one section per feature. Each setting has:

| key | meaning |
|---|---|
| `value` | the default for this setting |
| `allowed` | what may be chosen (single-choice settings) |
| `locked` | `true` fixes `value`: config files, flags and remote requests cannot change it |
| `reason` | shown to operators when a request is refused (at most 200 characters) |

```toml
version = 1

[ai_sandbox.permission_mode]
value = "manual"
allowed = ["manual", "bypass"]
locked = false
reason = "bypass only for lab work"

[ai_sandbox]
tools = ["claude"]            # short form: a bare value
```

Settings come in two kinds. A **choice** has one value from a fixed domain. A **set** is a subset
of a fixed domain (for example the AI tools that may run).

Unknown sections, settings or keys reject the whole file, the same rule the rollout ledger uses.
Sections reserved for later slices (`[maintenance]`, `[updates]`, `[crescendo]`) are rejected too,
so nobody mistakes a section that isn't enforced yet for one that is.

### Features

Implemented now:

| setting | kind | domain | built-in |
|---|---|---|---|
| `ai_sandbox.permission_mode` | choice | `manual`, `bypass` | `manual`, only `manual` allowed |
| `ai_sandbox.tools` | set | `claude`, `codex` | both |

`manual` is today's behaviour: Claude Code runs in its default mode with bypass and auto modes
disabled; Codex uses approval policy `untrusted`. `bypass` renders Claude Code with
`defaultMode = "bypassPermissions"` (auto mode stays disabled) and Codex with approval policy
`never`. Codex keeps its `read-only`/`workspace-write` sandbox modes in both.

The permission mode is about the AI tool's own permissions **inside the throw-away VM**. It never
touches the pvem approval gate: every cluster change still pauses the chat for the operator, and
destructive targets, free-form commands and secrets are still refused. Bypass means "the AI may run
commands in its own disposable VM without asking"; it never means "the AI may change the cluster".

"Bypass only" can force the starting mode and refuse a session that asks for manual. Inside the
chat an operator can still switch Claude Code to a stricter mode; that can't loosen anything, so
the policy doesn't try to prevent it.

Planned sections, same model:

| section | examples |
|---|---|
| `maintenance` | `reboot` (never, if-needed, always), `guest_action`, `allow_removals`, rollout `gate` |
| `updates` | allowed channels, automatic pvem self-update on or off |
| `crescendo` | which remote actions a paired Mac may request (sessions, logs, observer, maintenance, clone), maximum grant lifetime |
| `roles` | `admin`, `operator`, `read_only` per login or Crescendo operator, root as break-glass |

Where the Terraform and Ansible runners should live, how root on the CLI hands jobs to them, and
the proposed `[crescendo]` and `[roles]` sections: [AGENT-SPLIT.md](AGENT-SPLIT.md).

## Where policy lives

| layer | path | properties |
|---|---|---|
| built-in | code | what pvem does with no policy file; never looser than before policies existed |
| cluster | `/etc/pve/priv/pve-maint/policy.toml` | pmxcfs: replicated to every node, root-only (`0700` directory), read-only without quorum, so it can't change during a split |
| node | `/etc/pve-maint/policy.toml` | this node only; can only narrow the cluster policy |
| cloud (later) | `/var/lib/pve-maint/policy/cloud.toml` + signature | see below |

On a standalone node the cluster path is pmxcfs in local mode, so it works the same way.

Both files must be regular files with one link, not symlinks, owned by root and not writable by
group or others, along with every parent directory, and at most 64 KiB. These are the same checks
pvem applies to agent extensions and Crescendo control files.

## Combining layers and precedence

For each setting:

1. Start from the built-in allowed values.
2. The cluster layer replaces them: `locked` means only `value`; `allowed` means that list; a
   `value` alone adds that one value to the built-in choices.
3. The node layer can only narrow what is left. A node value outside it is ignored and shown.
4. A lock in any layer fixes the value. Two layers that leave nothing (for example cluster locks
   `bypass`, node locks `manual`) are an error, and the feature fails closed.
5. The default is the most specific layer's value that is still allowed, then the built-in default.

Picking a value for a run (highest first):

```
locked policy value
  > command-line flag (MODE=) or remote request   - refused if outside the policy
  > config file (permission_mode in /etc/pve/pve-maint-ai.toml)  - ignored with a note if outside
  > policy default
  > built-in default
```

An explicit request that the policy doesn't allow is **refused** with the reason, before anything
is created. A config file value outside the policy is **ignored with a visible note**, because a
stale site default shouldn't block every session. This sits on top of the existing settings
precedence in `config.example.toml`, which is unchanged: policies don't replace settings, they
bound them.

## Failure behaviour

- No policy files: every feature behaves exactly as it did before (tested byte for byte for the
  AI settings).
- A file that is unsafe, unreadable, invalid, or leaves a setting with no value: the features it
  governs refuse to start, with the reason. `pvem policy` shows the error. pvem never falls back to
  "no policy" when a policy file exists but can't be trusted.

## Enforcement in the AI sandbox (implemented)

1. `pvem ai [MODE=manual|bypass]` loads the policy before building anything. The tool must be in
   `ai_sandbox.tools`; the mode is chosen as above. A refusal creates no VM.
2. When a policy file is in force, the session renders the Claude Code and Codex managed settings
   for the chosen mode, installs them root-owned in the disposable clone, and reads them back by
   SHA-256. A mismatch ends the session before the chat starts. The AI user can't write these
   files (`pvem ai-verify` checks that).
3. With no policy file, nothing extra is pushed: the image's settings are used as before.
4. The decision is logged in `/var/log/pve-maint/ai-requests.log` (tool, mode, policy hash, note).

## Crescendo and remote management

A remote request can never exceed local policy. The node evaluates its own policy for every
remote request; Crescendo never sends policy to the agent in this slice.

- **Handoff chats** (`pvem chat start` from a Crescendo context) run through the same session code,
  so tools and permission mode come from local policy. A handoff can't choose a mode.
- **Paired text chats** (`vm_chat_site`): the provider must be in `ai_sandbox.tools`. The check
  runs right after the existing authorization and **before** the launch is reserved, so a refusal
  leaves no fenced launch behind.
- **Later**: when Crescendo requests carry options (a mode, a maintenance action), the request is
  intersected with local policy exactly like a command-line flag: outside the policy means refused,
  never "silently adjusted". The `crescendo` section will list which remote actions are allowed at
  all.

## Validation, audit and editing

- `pvem policy` (or `pvem policy show [--json]`): effective values, allowed values, locks, reasons
  and which layer each came from.
- `pvem policy check [FILE]` / `pvem policy-check FILE=`: validate without changing anything.
- `pvem policy edit [--node]` / `pvem policy-edit LAYER=node`: opens a private `0600` copy in a
  `0700` temporary directory with `$VISUAL`, else `$EDITOR`, else nano, else vi. After the editor
  exits, the file is validated together with the other layer and the resulting effective policy is
  shown. On an error you can edit again (the broken text is kept for you) or discard. Only a valid
  file you confirm is installed: written to a temporary file next to the target, fsynced, renamed
  into place and read back. The install happens under the cluster lock and only if the file still
  has the hash it had when you opened it; otherwise nothing is installed. The cluster layer needs
  quorum. No terminal means nothing is installed.
- `/settings` in the interactive shell shows the maintenance config and these settings with their
  sources, changes single values (site-wide or in the operator's `[users.<name>]` profile, or the AI
  sandbox's default mode within the policy), and opens the same editor flow for the policy and the
  config file. Locked or narrowed values are shown with the reason and can't be changed there.
- Audit: every install appends a JSON line to `/var/log/pve-maint/policy.log` on the node where it
  was made: time, node, login (from the audit login UID, not `SUDO_USER`), layer, path, old and new
  SHA-256. The log never holds the policy contents. Session decisions go to the AI request log with
  the policy hash, so a session can be matched to the exact policy in force.

## Externalizing to signed cloud policies (design only)

Goal: cloud-enabled agents receive policy from a management plane, without giving that plane a
way to loosen a node beyond what the site allows, and without breaking when offline.

**Format.** The same TOML, plus a header:

```toml
version = 1
[meta]
issuer = "pvem-cloud"           # namespace, fixed per site
site = "<site id>"
serial = 42                     # strictly increasing per site
issued_at = 1766150000
expires_at = 1766754800         # short lifetime, renewed while online
```

**Signature.** A detached Ed25519 signature over the exact bytes (`policy.toml.sig`), made with
`ssh-keygen -Y sign -n pvem-policy-v1`, the same tooling and pattern as Crescendo's signed
Terraform releases (`docs/crescendo/control-integrity.md`). The signer's public key is enrolled
locally by root (`/etc/pve-maint/policy-signers`), never delivered with the policy. Key rotation is
a local, reviewed change. A paired Mac's device key can't sign policy.

**Verification.** Exact signer and namespace, site id matches, `serial` greater than the last
accepted serial (recorded in `/var/lib/pve-maint/policy/accepted.json`, which rejects replays and
rollbacks), `expires_at` in the future, then the normal schema validation. Any failure keeps the
last good policy and alerts.

**Layering.** Cloud policy becomes a layer between cluster and node. Local layers stay
authoritative for safety: by default the cloud layer can only narrow what the cluster layer allows.
A site can opt in to letting the cloud layer loosen settings with `[cloud] may_loosen = [...]` in
the cluster policy, per setting, so remote loosening is an explicit local decision.

**Offline.** The agent keeps the last verified cloud policy until `expires_at`. After that it falls
back to a stricter of two options set in the cluster policy: `on_expiry = "local"` (drop the cloud
layer, use cluster and node layers) or `on_expiry = "strict"` (built-in defaults narrowed by the
local layers). It never falls back to something looser than the local layers.

**Delivery.** Pull, not push: the agent fetches over its existing outbound channel, verifies, and
writes the files atomically. Nothing listens for policy. `pvem policy` shows the cloud serial,
signer fingerprint and expiry.

## Decisions to review

- The node layer can only narrow. Allowing bypass anywhere needs the cluster layer.
- A config-file value outside the policy is ignored with a note, not refused.
- `bypass` keeps Codex's sandbox modes (`read-only`, `workspace-write`) and only changes approvals.
- `[maintenance]`, `[updates]` and `[crescendo]` are rejected until they are enforced.
- With no policy file, no settings are pushed into the VM, so behaviour stays byte for byte the same.
