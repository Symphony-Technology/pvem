# Rolling back changes

Sections 1 to 4 cover the public release, which changed configuration and
documentation, not features (see [CHANGELOG.md](../CHANGELOG.md)). Section 5
covers standalone and no-quorum support, section 6 feature policies. This page shows how to get the old
behavior back, one piece at a time or completely. It holds no real values: keep those in
a private env file and private notes, never in this repository.

## 1. Restore your own configuration

Everything that used to be built in now comes from your environment or a config
file. With the right values set, PVEM behaves as before the release.

1. Copy `.env.example` to a private file (for example `/root/pvem.env`, mode
   `0600`) and fill in your values. Never commit it: `.env` and `*.env` are
   ignored by Git.
2. Load it in root's shell on the node that runs `pvem`, for example from
   `/root/.profile`:
   ```bash
   set -a; . /root/pvem.env; set +a
   ```
   `sudo` drops most variables, so run `pvem update` and `pvem ai*` from a root
   login shell, or pass them with `sudo --preserve-env=PVEM_REPO,...`.
3. Prefer the cluster-wide config file for the AI sandbox node, so every node
   and service agrees:
   ```toml
   # /etc/pve/pve-maint-ai.toml
   node = "<your sandbox node>"
   ```

| Variable | Restores |
|---|---|
| `PVEM_REPO` | the repository `pvem update` fetches from |
| `PVEM_UPDATE_BASELINE` | the review starting point for nodes without a recorded setup revision (see section 4) |
| `PVEM_AI_NODE` | the default sandbox node (the `node` key in `/etc/pve/pve-maint-ai.toml` wins) |
| `PVEM_PROBE_MESH_DNS` | the mesh VPN DNS address that `pvem ai-verify` checks is blocked |
| `PVEM_PROBE_ROUTER` | the LAN router address that `pvem ai-verify` checks is blocked |
| `PVEM_LAB_K3S_CONTAINER` | the local K3s container used by `tests/lab` |

Check the result:
```bash
pvem ai-hosts                # the sandbox node you expect
pvem ai-verify NODE=<node>   # lists the mesh DNS and router probes again
pvem update APPLY=0          # "from <your repo> main"
```

## 2. Revert one change

| Change | How to revert it |
|---|---|
| Update repository default | Set `PVEM_REPO`, or edit the default in `pvem_update.py` |
| Built-in update baseline removed | See section 4. `PVEM_UPDATE_BASELINE` takes a commit on the current `main` |
| Sandbox node default | `node = "..."` in `/etc/pve/pve-maint-ai.toml`, or `PVEM_AI_NODE` |
| Sandbox probe addresses | `PVEM_PROBE_MESH_DNS` and `PVEM_PROBE_ROUTER` |
| Lab container name | `PVEM_LAB_K3S_CONTAINER` |
| Node names in docs and examples | Docs only. Real nodes are discovered at run time, so nothing to revert |
| `FIXES-*.md`, `FUTURE-PLAN.md`, the secrets inventory | Restore them into your private notes from the pre-release history (section 3). Don't add them back to a public repository |
| Test fixture addresses | Test-only. No runtime effect |
| `.gitignore` rules for env files | Remove the four lines under "local environment and secrets". Not recommended |

## 3. Restore from the pre-release history

The full history from before the squash was saved as a Git bundle (one file
holding every branch). Keep it private. It contains the details this release
removed.

Bring it into a local clone without touching any remote:
```bash
git bundle verify /path/to/pvem-full-history.bundle
git fetch /path/to/pvem-full-history.bundle 'refs/heads/*:refs/remotes/pre-release/*'
git branch -r --list 'pre-release/*'
```

Compare and pick what you need:
```bash
git diff --stat pre-release/main HEAD                 # everything the release changed
git diff pre-release/main HEAD -- pvem_ai.py          # one file
git log --oneline pre-release/main -- pvem_update.py  # old history of one file

git restore --source=pre-release/main -- path/to/file    # bring one file back as it was
git diff pre-release/main pre-release/<branch> | git apply --3way   # replay a branch's work
git cherry-pick <old-commit>                          # replay one old commit (may need conflict fixes)
```

Old commits don't share history with the squashed commit, so `git merge` of an
old branch needs `--allow-unrelated-histories`. Prefer `git apply` or
`git cherry-pick` of the specific change.

Full rollback (only while the repository is **private**), which puts the old
history back on GitHub:
```bash
git push --force origin pre-release/main:main
git push origin pre-release/<branch>:refs/heads/<branch>   # each other branch you want back
```

## 4. Updates after the history was replaced

Each node records the commit it was set up from in
`/var/lib/pve-maint/setup-revision`. After the squash those commits no longer
exist on `main`, so `pvem update` stops with "<node> was set up from
<commit>, which is not in the history of main" (`git merge-base failed` in
earlier versions). Move the nodes onto the new history once:

1. On the original signing host, as root, make a trusted checkout of the new
   `main` and confirm that its code is what you reviewed:
   ```bash
   git clone https://github.com/<owner>/pvem.git /root/pvem-new && cd /root/pvem-new
   git rev-parse HEAD
   ```
2. Set your configuration first (section 1).
3. Preview, then install over the existing setup and record the new commit on
   each node. List the other nodes first and the signing host last, as
   `pvem update` does:
   ```bash
   python3 -I -B bootstrap.py --upgrade "$(git rev-parse HEAD)" --nodes <node-a>,<node-b>,<signing-host>
   python3 -I -B bootstrap.py --apply --upgrade "$(git rev-parse HEAD)" \
       --nodes <node-a>,<node-b>,<signing-host>
   ```
   This needs live, signed, idle agents and no open sandbox sessions, like any
   update.
4. `pvem update APPLY=0` should now report every node as current.

Nodes installed before setup revisions were recorded (2.9.0 era) have no
recorded commit. The built-in starting point for them pointed into the old
history and was removed, because it can't be reviewed against the new `main`.
Move them over with step 3 too. `PVEM_UPDATE_BASELINE` only helps when it names
a commit that is on the `main` being fetched.

To go back instead, roll back completely (section 3) and run step 3 from a
checkout of `pre-release/main`.

## 5. Revert standalone and no-quorum support

This change (see [CHANGELOG.md](../CHANGELOG.md), PVEM 2.14.0, "Standalone
nodes and clusters without quorum") adds no configuration files, ledger fields
or package changes, so nothing on the nodes needs cleaning up.

Undo it in Git, then install the reverted code as usual:
```bash
git log --oneline --grep 'standalone'      # find the commit (or its merge commit)
git revert <commit>                        # for a merge commit: git revert -m 1 <merge-commit>
```
Then roll the reverted code out with `pvem update` (or `bootstrap.py --apply
--upgrade`, section 4). After the revert:
- standalone nodes stop working again (`pvecm status` fails there and agents
  stop with "not a cluster member");
- `upgrade` no longer checks quorum, so remove `--allow-no-quorum` from any
  scripts or `ARGS=` you added: the old code rejects the unknown flag, and an
  `allow_no_quorum` key in a config file is ignored with a warning;
- `pvem topology` disappears and `pvem quorum` is plain `pvecm status` again.

To turn off only the upgrade refusal without reverting, set
`allow_no_quorum = true` in `/etc/pve-maint/config.toml`. Reboots and rollout
changes still need quorum either way.

## 6. Revert feature policies

Without a policy file, policies change nothing, so the quickest way back is to
remove the files (keep a copy first):
```bash
pvem policy                                     # what is in force and where
cp /etc/pve/priv/pve-maint/policy.toml /root/policy-cluster.toml.bak   # if present
rm /etc/pve/priv/pve-maint/policy.toml          # cluster layer (needs quorum)
rm /etc/pve-maint/policy.toml                   # node layer, on each node that has one
pvem policy                                     # "No policy files"
```
New AI sessions then use the image's settings again (manual mode, both tools).
Running sessions keep the settings they started with.

To remove the code, revert it in Git and roll it out as usual:
```bash
git log --oneline --grep 'policy'
git revert <commit>                        # for a merge commit: git revert -m 1 <merge-commit>
```
After the revert:
- `pvem policy`, `policy-check` and `policy-edit` disappear, and `pvem ai`
  rejects `MODE=` / `--mode`; remove them from scripts first.
- A `permission_mode` key in `/etc/pve/pve-maint-ai.toml` is ignored; delete it.
- Leftover policy files are ignored by the old code. Delete them anyway, so a
  later upgrade doesn't pick up a policy nobody remembers.
- `/settings` disappears from the shell. Values it saved stay in
  `/etc/pve-maint/config.toml` and keep working; only `permission_mode` in
  `/etc/pve/pve-maint-ai.toml` becomes an unused key (delete it).
- `/var/log/pve-maint/policy.log` (`edit` and `config-set` entries) can be kept
  as a record or deleted.
