#!/usr/bin/env python3
"""Review main without running fetched code, then install the exact approved commit."""
import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootstrap as setup
from bootstrap import check, pm

# Where updates come from: host/owner/name.git. Override with PVEM_REPO (see .env.example),
# e.g. for a fork. Root runs this, so keep the value in root's environment, not a user's.
REPO = os.environ.get("PVEM_REPO", "").strip() or "github.com/Symphony-Technology/pvem.git"
if not re.fullmatch(r"[A-Za-z0-9.-]+/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git", REPO) or ".." in REPO:
    sys.exit("PVEM_REPO must look like host/owner/name.git")
# Commit to review from on nodes installed before bootstrap recorded per-node revisions
# (2.9.0 era). Empty by default: such nodes are refused and need a manual review.
# See docs/ROLLBACK.md, "Updates after the history was replaced".
BASELINE = os.environ.get("PVEM_UPDATE_BASELINE", "").strip()
SHA = re.compile("[0-9a-f]{40}")


def git(folder, *args, env=None):
    proc = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-C", folder, *args],
                          env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          stdin=subprocess.DEVNULL, timeout=180)
    check(not proc.returncode, f"git {args[0]} failed. Check repository access and main history.")
    return proc.stdout.decode("utf-8", "replace").strip()


def fetch(folder):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    url = "https://" + REPO
    identity = Path("/root/.ssh/pvem_github_ed25519")
    if identity.is_file():
        known = identity.with_name("pvem_github_known_hosts")
        args = ["ssh", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                "-o", "StrictHostKeyChecking=yes", "-i", str(identity)]
        if known.is_file():
            args.extend(["-o", f"UserKnownHostsFile={known}"])
        env["GIT_SSH_COMMAND"] = shlex.join(args)
        url = "git@" + REPO.replace("/", ":", 1)
    git(folder, "clone", "--no-checkout", "--no-tags", "--single-branch", "--branch", "main",
        "--", url, ".", env=env)
    revision = git(folder, "rev-parse", "--verify", "refs/remotes/origin/main^{commit}")
    check(SHA.fullmatch(revision), "unexpected main revision")
    return revision


def release(folder, revision):
    source = git(folder, "show", revision + ":pve_maint.py")
    match = re.search(r'^VERSION = "([0-9]+[.][0-9]+[.][0-9]+)"$', source, re.M)
    check(match, "cannot read PVEM version on main")
    version = match.group(1)
    notes = git(folder, "show", revision + ":UPDATE.md")
    heading, _, body = notes.partition("\n")
    check(heading == "# PVEM " + version and body.strip() and len(notes) <= 8192,
          "UPDATE.md must contain a short summary headed # PVEM " + version)
    return version, notes


def show(text):
    # Indent remote text and strip terminal controls, including bidi overrides.
    for line in text.split("\n"):
        print("  | " + "".join(c if c.isprintable() else " " for c in line))


def inspect_cluster(target, preview=False):
    setup.guard(apply=not preview)
    cluster = pm.discover()
    check(setup.KEY.exists(), "run pvem update on the original signing host")
    pin = setup.sha(setup.public_key(setup.KEY))
    runner = pm.Runner({"ssh_timeout": 10, "dry_run": True}, cluster)
    # Update the coordinator last so an earlier failure leaves the current updater available.
    names = [*sorted(set(cluster.nodes) - {cluster.local}), cluster.local]
    result = {}
    for name in names:
        node = cluster.nodes[name]
        check(node.online, f"{name} is offline")
        info = json.loads(setup.execute(runner, node, "python3", "-I", "-c", setup.INSPECT))
        setup.validate(info, name, pin, upgrade=True)
        setup.upgrade_guard(info, name, target)
        result[name] = (info["version"], info["revision"], info["missing"])
    return result


def review(folder, revision, target, notes, nodes, preview):
    bases, pending = set(), []
    print(f"PVEM {target} from {REPO} main\nCommit {revision}")
    for name, (version, recorded, missing) in nodes.items():
        # For unrecorded installs include the entire history since the first supported release.
        base = recorded or BASELINE
        check(recorded or tuple(map(int, version.split("."))) >= (2,9,0),
              f"{name} predates supported update history")
        check(base and SHA.fullmatch(base), f"{name} has no recognized setup revision. Review its installation manually.")
        if base == revision:
            check(version == target, f"{name} package version disagrees with its setup record")
            print(f"  {name}  {version}  current")
            continue
        try:
            git(folder, "merge-base", "--is-ancestor", base, revision)
        except pm.Abort:
            raise pm.Abort(f"{name} was set up from {base[:12]}, which is not in the history of main on {REPO}. "
                           "If it was installed before the history was replaced, move it over once with "
                           "docs/ROLLBACK.md section 4, then run pvem update again.") from None
        bases.add(base)
        pending.append(name)
        print(f"  {name}  {version} ({base[:12]}{' release baseline' if not recorded else ''}) -> {target}")
        if missing:
            print("    Also install dependencies " + ", ".join(missing))
    if not pending:
        print("Already up to date.")
        return []
    print("\nOperator summary from UPDATE.md")
    show(notes)
    for base in sorted(bases):
        print(f"\nChanges since {base[:12]}")
        show(git(folder, "log", "--format=%h %s", base+".."+revision))
        show(git(folder, "diff", "--no-ext-diff", "--no-textconv", "--stat", base, revision))
    print("\nSetup will run the reviewed code as root, build and install PVEM, sign the standard checks,")
    print("restart agents and rerun AI setup one host at a time. Missing templates may be built.")
    print("Completed hosts stay updated if a later host fails. No host reboot is scheduled.")
    if preview or not (sys.stdin.isatty() and sys.stdout.isatty()):
        print("Preview only. Run pvem update in a terminal on the signing host to confirm.")
        return []
    while True:
        try:
            reply = input(f"Type update to install {revision[:12]}, d for the full diff, or Enter to cancel: ").strip()
        except EOFError:
            reply = ""
        if reply == "update":
            return pending
        if reply != "d":
            print("Cancelled. No installation changes.")
            return []
        for base in sorted(bases):
            show(git(folder, "diff", "--no-ext-diff", "--no-textconv", base, revision))


def update(folder, preview):
    print("Fetching main for review ...", flush=True)
    revision = fetch(folder)
    version, notes = release(folder, revision)
    nodes = inspect_cluster(version, preview=preview)
    pending = review(folder, revision, version, notes, nodes, preview)
    if not pending:
        return
    check(nodes == inspect_cluster(version), "cluster changed during review. Run pvem update again")
    git(folder, "checkout", "--detach", revision)
    check(git(folder, "rev-parse", "HEAD") == revision, "checkout differs from reviewed revision")
    subprocess.run([sys.executable, "-I", "-B", "bootstrap.py", "--apply", "--upgrade", revision,
                    "--nodes", ",".join(pending)], cwd=folder, check=True)
    print("Setup completed for " + ", ".join(pending))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--preview", action="store_true")
    args = parser.parse_args()
    check(os.geteuid() == 0,
          "Use root on the original signing host. If authorized, run sudo /usr/sbin/pvem update"
          + (" APPLY=0" if args.preview else "") + ".")
    os.umask(0o077)
    with open("/run/pvem-update.lock", "a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise pm.Abort("another update review is running")
        with tempfile.TemporaryDirectory(prefix="pvem-review-") as folder:
            update(Path(folder), args.preview)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, KeyError, pm.Abort, subprocess.SubprocessError) as exc:
        sys.exit(f"pvem update: {exc}")
