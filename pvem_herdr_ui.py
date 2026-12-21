"""PVEM host launcher and approval queue. Herdr runs only inside the disposable guest."""

import argparse
import base64
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pvem_ai as ai
import pvem_exchange as ex
import pvem_herdr as handoffs
from crescendo import context as ctx

VERSION = "0.9.5"
HASHES = {
    "x86_64": "14d9e8bc8b4a9e0118d77c32266f76d461f09b40342eb23752960bd89f59929d",
    "aarch64": "17d7536f2da50859523680ef279dffcac8e4a235f4e46fe8da6c2ec44141897c",
}
BIN = Path("/var/lib/pve-maint/herdr") / ("herdr-" + VERSION)
PROJECT = re.compile("[a-z][a-z0-9-]{0,31}")
ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, ai.pm.Abort)
CONFIG = """onboarding = false
[terminal]
default_shell = "/opt/pvem-herdr/console"
shell_mode = "non_login"
[update]
version_check = false
manifest_check = false
[session]
resume_agents_on_restore = false
pane_history = false
"""


def fail(message):
    raise ai.pm.Abort(message)


def install(source=None, yes=False, preview=False):
    arch = platform.machine()
    if arch not in HASHES or not sys.platform.startswith("linux"):
        fail("PVEM Herdr requires an x86_64 or aarch64 Linux operator host.")
    url = f"https://github.com/herdrdev/herdr/releases/download/v{VERSION}/herdr-linux-{arch}"
    if BIN.exists() or BIN.is_symlink():
        ex.secure_dir(BIN.parent)
        if ex.sha(ctx.protected_bytes(BIN, 48 * 1024**2)) != HASHES[arch]:
            fail(f"Unexpected Herdr executable at {BIN}. Inspect it before reinstalling.")
        return True
    print(
        f"Cache Herdr TUI {VERSION} for the sandbox VM\n  {source or url}\n  SHA-256 {HASHES[arch]}\n  {BIN}"
    )
    if preview or (
        not yes
        and (
            not sys.stdin.isatty()
            or input("Cache this verified guest build? [y/N] ").lower() not in ("y", "yes")
        )
    ):
        return False
    ex.secure_dir(BIN.parent, create=True)
    with source.open("rb") if source else urllib.request.urlopen(url, timeout=90) as stream:
        raw = stream.read(48 * 1024**2 + 1)
    if ex.sha(raw) != HASHES[arch]:
        fail("Herdr checksum mismatch. No executable installed.")
    with tempfile.TemporaryDirectory(dir=BIN.parent) as tmp:
        candidate = Path(tmp) / "binary"
        candidate.write_bytes(raw)
        candidate.chmod(0o600)
        os.link(candidate, BIN)
    print("Verified guest binary cached. Herdr runs only inside the sandbox.")
    return True


def project_name(name):
    if not name or not PROJECT.fullmatch(name):
        fail(
            "Use a project name beginning with a lowercase letter, then lowercase letters, digits or hyphens. Maximum 32 characters."
        )
    return name


def projects():
    names = handoffs.saved_projects()
    for i, name in enumerate(names, 1):
        print(f"  {i}  {name}")
    if not names:
        print("No saved Herdr projects for this login on this host.")
    return names


def pick_project():
    names = projects()
    if names:
        choice = input("Project number, or Return to cancel: ").strip()
        if choice in map(str, range(1, len(names) + 1)):
            return names[int(choice) - 1]
    return None


class Workspace:
    """One host review queue per Unix identity, backed by a single guest and SSH bridge."""

    herdr = True

    def __init__(self, project):
        self.project = project_name(project)
        self.queues = {}

    def prepare(self, vm, approver):
        env, v = vm.env, vm.vmid
        files = ai.AI_FILES / "vm"
        arch = env.gmust(v, "uname -m", "identify the guest architecture").strip()
        if arch not in HASHES:
            fail("Unsupported Herdr guest architecture.")
        raw = ctx.protected_bytes(BIN, 48 * 1024**2)
        if ex.sha(raw) != HASHES[arch]:
            fail("The cached Herdr build does not match the sandbox architecture or checksum.")
        env.gmust(
            v,
            "set -- " + " ".join(vm.guest_tools) + "\n" + (files / "pvem-herdr-prepare").read_text(),
            "prepare the guest Herdr accounts",
        )
        # Send the pinned binary over the existing non-PTY channel, without a host executable
        # or an exception to the guest's network policy. The guest checks its own private copy.
        stage = env.ssh_vm("pvembridge", ai.CHAT_KEY, vm.ip, vm.kh, "stage-herdr")
        env.must(
            "set -o pipefail; base64 -d | " + stage,
            "stage Herdr in the sandbox",
            input=base64.b64encode(raw).decode("ascii"),
        )
        env.gmust(
            v,
            "set -eu; cd /opt/pvem-herdr; install -m 0600 /var/lib/pvembridge/herdr herdr; "
            f"echo '{HASHES[arch]}  herdr' | sha256sum --status -c -; chmod 0755 herdr; "
            "unlink /var/lib/pvembridge/herdr",
            "verify Herdr inside the sandbox",
        )
        for src, dst in (
            ("pvem-herdr", "/opt/pvem-herdr/console"),
            ("pvem-herdr-provider", "/opt/pvem-herdr/provider"),
            ("pvem-ai-session", "/usr/local/bin/pvem-ai-session"),
        ):
            env.push(v, (files / src).read_text(), dst, "0755")
        env.push(v, CONFIG, "/home/ai/.config/herdr/config.toml")
        env.push(v, self.project, "/opt/pvem-herdr/project")
        for tool in vm.guest_tools:
            link = handoffs.HostLink(tool, self.project)
            self.queues[tool] = ex.Queue(approver, vm, tool, ai.vm_conf_path, link)
        self.restore(vm, approver)
        print("Ctrl-] opens PVEM review for this VM. Ctrl-b then q returns to the operator.", flush=True)

    def restore(self, vm, approver):
        link = next(iter(self.queues.values())).herdr
        status = link.call()
        rev = status["revision"]
        if rev == "empty":
            return
        agents = " and ".join(self.queues)
        print(f"Saved checkpoint for {self.project} by {status['writer']} · {rev}")
        if not ex.approve(f"Inspect and scan the checkpoint for {agents} in VM {vm.vmid}?"):
            return
        entry = {
            "kind": "herdr-restore",
            "project": self.project,
            "revision": rev,
            "providers": list(self.queues),
        }
        approver.log(dict(entry, decision="scan"))
        row = link.call("read", code=link.code, revision=rev)
        try:
            data = ex.scan_checkpoint(row["text"])
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
            approver.log(dict(entry, decision="blocked"))
            print("Checkpoint blocked. Starting without it. Check pvem ai-exchange check.")
            return
        entry["sha256"] = ex.sha(data)
        if not ex.approve(f"Share this exact checkpoint with {agents} in VM {vm.vmid}?"):
            approver.log(dict(entry, decision="denied"))
            return
        record = {k: row[k] for k in ("revision", "project", "writer", "text")}
        # Pass data only. Never splice a summary into a command, config, or agent instructions.
        with ex.directory_lock(link.path.parent, wait=True):
            ctx.require(link.snapshot()["revision"] == rev)
            vm.env.push(vm.vmid, json.dumps(record), "/opt/pvem-herdr/context.json", "0440", "root:pvemwork")
            for queue in self.queues.values():
                queue.herdr.observed = (queue.herdr.code, rev)
        approver.log(dict(entry, decision="delivered"))

    def expire(self):
        for queue in self.queues.values():
            queue.expire()

    def review(self):
        self.expire()
        active = [q for q in self.queues.values() if any(j["state"] == "pending" for j in q.jobs.values())]
        if not active:
            print("No pending PVEM requests.")
            return
        if len(active) == 1:
            return active[0].review()
        choice = input("Private PVEM review · 1 Claude, 2 Codex, Return to cancel: ").strip()
        if choice in ("1", "2"):
            self.queues[ai.TOOLS[int(choice) - 1]].review()


def launch(action, project, node, mode):
    project = project_name(project or input("Shared project: ").strip())
    selected = node or ai.choose_session_host(action)
    if not selected:
        return 0
    if node and not any(name == node for _, name, _ in ai.session_options(action)[0]):
        fail(f"No ready slot on {node}. Check pvem ai-hosts.")
    conf = ai.load_conf(selected)
    for tool in ai.TOOLS if action == "both" else (action,):
        if ai.placement_probe(conf, tool) == "sign-in needed":
            fail(f"Sign in first with pvem ai-login {tool} --node {selected}.")
    if not install():
        return 0
    if not os.access("/usr/bin/clamscan", os.X_OK):
        print("Sharing requires ClamAV. See pvem help ai-exchange.")
    return ai.cmd_session(conf, action, mode=mode, workspace=Workspace(project))


def menu(project):
    while True:
        print(
            "\nPVEM · Herdr in one sandbox VM\n"
            "  1  Start Claude Code        4  Resume a project\n"
            "  2  Start Codex              5  Manage shared memory\n"
            "  3  Start both agents        6  Check scanner\n"
            "  q  Quit"
        )
        choice = input("PVEM > ").strip().lower()
        if choice in ("1", "2", "3"):
            return (*ai.TOOLS, "both")[int(choice) - 1], project
        if choice == "4":
            return "resume", project
        if choice == "5":
            name = pick_project()
            if name:
                link = handoffs.HostLink("claude", name)
                status = link.call()
                print(f"{name} · last writer {status['writer']} · {status['revision']}")
                command = input("Type show, forget or Return: ").strip()
                if command == "show":
                    print(
                        "Untrusted reference",
                        json.dumps(link.call("read", code=link.code, revision=status["revision"])["text"]),
                    )
                elif command == "forget":
                    link.forget()
        if choice == "6":
            ex.check_host()
        if choice == "q":
            return None, None


def problem(exc):
    if isinstance(exc, (ai.pm.Abort, ex.HostIssue)):
        return ai.clean(exc, 600)
    if isinstance(exc, subprocess.SubprocessError):
        return "Herdr launch failed. Check pvem ai-hosts and the sandbox template."
    if isinstance(exc, urllib.error.URLError):
        return "Could not download Herdr. Check GitHub access or use pvem herdr install --file PATH."
    return "Could not open the requested PVEM workspace. Check project, operator permissions and host setup."


def main(argv):
    parser = argparse.ArgumentParser(
        prog="pvem herdr", description="Run Herdr and the selected agents together inside one sandbox VM."
    )
    parser.add_argument(
        "action",
        choices=("menu", "both", "claude", "codex", "resume", "review", "list", "forget", "install"),
        nargs="?",
        default="menu",
    )
    parser.add_argument("--project")
    parser.add_argument("--node")
    parser.add_argument("--mode", choices=("manual", "bypass"))
    parser.add_argument("--file", type=Path, help="offline binary for install")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--apply", "-y", "--yes", action="store_true", help="confirm installation only")
    group.add_argument("--dry-run", action="store_true", help="preview installation only")
    argv = [
        s[5:]
        if s.startswith("TOOL=")
        else re.sub("^(NODE|MODE|PROJECT)=", lambda m: "--" + m[1].lower() + "=", s)
        for s in argv
    ]
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        fail("Run pvem ai as root on the operator host.")
    os.umask(0o077)
    if args.action == "menu" and (args.node or args.mode or args.project):
        args.action = "claude"  # Preserve pvem ai NODE=... and MODE=... defaults.
    if args.action not in (*ai.TOOLS, "both", "resume") and (args.node or args.mode):
        parser.error("Choose claude, codex or both with --node or --mode.")
    if args.action == "install":
        install(args.file, args.apply, args.dry_run)
        return 0
    if args.file or args.apply or args.dry_run:
        parser.error("Installation flags require pvem herdr install.")
    if args.project:
        project_name(args.project)
    if args.node:
        ai.hosts.profile_path(args.node)
    if args.action == "review":
        print("Press Ctrl-] in the attached sandbox terminal to review requests on PVEM.")
        return 0
    ex.folders(create=True)
    if args.action == "list":
        projects()
        return 0
    ai.need_tty()
    action, project = args.action, args.project
    if action == "forget":
        handoffs.HostLink("claude", project_name(project)).forget()
        return 0
    if action == "menu":
        action, project = menu(project)
    if action == "resume":
        project = project or pick_project()
        if not project:
            return 0
        if project not in handoffs.saved_projects():
            fail("No saved checkpoint for this project.")
        choice = input("Resume in 1 Claude, 2 Codex, 3 both, or Return to cancel: ").strip()
        if choice not in ("1", "2", "3"):
            return 0
        action = (*ai.TOOLS, "both")[int(choice) - 1]
    return launch(action, project, args.node, args.mode) if action else 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (KeyboardInterrupt, EOFError):
        sys.exit(130)
    except ERRORS as exc:
        sys.exit(problem(exc))
