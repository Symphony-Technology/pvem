"""PVEM's dedicated Linux Herdr console. Only host-side operator commands can launch panes."""

import argparse
import contextlib
import json
import os
import platform
import re
import secrets
import subprocess
import sys
import tempfile
import time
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
PANE = HERE / "pvem-herdr-pane"
PROJECT = re.compile("[a-z][a-z0-9-]{0,31}")
SESSION = re.compile("pvem-[a-f0-9]{12}")
ERRORS = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, ai.pm.Abort)
CONFIG = f"""onboarding = false
[terminal]
default_shell = {json.dumps(str(PANE))}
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


def runtime():
    return Path("/run/pvem-herdr") / f"u{handoffs.operator()}"


def install(source=None, yes=False, preview=False):
    arch = platform.machine()
    if arch not in HASHES or not sys.platform.startswith("linux"):
        fail("PVEM Herdr requires an x86_64 or aarch64 Linux operator host.")
    url = f"https://github.com/herdrdev/herdr/releases/download/v{VERSION}/herdr-linux-{arch}"
    if BIN.exists() or BIN.is_symlink():
        ex.secure_dir(BIN.parent)
        if not os.access(BIN, os.X_OK) or ex.sha(ctx.protected_bytes(BIN, 48 * 1024**2)) != HASHES[arch]:
            fail(f"Unexpected Herdr executable at {BIN}. Inspect it before reinstalling.")
        return True
    print(
        f"Install Herdr TUI {VERSION} on this operator host\n  {source or url}\n  SHA-256 {HASHES[arch]}\n  {BIN}"
    )
    if preview or (
        not yes
        and (
            not sys.stdin.isatty() or input("Install this verified build? [y/N] ").lower() not in ("y", "yes")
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
        candidate.chmod(0o700)
        os.link(candidate, BIN)
    print("Herdr installed. No system shell or global Herdr configuration changed.")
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


def plan(action, node=None, mode=None):
    # Check both slots and policies before creating either tab. SessionVM still takes the real leases.
    tools = ai.TOOLS if action == "both" else (action,)
    planned = []
    for tool in tools:
        ctx.require(tool in ai.TOOLS)
        reserved = planned[0][1] if planned else None
        selected = node or ai.choose_session_host(tool, reserved)
        if not selected:
            return []
        ai.hosts.profile_path(selected)
        if node:
            choices, _ = ai.session_options(tool, reserved)
            if not any(name == selected for _, name, _ in choices):
                fail(
                    f"No ready slot on {selected} for {tool}. Check pvem ai-hosts and the concurrent session limit."
                )
        conf = ai.load_conf(selected)
        ai.session_policy(conf, tool, mode)
        if ai.placement_probe(conf, tool) == "sign-in needed":
            fail(f"Sign in first with pvem ai-login {tool} --node {selected}.")
        planned.append((tool, selected))
    return planned


def session_env(home):
    # Never inherit an outer Herdr socket, plugins, SSH agent or user-supplied shell.
    env = {
        "HOME": str(home),
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "LANG": "C.UTF-8",
        "TERM": os.environ.get("TERM", "xterm-256color"),
        "SHELL": str(PANE),
    }
    for key in ("SUDO_UID", "SUDO_USER", "PVEM_AI_NODE"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


class Workspace:
    def __init__(self, home, name):
        ctx.require(SESSION.fullmatch(name))
        self.home, self.name = home, name
        self.env = session_env(home)
        self.env["PVEM_HERDR_SESSION"] = name
        self.cmd = [str(BIN), "--session", name]

    def api(self, *args):
        reply = subprocess.run(
            [*self.cmd, *args],
            env=self.env,
            cwd=self.home,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=8,
            check=True,
        )
        return ctx.decode(reply.stdout)["result"]

    @classmethod
    def open(cls):
        if not os.access(PANE, os.X_OK) or not ctx.protected_bytes(PANE):
            fail("Missing or invalid Herdr pane launcher. Reinstall the PVEM package.")
        home = runtime()
        ex.secure_dir(home.parent, create=True)
        ex.secure_dir(home, create=True)
        with ex.directory_lock(home):
            for directory in (home / ".config", home / ".config/herdr"):
                ex.secure_dir(directory, create=True)
            config = directory / "config.toml"
            with tempfile.TemporaryDirectory(dir=home) as temp:
                staged = Path(temp) / "config"
                staged.write_text(CONFIG)
                os.replace(staged, config)
            states = ctx.decode(
                subprocess.check_output(
                    [str(BIN), "session", "list", "--json"], cwd=home, env=session_env(home), timeout=8
                )
            )["sessions"]
            running = [s["name"] for s in states if s["running"] and SESSION.fullmatch(s["name"])]
            ctx.require(len(running) <= 1)
            app = cls(home, running[0] if running else "pvem-" + secrets.token_hex(6))
            if running:
                tabs = app.tabs()
                if not tabs:
                    first = app.api("workspace", "create", "--label", "PVEM", "--focus")
                    app.api("tab", "rename", first["tab"]["tab_id"], "PVEM")
                elif not any(t["label"] == "PVEM" for t in tabs):
                    app.api("tab", "create", "--label", "PVEM", "--focus")
            else:
                # A new server always gets a fresh layout. A detached one keeps its live tabs.
                server = subprocess.Popen(
                    [*app.cmd, "server"],
                    cwd=home,
                    env=app.env,
                    start_new_session=True,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                try:
                    for _ in range(100):
                        if server.poll() is not None:
                            fail("The Linux Herdr server stopped during startup.")
                        try:
                            app.api("workspace", "list")
                            break
                        except subprocess.CalledProcessError:
                            time.sleep(0.05)
                    else:
                        fail("Timed out starting the Linux Herdr server.")
                    first = app.api("workspace", "create", "--label", "PVEM", "--focus")
                    app.api("tab", "rename", first["tab"]["tab_id"], "PVEM")
                except BaseException:
                    server.terminate()
                    raise
            return app

    def tabs(self):
        return self.api("tab", "list")["tabs"]

    def focus(self, tab):
        self.api("tab", "focus", tab["tab_id"])

    def start(self, action, project, node=None, mode=None):
        project = project_name(project or input("Shared project: ").strip())
        planned = plan(action, node, mode)
        if not planned:
            return
        if not os.access("/usr/bin/clamscan", os.X_OK):
            print("Sharing blocked until ClamAV is ready. See pvem help ai-exchange.")
        with ex.directory_lock(self.home):
            tabs = self.tabs()
            labels = [(t["label"] or "").split(" · ")[0] for t in tabs]
            if any(f"{tool}/{project}" in labels for tool, _ in planned):
                fail(
                    "This project already has a provider tab open. Use Resume or start just the other provider."
                )
            for tool, host in planned:
                ticket = secrets.token_hex(12)
                # One-shot file is local to the operator. No command input is sent to shells.
                path = self.home / ticket
                with path.open("xb") as f:
                    f.write(
                        ctx.encode(
                            {
                                "tool": tool,
                                "node": host,
                                "project": project,
                                "mode": mode,
                                "session": self.name,
                            }
                        )
                    )
                try:
                    self.api(
                        "tab",
                        "create",
                        "--label",
                        f"{tool}/{project}",
                        "--env",
                        "PVEM_LAUNCH=" + ticket,
                        "--focus",
                    )
                except BaseException:
                    path.unlink(missing_ok=True)
                    raise

    def resume(self, project=None, review=False):
        tabs = [
            t
            for t in self.tabs()
            if re.fullmatch(r"(?:claude|codex)/[a-z][a-z0-9-]{0,31}(?: · \d+ pending)?", t["label"] or "")
        ]
        if project:
            tabs = [t for t in tabs if t["label"].split(" · ")[0].endswith("/" + project_name(project))]
        if review:
            tabs = [t for t in tabs if " pending" in t["label"]]
        if tabs:
            for i, t in enumerate(tabs, 1):
                print(f"  {i}  {t['label']}")
            choice = (
                "1"
                if len(tabs) == 1 and (project or review)
                else input(
                    "Tab number, s for a saved project, or Return to cancel: "
                    if not review
                    else "Tab number or Return to cancel: "
                ).strip()
            )
            if choice in map(str, range(1, len(tabs) + 1)):
                self.focus(tabs[int(choice) - 1])
            if review or choice != "s":
                return
        if review:
            print("No pending tabs. Press Ctrl-] in a provider tab for its live queue.")
            return
        project = project or pick_project()
        if project:
            if project not in handoffs.saved_projects():
                fail("No saved checkpoint for this project.")
            choice = input("Resume in 1 Claude, 2 Codex, 3 both, or Return to cancel: ").strip()
            if choice in ("1", "2", "3"):
                self.start(("claude", "codex", "both")[int(choice) - 1], project)

    def control(self):
        while True:
            print(
                "\nPVEM  /  Herdr     Ctrl-b then 1 returns here. Ctrl-b then q detaches.\n"
                "  1  Start Claude Code        4  Resume a project\n"
                "  2  Start Codex              5  Manage shared memory\n"
                "  3  Start both agents        6  Review requests in a tab (Ctrl-])\n"
                "  7  Check scanner            q  Close workspace"
            )
            try:
                choice = input("PVEM > ").strip().lower()
                if choice in ("1", "2", "3"):
                    self.start(("claude", "codex", "both")[int(choice) - 1], None)
                elif choice in ("4", "6"):
                    self.resume(review=choice == "6")
                elif choice == "5":
                    name = pick_project()
                    if name:
                        link = handoffs.HostLink("claude", name)
                        status = link.call()
                        print(f"{name} · last writer {status['writer']} · {status['revision']}")
                        command = input("Type show, forget or Return: ").strip()
                        if command == "show":
                            print(
                                "Untrusted reference",
                                json.dumps(
                                    link.call("read", code=link.code, revision=status["revision"])["text"]
                                ),
                            )
                        elif command == "forget":
                            link.forget()
                elif choice == "7":
                    ex.check_host()
                elif choice == "q":
                    if len(self.tabs()) > 1:
                        print("Exit the agents first or detach with Ctrl-b then q.")
                        continue
                    subprocess.run(
                        [*self.cmd, "server", "stop"], env=self.env, cwd=self.home, timeout=10, check=True
                    )
                    return 0
            except EOFError:
                return 0
            except KeyboardInterrupt:
                print()
            except ERRORS as exc:
                print(problem(exc))

    def agent(self, ticket):
        ctx.require(re.fullmatch("[0-9a-f]{24}", ticket))
        path = self.home / ticket
        request = ctx.protected(path)
        path.unlink()
        ctx.require(request["session"] == self.name)
        project, tool = request["project"], request["tool"]
        tab = os.environ["HERDR_TAB_ID"]

        def notify(count):
            with contextlib.suppress(*ERRORS):
                suffix = f" · {count} pending" if count else ""
                self.api("tab", "rename", tab, f"{tool}/{project}" + suffix)

        link = handoffs.HostLink(tool, project, notify)
        # The host bridge and SSH see only the normal operator environment.
        os.environ.clear()
        os.environ.update({k: v for k, v in self.env.items() if k not in ("SHELL", "PVEM_HERDR_SESSION")})
        os.environ["HOME"] = "/root"
        print(f"PVEM · {tool}/{project} · Ctrl-] to review · Ctrl-b then 1 for projects", flush=True)
        return ai.cmd_session(ai.load_conf(request["node"]), tool, mode=request["mode"], herdr=link)


def problem(exc):
    if isinstance(exc, (ai.pm.Abort, ex.HostIssue)):
        return ai.clean(exc, 600)
    if isinstance(exc, subprocess.SubprocessError):
        return "Herdr command failed. Check the host session with pvem herdr and the per-login logs in /run."
    if isinstance(exc, urllib.error.URLError):
        return "Could not download Herdr. Check GitHub access or use pvem herdr install --file PATH."
    return "Could not open the requested PVEM workspace. Check project, operator permissions and host setup."


def main(argv):
    parser = argparse.ArgumentParser(
        prog="pvem herdr", description="Open the PVEM Herdr workspace on this operator host."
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
    parser.add_argument("--pane", action="store_true", help=argparse.SUPPRESS)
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
    if args.action not in (*ai.TOOLS, "both") and (args.node or args.mode):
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
    if args.action == "list":
        projects()
        return 0
    ai.need_tty()
    if args.pane:
        app = Workspace(runtime(), os.environ["PVEM_HERDR_SESSION"])
        ticket = os.environ.pop("PVEM_LAUNCH", None)
        if ticket:
            try:
                rc = app.agent(ticket)
            except ERRORS as exc:
                print(problem(exc))
                rc = 1
            if rc:
                input("Agent stopped. Return to close this tab.")
            return rc
        return app.control()
    if args.action == "forget":
        handoffs.HostLink("claude", project_name(args.project)).forget()
        return 0
    if not install():
        return 0
    ex.folders(create=True)
    app = Workspace.open()
    if args.action in (*ai.TOOLS, "both"):
        app.start(args.action, args.project, args.node, args.mode)
    elif args.action in ("resume", "review"):
        app.resume(args.project, args.action == "review")
    return subprocess.call(app.cmd, cwd=app.home, env=app.env)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (KeyboardInterrupt, EOFError):
        sys.exit(130)
    except ERRORS as exc:
        sys.exit(problem(exc))
