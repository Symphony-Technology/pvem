"""One private tmux server per existing operator. Never attach a machine key."""

import os
import re
import secrets
import select
import shlex
from pathlib import Path
import subprocess
import sys
import termios
import time
import tty

from . import context as ctx

TMUX = ["/usr/bin/tmux", "-L", "pvem-workspaces", "-f", "/dev/null"]
AI = "/usr/lib/pve-maint/pvem_ai.py"
NAME = re.compile(rf"cw-({ctx.IDENT})-(codex|claude)-([a-f0-9]{{64}})-[a-f0-9]{{12}}")


def sessions():
    result = subprocess.run([*TMUX, "list-sessions", "-F", "#{session_name} #{session_attached}"],
                            capture_output=True, text=True)
    rows = {}
    for line in result.stdout.splitlines():
        name, _, attached = line.partition(" ")
        if NAME.fullmatch(name) and attached.isdigit():
            rows[name] = int(attached)
    return rows


def chat_argv(tool, node, key, revision):
    return ["/usr/bin/sudo", "--", "/usr/bin/python3", "-I", "-B", AI,
            "session", tool, "--node", node, "--handoff", key, revision]


def permitted(user):
    """Filter the picker and list before disclosing even a stale session label."""
    for name, clients in sessions().items():
        key, _, revision = NAME.fullmatch(name).groups()
        try:
            row = ctx.operator(key, revision, user)
        except (OSError, ValueError, KeyError, TypeError):
            continue
        yield name, clients, row


def _query(*args):
    # A viewer never becomes a tmux client attached to the terminal. In particular,
    # no command inherits its input or changes session_attached or window size.
    result = subprocess.run([*TMUX, *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=2)
    ctx.require(result.returncode == 0 and len(result.stdout) <= 1024 * 1024)
    return result.stdout.decode("utf-8", errors="replace")


def _pane(name, user):
    key, tool, revision = NAME.fullmatch(name).groups()
    row = ctx.operator(key, revision, user)
    info = _query("display-message", "-p", "-t", "=" + name + ":",
                  "#{session_name} #{session_id} #{session_windows} #{window_panes} #{pane_id} "
                  "#{pane_pid} #{pane_dead} #{pane_width} #{pane_height} #{pane_start_command}")
    session, sid, windows, panes, pane, pid, dead, width, height, command = info.rstrip("\n").split(" ", 9)
    ctx.require(session == name and windows == panes == "1" and dead == "0")
    ctx.require(re.fullmatch(r"%[0-9]+", pane) and 0 < int(width) <= 512 and 0 < int(height) <= 256)
    ctx.require(shlex.split(command) == chat_argv(tool, row["node"], key, revision))
    return sid, pane, pid


def _frame(name, user, identity):
    ctx.require(_pane(name, user) == identity)
    # Default capture range is the visible screen. No history, escape sequences,
    # paste buffers, server-side files or forwarding of terminal control codes.
    screen = _query("capture-pane", "-p", "-t", identity[1])
    ctx.require(_pane(name, user) == identity)
    return "".join(c if c == "\n" or c.isprintable() else " " for c in screen)


def watch(name, user):
    identity = _pane(name, user)
    previous = None
    old = termios.tcgetattr(0)
    try:
        tty.setcbreak(0)
        print("\033[?1049h\033[?7l", end="", flush=True)
        while True:
            frame = _frame(name, user, identity)
            size = os.get_terminal_size(1)
            rows = size.lines or 24
            lines = frame.rstrip("\n").split("\n")
            visible = "\n".join(lines[-(rows - 1):]) if rows > 1 else ""
            if (size, visible) != previous:
                print("\033[H\033[2JWatching PVEM chat (read only) - q or Ctrl-C closes\n" + visible,
                      end="", flush=True)
                previous = size, visible
            deadline = time.monotonic() + 0.5
            while (remaining := deadline - time.monotonic()) > 0:
                if select.select([0], [], [], remaining)[0]:
                    data = os.read(0, 4096)
                    if not data or b"q" in data or b"\x03" in data:
                        return 0
    except KeyboardInterrupt:
        return 0
    finally:
        termios.tcsetattr(0, termios.TCSAFLUSH, old)
        print("\033[?7h\033[?1049l", end="", flush=True)


def run(args):
    ctx.require(os.geteuid() != 0 and sys.stdin.isatty() and sys.stdout.isatty())
    user = ctx.login()
    if args.action == "list":
        for name, clients, _ in permitted(user):
            print(name, "attached" if clients else "detached")
        return 0
    if args.action == "start":
        ctx.require(args.tool in ("claude", "codex"))
        if not all(Path(p).is_file() for p in (AI, TMUX[0], "/usr/bin/sudo")):
            print("Start on the PVEM coordinator with tmux, sudo and the handoff build installed.", file=sys.stderr)
            return 1
        key = args.context
        revision = ctx.digest(ctx.context(key))
        row = ctx.operator(key, revision, user)
        ctx.require(row["expires"] - time.time() > 60)
        name = f"cw-{key}-{args.tool}-{revision}-{secrets.token_hex(6)}"
        print("Starting", name, "· Ctrl-B then d detaches. Exit the chat to clean up.", flush=True)
        # Multiple argv entries make tmux exec directly. No user-supplied command.
        command = chat_argv(args.tool, row["node"], key, revision)
        return subprocess.call([*TMUX, "new-session", "-s", name, *command])
    ctx.require(args.action in ("watch", "attach"))
    viewing = args.action == "watch"
    if viewing or not args.session:
        choices = [(name, row) for name, clients, row in permitted(user) if viewing or not clients]
        if not choices:
            print("No permitted PVEM chats for this login." if viewing else "No detached PVEM chats for this login.")
            return 1
        print("Watch only as" if viewing else "Resume control as", user)
        for index, (name, row) in enumerate(choices, 1):
            parsed = NAME.fullmatch(name)
            print(index, parsed[1], parsed[2], name[-12:])
            print(ctx.encode(ctx.summary(parsed[1], row)).decode())
        choice = input("Session number or Return to cancel: ").strip()
        if not choice:
            return 0
        ctx.require(choice.isdecimal() and 1 <= int(choice) <= len(choices))
        selected = choices[int(choice) - 1][0]
        if viewing:
            return watch(selected, user)
        args.session = selected
    match = NAME.fullmatch(args.session)
    ctx.require(match and sessions().get(args.session) == 0)
    key, _, revision = match.groups()
    row = ctx.operator(key, revision, user)
    print(ctx.encode(ctx.summary(key, row)).decode(), flush=True)
    # Test attachment again inside the tmux server, including concurrent clients.
    return subprocess.call([*TMUX, "if-shell", "-F", "-t", "=" + args.session + ":",
                            "#{==:#{session_attached},0}",
                            "attach-session -t =" + args.session,
                            "display-message -p 'Detach the other terminal first'"])
