#!/usr/bin/python3
"""Entry point for the optional Crescendo package."""
import argparse
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from crescendo import channel, chat, context, pairing


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(prog="pvem-workspaces")
    commands = parser.add_subparsers(dest="command", required=True)
    cmd = commands.add_parser("chat").add_subparsers(dest="action", required=True)
    cmd.add_parser("list")
    cmd.add_parser("watch")
    start = cmd.add_parser("start")
    start.add_argument("context")
    start.add_argument("tool", choices=("claude", "codex"))
    cmd.add_parser("attach").add_argument("session", nargs="?")
    commands.add_parser("context").add_argument("key")
    pair = commands.add_parser("pair")
    pair.add_argument("action", choices=("invite", "approve", "revoke"))
    pair.add_argument("key")
    pair.add_argument("device")
    commands.add_parser("readiness-digest")
    commands.add_parser("api-digest")
    commands.add_parser("terraform-digest")
    bridge = commands.add_parser("bridge")
    bridge.add_argument("key")
    bridge.add_argument("device")
    bridge.add_argument("enrollment")
    commands.add_parser("serve").add_argument("role", choices=tuple(channel.SOCKETS))
    commands.add_parser("review").add_argument("job")
    args = parser.parse_args()
    if args.command == "readiness-digest":
        from crescendo.runner import playbook
        print(playbook()[0])
        return 0
    if args.command == "api-digest":
        from crescendo.pve import destination
        print(destination()[2])
        return 0
    if args.command == "terraform-digest":
        from crescendo.planner import project_digest
        print(project_digest())
        return 0
    if args.command == "pair":
        pairing.manage(args.action, args.key, args.device)
        return 0
    if args.command == "chat":
        return chat.run(args)
    if args.command == "serve":
        channel.serve(args.role)
        return 0
    if args.command == "bridge":
        result = channel.bridge(args.key, args.device, args.enrollment)
    elif args.command == "review":
        result = channel.review(args.job)
    else:
        result = context.summary(args.key, context.context(args.key))
    print(context.encode(result).decode())
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        # Never echo platform messages, credentials or raw upstream responses.
        print("PVEM Workspaces request refused or unavailable (" + type(exc).__name__ + ")", file=sys.stderr)
        sys.exit(1)
