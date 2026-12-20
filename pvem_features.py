#!/usr/bin/python3 -IB
"""Installed entry point for the built-in PVEM feature commands."""
import os
from pathlib import Path
import resource
import signal
import sys

HELP = """Use a private local console outside SSH. Run as root or use your regular login.
Changes and private Core pairing status use existing sudo permissions. If sudo is absent, use root.
Run pvem pair for guided Core or direct Mac pairing. See pvem help crescendo core.
New workers use the pvem-cw-operator service account. No Linux login is requested.
Choose workspace, environment and stack on the Mac with CW2. Approve at the console.
For an existing worker, CW1 keeps the saved scope. See pvem help crescendo pairing."""


def _dispatch(feature, argv):
    args = tuple(argv)
    if os.geteuid() != 0:
        # Use the same closed command grammar as the privileged entry point.
        # Reads, feature checks and invalid input must never start sudo.
        try:
            action, params = feature._parse(args)
        except (feature.Refused, ValueError):
            pass
        else:
            if feature._remote() or not feature._console():
                print("Use a private local console outside SSH for Crescendo changes.", file=sys.stderr)
                return 1
            if action == "pair" and len(params) == 3:
                try:
                    feature.direct_pair._address(params[2], True, False)
                except ValueError:
                    print("Enter the approved Mac's private NetBird IPv4 address.", file=sys.stderr)
                    return 1
            # Replace the caller so only sudo handles authentication. Never
            # elevate the interpreter, a checkout path, Make, or a shell string.
            sudo = "/usr/bin/sudo"
            print("Requesting root through sudo. If unavailable, ask the worker administrator.", file=sys.stderr)
            try:
                os.execve(sudo, [sudo, "-u", "root", "--", "/usr/sbin/pvem", *args], dict(os.environ))
            except OSError:
                print("Cannot start sudo. Ask root to run this command at the private worker console.", file=sys.stderr)
            return 1

    result = feature.main(argv)
    if args in (("features",), ("features", "--help"), ("crescendo", "--help"), ("pair", "--help")):
        print(HELP)
    elif (os.geteuid() != 0 and args in (("connections",), ("crescendo", "status"))
          and not feature._remote() and feature._console()):
        print("For full grant checks, an authorized operator can run sudo /usr/sbin/pvem connections.")
    return result


def main(argv=None):
    remote = any(name in os.environ for name in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"))
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin", LANG="C.UTF-8")
    if remote:
        os.environ["SSH_CONNECTION"] = "remote"
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, signal.default_int_handler)
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from crescendo import feature
    return _dispatch(feature, sys.argv[1:] if argv is None else argv)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (Exception, KeyboardInterrupt):
        if os.isatty(2):
            print("Crescendo unavailable. Check the PVEM installation.", file=sys.stderr)
        sys.exit(1)
