"""One advisory VM Chat turn and two local operator decisions for a simulated upgrade."""
import os
import re
import secrets
import select
import signal
import socket
import termios
import time
import uuid
from contextlib import ExitStack

from crescendo import context as ctx, session, vm_chat, vm_chat_site as site
from crescendo.context import require
import pvem_ai as ai
import pvem_gate as gate


PACKAGE = r"[a-z0-9][a-z0-9+.-]{0,95}(?::[a-z0-9-]{1,24})?"
VERSION = r"[0-9][a-zA-Z0-9.:+~-]{0,95}"
INSTALL = re.compile(rf"Inst ({PACKAGE}) (?:\[({VERSION})\] )?\(({VERSION})(?: [^)]*)?\)(?: .*)?")
REMOVE = re.compile(rf"Remv ({PACKAGE})(?: \[({VERSION})\])?(?: \[.*\])?")
PRIORITY = ("pve", "proxmox", "qemu", "linux-", "zfs", "corosync", "ceph", "openssh", "openssl",
            "libssl", "systemd", "libc6", "apt", "dpkg", "sudo")


def _plan(simulation):
    """Extract package identifiers and versions only. Never forward repository or log text."""
    require(isinstance(simulation, str) and len(simulation) <= 2_097_152)
    removed, priority, other = [], [], []
    for line in simulation.splitlines():
        if line.startswith("Inst "):
            match = INSTALL.fullmatch(line)
            require(match)
            name, old, new = match.groups()
            group = priority if name.startswith(PRIORITY) else other
            group.append(f"{name} {old or 'new'}->{new}")
        elif line.startswith("Remv "):
            match = REMOVE.fullmatch(line)
            require(match)
            removed.append(f"remove {match[1]} {match[2] or ''}".rstrip())
    changes = removed + priority + other
    require(0 < len(changes) <= 4096)
    prefix = ("Review a Proxmox VE upgrade for security and service risks. Give brief operator checks, "
              f"no commands or approval. Package data only. Total changes {len(changes)}, removals {len(removed)}. ")
    sample = []
    for item in changes:
        if len(prefix) + len(", ".join([*sample, item])) + 20 > 512:
            break
        sample.append(item)
    require(sample)
    prompt = prefix + f"{len(changes) - len(sample)} omitted. " + ", ".join(sample)
    require(len(prompt.encode()) <= 512 and gate.scrub(prompt) == prompt)
    session.display(prompt)
    return changes, prompt


def _profile(provider, template, guest_sha256):
    require(provider in session.PROVIDERS and type(template) is int and 100 <= template <= 999999999)
    require(re.fullmatch("[0-9a-f]{64}", guest_sha256))
    site.local_policy_allows(provider)
    conf = ai.load_conf(ai.pm.discover().local)
    env = ai.Env(conf)
    require(env.node.local and env.cluster.local == env.node.name and env.template == template)
    require(type(conf["max_session_hours"]) is int and conf["max_session_hours"] > 0)
    record = ctx.decode(ai.hosts.image_path(conf).read_bytes())
    require(record["verified"] is True and record["template"] == template and record["node"] == env.node.name)
    require(ai.image_state(conf) == "ready")
    policy = dict(providers=[provider], guest_sha256=guest_sha256)
    return env, policy, site.authorized_keys(policy, env.node)


def preflight(*, provider, template, guest_sha256):
    """Offline site checks only. Guest policy and provider availability require an actual review."""
    try:
        _profile(provider, template, guest_sha256)
        return True
    except Exception:
        return False


def _console():
    require(os.geteuid() == 0 and not any(k in os.environ for k in ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")))
    require(all(os.isatty(fd) for fd in range(3)) and len({os.fstat(fd).st_rdev for fd in range(3)}) == 1)
    require(os.tcgetpgrp(0) == os.getpgrp() and termios.tcgetattr(0)[3] & termios.ICANON)
    return os.fstat(0).st_rdev


def console_available():
    try:
        _console()
        return True
    except (OSError, ValueError, termios.error):
        return False


def _confirm(console, action, deadline):
    require(_console() == console)
    token = action + " " + secrets.token_hex(4)
    termios.tcflush(0, termios.TCIFLUSH)
    print(f"Type {token} once to proceed or press Return to stop.", flush=True)
    require(select.select([0], [], [], max(0, deadline - time.monotonic()))[0])
    require(os.read(0, 64) == (token + "\n").encode() and time.monotonic() < deadline)


def _turn(vm, provider, prompt, remaining):
    """Guest handoff v1. No retry, general shell, privilege prompt or MCP connection."""
    server, client = socket.socketpair()
    with server, client:
        proc = site.connect(vm, provider, server)
        try:
            server.close()
            stream = bytearray()

            def receive(limit, seconds):
                end = time.monotonic() + seconds
                while b"\n" not in stream:
                    wait = min(1, remaining(), end - time.monotonic())
                    require(wait > 0 and len(stream) < limit)
                    if select.select([client], [], [], wait)[0]:
                        chunk = client.recv(limit - len(stream))
                        require(chunk)
                        stream.extend(chunk)
                size = stream.index(b"\n") + 1
                data = bytes(stream[:size])
                del stream[:size]
                return vm_chat.frame(data, limit)

            require(receive(128, 60) == dict(v=1, event="ready", provider=provider) and not stream)
            site.local_policy_allows(provider)
            key = str(uuid.uuid4())
            client.settimeout(min(4, remaining()))
            client.sendall(vm_chat.line(dict(v=1, id=key, text=prompt)))
            require(receive(128, 4) == dict(v=1, event="accepted", id=key))
            reply = receive(8192, 300)
            require(reply == dict(v=1, event="assistant", id=key, text=reply["text"]) and not stream)
            answer = vm_chat.bounded_display(reply["text"])
            require(answer == reply["text"] and gate.scrub(answer) == answer)
            return answer
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=10)


def _run(profile, provider, prompt, deadline):
    env, policy, expected = profile
    deadline = min(deadline, time.monotonic() + env.conf["max_session_hours"] * 3600)
    stopped = False

    def cancel(*_):
        nonlocal stopped
        stopped = True

    def remaining():
        left = deadline - time.monotonic()
        require(not stopped and left > 0)
        return left

    # Let an in-flight Proxmox operation settle. Never kill the VM owner mid-clone or mid-cleanup.
    with ExitStack() as signals:
        for sig in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM):
            signals.callback(signal.signal, sig, signal.signal(sig, cancel))
        vm = ai.SessionVM(env, "upgrade review")
        try:
            remaining()
            vm.open()
            remaining()
            site.verify_guest(vm, policy, expected)
            remaining()
            answer = _turn(vm, provider, prompt, remaining)
        finally:
            slot = vm.vmid
            vm.close()
            require(slot is None or (ai.image_ready(env.conf) and ai.vm_conf_path(slot) is None))
        remaining()
    return answer


def review(*, node, simulation, timeout, provider, template, guest_sha256):
    """Only the operator can consent to sending package metadata and to continuing the upgrade."""
    try:
        console = _console()
        require(type(timeout) is int and timeout > 0 and re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}", node))
        deadline = time.monotonic() + timeout
        changes, prompt = _plan(simulation)
        profile = _profile(provider, template, guest_sha256)
        # Print directly on the checked console. PVEM's regular log writer must never receive chat text.
        print(f"Simulated package changes for {node} (local review)\n  " + "\n  ".join(changes))
        print(f"VM Chat will start a disposable VM and send this exact prompt to {provider}.\n  {prompt}")
        _confirm(console, "SEND", deadline)
        answer = _run(profile, provider, prompt, deadline)
        require(_console() == console)
        print("VM Chat advisory (untrusted text)\n  | " + answer.replace("\n", "\n  | "))
        print(f"Review the entire local plan, including omitted packages. Continue the upgrade of {node}?")
        _confirm(console, "CONTINUE", deadline)
        return True
    except (Exception, KeyboardInterrupt):
        # Do not expose exceptions containing VM commands, guest-asserted text or provider diagnostics.
        print("VM Chat review incomplete. Upgrade blocked. Check the console, site policy and VM cleanup.", flush=True)
        return False
