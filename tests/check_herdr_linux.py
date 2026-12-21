#!/usr/bin/python3 -I
"""Run inside an offline disposable Debian test container. No real cluster or provider."""

import json
import os
import pty
import select
import subprocess
import sys
import termios
import time
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar
from unittest.mock import Mock, patch

ROOT = Path("/pilot")
if (
    not Path("/.dockerenv").exists()
    or Path(__file__).resolve() != ROOT / "tests/check_herdr_linux.py"
    or os.getuid() != 0
    or len(Path("/proc/net/route").read_text().splitlines()) > 1
):
    sys.exit("Requires a private /pilot test copy in an offline container.")
sys.path.insert(0, str(ROOT))
import pvem_herdr_ui as ui

ai = ui.ai
BRIDGE = "/usr/local/sbin/pvem-ai-bridge"
RUN = ["runuser", "-u", "ai", "--", "env", "TERM=xterm-256color"]
CMD = RUN + ["/opt/pvem-herdr/herdr", "--session", "pvem"]
MESSAGE = "Claude checked the tests. Codex owns release review."
AGENT = """#!/usr/bin/python3 -I
import json, os, pwd, runpy, time
from pathlib import Path
home = Path.home()
name = pwd.getpwuid(os.getuid()).pw_name
tool = name[5:]
assert name == 'pvem-' + Path(__file__).name and home == Path('/home') / name
assert Path.cwd() == Path('/home/ai/work')
assert json.loads(Path('/opt/pvem-herdr/context.json').read_text())['text'] == __SUMMARY__
other = 'claude' if tool == 'codex' else 'codex'
assert not os.access('/home/pvem-' + other, os.R_OK)
assert not os.access('/run/pvem-herdr/' + other, os.R_OK)
assert not os.access('/opt/pvem-herdr/context.json', os.W_OK)
assert not os.access('/var/lib/pve-maint/exchange/memory', os.R_OK)
assert 'HERDR_SOCKET' not in os.environ
assert not os.access('/home/ai/.config/herdr/sessions/pvem/herdr.sock', os.W_OK)
key = 'ANTHROPIC_API_KEY' if tool == 'claude' else 'OPENAI_API_KEY'
assert os.getenv(key) == 'synthetic-' + tool
assert ('OPENAI_API_KEY' if tool == 'claude' else 'ANTHROPIC_API_KEY') not in os.environ
assert not (home / '.pvem-key').exists()
assert (home / 'work').samefile(Path.cwd())
mcp = runpy.run_path('/usr/local/bin/pvem-mcp')
result = mcp['relay']({'kind':'operation', 'provider':other, 'target':'herdr_status','args':{}},10)
assert "output" in result and json.loads(result['output'])['tool'] == tool, result
Path(tool).write_text('shared')
print('ready ' + tool, flush=True)
time.sleep(45)
""".replace("__SUMMARY__", repr(MESSAGE))


class Guest:
    node = SimpleNamespace(name="fixture")
    cluster = SimpleNamespace(local="test")
    conf: ClassVar = dict(ai.DEFAULTS)
    push = ai.Env.push

    def run(self, cmd):
        if cmd.startswith("test -s "):
            return SimpleNamespace(returncode=int("-login.cred" in cmd))
        # Replace only the node vault and QEMU transport with synthetic input.
        script = cmd.split(" -- /bin/bash -c ")[1]
        tool = "claude" if "ai-anthropic.cred" in cmd else "codex"
        self.gmust(212, "bash -c " + script, "fixture key", "synthetic-" + tool)
        return SimpleNamespace(returncode=0, stdout='{"exitcode":0,"exited":1}')

    def gexec(self, vmid, cmd, input=None, timeout=30):
        return 0, self.gmust(vmid, cmd, "fixture", input), ""

    def gmust(self, vmid, cmd, what, input=None):
        assert vmid == 212
        return subprocess.check_output(["bash", "-ec", cmd], text=True, input=input)

    def ssh_vm(self, user, key, ip, kh, command):
        assert user == "pvembridge" and command == "stage-herdr"
        return "runuser -u pvembridge -- env SSH_ORIGINAL_COMMAND=stage-herdr " + BRIDGE

    def must(self, cmd, what, input):
        self.gmust(212, cmd, what, input)


def detach(pid, fd):
    # Drain the rendered screen so the terminal can finish drawing before quitting.
    os.write(fd, b"\x02q")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        child, status = os.waitpid(pid, os.WNOHANG)
        if child:
            assert status == 0, status
            return
        if select.select([fd], [], [], 0.2)[0]:
            try:
                os.read(fd, 65536)
            except OSError:
                pass
    raise AssertionError("Herdr did not detach")


def check():
    os.environ["TERM"] = "xterm-256color"
    env = Guest()
    vm = ai.SessionVM(env, "test")
    vm.vmid, vm.guest_tools = 212, tuple(sys.argv[1:]) or ai.TOOLS
    env.gmust(
        212,
        """groupadd pvemai
useradd -m -G pvemai ai
useradd -m -G pvemai -d /var/lib/pvembridge pvembridge
install -d -m0700 -o ai -g ai /home/ai/work
install -d -m0700 /var/lib/pve-maint""",
        "fixture",
    )
    files = ai.AI_FILES / "vm"
    env.push(212, (files / "pvem-ai-bridge").read_text(), BRIDGE, "0755")
    env.push(212, (files / "pvem-mcp").read_text(), "/usr/local/bin/pvem-mcp", "0755")
    env.push(212, json.dumps(ai.ops.TOOLS), "/usr/local/share/pvem/tools.json")
    env.push(212, (files / "profile-pvem-ai.sh").read_text(), "/etc/profile.d/pvem-ai.sh")
    for name in vm.guest_tools:
        env.push(212, AGENT, "/usr/local/bin/" + name, "0755")
    ui.install(Path("/src/dist/herdr-tests/herdr-linux-" + os.uname().machine), yes=True)
    assert not os.access(ui.BIN, os.X_OK)
    ui.ex.folders(create=True)
    link = ui.handoffs.HostLink("claude", "alpha")
    link.call("publish", revision="empty", code=link.code, text=MESSAGE)
    assert MESSAGE.encode() not in link.path.read_bytes()
    app = ui.Workspace("alpha")
    approver = ai.Approver(ROOT / "Makefile", "fixture", env)
    approver.exchange = app
    approver.log = Mock()
    with (
        patch.object(ui.ex, "approve", return_value=True) as consent,
        patch.object(ui.ex, "isolated", return_value={"files": 1, "sha256": ui.ex.sha(MESSAGE.encode())}),
    ):
        app.prepare(vm, approver)
        assert consent.call_count == 2
    for provider in vm.guest_tools:
        vm.inject(provider, None)
    bridge = subprocess.Popen(
        ["runuser", "-u", "pvembridge", "--", BRIDGE],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        bufsize=0,
    )
    assert bridge.stdout.readline() == b"PVEM-BRIDGE-READY\n"
    pid, fd = pty.fork()
    if not pid:
        termios.tcsetwinsize(0, (42, 140))
        os.execvp("runuser", RUN + ["SSH_ORIGINAL_COMMAND=herdr", "/usr/local/bin/pvem-ai-session"])
    term = b""
    try:
        start = time.monotonic()
        while time.monotonic() - start < 12:
            for stream in select.select([fd, bridge.stdout], [], [], 0.2)[0]:
                if stream == fd:
                    term += os.read(fd, 65536)
                else:
                    req = json.loads(bridge.stdout.readline())
                    bridge.stdin.write((json.dumps(approver.handle(req)) + "\n").encode())
                    bridge.stdin.flush()
            if all(Path("/home/ai/work", t).exists() for t in vm.guest_tools):
                break
        panes = json.loads(subprocess.check_output(CMD + ["pane", "list"]))["result"]["panes"]
        outputs = [subprocess.check_output(CMD + ["pane", "read", p["pane_id"]]) for p in panes]
        assert len(panes) == len(vm.guest_tools) + 1, outputs
        for t in vm.guest_tools:
            assert any(("ready " + t).encode() in o for o in outputs), outputs
        detach(pid, fd)
        # A new guest SSH channel attaches to the same server and existing tabs.
        os.close(fd)
        pid, fd = pty.fork()
        if not pid:
            termios.tcsetwinsize(0, (42, 140))
            os.execvp("runuser", RUN + ["SSH_ORIGINAL_COMMAND=herdr", "/usr/local/bin/pvem-ai-session"])
        screen = b""
        while b"ready" not in screen:
            assert select.select([fd], [], [], 4)[0], screen[-300:]
            screen += os.read(fd, 65536)
        detach(pid, fd)
        after = json.loads(subprocess.check_output(CMD + ["pane", "list"]))["result"]["panes"]
        assert [p["pane_id"] for p in after] == [p["pane_id"] for p in panes]
        print(
            "PASS unprivileged guest Herdr, shared work, private users, routed MCP, approved context and reattach",
            vm.guest_tools,
        )
    except BaseException:
        print(term[-230:])
        raise
    finally:
        os.close(fd)
        bridge.stdin.close()
        bridge.wait(timeout=5)
        subprocess.run(CMD + ["server", "stop"], check=False)


if __name__ == "__main__":
    check()
