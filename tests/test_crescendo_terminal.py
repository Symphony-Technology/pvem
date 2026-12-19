"""C2: real disposable tmux/PTY, synthetic login, no sudo or AI provider."""
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import tempfile
import termios
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from crescendo import chat
from test_crescendo import SITE


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("tmux"), "Linux tmux rehearsal")
class Handoff(unittest.TestCase):
    def setUp(self):
        self.children = {}
        self.enterContext(patch.object(chat, "TMUX", ["/usr/bin/tmux", "-L", f"cw-test-{os.getpid()}", "-f", "/dev/null"]))
        self.addCleanup(subprocess.run, [*chat.TMUX, "kill-server"], capture_output=True)
        self.enterContext(patch.object(chat.Path, "is_file", return_value=True))
        self.enterContext(patch.object(chat.ctx, "login", return_value="alice"))
        self.enterContext(patch.object(chat.ctx, "protected", return_value=SITE))
        program = "import os; print('READY', os.getpid(), flush=True); print('echo', input(), flush=True)"
        self.enterContext(patch.object(chat, "chat_argv", return_value=[sys.executable, "-u", "-c", program]))

    def terminal(self, **kwargs):
        pid, fd = pty.fork()
        if not pid:
            os.environ["TERM"] = "xterm-256color"
            try:
                with patch.object(chat.os, "geteuid", return_value=1000):
                    os._exit(chat.run(SimpleNamespace(**kwargs)))
            except BaseException:
                os._exit(1)
        self.children[fd] = pid
        def reap():
            os.close(fd)
            if self.children.pop(fd, None) and not os.waitpid(pid, os.WNOHANG)[0]:
                os.kill(pid, signal.SIGTERM)
                os.waitpid(pid, 0)
        self.addCleanup(reap)
        return fd

    def rejected(self, fd):
        pid, status = os.waitpid(self.children[fd], os.WNOHANG)
        if not pid:
            return False
        del self.children[fd]
        self.assertEqual(os.waitstatus_to_exitcode(status), 1)
        return True

    def wait_until(self, fd, predicate):
        deadline, data = time.monotonic() + 5, b""
        while time.monotonic() < deadline:
            if predicate(data):
                return
            if select.select([fd], [], [], 0.05)[0]:
                try:
                    data += os.read(fd, 65536)
                except OSError:
                    time.sleep(.02)
        self.fail(repr(data[-600:]))

    def test_C2_detach_resume_and_exit(self):
        first = self.terminal(action="start", context="blog", tool="codex")
        self.wait_until(first, lambda data: b"READY" in data)
        name, = chat.sessions()
        def pane():
            return subprocess.check_output([*chat.TMUX, "display-message", "-p", "-t", name, "#{pane_pid}"])
        original = pane()
        os.write(first, b"\x02d")
        self.wait_until(first, lambda _: chat.sessions().get(name) == 0)
        second = self.terminal(action="attach", session=name)
        self.wait_until(second, lambda data: b"READY" in data and chat.sessions().get(name) == 1)
        self.assertEqual(original, pane())
        os.write(second, b"done\r")
        self.wait_until(second, lambda _: name not in chat.sessions())

    def choose(self, action):
        fd = self.terminal(action=action, session=None)
        self.wait_until(fd, lambda data: b"Session number" in data and b"CHG-7" in data)
        os.write(fd, b"1\r")
        return fd

    def test_watch_cannot_write_resize_or_prevent_handoff(self):
        first = self.terminal(action="start", context="blog", tool="claude")
        self.wait_until(first, lambda data: b"READY" in data)
        name, = chat.sessions()
        def identity():
            return subprocess.check_output([*chat.TMUX, "display-message", "-p", "-t", "=" + name + ":",
                                            "#{pane_pid} #{pane_width} #{pane_height}"])
        original = identity()
        viewer = self.choose("watch")
        self.wait_until(viewer, lambda data: b"read only" in data and b"READY" in data)
        termios.tcsetwinsize(viewer, (9, 40))
        os.write(viewer, b"approve\r\x02d")
        os.write(first, b"operator")
        self.wait_until(viewer, lambda data: b"operator" in data)
        self.assertEqual(chat.sessions(), {name: 1})
        self.assertEqual(identity(), original)
        os.write(first, b"\x02d")
        self.wait_until(first, lambda _: chat.sessions().get(name) == 0)
        # Two recovery pickers can be open. Only the first selection gets control.
        late = self.terminal(action="attach", session=None)
        self.wait_until(late, lambda data: b"Session number" in data)
        resumed = self.choose("attach")
        self.wait_until(resumed, lambda data: b"operator" in data)
        os.write(late, b"1\r")
        self.wait_until(late, lambda _: self.rejected(late))
        os.write(resumed, b"-resumed")
        self.wait_until(viewer, lambda data: b"operator-resumed" in data)
        self.assertEqual(chat.sessions(), {name: 1})
        self.assertEqual(identity(), original)
        os.write(viewer, b"q")
        self.wait_until(viewer, lambda data: b"\x1b[?1049l" in data)
        os.write(resumed, b"\r")
        self.wait_until(resumed, lambda _: name not in chat.sessions())

    def test_detached_watch_closes_on_interrupt_or_context_change(self):
        first = self.terminal(action="start", context="blog", tool="codex")
        self.wait_until(first, lambda data: b"READY" in data)
        name, = chat.sessions()
        os.write(first, b"\x02d")
        self.wait_until(first, lambda _: chat.sessions().get(name) == 0)
        with tempfile.TemporaryDirectory() as root:
            policy = chat.Path(root) / "scope"
            policy.write_bytes(chat.ctx.encode(SITE))
            with patch.object(chat.ctx, "protected", side_effect=lambda _: chat.ctx.decode(policy.read_bytes())):
                for cancel in ("interrupt", "revoked"):
                    fd = self.choose("watch")
                    self.wait_until(fd, lambda data: b"READY" in data)
                    if cancel == "interrupt":
                        os.write(fd, b"\x03")
                    else:
                        policy.write_bytes(chat.ctx.encode(dict(SITE, operators=[])))
                    self.wait_until(fd, lambda data: b"\x1b[?1049l" in data)
                    self.assertEqual(chat.sessions(), {name: 0})
