"""Operator chat protocol tests with no real identities, VM or provider."""
import contextlib
import io
import shlex
import sys
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import crescendo_cli
import pvem_ai
from crescendo import channel, chat, context as ctx, operations
from test_crescendo import SITE, ID


class OperatorChat(unittest.TestCase):
    def setUp(self):
        self.row = dict(SITE)
        self.revision = ctx.digest(self.row)
        self.name = f"cw-blog-claude-{self.revision}-012345abcdef"
        self.login = self.enterContext(patch.object(ctx, "login", return_value="alice"))
        self.enterContext(patch.object(ctx, "protected", return_value=self.row))
        self.enterContext(patch.object(chat.os, "geteuid", return_value=1000))
        self.enterContext(patch.object(chat.Path, "is_file", return_value=True))
        self.sessions = self.enterContext(patch.object(chat, "sessions", return_value={self.name: 1}))
        self.call = self.enterContext(patch.object(chat.subprocess, "call", return_value=0))
        self.out = self.enterContext(contextlib.redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(sys.stdout, "isatty", return_value=True))
        self.enterContext(patch.object(sys.stdin, "isatty", return_value=True))

    def test_start_exact_arguments_and_real_ai_parser(self):
        for tool in ("codex", "claude"):
            chat.run(SimpleNamespace(action="start", context="blog", tool=tool))
            command = self.call.call_args.args[0]
            expected = chat.chat_argv(tool, SITE["node"], "blog", self.revision)
            self.assertEqual(command[:len(chat.TMUX)+2], [*chat.TMUX, "new-session", "-s"])
            self.assertEqual(command[len(chat.TMUX)+3:], expected)
            with (patch.object(pvem_ai.os, "geteuid", return_value=0),
                  patch.object(pvem_ai, "load_conf", return_value={}) as conf,
                  patch.object(pvem_ai, "cmd_session", return_value=0) as session):
                self.assertEqual(pvem_ai.main(expected[expected.index(chat.AI)+1:]), 0)
                conf.assert_called_once_with(SITE["node"])
                session.assert_called_once_with({}, tool, ["blog", self.revision])
        self.assertEqual(self.call.call_count, 2)

    def test_context_and_tool_refusals_never_launch(self):
        args = SimpleNamespace(action="start", context="blog", tool="shell")
        with self.assertRaises(ValueError):
            chat.run(args)
        args.tool = "codex"
        for key in ("../other", "blog;touch", "blog extra"):
            args.context = key
            with self.assertRaises(ValueError):
                chat.run(args)
        args.context = "blog"
        self.row["expires"] = int(time.time()) + 30
        with self.assertRaises(ValueError):
            chat.run(args)
        self.call.assert_not_called()

    def test_watch_has_no_target_or_fallback_to_attach(self):
        with patch.object(sys, "argv", ["pvem-workspaces", "chat", "watch", self.name]), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            crescendo_cli.main()
        with patch.object(sys, "argv", ["pvem-workspaces", "chat", "watch"]), \
                patch("builtins.input", return_value=""):
            self.assertEqual(crescendo_cli.main(), 0)
        with patch("builtins.input", return_value="1"), patch.object(chat, "_query", return_value="wrong"), \
                self.assertRaises(ValueError):
            chat.run(SimpleNamespace(action="watch"))
        self.call.assert_not_called()

    def test_unauthorized_and_stale_context_are_not_listed(self):
        for login, change in (("bob", {}), ("alice", {"change":"CHG-9"}), ("alice", {"expires":0})):
            self.login.return_value = login
            self.row.update(change)
            chat.run(SimpleNamespace(action="list"))
            self.assertEqual(chat.run(SimpleNamespace(action="watch")), 1)
        self.assertNotIn("blog", self.out.getvalue())
        self.call.assert_not_called()

    def test_attach_revalidates_after_explicit_selection(self):
        self.sessions.return_value = {self.name: 0}
        def revoke(_):
            self.row["operators"] = []
            return "1"
        with patch("builtins.input", side_effect=revoke), self.assertRaises(ValueError):
            chat.run(SimpleNamespace(action="attach", session=None))
        self.assertIn("Resume control as alice", self.out.getvalue())
        self.assertIn("CHG-7", self.out.getvalue())
        self.call.assert_not_called()

    def test_screen_only_exact_pane_and_revocation_during_refresh(self):
        command = shlex.join(chat.chat_argv("claude", SITE["node"], "blog", self.revision))
        info = f"{self.name} $0 1 1 %1 432 0 80 24 {command}"
        identity = ("$0", "%1", "432")
        with patch.object(chat, "_query", side_effect=[info, "ok\x1b]52;\x07\nnext\u202e", info]) as query:
            self.assertEqual(chat._frame(self.name, "alice", identity), "ok ]52; \nnext ")
            self.assertEqual(query.call_args_list[1].args, ("capture-pane", "-p", "-t", "%1"))
        for bad in (info.replace(command, "/bin/sh"), info.replace("1 1 %1", "1 2 %1"),
                    info.replace("%1", "%2"), info.replace("432", "433"), info.replace("0 80", "1 80")):
            with patch.object(chat, "_query", side_effect=[info, "secret", bad]), self.assertRaises(ValueError):
                chat._frame(self.name, "alice", identity)
        def revoke(*args):
            if args[0] == "capture-pane":
                self.row["operators"] = []
                return "secret"
            return info
        with patch.object(chat, "_query", side_effect=revoke), self.assertRaises(ValueError):
            chat._frame(self.name, "alice", identity)
        self.assertNotIn("secret", self.out.getvalue())

    def test_machine_channels_have_no_operator_verbs(self):
        for method in ("chat.start", "chat.attach", "chat.watch", "chat.list"):
            req = dict(v=1, id=ID, method=method, context="blog", revision=self.revision)
            with self.assertRaises(ValueError):
                operations.authorize("blog", "view", req, ("agent.snapshot", "fleet.read", "fleet.capacity"))
            msg = dict(key="blog", device="view", request=req, enrollment="test")
            with patch.object(channel.pairing, "current", return_value="test"), self.assertRaises(ValueError):
                channel.dispatch("reader", "pvem-bridge", msg)
