#!/usr/bin/python3 -I
"""Offline, disposable Debian container only. Exercise two real Herdr tabs with synthetic agents."""

import os
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import patch

ROOT = Path("/pilot")
if (
    not Path("/.dockerenv").exists()
    or Path(__file__).resolve() != ROOT / "tests/check_herdr_linux.py"
    or os.getuid() != 0
    or len(Path("/proc/net/route").read_text().splitlines()) > 1
):
    sys.exit("Requires a private /pilot test copy in an offline container.")
sys.path[0:0] = [str(ROOT), str(ROOT / "tests")]
import test_exchange

import pvem_herdr_ui as ui

MESSAGE = "Claude checked the tests. Codex owns release review."


def synthetic(conf, tool, mode, herdr):
    # Replace the cluster, provider, keyboard decisions and antivirus only.
    # Both independent processes use the production MCP handler and systemd-creds.
    original = ui.ex.credential
    folder = ui.ex.ROOT
    case = test_exchange.Exchange()
    try:
        case.setUp()
        case.session(tool)
        case.q.herdr = herdr
        with patch.object(ui.ex, "ROOT", folder), patch.object(ui.ex, "credential", original):
            if tool == "claude":
                ticket = case.submit("herdr_request", action="publish", revision="empty", summary=MESSAGE)
                case.finish(ticket, "completed")
                marker = "published"
            else:
                event = case.call("herdr_wait", revision="empty")
                assert event["changed"] and event["writer"] == "claude" and "text" not in event
                ticket = case.submit("herdr_request", action="recall", revision=event["revision"])
                case.finish(ticket, "completed")
                assert case.call("herdr_read", request=ticket)["text"] == MESSAGE
                case.call("herdr_read", request=ticket, error=True)
                marker = "received"
            assert MESSAGE.encode() not in herdr.path.read_bytes()
            assert case.allow.call_count == 2
            case.guest.assert_not_called()
    finally:
        case.doCleanups()
    print("Fixture " + marker, flush=True)
    time.sleep(40)
    return 0


def check():
    assert not ui.runtime().exists() and not ui.ex.ROOT.exists()
    ui.ex.folders(create=True)
    ui.CONFIG = ui.CONFIG.replace(str(ui.PANE), str(Path(__file__).resolve()))
    with patch.object(ui, "plan", return_value=[("codex", "demo"), ("claude", "demo")]):
        app = ui.Workspace.open()
        try:
            app.start("both", "alpha")
            for _ in range(60):
                panes = app.api("pane", "list")["panes"]
                outputs = [
                    subprocess.check_output([*app.cmd, "pane", "read", p["pane_id"]], env=app.env)
                    for p in panes
                ]
                if (
                    len(outputs) == 3
                    and b"Fixture received" in outputs[1]
                    and b"Fixture published" in outputs[2]
                ):
                    break
                time.sleep(0.2)
            else:
                raise AssertionError(outputs)
            assert ui.Workspace.open().name == app.name
            assert [t["label"] for t in app.tabs()] == ["PVEM", "codex/alpha", "claude/alpha"]
            assert ui.handoffs.saved_projects() == ["alpha"]
            print("PASS dual Linux Herdr tabs, approved MCP publish, wait, one-time recall and reconnect.")
        finally:
            subprocess.run([*app.cmd, "server", "stop"], env=app.env, check=True)


if __name__ == "__main__":
    os.umask(0o077)
    if "HERDR_PANE_ID" in os.environ:
        with patch.object(ui.ai, "cmd_session", synthetic), patch.object(ui.ai, "load_conf", return_value={}):
            sys.exit(ui.main(["--pane"]))
    else:
        check()
