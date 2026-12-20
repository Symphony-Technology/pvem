"""Disposable coordinator state only. No systemd, journal, hosts, users or listeners."""
import contextlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import crescendo
from crescendo import feature as f, local_snapshot, log_access, site_setup
import pvem_features


class Feature(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.marker = self.base / "enabled"
        self.enterContext(patch.object(f.ctx, "BASE", self.base))
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch.object(os, "geteuid", return_value=0))
        self.console = self.enterContext(patch.object(f, "_console", return_value=True))
        self.prompt = self.enterContext(patch.object(f, "_prompt", return_value="ENABLE"))
        self.enterContext(patch.object(f.syslog, "openlog"))
        self.enterContext(patch.object(f.syslog, "closelog"))
        self.events = self.enterContext(patch.object(f.syslog, "syslog"))
        self.run = self.enterContext(patch.object(subprocess, "run", side_effect=self.systemctl))
        self.popen = self.enterContext(patch.object(subprocess, "Popen", side_effect=AssertionError("Unexpected process")))
        self.active = set()
        self.actions = []
        self.timer_state = "waiting"
        self.snapshot = Mock(spec=["read"])
        self.enterContext(patch.object(crescendo, "local_snapshot", self.snapshot, create=True))
        self.ready = self.enterContext(patch.object(site_setup, "ready", side_effect=site_setup.SetupError("Incomplete.")))
        self.setup = self.enterContext(patch.object(site_setup, "setup"))
        self.context = self.enterContext(patch.object(f.ctx, "context"))
        self.serve = self.enterContext(patch.object(f.direct_pair, "serve", return_value=0))
        self.legacy = self.enterContext(patch.object(f.pairing, "manage"))
        # Exercise the protected reader, modes, inode checks, lock and atomic
        # marker changes. Simulate only root ownership and secure ancestors.
        lstat = Path.lstat

        def metadata(path):
            info = lstat(path)
            if path in self.base.parents or path.is_relative_to(self.base):
                fields = list(info)
                fields[4] = 0
                if path in self.base.parents:
                    fields[0] &= ~0o022
                return os.stat_result(fields)
            return info

        self.enterContext(patch.object(Path, "lstat", metadata))

    def systemctl(self, cmd, **opts):
        self.assertEqual(cmd[:3], ["/usr/bin/systemctl", "--no-pager", "--no-ask-password"])
        self.assertIs(opts["stdin"], subprocess.DEVNULL)
        self.assertIs(opts["stderr"], subprocess.DEVNULL)
        self.assertTrue(opts["check"] and 0 < opts["timeout"] <= 30)
        self.assertEqual(opts["env"], f.ENV)
        action = cmd[3]
        if action == "show":
            unit = cmd[-1]
            self.assertIn(unit, (*f.MANAGED, *f.LOG_SOCKET, f.EXPORTER))
            state = "running" if unit == f.SSH else "listening"
            if unit == f.TIMER:
                state = self.timer_state
            values = ("enabled", "active", state) if unit in self.active else ("disabled", "inactive", "dead")
            if unit == f.EXPORTER:
                values = ("static", "activating", "start") if unit in self.active else ("static", "inactive", "dead")
            return Mock(stdout="LoadState=loaded\nUnitFileState=%s\nActiveState=%s\nSubState=%s\n" % values)
        if action in ("start", "stop"):
            self.assertEqual(cmd[4:], [f.EXPORTER])
            if action == "start":
                self.assertTrue(f.enabled())
                self.assertEqual(self.context.return_value["controls"], {"local": "pvem-host-v1"})
            self.actions.append((action, (f.EXPORTER,)))
            self.active.discard(f.EXPORTER)
            return Mock(stdout="")
        self.assertIn(action, ("enable", "disable", "restart"))
        units = tuple(cmd[4:] if action == "restart" else cmd[5:])
        self.assertIn(units, (f.SOCKETS, (f.SSH,), f.LOG_SOCKET, (f.SOCKETS[0],),
                              f.LOCAL_SOCKETS, (f.TIMER,), (f.TIMER, f.LOCAL_SOCKETS[0])))
        self.actions.append((action, units))
        if action == "disable":
            self.active.difference_update(units)
        else:
            self.assertTrue(f.enabled())
            self.active.update(units)
        return Mock(stdout="")

    def configured(self, mesh=False, *, local=False):
        kind, host = ("mesh", "100.64.31.2") if mesh else ("lan", "10.10.1.3")
        self.ready.side_effect = None
        self.ready.return_value = kind, host
        self.context.return_value = dict(route=dict(kind=kind, host=host, port=2222),
                                         controls={"local": "pvem-host-v1"} if local else {"api": "b"*64},
                                         devices={"mac-read": "read"}, operators=[], provision=None,
                                         site="lab", node="worker")

    def cli(self, *args, rc=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            actual = f.main(args)
        self.assertEqual(actual, rc, str(args[:1]))
        return out.getvalue(), err.getvalue()

    def test_help_features_and_disabled_default(self):
        self.assertIn("disabled", self.cli("features")[0])
        self.assertIn("pvem setup crescendo", self.cli("crescendo", "--help")[0])
        self.assertFalse(self.cli("check", rc=1)[0])
        self.cli("pair", rc=1)
        self.cli("setup", "crescendo", rc=1)
        self.cli("pair", "invite", "inventory", "mac-read", rc=1)
        self.assertFalse(self.marker.exists())
        self.setup.assert_not_called()
        self.serve.assert_not_called()
        self.legacy.assert_not_called()
        self.run.assert_not_called()
        self.console.return_value = False
        self.assertEqual(self.cli("check", rc=1), ("", ""))

    def test_core_enrollment_requires_console_and_opt_in_but_no_mac_services(self):
        with patch("crescendo.core_pair.run") as run:
            self.assertIn("Guided Core", self.cli("pair", "--help")[0])
            self.cli("pair", "core", rc=1)
            self.cli("pair", "core", "sync", rc=1)
            self.prompt.side_effect = ["", "1", ""]
            self.cli("pair", rc=1)
            self.cli("pair", rc=1)
            self.assertFalse(self.marker.exists())
            run.assert_not_called()
            self.prompt.side_effect = ["4", "3"]
            for action in ("revoke", "status"):
                self.cli("pair")
                run.assert_called_once_with(action, self.base / "core", self.base / "core-pairing",
                                            f._prompt, f._confirm, online=False)
                run.reset_mock()
            self.prompt.side_effect = ["1", "ENABLE"]
            out, _ = self.cli("pair")
            self.assertNotIn("Run pvem setup crescendo", out)
            self.assertTrue(f.enabled())
            run.assert_called_once_with("enrollment", self.base / "core", self.base / "core-pairing",
                                        f._prompt, f._confirm, online=True)
            run.reset_mock()
            with patch.dict(os.environ, {"SSH_CONNECTION": "remote"}):
                self.cli("pair", rc=1)
            self.console.return_value = False
            self.cli("pair", rc=1)
            run.assert_not_called()
        self.serve.assert_not_called()
        self.setup.assert_not_called()
        self.assertEqual(self.actions, [])

    def mac_pair(self, rc=0):
        with patch.object(f, "_prompt", side_effect=["2", ""]):
            return self.cli("pair", rc=rc)

    def test_guided_mac_setup_and_mesh(self):
        self.prompt.side_effect = ["2", "ENABLE", "SETUP", "100.64.31.5"]
        self.setup.side_effect = lambda: self.configured(mesh=True)
        self.cli("pair")
        self.serve.assert_called_once_with("100.64.31.2", 9443, *f.PAIRS, peer="100.64.31.5")

    def test_exact_dispatch_no_unreviewed_arguments_or_echo(self):
        for args in ((), ("check", "secret"), ("enable", "ssh"), ("disable", "crescendo", "secret"),
                     ("pair", "--peer", "secret"), ("pair", "--lab"), ("pair", "--netbird", "--peer"),
                     ("pair", "approve", "../secret", "mac"), ("pair", "invite", "abc", "abc", "secret"),
                     ("crescendo", "logs", "--follow", "secret"), ("connections", "secret")):
            self.assertNotIn("secret", "".join(self.cli(*args, rc=1)))
        self.assertFalse(self.marker.exists())
        self.run.assert_not_called()
        self.popen.assert_not_called()
        self.legacy.assert_not_called()
        self.serve.assert_not_called()

    def test_marker_exact_mode_bytes_and_no_links(self):
        for mode, content in ((0o600, b"1\n"), (0o666, b"1\n"), (0o644, b"1"), (0o644, b"1\n\n")):
            self.marker.write_bytes(content)
            self.marker.chmod(mode)
            self.cli("check", rc=1)
            self.cli("enable", "crescendo", rc=1)
        other = self.base / "other"
        self.marker.rename(other)
        other.write_bytes(b"1\n")
        self.marker.symlink_to(other)
        self.cli("check", rc=1)
        self.marker.unlink()
        self.marker.hardlink_to(other)
        self.cli("check", rc=1)
        other.unlink()
        self.assertEqual(self.cli("check"), ("", ""))
        self.base.chmod(0o777)
        self.cli("check", rc=1)
        self.run.assert_not_called()

    def test_confirmation_and_tty_before_changes(self):
        with patch.object(os, "geteuid", return_value=501):
            self.cli("enable", "crescendo", rc=1)
        self.console.return_value = False
        self.cli("enable", "crescendo", rc=1)
        self.console.return_value = True
        self.prompt.assert_not_called()
        self.prompt.return_value = ""
        self.cli("enable", "crescendo", rc=1)
        self.assertFalse(self.marker.exists())
        self.run.assert_not_called()

    def test_no_listener_until_reviewed_setup_disable_retains_saved_grants(self):
        self.cli("enable", "crescendo")
        self.assertFalse(self.actions)
        self.assertEqual(self.marker.read_bytes(), b"1\n")
        self.assertEqual(stat.S_IMODE(self.marker.stat().st_mode), 0o644)
        self.assertEqual(self.cli("check"), ("", ""))
        self.mac_pair(rc=1)
        self.setup.side_effect = self.configured
        self.cli("setup", "crescendo")
        self.assertEqual(self.actions, [("enable", f.SOCKETS), ("enable", (f.SSH,))])
        text = self.cli("enable", "crescendo")[0]
        self.assertIn("10.10.1.3:2222", text)
        self.assertIn("pvem-crescendo-ssh.service running", self.cli("crescendo", "status")[0])
        self.assertEqual(len(self.actions), 2)
        keys = self.base / "authorized_keys"
        keys.write_text("preserve")
        self.cli("disable", "crescendo", rc=1)
        self.assertTrue(f.enabled())
        self.prompt.return_value = "DISABLE"
        self.cli("disable", "crescendo")
        self.cli("disable", "crescendo")
        self.assertEqual(keys.read_text(), "preserve")
        self.assertEqual(self.actions[2:], [("disable", (f.SSH,)), ("disable", f.SOCKETS)])
        self.assertFalse(f.enabled())
        self.assertFalse(self.active)

    def test_setup_failure_and_unverified_configuration_do_not_start_services(self):
        self.cli("enable", "crescendo")
        self.setup.side_effect = site_setup.SetupError("Setup cancelled.")
        self.assertIn("Setup cancelled.", self.cli("setup", "crescendo", rc=1)[1])
        self.setup.side_effect = RuntimeError("sensitive")
        self.assertNotIn("sensitive", self.cli("setup", "crescendo", rc=1)[1])
        self.setup.side_effect = None
        self.cli("setup", "crescendo", rc=1)
        self.assertFalse(self.actions)
        self.assertNotIn("sensitive", str(self.events.call_args_list))

    def test_local_setup_publishes_before_listeners_without_https(self):
        self.cli("enable", "crescendo")
        self.assertFalse(self.actions)
        self.setup.side_effect = lambda: self.configured(local=True)
        with patch.object(log_access.pve, "destination", side_effect=AssertionError("Unexpected API access")) as api:
            self.cli("setup", "crescendo")
            self.assertEqual(self.actions, [("start", (f.EXPORTER,)), ("enable", (f.TIMER,)),
                                            ("enable", f.LOCAL_SOCKETS), ("enable", (f.SSH,))])
            self.snapshot.read.assert_called_once_with(self.context.return_value, "fleet.read", allow_unbound=False)
            self.actions.clear()
            out = self.cli("connections")[0]
            self.assertIn("Local PVEM snapshots", out)
            self.assertIn("pvem-local-export.timer waiting", out)
            self.assertIn("pvem-reader.socket off", out)
            self.timer_state = "running"
            self.assertIn("pvem-local-export.timer running", self.cli("crescendo", "status")[0])
            self.mac_pair()
            self.serve.assert_called_once_with("10.10.1.3", 9443, *f.PAIRS, peer=None)
            self.assertFalse(self.actions)
            api.assert_not_called()

    def test_mac_scope_approval_refreshes_local_snapshot_only_after_publication(self):
        self.configured(local=True)
        row = self.context.return_value
        row.update(dict.fromkeys(f.ctx.SCOPE))
        self.cli("enable", "crescendo")
        self.actions.clear()
        self.assertIn("Awaiting Mac scope", self.cli("connections")[0])

        def exchange(*args, assignment, **kwargs):
            assignment(False, f.ctx.digest(row))
            self.assertEqual(self.actions, [])
            row.update(workspace="Mac", environment="dev", stack="stack")
            assignment(True, f.ctx.digest(row))
            self.assertEqual(self.actions, [("start", (f.EXPORTER,))])
            return 0

        self.serve.side_effect = exchange
        self.mac_pair()
        self.assertIn("Workspace Mac Environment dev Stack stack", self.cli("connections")[0])

    def test_local_pair_rejects_stale_snapshot_missing_timer_or_wrong_reader(self):
        self.configured(mesh=True, local=True)
        self.cli("enable", "crescendo")
        self.actions.clear()
        self.active.remove(f.TIMER)
        self.cli("pair", "--netbird", "--peer", "100.64.31.4", rc=1)
        self.active.add(f.TIMER)
        self.active.add(f.SOCKETS[0])
        self.cli("pair", "--netbird", "--peer", "100.64.31.4", rc=1)
        self.active.remove(f.SOCKETS[0])
        self.snapshot.read.side_effect = ValueError("sensitive")
        self.cli("pair", "--netbird", "--peer", "100.64.31.4", rc=1)
        status = self.cli("connections")[0]
        self.assertIn("Local inventory unavailable", status)
        self.assertNotIn("sensitive", status)
        self.assertNotIn("To pair", status)
        self.serve.assert_not_called()
        self.assertFalse(self.actions)

    def test_local_snapshot_revision_bound_inventory_without_capacity(self):
        self.configured(local=True)
        row = self.context.return_value
        row.update(expires=1800000600, change="inventory", workspace="demo", stack="lab", environment="dev")
        row["route"]["provider"] = "office"
        sample = dict(revision=f.ctx.digest(row), capacity=None, inventory=dict(
            observed_at=1800000000, online=1, quorate=1, visible_guests=1, running=1,
            node=dict(cpu=.2, maxcpu=4, maxmem=4096, mem=1024, uptime=60)))
        self.snapshot.read.side_effect = local_snapshot.read
        with patch.object(local_snapshot, "_snapshot", return_value=sample), \
                patch.object(local_snapshot.time, "time", return_value=1800000001):
            self.cli("enable", "crescendo")
            self.mac_pair()
            sample["revision"] = "a"*64
            self.mac_pair(rc=1)
        self.serve.assert_called_once()

    def test_local_publish_or_timer_failure_never_falls_back(self):
        self.configured(local=True)

        def fail(cmd, **kwargs):
            if cmd[3] == "start":
                self.active.add(f.EXPORTER)
                raise subprocess.TimeoutExpired(cmd, 30)
            return self.systemctl(cmd, **kwargs)

        self.run.side_effect = fail
        self.cli("enable", "crescendo", rc=1)
        self.assertEqual(self.actions, [("stop", (f.EXPORTER,))])
        self.assertFalse(f.enabled())
        self.run.side_effect = self.systemctl
        self.snapshot.read.side_effect = ValueError("sensitive")
        self.actions.clear()
        self.cli("enable", "crescendo", rc=1)
        self.assertEqual(self.actions, [("start", (f.EXPORTER,))])
        self.assertFalse(f.enabled())
        self.snapshot.read.side_effect = None
        self.actions.clear()
        self.timer_state = "elapsed"
        self.cli("enable", "crescendo", rc=1)
        self.assertFalse(self.active)
        self.assertFalse(f.enabled())
        self.assertNotIn(("enable", f.SOCKETS), self.actions)
        self.assertNotIn(("enable", (f.SSH,)), self.actions)
        self.assertIn("local export failed", str(self.events.call_args_list))

    def export_error(self, result, *, stop_error=False):
        self.configured(local=True)
        self.actions.clear()
        self.events.reset_mock()

        def fail(cmd, **opts):
            if cmd[3] == "start":
                self.active.add(f.EXPORTER)
                raise subprocess.CalledProcessError(1, cmd, stderr="sensitive")
            if cmd[3:] == ["show", "--property=ExecMainCode,Result,ExecMainStatus", f.EXPORTER]:
                self.assertTrue(f.enabled())
                self.assertIn(f.EXPORTER, self.active)
                self.assertLessEqual(opts["timeout"], 3)
                if result is None:
                    raise subprocess.TimeoutExpired(cmd, 3, output="sensitive")
                return Mock(stdout=result)
            if cmd[3] == "stop" and stop_error:
                raise OSError("sensitive")
            return self.systemctl(cmd, **opts)

        self.run.side_effect = fail
        out, err = self.cli("enable", "crescendo", rc=1)
        self.assertFalse(f.enabled())
        if not stop_error:
            self.assertFalse(self.active)
            self.assertEqual(self.actions, [("stop", (f.EXPORTER,))])
        messages = [c.args[1] for c in self.events.call_args_list]
        self.assertNotIn("sensitive", out + err + str(messages))
        return err, messages

    def test_export_exit_codes_before_rollback_and_in_filtered_logs(self):
        for code, stage in enumerate(("identity", "runtime directory", "inventory context", "membership",
                                      "node status", "node metrics", "guest resource", "guest inventory",
                                      "freshness", "publication"), 20):
            with self.subTest(code=code):
                err, messages = self.export_error(f"Result=exit-code\nExecMainStatus={code}\nExecMainCode=1\n")
                self.assertIn(stage, err)
                self.assertIn(f"({code})", err)
                self.assertLess(messages.index(err.strip()), messages.index("verification failed"))
        self.snapshot.read.assert_not_called()
        reasons = [*f._EXPORT_FAILURES.values(), f._EXPORT_UNKNOWN, f._SNAPSHOT_FAILED]
        records = [json.dumps(dict(MESSAGE=m, __REALTIME_TIMESTAMP="1700000000000000")).encode()
                   for m in [*reasons, reasons[0] + " sensitive"]]
        proc = Mock(stdout=records)
        proc.wait.return_value = proc.poll.return_value = 0
        self.popen.side_effect = lambda *a, **kw: contextlib.nullcontext(proc)
        lines = self.cli("crescendo", "logs")[0].splitlines()
        self.assertEqual(len(lines), len(reasons))
        for line, reason in zip(lines, reasons):
            self.assertTrue(line.endswith(reason))

    def test_unknown_export_results_never_report_stale_codes_or_raw_details(self):
        valid = "ExecMainCode=1\nResult=exit-code\nExecMainStatus=24\n"
        for result in (None, "", "sensitive", valid.replace("24", "1"), valid.replace("24", "24 sensitive"),
                       valid.replace("exit-code", "timeout"), valid.replace("Code=1", "Code=2"),
                       valid.replace("Result=exit-code", "ExecMainStatus=24"), valid + "sensitive\n"):
            with self.subTest(result=result):
                err, messages = self.export_error(result)
                self.assertEqual(err.strip(), f._EXPORT_UNKNOWN)
                self.assertIn("systemctl show pvem-local-export.service", err)
                self.assertIn(f._EXPORT_UNKNOWN, messages)
        err, _ = self.export_error(valid, stop_error=True)
        self.assertIn("node status", err)
        self.assertIn("Rollback could not be verified", err)

    def test_snapshot_validation_failure_does_not_consult_service_exit_status(self):
        self.cli("enable", "crescendo")
        self.setup.side_effect = lambda: self.configured(local=True)
        self.snapshot.read.side_effect = ValueError("sensitive")
        err = self.cli("setup", "crescendo", rc=1)[1]
        self.assertEqual(err.strip(), f._SNAPSHOT_FAILED)
        self.assertIn(f._SNAPSHOT_FAILED, [c.args[1] for c in self.events.call_args_list])
        self.assertNotIn("ExecMainStatus", str(self.run.call_args_list))
        self.assertFalse(f.enabled())
        self.assertFalse(self.active)

    def test_post_approval_export_failure_keeps_grant_recovery_guidance(self):
        self.configured(local=True)
        row = self.context.return_value
        row.update(dict.fromkeys(f.ctx.SCOPE))
        self.cli("enable", "crescendo")

        def exchange(*args, assignment, **kwargs):
            row.update(workspace="Mac", environment="dev", stack="stack")
            self.snapshot.read.side_effect = ValueError("sensitive")
            assignment(True, f.ctx.digest(row))

        self.serve.side_effect = exchange
        err = self.mac_pair(rc=1)[1]
        self.assertIn(f._SNAPSHOT_FAILED, err)
        self.assertIn("Check pvem connections", err)
        self.assertNotIn("sensitive", err)
        self.assertTrue(f.enabled())

    def test_local_disable_stops_exporter_even_on_ssh_failure(self):
        self.configured(local=True)
        self.cli("enable", "crescendo")
        self.active.add(f.EXPORTER)
        self.prompt.return_value = "DISABLE"
        self.actions.clear()

        def fail(cmd, **kwargs):
            result = self.systemctl(cmd, **kwargs)
            if cmd[3] == "disable" and cmd[-1] == f.SSH:
                raise subprocess.TimeoutExpired(cmd, 20)
            return result

        self.run.side_effect = fail
        self.cli("disable", "crescendo", rc=1)
        self.assertFalse(self.active)
        self.assertFalse(f.enabled())
        self.assertEqual(self.actions[0], ("disable", (f.SSH,)))
        self.assertEqual(self.actions[-2:], [("disable", (f.TIMER, f.LOCAL_SOCKETS[0])),
                                            ("stop", (f.EXPORTER,))])

    def test_local_ssh_failure_rolls_back_timer_sockets_and_running_export(self):
        self.configured(local=True)

        def fail(cmd, **kwargs):
            result = self.systemctl(cmd, **kwargs)
            if cmd[3] == "enable" and cmd[-1] == f.SSH:
                self.active.add(f.EXPORTER)
                raise subprocess.TimeoutExpired(cmd, 20)
            return result

        self.run.side_effect = fail
        self.cli("enable", "crescendo", rc=1)
        self.assertFalse(f.enabled())
        self.assertFalse(self.active)
        self.assertEqual(self.actions[-1], ("stop", (f.EXPORTER,)))
        self.assertNotIn(("enable", f.SOCKETS), self.actions)

    def test_https_never_exports_or_uses_local_reader(self):
        self.configured()
        self.active.update((f.EXPORTER, f.TIMER, f.LOCAL_SOCKETS[0]))
        self.cli("enable", "crescendo")
        self.assertEqual(self.active, set(f.UNITS))
        self.assertIn("Existing HTTPS reader", self.cli("connections")[0])
        self.assertNotIn(("start", (f.EXPORTER,)), self.actions)
        self.active.remove(f.SOCKETS[0])
        self.active.add(f.LOCAL_SOCKETS[0])
        self.mac_pair(rc=1)
        self.serve.assert_not_called()
        self.snapshot.read.assert_not_called()

    def test_refuse_mixed_controls_and_mode_changes_during_review(self):
        self.configured(local=True)
        for controls in ({}, {"local": "other"}, {"api": "b"*64, "local": "pvem-host-v1"}, {"api": "bad"}):
            self.context.return_value["controls"] = controls
            with self.assertRaises(f.Refused):
                f._ready()
        self.configured(local=True)
        self.prompt.side_effect = lambda _: self.configured() or "ENABLE"
        self.cli("enable", "crescendo", rc=1)
        self.assertFalse(f.enabled())
        self.assertFalse(self.actions)
        self.snapshot.read.assert_not_called()

    def test_partial_activation_is_rolled_back_without_platform_diagnostics(self):
        self.configured()
        def refuse(cmd, **kwargs):
            if cmd[-1] == f.SSH and cmd[3] == "enable":
                raise subprocess.CalledProcessError(1, cmd, stderr="sensitive")
            return self.systemctl(cmd, **kwargs)
        self.run.side_effect = refuse
        self.assertNotIn("sensitive", self.cli("enable", "crescendo", rc=1)[1])
        self.assertEqual(self.actions, [("enable", f.SOCKETS), ("disable", f.SOCKETS)])
        self.assertFalse(self.active)
        self.assertFalse(f.enabled())
        self.assertIn("dedicated SSH failed", str(self.events.call_args_list))

    def test_pair_lan_no_manual_exchange_and_locked_during_approval(self):
        self.configured()
        self.cli("enable", "crescendo")
        self.prompt.return_value = "DISABLE"
        def attempt(*args, **kwargs):
            self.assertIn("busy", self.cli("disable", "crescendo", rc=1)[1])
            return 0
        self.serve.side_effect = attempt
        self.mac_pair()
        self.serve.assert_called_once_with("10.10.1.3", 9443, "inventory", "mac-read",
                                           "sessions", "mac-session", peer=None)
        self.legacy.assert_not_called()
        self.assertTrue(f.enabled())
        self.cli("pair", "--netbird", rc=1)
        with patch.dict(os.environ, {"SSH_CONNECTION": "synthetic"}):
            self.mac_pair(rc=1)
        self.serve.assert_called_once()

    def test_netbird_explicit_or_prompted_peer_only(self):
        self.configured(mesh=True)
        self.cli("enable", "crescendo")
        self.mac_pair(rc=1)
        for peer in ("0.0.0.0", "100.64.31.2", "127.0.0.1", "1.1.1.1", "hostname"):
            self.cli("pair", "--netbird", "--peer", peer, rc=1)
        self.serve.assert_not_called()
        self.prompt.return_value = "100.64.31.5"
        self.cli("pair", "--netbird")
        self.serve.assert_called_with("100.64.31.2", 9443, *f.PAIRS, peer="100.64.31.5")
        self.cli("pair", "--netbird", "--peer", "100.64.31.4")
        self.serve.assert_called_with("100.64.31.2", 9443, *f.PAIRS, peer="100.64.31.4")
        self.serve.side_effect = RuntimeError("sensitive")
        self.assertNotIn("sensitive", self.cli("pair", "--netbird", rc=1)[1])
        self.assertNotIn("sensitive", str(self.events.call_args_list))

    def test_legacy_dispatch_and_connection_status(self):
        self.configured()
        self.cli("enable", "crescendo")
        for op in ("invite", "approve", "revoke"):
            self.prompt.return_value = op.upper()
            self.cli("pair", op, "inventory", "mac-read")
            self.legacy.assert_called_with(op, "inventory", "mac-read")
        with patch.object(f.pairing, "current", side_effect=["sensitive", ValueError()]):
            out = self.cli("connections")[0]
        self.assertIn("mac-read current grant", out)
        self.assertIn("mac-session no current grant", out)
        self.assertNotIn("sensitive", out)

    def test_journal_fixed_messages_local_time_only_and_follow(self):
        records = [json.dumps(dict(MESSAGE=value, __REALTIME_TIMESTAMP="1700000000000000")).encode()
                   for value in ("enable complete", "pair failed", "sensitive", "pair failed\nsensitive", [1, 2])]
        proc = Mock(stdout=[b"sensitive", *records])
        proc.wait.return_value = proc.poll.return_value = 0
        self.popen.side_effect = lambda *a, **kw: contextlib.nullcontext(proc)
        text = self.cli("crescendo", "logs", "--follow")[0]
        self.assertEqual(len(text.splitlines()), 2)
        self.assertRegex(text, r"2023-11-\d\d \d\d:\d\d:\d\d [+-]\d{4} enable complete")
        self.assertNotIn("sensitive", text)
        args = self.popen.call_args.args[0]
        for flag in ("--follow", "_UID=0", "SYSLOG_IDENTIFIER=pvem-crescendo"):
            self.assertIn(flag, args)
        self.assertIs(self.popen.call_args.kwargs["stderr"], subprocess.DEVNULL)
        self.popen.reset_mock()
        self.cli("crescendo", "logs")
        self.assertNotIn("--follow", self.popen.call_args.args[0])
        self.run.assert_not_called()

    def log_reader(self, *, local=False):
        # Synthetic public policy only. No API, user credentials or device keypair.
        self.configured(local=local)
        if not local:
            self.enterContext(patch.object(log_access.pve, "destination", return_value=({}, b"", "b"*64)))
        self.cli("enable", "crescendo")
        self.policy = self.base / "log-access.json"
        self.keys = self.base / "authorized_keys"
        self.public = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
        self.write_grant("a")
        self.actions.clear()

    def write_grant(self, marker):
        prefix = f.pairing.binding("inventory", "mac-read")
        revision = f.ctx.digest(self.context.return_value)
        self.keys.write_text(prefix + marker*32 + '" ' + self.public + " " + revision + "\n")

    def test_logs_opt_in_status_and_withdrawal(self):
        self.log_reader()
        keys = self.keys.read_bytes()
        self.assertIn("not granted", self.cli("crescendo", "logs", "status")[0])
        self.assertIn("logs enable", self.cli("connections")[0])
        self.cli("enable", "crescendo")
        self.cli("setup", "crescendo")
        self.assertFalse(self.policy.exists())
        self.assertEqual(self.actions, [])
        review = self.cli("crescendo", "logs", "enable")[0]
        for word in ("host-wide", "last 40", "before consent", "future", "maintenance", "session", "No raw"):
            self.assertIn(word, review)
        self.assertNotIn(self.public, review)
        self.assertNotIn("a"*32, review)
        self.assertTrue(log_access.allowed())
        self.assertEqual(self.actions, [("enable", f.LOG_SOCKET)])
        self.assertIn("Remote agent logs enabled", self.cli("crescendo", "logs", "status")[0])
        self.cli("crescendo", "logs", "disable", rc=1)
        self.assertTrue(log_access.allowed())
        self.prompt.return_value = "DISABLE"
        self.cli("crescendo", "logs", "disable")
        self.assertFalse(self.policy.exists())
        self.assertEqual(self.actions[-1], ("disable", f.LOG_SOCKET))
        self.assertEqual(self.active, set(f.UNITS))
        self.assertEqual(self.keys.read_bytes(), keys)
        self.assertFalse(log_access.allowed())
        self.popen.assert_not_called()

    def test_local_log_permission_is_separate_and_never_uses_https(self):
        with patch.object(log_access.pve, "destination", side_effect=AssertionError("Unexpected API access")) as api:
            self.log_reader(local=True)
            self.assertFalse(log_access.allowed())
            self.cli("crescendo", "logs", "enable")
            self.assertTrue(log_access.allowed())
            self.assertEqual(self.actions, [("enable", f.LOG_SOCKET)])
            self.prompt.return_value = "DISABLE"
            self.cli("crescendo", "logs", "disable")
            self.assertFalse(self.policy.exists())
            self.assertEqual(self.active, {*f.LOCAL_SOCKETS, f.TIMER, f.SSH})
            api.assert_not_called()

    def test_log_changes_require_exact_local_consent_and_current_reader(self):
        for op in ("enable", "disable"):
            args = ("crescendo", "logs", op)
            with patch.object(os, "geteuid", return_value=501):
                self.cli(*args, rc=1)
            with patch.dict(os.environ, SSH_TTY="simulated"):
                self.cli(*args, rc=1)
            self.console.return_value = False
            self.cli(*args, rc=1)
            self.console.return_value = True
            self.assertNotIn("sensitive", "".join(self.cli(*args, "sensitive", rc=1)))
        self.cli("crescendo", "logs", "enable", rc=1)
        self.prompt.assert_not_called()
        self.log_reader()
        self.prompt.reset_mock()
        self.keys.unlink()
        self.assertIn("mac-read", self.cli("crescendo", "logs", "enable", rc=1)[1])
        self.context.return_value["devices"]["mac-read"] = "session"
        self.write_grant("b")
        self.cli("crescendo", "logs", "enable", rc=1)
        self.prompt.assert_not_called()
        self.context.return_value["devices"]["mac-read"] = "read"
        self.write_grant("a")
        self.prompt.return_value = ""
        self.cli("crescendo", "logs", "enable", rc=1)
        self.assertFalse(self.policy.exists())
        self.assertFalse(self.actions)

    def test_reader_changes_during_confirmation_or_activation(self):
        self.log_reader()
        self.prompt.side_effect = lambda _: self.write_grant("b") or "ENABLE"
        self.cli("crescendo", "logs", "enable", rc=1)
        self.assertFalse(self.actions)
        self.assertFalse(self.policy.exists())
        self.prompt.side_effect = None

        def changed(cmd, **kwargs):
            result = self.systemctl(cmd, **kwargs)
            if cmd[3] == "enable" and cmd[-1] == f.LOG_SOCKET[0]:
                self.write_grant("c")
            return result

        self.run.side_effect = changed
        self.cli("crescendo", "logs", "enable", rc=1)
        self.assertFalse(self.policy.exists())
        self.assertEqual(self.actions, [("enable", f.LOG_SOCKET), ("disable", f.LOG_SOCKET)])
        self.assertEqual(self.active, set(f.UNITS))

    def test_repair_before_policy_lock_cannot_inherit_confirmation(self):
        self.log_reader()
        approved = (f.ctx.digest(self.context.return_value), "a"*32, f.pairing.fingerprint(self.public))
        publish = log_access.enable

        def race(reviewed):
            self.write_grant("b")
            publish(reviewed)

        with patch.object(log_access, "enable", side_effect=race) as enable, \
                patch.object(os, "replace", wraps=os.replace) as replace:
            self.cli("crescendo", "logs", "enable", rc=1)
        enable.assert_called_once_with(approved)
        replace.assert_not_called()
        self.assertFalse(self.policy.exists())
        self.assertFalse(self.actions)

    def test_partial_log_socket_failure_rolls_back_permission_and_listener(self):
        self.log_reader()

        def fail(cmd, **kwargs):
            result = self.systemctl(cmd, **kwargs)
            if cmd[3] == "enable":
                raise subprocess.CalledProcessError(1, cmd, stderr="sensitive")
            return result

        self.run.side_effect = fail
        result = self.cli("crescendo", "logs", "enable", rc=1)
        self.assertNotIn("sensitive", "".join(result) + str(self.events.call_args_list))
        self.assertFalse(self.policy.exists())
        self.assertEqual(self.actions, [("enable", f.LOG_SOCKET), ("disable", f.LOG_SOCKET)])
        self.assertTrue(f.enabled())

    def test_log_revocation_precedes_socket_failure_even_without_valid_setup(self):
        self.log_reader()
        self.cli("crescendo", "logs", "enable")
        self.ready.side_effect = site_setup.SetupError("Expired.")
        self.keys.unlink()
        self.prompt.return_value = "DISABLE"

        def fail(cmd, **kwargs):
            if cmd[3] == "disable":
                self.assertFalse(self.policy.exists())
                raise subprocess.TimeoutExpired(cmd, 20)
            return self.systemctl(cmd, **kwargs)

        self.run.side_effect = fail
        self.cli("crescendo", "logs", "disable", rc=1)
        self.assertFalse(self.policy.exists())
        self.assertIn("disabled", self.cli("crescendo", "logs", "status")[0])
        self.assertTrue(f.enabled())

    def test_feature_disable_clears_logs_and_never_restores_them_implicitly(self):
        self.log_reader()
        self.cli("crescendo", "logs", "enable")
        self.prompt.return_value = "DISABLE"
        self.cli("disable", "crescendo")
        self.assertEqual(self.actions[1:], [("disable", (f.SSH,)), ("disable", f.SOCKETS),
                                           ("disable", f.LOG_SOCKET)])
        self.assertFalse(self.policy.exists())
        self.assertTrue(self.keys.exists())
        self.prompt.return_value = "ENABLE"
        self.cli("enable", "crescendo")
        self.assertFalse(log_access.allowed())
        self.assertEqual(self.active, set(f.UNITS))

    def test_launcher_isolated_dispatch(self):
        with patch.object(pvem_features.resource, "setrlimit"), patch.object(pvem_features.signal, "signal"), \
             patch.object(os, "umask"), patch.object(sys, "path", list(sys.path)), \
             patch.dict(os.environ, {"SSH_TTY": "synthetic", "RAW": "sensitive"}), \
             patch.object(f, "main", return_value=1) as dispatch:
            self.assertEqual(pvem_features.main(["pair"]), 1)
            dispatch.assert_called_once_with(["pair"])
            self.assertIn("SSH_CONNECTION", os.environ)
            self.assertNotIn("RAW", os.environ)

    def test_all_mutations_reject_remote_or_split_terminals(self):
        for key in ("SSH_CLIENT", "SSH_CONNECTION", "SSH_TTY"):
            with patch.dict(os.environ, {key: ""}):
                for args in (("enable", "crescendo"), ("disable", "crescendo"), ("setup", "crescendo"),
                             ("pair",), ("pair", "approve", "inventory", "mac-read")):
                    self.assertIn("outside SSH", self.cli(*args, rc=1)[1])
                self.assertEqual(self.cli("check", rc=1), ("", ""))
        self.console.return_value = False
        self.cli("setup", "crescendo", rc=1)
        self.prompt.assert_not_called()
        self.ready.assert_not_called()
        self.setup.assert_not_called()
        self.events.assert_not_called()
        self.run.assert_not_called()

    def test_disable_still_stops_ssh_then_sockets_after_status_failure(self):
        self.configured()
        self.cli("enable", "crescendo")
        self.prompt.return_value = "DISABLE"
        self.actions.clear()
        def failure(cmd, **kwargs):
            if cmd[3] == "show" and cmd[-1] == f.SSH:
                raise subprocess.TimeoutExpired(cmd, 20)
            return self.systemctl(cmd, **kwargs)
        self.run.side_effect = failure
        self.cli("disable", "crescendo", rc=1)
        self.assertFalse(self.active)
        self.assertFalse(f.enabled())
        self.assertEqual(self.actions, [("disable", (f.SSH,)), ("disable", f.SOCKETS)])

    def test_inactive_after_start_and_route_change_are_not_success(self):
        self.configured()
        def partial(cmd, **kwargs):
            result = self.systemctl(cmd, **kwargs)
            if cmd[3] == "enable":
                self.active.discard("pvem-session.socket")
            return result
        self.run.side_effect = partial
        self.cli("enable", "crescendo", rc=1)
        self.assertFalse(self.active)
        self.assertFalse(f.enabled())
        self.assertNotIn(("enable", (f.SSH,)), self.actions)
        self.actions.clear()
        self.prompt.side_effect = lambda _: self.configured(mesh=True) or "ENABLE"
        self.assertIn("changed", self.cli("enable", "crescendo", rc=1)[1])
        self.assertFalse(self.actions)
        self.assertFalse(f.enabled())

    def test_pair_rechecks_service_and_configuration_before_listening(self):
        self.configured()
        self.cli("enable", "crescendo")
        self.active.discard(f.SSH)
        self.mac_pair(rc=1)
        self.active.add(f.SSH)
        self.ready.side_effect = site_setup.SetupError("Review the saved setup.")
        self.assertIn("Review the saved setup.", self.mac_pair(rc=1)[1])
        self.serve.assert_not_called()
        self.assertIn("verification failed", str(self.events.call_args_list))
