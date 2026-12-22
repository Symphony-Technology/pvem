"""NetBird changes against a simulated host. No NetBird, systemd, apt, SSH or network is used."""
import datetime as dt
import io
import json
import re
import shlex
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import pve_maint as pm
import pvem_cli as cli
import pvem_netbird as nb

KEY = "FAKE-PRIVATE-KEY"
EPOCH = 1_800_000_000


def done(stdout="", rc=0):
    return subprocess.CompletedProcess([], rc, stdout, "")


# Shapes as nft 1.1.3 prints them, from a table loaded with iptables-restore 1.8.11.
def match(key, right, op="=="):
    left = {"payload": dict(zip(("protocol", "field"), key.split()))} if " " in key else {
        "ct" if key == "state" else "meta": {"key": key}}
    return {"match": {"op": op, "left": left, "right": right}}


def jump(target, *conditions, how="jump"):
    return [*conditions, {"counter": {"packets": 0, "bytes": 0}}, {how: {"target": target}}]


ACCEPT, DROP, RETURN = [{"accept": None}], [{"drop": None}], [{"return": None}]
OPAQUE = {"xt": {"type": "match", "name": "conntrack"}}
WT0_ACCEPT = [match("iifname", "wt0"), *ACCEPT]
NEEDS = [match("iifname", "wt0"), match("udp dport", 51833)]


def ruleset(*rules, more=None, policy="accept", table="filter", family="ip"):
    items = [{"metainfo": {"json_schema_version": 1}},
             {"chain": {"family": family, "table": table, "name": "INPUT", "type": "filter", "hook": "input",
                        "prio": 0, "policy": policy}}]
    for chain, body in {"INPUT": rules, **(more or {})}.items():
        items += [{"rule": {"family": family, "table": table, "chain": chain, "expr": r}} for r in body]
    return json.dumps({"nftables": items})


class Clock:
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def time(self):
        return EPOCH + self.now

    def sleep(self, seconds):
        self.now += seconds


class Host:
    """A Proxmox host with NetBird. Behaves like the real client where it matters: `up` ignores
    flags while connected, settings live in the profile, and "Connected" says nothing about traffic."""

    def __init__(self, base, clock):
        self.clock, self.base = clock, base
        self.profile = base / "netbird/default.json"
        self.profile.parent.mkdir()
        self.settings(RosenpassEnabled=True, RosenpassPermissive=False)
        self.version, self.offered = "0.85.2", ["0.85.2", "0.85.1", "0.84.1"]
        self.up, self.daemon, self.calls, self.down_at = True, "Connected", [], None
        self.overrides, self.sockets, self.routes, self.held, self.extra = {}, "", {}, "", ""
        self.install_rc, self.offline, self.shutting_down, self.die_on = 0, False, False, None
        self.job_active = "inactive"
        self.firewall = ruleset(WT0_ACCEPT, jump("PVEFW-INPUT"), more={"PVEFW-INPUT": [DROP]})
        self.peers = {"mac-lab": ("100.64.0.11", True), "edge-lab": ("100.64.0.12", True)}
        self.dead = lambda name: False
        self.locked, self.start_rc, self.udp = lambda: False, 0, ""

    def settings(self, **changes):
        old = json.loads(self.profile.read_text()) if self.profile.exists() else {
            "PrivateKey": KEY, "PreSharedKey": KEY, "WgIface": "wt0"}
        self.profile.write_text(json.dumps({**old, **changes}))

    def saved(self):
        return {**json.loads(self.profile.read_text()), **self.overrides}

    def status(self):
        s = self.saved()
        shake = dt.datetime.fromtimestamp(self.clock.time() - 42, dt.timezone.utc).isoformat()
        details = [{"fqdn": f"{name}.netbird.example", "netbirdIp": ip, "publicKey": KEY,
                    "status": "Connected" if ip else "Idle", "connectionType": "P2P",
                    "lastWireguardHandshake": shake.replace("+00:00", ".123456789Z")   # Go prints nanoseconds
                    if ip else "0001-01-01T00:00:00Z",
                    "quantumResistance": bool(s.get("MLKEMEnabled")) and mlkem}
                   for name, (ip, mlkem) in self.peers.items()]
        return {"daemonStatus": self.daemon if self.up else "Idle", "daemonVersion": self.version,
                "netbirdIp": "100.64.0.2/10", "publicKey": KEY, "networks": [],
                "quantumResistance": s.get("RosenpassEnabled", False),
                "quantumResistancePermissive": s.get("RosenpassPermissive", False),
                "mlkemEnabled": s.get("MLKEMEnabled", False), "mlkemStrict": s.get("MLKEMStrict", False),
                "peers": {"details": details}}

    def run(self, argv, timeout=30):
        self.calls.append(shlex.join(argv))
        line = self.calls[-1]
        if self.die_on and self.die_on in line:
            raise SystemExit("killed")
        match argv:
            case ["netbird", "status", *_]:
                return done(json.dumps(self.status()))
            case ["netbird", "down"]:
                self.up = False
            case ["netbird", "up", *flags]:
                if self.up and self.daemon == "Connected":
                    return done("Already connected")
                names = {"enable-rosenpass": "RosenpassEnabled", "rosenpass-permissive": "RosenpassPermissive",
                         "enable-pq-mlkem": "MLKEMEnabled", "pq-mlkem-strict": "MLKEMStrict"}
                self.settings(**{names[k]: v == "true" for k, v in (f[2:].split("=") for f in flags)})
                self.up = True
            case ["systemctl", "stop", "netbird"]:
                self.up = False
            case ["systemctl", "start" | "restart", "netbird"]:
                self.up = True
            case ["systemctl", "start", "pve-maint-netbird"]:
                return done(rc=self.start_rc)
            case ["systemctl", "show", *_]:
                return done("77\n")
            case ["systemctl", "is-active", *_]:
                return done(self.job_active + "\n", 3)
            case ["systemctl", "is-system-running"]:
                return done("stopping\n" if self.shutting_down else "running\n")
            case ["ping", *_, "-I", "wt0", ip]:
                name = next(n for n, (address, _) in self.peers.items() if address == ip)
                return done(rc=0 if self.up and not self.dead(name) else 1)
            case ["ss", "-Hunap"]:
                return done(self.udp)
            case ["ss", *_]:
                return done(self.sockets)
            case ["nft", "-j", "list", "ruleset"]:
                return done(self.firewall)
            case ["ip", *_, peer]:
                return done(f"{peer} dev {self.routes.get(peer, 'vmbr0')} src 192.0.2.2 uid 0")
            case ["dpkg-query", *_]:
                return done(f"installed {self.version}")
            case ["apt-cache", *_]:
                return done("".join(f" netbird | {v} | https://apt.example stable/main amd64 Packages\n"
                                    for v in self.offered))
            case ["apt-mark", *_]:
                return done(self.held)
            case ["apt-get", "-s", *_]:
                return done(f"Reading package lists...\nInst netbird [1] (2 x)\n{self.extra}Conf netbird (2 x)\n")
            case ["sh", "-c", _, "sh", folder, wanted]:
                if not self.offline:
                    (Path(folder) / f"{wanted.replace('=', '_')}_amd64.deb").touch()
            case ["apt-get", "-y", *_, wanted]:
                self.version, self.up = wanted.split("=")[1], True
                return done(rc=self.install_rc)
            case ["dpkg", "-i", _] if self.locked():
                return done(rc=2)
            case ["dpkg", "-i", deb]:
                self.version, self.up = re.search(r"netbird_([\d.]+)_", deb)[1], True
        return done()


class Case(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.clock = Clock()
        self.host = Host(self.base, self.clock)
        (self.base / "state").mkdir()
        (self.base / "proc/77").mkdir(parents=True)
        (self.base / "proc/77/status").write_text("Name:\tnetbird\nVmRSS:\t 3145728 kB\nVmSwap:\t 204800 kB\n")
        self.enterContext(patch.multiple(
            nb, STATE=self.base / "state", UNIT=self.base / "pve-maint-netbird.service", NETBIRD=self.base / "netbird",
            OLD_CONFIG=self.base / "absent", PROC=self.base / "proc", K3S_FILES=(), time=self.clock, run=self.host.run))
        self.enterContext(patch.object(nb.shutil, "which", return_value="/usr/bin/netbird"))
        self.enterContext(patch.object(nb.os, "umask"))
        self.output = self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.object(pm.out, "logfile", None))
        self.node = pm.Node("lab-b", "192.0.2.2", 2, True, False)

    def tearDown(self):
        self.assertNotIn(KEY, self.output.getvalue())
        state = self.base / "state/state.json"
        self.assertNotIn(KEY, state.read_text() if state.exists() else "")

    def look(self, named="", allow=(), **request):
        """(info, plan, hard refusals, refusals --allow can lift) for one request."""
        request = {"plan": True, "action": "upgrade" if "version" in request else "mode", **request}
        named = nb.parse_peers(named)
        info = nb.probe(request)
        self.assertNotIn(KEY, json.dumps(info))
        return info, *nb.review(self.node, info, request, named, set(allow))

    def job(self, plan):
        nb.start(plan)
        self.host.calls.clear()
        self.resume()
        return self.state()

    def resume(self, action="run"):
        nb.host_main([action])      # what the unit's ExecStart and ExecStopPost call

    def state(self):
        return json.loads((self.base / "state/state.json").read_text())

    def leftovers(self):
        return sorted(p.name for d in ("state", "netbird") for p in (self.base / d).iterdir()
                      if p.name not in ("state.json", "default.json"))


class Jobs(Case):
    def plan(self, **request):
        _, plan, hard, soft = self.look(**request)
        self.assertEqual((hard, soft), ([], []))
        return plan

    def test_switch_to_permissive_clears_rosenpass_and_watches_past_key_renewals(self):
        state = self.job(self.plan(encryption="mlkem-permissive"))
        self.assertEqual(state["phase"], "ok")
        self.assertEqual({k: v for k, v in self.host.saved().items() if type(v) is bool},
                         {"RosenpassEnabled": False, "RosenpassPermissive": False,
                          "MLKEMEnabled": True, "MLKEMStrict": False})
        self.assertGreaterEqual(self.clock.now, nb.HOLD)
        order = [c for c in self.host.calls if c.startswith(("netbird down", "netbird up", "systemctl restart"))]
        self.assertEqual(order[0], "netbird down")      # flags are ignored while connected
        self.assertEqual(order[2], "systemctl restart netbird")
        self.assertEqual(self.leftovers(), [])          # no second copy of the key stays behind
        self.assertIn("systemctl disable pve-maint-netbird", self.host.calls)

    def test_mlkem_off_does_not_bring_saved_rosenpass_back(self):
        self.host.settings(MLKEMEnabled=True)           # Rosenpass is still saved as on
        self.assertEqual(self.job(self.plan(encryption="mlkem-off"))["phase"], "ok")
        self.assertFalse(self.host.saved()["RosenpassEnabled"])

    def test_stale_key_after_the_first_renewal_restores_the_exact_old_file(self):
        before = self.host.profile.read_bytes()
        self.host.dead = lambda name: (name == "edge-lab" and self.clock.now > 130
                                       and not self.host.saved()["RosenpassEnabled"])
        state = self.job(self.plan(encryption="rosenpass-off"))
        self.assertEqual((state["phase"], state["why"]), ("restored", "no traffic to edge-lab"))
        self.assertEqual(self.host.profile.read_bytes(), before)
        self.assertEqual(self.host.profile.stat().st_mode & 0o777, 0o600)
        self.assertTrue(self.host.up)

    def test_a_short_gap_is_not_a_failure(self):
        self.host.dead = lambda name: 150 < self.clock.now < 170
        self.assertEqual(self.job(self.plan(encryption="rosenpass-off"))["phase"], "ok")

    def test_connected_without_traffic_is_not_success(self):
        plan = self.plan(encryption="rosenpass-off")
        self.host.dead = lambda name: not self.host.saved()["RosenpassEnabled"]
        self.assertEqual(self.job(plan)["phase"], "restored")

    def test_environment_override_is_caught(self):
        plan = self.plan(encryption="mlkem-permissive")
        with patch.object(self.host, "saved", side_effect=lambda: {
                **json.loads(self.host.profile.read_text()), "MLKEMStrict": True}):
            state = self.job(plan)
        self.assertIn("ML-KEM strict, not ML-KEM permissive", state["why"])

    def test_peers_that_stay_silent_after_the_restore_are_reported(self):
        plan = self.plan(encryption="rosenpass-off")
        self.host.dead = lambda name: True
        state = self.job(plan)
        self.assertEqual(state["phase"], "restored-unchecked")
        self.assertIn("then no traffic to mac-lab, edge-lab", state["why"])
        self.assertTrue(self.host.saved()["RosenpassEnabled"])
        self.assertEqual(self.leftovers(), [])      # everything is back, so nothing blocks a new try

    def test_killed_halfway_is_restored_by_the_same_unit(self):
        before = self.host.profile.read_bytes()
        for point in ("systemctl restart netbird", "netbird up --enable-rosenpass", "ping"):
            with self.subTest(point=point):
                plan = self.plan(encryption="rosenpass-off")
                self.host.die_on = point
                with self.assertRaises(SystemExit):
                    self.job(plan)
                self.host.die_on = None
                self.assertEqual(self.state()["phase"], "changing")
                saved, = self.leftovers()
                self.assertEqual((self.base / "netbird" / saved).stat().st_mode & 0o777, 0o600)
                self.resume("undo" if point == "ping" else "run")   # after the kill, or at the next boot
                self.assertEqual(self.state()["phase"], "restored")
                self.assertEqual(self.host.profile.read_bytes(), before)

    def test_reboot_halfway_leaves_the_restore_to_the_next_boot(self):
        plan = self.plan(encryption="rosenpass-off")
        self.host.die_on = "systemctl restart netbird"
        with self.assertRaises(SystemExit):
            self.job(plan)
        self.host.die_on, self.host.shutting_down = None, True
        self.host.calls.clear()
        self.resume("undo")
        self.assertEqual(self.state()["phase"], "changing")
        self.assertNotIn("systemctl disable pve-maint-netbird", self.host.calls)
        self.host.shutting_down = False
        self.resume()
        self.assertEqual(self.state()["phase"], "restored")
        self.host.calls.clear()
        for action in ("undo", "run"):                  # a finished job never acts again
            self.resume(action)
        self.assertEqual(set(self.host.calls), {"systemctl is-system-running", "systemctl disable pve-maint-netbird"})

    def test_a_change_never_begins_unattended(self):
        plan = self.plan(encryption="rosenpass-off")
        before = self.host.profile.read_bytes()
        boot = self.base / "proc/sys/kernel/random/boot_id"
        boot.parent.mkdir(parents=True)
        boot.write_text("first\n")
        nb.start(plan)
        self.resume("undo")                             # stopped before it began
        self.assertEqual(self.state()["phase"], "unchanged")
        nb.start(plan)
        boot.write_text("second\n")                     # the host rebooted before it began
        self.resume()
        self.assertEqual(self.state()["phase"], "unchanged")
        self.host.start_rc = 1
        self.assertIn("Nothing was changed", nb.start(plan)["error"])
        self.assertIn("systemctl disable --now pve-maint-netbird", self.host.calls)
        self.resume()
        self.assertEqual((self.state()["phase"], self.host.profile.read_bytes()), ("unchanged", before))

    def test_full_disk_does_not_stop_the_restore(self):
        before = self.host.profile.read_bytes()
        plan = self.plan(encryption="rosenpass-off")
        real = nb.write_private

        def write(path, data, owner=None):
            if self.clock.now > 60:
                raise OSError(28, "No space left on device")
            real(path, data, owner)
        self.host.dead = lambda name: self.clock.now > 60 and not self.host.saved()["RosenpassEnabled"]
        with patch.object(nb, "write_private", side_effect=write):
            self.job(plan)
        self.assertEqual((self.host.profile.read_bytes(), self.host.up), (before, True))
        self.assertEqual(self.state()["phase"], "changing")     # the disk still has the older record
        self.resume()
        self.assertEqual((self.state()["phase"], self.host.profile.read_bytes()), ("restored", before))

    def test_no_space_for_the_saved_copy_means_no_change(self):
        plan = self.plan(encryption="rosenpass-off")
        real = nb.write_private
        with patch.object(nb, "write_private", side_effect=lambda path, *a: (_ for _ in ()).throw(
                OSError(28, "No space left on device")) if "saved" in path.name else real(path, *a)):
            self.assertEqual(self.job(plan)["phase"], "unchanged")
        self.assertFalse([c for c in self.host.calls if c.startswith("netbird down")])

    def test_restore_waits_for_another_package_job(self):
        self.host.version = "0.84.1"
        plan = self.plan(version="0.85.2")
        self.host.dead = lambda name: self.host.version == "0.85.2"
        self.host.locked = lambda: self.clock.now < 500
        self.assertEqual((self.job(plan)["phase"], self.host.version), ("restored", "0.84.1"))

    def test_unfinished_restore_is_kept_and_tried_again_at_the_next_boot(self):
        self.host.version = "0.84.1"
        plan = self.plan(version="0.85.2")
        self.host.dead = lambda name: self.host.version == "0.85.2"
        self.host.locked = lambda: True
        state = self.job(plan)
        self.assertEqual((state["phase"], self.host.version), ("restore-failed", "0.85.2"))
        self.assertIn("NetBird 0.84.1 could not be installed again", state["log"][-1])
        self.assertIn("packages", self.leftovers())
        self.resume("undo")
        self.assertNotIn("systemctl disable pve-maint-netbird", self.host.calls)
        self.assertIn("unfinished", nb.start(plan)["error"])
        self.host.locked = lambda: False
        self.resume()
        self.assertEqual((self.state()["phase"], self.host.version), ("restored", "0.84.1"))
        self.assertEqual(self.leftovers(), [])

    def test_unit_survives_disconnects_kills_and_reboots(self):
        nb.start(self.plan(encryption="rosenpass-off"))
        text = nb.UNIT.read_text()
        command = re.search("^ExecStart=(.*) run$", text, re.M)[1]
        self.assertIn(f"\nExecStopPost={command} undo\n", text)
        self.assertIn("\nWantedBy=multi-user.target\n", text)
        # Ordered after NetBird, a stop of this unit would block the restore's own systemctl calls.
        self.assertNotIn("netbird.service", text)
        self.assertEqual(self.host.calls[-3:], ["systemctl daemon-reload", "systemctl enable pve-maint-netbird",
                                                "systemctl start pve-maint-netbird"])

    def test_upgrade_downloads_the_way_back_first(self):
        self.host.version = "0.84.1"
        state = self.job(self.plan(version="0.85.2"))
        self.assertEqual((state["phase"], self.host.version), ("ok", "0.85.2"))
        fetched = [i for i, c in enumerate(self.host.calls) if "apt-get -qq download" in c]
        install = next(i for i, c in enumerate(self.host.calls) if c.startswith("apt-get -y"))
        self.assertEqual(len(fetched), 2)
        self.assertLess(max(fetched), install)
        self.assertIn("--no-remove", self.host.calls[install])

    def test_upgrade_failures_go_back_to_the_old_package(self):
        for change in ({"install_rc": 100}, {"dead": lambda name: self.host.version == "0.85.2"}):
            with self.subTest(change=list(change)):
                self.host.version = "0.84.1"
                plan = self.plan(version="0.85.2")
                with patch.multiple(self.host, **change):
                    self.assertEqual(self.job(plan)["phase"], "restored")
                self.assertEqual(self.host.version, "0.84.1")

    def test_nothing_is_touched_when_the_way_back_cannot_be_prepared(self):
        self.host.version = "0.84.1"
        for change in ({"offline": True}, {"extra": "Remv other [1]\n"}):
            plan = self.plan(version="0.85.2")
            with patch.multiple(self.host, **change):
                self.assertEqual(self.job(plan)["phase"], "unchanged")
            touched = [c for c in self.host.calls if re.match(r"netbird (up|down)|apt-get -y|systemctl (stop|re)", c)]
            self.assertEqual(touched, [])


class Review(Case):
    def test_status_reports_mode_memory_and_handshakes_without_keys(self):
        self.host.peers["old-lab"] = ("", False)
        info = nb.probe({})
        self.assertEqual((info["mode"], info["memory"]), ("Rosenpass strict", {"VmRSS": 3072, "VmSwap": 200}))
        nb.show(pm.out, "lab-b", info)
        text = self.output.getvalue()
        for part in ("NetBird 0.85.2", "encryption: Rosenpass strict", "3072 MB + 200 MB swapped",
                     "handshake 41s ago", "not connected"):
            self.assertIn(part, text)
        self.assertFalse(any(c.startswith("ping") for c in self.host.calls))
        for flags, name in (((1, 0, 1, 0), "ML-KEM permissive"), ((1, 1, 0, 0), "ML-KEM strict"),
                            ((0, 1, 1, 1), "Rosenpass permissive"), ((0, 0, 0, 0), "none")):
            self.assertEqual(nb.mode_name(*flags), name)

    def test_old_handshake_is_flagged_although_connected(self):
        info = nb.probe({})
        info["peers"][0]["handshake"] = 900
        nb.show(pm.out, "lab-b", info)
        self.assertRegex(self.output.getvalue(), r"WARN .*mac-lab.*900s ago.*likely passing no traffic")

    def test_unreadable_daemon_has_no_mode(self):
        with patch.object(nb, "run", return_value=done("", 1)):
            info = nb.probe({})
        self.assertEqual((info["daemon"], info["mode"], info["saved_mode"]), ("not answering", None, "Rosenpass strict"))

    def test_sessions_through_netbird_are_refused_by_default(self):
        row = "ESTAB 0 0 {}:{} {}:51514 users:((\"{}\",pid=9,fd=4))\n"
        cases = [("192.0.2.2", 22, "192.0.2.50", "sshd-session", False),
                 ("100.64.0.2", 22, "100.64.0.11", "sshd-session", True),
                 ("[::ffff:100.64.0.2]", 8006, "[::ffff:100.64.0.11]", "pveproxy worker", True),
                 ("192.0.2.2", 22, "198.51.100.7", "sshd", True),       # a LAN address, but routed over wt0
                 ("100.64.0.2", 40000, "100.64.0.11", "ssh", False)]    # an outgoing connection
        self.host.routes = {"198.51.100.7": "wt0"}
        for local, port, peer, program, refused in cases:
            self.host.sockets = row.format(local, port, peer, program)
            with self.subTest(program=program, peer=peer):
                _, _, hard, soft = self.look(encryption="rosenpass-off")
                self.assertEqual((hard, [s[0] for s in soft]), ([], ["netbird-session"] if refused else []))
        self.host.sockets = row.format("100.64.0.2", 22, "100.64.0.11", "sshd")
        self.assertEqual(self.look(encryption="rosenpass-off", allow={"netbird-session"})[3], [])
        self.assertEqual(len(self.look(encryption="rosenpass-off", allow={"k3s"})[3]), 1)
        self.host.sockets = ""
        self.host.udp = 'UNCONN 0 0 100.64.0.2:60001 0.0.0.0:* users:(("mosh-server",pid=8,fd=4))\n'
        self.assertIn("mosh", self.look(encryption="rosenpass-off")[3][0][1])
        self.host.udp = ""
        self.node.ip = "100.64.0.2"
        self.assertEqual(self.look(encryption="rosenpass-off")[3][0][0], "netbird-session")

    def test_unknown_connections_count_as_a_risk(self):
        for tool in ("ss", "ip"):
            self.host.sockets = 'ESTAB 0 0 192.0.2.2:22 192.0.2.50:5 users:(("sshd",pid=9,fd=4))\n'
            real = self.host.run
            with self.subTest(tool=tool), patch.object(
                    nb, "run", side_effect=lambda argv, timeout=30: done(rc=1) if argv[0] == tool else real(argv)):
                self.assertEqual(self.look(encryption="rosenpass-off")[3][0][0], "netbird-session")

    def test_dead_daemon_is_not_changed(self):
        self.host.status = dict
        self.assertIn("does not answer", self.look(encryption="rosenpass-off")[2][0])

    def test_k3s_on_the_host_but_not_in_a_container(self):
        proc = self.base / "proc"
        for pid, space, name in ((1, "host", "systemd"), (50, "container", "k3s-server")):
            (proc / f"{pid}/ns").mkdir(parents=True)
            (proc / f"{pid}/comm").write_text(name + "\n")
            (proc / f"{pid}/ns/net").symlink_to(f"net:[{space}]")
        self.assertEqual(self.look(encryption="rosenpass-off")[3], [])
        (proc / "50/ns/net").unlink()
        (proc / "50/ns/net").symlink_to("net:[host]")
        self.assertEqual(self.look(encryption="rosenpass-off")[3][0][0], "k3s")

    def test_strict_names_every_peer_not_shown_to_run_mlkem(self):
        _, _, _, soft = self.look(encryption="mlkem-strict")        # the host itself runs Rosenpass
        self.assertIn("use mlkem-permissive first", soft[0][1])
        self.assertIn("mac-lab, edge-lab", soft[0][1])
        self.host.settings(MLKEMEnabled=True)
        self.assertEqual(self.look(encryption="mlkem-strict")[2:], ([], []))
        self.host.peers.update({"old-lab": ("100.64.0.13", False), "gone-lab": ("", False)})
        (code, text), = self.look(encryption="mlkem-strict")[3]
        self.assertEqual(code, "unprotected-peers")
        self.assertTrue(text.endswith(": old-lab, gone-lab (not connected, unknown)"), text)
        self.assertEqual(self.look(encryption="mlkem-strict", named="mac-lab,edge-lab")[3], [])
        plan = self.look(encryption="mlkem-strict", allow={"unprotected-peers"})[1]
        self.assertEqual([p["name"] for p in plan["peers"]], ["mac-lab", "edge-lab"])

    def test_mlkem_needs_a_new_enough_client(self):
        self.host.version = "0.84.1"
        for encryption in ("mlkem-permissive", "mlkem-strict", "mlkem-off"):
            self.assertIn("ML-KEM needs NetBird 0.85.0", self.look(encryption=encryption, allow=nb.ALLOW)[2][0])
        self.assertEqual(self.look(encryption="rosenpass-off")[2], [])

    def test_mlkem_key_renewals_must_pass_the_firewall(self):
        pve = lambda *rules: ruleset(jump("PVEFW-INPUT"), more={
            "PVEFW-INPUT": [jump("PVEFW-HOST-IN")],
            "PVEFW-HOST-IN": [[match("iifname", "lo"), *ACCEPT], [match("tcp dport", 8006), *RETURN],
                              *rules, jump("PVEFW-Drop"), DROP],
            "PVEFW-Drop": [[match("udp dport", {"range": [137, 139]}), *DROP], [match("udp dport", {"set": [135, 445]}), *DROP]]})
        two = json.dumps({"nftables": json.loads(ruleset(WT0_ACCEPT))["nftables"]
                          + json.loads(ruleset(policy="drop", table="mine", family="inet"))["nftables"]})
        cases = {
            "no rules at all": ('{"nftables": []}', "open"),
            "NetBird's accept comes before Proxmox": (self.host.firewall, "open"),
            "Proxmox drops by default": (pve(), "blocked"),
            "Proxmox rule for the port": (pve([*NEEDS, *RETURN]), "open"),
            "rule for another interface": (pve([match("iifname", "vmbr0"), NEEDS[1], *RETURN]), "blocked"),
            "rule for another port": (pve([match("udp dport", 51820), *RETURN]), "blocked"),
            "tcp only": (pve([match("l4proto", "tcp"), *RETURN]), "blocked"),
            "rule for all peers": (pve([match("ip saddr", {"prefix": {"addr": "100.64.0.0", "len": 10}}), *RETURN]), "open"),
            "rule for one of two peers": (pve([match("ip saddr", "100.64.0.11"), *RETURN]), "unknown"),
            "everything but ours": (pve([match("udp dport", 51833, "!="), *DROP], RETURN), "open"),
            "only known connections": (pve([match("state", ["established", "related"], "in"), *ACCEPT]), "blocked"),
            "a match nft cannot show": (pve([OPAQUE, *DROP], [*NEEDS, *RETURN]), "unknown"),
            "a named set": (pve([match("ip saddr", "@peers"), *RETURN]), "unknown"),
            "goto does not come back": (ruleset(jump("X", how="goto"), DROP, more={"X": [RETURN]}), "open"),
            "NetBird's own chain": (ruleset(jump("NETBIRD-ACL-INPUT", match("iifname", "wt0")), DROP), "open"),
            "NetBird's own table": (ruleset(policy="drop", table="netbird"), "open"),
            "accepted in one table, dropped in the next": (two, "blocked"),
            "nft missing": ("", "unknown"),
        }
        for name, (rules, expected) in cases.items():
            self.host.firewall = rules
            with self.subTest(name):
                info, _, hard, soft = self.look(encryption="mlkem-permissive")
                self.assertEqual(info["mlkem_port"], expected)
                self.assertEqual((len(hard), [s[0] for s in soft]), {
                    "open": (0, []), "blocked": (1, []), "unknown": (0, ["mlkem-port"])}[expected])
        self.host.firewall = pve()
        self.assertIn("IN ACCEPT -i wt0 -p udp -dport 51833", self.look(encryption="mlkem-permissive", allow=nb.ALLOW)[2][0])
        for encryption in ("rosenpass-off", "mlkem-off"):       # these need no port
            self.assertEqual(self.look(encryption=encryption)[2:], ([], []))
        self.host.firewall = '{"nftables": []}'
        (self.base / "proc/net").mkdir()
        (self.base / "proc/net/ip_tables_names").write_text("filter\n")   # rules nft does not list
        self.assertEqual(self.look(encryption="mlkem-permissive")[3][0][0], "mlkem-port")

    def test_a_result_that_cannot_be_checked_is_refused(self):
        self.host.dead = lambda name: True
        self.assertIn("could not be checked", self.look(encryption="rosenpass-off")[2][0])
        _, plan, hard, _ = self.look(encryption="rosenpass-off", named="mac-lab.netbird.example")
        self.assertEqual((hard, plan["peers"][0]["answered"]), ([], False))
        self.assertIn("nobody is not a NetBird peer", self.look(encryption="rosenpass-off", named="nobody")[2][0])
        for bad in ("a;b", "$(x)", "mac-lab:0", "mac-lab:99999"):
            with self.assertRaises(nb.Refused):
                nb.parse_peers(bad)

    def test_the_profile_the_daemon_really_uses(self):
        folder = self.base / "netbird"
        (folder / "service.json").write_text(json.dumps({"config_path": str(self.base / "custom.json")}))
        self.assertIsNone(nb.config_path())                     # set, but not there: do not guess
        (self.base / "custom.json").write_text("{}")
        self.assertEqual(nb.config_path(), (self.base / "custom.json").resolve())
        (folder / "service.json").write_text(json.dumps({"service_env_vars": {"NB_STATE_DIR": "/srv/nb"}}))
        self.assertIn("profile file was not found", self.look(encryption="rosenpass-off")[2][0])
        (folder / "service.json").unlink()
        (folder / "active_profile.json").write_text(json.dumps({"name": "work", "username": ""}))
        self.assertIsNone(nb.config_path())
        (folder / "profiles.v1").mkdir()
        (folder / "profiles.v1/work.json").write_text("{}")
        self.assertEqual(nb.config_path().name, "work.json")

    def test_only_an_accepted_connection_proves_a_port(self):
        for error, expected in ((None, True), (ConnectionRefusedError(), False), (TimeoutError(), False)):
            with patch.object(nb.socket, "socket") as create:
                create.return_value.__enter__.return_value.connect.side_effect = error
                self.assertEqual(nb.answers({"ip": "100.64.0.11", "port": 22}, "wt0"), expected)
                create.return_value.__enter__.return_value.setsockopt.assert_called_once_with(
                    nb.socket.SOL_SOCKET, 25, b"wt0")

    def test_a_port_can_stand_in_for_ping(self):
        def tcp(peer, interface):
            return bool(peer.get("port"))
        with patch.object(nb, "answers", side_effect=tcp):
            info = nb.probe({"plan": True, "ports": [("mac-lab", 22)]})
        self.assertEqual(info["answering"], ["mac-lab:22"])

    def test_upgrade_refusals(self):
        self.host.version = "0.84.1"
        self.assertEqual(self.look(version="0.85.2")[2:], ([], []))
        for change, version, text in (({"held": ""}, "0.84.1", "not newer"), ({"held": ""}, "0.99.0", "do not offer NetBird 0.99.0"),
                                      ({"offered": ["0.85.2"]}, "0.85.2", "could not go back"),
                                      ({"held": "netbird\n"}, "0.85.2", "on hold"),
                                      ({"extra": "Inst other (1 x)\n"}, "0.85.2", "netbird, other"),
                                      ({"extra": "Remv other [1]\n"}, "0.85.2", "remove other"),
                                      ({"daemon": "NeedsLogin"}, "0.85.2", "sign in")):
            with self.subTest(text=text), patch.multiple(self.host, **change):
                self.assertIn(text, " ".join(self.look(version=version, allow=nb.ALLOW)[2]))


class Command(Case):
    """The operator side, with a runner that hands each command to the simulated host."""

    def setUp(self):
        super().setUp()
        nodes = {"lab-a": pm.Node("lab-a", "192.0.2.1", 1, True, True), "lab-b": self.node}
        self.cluster = pm.Cluster("lab", "lab-a", nodes)
        self.busy, self.drops, self.sent = {}, 0, []
        self.runner = Mock()
        self.runner.probe.return_value = True
        self.runner.run.side_effect = self.remote
        self.enterContext(patch.object(pm, "Ledger", return_value=SimpleNamespace(rollout_path=self.base / "none")))
        self.tty = self.enterContext(patch.object(sys, "stdin", Mock()))
        self.tty.isatty.return_value = True
        self.answer = self.enterContext(patch("builtins.input", return_value="lab-b"))

    def remote(self, node, command, timeout=0, input=None):
        self.sent.append(command)
        if "is-active pve-maint-netbird" in command:
            return done(self.busy.get(node.name, "inactive"))
        self.assertEqual(node.name, "lab-b")
        if "cat >" in command:
            self.assertEqual(input, (ROOT / "pvem_netbird.py").read_text())
            return done()
        argv = shlex.split(command)[3:]
        if argv[0] == "report" and self.drops:
            self.drops -= 1
            return done("", 255)
        with redirect_stdout(io.StringIO()) as answer:
            nb.host_main(argv)
        if argv[0] == "start":
            self.resume()           # the unit runs by itself, whatever happens to this session
        return done(answer.getvalue())

    def call(self, *argv, **cfg):
        args = pm.parse_args(["netbird", *argv])
        return pm.cmd_netbird(dict(pm.DEFAULTS, **cfg), self.cluster, self.runner, args)

    def started(self):
        return any(" start " in c for c in self.sent)

    MODE = ("mode", "lab-b", "--encryption", "rosenpass-off")

    def test_dry_run_shows_the_plan_and_changes_nothing(self):
        before = self.host.profile.read_bytes()
        self.assertEqual(self.call(*self.MODE, dry_run=True), 0)
        self.assertIn("--enable-rosenpass=false --rosenpass-permissive=false", self.output.getvalue())
        self.assertIn("mac-lab, edge-lab", self.output.getvalue())
        self.assertFalse(self.started())
        self.answer.assert_not_called()
        self.assertEqual((self.host.profile.read_bytes(), list((self.base / "state").iterdir())), (before, []))

    def test_only_the_typed_host_name_confirms(self):
        for reply in ("", "y", "yes", "lab-a", EOFError()):
            self.answer.side_effect = [reply]
            self.assertEqual(self.call(*self.MODE, assume_yes=True), 1)
        self.tty.isatty.return_value = False
        with self.assertRaisesRegex(pm.Abort, "needs a person"):
            self.call(*self.MODE, assume_yes=True)
        self.assertFalse(self.started())

    def test_result_is_found_again_after_the_connection_drops(self):
        self.drops = 5
        self.assertEqual(self.call(*self.MODE), 0)
        self.assertIn("does not answer right now", self.output.getvalue())
        self.assertIn("switch to rosenpass-off: ok", self.output.getvalue())
        self.assertFalse(self.host.saved()["RosenpassEnabled"])

    def test_restored_change_fails_with_advice(self):
        self.host.dead = lambda name: not self.host.saved()["RosenpassEnabled"]
        self.assertEqual(self.call(*self.MODE), 1)
        self.assertIn("hold a stale key", self.output.getvalue())

    def test_refusals_stop_before_the_question(self):
        self.host.sockets = 'ESTAB 0 0 100.64.0.2:22 100.64.0.11:5 users:(("sshd",pid=9,fd=4))\n'
        with self.assertRaisesRegex(pm.Abort, "not changing NetBird"):
            self.call(*self.MODE)
        self.assertIn("ALLOW=netbird-session", self.output.getvalue())
        self.answer.assert_not_called()
        self.assertEqual(self.call(*self.MODE, "--allow", "netbird-session"), 0)

    def test_state_is_read_again_after_the_question(self):
        self.answer.side_effect = lambda prompt: (setattr(self.host, "version", "0.85.1"), "lab-b")[1]
        with self.assertRaisesRegex(pm.Abort, "changed since the review"):
            self.call(*self.MODE)
        self.assertFalse(self.started())

    def test_other_hosts_and_rollouts_are_checked_again_after_the_question(self):
        for text, happens in (("still running on lab-a", lambda: self.busy.update({"lab-a": "active"})),
                              ("active rollout", lambda: (self.base / "none").touch())):
            self.busy.clear()
            self.answer.side_effect = lambda prompt: (happens(), "lab-b")[1]
            with self.subTest(text=text), self.assertRaisesRegex(pm.Abort, text):
                self.call(*self.MODE)
        self.assertFalse(self.started())

    def test_unfinished_change_blocks_new_ones_until_restored(self):
        self.assertEqual(self.call("restore", "lab-b"), 0)
        self.assertIn("Nothing to restore", self.output.getvalue())
        before = self.host.profile.read_bytes()
        nb.start(self.look(encryption="mlkem-permissive")[1])
        self.host.die_on = "systemctl restart netbird"
        with self.assertRaises(SystemExit):
            self.resume()
        self.host.die_on = None
        with self.assertRaisesRegex(pm.Abort, "not changing NetBird"):
            self.call(*self.MODE)
        self.assertIn("pvem netbird-restore NODE=lab-b", self.output.getvalue())
        self.assertEqual(self.call("restore", "lab-b", dry_run=True), 0)
        self.assertEqual(self.state()["phase"], "changing")
        self.assertEqual(self.call("restore", "lab-b"), 0)
        self.assertEqual((self.state()["phase"], self.host.profile.read_bytes()), ("restored", before))
        self.assertEqual(self.call(*self.MODE), 0)

    def test_one_host_at_a_time_and_not_during_a_rollout(self):
        self.busy["lab-a"] = "active"
        with self.assertRaisesRegex(pm.Abort, "still running on lab-a"):
            self.call(*self.MODE)
        (self.base / "none").touch()
        with self.assertRaisesRegex(pm.Abort, "active rollout"):
            self.call(*self.MODE)

    def test_nothing_to_do_and_bad_arguments(self):
        self.host.settings(RosenpassEnabled=False)
        self.assertEqual(self.call(*self.MODE), 0)
        self.assertIn("Nothing to do", self.output.getvalue())
        for argv, text in ((("mode", "lab-b"), "--encryption"), (("mode",), "needs one node"),
                           (("upgrade", "lab-b", "--to", "latest"), "such as 0.85.2"), (("remove",), "netbird needs"),
                           ((*self.MODE, "--allow", "everything"), "--allow takes"),
                           ((*self.MODE, "--peers", "a b"), "is not a peer name")):
            with self.subTest(argv=argv), self.assertRaisesRegex(pm.Abort, text):
                self.call(*argv)

    def test_status_covers_every_node(self):
        self.enterContext(patch.object(pm, "select_nodes", return_value=[self.node]))
        self.assertEqual(self.call(), 0)
        self.assertIn("encryption: Rosenpass strict", self.output.getvalue())


class Wiring(unittest.TestCase):
    def test_host_side_runs_from_standard_input_in_isolated_mode(self):
        # "report" only reads its own state directory.
        r = subprocess.run([sys.executable, "-I", "-", "report"], input=(ROOT / "pvem_netbird.py").read_text(),
                           text=True, capture_output=True, timeout=30)
        self.assertEqual((json.loads(r.stdout), r.returncode), ({"running": False, "job": None}, 0), r.stderr)

    def test_targets_are_gated_and_parameters_checked(self):
        targets = cli.Catalog(ROOT / "Makefile").targets
        self.assertEqual(targets["netbird"].risk, "read")
        for name, need in (("netbird-upgrade", "VERSION"), ("netbird-mode", "ENCRYPTION")):
            self.assertEqual((targets[name].risk, targets[name].required), ("change", ["NODE", need]))
            self.assertEqual(targets[name].params & {"PEERS", "ALLOW"}, {"PEERS", "ALLOW"})
        self.assertEqual((targets["netbird-restore"].risk, targets["netbird-restore"].required), ("change", ["NODE"]))
        for param, good, bad in (("VERSION", "0.85.2", "0.85"), ("ENCRYPTION", "mlkem-strict", "strict"),
                                 ("PEERS", "mac-lab,edge-lab:22", "a;b"), ("ALLOW", "k3s", "$(id)")):
            self.assertIsNone(cli.bad_value(param, good))
            self.assertIsNotNone(cli.bad_value(param, bad))


if __name__ == "__main__":
    unittest.main()
