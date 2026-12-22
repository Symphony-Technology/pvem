"""NetBird on the Proxmox hosts: status, reviewed upgrades and encryption mode changes.

One file, two roles. The operator side runs with pvem: it shows the state, refuses unsafe
changes, asks, and follows the result. The host side is this same source, sent to the chosen
host over the cluster's SSH, so the host needs no particular pvem version. It uses only the
standard library.

A change runs on the host as the systemd unit pve-maint-netbird, not in the operator's
session. If the check fails, or the job is killed or the host reboots halfway, that unit
puts the old settings back. A job left unfinished blocks new changes until it is restored. NetBird's "Connected" is never taken as proof: named peers must
answer through the tunnel for longer than several key renewals.

Never log raw NetBird output: `netbird up` can print a sign-in link, and its configuration
file holds the private key. Only the fields picked out below leave the host.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

STATE = Path("/var/lib/pve-maint/netbird")
UNIT = Path("/etc/systemd/system/pve-maint-netbird.service")
NETBIRD = Path("/var/lib/netbird")
OLD_CONFIG = Path("/etc/netbird/config.json")
PROC = Path("/proc")
K3S_FILES = tuple(map(Path, ("/usr/local/bin/k3s", "/etc/systemd/system/k3s.service",
                             "/etc/systemd/system/k3s-agent.service")))
WAIT = 120          # seconds for NetBird and every checked peer to come back
HOLD = 360          # then watch the traffic: WireGuard renews its key about every 2 minutes
STALE = 180         # WireGuard drops a session this old, so an older handshake carries nothing
MLKEM_SINCE = (0, 85, 0)
MLKEM_PORT = 51833  # UDP on the NetBird interface: every key renewal after the first uses it
LIMIT, UNDO = 5400, 1800    # seconds before systemd stops a stuck job, and for the restore after that
LOCKED = 600        # how long a restore waits for another apt or dpkg job
PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/bin"
# Ends: ok, unchanged, restored, restored-unchecked (old settings are back, but peers stay silent).
BROKEN = ("changing", "restoring", "restore-failed")     # the old settings may not be back yet

NO_ROSENPASS = ["--enable-rosenpass=false", "--rosenpass-permissive=false"]
# Turning ML-KEM on only suppresses Rosenpass, its saved setting stays. Clear it as well, or
# turning ML-KEM off later would bring Rosenpass back.
ENCRYPTION = {
    "rosenpass-off": NO_ROSENPASS,
    "mlkem-off": ["--enable-pq-mlkem=false", "--pq-mlkem-strict=false", *NO_ROSENPASS],
    "mlkem-permissive": ["--enable-pq-mlkem=true", "--pq-mlkem-strict=false", *NO_ROSENPASS],
    "mlkem-strict": ["--enable-pq-mlkem=true", "--pq-mlkem-strict=true", *NO_ROSENPASS],
}
ALLOW = {
    "netbird-session": "someone reaches this host through NetBird, and the change cuts that connection",
    "k3s": "this host runs k3s",
    "unprotected-peers": "strict mode cuts off every peer that does not run ML-KEM",
    "mlkem-port": "the firewall may drop ML-KEM key renewals, and without a key no traffic passes",
}
VERSION_RX = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}")
PEER_RX = re.compile(r"([A-Za-z0-9][A-Za-z0-9.-]{0,252})(?::([1-9][0-9]{0,4}))?")

# No ordering against netbird.service: while this unit is being stopped, systemd would hold back the
# very stop and start of NetBird that the restore needs.
UNIT_TEXT = f"""[Unit]
Description=pve-maint: NetBird change with automatic restore
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
ExecStart=/usr/bin/python3 -I {STATE}/job.py run
ExecStopPost=/usr/bin/python3 -I {STATE}/job.py undo
RuntimeMaxSec={LIMIT}
TimeoutStopSec={UNDO}

[Install]
WantedBy=multi-user.target
"""


def version_tuple(text):
    m = VERSION_RX.match(text or "")
    return tuple(map(int, m.group().split("."))) if m else (0, 0, 0)


def mode_name(mlkem, strict, rosenpass, permissive):
    if mlkem:
        return "ML-KEM strict" if strict else "ML-KEM permissive"
    if rosenpass:
        return "Rosenpass permissive" if permissive else "Rosenpass strict"
    return "none"


# ---------------------------------------------------------------- host side: look


def run(argv, timeout=30):
    """Fixed commands only. Callers use the exit code or parse stdout, and never log it."""
    env = {"PATH": PATH, "LANG": "C.UTF-8", "HOME": "/root",
           "DEBIAN_FRONTEND": "noninteractive"}
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env,
                              stdin=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        return subprocess.CompletedProcess(argv, 124, "", "")


def config_path():
    """The active profile's file, or None if it cannot be told for certain."""
    def read(name):
        try:
            data = json.loads((NETBIRD / name).read_text())
        except (OSError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}
    service, name = read("service.json"), read("active_profile.json").get("name") or "default"
    if "NB_STATE_DIR" in (service.get("service_env_vars") or {}):
        return None
    if name == "default":
        given = service.get("config_path")      # netbird service reconfigure --config
        found = [p for p in ([Path(given)] if given else [NETBIRD / "default.json", OLD_CONFIG]) if p.is_file()][:1]
    elif isinstance(name, str) and re.fullmatch(r"[\w-]+", name):
        found = list(NETBIRD.glob(f"*/{name}.json"))
    else:
        found = []
    return found[0].resolve() if len(found) == 1 else None


def saved_settings():
    path = config_path()
    try:
        c = json.loads(path.read_text())
        return {"interface": c.get("WgIface") or "wt0", "saved_rosenpass": bool(c.get("RosenpassEnabled")),
                "saved_mode": mode_name(c.get("MLKEMEnabled"), c.get("MLKEMStrict"),
                                        c.get("RosenpassEnabled"), c.get("RosenpassPermissive"))}
    except (AttributeError, OSError, ValueError):
        return {"interface": "wt0", "saved_rosenpass": False, "saved_mode": None}


def handshake_age(text):
    try:
        when = dt.datetime.fromisoformat(text)
        return None if when.year < 2000 else max(0, int(time.time() - when.timestamp()))
    except (TypeError, ValueError):
        return None


def read_status():
    try:
        raw = json.loads(run(["netbird", "status", "--json"], 20).stdout)
    except ValueError:
        raw = {}
    clean = lambda v: re.sub(r"[^\w.:/-]", "?", str(v or ""))[:120]
    details = (raw.get("peers") or {}).get("details")
    peers = [{"name": clean(p.get("fqdn")).split(".")[0] or clean(p.get("netbirdIp")),
              "fqdn": clean(p.get("fqdn")), "ip": clean(p.get("netbirdIp")).split("/")[0],
              "connected": p.get("status") == "Connected", "link": clean(p.get("connectionType")),
              "handshake": handshake_age(p.get("lastWireguardHandshake")),
              "protected": bool(p.get("quantumResistance"))} for p in details or []]
    # Without a full status (signed out, daemon stopped) the mode fields mean nothing.
    mode = None if details is None else mode_name(raw.get("mlkemEnabled"), raw.get("mlkemStrict"),
                                                  raw.get("quantumResistance"),
                                                  raw.get("quantumResistancePermissive"))
    return {"daemon": clean(raw.get("daemonStatus")) or "not answering", "mode": mode,
            "version": clean(raw.get("daemonVersion")), "peers": peers,
            "ips": [clean(raw.get(k)).split("/")[0] for k in ("netbirdIp", "netbirdIpv6") if raw.get(k)],
            "routes": [clean(n) for n in raw.get("networks") or []]}


def memory_mb():
    pid = run(["systemctl", "show", "-p", "MainPID", "--value", "netbird"]).stdout.strip()
    try:
        text = (PROC / pid / "status").read_text() if pid.isdigit() and pid != "0" else ""
    except OSError:
        text = ""
    kb = dict(re.findall(r"^(VmRSS|VmSwap):\s+(\d+)", text, re.M))
    return {k: int(v) // 1024 for k, v in kb.items()} or None


def netbird_sessions(ips, interface):
    """Logins and web consoles that end on this host and arrive through NetBird. This also finds
    the operator behind sudo or tmux, where SSH_CONNECTION is gone."""
    found = set()
    plain = lambda a: a.rsplit(":", 1)[0].strip("[]").split("%")[0].removeprefix("::ffff:")
    listing = run(["ss", "-Htnp"])
    if listing.returncode:
        return ["an unknown address (the open connections could not be listed)"]
    for line in listing.stdout.splitlines():
        f = line.split(None, 5)
        if len(f) < 6 or f[0] != "ESTAB" or not re.search(r'"(sshd|pveproxy|spiceproxy|netbird)', f[5]):
            continue
        local, peer = plain(f[3]), plain(f[4])
        route = run(["ip", "-o", "route", "get", peer])
        if local in ips or route.returncode or f" dev {interface} " in route.stdout + " ":
            found.add(peer)
    if '"mosh-server"' in run(["ss", "-Hunap"]).stdout:
        found.add("a mosh login, whose path cannot be told")
    return sorted(found)


def has_k3s():
    """k3s in a container has its own network namespace, so it is not affected and not counted."""
    try:
        host = os.readlink(PROC / "1/ns/net")
        for comm in PROC.glob("[0-9]*/comm"):
            try:
                if comm.read_text().startswith("k3s") and os.readlink(comm.parent / "ns/net") == host:
                    return True
            except OSError:
                continue
    except OSError:
        pass
    return any(p.exists() for p in K3S_FILES)


def answers(peer, interface):
    """Real traffic, tied to the NetBird interface so another route cannot answer for it."""
    if not peer.get("port"):
        return run(["ping", "-n", "-c", "2", "-W", "2", "-I", interface, peer["ip"]], 10).returncode == 0
    try:
        with socket.socket(socket.AF_INET6 if ":" in peer["ip"] else socket.AF_INET) as s:
            s.setsockopt(socket.SOL_SOCKET, 25, interface.encode())  # SO_BINDTODEVICE
            s.settimeout(4)
            s.connect((peer["ip"], peer["port"]))
        return True
    except OSError:
        return False            # refused counts as silent: this host's own firewall can refuse too


def silent(peers, interface):
    with ThreadPoolExecutor(16) as pool:
        return [p["name"] for p, ok in zip(peers, pool.map(lambda p: answers(p, interface), peers)) if not ok]


def holds(value, right):
    """Does an nft match value cover ours? True, False, or None when it cannot be told."""
    if isinstance(right, dict) and "set" in right:
        right = right["set"]
    if isinstance(right, list):
        each = [holds(value, r) for r in right]
        return True if True in each else None if None in each else False
    if isinstance(right, dict) and "range" in right and isinstance(value, int):
        low, high = right["range"]
        return low <= value <= high
    if isinstance(right, dict) and "prefix" in right:
        net = ipaddress.ip_network(f"{right['prefix']['addr']}/{right['prefix']['len']}", strict=False)
        return ipaddress.ip_address(value) in net
    if isinstance(right, (str, int)) and not str(right).startswith("@"):
        text = str(right)
        return str(value).startswith(text[:-1]) if text.endswith("*") else str(value) == text
    return None


def rule_matches(match, packet):
    kind, field = next(iter(match["left"].items())) if isinstance(match["left"], dict) else (None, None)
    name = (field.get("key") or f"{field.get('protocol')} {field.get('field')}") if isinstance(field, dict) else None
    if name == "oifname" or (name or "").startswith("tcp "):
        return False
    if name not in packet or match["op"] not in ("==", "in", "!="):
        return None
    each = {holds(v, match["right"]) for v in packet[name]}
    hit = each.pop() if len(each) == 1 else None
    return hit if match["op"] != "!=" or hit is None else not hit


def chain_ends(chains, key, packet):
    """Every way the packet can leave a chain: accept, drop or return. More than one means unsure."""
    ends = set()
    for expressions in chains.get(key, ()):
        hit, leaves, on = True, set(), True
        for e in expressions:
            kind, arg = next(iter(e.items()))
            if kind == "match":
                found = rule_matches(arg, packet)
                hit = False if found is False else hit and found
            elif kind in ("accept", "drop", "reject", "return"):
                leaves, on = {"drop" if kind == "reject" else kind}, False
            elif kind in ("jump", "goto"):
                if arg["target"].upper().startswith("NETBIRD"):
                    leaves, on = {"accept"}, False      # NetBird opens its own port in its own chains
                else:
                    leaves = chain_ends(chains, (*key[:2], arg["target"]), packet)
                    on = kind == "jump" and "return" in leaves
                    leaves = leaves - {"return"} if kind == "jump" else leaves
            elif kind == "xt" and isinstance(arg, dict) and arg.get("name") in ("LOG", "NFLOG", "MARK", "CT", "comment"):
                pass
            elif kind == "xt" and isinstance(arg, dict) and arg.get("type") == "match":
                hit = hit and None
            elif kind not in ("counter", "log", "comment"):
                hit, leaves = hit and None, {"accept", "drop"}
            if hit is False or not on:
                break
        if hit is False:
            continue
        ends |= leaves
        if hit and not on:
            return ends
    return ends | {"return"}


def mlkem_port(interface, ips, peers):
    """Follow a key renewal from a peer through the loaded firewall rules: open, blocked or unknown.
    Read from nft: with NetBird's rules in its table, iptables-save prints nothing and exits 0."""
    own = [i for i in ips if ":" not in i]
    packet = {"iifname": [interface], "iif": [interface], "l4proto": ["udp"], "ip protocol": ["udp"], "nfproto": ["ipv4"],
              "state": ["new"], "ip daddr": own, "ip saddr": [p["ip"] for p in peers if p["ip"] and ":" not in p["ip"]],
              **{f"{p} {f}": [MLKEM_PORT] for p in ("udp", "th") for f in ("dport", "sport")}}
    try:
        legacy = (PROC / "net/ip_tables_names").read_text().split()
    except OSError:
        legacy = []
    try:
        listing = json.loads(run(["nft", "-j", "list", "ruleset"]).stdout)["nftables"]
        chains, bases = {}, []
        for item in listing:
            c, r = item.get("chain"), item.get("rule")
            if c and c["family"] in ("ip", "inet") and c.get("type") == "filter" and c["table"] != "netbird" \
                    and c.get("hook") in ("prerouting", "input"):
                bases.append(((c["family"], c["table"], c["name"]), c.get("policy", "accept")))
            if r:
                chains.setdefault((r["family"], r["table"], r["chain"]), []).append(r["expr"])
        results = []
        for key, policy in bases:
            ends = chain_ends(chains, key, packet)
            results.append(ends - {"return"} | ({policy} if "return" in ends else set()))
    except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
        return "unknown"
    if {"drop"} in results:
        return "blocked"
    return "unknown" if "filter" in legacy or any(r != {"accept"} for r in results) else "open"


def simulate(version):
    """Packages an install would touch, or None if apt cannot do it."""
    r = run(["apt-get", "-s", "install", f"netbird={version}"], 120)
    lines = [l.split() for l in r.stdout.splitlines() if l.startswith(("Inst ", "Remv "))]
    return None if r.returncode else sorted({f"{'remove ' if l[0] == 'Remv' else ''}{l[1]}" for l in lines})


def package(version):
    r = run(["dpkg-query", "-W", "-f=${db:Status-Status} ${Version}", "netbird"])
    status, _, installed = r.stdout.partition(" ")
    offered = [l.split("|")[1].strip() for l in run(["apt-cache", "madison", "netbird"]).stdout.splitlines()
               if l.count("|") >= 2]
    return {"installed": installed if status == "installed" else None, "offered": offered,
            "held": "netbird" in run(["apt-mark", "showhold"]).stdout.split(), "touches": simulate(version)}


def read_job():
    try:
        return json.loads((STATE / "state.json").read_text())
    except (OSError, ValueError):
        return None


def running():
    return run(["systemctl", "is-active", UNIT.stem]).stdout.strip() in ("active", "activating", "deactivating")


def probe(request):
    if not shutil.which("netbird", path=PATH):
        return {"installed": False}
    info = {"installed": True, "config": config_path() is not None, "memory": memory_mb(),
            "running": running(), "job": read_job(), **saved_settings(), **read_status()}
    if request.get("plan"):
        info["k3s"] = has_k3s()
        info["sessions"] = netbird_sessions(info["ips"], info["interface"])
        checked = [dict(p) for p in info["peers"]]
        for want in request.get("ports", []):
            checked += [dict(p, port=want[1], name=f"{p['name']}:{want[1]}") for p in info["peers"]
                        if want[0] in (p["name"], p["fqdn"], p["ip"])]
        quiet = silent(checked, info["interface"])
        info["answering"] = [p["name"] for p in checked if p["name"] not in quiet]
    if request.get("encryption") in ("mlkem-permissive", "mlkem-strict"):
        info["mlkem_port"] = mlkem_port(info["interface"], info["ips"], info["peers"])
    if request.get("version"):
        info["package"] = package(request["version"])
    return info


# ---------------------------------------------------------------- host side: change


def write_private(path, data, owner=None):
    tmp = path.with_name(f".{path.name}.pvem-tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as f:
        if owner:
            os.fchown(fd, *owner)
        f.write(data)
        f.flush()
        os.fsync(fd)
    os.replace(tmp, path)


def boot_id():
    try:
        return (PROC / "sys/kernel/random/boot_id").read_text().strip()
    except OSError:
        return ""


class Job:
    """State machine kept on disk: planned -> preparing -> changing -> ok, or -> restoring -> restored."""

    def __init__(self):
        self.state = json.loads((STATE / "state.json").read_text())
        self.plan = self.state["plan"]

    def save(self, phase=None, why=None):
        """False if the disk refuses. Only a step that is about to change something must stop then:
        the restore itself has to go on with a full disk."""
        self.state["phase"] = phase or self.state["phase"]
        self.state["why"] = why or self.state.get("why", "")
        self.state["updated"] = int(time.time())
        try:
            write_private(STATE / "state.json", json.dumps(self.state).encode())
            return True
        except OSError as e:
            print(f"could not write the job state: {e.strerror}", flush=True)
            return False

    def log(self, text):
        print(text, flush=True)
        self.state["log"].append(f"{dt.datetime.now(dt.timezone.utc):%H:%M:%S}Z {text}")
        self.save()

    def finish(self, phase, why=""):
        # Keep the way back until the result is safely recorded and nothing is left to put back.
        if self.save(phase, why) and phase not in BROKEN:
            if self.state.get("saved"):
                Path(self.state["saved"]).unlink(missing_ok=True)
            shutil.rmtree(STATE / "packages", ignore_errors=True)

    def main(self, undo):
        """`run` is the unit's start, now or at the next boot. `undo` runs after every stop of it."""
        phase = self.state["phase"]
        if run(["systemctl", "is-system-running"]).stdout.strip() == "stopping":
            return                      # leave it to the next boot, the unit is still enabled
        if phase in BROKEN and not (undo and phase == "restore-failed"):
            self.restore(self.state.get("why") or "the change was interrupted")
        elif phase == "preparing":
            self.finish("unchanged", "interrupted before anything was changed")
        elif phase == "planned" and (undo or self.state["boot"] != boot_id()):
            self.finish("unchanged", "cancelled before it started")     # nobody is watching any more
        elif phase == "planned":
            self.change()
        if self.state["phase"] not in BROKEN:
            run(["systemctl", "disable", UNIT.stem])

    # -- steps
    def prepare(self):
        """Everything needed to go back must be on this host before NetBird is touched."""
        path = config_path()
        if path is None:
            return "the active NetBird profile file was not found"
        # Next to the original, so that putting it back is a rename and works on a full disk.
        stat, saved = path.stat(), path.with_name(f".{path.name}.pvem-saved")
        write_private(saved, path.read_bytes(), (stat.st_uid, stat.st_gid))
        self.state.update(config=str(path), saved=str(saved))
        if self.plan["action"] != "upgrade":
            return None
        self.log("refreshing the package lists and downloading both NetBird versions")
        run(["apt-get", "-qq", "-o", "DPkg::Lock::Timeout=120", "update"], 600)  # another source may fail
        for kind in ("before", "version"):
            folder = STATE / "packages" / kind
            shutil.rmtree(folder, ignore_errors=True)
            folder.mkdir(parents=True)
            wanted = f"netbird={self.plan[kind]}"
            run(["sh", "-c", 'cd "$1" && exec apt-get -qq download "$2"', "sh", str(folder), wanted], 600)
            if len(list(folder.glob("*.deb"))) != 1:
                return f"could not download {wanted}"
        touches = simulate(self.plan["version"])
        return None if touches == ["netbird"] else "the package plan changed after the review"

    def change(self):
        self.save("preparing")
        try:
            problem = self.prepare()
        except OSError as e:
            problem = f"could not save the old settings: {e.strerror}"
        if problem:
            self.log(f"stopped, nothing was changed: {problem}")
            return self.finish("unchanged", problem)
        if not self.save("changing"):   # without this record nothing would restore after a crash
            return self.finish("unchanged", "could not write the job state")
        if self.plan["action"] == "upgrade":
            self.log(f"installing NetBird {self.plan['version']}")
            r = run(["apt-get", "-y", "--no-remove", "-o", "DPkg::Lock::Timeout=120",
                     "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
                     "install", f"netbird={self.plan['version']}"], 900)
            if r.returncode:
                return self.restore(f"the package install failed (exit {r.returncode})")
        else:
            self.log(f"NetBird down, then up with {' '.join(ENCRYPTION[self.plan['encryption']])}")
            if run(["netbird", "down"], 60).returncode:     # stuck: a fresh daemon still answers
                run(["systemctl", "restart", "netbird"], 120)
                run(["netbird", "down"], 60)
            r = run(["netbird", "up", *ENCRYPTION[self.plan["encryption"]]], 120)
            if r.returncode:
                return self.restore(f"netbird up failed (exit {r.returncode})")
            # Proves the saved settings survive a restart, and returns memory Rosenpass leaked.
            run(["systemctl", "restart", "netbird"], 120)
        run(["netbird", "up"], 90)      # no-op when connected; needed where auto-connect is off
        problem = self.check(self.plan["want_mode"], self.plan["want_version"], self.plan["peers"])
        if problem:
            return self.restore(problem)
        self.log("check passed")
        self.finish("ok")

    def look(self, mode, version, peers):
        s = read_status()
        if s["daemon"] != "Connected":
            return f"NetBird reports {s['daemon']}"
        if mode and s["mode"] != mode:
            return f"NetBird runs with encryption {s['mode']}, not {mode} (forced by the daemon's environment or the NetBird account?)"
        if version and s["version"] != version:
            return f"the running NetBird is {s['version']}, not {version}"
        quiet = silent(peers, self.plan["interface"])
        return f"no traffic to {', '.join(quiet)}" if quiet else None

    def settle(self, *want):
        end = time.monotonic() + WAIT
        while (problem := self.look(*want)) and time.monotonic() < end:
            time.sleep(5)
        return problem

    def check(self, *want):
        problem = self.settle(*want)
        if problem:
            return problem
        self.log(f"every checked peer answers; watching for {HOLD // 60} minutes, past several key renewals")
        end, misses = time.monotonic() + HOLD, 0
        while time.monotonic() < end or misses:
            time.sleep(15)
            problem = self.look(*want)
            misses = misses + 1 if problem else 0
            if misses == 3:
                return problem
        return None

    def reinstall(self):
        debs, end = [str(p) for p in (STATE / "packages/before").glob("*.deb")], time.monotonic() + LOCKED
        while debs:
            if run(["dpkg", "-i", *debs], 600).returncode == 0:
                return True
            if time.monotonic() >= end:
                break
            time.sleep(15)              # most likely another package job holds the lock
        return False

    def restore(self, why):
        self.save("restoring", why)
        self.log(f"{why}. Putting the old settings back")
        failed = []
        run(["systemctl", "stop", "netbird"], 120)
        if self.plan["action"] == "upgrade":
            if not self.reinstall():
                failed.append(f"NetBird {self.plan['before']} could not be installed again")
            run(["systemctl", "stop", "netbird"], 120)      # the package starts it by itself
        try:
            if Path(self.state["saved"]).exists():          # else an earlier attempt put it back
                os.replace(self.state["saved"], self.state["config"])
        except OSError as e:
            failed.append(f"the old settings file could not be put back: {e.strerror}")
        run(["systemctl", "start", "netbird"], 120)
        run(["netbird", "up"], 90)
        if failed:
            self.log(f"the restore did not finish: {'; '.join(failed)}. It is tried again at the next boot")
            return self.finish("restore-failed", why)
        before = [p for p in self.plan["peers"] if p["answered"]]
        problem = self.settle(self.plan["before_mode"], self.plan["before"], before)
        self.log(f"the old settings are back, but {problem}" if problem else "the old settings are back and working")
        self.finish("restored-unchecked" if problem else "restored", f"{why}; then {problem}" if problem else why)


def start(request):
    """Begin a new change, or with {"restore": true} pick an unfinished one up again."""
    job = read_job()
    broken = bool(job) and job["phase"] in BROKEN
    if running():
        return {"error": "a NetBird change is already running on this host"}
    if broken != bool(request.get("restore")):
        return {"error": "an earlier change is unfinished, restore it first" if broken else "nothing to restore"}
    if not broken:
        job = {"phase": "planned", "plan": request, "log": [], "started": int(time.time())}
    write_private(STATE / "state.json", json.dumps({**job, "boot": boot_id()}).encode())
    UNIT.write_text(UNIT_TEXT)
    UNIT.chmod(0o644)
    for argv in (["systemctl", "daemon-reload"], ["systemctl", "enable", UNIT.stem],
                 ["systemctl", "start", UNIT.stem]):
        if run(argv, 60).returncode:
            if not broken:              # it must not begin later, unattended
                Job().finish("unchanged", f"{shlex.join(argv)} failed")
                run(["systemctl", "disable", "--now", UNIT.stem], 60)
            return {"error": f"{shlex.join(argv)} failed. Nothing was changed"}
    return {"started": True}


def host_main(argv):
    os.umask(0o077)
    action, request = argv[0], json.loads(argv[1]) if len(argv) > 1 else {}
    if action in ("run", "undo"):
        Job().main(action == "undo")
        return 0
    actions = {"probe": lambda: probe(request), "start": lambda: start(request),
               "report": lambda: {"running": running(), "job": read_job()}}
    print(json.dumps(actions[action]()))
    return 0


# ---------------------------------------------------------------- operator side


class Refused(Exception):
    pass


def ask(runner, node, request, timeout=180):
    r = runner.run(node, f"python3 -I - probe {shlex.quote(json.dumps(request))}", timeout=timeout,
                   input=Path(__file__).read_text())
    try:
        return json.loads(r.stdout)
    except ValueError:
        why = (r.stderr.strip().splitlines() or ["no output"])[-1][:200]
        raise Refused(f"{node.name}: could not read NetBird's state (exit {r.returncode}): {why}") from None


def describe_job(job):
    p = job["plan"]
    what = f"upgrade {p['before']} to {p['version']}" if p["action"] == "upgrade" else f"switch to {p['encryption']}"
    when = dt.datetime.fromtimestamp(job["started"]).strftime("%Y-%m-%d %H:%M")
    return f"{when} {what}: {job['phase']}" + (f" ({job['why']})" if job.get("why") else "")


def show(out, name, info):
    out.step(name)
    if not info["installed"]:
        out.info("NetBird is not installed")
        return
    mem = info["memory"]
    memory = "unknown" if not mem else f"{mem.get('VmRSS', 0)} MB" + (
        f" + {mem['VmSwap']} MB swapped" if mem.get("VmSwap") else "")
    mode = info["mode"] or f"unknown (saved: {info['saved_mode'] or 'unreadable'})"
    out.info(f"NetBird {info['version'] or '?'}  {info['daemon']}  encryption: {mode}  memory: {memory}")
    if info["mode"] and info["saved_mode"] and info["mode"] != info["saved_mode"]:
        out.warn(f"the saved setting is {info['saved_mode']}: it takes effect at the next connect, "
                 "or the daemon's environment or the NetBird account overrides it")
    if (info["mode"] or "").startswith("Rosenpass"):
        out.warn("Rosenpass is deprecated in NetBird and has crashed and leaked memory. See netbird-mode")
    for p in sorted(info["peers"], key=lambda p: (not p["connected"], p["name"])):
        if not p["connected"]:
            out.info(f"  {p['name']:<24} {p['ip']:<16} not connected")
            continue
        age = p["handshake"]
        text = "no handshake yet" if age is None else f"handshake {age}s ago"
        safe = "" if info["mode"] in (None, "none") else f"  post-quantum: {'yes' if p['protected'] else 'no'}"
        line = f"  {p['name']:<24} {p['ip']:<16} {p['link']:<8} {text}{safe}"
        if age is None or age > STALE:
            out.warn(line + "  <- Connected, but likely passing no traffic")
        else:
            out.info(line)
    if info["running"]:
        out.warn("a NetBird change is running on this host now")
    if info["job"]:
        (out.info if info["job"]["phase"] == "ok" else out.warn)(f"last change: {describe_job(info['job'])}")
        if info["job"]["phase"] in BROKEN and not info["running"]:
            out.err(f"its old settings may not be back. Run: pvem netbird-restore NODE={name}")


def parse_peers(text):
    named = []
    for item in filter(None, (text or "").split(",")):
        m = PEER_RX.fullmatch(item)
        if not m or int(m[2] or 1) > 65535:
            raise Refused(f"{item!r} is not a peer name, NetBird address or name:port")
        named.append((m[1], int(m[2]) if m[2] else None))
    return named


def review(node, info, request, named, allowed):
    """The plan, and every reason not to run it: hard ones first, then those --allow can lift."""
    hard, soft = [], []
    if not info["installed"]:
        return None, ["NetBird is not installed"], []
    if info["daemon"] == "not answering" and not (info["job"] and info["job"]["phase"] in BROKEN):
        return None, ["the NetBird daemon does not answer. Restart it first: systemctl restart netbird"], []
    upgrade, wanted = request["action"] == "upgrade", request.get("encryption")
    if not info["config"]:
        hard.append("the active NetBird profile file was not found, so its settings cannot be saved")
    if info["running"]:
        hard.append("a NetBird change is already running on this host")
    elif info["job"] and info["job"]["phase"] in BROKEN:
        hard.append(f"an earlier change is unfinished: pvem netbird-restore NODE={node.name}")
    if info["daemon"] in ("NeedsLogin", "LoginFailed", "SessionExpired"):
        hard.append(f"NetBird reports {info['daemon']}: sign in on the host first, a restart cannot do that")

    answering, chosen = set(info["answering"]), []
    if named:
        for name, port in named:
            found = [p for p in info["peers"] if name in (p["name"], p["fqdn"], p["ip"])]
            if not found:
                hard.append(f"{name} is not a NetBird peer of this host")
            chosen += [dict(p, port=port, name=f"{p['name']}:{port}" if port else p["name"]) for p in found]
    must_reach = chosen or info["peers"]
    checked = chosen or [p for p in info["peers"] if p["name"] in answering]

    if wanted == "mlkem-strict":
        runs = (info["mode"] or "").startswith("ML-KEM")
        bare = [p["name"] + ("" if p["connected"] else " (not connected, unknown)")
                for p in must_reach if not (runs and p["connected"] and p["protected"])]
        if bare:
            tell = "" if runs else "This host does not run ML-KEM yet, so it cannot tell: use mlkem-permissive first. "
            soft.append(("unprotected-peers", f"{tell}Not shown to run ML-KEM: {', '.join(bare)}"))
            if runs and not named:      # the operator accepts losing these, so do not wait for them
                checked = [p for p in checked if p["protected"]]
    if not checked:
        hard.append("no peer answers through NetBird now, so the result could not be checked. "
                    "Name the peers that must answer afterwards with PEERS=")
    if info["sessions"]:
        soft.append(("netbird-session", f"logins or web consoles reach this host through NetBird, from "
                                        f"{', '.join(info['sessions'])}. Use the LAN address or the local console"))
    if node.ip in info["ips"]:
        soft.append(("netbird-session", f"the cluster itself reaches this host through NetBird ({node.ip})"))
    if info["k3s"]:
        soft.append(("k3s", "this host has k3s. A NetBird restart can add firewall rules that crash it"))

    plan = {"action": request["action"], "interface": info["interface"], "before_mode": info["mode"],
            "before": info["version"], "want_version": None,
            "peers": [{"name": p["name"], "ip": p["ip"], "port": p.get("port"),
                       "answered": p["name"] in answering} for p in checked]}
    if upgrade:
        pkg, version = info["package"], request["version"]
        plan.update(version=version, want_version=version, want_mode=info["mode"], before=pkg["installed"])
        if not pkg["installed"]:
            hard.append("NetBird was not installed with apt here, so apt cannot upgrade it")
        else:
            if version_tuple(version) <= version_tuple(pkg["installed"]):
                hard.append(f"{version} is not newer than the installed {pkg['installed']}")
            for need in (version, pkg["installed"]):
                if need not in pkg["offered"]:
                    hard.append(f"this host's package sources do not offer NetBird {need}"
                                + (", so pvem could not go back to it" if need != version else
                                   ". Refresh the lists with: pvem pending NODES=" + node.name))
            if pkg["held"]:
                hard.append("the netbird package is on hold: apt-mark unhold netbird")
            elif version in pkg["offered"] and pkg["touches"] != ["netbird"]:
                hard.append("apt would do more than upgrade netbird: "
                            + (", ".join(pkg["touches"]) if pkg["touches"] else "the simulation failed"))
    else:
        target = {"mlkem-permissive": "ML-KEM permissive", "mlkem-strict": "ML-KEM strict"}.get(wanted, "none")
        if wanted == "rosenpass-off" and (info["mode"] or "").startswith("ML-KEM"):
            target = info["mode"]
        plan.update(encryption=wanted, want_mode=target)
        if wanted != "rosenpass-off" and version_tuple(info["version"]) < MLKEM_SINCE:
            hard.append(f"ML-KEM needs NetBird 0.85.0 or later, this host runs {info['version'] or 'an unknown version'}")
        why = (f"UDP {MLKEM_PORT} coming in on {info['interface']}. ML-KEM renews its keys over that port, and NetBird "
               "passes no traffic without a key. In the Proxmox firewall this host rule allows it: "
               f"IN ACCEPT -i {info['interface']} -p udp -dport {MLKEM_PORT}")
        if info.get("mlkem_port") == "blocked":
            hard.append(f"this host's firewall drops {why}")
        elif info.get("mlkem_port") == "unknown":
            soft.append(("mlkem-port", f"the loaded firewall rules do not show for certain that they accept {why}. "
                                       "Check that it is allowed"))
        plan["already"] = info["mode"] == info["saved_mode"] == target and not info["saved_rosenpass"]
    return plan, hard, [s for s in soft if s[0] not in allowed]


def show_plan(out, node, info, plan):
    out.step(f"plan for {node.name}")
    if plan["action"] == "upgrade":
        out.info(f"NetBird {plan['before']} -> {plan['version']}, from the host's own apt source")
    else:
        out.info(f"encryption: {plan['before_mode'] or 'unknown'} -> {plan['want_mode']}")
        out.info(f"  netbird down; netbird up {' '.join(ENCRYPTION[plan['encryption']])}; restart the service")
    quiet = [p["name"] for p in info["peers"] if p["name"] not in info["answering"]]
    out.info(f"NetBird on {node.name} is cut for up to a minute. Then these must pass traffic for "
             f"{HOLD // 60} minutes: {', '.join(p['name'] for p in plan['peers']) or 'none'}")
    if quiet:
        out.info(f"not answering now: {', '.join(quiet)}")
    out.info("if one stops answering, the host puts the old settings back by itself, even if you are disconnected")
    if info.get("routes"):
        out.warn(f"this host routes {', '.join(info['routes'])} for other peers; they lose that path meanwhile")


def follow(out, runner, node):
    """Only watches. The host finishes or restores without us."""
    seen, lost, end = 0, False, time.monotonic() + LIMIT + UNDO
    while time.monotonic() < end:
        r = runner.run(node, f"python3 -I {STATE}/job.py report", timeout=40)
        try:
            report = json.loads(r.stdout)
            job = report["job"]
            for line in job["log"][seen:]:
                out.info(f"{node.name}: {line}")
            seen, lost = len(job["log"]), False
            if not report["running"]:
                return job
        except (KeyError, TypeError, ValueError):
            if not lost:
                out.warn(f"{node.name} does not answer right now. The change goes on there and restores itself on failure")
            lost = True
        time.sleep(5)
    return None


def confirmed(out, node, what):
    if not sys.stdin.isatty():
        raise Refused(f"{what} NetBird needs a person at a terminal; --yes does not skip this question")
    try:
        reply = input(f"Type {node.name} to {what} NetBird on this host, or Enter to cancel: ").strip()
    except EOFError:
        reply = ""
    if reply != node.name:
        out.info("cancelled, nothing was changed")
    return reply == node.name


def only_one(pm, cluster, runner):
    """One host at a time, whoever started it. Checked before and again after the question."""
    if pm.Ledger().rollout_path.exists():
        raise Refused("finish the active rollout before changing NetBird")
    for other in cluster.nodes.values():
        state = runner.run(other, f"systemctl is-active {UNIT.stem}", timeout=30).stdout.strip()
        if state in ("active", "activating", "deactivating"):
            raise Refused(f"a NetBird change is still running on {other.name}. One host at a time")
        if not state:
            pm.out.warn(f"{other.name} does not answer, so a NetBird change there cannot be ruled out")


def launch(out, runner, node, request):
    """Hand the job to the host, then watch it."""
    r = runner.run(node, f"umask 077; systemctl is-active -q {UNIT.stem} && exit 75; mkdir -p {STATE} && "
                         f"chmod 700 {STATE} && cat > {STATE}/job.py", timeout=60, input=Path(__file__).read_text())
    if r.returncode:
        raise Refused(f"{node.name}: could not place the job (exit {r.returncode}). Nothing was changed")
    r = runner.run(node, f"python3 -I {STATE}/job.py start {shlex.quote(json.dumps(request))}", timeout=300)
    try:
        started = json.loads(r.stdout)
    except ValueError:
        started = {"error": "no answer; check with: pvem netbird NODES=" + node.name}
    if "error" in started:
        raise Refused(f"{node.name}: {started['error']}")

    out.info(f"{node.name}: started. It finishes without you; look again with: pvem netbird NODES={node.name}")
    try:
        job = follow(out, runner, node)
    except KeyboardInterrupt:
        out.warn(f"you stopped watching. The change on {node.name} goes on and restores itself on failure")
        raise
    if job is None:
        out.err(f"no final result from {node.name}. Check with: pvem netbird NODES={node.name}")
        return 1
    good = job["phase"] == "ok" or (request.get("restore") and job["phase"] == "restored")
    (out.ok if good else out.err)(f"{node.name}: {describe_job(job)}")
    if job["phase"] in BROKEN:
        out.err(f"{node.name} may not have its old settings back. Look at it now, then: "
                f"pvem netbird-restore NODE={node.name}")
    elif not good and "no traffic" in job["why"]:
        out.info("The peer may still run Rosenpass or hold a stale key: change it or restart NetBird there, then try "
                 "again. To leave a peer out of the check, name the ones that matter with PEERS=")
    if good:
        show(out, node.name, ask(runner, node, {}))
    return 0 if good else 1


def restore(pm, cfg, cluster, runner, node):
    out, info = pm.out, ask(runner, node, {})
    show(out, node.name, info)
    if not info.get("job") or info["job"]["phase"] not in BROKEN or info["running"]:
        out.ok(f"{node.name} has no unfinished NetBird change. Nothing to restore")
        return 0
    out.info("the host stops NetBird, puts back the settings and package from before that change, and checks the peers")
    if cfg["dry_run"]:
        return 0
    if not confirmed(out, node, "restore"):
        return 1
    only_one(pm, cluster, runner)
    return launch(out, runner, node, {"restore": True})


def change(pm, cfg, cluster, runner, node, request, named, allowed):
    out = pm.out

    def reviewed():
        only_one(pm, cluster, runner)
        info = ask(runner, node, request)
        return info, *review(node, info, request, named, allowed)

    info, plan, hard, soft = reviewed()
    show(out, node.name, info)
    if plan and plan.get("already") and not hard:
        out.ok(f"{node.name} already runs with encryption {plan['want_mode']}. Nothing to do")
        return 0
    if plan:
        show_plan(out, node, info, plan)
    for code in sorted(allowed):
        out.warn(f"allowed by you: {code} ({ALLOW[code]})")
    for text in hard:
        out.err(text)
    for code, text in soft:
        out.err(f"{text}. To accept this: ALLOW={code}")
    if hard or soft:
        raise Refused(f"{node.name}: not changing NetBird")
    if cfg["dry_run"]:
        return 0
    if not confirmed(out, node, "change"):
        return 1
    # The question may have waited for hours.
    again = reviewed()
    if again[2] or again[3] or any(again[1][k] != plan[k] for k in ("before", "before_mode", "want_mode")):
        raise Refused(f"{node.name} changed since the review. Nothing was changed, run the command again")
    return launch(out, runner, node, plan)


def command(pm, cfg, cluster, runner, args):
    out, action = pm.out, args.action or "status"
    if action == "status":
        rc = 0
        for node in pm.select_nodes(cfg, cluster, runner):
            try:
                show(out, node.name, ask(runner, node, {}))
            except Refused as e:
                out.err(str(e))
                rc = 1
        return rc
    if action not in ("upgrade", "mode", "restore"):
        raise pm.Abort("netbird needs status, upgrade <node>, mode <node> or restore <node>")
    node = cluster.nodes.get(args.target or "")
    if not node:
        raise pm.Abort(f"netbird {action} needs one node: {', '.join(cluster.nodes)}")
    allowed = set(filter(None, (args.allow or "").split(",")))
    if allowed - set(ALLOW):
        raise pm.Abort(f"--allow takes {', '.join(ALLOW)}")
    request = {"plan": True, "action": action}
    if action == "upgrade":
        if not VERSION_RX.fullmatch(args.to or ""):
            raise pm.Abort("netbird upgrade needs --to with a version such as 0.85.2")
        request["version"] = args.to
    elif action == "mode":
        if args.encryption not in ENCRYPTION:
            raise pm.Abort(f"netbird mode needs --encryption {'|'.join(ENCRYPTION)}")
        request["encryption"] = args.encryption
    try:
        named = parse_peers(args.peers)
        request["ports"] = [n for n in named if n[1]]
        if not runner.probe(node):
            raise Refused(f"{node.name} is not reachable: {node.note}")
        if action == "restore":
            return restore(pm, cfg, cluster, runner, node)
        return change(pm, cfg, cluster, runner, node, request, named, allowed)
    except Refused as e:
        raise pm.Abort(str(e)) from None


if __name__ == "__main__":
    sys.exit(host_main(sys.argv[1:]))
