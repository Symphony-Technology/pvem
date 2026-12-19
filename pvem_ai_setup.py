"""Enroll a local sandbox host and reconcile it in a dedicated systemd worker."""
import argparse
import json
import os
import re
import shlex
import shutil
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pve_maint as pm
import pvem_ai as ai
import pvem_hosts as hosts

POLICY = Path("/etc/pve-maint/ai-managed.json")
STATE = Path("/var/lib/pve-maint/ai-setup.json")
UNIT = "pve-maint-ai-ensure.service"
PIN = ("node", "template", "first_slot", "slots", "storage", "bridge", "disk",
       "memory", "balloon", "cores", "cpu")


def run(*argv):
    r = pm.sh(list(argv))
    if r.returncode:
        raise pm.Abort(f"{argv[0]} failed: {(r.stderr or r.stdout).strip()[-300:]}")
    return r.stdout


def report(state, note, delay=300):
    print(f"{state}  {note}", flush=True)
    pm.write_json_atomic(STATE, dict(state=state, note=ai.clean(note, 220), ts=pm.now_iso(),
                                    retry=int(time.time()) + delay), 2048)


def pinned(c):
    if any(type(c[k]) is not int or c[k] < 0 for k in ("disk","memory","balloon","cores")):
        raise pm.Abort("invalid image resources")
    if not isinstance(c["cpu"], str) or not re.fullmatch(r"[a-zA-Z0-9._+-]+", c["cpu"]):
        raise pm.Abort("invalid CPU model")
    hosts.validate({c["node"]: c})
    return {k: c[k] for k in PIN}


def choose_storage(stores, requested, disk):
    usable = [s for s in stores if s.get("active") and s.get("type") in ("lvmthin", "zfspool", "btrfs", "rbd")
              and "images" in s.get("content", "").split(",")
              and (not requested or requested == s["storage"]) and s.get("avail", 0) >= disk * 1024**3]
    if not usable:
        raise pm.Abort(f"no active clone-capable storage with {disk} GiB free for {requested or 'this host'}")
    return max(usable, key=lambda s: (s["storage"] == "local-lvm", s["avail"]))["storage"]


def free_block(first, slots, reserved, explicit):
    for start in range(first, min(first + (1 if explicit else 10000), 1000000000 - slots), slots + 1):
        if start >= 100 and all(v not in reserved and not ai.vm_conf_path(v)
                                and not (hosts.ROOT / f"firewall/{v}.fw").exists()
                                for v in range(start, start + slots + 1)):
            return start
    raise pm.Abort("template or session IDs occupied. Choose a free VMID range")


def plan(node, args, stores):
    base = ai.base_conf()
    profiles = hosts.profiles(base) if ai.CONF.exists() else {}
    current = profiles.get(node)
    if current:
        c = dict(current)
        for attr, key in (("vmid","template"), ("storage","storage"), ("limit","max_sessions")):
            value = getattr(args, attr)
            if value is not None and value != c[key]:
                raise pm.Abort(f"existing {key} differs. Review pvem ai-hosts and pvem doc ai-host")
    else:
        c = dict(base, node=node)
        for tool in ai.TOOLS:
            c.pop("auth_" + tool, None)
        v = free_block(args.vmid if args.vmid is not None else 191, c["slots"],
                       set(hosts.validate(profiles)), args.vmid is not None)
        c.update(template=v, first_slot=v+1, max_sessions=1 if args.limit is None else args.limit,
                 storage=choose_storage(stores, args.storage, c["disk"]))
    hosts.validate({**profiles, node: c})
    pinned(c)
    if ai.session_vms(c):
        raise pm.Abort("end active sandbox sessions on this host before enrollment")
    if not ai.image_ready(c):
        if ai.vm_conf_path(c["template"]):
            raise pm.Abort(f"VM {c['template']} is incomplete or foreign. Inspect it before recovery")
        choose_storage(stores, c["storage"], c["disk"])
        free_block(c["template"], c["slots"], set(), True)
    return c, current is None


def preflight(node):
    if not pm.quorum_info()["quorate"] or pm.Ledger().rollout_path.exists():
        raise pm.Abort("requires quorum and no rollout")
    for tool in ("qm", "pvesh", "pvesm", "pveum", "curl", "ssh", "ssh-keygen", "systemd-creds", "flock"):
        if not shutil.which(tool):
            raise pm.Abort(f"missing dependency: {tool}")
    local = pm.pvesh_json("/storage/local")
    if local.get("type") != "dir" or local.get("path") != "/var/lib/vz" or local.get("shared"):
        raise pm.Abort("cloud-init requires node-local 'local' directory storage at /var/lib/vz")
    return pm.pvesh_json(f"/nodes/{node}/storage", "--content", "images"), local["content"].split(",")


def enroll(node, args):
    if args.disable:
        print(f"{node}  disable automatic image management and retain templates and credentials")
        if args.apply:
            POLICY.unlink(missing_ok=True)
            print("Disabled. An in-progress build may still finish.")
        return
    stores, content = preflight(node)
    c, new = plan(node, args, stores)
    if not Path("/sys/class/net", c["bridge"], "bridge").exists():
        raise pm.Abort(f"missing Linux bridge {c['bridge']}")
    print(f"{node}  template {c['template']}  {c['storage']}  {c['bridge']}  "
          f"slots {c['first_slot']}-{c['first_slot']+c['slots']-1}  limit {c['max_sessions']}")
    print("Register host" if new else "Keep existing registration")
    print("Enable agent, restart an outdated idle agent and maintain the sandbox.")
    print("Build missing images, initialize the read-only API token if missing and verify before use.")
    if "snippets" not in content:
        print("Add snippets to the local storage content types, preserving all existing types")
    if not args.apply:
        print("Dry run. Add APPLY=1 to enroll.")
        return
    run("pve-maint-agent", "validate")
    active = pm.sh(["systemctl", "is-active", "--quiet", "pve-maint-agent.service"]).returncode == 0
    status = pm.Ledger().statuses().get(node, {})
    restart = active and status.get("agent_version") != run("pve-maint-agent", "version").strip()
    if restart and (status.get("busy") or pm.age_seconds(status.get("ts")) >= pm.HEARTBEAT_STALE):
        raise pm.Abort("agent busy or stale. Wait for a live idle heartbeat before upgrading")
    with pm.Ledger().lock():
        check, changed = plan(node, args, stores)
        if check != c or new != changed or pm.Ledger().rollout_path.exists():
            raise pm.Abort("cluster state changed. Run setup again")
        if "snippets" not in content:
            latest = pm.pvesh_json("/storage/local")
            types = latest["content"].split(",")
            if "snippets" not in types:
                run("pvesm", "set", "local", "--content", ",".join(types + ["snippets"]),
                    "--digest", latest["digest"])
        if not ai.CONF.exists():
            if any(hosts.ROOT.glob("pve-maint-ai-host-*.json")):
                raise pm.Abort("existing profiles without base settings. Restore the cluster configuration")
            text = "".join(f"{k} = {json.dumps(c[k])}\n" for k in ai.DEFAULTS)
            with ai.CONF.open("x") as stream:
                stream.write(text)
        elif new:
            ai.write_profile(c)
    for path in ("/var/lib/vz/snippets", "/var/lib/vz/import", "/root/.ssh"):
        Path(path).mkdir(mode=0o700, parents=True, exist_ok=True)
    pm.write_json_atomic(POLICY, pinned(c), 2048)
    report("queued", "waiting for agent", 0)
    run("systemctl", "enable", "--now", "pve-maint-agent.service")
    if restart:
        run("systemctl", "restart", "pve-maint-agent.service")
    print("Follow with pvem ai-hosts or journalctl -fu " + UNIT)


def reconcile(node):
    from pve_maint_agent import insecure
    why = insecure(POLICY)
    if why:
        raise pm.Abort(why)
    c = ai.load_conf(node)
    if pinned(c) != json.loads(POLICY.read_text()):
        raise pm.Abort("profile differs from local enrollment. Review and rerun ai-setup")
    if not pm.quorum_info()["quorate"] or pm.Ledger().rollout_path.exists() or ai.session_vms(c):
        report("waiting", "cluster busy, no quorum or active sessions", 60)
        return
    run("pve-maint-agent", "validate")
    env = ai.Env(c)
    state = ai.image_state(c)
    if state == "incomplete":
        raise pm.Abort("incomplete or unrelated VM occupies the template ID. Inspect it before recovery")
    if state == "needs image":
        stores, content = preflight(node)
        if "snippets" not in content:
            raise pm.Abort("local storage changed. Rerun ai-setup")
        choose_storage(stores, c["storage"], c["disk"])
        with ai.host_lock(env) as acquired:
            if not acquired:
                report("waiting", "host in use", 60)
                return
            if pm.Ledger().rollout_path.exists() or not POLICY.exists():
                report("waiting", "setup paused", 60)
                return
            report("building", f"creating template {c['template']}", 5400)
            ai.build_image(c, True, create_only=True)
        state = "unverified"
    if not ai.TOKEN_FILE.exists():
        with pm.Ledger().lock():
            if not ai.TOKEN_FILE.exists():
                ai.setup_token()
        state = "unverified"
    for key in (ai.CHAT_KEY, ai.SHELL_KEY):
        if not Path(key).is_file():
            raise pm.Abort("template SSH key missing. Restore the host keys or review ai-image rebuild")
    if state == "unverified":
        if pm.Ledger().rollout_path.exists() or not POLICY.exists():
            report("waiting", "verification deferred", 60)
            return
        report("verifying", f"checking template {c['template']} in a temporary VM", 1800)
        if ai.cmd_verify(c):
            raise pm.Abort("sandbox verification failed. Review the service journal")
    elif ai.api_get("/cluster/status", {})[0]:
        raise pm.Abort("read-only API token check failed. Review token and ACLs")
    report("ready", f"template {c['template']} on {node}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--node")
    parser.add_argument("--storage")
    parser.add_argument("--vmid", type=int)
    parser.add_argument("--limit", type=int)
    parser.add_argument("--disable", action="store_true")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--ensure", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if os.geteuid():
        sys.exit("run AI setup as root")
    try:
        cluster = pm.discover()
        if args.ensure:
            reconcile(cluster.local)
        elif args.node and args.node != cluster.local:
            node = cluster.nodes.get(args.node)
            if not node or not node.online:
                raise pm.Abort("unknown or offline host")
            cmd = ["python3","-I","-B","/usr/lib/pve-maint/pvem_ai_setup.py"]
            for k in ("vmid", "storage", "limit"):
                if getattr(args, k) is not None:
                    cmd += ["--"+k, str(getattr(args,k))]
            if args.disable:
                cmd.append("--disable")
            if args.apply:
                cmd.append("--apply")
            r = pm.Runner({"ssh_timeout":10}, cluster).run(node, shlex.join(cmd), timeout=180)
            print(r.stdout, end="")
            print(r.stderr, end="", file=sys.stderr)
            return r.returncode
        else:
            enroll(cluster.local, args)
        return 0
    except (OSError, pm.Abort, TypeError, KeyError, ValueError) as e:
        if args.ensure:
            report("failed", str(e), 1800)
        else:
            print(f"AI setup failed: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
