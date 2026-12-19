#!/usr/bin/env python3
"""Install PVEM from a trusted checkout on a new Proxmox cluster. Preview unless --apply."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
import pve_maint as pm

KEY = Path("/root/.local/share/pve-maint/signing/manifest.key")
CHECKS = {
    "20-network.toml": "efe182fe88a6a711383eff76c333322dd9ed77f82b9a02bd37b32886b6e63f7d",
    "30-ai-sandbox.toml": "c9c738b776f33a2e802fe32e4d11eb7a5532a80f751a7bfc072fbb7db0bcf705",
}
MANIFEST = "".join(f"{digest}  {name}\n" for name, digest in CHECKS.items()).encode()
PUBLIC = ("manifest.pub", "MANIFEST.sha256", "MANIFEST.sha256.sig", *CHECKS)


def check(ok, message):
    if not ok:
        raise pm.Abort(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def openssl(*args):
    return subprocess.check_output(["openssl", *args])


def public_key(path):
    check(path.is_file() and not path.is_symlink() and path.stat().st_uid == os.geteuid()
          and not path.stat().st_mode & 0o077, "signing key must be private and owned by this operator")
    return openssl("pkey", "-in", path, "-pubout")


def bundle(dest, key):
    for name, digest in CHECKS.items():
        data = (ROOT / "agent.d.examples" / (name + ".example")).read_bytes()
        check(sha(data) == digest, f"review changed check before signing: {name}")
        (dest/name).write_bytes(data)
    key.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    check(not key.parent.is_symlink() and key.parent.stat().st_uid == os.geteuid()
          and not key.parent.stat().st_mode & 0o077, "unsafe signing directory")
    if not key.exists():
        with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
            subprocess.run(["openssl","genpkey","-algorithm","ED25519"],stdout=out,check=True)
    pub = public_key(key)
    (dest/"manifest.pub").write_bytes(pub)
    (dest/"MANIFEST.sha256").write_bytes(MANIFEST)
    openssl("pkeyutl","-sign","-rawin","-inkey",key,"-in",dest/"MANIFEST.sha256",
            "-out",dest/"MANIFEST.sha256.sig")
    openssl("pkeyutl","-verify","-rawin","-pubin","-inkey",dest/"manifest.pub",
            "-in",dest/"MANIFEST.sha256","-sigfile",dest/"MANIFEST.sha256.sig")
    return sha(pub)


# Query the whole local database. A named query can return nonzero for an
# absent package as well as for database errors. Keep the inventory on-node.
PACKAGE_PREFLIGHT = r"""
import subprocess
failure = "Cannot verify standalone Crescendo package state. Check dpkg-query and repair the package database before retrying."
try:
    packages = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=${Package}\\t${db:Status-Status}\\n"],
                              text=True, capture_output=True, timeout=30)
except (OSError, subprocess.TimeoutExpired, UnicodeError):
    raise SystemExit(failure)
if packages.returncode or packages.stderr:
    raise SystemExit(failure)
conflicts = set()
verified = False
for row in packages.stdout.splitlines():
    name, _, state = row.partition("\t")
    name = name.partition(":")[0]
    if not name or state not in ("not-installed", "config-files", "half-installed", "unpacked",
                                 "half-configured", "triggers-awaited", "triggers-pending", "installed"):
        raise SystemExit(failure)
    if name == "dpkg" and state == "installed":
        verified = True
    if name in ("pvem-workspaces", "pvem-vm-chat") and state not in ("not-installed", "config-files"):
        conflicts.add(name)
if conflicts:
    raise SystemExit("Standalone package conflict: " + ", ".join(sorted(conflicts)) +
                     ". Back up Crescendo configuration, keys and state. Review migration and remove the "
                     "standalone packages without purging site data before retrying.")
if not verified:
    raise SystemExit(failure)
"""

# Executed on every target before building and again just before installation.
INSPECT = PACKAGE_PREFLIGHT + r"""
import hashlib,json,shutil,sys,tomllib
from pathlib import Path
def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None
def get(*args):
    return json.loads(subprocess.check_output(["pvesh","get",*args,"--output-format","json"]))
root=Path("/etc/pve-maint")
ext=root/"agent.d"
cfg=root/"agent.toml"
revision=Path("/var/lib/pve-maint/setup-revision")
node=json.loads(Path("/etc/pve/.members").read_text())["nodename"]
for path in [root,ext,cfg,root/"manifest.pub",*ext.glob("*")]:
    if path.is_symlink() or (path.exists() and (path.stat().st_uid or path.stat().st_mode & 0o022)):
        raise SystemExit("unsafe path "+str(path))
stores=get("/nodes/"+node+"/storage","--content","images")
local=get("/storage/local")
settings=tomllib.loads(cfg.read_text()) if cfg.exists() else {}
pkg=subprocess.run(["dpkg-query","-W","-f=${Version}","pve-maint"],text=True,capture_output=True)
print(json.dumps(dict(node=node, python=list(sys.version_info[:2]),version=pkg.stdout,
    revision=revision.read_text().strip() if revision.is_file() else "",
    extensions={f.name:digest(f) for f in ext.glob("*.toml")},
    manifest=digest(ext/"MANIFEST.sha256"),pin=digest(root/"manifest.pub"),
    standard=settings.get("extension_dir",str(ext))==str(ext) and settings.get("require_manifest",True)
        and settings.get("manifest_public_key","/etc/pve-maint/manifest.pub")=="/etc/pve-maint/manifest.pub",
    signed="manifest_public_key" in settings,
    enrolled=(root/"ai-managed.json").is_file(),
    bridge=Path("/sys/class/net/vmbr0/bridge").exists(),
    local=local.get("type")=="dir" and local.get("path")=="/var/lib/vz" and not local.get("shared"),
    stores=[s["storage"] for s in stores if s.get("active") and s.get("type") in ("lvmthin","zfspool","btrfs","rbd")
            and s.get("avail",0)>=20*1024**3],
    missing=[x for x in ("curl","make","openssl","ssh","ssh-keygen","flock","systemd-creds") if not shutil.which(x)])))
"""


def validate(info, name, pin, upgrade=False):
    check(info["node"]==name, f"{name}: node identity mismatch")
    check(info["python"] >= [3,11], f"{name}: requires Python 3.11+")
    check(info["standard"], f"{name}: custom agent configuration")
    check(not info["pin"] or info["pin"]==pin, f"{name}: different signing key. Use the original signing host")
    check(not info["signed"] or info["pin"], f"{name}: incomplete signing configuration")
    check(info["manifest"] in (None,sha(b""),sha(MANIFEST)), f"{name}: custom extension manifest")
    for file,digest in info["extensions"].items():
        check(file in CHECKS and CHECKS[file]==digest, f"{name}: custom extension {file}")
    check(info["local"] and info["bridge"], f"{name}: requires vmbr0 and local /var/lib/vz directory storage")
    check(info["stores"] or info["enrolled"], f"{name}: no eligible image storage with 20 GiB available")
    check(not set(info["missing"]) - {"make","curl"}, f"{name}: missing required PVE utilities {info['missing']}")
    if upgrade:
        check(info["signed"] and info["enrolled"] and info["version"],
              f"{name}: use the initial setup process to enroll this node first")
    else:
        check(not info["version"] or info["version"]==pm.VERSION,
              f"{name}: installed PVEM {info['version']} differs. Use pvem update for upgrades")
    return (info["signed"] and info["enrolled"] and info["extensions"] == CHECKS
            and info["manifest"]==sha(MANIFEST) and info["version"]==pm.VERSION and not info["missing"])


def execute(runner,node,*argv,timeout=180):
    r=runner.run(node,shlex.join([str(a) for a in argv]),timeout=timeout,input="")
    check(r.returncode==0, f"{node.name}: {(r.stderr or r.stdout)[-700:]}")
    return r.stdout.strip()


def guard(apply=True):
    # Setup writes the ledger and host profiles in /etc/pve, which is read-only without
    # quorum. A standalone node is always quorate. A preview only reads, so it continues.
    q=pm.quorum_info()
    if not q["quorate"]:
        check(not apply,pm.no_quorum_message("PVEM setup",q))
        print("Warning:",pm.no_quorum_message("PVEM setup",q),"Preview only; --apply will refuse.",flush=True)
    check(not pm.Ledger().rollout_path.exists(),"finish the active rollout first")
    if pm.SIGNOFF_POLICY.exists():
        check(json.loads(pm.SIGNOFF_POLICY.read_text())=={"root":["*"]},"custom rollout policy present")


def upgrade_guard(info, name, target):
    import pvem_ai as ai
    check(re.fullmatch(r"[0-9]+[.][0-9]+[.][0-9]+", info["version"]), f"{name}: unexpected installed version")
    check(tuple(map(int,info["version"].split("."))) <= tuple(map(int,target.split("."))),
          f"{name}: refusing to downgrade {info['version']} to {target}")
    status = pm.Ledger().statuses().get(name, {})
    check(status.get("signed_manifest") and not status.get("simulated") and not status.get("busy")
          and pm.age_seconds(status.get("ts")) < pm.HEARTBEAT_STALE, f"{name}: need a live, signed, idle agent")
    check(not ai.session_vms(ai.load_conf(name)), f"{name}: close active sandbox sessions first")


def checkout_revision():
    if not (ROOT/".git").exists():
        return ""
    git = ["git", "-C", str(ROOT)]
    status = pm.sh(git + ["status","--porcelain","--untracked-files=normal"])
    if status.returncode or status.stdout.strip():
        return ""
    proc = pm.sh(git + ["rev-parse","HEAD"])
    revision = proc.stdout.strip()
    return revision if not proc.returncode and re.fullmatch("[0-9a-f]{40}",revision) else ""


def record_setup(runner, node, revision):
    check(re.fullmatch("[0-9a-f]{40}",revision), "invalid setup revision")
    execute(runner, node, "bash", "-ec",
            "umask 077; file=/var/lib/pve-maint/setup-revision; "
            f'echo {revision} > "$file.new" && mv -fT "$file.new" "$file"')


def install(runner,node,dest,pkg,pin,limit,upgrade=False):
    def call(*argv,**options):
        return execute(runner,node,*argv,**options)
    guard()
    info=json.loads(call("python3","-I","-c",INSPECT))
    done=validate(info,node.name,pin,upgrade)
    if upgrade:
        upgrade_guard(info,node.name,pm.VERSION)
    elif done:
        call("pve-maint-agent","validate")
        call("systemctl","enable","--now","pve-maint-agent.service")
        print(node.name,"already enrolled and signed")
        return
    if info["missing"]:
        call("apt-get","update",timeout=900)
        call("env","DEBIAN_FRONTEND=noninteractive","apt-get","--no-remove","-y","install",*info["missing"],timeout=900)
    stage=call("mktemp","-d","/var/tmp/pvem-install.XXXXXXXX")
    check(re.fullmatch(r"/var/tmp/pvem-install\.[a-zA-Z0-9]{8}",stage),"invalid staging path")
    files=[pkg.name,*PUBLIC]
    try:
        for name in files:
            src=dest/name
            target=f"{stage}/{name}"
            r=runner.put(node,src,target)
            check(r.returncode==0 and call("sha256sum",target).split()[0]==sha(src.read_bytes()),f"{node.name}: copy failed for {name}")
        if not info["version"] or upgrade:
            call("dpkg","--force-confold","-i",stage+"/"+pkg.name,timeout=600)
        drift=call("dpkg","--verify","pve-maint")
        check(all(line.endswith(" c /etc/pve-maint/agent.toml") for line in drift.splitlines()),"installed package differs")
        for name in (*CHECKS,"MANIFEST.sha256"):
            call("install","-m","0600",stage+"/"+name,"/etc/pve-maint/agent.d/"+name)
        call("python3","-I","/usr/share/pve-maint/enroll-manifest.py",stage,"--fingerprint",pin,"--apply")
        call("pve-maint-agent","validate")
        if upgrade and info["version"] == pm.VERSION:
            call("systemctl","restart","pve-maint-agent.service")
        if not info["signed"] and info["version"]:
            call("systemctl","try-restart","pve-maint-agent.service")
        args=["pvem","ai-setup"]
        if limit and not info["enrolled"]:
            args.append(f"LIMIT={limit}")
        print(call(*args,"APPLY=1"))
    finally:
        call("rm","-f","--",*(stage+"/"+name for name in files))
        call("rmdir",stage)


def wait_ready(names,minutes,after=None):
    end=time.monotonic()+minutes*60
    previous={}
    while time.monotonic()<end:
        statuses=pm.Ledger().statuses()
        for name in names:
            s=statuses.get(name,{})
            state=s.get("ai_setup",{})
            phase=state.get("state","starting")
            if ((after and s.get("ts","") <= after) or s.get("agent_version")!=pm.VERSION or s.get("simulated") or not s.get("signed_manifest")
                    or pm.age_seconds(s.get("ts"))>=pm.HEARTBEAT_STALE):
                phase="waiting for signed agent"
            if previous.get(name)!=phase:
                print(name,phase,state.get("note",""),flush=True)
                previous[name]=phase
            check(phase not in ("blocked","failed"),f"{name}: inspect journalctl -u pve-maint-ai-ensure.service")
        if all(previous.get(n)=="ready" for n in names):
            return
        time.sleep(10)
    raise pm.Abort("setup still pending. Check pvem ai-hosts and the agent journal")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply",action="store_true",help="build, sign, install and enroll")
    parser.add_argument("--nodes",help="comma-separated nodes in setup order (default all, local first)")
    parser.add_argument("--limit",type=int,choices=range(1,5),help="concurrent sessions on each new host (default 1)")
    parser.add_argument("--wait",type=int,default=60,metavar="MINUTES",help="wait for ready agents, 0 returns after enrollment")
    parser.add_argument("--upgrade",metavar="REVISION",help=argparse.SUPPRESS)
    args=parser.parse_args()
    check(os.geteuid()==0,"run as root on a Proxmox node")
    revision=checkout_revision()
    if args.upgrade:
        check(args.apply and args.nodes and re.fullmatch("[0-9a-f]{40}",args.upgrade)
              and args.upgrade==revision, "expected the exact reviewed checkout")
        check(KEY.exists(), "update from the original signing host")
    check(args.wait>=0,"wait must be nonnegative")
    os.umask(0o077)
    guard(args.apply)
    cluster=pm.discover()
    names=args.nodes.split(",") if args.nodes else [cluster.local,*sorted(set(cluster.nodes)-{cluster.local})]
    check(names and len(names)==len(set(names)),"choose distinct nodes")
    runner=pm.Runner({"ssh_timeout":10,"dry_run":not args.apply},cluster)
    pin=sha(public_key(KEY)) if KEY.exists() else None
    where=f"Standalone node {cluster.local}" if cluster.standalone else f"Cluster {cluster.name}"
    print(f"{where}   signing host {cluster.local}   root-only rollout approval")
    new_nodes=[]
    for name in names:
        node=cluster.nodes.get(name)
        check(node and node.online,f"{name}: unknown or offline")
        info=json.loads(execute(runner,node,"python3","-I","-c",INSPECT))
        if not info["version"]:
            new_nodes.append(name)
        done=validate(info,name,pin,bool(args.upgrade))
        if args.upgrade:
            upgrade_guard(info,name,pm.VERSION)
        action="upgrade and enroll" if args.upgrade else "already enrolled" if done else "install and enroll"
        print(name,action,info["stores"],"dependencies",info["missing"] or "present",flush=True)
    print("Reuse signing key" if pin else "Generate root-only Ed25519 key",KEY)
    print("Enable signed network and AI checks, automatic image setup and local snippets if needed.")
    if not args.apply:
        print("Preview complete. Repeat with --apply to install.")
        return
    with tempfile.TemporaryDirectory() as d:
        dest=Path(d)
        subprocess.run(["bash",ROOT/"packaging/build-deb.sh",dest],check=True)
        pkg=dest/f"pve-maint_{pm.VERSION}_all.deb"
        pin=bundle(dest,KEY)
        print("Public key fingerprint",pin,flush=True)
        for name in names:
            node=cluster.nodes[name]
            install(runner,node,dest,pkg,pin,args.limit,bool(args.upgrade))
            if args.upgrade:
                wait_ready([name],args.wait,after=pm.now_iso())
                record_setup(runner,node,revision)
    if args.wait and not args.upgrade:
        wait_ready(names,args.wait)
        if revision:
            for name in new_nodes:
                record_setup(runner,cluster.nodes[name],revision)
    if not args.upgrade:
        print("Check pvem ai-hosts. Sign in with pvem ai-login TOOL=codex NODE=<host> APPLY=1.")


if __name__=="__main__":
    try:
        main()
    except (pm.Abort,OSError,ValueError,subprocess.CalledProcessError) as exc:
        sys.exit(f"bootstrap: {exc}")
