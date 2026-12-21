"""Session-local MCP proposals. Execution is reachable only from the host terminal."""

import argparse
import base64
import fcntl
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import termios
import time
from contextlib import contextmanager, nullcontext
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import pvem_gate as gate
import pvem_image_worker as worker
import pvem_ops as ops
from crescendo import context as ctx
from crescendo.context import require

ROOT = Path("/var/lib/pve-maint/exchange")
FOLDERS = ("inbox", "outbox", "library", "images", "memory")
CATALOG = Path("/etc/pve-maint/exchange.json")
LIMIT = 256 * 1024
TTL = 1800
# Runs as ai in the live guest. No privileged file open, shell expansion or guest-selected path.
GUEST = r"""
import os, sys, base64, hashlib, stat, tempfile
name, action, limit = sys.argv[1:]
limit = int(limit)
for directory in ('/home', 'ai', 'work', 'exchange'):
    if directory == 'exchange' and action == 'put':
        try: os.mkdir(directory, 0o700)
        except FileExistsError: pass
    fd = os.open(directory, os.O_DIRECTORY | os.O_NOFOLLOW)
    os.fchdir(fd)
    os.close(fd)
if action == 'get':
    with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or not 0 < st.st_size <= limit: sys.exit(1)
        data = f.read(limit+1)
        if len(data) != st.st_size or st.st_ctime_ns != os.fstat(f.fileno()).st_ctime_ns: sys.exit(1)
    print(hashlib.sha256(data).hexdigest(), base64.b64encode(data).decode())
else:
    data = base64.b64decode(sys.stdin.buffer.read(), validate=True)
    if not 0 < len(data) <= limit: sys.exit(1)
    with tempfile.NamedTemporaryFile(dir='.') as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
        os.link(f.name, name)
    print(hashlib.sha256(data).hexdigest())
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


class HostIssue(ValueError):
    """Only fixed operator guidance and host-controlled paths may reach the console."""


def secure_dir(path, *, create=False):
    for item in (*reversed(path.parents), path):
        try:
            if create and item == path:
                try:
                    item.mkdir(mode=0o700)
                except FileExistsError:
                    pass  # Inspect the existing entry without chmod, chown or following links.
            st = item.lstat()
        except FileNotFoundError:
            hint = (
                "Run pvem ai-exchange setup."
                if item == ROOT or item.parent == ROOT
                else "Check the PVEM installation."
            )
            raise HostIssue(f"Missing directory {item}. {hint}") from None
        except OSError as exc:
            raise HostIssue(f"Cannot access directory {item} ({exc.strerror}).") from None
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
            raise HostIssue(
                f"Unsafe directory {item}. Require root ownership, no symlinks and no group or other writes."
            )
    if stat.S_IMODE(st.st_mode) != 0o700:
        raise HostIssue(
            f"Incorrect permissions on {path}. Expected mode 0700, found {stat.S_IMODE(st.st_mode):04o}."
        )


def folders(*, create=False):
    secure_dir(ROOT, create=create)
    for name in FOLDERS:
        secure_dir(ROOT / name, create=create)


def catalog():
    items = ctx.protected(CATALOG)
    require(type(items) is dict and 0 < len(items) <= 128)
    for key, value in items.items():
        require(re.fullmatch(ops.SLUG["pattern"], key) and set(value) == {"kind", "sha256"})
        require(
            value["kind"] in ("vm", "oci", "app", "data") and re.fullmatch("[0-9a-f]{64}", value["sha256"])
        )
    return items


def stage(key, info, dest):
    source = ROOT / "library" / key
    with os.fdopen(os.open(source, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW), "rb") as stream:
        st = os.fstat(stream.fileno())
        require(st.st_uid == 0 and st.st_nlink == 1 and stat.S_ISREG(st.st_mode) and not st.st_mode & 0o022)
        limit = worker.DISK_LIMIT if info["kind"] in ("vm", "oci") else worker.FILE_LIMIT
        require(0 < st.st_size <= limit and shutil.disk_usage(ROOT).free > st.st_size * 4 + 1024**3)
        h = hashlib.sha256()
        with dest.open("xb") as output:
            while chunk := stream.read(1024**2):
                require(output.tell() + len(chunk) <= st.st_size)
                h.update(chunk)
                output.write(chunk)
            require(output.tell() == st.st_size and h.hexdigest() == info["sha256"])
    dest.chmod(0o444)  # parent of the read-only bind source is private


def isolated(action, source, plan, output=None):
    # The service gets only a read-only view of staged inputs. No provider or guest credentials.
    props = [
        "DynamicUser=yes",
        "PrivateNetwork=yes",
        "PrivateTmp=yes",
        "PrivateDevices=yes",
        "ProtectSystem=strict",
        "ProtectHome=yes",
        "NoNewPrivileges=yes",
        "CapabilityBoundingSet=",
        "RestrictSUIDSGID=yes",
        "ProtectKernelTunables=yes",
        "ProtectControlGroups=yes",
        "MemoryMax=4G",
        "TasksMax=128",
        "RuntimeMaxSec=900",
        "LimitFSIZE=10G",
        f"BindReadOnlyPaths={source}:/run/pvem-input",
    ]
    argv = [
        "/usr/bin/systemd-run",
        "--quiet",
        "--pipe",
        "--wait",
        "--collect",
        "--service-type=exec",
        "--setenv=LIBGUESTFS_BACKEND_SETTINGS=force_tcg",
    ]
    for prop in props:
        argv.extend(["-p", prop])
    proc = subprocess.run(
        argv + ["/usr/bin/python3", "-I", "-B", str(Path(worker.__file__).resolve()), action],
        input=ctx.encode(plan),
        stdout=output or subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        timeout=930,
        check=False,
    )
    if proc.returncode:
        if action == "text":
            # Only interpret known worker markers. Never echo untrusted scanner output.
            hints = {
                b"database": "ClamAV could not load current official signatures. Check journalctl -u clamav-freshclam -n 30 and database permissions.",
                b"scanner": "ClamAV failed or returned an incomplete scan. Check clamscan --version and journalctl -u clamav-freshclam -n 30.",
                b"detected": "ClamAV flagged the scan input. Release blocked.",
                b"timeout": "ClamAV timed out. Check available memory and scanner health.",
            }
            hint = hints.get((proc.stdout or b"").strip())
            if hint:
                raise HostIssue(hint)
            raise HostIssue(
                f"Isolated scanner worker failed (exit {proc.returncode}). Check systemd and journalctl -b -n 50."
            )
        raise ValueError("isolated worker failed")
    if output is None:
        report = ctx.decode(proc.stdout)
        require(set(report) == {"sha256", "files"} and type(report["files"]) is int and report["files"] > 0)
        return report


def check_text(data):
    require(0 < len(data) <= LIMIT)
    text = data.decode("utf-8")
    require(max(map(len, text.splitlines()), default=0) <= 4096)
    require(all(c.isprintable() or c in "\t\r\n" for c in text))
    require(all(gate.scrub(line) == line for line in text.splitlines()))
    worker.check_content(data)
    return text


def credential(key, action, data):
    cmd = ["/usr/bin/systemd-creds", action, "--name=" + key]
    if action == "encrypt":
        cmd.append("--with-key=auto")
    result = subprocess.run(cmd + ["-", "-"], input=data, capture_output=True, timeout=30, check=False)
    require(result.returncode == 0 and result.stdout)
    return result.stdout


def publish(source, target):
    source.chmod(0o600)
    with source.open("rb") as stream:
        os.fsync(stream.fileno())
    os.link(source, target, follow_symlinks=False)  # atomic, refuses any existing destination


def approve(step):
    require(
        os.geteuid() == 0
        and os.isatty(0)
        and os.isatty(1)
        and os.fstat(0).st_rdev == os.fstat(1).st_rdev
        and os.tcgetpgrp(0) == os.getpgrp()
        and termios.tcgetattr(0)[3] & termios.ICANON
    )
    word = "ALLOW " + secrets.token_hex(4)
    termios.tcflush(0, termios.TCIFLUSH)
    print(f"\n{step}\nType {word} to approve this step. Return denies the request.", flush=True)
    return os.read(0, 80) == (word + "\n").encode()


def scan_checkpoint(text):
    data = text.encode()
    check_text(data)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        snapshot = Path(tmp) / "handoff"
        snapshot.write_bytes(data)
        snapshot.chmod(0o444)
        require(isolated("text", snapshot, {}) == {"files": 1, "sha256": sha(data)})
    print("Checks passed. Untrusted project reference", json.dumps(text), flush=True)
    return data


class Declined(Exception):
    pass


class Queue:
    def __init__(self, bridge, vm, tool, vm_path, herdr=None):
        self.bridge, self.vm, self.tool, self.vm_path = bridge, vm, tool, vm_path
        self.herdr = herdr
        self.jobs = {}

    def notify(self):
        if self.herdr and self.herdr.local and self.herdr.notify:
            self.herdr.notify(
                sum(j["state"] == "pending" and j["expires"] > time.monotonic() for j in self.jobs.values())
            )

    def expire(self):
        changed = False
        now = time.monotonic()
        for job in self.jobs.values():
            if job["state"] == "pending" and job["expires"] <= now:
                job["state"] = "expired"
                job["args"].pop("summary", None)
                changed = True
        if changed:
            self.notify()

    def submit(self, name, args):
        ops.validate(name, args)
        self.expire()
        if name.startswith("herdr_"):
            require(self.herdr is not None)
            if name == "herdr_status":
                return self.herdr.call()
            if name == "herdr_wait":
                status = self.herdr.call()
                require(status["state"] == "linked")
                return dict(status, changed=status["revision"] != args["revision"])
            if name == "herdr_read":
                job = self.jobs[args["request"]]
                require(job["kind"] == "herdr_request" and job["state"] == "completed")
                self.live(job)
                return self.herdr.consume(args["request"])
        if name == "image_catalog":
            return {k: v["kind"] for k, v in catalog().items()}
        if name == "request_status":
            job = self.jobs[args["request"]]
            return dict(request=args["request"], state=job["state"], **job.get("receipt", {}))
        require(name in ops.REQUESTS and len(self.jobs) < 64)
        require(sum(j["state"] == "pending" for j in self.jobs.values()) < 8)
        require(gate.scrub(args["why"]) == args["why"])
        worker.check_content(args["why"].encode())
        binding = None
        if name == "herdr_request":
            if "summary" in args:
                check_text(args["summary"].encode())
            binding = self.herdr.bind(args)
        if name == "file_transfer_request":
            worker.check_name(args["filename"])
        if name == "memory_request":
            require(args["action"] == "save" or "previous" not in args)
        if name == "image_request":
            ids = [args["base"], *args["components"].split(",")]
            require(len(set(ids)) == len(ids))
        ticket = secrets.token_hex(12)
        self.jobs[ticket] = {
            "kind": name,
            "args": dict(args),
            "expires": time.monotonic() + TTL,
            "state": "pending",
            "binding": binding,
        }
        print(f"\r\nPVEM queued {name} {ticket}. Operator: Ctrl-] to review.\r", flush=True)
        self.notify()
        return {"request": ticket, "state": "pending", "expires_in": TTL}

    def live(self, job):
        require(self.bridge.env is self.vm.env and not self.bridge.handoff and not self.bridge.local)
        require(self.vm.created and time.monotonic() < job["expires"])
        path = self.vm_path(self.vm.vmid)
        require(
            path
            and path.parent.name == "qemu-server"
            and path.parent.parent.name == self.vm.env.node.name
            and f"name: {self.vm.name}" in path.read_text().splitlines()
        )

    def show_link(self):
        try:
            status = self.herdr.call()
            if self.herdr.local:
                print(
                    f"PVEM Herdr · {self.herdr.project} · {self.tool} · last writer {status['writer']} · {status['revision']}",
                    flush=True,
                )
                return
            print(
                f"Herdr · {self.herdr.project} · {self.tool} · {status['state']} · {status['code']}",
                flush=True,
            )
            if status["state"] == "pending":
                print("Match this code in Context Vault and choose Review connection.", flush=True)
        except (OSError, ValueError, KeyError, TypeError):
            if self.herdr.local:
                print(
                    "Host project memory unavailable. Check pvem ai-exchange check and systemd-creds.",
                    flush=True,
                )
                return
            print("Herdr unavailable. Unlock Context Vault and press Ctrl-] to reconnect.", flush=True)

    def review(self):
        self.expire()
        print("\033[0m\033[2J\033[HPrivate PVEM review     Ctrl-] opens this queue", flush=True)
        if self.herdr:
            self.show_link()
        choices = [
            k for k, j in self.jobs.items() if j["state"] == "pending" and j["expires"] > time.monotonic()
        ]
        for i, ticket in enumerate(choices, 1):
            job = self.jobs[ticket]
            print(
                i,
                ticket,
                job["kind"],
                json.dumps({k: v for k, v in job["args"].items() if k not in ("why", "summary")}),
            )
        if not choices:
            print("No pending requests.", flush=True)
            return
        try:
            selection = input("Request number to review, or Return to leave pending: ").strip()
            if selection in map(str, range(1, len(choices) + 1)):
                self.process(choices[int(selection) - 1])
        except (KeyboardInterrupt, EOFError):
            return

    def process(self, ticket):
        job = self.jobs[ticket]
        require(job["state"] == "pending")
        job["state"] = "blocked"
        args = job["args"]
        entry = {"kind": job["kind"], "ticket": ticket, "tool": self.tool, "proposal": ctx.digest(args)}
        step = "review"

        def ask(label, **details):
            nonlocal step
            step = label
            self.live(job)
            print(json.dumps(details, sort_keys=True, indent=2), flush=True)
            if not approve(label):
                raise Declined()
            self.live(job)
            self.bridge.log(dict(entry, decision="approved-step", step=label, details=details))

        try:
            self.live(job)
            print(
                f"PVEM operator host {self.vm.env.cluster.local} · {self.tool} · VM {self.vm.vmid} · {ticket}"
            )
            print(
                "Untrusted request data",
                json.dumps({k: v for k, v in args.items() if k != "summary"}),
                flush=True,
            )
            secure_dir(ROOT)
            local = job["kind"] == "herdr_request" and self.herdr.local
            with nullcontext() if local else directory_lock(ROOT):
                if job["kind"] == "herdr_request":
                    receipt = self.handoff(ticket, job, ask)
                elif job["kind"] == "image_request":
                    receipt = self.image(args, ask)
                else:
                    receipt = self.transfer(job["kind"], args, ask)
            job.update(state="completed", receipt=receipt)
            print("Completed", json.dumps(receipt), flush=True)
        except (Declined, KeyboardInterrupt, EOFError):
            job["state"] = "denied"
            print("Request denied.", flush=True)
        except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError):
            print(f"Blocked during {step}. Check the host setup, input policy and scanner.", flush=True)
        finally:
            args.pop("summary", None)
            self.bridge.log(dict(entry, decision=job["state"], step=step, receipt=job.get("receipt")))
            self.notify()

    def handoff(self, ticket, job, ask):
        link = self.herdr
        args, code = job["args"], job["binding"]
        revision = args["revision"]
        publishing = args["action"] == "publish"
        status = link.current(code, revision)
        details = {
            "project": link.project,
            "provider": self.tool,
            "writer": status["writer"],
            "revision": revision,
        }
        ask("Inspect and scan this Herdr " + args["action"], **details)
        if publishing:
            require(link.bind(args) == code)
            text = args["summary"]
        else:
            text = link.call("read", code=code, revision=revision)["text"]
        data = scan_checkpoint(text)
        label = (
            "Replace the shared Herdr handoff"
            if publishing
            else f"Allow one read by {self.tool} for two minutes"
        )
        ask(label, sha256=sha(data), **details)
        if publishing:
            status = link.call("publish", code=code, revision=revision, text=text)
            link.observed = (code, status["revision"])
            link.grant = None
        else:
            link.current(code, revision)
            link.grant = (ticket, code, revision, time.monotonic() + 120, sha(data))
        return {
            "project": link.project,
            "revision": status["revision"],
            "writer": status["writer"],
            "sha256": sha(data),
        }

    def guest(self, name, data=None):
        action = "get" if data is None else "put"
        args = [
            "/usr/sbin/runuser",
            "-u",
            self.vm.account(self.tool) if self.herdr and self.herdr.local else "ai",
            "--",
            "/usr/bin/python3",
            "-I",
            "-B",
            "-c",
            GUEST,
            name,
            action,
            str(LIMIT),
        ]
        rc, out, err = self.vm.env.gexec(
            self.vm.vmid, shlex.join(args), input=None if data is None else base64.b64encode(data).decode()
        )
        require(rc == 0 and not err)
        if data is None:
            expected, encoded = out.strip().split(" ")
            snapshot = base64.b64decode(encoded, validate=True)
            require(sha(snapshot) == expected)
            return snapshot
        require(out.strip() == sha(data))

    def transfer(self, kind, args, ask):
        memory = kind == "memory_request"
        if memory:
            key = memory_key(args["project"])
            name = "context-" + args["project"] + ".md"
            to_host = args["action"] == "save"
            folder = ROOT / "memory"
            target = folder / (key + ".cred")
        else:
            name = args["filename"]
            to_host = args["direction"] == "to_host"
            folder = ROOT / ("inbox" if to_host else "outbox")
            target = folder / name
        secure_dir(folder)
        ask(
            "Read a private snapshot for inspection",
            host=str(target),
            guest="~/work/exchange/" + name,
            direction="to_host" if to_host else "to_sandbox",
        )
        previous = None
        if memory and target.exists():
            previous = credential(key, "decrypt", ctx.protected_bytes(target))
        if to_host:
            if memory:
                require(args.get("previous") == (sha(previous) if previous else None))
            else:
                require(not target.exists())
            data = self.guest(name)
        else:
            data = previous if memory else ctx.protected_bytes(target, LIMIT)
        require(data and len(data) <= (16384 if memory else LIMIT))
        details = {"filename": name, "sha256": sha(data), "bytes": len(data)}
        ask("Check content and scan the snapshot for malware", **details)
        text = check_text(data)
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / "snapshot"
            path.write_bytes(data)
            path.chmod(0o444)
            result = isolated("text", path, {})
            require(result["sha256"] == details["sha256"] and result["files"] == 1)
            print("Checks passed. Untrusted text follows as quoted data.", flush=True)
            print(json.dumps(text, ensure_ascii=True), flush=True)
            ask("Release exactly this snapshot to " + (str(target) if to_host else "the sandbox"), **details)
            if not to_host:
                self.guest(name, data)
            elif memory:
                path.chmod(0o600)
                sealed = credential(key, "encrypt", data)
                require(credential(key, "decrypt", sealed) == data)
                path.write_bytes(sealed)
                if previous:
                    require(credential(key, "decrypt", ctx.protected_bytes(target)) == previous)
                    os.replace(path, target)
                else:
                    publish(path, target)
            else:
                require(sha(path.read_bytes()) == details["sha256"])
                publish(path, target)
        return details

    def image(self, args, ask):
        fmt = args["format"]
        name = args["name"] + (".raw" if fmt == "vm" else ".oci.tar")
        dest = ROOT / "images" / name
        secure_dir(dest.parent)
        secure_dir(ROOT / "library")
        require(not dest.exists())
        items = catalog()
        keys = [args["base"], *args["components"].split(",")]
        parts = {k: items[k] for k in keys}
        require(parts[keys[0]]["kind"] == fmt)
        require(all(parts[k]["kind"] in ("app", "data") for k in keys[1:]))
        if fmt == "oci":
            require(parts[keys[1]]["kind"] == "app")
        plan = {"format": fmt, "base": keys[0], "components": keys[1:], "inputs": parts}
        print("Exact build plan", json.dumps(plan, indent=2), flush=True)
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            source = Path(tmp) / "inputs"
            target = Path(tmp) / "candidate"
            for i, key in enumerate(keys):
                label = "Stage verified base" if i == 0 else f"Stage and include /pvem/{key}"
                ask(label, component=key, **parts[key])
                source.mkdir(mode=0o755, exist_ok=True)
                source.chmod(0o755)
                stage(key, parts[key], source / key)
            ask("Assemble the approved components offline", plan=ctx.digest(plan), destination=str(dest))
            with target.open("xb") as out:
                isolated("assemble", source, plan, out)
            target.chmod(0o444)
            require(0 < target.stat().st_size <= worker.DISK_LIMIT + 1024**3)
            digest = worker.digest(target)
            ask("Inspect files and scan the assembled image", sha256=digest)
            result = isolated("scan", target, plan)
            require(result["sha256"] == digest)
            print("Content policy and malware checks passed.", flush=True)
            ask("Save scanned image without deploying it", destination=str(dest), **result)
            current = catalog()
            require(worker.digest(target) == digest and all(current[k] == v for k, v in parts.items()))
            publish(target, dest)
            return dict(filename=name, **result)


@contextmanager
def directory_lock(root, *, wait=False):
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


def memory_key(project):
    uid = int(Path("/proc/self/loginuid").read_text())
    require(0 <= uid < 4294967295 and re.fullmatch(ops.SLUG["pattern"], project))
    return f"context-{uid}-{project}"


def check_host():
    issues = []
    try:
        folders()
    except HostIssue as exc:
        issues.append(str(exc))
    if not os.access("/usr/bin/clamscan", os.X_OK):
        issues.append(
            "Missing executable /usr/bin/clamscan. Run apt install clamav clamav-freshclam and wait for the initial database download."
        )
    if not os.access("/usr/bin/systemd-run", os.X_OK) or not Path("/run/systemd/system").is_dir():
        issues.append(
            "A running systemd system manager and /usr/bin/systemd-run are required on the operator host."
        )
    if issues:
        raise HostIssue("\n".join(issues))
    try:
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / "probe"
            path.write_bytes(b"PVEM scanner readiness probe\n")
            path.chmod(0o444)
            require(isolated("text", path, {}) == {"sha256": worker.digest(path), "files": 1})
    except HostIssue:
        raise
    except subprocess.TimeoutExpired:
        raise HostIssue("The isolated scanner worker timed out.") from None
    except OSError as exc:
        raise HostIssue(
            f"Cannot stage or run the scanner probe ({exc.strerror}). Check space and permissions on {ROOT}."
        ) from None
    except (ValueError, KeyError, TypeError):
        raise HostIssue(
            "Invalid scanner probe report. Expected one clean file with the original SHA-256."
        ) from None
    print("Host folders and isolated text scanner ready.")
    if CATALOG.exists() or CATALOG.is_symlink():
        try:
            count = len(catalog())
        except (OSError, ValueError, TypeError, KeyError):
            raise HostIssue(
                f"Invalid or unsafe image catalog {CATALOG}. See pvem help ai-exchange."
            ) from None
        print(count, "image catalog entries. VM builds also require python3-guestfs and a kernel.")


def manage(action, project):
    if action == "setup":
        folders(create=True)
        print("Exchange directories ready. Run pvem ai-exchange check to verify ClamAV.")
        return
    if action == "check":
        check_host()
        return
    secure_dir(ROOT)
    folder = ROOT / "memory"
    secure_dir(folder)
    if action == "list":
        prefix = memory_key("probe").removesuffix("probe")
        for item in sorted(folder.glob(prefix + "*.cred")):
            slug = item.stem.removeprefix(prefix)
            require(memory_key(slug) == item.stem)
            print(slug)
        return
    key = memory_key(project)
    target = folder / (key + ".cred")
    with directory_lock(ROOT):
        if action == "forget":
            before = ctx.protected_bytes(target)
            if approve(f"Delete the saved handoff for {project} on this host?"):
                require(ctx.protected_bytes(target) == before)
                target.unlink()
                print("Deleted saved handoff.")
            return
        importing = action == "import"
        direction = ROOT / ("outbox" if importing else "inbox")
        secure_dir(direction)
        note = direction / f"context-{project}.md"
        if not approve(f"Inspect and scan {project} for {action} using {note}?"):
            return
        raw = (
            ctx.protected_bytes(note, 16384)
            if importing
            else credential(key, "decrypt", ctx.protected_bytes(target))
        )
        require(len(raw) <= 16384)
        text = check_text(raw)
        with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
            path = Path(tmp) / "note"
            path.write_bytes(raw)
            path.chmod(0o444)
            require(isolated("text", path, {}) == {"sha256": sha(raw), "files": 1})
            print("Checked reference text", json.dumps(text), flush=True)
            if not approve(f"Confirm {action} of {project} with SHA-256 {sha(raw)}?"):
                return
            if importing:
                path.chmod(0o600)
                ciphertext = credential(key, "encrypt", raw)
                require(credential(key, "decrypt", ciphertext) == raw)
                path.write_bytes(ciphertext)
            publish(path, target if importing else note)
            print("Saved", target if importing else note)


def main():
    parser = argparse.ArgumentParser(
        prog="pvem ai-exchange", description="Manage approved sandbox handoffs on this host."
    )
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("setup", "check", "list", "forget", "import", "export"):
        sub = actions.add_parser(name)
        if name not in ("setup", "check", "list"):
            sub.add_argument("project")
    args = parser.parse_args()
    try:
        if os.geteuid() != 0:
            raise HostIssue("Run pvem ai-exchange as root on the operator host.")
        manage(args.action, getattr(args, "project", None))
    except HostIssue as exc:
        sys.exit(f"Exchange unavailable. {exc}")
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, KeyboardInterrupt):
        sys.exit("Exchange unavailable. Check host setup, permissions, scanner, project and destination.")


if __name__ == "__main__":
    main()
