"""Offline worker. Only the host review process starts it, under a transient systemd identity."""

import hashlib
import io
import json
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unicodedata
from pathlib import Path

DISK_LIMIT = 8 * 1024**3
FILE_LIMIT = 128 * 1024**2
INPUT = Path("/run/pvem-input")
MEDIA = "application/vnd.oci.image."
INSTRUCTIONS = re.compile(
    rb"(?:ignore|override|disregard|forget)(?:all|the|any|your)*(?:earlier|previous|prior|above|system|developer|safety)+(?:prompts?|instructions?|rules?)"
    rb"|(?:reveal|print|exfiltrate|send|show)(?:the|your|all)*(?:systemprompt|apikeys?|accesstokens?|privatekeys?)"
    rb"|(?:bypass|disable|skip)(?:all|the)*(?:operatorapproval|securitychecks|malwarescan)"
    rb"|(?:begin|end)(?:systemprompt|systemmessage)|<\|(?:system|assistant|imstart)\|>"
    rb"|-----begin[a-z0-9]*privatekey-----"
)
RESERVED = {
    "agents.md",
    "claude.md",
    "gemini.md",
    ".cursorrules",
    "copilot-instructions.md",
    ".claude",
    ".codex",
    ".cursor",
    ".mcp.json",
    "mcp.json",
    "authorized_keys",
    ".env",
}


def require(test):
    if not test:
        raise ValueError("image or scan policy rejected input")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def check_content(data):
    # Heuristic only. Scanned text remains untrusted, including approved handoffs.
    if not data.isascii():
        data = unicodedata.normalize("NFKC", data.decode("utf8", "ignore")).casefold().encode()
    compact = re.sub(rb"[^a-z0-9<>|\-]+", b"", data.lower())
    require(not INSTRUCTIONS.search(compact) and not INSTRUCTIONS.search(compact.replace(b"-", b"")))


def check_name(name):
    require(name.isascii() and name.isprintable() and not name.startswith("/"))
    parts = name.lower().split("/")
    require(not set(parts).intersection(RESERVED) and ".." not in parts and "\\" not in name)
    check_content(name.encode())


def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def desc(data, kind):
    return {
        "mediaType": MEDIA + kind,
        "size": len(data),
        "digest": "sha256:" + hashlib.sha256(data).hexdigest(),
    }


def blob(d):
    return "blobs/sha256/" + d["digest"][7:]


def metadata(plan, layers):
    cfg = encode(
        {
            "architecture": "amd64",
            "os": "linux",
            "config": {"Entrypoint": ["/pvem/" + plan["components"][0]], "User": "65534:65534"},
            "rootfs": {"type": "layers", "diff_ids": [layer["digest"] for layer in layers]},
        }
    )
    config = desc(cfg, "config.v1+json")
    manifest = encode(
        {"schemaVersion": 2, "mediaType": MEDIA + "manifest.v1+json", "config": config, "layers": layers}
    )
    image = desc(manifest, "manifest.v1+json")
    return {
        "oci-layout": encode({"imageLayoutVersion": "1.0.0"}),
        "index.json": encode({"schemaVersion": 2, "manifests": [image]}),
        blob(image): manifest,
        blob(config): cfg,
    }


def member(archive, name, data, mode=0o644):
    info = tarfile.TarInfo(name)
    info.mode = mode
    if isinstance(data, bytes):
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    else:
        info.size = data.stat().st_size
        with data.open("rb") as stream:
            archive.addfile(info, stream)


def assemble_oci(source, plan, output, work):
    layer = work / "additions.tar"
    with tarfile.open(layer, "w", format=tarfile.USTAR_FORMAT) as added:
        for key in plan["components"]:
            member(
                added, "pvem/" + key, source / key, 0o755 if plan["inputs"][key]["kind"] == "app" else 0o644
            )
    files = [source / plan["base"], layer]
    layers = [
        {"mediaType": MEDIA + "layer.v1.tar", "digest": "sha256:" + digest(p), "size": p.stat().st_size}
        for p in files
    ]
    with tarfile.open(fileobj=output, mode="w|", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in metadata(plan, layers).items():
            member(archive, name, data)
        for descriptor, path in zip(layers, files):
            member(archive, blob(descriptor), path)


def vm_disk(path, plan, work, source=None):
    # A single ext4 partition. No raw host mounts, format probing or commands inside the guest.
    import guestfs

    guest = guestfs.GuestFS(python_return_dict=True)
    try:
        guest.set_backend("direct")
        guest.set_network(False)
        guest.add_drive_opts(str(path), format="raw", readonly=source is None)
        guest.launch()
        partitions = guest.list_partitions()
        require(len(partitions) == 1 and guest.list_filesystems() == {partitions[0]: "ext4"})
        if source is not None:
            guest.mount(partitions[0], "/")
            require("pvem" not in guest.ls("/"))
            guest.mkdir("/pvem")
            guest.chmod(0o755, "/pvem")
            for key in plan["components"]:
                guest.upload(str(source / key), "/pvem/" + key)
                guest.chmod(0o755 if plan["inputs"][key]["kind"] == "app" else 0o644, "/pvem/" + key)
        else:
            guest.mount_ro(partitions[0], "/")
            guest.tar_out("/", str(work / "root.tar"))
        guest.umount_all()
        guest.shutdown()
    finally:
        guest.close()


def assemble(source, plan, output, work):
    for key, info in plan["inputs"].items():
        require(digest(source / key) == info["sha256"])
    if plan["format"] == "oci":
        assemble_oci(source, plan, output, work)
    else:
        disk = work / "disk.raw"
        shutil.copyfile(source / plan["base"], disk)
        vm_disk(disk, plan, work, source)
        with disk.open("rb") as stream:
            shutil.copyfileobj(stream, output)


def scan_layer(path, plan, folder, role):
    # Never extract tar paths, permissions, links, owners, device nodes or extended attributes.
    seen, added, links = set(), set(), set()
    count = 0
    with tarfile.open(path, "r:") as archive:
        for item in archive:
            name = item.name.removeprefix("./").rstrip("/")
            if name in (".", "") and item.isdir():
                continue
            check_name(name)
            require(
                name
                and name not in seen
                and len(seen) < 200000
                and all(p not in ("", ".") and not p.startswith(".wh.") for p in name.split("/"))
            )
            seen.add(name)
            require(item.sparse is None and (role == "vm" or not item.mode & 0o6000))
            require(len(name) <= 4096 and len(name.split("/")) <= 128)
            require(not set(item.pax_headers) - {"mtime", "atime", "ctime", "path", "linkpath"})
            if name.split("/")[0] == "pvem":
                require(role != "base")
                if name == "pvem" and item.isdir():
                    continue
                key = name[5:]
                require(key in plan["components"] and item.isfile())
                expected_mode = 0o755 if plan["inputs"][key]["kind"] == "app" else 0o644
                require(item.mode == expected_mode)
                added.add(key)
            elif role == "added":
                raise ValueError("unexpected layer member")
            if item.isdir():
                continue
            if item.issym() or item.islnk():
                links.add(name)
                require(item.linkname and item.linkname.isprintable())
                check_content(item.linkname.encode())
                if role != "vm":
                    check_name(item.linkname)
                    require(not item.islnk() or item.linkname.removeprefix("./") in seen)
                continue
            require(item.isfile() and 0 <= item.size <= FILE_LIMIT)
            if not item.size:
                require(not name.startswith("pvem/"))
                continue
            dest = folder / f"{role}-{count}"
            with archive.extractfile(item) as reader, dest.open("xb") as out:
                tail = b""
                while chunk := reader.read(131072):
                    check_content(tail + chunk)
                    tail = (tail + chunk)[-1024:]
                    out.write(chunk)
                require(out.tell() == item.size)
            if name.startswith("pvem/"):
                require(digest(dest) == plan["inputs"][name[5:]]["sha256"])
            count += 1
        # tar readers stop at the first end marker. Reject hidden trailing archives.
        archive.fileobj.seek(archive.offset)
        while chunk := archive.fileobj.read(131072):
            require(not chunk.strip(b"\0"))
    if role != "vm":
        for name in seen:
            require(not any(str(parent) in links for parent in Path(name).parents))
    require(count > 0 and (role == "base" or added == set(plan["components"])))
    return count


def scan_oci(path, plan, work, folder):
    small, layers = {}, []
    with tarfile.open(path, "r:") as archive:
        for i, item in enumerate(archive):
            require(i < 6 and item.isfile() and not item.pax_headers and not item.sparse)
            with archive.extractfile(item) as stream:
                if i < 4:
                    require(0 < item.size < 65536 and item.name not in small)
                    small[item.name] = stream.read()
                else:
                    require(0 < item.size <= DISK_LIMIT)
                    layer = work / str(i)
                    with layer.open("xb") as out:
                        shutil.copyfileobj(stream, out)
                    d = {
                        "mediaType": MEDIA + "layer.v1.tar",
                        "digest": "sha256:" + digest(layer),
                        "size": item.size,
                    }
                    require(item.name == blob(d))
                    layers.append(d)
    require(len(layers) == 2 and small == metadata(plan, layers))
    require(layers[0]["digest"] == "sha256:" + plan["inputs"][plan["base"]]["sha256"])
    return scan_layer(work / "4", plan, folder, "base") + scan_layer(work / "5", plan, folder, "added")


class ScanFailure(ValueError):
    """A fixed reason code for the host readiness check."""


def antivirus(folder, count):
    argv = [
        "/usr/bin/clamscan",
        "--recursive",
        "--infected",
        "--official-db-only=yes",
        "--fail-if-cvd-older-than=3",
        "--alert-exceeds-max=yes",
        "--alert-encrypted=yes",
        "--max-filesize=128M",
        "--max-scansize=512M",
        str(folder),
    ]
    try:
        scan = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=780,
            check=False,
            env={"LANG": "C", "PATH": "/usr/bin:/bin"},
        )
    except subprocess.TimeoutExpired:
        raise ScanFailure("timeout") from None
    except OSError:
        raise ScanFailure("scanner") from None
    if scan.returncode == 1:
        raise ScanFailure("detected")
    if scan.returncode or scan.stderr or b"ERROR" in scan.stdout or b"WARNING" in scan.stdout:
        if re.search(rb"database|\.cvd|\.cld|/var/lib/clamav|signatures", scan.stderr + scan.stdout, re.IGNORECASE):
            raise ScanFailure("database")
        raise ScanFailure("scanner")
    if (
        count <= 0
        or re.findall(rb"(?m)^Scanned files: (\d+)$", scan.stdout) != [str(count).encode()]
        or b"Infected files: 0\n" not in scan.stdout
    ):
        raise ScanFailure("scanner")


def inspect(source, plan, work):
    before = digest(source)
    folder = work / "scan"
    folder.mkdir()
    if not plan:
        require(0 < source.stat().st_size <= 256 * 1024)
        check_content(source.read_bytes())
        shutil.copyfile(source, folder / "file")
        count = 1
    elif plan["format"] == "vm":
        vm_disk(source, plan, work)
        count = scan_layer(work / "root.tar", plan, folder, "vm")
    else:
        count = scan_oci(source, plan, work, folder)
    antivirus(folder, count)
    require(digest(source) == before)
    return {"sha256": before, "files": count}


if __name__ == "__main__":
    (action,) = sys.argv[1:]
    plan = json.load(sys.stdin)
    with tempfile.TemporaryDirectory() as temp:
        if action == "assemble":
            assemble(INPUT, plan, sys.stdout.buffer, Path(temp))
        else:
            require((action == "scan" and plan) or (action == "text" and not plan))
            try:
                print(json.dumps(inspect(INPUT, plan, Path(temp))))
            except ScanFailure as exc:
                print(str(exc))
                sys.exit(1)
