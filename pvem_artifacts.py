"""Optional read-only object store for pre-provisioning. No imports or Terraform state access."""
from contextlib import closing
import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import time
from urllib.parse import urlsplit

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from crescendo import context as ctx
from crescendo.context import require

BASE = Path("/etc/pve-maint/artifacts")
ROOT = Path("/var/lib/pve-maint/artifacts")
NS = "pvem-artifacts-v1"
LIMIT = 16384
BLOCK = 4 * 1024 * 1024
RESERVE = 1024**3
VERSION = r"[0-9]+\.[0-9]+\.[0-9]+(?:-[a-zA-Z0-9-]+)?"
HEX = r"[a-f0-9]{64}"


def names(files):
    require(type(files) is dict and len(files) == 3 and "SHA256SUMS" in files)
    images = sorted(set(files) - {"SHA256SUMS"})
    require({Path(f).suffix for f in images} == {".qcow2", ".gguf"})
    require(all(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}", f) and ".." not in f for f in images))
    return images


def copy_stream(source, length, dest=None):
    h = hashlib.sha256()
    remaining = length
    while remaining:
        chunk = source.read(min(BLOCK, remaining))
        require(0 < len(chunk) <= remaining)
        h.update(chunk)
        if dest is not None:
            require(dest.write(chunk) == len(chunk))
        remaining -= len(chunk)
    require(not source.read(1))
    return h.hexdigest()


def check_sums(raw, files):
    lines = raw.decode("ascii").splitlines()
    require(sorted(lines) == sorted(files[f]["sha256"] + "  " + f for f in names(files)))


def prepare(version, dist):
    """Offline publisher helper. The signing and upload decisions remain with the operator."""
    require(re.fullmatch(VERSION, version))
    paths = [*dist.glob("*.qcow2"), *dist.glob("*.gguf"), dist / "SHA256SUMS"]
    files = {path.name: {} for path in paths}
    names(files)
    for path in paths:
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_size > 0)
        if path.name == "SHA256SUMS":
            require(info.st_size <= LIMIT)
        with path.open("rb") as stream:
            files[path.name] = dict(bytes=info.st_size, sha256=copy_stream(stream, info.st_size))
    check_sums((dist / "SHA256SUMS").read_bytes(), files)
    raw = ctx.encode(dict(version=version, files=files)) + b"\n"
    with (dist / "manifest.json").open("xb") as out:
        out.write(raw)
    return hashlib.sha256(raw).hexdigest()


def config():
    store = ctx.protected(BASE / "store.json")
    require(set(store) == {"endpoint", "bucket", "region", "version", "manifest_sha256", "operator"})
    require(store["operator"] == ctx.login())
    require(re.fullmatch(VERSION, store["version"]) and len(store["version"]) <= 64)
    require(re.fullmatch(HEX, store["manifest_sha256"]))
    require(re.fullmatch(r"https://[a-zA-Z0-9.-]+(?::[0-9]{1,5})?", store["endpoint"]))
    require(re.fullmatch("[a-z0-9-]{1,48}", store["region"]))
    require(re.fullmatch("pvem-artifacts-[a-z0-9-]{1,48}[a-z0-9]", store["bucket"]))
    return store


def client(store):
    import boto3
    from botocore.config import Config

    path = BASE / "reader.json"
    require(stat.S_IMODE(path.lstat().st_mode) == 0o600)
    credentials = ctx.protected(path)
    required = {"aws_access_key_id", "aws_secret_access_key"}
    require(set(credentials) - {"aws_session_token"} == required)
    require(all(isinstance(value, str) and value and value.isprintable() for value in credentials.values()))
    ca = BASE / "ca.pem"
    ctx.protected_bytes(ca, 1048576)
    endpoint = store["endpoint"]
    s3 = boto3.client("s3", region_name=store["region"], endpoint_url=endpoint, verify=str(ca),
                      config=Config(signature_version="s3v4", proxies={}, s3={"addressing_style":"path"},
                                    connect_timeout=10, read_timeout=90, retries={"max_attempts":1}), **credentials)

    def same_origin(request, **kwargs):
        require(urlsplit(request.url)[:2] == urlsplit(endpoint)[:2])

    s3.meta.events.register("before-send.s3", same_origin)
    return s3


def fetch(s3, store, name, expected=None, dest=None):
    response = s3.get_object(Bucket=store["bucket"], Key=f'releases/{store["version"]}/{name}')
    with closing(response["Body"]) as stream:
        size = response["ContentLength"]
        if expected is None:
            require(0 < size <= LIMIT)
            raw = stream.read(LIMIT + 1)
            require(len(raw) == size)
            return raw
        require(size == expected["bytes"] and copy_stream(stream, size, dest) == expected["sha256"])


def inspect_release(s3, store):
    from crescendo import pairing
    raw = fetch(s3, store, "manifest.json")
    require(hashlib.sha256(raw).hexdigest() == store["manifest_sha256"])
    sig = fetch(s3, store, "manifest.json.sig")
    signer = ctx.ed25519_public(ctx.protected_bytes(BASE / "signer.pub").decode("ascii"))
    pairing.verify_signature(signer, NS, "release", raw, sig)
    manifest = ctx.decode(raw)
    require(set(manifest) == {"version", "files"} and manifest["version"] == store["version"])
    files = manifest["files"]
    names(files)
    for item in files.values():
        require(set(item) == {"bytes", "sha256"} and type(item["bytes"]) is int
                and 0 < item["bytes"] <= 5 * 1024**4 and re.fullmatch(HEX, item["sha256"]))
    require(files["SHA256SUMS"]["bytes"] <= LIMIT)
    return files, {"manifest.json":raw, "manifest.json.sig":sig}


def directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o700)


def verify_existing(target, files, metadata):
    directory(target)
    require({f.name for f in target.iterdir()} == set(files) | set(metadata))
    for name, raw in metadata.items():
        require(ctx.protected_bytes(target / name, LIMIT) == raw)
    for name, entry in files.items():
        path = target / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == entry["bytes"])
        with path.open("rb") as stream:
            require(copy_stream(stream, info.st_size) == entry["sha256"])
    check_sums((target / "SHA256SUMS").read_bytes(), files)


def stage():
    from crescendo import feature
    store = config()
    directory(ROOT)
    target = ROOT / store["version"]
    s3 = client(store)
    files, metadata = inspect_release(s3, store)
    if os.path.lexists(target):
        verify_existing(target, files, metadata)
        print("Already staged and verified", target)
        return
    needed = sum(entry["bytes"] for entry in files.values()) + RESERVE
    require(shutil.disk_usage(ROOT).free >= needed)
    print(f'Stage {store["endpoint"]}/{store["bucket"]}/releases/{store["version"]}/ in {target}')
    for name, item in files.items():
        print(name, item["bytes"], "bytes", item["sha256"])
    until = time.monotonic() + 600
    feature._confirm("STAGE " + store["manifest_sha256"])
    require(time.monotonic() < until and config() == store and inspect_release(s3, store) == (files, metadata))
    directory(ROOT)
    require(shutil.disk_usage(ROOT).free >= needed)
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        work = Path(tmp)
        for name in ("SHA256SUMS", *names(files), *metadata):
            with (work / name).open("xb") as out:
                os.fchmod(out.fileno(), 0o600)
                if name in metadata:
                    out.write(metadata[name])
                else:
                    require(shutil.disk_usage(ROOT).free >= files[name]["bytes"] + RESERVE)
                    fetch(s3, store, name, files[name], out)
                out.flush()
                os.fsync(out.fileno())
            if name == "SHA256SUMS":
                check_sums((work / name).read_bytes(), files)
        require(config() == store and not os.path.lexists(target))
        work.rename(target)
    print("Verified and staged", target)


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "prepare":
        sys.exit("Run from the release directory with prepare VERSION")
    print("Manifest SHA-256", prepare(sys.argv[2], Path.cwd()))
