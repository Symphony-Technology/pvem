"""Optional disposable Debian lab. Synthetic files only, no network requests or credentials."""

import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pvem_image_worker as w


def exercise(root, fmt):
    src = root / "inputs"
    src.mkdir()
    (src / "hello").write_bytes(b"sample tool")
    if fmt == "oci":
        with tarfile.open(src / "base", "w") as tar:
            w.member(tar, "etc/release", b"sample release")
    else:
        import guestfs

        g = guestfs.GuestFS(python_return_dict=True)
        g.set_backend("direct")
        g.set_network(False)
        g.disk_create(str(src / "base"), "raw", 128 * 1024**2)
        g.add_drive_opts(str(src / "base"), format="raw", readonly=False)
        g.launch()
        g.part_disk("/dev/sda", "mbr")
        g.mkfs("ext4", "/dev/sda1")
        g.mount("/dev/sda1", "/")
        g.write("/release", b"sample release")
        g.shutdown()
        g.close()
    plan = {
        "format": fmt,
        "base": "base",
        "components": ["hello"],
        "inputs": {k: {"kind": v, "sha256": w.digest(src / k)} for k, v in (("base", fmt), ("hello", "app"))},
    }
    result = root / "image"
    with result.open("wb") as out:
        w.assemble(src, plan, out, root)
    if fmt == "oci":
        cmd = ["skopeo", "inspect", "--config", "oci-archive:" + str(result)]
        assert json.loads(subprocess.check_output(cmd))["config"]["Entrypoint"] == ["/pvem/hello"]
    with patch.object(w, "antivirus", side_effect=fixture_scan):
        report = w.inspect(result, plan, root)
        assert report["files"] == 2 and report["sha256"] == w.digest(result)
    print(fmt, "round trip passed", report, flush=True)


def fixture_scan(folder, count):
    # Test a real ClamAV engine with a harmless local test signature, offline.
    sample = b"PVEM disposable ABC marker text"
    db = folder.parent / "fixture.ndb"
    db.write_text("PVEM.Test:0:*:" + sample.hex() + "\n")
    command = ["/usr/bin/clamscan", "--recursive", "--infected", "-d", str(db), str(folder)]
    clean = subprocess.run(command, capture_output=True, check=False)
    assert clean.returncode == 0 and f"Scanned files: {count}".encode() in clean.stdout, clean
    (folder / "fixture").write_bytes(sample)
    flagged = subprocess.run(command, capture_output=True, check=False)
    assert flagged.returncode == 1 and b"FOUND" in flagged.stdout, flagged


if __name__ == "__main__":
    os.environ["LIBGUESTFS_BACKEND_SETTINGS"] = "force_tcg"
    for fmt in ["oci", "vm"]:
        with tempfile.TemporaryDirectory() as tmp:
            exercise(Path(tmp), fmt)
