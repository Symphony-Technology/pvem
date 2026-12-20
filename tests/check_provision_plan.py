"""Exercise the console planner with an offline mirror, disposable local state and no apply."""
from pathlib import Path
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from crescendo import provision_job as job
from crescendo.context import require


def main(binary, mirror):
    p = dict(site="example", environment="dev", node="edge", pool="lab", bridge="vmbr0", datastore="ssd",
             bucket="fixture", region="us-west-2", endpoint="https://lab.invalid:8006/", name="api-01",
             vm_id=401, purpose="api", template=9000, cores=2, memory_mb=4096, disk_gb=40, expires=4102444800)
    real = job.subprocess.run

    def run(args, **options):
        require(args[1] in ("init", "plan", "show"))
        return real([s for s in args if not s.startswith("-backend-config=")], **options)

    def read(path):
        return path.read_bytes().replace(b'backend "s3" {}', b'backend "local" {}')

    with tempfile.TemporaryDirectory() as tmp, patch.object(job, "MODULE", ROOT / "terraform/proxmox-vms"), \
            patch.object(job, "MIRROR", str(mirror)), patch.object(job.planner, "BINARY", binary), \
            patch.object(job.ctx, "protected_bytes", side_effect=read), patch.object(job.subprocess, "run", side_effect=run):
        credentials = dict(PROXMOX_VE_API_TOKEN="dry-run@pve!demo=00000000-0000-0000-0000-000000000000")
        result = job.terraform(Path(tmp), p, credentials)
        require(result["digest"] == job.planner.checksum(Path(tmp) / "review.plan"))
        print("PASS console create plan, pinned provider and one stopped guest. No apply.")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
