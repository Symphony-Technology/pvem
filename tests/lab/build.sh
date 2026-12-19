#!/usr/bin/env bash
# Build two isolated ARM64 lab images using only the specified local bases.
set -euo pipefail
[[ $# == 2 && $1 =~ ^[0-9a-f]{12}$ && -f $2 ]] || { echo 'Usage: build.sh RUN_ID DEBIAN_DISK' >&2; exit 2; }
run=$1
disk=$2
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT
for image in "cw-vm-lab:run-$run" "cw-ansible-lab:run-$run"; do
  if docker image inspect "$image" >/dev/null 2>&1; then echo 'Use a fresh run ID' >&2; exit 1; fi
done
for image in pvem-vm-boot:local sts/proxmox-deployer:local; do
  test "$(docker image inspect "$image" --format '{{.Architecture}}')" = arm64
done
mkdir -p "$scratch/guest" "$scratch/controller"/{ansible,crescendo}
cp "$disk" "$scratch/guest/base.qcow2"
cp "$here/guest.py" "$scratch/guest/"
cp "$here/controller.py" "$here/configure.yml" "$repo"/{pvem_ops,pve_maint,pvem_gate}.py "$scratch/controller/"
cp "$repo"/ansible/{guest-readiness,readiness-tasks}.yml "$scratch/controller/ansible/"
cp "$repo"/crescendo/*.py "$scratch/controller/crescendo/"
docker build --network none --pull=false --provenance=false --file "$here/Controller.Dockerfile" --tag "cw-ansible-lab:run-$run" "$scratch/controller"
docker build --network none --pull=false --provenance=false --file "$here/Guest.Dockerfile" --tag "cw-vm-lab:run-$run" "$scratch/guest"
