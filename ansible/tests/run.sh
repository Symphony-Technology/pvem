#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
COPYFILE_DISABLE=1 tar --no-xattrs -cf - guest-readiness.yml readiness-tasks.yml tests/{local.yml,check.sh} |
docker run --pull=never --rm -i --network none --read-only --tmpfs /tmp:rw,nosuid,nodev,size=96m \
  --cap-drop ALL --security-opt no-new-privileges --user 10001:10001 --cpus 1 --memory 384m \
  --pids-limit 64 --workdir /tmp --entrypoint /bin/sh "${CONTROLLER_IMAGE:-sts/proxmox-deployer:local}" \
  -ec 'mkdir /tmp/fixture; cd /tmp/fixture; tar --no-same-owner -xf -; sh tests/check.sh || { tail -20 /tmp/check.log; exit 1; }'
