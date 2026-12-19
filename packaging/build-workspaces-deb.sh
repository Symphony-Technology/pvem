#!/bin/bash
# Optional tools for the existing CLI host or a separate management VM.
set -euo pipefail
cd "$(dirname "$0")/.."
# Existing offline rehearsals use the original default and their preview8 inputs.
version=0.1.0~preview8
pair_depends=
pair_suggests=
if [[ ${1:-} == --preview9 ]]; then
    version=0.1.0~preview9
    pair_depends=", openssl"
    pair_suggests=", avahi-daemon"
    shift
fi
if (( $# > 1 )) || [[ ${1:-} == -* ]]; then
    echo "Usage: $0 [--preview9] [output-directory]" >&2
    exit 2
fi
OUT=${1:-dist}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
# Keep staging private, but give the archive root normal directory traversal.
B="$scratch/root"
install -d -m 0755 "$B"
L="$B/usr/lib/pvem-workspaces"
D="$B/usr/share/doc/pvem-workspaces"
install -d -m 0755 "$B/DEBIAN" "$L/crescendo" "$D" "$B/usr/bin" "$B/etc/pvem-crescendo/contexts" \
    "$B/usr/lib/systemd/system" "$B/usr/lib/sysusers.d"
install -m 0644 crescendo_cli.py pve_maint.py pvem_gate.py pvem_ops.py "$L/"
install -m 0755 packaging/crescendo/ssh-bridge "$L/"
install -m 0755 packaging/crescendo/pvem-workspaces-enroll "$B/usr/bin/"
install -d -m 0755 "$L/ansible"
install -m 0644 ansible/guest-readiness.yml ansible/readiness-tasks.yml "$L/ansible/"
install -m 0644 crescendo/{__init__,capacity,channel,chat,context,coordinator,enrollment_bundle,observer,operations,pairing,planner,pve,runner,session,session_broker}.py "$L/crescendo/"
if [[ $version == 0.1.0~preview9 ]]; then
    install -m 0644 crescendo/{advertise,direct_pair}.py "$L/crescendo/"
    install -m 0644 docs/crescendo/direct-pairing.md "$D/"
    cat > "$B/usr/bin/pvem-workspaces-pair" <<'PAIR'
#!/usr/bin/python3 -IB
"""Run one direct enrollment from the privileged site console."""
import os
import resource
import sys

if (os.geteuid() != 0 or any(key in os.environ for key in ("SSH_CONNECTION", "SSH_TTY"))
        or not all(os.isatty(fd) for fd in (0, 1, 2))
        or len({os.fstat(fd).st_rdev for fd in (0, 1, 2)}) != 1):
    sys.exit("Pairing requires a local root console.")
os.umask(0o077)
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
os.environ.clear()
os.environ.update(PATH="/usr/bin:/bin", LANG="C.UTF-8")
sys.path.insert(0, "/usr/lib/pvem-workspaces")
from crescendo.direct_pair import main

sys.exit(main())
PAIR
    chmod 0755 "$B/usr/bin/pvem-workspaces-pair"
fi
install -m 0644 packaging/crescendo/*.service packaging/crescendo/*.socket packaging/crescendo/*.timer "$B/usr/lib/systemd/system/"
install -m 0644 packaging/crescendo/pvem-workspaces.conf "$B/usr/lib/sysusers.d/"
install -m 0644 packaging/crescendo/*.json packaging/crescendo/ssh-client.conf.example docs/crescendo/spec.md docs/crescendo/quickstart.md docs/crescendo/observer.md "$D/"
install -m 0644 docs/crescendo/{control-integrity,automation,guest-readiness,coordinator,terraform,capacity,operator-chat,paired-sessions,unified-enrollment}.md "$D/"
install -D -m 0644 docs/crescendo/fixtures/capacity.json "$D/fixtures/capacity.json"
cat > "$B/usr/bin/pvem-workspaces" <<'CLI'
#!/bin/sh
exec /usr/bin/python3 -I -B /usr/lib/pvem-workspaces/crescendo_cli.py "$@"
CLI
cat > "$B/DEBIAN/control" <<CTL
Package: pvem-workspaces
Version: $version
Architecture: all
Maintainer: PVEM local operator <root@localhost>
Depends: python3 (>= 3.11), systemd (>= 252), openssh-client$pair_depends
Suggests: tmux, sudo, pve-maint, ansible-core$pair_suggests
Description: optional PVEM terminal handoff and scoped Workspaces operations
 No network daemon. Local services require explicit authorization and activation.
CTL
cat > "$B/DEBIAN/postinst" <<'PI'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    systemd-sysusers /usr/lib/sysusers.d/pvem-workspaces.conf
    systemctl daemon-reload || true
fi
PI
cat > "$B/DEBIAN/prerm" <<'PR'
#!/bin/sh
if [ "$1" = remove ]; then
    for timer in $(systemctl list-unit-files --no-legend --no-pager 'pvem-observer@*.timer' 2>/dev/null | awk '$1 != "pvem-observer@.timer" {print $1}'); do
        systemctl disable --now "$timer" 2>/dev/null || true
    done
    systemctl stop 'pvem-observer@*.timer' 'pvem-observer@*.service' 2>/dev/null || true
    systemctl disable --now pvem-provision.socket pvem-reader.socket pvem-snapshot.socket pvem-planner.socket pvem-ansible.socket pvem-awx.socket pvem-session.socket 2>/dev/null || true
    systemctl stop 'pvem-session@*.service' 2>/dev/null || true
fi
PR
chmod 0755 "$B/usr/bin/pvem-workspaces" "$B/DEBIAN/postinst" "$B/DEBIAN/prerm"
mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$B" "$OUT"
