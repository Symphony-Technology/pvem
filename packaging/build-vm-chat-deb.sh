#!/bin/bash
# Optional privileged runtime for an explicitly qualified PVEM coordinator only.
set -euo pipefail
cd "$(dirname "$0")/.."
version=0.1.0~preview8
if [[ ${1:-} == --preview9 ]]; then
    version=0.1.0~preview9
    shift
fi
if (( $# > 1 )) || [[ ${1:-} == -* ]]; then
    echo "Usage: $0 [--preview9] [output-directory]" >&2
    exit 2
fi
OUT=${1:-dist}
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
B="$scratch/root"
L="$B/usr/lib/pvem-vm-chat/crescendo"
D="$B/usr/share/doc/pvem-vm-chat"
install -d -m 0755 "$B" "$B/DEBIAN" "$L" "$D" "$B/usr/lib/systemd/system" "$B/usr/lib/sysusers.d"
install -m 0644 crescendo/{__init__,context,pairing,session,vm_chat,vm_chat_site,vm_chat_guest}.py "$L/"
install -m 0644 docs/crescendo/{paired-sessions,vm-chat-adapter}.md "$D/"
install -m 0644 packaging/vm-chat/pvem-vm-chat.{socket,service} "$B/usr/lib/systemd/system/"
install -m 0644 packaging/vm-chat/pvem-vm-chat.conf "$B/usr/lib/sysusers.d/"
cat > "$B/DEBIAN/control" <<CTL
Package: pvem-vm-chat
Version: $version
Architecture: all
Maintainer: PVEM local operator <root@localhost>
Depends: python3 (>= 3.11), systemd (>= 252), openssh-client, pve-maint, pvem-workspaces (= $version)
Description: optional PVEM site-only disposable VM session supervisor
 Requires a qualified guest template and a separately approved local policy.
 No credentials, template, enrollment or automatic activation are included.
CTL
cat > "$B/DEBIAN/postinst" <<'PI'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    systemd-sysusers /usr/lib/sysusers.d/pvem-vm-chat.conf
    systemctl daemon-reload || true
fi
PI
cat > "$B/DEBIAN/prerm" <<'PR'
#!/bin/sh
set -e
if [ "$1" = remove ]; then
    systemctl disable --now pvem-vm-chat.socket
    systemctl stop pvem-vm-chat.service
fi
PR
chmod 0755 "$B/DEBIAN/postinst" "$B/DEBIAN/prerm"
mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$B" "$OUT"
