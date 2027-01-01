#!/bin/bash
# Build pve-maint_<version>_all.deb from this source tree (no root needed, no install).
set -euo pipefail
# Bootstrap uses 077. Package directories must also be traversable by service users.
umask 022
SRC=$(cd "$(dirname "$0")/.." && pwd)
VER=$(python3 -I -c 'import re,sys; print(re.search(r"^VERSION = \"(.+)\"", open(sys.argv[1]).read(), re.M).group(1))' "$SRC/pve_maint.py")
OUT=${1:-$SRC/dist}
B=$(mktemp -d); trap 'rm -rf "$B"' EXIT
R=$B/pve-maint_${VER}_all
# Extract data only. The preview archives, their control files and their maintainer
# scripts stay in private build storage and are never installed on the target.
install -d -m 0755 "$R"
for component in workspaces vm-chat; do
  bash "$SRC/packaging/build-$component-deb.sh" --preview9 "$B"
  dpkg-deb --extract "$B/pvem-${component}_0.1.0~preview9_all.deb" "$R"
done
L="$R/usr/lib/pvem-workspaces"
install -m 0644 "$SRC/pvem_features.py" "$L/"
install -m 0644 "$SRC"/crescendo/{core_pair,core_transport}.py "$L/crescendo/"
install -m 0644 "$SRC"/crescendo/{feature,site_discovery,site_operator,site_setup,site_ssh,log_access,log_events,local_snapshot,local_export}.py "$L/crescendo/"
install -m 0644 "$SRC"/packaging/builtin/{pvem-crescendo-ssh.service,pvem-logs.socket,pvem-logs@.service} \
  "$SRC"/packaging/builtin/pvem-local{.socket,@.service,-export.service,-export.timer} "$R/usr/lib/systemd/system/"
install -m 0644 "$SRC/packaging/builtin/pvem-logs.conf" "$R/usr/lib/sysusers.d/"
python3 -IB "$SRC/packaging/guard-crescendo.py" "$R"
install -d -m 0755 "$R/DEBIAN" "$R/usr/lib/pve-maint" "$R/usr/sbin" "$R/usr/lib/systemd/system" \
  "$R/usr/share/pve-maint/targets.d" "$R/usr/share/pve-maint/checks.d" "$R/usr/share/pve-maint/agent.d.examples" \
  "$R/usr/share/doc/pve-maint" "$R/etc/pve-maint"
install -m 0644 "$SRC/pvem_provision.py" "$SRC/pvem_drafts.py" "$SRC/pvem_artifacts.py" "$R/usr/lib/pve-maint/"
install -m 0644 "$SRC"/{pvem_exchange,pvem_image_worker,pvem_herdr,pvem_herdr_ui}.py "$R/usr/lib/pve-maint/"
install -m 0644 "$SRC/docs/HERDR.md" "$R/usr/share/doc/pve-maint/"
install -m 0644 "$SRC/MCP.md" "$R/usr/share/doc/pve-maint/"
install -m 0644 "$SRC/pvem_mcp.py" "$R/usr/lib/pve-maint/"
install -m 0644 "$SRC/docs/EXCHANGE.md" "$R/usr/share/doc/pve-maint/"
install -m 0644 "$SRC/crescendo/provision_job.py" "$L/crescendo/"
install -m 0644 "$SRC/ansible/guest-configure.yml" "$L/ansible/"
install -d -m 0755 "$R/usr/share/pve-maint/terraform/proxmox-vms"
install -m 0644 "$SRC"/terraform/proxmox-vms/{main.tf,.terraform.lock.hcl,terraform.tfvars.example} "$R/usr/share/pve-maint/terraform/proxmox-vms/"
install -m 0644 "$SRC/docs/ARTIFACTS.md" "$SRC/docs/PROVISION.md" "$SRC/docs/ROLLBACK.md" "$R/usr/share/doc/pve-maint/"
install -m 0644 "$SRC/bootstrap.py" "$SRC/pvem_update.py" "$SRC/pve_maint.py" "$SRC/pve_maint_agent.py" "$SRC/pvem_cli.py" "$SRC/pvem_dashboard.py" "$SRC/pvem_ai.py" "$SRC/pvem_hosts.py" "$SRC/pvem_ai_setup.py" "$SRC/pvem_ai_probe.py" "$SRC/pvem_gate.py" "$SRC/pvem_ops.py" "$SRC/pvem_policy.py" "$SRC/pvem_settings.py" "$R/usr/lib/pve-maint/"
install -m 0644 "$SRC"/{pvem_maintenance,pvem_maintenance_review}.py "$R/usr/lib/pve-maint/"
install -m 0644 "$SRC/maintenance.example.yml" "$R/usr/share/pve-maint/"
install -m 0644 "$SRC"/docs/{MAINTENANCE,MAINTENANCE-REVIEW}.md "$R/usr/share/doc/pve-maint/"
install -d -m 0755 "$R/usr/lib/pve-maint/crescendo"
install -m 0644 "$SRC"/crescendo/{pairing,session,vm_chat,vm_chat_guest,vm_chat_site}.py "$R/usr/lib/pve-maint/crescendo/"
install -m 0644 "$SRC/crescendo/__init__.py" "$SRC/crescendo/context.py" "$R/usr/lib/pve-maint/crescendo/"
install -d -m 0755 "$R/usr/share/pve-maint/ai" "$R/usr/share/pve-maint/ai/vm"
install -m 0644 "$SRC"/ai/AGENTS.md "$R/usr/share/pve-maint/ai/"
find "$SRC/ai/vm" -maxdepth 1 -type f ! -name "*.pyc" -exec install -m 0644 {} "$R/usr/share/pve-maint/ai/vm/" \;
install -m 0644 "$SRC/packaging/enroll-manifest.py" "$R/usr/share/pve-maint/"
install -m 0644 "$SRC/Makefile" "$SRC/config.example.toml" "$R/usr/share/pve-maint/"
install -m 0644 "$SRC"/targets.d/*.example "$R/usr/share/pve-maint/targets.d/"
install -m 0644 "$SRC"/checks.d/*.example "$R/usr/share/pve-maint/checks.d/"
install -m 0644 "$SRC"/agent.d.examples/*.example "$R/usr/share/pve-maint/agent.d.examples/"
install -d -m 0755 "$R/usr/share/pve-maint/docs.d"
install -m 0644 "$SRC"/docs.d/*.toml "$R/usr/share/pve-maint/docs.d/"
install -m 0644 "$SRC"/*.md "$R/usr/share/doc/pve-maint/"
install -m 0644 "$SRC"/docs/crescendo/{built-in,agent-logs,mac-assigned-pairing,direct-pairing,core-pairing}.md "$R/usr/share/doc/pve-maint/"
install -m 0644 "$SRC/packaging/pve-maint-agent.service" "$SRC/packaging/pve-maint-ai-ensure.service" "$R/usr/lib/systemd/system/"
install -m 0600 "$SRC/packaging/agent.toml" "$R/etc/pve-maint/agent.toml"
# -I: isolated mode (ignores PYTHON* env vars and user site-packages)
printf '#!/bin/sh\nexec /usr/bin/python3 -I /usr/lib/pve-maint/pve_maint.py "$@"\n' > "$R/usr/sbin/pve-maint"
printf '#!/bin/sh\nexec /usr/bin/python3 -I /usr/lib/pve-maint/pve_maint_agent.py "$@"\n' > "$R/usr/sbin/pve-maint-agent"
# pvem: the make library from any directory (plain `make` only reads ./Makefile)
cat > "$R/usr/sbin/pvem" <<'PVEM'
#!/bin/sh
# pvem: the pve-maint command library from any directory.
#   pvem                      live dashboard (in a terminal; otherwise the target list)
#   pvem <target> [P=v ...]   run a target (same as make <target> in the source tree)
#   pvem doc|search|params|topics|sections|ui ...   docs and the shell
#   pvem help <target>        same as: pvem doc <target>
#   pvem ai | pvem herdr     Herdr and agents in one sandbox VM
#   pvem policy [show|check|edit [--node]]   feature policies (AI sandbox permission mode, tools)
CLI="/usr/lib/pve-maint/pvem_cli.py"
case "${1-}" in
  "") if [ -t 0 ] && [ -t 1 ]; then exec /usr/bin/python3 -I -B "$CLI" ui; fi ;;
  dashboard|shell|ui|doc|docs|search|params|topics|sections|mcp) exec /usr/bin/python3 -I -B "$CLI" "$@" ;;
  maintenance-check) exec /usr/bin/python3 -I -B /usr/lib/pve-maint/pve_maint.py "$@" ;;
  ai|herdr) shift; exec /usr/bin/python3 -I -B /usr/lib/pve-maint/pvem_herdr_ui.py "$@" ;;
  ai-login) shift; exec /usr/bin/python3 -I -B /usr/lib/pve-maint/pvem_ai.py login "$@" ;;
  ai-exchange) shift; exec /usr/bin/python3 -I -B /usr/lib/pve-maint/pvem_exchange.py "$@" ;;
  ai-herdr) shift; tool=$1; shift; exec /usr/bin/python3 -I -B /usr/lib/pve-maint/pvem_ai.py session "$tool" --herdr "$@" ;;
  provision) shift; exec /usr/bin/python3 -I -B /usr/lib/pve-maint/pvem_provision.py "$@" ;;
  help)
    if [ "${2-}" = mcp ]; then exec /bin/cat /usr/share/doc/pve-maint/MCP.md; fi
    if [ "${2-}" = herdr ]; then exec /bin/cat /usr/share/doc/pve-maint/HERDR.md; fi
    if [ "${2-}" = ai-exchange ]; then exec /bin/cat /usr/share/doc/pve-maint/EXCHANGE.md; fi
    if [ "${2-}" = maintenance ] && [ "${3-}" = review ]; then exec /bin/cat /usr/share/doc/pve-maint/MAINTENANCE-REVIEW.md; fi
    if [ "${2-}" = maintenance ]; then exec /bin/cat /usr/share/doc/pve-maint/MAINTENANCE.md; fi
    if [ "${2-}" = provision ] && [ "${3-}" = stage ]; then exec /bin/cat /usr/share/doc/pve-maint/ARTIFACTS.md; fi
    if [ "${2-}" = provision ]; then exec /bin/cat /usr/share/doc/pve-maint/PROVISION.md; fi
    if [ "${2-}" = crescendo ]; then
      case "${3-}" in
        core) exec /bin/cat /usr/share/doc/pve-maint/core-pairing.md ;;
        logs) exec /bin/cat /usr/share/doc/pve-maint/agent-logs.md ;;
        pairing) exec /bin/cat /usr/share/doc/pve-maint/mac-assigned-pairing.md ;;
      esac
    fi
    case "${2-}" in
      features|enable|disable|setup|connections|pair|crescendo) exec /bin/cat /usr/share/doc/pve-maint/built-in.md ;;
      "") cat <<'HELP'
  pvem help mcp                  Configure the optional agent service and review inbox
AI sandbox
  pvem ai | pvem herdr           Open Herdr in a disposable sandbox VM
  pvem ai both --project NAME    Start Claude Code and Codex in separate VMs
  pvem help herdr                Install, resume, review and manage shared memory
  pvem ai-login [claude|codex]   Sign in interactively (--dry-run to preview, -y or --apply to confirm)
  pvem help ai-exchange          Review sandbox files, image builds and project notes
Maintenance
  pvem maintenance-check         Validate maintenance.yml without executing checks
  pvem help maintenance          Configure upgrade and reboot gates
  pvem help maintenance review   Prepare an operator-approved VM Chat review
Node provisioning
  pvem help provision            Review Terraform and Ansible prerequisites and approvals
Crescendo
  pvem features                  List feature status
  pvem enable crescendo          Enable Crescendo
  pvem setup crescendo           Configure the worker and grant lifetime
  pvem connections               Check the assigned scope and both grants
  pvem pair                      Open guided pairing on the worker console
                                 1  Pair or resume with a Core by IP or domain
                                 2  Pair a Mac directly over LAN or NetBird
                                 3  Check local Core status
                                 4  Revoke the Core pairing
  pvem pair --netbird [--peer IPv4]
                                 Use the direct NetBird shortcut for a Mac
  pvem crescendo status          Check readiness
  pvem crescendo logs [--follow] View local events
  pvem crescendo logs status     Check the paired reader's permission
  pvem crescendo logs enable     Share host-wide events with the paired reader
  pvem crescendo logs disable    Revoke event access for that reader
  pvem disable crescendo         Disable Crescendo
  pvem help crescendo            Read the setup guide
  pvem help crescendo core       Review outbound pairing and identity requirements
  pvem help crescendo pairing    Review CW2 and CW1 pairing and recovery
  pvem help crescendo logs       Review remote log sharing
HELP
        ;;
      *) shift; exec /usr/bin/python3 -I -B "$CLI" doc "$@" ;;
    esac ;;
  update) if [ "$#" -eq 1 ] && [ -t 0 ] && [ -t 1 ]; then set -- update APPLY=1; fi ;;
  features|enable|disable|setup|connections|pair|crescendo)
    exec /usr/bin/python3 -I -B /usr/lib/pvem-workspaces/pvem_features.py "$@" ;;
  chat|context|review) exec /usr/bin/pvem-workspaces "$@" ;;
  policy) shift; exec /usr/bin/python3 -I -B /usr/lib/pve-maint/pvem_policy.py "$@" ;;
  ai-key) set -- "$@" PVEM_KEY_PROMPT=1 ;;
esac
if ! command -v make >/dev/null 2>&1; then
  echo "pvem: GNU make is not installed on $(hostname)." >&2
  echo "      Install it with 'apt install make', or call the tool directly, e.g. 'pve-maint agents'." >&2
  echo "      Docs work without make: pvem doc <target>" >&2
  exit 127
fi
exec make --no-print-directory -f /usr/share/pve-maint/Makefile "$@"
PVEM
chmod 0755 "$R/usr/sbin/pve-maint" "$R/usr/sbin/pve-maint-agent" "$R/usr/sbin/pvem"
ln -s ../sbin/pvem "$R/usr/bin/pvem"
cat > "$R/DEBIAN/control" <<CTL
Package: pve-maint
Version: $VER
Architecture: all
Maintainer: local admin <root@localhost>
Depends: python3 (>= 3.11), systemd (>= 252), openssl, openssh-client, openssh-server, pve-manager
Conflicts: pvem-workspaces, pvem-vm-chat
Recommends: make, git
Suggests: tmux, sudo, ansible-core, python3-boto3, avahi-daemon, clamav, clamav-freshclam, python3-guestfs
Section: admin
Priority: optional
Description: coordinated maintenance and monitoring agent for Proxmox VE clusters
 Rolling upgrades/reboots gated by per-node sign-off, security audit, log
 review, and a sandboxed, manifest-verified extension system for checks,
 data collectors and maintenance tasks. Coordinates only through pmxcfs.
CTL
echo "/etc/pve-maint/agent.toml" > "$R/DEBIAN/conffiles"
cat > "$R/DEBIAN/postinst" <<'PI'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
  /usr/bin/python3 -I -B /usr/lib/pvem-workspaces/crescendo/site_operator.py
  install -d -m 0700 /etc/pve-maint/agent.d /var/lib/pve-maint /var/lib/pve-maint/agent /var/log/pve-maint
  /usr/bin/python3 -I -B /usr/lib/pve-maint/pvem_exchange.py setup ||
    echo "Optional sandbox exchange setup failed. Run pvem ai-exchange check before use." >&2
  [ -e /etc/pve-maint/agent.d/MANIFEST.sha256 ] || install -m 0600 /dev/null /etc/pve-maint/agent.d/MANIFEST.sha256
  systemd-sysusers /usr/lib/sysusers.d/pvem-workspaces.conf /usr/lib/sysusers.d/pvem-vm-chat.conf /usr/lib/sysusers.d/pvem-logs.conf
  systemctl daemon-reload || true
  # The operator controls activation. Installation starts no services.
fi
exit 0
PI
cat > "$R/DEBIAN/prerm" <<'PR'
#!/bin/sh
set -e
if [ "$1" = remove ] || [ "$1" = purge ]; then
  # Preserve pairings and service identities. Reinstall requires fresh enable and log consent.
  if [ -d /etc/pvem-crescendo ] && [ ! -L /etc/pvem-crescendo ]; then
    rm -f -- /etc/pvem-crescendo/enabled
    rm -f -- /etc/pvem-crescendo/log-access.json
  fi
  systemctl disable --now pvem-crescendo-ssh.service 2>/dev/null || true
  systemctl disable --now pvem-local.socket pvem-local-export.timer 2>/dev/null || true
  systemctl stop 'pvem-local@*.service' pvem-local-export.service 2>/dev/null || true
  systemctl clean --what=runtime pvem-local-export.service 2>/dev/null || true
  systemctl disable --now pvem-logs.socket pvem-reader.socket pvem-session.socket pvem-provision.socket \
    pvem-snapshot.socket pvem-planner.socket pvem-ansible.socket pvem-awx.socket pvem-vm-chat.socket 2>/dev/null || true
  systemctl list-unit-files --no-legend --no-pager 'pvem-observer@*.timer' 2>/dev/null |
    while read -r timer rest; do
      case "$timer" in pvem-observer@?*.timer) systemctl disable --now "$timer" 2>/dev/null || true ;; esac
    done
  systemctl stop 'pvem-logs@*.service' 'pvem-observer@*.timer' 'pvem-observer@*.service' 'pvem-reader@*.service' \
    'pvem-session@*.service' 'pvem-provision@*.service' 'pvem-snapshot@*.service' \
    'pvem-planner@*.service' 'pvem-ansible@*.service' 'pvem-awx@*.service' pvem-vm-chat.service 2>/dev/null || true
  systemctl disable --now pve-maint-agent.service 2>/dev/null || true
fi
exit 0
PR
chmod 0755 "$R/DEBIAN/postinst" "$R/DEBIAN/prerm"
(cd "$R" && find usr etc -type f ! -path 'etc/*' -exec md5sum {} + > DEBIAN/md5sums)
mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$R" "$OUT/pve-maint_${VER}_all.deb" >/dev/null
sha256sum "$OUT/pve-maint_${VER}_all.deb"
