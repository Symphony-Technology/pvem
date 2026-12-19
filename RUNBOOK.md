# Runbook: cluster update + security posture review

This is the manual process `pve_maint.py`
automates (each step names its command). Run everything as root on
a cluster node.

## 0. Know the cluster

Write down your nodes before you start (keep this table in your own private
notes, not in this repository):

| Node | IP | Role | Notes |
|---|---|---|---|
| pve-prod1 | 192.0.2.11 | prod | guests on local storage, root filesystem type |
| pve-prod2 | 192.0.2.12 | prod | |
| pve-dev1 | 192.0.2.13 | dev | test updates here first |

Ideally admin access (SSH, web UI on 8006) goes over a mesh VPN such as
**NetBird** only, with the host firewalls blocking it on the LAN.

## 1. Pre-flight - `pve_maint.py status`

```bash
pvecm status                 # Quorate: Yes, Total votes == Expected votes
cat /etc/pve/.members        # node names / IPs / online
corosync-cfgtool -n          # every link "enabled connected"
pvesh get /cluster/resources --type vm   # what runs where
```

Reaching another node over SSH: plain `ssh <node>` may fail because
`~/.ssh/known_hosts` goes stale after nodes rejoin. Use the cluster's own
host keys:

```bash
ssh -o HostKeyAlias=<node> -o UserKnownHostsFile=/etc/pve/nodes/<node>/ssh_known_hosts root@<ip>
```

If a node is in corosync but doesn't answer SSH or 8006, check that its IP is
in `[IPSET management]` in `/etc/pve/firewall/cluster.fw` (`policy_in` is DROP).

## 2. Log review - `pve_maint.py logs`

```bash
journalctl -p err -b --no-pager | tail -100
systemctl --failed
zpool status -x
journalctl -u corosync -u pve-cluster --since "7 days ago" -p warning
```

Known patterns and their meaning:

| Pattern | Meaning |
|---|---|
| `cfs-lock ... no quorum!`, `received write while not quorate` | Quorum was lost. `/etc/pve` went read-only and scheduled jobs and logins failed |
| `host: N has no active links` | A corosync link flapped |
| `NIC Copper Link is Down` | Physical link loss: check the cable or switch |
| `Temporary failure resolving` | DNS is broken, so apt and NTP fail |
| `inotify poll request in wrong process`, `SPCR`, `blocklayout` | Benign noise |

## 3. Security posture - `pve_maint.py audit`

Checks are listed in README.md. The report goes to
`/var/log/pve-maint/audit-*.md`.

## 4. Update nodes - `pve_maint.py upgrade`

Do one node at a time: dev first, then prod.

```bash
apt-get update                                   # must have no E:/resolve errors
apt-get -s dist-upgrade | grep -E '^(Inst|Remv)' # STOP if anything is removed
DEBIAN_FRONTEND=noninteractive apt-get -y \
  -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold \
  dist-upgrade > /root/host-upgrade-$(date +%Y%m%d).log 2>&1
apt list --upgradable              # expect nothing left
systemctl --failed
proxmox-boot-tool kernel list      # new kernel listed (ZFS/UEFI boot)
pvecm status                       # still quorate
```

On ZFS root, `grub-probe: error: unknown filesystem` during the upgrade is
expected and harmless: `proxmox-boot-tool` handles the boot partitions.

Containers (`--include-guests`): take a snapshot first, then upgrade inside
the container:

```bash
pct snapshot <id> preupgradeYYYYMMDD
pct exec <id> -- sh -c 'apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y dist-upgrade'
```

If the snapshot fails (for example a CT with a host-mounted directory), take a
vzdump backup first instead.

## 5. Rolling reboot - `pve_maint.py reboot`

Reboot one node at a time, dev first and the node you're working from last.

1. Check that `pvecm status` is quorate and that the other nodes alone still
   meet the quorum.
2. Shut down the node's guests cleanly. Guests on local storage can't be
   migrated: `pct shutdown <id> --timeout 180`.
3. `systemctl reboot`. Wait for the node to rejoin. Check that `uname -r`
   shows the new kernel and that `systemctl is-active pve-cluster corosync
   pvedaemon pveproxy` reports all active.
4. Start the guests again (onboot=1 normally handles this) and check them:
   for example `dig @<dns-guest-ip> debian.org` for a DNS container, or
   `systemctl is-active <service>` inside the guest.
5. Wait about a minute, then move to the next node.

## 6. Record

- Keep the upgrade logs on each node in `/root/host-upgrade-YYYYMMDD.log`.
- Before changing any config file, save a copy next to it as
  `<file>.before-<change>-YYYYMMDD`.
- Note what changed, with undo steps, in a dated change log kept with your
  private notes.
