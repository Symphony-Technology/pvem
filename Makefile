# pve-maint command library - generic Proxmox VE cluster maintenance.
#
#   make help                          list every target
#   make <target> [NODES=a,b] [EXCLUDE=c] [OPERATOR=user] [ARGS="--extra flags"]
#
# Rules
#  * Nothing here knows what is installed on the machines. Nodes and guests are
#    discovered at run time and every target takes parameters, so the
#    library stays valid as software and nodes change.
#  * Read-only targets run immediately.
#  * Targets that CHANGE something are a dry run unless APPLY=1, and the
#    pve_maint.py prompts still ask before acting unless YES=1 is also given.
#    rollback always needs APPLY=1 YES=1.
#  * exec / guest-exec run exactly the CMD you type, so you're responsible for it.
#  * Every run is logged per user in $(LOG_DIR).
#
# Uses GNU make; recipe lines start with '>' instead of a TAB.
.RECIPEPREFIX := >
# no built-in rules/variables: make predefines e.g. an assembler variable that
# would otherwise leak into --user
MAKEFLAGS += --no-builtin-rules --no-builtin-variables
SHELL := /bin/bash
.DEFAULT_GOAL := help
.SILENT:

HERE    := $(dir $(abspath $(lastword $(MAKEFILE_LIST))))
# source tree: run the engine next to this Makefile; installed package: /usr/sbin/pve-maint
PM      ?= $(if $(wildcard $(HERE)pve_maint.py),python3 -I $(HERE)pve_maint.py,/usr/sbin/pve-maint)
LOG_DIR ?= /var/log/pve-maint
# interactive shell + docs browser (pvem); source tree first, then the installed copy
PVEM_CLI ?= $(if $(wildcard $(HERE)pvem_cli.py),$(HERE)pvem_cli.py,/usr/lib/pve-maint/pvem_cli.py)
PVEM_AI  ?= $(if $(wildcard $(HERE)pvem_ai.py),$(HERE)pvem_ai.py,/usr/lib/pve-maint/pvem_ai.py)
AI       = python3 -I -B $(PVEM_AI)

# ---- parameters (all optional unless a target says otherwise)
NODES   ?=
EXCLUDE ?=
NODE    ?=
VMID    ?=
NAME    ?=
TARGET  ?=
GATE    ?= auto+manual
TASK    ?=
FILE    ?=
AI_SETUP ?=
ENABLE  ?=
DEB     ?= $(lastword $(sort $(wildcard $(HERE)dist/pve-maint_*_all.deb)))
SINCE   ?=
OPERATOR ?=
ARGS    ?=
APPLY   ?=
YES     ?=
FORCE   ?=
MODE    ?=
LAYER   ?=
VERSION ?=
ENCRYPTION ?=
PEERS   ?=
ALLOW   ?=
# These count only when given on the command line, never inherited from the environment.
$(foreach v,MODE LAYER VERSION ENCRYPTION PEERS ALLOW,$(if $(filter environment,$(origin $(v))),$(eval override $(v) :=)))
# Free-form command text: keep it verbatim (no make expansion of $(...)) and
# pass it through the environment, so any quoting survives.
ifdef CMD
override CMD := $(value CMD)
endif
export CMD

SEL   = $(if $(NODES),-n $(NODES)) $(if $(EXCLUDE),-x $(EXCLUDE)) $(if $(OPERATOR),--user $(OPERATOR)) $(if $(LOG_DIR),--log-dir $(LOG_DIR)) $(ARGS)
ONE   = $(if $(OPERATOR),--user $(OPERATOR)) $(if $(LOG_DIR),--log-dir $(LOG_DIR)) $(ARGS)
DRY   = $(if $(filter 1,$(APPLY)),,--dry-run)
CONF  = $(if $(filter 1,$(YES)),-y)
NOTE  = $(if $(filter 1,$(APPLY)),true,echo ">> dry run only - nothing changed. Re-run with APPLY=1 to execute.")
need  = $(if $($(1)),,$(error $(1)= is required, e.g. make $@ $(1)=...))
# ---- helper API (stable: use these in targets.d/*.mk, see EXTENDING.md)
# RUN  '<cmd>'   read-only command on every selected node
# NCHG '<cmd>'   state-changing command on every selected node (dry run unless APPLY=1)
# GRUN '<cmd>'   read-only command on the node owning VMID ({vmid} {tool} substituted)
# CHG  '<cmd>'   state-changing command on the node owning VMID
# $(call need,VAR)   stop with a message unless VAR= was given
# DONE           append after a change target: keeps exit code, prints dry-run note
RUN   = $(PM) exec $(SEL) --cmd
NCHG  = $(PM) exec $(SEL) --change $(DRY) --cmd
GRUN  = $(PM) exec $(ONE) --vmid $(VMID) --cmd
CHG   = $(PM) exec $(ONE) --vmid $(VMID) --change $(DRY) --cmd
NBOPT = $(if $(PEERS),--peers "$(PEERS)") $(if $(ALLOW),--allow "$(ALLOW)")
DONE  = ; rc=$$?; $(NOTE); exit $$rc

##@ Help
help: ## list targets
> awk 'BEGIN{FS=":.*## "} /^##@/{printf "\n\033[1m%s\033[0m\n",substr($$0,5)} /^[a-zA-Z0-9_-]+:.*## /{printf "  \033[36m%-16s\033[0m %s\n",$$1,$$2}' $(MAKEFILE_LIST)
> echo; echo "Common vars: NOEXT=1 NODES=a,b EXCLUDE=c NODE=x VMID=n NAME=s TARGET=node CMD='...' SINCE='3 days ago' OPERATOR=user APPLY=1 YES=1"
> echo "Docs: pvem doc <target|PARAM|topic>  ·  pvem search <words>  ·  pvem = dashboard  ·  pvem shell = prompt"
ui: ## live dashboard with agent health, commands, MCP tools and guides
> python3 -I -B $(PVEM_CLI) --makefile $(HERE)Makefile ui
doc: ## full docs: NAME=<target|PARAM|topic> (no NAME = index)
> python3 -I -B $(PVEM_CLI) --makefile $(HERE)Makefile doc $(NAME)
_pvem-files:
> echo $(abspath $(MAKEFILE_LIST))

##@ Cluster overview (read-only)
status: ## quorum, nodes, kernels, pending updates, reboot-needed, guests
> $(PM) status $(SEL)
topology: ## standalone node, quorate cluster or cluster without quorum, and what pvem does there
> $(PM) topology
quorum: ## topology, then pvecm status on clustered nodes (standalone nodes have no quorum)
> $(PM) topology; rc=$$?; if [ -e /etc/pve/corosync.conf ]; then pvecm status; fi; exit $$rc
links: ## corosync link state as seen from every node
> $(RUN) 'if [ -e /etc/pve/corosync.conf ]; then corosync-cfgtool -n; else echo "standalone node: no corosync links"; fi'
ha: ## HA manager status
> ha-manager status
guests: ## every guest with node and state
> pvesh get /cluster/resources --type vm
storage: ## storage status on every node
> $(RUN) 'pvesm status'
tasks: ## recent failed tasks on every node
> $(RUN) 'pvesh get /nodes/$$(hostname)/tasks --errors 1 --limit 15'
maintenance-check: ## validate the local maintenance.yml and preview its gates without running them
> $(PM) maintenance-check
config: ## effective pve-maint settings and their source (OPERATOR=user)
> $(PM) config $(ONE)

##@ Health and logs (read-only)
logs: ## classified journal review with fixes (SINCE="3 days ago")
> $(PM) logs $(SEL) $(if $(SINCE),--since "$(SINCE)")
errors: ## last 50 error-level journal lines per node (this boot)
> $(RUN) 'journalctl -p err -b -q --no-pager | tail -50'
failed: ## failed systemd units per node
> $(RUN) 'systemctl --failed --no-legend --plain; true'
disks: ## ZFS / LVM / filesystem usage per node
> $(RUN) 'zpool status -x 2>/dev/null; zpool list 2>/dev/null; lvs 2>/dev/null; df -h -x tmpfs -x devtmpfs -x fuse.lxcfs -x overlay; true'
time: ## timezone and NTP sync per node
> $(RUN) 'timedatectl show -p Timezone -p NTPSynchronized; chronyc tracking 2>/dev/null | grep -E "Reference|System time"; true'
dns: ## resolver config and a lookup test per node
> $(RUN) 'grep -v "^#" /etc/resolv.conf; getent hosts deb.debian.org download.proxmox.com || echo "DNS LOOKUP FAILED"'
link-events: ## timeline of NIC link drops on all nodes; flags drops hitting several nodes at once (SINCE=)
> $(PM) linkevents $(SEL) $(if $(SINCE),--since "$(SINCE)",--since "14 days ago")
net: ## interface summary per node
> $(RUN) 'ip -br addr'
services: ## core PVE services per node
> $(RUN) 'for s in pve-cluster corosync pvedaemon pveproxy pvestatd pvescheduler pve-firewall pve-ha-lrm pve-ha-crm chrony; do printf "%-14s %s\n" $$s $$(systemctl is-active $$s); done'
kernels: ## running vs installed kernels per node
> $(RUN) 'echo "running: $$(uname -r)"; proxmox-boot-tool kernel list 2>/dev/null || ls /boot/vmlinuz-*'

##@ Security (read-only)
audit: ## full security posture report (markdown + json in LOG_DIR)
> $(PM) audit $(SEL)
inventory: ## software NOT managed by apt on nodes + containers (never executed)
> $(PM) inventory $(SEL)
fw-status: ## firewall service state per node
> $(RUN) 'pve-firewall status'
fw-rules: ## cluster and per-node firewall configuration
> echo "## /etc/pve/firewall/cluster.fw"; cat /etc/pve/firewall/cluster.fw 2>/dev/null; for f in /etc/pve/nodes/*/host.fw; do echo; echo "## $$f"; cat "$$f"; done
sshd: ## effective sshd hardening settings per node
> $(RUN) 'sshd -T | grep -Ei "^(permitrootlogin|passwordauthentication|kbdinteractiveauthentication|pubkeyauthentication|x11forwarding|maxauthtries) "'
fail2ban: ## fail2ban sshd jail per node
> $(RUN) 'fail2ban-client status sshd 2>/dev/null || echo "fail2ban not running"'
logins: ## recent logins and 7-day auth-failure count per node
> $(RUN) 'last -n 10 -a | head -11; echo "auth failures (7d): $$(journalctl --since "7 days ago" -q --no-pager | grep -c "authentication failure")"'
listening: ## non-loopback listening sockets per node
> $(RUN) 'ss -Hltnup | grep -vE "127\.0\.0\.|\[::1\]"; true'
certs: ## node certificate expiry per node
> $(RUN) 'openssl x509 -in /etc/pve/local/pve-ssl.pem -noout -enddate -subject'

##@ Updates (changes need APPLY=1)
pending: ## refresh apt lists and show pending updates per node
> $(RUN) 'apt-get update -qq 2>&1 | grep -E "^(E|W):"; apt list --upgradable 2>/dev/null | grep -v "^Listing"; true'
upgrade: ## upgrade node packages one node at a time (NODES=)
> $(PM) upgrade $(SEL) $(DRY) $(CONF)$(DONE)
upgrade-guests: ## upgrade nodes + running apt-based containers (snapshot first)
> $(PM) upgrade $(SEL) --include-guests $(DRY) $(CONF)$(DONE)
autoremove: ## remove packages no longer needed (shows the list first)
> $(RUN) 'apt-get -s autoremove | grep "^Remv" || echo "nothing to remove"'
> $(if $(filter 1,$(APPLY)),$(PM) exec $(SEL) --change --cmd 'DEBIAN_FRONTEND=noninteractive apt-get -y autoremove',$(NOTE))

##@ Reboots (changes need APPLY=1)
reboot: ## rolling quorum-safe reboot of nodes that need it (NODES=, FORCE=1 = always)
> $(PM) reboot $(SEL) $(if $(filter 1,$(FORCE)),--reboot always) $(DRY) $(CONF)$(DONE)
reboot-node: ## reboot one node: NODE=x (FORCE=1 = even if not needed)
> $(call need,NODE)
> $(PM) reboot -n $(NODE) $(ONE) $(if $(filter 1,$(FORCE)),--reboot always) $(DRY) $(CONF)$(DONE)
resume: ## finish an interrupted reboot of this node
> $(PM) resume $(ONE) $(DRY)
window: ## full maintenance window: upgrade -> logs -> audit -> rolling reboot
> $(PM) run $(SEL) $(DRY) $(CONF)$(DONE)

##@ Guests (VMID=n; changes need APPLY=1)
guest-status: ## config and state of a guest
> $(call need,VMID)
> $(GRUN) '{tool} status {vmid} --verbose | head -20; {tool} config {vmid}'
snapshots: ## list a guest's snapshots
> $(call need,VMID)
> $(GRUN) '{tool} listsnapshot {vmid}'
snapshot: ## take a snapshot: VMID=n [NAME=label]
> $(call need,VMID)
> $(CHG) '{tool} snapshot {vmid} $(or $(NAME),manual$(shell date +%Y%m%d%H%M))'$(DONE)
rollback: ## roll back to a snapshot: VMID=n NAME=label (needs APPLY=1 YES=1)
> $(call need,VMID)
> $(call need,NAME)
> $(if $(filter 1,$(APPLY)),$(if $(filter 1,$(YES)),,$(error rollback discards everything since the snapshot; it needs APPLY=1 YES=1)))
> $(GRUN) '{tool} listsnapshot {vmid} | grep -qw -- "$(NAME)" && echo "snapshot $(NAME) exists on {vmid}" || { echo "no snapshot named $(NAME) on {vmid}"; exit 2; }'
> $(CHG) '{tool} rollback {vmid} $(NAME)'$(DONE)
guest-shutdown: ## clean shutdown of a guest (180s, then force)
> $(call need,VMID)
> $(CHG) '{tool} shutdown {vmid} --timeout 180 --forceStop 1'$(DONE)
guest-start: ## start a guest
> $(call need,VMID)
> $(CHG) '{tool} start {vmid}'$(DONE)
migrate: ## migrate a guest: VMID=n TARGET=node (CT restart / VM online)
> $(call need,VMID)
> $(call need,TARGET)
> $(CHG) 'if [ {tool} = pct ]; then pct migrate {vmid} $(TARGET) --restart; else qm migrate {vmid} $(TARGET) --online; fi'$(DONE)
guest-exec: ## run CMD inside a guest, as typed: VMID=n CMD='...'
> $(call need,VMID)
> $(call need,CMD)
> $(PM) exec $(ONE) --vmid $(VMID) --in-guest --cmd "$$CMD"

##@ Node maintenance (changes need APPLY=1)
maint-on: ## put NODE=x into HA maintenance mode (HA guests move away)
> $(call need,NODE)
> $(PM) exec -n $(NODE) $(ONE) --change $(DRY) --cmd 'ha-manager crm-command node-maintenance enable $(NODE)'$(DONE)
maint-off: ## take NODE=x out of HA maintenance mode
> $(call need,NODE)
> $(PM) exec -n $(NODE) $(ONE) --change $(DRY) --cmd 'ha-manager crm-command node-maintenance disable $(NODE)'$(DONE)
fw-reload: ## recompile + reload the firewall on nodes (NODES=)
> $(RUN) 'pve-firewall compile >/dev/null && echo "rules compile OK"'
> $(PM) exec $(SEL) --change $(DRY) --cmd 'pve-firewall restart'$(DONE)
updatecerts: ## regenerate/redistribute node certs + SSH known hosts (NODES=)
> $(PM) exec $(SEL) --change $(DRY) --cmd 'pvecm updatecerts'$(DONE)

##@ NetBird (changes need APPLY=1, one host at a time)
netbird: ## NetBird version, connection, encryption mode, handshake ages and memory per node
> $(PM) netbird status $(SEL)
netbird-upgrade: ## upgrade NetBird on NODE=x to VERSION=n with apt; restores itself if traffic stops
> $(call need,NODE)
> $(call need,VERSION)
> $(PM) netbird upgrade $(NODE) --to "$(VERSION)" $(NBOPT) $(ONE) $(DRY)$(DONE)
netbird-mode: ## ENCRYPTION=rosenpass-off|mlkem-off|mlkem-permissive|mlkem-strict on NODE=x; restores itself if traffic stops
> $(call need,NODE)
> $(call need,ENCRYPTION)
> $(PM) netbird mode $(NODE) --encryption "$(ENCRYPTION)" $(NBOPT) $(ONE) $(DRY)$(DONE)
netbird-restore: ## finish the restore on NODE=x when a NetBird change there was left unfinished
> $(call need,NODE)
> $(PM) netbird restore $(NODE) $(ONE) $(DRY)$(DONE)

##@ Backups (read-only; you create the jobs)
backups: ## backup jobs and archives on every node's backup storages
> echo "## backup jobs"; pvesh get /cluster/backup 2>/dev/null || echo "none"
> $(RUN) 'for s in $$(pvesm status --content backup 2>/dev/null | tail -n +2 | cut -d" " -f1); do echo "## $$s"; pvesm list $$s --content backup; done; true'

##@ Ad hoc and reports
exec: ## run CMD on nodes, exactly as typed: CMD='...' [NODES=]
> $(call need,CMD)
> $(PM) exec $(SEL) --cmd "$$CMD"
reports: ## list the newest reports in LOG_DIR
> ls -lt $(LOG_DIR)/*.md 2>/dev/null | head -15 || echo "no reports yet"
report: ## print the newest audit report
> f=$$(ls -t $(LOG_DIR)/audit-*.md 2>/dev/null | head -1); [ -n "$$f" ] && cat "$$f" || echo "no audit yet - run: make audit"

##@ Setup and self-test
install-config: ## install config.example.toml as /etc/pve-maint/config.toml (if absent)
> if [ -e /etc/pve-maint/config.toml ]; then echo "/etc/pve-maint/config.toml exists - not touching it"; \
  elif [ "$(APPLY)" = 1 ]; then install -D -m 0644 $(HERE)config.example.toml /etc/pve-maint/config.toml && echo installed; \
  else echo "would install $(HERE)config.example.toml -> /etc/pve-maint/config.toml"; $(NOTE); fi
check: ## self-test: syntax + dry runs of upgrade and reboot (changes nothing)
> python3 -m py_compile $(HERE)pve_maint.py && echo "syntax OK"
> python3 -I -B $(PVEM_CLI) --makefile $(HERE)Makefile doc --check
> $(PM) upgrade $(SEL) --dry-run >/dev/null && echo "upgrade dry-run OK"
> $(PM) reboot $(SEL) --dry-run >/dev/null && echo "reboot dry-run OK"

##@ Agent (changes need APPLY=1)
update: ## review GitHub main and confirm cluster setup on the signing host
> @python3 -I -B $(dir $(PVEM_AI))pvem_update.py $(if $(filter 1,$(APPLY)),,--preview)
deb: ## build dist/pve-maint_<version>_all.deb from this tree (no install)
> bash $(HERE)packaging/build-deb.sh $(HERE)dist
agent-deploy: ## install the .deb on NODES= (ENABLE=1 also starts the agent)
> $(PM) deploy $(SEL) --deb $(DEB) $(if $(filter 1,$(ENABLE)),--enable) $(if $(filter 1,$(AI_SETUP)),--ai-setup) $(DRY) $(CONF)$(DONE)
agent-status: ## heartbeat, version, failing checks, rollout state of every agent
> $(PM) agents $(ONE)
agent-detail: ## full published status of one agent: NODE=x
> $(call need,NODE)
> $(PM) agents detail $(NODE) $(ONE)
agent-logs: ## last 40 agent journal lines per node
> $(RUN) 'journalctl -u pve-maint-agent -n 40 --no-pager -q; true'
agent-verify: ## package integrity (dpkg --verify) + extension validation per node
> $(RUN) 'dpkg --verify pve-maint && echo "package files intact"; pve-maint-agent validate; true'
agent-ext-install: ## push an extension, validate on node, add to manifest: FILE=x.toml [NODES=]
> $(call need,FILE)
> $(PM) agents install-ext $(SEL) --file $(FILE) $(DRY) $(CONF)$(DONE)
agent-restart: ## restart the agent on NODES= (picks up a new package version)
> $(NCHG) 'systemctl restart pve-maint-agent && systemctl is-active pve-maint-agent'$(DONE)
task-run: ## ask NODE=x's agent to run its local task TASK=id
> $(call need,NODE)
> $(call need,TASK)
> $(PM) agents task $(NODE) --task $(TASK) $(ONE) $(DRY) $(CONF)$(DONE)

##@ Rollouts (agent-driven; changes need APPLY=1)
rollout-start: ## start: NODES/ORDER via NODES= or ARGS="--order a,b,c", GATE=auto|manual|auto+manual
> $(PM) rollout start $(SEL) --gate $(GATE) $(DRY) $(CONF)$(DONE)
rollout-status: ## state of every node, who signed off, recent history
> $(PM) rollout status $(ONE)
rollout-signoff: ## approve NODE=x so the next node may start
> $(call need,NODE)
> $(PM) rollout signoff $(NODE) $(ONE) $(DRY) $(CONF)$(DONE)
rollout-reject: ## reject NODE=x: marks it failed and halts the rollout
> $(call need,NODE)
> $(PM) rollout reject $(NODE) $(ONE) $(DRY) $(CONF)$(DONE)
rollout-retry: ## restart a failed NODE=x (upgrade is idempotent; reboots only if still needed)
> $(call need,NODE)
> $(PM) rollout retry $(NODE) $(ONE) $(DRY) $(CONF)$(DONE)
rollout-skip: ## leave NODE=x out of this rollout
> $(call need,NODE)
> $(PM) rollout skip $(NODE) $(ONE) $(DRY) $(CONF)$(DONE)
rollout-pause: ## stop agents from starting new steps
> $(PM) rollout pause $(ONE) $(DRY)$(DONE)
rollout-resume: ## continue a paused rollout
> $(PM) rollout resume $(ONE) $(DRY)$(DONE)
rollout-abort: ## cancel and archive the rollout
> $(PM) rollout abort $(ONE) $(DRY) $(CONF)$(DONE)

##@ Secrets (systemd-creds; one node: NODE=x, default this node; changes need APPLY=1)
SECRETS_DIR := /etc/pve-maint/secrets
SNODE = -n $(or $(NODE),$(shell hostname -s))
secret-list: ## sealed secrets on NODES= (names only) + whether a TPM is used
> $(RUN) 'ls -l $(SECRETS_DIR) 2>/dev/null | tail -n +2 | grep . || echo "(no sealed secrets)"; t=$$(systemd-analyze has-tpm2 2>/dev/null); if echo "$$t" | grep -q "^+driver"; then if echo "$$t" | grep -q "^-libraries"; then m="TPM present, tss2 libraries missing - sealing uses the host key only"; else m="TPM usable - sealing uses TPM + host key"; fi; else m="no TPM (check BIOS for PTT/fTPM) - sealing uses the host key only"; fi; echo "tpm2: $$m"'
secret-seal: ## encrypt FILE= into $(SECRETS_DIR)/NAME.cred (TPM+host key if TPM, else host key); plaintext is kept
> $(call need,FILE)
> $(call need,NAME)
> $(PM) exec $(SNODE) $(ONE) --change $(DRY) --cmd 'S=$(SECRETS_DIR); N="$(NAME)"; F="$(FILE)"; case "$$N" in ""|*[!A-Za-z0-9._-]*) echo "NAME may only use A-Z a-z 0-9 . _ -"; exit 2;; esac; [ -f "$$F" ] || { echo "no such file: $$F"; exit 2; }; [ ! -e "$$S/$$N.cred" ] || [ "$(FORCE)" = 1 ] || { echo "$$S/$$N.cred exists (FORCE=1 replaces it)"; exit 2; }; install -d -m 0700 "$$S" && systemd-creds encrypt --name="$$N" --with-key=auto "$$F" "$$S/$$N.cred" && chmod 0600 "$$S/$$N.cred" && systemd-creds decrypt --name="$$N" "$$S/$$N.cred" - | cmp -s - "$$F" && echo "sealed and verified: $$S/$$N.cred (plaintext still at $$F)"'$(DONE)
secret-show: ## decrypt NAME= to the terminal (prints the secret!)
> $(call need,NAME)
> $(PM) exec $(SNODE) $(ONE) --cmd 'systemd-creds decrypt --name="$(NAME)" "$(SECRETS_DIR)/$(NAME).cred" -'
secret-retire: ## delete plaintext FILE= (needs APPLY=1 YES=1); with NAME= first checks the sealed copy is identical
> $(call need,FILE)
> $(if $(filter 1,$(APPLY)),$(if $(filter 1,$(YES)),,$(error secret-retire deletes FILE: add YES=1 as well as APPLY=1)))
> $(PM) exec $(SNODE) $(ONE) --change $(DRY) --cmd 'F="$(FILE)"; [ -f "$$F" ] || { echo "no such file: $$F"; exit 2; }; if [ -n "$(NAME)" ]; then systemd-creds decrypt --name="$(NAME)" "$(SECRETS_DIR)/$(NAME).cred" - | cmp -s - "$$F" || { echo "sealed copy $(NAME) does not match $$F - not deleting"; exit 3; }; fi; shred -u -- "$$F" && echo "deleted $$F"; zfs list -H -t snapshot -o name 2>/dev/null | grep -q . && echo "NOTE: ZFS snapshots still hold old copies until destroyed (zfs list -t snapshot)"; true'$(DONE)

##@ AI sandbox (Claude Code / Codex in throw-away VMs)
ai-setup: ## enroll NODE (default this host) for automatic sandbox setup and recovery, ENABLE=0 disables
> @python3 -I -B $(dir $(PVEM_AI))pvem_ai_setup.py $(if $(NODE),--node $(NODE)) $(if $(VMID),--vmid $(VMID)) $(if $(STORAGE),--storage $(STORAGE)) $(if $(LIMIT),--limit $(LIMIT)) $(if $(filter 0,$(ENABLE)),--disable) $(if $(filter 1,$(APPLY)),--apply)
ai-hosts: ## list each sandbox host, storage, template readiness and session capacity
> @$(AI) hosts
ai-host: ## register a host or set its concurrent session limit (NODE= VMID= STORAGE= LIMIT=)
> $(call need,NODE)
> @$(AI) host --node $(NODE) $(if $(VMID),--vmid $(VMID)) $(if $(STORAGE),--storage $(STORAGE)) $(if $(LIMIT),--limit $(LIMIT)) $(if $(filter 1,$(APPLY)),--apply)
ai: ## open the PVEM Herdr workspace for Claude, Codex or both in one sandbox VM
> @python3 -I -B $(dir $(PVEM_AI))pvem_herdr_ui.py $(TOOL) $(if $(NODE),--node $(NODE)) $(if $(MODE),--mode $(MODE))
ai-status: ## the sandbox: image and versions, running sessions, stored sign-ins/keys, available updates with changelogs
> @$(AI) status $(if $(NODE),--node $(NODE))
ai-image: ## build or rebuild the sandbox image (NODE= VMID=; defaults pve-dev1 / 191), then verify it in a throw-away VM
> @$(AI) image $(if $(NODE),--node $(NODE)) $(if $(VMID),--vmid $(VMID)) $(if $(filter 1,$(APPLY)),--apply)
ai-verify: ## prove the sandbox's walls (egress, logins, settings, API token, detection) in a throw-away VM
> @$(AI) verify $(if $(NODE),--node $(NODE))
ai-key: ## seal one API key on enrolled sandbox hosts (NAME=anthropic|openai, NODE= for one)
> $(call need,NAME)
> @$(AI) key $(NAME) $(if $(NODE),--node $(NODE)) $(if $(filter 1,$(APPLY)),--apply,$(if $(APPLY),,$(if $(filter 1,$(PVEM_KEY_PROMPT)),--interactive)))
ai-login: ## sign in to Claude Code or Codex and save the subscription login on one host
> @$(AI) login $(TOOL) $(if $(NODE),--node $(NODE)) $(if $(filter 1,$(APPLY)),--apply,--dry-run)
ai-logout: ## delete the stored TOOL=claude|codex subscription sign-in from the vault
> $(call need,TOOL)
> @$(AI) logout $(TOOL) $(if $(NODE),--node $(NODE)) $(if $(filter 1,$(APPLY)),--apply)
ai-shell: ## operator shell as the AI user in a throw-away sandbox VM (for inspection; the AI never gets this)
> @$(AI) shell $(if $(NODE),--node $(NODE))
ai-jev: ## connect the jev risk classifier (URL= once for the cluster; token sealed on this node at a hidden prompt); shows and self-tests it
> @$(AI) jev $(if $(URL),--url "$(URL)") $(if $(filter 1,$(APPLY)),--apply)
ai-cleanup: ## destroy sandbox VMs left behind by an interrupted session
> @$(AI) cleanup $(if $(NODE),--node $(NODE)) $(if $(filter 1,$(APPLY)),--apply)
policy: ## effective feature policy (AI sandbox permission mode and tools) and where each value comes from
> @python3 -I -B $(dir $(PVEM_AI))pvem_policy.py show
policy-check: ## validate the policy files (or FILE=) without changing anything
> @python3 -I -B $(dir $(PVEM_AI))pvem_policy.py check $(if $(FILE),"$(FILE)")
policy-edit: ## edit the cluster policy (LAYER=node for this node) in $$VISUAL/$$EDITOR or nano; installed only if valid
> @python3 -I -B $(dir $(PVEM_AI))pvem_policy.py edit $(if $(filter node,$(LAYER)),--node)

##@ Extensions
extensions: ## list loaded extension files, custom targets and custom checks
> echo "target files loaded:"; for f in $(EXT_FILES); do echo "  $$f"; done; [ -n "$(EXT_FILES)" ] || echo "  (none)"
> echo "search path: $(EXT_DIRS)"; echo
> $(PM) config $(ONE) | sed -n '/^# checks/,$$p'
> dups=$$(awk -F: '/^[a-zA-Z0-9_-]+:/{print $$1}' $(MAKEFILE_LIST) | sort | uniq -d); \
  [ -z "$$dups" ] || echo "WARNING: targets defined more than once (last one wins): $$dups"

# ---- drop-in targets: <project>/targets.d, /etc/pve-maint/targets.d, ~operator/.config/pve-maint/targets.d
# Loaded in that order, files sorted by name inside each directory. NOEXT=1 disables them.
OPHOME   := $(shell getent passwd "$(or $(OPERATOR),$(SUDO_USER),$(shell id -un))" | cut -d: -f6)
EXT_DIRS := $(HERE)targets.d /etc/pve-maint/targets.d $(if $(OPHOME),$(OPHOME)/.config/pve-maint/targets.d)
EXT_FILES := $(if $(filter 1,$(NOEXT)),,$(foreach d,$(EXT_DIRS),$(sort $(wildcard $(d)/*.mk))))
include $(EXT_FILES)
ifeq ($(NOEXT),1)
PM += --no-extensions
endif

.PHONY: $(shell awk -F: '/^[a-zA-Z0-9_-]+:/{print $$1}' $(MAKEFILE_LIST))
