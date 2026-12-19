#!/bin/bash
# Prove the actual playbook over SSH. Temporary guest and controller share only loopback.
set -euo pipefail
cd "$(dirname "$0")/.."
controller=
guest=
cleanup() {
    if [[ -n "$guest" ]]; then docker stop -t 1 "$guest" >/dev/null 2>&1 || true; fi
    if [[ -n "$controller" ]]; then docker stop -t 1 "$controller" >/dev/null 2>&1 || true; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM
common=(--pull=never --rm -d --security-opt no-new-privileges --cpus 0.5 --pids-limit 80 --memory 384m --tmpfs /tmp:rw,nosuid,nodev,size=96m)
controller=$(docker run "${common[@]}" --network none --cap-drop ALL --read-only --user 10001:10001 \
    --entrypoint /bin/sleep "${CONTROLLER_IMAGE:-sts/proxmox-deployer:local}" 180)
on_controller() { docker exec -i "$controller" /bin/sh -ec "$1"; }
on_controller '
    test "$(id -u)" != 0
    test "$(wc -l < /proc/net/route)" -le 1
    umask 077
    mkdir /tmp/check
    ssh-keygen -q -t ed25519 -N "" -f /tmp/check/client
'
COPYFILE_DISABLE=1 tar --no-xattrs -cf - guest-readiness.yml readiness-tasks.yml |
    on_controller 'cd /tmp/check; tar --no-same-owner -xf -'
guest=$(docker run "${common[@]}" --network "container:$controller" --entrypoint /bin/sleep "${GUEST_IMAGE:-pvem-ssh-test:local}" 180)
on_guest() { docker exec -i "$guest" /bin/sh -ec "$1"; }
on_controller 'cat /tmp/check/client.pub' | on_guest '
    test "$(wc -l < /proc/net/route)" -le 1
    useradd -m -s /bin/sh -p "*" observer
    install -d -m 700 -o observer /home/observer/.ssh
    cat > /home/observer/.ssh/authorized_keys
    chown observer /home/observer/.ssh/authorized_keys
    chmod 600 /home/observer/.ssh/authorized_keys
    chmod 644 /etc/machine-id
    printf "1234567890abcdef1234567890abcdef\n" > /etc/machine-id
    ssh-keygen -q -t ed25519 -N "" -f /tmp/host
    /usr/sbin/sshd -f /dev/null -h /tmp/host -p 2222 -o ListenAddress=127.0.0.1 \
        -o AllowUsers=observer -o AuthenticationMethods=publickey -o PasswordAuthentication=no \
        -o DisableForwarding=yes -o PermitRootLogin=no -o "Subsystem=sftp internal-sftp"
'
on_guest 'printf "[127.0.0.1]:2222 "; cat /tmp/host.pub' | on_controller 'cat > /tmp/check/known'
on_controller '
    cd /tmp/check
    unset ANSIBLE_CONFIG
    export ANSIBLE_NOCOLOR=1 ANSIBLE_HOST_KEY_CHECKING=True
    digest=$(printf "1234567890abcdef1234567890abcdef\n" | sha256sum | cut -d" " -f1)
    cat > inventory.yml <<EOF
all:
  children:
    crescendo_guest:
      hosts:
        fixture:
          ansible_host: 127.0.0.1
          ansible_port: 2222
          ansible_connection: ssh
          ansible_user: observer
          ansible_python_interpreter: /usr/local/bin/python3
          ansible_ssh_private_key_file: /tmp/check/client
          ansible_ssh_common_args: "-o UserKnownHostsFile=/tmp/check/known -o IdentitiesOnly=yes"
          approved_machine_sha256: "$digest"
EOF
    check() {
        ansible-playbook -i inventory.yml --check guest-readiness.yml > result 2>&1
    }
    for pass in 1 2; do
        check || { tail -16 result; exit 1; }
        grep -q "Confirm the guest is reachable" result || { tail -18 result; exit 1; }
        grep -q "fixture .*changed=0 .*unreachable=0 .*failed=0" result || { tail -18 result; exit 1; }
        if grep -q "$digest" result; then exit 1; fi
    done
    echo "PASS real SSH to disposable Linux target twice, zero changes"
    mv known trusted
    ssh-keygen -q -t ed25519 -N "" -f wrong
    { printf "[127.0.0.1]:2222 "; cat wrong.pub; } > known
    if check; then exit 1; fi
    grep -q "fixture .*unreachable=1" result || { tail -16 result; exit 1; }
    if grep -q "Check the Linux uptime interface" result; then exit 1; fi
    mv trusted known
    check
    grep -q "fixture .*changed=0 .*unreachable=0 .*failed=0" result
    echo "PASS mismatched SSH pin stops before readiness and restoring trust recovers"
'
if [[ "${1:-}" == --coordinator ]]; then
    (cd ..; COPYFILE_DISABLE=1 tar --no-xattrs -cf - crescendo/*.py pve_maint.py pvem_gate.py pvem_ops.py tests/{test_crescendo,check_coordinator}.py) |
        on_controller 'cd /tmp/check; tar --no-same-owner -xf -; PYTHONPATH=/tmp/check python3 -B tests/check_coordinator.py'
fi
