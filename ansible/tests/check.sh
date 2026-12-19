#!/bin/sh
# Container-only fixture. No infrastructure endpoint, home-directory mounts or real identities.
set -eu
umask 077
test "$(id -u)" != 0
# Docker Desktop can expose inactive tunnel devices even with --network none.
for nic in /sys/class/net/*; do
    test -d "$nic" || continue
    test "$nic" = /sys/class/net/lo || test "$(cat "$nic/operstate")" != up
done
test "$(wc -l < /proc/net/route)" -le 1
mkdir /tmp/readiness-fixture
identity=/tmp/readiness-fixture/machine-id
printf '1234567890abcdef1234567890abcdef\n' > "$identity"
digest=$(sha256sum "$identity" | cut -d' ' -f1)
export ANSIBLE_NOCOLOR=1 ANSIBLE_HOST_KEY_CHECKING=True
unset ANSIBLE_CONFIG
run_check() {
    ansible-playbook -i localhost, -c local --check tests/local.yml -e "approved_machine_sha256=$1" > /tmp/check.log 2>&1
}
reject_check() {
    if run_check "$1"; then exit 1; fi
    grep -q 'Verify the provisioned guest' /tmp/check.log
    if grep -q 'Check the Linux uptime interface' /tmp/check.log; then exit 1; fi
}
for pass in 1 2; do
    run_check "$digest" || { cat /tmp/check.log; exit 1; }
    grep -q 'changed=0' /tmp/check.log
    grep -q 'failed=0' /tmp/check.log
    if grep -q "$digest" /tmp/check.log; then exit 1; fi
done
echo "PASS repeated readiness checks, zero changes, redacted evidence"
reject_check aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
mv "$identity" "$identity.original"
reject_check "$digest"
ln -s "$identity.original" "$identity"
reject_check "$digest"
echo "PASS wrong, missing and linked identities stop before readiness"
printf '[crescendo_guest]\nalpha ansible_connection=local\n' > /tmp/one
printf '[crescendo_guest]\nalpha ansible_connection=local\nbeta ansible_connection=local\n' > /tmp/two
printf '[crescendo_guest]\n' > /tmp/empty
printf '[crescendo_guest]\nalpha ansible_connection=ssh ansible_user=observer\n' > /tmp/missing
printf '[crescendo_guest]\nalpha ansible_connection=ssh ansible_user=root approved_machine_sha256=%s\n' "$digest" > /tmp/root
printf '[crescendo_guest]\nalpha ansible_connection=ssh ansible_user=observer ansible_become=true approved_machine_sha256=%s\n' "$digest" > /tmp/elevated
ansible-playbook -i /tmp/one guest-readiness.yml --syntax-check
for case_name in empty two local unchecked missing root elevated; do
    case "$case_name" in
        empty|two|missing|root|elevated) set -- -i /tmp/"$case_name" --check ;;
        local) set -- -i /tmp/one --check ;;
        unchecked) set -- -i /tmp/one ;;
    esac
    if ansible-playbook "$@" guest-readiness.yml > /tmp/check.log 2>&1; then exit 1; fi
    if grep -q 'Read guest identity evidence' /tmp/check.log; then exit 1; fi
    grep -q 'failed=1' /tmp/check.log
    echo "PASS preflight refused $case_name"
done
