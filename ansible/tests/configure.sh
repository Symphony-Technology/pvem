#!/bin/sh
# Run inside a disposable network-disabled Linux container, from ansible/.
set -eu
test -f /.dockerenv
test "$(wc -l < /proc/net/route)" -le 1
umask 077
dir=$(mktemp -d)
cp readiness-tasks.yml "$dir/"
ansible-playbook --syntax-check -i localhost, guest-configure.yml
# Use an isolated local connection and fixture paths only in the test copy.
sed -e "s|ansible_connection == 'ssh'|ansible_connection == 'local'|" \
    -e "s|/etc/machine-id|$dir/identity|g" -e "s|/home/{{ ansible_user }}|$dir|" \
    guest-configure.yml > "$dir/test.yml"
cd "$dir"
printf '1234567890abcdef1234567890abcdef\n' > identity
digest=$(sha256sum identity | cut -d' ' -f1)
cat > inventory.yml <<EOF
all:
  children:
    crescendo_guest:
      hosts:
        target:
          ansible_connection: local
          ansible_user: observer
          approved_machine_sha256: "$digest"
          managed_environment:
            PVEM_ROLE: api
            PVEM_PORT: "8000"
EOF
check() { ansible-playbook -i inventory.yml test.yml > log || { cat log; return 1; }; }
check
grep -E '^target .*changed=1 .*failed=0' log
printf 'PVEM_PORT=8000\nPVEM_ROLE=api\n' | cmp - .pvem.env
test "$(stat -c %a .pvem.env)" = 600
check
grep -E '^target .*changed=0 .*failed=0' log
printf '00000000000000000000000000000000\n' > identity
mv .pvem.env saved
if check >/dev/null; then exit 1; fi
grep -q 'Verify the provisioned guest' log
test ! -e .pvem.env
echo 'PASS configuration, second pass unchanged, wrong identity denied'
