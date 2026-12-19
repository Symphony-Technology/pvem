# CW-08 · Check a guest before configuration

**First Ansible operation.** A site operator wants to confirm that the guest returned by provisioning is the exact Linux machine reached by the runner, before a configuration job is considered.

## Acceptance criteria

1. The runner receives a site-approved inventory containing one guest. An empty group, extra target, missing identity record, alternate connection or invocation outside check mode must stop before any guest task.
2. A trusted site workflow verifies the SSH host key independently and supplies the expected SHA-256 checksum of the guest's unique machine ID file. Never infer identity from an address or VMID alone. Refuse a missing, mismatched or redirected identity file.
3. Return only the job stage and readiness outcome. No enrollment material, identifiers, raw command output, state, keys or file contents may enter a receipt.
4. Run the check twice in the isolated fixture. Both passes must report zero changes. Reject the wrong guest, a missing identity, a symlink and a second target. A passing check does not authorize installation, boot or configuration.

## Operator contract

For the integrated path see the [preview coordinator](coordinator.md). For a standalone diagnostic, run [guest-readiness.yml](../../ansible/guest-readiness.yml) from a site-controlled Ansible runner. The worker package does not automatically start Ansible or register an AWX template. Supply a single-host inventory in the group `crescendo_guest` after independent boot and access approval. Use a dedicated non-root SSH account with no escalation, an isolated known-hosts file populated from trusted provisioning evidence and a job-scoped credential. The guest needs Python. The evidence is the lowercase SHA-256 of the exact /etc/machine-id bytes including any final newline. Ensure the template generated a new machine identity at first boot. Never collect the expected value from the connection under test.

Use the fixed job entry point in an isolated controller with a reviewed inventory and trusted Ansible settings.

```sh
ansible-playbook --check -i /run/job/inventory.yml ansible/guest-readiness.yml
```

The inventory provides `ansible_host`, `ansible_connection: ssh`, `ansible_user` and `approved_machine_sha256`. The controller owns all connection settings. Never accept inventory contents, overrides, extra variables, task selection, plugins or SSH options from the Mac. The checks assume the runner enforces that boundary. Ansible may stage temporary modules. The playbook does not install packages, edit services or grant permissions.

The [shared tasks](../../ansible/readiness-tasks.yml) check guest identity and the Linux uptime interface. This provides no application health or deployment approval. On mismatch pause the job, compare with independent provisioning evidence, and verify the guest and host key before any retry. Keep raw logs at the site. Return only a stage and pass or fail to Workspaces through the coordinator.

## Reproduce the lab

With compatible local controller and SSH test images, run both scripts from the repository root. The defaults are sts/proxmox-deployer:local and pvem-ssh-test:local. To prepare independent alternatives, build the two targets from [the fixture Dockerfile](../../ansible/tests/fixture.Dockerfile) first. Only the optional image builds need network access.

```sh
export CONTROLLER_IMAGE=pvem-readiness-controller:lab GUEST_IMAGE=pvem-readiness-guest:lab
docker build --target controller -t "$CONTROLLER_IMAGE" - < ansible/tests/fixture.Dockerfile
docker build --target guest -t "$GUEST_IMAGE" - < ansible/tests/fixture.Dockerfile
bash ansible/tests/run.sh
bash ansible/tests/loopback.sh
```

The first script exercises local fixtures and the inventory guard. The second uses disposable SSH keys over a shared loopback namespace with no external interface or host mounts. It runs the real playbook twice, tests refusal on a wrong pin and verifies recovery with the original pin. The target is a Linux container. VM identity issuance, Proxmox access, AWX dispatch and guest configuration remain separate tests.
