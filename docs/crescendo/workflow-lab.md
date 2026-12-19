# Workflow designer rehearsal on dev K3s

The [lab](../../tests/lab/) exercises the Swift **Provision VM** export against an actual Debian ARM64 guest. Terraform owns a short-lived K3s namespace, deny-all NetworkPolicy and one unprivileged pod. QEMU runs inside it with software emulation, a read-only base disk and a disposable overlay. The separate Ansible container can reach only the guest’s loopback SSH forward for this test. The lab installs no VM operator, opens no external service and creates no Proxmox guest.

## Acceptance checks

1. Compare the exported design to [the standard template](../../tests/lab/workflow.json) and review the saved plan. The lab accepts only the three named creates, the exact module and the provider lock file.
2. Record a ten-minute decision bound to the plan bytes, workflow, cluster identity, kubeconfig digest, namespace, Terraform executable and both local image hashes. Reject changes, expiration and reuse. Sign with an ephemeral Ed25519 fixture. The fixture and local ledger are under one test operator’s control. They do not establish independent operator identity or grant site privileges.
3. Apply the reviewed binary plan once. Check live UIDs and ownership against Terraform state. If a reply is lost, inspect state and the namespace before any further action. The consumed receipt cannot launch a second apply.
4. Require the launcher’s serial evidence, the guest host key and the machine identity. Run the actual PVEM Ansible readiness function, reject a wrong machine and wrong host key, and verify the guest again.
5. Use [the lab role](../../tests/lab/configure.yml) to set one unprivileged marker in the observer’s home. Verify its content and require one change followed by zero on repeat. This playbook is exclusive to the lab.
6. Review a scoped destroy plan, compare UIDs again and remove the lab. Verify an empty Terraform state and absent namespace. Only a complete passing run produces a portable report. A failed boot still requires cleanup.

## Rehearsal procedure

Use a private scratch directory outside the repository and separate from any existing Terraform state. Keep the lab tooling out of worker packages. Use the local K3s Docker node named by `PVEM_LAB_K3S_CONTAINER` (see `.env.example`), the approved development kubeconfig with context `default`, and a previously verified kube-system UID. The node label `sts-main-k3s` must resolve to that ARM64 node. Check available capacity for 1.4 requested cores and 1484 MiB before starting. Both images must already be available in Docker as `pvem-vm-boot:local` and `sts/proxmox-deployer:local`. The former supplies Python 3.12, QEMU AArch64 with UEFI and genisoimage. The latter supplies Python 3.11 or newer, OpenSSH and Ansible Core. Check the expected image hashes independently. Use the Debian 13 genericcloud ARM64 disk pinned in [guest.py](../../tests/lab/guest.py).

Set the absolute paths `LAB` (this checkout’s tests/lab), `TF` (Terraform 1.14.8), `CONFIG`, `DISK`, `WORKFLOW` (original Swift export), and the verified `CLUSTER_UID`. Use Bash with Python 3.12. Run the following sections separately in the same shell. Respect local development cluster capacity limits.

```bash
set -euo pipefail
umask 077
cd "$(mktemp -d)"
pwd
cp -R "$LAB/project" .
cp "$WORKFLOW" workflow.json
python3.12 -c 'import secrets; print(secrets.token_hex(6))' >run
export TF_VAR_run_id=$(cat run)
export TF_VAR_config_path="$CONFIG"
export CHECKPOINT_DISABLE=1
kube() { kubectl --kubeconfig "$CONFIG" --context default --request-timeout=12s "$@"; }
test "$(kube get ns kube-system -o jsonpath='{.metadata.uid}')" = "$CLUSTER_UID"
test "$(docker exec "$PVEM_LAB_K3S_CONTAINER" kubectl get ns kube-system -o jsonpath='{.metadata.uid}')" = "$CLUSTER_UID"
test -z "$(kube get ns "cw-vm-$(cat run)-dev" --ignore-not-found -o name)"
"$TF" -chdir=project init -backend=false -lockfile=readonly
"$TF" -chdir=project validate
"$TF" -chdir=project plan -input=false -out=../create.tfplan
shasum -a 256 create.tfplan
```

Check the saved plan and its digest. Do not accept changes to existing resources. Load the disposable images into only that node’s cache. Compare each imported manifest digest to the image produced by the build.

```bash
"$LAB/build.sh" "$(cat run)" "$DISK"
for kind in ansible vm; do
  image="cw-$kind-lab:run-$(cat run)"
  docker image inspect "$image" --format '{{.Id}}'
  docker image save -o "$kind.tar" "$image"
  docker exec -i "$PVEM_LAB_K3S_CONTAINER" ctr images import - <"$kind.tar"
done
docker exec "$PVEM_LAB_K3S_CONTAINER" ctr images list | grep -F "$(cat run)" | awk '{print $1,$3}' | sort | tee images
```

Set `PLAN_SHA` to the complete reviewed digest. This example exercises the approval boundary using a **test signer**. The separate `reviewed-plan` label is for a documented human review of that exact digest. Neither mode authorizes live worker apply.

```bash
lab_action() {
  python3.12 -B "$LAB/rehearsal.py" --cluster "$CLUSTER_UID" --config "$CONFIG" \
    --terraform "$TF" --plan "$PLAN_SHA" "$@"
}
lab_action approve --approval test-signer
```

```bash
lab_action apply
ns="cw-vm-$(cat run)-dev"
kube logs -n "$ns" rehearsal -c guest
kube logs -n "$ns" rehearsal -c controller
```

Wait for `LAB_PASS` or a failure. The launcher has an eight-minute startup budget. The pod deadline limits runtime but leaves objects for inspection. Clean even if a check failed. If the apply was partial, the ownership checks will stop the driver. Inspect that run’s state and the corresponding live UIDs manually. Never delete an unfamiliar namespace or retry by clearing the receipt.

```bash
lab_action clean
```

After verified cleanup, remove only the matching test image tags from the K3s cache and Docker. Compare their digests with `images` before removing them. Keep only the exported template and the successful `report.json` for the Mac. Device keys, plans, state, kubeconfigs, serial data and raw playbook logs do not belong in reports or Git. The report is an unsigned local summary. The Mac uses its workflow digest for matching only.

## What this proves

The lab uses a separate Terraform controller on the Mac, the Kubernetes provider and a guest-local configuration exercise. It does not cover Proxmox VM provisioning, a production approval service, AWX dispatch or direct Mac apply. The [installed coordinator](coordinator.md) keeps its previous plan and readiness boundaries.

## Observed dev run · 17 December 2026

With the Swift-exported starter and a test signer, the saved plan created three objects, changed none and destroyed none. The original first boot exposed a read-only snapshot directory. After verified cleanup, a fresh plan reused the guest’s bounded ephemeral volume for `/var/tmp`. The Debian 13 VM produced serial identity evidence after 191 seconds. Readiness accepted the verified machine and rejected each mismatched identity. The lab role reported one change and then zero. The destroy plan removed three objects. Terraform state was empty, the namespace was absent, the image tags were removed and all four nodes were Ready. A separate offline test suite checks archive substitution, scope, signature changes, approval expiry and replay.
