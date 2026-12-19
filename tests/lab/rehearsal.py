"""Local-only, single-run driver for the fixed ARM64 Terraform fixture. Never installed in PVEM."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys

# Docker container that runs the local K3s server (see .env.example)
K3S = os.environ.get("PVEM_LAB_K3S_CONTAINER", "").strip() or "k3s-server-1"
from approval import HERE, ADDRESSES, check, sha, sign, claim, review, validate_archive, verify

EXPECTED = [
    "LAB_WAIT serial-evidence", "LAB_CHECK baseline ready", "LAB_CHECK wrong-machine failed",
    "LAB_CHECK wrong-host failed", "LAB_CHECK verified-guest ready",
    "LAB_CHECK configure marker=verified changed=1", "LAB_CHECK repeat marker=verified changed=0", "LAB_PASS",
]


def run(args):
    root = Path.cwd()
    project = root / "project"
    plan = root / "create.tfplan"
    config = args.config.resolve(strict=True)
    tf = args.terraform.resolve(strict=True)
    ident = (root / "run").read_text().strip()
    check(re.fullmatch("[0-9a-f]{12}", ident), "invalid run")
    ns = f"cw-vm-{ident}-dev"
    env = dict(PATH="/usr/bin:/bin", HOME=str(root), CHECKPOINT_DISABLE="1", TF_IN_AUTOMATION="1",
               TF_VAR_config_path=str(config), TF_VAR_run_id=ident)

    def terraform(*argv):
        return subprocess.check_output([tf, *argv], cwd=project, env=env, timeout=240)

    def kube(*argv):
        return subprocess.check_output(["kubectl", "--kubeconfig", config, "--context", "default",
                                        "--request-timeout=12s", *argv], timeout=20)

    def cluster():
        uid = kube("get", "ns", "kube-system", "-o", "jsonpath={.metadata.uid}").decode()
        check(uid == args.cluster, "unexpected cluster")
        return uid

    def absent():
        cluster()
        check(not kube("get", "ns", ns, "--ignore-not-found", "-o", "name"), "namespace present")

    def binding():
        check(sha(plan) == args.plan, "wrong saved plan")
        validate_archive(plan)
        workflow = root / "workflow.json"
        check(workflow.read_bytes() == (HERE / "workflow.json").read_bytes().rstrip(b"\n"),
              "only the exported Provision VM starter is supported")
        data = json.loads(terraform("show", "-json", plan))
        check(review(data, ident, config) == ns, "scope mismatch")
        tags = (root / "images").read_text().splitlines()
        check(len(tags) == 2 and all(re.fullmatch(f"docker.io/library/cw-{part}-lab:run-{ident} sha256:[a-f0-9]{{64}}", tag)
                                    for part, tag in zip(("ansible", "vm"), tags)), "bad image pins")
        actual = subprocess.check_output(["docker", "exec", K3S, "ctr", "images", "list"],
                                         timeout=20, text=True)
        docker_uid = subprocess.check_output(["docker", "exec", K3S, "kubectl", "get", "ns",
                                              "kube-system", "-o", "jsonpath={.metadata.uid}"], timeout=20)
        check(docker_uid.decode() == args.cluster, "wrong image store")
        check(sorted(" ".join(line.split()[0:3:2]) for line in actual.splitlines() if ident in line) == tags,
              "missing or changed dev images")
        return dict(namespace=ns, cluster=cluster(), plan=sha(plan), workflow=sha(workflow), terraform=sha(tf),
                    images=tags, config=sha(config))

    def owned():
        cluster()
        state = json.loads(terraform("show", "-json"))["values"]["root_module"]["resources"]
        check(len(state) == 3 and {r["address"] for r in state} == ADDRESSES.keys(), "inspect incomplete state")
        for row in state:
            meta, = row["values"]["metadata"]
            name = ADDRESSES[row["address"]]
            if name == "namespace":
                obj = kube("get", "namespace", ns, "-o", "json")
            else:
                obj = kube("get", "pod" if name == "rehearsal" else "networkpolicy", name, "-n", ns, "-o", "json")
            live = json.loads(obj)["metadata"]
            check(live["uid"] == meta["uid"] and live["labels"]["crescendo-lab"] == ident, "owner changed")
        check(kube("get", "pods", "-n", ns, "-o", "name").splitlines() == [b"pod/rehearsal"],
              "unexpected workload")

    if args.action == "approve":
        absent()
        data = binding()
        sign(root, data, args.approval)
        print("Lab approval recorded", verify(root, data), ns, args.plan)
    elif args.action == "apply":
        absent()
        data = binding()
        absent()
        check(sha(plan) == args.plan, "plan replaced")
        print("Consuming one approval", claim(root, data), flush=True)
        print(terraform("apply", "-input=false", "-no-color", "-parallelism=1", plan).decode())
        owned()
    elif args.action == "clean":
        receipt = json.loads((root / "used").read_bytes())
        data = receipt["binding"]
        check(data["cluster"] == args.cluster and data["namespace"] == ns and data["plan"] == args.plan
              and data["config"] == sha(config) and data["terraform"] == sha(tf), "wrong cleanup target")
        owned()
        try:
            logs = kube("logs", "-n", ns, "rehearsal", "-c", "controller").decode().splitlines()
        except (subprocess.SubprocessError, UnicodeError):
            # A failed container must never block teardown of a verified lab.
            logs = []
        passed = logs == EXPECTED
        destroy = root / "cleanup.tfplan"
        terraform("plan", "-destroy", "-input=false", "-no-color", "-out=" + str(destroy))
        cleanup_sha = sha(destroy)
        validate_archive(destroy)
        review(json.loads(terraform("show", "-json", destroy)), ident, config, "delete")
        owned()
        check(sha(destroy) == cleanup_sha and sha(config) == data["config"], "cleanup inputs changed")
        print(terraform("apply", "-input=false", "-no-color", "-parallelism=1", destroy).decode())
        absent()
        check(not terraform("state", "list").strip(), "state not empty")
        print("Cleanup verified", ns, flush=True)
        check(passed, "guest did not pass all checks")
        # Report on authorization at consumption time, even after a long guest boot.
        kind = verify(root, data, now=receipt["consumed"])
        result = dict(format="crescendo.rehearsal.v1", workflow=data["workflow"], plan=data["plan"],
                      namespace=ns, approval=kind, created=3, updated=0, destroyed=3, identityMismatchRejected=True,
                      hostMismatchRejected=True, firstChanged=1, repeatChanged=0, cleanupVerified=True)
        with (root / "report.json").open("x") as f:
            print(json.dumps(result, indent=2), file=f)


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["approve", "apply", "clean"])
    parser.add_argument("--cluster", required=True)
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--terraform", required=True, type=Path)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--approval", choices=["test-signer", "reviewed-plan"], default="test-signer")
    try:
        run(parser.parse_args())
    except (ValueError, OSError, KeyError, subprocess.SubprocessError) as exc:
        sys.exit(f"Lab stopped. Inspect the saved state before retrying. {exc}")
