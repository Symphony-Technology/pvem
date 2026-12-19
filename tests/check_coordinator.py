"""Run only inside ansible/tests/loopback.sh --coordinator. Uses fixture keys and no external network."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import time
import uuid
from unittest.mock import patch

from crescendo import channel, context as ctx, coordinator, pairing, planner, runner
from test_crescendo import SITE


def main():
    here = Path.cwd()
    assert here == Path("/tmp/check") and os.geteuid() != 0
    assert len(Path("/proc/net/route").read_text().splitlines()) <= 1
    ctx.BASE = here
    planner.RELEASES = here / "releases.db"
    runner.BOOKS = here
    runner.ANSIBLE = shutil.which("ansible-playbook")
    os.environ["CREDENTIALS_DIRECTORY"] = str(here)
    os.link("client", "access")
    for name in ("release", "mac"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", name], check=True)
    signer = pairing.public(Path("release.pub").read_text())
    mac = pairing.public(Path("mac.pub").read_text())
    host = pairing.public(Path("known").read_text().split(" ", 1)[1])
    row = dict(SITE, controls={"terraform_signer": signer})
    revision = ctx.digest(row)
    Path("contexts").mkdir()
    Path("contexts/blog.json").write_bytes(ctx.encode(row))
    binding = "2"*32
    Path("authorized_keys").write_text(pairing.binding("blog", "view") + binding + '" ' + mac + " " + revision + "\n")
    identity = hashlib.sha256(b"1234567890abcdef1234567890abcdef\n").hexdigest()
    with patch.object(ctx, "protected_bytes", side_effect=lambda p, *args: p.read_bytes()), \
            patch.object(planner, "project_digest", return_value="b"*64):
        action = dict(mode="ansible", name="api-01", vmid=401, devices=["view"], host="127.0.0.1", port=2222,
                      user="observer", host_key=host, machine=identity, playbook=runner.playbook()[0])
        policy = dict(context="blog", revision=revision, devices=["view"], project="dev", pool="infra",
                      commit="a"*40, ids=[401], files="b"*64, serial=1, endpoint="https://lab.invalid:8006/",
                      expires=int(time.time())+600, automation=action)
        plan = "d"*64
        def query(method):
            args = dict(project=ctx.digest(policy))
            if method == "automation.check":
                args["plan"] = plan
            req = dict(v=1, context="blog", revision=revision, method=method, id=str(uuid.uuid4()), args=args)
            return channel.dispatch("planner", "pvem-bridge", dict(key="blog", device="view",
                                    enrollment=binding, request=req))
        for serial, expected in [(1, "ready"), (2, "failed"), (3, "failed")]:
            if serial == 2:
                action["machine"] = "0"*64
            if serial == 3:
                action.update(machine=identity, host_key=mac)
            policy["serial"] = serial
            data = ctx.encode(policy)
            Path("terraform.json").write_bytes(data)
            Path("terraform.json.sig").write_bytes(subprocess.check_output(
                ["ssh-keygen","-Y","sign","-q","-f","release","-n",planner.RELEASE_NS], input=data))
            coordinator.record("blog", "view", binding, policy, plan, [dict(name="api-01",vmid=401,action="no-op")])
            def local(role, msg):
                return {"result":channel.dispatch(role, "pvem-planner", msg)}
            with patch.object(channel, "call", side_effect=local) as launches:
                assert query("automation.status")["stage"] == "available"
                result = query("automation.check")
                assert result["stage"] == expected, result["stage"]
                assert query("automation.check") == query("automation.status") == result
                assert launches.call_count == 1
                assert identity not in str(result) and host not in str(result)
                print("PASS coordinator, signed release", serial, expected, "one dispatch across retries")


if __name__ == "__main__":
    main()
