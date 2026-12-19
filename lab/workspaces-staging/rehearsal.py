"""Synthetic Mac client exercising OpenSSH, signatures and the foreground relay."""
import base64
import hashlib
import json
import os
import subprocess
import time
import uuid

from lab import check
from native_peer import console, encode


def fingerprint(data):
    return "SHA256:" + base64.b64encode(hashlib.sha256(data).digest()).decode().rstrip("=")


def verify(lab, scratch):
    print("Checking fresh signed invitation", flush=True)
    welcome = console(lab, "invite")
    bundle = welcome["bundle"]
    invites = bundle["invitations"]
    host = invites[0]["host"]
    check(fingerprint(base64.b64decode(host.split()[1])) == welcome["host_fingerprint"], "Host mismatch")
    check([i["grant"] for i in invites] == ["read", "session"], "Scope mismatch")
    paths, claims = [], []
    for inv in invites:
        check(inv["route"] == dict(kind="lan", provider="lab", host="127.0.0.1", port=lab.port)
              and inv["site"] == lab.name and inv["host"] == host, "Unexpected destination")
        path = scratch / inv["grant"]
        subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "synthetic", "-f", path],
                       env=lab.env, check=True, capture_output=True)
        paths.append(path)
        claims.append(dict(grant=inv["grant"], public=" ".join(path.with_suffix(".pub").read_text().split()[:2])))
    message = encode(dict(bundle, claims=claims))
    for path, claim in zip(paths, claims):
        claim["signature"] = subprocess.run(["/usr/bin/ssh-keygen", "-q", "-Y", "sign", "-f", path,
                                             "-n", "pvem-workspaces-bundle-v1"], env=lab.env, input=message,
                                            capture_output=True, check=True).stdout.decode()
    reply = dict(v=1, claims=claims)
    known = scratch / "known_hosts"
    known.write_text("cw-paired-host " + host + "\n")
    wrong = scratch / "changed"
    wrong.write_text("cw-paired-host " + claims[0]["public"] + "\n")

    def request(role, method, *, deny=False, pin=known, **args):
        inv = invites[role]
        req = dict(v=1, id=str(uuid.uuid4()), revision=inv["revision"], context=inv["context"], method=method)
        if method.startswith("session."):
            req["args"] = dict(issued_at=int(time.time()), **args)
        argv = ["/usr/bin/ssh","-F","/dev/null","-T","-oBatchMode=yes","-oConnectTimeout=8",
                "-oConnectionAttempts=1","-oHostKeyAlias=cw-paired-host","-oHostKeyAlgorithms=ssh-ed25519",
                "-oKexAlgorithms=mlkem768x25519-sha256","-oStrictHostKeyChecking=yes","-oVerifyHostKeyDNS=no",
                "-oUpdateHostKeys=no","-oUserKnownHostsFile=" + str(pin),"-oGlobalKnownHostsFile=none",
                "-oIdentitiesOnly=yes","-oIdentityAgent=none","-oPasswordAuthentication=no",
                "-oKbdInteractiveAuthentication=no","-oPreferredAuthentications=publickey",
                "-oForwardAgent=no","-oForwardX11=no","-oClearAllForwardings=yes","-oControlMaster=no",
                "-oControlPath=none","-oControlPersist=no","-i", paths[role], "-p", str(lab.port),
                "-l","pvem-bridge","--","127.0.0.1"]
        result = subprocess.run(argv, input=encode(req)+b"\n", env=lab.env, capture_output=True, timeout=15)
        if deny:
            check(result.returncode != 0 and not result.stdout, "Expected refusal " + method)
            return
        check(result.returncode == 0, "Failed SSH " + method + " exit " + str(result.returncode))
        check(len(result.stdout) <= 8192 and result.stdout.count(b"\n") == 1, "Framing")
        response = json.loads(result.stdout)
        check(set(response) == {"v","id","context","revision","result"}
              and all(response[k] == req[k] for k in response if k != "result"), "Envelope mismatch")
        return response["result"]

    request(0, "fleet.read", deny=True)
    try:
        console(lab, "approve", reply, fingerprint(b"incorrect comparison"))
    except RuntimeError:
        pass
    else:
        raise RuntimeError("Bad confirmation accepted")
    request(1, "session.list", deny=True)
    console(lab, "approve", reply, fingerprint(message))
    print("Signed read + session approved after separate comparison", flush=True)
    request(0, "fleet.read", pin=wrong, deny=True)
    check(request(0, "fleet.read")["visible_guests"] == 2, "Inventory")
    check(request(0, "fleet.capacity")["maxcpu"] == 8, "Capacity")
    request(1, "fleet.read", deny=True)
    request(0, "session.list", deny=True)
    check(request(1, "session.list") == {"sessions":[]}, "Unexpected session")
    print("Passed hybrid SSH, host pin, scope separation, inventory and capacity", flush=True)
    for provider in ("claude","codex"):
        start = request(1, "session.start", provider=provider, confirm=True)["session"]
        selection = {"session_id":start["session_id"]}
        active = request(1, "session.watch", **selection)
        check(active["session"]["state"] == "ready", "Guest not ready")
        lease = request(1, "session.claim", **selection)["lease"]
        request(1, "session.send", lease=lease, text="Synthetic rehearsal prompt", **selection)
        answer = request(1, "session.watch", **selection)["text"]
        check(answer.startswith("Staging lab response 1.") and "prompt" not in answer, "Synthetic reply")
        request(1, "session.release", lease=lease, **selection)
        check(request(1, "session.watch", **selection)["text"] == answer, "Lost conversation")
        lease = request(1, "session.claim", **selection)["lease"]
        end = request(1, "session.end", lease=lease, confirm=True, **selection)
        check(end["session"]["state"] == "ended", "No cleanup receipt")
        print("Passed synthetic lifecycle", provider, flush=True)
    console(lab, "revoke-session")
    request(1, "session.list", deny=True)
    request(0, "fleet.read")
    console(lab, "revoke-read")
    request(0, "fleet.read", deny=True)
    lab.status()
    print("Passed independent revocation", flush=True)
