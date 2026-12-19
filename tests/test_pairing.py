"""CW-02/03 offline enrollment, rotation and network tests."""
import contextlib
import io
import shutil
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from crescendo import context as ctx, pairing
from test_crescendo import SITE
import pair_device as mac


class Pairing(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(ctx, "BASE", self.root))
        self.enterContext(patch.object(mac, "BASE", self.root))
        self.enterContext(patch.object(mac, "KEYS", self.root / "keys"))

    @unittest.skipUnless(Path("/usr/sbin/sshd").is_file() and Path("/run/sshd").is_dir(),
                         "Debian OpenSSH server needed for Match validation")
    def test_quickstart_sshd_policy(self):
        guide = (Path(__file__).resolve().parents[1] / "docs/crescendo/quickstart.md").read_text()
        start = guide.index("Match User pvem-bridge")
        match = guide[start:guide.index("Match all", start) + len("Match all")]
        policy, key = self.root / "sshd_config", self.root / "host"
        policy.write_text(match + "\n")
        subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(key)], check=True)
        rules = subprocess.check_output(["/usr/sbin/sshd", "-T", "-f", str(policy), "-h", str(key),
                                         "-C", "user=pvem-bridge,host=lab,addr=127.0.0.1"], text=True)
        for required in ("disableforwarding yes", "permittty no", "permituserrc no",
                         "permituserenvironment no", "authenticationmethods publickey",
                         "authorizedkeysfile /etc/pvem-crescendo/authorized_keys"):
            self.assertIn(required, rules.splitlines())

    def test_CW03_saved_routes(self):
        for kind, provider in [("mesh","netbird"), ("lan","office"), ("vpn","wireguard"), ("cloud","aws")]:
            mac.save_network(kind, kind, provider, "Customer")
            route = dict(kind=kind, provider=provider, host="peer.example.test", port=22)
            self.assertEqual(mac.network(kind, route)["id"], kind)
            with self.assertRaises(ValueError):
                mac.network(kind, dict(route, provider="other"))
            with self.assertRaises(ValueError):
                mac.network(kind, dict(route, host="bad host"))
            with self.assertRaises(FileExistsError):
                mac.save_network(kind, kind, provider, "Overwrite")
        self.assertEqual(len(list((self.root / "Networks").glob("*.json"))), 4)

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH needed")
    def test_CW02_public_pairing(self):
        self.enterContext(patch.object(ctx, "protected_bytes", side_effect=lambda p, limit: p.read_bytes()))
        self.enterContext(patch.object(ctx, "protected", side_effect=lambda p:
            SITE if p.parent.name == "contexts" else ctx.decode(p.read_bytes())))
        host = self.root / "host"
        self.enterContext(patch.object(pairing, "HOST", host.with_suffix(".pub")))
        self.enterContext(patch.object(pairing.os, "geteuid", return_value=0))
        self.enterContext(patch.object(pairing.os, "isatty", return_value=True))
        def keygen(path):
            subprocess.run(["ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", str(path)], check=True)
        keygen(host)
        mac.save_network("saved", "mesh", "netbird", "Office")
        with contextlib.redirect_stdout(io.StringIO()) as out:
            pairing.manage("invite", "blog", "mac")
        inv = ctx.decode(out.getvalue().splitlines()[-1].encode())
        private = mac.KEYS / "mac" / "device"
        self.run_real = subprocess.run
        def synthetic(argv, **opts):
            if "-t" in argv:
                argv = argv + ["-N", ""]
            return self.run_real(argv, **opts)
        with patch("builtins.input", side_effect=[ctx.encode(inv).decode(), pairing.fingerprint(inv["host"])]), \
                patch.object(mac.subprocess, "run", side_effect=synthetic), contextlib.redirect_stdout(io.StringIO()) as out:
            mac.pair("saved")
        self.assertTrue(private.is_file())
        self.assertNotIn("PRIVATE KEY", out.getvalue())
        reply = ctx.decode(out.getvalue().splitlines()[-1].encode())
        self.assertEqual(set(reply), {"public", "signature"})
        with self.assertRaises(ValueError):
            pairing.verify(dict(inv, change="other"), reply)
        def approve():
            with patch("builtins.input", side_effect=[ctx.encode(reply).decode(), pairing.fingerprint(reply["public"])]):
                pairing.manage("approve", "blog", "mac")
        with patch.object(time, "time", return_value=inv["until"]), self.assertRaises(ValueError):
            approve()
        approve()
        self.assertEqual(pairing.current("blog", "mac", inv["revision"]), inv["nonce"])
        with self.assertRaises(FileNotFoundError):
            approve()
        bound, cmd = mac.connection("mac")
        self.assertEqual(bound, inv)
        config = self.run_real([cmd[0], "-G", *cmd[1:]], capture_output=True, text=True, check=True)
        self.assertIn("kexalgorithms mlkem768x25519-sha256\n", config.stdout)
        self.assertIn("hostkeyalias cw-paired-host", config.stdout)
        self.assertEqual([x for x in config.stdout.splitlines() if x.startswith("identityfile ")],
                         ["identityfile " + str(private)])
        mac.profile_path("saved").write_bytes(ctx.encode(dict(id="saved",kind="mesh",provider="netbird",name="new")))
        with self.assertRaises(ValueError):
            mac.connection("mac")
        pairing.manage("revoke", "blog", "mac")
        with self.assertRaises(ValueError):
            pairing.current("blog", "mac", inv["revision"])
