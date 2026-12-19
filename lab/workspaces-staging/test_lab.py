"""No Docker or network access. Simulate uncertain launch and teardown."""
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab


class Ownership(unittest.TestCase):
    def setUp(self):
        self.lab = lab.Lab(Path("/nonexistent"))
        self.cid = "f"*64
        self.stopped = []
        self.found = 0
        self.meta = f"{self.cid} /{self.lab.name} {lab.IMAGE} {self.lab.owner}".encode()

    def docker(self, *args, **kwargs):
        if args[0] == "image":
            return (lab.IMAGE + " null").encode()
        if args[0] == "run":
            self.assertIn(lab.LABEL + "=" + self.lab.owner, args)
            self.assertIn("--rm", args)
            self.assertIn("--network=none", args)
            self.assertEqual(args[-1], str(lab.DURATION))
            raise subprocess.TimeoutExpired("docker run", 15)
        if args[0] == "ps" and "--no-trunc" in args:
            self.assertIn("name=^/" + self.lab.name + "$", args)
            self.assertIn("label=" + lab.LABEL + "=" + self.lab.owner, args)
            self.found += 1
            return b"" if self.found == 1 else self.cid.encode()
        if args[0] == "container":
            self.assertEqual(args[-1], self.cid)
            return self.meta
        if args[0] == "stop":
            self.stopped.append(args[-1])
            return self.cid.encode()
        self.assertEqual(args, ("ps", "-aq", "--filter", "id=" + self.cid))
        return b""

    @patch.object(lab.time, "sleep")
    @patch.object(lab.socket, "socket")
    @patch.object(lab.subprocess, "check_output", return_value=b"mlkem768x25519-sha256\n")
    @patch.object(lab, "payload", return_value=b"")
    def test_lost_reply_recovers_only_the_verified_instance(self, *_):
        with patch.object(self.lab, "run", self.docker), self.assertRaises(subprocess.TimeoutExpired):
            with self.lab.running():
                self.fail("cannot start relay after timeout")
        self.assertEqual(self.stopped, [self.cid])

    def test_docker_diagnostic_is_fixed(self):
        marker = b"synthetic-sentinel /arbitrary/path"
        for reason in (b"", b"LAB_CONFIG"):
            result = subprocess.CompletedProcess([], 19, stdout=marker, stderr=marker+b"\n"+reason)
            with patch.object(subprocess, "run", return_value=result), self.assertRaises(RuntimeError) as error:
                self.lab.run("exec", "setup", "synthetic-sentinel")
            self.assertEqual(str(error.exception), ("LAB_CONFIG" if reason else "LAB_SETUP") + " status=19")

    def test_no_stop_on_any_mismatch(self):
        actual = self.meta
        for field in (self.lab.name, self.lab.owner, self.cid, lab.IMAGE):
            self.meta = actual.replace(field.encode(), b"other")
            self.found = 1
            with patch.object(self.lab, "run", self.docker), self.assertRaises(RuntimeError):
                self.lab.cleanup()
        self.assertEqual(self.stopped, [])


if __name__ == "__main__":
    unittest.main()
