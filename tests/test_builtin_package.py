"""Offline payload rehearsal. Never install a package or run a maintainer hook."""
import ast
import configparser
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
LAUNCHER = "/usr/lib/pvem-workspaces/pvem_features.py"
CHECK = ["/usr/bin/python3", "-I", "-B", LAUNCHER, "check"]
MARKER = "ConditionPathExists=/etc/pvem-crescendo/enabled"

# Model only the data/control boundary used by the three builders. Keep each
# archive as a temporary directory so this also runs without Debian tools.
DPKG = '''#!/usr/bin/env python3
from pathlib import Path
import shutil, sys
args = sys.argv[1:]
if args[:2] == ["--root-owner-group", "--build"]:
    src, dst = map(Path, args[2:])
    control = dict(line.split(": ", 1) for line in (src/"DEBIAN/control").read_text().splitlines()
                   if line and not line.startswith(" "))
    if dst.is_dir():
        dst /= "{Package}_{Version}_{Architecture}.deb".format(**control)
    shutil.copytree(src, dst, symlinks=True)
elif args[0] == "--extract":
    # These modules and units belong only to the combined pve-maint package.
    for path in Path(args[1]).rglob("*"):
        if path.name.startswith(("pvem-logs", "pvem-local")) or path.name in {
            "log_access.py", "log_events.py", "site_discovery.py", "site_operator.py", "local_snapshot.py", "local_export.py",
            "core_pair.py", "core_transport.py", "core-pairing.md"
        }:
            sys.exit("Unexpected built-in file in preview package: " + path.name)
    shutil.copytree(*args[1:], dirs_exist_ok=True, ignore=shutil.ignore_patterns("DEBIAN"))
else:
    sys.exit("Unexpected dpkg-deb invocation")
'''


class BuiltinPackage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.base = Path(tmp.name).resolve()
        (cls.base / "python3").symlink_to(sys.executable)
        tools = {
            "dpkg-deb": DPKG,
            "sha256sum": '#!/bin/sh\ntest -d "$1/DEBIAN"\n',
            # BSD install lacks GNU install -D.
            "install": '''#!/bin/sh
set -eu
if [ "$1" = -D ]; then mkdir -p "$(dirname "$5")"; shift; fi
exec /usr/bin/install "$@"
''',
        }
        for name, script in tools.items():
            path = cls.base / name
            path.write_text(script)
            path.chmod(0o755)
        cls.env = dict(PATH=f"{cls.base}:/usr/bin:/bin:/usr/sbin:/sbin", HOME=str(cls.base),
                       TMPDIR=str(cls.base), PYTHONDONTWRITEBYTECODE="1")
        out = cls.base / "result"
        subprocess.run(["/bin/bash", ROOT / "packaging/build-deb.sh", out], cwd=cls.base,
                       env=cls.env, check=True, timeout=60, umask=0o077, stdout=subprocess.DEVNULL)
        cls.root, = out.iterdir()
        cls.bin = cls.root / "usr/bin"
        cls.lib = cls.root / "usr/lib"
        cls.control = cls.root / "DEBIAN"

    def test_mcp_package(self):
        self.assertEqual((self.lib / "pve-maint/pvem_mcp.py").read_bytes(), (ROOT / "pvem_mcp.py").read_bytes())
        self.assertEqual((self.root / "usr/share/doc/pve-maint/MCP.md").read_bytes(), (ROOT / "MCP.md").read_bytes())
        self.assertIn('sections|mcp)', (self.root / "usr/sbin/pvem").read_text())
        self.assertNotIn("mcp serve", (self.control / "postinst").read_text())

    def test_single_package(self):
        control = (self.control / "control").read_text()
        self.assertIn("Package: pve-maint\n", control)
        self.assertIn("Version: 2.19.0\n", control)
        self.assertIn("Conflicts: pvem-workspaces, pvem-vm-chat\n", control)
        self.assertNotIn("Replaces:", control)
        self.assertIn("openssh-server", control)
        self.assertIn("/usr/lib/pve-maint/pvem_exchange.py setup", (self.control / "postinst").read_text())
        self.assertEqual(list(self.root.rglob("*.deb")), [])
        self.assertEqual({p.name for p in self.control.iterdir()},
                         {"control", "conffiles", "md5sums", "postinst", "prerm"})
        for path in [self.root, *(p for p in self.root.rglob("*") if p.is_dir())]:
            self.assertEqual(path.stat().st_mode & 0o777, 0o755, path)
        for path in ("pve-maint/pvem_update.py", "pve-maint/bootstrap.py", "pvem-workspaces/ssh-bridge",
                     "pvem-vm-chat/crescendo/vm_chat_site.py", "pvem-workspaces/crescendo/direct_pair.py"):
            self.assertTrue((self.lib / path).is_file(), path)
        for name in ("pvem_features.py", "crescendo/feature.py", "crescendo/site_discovery.py",
                     "crescendo/core_pair.py", "crescendo/core_transport.py",
                     "crescendo/site_setup.py", "crescendo/site_ssh.py", "crescendo/log_access.py",
                     "crescendo/log_events.py", "crescendo/local_snapshot.py", "crescendo/local_export.py"):
            self.assertEqual((self.lib / "pvem-workspaces" / name).read_bytes(), (ROOT / name).read_bytes())
        for guide in ("built-in.md", "agent-logs.md", "core-pairing.md"):
            self.assertEqual((self.root / "usr/share/doc/pve-maint" / guide).read_bytes(),
                             (ROOT / "docs/crescendo" / guide).read_bytes())
        self.assertEqual(list((self.root / "etc/pvem-crescendo").rglob("*.*")), [])
        self.assertFalse((self.root / "etc/pvem-crescendo/enabled").exists())

    def test_core_pairing_installs_offline(self):
        # Only import the extracted payload. No source tree on sys.path,
        # no private identity, no pairing prompt and no network.
        library = self.lib / "pvem-workspaces"
        program = """
import sys
def offline(event, args):
    if event.startswith("socket."):
        raise AssertionError(event)
sys.addaudithook(offline)
sys.path.insert(0, sys.argv[1])
from crescendo import core_pair, core_transport, feature
assert callable(core_pair.run) and callable(core_transport.Client)
assert feature._parse(("pair",)) == ("pair", ())
for suffix in ((), ("start",), ("status",), ("sync",), ("revoke",)):
    try:
        feature._parse(("pair", "core", *suffix))
    except feature.Refused:
        continue
    raise AssertionError("Unexpected pairing subcommand")
"""
        subprocess.run([sys.executable, "-I", "-B", "-c", program, str(library)],
                       env=self.env, cwd=self.base, stdin=subprocess.DEVNULL, check=True, timeout=10)
        for name in ("core", "core-pairing"):
            self.assertFalse((self.root / "etc/pvem-crescendo" / name).exists())
        for hook in ("postinst", "prerm"):
            text = (self.control / hook).read_text()
            self.assertNotIn("pvem pair", text)
            self.assertNotIn("core_pair", text)

    def test_maintenance_payload(self):
        self.assertFalse((self.root / "etc/pve-maint/maintenance.yml").exists())
        library = self.lib / "pve-maint"
        example = self.root / "usr/share/pve-maint/maintenance.example.yml"
        self.assertEqual(example.read_bytes(), (ROOT / "maintenance.example.yml").read_bytes())
        program = """
import sys
from pathlib import Path
def offline(event, args):
    if event.startswith(("socket.", "subprocess.")):
        raise AssertionError(event)
sys.addaudithook(offline)
sys.path.insert(0, sys.argv[1])
import pvem_maintenance as gates, pvem_maintenance_review as review
assert callable(review.review) and callable(review.preflight)
assert len(gates.parse(Path(sys.argv[2]).read_bytes())) == 5
"""
        subprocess.run([sys.executable, "-I", "-B", "-c", program, str(library), str(example)],
                       env=self.env, cwd=self.base, stdin=subprocess.DEVNULL, check=True, timeout=10)

    def test_console_provisioning_payload(self):
        for dest, src in (
            ("lib/pve-maint/pvem_artifacts.py", "pvem_artifacts.py"),
            ("lib/pve-maint/pvem_drafts.py", "pvem_drafts.py"),
            ("lib/pve-maint/pvem_provision.py", "pvem_provision.py"),
            ("lib/pvem-workspaces/crescendo/provision_job.py", "crescendo/provision_job.py"),
            ("lib/pvem-workspaces/ansible/guest-configure.yml", "ansible/guest-configure.yml"),
            ("share/doc/pve-maint/ARTIFACTS.md", "docs/ARTIFACTS.md"),
            ("share/doc/pve-maint/PROVISION.md", "docs/PROVISION.md"),
            ("share/doc/pve-maint/CHANGELOG.md", "CHANGELOG.md"),
            ("share/doc/pve-maint/UPDATE.md", "UPDATE.md"),
        ):
            self.assertEqual((self.root / "usr" / dest).read_bytes(), (ROOT / src).read_bytes())
        module = self.root / "usr/share/pve-maint/terraform/proxmox-vms"
        self.assertEqual({f.name for f in module.iterdir()}, {"main.tf", ".terraform.lock.hcl", "terraform.tfvars.example"})
        for f in module.iterdir():
            self.assertEqual(f.read_bytes(), (ROOT / "terraform/proxmox-vms" / f.name).read_bytes())
        self.assertNotIn("provision", (self.control / "postinst").read_text())
        self.assertFalse((self.root / "etc/pve-maint/provision").exists())

    def test_wrappers(self):
        # Substitute a recorder for the installed interpreter and Make. No real
        # command reaches the host or the installed feature state.
        recorder = self.base / "recorder"
        recorder.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\nif [ "$4" = check ]; then exit 9; fi\n')
        recorder.chmod(0o755)
        (self.base / "make").symlink_to(recorder)

        def run(path, *args, expected=0):
            text = path.read_text().replace("/usr/bin/python3", f'"{recorder}"')
            text = text.replace("/usr/share/doc/pve-maint/", f'"{self.root}"/usr/share/doc/pve-maint/')
            proc = subprocess.run(["/bin/sh", "-c", text, "pvem", *args], env=self.env, cwd=self.base,
                                  stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=5)
            self.assertEqual(proc.returncode, expected, proc.stderr)
            return proc.stdout.splitlines()

        wrapper = self.root / "usr/sbin/pvem"
        for name in ("ai", "herdr"):
            for args in ([], ["both", "--project", "demo"], ["TOOL=codex", "NODE=prod"]):
                self.assertEqual(run(wrapper, name, *args),
                                 ["-I", "-B", "/usr/lib/pve-maint/pvem_herdr_ui.py", *args])
        self.assertEqual(run(wrapper, "help", "herdr"), (ROOT / "docs/HERDR.md").read_text().splitlines())
        self.assertFalse((self.lib / "pve-maint/pvem-herdr-pane").exists())
        for guest in ("pvem-herdr", "pvem-herdr-prepare", "pvem-herdr-provider"):
            self.assertEqual((self.root/"usr/share/pve-maint/ai/vm"/guest).read_bytes(), (ROOT/"ai/vm"/guest).read_bytes())
        self.assertEqual(run(wrapper, "ai-exchange", "list"),
                         ["-I", "-B", "/usr/lib/pve-maint/pvem_exchange.py", "list"])
        self.assertEqual(run(wrapper, "help", "ai-exchange"), (ROOT / "docs/EXCHANGE.md").read_text().splitlines())
        self.assertEqual(run(wrapper, "ai-herdr", "codex", "sample", "a"*32),
                         ["-I", "-B", "/usr/lib/pve-maint/pvem_ai.py", "session", "codex", "--herdr", "sample", "a"*32])
        for module in ("pvem_exchange.py", "pvem_image_worker.py", "pvem_herdr.py", "pvem_herdr_ui.py"):
            self.assertEqual((self.lib/"pve-maint"/module).read_bytes(), (ROOT/module).read_bytes())
        for args in ([], ["claude", "--dry-run"], ["codex", "--node", "prod", "--apply"],
                     ["TOOL=claude", "-y"], ["TOOL=codex", "NODE=dev", "APPLY=0"]):
            self.assertEqual(run(wrapper, "ai-login", *args),
                             ["-I", "-B", "/usr/lib/pve-maint/pvem_ai.py", "login", *args])
        for command in ("features", "enable", "disable", "setup", "connections", "pair", "crescendo"):
            args = [command, "two words", "$HOME", "*", "--follow"]
            self.assertEqual(run(wrapper, *args), ["-I", "-B", LAUNCHER, *args])
        self.assertEqual(run(wrapper, "provision", "plan"),
                         ["-I", "-B", "/usr/lib/pve-maint/pvem_provision.py", "plan"])
        self.assertEqual(run(wrapper, "help", "provision", "stage"), (ROOT / "docs/ARTIFACTS.md").read_text().splitlines())
        self.assertEqual(run(wrapper, "help", "provision"), (ROOT / "docs/PROVISION.md").read_text().splitlines())
        self.assertEqual(run(wrapper, "help", "maintenance"), (ROOT / "docs/MAINTENANCE.md").read_text().splitlines())
        self.assertEqual(run(wrapper, "help", "maintenance", "review"),
                         (ROOT / "docs/MAINTENANCE-REVIEW.md").read_text().splitlines())
        self.assertEqual(run(wrapper, "maintenance-check"),
                         ["-I", "-B", "/usr/lib/pve-maint/pve_maint.py", "maintenance-check"])
        self.assertEqual(run(wrapper, "update")[-1], "update")
        self.assertEqual(run(wrapper, "dashboard")[-1], "dashboard")
        help_text = "\n".join(run(wrapper, "help"))
        self.assertIn("pvem setup crescendo", help_text)
        self.assertIn("Configure the worker and grant lifetime", help_text)
        self.assertIn("pvem help crescendo core", help_text)
        self.assertEqual(run(wrapper, "help", "crescendo", "core"),
                         (ROOT / "docs/crescendo/core-pairing.md").read_text().splitlines())
        self.assertNotIn("pvem pair core", help_text)
        self.assertIn("Open guided pairing", help_text)
        for args in (["pair"], ["pair", "--netbird"], ["pair", "revoke", "inventory", "mac-read"]):
            self.assertEqual(run(wrapper, *args), ["-I", "-B", LAUNCHER, *args])
        self.assertEqual(run(wrapper, "help", "setup", "crescendo"),
                         (ROOT / "docs/crescendo/built-in.md").read_text().splitlines())
        self.assertEqual(run(wrapper, "help", "crescendo", "logs"),
                         (ROOT / "docs/crescendo/agent-logs.md").read_text().splitlines())
        for action in ("enable", "disable", "status", "--follow"):
            args = ["crescendo", "logs", action]
            self.assertEqual(run(wrapper, *args), ["-I", "-B", LAUNCHER, *args])
            self.assertIn("pvem crescendo logs " + ("[--follow]" if action == "--follow" else action), help_text)
        for role in ("reader", "logs", "local"):
            self.assertEqual(run(self.bin / "pvem-workspaces", "serve", role, expected=9), CHECK[1:])
        for name in ("pvem-workspaces-pair", "pvem-workspaces-enroll"):
            tree = ast.parse((self.bin / name).read_text())
            check, = [node for node in tree.body if isinstance(node, ast.If)
                      and isinstance(node.test, ast.Call) and ast.unparse(node.test.func) == "subprocess.call"]
            self.assertEqual(ast.literal_eval(check.test.args[0]), CHECK)
            self.assertIsInstance(check.body[0], ast.Raise)
            self.assertLess(check.lineno, next(node.lineno for node in tree.body
                                                if isinstance(node, ast.ImportFrom) and node.module.startswith("crescendo.")))

    def test_units_and_hooks(self):
        units = self.lib / "systemd/system"
        post = (self.control / "postinst").read_text()
        pre = (self.control / "prerm").read_text()
        for script in [self.control / "postinst", self.control / "prerm", self.root / "usr/sbin/pvem"]:
            subprocess.run(["/bin/sh", "-n", script], check=True)
        self.assertIn("systemd-sysusers ", post)
        hook = "/usr/bin/python3 -I -B /usr/lib/pvem-workspaces/crescendo/site_operator.py"
        self.assertEqual(post.count(hook), 1)
        self.assertLess(post.index(hook), post.index("systemd-sysusers "))
        self.assertEqual((self.lib / "pvem-workspaces/crescendo/site_operator.py").read_bytes(),
                         (ROOT / "crescendo/site_operator.py").read_bytes())
        for package in ("pvem-workspaces", "pvem-vm-chat", "pve-maint"):
            self.assertEqual((self.lib / package / "crescendo/context.py").read_bytes(),
                             (ROOT / "crescendo/context.py").read_bytes())
        self.assertNotIn("pvem-cw-operator", pre)
        self.assertFalse(list(self.root.rglob("*sudoers*")))
        for name in ("pvem-workspaces.conf", "pvem-vm-chat.conf", "pvem-logs.conf"):
            self.assertIn(name, post)
            self.assertTrue((self.lib / "sysusers.d" / name).is_file())
        self.assertEqual([line.strip() for line in post.splitlines() if line.strip().startswith("systemctl ")],
                         ["systemctl daemon-reload || true"])
        self.assertNotIn("/etc/ssh/", post + pre)
        self.assertIn("disable --now pvem-crescendo-ssh.service", pre)
        self.assertIn("rm -f -- /etc/pvem-crescendo/enabled", pre)
        self.assertFalse(list(units.glob("*.wants/*")))
        self.assertTrue((units / "pvem-crescendo-ssh.service").is_file())
        for unit in units.iterdir():
            text = unit.read_text()
            self.assertNotIn("pvem-cw-operator", text)
            if unit.name.startswith("pve-maint"):
                self.assertNotIn(MARKER, text)
                continue
            self.assertEqual(text.splitlines().count(MARKER), 1, unit)
            if unit.suffix == ".socket":
                self.assertIn(unit.name, pre)
            if unit.suffix == ".service" and "ExecStart=/usr/bin/pvem-workspaces " not in text:
                self.assertIn("ExecCondition=" + " ".join(CHECK), text)

    def test_pvem_on_regular_user_path(self):
        entry = self.bin / "pvem"
        self.assertEqual(str(entry.readlink()), "../sbin/pvem")
        self.assertTrue(entry.samefile(self.root / "usr/sbin/pvem"))
        self.assertTrue(os.access(entry, os.X_OK))

    def test_dedicated_ssh_orders_after_optional_cluster_with_bounded_retries(self):
        path = self.lib / "systemd/system/pvem-crescendo-ssh.service"
        config = configparser.ConfigParser(interpolation=None, strict=False)
        config.read(path)
        unit = config["Unit"]
        self.assertIn("pve-cluster.service", unit["After"].split())
        self.assertEqual(unit["Wants"], "network-online.target")
        self.assertNotIn("Requires", unit)
        self.assertEqual(unit["StartLimitIntervalSec"], "120s")
        self.assertEqual(unit["StartLimitBurst"], "3")
        self.assertIn("ConditionPathExists=/etc/pvem-crescendo/sshd_config", path.read_text().splitlines())
        service = config["Service"]
        self.assertEqual(service["Restart"], "on-failure")
        self.assertEqual(service["RestartSec"], "15s")
        self.assertEqual(service["ExecCondition"], " ".join(CHECK))
        self.assertEqual(service["ExecStartPre"], "/usr/bin/python3 -I -B /usr/lib/pvem-workspaces/crescendo/site_ssh.py")

    def test_local_reader_is_separate_from_https_and_exporter(self):
        units = self.lib / "systemd/system"

        def unit(suffix):
            config = configparser.ConfigParser(interpolation=None)
            config.read_string((units / ("pvem-local" + suffix)).read_text())
            self.assertEqual(config["Unit"]["ConditionPathIsSymbolicLink"], "!/etc/pvem-crescendo/enabled")
            return config

        socket = unit(".socket")["Socket"]
        self.assertEqual(socket["ListenStream"], "/run/pvem-local.sock")
        self.assertEqual(socket["SocketUser"], "pvem-bridge")
        self.assertEqual(socket["SocketMode"], "0600")
        self.assertEqual(socket["Accept"], "yes")
        self.assertNotIn("service", socket)
        reader = unit("@.service")["Service"]
        for key, value in {
            "User": "pvem-reader", "Group": "pvem-reader", "StandardInput": "socket",
            "ExecStart": "/usr/bin/pvem-workspaces serve local", "PrivateNetwork": "yes",
            "RestrictAddressFamilies": "AF_UNIX", "CapabilityBoundingSet": "", "ProtectSystem": "strict",
        }.items():
            self.assertEqual(reader[key], value, key)
        for name in ("pvem-local.socket", "pvem-local@.service"):
            self.assertNotIn("pvem-local-export", (units / name).read_text())
        self.assertIn("-/etc/pvem-crescendo/reader.token", reader["InaccessiblePaths"].split())
        https = (units / "pvem-reader@.service").read_text()
        self.assertIn("LoadCredential=api-token:/etc/pvem-crescendo/reader.token", https)
        self.assertIn("ExecStart=/usr/bin/pvem-workspaces serve reader", https)
        exporter = unit("-export.service")["Service"]
        for key, value in {
            "Type": "oneshot", "User": "root", "Group": "root", "SupplementaryGroups": "pvem-reader",
            "StandardInput": "null",
            "ExecStart": "/usr/bin/python3 -I -B /usr/lib/pvem-workspaces/crescendo/local_export.py",
            "ExecCondition": " ".join(CHECK), "RuntimeDirectory": "pvem-local",
            "RuntimeDirectoryMode": "0711", "RuntimeDirectoryPreserve": "yes",
            "ProtectSystem": "strict", "ReadWritePaths": "/run/pvem-local",
            "DevicePolicy": "closed", "IPAddressDeny": "any", "RestrictAddressFamilies": "AF_UNIX",
            "NoNewPrivileges": "yes", "CapabilityBoundingSet": "CAP_DAC_READ_SEARCH",
        }.items():
            self.assertEqual(exporter[key], value, key)
        for service in (reader, exporter):
            self.assertFalse(any("credential" in key for key in service))
        timer = unit("-export.timer")["Timer"]
        self.assertEqual(timer["Unit"], "pvem-local-export.service")
        self.assertEqual(timer["OnUnitActiveSec"], "30s")
        self.assertNotIn("pvem-local", (self.control / "postinst").read_text())
        pre = (self.control / "prerm").read_text()
        self.assertIn("disable --now pvem-local.socket pvem-local-export.timer", pre)
        self.assertIn("stop 'pvem-local@*.service' pvem-local-export.service", pre)
        self.assertIn("clean --what=runtime pvem-local-export.service", pre)

    def test_logs_are_separately_authorized_and_isolated(self):
        units = self.lib / "systemd/system"
        for name in ("pvem-logs.socket", "pvem-logs@.service"):
            text = (units / name).read_text()
            header = text.split("\n\n")[0].splitlines()
            for marker in ("enabled", "log-access.json"):
                self.assertIn(f"ConditionPathExists=/etc/pvem-crescendo/{marker}", header)
                self.assertIn(f"ConditionPathIsSymbolicLink=!/etc/pvem-crescendo/{marker}", header)
        config = configparser.ConfigParser(interpolation=None, strict=False)
        config.read([units / "pvem-logs.socket", units / "pvem-logs@.service"])
        socket = config["Socket"]
        self.assertEqual(socket["ListenStream"], "/run/pvem-logs.sock")
        self.assertEqual(socket["SocketUser"], "pvem-bridge")
        self.assertEqual(socket["SocketMode"], "0600")
        self.assertEqual(socket["Accept"], "yes")
        service = config["Service"]
        for key, value in {
            "User": "pvem-logs", "Group": "pvem-logs", "SupplementaryGroups": "systemd-journal",
            "ExecStart": "/usr/bin/pvem-workspaces serve logs", "StandardInput": "socket",
            "StandardOutput": "null", "StandardError": "null", "PrivateNetwork": "yes",
            "RestrictAddressFamilies": "AF_UNIX", "CapabilityBoundingSet": "", "LimitCORE": "0",
            "NoNewPrivileges": "yes", "ProtectSystem": "strict",
        }.items():
            self.assertEqual(service[key], value, key)
        self.assertFalse(any("credential" in key for key in service))
        self.assertIn("-/etc/pvem-crescendo/reader.token", service["InaccessiblePaths"].split())
        self.assertEqual([u.name for u in units.iterdir() if "systemd-journal" in u.read_text()],
                         ["pvem-logs@.service"])
        users = self.lib / "sysusers.d"
        self.assertRegex((users / "pvem-logs.conf").read_text(),
                         r'(?m)^u pvem-logs - "[^"]+" /nonexistent /usr/sbin/nologin$')
        for path in users.iterdir():
            self.assertNotIn("systemd-journal", path.read_text())
        self.assertNotIn("pvem-logs.socket", (self.control / "postinst").read_text())
        pre = (self.control / "prerm").read_text()
        statements = [line.strip() for line in pre.splitlines() if line and not line.lstrip().startswith("#")]
        self.assertEqual(statements[1:6], [
            'if [ "$1" = remove ] || [ "$1" = purge ]; then',
            "if [ -d /etc/pvem-crescendo ] && [ ! -L /etc/pvem-crescendo ]; then",
            "rm -f -- /etc/pvem-crescendo/enabled",
            "rm -f -- /etc/pvem-crescendo/log-access.json",
            "fi",
        ])
        self.assertEqual(pre.count("log-access.json"), 1)
        self.assertIn("disable --now pvem-logs.socket", pre)
        self.assertIn("'pvem-logs@*.service'", pre)
