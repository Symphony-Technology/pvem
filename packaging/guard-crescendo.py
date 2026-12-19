"""Gate only the extracted Workspaces and VM chat payloads of pve-maint."""
from pathlib import Path
import sys

root = Path(sys.argv[1])
check = ["/usr/bin/python3", "-I", "-B", "/usr/lib/pvem-workspaces/pvem_features.py", "check"]
condition = "ConditionPathExists=/etc/pvem-crescendo/enabled"


def insert(path, anchor, addition, *, after=False):
    text = path.read_text()
    if text.count(anchor) != 1:
        raise SystemExit(f"Unexpected entry point in {path.name}")
    path.write_text(text.replace(anchor, anchor + addition if after else addition + anchor))


# The forced SSH bridge also dispatches through pvem-workspaces. Leave its
# command validation and the pairing console's TTY checks in place.
commands = root / "usr/bin"
insert(commands / "pvem-workspaces", "exec /usr/bin/python3 ", " ".join(check) + " || exit $?\n")
for name in ("pvem-workspaces-enroll", "pvem-workspaces-pair"):
    insert(commands / name, "sys.path.insert(",
           f"import subprocess\nif subprocess.call({check!r}):\n    raise SystemExit(1)\n")

for unit in (root / "usr/lib/systemd/system").glob("pvem-*"):
    text = unit.read_text()
    if condition not in text.splitlines():
        insert(unit, "[Unit]\n", condition + "\n", after=True)
    # Services that bypass the guarded CLI must check marker contents as well.
    if unit.suffix == ".service" and "ExecStart=/usr/bin/pvem-workspaces " not in text:
        command = "ExecCondition=" + " ".join(check)
        if command not in text.splitlines():
            insert(unit, "ExecStart=", command + "\n")
