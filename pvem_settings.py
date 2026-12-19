"""Settings menu for the pvem shell (/settings).

Shows the effective maintenance configuration and the feature policy with each value's source,
and changes a value where the policy allows it. Locked or narrowed values are shown with the
reason and can't be changed here. Every write is validated, installed atomically with the file's
own permissions, and recorded in /var/log/pve-maint/policy.log, like `pvem policy edit`.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pvem_policy as policy   # noqa: E402

CONFIG_TEMPLATE = b"""\
# pve-maint configuration. See config.example.toml and `pve_maint.py config`.
# Top-level keys apply to everyone; [users.<name>] tables to one operator.
"""


@dataclass
class Row:
    group: str
    key: str
    value: object
    source: str
    kind: str                 # bool | int | str | list | choice | policy
    choices: tuple = ()
    lock: str = ""            # why this can't be changed here; "" = it can


def fmt(v) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, tuple)):
        return ", ".join(map(str, v)) or "(none)"
    return str(v)


def literal(v) -> str:
    """A TOML literal for a bool, int, string or list of strings."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (list, tuple)) and all(isinstance(x, str) for x in v):
        return json.dumps(list(v), ensure_ascii=False)
    raise policy.PolicyError(f"can't write {v!r}")


HEADER = re.compile(r"^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$")


def set_toml(text: str, key: str, value, table: str | None = None) -> str:
    """Set one key at the top level or in [table], keeping every other line and comment."""
    lines = text.splitlines()
    headers = [(i, HEADER.match(l).group(1)) for i, l in enumerate(lines) if HEADER.match(l)]
    if table is None:
        lo, hi = 0, headers[0][0] if headers else len(lines)
    else:
        found = [i for i, name in headers if name == table]
        if not found:
            lines += ["", f"[{table}]"]
            lo = hi = len(lines)
        else:
            lo = found[0] + 1
            hi = next((i for i, _ in headers if i > found[0]), len(lines))
    pattern = re.compile(rf"^\s*{re.escape(key)}\s*=")
    line = f"{key} = {literal(value)}"
    hits = [i for i in range(lo, hi) if pattern.match(lines[i])]
    if hits:
        lines[hits[0]] = line
    else:
        at = hi
        while at > lo and not lines[at - 1].strip():
            at -= 1
        lines.insert(at, line)
    new = "\n".join(lines) + "\n"
    parsed = tomllib.loads(new)
    got = parsed.get(key) if table is None else _table(parsed, table).get(key)
    if got != (list(value) if isinstance(value, tuple) else value):
        raise policy.PolicyError(f"{key} spans several lines in the file; change it with the editor instead")
    return new


def _table(parsed: dict, dotted: str) -> dict:
    for part in dotted.split("."):
        parsed = parsed.get(part, {})
    return parsed


def check_config(data: bytes, pm) -> str:
    """Validate a maintenance config file the way build_config reads it, but strictly: unknown
    keys and wrong types are errors, not warnings."""
    parsed = tomllib.loads(data.decode("utf-8"))

    def table(t: dict, where: str) -> None:
        for k, v in t.items():
            if k == "users" and where == "top":
                if not isinstance(v, dict) or not all(isinstance(u, dict) for u in v.values()):
                    raise policy.PolicyError("users must be [users.<name>] tables")
                for name, u in v.items():
                    table(u, f"users.{name}")
            elif k in pm.EXT_KEYS:
                if not isinstance(v, list) or not all(isinstance(e, dict) for e in v):
                    raise policy.PolicyError(f"{where}: {k} must be [[{k}]] tables")
            elif k not in pm.DEFAULTS:
                raise policy.PolicyError(f"{where}: unknown setting {k}")
            else:
                check_value(k, v, pm, where)

    table(parsed, "top")
    return ""


def check_value(k, v, pm, where="value"):
    d = pm.DEFAULTS[k]
    ok = (isinstance(v, bool) if isinstance(d, bool) else
          isinstance(v, int) and not isinstance(v, bool) if isinstance(d, int) else
          isinstance(v, list) and all(isinstance(x, str) for x in v) if isinstance(d, list) else
          isinstance(v, str))
    if not ok:
        raise policy.PolicyError(f"{where}: {k} must be {type(d).__name__}")
    if k in pm.CHOICES and v not in pm.CHOICES[k]:
        raise policy.PolicyError(f"{where}: {k} must be one of {', '.join(pm.CHOICES[k])}")
    if isinstance(v, int) and not isinstance(v, bool) and v < 0:
        raise policy.PolicyError(f"{where}: {k} can't be negative")


def parse_input(row: Row, text: str):
    text = text.strip()
    if row.kind == "bool":
        if text.lower() in ("true", "yes", "y", "on", "1"):
            return True
        if text.lower() in ("false", "no", "n", "off", "0"):
            return False
        raise policy.PolicyError("answer true or false")
    if row.kind == "int":
        if not re.fullmatch(r"\d{1,9}", text):
            raise policy.PolicyError("enter a whole number")
        return int(text)
    if row.kind == "list":
        return [x.strip() for x in text.split(",") if x.strip()]
    if row.kind == "choice":
        if text not in row.choices:
            raise policy.PolicyError(f"choose one of {', '.join(row.choices)}")
        return text
    if any(not c.isprintable() for c in text):
        raise policy.PolicyError("no control characters")
    return text


class Menu:
    """The settings menu. `ask` returns None on end of input."""

    def __init__(self, ask, user: str | None = None, run=subprocess.call, env=os.environ, out=print,
                 config: Path | None = None, ai_config: Path | None = None, log: Path | None = None,
                 cluster_lock=None, pm=None, root: bool | None = None):
        if pm is None:
            import pve_maint as pm
        self.pm, self.ask, self.run, self.env, self.out, self.log = pm, ask, run, env, out, log
        self.user = user or pm.resolve_user(None)
        self.config = config or pm.SYSTEM_CONFIG
        self.ai_config = ai_config or Path("/etc/pve/pve-maint-ai.toml")
        self.cluster_lock = cluster_lock
        self.root = os.geteuid() == 0 if root is None else root
        self.rows: list[Row] = []

    # --- reading ---------------------------------------------------------
    def load(self) -> list[Row]:
        rows, pm = [], self.pm
        try:
            cfg, sources, _ = pm.build_config(SimpleNamespace(user=self.user, config=str(self.config),
                                                              no_extensions=True))
        except (pm.Abort, OSError, tomllib.TOMLDecodeError) as e:
            self.out(f"  maintenance config unreadable: {e}")
            cfg, sources = dict(pm.DEFAULTS), {k: "default" for k in pm.DEFAULTS}
        for k, default in pm.DEFAULTS.items():
            kind = ("choice" if k in pm.CHOICES else "bool" if isinstance(default, bool) else
                    "int" if isinstance(default, int) else "list" if isinstance(default, list) else "str")
            rows.append(Row("Maintenance", k, cfg[k], sources[k], kind, tuple(pm.CHOICES.get(k, ()))))
        try:
            eff, ls = policy.load()
            perr = ""
        except policy.PolicyError as e:
            eff, ls, perr = None, [], str(e)
        try:
            ai_conf = tomllib.loads(self.ai_config.read_text()) if self.ai_config.is_file() else {}
        except (OSError, tomllib.TOMLDecodeError) as e:
            ai_conf, perr = {}, perr or f"{self.ai_config}: {e}"
        if eff is None:
            rows.append(Row("AI sandbox", "permission_mode", "?", "policy unreadable", "policy", lock=perr))
            rows.append(Row("AI sandbox", "tools", "?", "policy unreadable", "policy", lock=perr))
        else:
            e = eff[("ai_sandbox", "permission_mode")]
            configured = ai_conf.get("permission_mode")
            try:
                value, note = policy.choose(eff, "ai_sandbox", "permission_mode", configured=configured)
                source = str(self.ai_config) if configured == value else " < ".join(e.sources)
            except policy.PolicyError as err:
                value, note, source = "?", "", str(err)
            why = f" ({e.reason})" if e.reason else ""
            lock = (f"locked by policy{why}" if e.locked else
                    f"policy allows only {', '.join(e.allowed)}{why}; edit the policy to allow more"
                    if len(e.allowed) < 2 else "")
            rows.append(Row("AI sandbox", "permission_mode", value, source + (f"; {note}" if note else ""),
                            "choice", e.allowed, lock))
            t = eff[("ai_sandbox", "tools")]
            rows.append(Row("AI sandbox", "tools", t.value, " < ".join(t.sources), "policy",
                            lock="set in the policy: choose e to edit it"))
        self.policy_error = perr
        self.rows = rows
        return rows

    def render(self) -> None:
        self.out("Settings" + ("" if self.root else "  (read-only: changes need root, e.g. sudo pvem shell)"))
        group = None
        for i, r in enumerate(self.rows, 1):
            if r.group != group:
                group = r.group
                where = f"{self.config}, your profile [users.{self.user}]" if group == "Maintenance" else \
                    f"{self.ai_config} within pvem policy"
                self.out(f"\n{group}  ({where})")
            mark = "  [locked]" if r.lock else ""
            self.out(f"  {i:>2}  {r.key:<24} {fmt(r.value):<20} {r.source}{mark}")
            if r.lock:
                self.out(f"      {'':<24} {r.lock}")
        if self.policy_error:
            self.out(f"\nPolicy problem: {self.policy_error}")
        self.out("\n  p  show policy   e  edit cluster policy   n  edit node policy   c  edit config file   q  back")

    # --- changing --------------------------------------------------------
    def change(self, row: Row) -> None:
        if row.lock:
            self.out(f"{row.key} can't be changed here: {row.lock}")
            return
        if not self.root:
            self.out("Changes need root. Run the shell with sudo.")
            return
        hint = f" ({' | '.join(row.choices)})" if row.choices else " (comma-separated)" if row.kind == "list" else ""
        answer = self.ask(f"{row.key} = {fmt(row.value)}. New value{hint}, Enter to keep: ")
        if not answer or not answer.strip():
            self.out("Unchanged.")
            return
        try:
            value = parse_input(row, answer)
            if row.group == "AI sandbox":
                self.write(self.ai_config, row.key, value, None, cluster=True)
                return
            check_value(row.key, value, self.pm)
            scope = (self.ask(f"Save for [e]veryone (top of {self.config}) or [m]e only ([users.{self.user}])? ")
                     or "").strip().lower()
            if not scope.startswith(("e", "m")):
                self.out("Unchanged.")
                return
            if scope.startswith("m") and not re.fullmatch(r"[A-Za-z0-9_-]+", self.user):
                raise policy.PolicyError(f"edit the profile for {self.user!r} with c (config file) instead")
            self.write(self.config, row.key, value, None if scope.startswith("e") else f"users.{self.user}")
        except policy.PolicyError as e:
            self.out(f"Not changed: {e}")

    def write(self, path: Path, key: str, value, table: str | None, cluster: bool = False) -> None:
        if cluster and not path.is_file():
            raise policy.PolicyError(f"{path} doesn't exist yet; set up the sandbox first (pvem ai-setup)")
        original = policy.read_bytes(path)
        text = original.decode("utf-8") if original is not None else CONFIG_TEMPLATE.decode()
        new = set_toml(text, key, value, table).encode()
        if not cluster:
            check_config(new, self.pm)
        where = f"[{table}] in {path}" if table else str(path)
        ans = (self.ask(f"Set {key} = {literal(value)} in {where}? [y/N] ") or "").strip().lower()
        if not ans.startswith("y"):
            self.out("Unchanged.")
            return
        lock = self.cluster_lock if cluster else None
        if cluster and lock is None:
            lock = policy.cluster_lock_or_abort(f"changing {key} in {path}")
        mode = (path.stat().st_mode & 0o777) if original is not None else 0o644
        expected = hashlib.sha256(original).hexdigest() if original is not None else None
        from contextlib import nullcontext
        with (lock() if lock else nullcontext()):
            policy.install(path, new, expected, mode)
        policy.audit({"action": "config-set", "path": str(path), "key": key, "table": table or "",
                      "value": value, "old_sha256": expected, "new_sha256": hashlib.sha256(new).hexdigest()},
                     self.log)
        self.out(f"Saved {key} = {literal(value)} in {where}.")

    def edit_config(self) -> None:
        if not self.root:
            self.out("Changes need root. Run the shell with sudo.")
            return
        policy.edit_file(self.config, lambda data: check_config(data, self.pm), template=CONFIG_TEMPLATE,
                         label="config", ask=lambda p: self.ask(p) or "", run=self.run, env=self.env,
                         log=self.log, done="New runs use it.", prog="pvem settings")

    def edit_policy(self, node_layer: bool) -> None:
        policy.cmd_edit(node_layer, ask=lambda p: self.ask(p) or "", run=self.run, env=self.env,
                        log=self.log, cluster_lock=self.cluster_lock)

    def loop(self) -> int:
        while True:
            self.load()
            self.render()
            choice = self.ask("\nNumber to change, or p e n c q: ")
            if choice is None or choice.strip().lower() in ("q", "quit", "back", ""):
                return 0
            c = choice.strip().lower()
            if c == "p":
                policy.cmd_show(False)
            elif c in ("e", "n"):
                self.edit_policy(c == "n")
            elif c == "c":
                self.edit_config()
            elif c.isdigit() and 1 <= int(c) <= len(self.rows):
                self.change(self.rows[int(c) - 1])
            else:
                self.out("Pick a number from the list, or p, e, n, c, q.")
            self.out("")
