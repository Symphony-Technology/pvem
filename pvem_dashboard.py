"""PVEM terminal dashboard. Drawing and refreshing never execute maintenance targets."""
from __future__ import annotations

import curses
import json
import math
import os
import runpy
import subprocess
import sys
import textwrap
import time
import uuid
from dataclasses import dataclass

import pve_maint as pm
import pvem_ai as ai
import pvem_cli as cli
import pvem_ops as ops

REFRESH = 5
TABS = ("Overview", "Commands", "MCP tools", "Guides", "AI hosts")
# Overview shortcuts open a group, never an operation.
SHORTCUTS = {
    "e": (1, "Agent"), "t": (1, "Rollouts"),
    "g": (1, "Guests"), "u": (1, "Updates"),
    "s": (1, "Security"), "a": (1, "AI sandbox"),
    "m": (2, "Metrics"), "i": (2, "Incidents"),
    "b": (2, "Backups"), "p": (2, "VMs"),
}
BOLD = curses.A_BOLD
DIM = curses.A_DIM


def clean(value):
    return "".join(c if c.isprintable() else " " for c in str(value))


def age_label(seconds):
    if not math.isfinite(seconds) or seconds < -5:
        return "unknown"
    for size, unit in ((86400, "d"), (3600, "h"), (60, "m"), (1, "s")):
        if seconds >= size:
            return f"{int(seconds // size)}{unit}"
    return "0s"


@dataclass
class Node:
    name: str
    online: bool | None
    data: dict
    state: str = ""

    def __post_init__(self):
        d = self.data
        try:
            self.age = pm.age_seconds(d.get("ts"))
        except OverflowError:
            self.age = math.inf
        self.checks = d.get("checks", {})
        if not isinstance(self.checks, dict) or not all(isinstance(c, dict) for c in self.checks.values()):
            self.checks = {}
            d = self.data = {"error": "Invalid check data"}
        errors = d.get("errors") or []
        self.problems = list(errors) if isinstance(errors, list) else [str(errors)]
        setup = d.get("ai_setup")
        if isinstance(setup, dict) and setup.get("state") in ("failed", "blocked"):
            self.problems.append("AI setup " + str(setup.get("note", setup["state"])))
        self.failed = [k for k, v in self.checks.items() if v.get("ok") is not True]
        self.signed = d.get("signed_manifest") is True
        self.heartbeat = age_label(self.age)
        self.current = False
        if self.online is False:
            self.health = "OFFLINE"
        elif not d:
            self.health = "MISSING"
        elif d.get("error") or d.get("node") != self.name or self.heartbeat == "unknown":
            self.health = "INVALID"
        elif d.get("simulated"):
            self.health = "SIMULATED"
        elif self.age >= pm.HEARTBEAT_STALE:
            self.health = "STALE"
        else:
            self.current = True
            self.health = "ALERT" if self.failed or self.problems or self.state == "failed" else "LIVE"
        self.activity = d.get("busy") or self.state or d.get("rollout_state") or ("idle" if self.current else "-")

    def columns(self):
        checks = f"{len(self.checks) - len(self.failed)}/{len(self.checks)}" if self.checks else "-"
        signed = ("yes" if self.signed else "no") if "signed_manifest" in self.data else "-"
        return (self.name, self.health, self.heartbeat, checks, signed,
                self.data.get("agent_version", "-"), self.activity, self.data.get("kernel", "-"))

    def details(self):
        yield "bad" if not self.current else "title", (
            f"{self.name}   {self.health}   {self.data.get('kernel', '')}   {self.activity}")
        if not self.current:
            yield "warn", self.data.get("error", "No current heartbeat. Results below are historical.")
        elif not self.signed:
            yield "warn", "Signed manifest verification unconfirmed"
        for problem in self.problems:
            yield "bad", str(problem)
        for key in sorted(self.checks, key=lambda k: (k not in self.failed, k)):
            check = self.checks[key]
            ok = key not in self.failed
            last = age_label(pm.age_seconds(check.get("last")))
            when = f"{last} ago" if last != "unknown" else "unknown"
            yield "good" if ok else "bad", f"{'PASS' if ok else 'FAIL'}  {key:<22} {when}"
            if not ok:
                for field in ("title", "detail", "fix"):
                    if check.get(field):
                        yield "warn", f"  {field}  {check[field]}"
        for field in ("collectors", "tasks"):
            entries = self.data.get(field)
            if isinstance(entries, dict):
                for key, item in entries.items():
                    if isinstance(item, dict):
                        yield "good" if item.get("rc") == 0 else "warn", f"{field[:-1]}  {key}  exit {item.get('rc', '?')}"


class Snapshot:
    def __init__(self):
        self.updated = time.strftime("%H:%M:%S")
        self.warnings = []
        try:
            m = pm.read_members()
            cluster = m["cluster"]
            self.name = cluster["name"]
            self.local = m["nodename"]
            self.quorum = {1: "OK", 0: "LOST"}.get(cluster.get("quorate"), "UNKNOWN")
            self.standalone = bool(m.get("standalone"))
            online = {name: bool(d["online"]) for name, d in m["nodelist"].items()}
        except (pm.Abort, KeyError, TypeError, AttributeError):
            self.name, self.local, self.quorum, online = "unknown", os.uname().nodename, "UNKNOWN", {}
            self.standalone = False
            self.warnings.append("Cluster membership unavailable")
        ledger = pm.Ledger()
        try:
            statuses = ledger.statuses()
        except OSError:
            statuses = {}
            self.warnings.append("Agent records unavailable")
        try:
            rollout = ledger.read_rollout() or {}
            self.rollout = rollout.get("status", "idle")
            if rollout:
                done = sum(s["state"] in pm.DONE_STATES for s in rollout["nodes"].values())
                self.rollout += f"  {done}/{len(rollout['order'])}  {rollout['gate']}"
        except (OSError, pm.Abort, TypeError, KeyError):
            rollout = {}
            self.rollout = "unavailable"
            self.warnings.append("Cannot read rollout ledger")
        self.nodes = []
        for name in sorted(online or statuses):
            d = statuses.get(name, {})
            if not isinstance(d, dict):
                d = {"error": "Invalid status record"}
            self.nodes.append(Node(name, online.get(name), d, rollout.get("nodes", {}).get(name, {}).get("state", "")))
        n = len(self.nodes)
        self.live = sum(x.current for x in self.nodes)
        self.signed = sum(x.current and x.signed for x in self.nodes)
        self.alerts = sum(len(x.problems) + len(x.failed) + (x.state == "failed") for x in self.nodes if x.current)
        self.online = f"{sum(online.values())}/{n}" if online else "?"
        # a standalone node has no quorum to lose (its pmxcfs is always writable)
        head = "Standalone node" if self.standalone else f"Quorum {self.quorum}"
        self.summary = (f"{head}   Online {self.online}   Agents {self.live}/{n}"
                        f"   Signed {self.signed}/{n}   Alerts {self.alerts}")
        try:
            self.jev = "JEV configured" if ai.load_conf().get("jev_url") else "Manual command review"
        except (OSError, ValueError, TypeError, KeyError, pm.Abort):
            self.jev = "JEV unknown"

    def table(self, width):
        sizes = [max(12, min(24, max((len(n.name) for n in self.nodes), default=0))), 10, 7, 7, 7, 8, 18, 22]
        if width < 105:
            sizes = [12, 9, 7, 6, 6, 7, 18]
        if width < 76:
            sizes = sizes[:6]
        if width < 59:
            sizes = sizes[:5]
        def row(columns):
            return " ".join(clean(v)[:size].ljust(size) for size, v in zip(sizes, columns)).rstrip()
        yield row(("NODE", "AGENT", "AGE", "CHECKS", "SIGNED", "VERSION", "ACTIVITY", "KERNEL"))
        for node in self.nodes:
            yield row(node.columns())


@dataclass
class Item:
    name: str
    group: str
    badge: str
    summary: str
    fields: str = ""


def tool_catalog():
    # Use the exact schemas and request encoding shipped to the sandbox.
    return runpy.run_path(str(ai.AI_FILES / "vm/pvem-mcp"), init_globals={"HOST_TOOLS": ops.TOOLS})


def command_items(shell):
    def order(t):
        if t.name == "agent-status":
            return 0
        if t.section.split(" (")[0] == "Agent":
            return 2 if t.name == "deb" else 1
        return 4 if t.name in ("ui", "doc", "help") else 3
    for t in sorted(shell.cat.targets.values(), key=order):
        badge = t.risk
        if t.name in ("ui", "doc", "help"):
            badge = "guide"
        elif t.name in ("ai", "ai-shell", "ai-verify"):
            badge = "session"
        elif t.name == "secret-show":
            badge = "sensitive"
        elif t.name in ("deb", "check") and not (shell.cat.makefile.parent / "pve_maint.py").is_file():
            badge = "source"
        yield Item(t.name, t.section.split(" (")[0], badge, t.summary, cli.usage_line(t))


def mcp_items(tools):
    for t in tools:
        schema = t["inputSchema"]
        fields = [k if k in schema.get("required", []) else f"[{k}]" for k in schema["properties"]]
        name = t["name"]
        badge = ("gated" if name in ("pvem_run", "run_command") else
                 "approval" if name in ops.TOOLS and name not in ops.READ else "read")
        group = ("Incidents" if name.startswith("incident_") else "Metrics" if name == "metric_history"
                 else "Backups" if name in ("backup_create","restore_test")
                 else "VMs" if name.startswith("vm_") else "Core")
        yield Item(name, group, badge, t["description"], "  ".join(fields))


def guide_items(shell):
    for name, d in shell.docs.topics.items():
        yield Item(name, "Guides", "guide", d.get("title", ""))
    for name, d in shell.docs.params.items():
        yield Item(name, "Parameters", "parameter", d.get("summary", ""))


def plain(snapshot, pages):
    print(f"PVEM {cli.VERSION}   {snapshot.name} / {snapshot.local}   {snapshot.updated}")
    print(snapshot.summary)
    print(f"Rollout {snapshot.rollout}   {snapshot.jev}")
    for warning in snapshot.warnings:
        print(warning)
    print()
    print(*snapshot.table(120), sep="\n")
    for node in snapshot.nodes:
        for tone, line in node.details():
            if tone in ("bad", "warn"):
                print(f"  {node.name}   {clean(line)}")
    for tab, items in zip(TABS[1:], pages[1:]):
        print(f"\n{tab} ({len(items)})")
        for group in dict.fromkeys(t.group for t in items):
            names = ", ".join(t.name for t in items if t.group == group)
            print(textwrap.fill(names, width=96, initial_indent=f"  {group}   ", subsequent_indent="    "))


def filtered(items, query):
    words = query.casefold().split()
    def match(item):
        text = " ".join((item.name, item.group, item.summary, item.fields)).casefold()
        return all(w in text for w in words)
    return sorted((item for item in items if match(item)),
                  key=lambda t: (t.name.casefold() != query.casefold(), not t.name.casefold().startswith(query.casefold())))


def badge_tone(badge):
    if badge in ("destructive", "sensitive", "as-typed"):
        return "bad"
    if badge in ("approval", "change", "gated", "session", "source"):
        return "warn"
    return "good" if badge == "read" else "title"


class Dashboard:
    def __init__(self, shell):
        self.shell = shell
        self.mcp = tool_catalog()
        self.schemas = {t["name"]: t for t in self.mcp["TOOLS"]}
        self.pages = [[], list(command_items(shell)), list(mcp_items(self.schemas.values())), list(guide_items(shell))]
        self.tab = 0
        self.positions = [0] * len(TABS)
        self.hosts = []
        self.group = ""
        self.query = ""
        self.searching = False
        self.bridge = None
        self.refresh()

    def refresh(self):
        self.snap = Snapshot()
        try:
            self.hosts = list(ai.host_rows())
            self.host_error = ""
        except (pm.Abort, OSError, ValueError, TypeError, KeyError) as exc:
            self.hosts = []
            self.host_error = clean(exc)
        self.next_refresh = time.monotonic() + REFRESH

    def rows(self):
        if not self.tab:
            return self.snap.nodes
        if self.tab == 4:
            return self.hosts
        items = self.pages[self.tab]
        if self.group:
            items = [row for row in items if row.group == self.group]
        return filtered(items, self.query)

    def snapshot(self):
        plain(self.snap, self.pages)
        print("\nAI hosts")
        if self.host_error:
            print("  " + self.host_error)
        for name, c, state, busy in self.hosts:
            print(f"  {name}   {state}   template {c['template']}   {c['storage']}   "
                  f"{len(busy)}/{c['max_sessions']} sessions")

    def setup(self, win):
        self.win = win
        win.keypad(True)
        win.timeout(500)
        curses.set_escdelay(40)
        try:
            curses.curs_set(0)
        except curses.error:
            pass
        self.styles = {"title": BOLD, "sub": DIM, "good": BOLD, "warn": BOLD,
                       "bad": BOLD | curses.A_UNDERLINE, "select": curses.A_REVERSE | BOLD}
        if curses.has_colors() and "NO_COLOR" not in os.environ:
            try:
                curses.use_default_colors()
                palette = [("title", curses.COLOR_CYAN), ("good", curses.COLOR_GREEN),
                           ("warn", curses.COLOR_YELLOW), ("bad", curses.COLOR_RED)]
                for i, (key, color) in enumerate(palette, 1):
                    curses.init_pair(i, color, -1)
                    self.styles[key] = BOLD | curses.color_pair(i)
                curses.init_pair(5, curses.COLOR_BLACK, curses.COLOR_CYAN)
                self.styles["select"] = BOLD | curses.color_pair(5)
            except curses.error:
                pass

    def put(self, y, x, value, tone="", length=None):
        size = min(self.w - x - 1, self.w if length is None else length)
        if size <= 0 or y < 0 or y >= self.h:
            return
        s = clean(value)
        if len(s) > size:
            s = s[:max(0, size - 1)] + "…"
        try:
            self.win.addstr(y, x, s, self.styles.get(tone, 0))
        except curses.error:
            pass

    def banner(self):
        s = self.snap
        self.put(0, 1, f" PVEM {cli.VERSION} ", "select")
        self.put(0, 16, f"{s.name}  /  {s.local}", "title", self.w - 34)
        self.put(0, self.w - 17, f"updated {s.updated}", "sub")
        x = 1
        for i, label in enumerate(TABS):
            if self.w < 65:
                label = ("Home", "Cmds", "MCP", "Docs", "Hosts")[i]
            if self.w >= 78 and 0 < i < 4:
                label += f" {len(self.pages[i])}"
            text = f" {i+1} {label} "
            self.put(2, x, text, "select" if self.tab == i else "title")
            x += len(text) + 1
        self.put(3, 1, "─" * (self.w - 2), "sub")

    def overview(self, rows, pos):
        s = self.snap
        tone = "bad" if s.quorum != "OK" or s.alerts or s.live < len(rows) else "good"
        summary = s.summary if self.w >= 63 else s.summary.replace("   ", " ")
        self.put(4, 2, summary, "warn" if tone == "good" and s.signed < s.live else tone)
        extra = "   ".join(s.warnings) or s.jev
        self.put(5, 2, f"Rollout {s.rollout}    {extra}", "warn" if s.warnings or s.rollout != "idle" else "")
        if not rows:
            self.put(8, 2, "No agent records available. Press 2 to browse commands.", "warn")
            return
        table = list(s.table(self.w))
        self.put(7, 4, table[0], "sub")
        count = min(len(rows), max(2, (self.h - 10) // 2))
        self.capacity = count
        first = min(max(0, pos - count + 1), len(rows) - count)
        for i in range(first, first + count):
            n = rows[i]
            mark = "› " if i == pos else "  "
            style = "select" if i == pos else "bad" if n.health != "LIVE" else ""
            self.put(8+i-first, 2, mark + table[i+1], style)
        y = 9 + count
        node = rows[pos]
        room = self.h - y - 5
        split = self.w - 35 if self.w >= 78 and room >= 4 else self.w
        heading = f"{node.name}   {node.data.get('kernel', '-')}   {node.activity}"
        if split >= 66 and node.data.get("extensions") is not None:
            heading += f"   {node.data['extensions']} extensions"
        self.put(y, 2, heading, "title", split - 3)
        self.put(y+1, 2, "─" * (split-4), "sub")
        if split < self.w:
            self.put(y, split+1, "QUICK ACCESS", "title")
            self.put(y+1, split+1, "─" * 31, "sub")
            for index, (key, (_, title)) in enumerate(SHORTCUTS.items()):
                if index // 2 >= room:
                    break
                x, line_y = split + 1 + 16*(index%2), y + 2 + index//2
                self.put(line_y, x, key, "title")
                self.put(line_y, x+2, title)
        detail = list(node.details())[1:]
        for offset, (style, line) in enumerate(detail[:max(0, room)]):
            if offset == room - 1 and len(detail) > room:
                style, line = "sub", f"+ {len(detail) - offset} more   Enter for details"
            self.put(y+2+offset, 3, line, style, split-4)
        if not detail:
            self.put(y+2, 3, "Waiting for check results", "sub")
        self.put(self.h-3, 2, "Enter Details   l Logs   v Verify   ? Help" +
                 ("   t Rollouts   a AI" if split == self.w and self.w >= 67 else ""), "title")

    def browser(self, rows, pos):
        wide = self.w >= 94
        count = self.h - (8 if wide else 12)
        self.capacity = count
        header = f"{self.group}   Esc to show all" if self.group else "Browse all"
        if self.searching or self.query:
            header = f"{self.group} / {self.query}".lstrip()
        if self.searching:
            header += "▏"
        self.put(4, 2, header, "title", self.w - 24)
        self.put(4, self.w-19, f"{pos+1 if rows else 0:>4} of {len(rows):<4}", "sub")
        if not rows:
            self.put(7, 2, "No matches. Press Esc to clear the filter.", "warn")
            return
        first = max(0, min(pos - count//2, len(rows) - count))
        cut = 39 if wide else self.w-2
        for i in range(first, min(first + count, len(rows))):
            item = rows[i]
            y = 6 + i - first
            if i == pos:
                self.put(y, 1, f" › {item.name:<21} {item.badge:<12}".ljust(cut), "select", cut)
            else:
                self.put(y, 4, item.name, "", 21)
                self.put(y, 26, item.badge, badge_tone(item.badge), 12)
            if not wide and i != pos:
                self.put(y, 40, item.group, "sub")
        item = rows[pos]
        if wide:
            for y in range(5, self.h-2):
                self.put(y, cut+1, "│", "sub")
            x, y = cut+4, 6
            self.put(y, x, item.group.upper(), "sub")
            self.put(y+1, x, item.name, "title")
            self.put(y+2, x, item.badge.upper(), badge_tone(item.badge))
            y += 4
        else:
            x, y = 2, self.h - 6
            self.put(y, x, f"{item.group}  /  {item.name}", "title")
            y += 1
        blocks = [(item.summary, ""), (item.fields, "title")]
        if wide and self.tab == 1:
            target = self.shell.cat.targets[item.name]
            for param in target.required + target.optional():
                label = param + (" *" if param in target.required else "")
                blocks.append((f"{label}  {cli.param_summary(self.shell.docs, param)}", "sub"))
        for block, tone in blocks:
            for line in textwrap.wrap(block, self.w - x - 3):
                if y >= self.h-2:
                    break
                self.put(y, x, line, tone)
                y += 1
            y += int(wide)

    def host_view(self, rows, pos):
        self.put(4, 2, "AI sandbox hosts    * default", "title")
        if not rows:
            self.put(6, 2, self.host_error or "No sandbox hosts configured", "warn")
            return
        self.put(6, 4, "HOST            IMAGE   SESSIONS  STATE" +
                 ("         STORAGE" if self.w >= 75 else ""), "sub")
        self.capacity = self.h - 15
        start = max(0, min(pos - self.capacity//2, len(rows) - self.capacity))
        for i, (name, c, state, busy) in enumerate(rows[start:start+self.capacity], start):
            usage = f"{len(busy)}/{c['max_sessions']}"
            if state == "ready" and len(busy) >= c["max_sessions"]:
                state = "full"
            default = "*" if c["_default"] == name else ""
            line = f"{(name+default)[:15]:16}{c['template']:<8}{usage:<10}{state:<14}"
            if self.w >= 75:
                line += c["storage"]
            mark = "› " if i == pos else "  "
            self.put(7+i-start, 2, mark + line, "select" if i == pos else "good" if state == "ready" else "warn")
        name, c, state, busy = rows[pos]
        y = min(9 + len(rows), self.h-7)
        self.put(y, 2, f"{name}   {c['storage']}   {c['bridge']}", "title")
        self.put(y+1, 2, "Session VMs   " + (", ".join(map(str, busy)) or "none"))
        current = next((n for n in self.snap.nodes if n.name == name and n.current), None)
        setup = current.data.get("ai_setup", {}) if current else {}
        status = setup.get("state", "manual") if isinstance(setup, dict) else "unknown"
        self.put(y+2, 2, f"Agent {status}   ·   pvem ai codex NODE={name}", "sub")
        if y+3 < self.h-3 and isinstance(setup, dict):
            self.put(y+3, 2, setup.get("note", ""), "bad" if status in ("failed","blocked") else "sub")
        self.put(self.h-3, 2, "Enter Herdr   b Both   c Claude   x Codex   l Sign in   s Status", "title")

    def draw(self):
        self.h, self.w = self.win.getmaxyx()
        self.win.erase()
        self.capacity = 1
        if self.w < 58 or self.h < 18:
            self.put(0, 0, "PVEM  ·  resize to 58 × 18 or larger", "warn")
            self.put(1, 0, "q Quit")
            self.win.refresh()
            return []
        self.banner()
        rows = self.rows()
        pos = self.positions[self.tab] = max(0, min(self.positions[self.tab], len(rows)-1))
        if not self.tab:
            self.overview(rows, pos)
        elif self.tab == 4:
            self.host_view(rows, pos)
        else:
            self.browser(rows, pos)
        self.put(self.h-2, 1, "─" * (self.w-2), "sub")
        if self.searching:
            help_line = "Type to filter   ↑↓ Select   Enter Finish search   Esc Clear"
        elif self.tab == 4:
            help_line = "↑↓ Host  e Setup  v Verify  ? Help  r Refresh  q Quit"
        elif self.tab:
            help_line = "↑↓ Move  Enter Open  / Filter  ? Docs  [ ] Group  : Prompt  q Quit"
        else:
            help_line = "↑↓ Node  Tab View  / Search  r Refresh  : Prompt  q Quit"
        if self.w < 68:
            help_line = help_line.replace("[ ] Group  ", "").replace("Finish search", "Finish")
        self.put(self.h-1, 1, help_line, "title")
        self.win.refresh()
        return rows

    def switch(self, tab, query=""):
        self.tab = tab % len(TABS)
        self.query = query
        self.group = ""
        self.searching = False
        if query:
            self.positions[self.tab] = 0

    def navigate(self, win):
        self.setup(win)
        self.refresh()
        while True:
            if time.monotonic() >= self.next_refresh:
                self.refresh()
            rows = self.draw()
            try:
                key = win.get_wch()
            except curses.error:
                continue
            pos = self.positions[self.tab]
            if self.w < 58 or self.h < 18:
                if key in ("q", "\x04"):
                    return None
                continue
            if key == "\x1b":
                if self.searching or self.query:
                    self.query, self.searching = "", False
                elif self.group:
                    self.group = ""
                    self.positions[self.tab] = 0
                elif self.tab:
                    self.switch(0)
                else:
                    return None
            elif key in (curses.KEY_DOWN, curses.KEY_UP, curses.KEY_NPAGE, curses.KEY_PPAGE):
                self.positions[self.tab] += {curses.KEY_DOWN: 1, curses.KEY_UP: -1,
                                            curses.KEY_NPAGE: self.capacity, curses.KEY_PPAGE: -self.capacity}[key]
            elif self.searching:
                if key in ("\r", "\n", curses.KEY_ENTER):
                    self.searching = False
                elif key in ("\b", "\x7f", curses.KEY_BACKSPACE):
                    self.query = self.query[:-1]
                    self.positions[self.tab] = 0
                elif isinstance(key, str) and key.isprintable() and len(self.query) < 80:
                    self.query += key
                    self.positions[self.tab] = 0
            elif key in ("q", "\x04"):
                return None
            elif key == ":":
                return ("prompt", None)
            elif key in ("1", "2", "3", "4", "5"):
                self.switch(int(key)-1)
            elif key in (curses.KEY_RIGHT, "\t", curses.KEY_LEFT, curses.KEY_BTAB):
                self.switch(self.tab + (-1 if key in (curses.KEY_LEFT, curses.KEY_BTAB) else 1))
            elif key == "r":
                self.refresh()
                self.shell.cluster = cli.Cluster()
            elif key == "/" and self.tab != 4:
                if self.tab == 0:
                    self.switch(1)
                self.searching = True
            elif not self.tab and key in SHORTCUTS:
                tab, group = SHORTCUTS[key]
                self.switch(tab)
                self.group = group
                self.positions[tab] = 0
            elif key == "?" and not self.tab:
                return ("guide", "dashboard")
            elif self.tab == 4 and key == "?":
                return ("guide", "ai-hosts")
            elif rows:
                if self.tab == 4 and key in ("\n", "\r", curses.KEY_ENTER, "c", "x", "b", "l", "s", "v", "e"):
                    return ("sandbox", (key, rows[pos]))
                if key in ("[", "]") and self.tab in (1, 2, 3):
                    starts = [i for i, row in enumerate(rows) if not i or row.group != rows[i-1].group]
                    if key == "]":
                        self.positions[self.tab] = next((i for i in starts if i > pos), 0)
                    else:
                        self.positions[self.tab] = next((i for i in reversed(starts) if i < pos), starts[-1])
                elif key in ("j", "k"):
                    self.positions[self.tab] += 1 if key == "j" else -1
                elif key in (curses.KEY_HOME, curses.KEY_END):
                    self.positions[self.tab] = 0 if key == curses.KEY_HOME else len(rows)-1
                elif key in ("l", "v") and not self.tab:
                    return ("agent-logs" if key == "l" else "agent-verify", rows[pos].name)
                elif key == "?":
                    return ("schema" if self.tab == 2 else "guide", rows[pos].name)
                elif key in ("\r", "\n", curses.KEY_ENTER):
                    if self.tab == 1 and rows[pos].name == "ui":
                        self.switch(0)
                        continue
                    return (("node", "command", "tool", "guide")[self.tab], rows[pos])

    def command(self, item):
        if item.name == "help":
            self.shell.help()
            return
        if item.name == "doc":
            self.shell.show_doc("")
            return
        if item.badge == "source":
            print("This target requires the source checkout.")
            self.shell.show_doc(item.name)
            return
        print(cli.S.bold(item.name), cli.S.risk(item.badge) if item.badge in cli.RISKS else item.badge)
        print(cli.wrap(item.summary))
        print(cli.S.cyan(item.fields))
        print(self.shell.context())
        if item.badge == "session":
            print("This opens or tests a temporary VM.")
        if item.name == "secret-show":
            print("This displays decrypted data in your terminal.")
        print("Add PARAM=value pairs or press Enter to continue. Ctrl-C cancels.")
        rl = self.shell.readline
        if rl:
            rl.set_startup_hook(lambda: rl.insert_text(item.name + " "))
            try:
                line = input("pvem ").strip()
            finally:
                rl.set_startup_hook()
            if not line or line.split()[0] != item.name:
                print("Cancelled. Use the prompt to run a different command.")
                return
        else:
            line = item.name + " " + input(f"pvem {item.name} ")
        parsed = self.shell.parse(line)
        if parsed:
            self.shell.run_target(*parsed)

    def tool(self, item):
        print(cli.S.bold(item.name), item.badge)
        print(cli.wrap(item.summary))
        if item.name in ops.EXCHANGE:
            print("Open a pvem ai chat and press Ctrl-] there to review requests. See pvem help ai-exchange.")
            return
        print("Local operator bridge  ·  Ctrl-C cancels  ·  Enter skips optional fields")
        if item.name in ("run_command", "pvem_run"):
            print("This call is audited locally. Results are not sent to a chat.")
        schema = self.schemas[item.name]["inputSchema"]
        args = {}
        for key, field in schema["properties"].items():
            required = key in schema.get("required", [])
            hint = " / ".join(field.get("enum", []))
            if field["type"] == "integer":
                hint = f"{field['minimum']}–{field['maximum']}"
            elif field["type"] == "object":
                hint = 'JSON object, e.g. {"NODES":"pve-dev1"}' if key == "params" else 'JSON object, e.g. {"type":"vm"}'
            elif key == "node":
                hint = " / ".join(n.name for n in self.snap.nodes)
            if hint:
                print(cli.S.dim(hint))
            while True:
                value = input(f"{key}{' *' if required else ''}  ").strip()
                if not value and not required:
                    break
                if not value or (field.get("enum") and value not in field["enum"]):
                    print("Enter a valid value.")
                    continue
                try:
                    if field["type"] == "integer":
                        value = int(value)
                        if not field["minimum"] <= value <= field["maximum"]:
                            raise ValueError()
                    elif field["type"] == "object":
                        value = json.loads(value)
                        if not isinstance(value, dict) or not all(isinstance(v, str) for v in value.values()):
                            raise ValueError()
                    elif len(value) > field.get("maxLength", 1000):
                        raise ValueError()
                except ValueError:
                    print("Invalid value. Check the format or range.")
                    continue
                args[key] = value
                break
        if self.bridge is None:
            self.bridge = ai.Approver(self.shell.cat.makefile, f"dashboard-{self.snap.local}-{os.getuid()}", local=True)
        if item.name == "pvem_targets":
            cli.page(self.bridge.catalog_text())
            return
        if item.name == "pvem_doc":
            self.shell.show_doc(args["name"])
            return
        self.bridge.conf = ai.load_conf()
        if item.name in ("vm_provision", "vm_configure", "backup_create", "restore_test", "run_command"):
            self.bridge.env = ai.Env(self.bridge.conf)

        def send(req, timeout):
            return self.bridge.handle(dict(req, id=uuid.uuid4().hex))
        output, error = self.mcp["call"](item.name, args, send)
        if not error and item.name in ("metric_history", "incident_list", "incident_get"):
            output = format_result(item.name, json.loads(output))
        # Treat returned text as data, including terminal controls in guest or command output.
        output = "\n".join(clean(line) for line in output.splitlines())
        cli.page((cli.S.red("Request failed or declined") + "\n" if error else "") + output)

    def perform(self, action, item):
        if action == "prompt":
            line = input("pvem › ").strip()
            if line and line.split()[0] not in ("/dashboard", "ui"):
                return self.shell.handle(line)
        elif action == "sandbox":
            key, (name, conf, state, busy) = item
            params = {"NODE": name}
            if key == "e":
                self.shell.run_target("ai-setup", params)
            elif key == "s":
                self.shell.run_target("ai-status", params)
            elif key in ("\n", "\r", curses.KEY_ENTER):
                self.shell.run_target("ai", {})
            elif (state != "ready" and not (key == "v" and state == "unverified")) or len(busy) >= conf["max_sessions"]:
                print(f"{name} is {state if state != 'ready' else 'full'}. Check pvem ai-hosts.")
            elif key == "l":
                self.shell.run_target("ai-login", params)
            elif key == "v":
                if self.shell.confirm(f"Verify the image in a temporary VM on {name}?"):
                    self.shell.run_target("ai-verify", params)
            else:
                tool = {"c": "claude", "x": "codex", "b": "both"}[key]
                if self.shell.confirm(f"Start {tool} in Herdr on {name}?"):
                    self.shell.run_target("ai", dict(params, TOOL=tool))
        elif action == "node":
            cli.page("\n".join(clean(line) for _, line in item.details()) + "\n\n" +
                     json.dumps(item.data, indent=2))
        elif action in ("agent-logs", "agent-verify"):
            self.shell.run_target(action, {"NODES": item})
        elif action == "guide":
            self.shell.show_doc(item if isinstance(item, str) else item.name)
        elif action == "schema":
            cli.page(json.dumps(self.schemas[item], indent=2))
        elif action == "command":
            self.command(item)
        elif action == "tool":
            self.tool(item)
        return True

    def loop(self):
        while True:
            try:
                choice = curses.wrapper(self.navigate)
            except KeyboardInterrupt:
                return 0
            if choice is None:
                return 0
            # Restore normal terminal mode for readline, less, confirmations and nested PTYs.
            rl = self.shell.readline
            if rl and choice[0] != "prompt":
                rl.set_auto_history(False)
            try:
                if not self.perform(*choice):
                    return 0
            except (EOFError, KeyboardInterrupt):
                print("\nCancelled")
            except (OSError, ValueError, subprocess.TimeoutExpired, pm.Abort) as exc:
                print(cli.S.red(clean(exc)))
            finally:
                if rl:
                    rl.set_auto_history(True)
            if self.shell.ask("Enter to return to the dashboard  ") is None:
                return 0


def format_result(name, data):
    if name != "metric_history":
        if not data:
            return "No incidents match."
        return json.dumps(data, indent=2, ensure_ascii=False)
    values = [v for _, v in data["series_epoch_seconds"]]
    lo, hi = data["min"], data["max"]
    blocks = "▁▂▃▄▅▆▇█"
    cols = min(len(values), cli.width() - 4)
    def point(i):
        bucket = values[i*len(values)//cols:(i+1)*len(values)//cols]
        level = max(bucket) if data["cf"] == "MAX" else sum(bucket)/len(bucket)
        return blocks[max(0, min(7, round(7*(level-lo)/(hi-lo))))] if hi > lo else "─"
    return (f"{data['source']}   {data['metric']}   {data['timeframe']}   {data['cf']}\n\n"
            f"  {''.join(point(i) for i in range(cols))}\n\n"
            f"Min {lo:.4g}   Mean {data['mean']:.4g}   Max {hi:.4g}   Change {data['delta']:+.4g}\n"
            f"{len(values)} samples, oldest to newest. Missing samples omitted.")


def open_dashboard(shell, once=False):
    view = Dashboard(shell)
    if once or not shell.tty or os.environ.get("TERM", "") in ("", "dumb"):
        view.snapshot()
        return 0
    try:
        return view.loop()
    except curses.error as exc:
        print(f"Terminal dashboard unavailable ({exc}). Use pvem shell for the prompt.", file=sys.stderr)
        view.snapshot()
        return 1
    finally:
        shell._save_history()
