#!/usr/bin/env python3
"""pvem: interactive shell and documentation browser for the pve-maint make library.

    pvem                      live dashboard (in a terminal)
    pvem dashboard [--once]   live dashboard or one snapshot
    pvem shell                interactive prompt
    pvem doc [TOPIC|TARGET|PARAM] [--check]
    pvem search WORDS...
    pvem params | topics | sections

The Makefile stays the single source of truth: targets, sections, one-line
summaries, required parameters and whether a target changes anything are read
from it (including targets.d drop-ins). Longer docs come from docs.d/*.toml.
Standard library only. Runs targets through `make`, never through a shell.
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import textwrap
import time
import tomllib
from pathlib import Path

VERSION = "2.20.0"
HERE = Path(__file__).resolve().parent
INSTALLED_MK = Path("/usr/share/pve-maint/Makefile")

# ---------------------------------------------------------------- parameters
KNOWN_PARAMS = ["NODES", "EXCLUDE", "NODE", "VMID", "NAME", "TARGET", "GATE", "TASK", "FILE",
                "ENABLE", "DEB", "SINCE", "CMD", "FORCE", "APPLY", "YES", "OPERATOR", "ARGS",
                "LOG_DIR", "NOEXT", "TOOL", "URL", "STORAGE", "LIMIT", "AI_SETUP",
                "VERSION", "ENCRYPTION", "PEERS", "ALLOW"]
COMMON_PARAMS = {"OPERATOR", "ARGS", "LOG_DIR", "NOEXT"}   # accepted by every target
GATE_PARAMS = {"APPLY", "YES"}                             # the shell manages these itself
FREE_TEXT = {"CMD"}                                        # passed verbatim (Makefile uses $(value CMD))
MACROS = {"SEL": {"NODES", "EXCLUDE"}, "RUN": {"NODES", "EXCLUDE"},
          "NCHG": {"NODES", "EXCLUDE", "APPLY"}, "GRUN": {"VMID"}, "CHG": {"VMID", "APPLY"},
          "SNODE": {"NODE"}, "NBOPT": {"PEERS", "ALLOW"}, "DRY": {"APPLY"}, "CONF": {"YES"}, "NOTE": {"APPLY"}}
RISKS = {
    "read": "read-only",
    "as-typed": "runs your command as typed",
    "change": "changes state (dry run first, APPLY=1 to execute)",
    "destructive": "destructive (needs APPLY=1 YES=1)",
}
# values for ordinary parameters: no control characters, no make/shell expansion
SAFE_VALUE = re.compile(r"^[^\x00-\x1f\x7f$`]*$")
SAFE_FREE = re.compile(r"^[^\x00\n\r]*$")
# Values end up inside shell commands in Makefile recipes, so each parameter gets an allow-list
# of what it can legitimately contain: no quotes, ; | & ( ) < > or spaces where they aren't needed.
_HOST = r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}"
PARAM_RE = {
    "NODES": rf"{_HOST}(,{_HOST})*", "EXCLUDE": rf"{_HOST}(,{_HOST})*",
    "NODE": _HOST, "TARGET": _HOST,
    "VMID": r"[0-9]{1,9}(,[0-9]{1,9})*",
    "NAME": r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}",
    "GATE": r"[A-Za-z0-9+_.-]{1,64}", "TASK": r"[A-Za-z0-9_.-]{1,64}",
    "FILE": r"/?[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+)*", "DEB": r"/?[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+)*",
    "LOG_DIR": r"/?[A-Za-z0-9_.+-]+(/[A-Za-z0-9_.+-]+)*",
    "SINCE": r"[A-Za-z0-9][A-Za-z0-9 :.+-]{0,40}",
    "ENABLE": r"[01]", "AI_SETUP": r"[01]", "FORCE": r"[01]", "NOEXT": r"[01]", "APPLY": r"[01]", "YES": r"[01]",
    "TOOL": r"claude|codex", "STORAGE": r"[A-Za-z][A-Za-z0-9._-]{0,63}", "LIMIT": r"[1-9][0-9]?",
    "URL": r"https://[A-Za-z0-9.-]+(:[0-9]+)?/[A-Za-z0-9/_.-]{0,200}",
    "VERSION": r"[0-9]{1,3}(\.[0-9]{1,3}){2}", "ALLOW": r"[a-z0-9-]{1,32}(,[a-z0-9-]{1,32})*",
    "ENCRYPTION": r"rosenpass-off|mlkem-(off|permissive|strict)",
    "PEERS": rf"{_HOST}(:[0-9]{{1,5}})?(,{_HOST}(:[0-9]{{1,5}})?)*",
    "OPERATOR": r"[A-Za-z0-9][A-Za-z0-9._@-]{0,63}",
    "ARGS": r"[A-Za-z0-9 ,._:/=@+-]{0,200}",
}


def bad_value(k: str, v: str) -> str | None:
    """None if v is acceptable for parameter k, else why not."""
    if k in FREE_TEXT:
        return None if SAFE_FREE.match(v) else f"{k}: no newlines or NUL characters"
    pat = PARAM_RE.get(k)
    if pat is None or not re.fullmatch(pat, v) or ".." in v:
        return f"{k}={v!r}: not a valid value for {k} (no quotes, ; | & ( ) or other shell characters)"
    return None


# ---------------------------------------------------------------- terminal style
class Style:
    def __init__(self, enabled: bool) -> None:
        self.on = enabled

    def _w(self, code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if self.on else s

    def bold(self, s): return self._w("1", s)
    def dim(self, s): return self._w("2", s)
    def cyan(self, s): return self._w("36", s)
    def green(self, s): return self._w("32", s)
    def yellow(self, s): return self._w("33", s)
    def red(self, s): return self._w("31", s)
    def magenta(self, s): return self._w("35", s)

    def risk(self, risk: str) -> str:
        label = {"read": "read", "as-typed": "as-typed", "change": "change", "destructive": "DESTRUCTIVE"}[risk]
        color = {"read": self.green, "as-typed": self.yellow, "change": self.yellow, "destructive": self.red}[risk]
        return color(f"[{label}]")


S = Style(sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb")


def width() -> int:
    return max(60, min(shutil.get_terminal_size((100, 24)).columns, 110))


def wrap(text: str, indent: int = 2) -> str:
    pad = " " * indent
    out = []
    for para in textwrap.dedent(text).strip("\n").split("\n\n"):
        lines = para.splitlines()
        if any(l.startswith(("  ", "\t", "- ", "* ", "|", "$ ", "pvem ")) for l in lines):
            out.append("\n".join(pad + l for l in lines))          # keep preformatted blocks
        else:
            out.append(textwrap.fill(" ".join(l.strip() for l in lines), width() - indent,
                                     initial_indent=pad, subsequent_indent=pad, break_on_hyphens=False))
    return "\n\n".join(out)


def page(text: str) -> None:
    """Show long text through `less` in a terminal (quits at once if it fits)."""
    if sys.stdout.isatty() and shutil.which("less") and text.count("\n") > shutil.get_terminal_size().lines - 2:
        subprocess.run(["less", "-R", "-F", "-X"], input=text.encode(), check=False)
    else:
        print(text)


# ---------------------------------------------------------------- the target catalog
class Target:
    def __init__(self, name: str, summary: str, section: str, source: str) -> None:
        self.name, self.summary, self.section, self.source = name, summary, section, source
        self.recipe: list[str] = []
        self.required: list[str] = []
        self.params: set[str] = set()
        self.risk = "read"

    def analyse(self) -> None:
        text = "\n".join(self.recipe)
        used = set(re.findall(r"\$\((%s)\)" % "|".join(KNOWN_PARAMS), text))
        for macro, params in MACROS.items():
            if f"$({macro})" in text:
                used |= params
        if "$$CMD" in text:
            used.add("CMD")
        self.required = list(dict.fromkeys(re.findall(r"\$\(call need,(\w+)\)", text)))
        used |= set(self.required)
        self.params = used
        if "$(error" in text and "$(YES)" in text:
            self.risk = "destructive"
        elif "APPLY" in used or "--change" in text:
            self.risk = "change"
        elif "CMD" in used:
            self.risk = "as-typed"
        else:
            self.risk = "read"

    def optional(self) -> list[str]:
        return [p for p in KNOWN_PARAMS
                if p in self.params and p not in self.required and p not in GATE_PARAMS | COMMON_PARAMS]


class Catalog:
    TARGET_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_-]*):(?!=)[^#]*?(?:##\s*(.*))?$")
    DEFAULT_RE = re.compile(r"^([A-Z_]+)\s*\?=\s*(.*)$")

    def __init__(self, makefile: Path) -> None:
        self.makefile = makefile
        self.targets: dict[str, Target] = {}
        self.sections: list[str] = []
        self.defaults: dict[str, str] = {}
        self.files = self._files()
        for f in self.files:
            self._parse(Path(f))
        for t in self.targets.values():
            t.analyse()

    def _files(self) -> list[str]:
        """Ask make which files it loads (main Makefile + targets.d drop-ins)."""
        if shutil.which("make"):
            try:
                r = subprocess.run(["make", "-s", "--no-print-directory", "-f", str(self.makefile), "_pvem-files"],
                                   capture_output=True, text=True, timeout=20)
                files = [f for f in r.stdout.split() if f.endswith((".mk", "Makefile")) and Path(f).is_file()]
                if r.returncode == 0 and files:
                    return list(dict.fromkeys(files))
            except (OSError, subprocess.TimeoutExpired):
                pass
        return [str(self.makefile)]

    def _parse(self, path: Path) -> None:
        try:
            lines = path.read_text().splitlines()
        except OSError:
            return
        section = "Extensions: " + path.name if path != self.makefile else "Other"
        current: Target | None = None
        cont = False
        for line in lines:
            if current and (line.startswith(">") or cont):
                current.recipe.append(line.lstrip(">").strip())
                cont = line.rstrip().endswith("\\")
                continue
            cont = False
            current = None
            if line.startswith("##@"):
                section = line[3:].strip()
                if section not in self.sections:
                    self.sections.append(section)
                continue
            d = self.DEFAULT_RE.match(line)
            if d and path == self.makefile and d.group(1) in KNOWN_PARAMS and d.group(2).strip():
                if "$(" not in d.group(2):
                    self.defaults[d.group(1)] = d.group(2).strip()
                continue
            m = self.TARGET_RE.match(line)
            if m and m.group(2):                           # only documented (##) targets are public
                if section not in self.sections:
                    self.sections.append(section)
                current = Target(m.group(1), m.group(2).strip(), section, str(path))
                self.targets[current.name] = current       # later definitions win, like make

    def in_section(self, section: str) -> list[Target]:
        return [t for t in self.targets.values() if t.section == section]


# ---------------------------------------------------------------- docs
def doc_dirs(makefile: Path) -> list[Path]:
    dirs = [makefile.parent / "docs.d", Path("/etc/pve-maint/docs.d"), Path.home() / ".config/pve-maint/docs.d"]
    return list(dict.fromkeys(d.resolve() for d in dirs))


class Docs:
    def __init__(self, makefile: Path) -> None:
        self.targets: dict[str, dict] = {}
        self.params: dict[str, dict] = {}
        self.topics: dict[str, dict] = {}
        self.warnings: list[str] = []
        self.topic_dirs = [makefile.parent, makefile.parent / "docs", Path("/usr/share/doc/pve-maint")]
        for d in doc_dirs(makefile):
            if not d.is_dir():
                continue
            for f in sorted(d.glob("*.toml")):
                try:
                    data = tomllib.loads(f.read_text())
                except (OSError, tomllib.TOMLDecodeError) as e:
                    self.warnings.append(f"{f}: {e}")
                    continue
                for kind, store in (("targets", self.targets), ("params", self.params), ("topics", self.topics)):
                    for key, val in (data.get(kind) or {}).items():
                        if isinstance(val, dict):
                            store.setdefault(key, {}).update(val)   # later files override field by field
                            store[key]["_source"] = str(f)

    def topic_text(self, name: str) -> str | None:
        t = self.topics.get(name)
        if not t:
            return None
        if t.get("file"):
            for d in self.topic_dirs:
                p = d / t["file"]
                if p.is_file():
                    return render_markdown(p.read_text())
            return f"(topic file {t['file']} not found in {', '.join(map(str, self.topic_dirs))})"
        return wrap(t.get("body", ""))


def render_markdown(md: str) -> str:
    out, code = [], False
    for line in md.splitlines():
        if line.startswith("```"):
            code = not code
            continue
        if code:
            out.append("    " + S.cyan(line))
        elif line.startswith("#"):
            out.append("\n" + S.bold(line.lstrip("#").strip()))
        else:
            out.append(re.sub(r"\*\*(.+?)\*\*", lambda m: S.bold(m.group(1)), line))
    return "\n".join(out)


# ---------------------------------------------------------------- rendering
def usage_line(t: Target) -> str:
    parts = ["pvem", t.name] + [f"{p}=…" for p in t.required] + [f"[{p}=…]" for p in t.optional()]
    return " ".join(parts)


def param_summary(docs: Docs, name: str) -> str:
    return docs.params.get(name, {}).get("summary", "")


def render_target(cat: Catalog, docs: Docs, t: Target, recipe: bool = True) -> str:
    d = docs.targets.get(t.name, {})
    usage = usage_line(t)
    risk_info = "interactive confirmation or APPLY=1" if t.name == "ai-key" else RISKS[t.risk]
    if t.name == "update":
        risk_info = "requires interactive review"
    elif t.name == "ai-login":
        risk_info = "asks for confirmation unless you pass -y or --apply"
        usage = "pvem ai-login [claude|codex] [--node HOST] [--dry-run | -y | --apply]"
    out = [f"{S.bold(S.cyan(t.name))} — {d.get('summary', t.summary)}",
           f"  {S.dim('section')} {t.section}   {S.dim('risk')} {S.risk(t.risk)} {risk_info}", "",
           S.bold("Usage"), "  " + usage]
    if d.get("details"):
        out += ["", S.bold("Description"), wrap(d["details"])]
    params = t.required + t.optional()
    if params:
        out += ["", S.bold("Parameters")]
        tp = d.get("params", {})
        for p in params:
            need = S.yellow("required") if p in t.required else S.dim("optional")
            text = tp.get(p) or param_summary(docs, p)
            default = cat.defaults.get(p)
            if default and p not in t.required:
                text += f" (default {default})"
            out.append(f"  {S.cyan(p.ljust(9))} {need}  {text}")
    if t.name == "update":
        out += ["", S.bold("Safety"), wrap(
            "On the original signing host, use root or an authorized login with sudo /usr/sbin/pvem update. "
            "Add APPLY=0 for a preview. Only type update after reviewing the exact commit.")]
    elif t.name == "ai-login":
        out += ["", S.bold("Safety"), wrap(
            "Use --dry-run to preview without creating a VM. Without a terminal, the default is a preview. "
            "-y, --yes and --apply skip the confirmation. Browser sign-in still requires a terminal.")]
    elif t.name == "ai-key":
        out += ["", S.bold("Safety"), wrap(
            "The pvem command asks for confirmation in a terminal. Use APPLY=0 to preview or NODE=host "
            "to limit the change. Only enter a key at the hidden prompt.")]
    elif t.risk in ("change", "destructive"):
        gate = "APPLY=1 YES=1" if t.risk == "destructive" else "APPLY=1"
        out += ["", S.bold("Safety"), wrap(
            f"Without {gate} this is a dry run that changes nothing. In the interactive shell the dry run always "
            f"runs first and you are asked before anything is applied" +
            (", typing the target name to confirm." if t.risk == "destructive" else "."))]
    if d.get("examples"):
        out += ["", S.bold("Examples")] + [f"  {S.green('$')} {e}" for e in d["examples"]]
    if d.get("notes"):
        out += ["", S.bold("Notes")] + [wrap("- " + n, 2) for n in d["notes"]]
    if d.get("see_also"):
        out += ["", S.bold("See also"), "  " + ", ".join(d["see_also"])]
    if recipe and t.name != "ai-login":
        out += ["", S.bold("Runs") + S.dim("  (from " + t.source + ")")] + [S.dim("  " + r) for r in t.recipe]
    if not d:
        out += ["", S.dim("  (no extended docs yet: add [targets." + t.name + "] to a docs.d/*.toml file)")]
    return "\n".join(out)


def render_param(cat: Catalog, docs: Docs, name: str) -> str:
    d = docs.params.get(name, {})
    users = sorted(t.name for t in cat.targets.values() if name in t.params)
    out = [f"{S.bold(S.cyan(name))} — {d.get('summary', '(undocumented parameter)')}"]
    if name in cat.defaults:
        out.append(f"  {S.dim('default')} {cat.defaults[name]}")
    if d.get("details"):
        out += ["", wrap(d["details"])]
    if d.get("example"):
        out += ["", S.bold("Example"), f"  {S.green('$')} {d['example']}"]
    if name in COMMON_PARAMS:
        out += ["", S.dim("  accepted by every target")]
    elif users:
        out += ["", S.bold("Used by"), wrap(", ".join(users))]
    return "\n".join(out)


def render_index(cat: Catalog, docs: Docs) -> str:
    out = [S.bold(f"pvem {VERSION} — pve-maint command library"), "",
           wrap("Every maintenance task is a target: `pvem <target> [PARAM=value ...]`. Read-only targets run at "
                "once. Most changes preview by default and need APPLY=1 to run. Destructive targets also need "
                "YES=1. In a terminal, ai-login and ai-key ask for confirmation. "
                "Run `pvem` for the dashboard or `pvem shell` for the prompt."), "",
           S.bold("Docs"),
           "  pvem doc <target>      full page for one target (parameters, examples, safety, what it runs)",
           "  pvem doc <PARAM>       one parameter, e.g. pvem doc NODES",
           "  pvem doc <topic>       a guide (list below)",
           "  pvem search <words>    find targets by name or description",
           "  pvem params            every parameter",
           "", S.bold("Topics")]
    for k, v in sorted(docs.topics.items()):
        out.append(f"  {S.cyan(k.ljust(14))} {v.get('title', '')}")
    out += ["", S.bold("Targets")]
    for sec in cat.sections:
        ts = cat.in_section(sec)
        if ts:
            out.append(f"  {S.bold(sec)}")
            out.append(wrap(", ".join(t.name for t in ts), 4))
    return "\n".join(out)


def render_section_list(cat: Catalog, section: str | None = None) -> str:
    out = []
    for sec in cat.sections:
        if section and section.lower() not in sec.lower():
            continue
        ts = cat.in_section(sec)
        if not ts:
            continue
        out.append("\n" + S.bold(sec))
        for t in ts:
            out.append(f"  {S.cyan(t.name.ljust(18))} {S.risk(t.risk).ljust(22 if S.on else 13)} {t.summary}")
    return "\n".join(out).lstrip("\n")


def search(cat: Catalog, docs: Docs, words: list[str]) -> list[Target]:
    words = [w.lower() for w in words if w]
    scored = []
    for t in cat.targets.values():
        d = docs.targets.get(t.name, {})
        hay = {"name": t.name.lower(), "summary": t.summary.lower(),
               "rest": " ".join([d.get("details", ""), " ".join(d.get("notes", [])), t.section]).lower()}
        score = 0
        for w in words:
            score += 5 * (w in hay["name"]) + 3 * (w in hay["summary"]) + 1 * (w in hay["rest"])
        if score and all(any(w in h for h in hay.values()) for w in words):
            scored.append((score, t.name))
    return [cat.targets[n] for _, n in sorted(scored, key=lambda x: (-x[0], x[1]))]


def suggest(cat: Catalog, docs: Docs, word: str) -> str:
    pool = list(cat.targets) + list(docs.topics) + KNOWN_PARAMS
    close = difflib.get_close_matches(word, pool, n=4, cutoff=0.5)
    hits = [t.name for t in search(cat, docs, [word])[:4]]
    names = list(dict.fromkeys(close + hits))
    return ("did you mean: " + ", ".join(names)) if names else "try: pvem search <words>"


def doc_lookup(cat: Catalog, docs: Docs, what: str) -> str | None:
    if what in cat.targets:
        return render_target(cat, docs, cat.targets[what])
    if what.upper() in KNOWN_PARAMS and what.isupper():
        return render_param(cat, docs, what)
    if what in docs.topics:
        title = docs.topics[what].get("title", what)
        return S.bold(title) + "\n\n" + (docs.topic_text(what) or "")
    if what in ("params", "parameters"):
        return render_params(cat, docs)
    return None


def render_params(cat: Catalog, docs: Docs) -> str:
    out = [S.bold("Parameters") + S.dim("  (pvem doc <PARAM> for details)")]
    for p in KNOWN_PARAMS:
        default = f" (default {cat.defaults[p]})" if p in cat.defaults else ""
        out.append(f"  {S.cyan(p.ljust(9))} {param_summary(docs, p)}{default}")
    return "\n".join(out)


def check_docs(cat: Catalog, docs: Docs) -> int:
    missing = [n for n in cat.targets if n not in docs.targets]
    stale = [n for n in docs.targets if n not in cat.targets]
    params = [p for p in KNOWN_PARAMS if p not in docs.params]
    for w in docs.warnings:
        print(f"docs.d error: {w}")
    if missing:
        print("targets without docs:", ", ".join(missing))
    if stale:
        print("docs for unknown targets (ignored):", ", ".join(stale))
    if params:
        print("parameters without docs:", ", ".join(params))
    ok = not (missing or params or docs.warnings)
    print(f"docs check: {len(cat.targets)} targets, {len(docs.targets) - len(stale)} documented, "
          f"{len(KNOWN_PARAMS) - len(params)}/{len(KNOWN_PARAMS)} parameters - {'OK' if ok else 'INCOMPLETE'}")
    return 0 if ok else 1


# ---------------------------------------------------------------- cluster facts (for prompts and completion)
MEMBERS = Path("/etc/pve/.members")
COROSYNC_CONFIGS = (Path("/etc/pve/corosync.conf"), Path("/etc/corosync/corosync.conf"))


class Cluster:
    def __init__(self) -> None:
        self._guests: tuple[float, list[dict]] = (0.0, [])
        try:
            m = json.loads(MEMBERS.read_text())
        except (OSError, ValueError):
            m = {}
        nodelist = m.get("nodelist") or {}
        self.name = (m.get("cluster") or {}).get("name", "?")
        if (m.get("nodename") and not nodelist and not m.get("cluster")
                and not any(p.exists() for p in COROSYNC_CONFIGS)):
            # standalone node: pmxcfs in local mode lists no cluster and no nodes
            self.name, nodelist = "standalone", {m["nodename"]: {"online": 1}}
        self.nodes = sorted(nodelist.keys())
        self.online = {k for k, v in nodelist.items() if v.get("online")}
        self.local = os.uname().nodename.split(".")[0]

    def guests(self) -> list[dict]:
        if time.time() - self._guests[0] > 60 and shutil.which("pvesh"):
            try:
                r = subprocess.run(["pvesh", "get", "/cluster/resources", "--type", "vm", "--output-format", "json"],
                                   capture_output=True, text=True, timeout=20)
                self._guests = (time.time(), json.loads(r.stdout) if r.returncode == 0 else [])
            except (OSError, ValueError, subprocess.TimeoutExpired):
                self._guests = (time.time(), [])
        return self._guests[1]


# ---------------------------------------------------------------- interactive shell
SLASH = {
    "/dashboard": "open the live cluster and capability dashboard",
    "/help": "this help",
    "/doc": "/doc <target|PARAM|topic> - full docs (also: ? <target>, <target> ?)",
    "/search": "/search <words> - find targets",
    "/list": "/list [section words] - targets with risk badges",
    "/sections": "the target sections",
    "/topics": "guides and reference pages",
    "/params": "every parameter",
    "/set": "/set PARAM=value - default for this session (e.g. /set NODES=pve-prod2,pve-dev1)",
    "/unset": "/unset PARAM",
    "/vars": "session defaults now in effect",
    "/nodes": "cluster nodes and which are online",
    "/guests": "guests (VMID, name, node, state)",
    "/ai": "/ai [claude|codex|both|shell] [NODE=host] - open the PVEM Herdr workspace or maintenance shell",
    "/herdr": "/herdr [claude|codex|both] - open the PVEM Herdr workspace",
    "/settings": "settings menu: maintenance config and pvem policy, with sources and locks",
    "/history": "commands run in this session",
    "/clear": "clear the screen",
    "/version": "versions",
    "/quit": "leave (also /exit, Ctrl-D)",
}


class Shell:
    def __init__(self, cat: Catalog, docs: Docs) -> None:
        self.cat, self.docs, self.cluster = cat, docs, Cluster()
        self.vars: dict[str, str] = {}
        self.history: list[str] = []
        self.tty = sys.stdin.isatty() and sys.stdout.isatty()
        self.readline = None
        if self.tty:
            self._setup_readline()

    # --- line editing -------------------------------------------------
    def _setup_readline(self) -> None:
        try:
            import readline
        except ImportError:
            return
        self.readline = readline
        state = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local/state")) / "pve-maint"
        self.histfile = state / "pvem_history"
        try:
            state.mkdir(parents=True, exist_ok=True, mode=0o700)
            if self.histfile.exists():
                readline.read_history_file(self.histfile)
        except OSError:
            pass
        readline.set_history_length(1000)
        readline.set_completer_delims(" \t")
        readline.set_completer(self._complete)
        readline.parse_and_bind("tab: complete")

    def _save_history(self) -> None:
        if self.readline:
            try:
                old = os.umask(0o077)
                self.readline.write_history_file(self.histfile)
                os.umask(old)
            except OSError:
                pass

    def _candidates(self, line: str, text: str) -> list[str]:
        words = line.split()
        first = not words or (len(words) == 1 and not line.endswith(" "))
        if line.lstrip().startswith("/"):
            if first:
                return [s + " " for s in SLASH if s.startswith(text)]
            if words[0] in ("/doc", "/list"):
                pool = list(self.cat.targets) + list(self.docs.topics) + KNOWN_PARAMS
                return [p + " " for p in pool if p.startswith(text)]
            if words[0] in ("/set", "/unset"):
                return self._param_candidates(None, text)
            return []
        if line.lstrip().startswith("?"):
            return [t + " " for t in self.cat.targets if t.startswith(text)]
        if first:
            return [t + " " for t in self.cat.targets if t.startswith(text)]
        return self._param_candidates(self.cat.targets.get(words[0]), text)

    def _param_candidates(self, t: Target | None, text: str) -> list[str]:
        if "=" in text:
            key, val = text.split("=", 1)
            values: list[str] = []
            if key in ("NODE", "TARGET"):
                values = self.cluster.nodes
            elif key in ("NODES", "EXCLUDE"):
                head, _, tail = val.rpartition(",")
                pre = head + "," if head else ""
                chosen = set(head.split(",")) if head else set()
                return [f"{key}={pre}{n}" for n in self.cluster.nodes if n.startswith(tail) and n not in chosen]
            elif key == "VMID":
                values = [str(g["vmid"]) for g in self.cluster.guests()]
            elif key == "GATE":
                values = ["auto", "manual", "auto+manual"]
            elif key in ("FORCE", "ENABLE", "NOEXT"):
                values = ["1"]
            elif key == "FILE":
                base = os.path.dirname(val) or "."
                try:
                    values = [os.path.join(os.path.dirname(val), e) + ("/" if os.path.isdir(os.path.join(base, e)) else "")
                              for e in os.listdir(base)]
                except OSError:
                    values = []
            return [f"{key}={v}" + ("" if v.endswith("/") else " ") for v in values if v.startswith(val)]
        params = (t.required + t.optional()) if t else [p for p in KNOWN_PARAMS if p not in GATE_PARAMS]
        return [p + "=" for p in params if p.startswith(text)]

    def _complete(self, text: str, state: int):
        try:
            opts = self._candidates(self.readline.get_line_buffer(), text)
        except Exception:      # a completer must never raise
            opts = []
        return opts[state] if state < len(opts) else None

    def ask(self, prompt: str) -> str | None:
        try:
            return input(prompt)
        except EOFError:
            return None
        except KeyboardInterrupt:
            print()
            return ""

    def confirm(self, question: str, expect: str | None = None) -> bool:
        hint = f"type {S.bold(expect)} to confirm" if expect else "[y/N]"
        ans = self.ask(f"{S.yellow('?')} {question} {hint} ")
        if ans is None:
            return False
        return ans.strip() == expect if expect else ans.strip().lower() in ("y", "yes")

    # --- display ------------------------------------------------------
    def banner(self) -> None:
        w = min(width(), 78)
        lines = [f"{S.magenta('✻')} {S.bold('pvem')} — pve-maint interactive shell {S.dim(VERSION)}",
                 f"  cluster {S.bold(self.cluster.name)} · node {S.bold(self.cluster.local)} · "
                 f"{len(self.cat.targets)} targets",
                 f"  {S.dim('/help commands · Tab completes · ? <target> docs · changes always dry-run first')}"]
        print(S.dim("╭" + "─" * (w - 2) + "╮"))
        for l in lines:
            print(S.dim("│ ") + l)
        print(S.dim("╰" + "─" * (w - 2) + "╯"))

    def context(self) -> str:
        sel = self.vars.get("NODES", "all nodes")
        bits = [f"nodes: {sel}"] + [f"{k}={v}" for k, v in self.vars.items() if k != "NODES"]
        return S.dim("─ " + " · ".join(bits) + " ─")

    def prompt(self) -> str:
        arrow = "›"
        if S.on and self.readline:
            return f"\001\033[1;36m\002{arrow}\001\033[0m\002 "
        return f"{arrow} "

    def help(self) -> None:
        print(S.bold("Run a target") + S.dim("   e.g.  status   ·   logs SINCE='2 days ago'   ·   reboot-node NODE=pve-dev1"))
        print(wrap("Type a target name and any PARAM=value pairs. Missing required parameters are asked for. "
                   "Targets that change something run as a dry run first; you then decide whether to apply. "
                   "Destructive ones ask you to type the target name."))
        print()
        print(S.bold("Shortcuts"))
        print("  ? <target>        docs for a target (or <target> ?)")
        print("  !<command>        run a command on the selected nodes (target exec), after confirmation")
        print("  Tab               complete targets, PARAM=, node names, VMIDs, files")
        print("  Up/Down, Ctrl-R   history (kept in ~/.local/state/pve-maint/pvem_history)")
        print("  Ctrl-C            cancel the input line or interrupt a running target")
        print()
        print(S.bold("Commands"))
        for k, v in SLASH.items():
            print(f"  {S.cyan(k.ljust(10))} {v}")

    # --- running targets ----------------------------------------------
    def validate(self, t: Target, given: dict[str, str]) -> str | None:
        for k, v in given.items():
            if k not in KNOWN_PARAMS:
                return f"unknown parameter {k} ({suggest(self.cat, self.docs, k)})"
            if k in GATE_PARAMS:
                return f"{k} is handled by the shell: changes always run as a dry run first and then ask you"
            if k not in t.params and k not in COMMON_PARAMS:
                return f"{t.name} doesn't use {k} (it uses: {', '.join(t.required + t.optional()) or 'no parameters'})"
            if t.name == "ai" and k == "TOOL" and v == "both":
                continue
            err = bad_value(k, v)
            if err:
                return err
        return None

    def make_argv(self, t: Target, params: dict[str, str], apply: bool = False, yes: bool = False) -> list[str]:
        argv = ["make", "--no-print-directory", "-f", str(self.cat.makefile), t.name]
        argv += [f"{k}={v}" for k, v in params.items()]
        if apply:
            argv.append("APPLY=1")
        if yes:
            argv.append("YES=1")
        return argv

    def display(self, t: Target, params: dict[str, str], apply=False, yes=False) -> str:
        words = ["pvem", t.name] + [f"{k}={v}" for k, v in params.items()]
        words += (["APPLY=1"] if apply else []) + (["YES=1"] if yes else [])
        return shlex.join(words)

    def execute(self, t: Target, params: dict[str, str], apply=False, yes=False) -> int:
        if not shutil.which("make"):
            print(S.red("GNU make isn't installed on this node: apt install make (or use pve-maint directly)."))
            return 127
        print(S.dim("$ " + self.display(t, params, apply, yes)))
        start = time.time()
        try:
            proc = subprocess.Popen(self.make_argv(t, params, apply, yes))
        except OSError as e:
            print(S.red(f"could not start make: {e}"))
            return 127
        while True:
            try:
                rc = proc.wait()
                break
            except KeyboardInterrupt:
                print(S.yellow("\n(interrupt sent - waiting for the target to stop; Ctrl-C again to keep waiting)"))
                try:
                    proc.send_signal(signal.SIGINT)
                except OSError:
                    pass
        took = time.time() - start
        mark = S.green("✓ done") if rc == 0 else S.red(f"✗ exit {rc}")
        print(f"{mark} {S.dim(f'in {took:.1f}s')}")
        return rc

    def fill_required(self, t: Target, params: dict[str, str]) -> bool:
        for p in t.required:
            if params.get(p):
                continue
            hint = param_summary(self.docs, p)
            choices = ""
            if p in ("NODE", "TARGET"):
                choices = " · ".join(self.cluster.nodes)
            elif p == "VMID":
                choices = " · ".join(f"{g['vmid']} {g.get('name', '')}" for g in self.cluster.guests()[:12])
            print(f"{S.cyan(p)} is required — {hint}")
            if choices:
                print(S.dim("  " + choices))
            val = self.ask(f"  {p}= ")
            if not val or not val.strip():
                print(S.dim("cancelled"))
                return False
            params[p] = val.strip()
        return True

    def run_target(self, name: str, given: dict[str, str]) -> None:
        t = self.cat.targets.get(name)
        if not t:
            print(S.red(f"no target {name!r}") + " - " + suggest(self.cat, self.docs, name))
            return
        if name == "ui":
            self.dashboard()
            return
        if name == "doc":
            self.show_doc("")
            return
        if name == "help":
            self.help()
            return
        params = {k: v for k, v in self.vars.items() if k in t.params or k in COMMON_PARAMS}
        params.update(given)
        err = self.validate(t, params)
        if err:
            print(S.red(err))
            return
        if not self.fill_required(t, params):
            return
        err = self.validate(t, params)
        if err:
            print(S.red(err))
            return
        d = self.docs.targets.get(name, {})
        if d.get("confirm") and not self.confirm(d["confirm"]):
            print(S.dim("cancelled"))
            return
        if t.risk == "as-typed":
            where = params.get("NODES") or ("guest " + params["VMID"] if "VMID" in params else "all nodes")
            print(S.yellow(f"runs exactly as typed on {where}: ") + params.get("CMD", ""))
            if not self.confirm("Run it?"):
                print(S.dim("cancelled"))
                return
            self.execute(t, params)
            return
        if t.risk == "read":
            self.execute(t, params)
            return
        # change / destructive: dry run, then decide
        print(S.bold("Dry run") + S.dim(" - shows what would happen, changes nothing"))
        rc = self.execute(t, params)
        if rc != 0:
            print(S.yellow("The dry run failed, so there is nothing to apply. Fix the problem above and try again."))
            return
        if t.risk == "destructive":
            print(S.red(f"{name} is destructive: it needs APPLY=1 YES=1 and can't be undone."))
            if not self.confirm("Apply it for real?", expect=name):
                print(S.dim("not applied"))
                return
            self.execute(t, params, apply=True, yes=True)
        else:
            if not self.confirm("Apply these changes?"):
                print(S.dim("not applied"))
                return
            self.execute(t, params, apply=True)

    # --- input dispatch -----------------------------------------------
    def parse(self, line: str) -> tuple[str, dict[str, str]] | None:
        try:
            words = shlex.split(line)
        except ValueError as e:
            print(S.red(f"can't parse that line: {e}"))
            return None
        name, params = words[0], {}
        for w in words[1:]:
            if "=" not in w:
                print(S.red(f"expected PARAM=value, got {w!r}") + S.dim("  (quote values with spaces: SINCE='2 days ago')"))
                return None
            k, v = w.split("=", 1)
            params[k] = v
        return name, params

    def slash(self, line: str) -> bool:
        cmd, _, rest = line.partition(" ")
        rest = rest.strip()
        if cmd in ("/quit", "/exit", "/q"):
            return False
        if cmd == "/dashboard":
            self.dashboard()
        elif cmd == "/help":
            self.help()
        elif cmd == "/doc":
            self.show_doc(rest)
        elif cmd in ("/ai", "/herdr"):
            tool, _, extra = rest.partition(" ")
            if not tool:
                self.run_target("ai", {})
            elif tool not in ("claude", "codex", "both", "shell"):
                print(S.red("/ai claude, /ai codex, /ai both or /ai shell"))
            else:
                parsed = self.parse(f"ai-shell {extra}" if tool == "shell" else f"ai TOOL={tool} {extra}")
                if parsed:
                    self.run_target(*parsed)
        elif cmd == "/settings":
            self.settings()
        elif cmd == "/search":
            hits = search(self.cat, self.docs, rest.split())
            if not hits:
                print("no matches")
            for t in hits[:15]:
                print(f"  {S.cyan(t.name.ljust(18))} {S.risk(t.risk)} {t.summary}")
        elif cmd == "/list":
            page(render_section_list(self.cat, rest or None) or "no such section")
        elif cmd == "/sections":
            for s in self.cat.sections:
                print(f"  {s} {S.dim('(' + str(len(self.cat.in_section(s))) + ')')}")
        elif cmd == "/topics":
            for k, v in sorted(self.docs.topics.items()):
                print(f"  {S.cyan(k.ljust(14))} {v.get('title', '')}")
        elif cmd == "/params":
            print(render_params(self.cat, self.docs))
        elif cmd == "/set":
            if "=" not in rest:
                print("usage: /set PARAM=value")
            else:
                k, v = rest.split("=", 1)
                k = k.strip()
                if k not in KNOWN_PARAMS or k in GATE_PARAMS | FREE_TEXT:
                    print(S.red(f"can't set {k} for the session"))
                elif bad_value(k, v.strip()):
                    print(S.red(bad_value(k, v.strip())))
                else:
                    self.vars[k] = v.strip()
                    print(S.dim(f"{k}={v.strip()} applies to every target that uses it, until /unset {k}"))
        elif cmd == "/unset":
            self.vars.pop(rest, None)
        elif cmd == "/vars":
            print("\n".join(f"  {k}={v}" for k, v in self.vars.items()) or "  (none: targets use their defaults)")
        elif cmd == "/nodes":
            for n in self.cluster.nodes:
                state = S.green("online") if n in self.cluster.online else S.red("offline")
                print(f"  {n.ljust(12)} {state}{S.dim('  (this node)') if n == self.cluster.local else ''}")
            print(S.dim("  limit targets to some nodes: /set NODES=a,b"))
        elif cmd == "/guests":
            for g in sorted(self.cluster.guests(), key=lambda g: g["vmid"]):
                print(f"  {str(g['vmid']).ljust(5)} {g.get('type', ''):5} {g.get('name', '')[:28]:28} "
                      f"{g.get('node', ''):10} {g.get('status', '')}")
        elif cmd == "/history":
            print("\n".join(f"  {i + 1:3} {h}" for i, h in enumerate(self.history)) or "  (nothing yet)")
        elif cmd == "/clear":
            print("\033[2J\033[H", end="")
        elif cmd == "/version":
            print(f"  pvem {VERSION} · makefile {self.cat.makefile} · {len(self.cat.files)} make file(s) loaded")
        else:
            print(S.red(f"unknown command {cmd}") + " - /help lists them")
        return True

    def show_doc(self, what: str) -> None:
        if not what:
            page(render_index(self.cat, self.docs))
            return
        text = doc_lookup(self.cat, self.docs, what)
        page(text) if text else print(S.red(f"no docs for {what!r}") + " - " + suggest(self.cat, self.docs, what))

    def handle(self, line: str) -> bool:
        line = line.strip()
        if not line:
            return True
        self.history.append(line)
        if line.startswith("/"):
            return self.slash(line)
        if line in ("?", "help"):
            self.help()
            return True
        if line.startswith("?"):
            self.show_doc(line[1:].strip())
            return True
        if line.endswith(" ?"):
            self.show_doc(line[:-2].strip().split()[0])
            return True
        if line.startswith("!"):
            cmd = line[1:].strip()
            if cmd:
                self.run_target("exec", {"CMD": cmd})
            return True
        if line in ("quit", "exit"):
            return False
        parsed = self.parse(line)
        if parsed:
            self.run_target(*parsed)
        return True

    def settings(self) -> int:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import pvem_settings
        return pvem_settings.Menu(self.ask).loop()

    def dashboard(self, once=False) -> int:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import pvem_dashboard
        return pvem_dashboard.open_dashboard(self, once)

    def loop(self) -> int:
        self.banner()
        for w in self.docs.warnings:
            print(S.yellow(f"docs.d: {w}"))
        try:
            while True:
                print(self.context())
                line = self.ask(self.prompt())
                if line is None:
                    print()
                    break
                if not self.tty and line:
                    print(line)            # echo piped input so transcripts read naturally
                if not self.handle(line):
                    break
                print()
        finally:
            self._save_history()
        return 0


# ---------------------------------------------------------------- entry point
def default_makefile() -> Path:
    src = HERE / "Makefile"
    return src if src.is_file() else INSTALLED_MK


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="pvem", description="pve-maint interactive shell and docs")
    ap.add_argument("--makefile", type=Path, default=None, help=argparse.SUPPRESS)
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("shell", help="interactive command prompt")
    dash = sub.add_parser("dashboard", aliases=["ui"], help="interactive dashboard")
    dash.add_argument("--once", action="store_true", help="print one snapshot and exit")
    d = sub.add_parser("doc", aliases=["docs"], help="docs for a target, parameter or topic")
    d.add_argument("what", nargs="?")
    d.add_argument("--check", action="store_true", help="fail if any target or parameter lacks docs")
    d.add_argument("--no-recipe", action="store_true", help="omit the 'Runs' section")
    s = sub.add_parser("search", help="find targets")
    s.add_argument("words", nargs="+")
    sub.add_parser("params", help="every parameter")
    sub.add_parser("topics", help="guides")
    sub.add_parser("sections", help="targets by section")
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(line_buffering=True)   # keep our lines in order with the child's output
    makefile = args.makefile or default_makefile()
    if not makefile.is_file():
        print(f"pvem: no Makefile at {makefile}", file=sys.stderr)
        return 2
    cat, docs = Catalog(makefile), Docs(makefile)
    if args.cmd in (None, "dashboard", "ui", "shell"):
        shell = Shell(cat, docs)
        if args.cmd == "shell" or (args.cmd == "ui" and not shell.tty and not args.once):
            return shell.loop()
        return shell.dashboard(getattr(args, "once", False))
    if args.cmd in ("doc", "docs"):
        if args.check:
            return check_docs(cat, docs)
        if not args.what:
            page(render_index(cat, docs))
            return 0
        text = doc_lookup(cat, docs, args.what)
        if args.no_recipe and args.what in cat.targets:
            text = render_target(cat, docs, cat.targets[args.what], recipe=False)
        if text is None:
            print(f"pvem: no docs for {args.what!r} - {suggest(cat, docs, args.what)}", file=sys.stderr)
            return 1
        page(text)
        return 0
    if args.cmd == "search":
        hits = search(cat, docs, args.words)
        for t in hits[:20]:
            print(f"  {S.cyan(t.name.ljust(18))} {S.risk(t.risk)} {t.summary}")
        if not hits:
            print("no matches")
        return 0 if hits else 1
    if args.cmd == "params":
        print(render_params(cat, docs))
    elif args.cmd == "topics":
        for k, v in sorted(docs.topics.items()):
            print(f"  {S.cyan(k.ljust(14))} {v.get('title', '')}")
    elif args.cmd == "sections":
        page(render_section_list(cat))
    return 0


if __name__ == "__main__":
    try:
        rc = main(sys.argv[1:])
        sys.stdout.flush()
        sys.exit(rc)
    except BrokenPipeError:
        # A short consumer such as head can exit before Python flushes the last block.
        with open(os.devnull, "w") as sink:
            os.dup2(sink.fileno(), sys.stdout.fileno())
        sys.exit(0)
