"""Closed schemas for the paired device and the site-only session broker."""
import re
import time
import uuid

from .context import require

PROVIDERS = ("claude", "codex")
FIELDS = {
    "session.list": (set(), {"sessions"}),
    "session.start": ({"provider", "confirm"}, {"session"}),
    "session.watch": ({"session_id"}, {"session", "text"}),
    "session.claim": ({"session_id"}, {"session", "lease", "lease_expires"}),
    "session.send": ({"session_id", "lease", "text"}, {"session"}),
    "session.release": ({"session_id", "lease"}, {"session"}),
    "session.end": ({"session_id", "lease", "confirm"}, {"session"}),
}
METHODS = tuple(FIELDS)
LEASE_SECONDS = 120
SENSITIVE = re.compile(r"(?i)-----BEGIN [A-Z ]*PRIVATE KEY|\bbearer\s+\S+|\bsk-[a-z0-9_-]{12,}"
                       r"|\b(?:password|api[_ -]?key|access[_ -]?token|secret)\s*[:=]\s*\S+")


def session_id(value):
    require(type(value) is str and str(uuid.UUID(value, version=4)) == value)


def lease(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{32}", value))


def display(text):
    require(type(text) is str and len(text.encode()) <= 4096)
    require(all(c.isprintable() or c == "\n" for c in text) and not SENSITIVE.search(text))


def validate_request(req):
    method, args = req["method"], req["args"]
    require(type(args) is dict and set(args) == FIELDS[method][0] | {"issued_at"})
    require(type(args["issued_at"]) is int and -5 <= int(time.time()) - args["issued_at"] <= 30)
    if "session_id" in args:
        session_id(args["session_id"])
    if "lease" in args:
        lease(args["lease"])
    if method == "session.start":
        require(args["confirm"] is True and args["provider"] in PROVIDERS)
    if method == "session.end":
        require(args["confirm"] is True)
    if method == "session.send":
        text = args["text"]
        require(type(text) is str and text.isprintable() and len(text.encode()) <= 512)
        require(text.strip() and not text.lstrip().startswith(("/", "!")))


def summary(item):
    require(type(item) is dict and set(item) == {"session_id", "provider", "state", "controlled"})
    session_id(item["session_id"])
    require(item["provider"] in PROVIDERS and item["state"] in ("ready", "uncertain", "ended"))
    require(type(item["controlled"]) is bool and (item["state"] == "ready" or not item["controlled"]))


def validate_result(req, result, expires):
    method, args = req["method"], req["args"]
    require(type(result) is dict and set(result) == FIELDS[method][1])
    if method == "session.list":
        require(type(result["sessions"]) is list and len(result["sessions"]) <= 1)
        for item in result["sessions"]:
            summary(item)
        return
    item = result["session"]
    summary(item)
    if method == "session.start":
        require(item["provider"] == args["provider"] and not item["controlled"])
    else:
        require(item["session_id"] == args["session_id"])
    if method == "session.watch":
        display(result["text"])
        require(item["state"] == "ready" or not result["text"])
    if method == "session.send":
        require(item["state"] == "ready")
    if method == "session.claim":
        lease(result["lease"])
        now = int(time.time())
        require(item["controlled"] and type(result["lease_expires"]) is int)
        require(now < result["lease_expires"] <= min(expires, now + LEASE_SECONDS))
    if method == "session.release":
        require(not item["controlled"])
    if method == "session.end":
        require(item["state"] in ("ended", "uncertain") and not item["controlled"])
