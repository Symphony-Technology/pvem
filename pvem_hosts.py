"""Cluster-wide AI host profiles. The original TOML remains the default host."""
import json
import re
from pathlib import Path

ROOT = Path("/etc/pve")
FIELDS = ("template", "first_slot", "slots", "max_sessions", "storage", "bridge",
          "auth_codex", "auth_claude")


def profile_path(node):
    if not isinstance(node, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", node):
        raise ValueError("invalid sandbox node")
    return ROOT / f"pve-maint-ai-host-{node}.json"


def image_path(conf):
    if conf["node"] == conf.get("_default", conf["node"]):
        return ROOT / "pve-maint-ai-image.json"
    return ROOT / f"pve-maint-ai-image-{conf['node']}.json"


def ids(c):
    return {c["template"], *range(c["first_slot"], c["first_slot"] + c["slots"])}


def validate(profiles):
    used = set()
    for name, c in profiles.items():
        profile_path(name)
        if (any(type(c[k]) is not int for k in ("template", "first_slot", "max_sessions", "slots"))
                or not 1 <= c["max_sessions"] <= c["slots"] <= 64
                or not 100 <= c["template"] <= 999999999
                or not 100 <= c["first_slot"] <= 1000000000 - c["slots"]
                or any(not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9._-]{0,63}", c[k]) for k in ("storage", "bridge"))):
            raise ValueError(f"invalid sandbox settings for {name}")
        group = ids(c)
        if len(group) != c["slots"] + 1 or group & used:
            raise ValueError(f"overlapping sandbox VM IDs for {name}")
        used.update(group)
    return sorted(used)


def profiles(base):
    default = base["node"]
    result = {default: dict(base)}
    for path in sorted(ROOT.glob("pve-maint-ai-host-*.json")):
        data = json.loads(path.read_text())
        name = data["node"]
        if path != profile_path(name) or set(data) - {"node", *FIELDS}:
            raise ValueError(f"invalid host profile {path}")
        if name != default and not {"template", "first_slot", "storage"} <= data.keys():
            raise ValueError(f"incomplete host profile {path}")
        c = dict(base)
        if name != default:
            for k in ("auth_codex", "auth_claude"):
                c.pop(k, None)
        result[name] = dict(c, **data)
    reserved = validate(result)
    for c in result.values():
        c.update(_default=default, _reserved=reserved)
    return result


def placement(conf, used, node, storage):
    """Return a lower-is-better pressure score, display string and any hard exclusion."""
    stats = [f"{used}/{conf['max_sessions']} slots used"]
    pressures = [used / conf["max_sessions"]]
    if node.get("status", "online") != "online":
        return None, "", "offline"
    if storage.get("status", "available") != "available":
        return None, "", "storage unavailable"
    if storage.get("maxdisk") and storage.get("disk") is not None:
        free = storage["maxdisk"] - storage["disk"]
        if free < 1024**3:
            return None, "", "less than 1 GiB free on template storage"
        stats.append(f"{free/1024**3:.0f} GiB disk free")
    if node.get("cpu") is not None:
        pressures.append(node["cpu"])
        stats.append(f"{node['cpu']:.0%} CPU")
    if node.get("maxmem") and node.get("mem") is not None:
        free = node["maxmem"] - node["mem"]
        required = conf["memory"] * 1024**2
        if free < required:
            return None, "", "insufficient free memory"
        pressures.append((node["mem"] + required) / node["maxmem"])
        stats.append(f"{free/1024**3:.1f} GiB RAM free")
    incomplete = len(pressures) < 3 or not storage.get("maxdisk") or storage.get("disk") is None
    if incomplete:
        stats.append("partial metrics")
    return (incomplete, sum(pressures) / len(pressures)), " · ".join(stats), ""
