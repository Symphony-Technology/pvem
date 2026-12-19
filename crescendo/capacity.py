"""One fresh, scoped fleet.capacity result. No guest or volume enumeration."""
import re
import time

from .context import require

TTL = 120
FIELDS = {"observed_at", "site", "node", "online", "quorate", "cpu", "maxcpu", "mem", "maxmem", "storage"}
STORE = ("storage", "total", "used", "avail", "shared")


def _integer(value, minimum=0, maximum=2**63 - 1):
    require(type(value) is int and minimum <= value <= maximum)


def validate(result, binding, now):
    """Require a complete sample matching the independently trusted enrollment."""
    require(type(result) is dict and set(result) == FIELDS)
    require(result["site"] == binding["site"] and result["node"] == binding["node"])
    _integer(result["observed_at"], 1)
    require(0 <= now - result["observed_at"] < TTL)
    for flag in ("online", "quorate"):
        _integer(result[flag], 1, 1)
    require(type(result["cpu"]) in (int, float) and 0 <= result["cpu"] <= 1)
    _integer(result["maxcpu"], 1)
    _integer(result["maxmem"], 1)
    _integer(result["mem"], 0, result["maxmem"])
    stores = result["storage"]
    require(type(stores) is list and 1 <= len(stores) <= 32)
    previous = ""
    for item in stores:
        require(type(item) is dict and set(item) == set(STORE))
        name = item["storage"]
        require(type(name) is str and re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{0,63}", name))
        require(name > previous)
        previous = name
        _integer(item["shared"], 0, 1)
        _integer(item["total"], 1)
        _integer(item["used"], 0, item["total"])
        # Reserved blocks may leave less space available than total minus used.
        _integer(item["avail"], 0, item["total"] - item["used"])


def collect(api, row):
    from .operations import membership

    # Timestamp the beginning of the read. Never refresh a timestamp on delivery.
    observed = int(time.time())
    quorate, online = membership(api, row)
    _integer(quorate, 1, 1)
    _integer(online, 1, 1)
    base = "/nodes/" + row["node"]
    status = api.get(base + "/status")
    stores = api.get(base + "/storage")
    require(type(stores) is list and 1 <= len(stores) <= 32)
    storage = []
    for item in stores:
        _integer(item["active"], 1, 1)
        _integer(item["enabled"], 1, 1)
        storage.append({key: item[key] for key in STORE})
    result = dict(observed_at=observed, site=row["site"], node=row["node"],
                  online=online, quorate=quorate, cpu=status["cpu"], maxcpu=status["cpuinfo"]["cpus"],
                  mem=status["memory"]["used"], maxmem=status["memory"]["total"],
                  storage=sorted(storage, key=lambda item: item["storage"]))
    validate(result, row, time.time())
    return result
