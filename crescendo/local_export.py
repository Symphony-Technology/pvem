"""One fixed, root-only local inventory publication. No request or command input."""
from contextlib import contextmanager
import fcntl
import grp
import os
import select
import stat
import subprocess
import sys
import tempfile
import time

if __name__ == "__main__":
    sys.path.insert(0, "/usr/lib/pvem-workspaces")

from crescendo import context as ctx, feature, local_snapshot, site_discovery
from crescendo.context import require

_LIMIT = 4 * 1024 * 1024
_ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C", "LC_ALL": "C"}


class _Failure(ValueError):
    def __init__(self, code):
        self.code = code


@contextmanager
def _stage(code):
    """Only the fixed stage number crosses the service boundary."""
    try:
        yield
    except _Failure:
        raise
    except Exception:
        raise _Failure(code) from None


def _get(query, node):
    # --noproxy must precede get. pvesh must refuse any non-local dispatch.
    paths = {
        "status": ["/nodes/" + ctx.identifier(node) + "/status"],
        "guests": ["/cluster/resources", "--type", "vm"],
        "storage": ["/cluster/resources", "--type", "storage"],
    }
    args = ["/usr/bin/pvesh", "--noproxy", "get", *paths[query], "--output-format", "json"]
    deadline = time.monotonic() + 5
    data = bytearray()
    with subprocess.Popen(args, shell=False, env=_ENV, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as proc:
        try:
            while True:
                remaining = deadline - time.monotonic()
                require(remaining > 0 and select.select([proc.stdout], [], [], remaining)[0])
                chunk = proc.stdout.read1(min(65536, _LIMIT + 1 - len(data)))
                if not chunk:
                    break
                data.extend(chunk)
                require(len(data) <= _LIMIT)
            require(proc.wait(timeout=max(0, deadline - time.monotonic())) == 0)
            require(time.monotonic() < deadline)
        finally:
            if proc.poll() is None:
                proc.kill()
    return ctx.decode(data)


def _scope(*, final=False):
    with _stage(28 if final else 22):
        require(feature.enabled())
        row = ctx.context("inventory", allow_unbound=True)
        require(ctx.local_inventory("inventory", row) and row["change"] == "inventory")
    with _stage(28 if final else 23):
        members = site_discovery.membership()
        require(members["cluster"]["name"] == row["site"] and members["nodename"] == row["node"])
        flags = dict(quorate=members["cluster"]["quorate"], online=members["nodelist"][row["node"]]["online"])
        require(all(type(v) is int and v in (0, 1) for v in flags.values()))
    return row, flags


def _inventory(node, flags, stamp):
    with _stage(24):
        status = _get("status", node)
    with _stage(25):
        require(type(status) is dict and status.get("node", node) == node)
        metrics = dict(cpu=status["cpu"], maxcpu=status["cpuinfo"]["cpus"], uptime=status["uptime"],
                       mem=status["memory"]["used"], maxmem=status["memory"]["total"])
    with _stage(26):
        guests = _get("guests", node)
    with _stage(27):
        require(type(guests) is list)
        visible = running = 0
        for guest in guests:
            require(type(guest) is dict and type(guest["node"]) is str)
            if guest["node"] != node:
                continue
            require(guest["type"] in ("qemu", "lxc") and guest["status"] in ("running", "stopped", "paused"))
            visible += 1
            running += guest["status"] == "running"
    return dict(observed_at=stamp, node=metrics, visible_guests=visible, running=running, **flags)


def _capacity(row, inventory):
    if inventory["online"] != 1 or inventory["quorate"] != 1:
        return None
    # The live node storage endpoint may activate storage, even for GET.
    # Only use the local cluster resource cache. Standard PVE rows lack
    # avail. Never estimate it from maxdisk - disk (reserved space).
    try:
        entries = _get("storage", row["node"])
        require(type(entries) is list)
        stores = []
        for entry in entries:
            require(type(entry) is dict and type(entry["node"]) is str)
            if entry["node"] != row["node"]:
                continue
            require(entry["type"] == "storage" and entry["status"] == "available")
            stores.append(dict(storage=entry["storage"], total=entry["maxdisk"], used=entry["disk"],
                               avail=entry["avail"], shared=entry["shared"]))
        result = dict(site=row["site"], node=row["node"], observed_at=inventory["observed_at"],
                      quorate=1, online=1, storage=sorted(stores, key=lambda store: store["storage"]))
        result.update({k: inventory["node"][k] for k in ("cpu", "maxcpu", "mem", "maxmem")})
        local_snapshot.validate(result, row, "fleet.capacity", time.time(), allow_unbound=True)
        return result
    except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.SubprocessError):
        return None


def _publish(directory, reader):
    row, flags = _scope()
    revision = ctx.digest(row)
    inventory = _inventory(row["node"], flags, int(time.time()))
    with _stage(25):
        local_snapshot.validate(inventory, row, "fleet.read", time.time(), allow_unbound=True)
    capacity = _capacity(row, inventory)
    data = ctx.encode(dict(revision=revision, inventory=inventory, capacity=capacity))
    require(len(data) <= 8192)
    with tempfile.NamedTemporaryFile(dir=directory, delete=False) as tmp:
        try:
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())
            current, final_flags = _scope(final=True)
            with _stage(28):
                require(ctx.digest(current) == revision and final_flags == flags)
                local_snapshot.validate(inventory, current, "fleet.read", time.time(), allow_unbound=True)
            os.fchown(tmp.fileno(), -1, reader)
            os.fchmod(tmp.fileno(), 0o640)
            require(os.fstat(tmp.fileno()).st_gid == reader)
            os.replace(tmp.name, directory / "snapshot.json")
        finally:
            try:
                os.unlink(tmp.name)
            except FileNotFoundError:
                pass


def _reader_directory(directory, reader):
    # Leave the systemd-owned parent root:root across timer activations.
    # Otherwise systemd may recursively reset the published file's group.
    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass
    else:
        fd = os.open(directory, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
        try:
            os.fchown(fd, -1, reader)
            os.fchmod(fd, 0o750)
        except BaseException:
            directory.rmdir()
            raise
        finally:
            os.close(fd)
    info = directory.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and info.st_gid == reader)
    require(stat.S_IMODE(info.st_mode) == 0o750)


def export():
    with _stage(20):
        # pmxcfs authenticates the primary GID of the pvesh process. The
        # snapshot reader is a supplementary group for owned files only.
        require(sys.platform == "linux" and os.geteuid() == os.getegid() == 0)
        reader = grp.getgrnam("pvem-reader").gr_gid
        require(reader > 0 and reader in os.getgroups())
    with _stage(21):
        directory = local_snapshot.RUNTIME
        for path in directory.parents:
            info = path.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022)
        info = directory.parent.lstat()
        require(stat.S_IMODE(info.st_mode) == 0o711 and info.st_gid == 0)
        fd = os.open(directory.parent, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY)
    try:
        with _stage(21):
            require(os.path.samestat(info, os.fstat(fd)))
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            _reader_directory(directory, reader)
        try:
            with _stage(29):
                _publish(directory, reader)
        except BaseException:
            with _stage(29):
                (directory / "snapshot.json").unlink(missing_ok=True)
            raise
    finally:
        os.close(fd)


def main():
    if len(sys.argv) != 1:
        return 20
    try:
        export()
        return 0
    except _Failure as error:
        return error.code
    except Exception:
        return 29


if __name__ == "__main__":
    sys.exit(main())
