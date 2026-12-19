"""Local consent for one enrolled inventory reader, independent of its signed row."""
import os
import re
import stat
import tempfile

from . import context as ctx, enrollment_bundle, pairing, pve
from .context import require

KEY, DEVICE = "inventory", "mac-read"


class AccessError(ValueError):
    """Safe for the local console. Never include file contents or platform errors."""


def _binding(row, reviewed=None):
    # Read only the public API policy and CA, never the credential or the API.
    marker = ctx.BASE / "enabled"
    require(ctx.protected_bytes(marker, 2) == b"1\n" and stat.S_IMODE(marker.lstat().st_mode) == 0o644)
    require(row["devices"] == {DEVICE: "read"} and row["provision"] is None)
    if not ctx.local_inventory(KEY, row):
        require(set(row["controls"]) == {"api"} and row["controls"]["api"] == pve.destination()[2])
    revision = ctx.digest(row)
    nonce, public = pairing.enrolled_key(KEY, DEVICE, revision)
    if reviewed is not None:
        require(reviewed == (revision, nonce, pairing.fingerprint(public)))
    digest = ctx.digest(["pvem-agent-logs-v1", KEY, DEVICE, revision, nonce, public])
    return ctx.encode({"digest": digest})


def _policy():
    path = ctx.BASE / "log-access.json"
    try:
        data = ctx.protected_bytes(path, 128)
    except FileNotFoundError:
        return None
    require(stat.S_IMODE(path.lstat().st_mode) == 0o644)
    require(re.fullmatch(rb'\{"digest":"[a-f0-9]{64}"\}', data))
    return data


def authorize(key, device, row):
    require((key, device) == (KEY, DEVICE))
    try:
        require(_binding(row) == _policy())
    except (OSError, ValueError, KeyError, TypeError):
        raise AccessError("Remote logs require local approval for the current inventory reader.") from None


def allowed() -> bool:
    try:
        authorize(KEY, DEVICE, ctx.context(KEY))
        return True
    except (OSError, ValueError, KeyError, TypeError):
        return False


def enable(reviewed):
    """Called after local confirmation under the CLI lifecycle lock."""
    try:
        require(os.geteuid() == 0 and type(reviewed) is tuple and len(reviewed) == 3)
        # Serialize with both bundle and legacy enrollment/revocation.
        with enrollment_bundle._locked(ctx.BASE / "pending", timeout=5):
            data = _binding(ctx.context(KEY), reviewed)
            if _policy() == data:
                return
            path = ctx.BASE / "log-access.json"
            with tempfile.NamedTemporaryFile(dir=ctx.BASE, delete=False) as tmp:
                try:
                    tmp.write(data)
                    tmp.flush()
                    os.fchmod(tmp.fileno(), 0o644)
                    os.fsync(tmp.fileno())
                    require(_binding(ctx.context(KEY), reviewed) == data)
                    os.replace(tmp.name, path)
                finally:
                    try:
                        os.unlink(tmp.name)
                    except FileNotFoundError:
                        pass
            try:
                enrollment_bundle._sync(ctx.BASE)
                require(allowed())
            except BaseException:
                path.unlink()
                enrollment_bundle._sync(ctx.BASE)
                raise
    except (OSError, ValueError, KeyError, TypeError):
        raise AccessError("Cannot enable remote logs. Check setup, inventory pairing and policy permissions.") from None


def disable():
    """Allow revocation even after the reader expires or its context disappears."""
    try:
        require(os.geteuid() == 0)
        if _policy() is None:
            return
        with enrollment_bundle._locked(ctx.BASE / "pending", timeout=5):
            if _policy() is not None:
                (ctx.BASE / "log-access.json").unlink()
                enrollment_bundle._sync(ctx.BASE)
    except (OSError, ValueError):
        raise AccessError("Cannot remove remote log access. Check the protected log policy.") from None
