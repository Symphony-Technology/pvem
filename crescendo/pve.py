"""Verified, single-origin HTTPS access. No proxy, redirects or CLI fallback."""
import hashlib
import http.client
import os
import re
import ssl
from pathlib import Path
from urllib.parse import urlencode

from . import context as ctx
from .context import require


def destination():
    config = ctx.protected(ctx.BASE / "api.json")
    require(set(config) == {"host", "port", "reader", "executor"})
    require(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", config["host"]))
    require(type(config["port"]) is int and 0 < config["port"] <= 65535)
    for role in ("reader", "executor"):
        require(re.fullmatch(r"[A-Za-z0-9_.-]+@pve![A-Za-z0-9_.-]+", config[role]))
    require(config["reader"].split("!")[0] != config["executor"].split("!")[0])
    ca = ctx.protected_bytes(ctx.BASE / "pve-ca.pem", 1048576)
    require(ca)
    return config, ca, ctx.digest({"api": config, "ca_sha256": hashlib.sha256(ca).hexdigest()})


class Reader:
    def __init__(self):
        config, ca, self.policy_digest = destination()
        self.host, self.port = config["host"], config["port"]
        self.identity = config[self.role]
        secret = (Path(os.environ["CREDENTIALS_DIRECTORY"]) / "api-token").read_text().strip()
        require(re.fullmatch(r"[a-zA-Z0-9_-]{16,256}", secret))
        self.auth = "PVEAPIToken=" + self.identity + "=" + secret
        self.tls = ssl.create_default_context(cadata=ca.decode("ascii"))
        self.tls.minimum_version = ssl.TLSVersion.TLSv1_2

    role = "reader"

    def get(self, path):
        return self._request(path)

    def _request(self, path, form=None):
        require(form is None or self.role == "executor")
        require(destination()[2] == self.policy_digest)
        headers = {"Authorization": self.auth, "Accept": "application/json"}
        body = None
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            body = urlencode(form)
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.tls, timeout=8)
        try:
            conn.request("GET" if form is None else "POST", "/api2/json" + path, body, headers)
            response = conn.getresponse()
            require(response.status == 200)
            data = response.read(2**20 + 1)
            require(len(data) <= 2**20)
            result = ctx.decode(data)
            require(not result.get("errors"))
            return result["data"]
        finally:
            conn.close()


class Executor(Reader):
    role = "executor"

    def clone(self, args, pool):
        return self._request(f"/nodes/{args['node']}/qemu/{args['template']}/clone",
                             {"newid": args["vmid"], "name": args["name"], "full": 1,
                              "storage": args["storage"], "pool": pool})
