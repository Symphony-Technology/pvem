# jev

Risk classifier for the commands the pvem AI sandbox asks to run (`run_command` MCP tool). A Cloudflare
Worker that asks a Workers AI model for a typed verdict and validates it on both ends.

jev only advises. pvem's own rules (`pvem_gate.py`) set a floor that jev can raise but never lower, and a
command runs without the operator only when both say low. jev unreachable or invalid = the operator decides.

## Deploy

```sh
cd jev
umask 077
openssl rand -hex 32 | tr -d '\n' > /run/jev-token
sha256sum /run/jev-token | cut -d ' ' -f 1 | npx wrangler secret put JEV_TOKEN_SHA256
npx wrangler deploy             # prints https://jev.<subdomain>.workers.dev
```

The Worker expects a SHA256 digest in lowercase hex. For an upgrade, deploy the digest binding
with the new code. Store the original 64-character token in the operator vault and remove the
temporary file after enrollment. A local contract test uses a bundled ES module and simulated
inference (`node test.mjs /path/to/worker.mjs`).

## Connect pvem (on each node that runs `pvem ai`)

```sh
pvem ai-jev URL=https://jev.<subdomain>.workers.dev/classify APPLY=1   # token at a hidden prompt
pvem ai-jev          # on any node: shows the setup and self-tests jev
```

## Contract

Request `{command, target, why, floor}`; reply `{risk, category, mutates, touches_secrets, reasons[], model}`
with `risk` in low/medium/high/critical and `category` in read/diagnose/change/destructive/secrets/network/other.
The command, target node, supplied reason and local risk floor go to the Worker. Command output stays with PVEM.
