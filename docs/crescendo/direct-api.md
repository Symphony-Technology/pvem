# CW-06 · Direct PVEM connection and Proxmox integration

**Decision.** Ship PVEM as a Crescendo-maintained Debian add-on. Keep the Proxmox web assets and API proxy unmodified. The [Proxmox API proxy](https://github.com/proxmox/pve-docs/blob/master/pveproxy.adoc) already serves HTTPS on TCP 8006. A coordinator can use that API with its scoped PVE identity. Never attach an unrelated handler to the proxy.

A [community discussion of web UI overlays](https://forum.proxmox.com/threads/pve-ui-overlays-let-several-pve-web-ui-add-ons-coexist-without-fighting-over-index-html-tpl.187518/) documents the upgrade and coexistence issues. No supported general-purpose web UI plugin interface was identified. [Proxmox Solution Providers](https://www.proxmox.com/en/partners/find-partner/all/partner/omnissa) include software integrations. Confirm eligibility with Proxmox before representing PVEM as endorsed or using an official partner label.

## Acceptance criteria for an SSH-free read

1. Use a private HTTPS endpoint, for example TCP 8443 on the worker. This is a proposed configurable port, with no default listener. An authorized LAN, VPN or mesh route must already exist. No vendor relay or forwarding.
2. Require TLS 1.3 with the hybrid X25519MLKEM768 group, a pinned worker identity, DNS verification and client certificate validation. Reject an unsupported runtime, an unpaired certificate from the same issuer, a hostname mismatch and a classical-only peer. The certificate signatures are separate and classical.
3. The operator maps a device certificate fingerprint to one context, device, revision and enrollment generation. Recheck the mapping before releasing a response. The client cannot select wider permissions, supply a URL, run a CLI command, write a clone, attach to a terminal or receive the upstream credential.
4. Accept only a bounded POST to `/v1/observe` with the existing request envelope for `fleet.read` or `agent.snapshot`. Return a bounded result for the same request ID and revision. Test policy changes and revocation mid-request. Never retry using SSH on a failed direct connection.
5. The experiment uses local socket pairs, temporary certificates and synthetic results. No package, system account, firewall, SSH policy, NAS, cluster or network setting changes. A working test does not enable this path in the Mac app.

## Before enabling a private port

- In Workspaces offer a separate **Direct HTTPS** enrollment. Generate a new non-exportable client identity on the Mac, send a certificate signing request, verify the server fingerprint independently and approve the exact scope locally. The worker must support certificate rotation, revocation and short validity periods. Never copy a client private key between identities or accept a TLS certificate from an SSH invite.
- Use a dedicated unprivileged service identity and read-only Unix socket. Authenticate its OS principal independently of the SSH bridge and enforce the protected certificate mapping in the reader. Keep the observer, inventory and change credentials separate. Apply connection quotas, timeouts, body limits and audit records. Bind only to the chosen private interface. Avoid raw HTTP parsing in production.
- Confirm the selected Mac TLS implementation can require and report the negotiated hybrid group. Prove this on supported Debian and macOS versions. Any loss of enforcement disables the strict profile. Neither an external tunnel nor ordinary TLS implies hybrid key exchange.
- Keep operator chat on its existing separate channel until a separately authorized interactive protocol is specified and tested. Keep any changes subject to site review.

The [offline experiment](../../poc/direct-https/) requires Python 3.15 with [TLS group selection](https://docs.python.org/3/library/ssl.html#ssl.SSLContext.set_groups), a compatible OpenSSL library and an OpenSSL CLI supporting Ed25519. From the repository root run the command below. This is separate from the worker package’s Python runtime.

```sh
python3.15 -B poc/direct-https/check.py
```
