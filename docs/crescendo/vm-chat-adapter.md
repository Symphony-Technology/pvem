# Paired VM chat adapter

[Paired sessions v1](paired-sessions.md) is the only client protocol. This separate site integration requires a dedicated verified PVEM template. The existing interactive image by itself is incompatible. Keep the service off on an unqualified site.

## Guest handoff v1

At image qualification verify the site signature on the release containing [vm_chat_guest.py](../../crescendo/vm_chat_guest.py), the provider executables, policy and dependencies. Provision this file as root-owned immutable `/usr/local/libexec/pvem-vm-chat.py`. Pin its SHA-256 and the verified local template ID in protected site policy. Signature verification at setup belongs to the site release process. A device signs its one-time pairing challenge, never code or an execution request. No Crescendo account is involved.

Only a PVEM chat key restricted to the node address and this forced command may connect as unprivileged `ai` in the clone. Exact invocation is `/usr/bin/python3 -I -B /usr/local/libexec/pvem-vm-chat.py claude` or the same fixed invocation ending in `codex`. No SSH original command, PTY, shell input, forwarding, arbitrary arguments or environment from Crescendo. A single process and conversation live for the lifetime of the channel. No login, MCP, skills, hooks, tools, shell, file access by the model, human approval automation or transcript logging. Site policy must independently enforce these constraints and supply noninteractive provider access isolated from the model. A CLI flag or a natural-language instruction alone is insufficient.

Each line is a single UTF-8 JSON object plus LF. The guest sends readiness once. For each human prompt it acknowledges acceptance and then returns one final assistant answer with the same request UUID. No pipelining. Example in wire order, with only the second frame sent to the guest

```json
{"v":1,"event":"ready","provider":"claude"}
{"v":1,"id":"9dce52d7-01b5-4267-a485-6539b8884577","text":"Explain this error."}
{"v":1,"event":"accepted","id":"9dce52d7-01b5-4267-a485-6539b8884577"}
{"v":1,"event":"assistant","id":"9dce52d7-01b5-4267-a485-6539b8884577","text":"The input is incomplete."}
```

Same prompt and display bounds as paired v1. End by EOF on error, unexpected output, permission request, auth challenge or any ambiguity. Never retry a prompt or start. No raw provider protocol crosses into the broker.

## Site packaging handoff

Keep this disabled and separate from pvem-workspaces. The optional site package needs `crescendo/{__init__,context,pairing,session,vm_chat,vm_chat_site,vm_chat_guest}.py` under `/usr/lib/pvem-vm-chat`, separate from the existing `/usr/lib/pve-maint` runtime including pvem_ai.py and its AI assets. Python 3.11+, OpenSSH, Linux systemd and the enrolled local PVEM host are required. Fixed command with no application arguments

```
/usr/bin/python3 -I -B /usr/lib/pvem-vm-chat/crescendo/vm_chat_site.py
```

Entry point `crescendo.vm_chat_site.main()`. One explicitly activated systemd stream socket `/run/pvem-vm-chat.sock`, root:pvem-session 0660, Accept=no, fd 3. A single root lifecycle supervisor forks once, closes its listener copy and supervises the unprivileged listener under a **separate** dedicated nologin UID/group `pvem-vm-chat` without supplementary groups. Only the supervisor uses PVEM. Private anonymous IPC, no other listener. Service as root, Type=simple, StateDirectory=pvem-vm-chat, StateDirectoryMode=0700, UMask=0077, LimitCORE=0, StandardInput/Output/Error=null, Restart=no, KillMode=mixed, TimeoutStopSec=25min. No auto-enable, automatic restart or recovery. It needs local PVEM lifecycle access, SSH to the clone, and the dedicated provider-specific PVEM chat keys. Do not grant any of these to either unprivileged user.

Only one locally approved grant at a time. Root-protected readable `/etc/pvem-crescendo/vm-chat.json` must match the signed enrollment, context revision and verified template. Replace all placeholders at the site.

```json
{"context":"lab","revision":"<64 lowercase hex>","device":"mac","device_fingerprint":"SHA256:<approved device fingerprint>","enrollment":"<32 lowercase hex>","template":191,"providers":["claude","codex"],"guest_sha256":"<64 lowercase hex>"}
```

The dedicated guest image must include an empty working directory `/var/empty/pvem-chat` and qualified immutable provider entry points `/usr/local/libexec/pvem-vm-claude` and/or `/usr/local/libexec/pvem-vm-codex`. These site-supplied entry points accept only the fixed arguments in vm_chat_guest.COMMANDS and must enforce the image policy before launching the corresponding Claude Code stream-json or Codex app-server stdio client. No fallback to PATH clients, interactive sign-in, personal logins, generic provider wrappers or the template's managed MCP settings.

### Qualification gate

* Use a dedicated local PVEM sandbox node whose cluster name and local node match the protected context. Pin its SSH host key in `controls.session_host`. The image record must explicitly have `verified=true` for this node and template. Qualify the final immutable image separately. Ordinary `ai-verify` assumes an administrator shell and MCP are present, so it cannot attest this restricted image by itself. Do not copy an earlier verification result to a changed image.
* Each enabled provider needs a distinct site-only Ed25519 identity under `/etc/pvem-crescendo/vm-chat-claude` or `/etc/pvem-crescendo/vm-chat-codex` with adjacent `.pub`. The root supervisor alone can read the private files. No login, subscription archive, API key, chat key or provider secret is passed by the paired worker. Do not reuse existing administrator, device or interactive chat identities.
* The template must already restrict sshd to the forced keys. File `/etc/ssh/authorized_keys/ai` must equal the following layout, in policy provider order, one LF per enabled provider, actual IPv4 node address, canonical public keys without comments. The pvembridge authorized file must be empty or absent. Disable alternate key sources, password access, agent and TCP forwarding, user startup scripts and shell keys.

```text
restrict,from="<node IPv4>",command="/usr/bin/python3 -I -B /usr/local/libexec/pvem-vm-chat.py claude" ssh-ed25519 <public key>
restrict,from="<node IPv4>",command="/usr/bin/python3 -I -B /usr/local/libexec/pvem-vm-chat.py codex" ssh-ed25519 <different public key>
```

* The lifecycle uses only existing local `SessionVM.open()` and ownership-checked `close()`. PVEM still refreshes its standard guest files while preparing the clone. Make those helpers and the normal work directory inaccessible to the isolated provider. This adapter never invokes login injection, target setup, the MCP relay, an approval handler, PTY or session harvesting. Preserve PVEM egress filtering. Separate provider authentication from the model and disable client-side persistence, diagnostic uploads and logging at the site. The guest launcher starts with a clean environment. The site entry points must fail before use if noninteractive auth, isolation or client version checks fail. Neither a regex nor a JSON role field can keep secrets safe in a model that can reach them.
* Test the exact signed client versions and wrappers against these protocols before activation. Claude must support a persistent bidirectional stream with no tools or MCP servers, stable session ID and matching final assistant/result text. Codex must support a single ephemeral thread with untrusted approvals and a read-only network-disabled sandbox, plus completed agentMessage and matching turn/completed events. The adapter never answers a permission request. Reject additional events until reviewed. A transport-ready guest is not evidence of successful provider inference.

### Lifetime and recovery

The private supervisor accepts a validated start record and an exact end record from the listener. Channel failure, revocation and expiry trigger cleanup independently. It reserves the request and session UUIDs and a scope digest in root-only `/var/lib/pvem-vm-chat/launches.db` before opening the clone. It transfers a dedicated duplex descriptor to the listener for prompt and response traffic. A send acknowledgement means the adapter wrote the structured turn to the client. It does not guarantee delivery or a model response. Wait for watch to return the new text before sending again. A second prompt while busy fails closed. The listener retains only the latest answer in memory. A watch never sends input, starts a VM or changes a lease.

Disconnect and release preserve the session. A fresh watch can reconcile a lost reply. Expiry, grant removal, host or policy changes and the site maximum lifetime end access. Checks run during use and roughly once a second while idle. A blocking PVEM operation may finish before cleanup begins. The guest handshake has 60 seconds, acceptance 4 seconds and a turn 300 seconds. A failed guest stream closes the channel and triggers cleanup. A confirmed cleanup permits another explicitly confirmed start. Only a separately confirmed `session.end` from the active controller requests destruction. The lease stays with the broker. The listener and supervisor recheck the same grant, provider and session UUID. The supervisor closes only its own SessionVM and confirms the original slot is gone while the template remains visible. The broker records end intent before dispatch. If cleanup takes more than five seconds the client receives an uncertain result. Watch for the confirmed end without retrying or attempting a new claim. An interrupted supervisor, failed destruction, ambiguous creation or missing live binding requires site reconciliation. Never infer destruction from a disconnect, delete state to retry or reconnect to an arbitrary guest. Inspect the node and reconcile ownership offline before approving a replacement grant.
