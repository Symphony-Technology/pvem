# Direct pairing fixture

Development checks only. Use the [direct pairing guide](../../docs/crescendo/direct-pairing.md) for the product path. This directory has no attended operator console or installation step.

## Harness contract

Import `direct_lab` from this directory in the disposable Mac QA process. Open one `with direct_lab.running(kind) as trial` block per scenario. The entry point requires the matched, integrity-pinned preview9 Workspaces and VM chat Debian archives from `tests/rehearse_direct_package.py` in `pvem/dist`, the cached staging test image, and the local Docker Desktop socket. It refuses startup while a staging lab is present. Use the shared verification guard before running the harness.

| Input | Synthetic LAN | Synthetic mesh |
| --- | --- | --- |
| `kind` | `lan` | `mesh` |
| Provider | `lab` | `netbird` |
| Workspace / environment / stack | lab / staging / demo | lab / staging / demo |
| Worker node | edge-01 | edge-01 |

1. Send `trial.host`, `trial.port` and `trial.code` to the isolated native test client through a private pipe. Do not use arguments, environment variables, files, logging or an app pasteboard. Use fresh synthetic device identities only.
2. The client verifies the TLS leaf pin before sending the proof. Validate both returned contexts. The pairing and SSH ports are distinct. The native client must take the SSH destination from the validated invitation. The fixture exposes `trial.ssh_port` for test assertions.
3. After sending the signed public response once, pass the Mac's independently computed full combined fingerprint to `trial.approve(fingerprint)`. The fixture privately checks it against the worker's one-time prompt before entering the decision on the disposable PTY. A mismatch cancels. Failure is terminal for that trial. Do not retry.
4. Require pinned hybrid SSH reads of inventory and the session list. The synthetic guest cannot contact a provider. Call `trial.revoke_read()` first on LAN and `trial.revoke_session()` first on mesh. Verify that only the remaining role still works, revoke that role, and verify both denials. Exit the context even on errors.

Each trial checks the worker's protected authorization file inside its container. The check returns only an exit status. It requires zero entries before pairing, both exact device bindings and context revisions after approval, the correct survivor after the first revocation and zero entries after the second. A failed check stops the trial. An SSH failure alone cannot establish revocation.

## Isolation and checks

The fixture reuses the pinned staging launcher in a private module. It checks the exact archive and script bytes, then extracts the two archives inside a fresh container. No package installation, host mounts, published ports, image pulls, Bonjour announcements or NetBird calls. The worker and the two transient Mac listeners use only IPv4 loopback. Docker exec carries the TLS and SSH bytes separately. The pairing pipe accepts one client and times out in at most five minutes. The container has an independent eight-minute limit and the launcher checks its ownership label, name, image and ID before cleanup.

Run `test_direct_lab.py` for isolated parser, approval, grant transition and launch checks. The opt-in `PVEM_DIRECT_DOCKER_TEST=1` adds two TLS 1.3 invitation checks with disconnects and one wrong-proof rejection. Follow the [native Mac rehearsal](mac/README.md) for end-to-end signed enrollment and subsequent SSH checks. Loopback does not prove physical LAN discovery, live NetBird reachability or real VM/provider behavior.
