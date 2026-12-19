# Direct pairing QA for macOS

This headless DEV rehearsal runs two disposable Docker fixtures in sequence. The first models a LAN profile. The second models a mesh profile with NetBird as the provider. All transport endpoints are on 127.0.0.1. Both routes use the actual Mac channel and worker TLS implementation, bundle signer and verifier, and pinned hybrid SSH transport.

## Prerequisites and invocation

Use the STS checkout on a Mac with Xcode, system OpenSSH supporting mlkem768x25519-sha256, Docker Desktop already running, and the pinned local image and artifacts required by the workspaces-direct fixture. Pass the root of the local Crescendo checkout containing Packages/CrescendoProviders as --mac-repo. Let any interactive lab finish before running this test. There is no installation, image pull, host mount, published port or remote route.

From the STS root, set MAC_REPO to that checkout. The offline check needs only the Swift toolchain and the STS verification guard. The exercise also requires the [Docker fixture](../README.md).

```sh
/usr/bin/python3 -IB pvem/lab/workspaces-direct/mac/run.py check --mac-repo "$MAC_REPO"
/usr/bin/python3 -IB pvem/lab/workspaces-direct/mac/run.py exercise --mac-repo "$MAC_REPO"
```

The check command only builds and exercises offline discovery decoders. The exercise command builds and runs both Docker trials. The coordinator uses the shared phase-0 guard at nice 15. The default wait for the lock and resource limits is 240 seconds. Exit 75 means the start was blocked and 76 means the guard stopped an active job. A successful exercise saves a dated receipt under Builds/Crescendo/DirectPairingQA. The receipt records the source revisions, hashes of the development files used, UTC completion time, test names and revocation order. The private scratch file direct-pair.log holds compiler diagnostics and fixed test stages. Keep both outside the source checkout.

## Checks

1. Compile a temporary Swift 6 executable for macOS 14 with CRESCENDO_DIRECT and PVEM_PAIRING_LAB. The lab flag applies only to this executable. Each route gets its own native process, in-memory store and synthetic worker.
2. Pass only the known profile kind, the two lab-assigned ports and one-time code to Swift through an anonymous pipe. The host is fixed in both participants. Use PVEMLANRecords with the actual disposable listener port for LAN. For mesh, decode an injected connected P2P status through PVEMNetBird, substitute the fixture port, reject a relayed recheck and verify the direct recheck. No status call reaches the local NetBird CLI. The native channel handles the invitation and signed response directly over one pinned TLS connection. There is no invitation file, response import or manual JSON path.
3. Check both existing labels, grants, context names, site, node, scope and exact SSH destination. Reject the opposite role's request and the wrong environment. Prepare both independent disposable keys and verify that resuming the saved pair produces the identical response. Require both SSH calls to fail before approval.
4. Pass the combined fingerprint through a private pipe to the disposable lab operator. The fixture compares the full value against its private console before approving. After TLS acknowledgement and synthetic adapter setup, require validated inventory, an empty session list and a fresh capacity sample from the synthetic node.
5. Revoke read first on LAN and session first on mesh. A revoked grant must fail while the other still works. Revoke the second grant and require both to fail. Destroy the fixture before continuing.

Private operator data, device material and responses stay out of arguments, environment, logs and receipts. The system OpenSSH tools use the native routines' short-lived protected files for disposable identities. No user Keychain, user profile, existing app, interactive SSH agent or real guest is used.

The test covers synthetic routes, a single simulated host and programmatic fixture approval. It does not establish physical LAN reachability, live NetBird peer status, UI behavior, production capacity or deployment readiness.
