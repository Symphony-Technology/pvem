# Workspaces and VM chat preview8

These unsigned local candidates are for offline review. Nothing was installed,
paired with a site or enabled. The two package builders target separate roles.

| Package at `0.1.0~preview8` | SHA-256 of local Debian archive |
| --- | --- |
| pvem-workspaces | `698bc4b6a921306da814f10cbe64436551c9fe479bb0cecac6ea8f8f56fcc775` |
| pvem-vm-chat | `158da2052e3767c0114f605dd541561e723e569c75e88473dd9d79359b01a442` |

## Offline evidence

Run `python3 -B tests/rehearse_session_packages.py` from the checkout under
the shared verification lock with the cached `pvem-ssh-test:local` Linux
image. It accepts no site inputs, pulls no images, mounts no checkout and
uses no network. It writes the archives and SHA-256 sidecars to ignored
`dist/` only after successful checks. A conflicting artifact blocks export.
Checksums identify local files and do not authenticate the publisher.

* The extracted Workspaces, VM chat and local maintenance targets contained
  57, 12 and 50 file or symlink paths respectively, with zero intersections.
  The maintenance reference used the local `pve-maint` 2.9.0 builder and
  tracked filenames with placeholder contents. An installed host's file
  manifest and runtime compatibility still need independent verification.
* The packaged bridge and broker processed list, start, watch, claim, send,
  release and end under separate Linux identities. Release left the same
  session ready. A new claim and confirmed end produced a matching cleanup
  receipt and empty watch. The fixture supplied systemd's accepted socket
  on fd 0 and the site listener on fd 3. The packaged supervisor forked and
  dropped privileges. A socket pair and synthetic guest replaced the VM
  lifecycle. Systemd activation, a VM, real client authentication and provider
  calls were outside this check.
* The Linux broker, VM adapter, enrollment and capacity suites passed 56
  tests. The opt-in Mac Swift serialization test was skipped. The package
  test checked command discovery and refusal of noninteractive enrollment.
* A separate guarded run of `tests/rehearse_capacity_package.py` reproduced
  the Workspaces digest above. It repeated nine capacity tests and passed the
  SSH policy test. OpenSSH 10.0p2 over stdio negotiated
  `mlkem768x25519-sha256` and rejected a non-hybrid peer. Both synthetic
  nodes passed the forced-command capacity read, wrong host pin, unknown
  key and revocation checks. This transport test used simulated Proxmox
  responses and covered the read grant only.

## Deployment gates

1. Review and sign both artifacts independently. Verify the intended
   coordinator's installed maintenance API, package paths and systemd
   configuration before any deployment. Keep ordinary monitoring on its
   existing read grant. Neither package starts its units on installation.
2. Workspaces supplies the dedicated nologin `pvem-session` broker, private
   state and the [local enrollment console](unified-enrollment.md).
   A trusted site administrator must explicitly approve the independent
   session permission and both public identities. Keep this enrollment
   separate from named terminal logins and the Mac's local AI sandbox.
3. Only a qualified local VM coordinator can additionally use the matching
   `pvem-vm-chat` package. It depends on Workspaces and `pve-maint`.
   Review the [site policy and template requirements](vm-chat-adapter.md)
   including the exact grant fingerprint, forced guest launcher and restricted
   provider entry points. No policy, template or provider access is supplied.
   The supervisor owns lifecycle operations. The broker has only local socket
   access. Activation requires a separate site decision.
4. For rollback, stop new requests, reconcile the exact active session with
   its owner and verify cleanup before removing the site runtime. Revoke the
   session grant independently if monitoring must remain available. Preserve
   broker and supervisor state through rollback. Follow the
   [recovery rules](paired-sessions.md) on any uncertain receipt. Never retry
   an ambiguous start, send or end.
