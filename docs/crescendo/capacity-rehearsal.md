# Workspaces preview6 capacity rehearsal

18 December 2026 · **Offline worker acceptance passed. Site capacity remains unverified.**

The local [Debian candidate](../../dist/pvem-workspaces_0.1.0~preview6_all.deb) is 80,184 bytes, architecture `all`, version `0.1.0~preview6`. Its [SHA-256 record](../../dist/pvem-workspaces_0.1.0~preview6_all.deb.sha256) matches the container digest and the Mac check.

```text
9da51d102cf17a205b123fc6659e99f0836107c628f9652424dff987ba8816bd  pvem-workspaces_0.1.0~preview6_all.deb
```

These artifacts are local in the ignored `dist` directory. Check the copy from that directory with `shasum -a 256 -c pvem-workspaces_0.1.0~preview6_all.deb.sha256`. This is an unsigned candidate. No package was installed.

## Evidence

| Check | Result |
| --- | --- |
| Python 3.12 Mac regression run | 46 passed across capacity, pairing, existing operations, observer and both maintenance suites. The single Debian-specific SSH policy check was skipped on macOS and passed on Linux. |
| [Capacity suite](../../tests/test_capacity.py) in Linux | All nine passed, including refusal for propose-only and heartbeat-only devices, changed grant, revoked enrollment during a read, wrong context, stale response, wrong API pin and invalid metrics. Both fixture responses matched the generated samples. |
| Package inspection | Debian package name, version, architecture, archive root traversal, launcher modes, absence of an authorization file and byte comparison of packaged Python modules with staged sources passed. An initial extraction inherited a private root mode. The final build keeps the private parent and creates a 0755 archive root. |
| [Negotiation](../../tests/check_hybrid_ssh.py) | OpenSSH 10.0p2 negotiated `mlkem768x25519-sha256`. Incorrect host key and incompatible key exchange were rejected. |
| [Paired read](../../tests/check_capacity_ssh.py) | For each of `edge-01` and `edge-02`, the wrong host pin and an unapproved key were refused. The signed, approved device obtained its own complete `fleet.capacity` response. Revocation then denied that same key. |

## Boundaries and reproduction

The [rehearsal driver](../../tests/rehearse_capacity_package.py) ran with the shared job lock at priority 15. The package job started at 10:59:14 New York time with load 9.71 and 33% free memory. It used cached ARM64 image `pvem-ssh-test:local` (ID `sha256:ec03c888e0e458b12c5118dcd0a033db0f31ec14351cf288050308d491231360`) with no network, pulls, published ports or host mounts. To repeat, schedule `python3.12 -B tests/rehearse_capacity_package.py` from the checkout under the same resource guard. The driver refuses to overwrite a different candidate.

The Linux client and server exchanged real SSH over stdio. Disposable Ed25519 keys signed invitations. Console input and TTY presence were supplied by the test. The extracted package ran through a restricted forced command with test copies of the two launchers relocated to the extraction directory and available interpreter. The bridge and reader ran under distinct Linux identities. The test supplied the accepted Unix socket in place of systemd activation. The real reader verified the peer with Linux socket credentials. PVE responses were synthetic. The [one-shot Mac peer](../../tests/capacity_lab.py) separately exercised the HTTP request and decoding code with a simulated HTTPS origin.

No actual app-to-site session, site keys, API credentials, TLS origin, ACL visibility, host utilization or backup state was evaluated. Follow the [migration review](capacity.md#preview5-migration-review) before any deployment decision. The site gate still requires two independent current reads through the paired Mac path and reconciliation with the required stores.
