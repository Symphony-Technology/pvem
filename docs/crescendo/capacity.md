# Paired node capacity

The optional Workspaces preview6 source adds `fleet.capacity` to the existing paired SSH reader. One request covers exactly the context's node. Use a separate approved enrollment for each selected host. Do not use administrator chat, a backend relay, guest access or an unpaired fallback.

## Read and interpret

For an existing CLI enrollment, run `python3 pair_device.py capacity studio-one` from the trusted checkout. Substitute the device label from that enrollment. Never copy a Mac app key into the CLI. Keep host verification, hybrid key exchange, the restricted forced command and the [paired device policy](quickstart.md) intact.

The reader uses its existing pinned PVE API identity and only three GETs. It checks the cluster and online member in `/cluster/status`, then reads `/nodes/{node}/status` and `/nodes/{node}/storage`. The node comes from the protected context. Quorum, online membership, all required fields and active enabled stores are mandatory. The reader returns all visible stores or refuses the result. Token filtering can hide a store entirely. Compare returned IDs to an independently approved inventory for each host. Never infer completeness from a nonempty list.

- `cpu` is a fraction of logical CPU capacity. `maxcpu` is the logical CPU count, not a commitment of schedulable cores.
- `mem` and `maxmem` are used and total memory in bytes. Storage `used`, `total` and `avail` are bytes. Use the reported available value because reserves can consume space.
- Treat `shared=1` as a warning about overlapping capacity. Two storage IDs can also alias one underlying pool. Do not sum them without verifying backing storage.
- A current observation describes utilization. It cannot establish sustained I/O, reservations, guest placement, headroom during a restore or permission to reboot. Hold if either side or a required store is missing.

## Wire contract

Use one compact UTF-8 JSON line plus LF on the paired machine channel. No command, arguments or PTY. The [synthetic examples](fixtures/capacity.json) contain two test cases. Send only a case's `request` with fresh UUIDv4 `id`, version integer 1, exact context and revision, and method `fleet.capacity`. The request limit including LF is 2048 bytes. Expect a single response up to 8192 bytes with `v`, `id`, `context`, `revision` echoed and a `result`. Accept only a clean exit. Reject duplicate keys, additional fields, invalid types and mismatches.

Match result `site` and `node` to the trusted invitation. Require integer `online=1`, `quorate=1` and positive integer `observed_at` (UTC epoch seconds at start of read). Expire at age 120 seconds, including time in transit. Refuse future observations. Recheck age and selection at use time. Clear current status on failure, expiry, revocation or a changed binding. No cached response is renewed by the worker.

Require finite `cpu` in [0,1], positive integer `maxcpu`, positive `maxmem` and `0 <= mem <= maxmem`. Require 1–32 `storage` objects in strictly increasing ASCII order by `storage` ID matching `[A-Za-z][A-Za-z0-9_.-]{0,63}`. Each has integer flag `shared` (0 or 1), positive `total`, and nonnegative `used` and `avail` with sum at most total. Counts and bytes fit signed 64-bit integers. Booleans are invalid numeric values.

## Preview5 migration review

1. Inventory the actual optional Workspaces package on the worker separately from the maintenance daemon. The previous preview5 source provides `fleet.read` (nullable metrics and guest counts) and `agent.snapshot` (heartbeat), with no storage capacity contract. A refusal is not proof of a particular installed version. Leave existing reads unchanged.
2. Review the candidate package and compare its SHA-256 with a trusted release record. A local checksum detects changes but does not authenticate the publisher. Retain the verified previous package. Rehearse the exact candidate in isolation first.
3. Review **every existing API-backed device grant** before approving any deployment. The new method publishes the scoped node's storage IDs and metrics to explicitly paired `read` devices only where the API token can see them. If that disclosure is inappropriate or ACLs are incomplete, hold deployment. No automatic grant, SSH, context, API token, CA, permission or maintenance agent changes are required by this code. A changed context requires separate review and fresh pairing. Propose grants and heartbeat-only contexts without a pinned API cannot use this method.
4. A separately approved package upgrade belongs on the Workspaces reader endpoint. The package contains no automatic service enablement. Confirm the operator has an independent recovery channel. Verify old reads and a new current read on each approved node, plus denial for an unapproved identity. Check the site's exact API field types and required stores. Never widen rights to silence a refusal.
5. On regression stop capacity reads and clear the app's current evidence. Under change control restore the verified previous package, preserving current revocations and policy. Do not restore stale device keys. No site deployment is implied by the offline package or tests.

## Disposable Mac test peer

From the source checkout, run `python3.12 -B tests/capacity_lab.py fixture` to reproduce the cases with the fixed test clock. For a fresh synthetic response spawn `python3.12 -B tests/capacity_lab.py edge-01` or `edge-02` in a test transport and send the matching request as one line. Use `--scenario revoked`, `revoke-in-flight`, `wrong-node` or `stale` to exercise refusal with empty stdout and a nonzero exit. Never point a production connection at this peer.

The one-shot peer uses the real context validator, enrollment lookup, bridge, reader dispatch and API response decoder. It substitutes test records, process identity, socket handoff, clock and HTTPS responses. It exercises no real site authentication or capacity. Run `python3.12 -B -m unittest discover -s tests -p 'test_capacity.py'` for both directions.
