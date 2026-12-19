# CW-04 · Scoped agent status

This is a single-node implementation of the [desktop read proposal](protocol.md). Use it on a PVEM cluster member with the optional Workspaces package. A separate management VM may still use `fleet.read` through the Proxmox API. Never copy or mount the private ledger there for this feature.

## Acceptance criteria

- A paired read or propose device may see the cluster summary and its one context node only when an operator also publishes that context. The same grant applies to **all devices in that context**. Use separate contexts for different rights. Missing policy, changed route, revoked enrollment, changed scope or expired context must stop reads.
- Only the scheduled local exporter may read the private status and rollout files. It checks the configured cluster, local reader and target membership. No incoming request can start the exporter, run checks, perform maintenance or control a rollout.
- Show dashboard heartbeat health, typed version, manifest confirmation, explicitly published failed check IDs, quorum, rollout status and the selected step. Preserve alerts even when check names are hidden. Never expose check output, paths, prompts, account names, other members or unvalidated ledger data.
- Preserve sample time across reads. Reject a future or expired capture, and stop reporting LIVE or ALERT when the heartbeat would have become stale while cached. A failed refresh must never make earlier evidence look newer.

## Enable one context in an isolated lab

Use a cluster member running matching `pve-maint` and `pvem-workspaces` packages. Follow [the operator guide](quickstart.md) for the protected context, SSH restrictions, trusted route and pairing. For heartbeat-only access omit the API endpoint and token steps. Leave the API reader and provision sockets disabled. Grant only `read` and leave `provision` null. Verify existing account and group membership before enabling a service.

1. On the local console run `pvem-workspaces context blog`. Review every device in the original context, the endpoint, site, node and expiry. Copy the full revision. Choose a stable, random site UUID once, for example with `python3 -I -c 'import uuid; print(uuid.uuid4())'`. Keep a trusted record of the mapping from site UUID to cluster and approved reader identity.
2. As the host administrator, create the protected policy directory with `install -d -o root -g pvem-reader -m 0750 /etc/pvem-crescendo/observers`. Save the following template as `/etc/pvem-crescendo/observers/blog.json` with owner `root:pvem-reader` and mode `0640`. Replace both placeholders and set `reader` to the exact local PVE member name. The reader can observe a different target member named in the context. Leave `checks` empty for an aggregate alert with no published names. To share names, list up to 32 reviewed check IDs.

```json
{
  "revision": "<reviewed context SHA-256>",
  "site_id": "<site UUIDv4>",
  "reader": "edge-01",
  "checks": []
}
```

3. First start one export. If it fails, verify membership, directory ownership, configuration, permissions and package versions from the local console. Once it succeeds, enable refresh and the local socket.

```sh
systemctl start pvem-observer@blog.service
systemctl enable --now pvem-observer@blog.timer
systemctl enable --now pvem-snapshot.socket
```

4. From the paired Mac run `python3 pair_device.py snapshot studio-one` in the trusted checkout. Compare the returned site UUID, cluster, reader and node with the reviewed record. Check the sample against the local dashboard. Repeat from a denied context and after withdrawing publication. Confirm there is no usable response for either case.

## Behavior and limits

The timer runs a short root process every 15 seconds by default, matching the default agent tick. It has a private network namespace and reads local membership, the named heartbeat and the validated rollout. It publishes only the filtered sample through an atomic replacement under `/run/pvem-observer`. The directory is `0750` and files are `0640`, both owned by `root:pvem-reader`. Never add the bridge account or operators to that group. The group can read **all published samples on this host**. Use separate hosts where reader identities need isolation. Keep the ledger and original permissions private.

The paired machine channel uses the existing Workspaces request envelope with method `agent.snapshot` and no arguments. Its result follows the v1 [snapshot schema](snapshot.schema.json) and echoes the outer request ID. The SSH channel and revision bind the endpoint and context. The operator supplies the site UUID in the local publication policy. This preview does not independently enroll that UUID on the Mac. Errors use the bridge's generic refusal. The dedicated Unix socket starts an unprivileged reader with no API token. No network port is added.

Membership changes are visible on the next export. A failed refresh withdraws the sample. An interrupted or stopped exporter may leave a previous sample until it ages out at 120 seconds. A cached LIVE or ALERT is refused sooner if its heartbeat reaches 120 seconds. A newly sampled STALE record remains useful as historical evidence. SIMULATED, INVALID, OFFLINE and MISSING never assert verified signing. A missing rollout means idle. An unreadable or inconsistent rollout means unavailable.

To stop publishing, first withdraw the context's observer policy by moving it out of the observers directory, then run `systemctl disable --now pvem-observer@blog.timer`. Stop `pvem-observer@blog.service` if in progress. Remove only that context's runtime sample. Disable `pvem-snapshot.socket` if no other contexts use it. Revoke individual device enrollments separately as described in the operator guide. After any context edit, review the new revision and re-enroll devices before re-enabling publication.

Run the fixture suite with `python3.12 -B -m unittest discover -s tests -p 'test_observer.py'`. It uses a temporary ledger and simulated service ownership. Live host permissions, systemd, SSH pairing and pmxcfs access require a separate disposable lab rehearsal.
