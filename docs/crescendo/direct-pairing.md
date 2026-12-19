# Pair a Mac with a PVEM agent over LAN or NetBird

**Developer beta · Direct pairing v1.** In the development build of Workspaces Direct, choose **Connections → Proxmox → Pair agent**. For a configured tool, use **Manage → Manage pairing…**. One Mac pairs with one worker for two roles. The Mac and worker exchange the invitation and signed response automatically. The operator enters one private code on the Mac and compares the combined fingerprint on both screens. No JSON or fingerprint needs to be copied.

Use a Mac build with native pairing and matching **0.1.0~preview9** packages. In a reviewed source checkout, select `--preview9` on both `packaging/build-workspaces-deb.sh` and `packaging/build-vm-chat-deb.sh`. The first supplies the console command and requires OpenSSL. The second supplies the separately governed VM session adapter. Neither starts pairing. The older preview8 Staging lab uses [manual enrollment](unified-enrollment.md). Do not mix approval methods.

## Prepare the site

Use two distinct, unexpired contexts with unused device slots. Match the site, workspace, environment, stack, node, SSH host key and route across both contexts. Check both clocks.

On the Mac, match **Workspace**, **Environment** and **Stack** to the site identifiers exactly, including case. The defaults **Local workspace** and **Default stack** contain spaces. Close setup and choose **Rename…** in each affected menu before pairing. Use 1–48 ASCII letters, digits, underscores or hyphens, starting with a letter or digit. Check **Development** against the site environment too.

- **Read** permits scoped inventory and capacity checks. Prepare the [reader](quickstart.md#configure-a-read-only-lab) without a Terraform signer.
- **Session** uses a separate key and [session policy](paired-sessions.md) with one non-root operator, one session device, no provisioning and only the matching `controls.session_host` pin. This role can request disposable sessions and control under site policy. Pairing does neither. If only read access is needed, use [single-role pairing](quickstart.md#pair-a-device).

The customer supplies the network and restricts access to the intended Mac. Pairing uses fixed TCP port **9443**. Allow it only during pairing. Allow the distinct SSH port for verification and later use. Set both contexts’ `route.host` to the exact private IPv4 address bound by the worker. Keep `route.port` set to SSH. Public addresses, wildcard binds, hostnames, IPv6 and loopback are outside the operator flow.

| Route | Worker and Mac settings | Find the agent |
| --- | --- | --- |
| LAN | `kind=lan`, matching provider ID and RFC 1918 address | Choose **Nearby → Search this LAN** for Bonjour (`_cw-pvem._tcp.`). The worker announces through existing Avahi on the selected interface only while waiting. If unavailable, choose **Enter address** and use the approved private IPv4. |
| NetBird | `kind=mesh`, `provider=netbird`, RFC 1918 or `100.64.0.0/10` peer address | Choose **Check direct peers** to read status from the installed local NetBird client. Pick the worker from connected P2P peers. Mesh has no manual address entry or Bonjour announcements. |

A result identifies a candidate only. The listed peer might have no active pairing window. Workspaces does not configure NetBird, switch networks or scan subnets. There is no Crescendo-hosted relay. **NetBird P2P checks are point-in-time prerequisites.** The Mac checks again before connecting and before sending the signed response. The customer-managed route can change afterward, including a switch to a provider relay. Enforce continuing route restrictions through network policy.

## Pair and verify

1. **Mac.** Select the intended stack. In the pairing sheet, choose **Change network…** if a different network is pinned. If needed, choose **Add network**, select **LAN** or **Mesh**, fill in the name, profile ID and provider, then choose **Save network**. Choose **Use for this stack**.
2. **Worker.** At the trusted local root TTY, run **one** command below. Set `WORKER_IPV4` to the worker’s address on the chosen route. Substitute the read context, read device, session context and session device in that order. Keep the console private. Do not use SSH, redirection or terminal recording.

   **LAN** uses the worker’s LAN address. Omit `--peer`.

   ```sh
   /usr/bin/pvem-workspaces-pair --bind "$WORKER_IPV4" --port 9443 inventory mac-read sessions mac-session
   ```

   **NetBird** requires `--peer`. Bind to the worker’s NetBird IPv4 and set `MAC_NETBIRD_IPV4` to the intended Mac’s NetBird IPv4. Confirm both addresses independently. The worker checks the source address on accept.

   ```sh
   /usr/bin/pvem-workspaces-pair --bind "$WORKER_IPV4" --port 9443 --peer "$MAC_NETBIRD_IPV4" inventory mac-read sessions mac-session
   ```

3. **Mac.** Select the worker using the route instructions above. Check the address. Enter the code displayed once at the worker console and choose **Review agent**. Keep codes, fingerprints and raw pairing data out of chat, logs, screenshots and shell history. The Mac checks the temporary TLS 1.3 certificate pin and rejects a proxy before sending the one-time proof. The listener closes after one connection. No pairing daemon stays active. The exchange expires at the earlier approval deadline, at most five minutes from issuance.
4. **Mac.** Check the node, SSH address, port, worker fingerprint, scope, both roles and expiry. If correct, choose **Pair**. This creates two device keys and sends the signed public response once over the same channel. Keep the sheet open.
5. **Worker.** Check the connecting peer and both grants. Compare the **entire combined fingerprint** with the one displayed independently on the intended Mac. If anything differs, press Return to cancel. Only on a complete match type `APPROVE` and press Return. The worker rechecks the pending pair, signatures, context revisions, destination and expiry before publishing both grants atomically.
6. **Mac.** Choose **Verify both roles** after site approval. Wait for **Both roles verified**, then choose **Done**. A site acknowledgement alone cannot complete setup. The Mac must read inventory with the reader key and list sessions with the session key over [pinned hybrid SSH](quickstart.md#transport-assurance). These checks start no VM and claim no control.

## Recover or withdraw access

- **No agent appears.** Confirm the worker is waiting, the approved network is selected and the address matches both routes. For LAN, check local network permission and multicast policy or use the known private address. If NetBird reports a relayed, disconnected or unknown path, stop and have the network operator restore direct connectivity. Do not substitute a LAN profile.
- **Expired code, wrong peer or failed review.** Stop. Confirm the intended destination and grant state before starting a fresh exchange. Never reuse a code or override a pin. If another invitation is pending, let it expire or have its issuer cancel that exact pair.
- **Approval reply lost or only one read succeeds.** Do not resubmit the signed response or approve again. The grants may already exist. Check site grants, SSH reachability, host identity and each role’s expiry. Choose **Use saved pairing**, review the matching pair and choose **Verify saved access**. Invitation expiry does not revoke an approved grant.
- **Site confirms neither grant exists after an uncertain outcome.** For a fresh exchange, the safest option is to have the site assign new device IDs for both roles to avoid reusing old keys.
- **Withdraw access at the issuing site.** Use the original names. To revoke both original grants or cancel their pending bundle, run `pvem-workspaces-enroll revoke inventory mac-read sessions mac-session`. To revoke one role, use `pvem-workspaces pair revoke inventory mac-read` or `pvem-workspaces pair revoke sessions mac-session`. Confirm denial for the withdrawn role. Forgetting a local key or hiding Proxmox leaves site authority unchanged.

## Disposable Docker acceptance plan

These checks describe expected outcomes. They do not certify a live network or installed app.

1. Use `lab/workspaces-direct/direct_lab.py` with matched, pinned preview9 packages in a fresh network-isolated Docker fixture. Use synthetic contexts, throwaway keys, private console capture and separate ephemeral pairing and SSH ports. The source fixture in `lab/workspaces-direct/direct_worker.py` permits `127.0.0.1` through a test-only guard. The operator CLI has no lab switch. Disable announcements and keep all exchanges out of test output.
2. Exercise simulated LAN and NetBird routes separately. Compare fingerprints privately, approve once, require both SSH reads and verify independent revocation. Assert no guest creation, control claim or external access.
3. Reject wrong pins, wrong codes, changed scope, expiry and operator refusal without granting access. Drop the acknowledgement after publication and recover by verifying saved keys without replay. Confirm teardown removes listeners, temporary keys and disposable state.
4. Record only sanitized outcomes. Loopback cannot demonstrate physical LAN discovery, actual NetBird peer filtering or routing, site firewall policy or real Proxmox operations.
