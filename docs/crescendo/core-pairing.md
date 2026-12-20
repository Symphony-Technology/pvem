# Pair a PVEM worker with a Crescendo Core

Run **`pvem pair`** on the worker's private local console outside SSH.
Use root or an administrator with existing sudo permission. Choose **1**
and stay in the same terminal until PVEM receives the Core's receipt.
This command is available in pve-maint 2.15.0. Use `pvem help crescendo core`
to reopen this guide.

```text
Pair this PVEM worker
  1  Crescendo Core    Start or resume outbound pairing
  2  Mac               Direct pairing over LAN or NetBird
  3  Core status       Inspect the saved pairing offline
  4  Revoke Core       Withdraw a pairing or retry delivery
```

Only the Core relay listens for this exchange. The worker contacts it over
outbound HTTPS. Pairing establishes one worker relationship with one Core.
It grants no inventory, session, log, deployment or other resource access.
Direct Mac pairing uses separate state and grants.

## Have these ready

- The Core operator's advertised domain or IP, relay port, Core installation
  UUID and independently verified relay server certificate fingerprint.
  Have the operator start the Crescendo v1 pairing relay and be available
  to review the request. Synchronize clocks before starting.
- A site CA for the relay, a unique client certificate for the worker and
  its matching private key. PVEM guides you through installing these files.
  Use a separate client certificate for the Core operator.
- Python 3.11 or later with TLS 1.3 support, plus an outbound route to the
  relay. The server certificate must cover the entered DNS name or IP in
  its subject alternative names.

Compute the server leaf fingerprint from a verified local copy with
`openssl x509 -in leaf.pem -outform DER | openssl dgst -sha256`.
Compare the 64 hex digits with the Core operator over an independent trusted
channel. Never accept a pin solely from the server being contacted.

## Follow the terminal prompts

1. **Enable the feature if needed.** When prompted, review the effects before
   typing `ENABLE`. On a new worker no direct Mac setup is required. On an
   existing worker enabling Crescendo can resume previously configured
   direct Mac services and grants. Cancel if those should stay disabled.
2. **Enter the Core destination.** Use a fully qualified domain, IPv4 or
   unbracketed IPv6 address without a scheme, path or port. Enter the port
   separately or press Return for 8443.
3. **Prepare the worker identity on first use.** If the directory is absent,
   type `CREATE` to create `/etc/pvem-crescendo/core/` as root with mode 0700.
   If prompted, have the site administrator stage these files while the
   prompt is open. Use root-owned regular files with mode 0600 and no links.
   Press Return when ready. Never type a private key into the console.

   | File | Contents |
   | --- | --- |
   | `ca.pem` | Site trust roots for the relay |
   | `cert.pem` | Worker client certificate and any intermediates, leaf first |
   | `key.pem` | Matching unencrypted worker private key |

4. **Verify identities.** Enter the Core UUID. Enter the worker UUID, or
   press Return to generate one for a new installation. Have the Core
   operator register that UUID with the displayed worker certificate
   fingerprint on the relay. The operator must apply this mapping before
   your request. Enter the verified **server** fingerprint and confirm with
   `SAVE`. PVEM writes a private `config.json` and reuses it on later runs.
   No manual JSON editing is needed.
5. **Send the request.** Compare the displayed Core and worker UUIDs,
   address and port. Type `PAIR`. Share the displayed request UUID with
   the operator. Both sides now have ten minutes to finish.
6. **Approve on the Core.** The Core operator fetches and imports the
   request for this worker, verifies both IDs, destination and request
   UUID, then approves and sends the review. PVEM checks for the response
   every three seconds while the command is running.
7. **Confirm on the worker.** Compare the displayed request and review
   UUIDs independently with the operator. Only type `CONFIRM` if they
   match. PVEM sends the confirmation and waits for the Core operator to
   import it and send the receipt. Check for **paired** at both ends.

On a Mac with the pairing inbox, the Core operator opens **Administration
→ Workers → Local Core**, saves the advertised address and connects under
**Pairing inbox**. Use the Core operator's own client identity, site CA
and independently verified server fingerprint. Keep the pane open. Check
the request details and choose **IDs match · Approve and send**. The Mac
sends the receipt after the worker confirms. Check both consoles before
disconnecting. A separate Linux Core has its own installation identity.

For a manual exchange, the Core operator uses WorkerManualExchange v1.
Fetch each message with the Core identity, import the original bytes,
verify the result and acknowledge delivery. Export and send the next
message for the same request. The relay cannot give human approval.

For preconfigured workers, a protected `config.json` in the identity
directory can supply the uppercase `core` and `worker` UUIDs, `side` set to
`worker`, and the lowercase `serverPin`. Optional `endpoint` with fields
`host` and numeric `port` restricts the entered destination to that exact
canonical address. Use a unique worker identity on each installation.

## Resume or withdraw

- **1** resumes an interrupted exchange with its original request and review.
  Ctrl-C pauses the wait. An expired request needs a fresh review. With an
  established pairing, option 1 checks for a Core withdrawal. No polling
  continues after exit.
- **2** uses the existing direct Mac setup and grants. Review service setup
  if prompted. The existing explicit NetBird and device management commands
  remain available. See `pvem help crescendo pairing`.
- **3** shows private local status even while disabled. It cannot establish
  current reachability or detect a remote withdrawal.
- **4** requires `REVOKE` and records local withdrawal before attempting
  delivery. If disabled or offline, notify the Core operator independently.
  Retry with option 4 once enabled and connected. The Core must import the
  withdrawal. A successful enqueue alone cannot prove remote revocation.

If the initial request never reached the relay, the relay can reject its
withdrawal. Verify the old request is absent or revoked on the Core before
choosing 1 and typing `REPLACE` to start over. An older withdrawal may
require a separate `ACKNOWLEDGE` after comparing that request with the
operator. Stop and reconcile any unexpected identity, pin or review.

Disabling Crescendo preserves pairing state. Revoke before changing Core,
replacing the identity, downgrading or retiring a worker. Protect
`/etc/pvem-crescendo/core-pairing/` and the identity directory separately.
Never copy an identity into a machine image or restore old state to regain
access. No update, installation or reboot starts a pairing.
