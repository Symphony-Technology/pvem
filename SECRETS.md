# Secrets handling

Root-only permissions decide **who** can read a secret on a running node. They
don't protect copies (disks, backups, ZFS snapshots), and they don't limit what
a leaked secret can do. This page covers the other layers: encryption at rest,
narrow scope, and keeping secrets in one place (1Password).

**The limit no tool removes:** root on a running node can read anything that
node's services can decrypt. Encryption protects copies and limits how far one
break-in spreads. Keeping attackers from getting root at all comes first:
WebAuthn two-factor login, NetBird-only access, key-only SSH.

## Where each kind of secret belongs

| Kind | Example | Where it belongs |
|---|---|---|
| **Personal / break-glass** | root@pam password, Proxmox recovery keys, pihole admin password | **1Password**, never on a server. Keep recovery keys in a *separate* vault or on paper |
| **Cold** (needed rarely by a person) | a private CA key, spare copy of a TLS key | **1Password** (as a document), then delete the server copy |
| **In use by a service/script** | API keys and passwords a unit reads | `pvem secret-seal` → `/etc/pve-maint/secrets/NAME.cred`, read by the unit through `LoadCredentialEncrypted=` |
| **Owned by Proxmox** | ACME DNS plugin token, storage passwords | Must stay in `/etc/pve/priv` where Proxmox reads it. Keep it narrowly scoped and rotate it |

## Keeping your own inventory

List each plaintext secret on your nodes (file path, what uses it, and the plan:
cold → 1Password then retire, or in use → seal). Keep that inventory **outside
this repository**, for example in 1Password or a private notes repo, because a
list of where every key lives is a map for an attacker. Record names and paths
only, never values.

The audit (`pvem audit`) flags common plaintext secret files, including `mc`
(MinIO client) configs that hold real keys.

## Retiring a cold secret (after it's in 1Password)

1. Copy it into 1Password, for example from your Mac:
   `scp root@<node>:/root/minio-setup/ca.key .`, then drag the file into 1Password
   (New Item → Document) and delete the local copy.
   For a short value, open the file over SSH and paste it into a Password item.
2. Check that 1Password shows the item.
3. Delete the server copy:
   ```bash
   pvem secret-retire FILE=/root/minio-setup/ca.key                 # dry run
   pvem secret-retire FILE=/root/minio-setup/ca.key APPLY=1 YES=1   # deletes it
   ```
4. **ZFS keeps old blocks.** `shred` can't overwrite in place on ZFS (copy-on-write),
   and snapshots keep deleted files. Any snapshot taken before the deletion (for
   example `rpool/ROOT/pve-1@<snapshot>`) still holds the file. It's gone for good
   only once those snapshots are destroyed (`zfs destroy rpool/ROOT/pve-1@<snapshot>`,
   which is your call, since it may be a rollback point).

## Sealing an in-use secret (systemd-creds)

```bash
pvem secret-seal FILE=/root/app/api.key NAME=app-api-key            # dry run
pvem secret-seal FILE=/root/app/api.key NAME=app-api-key APPLY=1    # encrypt + verify, plaintext kept
pvem secret-list                                                    # names only, per node
pvem secret-show NAME=app-api-key                                   # prints it
```

Safety rules built in:
- Changes are dry-run unless `APPLY=1`.
- An existing `.cred` is never replaced without `FORCE=1`.
- `secret-retire` needs `APPLY=1 YES=1`, and with `NAME=` it refuses unless the sealed copy decrypts to the identical bytes.

Then have the unit read it instead of the file:

```ini
[Service]
LoadCredentialEncrypted=app-api-key:/etc/pve-maint/secrets/app-api-key.cred
# the program reads "$CREDENTIALS_DIRECTORY/app-api-key"
# (memory-backed, readable only by this unit, gone when it stops)
```

Once the unit works, retire the plaintext, checking it against the sealed copy first:
`pvem secret-retire FILE=/root/app/api.key NAME=app-api-key APPLY=1 YES=1`.

**What the encryption is tied to:**
- `--with-key=auto` uses **TPM + host key** where the TPM is fully usable, and the
  **host key** alone otherwise. A TPM is only usable once the tss2 libraries
  (`libtss2-esys-3.0.2-0t64`, `libtss2-rc0t64`, `libtss2-mu-4.0.1-0t64`) are
  installed; if no TPM is detected, check the BIOS for PTT/fTPM.
  `pvem secret-list` shows the state per node. Secrets sealed before a TPM
  became usable stay host-key-only until re-sealed (`FORCE=1`).
- The host key is `/var/lib/systemd/credential.secret`, created on each node the
  first time something is sealed there. A `.cred` only decrypts **on the node that sealed it**. Lose that
  node (or its TPM) and the sealed copy is gone, so the original must also live in
  1Password.
- What it protects: copies of the `.cred` file, backups of `/etc` or `/root`, and
  other services on the same node. Not: root on the running node.

## Tools that manage their own secret files

Some tools rotate a password and rewrite their own config files (for example a
MinIO `change-password` helper that rewrites `minio.env` and an `mc` config).
Moving those into sealed credentials means changing that tool, so pvem leaves
them alone. Better options, in order:

1. **Least privilege:** give each import or sync job its own narrowly scoped
   user (for example a MinIO user that can only write one bucket) instead of
   root keys. A leak then exposes one bucket, not the whole server.
2. Then seal that user's keys and have the job's unit load them with
   `LoadCredentialEncrypted=`.

## Other layers

- **ACME DNS token (e.g. Cloudflare):** limit it to DNS-edit on your own zone,
  with client-IP filtering if possible.
  For full isolation, CNAME `_acme-challenge.<host>` to a separate zone and
  scope the token to that zone.
  Rotate it yearly.
- **Your SSH keys:** use the 1Password SSH agent or `ed25519-sk` hardware keys
  instead of the `ssh-rsa` keys in `authorized_keys`. Don't touch the cluster's
  own node-to-node keys.
- **Backups:** when you create them, use client-side encryption (Proxmox Backup
  Server encryption key, itself stored in 1Password) so backup storage never sees
  plaintext `config.db`, `.cred` files or the files above.
- **Encryption on disk:** LUKS or ZFS native encryption needs a TPM or an unlock
  server (clevis/tang) for unattended reboots, so it's a larger, planned change.
