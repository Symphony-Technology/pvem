# Optional artifact staging from MinIO or S3

This temporary distribution channel is independent of Terraform state
and backups. It stages files on a single operator-selected node. It never
imports, mounts or executes them. Sites with a different image repository
can skip this step and use their own verified transfer procedure.

## Prepare a release on a trusted publishing station

Use a dedicated private, versioned bucket named `pvem-artifacts-<suffix>`
with immutable release prefixes and authenticated HTTPS. Block public access.
Keep the publisher, node reader, Terraform identities and backup accounts
separate. Do not reuse the bucket for anything else. Use short-lived
identities and site secret management. Never put credentials in a shell
argument, manifest, draft, image, log or repository.

Use a new version like `1.0.0`. Use a private working directory containing
exactly one `.qcow2`, one `.gguf` and a previously reviewed `SHA256SUMS`.
The checksum file must have exactly two ASCII lines, each containing the
lowercase SHA-256 digest, two spaces and the bare filename. Use simple
alphanumeric filenames with dots, hyphens or underscores. Review artifact
origin, licensing, image hygiene and checksums before signing. The helper
streams the files and refuses inconsistent checksums or an existing manifest.

Run the following **manually on the publishing station**, with a verified
checkout of PVEM 2.16.0 and Python 3.11+. Set the three paths locally.
Use a dedicated offline Ed25519 signing key. Transfer only the signed
release files to the upload station if signing is offline.

```sh
set -eu
umask 077
cd "$RELEASE_DIR"
version=1.0.0
python3 -I -B "$PVEM_SOURCE/pvem_artifacts.py" prepare "$version"
cat manifest.json
ssh-keygen -Y sign -f "$ARTIFACT_SIGNING_KEY_PATH" -n pvem-artifacts-v1 manifest.json
sha256sum manifest.json
```

The manifest contains `version` and a `files` object keyed by the three
filenames. Each entry has integer `bytes` and lowercase `sha256`.
Communicate the version, manifest digest and signer fingerprint to the
operator independently of object storage. Each release needs a new prefix.
Never upload signing keys or an entire working directory.

For upload use a dedicated AWS CLI profile `pvem-publisher` configured
outside the release directory with the site region, path-style addressing,
trusted CA and write access only to the new release prefix. The profile
needs multipart upload support for large files. Use a private, authenticated
TLS endpoint without embedded credentials. Confirm the destination and
that it is unused before running this example. Publish the manifest last.

```sh
set -eu
cd "$RELEASE_DIR"
version=1.0.0
endpoint=https://objects.example.invalid:9000
bucket=pvem-artifacts-example
for file in *.qcow2 *.gguf SHA256SUMS manifest.json.sig manifest.json
do
  aws --profile pvem-publisher --endpoint-url "$endpoint" s3 cp \
    "./$file" "s3://$bucket/releases/$version/$file" --only-show-errors
done
```

## Verify and stage at the node

Install the site-reviewed Debian `python3-boto3` package separately.
Create root-owned directories `/etc/pve-maint/artifacts` and
`/var/lib/pve-maint/artifacts` with mode 0700. Place the following
root-owned mode 0600 regular files in the first directory.

- `ca.pem` contains the trusted CA bundle for the object service.
- `signer.pub` contains the independently pinned artifact signing public key.
- `reader.json` is supplied through local secret management. Its only
  fields are `aws_access_key_id`, `aws_secret_access_key` and optionally
  `aws_session_token`. Grant only GetObject on the chosen release prefix.
  No listing, upload, deletion or Terraform state access is needed.
- `store.json` holds the approved endpoint, named operator and version
  pin. Replace these examples with independent site values.

```json
{
  "operator": "alice",
  "endpoint": "https://objects.example.invalid:9000",
  "region": "us-east-1",
  "bucket": "pvem-artifacts-example",
  "version": "1.0.0",
  "manifest_sha256": "<64 lowercase hex from the signing station>"
}
```

From the named local login, run `sudo /usr/sbin/pvem provision stage`.
The command verifies the manifest digest, namespace signature, version
and exact filename set. It requires space for all files plus 1 GiB.
Review the destination, object identities, sizes and hashes, then type
`STAGE <full manifest digest>` within ten minutes. Return cancels.

Only after confirmation does PVEM stream the files into private temporary
storage under the destination. It checks lengths, every file digest and
the checksum list before atomically publishing
`/var/lib/pve-maint/artifacts/<version>/`. Repeating the command verifies
the existing directory and refuses mismatches without overwriting. An
interrupted download cannot publish an incomplete release. After a hard
interruption inspect abandoned temporary directories locally before cleanup.
Plan additional space for import and guest storage. Keep the validated
release for the site's retention period. Releasing disk space is a separate
administrator action.

Continue with the manual template import and signed site handoff in
PROVISION.md. Record the artifact version and manifest digest in the
reviewed site commit. Verify the actual imported template and model path
independently. Staging does not attest to an imported disk or authorize VM
creation, boot, configuration or activation.
