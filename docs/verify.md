# Signing and verifying evidence

Turn signing on with one config key. The Terraform module does this by default:

```yaml
signing:
  kms_key_id: arn:aws:kms:us-east-1:111111111111:key/...   # asymmetric ECC_NIST_P256, SIGN_VERIFY
```

With `signing` set, each run's manifest SHA-256 is signed with `kms:Sign` (`ECDSA_SHA_256`), and the run fails rather than deliver an unsigned manifest. Every run also records the `run_id` and hash of the run before it, read from the first `s3` or `local` sink before sealing. If that read fails, the run fails, so a chain break can't hide behind a false "first run". The collector needs `s3:ListBucket` on the evidence prefix, `s3:GetObject` on its `manifest.json` objects, and `kms:Sign` on the key. The Terraform module grants exactly that.

```bash
grc-evidence verify ./evidence --key-id <signing_key_arn>          # every run under the directory, and the chain between them
grc-evidence verify ./evidence/<run_id> --allow-unpinned            # one run, key not pinned
grc-evidence verify s3://my-evidence-bucket/evidence --key-id <signing_key_arn>
```

`--key-id` pins the key that must have signed every run. An unsigned run fails, a run signed with any other key fails, and a store with no signed run fails. Without it, `verify` refuses to run (exit 2) unless `--allow-unpinned` or `--skip-signature` is given. With `--allow-unpinned` it checks each signature against the key named in the manifest, says the key wasn't pinned, and counts unsigned runs. That checks consistency but doesn't prove where the runs came from, so auditors should always pin. `--skip-signature` checks hashes and the chain only, for when you have no KMS access. On `s3://` input, `verify` also fails when a run newer than the oldest one present is hidden behind a delete marker, which includes deleting the newest run, or when every older run was hidden and a new chain started. It can't see a run whose versions were purged; Object Lock prevents that. Manifests written before schema 2.0 are reported as legacy and don't fail. Read [the threat model](ARCHITECTURE.md#integrity-and-threat-model) before relying on this: a hash alone stops nothing deliberate, and the collector's own role can sign.

## The signing key

It is an asymmetric KMS key, and KMS can't rotate asymmetric keys automatically, so the same key signs for the life of the store. `verify` checks signatures by calling `kms:Verify`; there's no offline check. If the key is deleted (or disabled), every past signature becomes unverifiable. The Terraform module sets `prevent_destroy` on it, so Terraform refuses to delete it, but that doesn't stop a deletion made in the console or the API.

## What an auditor needs

For `verify s3://bucket/prefix --key-id <arn>`: `s3:ListBucket` and `s3:ListBucketVersions` on the bucket (for the evidence prefix), `s3:GetObject` on the objects under it, and `kms:Verify` on the signing key. Those are the only calls the command makes. Without `s3:ListBucketVersions`, `verify` still runs and can exit 0, but says it could not check for runs hidden by a delete marker. Because the module's bucket is SSE-KMS, S3 also requires `kms:Decrypt` on the evidence key to return the objects. With `--skip-signature` no KMS signing-key access is needed. The command downloads every object under the prefix to a temporary directory. [Details](ARCHITECTURE.md#auditor-access-for-verify).

## Auditor access

The Terraform module can grant that access. `auditor_principal_arns` (default `[]`) takes IAM principal ARNs: roles, users or an account root. For those principals only, it adds:

- `s3:GetObject` on `evidence/*`, and `s3:ListBucket` and `s3:ListBucketVersions` limited to the `evidence/` prefix, in the bucket policy;
- `kms:Decrypt` on the evidence key, only when the call comes through S3 in the stack's region (`kms:ViaService`);
- `kms:Verify` and `kms:GetPublicKey` on the signing key.

An empty list adds no statements. The grants are read-only and the bucket's TLS and encryption denies still apply. A principal in another account also needs the same actions allowed by IAM in its own account. These policies pass `terraform validate` and a test that checks each grant is opt-in. In live run 5, a same-account role with no identity policy ran a pinned `verify s3://...` with only these grants (so `kms:Decrypt` through S3 worked), and its writes, deletes, `kms:Sign` and version listing outside `evidence/` were denied. A principal in another account was not tested. See [deploy/terraform/README.md](../deploy/terraform/README.md).
