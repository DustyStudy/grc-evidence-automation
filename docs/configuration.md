# Configuration

Pass a YAML file with `grc-evidence collect --config grc.yaml`. A full example is in [examples/config.example.yaml](../examples/config.example.yaml). In the Lambda, the [Terraform module](../deploy/terraform/README.md) builds the same configuration from its variables.

```yaml
# grc.yaml   (see examples/config.example.yaml)
accounts:
  - id: "111111111111"
    name: prod
    role_arn: arn:aws:iam::111111111111:role/GrcEvidenceReader
    external_id: 3f9c1c2e-replace-with-a-random-value
    regions: [us-east-1, us-west-2]
regions: [us-east-1]                 # for accounts without their own list; leave out to use the session region
use_fips_endpoint: true              # default; every AWS call uses FIPS 140 endpoints
collectors:
  exclude: [aws.backups]
parameters:                          # thresholds; set these to YOUR policy
  max_access_key_age_days: 90
  password_min_length: 15             # NIST SP 800-63B-4 single-factor minimum
  sensitive_ports: [22, 3389]
  first_party_account_ids: ["111111111111", "222222222222"]   # your own accounts; default []
  identity_center_admin_account_ids: ["111111111111"]          # Identity Center owner and delegated admin; default []
sinks:
  - {type: local, path: ./evidence}
  - {type: s3, bucket: my-evidence-bucket, prefix: evidence, kms_key_id: arn:aws:kms:us-east-1:111111111111:key/...}   # the key ARN; the module's bucket policy denies aliases
  - type: http
    url: https://ingest.example.com/v1/evidence
    format: bundle                   # one POST per run, or per_evidence
    auth: {type: bearer, token: "secretsmanager:grc/ingest-token"}
```

`parameters.first_party_account_ids` lists the AWS accounts your organization owns, as quoted 12-digit strings (anything else is refused when the config is loaded). `aws.iam_privileged_access` doesn't ask a role trust for one of them to carry `sts:ExternalId`, which AWS designed for third-party access. The default is an empty list, which leaves every other-account trust judged as before. The tool trusts the list and doesn't check it against AWS Organizations, so the record and the run manifest both carry it for an assessor to check.

Unknown keys are errors at the top level, in each `accounts` entry, in `collectors`, `parameters` and `signing`, and in the options of an `s3` or `http` sink. Two places aren't checked, so a typo there is silently ignored: extra keys inside an HTTP sink's `auth` block and extra keys on a `local` sink. Secrets are references (`env:`, `secretsmanager:`, `ssm:`). A literal `auth.token`, `auth.client_id` or `auth.client_secret` on any sink is refused when the config is loaded, so `collect`, `collect --dry-run` and the Lambda all stop before anything runs, and the error names the field but never the value. An HTTP sink's `headers` values may also be references, resolved at delivery. A header whose name looks like a credential (contains `auth`, `token`, `secret`, `key`, `password` or `cookie`, case-insensitive) must be a reference too, or the config is refused at load. Other header values are sent as written. In the Lambda, `ssm:` references work only when their ARNs are passed as `ssm_parameter_arns` (and their KMS keys as `ssm_kms_key_arns`) to the Terraform module; the customer-managed key of a Secrets Manager secret goes in `ssm_kms_key_arns` too.

## Sinks

- **The chain comes from the first `local` or `s3` sink only.** The previous run is read from that one sink, in the order the sinks are listed, and every sink receives the same manifest. A config with only an `http` sink has nowhere to read from, so every run is written as a genesis (`previous: null`) with no warning, and there's no chain to verify. Add an `s3` or `local` sink if you need the chain.
- **`kms_key_id` is required for the Terraform module's bucket.** Without it the S3 sink writes with SSE-S3 (`AES256`), and the module's bucket policy denies any write that isn't SSE-KMS under its own key ARN. A bucket without that policy accepts SSE-S3.
- **The layouts differ.** The local sink writes `<path>/<run_id>/`. The S3 sink writes `<prefix>/dt=YYYY-MM-DD/<run_id>/`, where the date is the run's UTC start date. Each run directory holds one JSON file per record and `manifest.json`, written last. `verify` and `report` read both layouts.
- **S3 writes never overwrite.** Each put is conditional (`If-None-Match: *`), so sending the same run to the same prefix twice fails. Set `expected_bucket_owner: "111111111111"` (quoted) to refuse a bucket of the same name owned by another account.
- **HTTP sink.** `headers` are sent only to the ingest URL, never to the OAuth2 `token_url`, which must be `https`. A URL with userinfo (`user:pass@host`) is rejected, for both the ingest URL and the `token_url`. The query string isn't inspected, so don't put a token there; use `auth`.

See [INGESTION.md](INGESTION.md) for the HTTP sink's payloads, retries and what to check with your GRC vendor.

## FIPS endpoints

`use_fips_endpoint` (default `true`) makes the AWS clients use FIPS 140 validated endpoints: collectors, STS role assumption, the S3 sink, and `secretsmanager:`/`ssm:` secret lookups. Not every service has a FIPS endpoint in every region, and only the clients covered by the FIPS unit tests are verified; check the endpoints for your regions before relying on this for a FedRAMP boundary. Configure only US regions in `regions`; nothing enforces this. The HTTP sink's TLS and the SHA-256 hashing run on the Python runtime's OpenSSL, which this project does not claim is FIPS-validated.

One exception: when you run the CLI with an IAM Identity Center (SSO) profile in the commercial partition, the one portal call that exchanges your sign-in for role credentials (`sso`) uses the standard endpoint, because the portal has no FIPS hostname there. Token refresh (`sso-oidc`) stays on FIPS through its dual-stack host (`oidc-fips.<region>.api.aws`), which exists only for US and Canada regions; with an `sso_region` anywhere else, refresh fails instead of leaving FIPS. Everything after sign-in, including STS, stays on FIPS. `aws login` profiles aren't supported in the commercial partition: botocore resolves their token refresh (`signin`) to a `signin-fips` host that had no DNS record in `us-east-1` or `us-east-2` (checked 2026-11-29, botocore 1.44.13), and the package doesn't install the `awscrt` library that sign-in method needs. Use an SSO profile or a role. GovCloud and the Lambda deployment (which uses its execution role) are not affected.

One call needed a workaround: in the commercial partition, S3's `ListBuckets` has no FIPS endpoint (the bare `s3-fips.<region>` hostname has no address records; only per-bucket hostnames exist). With FIPS on, `aws.s3_security` lists buckets through the Cloud Control API (`cloudcontrolapi-fips`) in every enabled US region and merges the results. A US region it can't reach over FIPS becomes a MEDIUM finding (`regions_not_enumerated`), not a silent gap. Enabled non-US regions are listed in `regions_out_of_scope`, and they're neither queried nor findings. Keep them locked down with a region-restricting SCP. In GovCloud, `ListBuckets` has a FIPS endpoint and is used directly (seen live in run 7).

In GovCloud, leave out `regions` or set GovCloud regions only: a commercial region with GovCloud credentials fails every collector there. Without `regions`, the tool uses the session's region (`AWS_DEFAULT_REGION` or the profile's; the Lambda sets it). The GovCloud root user can't hold MFA, so `aws.iam_mfa` judges it by its access keys. Identity Center evidence comes from the management account or its delegated administrator. A member account sees the organization's instance but is denied reading it; list the management and delegated administrator accounts in `parameters.identity_center_admin_account_ids` and every other account reports `not_applicable`, naming the owner. Without the list a denial stays an `error`, because the account it ran in could be the administrator with a misconfigured reader role.
