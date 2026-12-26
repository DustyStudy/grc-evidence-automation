# Terraform: scheduled evidence collector

Deploys the Lambda, EventBridge schedule, KMS-encrypted evidence bucket, least-privilege IAM and an error alarm. Requires Terraform >= 1.6 and AWS provider 6.x.

## Deploy

Run these from the repository root:

```bash
python -m pip install --require-hashes -r requirements/requirements-dev.txt   # the hash-locked build backend; the zip is built without build isolation
python scripts/build_lambda.py                      # dist/grc-evidence-lambda.zip (Linux wheels for the Lambda runtime)
```

The zip bundles its third-party dependencies (boto3, botocore and PyYAML with theirs, about 17 MB) from `requirements/requirements-lambda.txt` with `--require-hashes`, at the versions the tests run against. It does not use the boto3 in the Lambda runtime, which is older and rejects newer API parameters. The zip is reproducible: the same sources give the same bytes.

```hcl
module "grc_evidence" {
  source           = "./deploy/terraform"
  lambda_zip_path  = "dist/grc-evidence-lambda.zip"
  schedule_expression = "cron(0 6 * * ? *)"
  object_lock_days = 365                            # required, no default; 0 turns Object Lock off. Set when the bucket is created
  object_lock_mode = "COMPLIANCE"                   # the default; no one, including root, can shorten or remove it
  evidence_expiration_days = 730                    # must not be shorter than object_lock_days
  # enable_signing defaults to true: an ECC_NIST_P256 KMS key signs every run manifest
  target_role_arns = [module.reader_prod.role_arn]
  alarm_actions    = [aws_sns_topic.security.arn]   # required, no default; [] is allowed but notifies nobody
  collector_config = {
    regions  = ["us-east-1"]
    accounts = [{ id = "111111111111", role_arn = module.reader_prod.role_arn, external_id = var.external_id }]
  }
}

module "reader_prod" {                               # applied in each member account
  source           = "./deploy/terraform/reader_role"
  trusted_role_arn = module.grc_evidence.function_role_arn
  external_id      = var.external_id
}
```

Invoke once with `{"dry_run": true}` to check that the collectors can read their resources. A dry run builds no sinks, so it does not test `s3:PutObject`, the chain read, or secret lookups, and it logs counts only, not which collector failed. Before the first schedule, run a real invocation against a test prefix and check the delivered objects. The IAM policy is exactly the read-only action list the collectors use; `grc-evidence permissions` prints it and a test fails if the Terraform drifts from it. Live deployments of this module, and what they found, are in [live-deployment-verification.md](../../docs/live-deployment-verification.md).

## Inputs

Key inputs:

| Variable | Purpose |
|---|---|
| `lambda_zip_path` | Package from `scripts/build_lambda.py` |
| `collector_config` | Accounts, regions, collector include/exclude, thresholds |
| `extra_sinks` | e.g. an HTTP ingestion sink. `auth.token` and `auth.client_secret` must be references (`env:`, `secretsmanager:`, `ssm:`), and so must any `headers` value whose name looks like a credential (contains `auth`, `token`, `secret`, `key`, `password` or `cookie`, case-insensitive); a literal fails variable validation at plan |
| `auditor_principal_arns` | Default `[]`. IAM principals that may read evidence and verify signatures; see Auditor access below |
| `target_role_arns` | Member-account reader roles the function may assume |
| `secret_arns` | Secrets Manager secrets the function may read (HTTP sink credentials) |
| `ssm_parameter_arns`, `ssm_kms_key_arns` | SSM parameters the function may read for `ssm:/path` sink auth references, and the customer-managed KMS keys that encrypt them (SecureString). List the customer-managed key of a Secrets Manager secret in `ssm_kms_key_arns` too: it grants `kms:Decrypt` on the key, whichever service calls. Both default to `[]` |
| `reserved_concurrent_executions` | Defaults to 1 (runs must not overlap). Set to `-1` in an account whose Lambda concurrency quota is at the AWS floor of 10, where any reservation fails apply |
| `object_lock_days`, `object_lock_mode` | Immutability. **Must be chosen at bucket creation**: changing `object_lock_days` between `0` and a positive value later replaces the bucket. `object_lock_days` is **required** (no default); `0` is an explicit opt-out. `object_lock_mode` defaults to `COMPLIANCE`, which cannot be shortened or removed by anyone, including you; `GOVERNANCE` can be bypassed with `s3:BypassGovernanceRetention` |
| `evidence_expiration_days` | Retention. Align with your audit period and data-retention policy. Plan fails if it is shorter than `object_lock_days` |
| `enable_signing` | Default `true`. Creates an asymmetric `ECC_NIST_P256` KMS key (`signing_key_arn` output) and grants the function `kms:Sign` on it, so every run manifest is signed. KMS can't rotate asymmetric keys: to rotate, create a new key and keep the old one to verify older runs |
| `alarm_actions` | **Required** (no default). SNS topics for the error alarm and the missed-run alarm (no invocation in the last 25 hours, checked hourly; assumes a daily schedule). Pass `[]` explicitly for no notification |

## Lambda reference

- **Configuration** is the `GRC_CONFIG` environment variable: JSON, same schema as the YAML file. The module builds it from `collector_config`, adds the S3 sink, `extra_sinks`, `use_fips_endpoint` and the signing key.
- **Event keys.** `{"collectors": ["aws.cloudtrail"]}` runs only those collectors for that invocation. `{"dry_run": true}` collects and writes nothing. `{"config": {...}}` is rejected unless the function has `GRC_ALLOW_EVENT_CONFIG=true`; leave that off. The scheduled event carries none of these.
- **Timeout and memory** are fixed in the module at 900 seconds (the Lambda maximum) and 512 MB. Collectors run one after another, so run time grows with accounts × regions × regional collectors (global collectors run once per account). Evidence is delivered only after every collector has finished: a run that hits the timeout writes nothing and shows up as a Lambda error. Size the account list per deployment with that in mind, and time a real run before scheduling.
- **A failed run** (a sink failure, or any `error` record) raises after delivery so the error alarm fires. It is not retried; the next scheduled run is the retry.

## Notes

- **Bucket policy:** denies non-TLS access and any upload not using SSE-KMS with this stack's customer-managed key. The bundled S3 sink always sends the KMS headers; other writers must too, with `kms_key_id` set to the key ARN (`kms_key_arn` output). An alias or a missing key id is denied. It also denies an object-creating `PutObject` under `evidence/` without `If-None-Match`, so other writers must send `If-None-Match: *`, and `CopyObject` into `evidence/` is denied.
- **Auditor access** (more in [verify.md](../../docs/verify.md#auditor-access)): `auditor_principal_arns` adds, for those principals only: `s3:GetObject` on `evidence/*`, and `s3:ListBucket` and `s3:ListBucketVersions` limited to the `evidence/` prefix (bucket policy), `kms:Decrypt` on the evidence key only through S3 in this region (`kms:ViaService`), and `kms:Verify` and `kms:GetPublicKey` on the signing key. Nothing is added when the list is empty, and the TLS and encryption denies still apply. Principals in the deploying account need no further policy; principals in another account also need the same actions allowed by IAM in their own account. Their reads appear in the access-log bucket.
- **Configuration size:** Lambda limits environment variables to 4 KB in total and `GRC_CONFIG` carries the whole configuration, so a precondition on the function fails the run when the JSON reaches 4096 bytes. It counts the value only, so the real limit can be a few bytes lower. `GRC_CONFIG` is the only place the handler reads its configuration from, so make a large multi-account config smaller: lean on the top-level `regions` and the defaults, configure fewer accounts, or split them across more than one deployment. On a first apply the JSON contains the not-yet-created key ARN, so the check runs during apply rather than plan.
- **Access logging:** S3 server access logs for the evidence bucket go to a second, SSE-S3 bucket (`<bucket>-logs`), because S3 cannot deliver access logs to an SSE-KMS bucket. The function's `GRC_CONFIG` environment variable is encrypted with the same customer-managed key.
- **Invocation config:** an invocation cannot replace the collector configuration (`{"config": ...}` is rejected) unless you set `GRC_ALLOW_EVENT_CONFIG=true` on the function. Leave it off: the configuration decides which secrets are read and where evidence is sent, and anyone holding `lambda:InvokeFunction` could otherwise redirect both.
- **Reader role** ([`reader_role/`](reader_role)): apply in each member account. It trusts only the function role, and only with the `ExternalId`. It grants the same read-only action list as the function. Each collector needs the read actions listed there, so re-apply the reader role in each member account after upgrading.
- **API Gateway scope:** `apigateway:GET` is granted only on `/restapis` and `/restapis/*/stages` (any region), which is all `aws.waf_coverage` reads, in both the function role and the reader role. API keys stay explicitly denied. A collector that reads another API Gateway resource needs its ARN added to the `ReadRestApiStages` statement in `iam.tf` and `reader_role/main.tf`.
- **Key destroy protection:** the evidence key and the signing key have `prevent_destroy = true`, so `terraform destroy`, a change that replaces either key, or setting `enable_signing = false` after the signing key exists fails at plan. To remove a key deliberately, delete the `lifecycle` block from that `aws_kms_key` in `main.tf` or `signing.tf` first.
- **GovCloud guard:** a `check` block (`govcloud_region`) fails its assertion when the partition is `aws-us-gov` and the provider region is not `us-gov-west-1` or `us-gov-east-1`. It always passes in other partitions. Terraform reports failed checks as warnings on plan and apply; it does not stop the run.
- **Verify before scheduling:** `aws lambda invoke --function-name grc-evidence --payload '{"dry_run": true}' --cli-binary-format raw-in-base64-out out.json` collects but writes nothing, so permission errors show up as `error` records in the logs.
- **Expect the missed-run alarm to fire once on a new stack.** Its first evaluation covers 25 hours from before the stack existed, all empty. It clears within about an hour of the first run (seen live in run 9), so on the daily schedule it can stay in `ALARM` for up to a day unless you invoke the function once. With `alarm_actions` set, that is one notification.
- **Region attribute:** the module uses `data.aws_region.current.region` (provider 6.x).
- **State:** the module does not configure a backend. Use your own remote state.
