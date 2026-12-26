# Live deployment verification

Nine live runs: run 9 covers the HTTP sink, secret lookups, the new conditional-write
policy and the missed-run alarm in GovCloud; run 8 takes the released v0.5.0 CLI and Lambda zip back to
the run 7 GovCloud stack to prove the release-review fixes and the paths run 7
skipped; run 7 is the first in AWS GovCloud (US), from the command line
and as the Lambda stack, run 6 takes a GitHub OIDC trust drift from finding to Terraform
PR to signed evidence with `grc-evidence tickets`, run 5 deploys the Lambda stack with Object Lock, a second
account and the real schedule for two days, run 4 checks delete-marker
detection and the new privileged-access attributes from the command line, run 3 repeats run 2 after
the two bugs it found were fixed, run 2 covers KMS manifest signing and the
hash chain, and run 1 is the first deployment of an earlier build.

## Run 9 (2026-12-24 to 2026-12-25): the HTTP sink, secret lookups and the missed-run alarm in GovCloud

A new throwaway stack in one GovCloud member account, `us-gov-west-1`, FIPS on,
to run what runs 7 and 8 left out. Dates are UTC. Account and API IDs are
masked. The checks, with expected and actual output, are in
[`proof/govcloud-run9.json`](proof/govcloud-run9.json), which also summarises the teardown.

- **Revision:** `c941267` (`main`, unreleased, after v0.5.0), `src` and
  `deploy/terraform` unmodified, the Lambda zip built from it. GCP support was
  removed from `main` afterwards (PR 93); this run didn't use it.
- **Stack:** the module with signing, Object Lock `COMPLIANCE` for 1 day, an
  hourly schedule and two `http` sinks, plus a test ingestion endpoint: an API
  Gateway HTTP API (public TLS certificate) in front of a Lambda that checks the
  credentials and answers the first attempt for each idempotency key with 429.
- **Result:** four signed, chained runs; the last three had 22 records and no
  errors. `verify` checked the first three; the fourth, the scheduled run, was
  read from its manifest and log. Every check passed in the end. Five steps in the JSON are marked failed, each with its
  cause: one missing fixture setting and four checks made too early or read too
  soon. None was a collector bug.

| Check | Result |
|---|---|
| `http` sink, bearer, `bundle`, token from `secretsmanager:name#key` | 429 with `Retry-After`, then 200; the `Idempotency-Key` was the manifest's SHA-256 both times |
| `http` sink, OAuth2 client credentials, `per_evidence`, client secret from `ssm:` (SecureString under a customer-managed key) | one token request, then 22 records accepted, each after one 429, with accepted keys equal to the 22 stored record hashes (recount of the 15:16 run); the 15:18 run also had 22 accepted |
| `DenyUnconditionalEvidenceWrites` (PR 86) | the collector still writes; as the account admin, a `PutObject` under `evidence/` without `If-None-Match` is refused by an explicit deny in the bucket policy, and one over an existing manifest gets `PreconditionFailed` |
| Auditor with no identity policy, only the module's `auditor_principal_arns` grants | pinned `verify` passes on 3 runs with 3 signatures; deleting a manifest is denied |
| Schedule | the rule started one run of this build at 16:11 on 2026-12-24: 0 errors, signed, all three sinks ok; the rule was then disabled |
| Missed-run alarm | `OK` at 16:24 on 2026-12-24, `ALARM` at 18:24 on 2026-12-25, 26 hours after the last run |
| Delete the only run's manifest by `VersionId` while locked | `AccessDenied because object protected by object lock` |
| Delete the newest manifest (the scheduled run's) by `VersionId` after its retention ended | allowed, and `verify` then passes on the 3 runs left: purging the newest run leaves neither a marker nor a broken chain link, so only Object Lock (or a copy elsewhere) protects against that |

### What running it found

**A new stack raises the missed-run alarm once.** It went to `ALARM` at 15:24,
minutes after the apply and with runs already succeeding, and cleared at 16:24.
Its first evaluation covers the 25 full hours before the stack existed, and
`FILL(m1, 0)` makes those zeros. It cleared within about an hour of the first
runs, which were started by hand; on a daily schedule with no manual run it can
stay in `ALARM` until after the first scheduled one. Not changed; documented in
[`deploy/terraform/README.md`](../deploy/terraform/README.md#notes).

### What run 9 does not show

- **A specific GRC vendor's API.** The endpoint was a test receiver.
- **The sink's failure paths over real TLS.** No request was redirected or had
  its credentials rejected; the redirect refusal is tested against a local server.
- **A second account, or a delegated Identity Center administrator.** This run
  collected from one member account.
- **Real findings from GuardDuty, Security Hub, Config or Inspector.** The run
  didn't set any up.
- **A released build.** This is `main` after v0.5.0; the next release's own zip
  has not run.

### Run 9 teardown

On 2026-12-25, after the last retention ended: both buckets were emptied (134
versions), the two `prevent_destroy` keys were removed from Terraform state, 46
resources were destroyed from a saved plan, and the keys were scheduled for
deletion with a 7-day window. Afterwards no bucket,
function, role, alarm, rule, log group, secret, parameter, API or key alias of
the stack was left; the three KMS keys are `PendingDeletion`, due 2027-01-01.

## Run 8 (2026-12-08): the v0.5.0 release in GovCloud

The released v0.5.0 artifacts, run against the run 7 stack and accounts
before its Object Lock expired: the wheel, installed hash-pinned, and the
Lambda zip release asset, both checked with `gh attestation verify
--source-ref refs/tags/v0.5.0` (signer `release.yml` at the tag, commit
`8f8fea8`). Same organization, `aws-us-gov`, FIPS on, botocore 1.43.98 for
the CLI. Dates are UTC. Account and key IDs are masked. Every step, with its
expected and actual output, is in
[`proof/govcloud-run8.json`](proof/govcloud-run8.json). No code changed.

### The release-review fixes, live

| Fix | Live check | Result |
|---|---|---|
| F3 | `aws.identity_center` in member A with `identity_center_admin_account_ids` unset, then set to the management account; the management account; the Lambda with the list unset, then set | unset: `error` (`AccessDeniedException`); set: `not_applicable` naming the management account; management: `pass`, 2 permission sets. The Lambda: 2 `error` records (both members) and a failed invocation, then 0 errors |
| F4 | `aws.iam_mfa` on a real `GetAccountSummary` whose `AccountAccessKeysPresent` a botocore hook removed (the missing field is injected; AWS returned it) | `error` (`ValueError`), not `pass`; without the hook, `pass` |
| F1/F5 | no region in the config, the environment or the profile (only `credential_process`); every request from the tool's session logged | `ConfigError` record and **0 requests from the tool's session**, with and without a `role_arn` |
| F10 | session region `us-gov-west-1` collecting `us-gov-east-1`; session region `us-east-1` collecting `us-gov-west-1` | STS at `sts.us-gov-west-1` both times, never a commercial host |

### The paths run 7 skipped

| Check | Result |
|---|---|
| Deploy the published zip | `UpdateFunctionCode` with the attested zip; the deployed `CodeSha256` is its sha256, and the owner's `terraform apply` later recorded the same hash with no code change |
| `us-gov-east-1` from the Lambda | `regions = [us-gov-west-1, us-gov-east-1]`: 74 records per run, 15 per region and 7 global for each account; member B through `reader_role`; signed and chained |
| Schedule | `cron(0 6 * * ? *)` fired once on 2026-12-08 (EventBridge `Invocations` 1, no `FailedInvocations`); that run is in the bucket and passes `verify`. It ran the run 7 build, before the release zip was deployed; the release zip ran only from manual invocations |
| Errors alarm | `ALARM` at 14:12 after the F3 run above failed, as designed |
| Collector role denied, as that role | 16 calls from two temporary probe Lambdas on the function role, all denied: delete, retention change on a locked version, bucket policy, writes outside `evidence/`, reading a record, key deletion, key policy, `RAW` signing, IAM writes, secrets, parameters, API keys, the reader role with a wrong `ExternalId`, another role, Organizations. Listing `evidence/`, `kms:Sign` over a digest and `GetCallerIdentity` allowed. A version delete with `BypassGovernanceRetention` on a missing version was refused naming `s3:ListBucketVersions`, so it doesn't prove the bypass is denied |
| Auditor through `auditor_principal_arns` | the owner applied the module with member A's ReadOnly SSO role as auditor (6 in-place changes). After the grants, a pinned `verify` as that role was OK on 5 runs, 5 signatures. The role also has its own permission-set policies, and verify wasn't tried before the grants, so the run doesn't show the grants alone are what let it read. Deleting, `kms:Sign` and listing versions outside `evidence/` were denied. Its `PutObject` failed on `kms:GenerateDataKey`, so the S3 write denial itself wasn't reached |
| Delete marker | a plain `DeleteObject` on the newest manifest left a marker; `verify` as the auditor exited 1 naming that run; with the marker removed it passed again |
| Real findings | a security group with TCP 8443 open to `0.0.0.0/0` (8443 added to `sensitive_ports`): HIGH `Port 8443/tcp open to the internet`. A bucket with the ACL blocks off and the policy blocks on: a public bucket policy was refused by `BlockPublicPolicy`, and `aws.s3_security` gave HIGH `Public access block is only partially enabled`. Both deleted in the same run; nothing tagged for it is left |

### Final collection and the diff against run 7

After the applied configuration (a fresh `terraform plan` showed no changes),
the released Lambda ran once more: run `20261208T142933130381Z-1a88d8e7`.

- **Lambda run:** both members and both regions, 74 records (40 `not_applicable`, 13 `pass`, 21 `fail`, 0 errors), signed, chained to the run before it.
- **Verify:** a pinned `verify` as the auditor passed on all 6 runs in the bucket.
- **Object Lock:** the manifest is `COMPLIANCE`-locked until 2026-12-09 14:30 and encrypted with `aws:kms`.
- **Management account:** the CLI collected it in both regions, 37 records with 0 errors, and its local run verifies.
- **Log-archive account:** not collected.

Compared with run 7's last Lambda run (44 records, `us-gov-west-1` only), every difference below is explained by a configuration or account change, except member B's one added principal, which is likely but unconfirmed. None points to a code bug:

| Change | Cause |
|---|---|
| 30 new `us-gov-east-1` records: `fail` for Config recorder, EBS default encryption, GuardDuty/Security Hub and flow logs (the same as `us-gov-west-1`); `not_applicable` for empty services; `pass` for security groups | `regions` now includes `us-gov-east-1` |
| `aws.identity_center` in `us-gov-east-1`: `not_applicable`, no instance there | the instance lives in `us-gov-west-1` |
| `aws.identity_center` in `us-gov-west-1`: still `not_applicable`, the summary now names `parameters.identity_center_admin_account_ids` | the F3 fix: `not_applicable` only for accounts outside the list, which is now set |
| `aws.cloudtrail` in both members: `fail` -> `pass`, 2 trails -> 1; the MEDIUM "Log-file integrity validation is disabled" is gone | the single-region per-account trail `CloudTrail-<id>` was removed in the govcloud-org trail cleanup; the organization trail remains |
| `aws.s3_security`: member A 3 -> 2 buckets, member B 1 -> 0 | that trail's `cloudtrail-<id>` bucket was removed with it |
| `aws.iam_privileged_access`: principals examined, member A 16 -> 18 and member B 15 -> 16; the admin roles are unchanged | in member A, the ReadOnly SSO role (govcloud-org, 2026-12-08 02:07) and the API Gateway service-linked role (2026-12-07 23:38). Member B's added principal was not identified; the ReadOnly role is a hypothesis |

The bucket's default 1-day `COMPLIANCE` retention applies to every new run, so
the 06:00 scheduled run and run 8's runs are locked until 2026-12-09 06:00 to
14:30, and the run 7 teardown waits for them (the schedule keeps adding a
locked run each day until it is disabled).

### What run 8 does not show

As of run 8, these paths had never run live (run 9 covers the missed-run alarm, the
HTTP sink and secret lookups):

- **The missed-run alarm in GovCloud.** It needs 25 hours without a run, which didn't fit before teardown. Run 5 showed it fire and clear in the commercial partition.
- **A delegated Identity Center administrator.** The organization has none.
- **F10 in the commercial partition** (STS in the session region when the first region has no STS FIPS host). The sandbox sign-in had expired, so this is unit-tested only.
- **AWS itself leaving out `AccountAccessKeysPresent` (F4).** The missing field was injected into a real response.
- **A user without MFA.** `aws.iam_mfa` judges console users only. Also, the credential report regenerates at most every 4 hours, too late for a new user to appear.
- **F2, F6 and F7** (unreadable or throttled organization trail; a skipped plus an empty Identity Center instance). The organization trail was readable and not throttled, and the organization has one instance, so these stay unit-tested. F8 and F9 were fixture and doc fixes, with nothing to run.
- **Some collector-role denials.** The EC2 dry run failed AMI validation before authorization, and the `BypassGovernanceRetention` version delete hit a listing check first.
- **The log-archive account, the HTTP sink and secret lookups.**
- **The release zip from the schedule.** The 06:00 scheduled run used the run 7 build.
- **Findings from populated services.** GuardDuty, Security Hub, Config, Inspector and the other service collectors ran against accounts where those services are off or empty. The only real-resource findings were the test security group and the test bucket.

## Run 7 (2026-12-07): AWS GovCloud (US), the CLI and the Lambda stack

The first run in the `aws-us-gov` partition, in a test GovCloud organization
(management account, two member accounts), `us-gov-west-1`, with
`use_fips_endpoint = true` for the collector and Terraform. Dates are UTC.
Account and key IDs are masked. Every step, with its expected and actual
output, is in [`proof/govcloud-run.json`](proof/govcloud-run.json).

- **Revisions:** the CLI at `74c1fc0` (`main`, 0.4.0 plus dependency bumps)
  found the defects; the fixes at `0b749fd` were run from the CLI and built
  into the Lambda zip. The review follow-ups after that (no region at all is
  an error; an unreadable organization trail or denied Identity Center
  instance gets a LOW finding) change error paths only and are unit-tested,
  not run live.
- **Collector CLI:** `python -m grcevidence.cli collect` into a local store,
  in a member account and in the management account, botocore 1.43.98.
- **Lambda stack:** `deploy/terraform` in member A, Object Lock `COMPLIANCE`
  for 1 day, the signing key on, no `regions` in `collector_config`, and
  `reader_role` in member B reached with an `ExternalId`.

### What running it in GovCloud found

Nothing crashed. FIPS endpoints were on for every client; collectors for services
that GovCloud lacks (CloudFront WAF) returned `not_applicable` without a call.
Four results were wrong:

| Defect | Seen live | Fix |
|---|---|---|
| With no `regions` configured, the default was `us-east-1`, so a GovCloud run (including the Lambda with the module's default `collector_config = {}`) sent GovCloud credentials to the commercial partition | found by the code audit, then reproduced: a collector in `us-east-1` with GovCloud credentials returned `UnrecognizedClientException` | the default is now the session's region (`AWS_DEFAULT_REGION` or the profile's; Lambda sets it). With no region at all the account gets an error record |
| `aws.cloudtrail` hid the organization trail from a member account (`includeShadowTrails=False`) | member A failed HIGH "No logging multi-region trail" while the organization trail was logging it | shadow trails are counted; `GetTrailStatus` on the organization trail works from a member account |
| `aws.iam_mfa` reported CRITICAL "Root account does not have MFA enabled" | in both accounts; the GovCloud root user can't sign in to the console or hold MFA ([AWS docs](https://docs.aws.amazon.com/govcloud-us/latest/UserGuide/govcloud-account-root-user.html)) | in GovCloud the root user is judged by its access keys (CRITICAL if present) |
| `aws.identity_center` was `error` in a member account | `AccessDeniedException` on `sso:ListPermissionSets` for the organization's instance | `not_applicable`, naming the owning account. Since the 0.5.0 release review, only in an account outside `parameters.identity_center_admin_account_ids`; with the list empty a denial stays an `error` |

After the fixes, both CLI runs had 0 errors and every regional record was in
`us-gov-west-1`. The Terraform module needed no change: the audit found every
ARN built from `aws_partition`, and it planned (34 to add) and applied in
GovCloud as written.

### What the Lambda stack showed

| Step | Result |
|---|---|
| Invoke `{"dry_run": true}` | both accounts, 44 records, 0 errors; member B through `reader_role` |
| Invoke `{}` twice | both delivered to S3 and signed; the second names the first as `previous_run_id` |
| As the account admin, delete the first manifest's version by `VersionId` | `AccessDenied because object protected by object lock` |
| As the account admin, shorten its `COMPLIANCE` retention | `AccessDenied`; still retained until 2026-12-08T16:34Z |
| `verify s3://<bucket>/evidence --key-id <signing key>` | `OK: 2 run(s) verified (manifest and evidence hashes, 2 signature(s), chain links)` |
| The same, pinned to the wrong key | `2 problem(s)` |
| Collector role, `iam simulate-principal-policy` | deletes, retention changes, `BypassGovernanceRetention` and `PutBucketPolicy` explicitly denied; IAM, KMS admin and EC2 actions implicitly denied |

### What run 7 does not show

The collector role's denials were simulated, not made as that role (run 5
made them live in the commercial partition). The schedule, the missed-run
alarm, delete-marker detection, auditor access, the HTTP sink and secret
lookups were not run in GovCloud. GuardDuty, Security Hub, Config, Inspector
and every resource-specific collector ran against accounts where those
services are off or empty, so they proved `not_applicable` handling, not
findings on real resources. Identity Center in a delegated administrator
account was not tested. `us-gov-east-1` was collected from the CLI only.

### Run 7 teardown

Object Lock kept run 7's evidence until 2026-12-08T16:34Z, but the later
scheduled run and run 8's runs were locked until 2026-12-09T14:30:06Z, so the
schedule was disabled on 2026-12-08 to stop it adding locked runs. On
2026-12-09, after 14:30Z:

- both buckets were emptied: 360 versions and delete markers in the evidence
  bucket and 535 in the access-log bucket, with no Object Lock refusal;
- the two `prevent_destroy` KMS keys were removed from Terraform state;
- 32 resources were destroyed from a saved plan (0 to add, 0 to change), in the
  member account and the security account;
- both keys were scheduled for deletion with a 7-day window; both read back
  `PendingDeletion`, due 2026-12-16 14:48Z.

Afterwards the state was empty, and the buckets, the Lambda function and the
`GrcEvidenceReader` role in the security account no longer existed.

## Run 6 (2026-12-02 to 2026-12-03): OIDC drift to a Terraform PR to signed evidence

The [`examples/oidc-drift`](../examples/oidc-drift/README.md) runbook, run end
to end in a sandbox account. Dates are UTC. Account and key IDs are masked.
Every step, with its expected and actual output, is in
[`proof/oidc-drift-run.json`](proof/oidc-drift-run.json).

- **Revisions:** the collector CLI and the `tickets` command at `126e4bc`
  (PR 71 head, merged as `80d3218`) for the baseline, drift, duplicate and
  tamper steps; the fixture fix applied from `main` at `c17c473` (PR 72), with
  the closure run collected from the same checkout.
- **Environment:** one sandbox member account, commercial partition,
  `us-east-1`, AWS provider 6.74.0, `use_fips_endpoint = true` for both the
  collector and Terraform. Collection ran from the command line (`python -m
  grcevidence.cli`) into a local store, signed with the fixture's asymmetric
  key. The Lambda stack was not deployed.
- **Fixture:** one zero-permission role, `grc-oidc-canary`, trusting the
  account's existing GitHub OIDC provider with an exact `StringEquals` subject,
  and the signing key. The second role, `grc-oidc-canary-unowned`, was created
  by hand during the drift step and is not in the owners file.
- **Result:** 8 steps, 0 failed. No step called a model.

### What ran and what it showed

| Step | Result |
|---|---|
| Baseline: collect, then `tickets` | the canary's record shows its exact subject; 0 OIDC ticket events |
| Drift, by hand: widen the canary's trust and create the unowned role, both with `StringLike` `sub` = `repo:DustyStudy/*` | done outside Terraform |
| Collect, then `tickets` | `NEW` `terraform_pr` ticket for the canary, routed to this repository; `NEW` `triage` ticket for the unowned role, `owner=UNKNOWN` |
| Collect and `tickets` again, before any fix | both `DUPLICATE`, no new ticket |
| One role name changed in the latest run's evidence file, on a copy of the store and ledger | `tickets` exits 1 with `content does not match its sha256`, writes no ticket, and the ledger copy is byte-identical |
| Terraform PR 72: name the one extra repository as an exact subject; plan from `main` (0 to add, 1 to change, 0 to destroy); apply | the trust is back to `StringEquals` with two exact subjects |
| Collect, then `tickets` | canary ticket `RESOLVED` in the new run; the unowned role's ticket `DUPLICATE`, still open for triage |
| `verify ./runs --key-id <signing key>` | `OK: 4 run(s) verified (manifest and evidence hashes, 4 signature(s), chain links)` |

Two things went wrong on the way, and the JSON records both. A first
collection set `AWS_REGION` but not `AWS_DEFAULT_REGION`, so STS went to
`sts-fips.aws-global`, which does not exist. It wrote one error record, which
was moved aside, and the store restarted at genesis. A `verify` run without the
sandbox profile was denied `kms:Verify`, as a caller from another account
should be.

The Terraform provider could not use the SSO profile with `use_fips_endpoint =
true`: it sent `GetRoleCredentials` to `portal.sso-fips.us-east-2`, which does
not exist. A profile whose `credential_process` runs `aws configure
export-credentials` for the SSO profile kept every service call on FIPS.

### What run 6 does not show

The ledger is a local file and isn't signed or locked. Concurrent writers, the
owners file under change control, and a real repository's own deploy pipeline
applying the fix were not exercised. Neither was any OIDC rule other than a
wildcard repository name. The other rules, a changed trust, reopening and runs
from before 0.3.0 are covered by unit tests only. GovCloud, cross-account
collection and the Lambda stack were not part of this run.

### Run 6 teardown

On 2026-12-03, after the pinned `verify` above was saved: the hand-made role
was deleted with `aws iam delete-role`, and the three Terraform resources were
destroyed from a saved destroy plan (0 to add, 0 to change, 3 to destroy).
Afterwards neither role existed, the alias was gone, the Terraform state was
empty, and the key was `PendingDeletion` for 2026-12-10. Once the key is
deleted, the run 6 signatures can't be checked again.

## Run 5 (2026-11-29 to 2026-12-02): the Lambda stack with Object Lock, the schedule and two accounts

The module deployed from a throwaway root module, with the Lambda left on its
default daily schedule for two days. Dates are UTC. Account and key IDs are
masked. Every step, with its expected and actual result, is in
[`proof/object-lock-schedule-run.json`](proof/object-lock-schedule-run.json).

- **Revision:** `2e898300861f8b63de585e119c9e539b36857dc8` (PR 62), with
  `deploy/terraform` and `src` unmodified. The deployed zip was built from it
  and matched the function's `CodeSha256`. Local `verify` used the locked
  boto3 and botocore 1.43.98.
- **Environment:** a sandbox member account and a second member account of the
  same organization, commercial partition, `us-east-1`, AWS provider 6.74.0,
  Lambda `python3.12`. `enable_signing = true`, `use_fips_endpoint` at its
  default, `object_lock_days = 1`, `object_lock_mode = "COMPLIANCE"`,
  `reserved_concurrent_executions = -1`, schedule `cron(0 6 * * ? *)` (the
  default). The second account ran `reader_role` with an ExternalId. An auditor
  role with no identity policy was listed in `auditor_principal_arns`.
- **Deployment:** 36 resources: the module, `reader_role`, the auditor role and
  a probe Lambda that runs as the collector's own role.
- **Result:** 127 steps, 1 failed (the missed-run alarm, below), 3 confirmed a
  documented limit, the rest passed. The alarm was then changed in place to
  the fixed definition from PR 68 (`abf7f8b`, `deploy/terraform` only) and
  passed; those steps are marked in the JSON.

### What ran and what it showed

| Check | Result | Where |
|---|---|---|
| Three manual runs and two scheduled runs (2026-11-30 and 2026-12-01 at 06:00) | each signed, 0 error records, both accounts in the manifest, 22 records from the second account per run | Real Lambda, S3, KMS, STS |
| The scheduled runs were started by the rule | EventBridge `Invocations` 1 in each 06:00 hour, 0 `FailedInvocations`; Lambda `Invocations` 5 = 3 manual + 2 by the rule | Real CloudWatch metrics |
| Pinned `verify s3://.../evidence --key-id <signing key>` after the last run | `OK: 5 run(s) verified (..., 5 signature(s), chain links)`; the first run's 45 objects kept their ETags | Real S3 and KMS |
| Plain `DeleteObject` on every object of the newest run, on a copy of three runs | succeeds despite COMPLIANCE retention (a delete marker); `verify` exits 1 and names the run; the locked versions are still there; removing the markers makes `verify` pass again. The same for the middle run | Real S3 and KMS |
| Delete a locked version, or shorten its retention (to COMPLIANCE or GOVERNANCE), as the account administrator, with and without `BypassGovernanceRetention` | `AccessDenied`, the message names Object Lock; retention unchanged | Real S3 |
| Overwrite a locked key | allowed: adds a version; the locked original stays readable | Real S3 |
| 20 calls the collector role must not make, made as that role from the probe Lambda (delete, retention, bucket policy and logging, writes outside `evidence/`, reading records, key deletion, key policy, `RAW` signing, API keys, secrets, parameters, other roles, Organizations, IAM) | all denied | Real calls as the function role |
| Positive controls as the same role (`kms:Sign` over a digest, list and read under `evidence/`) | allowed | Real calls as the function role |
| CloudTrail for the probe window | the management-plane calls appear for 12 operations, denials included | Real CloudTrail |
| Assume the reader role with a wrong or missing ExternalId, as the collector role | denied | Real STS |
| Assume the reader role as an administrator of the collector's account, with the right ExternalId | denied | Real STS |
| The reader session: create a VPC or key pair (`DryRun`), read its own role, list API keys | denied; listing buckets and a `DryRun` read allowed | Real calls in the second account |
| The auditor role, through the module's grants only | pinned `verify` passes with the delete-marker check; writing, deleting, signing and listing versions outside `evidence/` denied | Real S3 and KMS |
| Errors alarm | `OK` throughout | Real CloudWatch |
| Missed-run alarm, as released (one 1-day period, missing data breaching) | **failed:** still `OK` 38.8 hours after the last run, with the schedule disabled | Real CloudWatch |
| Missed-run alarm from PR 68 (hourly, `FILL(m1, 0)`, 25 of 25), applied in place | `ALARM` at 2026-12-02 21:01; a dry-run invoke (nothing written) at 21:03; `OK` at 22:01 | Real CloudWatch, Lambda |

**Why the released alarm stayed `OK`.** CloudWatch fetches more datapoints than
`EvaluationPeriods` (the evaluation range). If it finds enough real ones, it
evaluates those and ignores `treat_missing_data`, so the previous day's
invocation kept a 1-day alarm `OK`. See "How alarm state is evaluated when data
is missing" in the CloudWatch user guide. PR 68 replaces it.

The harness itself had a bug: its first check of the scheduled run compared
CloudWatch hours in local time with run times in UTC and reported a failure.
After the fix the same check passed; the JSON records the fixed run only.

### SSO token refresh over `oidc-fips`

From a workstation, with the tool's FIPS session and an SSO profile whose
access token was near expiry: `CreateToken` went to
`oidc-fips.us-east-2.api.aws` (HTTP 200), then `GetRoleCredentials` to the
standard portal host and `GetCallerIdentity` to `sts-fips.us-east-1` (both 200).
botocore 1.43.98, 2026-11-30 00:25.

### What run 5 does not show

The wipe-every-run case (every run hidden, then a new chain) is tested with moto
only. S3 object-level calls are CloudTrail data events and were not checked in
CloudTrail. The reader session's calls were not checked in the second account's
trail. GCP, GovCloud, the HTTP sink, `aws login` (documented as unsupported) and
the v0.2.0 release zip were not exercised. PRs 64 to 66, merged after this
revision, were not run here.

### Run 5 teardown

On 2026-12-02, after the last object's 1-day retention had passed: both buckets
were emptied (every version and delete marker), the two `prevent_destroy` keys
were removed from state with `terraform state rm`, the remaining 34 resources
were destroyed from a saved destroy plan, and deletion of the two keys was
scheduled with a 7-day window. Afterwards neither account had a function,
bucket, role, rule, alarm, log group or key alias of the stack.

## Run 4 (2026-12-01): delete markers and OIDC trusts, from the CLI

One-off `grc-evidence collect` runs from a workstation with an SSO profile, not
the Lambda, at revision `0a566bc`. Dates are UTC. Account IDs, bucket names and
key IDs are left out.

**Delete-marker detection (the fix for the newest-run gap), sandbox member
account, `us-east-1`.**

- A temporary bucket with versioning on and every public-access block set,
  made for this test. Config: one S3 sink, no `kms_key_id` (SSE-S3), no
  signing key.
- Three runs of `--only aws.iam_privileged_access`, each exit 0 with the sink
  ok. `verify s3://<bucket>/evidence` then printed `OK: 3 run(s) verified
  (manifest and evidence hashes, 3 unsigned, chain links)`, exit 0.
- The newest run's `manifest.json` was deleted with a plain `DeleteObject` (no
  version ID), which left a delete marker.
- `verify` again: exit 1, `TAMPERED/INCONSISTENT: <newest run>: deleted
  (manifest.json has a delete marker in S3)`, `1 problem(s)`.
- The bucket, every object version and the marker were then deleted.

Limits: the runs were unsigned, so this shows the delete-marker check, not
signatures. A version purged with `DeleteObjectVersion` leaves no marker and is
not detected, as `verify` itself notes. One bucket, one deletion of the newest
run; hidden older runs and lifecycle expiry were not exercised live.

**OIDC trusts and first-party accounts, organization management account,
`us-east-1`.**

- Signed with an asymmetric `ECC_NIST_P256` KMS key made for this purpose;
  output to a local directory, not S3.
- The `aws.iam_privileged_access` record listed the GitHub Actions roles with
  `arn` and `oidc_trusts`, including a deploy role pinned to one workflow file
  on `main` (`...:ref:refs/heads/main:job_workflow_ref:OWNER/REPO/.github/workflows/ci.yml@refs/heads/main`).
- Without `first_party_account_ids` the record was `fail`: two roles trust the
  organization's security account without `sts:ExternalId`. With the
  organization's accounts declared, it was `pass`, and the record listed the
  declared accounts. Both runs passed `verify <dir> --key-id <key ARN>`.
- Each run is in its own directory, so each is a chain of one. The wrong-key
  check used a key ID that does not exist, which does not show that a different
  real key is rejected.

## Run 3 (2026-11-29): the fixes to run 2's findings

The same account, module, settings and test steps as run 2, in a new stack of 31
resources. Dates are UTC. The masked step results are in
[`proof/signing-chain-rerun.json`](proof/signing-chain-rerun.json).

- **Revision:** `df02dc4d17a53a19993b2c1d6e948823f8c61826`. The Terraform
  module is unchanged since run 2. The zip bundles boto3 (17.2 MB).
- **Result:** 61 steps, 0 failed: 55 passed, 4 confirmed a documented limit
  and 2 confirmed the known newest-run gap, as in run 2.

| Run 2 finding | Run 3 |
|---|---|
| `aws.acm_certificates` errored and the function returned `FunctionError` | Three Lambda runs, no `FunctionError`, 22 records each with 0 errors (7 pass, 8 fail, 7 not applicable) |
| `verify` failed with SSO credentials | Every `verify` step passed using an SSO profile, with no exported credentials |

Lambda timings, 512 MB, three runs: 620 ms init on the first, 13.3 to 17.1 s
billed, 213 MB maximum memory. There are no earlier timings to compare with.

Not shown: an SSO token refresh, because the run did not check whether one
happened. The `oidc-fips` host is covered by offline tests only. The limits
under [what run 2 does not show](#what-run-2-does-not-show) still apply, and the
collector role's denials are still simulated.

Teardown was the same as run 2: the remaining 29 resources were destroyed and
the three KMS keys are pending deletion.

## Run 2 (2026-11-29): signing and the hash chain

Dates are UTC. Account and key IDs are masked. Every step, with its expected
and actual result, is in
[`proof/signing-chain-run.json`](proof/signing-chain-run.json).

- **Revision:** `20131a7a5583d112742f17af69441f4162b4000c`, with
  `deploy/terraform` unmodified.
- **Environment:** one sandbox member account, commercial partition,
  `us-east-1`, AWS provider 6.74.0, Lambda `python3.12`, same-account
  self-scan. `enable_signing = true`, `use_fips_endpoint` at its default,
  Object Lock off, `reserved_concurrent_executions = -1` (the account's Lambda
  concurrency quota is 10).
- **Deployment:** 31 resources: 30 from the module and one decoy signing key.

### What ran and what it showed

Three Lambda runs were invoked by hand. All three manifests are schema 2.0 with
22 records, and each was signed by the stack's KMS key. The first is the
genesis; the second and third name the run before them by `run_id` and
SHA-256. CloudTrail shows three `kms:Sign` events on the key, all by the
function role.

| Check | Result | Where |
|---|---|---|
| `kms:Verify` accepts each signature and rejects one over an altered digest | pass | Real KMS |
| `verify s3://... --key-id <signing key>` | `OK: 3 run(s) verified`, with 3 signatures and chain links | Real S3 and KMS |
| Pinned to another signing key | `signature INVALID` on every run | Real S3 and KMS |
| Record edited, hashes not recomputed | detected | Local copy and real S3 copy |
| Newest run edited, all hashes recomputed | only the signature catches it | Local copy and real S3 copy |
| Middle run edited, all hashes recomputed | signature and chain both catch it | Local copy and real S3 copy |
| Run rewritten and re-signed with another key, verify pinned | detected | Local copy and real S3 copy, real `kms:Sign` |
| Middle run deleted with `DeleteObject` | `is missing (deleted?)` | Local copy and real S3 copy |
| Unsigned, correctly chained run inserted | detected, pinned or not | Local copy and real S3 copy |
| Bucket refuses uploads with no encryption header, SSE-S3, no key ID, or the `aws/s3` key by alias | `AccessDenied` | Real S3 |
| Collector role can `kms:Sign` only as ECDSA/DIGEST on its key, and cannot delete evidence, change the bucket policy or schedule key deletion | as expected | Simulated (`iam:SimulatePrincipalPolicy`) |

Tampering ran on copies under other prefixes. The 69 primary evidence objects
kept their ETags, and a final pinned `verify` of them passed.

Documented limits, confirmed: `--skip-signature` accepts a newest run whose
hashes were all recomputed, and an unpinned `verify` accepts a run re-signed
with the forger's own key. Known gap, confirmed: deleting the newest run goes
undetected (`OK: 2 run(s) verified`). Delete markers from S3 versioning did
show the deletion.

### What running it for real found

- `aws.acm_certificates` errors in the Lambda. It sends
  `CertificateKeyPairOrigins` to ACM, which the boto3 in the Lambda runtime
  rejected with `ParamValidationError` (the zip does not bundle boto3). Every
  run had that one `error` record, so the function returned `FunctionError`
  after delivering its evidence. Not fixed at this revision; fixed by run 3.
- `verify` fails with SSO credentials in the commercial partition. It always
  uses FIPS endpoints, and botocore then looks for `portal.sso-fips.<region>`,
  which does not exist. Exporting the session's credentials first works. The
  first attempt at this run failed 23 checks for that reason, and one because
  the test used an asymmetric key for an S3 upload. The second attempt had no
  failures. The JSON lists the first attempt's failed steps.

### Run 2 teardown

`prevent_destroy` on both module keys blocks a plain `terraform destroy`. The
keys were removed from state with `terraform state rm`, both buckets were
emptied, the remaining 29 resources were destroyed, and deletion of the two
keys was scheduled with a 7-day window. Those two keys and the decoy are
pending deletion; no other stack resources were found afterwards.

### What run 2 does not show

Multi-account collection, the HTTP sink, GCP, the schedule firing, Object Lock,
GovCloud, or a real call as the collector role being denied.

## Run 1 (September 2026): the first deployment

This records a real, one-off deployment of `deploy/terraform` into a live AWS
account (a member account of a real AWS Organization), done to verify the
Terraform module and the Lambda it deploys actually work end to end, not just
under CI's `moto`-mocked test suite. It found and fixed one real deployability
bug. Everything below is from an actual run, not a description of intended
behavior.

**Account and finding-level detail is deliberately redacted** — this repo is
public, and the target was a real account in the maintainer's org. What's kept
is the shape and outcome of each step: status codes, resource counts, error
text (generic AWS messages, not account-specific), and pass/fail.

**Scope note:** this run predates manifest signing and the run hash chain
(evidence schema 2.0). It exercised unsigned schema 1.0 manifests, which the
current `verify` still accepts and reports as legacy. Run 2 covers signing and
the chain.

It also predates the nine collectors added after it (their counts in this
document refer to the 13 collectors of that build), the Lambda error and
missed-run alarms, the disabled async retries, the `ssm_parameter_arns`
variables, and the GCP refusal in the Lambda. Run 1 exercised none of those.

- **Environment:** Windows 11, Python 3.14.7, Terraform 1.15.8, AWS provider
  ~> 6.0 (resolved 6.66.0), against a near-empty sandbox member account
  (default VPC only, no other resources) of a real AWS Organization.
- **Deployed exactly `deploy/terraform`** via a throwaway root module (not
  committed — it's just `module "grc_evidence" { source = "./deploy/terraform" ... }`
  per the example now in `deploy/terraform/README.md`), same-account self-scan (no cross-account
  role assumption exercised in this pass).

### What was deployed and proven

1. `python scripts/build_lambda.py` → a real 833 KiB Lambda zip.
2. `terraform init` / `plan` / `apply` against the live account.
3. `aws lambda invoke ... '{"dry_run": true}'` — checks permissions without
   writing anything.
4. `aws lambda invoke ... '{}'` — a real run, writing to the real S3 sink.
5. Downloaded the S3-written evidence and ran `grc-evidence verify` and
   `grc-evidence report --framework soc2` against it (not CLI-collected
   evidence — evidence the deployed Lambda itself produced).
6. Confirmed SSE-KMS on the written objects via `s3api head-object`.
7. Read the function's CloudWatch Logs and the error alarm's state.
8. Tore the whole deployment down and confirmed the account is clean again.

### The bug this found

The first `terraform apply` failed partway through:

```
Error: setting Lambda Function (grc-evidence-livetest) concurrency: operation error
Lambda: PutFunctionConcurrency, https response error StatusCode: 400, ...
InvalidParameterValueException: Specified ReservedConcurrentExecutions for function
decreases account's UnreservedConcurrentExecution below its minimum value of [10].
```

`deploy/terraform/main.tf` hardcoded `reserved_concurrent_executions = 1` on
the Lambda function, with no variable to override it. `aws lambda
get-account-settings` on the target account confirmed why: `"ConcurrentExecutions":
10` against an AWS platform default of `1000` — this account (new, no usage
history) sits at the AWS-wide floor, where *any* positive reservation is
rejected. There was no workaround short of hand-editing the module. New and
sandbox AWS accounts commonly start at this floor, so this wasn't specific to
one unlucky account.

**Fix:** `reserved_concurrent_executions` is now a module variable (default
`1`, so existing callers see no change). Setting it to `-1` — the AWS
provider's own "leave concurrency unreserved" sentinel for this resource
argument — deploys cleanly in a floor-quota account. See the `CHANGELOG.md`
entry and the updated `deploy/terraform/README.md` variable table.

After the fix, `terraform plan` showed exactly the expected remainder
(`reserved_concurrent_executions = -1` recreates the function, then the
resources that depend on it):

```
Plan: 4 to add, 0 to change, 1 to destroy.
```

and it applied cleanly:

```
Apply complete! Resources: 4 added, 0 changed, 1 destroyed.

Outputs:

evidence_bucket = "grc-evidence-livetest-<account>-us-east-1"
function_name = "grc-evidence-livetest"
function_role_arn = "arn:aws:iam::<account>:role/grc-evidence-livetest-function"
```

(A Lambda concurrency quota increase was also requested on the live account
via `aws service-quotas request-service-quota-increase`, independent of the
code fix, so the account itself is in better shape going forward too.)

### Proof it actually collects and delivers

Dry run (permissions check only, nothing written):

```
$ aws lambda invoke --function-name grc-evidence-livetest --payload '{"dry_run": true}' ...
{"StatusCode": 200, "ExecutedVersion": "$LATEST"}
$ cat out.json
{"run_id": "...", "accounts": ["<redacted>"], "counts": {"not_applicable": 1, "fail": 7, "pass": 5}, "sinks": {}, "dry_run": true}
```

Real run:

```
$ aws lambda invoke --function-name grc-evidence-livetest --payload '{}' ...
{"StatusCode": 200, "ExecutedVersion": "$LATEST"}
$ cat out.json
{"run_id": "...", "accounts": ["<redacted>"], "counts": {"not_applicable": 1, "fail": 7, "pass": 5},
 "sinks": {"s3://grc-evidence-livetest-<account>-us-east-1/evidence": "ok"}, "dry_run": false}
```

13 evidence records + `manifest.json` landed in S3 (all 13 shipped collectors
ran — `aws.backups`, `aws.cloudtrail`, `aws.config_recorder`,
`aws.encryption_at_rest`, `aws.iam_access_keys`, `aws.iam_mfa`,
`aws.iam_password_policy`, `aws.iam_privileged_access`, `aws.kms_rotation`,
`aws.network_exposure`, `aws.s3_security`, `aws.threat_detection`,
`aws.vpc_flow_logs`). `s3api head-object` on the manifest confirmed
`"ServerSideEncryption": "aws:kms"` with the bucket's own customer-managed
key — the bucket policy's `DenyUnencryptedUploads` statement is doing real
work, not just sitting in a plan file.

Downloaded that same S3-written evidence and ran the CLI against it:

```
$ grc-evidence verify ./lambda-evidence-downloaded/dt=.../<run_id>
OK: manifest and all evidence hashes verified

$ grc-evidence report ./lambda-evidence-downloaded/dt=.../<run_id> --framework soc2
# SOC 2 (Trust Services Criteria): control evidence status
Run `<run_id>` (...), accounts: <redacted>
...
| Status | Controls |
|---|---:|
| fail | 7 |
| no_automated_evidence | 26 |
| not_applicable | 2 |
| pass | 3 |
```

CloudWatch Logs for both invocations showed a clean `INIT_START` → `START` →
one `INFO` line with the run summary → `END`/`REPORT` for each, no
tracebacks, no throttling. The error alarm's state after both runs:

```
$ aws cloudwatch describe-alarms --alarm-names grc-evidence-livetest-errors ...
{"State": "OK", "Reason": "Threshold Crossed: 1 datapoint [0.0 ...] was not greater than or equal to the threshold (1.0)."}
```

### Teardown

`terraform destroy` removed 23 of 25 resources immediately; the two versioned
S3 buckets (the evidence bucket and its access-log bucket) failed with the
expected `BucketNotEmpty` — Terraform's `aws_s3_bucket` doesn't force-delete
object versions. Emptied both (15 object versions/delete markers total: the
13 evidence records + manifest + one delivered access-log entry) and
re-ran destroy:

```
Destroy complete! Resources: 2 destroyed.
```

Post-teardown, the account has zero matching S3 buckets, Lambda functions,
IAM roles, KMS aliases, or CloudWatch alarms. The KMS key is in AWS's
`PendingDeletion` state for the 30-day deletion window (the module's `deletion_window_in_days
= 30`; AWS allows 7 to 30 days, so this is the maximum, not a minimum) — normal `terraform destroy` behavior for any KMS
key, not something left running, with a trivial (~$1, one month, one key)
residual cost until it auto-deletes.

### What this does and doesn't prove

It proves the Terraform module deploys, the Lambda runs with real IAM
permissions (not moto's simulated ones), writes real KMS-encrypted evidence
to a real least-privilege-policed S3 bucket, and that evidence round-trips
through `verify` and `report` correctly. It does not prove multi-account role
assumption (`target_role_arns` / `reader_role`), the HTTP sink against a real
endpoint, GCP collection, or unattended operation over the EventBridge
schedule's actual cadence — none of those were exercised in this pass.
