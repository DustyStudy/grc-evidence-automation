# GRC Evidence Automation

**Audit evidence for AWS that collects itself, and shows when someone has changed it.**

A screenshot proves one moment, but an audit covers a whole period. GRC Evidence Automation runs 22 read-only checks across your AWS accounts on a schedule, maps each result to SOC 2, ISO/IEC 27001:2022, NIST SP 800-53 and FedRAMP 20x, and seals every run so that edits and missing days show up. It is for security and compliance teams who gather AWS evidence by hand, and for the auditors who have to trust it.

[Quick start](#quick-start) · [How it works](#how-it-works) · [Live test results](#proven) · [Documentation](#documentation)

[![Release](https://img.shields.io/github/v/release/DustyStudy/grc-evidence-automation)](https://github.com/DustyStudy/grc-evidence-automation/releases)
[![CI](https://github.com/DustyStudy/grc-evidence-automation/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/grc-evidence-automation/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/grc-evidence-automation/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/grc-evidence-automation)

https://github.com/user-attachments/assets/2b281391-9e54-4706-8373-fe4565d72041

<details>
<summary>Transcript</summary>

This is a screenshot. It proves one moment. But an audit covers a whole period. What about the day a port was left open,
and nobody took a picture?

This is GRC Evidence Automation. On a schedule, read-only checks collect evidence from your AWS accounts.

Follow one record. A security group has port 22 open to the internet. That's a fail. The same record is matched to SOC
2, ISO 27001, NIST 800-53 and FedRAMP 20x, all at once. And if a check can't run, it becomes an error. Never a silent
pass.

Every record is hashed. Every run is linked to the one before it, and signed with your KMS key. Day after day, one
unbroken line.

Now, someone edits a record. Fail becomes pass. Verify catches it. Rewrite the hashes to match? The signature no longer
fits. Take out the whole day? The next run still points to it.

With Object Lock on, stored evidence can't be erased before its time is up. It works across many accounts, and it's
tested live, in commercial AWS and in GovCloud.

It can't prove your policies, your training, or your board's oversight. And the auditor still makes the call.

Free, and open source. Evidence. Not screenshots.

The film shows v0.5.0. The screenshot and the year view are illustrations, the denied check is a simulation, and the
record is the repository's sample evidence. The tamper messages are shortened from real `verify` output on scratch
copies of sample evidence. Signing needs a KMS key, which the Terraform module creates by default. Object Lock is
optional: the module makes you choose a retention in days, and 0 turns it off. A mapped control is relevant evidence,
not proof that the control is met.

</details>

## Quick start

You need Python 3.11 or later. Install the tool and see which controls it can evidence. This part needs no AWS account:

```bash
git clone https://github.com/DustyStudy/grc-evidence-automation.git
cd grc-evidence-automation
pip install -e .
grc-evidence coverage --framework soc2
```

```text
soc2: 12/15 technical controls have automated evidence
   gap: CC5.2  General controls over technology
   gap: A1.1  Capacity management
   gap: A1.3  Tests recovery plan procedures
```

Then collect from the AWS account your credentials point at. The checks change no configuration, and the evidence stays in a local folder:

```bash
grc-evidence collect --output ./evidence --regions us-east-1
grc-evidence verify ./evidence --allow-unpinned    # a local run is unsigned; pin --key-id once signing is on
grc-evidence report ./evidence --framework soc2    # or iso27001, nist_800_53, fedramp_20x
```

Each check writes a record like this one, which found a security group open to the internet:

```json
{
  "collector": "aws.network_exposure",
  "account": "123456789012",
  "region": "us-east-1",
  "status": "fail",
  "summary": "2 security group(s) examined; 1 expose sensitive ports to the internet",
  "controls": {"soc2": ["CC6.6"], "iso27001": ["A.8.20", "A.8.22"], "nist_800_53": ["SC-7"], "fedramp_20x": ["KSI-CNA-MAT", "KSI-CNA-RNT", "KSI-CNA-ULN"]},
  "findings": [{"resource": "sg-e70e730ea5b4180c0 (legacy-bastion)", "message": "Port 22/tcp open to the internet", "severity": "high"}],
  "schema_version": "2.0",
  "sha256": "a1e541d2de7ba016478033caf62d5ccc8cba9dd007819a0724557f81901e45d3"
}
```

This is an excerpt; the hash covers the [full record](docs/sample-evidence.json). See a [sample SOC 2 report](docs/sample-report.md), or run `grc-evidence permissions` to print the read-only IAM policy the checks need.

**Ready to run it every day?** The [Terraform module](deploy/terraform/README.md#deploy) deploys the scheduled Lambda, the encrypted evidence bucket, the signing key and the alarms. It creates AWS resources you pay for. You must choose an Object Lock retention: in the default `COMPLIANCE` mode nobody, including root, can delete a stored version before it ends or shorten it. `object_lock_days = 0` turns the lock off.

## Why teams use it

- **Collect once, answer four frameworks.** One record carries its SOC 2, ISO 27001, NIST 800-53 and FedRAMP 20x mappings, from a [crosswalk](src/grcevidence/data/collector_map.yaml) you can read and review.
- **Cover the whole period.** The deployed stack collects on a schedule, and a separate alarm fires when a run never starts.
- **See tampering.** Every record is hashed, and every run is linked to the one before it. With signing on (the Terraform default), your KMS key signs each run. `verify` reports edited, missing, reordered and rewritten evidence.
- **Never mistake "could not check" for a pass.** A denied, throttled or failed check becomes an `error` record, and in the deployed stack it raises an alarm.
- **Collect from many accounts.** The collector assumes a read-only role in each member account, protected by an `ExternalId`. It also runs in AWS GovCloud (US).
- **Know your gaps before the auditor does.** The [coverage report](docs/coverage.md) lists technical controls with no evidence, and marks policies, HR and board oversight as beyond any collector.
- **Send evidence where you need it.** Write to local files, S3 or [an HTTPS ingestion API](docs/INGESTION.md) with bearer or OAuth2 credentials. It has not been tested against a specific GRC vendor's API.

## How it works

```mermaid
flowchart LR
  EB[EventBridge schedule] --> L[Lambda: grcevidence]
  L -->|AssumeRole + ExternalId| M1[Member acct: read-only role]
  L -->|AssumeRole + ExternalId| M2[Member acct: read-only role]
  L --> C[22 AWS collectors]
  C --> E[Evidence records<br/>controls + findings + sha256]
  E --> S3[(S3 evidence bucket<br/>SSE-KMS, versioned, Object Lock optional<br/>KMS-signed, hash-chained manifests)]
  E --> H[HTTP ingestion API<br/>bearer / OAuth2]
  L -. errors .-> A[CloudWatch alarm]
```

1. **Collect.** Read-only collectors record configuration facts, never object contents or secret values.
2. **Seal.** Each record gets a SHA-256. The run manifest lists them all, records the thresholds they were judged against, links to the previous run, and is signed with KMS.
3. **Deliver.** Evidence goes to every destination you configure. S3 writes never overwrite.
4. **Verify.** An auditor runs `grc-evidence verify s3://<bucket>/evidence --key-id <signing_key_arn>`, with [read-only access](docs/verify.md#auditor-access) the Terraform module can grant.

The [threat model](docs/ARCHITECTURE.md#integrity-and-threat-model) says what each layer stops and what it doesn't.

## Proven

Tested live in the maintainer's own test AWS accounts, with the steps recorded:

| Where | What happened |
|---|---|
| **Commercial AWS**, two accounts over three days, before v0.3.0 ([run 5](docs/live-deployment-verification.md#run-5-2026-11-29-to-2026-12-02-the-lambda-stack-with-object-lock-the-schedule-and-two-accounts)) | 5 of 5 runs were signed, chained and error-free, two of them started by the schedule. Deleting locked evidence was refused, and so were 20 calls the collector must not make. The missed-run alarm, in the hourly form the module now ships, fired once runs stopped and then cleared. |
| **AWS GovCloud (US)**, the v0.5.0 release ([run 8](docs/live-deployment-verification.md#run-8-2026-12-08-the-v050-release-in-govcloud)) | An auditor role verified 6 of 6 signed runs. Hiding the newest run made `verify` fail. |
| **AWS GovCloud (US)**, `main` after v0.5.0 ([run 9](docs/live-deployment-verification.md#run-9-2026-12-24-to-2026-12-25-the-http-sink-secret-lookups-and-the-missed-run-alarm-in-govcloud)) | Evidence reached a test HTTPS endpoint with bearer and OAuth2 credentials, after retries. The missed-run alarm fired once runs stopped. |
| **Test suite**, v0.5.0 ([checklist](RELEASE_CHECKLIST.md)) | 700 tests passed, with 98% coverage. |

## Good to know

- **Evidence is not compliance.** It shows the configuration of technical controls over time. It does not establish that a control is effective or that you are compliant: a mapping means "relevant to", not "satisfies", and your auditor decides. The FedRAMP 20x mapping is not an authorization artifact and does not replace validation by FedRAMP or an assessor.
- **Tamper evidence depends on pinning the key.** Without `verify --key-id`, someone who can write to the store could re-sign history with their own key. Whoever can act as the collector's role can also sign.
- **Treat the evidence as internal.** Records include account IDs, resource names and IAM user names.
- **US regions by default.** AWS calls use [FIPS 140 endpoints](docs/configuration.md#fips-endpoints) unless you turn that off, and not every service has one in every region.
- **AI is optional.** Only [`narrate`](docs/cli.md#draft-narratives-with-claude) calls a model. It sends evidence summaries to the Anthropic API, at about $0.01 per control. Don't run it on evidence from a GovCloud, CUI or FedRAMP-authorized environment unless your authorization covers that data flow.
- **It is beta (0.x), maintained by one person, with no SLA.** The quick start installs `main`, which is ahead of v0.5.0. See the [changelog](CHANGELOG.md).

Read the full [scope and limitations](docs/limitations.md) before you rely on it.

## Documentation

- [Command reference](docs/cli.md): every command, flag and exit code, plus OIDC tickets and draft narratives
- [Configuration](docs/configuration.md): accounts, thresholds, sinks, secrets and FIPS endpoints
- [Deploy with Terraform](deploy/terraform/README.md): module example, inputs and Lambda reference
- [Signing and verifying evidence](docs/verify.md): the signing key and auditor access
- [Collectors](docs/collectors.md) and [control coverage](docs/coverage.md)
- [Delivering to a GRC platform](docs/INGESTION.md)
- [Architecture and threat model](docs/ARCHITECTURE.md)
- [Live deployment verification](docs/live-deployment-verification.md)
- [Getting help](SUPPORT.md)

[Contributing](CONTRIBUTING.md) · [Report a vulnerability privately](SECURITY.md) · [MIT license](LICENSE)
