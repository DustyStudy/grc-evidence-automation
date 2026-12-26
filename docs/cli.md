# Command reference

Every `grc-evidence` command, its flags and its exit codes. `grc-evidence <command> --help` prints the same flags.

| Command | Flags | Exit codes |
|---|---|---|
| `collect` | `--config FILE` (YAML; without it: the current credentials' account, the session's region (`AWS_DEFAULT_REGION` or the profile's), every collector). `--output DIR` writes to a local directory and replaces the config's sinks. `--only a,b` runs only those collector ids (it replaces `collectors.include`; `exclude` still applies). `--regions a,b` replaces the top-level `regions` (an account's own `regions` list still wins). `--dry-run` collects and prints but builds no sinks and writes nothing. `--fail-on-findings` exits 1 when any record is `fail` or `error`. | `0` delivered. `1` with `--fail-on-findings`, a record is `fail` or `error`. `2` config, input, signing or chain-read error, or no sink configured. `3` a sink failed (reported ahead of `1`). |
| `verify` | `--key-id ARN`, `--allow-unpinned`, `--skip-signature`; one of the three is required (see [Signing and verifying evidence](verify.md)) | `0` verified. `1` a problem was found. `2` the input couldn't be read. |
| `tickets` | `--key-id ARN`, `--owners FILE`, `--ledger FILE`, all required (see [Ticket OIDC findings](#ticket-oidc-findings)) | `0` ledger written. `1` a run failed verification, including a signature that couldn't be checked (no credentials, `kms:Verify` denied): nothing ticketed, ledger unchanged. `2` an input couldn't be read, the store holds a link, the ledger is malformed, or the run is older than the ledger's last run. |
| `report` | `--framework`, `--format markdown\|json`, `--no-verify` | `0` rendered. `1` the run's hashes don't verify, nothing rendered. `2` the input couldn't be read. |
| `narrate` | `--framework` (default `nist_800_53`), `--control ID` (repeatable), `--no-verify`. Needs the `ai` extra and `ANTHROPIC_API_KEY` (see [Draft narratives with Claude](#draft-narratives-with-claude)) | `0` every control drafted. `1` the run's hashes don't verify, or a control could not be drafted (the rest are still printed). `2` the input couldn't be read. |
| `coverage` | `--framework`, `--format text\|markdown`, `--check` validates the crosswalk only | `0`, or `1` when `--check` finds a mapping problem. |
| `collectors`, `permissions` | `collectors --format text\|markdown` | `0` |

`report` checks the run's record and manifest hashes before it renders, and refuses a run that fails. `--no-verify` renders it anyway with a warning on stderr. It doesn't check signatures or the chain; that's `verify`. A `--dry-run` with `signing` configured still calls `kms:Sign`, because the manifest is signed before delivery. A bad command line exits 2 (argparse).

## Ticket OIDC findings

`grc-evidence tickets ./evidence --key-id <signing_key_arn> --owners owners.yaml --ledger tickets.json` turns the GitHub OIDC trust findings of `aws.iam_privileged_access` in the latest run into tickets, by fixed rules. No model is called and no pull request is opened.

- It copies the store, then verifies every run in the copy: hashes, signatures against the pinned key, and the chain. Every run must be signed, and the input must be the parent of the run directories so the chain is checked. If anything fails, it tickets nothing and leaves the ledger as it was. It then reads the latest run from the same copy.
- A ticket's fingerprint is a hash of the role ARN, the finding and the role's recorded `oidc_trusts`. A fingerprint that is already open is a duplicate, not a new ticket. Once a later run has examined that account completely (a `pass` or `fail` record that isn't truncated), an open fingerprint it no longer reports is marked resolved. If that run still reports the same finding on the same role under a changed trust, the old ticket is marked superseded instead (with `superseded_by`, the new fingerprint), because nothing was fixed. A run from a release before 0.3.0, which did not judge OIDC trusts, resolves nothing. A resolved or superseded fingerprint that comes back is reopened, keeping its `first_run` and the run that closed it. Any other `status` (for example one a person set to `accepted_risk`) is left alone.
- The owners file maps role ARN globs to the repository that owns the role's Terraform; the first match wins. A matched ticket asks for a Terraform PR in that repository. A role nothing matches goes to `triage`, so it is never routed to a guessed owner. The owners file is read again on every run, so an owner added later applies to open tickets.
- The store must not contain symbolic links or Windows junctions; one is refused (exit 2) rather than followed. A ledger with a shape this command doesn't write is refused (exit 2) and left as it is.
- The ledger is a plain JSON file, replaced whole on each write through a new temporary file in the same folder. It isn't signed and isn't locked, so run one `tickets` at a time per ledger: two at once can lose one run's changes. What it says can be checked against the signed runs it names (`first_run`, `last_run`, `resolved_run`, `superseded_run`, `reopened_run`). A reopened ticket keeps the fields of its earlier closing, so read `status` for its current state.

[examples/oidc-drift](../examples/oidc-drift/README.md) has a sandbox fixture and the steps for a live test.

## Draft narratives with Claude

`grc-evidence narrate ./evidence --framework nist_800_53` drafts an implementation statement for each control that has automated evidence in the latest verified run: a status (implemented, partially implemented, not implemented, insufficient evidence), a narrative that cites its evidence, and the gaps, including the policy and manual evidence an assessor would still ask for. It prints Markdown, and the token count and estimated cost on stderr.

```bash
pip install --require-hashes -r requirements/requirements-ai.txt
```

- One Claude Sonnet 5.5 request per control, about $0.01 each. `--control SC-7 --control AC-2` limits it.
- Claude gets each record's collector, title, status, summary, collection time, region and finding messages, under aliases (E1, E2, ...). Evidence IDs, finding resources and the raw `data` block stay local. Account IDs and ARNs are masked in the text that is sent. Other names in summaries and finding messages, such as a bucket or user name, are sent as they are.
- The Markdown labels each cited record with its alias and real evidence ID. A reply with an unknown status, a narrative without a citation, a range of records, or a citation of a record that was not sent for that control is reported as not drafted rather than printed. The check covers which records are cited, not whether they support the claim.
- The Anthropic API is a commercial service. Don't run this on evidence from a GovCloud, CUI or FedRAMP-authorized environment unless your authorization covers that data flow.
- The output is a draft for a person to check against the cited evidence, never evidence itself.
