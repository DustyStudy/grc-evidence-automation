# Release checklist: v0.4.0

Release branch: `release/v0.4.0`, cut from `main` at `d5a57ff`.
Scope: everything under "Unreleased" in CHANGELOG.md since v0.3.0 (`ff4488d`): the `grc-evidence tickets` command (#71), the `examples/oidc-drift` fixture (#71, #72) and live run 6 docs (#73).
Supported environments (README, CONTRIBUTING, CI): Python 3.11 to 3.13 on Linux; 3.11 and 3.12 on Windows and macOS; Terraform AWS provider 6.74.0; Lambda (Python 3.12) built by `scripts/build_lambda.py`.

Status values: PASS, FAIL, OPEN (not yet run), BLOCKED (needs the owner), N/A.

| # | Check | Expected outcome | Status | Evidence / blocker |
|---|---|---|---|---|
| R1 | Lint and format | `ruff check` and `ruff format --check` on src, tests, fuzz, scripts exit 0 | PASS | Fresh clone at `907df09`, Windows, Py 3.12: ruff check 0, ruff format --check 0 |
| R2 | Types | `mypy src` exits 0 | PASS | Fresh clone at `907df09`, Windows, Py 3.12: mypy 0 (34 files) |
| R3 | Unit and integration tests | `pytest --cov-fail-under=90` passes, Windows / Python 3.12, fresh venv from the hash-locked dev requirements | PASS | Fresh clone at `907df09`, Windows, Py 3.12: 676 passed, 2 skipped (POSIX-only symlink and file-mode tests), coverage 98%. Baseline at `d5a57ff`: 657 passed, 98% |
| R4 | Crosswalk and generated docs | `grc-evidence coverage --check` exits 0; `docs/coverage.md` and `docs/collectors.md` match the generators | PASS | Fresh clone at `907df09`, Windows, Py 3.12: coverage --check 0; docs match (CRLF-insensitive on Windows; byte check in CI) |
| R5 | Lambda package | `python scripts/build_lambda.py` exits 0 | PASS | Fresh clone at `907df09`, Windows, Py 3.12: build_lambda 0 |
| R6 | Package build | `python -m build`, `twine check --strict`; installed wheel runs `coverage --check`; sdist holds no Terraform state, plans or secrets | PASS | Fresh clone at `907df09`, Windows, Py 3.12: build 0, twine --strict 0; wheel installed by hash reports 0.4.0 and passes coverage --check; sdist holds only LICENSE, PKG-INFO, README, pyproject, setup.cfg, src, tests |
| R7 | Terraform | `terraform fmt -check -recursive` and `validate` for deploy/terraform, deploy/terraform/reader_role and examples/oidc-drift/terraform | PASS | fmt -check 0; validate 0 for deploy/terraform, reader_role, examples/oidc-drift/terraform |
| R8 | CI on the release commit | Every job of ci.yml (Linux 3.11-3.13, Windows/macOS 3.11-3.12, build, fuzz, lock check, docs, Terraform) green | PASS | CI green on `4738cbd` (PR #74 head, code identical to `907df09`) and on `f0cd33a` (the merge commit, tagged `v0.4.0`) |
| R9 | Security scans on the release commit | CodeQL, Security Scan (Gitleaks, Checkov, Trivy), Scorecard green; dependency review green on the PR; 0 open code-scanning, Dependabot and secret-scanning alerts | PASS | CodeQL, Security Scan, Dependency Review green on `4738cbd`; CodeQL, Security Scan, Scorecard green on `f0cd33a`. 0 open code-scanning, Dependabot and secret-scanning alerts on 2026-12-04 |
| R10 | Independent review of the v0.3.0..RC diff | Every confirmed finding fixed with a regression test, or recorded below as accepted risk | PASS | F1-F15 below: 13 fixed with regression tests (fail before, pass after), 2 accepted |
| R11 | `tickets` end to end | Verified runs give new / duplicate / resolved / reopened / triage events; a tampered or unsigned store gives exit 1 and an unchanged ledger | PASS (mocked); live before fixes | Unit tests for new, duplicate, resolved, superseded, reopened, triage and every refusal path; live end to end at `c17c473` before the review fixes (run 6) |
| R12 | Version and changelog | `pyproject.toml` and `grcevidence.__version__` say 0.4.0; CHANGELOG has a dated `[0.4.0]` section | PASS | pyproject 0.4.0, `__version__` 0.4.0, CHANGELOG `[0.4.0] - 2026-12-03` with compare links |
| R13 | README | Documents `tickets`, current test results, unrun or mocked checks marked | PASS | README tickets section and Development test summary updated |
| R14 | Release gates | `release` environment requires reviewer DustyStudy, admins cannot bypass; tag rulesets active | PASS | gh api: `release` env reviewer DustyStudy, can_admins_bypass false; rulesets `Protect release tags`, `Restrict release tag creation`, `protect-default-branch` active |
| R15 | Merge to main | Release PR merged | PASS | PR #74 merged by the owner as `f0cd33a` |
| R16 | Publish | Tag `v0.4.0` pushed, release workflow approved and green, attestations verify | PASS | Tag `v0.4.0` -> `f0cd33a` (on main); release run 47247893644 green, published 2026-12-04T02:00:13Z. `gh attestation verify --source-ref refs/tags/v0.4.0` passes for the Lambda zip, wheel, sdist and SBOM; certificates name `f0cd33a` and `release.yml@refs/tags/v0.4.0` |
| R17 | AWS cleanup | No resources from this run left; earlier runs' pending KMS deletions listed | PASS | No AWS resources created in this run. Earlier runs' keys pending deletion: 6 Infrastructure test keys 2026-12-05, 2 stack keys 2026-12-09, 1 oidc-drift key 2026-12-10 (from the run records; SSO expired, not re-read today) |

## Findings

Reviews: Opus reviewer on v0.3.0..d5a57ff and again on 44d1df0; Codex (gpt-6.2-astra) on v0.3.0..d5a57ff and a confirmation pass on d5a57ff..d63dc38. Every fix has a regression test that failed on the code before it (run with `git stash -- src`) and passes after.

| ID | Source | Severity | Summary | Status | Evidence |
|---|---|---|---|---|---|
| F1 | Opus, Codex | Medium | Malformed ledger (`[]`, `null`, wrong types, ticket missing fields) gave a traceback, once after rewriting the ledger | Fixed `44d1df0` | `test_cli_refuses_a_malformed_ledger_and_leaves_it_unchanged` (6 cases) |
| F2 | Codex | Medium | `info` / `not_applicable` IAM record resolved every open ticket of the account | Fixed `44d1df0` | `test_an_incomplete_run_resolves_nothing[info,not-applicable]` |
| F3 | Codex, Opus | Medium | Fixed `<ledger>.tmp` name truncated / wrote through an existing file; no fsync | Fixed `44d1df0` | `test_cli_does_not_write_through_a_file_at_the_old_temp_name` |
| F4 | Codex, Opus | Medium | `copytree` followed symlinks (and junctions) out of the store | Fixed `44d1df0`, `d63dc38` | `test_cli_refuses_a_store_with_a_symlink` (Linux CI), `..._with_a_junction` (Windows) |
| F5 | Codex | Medium | Manifest `evidence` not a list crashed `verify_run` with `TypeError` | Fixed `44d1df0` | `test_a_manifest_whose_evidence_is_not_a_list_is_reported` (4 cases) |
| F6 | Opus | Low-Medium | A changed trust with the same finding marked the old ticket `resolved` | Fixed `44d1df0` (new `superseded` state) | `test_a_changed_trust_with_the_same_finding_supersedes_the_old_ticket` |
| F7 | Opus | Low | Reopen dropped `resolved_run` | Fixed `44d1df0` | `test_a_reopened_ticket_keeps_the_run_that_resolved_it` |
| F8 | Opus | Low | A person-set status was overwritten with `open` | Fixed `44d1df0` | `test_a_status_set_by_a_person_is_left_alone` |
| F9 | Opus | Low | Credential / `kms:Verify` failure printed as tampering | Accepted, documented | README exit-code row says exit 1 includes "signature couldn't be checked" |
| F10 | Opus (re-review) | Low | Ledger mode reset to 0600 by `mkstemp` | Fixed `d63dc38` | `test_cli_keeps_the_ledger_file_mode` (POSIX CI) |
| F11 | Codex (confirm) | Low | One role in two records superseded its own new ticket | Fixed `907df09` | `test_a_role_seen_twice_in_one_run_is_never_superseded_by_itself` |
| F12 | Codex (confirm) | Low | An `event` key in a ticket replaced the event name, then crashed printing | Fixed `907df09` | `test_extra_fields_in_a_ticket_do_not_replace_the_event` |
| F13 | Codex (confirm) | Low | Malformed signed evidence (`id` missing, `tool_version` null) gave a traceback | Fixed `907df09` | `test_cli_reports_malformed_signed_evidence_without_a_traceback` |
| F14 | Codex (confirm) | Low | Temp prefix grew with the ledger name (255-byte limit) | Fixed `907df09` | constant `.tickets-` prefix |
| F15 | Opus | Info | Example placeholders use `arn:aws:` | Accepted | Placeholders; README tells the reader to set the partition; Terraform uses `data.aws_partition` |

### Residual risks for the owner

- **Concurrent `tickets` runs on one ledger** can lose one run's changes (no lock). Documented: run one at a time per ledger. A lock was not added: it adds stale-lock handling for a single-operator CLI.
- **A link created inside the store while it is being copied** (between the hook's check and the copy of that entry) can still be followed on Windows (junction). Anything copied must still pass the signed hash and chain checks, so this can't forge tickets.
- **The input path itself** may be a link; it is the operator's own argument and is followed on purpose.
- **The ledger is unsigned**, as documented since #71.

## Decisions

- Version 0.4.0, not 0.3.1: `tickets` is a new command (Keep a Changelog "Added").
- `superseded` is a new ticket state rather than a README caveat, so the ledger never claims a fix that didn't happen. The feature is unreleased, so no stored ledgers change meaning.
- Generated-doc checks on Windows compare with `--strip-trailing-cr`: CLI stdout on Windows uses CRLF; the CI check on Linux compares bytes.
- Local wheel smoke installs the built wheel through a hash-pinned requirement file (the session's supply-chain guard blocks an unpinned local install).

## Mocked or not run live

- The review fixes (F1-F14) are covered by unit tests with `verify_run` / `load_run` mocked in the CLI tests; they were not run against AWS. `tickets` itself ran live at `126e4bc` and `c17c473` (docs/live-deployment-verification.md, run 6); the logic changed since then is the ledger write, link refusal, the `superseded` state and status handling.
- Symlink and file-mode tests skip on Windows and run on Linux/macOS CI; the junction test runs only on Windows.

## Next step

None: v0.4.0 is released and every check above passes. Outside this release: earlier runs' KMS keys are pending deletion (2026-12-05, 12-09, 12-10); confirm they are gone after those dates.
