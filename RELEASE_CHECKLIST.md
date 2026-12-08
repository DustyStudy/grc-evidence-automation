# Release checklist: v0.5.0

Release branch: `release/v0.5.0`, cut from `main` at `12fd613`.
Scope: everything since v0.4.0 (`f0cd33a`): the GovCloud fixes and live run 7 (#78), GitHub Actions bumps (#77) and the fixes from this release's review.
Supported environments (README, CONTRIBUTING, CI): Python 3.11 to 3.13 on Linux; 3.11 and 3.12 on Windows and macOS; Terraform AWS provider 6.x; Lambda (Python 3.12) built by `scripts/build_lambda.py`.

Status values: PASS, FAIL, OPEN (not yet run), BLOCKED (needs the owner), N/A.

| # | Check | Expected outcome | Status | Evidence / blocker |
|---|---|---|---|---|
| R1 | Lint and format | `ruff check` and `ruff format --check` on src, tests, fuzz, scripts exit 0 | PASS | Fresh clone at `bbc4ab5`, Windows, Py 3.12: ruff check 0, ruff format --check 0 |
| R2 | Types | `mypy src` exits 0 | PASS | Fresh clone at `bbc4ab5`, Windows, Py 3.12: mypy 0 (34 files) |
| R3 | Unit and integration tests | `pytest --cov-fail-under=90` passes, Windows / Python 3.12, fresh venv from the hash-locked dev requirements | PASS | Fresh clone at `bbc4ab5`, Windows, Py 3.12: 700 passed, 2 skipped (POSIX-only symlink and file-mode tests), coverage 98%. Baseline v0.4.0: 676 passed, 98% |
| R4 | Crosswalk and generated docs | `grc-evidence coverage --check` exits 0; `docs/coverage.md` and `docs/collectors.md` match the generators | PASS | Fresh clone at `bbc4ab5`, Windows, Py 3.12: coverage --check 0; docs match (CRLF-insensitive on Windows; byte check in CI) |
| R5 | Lambda package | `python scripts/build_lambda.py` exits 0 | PASS | Fresh clone at `bbc4ab5`, Windows, Py 3.12: build_lambda 0 |
| R6 | Package build | `python -m build`, `twine check --strict`; the installed wheel reports 0.5.0; sdist holds no Terraform state, plans or secrets | PASS | Fresh clone at `bbc4ab5`, Windows, Py 3.12: build 0, twine --strict PASSED for wheel and sdist; the wheel installed in a clean venv reports 0.5.0; no Terraform state, plans or env files in the sdist |
| R7 | Terraform | `terraform fmt -check -recursive` and `validate` for deploy/terraform, deploy/terraform/reader_role and examples/oidc-drift/terraform | PASS | fmt -check 0; validate "Success!" for all three at `bbc4ab5` |
| R8 | CI on the release commit | Every ci.yml job green | PASS | CI green on `90506fc` (PR #79 head, 25/25 checks) and on `8f8fea8` (the merge commit, tagged `v0.5.0`), run 47880882929 |
| R9 | Security scans on the release commit | CodeQL, Security Scan, Scorecard green; dependency review green on the PR; 0 open code-scanning, Dependabot and secret-scanning alerts | PASS | CodeQL, Security Scan, Dependency Review green on `90506fc`; CodeQL, Security Scan, Scorecard green on `8f8fea8`. 0 open code-scanning, Dependabot and secret-scanning alerts on 2026-12-07 |
| R10 | Independent review of the v0.4.0..RC diff | Every confirmed finding fixed with a regression test, or recorded below as accepted risk | PASS | F1-F10 below, all fixed with regression tests |
| R11 | GovCloud live | CLI and Lambda stack run in `aws-us-gov` with FIPS | PASS (at `0b749fd`; release `8f8fea8` in run 8) | docs/live-deployment-verification.md runs 7 and 8. Run 8 (2026-12-08) ran the released v0.5.0 wheel and Lambda zip and exercised these fixes in GovCloud: F3 in member and management accounts (not a delegated administrator); F4 with the field stripped from a real response; F1/F5 with no region (0 requests from the tool); F10's GovCloud routing. F2, F6, F7 and commercial-partition F10 are unit-tested only |
| R12 | Version and changelog | `pyproject.toml` and `grcevidence.__version__` say 0.5.0; CHANGELOG has a dated `[0.5.0]` section | PASS | pyproject 0.5.0, `__version__` 0.5.0, CHANGELOG `[0.5.0] - 2026-12-07` with compare links |
| R13 | README | Documents the region default, GovCloud behaviour, `identity_center_admin_account_ids`, current test results | PASS | GovCloud paragraph under FIPS endpoints, parameters example, Development results |
| R14 | Release gates | `release` environment requires reviewer DustyStudy, admins cannot bypass; tag rulesets active | PASS | gh api 2026-12-07: reviewer DustyStudy, can_admins_bypass false; `Protect release tags`, `Restrict release tag creation`, `protect-default-branch` active |
| R15 | Merge to main | Release PR merged | PASS | PR #79 merged by squash as `8f8fea8` |
| R16 | Publish | Tag `v0.5.0` pushed, release workflow approved and green, attestations verify | PASS | Tag `v0.5.0` -> `8f8fea8` (on main), pushed by the owner; release run 47880965684 green, published 2026-12-07T17:40:24Z, immutable. `gh attestation verify --source-ref refs/tags/v0.5.0 --signer-workflow .../release.yml` passes for the Lambda zip, wheel, sdist and SBOM; certificates name `8f8fea8` and `release.yml@refs/tags/v0.5.0` |
| R17 | AWS cleanup | Run 7 stack destroyed | BLOCKED | Object Lock holds the evidence until 2026-12-09T14:30:06Z (run 8 and the 06:00 scheduled run; the enabled schedule adds a locked run daily, so disable it and check the newest retain-until date first); then empty versions, `state rm` the two `prevent_destroy` keys, destroy, schedule key deletion |

## Findings

Reviews: Opus reviewer on PR 78 (before merge), Codex (gpt-6.2-astra) release review on v0.4.0..12fd613, Opus confirmation pass on 0b740a8..1d9d2ef (the Codex confirmation pass stopped at the plan's usage limit before a verdict). Every fix has a regression test in `tests/test_govcloud_live.py`; the new tests fail on the code before the fix (18 of 21 failed with `git stash -- src` at the F4-F10 fixes).

| ID | Source | Severity | Summary | Status | Evidence |
|---|---|---|---|---|---|
| F1 | Opus (PR 78) | Medium | With no region at all, the run fell back to `us-east-1` | Fixed `af45959`, `1d9d2ef` | `test_no_region_anywhere_is_an_error_not_us_east_1`, `test_no_region_makes_no_sts_call` |
| F2 | Opus (PR 78) | Low | An unreadable organization trail made the whole CloudTrail record an error | Fixed `af45959` | `test_cloudtrail_unreadable_org_trail_is_a_finding_not_a_pass` |
| F3 | Opus (PR 78), Codex | High | A delegated administrator denied `sso:ListPermissionSets` reported `not_applicable` | Fixed `1d9d2ef`: `not_applicable` only outside the new `identity_center_admin_account_ids` | `test_identity_center_denials_that_could_hide_evidence_are_errors` (4 cases) |
| F4 | Codex | High | GovCloud root passed when `AccountAccessKeysPresent` was missing | Fixed `1d9d2ef` | `test_govcloud_root_without_a_readable_key_count_is_an_error` (2 cases) |
| F5 | Codex | Medium | STS ran before region resolution and could go to a global host | Fixed `1d9d2ef`, `bbc4ab5` | `test_sts_goes_to_the_first_configured_region`, `test_sts_region_stays_in_the_collection_partition` |
| F6 | Codex | Medium | Throttling on another account's trail set logging off and added a HIGH "stopped" finding | Fixed `1d9d2ef` | `test_cloudtrail_throttled_org_trail_is_an_error`, `..._is_a_finding_not_a_pass` |
| F7 | Codex | Medium | A skipped instance plus an empty one reported "no permission sets" and dropped the denial | Fixed `1d9d2ef` | skipped owners kept in `administered_from`; summary qualified |
| F8 | Codex | Low | Test fixture held real account IDs | Fixed `1d9d2ef` | synthetic IDs |
| F9 | Codex | Low | Run 7 doc said every collector reached its FIPS endpoint | Fixed `1d9d2ef` | wording |
| F10 | Opus (confirmation) | Low | STS in the first collection region broke commercial runs whose first region has no STS FIPS host | Fixed `bbc4ab5`: STS in the session region when it shares the partition | `test_sts_region_stays_in_the_collection_partition` (3 cases) |

### Residual risks for the owner

- **Identity Center in a member account is an `error` until `identity_center_admin_account_ids` is set.** That is deliberate: without the list the tool can't tell a member from a misconfigured delegated administrator.
- **Some review fixes were not run live.** Run 7 ran `0b749fd`. Run 8 ran the release and exercised F1, F3, F4, F5 and F10 in GovCloud, with these limits: F3 not in a delegated administrator, F4 by an injected missing field, F1/F5 with no AWS request. F2, F6, F7 and F10 in the commercial partition are covered by unit tests only.

## Decisions

- Version 0.5.0, not 0.4.1: the default region changes, `aws.iam_mfa` evidence in GovCloud changes shape, and there is a new parameter (minor releases below 1.0 may change behaviour and the evidence schema).
- Codex's F3 fix (error unless declared) was taken over the PR 78 reviewer's suggestion (a LOW finding on `not_applicable`), because a `not_applicable` record must not hide missing evidence.

## Mocked or not run live

- F1-F10 are covered by unit tests with stub clients. Run 8 exercised F3, F4 (injected field) and F10 against AWS GovCloud, and F1/F5 with the released runner and no region (no request sent); F2, F6, F7, the F3 delegated-administrator case and commercial-partition F10 were not run against AWS.
- Symlink and file-mode tests skip on Windows and run on Linux/macOS CI.

## Next step

v0.5.0 is released. Open: R17, disable the schedule, then tear down the run 7 stack after the newest evidence's retain-until date (2026-12-09T14:30:06Z as of run 8), then mark it PASS.
