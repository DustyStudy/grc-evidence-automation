# Release checklist: v0.4.0

Release branch: `release/v0.4.0`, cut from `main` at `d5a57ff`.
Scope: everything under "Unreleased" in CHANGELOG.md since v0.3.0 (`ff4488d`): the `grc-evidence tickets` command (#71), the `examples/oidc-drift` fixture (#71, #72) and live run 6 docs (#73).
Supported environments (README, CONTRIBUTING, CI): Python 3.11 to 3.13 on Linux; 3.11 and 3.12 on Windows and macOS; Terraform AWS provider 6.74.0; Lambda (Python 3.12) built by `scripts/build_lambda.py`.

Status values: PASS, FAIL, OPEN (not yet run), BLOCKED (needs the owner), N/A.

| # | Check | Expected outcome | Status | Evidence / blocker |
|---|---|---|---|---|
| R1 | Lint and format | `ruff check` and `ruff format --check` on src, tests, fuzz, scripts exit 0 | OPEN | |
| R2 | Types | `mypy src` exits 0 | OPEN | |
| R3 | Unit and integration tests | `pytest --cov-fail-under=90` passes, Windows / Python 3.12, fresh venv from the hash-locked dev requirements | OPEN | |
| R4 | Crosswalk and generated docs | `grc-evidence coverage --check` exits 0; `docs/coverage.md` and `docs/collectors.md` match the generators | OPEN | |
| R5 | Lambda package | `python scripts/build_lambda.py` exits 0 | OPEN | |
| R6 | Package build | `python -m build`, `twine check --strict`; installed wheel runs `coverage --check`; sdist holds no Terraform state, plans or secrets | OPEN | |
| R7 | Terraform | `terraform fmt -check -recursive` and `validate` for deploy/terraform, deploy/terraform/reader_role and examples/oidc-drift/terraform | OPEN | |
| R8 | CI on the release commit | Every job of ci.yml (Linux 3.11-3.13, Windows/macOS 3.11-3.12, build, fuzz, lock check, docs, Terraform) green | OPEN | |
| R9 | Security scans on the release commit | CodeQL, Security Scan (Gitleaks, Checkov, Trivy), Scorecard green; dependency review green on the PR; 0 open code-scanning, Dependabot and secret-scanning alerts | OPEN | |
| R10 | Independent review of the v0.3.0..RC diff | Every confirmed finding fixed with a regression test, or recorded below as accepted risk | OPEN | |
| R11 | `tickets` end to end | Verified runs give new / duplicate / resolved / reopened / triage events; a tampered or unsigned store gives exit 1 and an unchanged ledger | OPEN | |
| R12 | Version and changelog | `pyproject.toml` and `grcevidence.__version__` say 0.4.0; CHANGELOG has a dated `[0.4.0]` section | OPEN | |
| R13 | README | Documents `tickets`, current test results, unrun or mocked checks marked | OPEN | |
| R14 | Release gates | `release` environment requires reviewer DustyStudy, admins cannot bypass; tag rulesets active | OPEN | |
| R15 | Merge to main | Release PR merged | BLOCKED | Needs the owner's approval |
| R16 | Publish | Tag `v0.4.0` pushed, release workflow approved and green, attestations verify | BLOCKED | Needs the owner's approval |
| R17 | AWS cleanup | No resources from this run left; earlier runs' pending KMS deletions listed | OPEN | |

## Findings

| ID | Source | Severity | Summary | Status | Evidence |
|---|---|---|---|---|---|

## Decisions

- Version 0.4.0, not 0.3.1: `tickets` is a new command (Keep a Changelog "Added").

## Mocked or not run live

## Next step
