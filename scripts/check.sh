#!/usr/bin/env bash
# The fast checks that define "done" for this repo. CI's required jobs call one part each;
# the Claude Stop hook runs every part. Slow or platform-bound checks stay CI-only: the
# Windows/macOS matrix, package (wheel build), locks, fuzz, CodeQL and the security scans.
#
#   bash scripts/check.sh [python] [crosswalk] [terraform]   # no argument = every part
#
# Needs: python with the dev lock installed (Linux lock; on Windows add --no-deps):
#   python -m pip install --require-hashes -r requirements/requirements-dev.txt
#   python -m pip install --no-build-isolation --no-deps -e .
# and terraform (1.14.x) with registry access for the terraform part.
set -uo pipefail
cd "$(dirname "$0")/.."

failures=()

# Run a check quietly; print its captured output only if it fails.
run() {
  local name=$1
  shift
  local out
  if ! out=$("$@" 2>&1); then
    printf '== FAIL: %s\n%s\n' "$name" "$out"
    failures+=("$name")
  fi
}

# Compare generated markdown with the committed file.
# --strip-trailing-cr: the CLI writes CRLF on Windows; .gitattributes keeps the files LF.
docs_current() {
  grc-evidence "$1" --format markdown | diff -u --strip-trailing-cr "$2" -
}

tf_validate() {
  terraform -chdir="$1" init -backend=false -input=false -no-color &&
    terraform -chdir="$1" validate -no-color
}

part_python() {
  run "ruff check" ruff check src tests fuzz scripts
  run "ruff format" ruff format --check src tests fuzz scripts
  run "mypy" mypy src
  run "pytest" pytest -q -p no:cacheprovider --cov=grcevidence --cov-report=term-missing:skip-covered --cov-fail-under=90
}

part_crosswalk() {
  run "crosswalk" grc-evidence coverage --check
  run "docs/coverage.md current" docs_current coverage docs/coverage.md
  run "docs/collectors.md current" docs_current collectors docs/collectors.md
  run "lambda package builds" python scripts/build_lambda.py
}

part_terraform() {
  run "terraform fmt" terraform fmt -check -recursive -no-color deploy/terraform
  # Fixed list of roots; fail if one is missing rather than validating nothing.
  local root
  for root in deploy/terraform deploy/terraform/reader_role; do
    if [[ -d $root ]]; then
      run "terraform validate $root" tf_validate "$root"
    else
      printf '== FAIL: terraform root %s is missing\n' "$root"
      failures+=("terraform root $root")
    fi
  done
}

parts=("$@")
((${#parts[@]})) || parts=(python crosswalk terraform)
for part in "${parts[@]}"; do
  case $part in
    python | crosswalk | terraform) "part_$part" ;;
    *)
      echo "unknown part: $part (use python, crosswalk or terraform)" >&2
      exit 2
      ;;
  esac
done

if ((${#failures[@]})); then
  echo "Checks failed:"
  printf '  - %s\n' "${failures[@]}"
  exit 1
fi
echo "All checks passed (${parts[*]})."
