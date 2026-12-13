"""``grc-evidence`` command line interface."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

import yaml
from botocore.exceptions import BotoCoreError, ClientError

from grcevidence import __version__
from grcevidence.catalog import (
    FRAMEWORKS,
    collectors_markdown,
    coverage,
    coverage_markdown,
    validate_mapping,
)
from grcevidence.collectors.base import load_all
from grcevidence.models import Evidence, RunManifest
from grcevidence.narrate import cost, drafts_markdown, narrate
from grcevidence.report import (
    latest_run_dir,
    load_run,
    report_markdown,
    rollup,
    run_dirs,
    verify_run,
)
from grcevidence.runner import Config, ConfigError, aws_session, build_sinks, deliver, run
from grcevidence.sinks import SinkError
from grcevidence.tickets import check_ledger, load_owners, triage


def cmd_collectors(args: argparse.Namespace) -> int:
    collectors = load_all()
    if args.format == "markdown":
        print(collectors_markdown())
        return 0
    for cid, cls in collectors.items():
        print(f"{cid:<28} {cls.scope:<8} {cls.title}")
    return 0


def cmd_coverage(args: argparse.Namespace) -> int:
    if args.check:
        problems = validate_mapping(list(load_all()))
        for p in problems:
            print(f"mapping problem: {p}", file=sys.stderr)
        print("mapping OK" if not problems else f"{len(problems)} mapping problem(s)")
        return 1 if problems else 0
    if args.format == "markdown":
        print(coverage_markdown())
        return 0
    for fw in [args.framework] if args.framework else FRAMEWORKS:
        rows = coverage(fw)
        tech = [r for r in rows if r.type == "technical"]
        auto = [r for r in tech if r.automated]
        print(f"{fw}: {len(auto)}/{len(tech)} technical controls have automated evidence")
        for r in tech:
            if not r.automated:
                print(f"   gap: {r.control}  {r.title}")
    return 0


def cmd_permissions(_: argparse.Namespace) -> int:
    actions = sorted(
        {a for c in load_all().values() if c.provider == "aws" for a in c.permissions}
        | {"sts:GetCallerIdentity"}
    )
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "GrcEvidenceReadOnly", "Effect": "Allow", "Action": actions, "Resource": "*"}
        ],
    }
    print(json.dumps(policy, indent=2))
    return 0


def cmd_collect(args: argparse.Namespace) -> int:
    try:
        config = Config.from_file(args.config) if args.config else Config()
        if args.only:
            config.include = args.only.split(",")
        if args.regions:
            config.regions = args.regions.split(",")
        if args.output:
            config.sinks = [{"type": "local", "path": args.output}]
        session = aws_session(config.use_fips_endpoint)
        sinks = [] if args.dry_run else build_sinks(config.sinks, session=session)
        if not sinks and not args.dry_run:
            print(
                "error: no sinks configured; pass --output DIR or add sinks to the config (or use --dry-run)",
                file=sys.stderr,
            )
            return 2
        result = deliver(run(config, session=session, sinks=sinks), sinks)
    except (ConfigError, ValueError, OSError, SinkError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    counts = ", ".join(f"{k}={v}" for k, v in sorted(result.manifest.counts.items()))
    print(f"run {result.manifest.run_id}: {len(result.evidence)} evidence record(s) ({counts})")
    for ev in result.evidence:
        mark = {
            "pass": "PASS",
            "fail": "FAIL",
            "error": "ERR ",
            "info": "INFO",
            "not_applicable": "N/A ",
        }[ev.status.value]
        print(f"  [{mark}] {ev.id}: {ev.summary}")
    for name, outcome in result.sink_results.items():
        print(f"  sink {name}: {outcome}")
    if result.failed_sinks:
        return 3
    if args.fail_on_findings and any(e.status.value in {"fail", "error"} for e in result.evidence):
        return 1
    return 0


def _verified_run(args: argparse.Namespace) -> tuple[RunManifest, list[Evidence]] | int:
    """Load the latest run under ``args.input``, refusing one whose hashes do not verify."""
    try:
        run_dir = latest_run_dir(Path(args.input))
        if args.no_verify:
            print(
                "warning: run NOT verified (--no-verify); it may have been edited", file=sys.stderr
            )
        else:
            # Hashes only: offline, like the rest of this command. `verify` checks signatures.
            problems = verify_run(run_dir, check_signature=False).problems
            for p in problems:
                print(f"TAMPERED/INCONSISTENT: {p}", file=sys.stderr)
            if problems:
                print(
                    "error: run failed verification and was not rendered "
                    "(--no-verify renders it anyway)",
                    file=sys.stderr,
                )
                return 1
        return load_run(run_dir)
    except (OSError, KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def cmd_report(args: argparse.Namespace) -> int:
    loaded = _verified_run(args)
    if isinstance(loaded, int):
        return loaded
    manifest, evidence = loaded
    if args.format == "json":
        print(json.dumps([r.__dict__ for r in rollup(evidence, args.framework)], indent=2))
    else:
        print(report_markdown(manifest, evidence, args.framework))
    return 0


def cmd_narrate(args: argparse.Namespace) -> int:
    loaded = _verified_run(args)
    if isinstance(loaded, int):
        return loaded
    manifest, evidence = loaded
    drafts, tokens = narrate(evidence, args.framework, args.control)
    print(drafts_markdown(drafts, args.framework, manifest.run_id))
    failed = [d.control for d in drafts if d.error]
    print(
        f"{len(drafts) - len(failed)}/{len(drafts)} controls drafted; "
        f"{tokens[0]} input + {tokens[1]} output tokens (~${cost(tokens):.2f})",
        file=sys.stderr,
    )
    if failed:
        print(f"not drafted: {', '.join(failed)}", file=sys.stderr)
    return 1 if failed or not drafts else 0


def _download_s3(url: str, dest: Path) -> list[str] | None:
    """Copy every object under s3://bucket/prefix to the same relative path under ``dest``.

    Returns the run ids whose manifest.json is hidden by a delete marker, or None when listing
    object versions is denied.
    """
    bucket, _, prefix = url.removeprefix("s3://").partition("/")
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    s3 = aws_session().client("s3")
    root = dest.resolve()
    seen: set[str] = set()
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key.endswith("/"):
                continue  # folder marker
            parts = key.split("/")
            target = dest.joinpath(*parts)
            # Keys are untrusted: none may land outside the temporary directory or overwrite
            # another key's file (case-insensitive filesystems, empty or "." segments).
            if (
                any(p in {"", ".", ".."} for p in parts)
                or root not in target.resolve().parents
                or str(target).casefold() in seen
            ):
                raise ValueError(f"refusing unsafe or colliding S3 key {key!r}")
            seen.add(str(target).casefold())
            target.parent.mkdir(parents=True, exist_ok=True)
            s3.download_file(bucket, key, str(target))
    # A plain DeleteObject in a versioned bucket leaves a delete marker, and the next run links
    # to the older run, so the chain alone cannot show that the newest run was removed.
    deleted: list[str] = []
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=prefix):
            for marker in page.get("DeleteMarkers", []):
                parts = marker["Key"].split("/")
                if marker["IsLatest"] and parts[-1] == "manifest.json" and len(parts) > 1:
                    deleted.append(parts[-2])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "AccessDenied":
            raise
        return None
    return deleted


def _show(run_id: str) -> str:
    """Run ids read from S3 keys are untrusted: print one as is only when it is plainly safe."""
    return run_id if run_id.isascii() and run_id.replace("-", "").isalnum() else repr(run_id)


def cmd_verify(args: argparse.Namespace) -> int:
    # Without a pinned key a writer to the store can re-sign history with its own key, so an
    # unpinned check must be asked for by name (as tickets requires --key-id outright).
    if not (args.key_id or args.allow_unpinned or args.skip_signature):
        print(
            "error: pass --key-id <signing key ARN> to pin the signing key, or --allow-unpinned "
            "to accept unsigned runs and any key named in a manifest",
            file=sys.stderr,
        )
        return 2
    opts = {"key_id": args.key_id, "check_signature": not args.skip_signature}
    deleted: list[str] | None = []
    try:
        if args.input.startswith("s3://"):
            with tempfile.TemporaryDirectory(prefix="grc-verify-") as tmp:
                deleted = _download_s3(args.input, Path(tmp))
                result = verify_run(tmp, **opts)
                # Run ids start with a UTC timestamp. For a single-run prefix the id is in the URL.
                current = {
                    args.input.rstrip("/").rsplit("/", 1)[-1] if d == Path(tmp) else d.name: d
                    for d in run_dirs(Path(tmp))
                }
                oldest = min(current)
                try:
                    link = json.loads(
                        (current[oldest] / "manifest.json").read_text(encoding="utf-8")
                    )["previous"]["run_id"]
                except (OSError, ValueError, KeyError, TypeError):
                    link = None
            if deleted is None:
                result.notes.append("S3: checked the current version of each object only")
                result.notes.append(
                    "S3: deleted runs NOT checked: listing object versions was denied "
                    "(needs s3:ListBucketVersions)"
                )
            else:
                result.notes.append(
                    "S3: checked the current version of each object only, plus delete markers "
                    "on each manifest.json (a version purged with DeleteObjectVersion leaves none)"
                )
                result.problems.extend(
                    f"{_show(r)}: deleted (manifest.json has a delete marker in S3)"
                    for r in sorted(deleted)
                    if r >= oldest
                )
                # The module's lifecycle rule expires the oldest runs, which also leaves markers.
                # Expiry leaves the oldest run here linked to the newest hidden run before it;
                # anything else (a wiped store restarted at genesis or at a planted run) is not.
                expired = [r for r in deleted if r < oldest]
                if expired and link != max(expired):
                    result.problems.append(
                        f"{_show(oldest)}: oldest run here does not link to "
                        f"{_show(max(expired))}, the newest run hidden by a delete marker "
                        "before it (runs deleted?)"
                    )
                elif expired:
                    result.notes.append(
                        f"S3: {len(expired)} run(s) older than every run here have a delete "
                        "marker on manifest.json (expired by lifecycle, or deleted)"
                    )
        else:
            result = verify_run(args.input, **opts)
    except (OSError, KeyError, ValueError, ClientError, BotoCoreError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for p in result.problems:
        print(f"TAMPERED/INCONSISTENT: {p}", file=sys.stderr)
    for n in result.notes:
        print(f"NOTE: {n}")
    if result.problems:
        print(f"{len(result.problems)} problem(s)")
        return 1
    checked = ["manifest and evidence hashes"]
    if result.signatures:
        checked.append(f"{result.signatures} signature(s)")
    if result.unsigned:
        checked.append(f"{result.unsigned} unsigned")
    if result.chain_checked:
        checked.append("chain links")
    if deleted is None:
        checked.append("hidden runs NOT checked")
    print(f"OK: {result.runs} run(s) verified ({', '.join(checked)})")
    return 0


def _refuse_links(folder: str, names: list[str]) -> set[str]:
    """copytree ``ignore`` hook: a symlink or Windows junction (any reparse point) is an error."""
    for name in names:
        st = os.lstat(os.path.join(folder, name))
        reparse = getattr(st, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
        if stat.S_ISLNK(st.st_mode) or reparse:
            raise ValueError(f"the store holds a link: {os.path.join(folder, name)}")
    return set()


def cmd_tickets(args: argparse.Namespace) -> int:
    """Ticket the GitHub OIDC findings of the latest run, only after every run verifies."""
    ledger_path = Path(args.ledger)
    if not args.key_id.strip():
        print("error: --key-id must name the signing key", file=sys.stderr)
        return 2
    try:
        owners = load_owners(args.owners)
        with tempfile.TemporaryDirectory(prefix="grc-tickets-") as tmp:
            # Verify and read one copy, so a run written or replaced meanwhile is never read
            # without being verified.
            snapshot = Path(tmp) / "runs"
            # Links are refused, never followed out of the store: junctions while copying
            # (copytree recurses into them), symlinks also in the copy, which keeps them as links.
            shutil.copytree(args.input, snapshot, symlinks=True, ignore=_refuse_links)
            links = [p for p in snapshot.rglob("*") if p.is_symlink()]
            if links:
                raise ValueError(f"the store holds a link: {links[0].relative_to(snapshot)}")
            result = verify_run(snapshot, key_id=args.key_id)
            problems = list(result.problems)
            if not problems and not result.chain_checked:
                problems.append("chain not checked: pass the parent of the run directories")
            if not problems and result.signatures != result.runs:
                problems.append(f"{result.signatures} of {result.runs} run(s) validly signed")
            if problems:
                for p in problems:
                    print(f"TAMPERED/INCONSISTENT: {p}", file=sys.stderr)
                print(
                    "error: runs failed verification; no tickets, ledger unchanged", file=sys.stderr
                )
                return 1
            manifest, evidence = load_run(snapshot)
    except (OSError, ValueError, ClientError, BotoCoreError, yaml.YAMLError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    try:
        text = ledger_path.read_text(encoding="utf-8") if ledger_path.exists() else "{}"
        ledger = check_ledger(json.loads(text))
        events = triage(manifest, evidence, owners, ledger)
        # Replace, never truncate: a new, uniquely named file, so a failed write leaves the old
        # ledger whole and nothing already at a fixed temp name is written through.
        fd, partial = tempfile.mkstemp(prefix=".tickets-", dir=ledger_path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(json.dumps(ledger, indent=2, sort_keys=True) + "\n")
                f.flush()
                os.fsync(f.fileno())
            if ledger_path.exists():  # keep the old mode, not mkstemp's 0600
                os.chmod(partial, stat.S_IMODE(ledger_path.stat().st_mode))
            os.replace(partial, ledger_path)
        except BaseException:
            Path(partial).unlink(missing_ok=True)
            raise
    except (OSError, ValueError, KeyError, TypeError) as exc:  # also malformed signed evidence
        print(f"error: ledger {ledger_path}: {exc}", file=sys.stderr)
        return 2
    for e in events:
        print(
            f"{e['event'].upper():<10} {e['fingerprint']} {e['severity']:<6} {e['role_arn']} "
            f"owner={e.get('owner') or 'UNKNOWN'} action={e['action']}"
        )
    print(f"run {manifest.run_id}: {len(events)} ticket event(s), ledger {ledger_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="grc-evidence", description="Cloud control-evidence automation."
    )
    p.add_argument("--version", action="version", version=f"grc-evidence {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    lc = sub.add_parser("collectors", help="List available collectors.")
    lc.add_argument("--format", choices=["text", "markdown"], default="text")
    lc.set_defaults(func=cmd_collectors)

    c = sub.add_parser("coverage", help="Show which controls have automated evidence.")
    c.add_argument("--framework", choices=FRAMEWORKS)
    c.add_argument("--format", choices=["text", "markdown"], default="text")
    c.add_argument(
        "--check", action="store_true", help="validate the crosswalk and exit non-zero on problems"
    )
    c.set_defaults(func=cmd_coverage)

    sub.add_parser(
        "permissions", help="Print the read-only IAM policy the AWS collectors need."
    ).set_defaults(func=cmd_permissions)

    k = sub.add_parser(
        "collect", help="Run collectors and deliver evidence to the configured sinks."
    )
    k.add_argument("--config", help="YAML config file")
    k.add_argument(
        "--output", help="shortcut: write to this local directory (replaces config sinks)"
    )
    k.add_argument("--only", help="comma-separated collector ids")
    k.add_argument("--regions", help="comma-separated regions (overrides config)")
    k.add_argument("--dry-run", action="store_true", help="collect and print, write nothing")
    k.add_argument(
        "--fail-on-findings", action="store_true", help="exit 1 if any evidence is fail/error"
    )
    k.set_defaults(func=cmd_collect)

    r = sub.add_parser("report", help="Roll a stored run up to per-control status.")
    r.add_argument("input", help="run directory, or a parent of run directories (latest is used)")
    r.add_argument("--framework", choices=FRAMEWORKS, default="soc2")
    r.add_argument("--format", choices=["markdown", "json"], default="markdown")
    r.add_argument(
        "--no-verify",
        action="store_true",
        help="render even if the run's hashes do not verify (prints a warning)",
    )
    r.set_defaults(func=cmd_report)

    n = sub.add_parser(
        "narrate",
        help="Draft control implementation statements from a stored run with Claude "
        "(needs the ai extra and ANTHROPIC_API_KEY).",
    )
    n.add_argument("input", help="run directory, or a parent of run directories (latest is used)")
    n.add_argument("--framework", choices=FRAMEWORKS, default="nist_800_53")
    n.add_argument("--control", action="append", help="draft only this control ID (repeatable)")
    n.add_argument(
        "--no-verify",
        action="store_true",
        help="draft even if the run's hashes do not verify (prints a warning)",
    )
    n.set_defaults(func=cmd_narrate)

    v = sub.add_parser(
        "verify", help="Verify stored runs: hashes, manifest signatures and the chain of runs."
    )
    v.add_argument(
        "input", help="run directory, parent of run directories, or s3://bucket/prefix (all runs)"
    )
    v.add_argument(
        "--key-id", help="pin the KMS key (ARN) runs must be signed with; unsigned runs then fail"
    )
    v.add_argument(
        "--allow-unpinned",
        action="store_true",
        help="without --key-id, accept unsigned runs and check each signature with the key the "
        "manifest names (a writer to the store could re-sign it); required when --key-id and "
        "--skip-signature are both absent",
    )
    v.add_argument(
        "--skip-signature", action="store_true", help="do not call KMS to check signatures"
    )
    v.set_defaults(func=cmd_verify)

    t = sub.add_parser(
        "tickets",
        help="Ticket GitHub OIDC trust findings of the latest run (rules only), after verifying "
        "every run's hashes, signature and chain.",
    )
    t.add_argument("input", help="parent of run directories (all are verified, the latest used)")
    t.add_argument("--key-id", required=True, help="KMS key (ARN) every run must be signed with")
    t.add_argument("--owners", required=True, help="YAML: role ARN glob -> owner repository")
    t.add_argument("--ledger", required=True, help="JSON ledger of tickets, created if missing")
    t.set_defaults(func=cmd_tickets)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
