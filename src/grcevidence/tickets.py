"""Turn GitHub OIDC trust findings from a verified run into tickets, by rules only.

A ticket's fingerprint covers the role ARN, the finding message and the role's recorded OIDC trust
conditions (``oidc_trusts``). A JSON ledger keeps tickets across runs: a fingerprint still open is
a duplicate, not a new ticket; one missing from a later run that examined the account completely
is resolved, or superseded when the same role still has the same finding under a changed trust;
a resolved or superseded one that comes back is reopened. Any other status is a person's call and
is left alone. The owner comes from an owners file (role ARN glob to repository, first match
wins). A role no pattern matches goes to triage and is never routed to a guessed owner. Nothing
here opens a pull request or calls a model: a person opens the Terraform PR a ``terraform_pr``
ticket asks for. The ledger itself is not signed.
"""

from __future__ import annotations

import hashlib
import re
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import yaml

from grcevidence.models import Evidence, RunManifest, Status, canonical_json

COLLECTOR = "aws.iam_privileged_access"
PREFIX = "GitHub OIDC trust"  # the message prefix of each GitHub OIDC rule in collectors/aws/policy
OIDC_RULES_SINCE = (0, 3, 0)  # first release whose aws.iam_privileged_access judges OIDC trusts
TICKET_FIELDS = ("status", "role_arn", "account", "severity", "message", "action", "first_run")
CLOSED = ("resolved", "superseded")  # statuses this module sets; a finding seen again reopens them


def _version(text: str) -> tuple[int, ...]:
    return tuple(int(n) for n in re.findall(r"\d+", text)[:3])


def fingerprint(arn: str, message: str, trusts: Any) -> str:
    return hashlib.sha256(
        canonical_json({"arn": arn, "message": message, "oidc_trusts": trusts})
    ).hexdigest()[:16]


def load_owners(path: str | Path) -> dict[str, str]:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(raw, dict) or not all(
        isinstance(k, str) and isinstance(v, str) and v.strip() for k, v in raw.items()
    ):
        raise ValueError(f"{path}: expected a mapping of role ARN glob to owner repository")
    return raw


def check_ledger(ledger: Any) -> dict[str, Any]:
    """Return ``ledger`` if it has the shape ``triage`` writes; ValueError otherwise."""
    tickets = ledger.get("tickets", {}) if isinstance(ledger, dict) else None
    if not (
        isinstance(tickets, dict)
        and isinstance(ledger.get("last_run", ""), str)
        and all(
            isinstance(t, dict) and all(isinstance(t.get(k), str) for k in TICKET_FIELDS)
            for t in tickets.values()
        )
    ):
        raise ValueError("ledger is not one this command wrote (malformed JSON structure)")
    return ledger


def owner_of(arn: str, owners: dict[str, str]) -> str | None:
    # Case-sensitive on every OS (fnmatch would fold case on Windows).
    return next((repo for pattern, repo in owners.items() if fnmatchcase(arn, pattern)), None)


def triage(
    manifest: RunManifest, evidence: list[Evidence], owners: dict[str, str], ledger: dict[str, Any]
) -> list[dict[str, Any]]:
    """Update ``ledger`` in place from one run and return this run's ticket events."""
    run_id = manifest.run_id
    # Run ids start with a UTC timestamp. An older run must not resolve what a newer one found.
    if ledger.get("last_run", "") > run_id:
        raise ValueError(f"run {run_id} is older than {ledger['last_run']}, the ledger's last run")
    tickets = ledger.setdefault("tickets", {})
    seen: dict[tuple[str, str], str] = {}  # (role ARN, message) -> fingerprint seen in this run
    fps: set[str] = set()
    complete: set[str] = set()  # accounts this run examined fully
    events = []
    # A run from a release that did not judge OIDC trusts proves nothing was fixed.
    judged = _version(manifest.tool_version) >= OIDC_RULES_SINCE
    for ev in evidence:
        if ev.collector != COLLECTOR:
            continue
        # Only a real verdict proves absence: not error, info, not_applicable or a truncated list.
        if judged and ev.status in (Status.PASS, Status.FAIL) and not ev.data.get("truncated"):
            complete.add(ev.account)
        roles = {r["id"]: r.get("attributes", {}) for r in ev.data.get("resources", [])}
        for f in ev.findings:
            if not f.message.startswith(PREFIX):
                continue
            attrs = roles.get(f.resource, {})
            arn = attrs.get("arn", f"{ev.account}:{f.resource}")
            fp = fingerprint(arn, f.message, attrs.get("oidc_trusts"))
            seen[(arn, f.message)] = fp
            fps.add(fp)  # every fingerprint seen, even when one role appears in two records
            old = tickets.get(fp)
            owner = owner_of(arn, owners)  # re-read each time, so a newly added owner applies
            route = {"owner": owner, "action": "terraform_pr" if owner else "triage"}
            if old and old["status"] == "open":
                old.update(last_run=run_id, **route)
                events.append({**old, "event": "duplicate", "fingerprint": fp})
                continue
            if old and old["status"] not in CLOSED:
                continue  # a person set this status (accepted risk, closed): leave it
            tickets[fp] = {
                **(old or {}),  # a reopened ticket keeps when it was resolved or superseded
                "status": "open",
                "role_arn": arn,
                "account": ev.account,
                "severity": str(f.severity),
                "message": f.message,
                **route,
                "first_run": old["first_run"] if old else run_id,
                "last_run": run_id,
                **({"reopened_run": run_id} if old else {}),
            }
            events.append({**tickets[fp], "event": "reopened" if old else "new", "fingerprint": fp})
    for fp, t in tickets.items():
        if t["status"] == "open" and fp not in fps and t["account"] in complete:
            # The same finding on the same role under a changed trust is not a fix.
            now = seen.get((t["role_arn"], t["message"]))
            if now:
                t.update(status="superseded", superseded_run=run_id, superseded_by=now)
            else:
                t.update(status="resolved", resolved_run=run_id)
            events.append({**t, "event": t["status"], "fingerprint": fp})
    ledger["last_run"] = run_id
    return events
