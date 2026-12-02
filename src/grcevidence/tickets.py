"""Turn GitHub OIDC trust findings from a verified run into tickets, by rules only.

A ticket's fingerprint covers the role ARN, the finding message and the role's recorded OIDC trust
conditions (``oidc_trusts``). A JSON ledger keeps tickets across runs: a fingerprint still open is
a duplicate, not a new ticket; one missing from a later run that examined the account completely
is resolved; a resolved one that comes back is reopened. The owner comes from an owners file
(role ARN glob to repository, first match wins). A role no pattern matches goes to triage and is
never routed to a guessed owner. Nothing here opens a pull request or calls a model: a person
opens the Terraform PR a ``terraform_pr`` ticket asks for. The ledger itself is not signed.
"""

from __future__ import annotations

import hashlib
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import yaml

from grcevidence.models import Evidence, RunManifest, Status, canonical_json

COLLECTOR = "aws.iam_privileged_access"
PREFIX = "GitHub OIDC trust"  # the message prefix of each GitHub OIDC rule in collectors/aws/policy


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
    seen: set[str] = set()
    complete: set[str] = set()  # accounts this run examined fully
    events = []
    for ev in evidence:
        if ev.collector != COLLECTOR:
            continue
        if ev.status is not Status.ERROR and not ev.data.get("truncated"):
            complete.add(ev.account)
        roles = {r["id"]: r.get("attributes", {}) for r in ev.data.get("resources", [])}
        for f in ev.findings:
            if not f.message.startswith(PREFIX):
                continue
            attrs = roles.get(f.resource, {})
            arn = attrs.get("arn", f"{ev.account}:{f.resource}")
            fp = fingerprint(arn, f.message, attrs.get("oidc_trusts"))
            seen.add(fp)
            old = tickets.get(fp)
            if old and old["status"] == "open":
                old["last_run"] = run_id
                events.append({"event": "duplicate", "fingerprint": fp, **old})
                continue
            owner = owner_of(arn, owners)
            tickets[fp] = {
                "status": "open",
                "role_arn": arn,
                "account": ev.account,
                "severity": str(f.severity),
                "message": f.message,
                "owner": owner,
                "action": "terraform_pr" if owner else "triage",
                "first_run": run_id,
                "last_run": run_id,
            }
            events.append({"event": "reopened" if old else "new", "fingerprint": fp, **tickets[fp]})
    for fp, t in tickets.items():
        if t["status"] == "open" and fp not in seen and t["account"] in complete:
            t.update(status="resolved", resolved_run=run_id)
            events.append({"event": "resolved", "fingerprint": fp, **t})
    ledger["last_run"] = run_id
    return events
