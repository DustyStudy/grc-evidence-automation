"""Collector base class, execution context and registry."""

from __future__ import annotations

import importlib
import pkgutil
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, ClassVar

from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from grcevidence.catalog import controls_for
from grcevidence.models import Evidence, Finding, Severity, Status, utc_iso

_BOTO_CONFIG = BotoConfig(
    retries={"max_attempts": 8, "mode": "adaptive"}, user_agent_extra="grc-evidence"
)


@dataclass
class Parameters:
    """Tunable thresholds. Defaults follow common benchmark guidance (e.g. CIS AWS Foundations)
    but your own policy, not these defaults, is what an auditor tests against."""

    max_access_key_age_days: int = 90
    max_access_key_unused_days: int = 45
    # NIST SP 800-63B-4: at least 15 characters for single-factor passwords, and verifiers
    # SHALL NOT impose composition rules, so composition is only flagged when opted in.
    password_min_length: int = 15
    password_reuse_prevention: int = 24
    password_require_composition: bool = False
    sensitive_ports: tuple[int, ...] = (22, 3389)
    min_backup_retention_days: int = 7
    require_securityhub: bool = False
    min_certificate_days_remaining: int = 30
    max_secret_rotation_days: int = 90
    # The organization's own AWS accounts: aws.iam_privileged_access does not ask a role trust
    # for one of them to carry sts:ExternalId. A declaration, not checked against AWS.
    first_party_account_ids: tuple[str, ...] = ()
    # Accounts that administer IAM Identity Center (the instance owner and its delegated
    # administrator). Elsewhere a denied organization instance is not_applicable; with the
    # list empty, a denial is an error, because this account could be the administrator.
    identity_center_admin_account_ids: tuple[str, ...] = ()
    max_items_per_check: int = 500  # cap on resources examined per collector per region

    @classmethod
    def from_dict(cls, raw: dict[str, Any] | None) -> Parameters:
        if raw is not None and not isinstance(raw, dict):
            raise ValueError("parameters must be a mapping")
        raw = dict(raw or {})
        known = set(cls.__dataclass_fields__)
        unknown = set(raw) - known
        if unknown:
            raise ValueError(f"unknown parameter(s): {sorted(unknown)}; known: {sorted(known)}")
        for key, value in raw.items():
            if key in ("sensitive_ports", *_ACCOUNT_LISTS):
                continue
            if key in ("require_securityhub", "password_require_composition"):
                if not isinstance(value, bool):
                    raise ValueError(f"parameters.{key} must be true or false")
            elif isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"parameters.{key} must be a non-negative integer")
        if "sensitive_ports" in raw:
            ports = raw["sensitive_ports"]
            if not isinstance(ports, list | tuple):
                raise ValueError("parameters.sensitive_ports must be a list of ports")
            parsed = []
            for port in ports:
                # Numeric strings are accepted (they arrive that way from environment-based config).
                if isinstance(port, str) and port.isascii() and port.isdigit():
                    port = int(port)
                if isinstance(port, bool) or not isinstance(port, int) or not 0 < port < 65536:
                    raise ValueError(f"parameters.sensitive_ports has an invalid port: {port!r}")
                parsed.append(port)
            raw["sensitive_ports"] = tuple(parsed)
        for key in _ACCOUNT_LISTS:
            if key not in raw:
                continue
            ids = raw[key]
            if not isinstance(ids, list | tuple):
                raise ValueError(f"parameters.{key} must be a list of account IDs")
            for value in ids:
                # Strings only: YAML reads an unquoted ID as a number and drops leading zeros.
                if not (
                    isinstance(value, str)
                    and len(value) == 12
                    and value.isascii()
                    and value.isdigit()
                ):
                    raise ValueError(
                        f"parameters.{key} must hold quoted 12-digit account IDs, not {value!r}"
                    )
            raw[key] = tuple(ids)
        return cls(**raw)


_ACCOUNT_LISTS = ("first_party_account_ids", "identity_center_admin_account_ids")


@dataclass
class Context:
    account: str
    region: str
    session: Any = None  # boto3.Session for AWS collectors
    params: Parameters = field(default_factory=Parameters)
    now: datetime = field(default_factory=lambda: datetime.now(UTC))
    gcp_project: str | None = None
    gcp_clients: Any = None  # object exposing .storage() and .firewalls(); injectable for tests
    use_fips_endpoint: bool = False  # the session's clients call FIPS endpoints

    @property
    def partition(self) -> str:
        """AWS partition for building ARNs (commercial, GovCloud, China)."""
        if self.region.startswith("us-gov-"):
            return "aws-us-gov"
        if self.region.startswith("cn-"):
            return "aws-cn"
        return "aws"

    def client(self, service: str, region: str | None = None) -> Any:
        return self.session.client(service, region_name=region or self.region, config=_BOTO_CONFIG)


@dataclass
class Result:
    """What a collector's ``collect`` returns; the base class turns it into :class:`Evidence`."""

    summary: str
    findings: list[Finding] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)
    status: Status | None = None  # override; default is PASS/FAIL from findings
    truncated_at: int | None = None  # set to the cap when it cut the scan short


def resource(rid: str, rtype: str, compliant: bool, **attributes: Any) -> dict[str, Any]:
    """One examined resource for ``Result.data["resources"]``, the population an auditor
    samples from and tests completeness against.

    ``rtype`` is the CloudFormation type (``AWS::IAM::User``) or, for GCP, the Cloud Asset
    Inventory type (``storage.googleapis.com/Bucket``). ``attributes`` hold only the
    settings that were judged, never secrets or resource contents.
    """
    return {"id": rid, "type": rtype, "compliant": compliant, "attributes": attributes}


class Collector:
    id: ClassVar[str]
    provider: ClassVar[str] = "aws"
    title: ClassVar[str]
    scope: ClassVar[str] = "regional"  # "global" collectors run once per account
    permissions: ClassVar[
        tuple[str, ...]
    ] = ()  # IAM actions needed; drives docs and IAM policy checks

    def collect(self, ctx: Context) -> Result:  # pragma: no cover - interface
        raise NotImplementedError

    def _evidence(
        self,
        ctx: Context,
        status: Status,
        summary: str,
        findings: list[Finding],
        data: dict[str, Any] | None = None,
    ) -> Evidence:
        return Evidence(
            collector=self.id,
            provider=self.provider,
            title=self.title,
            account=ctx.account,
            region="global" if self.scope == "global" else ctx.region,
            collected_at=utc_iso(ctx.now),
            status=status,
            summary=summary,
            findings=findings,
            data=data or {},
            controls=controls_for(self.id),
        ).seal()

    def execute(self, ctx: Context) -> Evidence:
        """Run ``collect`` and always return sealed evidence, even on failure.

        An inability to check (denied, throttled, service down) is recorded as
        ``ERROR``, never silently treated as a pass.
        """
        try:
            result = self.collect(ctx)
        except ClientError as exc:
            err = exc.response.get("Error", {})
            code = err.get("Code", "ClientError")
            finding = Finding(self.id, f"{code}: {err.get('Message', '')}", Severity.LOW)
            return self._evidence(ctx, Status.ERROR, f"Could not collect: {code}", [finding])
        except (BotoCoreError, OSError, ValueError, KeyError, AttributeError, ImportError) as exc:
            finding = Finding(self.id, f"{type(exc).__name__}: {exc}", Severity.LOW)
            return self._evidence(
                ctx, Status.ERROR, f"Could not collect: {type(exc).__name__}", [finding]
            )
        status = result.status or (Status.FAIL if result.findings else Status.PASS)
        findings, summary, data = result.findings, result.summary, result.data
        truncated_at = result.truncated_at
        cap = ctx.params.max_items_per_check
        if len(data.get("resources", [])) > cap:
            # The recorded population may never exceed the cap; a longer one is cut and the
            # record marked incomplete like any other capped scan.
            data = {**data, "resources": data["resources"][:cap]}
            truncated_at = cap
        if truncated_at is not None:
            # Only part of the estate was examined, so "no findings" proves nothing about the
            # rest. Record that in the evidence and never let it read as a clean pass.
            findings = [
                *findings,
                Finding(
                    self.id,
                    f"Incomplete: only the first {truncated_at} resource(s) were examined; "
                    "raise parameters.max_items_per_check to cover the rest",
                    Severity.MEDIUM,
                ),
            ]
            summary = f"INCOMPLETE (cap of {truncated_at} reached): {summary}"
            data = {**data, "truncated": True}
            if status in {Status.PASS, Status.NOT_APPLICABLE}:
                status = Status.ERROR
        return self._evidence(ctx, status, summary, findings, data)


# ---------------------------------------------------------------------- registry
REGISTRY: dict[str, type[Collector]] = {}


def register(cls: type[Collector]) -> type[Collector]:
    if cls.id in REGISTRY and REGISTRY[cls.id] is not cls:
        raise ValueError(f"duplicate collector id {cls.id!r}")
    REGISTRY[cls.id] = cls
    return cls


def load_all() -> dict[str, type[Collector]]:
    """Import every collector module so they register themselves."""
    from grcevidence import collectors

    for mod in pkgutil.walk_packages(collectors.__path__, collectors.__name__ + "."):
        if not mod.name.endswith(".base"):
            importlib.import_module(mod.name)
    return dict(sorted(REGISTRY.items()))


def select(
    include: list[str] | None = None,
    exclude: list[str] | None = None,
    provider: str | None = None,
) -> list[type[Collector]]:
    everything = load_all()
    for name in [*(include or []), *(exclude or [])]:
        if name not in everything:
            raise ValueError(f"unknown collector {name!r}; see `grc-evidence collectors`")
    chosen = [
        c
        for cid, c in everything.items()
        if (not include or cid in include)
        and cid not in (exclude or [])
        and (provider is None or c.provider == provider)
    ]
    return chosen


class Capped(list[Any]):
    """A list that remembers whether :func:`paginate` stopped at its item cap."""

    truncated: bool = False


def paginate(client: Any, op: str, key: str, limit: int | None = None, **kwargs: Any) -> Capped:
    """Collect items from a paginated boto3 call, capped at ``limit``.

    ``.truncated`` is True only when more than ``limit`` items exist, so a caller can
    report an incomplete scan instead of presenting the first ``limit`` as everything.
    """
    items = Capped()
    for page in client.get_paginator(op).paginate(**kwargs):
        items.extend(page.get(key, []))
        if limit is not None and len(items) > limit:
            capped = Capped(items[:limit])
            capped.truncated = True
            return capped
    return items


Check = Callable[[Context], Result]
