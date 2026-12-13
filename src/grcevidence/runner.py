"""Configuration and orchestration: assume roles, run collectors, seal and deliver evidence."""

from __future__ import annotations

import hashlib
import json
import uuid
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import botocore.session
import yaml
from botocore.config import Config as ClientConfig
from botocore.exceptions import BotoCoreError, ClientError, UnknownRegionError

from grcevidence import __version__
from grcevidence.collectors.base import Collector, Context, Parameters, select
from grcevidence.models import (
    Evidence,
    Finding,
    RunManifest,
    RunResult,
    Severity,
    Status,
    _plain,
    canonical_json,
    kms_region,
    utc_iso,
)
from grcevidence.secrets import is_credential_header, is_reference
from grcevidence.sinks import HttpSink, LocalSink, S3Sink, Sink, SinkError


class ConfigError(ValueError):
    pass


@dataclass
class AccountConfig:
    id: str | None = None  # 12-digit account id; if omitted, the caller's own account is used
    name: str = ""
    role_arn: str | None = None
    external_id: str | None = None
    regions: list[str] | None = None


@dataclass
class Config:
    accounts: list[AccountConfig] = field(default_factory=list)
    regions: list[str] = field(default_factory=list)  # empty: the session's own region
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    parameters: Parameters = field(default_factory=Parameters)
    gcp_projects: list[str] = field(default_factory=list)
    sinks: list[dict[str, Any]] = field(default_factory=list)
    use_fips_endpoint: bool = True  # every AWS client calls FIPS 140 validated endpoints
    signing_key_id: str | None = None  # asymmetric KMS key that signs each run manifest

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> Config:
        if not isinstance(raw, dict):
            raise ConfigError("config must be a mapping")
        allowed = {
            "accounts",
            "regions",
            "collectors",
            "parameters",
            "gcp",
            "sinks",
            "use_fips_endpoint",
            "signing",
        }
        if unknown := set(raw) - allowed:
            raise ConfigError(f"unknown config key(s): {sorted(unknown)}")
        collectors = _mapping(raw.get("collectors"), "collectors")
        if unknown := set(collectors) - {"include", "exclude"}:
            raise ConfigError(f"unknown collectors key(s): {sorted(unknown)}")
        accounts = []
        for a in _list(raw.get("accounts"), "accounts"):
            a = _mapping(a, "each account")
            if unknown := set(a) - set(AccountConfig.__dataclass_fields__):
                raise ConfigError(f"unknown account key(s): {sorted(unknown)}")
            for key in ("id", "name", "role_arn", "external_id"):
                if a.get(key) is not None and not isinstance(a[key], str):
                    raise ConfigError(f"accounts[].{key} must be a string")
            if a.get("regions") is not None:
                _strings(a["regions"], "accounts[].regions")
            accounts.append(AccountConfig(**a))
        try:
            params = Parameters.from_dict(raw.get("parameters"))
        except ValueError as exc:
            raise ConfigError(str(exc)) from exc
        sinks = _list(raw.get("sinks"), "sinks")
        use_fips = raw.get("use_fips_endpoint", True)
        if not isinstance(use_fips, bool):
            raise ConfigError("use_fips_endpoint must be true or false")
        if not all(isinstance(s, dict) for s in sinks):
            raise ConfigError("each sink must be a mapping")
        # Checked at load, not first delivery, so a dry run or a deploy never accepts a literal.
        for i, sink in enumerate(sinks):
            auth = sink.get("auth")
            for key in ("token", "client_id", "client_secret"):
                if isinstance(auth, dict) and key in auth and not is_reference(auth[key]):
                    # Name the field only: the value may be a real credential.
                    raise ConfigError(
                        f"sinks[{i}] auth {key} must be a secret reference "
                        "(env:NAME, secretsmanager:ID or ssm:/path), not a literal value"
                    )
            headers = sink.get("headers")
            for name, value in headers.items() if isinstance(headers, dict) else ():
                if is_credential_header(name) and not is_reference(value):
                    raise ConfigError(
                        f"sinks[{i}] header {name!r} looks like a credential and must be a "
                        "secret reference (env:NAME, secretsmanager:ID or ssm:/path), not a "
                        "literal value"
                    )
        signing_key_id = None
        if raw.get("signing") is not None:
            signing = _mapping(raw["signing"], "signing")
            if unknown := set(signing) - {"kms_key_id"}:
                raise ConfigError(f"unknown signing key(s): {sorted(unknown)}")
            signing_key_id = signing.get("kms_key_id")
            if not isinstance(signing_key_id, str) or not signing_key_id.strip():
                raise ConfigError("signing.kms_key_id must be a non-empty string")
        return cls(
            accounts=accounts,
            regions=_strings(raw.get("regions") or [], "regions"),
            include=_strings(collectors.get("include") or [], "collectors.include"),
            exclude=_strings(collectors.get("exclude") or [], "collectors.exclude"),
            parameters=params,
            gcp_projects=_strings(
                _mapping(raw.get("gcp"), "gcp").get("projects") or [], "gcp.projects"
            ),
            sinks=sinks,
            use_fips_endpoint=use_fips,
            signing_key_id=signing_key_id,
        )

    @classmethod
    def from_file(cls, path: str | Path) -> Config:
        text = Path(path).read_text(encoding="utf-8")
        return cls.from_dict(yaml.safe_load(text) or {})

    @classmethod
    def from_json(cls, text: str) -> Config:
        return cls.from_dict(json.loads(text))


def _mapping(value: Any, what: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{what} must be a mapping")
    return value


def _list(value: Any, what: str) -> list[Any]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ConfigError(f"{what} must be a list")
    return value


def _strings(value: Any, what: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{what} must be a list of strings")
    return list(value)


def build_sinks(specs: list[dict[str, Any]], session: Any = None) -> list[Sink]:
    sinks: list[Sink] = []
    for spec in specs:
        if not isinstance(spec, dict):
            raise ConfigError("each sink must be a mapping")
        spec = dict(spec)
        kind = spec.pop("type", None)
        try:
            if kind == "local":
                sinks.append(LocalSink(spec.pop("path")))
            elif kind == "s3":
                sinks.append(S3Sink(spec.pop("bucket"), session=session, **spec))
            elif kind == "http":
                sinks.append(HttpSink(spec.pop("url"), session=session, **spec))
            else:
                raise ConfigError(f"unknown sink type {kind!r}; use local, s3 or http")
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            raise ConfigError(f"invalid {kind} sink config: {exc}") from exc
        except SinkError as exc:
            raise ConfigError(str(exc)) from exc
    return sinks


# ------------------------------------------------------------------------ execution
class _FipsSession(botocore.session.Session):
    """FIPS for every client except the IAM Identity Center portal in the commercial partition.

    botocore's credential chain builds its own ``sso`` (portal) and ``sso-oidc`` (token refresh)
    clients from this session, and in the ``aws`` partition neither default FIPS hostname
    resolves, so an SSO profile could not get credentials at all. There:

    * ``sso`` has no FIPS host on any domain, so the portal alone uses the standard endpoint.
    * ``sso-oidc`` stays on FIPS through its dual-stack host (``oidc-fips.<region>.api.aws``,
      US and Canada regions only; elsewhere token refresh fails rather than leave FIPS).

    GovCloud is left alone: botocore's endpoint rules already send FIPS requests there to the
    standard host. ``sso-admin`` is a different service and is not touched here.
    """

    def create_client(
        self, service_name: str, region_name: str | None = None, *args: Any, **kwargs: Any
    ) -> Any:
        # botocore and boto3 pass everything after the service name by keyword.
        if service_name in ("sso", "sso-oidc") and not args:
            config = kwargs.get("config")
            # Same order botocore resolves the region in.
            region = (
                region_name or (config and config.region_name) or self.get_config_variable("region")
            )
            try:
                commercial = bool(region) and self.get_partition_for_region(region) == "aws"
            except UnknownRegionError:
                commercial = False  # unmapped region: change nothing, stay on FIPS
            if commercial:
                # A client Config takes precedence over the session's config variables.
                change = (
                    ClientConfig(use_fips_endpoint=False)
                    if service_name == "sso"
                    else ClientConfig(use_dualstack_endpoint=True)
                )
                kwargs["config"] = config.merge(change) if config else change
        return super().create_client(service_name, region_name, *args, **kwargs)


def aws_session(use_fips_endpoint: bool = True, **kwargs: Any) -> Any:
    """A boto3 Session whose clients call FIPS 140 validated endpoints when requested.

    Setting it on the session covers every client made from it: collectors, STS, the S3
    sink and secret lookups. The one exception is the IAM Identity Center portal call in
    the commercial partition (see ``_FipsSession``).
    """
    import boto3

    core = _FipsSession() if use_fips_endpoint else botocore.session.get_session()
    if use_fips_endpoint:
        core.set_config_variable("use_fips_endpoint", True)
    return boto3.Session(botocore_session=core, **kwargs)


def _partition(region: str) -> str:
    return (
        "aws-us-gov"
        if region.startswith("us-gov-")
        else "aws-cn"
        if region.startswith("cn-")
        else "aws"
    )


def _assume(
    base: Any, acct: AccountConfig, use_fips_endpoint: bool = True, region: str | None = None
) -> Any:

    kwargs: dict[str, Any] = {
        "RoleArn": acct.role_arn,
        "RoleSessionName": "grc-evidence",
        "DurationSeconds": 3600,
    }
    if acct.external_id:
        kwargs["ExternalId"] = acct.external_id
    creds = base.client("sts", region_name=region).assume_role(**kwargs)["Credentials"]
    return aws_session(
        use_fips_endpoint,
        region_name=region or base.region_name,
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
    )


def _access_error(account: str, exc: Exception, now: datetime) -> Evidence:
    detail = f"{type(exc).__name__}: {exc}"
    return Evidence(
        collector="aws.account_access",
        provider="aws",
        title="Access to account for evidence collection",
        account=account,
        region="global",
        collected_at=utc_iso(now),
        status=Status.ERROR,
        summary="Could not obtain credentials for this account; no evidence was collected",
        findings=[Finding(account, detail[:300], Severity.HIGH)],
    ).seal()


def _chain_head(sinks: list[Sink] | None, run_id: str) -> dict[str, str] | None:
    """Link to the newest earlier run in the primary durable store (first local or S3 sink).

    A failed lookup raises (via the sink's SinkError) rather than starting a new chain: a false
    genesis would hide a break in the chain.
    """
    store = next((s for s in sinks or [] if isinstance(s, LocalSink | S3Sink)), None)
    head = store.latest_manifest(before=run_id) if store else None
    return None if head is None else {"run_id": head["run_id"], "sha256": head["sha256"]}


def run(
    config: Config,
    *,
    session: Any = None,
    now: datetime | None = None,
    collectors: list[type[Collector]] | None = None,
    gcp_clients: Any = None,
    sinks: list[Sink] | None = None,
) -> RunResult:
    """Run every selected collector across accounts/regions and return sealed evidence.

    ``sinks`` are where the run will be delivered; the first local or S3 sink supplies the
    previous run this manifest links to.
    """

    started = now or datetime.now(UTC)
    base = session or aws_session(config.use_fips_endpoint)
    chosen = collectors if collectors is not None else select(config.include, config.exclude)
    aws = [c for c in chosen if c.provider == "aws"]
    gcp = [c for c in chosen if c.provider == "gcp"]

    evidence: list[Evidence] = []
    accounts_seen: list[str] = []

    if aws:
        for acct in config.accounts or [AccountConfig()]:
            label = acct.id or acct.role_arn or "current"
            # No regions configured: the session's region (AWS_DEFAULT_REGION or the profile's;
            # Lambda sets it), so a GovCloud run never sends its credentials to us-east-1.
            # Resolved before any call: STS with no region goes to a global (commercial) host.
            regions = acct.regions or config.regions
            if not regions and base.region_name:
                regions = [base.region_name]
            if not regions:
                evidence.append(
                    _access_error(
                        label,
                        ConfigError(
                            "no regions configured and no session region; "
                            "set regions or AWS_DEFAULT_REGION"
                        ),
                        started,
                    )
                )
                accounts_seen.append(label)
                continue
            # STS in the session's region when it is in the same partition as the collection
            # regions (it has a FIPS host there); otherwise the first collection region.
            home = base.region_name
            sts_region = home if home and _partition(home) == _partition(regions[0]) else regions[0]
            try:
                sess = (
                    _assume(base, acct, config.use_fips_endpoint, sts_region)
                    if acct.role_arn
                    else base
                )
                sts = sess.client("sts", region_name=sts_region)
                account_id = sts.get_caller_identity()["Account"]
                if acct.id and acct.id != account_id:
                    raise ConfigError(
                        f"configured account {acct.id} but credentials are for {account_id}"
                    )
            except (ClientError, BotoCoreError, ConfigError) as exc:
                evidence.append(_access_error(label, exc, started))
                accounts_seen.append(label)
                continue
            accounts_seen.append(account_id)
            for cls in aws:
                targets = regions[:1] if cls.scope == "global" else regions
                for region in targets:
                    ctx = Context(account_id, region, sess, config.parameters, started)
                    ctx.use_fips_endpoint = config.use_fips_endpoint
                    evidence.append(cls().execute(ctx))

    for project in config.gcp_projects:
        accounts_seen.append(f"gcp:{project}")
        for cls in gcp:
            ctx = Context(project, "global", None, config.parameters, started, project, gcp_clients)
            evidence.append(cls().execute(ctx))

    finished = datetime.now(UTC) if now is None else started
    # Microseconds so back-to-back runs sort in order: the chain lookup and verify rely on it.
    run_id = f"{started.strftime('%Y%m%dT%H%M%S%fZ')}-{uuid.uuid4().hex[:8]}"
    previous = _chain_head(sinks, run_id)
    manifest = RunManifest(
        run_id=run_id,
        started_at=utc_iso(started),
        finished_at=utc_iso(finished),
        tool_version=__version__,
        accounts=sorted(set(accounts_seen)),
        counts=dict(Counter(e.status.value for e in evidence)),
        evidence=[
            {"id": e.id, "file": e.filename, "status": e.status.value, "sha256": e.sha256}
            for e in evidence
        ],
        collectors=sorted(c.id for c in chosen),
        parameters=_plain(asdict(config.parameters)),
        config_sha256=hashlib.sha256(canonical_json(asdict(config))).hexdigest(),
        previous=previous,
    ).seal()
    if config.signing_key_id:
        kms = base.client("kms", region_name=kms_region(config.signing_key_id))
        try:
            manifest.sign(kms, config.signing_key_id)
        except (ClientError, BotoCoreError) as exc:
            # Never deliver an unsigned manifest when signing is configured.
            raise SinkError(
                f"signing the run manifest with {config.signing_key_id} failed: {exc}"
            ) from exc
    return RunResult(manifest=manifest, evidence=evidence)


def deliver(result: RunResult, sinks: list[Sink]) -> RunResult:
    """Write to every sink; one sink failing does not prevent the others."""
    for sink in sinks:
        try:
            sink.write(result)
            result.sink_results[sink.name] = "ok"
        except (SinkError, ValueError) as exc:
            result.sink_results[sink.name] = f"failed: {exc}"
        except Exception as exc:
            # Anything else (botocore, KeyError, http.client) must not skip the remaining sinks
            # or abort the run: a Lambda retry would write the whole run again.
            result.sink_results[sink.name] = f"failed: {type(exc).__name__}: {str(exc)[:200]}"
    return result
