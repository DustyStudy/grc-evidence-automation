"""Regressions for defects found by the GovCloud live run (docs/live-deployment-verification.md, run 7)."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError

from grcevidence.collectors.aws.iam import IamMfa
from grcevidence.collectors.aws.identity_center import IdentityCenter
from grcevidence.collectors.aws.monitoring import CloudTrail
from grcevidence.collectors.base import Context, Parameters
from grcevidence.models import Severity, Status

ACCOUNT = "111122223333"  # synthetic
MGMT = "444455556666"  # synthetic


def _ctx(stubs: dict, region: str = "us-gov-west-1", admins: tuple = ()) -> Context:
    ctx = Context(ACCOUNT, region, None, Parameters(identity_center_admin_account_ids=admins))
    ctx.client = lambda service, region=None: stubs[service]  # type: ignore[method-assign]
    return ctx


def test_cloudtrail_counts_the_org_trail_seen_from_a_member_account():
    org = {
        "Name": "org-trail",
        "TrailARN": f"arn:aws-us-gov:cloudtrail:us-gov-west-1:{MGMT}:trail/org-trail",
        "HomeRegion": "us-gov-west-1",
        "IsMultiRegionTrail": True,
        "IsOrganizationTrail": True,
        "LogFileValidationEnabled": True,
    }

    def describe_trails(includeShadowTrails=True):
        # a member account sees the management account's org trail only as a shadow trail
        return {"trailList": [org] if includeShadowTrails else []}

    ct = SimpleNamespace(
        describe_trails=describe_trails, get_trail_status=lambda Name: {"IsLogging": True}
    )
    ev = CloudTrail().execute(_ctx({"cloudtrail": ct}))
    assert ev.status == Status.PASS and ev.data["compliant_trails"] == 1
    assert ev.data["trails"][0]["organization_trail"] is True


def _iam(mfa: int, keys: int):
    report = b"user,password_enabled,mfa_active\n<root_account>,not_supported,false\n"
    return SimpleNamespace(
        get_account_summary=lambda: {
            "SummaryMap": {"AccountMFAEnabled": mfa, "AccountAccessKeysPresent": keys}
        },
        generate_credential_report=lambda: {"State": "COMPLETE"},
        get_credential_report=lambda: {"Content": report},
    )


def test_govcloud_root_without_mfa_is_not_a_finding():
    ev = IamMfa().execute(_ctx({"iam": _iam(mfa=0, keys=0)}))
    assert ev.status == Status.PASS, ev.summary
    assert ev.data["root_mfa_enabled"] is None and ev.data["root_access_keys_present"] is False
    assert "GovCloud root" in ev.summary


@pytest.mark.parametrize("summary", [{"AccountMFAEnabled": 0}, {"AccountAccessKeysPresent": "?"}])
def test_govcloud_root_without_a_readable_key_count_is_an_error(summary):
    iam = _iam(mfa=0, keys=0)
    iam.get_account_summary = lambda: {"SummaryMap": summary}
    assert IamMfa().execute(_ctx({"iam": iam})).status == Status.ERROR


def test_govcloud_root_access_keys_are_critical():
    ev = IamMfa().execute(_ctx({"iam": _iam(mfa=0, keys=1)}))
    assert ev.status == Status.FAIL
    assert [(f.message, f.severity) for f in ev.findings] == [
        ("GovCloud root user has access keys", Severity.CRITICAL)
    ]


def test_commercial_root_without_mfa_is_still_critical():
    ev = IamMfa().execute(_ctx({"iam": _iam(mfa=0, keys=0)}, region="us-east-1"))
    assert ev.status == Status.FAIL and ev.findings[0].severity == Severity.CRITICAL


def _sso(owner: str, code: str = "AccessDeniedException"):
    inst = {"InstanceArn": "arn:aws-us-gov:sso:::instance/ssoins-1", "IdentityStoreId": "d-1"}

    def paginate(op, **kwargs):
        if op == "list_instances":
            return [{"Instances": [{**inst, "OwnerAccountId": owner}]}]
        raise ClientError({"Error": {"Code": code, "Message": "denied"}}, "ListPermissionSets")

    return SimpleNamespace(
        get_paginator=lambda op: SimpleNamespace(paginate=lambda **kw: paginate(op, **kw))
    )


def test_identity_center_in_a_declared_member_account_points_to_its_owner():
    stubs = {"sso-admin": _sso(MGMT), "identitystore": None, "iam": None}
    ev = IdentityCenter().execute(_ctx(stubs, admins=(MGMT,)))
    assert ev.status == Status.NOT_APPLICABLE, ev.summary
    assert ev.data["administered_from"] == [MGMT] and MGMT in ev.summary
    assert ev.data["identity_center_admin_account_ids"] == [MGMT]


@pytest.mark.parametrize(
    ("owner", "code", "admins"),
    [
        (ACCOUNT, "AccessDeniedException", (ACCOUNT,)),  # the owner itself is denied
        (MGMT, "ThrottlingException", (MGMT,)),  # not a denial
        (MGMT, "AccessDeniedException", ()),  # no admin list: could be the administrator
        (MGMT, "AccessDeniedException", (MGMT, ACCOUNT)),  # the delegated administrator
    ],
)
def test_identity_center_denials_that_could_hide_evidence_are_errors(owner, code, admins):
    stubs = {"sso-admin": _sso(owner, code), "identitystore": None, "iam": None}
    ev = IdentityCenter().execute(_ctx(stubs, admins=admins))
    assert ev.status == Status.ERROR and code in ev.summary, ev.summary


def test_identity_center_admin_list_must_be_quoted_account_ids():
    with pytest.raises(ValueError, match="identity_center_admin_account_ids"):
        Parameters.from_dict({"identity_center_admin_account_ids": [111122223333]})
    got = Parameters.from_dict({"identity_center_admin_account_ids": [MGMT]})
    assert got.identity_center_admin_account_ids == (MGMT,)


def test_no_configured_regions_uses_the_session_region():
    import boto3

    from grcevidence.collectors.base import Collector, Result
    from grcevidence.runner import Config, run

    seen: list[str] = []

    class Probe(Collector):
        id = "test.region_probe"
        title = "records the region it ran in"

        def collect(self, ctx: Context) -> Result:
            seen.append(ctx.region)
            return Result(summary=ctx.partition, status=Status.NOT_APPLICABLE)

    cfg = Config.from_json("{}")
    assert cfg.regions == []
    run(cfg, session=boto3.Session(region_name="us-gov-west-1"), collectors=[Probe])
    assert seen == ["us-gov-west-1"]


def _trails(owner: str, error: bool, code: str = "TrailNotFoundException"):
    trail = {
        "Name": "t",
        "TrailARN": f"arn:aws-us-gov:cloudtrail:us-gov-east-1:{owner}:trail/t",
        "HomeRegion": "us-gov-east-1",
        "IsMultiRegionTrail": True,
        "LogFileValidationEnabled": True,
    }
    regions: list[str | None] = []

    def status(Name):
        if error:
            raise ClientError({"Error": {"Code": code}}, "GetTrailStatus")
        return {"IsLogging": True}

    ct = SimpleNamespace(
        describe_trails=lambda includeShadowTrails=True: {"trailList": [trail]},
        get_trail_status=status,
    )
    ctx = _ctx({})
    ctx.client = lambda service, region=None: (regions.append(region), ct)[1]  # type: ignore[method-assign]
    return ctx, regions


def test_cloudtrail_reads_status_in_the_trail_home_region():
    ctx, regions = _trails(ACCOUNT, error=False)
    ev = CloudTrail().execute(ctx)
    assert ev.status == Status.PASS and "us-gov-east-1" in regions


def test_cloudtrail_unreadable_org_trail_is_a_finding_not_a_pass():
    ctx, _ = _trails(MGMT, error=True)
    ev = CloudTrail().execute(ctx)
    assert ev.status == Status.FAIL
    messages = [f.message for f in ev.findings]
    assert "Trail status could not be read from this account" in messages
    assert "Trail exists but logging is stopped" not in messages  # unknown is not stopped
    assert ev.data["trails"][0]["logging"] is None and ev.data["compliant_trails"] == 0


def test_cloudtrail_throttled_org_trail_is_an_error():
    ctx, _ = _trails(MGMT, error=True, code="ThrottlingException")
    assert CloudTrail().execute(ctx).status == Status.ERROR


def test_cloudtrail_unreadable_own_trail_is_an_error():
    ctx, _ = _trails(ACCOUNT, error=True)
    assert CloudTrail().execute(ctx).status == Status.ERROR


def test_no_region_anywhere_is_an_error_not_us_east_1(monkeypatch):
    from grcevidence.runner import Config, run

    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
    monkeypatch.delenv("AWS_REGION", raising=False)
    stub = SimpleNamespace(
        region_name=None,
        client=lambda svc, **kw: SimpleNamespace(get_caller_identity=lambda: {"Account": ACCOUNT}),
    )
    evidence = run(Config.from_json("{}"), session=stub, collectors=[IamMfa]).evidence
    assert [e.status for e in evidence] == [Status.ERROR]
    assert "AWS_DEFAULT_REGION" in evidence[0].summary + str(evidence[0].findings)


def test_account_regions_win_over_the_session_region():
    import boto3

    from grcevidence.runner import Config, run

    seen: list[str] = []

    class Probe(IamMfa):
        id = "test.region_probe2"
        scope = "regional"

        def collect(self, ctx: Context):
            seen.append(ctx.region)
            from grcevidence.collectors.base import Result

            return Result(summary="x", status=Status.NOT_APPLICABLE)

    cfg = Config.from_json('{"accounts": [{"name": "a", "regions": ["us-gov-east-1"]}]}')
    run(cfg, session=boto3.Session(region_name="us-gov-west-1"), collectors=[Probe])
    assert seen == ["us-gov-east-1"]


def test_no_region_makes_no_sts_call():
    from grcevidence.runner import Config, run

    calls: list[str] = []
    stub = SimpleNamespace(region_name=None, client=lambda svc, **kw: calls.append(svc))
    run(Config.from_json("{}"), session=stub, collectors=[IamMfa])
    assert calls == []


def test_sts_goes_to_the_first_configured_region():
    from grcevidence.runner import Config, run

    regions: list[str | None] = []

    def client(svc, region_name=None, **kw):
        regions.append(region_name)
        return SimpleNamespace(get_caller_identity=lambda: {"Account": ACCOUNT})

    stub = SimpleNamespace(region_name=None, client=client)
    run(Config.from_json('{"regions": ["us-gov-west-1"]}'), session=stub, collectors=[IamMfa])
    assert regions[0] == "us-gov-west-1"  # the STS client; IAM follows


@pytest.mark.parametrize(
    ("home", "regions", "expected"),
    [
        ("us-east-1", '["eu-west-1", "us-east-1"]', "us-east-1"),  # session region has STS FIPS
        ("us-east-1", '["us-gov-west-1"]', "us-gov-west-1"),  # other partition: never cross it
        (None, '["us-gov-west-1"]', "us-gov-west-1"),
    ],
)
def test_sts_region_stays_in_the_collection_partition(home, regions, expected):
    from grcevidence.runner import Config, run

    seen: list[str | None] = []

    def client(svc, region_name=None, **kw):
        seen.append(region_name)
        return SimpleNamespace(get_caller_identity=lambda: {"Account": ACCOUNT})

    stub = SimpleNamespace(region_name=home, client=client)
    run(Config.from_json(f'{{"regions": {regions}}}'), session=stub, collectors=[IamMfa])
    assert seen[0] == expected
