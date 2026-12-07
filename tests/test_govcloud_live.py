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

ACCOUNT = "023620758197"
MGMT = "023597000958"


def _ctx(stubs: dict, region: str = "us-gov-west-1") -> Context:
    ctx = Context(ACCOUNT, region, None, Parameters())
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


def test_identity_center_in_a_member_account_points_to_its_owner():
    stubs = {"sso-admin": _sso(MGMT), "identitystore": None, "iam": None}
    ev = IdentityCenter().execute(_ctx(stubs))
    assert ev.status == Status.NOT_APPLICABLE, ev.summary
    assert ev.data["administered_from"] == [MGMT] and MGMT in ev.summary


@pytest.mark.parametrize(
    ("owner", "code"), [(ACCOUNT, "AccessDeniedException"), (MGMT, "ThrottlingException")]
)
def test_identity_center_other_errors_still_fail(owner, code):
    stubs = {"sso-admin": _sso(owner, code), "identitystore": None, "iam": None}
    ev = IdentityCenter().execute(_ctx(stubs))
    assert ev.status == Status.ERROR and code in ev.summary, ev.summary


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
