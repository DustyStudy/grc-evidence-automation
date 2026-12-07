"""FIPS endpoint behavior. conftest.py turns FIPS off for moto-backed tests (moto only serves
the standard hostnames), so these tests use the real ``aws_session`` and fake clients."""

from __future__ import annotations

import hashlib
import json
import socket
from types import SimpleNamespace
from urllib.parse import urlsplit

import pytest
from botocore.exceptions import ClientError

from grcevidence.collectors.aws.storage import S3Security
from grcevidence.runner import AccountConfig, Config, ConfigError, _assume
from grcevidence.runner import aws_session as real_aws_session  # bound before conftest patches


# ------------------------------------------------------------------------ config
def test_fips_is_on_by_default_and_strictly_boolean():
    assert Config().use_fips_endpoint is True
    assert Config.from_dict({}).use_fips_endpoint is True
    assert Config.from_dict({"use_fips_endpoint": False}).use_fips_endpoint is False
    with pytest.raises(ConfigError, match="use_fips_endpoint"):
        Config.from_dict({"use_fips_endpoint": "true"})


# ------------------------------------------------------------------------ sessions
@pytest.mark.parametrize(
    "region,service,expected",
    [
        ("us-east-1", "ec2", "ec2-fips.us-east-1.amazonaws.com"),
        ("us-east-1", "sts", "sts-fips.us-east-1.amazonaws.com"),
        ("us-west-2", "secretsmanager", "secretsmanager-fips.us-west-2.amazonaws.com"),
        ("us-east-1", "cloudcontrol", "cloudcontrolapi-fips.us-east-1.amazonaws.com"),
    ],
)
def test_aws_session_sends_every_client_to_fips(region, service, expected):
    sess = real_aws_session(True, region_name=region)
    assert sess.client(service).meta.endpoint_url == f"https://{expected}"


def test_aws_session_can_opt_out():
    sess = real_aws_session(False, region_name="us-east-1")
    assert "fips" not in sess.client("ec2").meta.endpoint_url


def test_assumed_role_sessions_keep_fips(monkeypatch):
    from grcevidence import runner

    monkeypatch.setattr(runner, "aws_session", real_aws_session)  # undo conftest's moto override
    creds = {"AccessKeyId": "AKIA", "SecretAccessKey": "s", "SessionToken": "t"}
    base = SimpleNamespace(
        region_name=None,
        client=lambda svc, **kw: SimpleNamespace(assume_role=lambda **kw: {"Credentials": creds}),
    )
    acct = AccountConfig(role_arn="arn:aws:iam::111122223333:role/reader")
    sess = _assume(base, acct, True)
    assert "sts-fips.us-east-1" in sess.client("sts", region_name="us-east-1").meta.endpoint_url


# ------------------------------------------------------------------------ S3 bucket listing
class _Paginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        assert kwargs == {"TypeName": "AWS::S3::Bucket"}
        return iter(self._pages)


def _cloudcontrol(region, names=None, error=None):
    def get_paginator(op):
        assert op == "list_resources"
        if error:
            raise ClientError({"Error": {"Code": error}}, "ListResources")
        return _Paginator([{"ResourceDescriptions": [{"Identifier": n} for n in names or []]}])

    return SimpleNamespace(
        meta=SimpleNamespace(endpoint_url=f"https://cloudcontrolapi-fips.{region}.amazonaws.com"),
        get_paginator=get_paginator,
    )


class _NoListBuckets:
    def list_buckets(self):
        raise AssertionError("ListBuckets has no FIPS endpoint in the commercial partition")


def _fake_ctx(region, clients, use_fips=True):
    partition = "aws-us-gov" if region.startswith("us-gov-") else "aws"
    return SimpleNamespace(
        use_fips_endpoint=use_fips,
        partition=partition,
        region=region,
        client=lambda svc, region=None: clients(svc, region),
    )


def test_commercial_fips_lists_buckets_through_cloud_control_in_every_region(monkeypatch):
    regions = ["eu-west-1", "us-east-1", "us-west-1", "us-west-2"]
    per_region = {"us-east-1": ["a", "b"], "us-west-2": ["b", "c"]}  # union, not per-region only

    def clients(svc, region):
        if svc == "ec2":
            return SimpleNamespace(
                describe_regions=lambda: {"Regions": [{"RegionName": r} for r in regions]}
            )
        assert svc == "cloudcontrol"
        assert region.startswith("us-"), f"non-US region {region} must not be queried"
        return _cloudcontrol(region, per_region.get(region, []))

    def fake_getaddrinfo(host, port, *a, **k):
        if "us-west-1" in host:
            raise socket.gaierror("no such host")
        return [("ok",)]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    names, method, skipped, out_of_scope = S3Security._bucket_names(
        _fake_ctx("us-east-1", clients), _NoListBuckets()
    )
    assert names == ["a", "b", "c"] and method == "cloudcontrol"
    assert [r for r, _ in skipped] == ["us-west-1"]  # unreachable US region is reported
    assert out_of_scope == ["eu-west-1"]  # non-US: recorded, not queried


def test_cloud_control_errors_are_reported_not_hidden(monkeypatch):
    def clients(svc, region):
        if svc == "ec2":
            return SimpleNamespace(
                describe_regions=lambda: {"Regions": [{"RegionName": "us-east-1"}]}
            )
        return _cloudcontrol(region, error="AccessDeniedException")

    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: [("ok",)])
    names, _, skipped, _ = S3Security._bucket_names(
        _fake_ctx("us-east-1", clients), _NoListBuckets()
    )
    assert names == [] and skipped == [
        ("us-east-1", "Cloud Control API returned AccessDeniedException")
    ]


def test_govcloud_and_fips_off_use_list_buckets():
    s3 = SimpleNamespace(list_buckets=lambda: {"Buckets": [{"Name": "x"}]})
    no_clients = lambda svc, region: pytest.fail("no other client should be used")  # noqa: E731
    for ctx in (
        _fake_ctx("us-gov-west-1", no_clients),  # s3-fips.us-gov-* resolves, so ListBuckets works
        _fake_ctx("us-east-1", no_clients, use_fips=False),
    ):
        assert S3Security._bucket_names(ctx, s3) == (["x"], "list_buckets", [], [])


def test_collector_end_to_end_with_cloud_control_listing(make_ctx, session, monkeypatch):
    s3 = session.client("s3")
    for name in ("alpha", "beta"):
        s3.create_bucket(Bucket=name)
    ctx = make_ctx()
    ctx.use_fips_endpoint = True
    real_client = ctx.client

    def client(svc, region=None):
        if svc == "ec2":
            return SimpleNamespace(
                describe_regions=lambda: {
                    "Regions": [
                        {"RegionName": "us-east-1"},
                        {"RegionName": "us-west-1"},
                        {"RegionName": "eu-west-1"},
                    ]
                }
            )
        if svc == "cloudcontrol":
            assert region.startswith("us-"), f"non-US region {region} must not be queried"
            return _cloudcontrol(region, ["alpha", "beta"] if region == "us-east-1" else [])
        return real_client(svc, region)  # per-bucket S3 calls go to moto

    monkeypatch.setattr(ctx, "client", client)
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *a, **k: (
            (_ for _ in ()).throw(socket.gaierror()) if "us-west-1" in host else [("ok",)]
        ),
    )
    ev = S3Security().execute(ctx)
    assert ev.data["bucket_enumeration"] == "cloudcontrol"
    assert ev.data["buckets_examined"] == 2
    assert [r["id"] for r in ev.data["resources"]] == ["alpha", "beta"]
    assert ev.data["regions_not_enumerated"] == ["us-west-1"]
    assert ev.data["regions_out_of_scope"] == ["eu-west-1"]
    # An unreachable US region is a finding, and so is an enabled non-US region left unexamined.
    assert any("us-west-1" in f.message for f in ev.findings)
    assert [
        f.message.endswith("eu-west-1") for f in ev.findings if f.resource == "regions_out_of_scope"
    ] == [True]


# ------------------------------------------------------------------------ Identity Center sign-in
class _Sent(Exception):
    """Raised from a request-created hook: carries the host and stops before any network use."""


def _capture(**kwargs):
    raise _Sent(urlsplit(kwargs["request"].url).hostname)


def _request_host(sess, service, region, operation, **params):
    # The host of a real request, from botocore's endpoint rules: meta.endpoint_url comes from
    # the older endpoints.json and disagrees with them for sso and sso-oidc in GovCloud.
    client = sess.client(service, region_name=region)
    client.meta.events.register_first("request-created", _capture)
    with pytest.raises(_Sent) as sent:
        getattr(client, operation)(**params)
    return str(sent.value)


_PORTAL = ("get_role_credentials", {"roleName": "r", "accountId": "1" * 12, "accessToken": "t"})
_OIDC = ("create_token", {"clientId": "c", "clientSecret": "s", "grantType": "refresh_token"})
_KMS = ("list_keys", {})
_S3 = ("list_buckets", {})
_STS = ("get_caller_identity", {})
_ADMIN = ("list_instances", {})


@pytest.mark.parametrize(
    "service,region,call,expected",
    [
        # Commercial: the portal has no FIPS hostname at all, so it alone leaves FIPS; token
        # refresh keeps FIPS on the dual-stack domain, the only place its FIPS host exists.
        ("sso", "us-east-2", _PORTAL, "portal.sso.us-east-2.amazonaws.com"),
        ("sso-oidc", "us-east-2", _OIDC, "oidc-fips.us-east-2.api.aws"),
        ("kms", "us-east-2", _KMS, "kms-fips.us-east-2.amazonaws.com"),
        ("s3", "us-east-2", _S3, "s3-fips.us-east-2.amazonaws.com"),
        ("sts", "us-east-2", _STS, "sts-fips.us-east-2.amazonaws.com"),
        ("sso-admin", "us-east-2", _ADMIN, "sso-fips.us-east-2.amazonaws.com"),
        # GovCloud: untouched. botocore's rules already use the standard hosts for these.
        ("sso", "us-gov-west-1", _PORTAL, "portal.sso.us-gov-west-1.amazonaws.com"),
        ("sso-oidc", "us-gov-west-1", _OIDC, "oidc.us-gov-west-1.amazonaws.com"),
        ("kms", "us-gov-west-1", _KMS, "kms-fips.us-gov-west-1.amazonaws.com"),
        ("s3", "us-gov-west-1", _S3, "s3-fips.us-gov-west-1.amazonaws.com"),
        ("sts", "us-gov-west-1", _STS, "sts.us-gov-west-1.amazonaws.com"),
        ("sso-admin", "us-gov-west-1", _ADMIN, "sso.us-gov-west-1.amazonaws.com"),
    ],
)
def test_only_the_commercial_identity_center_portal_leaves_fips(service, region, call, expected):
    sess = real_aws_session(True, region_name=region)
    assert _request_host(sess, service, region, call[0], **call[1]) == expected


# "nowhere-1" is in no partition botocore knows: the override is skipped, not raised from.
@pytest.mark.parametrize("region", ["us-gov-east-1", "nowhere-1"])
def test_other_partitions_and_unmapped_regions_match_stock_botocore(region):
    import boto3
    import botocore.session

    core = botocore.session.get_session()
    core.set_config_variable("use_fips_endpoint", True)
    stock, ours = boto3.Session(botocore_session=core), real_aws_session(True)
    for service, call in (("sso", _PORTAL), ("sso-oidc", _OIDC), ("sts", _STS)):
        args = (service, region, call[0])
        assert _request_host(ours, *args, **call[1]) == _request_host(stock, *args, **call[1])
    assert _request_host(ours, "sso", "nowhere-1", *_PORTAL[:1], **_PORTAL[1]) == (
        "portal.sso-fips.nowhere-1.amazonaws.com"
    )


@pytest.mark.parametrize(
    "cached,expected",
    [
        ({"expiresAt": "2099-01-01T00:00:00Z"}, "portal.sso.us-east-2.amazonaws.com"),
        (  # expired: the chain refreshes it through sso-oidc before calling the portal
            {
                "expiresAt": "2020-01-01T00:00:00Z",
                "refreshToken": "r",
                "clientId": "c",
                "clientSecret": "s",
                "registrationExpiresAt": "2099-01-01T00:00:00Z",
            },
            "oidc-fips.us-east-2.api.aws",
        ),
    ],
)
def test_sso_profile_credentials_bootstrap_hosts(tmp_path, monkeypatch, cached, expected):
    """The reported bug: an Identity Center profile could not get credentials under FIPS."""
    import botocore.credentials
    import botocore.tokens

    config = tmp_path / "config"
    config.write_text(
        "[profile sso-test]\nsso_session = test\nsso_account_id = 111122223333\n"
        "sso_role_name = Reader\nregion = us-east-2\n"
        "[sso-session test]\nsso_region = us-east-2\nsso_start_url = https://example.test/start\n"
    )
    cache = tmp_path / "cache"
    cache.mkdir()
    name = hashlib.sha1(b"test", usedforsecurity=False).hexdigest()  # botocore's cache file name
    (cache / f"{name}.json").write_text(json.dumps({"accessToken": "t", **cached}))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "absent"))
    # botocore fixes the cache directory at import; point it away from the real ~/.aws.
    monkeypatch.setattr(botocore.credentials.SSOProvider, "_SSO_TOKEN_CACHE_DIR", str(cache))
    monkeypatch.setattr(botocore.tokens.SSOTokenProvider, "_SSO_TOKEN_CACHE_DIR", str(cache))

    sess = real_aws_session(True, profile_name="sso-test")
    sess.events.register_first("request-created", _capture)
    with pytest.raises(_Sent) as sent:
        sess.client("sts").get_caller_identity()
    assert str(sent.value) == expected
