"""aws.iam_privileged_access against moto's IAM (GetAccountAuthorizationDetails, GetPolicy and
GetPolicyVersion are all modelled), except the listing-without-document cases, which use a small
stub client. The policy-analysis edge cases live in test_policy_analysis; the OIDC trust ones
are at the end of this file."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from grcevidence.collectors.aws.policy import CONDITIONAL_NOTE, oidc_trusts, trust_findings
from grcevidence.collectors.aws.privileged import IamPrivilegedAccess
from grcevidence.models import Severity, Status

ADMIN_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
TRUST = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
)


def _policy(action, condition=None):
    stmt = {"Effect": "Allow", "Action": action, "Resource": "*"}
    if condition:
        stmt["Condition"] = condition
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]})


def _by_id(ev):
    return {r["id"]: r for r in ev.data["resources"]}


def test_privileged_access_finds_admin_equivalent_principals(make_ctx, session, monkeypatch):
    monkeypatch.setenv("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")  # AdministratorAccess must exist
    iam = session.client("iam")
    iam_full = iam.create_policy(PolicyName="iam-full", PolicyDocument=_policy("iam:*"))
    iam_full_arn = iam_full["Policy"]["Arn"]
    iam.create_policy(PolicyName="s3-only", PolicyDocument=_policy("s3:*"))

    iam.create_user(UserName="erin")  # direct AWS managed attach -> finding
    iam.attach_user_policy(UserName="erin", PolicyArn=ADMIN_ARN)
    iam.create_user(UserName="ivan")  # inline admin -> finding
    iam.put_user_policy(UserName="ivan", PolicyName="all", PolicyDocument=_policy("*"))
    iam.create_user(UserName="gina")  # admin only through her group -> listed, compliant
    iam.create_group(GroupName="admins")
    iam.attach_group_policy(GroupName="admins", PolicyArn=ADMIN_ARN)
    iam.add_user_to_group(GroupName="admins", UserName="gina")
    iam.create_user(UserName="sam")  # s3 only -> not admin
    iam.attach_user_policy(
        UserName="sam", PolicyArn=f"arn:aws:iam::{iam_full_arn.split(':')[4]}:policy/s3-only"
    )

    iam.create_role(RoleName="ops", AssumeRolePolicyDocument=TRUST)
    iam.attach_role_policy(RoleName="ops", PolicyArn=iam_full_arn)
    iam.create_role(
        RoleName="AWSServiceRoleForX", Path="/aws-service-role/x/", AssumeRolePolicyDocument=TRUST
    )
    iam.put_role_policy(
        RoleName="AWSServiceRoleForX",
        PolicyName="mfa-admin",
        PolicyDocument=_policy("*", {"Bool": {"aws:MultiFactorAuthPresent": "true"}}),
    )

    ev = IamPrivilegedAccess().execute(make_ctx())

    assert ev.status == Status.FAIL
    assert sorted(f.resource for f in ev.findings) == ["erin", "ivan"]
    assert ev.data["admin_users"] == ["erin", "gina", "ivan"]
    assert ev.data["admin_groups"] == ["admins"]
    assert ev.data["admin_roles"] == ["AWSServiceRoleForX", "ops"]
    assert ev.data["admin_policies"] == [iam_full_arn]
    assert ev.data["limitations"]
    res = _by_id(ev)
    assert "sam" not in res
    assert res["erin"]["attributes"]["via"] == [f"managed:{ADMIN_ARN}"]
    assert res["erin"]["compliant"] is False
    assert res["ivan"]["attributes"] == {
        "via": ["inline:all"],
        "policies": ["all"],
        "has_condition": False,
    }
    assert res["gina"] == {
        "id": "gina",
        "type": "AWS::IAM::User",
        "compliant": True,
        "attributes": {"via": ["group:admins"], "policies": [], "has_condition": False},
    }
    assert res["admins"]["type"] == "AWS::IAM::Group"
    assert res["ops"]["attributes"]["service_linked"] is False
    slr = res["AWSServiceRoleForX"]
    assert slr["type"] == "AWS::IAM::Role" and slr["compliant"] is True
    assert slr["attributes"]["service_linked"] is True
    assert slr["attributes"]["has_condition"] is True


def test_privileged_access_clean_account_passes(make_ctx):
    ev = IamPrivilegedAccess().execute(make_ctx())
    assert ev.status == Status.PASS
    assert ev.data["resources"] == [] and ev.data["admin_users"] == []


def test_privileged_access_respects_the_cap(make_ctx, session):
    iam = session.client("iam")
    for name in ("a", "b", "c"):
        iam.create_user(UserName=name)
        iam.put_user_policy(UserName=name, PolicyName="all", PolicyDocument=_policy("*"))
    ev = IamPrivilegedAccess().execute(make_ctx(max_items_per_check=2))
    assert ev.data["truncated"] is True
    assert ev.data["principals_examined"] == 2
    assert len(ev.data["resources"]) == 2


def test_privileged_access_notes_a_conditional_grant(make_ctx, session):
    iam = session.client("iam")
    iam.create_user(UserName="cara")
    mfa = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    iam.put_user_policy(UserName="cara", PolicyName="mfa", PolicyDocument=_policy("*", mfa))
    ev = IamPrivilegedAccess().execute(make_ctx())
    assert [f.message.endswith(CONDITIONAL_NOTE) for f in ev.findings] == [True]
    assert _by_id(ev)["cara"]["attributes"]["has_condition"] is True


class _ListingWithoutDocument:
    """Stub IAM: moto's GetAccountAuthorizationDetails always embeds the default document, so
    the listing that omits it (and the fetch fallback) is faked here."""

    ARN = "arn:aws:iam::123456789012:policy/local"

    def __init__(self, fetched):
        self.fetched, self.calls = fetched, []

    def get_paginator(self, _op):
        return self

    def paginate(self, **_kw):
        user = {
            "UserName": "u",
            "AttachedManagedPolicies": [{"PolicyArn": self.ARN, "PolicyName": "local"}],
        }
        version = {"VersionId": "v2", "IsDefaultVersion": True}  # no "Document"
        yield {
            "UserDetailList": [user],
            "Policies": [{"Arn": self.ARN, "PolicyVersionList": [version]}],
        }

    def get_policy(self, PolicyArn):  # noqa: N803 - boto3 keyword
        self.calls.append(PolicyArn)
        return {"Policy": {"DefaultVersionId": "v2"}}

    def get_policy_version(self, PolicyArn, VersionId):  # noqa: N803
        return {"PolicyVersion": {"VersionId": VersionId, **self.fetched}}


def _ctx_with(make_ctx, client):
    ctx = make_ctx()
    ctx.session = SimpleNamespace(client=lambda *_a, **_kw: client)
    return ctx


def test_privileged_access_fetches_a_policy_missing_its_document(make_ctx):
    iam = _ListingWithoutDocument({"Document": json.loads(_policy("*"))})
    ev = IamPrivilegedAccess().execute(_ctx_with(make_ctx, iam))
    assert iam.calls == [iam.ARN]
    assert ev.status == Status.FAIL
    assert ev.data["admin_users"] == ["u"] and ev.data["admin_policies"] == [iam.ARN]


def test_privileged_access_unresolvable_policy_is_an_error(make_ctx):
    ev = IamPrivilegedAccess().execute(_ctx_with(make_ctx, _ListingWithoutDocument({})))
    assert ev.status == Status.ERROR
    assert "no default version document" in ev.findings[0].message


# ------------------------------------------------------------------ OIDC trusts
ME = "123456789012"  # conftest.ACCOUNT
GH = "token.actions.githubusercontent.com"
GH_ARN = f"arn:aws:iam::{ME}:oidc-provider/{GH}"
EKS = "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLE"
AUD = {f"{GH}:aud": "sts.amazonaws.com"}
BRANCH = "repo:acme/infra:ref:refs/heads/main"
PINNED = f"{BRANCH}:job_workflow_ref:acme/infra/.github/workflows/deploy.yml@refs/heads/main"
WILD = "GitHub OIDC trust has a StringLike sub with a wildcard in the "
ANY_OWNER = WILD + "owner: repositories of other GitHub owners can assume the role"
ANY_REPO = WILD + "repository name: other repositories of the owner can assume the role"
NO_SUB = "GitHub OIDC trust has no sub condition: a workflow in any GitHub repository can assume the role"
CUSTOM_WILDCARD = (
    'GitHub OIDC trust has a StringLike sub that does not start with "repo:" and has a wildcard: '
    "it may match workflows in any GitHub repository"
)


def _oidc(condition=None, provider=GH_ARN, **stmt):
    stmt = {
        "Effect": "Allow",
        "Principal": {"Federated": provider},
        "Action": "sts:AssumeRoleWithWebIdentity",
        **stmt,
    }
    if condition:
        stmt["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [stmt]}


def _sub(value, operator="StringLike"):
    condition = {"StringEquals": dict(AUD)}
    condition.setdefault(operator, {})[f"{GH}:sub"] = value
    return condition


def test_oidc_roles_are_listed_with_their_aud_and_sub_conditions(make_ctx, session):
    iam = session.client("iam")
    for name, sub in (("deploy-pinned", PINNED), ("deploy-branch", BRANCH)):
        iam.create_role(
            RoleName=name, AssumeRolePolicyDocument=json.dumps(_oidc(_sub(sub, "StringEquals")))
        )
    iam.create_role(RoleName="instance", AssumeRolePolicyDocument=TRUST)  # no Federated principal

    ev = IamPrivilegedAccess().execute(make_ctx())

    assert ev.status == Status.PASS and ev.findings == []
    assert ev.data["role_trust_findings"] == 0 and ev.data["admin_roles"] == []
    res = _by_id(ev)
    assert sorted(res) == ["deploy-branch", "deploy-pinned"]  # "instance" is not listed, as before
    assert res["deploy-pinned"] == {
        "id": "deploy-pinned",
        "type": "AWS::IAM::Role",
        "compliant": True,
        "attributes": {
            "arn": f"arn:aws:iam::{ME}:role/deploy-pinned",
            "oidc_trusts": [
                {
                    "provider": GH_ARN,
                    "conditions": {
                        "StringEquals": {f"{GH}:aud": ["sts.amazonaws.com"], f"{GH}:sub": [PINNED]}
                    },
                }
            ],
            "service_linked": False,
        },
    }
    branch = res["deploy-branch"]["attributes"]["oidc_trusts"][0]["conditions"]
    assert branch["StringEquals"][f"{GH}:sub"] == [BRANCH]


def test_a_wildcard_github_sub_fails_the_record(make_ctx, session):
    iam = session.client("iam")
    iam.create_role(
        RoleName="any-repo", AssumeRolePolicyDocument=json.dumps(_oidc(_sub("repo:acme/*")))
    )
    iam.create_role(
        RoleName="anyone", AssumeRolePolicyDocument=json.dumps(_oidc({"StringEquals": AUD}))
    )
    ev = IamPrivilegedAccess().execute(make_ctx())
    assert ev.status == Status.FAIL
    assert sorted((f.resource, f.message, f.severity) for f in ev.findings) == [
        ("any-repo", ANY_REPO, Severity.MEDIUM),
        ("anyone", NO_SUB, Severity.HIGH),
    ]
    assert ev.data["role_trust_findings"] == 2
    attrs = _by_id(ev)["any-repo"]["attributes"]
    assert _by_id(ev)["any-repo"]["compliant"] is False
    assert attrs["trust_findings"] == [ANY_REPO]
    assert attrs["oidc_trusts"][0]["conditions"]["StringLike"] == {f"{GH}:sub": ["repo:acme/*"]}


@pytest.mark.parametrize(
    "document,expected",
    [
        (_oidc(), [(NO_SUB, Severity.HIGH)]),
        (_oidc({"StringEquals": AUD}), [(NO_SUB, Severity.HIGH)]),
        (_oidc(_sub("x", "StringNotLike")), [(NO_SUB, Severity.HIGH)]),
        (_oidc({"StringEquals": {"aws:RequestedRegion": "us-east-1"}}), [(NO_SUB, Severity.HIGH)]),
        (_oidc(_sub(PINNED, "StringEquals")), []),
        (_oidc(_sub(BRANCH)), []),
        (_oidc(_sub("repo:acme/infra:*")), []),  # any branch of one repository: recorded only
        (_oidc(_sub("repo:acme/*", "StringEquals")), []),  # "*" is literal under StringEquals
        (_oidc(_sub("repo:acme/*:ref:refs/heads/main")), [(ANY_REPO, Severity.MEDIUM)]),
        (_oidc(_sub("repo:acme/infra-?")), [(ANY_REPO, Severity.MEDIUM)]),
        (_oidc(_sub("repo:*")), [(ANY_OWNER, Severity.HIGH)]),
        (_oidc(_sub("repo:acme*/infra:*")), [(ANY_OWNER, Severity.HIGH)]),
        (_oidc(_sub("*", "ForAnyValue:StringLike")), [(CUSTOM_WILDCARD, Severity.HIGH)]),
        # A sub that does not start with "repo:" cannot be parsed: any wildcard in it is HIGH.
        (_oidc(_sub("*")), [(CUSTOM_WILDCARD, Severity.HIGH)]),
        (_oidc(_sub("r*")), [(CUSTOM_WILDCARD, Severity.HIGH)]),
        (_oidc(_sub("re*")), [(CUSTOM_WILDCARD, Severity.HIGH)]),
        (_oidc(_sub("repo*")), [(CUSTOM_WILDCARD, Severity.HIGH)]),
        (_oidc(_sub("repository_owner:acme:*")), [(CUSTOM_WILDCARD, Severity.HIGH)]),
        (_oidc(_sub("repository_owner:acme:repository:infra:environment:prod")), []),
        (
            _oidc(_sub(["repo:acme/infra:*", "repo:*/infra:*"])),
            [(ANY_OWNER, Severity.HIGH)],
        ),
        # Key and issuer case does not matter; an enterprise issuer is still GitHub.
        (_oidc({"StringLike": {f"{GH.upper()}:SUB": "repo:acme/*"}}), [(ANY_REPO, Severity.MEDIUM)]),
        (_oidc(provider=f"{GH_ARN}/acme-inc"), [(NO_SUB, Severity.HIGH)]),
        (_oidc({"StringLike": {f"{GH}/acme-inc:sub": BRANCH}}, provider=f"{GH_ARN}/acme-inc"), []),
        # A condition on another claim of the provider is recorded, not judged.
        (_oidc({"StringEquals": {f"{GH}:repository": "acme/infra"}}), []),
        # Other providers and Deny statements are not judged.
        (_oidc(provider=f"arn:aws:iam::{ME}:oidc-provider/{EKS}"), []),
        (_oidc(provider=f"arn:aws:iam::{ME}:saml-provider/idp"), []),
        (_oidc(Effect="Deny"), []),
    ],
)  # fmt: skip
def test_github_trust_findings(document, expected):
    assert trust_findings(document, ME) == expected


def test_oidc_trusts_records_provider_claims_only():
    eks_arn = f"arn:aws-us-gov:iam::{ME}:oidc-provider/{EKS}"
    document = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Federated": [eks_arn, f"arn:aws:iam::{ME}:saml-provider/idp"]},
                "Condition": {
                    "StringEquals": {f"{EKS}:aud": "sts.amazonaws.com", "aws:RequestedRegion": "x"},
                    "StringLike": {f"{EKS}:sub": "system:serviceaccount:kube-system:*"},
                    "Bool": {"aws:SecureTransport": "true"},
                },
            },
            {"Effect": "Allow", "Principal": {"Federated": "cognito-identity.amazonaws.com"}},
            {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}},
            {"Effect": "Allow", "Principal": "*", "Condition": {"Bool": {"x": "true"}}},
            {"Effect": "Deny", "Principal": {"Federated": GH_ARN}},
        ]
    }
    assert oidc_trusts(document) == [
        {
            "provider": eks_arn,
            "conditions": {
                "StringEquals": {f"{EKS}:aud": ["sts.amazonaws.com"]},
                "StringLike": {f"{EKS}:sub": ["system:serviceaccount:kube-system:*"]},
            },
        }
    ]
    assert oidc_trusts(_oidc()) == [{"provider": GH_ARN, "conditions": {}}]
    with pytest.raises(ValueError):
        oidc_trusts(None)


def test_oidc_record_does_not_depend_on_policy_or_listing_order(make_ctx, session):
    subs = ["repo:acme/infra:environment:prod", BRANCH]
    eks_arn = f"arn:aws:iam::{ME}:oidc-provider/{EKS}"
    github = _oidc({"StringEquals": {**AUD, f"{GH}:sub": subs}})["Statement"][0]
    eks = _oidc({"StringEquals": {f"{EKS}:aud": "sts.amazonaws.com"}}, eks_arn)["Statement"][0]
    reordered = {
        **github,
        "Condition": {"StringEquals": {f"{GH}:sub": subs[::-1], **AUD}},
    }
    one = {"Version": "2012-10-17", "Statement": [github, eks]}
    other = {"Version": "2012-10-17", "Statement": [eks, reordered]}
    assert oidc_trusts(one) == oidc_trusts(other)
    assert [t["provider"] for t in oidc_trusts(one)] == [eks_arn, GH_ARN]

    iam = session.client("iam")
    iam.create_role(RoleName="deploy", AssumeRolePolicyDocument=json.dumps(one))
    first = IamPrivilegedAccess().execute(make_ctx())
    iam.update_assume_role_policy(RoleName="deploy", PolicyDocument=json.dumps(other))
    second = IamPrivilegedAccess().execute(make_ctx())
    assert first.status == Status.PASS
    assert first.sha256 == second.sha256 and first.verify()


# ------------------------------------------------- first-party account trusts
SECURITY = "222222222222"  # another account of the same organization
VENDOR = "999999999999"
ANYONE = 'Trust policy lets any AWS principal ("*") assume the role, no Condition'


def _no_external_id(account):
    return f"Trust policy lets AWS account {account} assume the role without an sts:ExternalId condition"


def _trust(principal, condition=None):
    stmt = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        stmt["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [stmt]}


# The account root narrowed to one role by aws:PrincipalArn, and named role ARNs.
ROOT_PINNED = _trust(
    {"AWS": f"arn:aws:iam::{SECURITY}:root"},
    {"ArnEquals": {"aws:PrincipalArn": f"arn:aws:iam::{SECURITY}:role/scan-runner"}},
)
ROLE_ARNS = _trust(
    {"AWS": [f"arn:aws:iam::{SECURITY}:role/plan", f"arn:aws:iam::{SECURITY}:role/apply"]}
)


@pytest.mark.parametrize("document", [ROOT_PINNED, ROLE_ARNS, _trust({"AWS": SECURITY})])
def test_a_declared_first_party_account_needs_no_external_id(document):
    medium = [(_no_external_id(SECURITY), Severity.MEDIUM)]
    assert trust_findings(document, ME) == medium
    assert trust_findings(document, ME, ()) == medium
    assert trust_findings(document, ME, [VENDOR]) == medium
    assert trust_findings(document, ME, [SECURITY]) == []


def test_first_party_accounts_exempt_only_themselves_and_only_the_external_id_rule():
    mixed = _trust({"AWS": [f"arn:aws:iam::{SECURITY}:root", f"arn:aws:iam::{VENDOR}:root"]})
    assert trust_findings(mixed, ME, [SECURITY]) == [(_no_external_id(VENDOR), Severity.MEDIUM)]
    anyone = _trust({"AWS": [f"arn:aws:iam::{SECURITY}:root", "*"]})
    assert trust_findings(anyone, ME, [SECURITY]) == [(ANYONE, Severity.HIGH)]
    github = _oidc(provider=f"arn:aws:iam::{SECURITY}:oidc-provider/{GH}")
    assert trust_findings(github, ME, [SECURITY]) == [(NO_SUB, Severity.HIGH)]


def test_the_record_lists_the_first_party_accounts_it_applied(make_ctx, session):
    iam = session.client("iam")
    for name, document in (("scan", ROOT_PINNED), ("plan", ROLE_ARNS)):
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(document))

    ev = IamPrivilegedAccess().execute(make_ctx())
    assert ev.status == Status.FAIL and ev.data["first_party_account_ids"] == []
    assert sorted((f.resource, f.message, f.severity) for f in ev.findings) == [
        (name, _no_external_id(SECURITY), Severity.MEDIUM) for name in ("plan", "scan")
    ]

    # Given unsorted and repeated; recorded sorted and once.
    ev = IamPrivilegedAccess().execute(
        make_ctx(first_party_account_ids=(VENDOR, SECURITY, SECURITY))
    )
    assert ev.status == Status.PASS and ev.findings == []
    assert ev.data["first_party_account_ids"] == [SECURITY, VENDOR]
    assert ev.data["role_trust_findings"] == 0 and ev.data["resources"] == []
    assert any("not verified against AWS Organizations" in n for n in ev.data["limitations"])

    iam.create_role(RoleName="vendor", AssumeRolePolicyDocument=json.dumps(_trust({"AWS": VENDOR})))
    ev = IamPrivilegedAccess().execute(make_ctx(first_party_account_ids=(SECURITY,)))
    assert ev.status == Status.FAIL
    assert [(f.resource, f.message) for f in ev.findings] == [("vendor", _no_external_id(VENDOR))]
