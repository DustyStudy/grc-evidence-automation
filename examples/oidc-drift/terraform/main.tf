# Throwaway sandbox stack: live-test fixture for `grc-evidence tickets` (GitHub OIDC trust drift).
# One zero-permission IAM role trusts the account's existing GitHub Actions OIDC provider; a person
# widens its trust by hand, and a remediation PR edits owned_role_subjects below. The role with no
# known owner is created by hand, outside Terraform (see ../README.md).
# Destroy after the test. The signing key then enters a 7-day deletion window.

data "aws_partition" "current" {}
data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

# Looked up, never created: the provider already exists in the account.
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

locals {
  owned_role_subjects = [
    "repo:DustyStudy/grc-evidence-automation:environment:oidc-canary",
    # Ticket cf93dcf94a7f4623: the trust was widened by hand to repo:DustyStudy/* for one more
    # repository. Name that repository exactly instead of the wildcard.
    "repo:DustyStudy/pr-risk-gate:environment:oidc-canary",
  ]
}

data "aws_iam_policy_document" "trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [data.aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.owned_role_subjects
    }
  }
}

# No attached or inline policies on purpose: the role only exists to carry a trust policy.
resource "aws_iam_role" "canary" {
  name                 = "grc-oidc-canary"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "signing_key" {
  #checkov:skip=CKV_AWS_109:Key policy root statement delegates key administration to IAM; resource "*" means this key in a key policy
  #checkov:skip=CKV_AWS_111:Key policy root statement delegates key administration to IAM; resource "*" means this key in a key policy
  #checkov:skip=CKV_AWS_356:In a KMS key policy, resource "*" refers only to the key the policy is attached to
  statement {
    sid       = "AccountAdministration"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
}

resource "aws_kms_key" "signing" {
  #checkov:skip=CKV_AWS_7:KMS cannot rotate asymmetric keys automatically; this throwaway key is destroyed after the live test
  description              = "grc-oidc-drift run manifest signing (throwaway)"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P256"
  enable_key_rotation      = false
  deletion_window_in_days  = 7
  policy                   = data.aws_iam_policy_document.signing_key.json
}

resource "aws_kms_alias" "signing" {
  name          = "alias/grc-oidc-drift-signing"
  target_key_id = aws_kms_key.signing.key_id
}
