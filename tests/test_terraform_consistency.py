"""Keep the Terraform IAM policies in lock-step with what the collectors actually call."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from grcevidence.collectors.base import load_all

TF = Path(__file__).resolve().parents[1] / "deploy" / "terraform"


def _actions(tf_file: Path) -> set[str]:
    text = tf_file.read_text(encoding="utf-8")
    block = re.search(r"collector_read_actions\s*=\s*\[(.*?)\]", text, re.DOTALL)
    assert block, f"collector_read_actions not found in {tf_file}"
    return set(re.findall(r'"([a-z0-9-]+:[A-Za-z0-9*]+)"', block.group(1)))


def _required() -> set[str]:
    needed = {a for c in load_all().values() if c.provider == "aws" for a in c.permissions}
    return needed | {"sts:GetCallerIdentity"}


@pytest.mark.parametrize("tf_file", [TF / "iam.tf", TF / "reader_role" / "main.tf"])
def test_terraform_grants_exactly_what_collectors_need(tf_file):
    granted, needed = _actions(tf_file), _required()
    assert needed <= granted, f"{tf_file.name} is missing: {sorted(needed - granted)}"
    assert granted <= needed, f"{tf_file.name} grants unused actions: {sorted(granted - needed)}"


def test_both_modules_share_one_action_list():
    assert _actions(TF / "iam.tf") == _actions(TF / "reader_role" / "main.tf")


@pytest.mark.parametrize("tf_file", [TF / "iam.tf", TF / "reader_role" / "main.tf"])
def test_apigateway_get_is_scoped_to_rest_apis_and_stages(tf_file):
    # apigateway:GET covers every API Gateway read, so it must not ride on the "*" statement.
    text = tf_file.read_text(encoding="utf-8")
    assert 'setsubtract(local.collector_read_actions, ["apigateway:GET"])' in text
    assert not re.search(r"actions\s*=\s*local\.collector_read_actions\b", text)
    allow = re.search(r'sid\s*=\s*"ReadRestApiStages"(.*?)\n  \}', text, re.DOTALL)
    assert allow, f"{tf_file.name} has no ReadRestApiStages statement"
    body = allow.group(1)
    assert re.search(r'actions\s*=\s*\["apigateway:GET"\]', body)
    arns = set(re.findall(r'"arn:\$\{data\.aws_partition\.current\.partition\}:([^"]+)"', body))
    assert arns == {"apigateway:*::/restapis", "apigateway:*::/restapis/*/stages"}
    assert len(re.findall(r'"[^"]+"', body.split("resources")[1])) == len(arns)


@pytest.mark.parametrize("tf_file", [TF / "iam.tf", TF / "reader_role" / "main.tf"])
def test_api_key_values_are_denied(tf_file):
    # Defence in depth behind the scoped allow: API key values stay explicitly denied.
    text = tf_file.read_text(encoding="utf-8")
    deny = re.search(r'sid\s*=\s*"DenyApiKeyValues"(.*?)\n  \}', text, re.DOTALL)
    assert deny, f"{tf_file.name} has no DenyApiKeyValues statement"
    body = deny.group(1)
    assert re.search(r'effect\s*=\s*"Deny"', body)
    assert re.search(r'actions\s*=\s*\["apigateway:GET"\]', body)
    partition = r"arn:\$\{data\.aws_partition\.current\.partition\}:apigateway:\*::"
    for path in ("/apikeys", "/apikeys/*", "/usageplans/*/keys", "/usageplans/*/keys/*"):
        assert re.search(rf'"{partition}{re.escape(path)}"', body), path


def test_no_write_actions_granted_for_collection():
    write_verbs = (
        "Put",
        "Create",
        "Delete",
        "Update",
        "Attach",
        "Detach",
        "Modify",
        "Start",
        "Stop",
        "Enable",
        "Disable",
    )
    for action in _actions(TF / "iam.tf"):
        verb = action.split(":")[1]
        if action == "iam:GenerateCredentialReport":
            continue  # generates a report; does not change configuration
        assert not verb.startswith(write_verbs), action


def test_auditor_access_is_opt_in_and_scoped():
    # Every auditor grant sits in a dynamic block that an empty auditor_principal_arns removes.
    text = "".join((TF / f).read_text(encoding="utf-8") for f in ("main.tf", "signing.tf"))
    gate = r"for_each = length\(var\.auditor_principal_arns\) > 0 \? \[1\] : \[\]\s+content \{\s+"
    grants = dict(re.findall(r'sid\s+= "(Auditor\w+)"\s+actions\s+= \[([^\]]+)\]', text))
    assert grants == {
        "AuditorDecryptEvidence": '"kms:Decrypt"',
        "AuditorReadEvidence": '"s3:GetObject"',
        "AuditorListEvidence": '"s3:ListBucket", "s3:ListBucketVersions"',
        "AuditorVerifySignatures": '"kms:Verify", "kms:GetPublicKey"',
    }
    assert set(re.findall(gate + r'sid\s+= "(Auditor\w+)"', text)) == set(grants)


def test_missed_run_alarm_uses_hourly_filled_buckets():
    # A day-long period stays OK while the previous day's datapoint is in the evaluation range.
    text = (TF / "main.tf").read_text(encoding="utf-8")
    alarm = re.search(r'"aws_cloudwatch_metric_alarm" "missed_run" \{(.*?)\n\}', text, re.DOTALL)
    assert alarm, "missed_run alarm not found in main.tf"
    body = alarm.group(1)
    assert re.search(r'expression\s*=\s*"FILL\(m1, 0\)"', body)
    assert re.search(r"period\s*=\s*3600\b", body)
    assert re.search(r"evaluation_periods\s*=\s*25\b", body)
    assert re.search(r"datapoints_to_alarm\s*=\s*25\b", body)
    assert re.search(r'treat_missing_data\s*=\s*"breaching"', body)
    assert "86400" not in body


def test_bucket_denies_evidence_writes_without_if_none_match():
    text = (TF / "main.tf").read_text(encoding="utf-8")
    stmt = re.search(r'sid\s+= "DenyUnconditionalEvidenceWrites"(.*?)\n  \}\n', text, re.DOTALL)
    assert stmt, "DenyUnconditionalEvidenceWrites not found in main.tf"
    body = stmt.group(1)
    assert re.search(r'effect\s+= "Deny"', body) and '"s3:PutObject"' in body
    assert "/evidence/*" in body
    null = r'test\s+= "Null"\s+variable = "s3:if-none-match"\s+values\s+= \["true"\]'
    creation = r'test\s+= "Bool"\s+variable = "s3:ObjectCreationOperation"\s+values\s+= \["true"\]'
    assert re.search(null, body) and re.search(creation, body)


def test_credential_header_words_match_the_terraform_validation():
    from grcevidence.secrets import _CREDENTIAL_HEADER_WORDS

    text = (TF / "variables.tf").read_text(encoding="utf-8")
    words = re.search(r'regex\("([a-z|]+)", lower\(name\)\)', text)
    assert words and tuple(words.group(1).split("|")) == _CREDENTIAL_HEADER_WORDS
