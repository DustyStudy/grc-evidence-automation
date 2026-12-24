"""grc-evidence narrate: Claude is replaced by a stub, so nothing here calls the network."""

from __future__ import annotations

import json

import pytest

from grcevidence import cli, narrate
from grcevidence.models import Evidence, Finding, Severity, Status
from grcevidence.report import latest_run_dir
from grcevidence.runner import deliver, run
from grcevidence.sinks import LocalSink
from tests.test_runner_sinks_report import NOW, _config


def _evidence(collector, status, controls, findings=()):
    return Evidence(
        collector=collector,
        provider="aws",
        title=f"{collector} title",
        account="123456789012",
        region="us-east-1",
        collected_at="2026-09-20T06:00:00+00:00",
        status=status,
        summary=f"{collector} summary",
        findings=list(findings),
        data={"resources": [{"id": "sg-secret-data"}]},
        controls={"nist_800_53": controls},
    )


EVIDENCE = [
    _evidence(
        "aws.network_exposure",
        Status.FAIL,
        ["SC-7"],
        [Finding("sg-0abc (legacy-bastion)", "Port 22/tcp open to the internet", Severity.HIGH)],
    ),
    _evidence("aws.vpc_flow_logs", Status.PASS, ["SC-7", "AU-12"]),
]


def _ok(payload):
    return {
        "status": "partially_implemented",
        "narrative": "Flow logs are on [E2]; one group exposes SSH [E1].",
        "gaps": ["Close port 22", 7],
    }, (100, 20)


def _first(payload):
    return {"status": "implemented", "narrative": "Logged [E1].", "gaps": []}, (100, 20)


def test_payload_uses_aliases_and_leaves_out_accounts_resources_and_raw_data():
    row = next(r for r in narrate.rollup(EVIDENCE, "nist_800_53") if r.control == "SC-7")

    payload, aliases = narrate.request(row, EVIDENCE, "nist_800_53")

    assert aliases == {
        "E1": "aws.network_exposure/123456789012/us-east-1",
        "E2": "aws.vpc_flow_logs/123456789012/us-east-1",
    }
    text = json.dumps(payload)
    assert "123456789012" not in text and "sg-0abc" not in text and "sg-secret-data" not in text
    assert "Port 22/tcp open to the internet" in text
    assert payload["control"] == {"id": "SC-7", "title": row.title, "automated_status": "fail"}


def test_aws_error_text_and_account_labels_are_masked():
    denied = (
        "AccessDenied: User: arn:aws-us-gov:sts::123456789012:assumed-role/reader/jdoe@example.com "
        "is not authorized on 210987654321"
    )
    aws = _evidence("aws.kms", Status.ERROR, ["SC-7"], [Finding("aws.kms", denied, Severity.LOW)])
    named = _evidence("aws.network", Status.PASS, ["SC-7"])
    named.account, named.summary = "acme-prod-1", "Account acme-prod-1 in 123456789012 checked"
    row = next(r for r in narrate.rollup([aws, named], "nist_800_53") if r.control == "SC-7")

    text = json.dumps(narrate.request(row, [aws, named], "nist_800_53")[0])

    for secret in ("123456789012", "210987654321", "jdoe", "reader", "acme-prod-1", "arn:aws"):
        assert secret not in text
    assert "AccessDenied: User: <arn> is not authorized on <account>" in text
    assert "Account <account> in <account> checked" in text


def test_drafts_label_cited_evidence_and_skip_controls_without_evidence():
    sent = []

    def ask(payload):
        sent.append(payload["control"]["id"])
        return _ok(payload) if payload["control"]["id"] == "SC-7" else _first(payload)

    drafts, tokens = narrate.narrate(EVIDENCE, "nist_800_53", ask=ask)

    assert sorted(sent) == ["AU-12", "SC-7"]  # every other control has no automated evidence
    sc7 = next(d for d in drafts if d.control == "SC-7")
    assert sc7.status == "partially_implemented" and sc7.gaps == ["Close port 22"]
    assert sc7.evidence == {
        "E1": "aws.network_exposure/123456789012/us-east-1",
        "E2": "aws.vpc_flow_logs/123456789012/us-east-1",
    }
    au12 = next(d for d in drafts if d.control == "AU-12")
    assert au12.evidence == {"E1": "aws.vpc_flow_logs/123456789012/us-east-1"}  # its own E1
    assert tokens == (200, 40)
    assert narrate.cost(tokens) == pytest.approx((200 * 2 + 40 * 10) / 1e6)


@pytest.mark.parametrize(
    "reply",
    [
        {"status": "done", "narrative": "x [E1]", "gaps": []},
        {"status": "implemented", "narrative": None, "gaps": []},
        {"status": "implemented", "narrative": "cites nothing", "gaps": ["only here [E1]"]},
        {"status": "implemented", "narrative": "real [E1], invented [E7]", "gaps": []},
        {"status": "implemented", "narrative": "real [E1]", "gaps": ["invented [E1, E7]"]},
        {"status": "implemented", "narrative": "real [E1], and E7 shows more", "gaps": []},
        {"status": "implemented", "narrative": "real [E1], wrong case [e2]", "gaps": []},
        {"status": "implemented", "narrative": "a range [E1-E2]", "gaps": []},
        {"status": "implemented", "narrative": "a range [E1]-[E2]", "gaps": []},
    ],
)
def test_bad_replies_and_failed_calls_become_errors_not_drafts(reply):
    drafts, tokens = narrate.narrate(
        EVIDENCE, "nist_800_53", ["SC-7"], ask=lambda p: (reply, (3, 4))
    )
    assert drafts[0].error and not drafts[0].narrative
    assert tokens == (3, 4)  # a rejected reply was still paid for

    def boom(payload):
        raise ValueError("Claude stopped with refusal")

    drafts, tokens = narrate.narrate(EVIDENCE, "nist_800_53", ["SC-7"], ask=boom)
    assert drafts[0].error == "Claude stopped with refusal" and tokens == (0, 0)


def test_labels_follow_the_records_sent_not_the_order_of_their_ids():
    evidence = [_evidence(f"aws.z{20 - i}", Status.PASS, ["SC-7"]) for i in range(12)]

    def ask(payload):
        reply = {"status": "implemented", "narrative": "Last [E12], second [E2].", "gaps": []}
        return reply, (1, 1)

    drafts, _ = narrate.narrate(evidence, "nist_800_53", ["SC-7"], ask=ask)

    assert list(drafts[0].evidence.items()) == [("E2", evidence[1].id), ("E12", evidence[11].id)]


def test_markdown_marks_the_output_as_a_draft():
    drafts, _ = narrate.narrate(EVIDENCE, "nist_800_53", ["SC-7"], ask=_ok)
    failed = narrate.Draft("AC-2", "Account Management", error="timed out")

    md = narrate.drafts_markdown([*drafts, failed], "nist_800_53", "run-1")

    assert "(draft)" in md and "`run-1`" in md and "Review every statement" in md
    assert "**Status:** partially implemented" in md and "- Close port 22" in md
    assert "- [E1] `aws.network_exposure/123456789012/us-east-1`\n- [E2] `aws.vpc_flow_logs/" in md
    assert "## AC-2: Account Management\n\nNot drafted: timed out" in md


def test_cli_narrates_a_verified_run_and_refuses_a_tampered_one(tmp_path, capsys, monkeypatch):
    deliver(run(_config(), now=NOW), [LocalSink(tmp_path)])
    monkeypatch.setattr(cli, "narrate", lambda ev, fw, only: narrate.narrate(ev, fw, only, _first))

    assert cli.main(["narrate", str(tmp_path), "--control", "AU-2"]) == 0
    out, err = capsys.readouterr()
    assert out.startswith("# NIST SP 800-53 Rev. 5 implementation statements (draft)")
    assert "## AU-2: Event logging" in out
    assert "- [E1] `aws.cloudtrail/123456789012/global`" in out
    assert "1/1 controls drafted; 100 input + 20 output tokens" in err

    victim = next(p for p in sorted(latest_run_dir(tmp_path).glob("*cloudtrail*.json")))
    doc = json.loads(victim.read_text())
    doc["status"] = "pass"
    victim.write_text(json.dumps(doc))
    assert cli.main(["narrate", str(tmp_path)]) == 1
    assert "not rendered" in capsys.readouterr().err
