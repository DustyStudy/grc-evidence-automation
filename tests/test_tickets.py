"""grc-evidence tickets: GitHub OIDC findings to deduplicated, owner-routed tickets (rules only)."""

from __future__ import annotations

import json
import stat
import subprocess
import sys
from types import SimpleNamespace

import pytest

from grcevidence import cli
from grcevidence.models import Evidence, Finding, RunManifest, Severity, Status
from grcevidence.tickets import load_owners, owner_of, triage

MSG = (
    "GitHub OIDC trust has a StringLike sub with a wildcard in the repository name: "
    "other repositories of the owner can assume the role"
)
OWNED = "arn:aws:iam::111111111111:role/grc-oidc-canary"
UNOWNED = "arn:aws:iam::111111111111:role/grc-oidc-canary-unowned"
OWNERS = {"arn:aws:iam::*:role/grc-oidc-canary": "DustyStudy/grc-evidence-automation"}
WIDE = "repo:DustyStudy/*"


def _ev(roles, status=Status.FAIL, **data):
    """aws.iam_privileged_access evidence; ``roles`` maps role ARN to a wildcard sub, or None."""
    findings, resources = [], []
    for arn, sub in roles.items():
        name = arn.rsplit("/", 1)[1]
        trust = [
            {
                "provider": "arn:aws:iam::111111111111:oidc-provider/token.actions.githubusercontent.com",
                "conditions": {
                    "StringLike": {"token.actions.githubusercontent.com:sub": [sub or "x"]}
                },
            }
        ]
        attrs = {"arn": arn, "oidc_trusts": trust}
        resources.append(
            {"id": name, "type": "AWS::IAM::Role", "compliant": not sub, "attributes": attrs}
        )
        if sub:
            findings.append(Finding(name, MSG, Severity.MEDIUM))
    return Evidence(
        collector="aws.iam_privileged_access",
        provider="aws",
        title="t",
        account="111111111111",
        region="global",
        collected_at="2026-12-03T00:00:00Z",
        status=status,
        summary="s",
        findings=findings,
        data={"resources": resources, **data},
    )


def _run(n, version="0.3.0"):
    return RunManifest(f"20261203T0{n}0000Z-x", "", "", version, [], {}, [])


def _events(events):
    return sorted(e["event"] for e in events)


def test_new_duplicate_unknown_owner_resolved_and_reopened():
    ledger: dict = {}
    wide = {OWNED: WIDE, UNOWNED: WIDE}
    first = triage(_run(1), [_ev(wide)], OWNERS, ledger)
    assert sorted((e["event"], e["action"], e["owner"] or "") for e in first) == [
        ("new", "terraform_pr", "DustyStudy/grc-evidence-automation"),
        ("new", "triage", ""),
    ]
    # Seen again before the fix: no new ticket.
    assert _events(triage(_run(2), [_ev(wide)], OWNERS, ledger)) == ["duplicate", "duplicate"]
    assert len(ledger["tickets"]) == 2
    fixed = triage(_run(3), [_ev({OWNED: None, UNOWNED: WIDE})], OWNERS, ledger)
    assert _events(fixed) == ["duplicate", "resolved"]
    done = [t for t in ledger["tickets"].values() if t["status"] == "resolved"]
    assert [(t["role_arn"], t["resolved_run"]) for t in done] == [(OWNED, _run(3).run_id)]
    assert _events(triage(_run(4), [_ev(wide)], OWNERS, ledger)) == ["duplicate", "reopened"]
    back = next(t for t in ledger["tickets"].values() if t["role_arn"] == OWNED)
    assert (back["first_run"], back["reopened_run"]) == (_run(1).run_id, _run(4).run_id)


def test_a_duplicate_takes_an_owner_added_since():
    ledger: dict = {}
    triage(_run(1), [_ev({UNOWNED: WIDE})], OWNERS, ledger)
    owners = {**OWNERS, UNOWNED: "o/new"}
    (dup,) = triage(_run(2), [_ev({UNOWNED: WIDE})], owners, ledger)
    assert (dup["event"], dup["owner"], dup["action"]) == ("duplicate", "o/new", "terraform_pr")


def test_a_changed_trust_with_the_same_finding_supersedes_the_old_ticket():
    # Release review v0.4.0: a widened trust marked the old ticket resolved, though not fixed.
    ledger: dict = {}
    triage(_run(1), [_ev({OWNED: WIDE})], OWNERS, ledger)
    events = triage(_run(2), [_ev({OWNED: "repo:DustyStudy/a*"})], OWNERS, ledger)
    assert _events(events) == ["new", "superseded"]
    new = next(e for e in events if e["event"] == "new")
    old = next(t for t in ledger["tickets"].values() if t["status"] == "superseded")
    assert old["superseded_by"] == new["fingerprint"] and "resolved_run" not in old
    # The old trust coming back reopens the old ticket.
    assert _events(triage(_run(3), [_ev({OWNED: WIDE})], OWNERS, ledger)) == [
        "reopened",
        "superseded",
    ]


def test_a_reopened_ticket_keeps_the_run_that_resolved_it():
    ledger: dict = {}
    triage(_run(1), [_ev({OWNED: WIDE})], OWNERS, ledger)
    triage(_run(2), [_ev({OWNED: None})], OWNERS, ledger)
    triage(_run(3), [_ev({OWNED: WIDE})], OWNERS, ledger)
    (t,) = ledger["tickets"].values()
    assert (t["status"], t["resolved_run"], t["reopened_run"]) == (
        "open",
        _run(2).run_id,
        _run(3).run_id,
    )


def test_a_status_set_by_a_person_is_left_alone():
    ledger: dict = {}
    triage(_run(1), [_ev({OWNED: WIDE})], OWNERS, ledger)
    (t,) = ledger["tickets"].values()
    t["status"] = "accepted_risk"
    assert triage(_run(2), [_ev({OWNED: WIDE})], OWNERS, ledger) == []
    assert triage(_run(3), [_ev({OWNED: None})], OWNERS, ledger) == []
    assert t["status"] == "accepted_risk"


@pytest.mark.parametrize(
    "evidence",
    [
        [],
        [_ev({}, status=Status.ERROR)],
        [_ev({}, truncated=True)],
        [_ev({}, status=Status.INFO)],
        [_ev({}, status=Status.NOT_APPLICABLE)],
    ],
    ids=["no-iam-evidence", "collector-error", "truncated", "info", "not-applicable"],
)
def test_an_incomplete_run_resolves_nothing(evidence):
    ledger: dict = {}
    triage(_run(1), [_ev({OWNED: WIDE})], OWNERS, ledger)
    assert triage(_run(2), evidence, OWNERS, ledger) == []
    assert [t["status"] for t in ledger["tickets"].values()] == ["open"]


def test_a_run_from_a_release_before_the_oidc_rules_resolves_nothing():
    ledger: dict = {}
    triage(_run(1), [_ev({OWNED: WIDE})], OWNERS, ledger)
    assert triage(_run(2, version="0.2.0"), [_ev({OWNED: None})], OWNERS, ledger) == []


def test_an_older_run_is_refused():
    ledger: dict = {}
    triage(_run(2), [_ev({OWNED: WIDE})], OWNERS, ledger)
    with pytest.raises(ValueError, match="older"):
        triage(_run(1), [], OWNERS, ledger)


def test_owner_lookup_is_case_sensitive_and_first_match_wins(tmp_path):
    owners = {"arn:aws:iam::*:role/a*": "o/first", "arn:aws:iam::*:role/ab": "o/second"}
    assert owner_of("arn:aws:iam::1:role/ab", owners) == "o/first"
    assert owner_of("arn:aws:iam::1:role/AB", owners) is None
    bad = tmp_path / "owners.yaml"
    bad.write_text("- just a list\n", encoding="utf-8")
    with pytest.raises(ValueError, match="mapping"):
        load_owners(bad)


def _cli(
    tmp_path, monkeypatch, problems, chain_checked=True, signatures=1, ledger_text=None, load=True
):
    owners = tmp_path / "owners.yaml"
    owners.write_text("'arn:aws:iam::*:role/grc-oidc-canary': o/r\n", encoding="utf-8")
    ledger = tmp_path / "ledger.json"
    ledger.write_text(ledger_text or '{"last_run": ""}', encoding="utf-8")
    seen = {}

    def verify(path, key_id):
        seen["key_id"] = key_id
        assert path != tmp_path  # a snapshot copy is verified, then read
        return SimpleNamespace(
            problems=problems, chain_checked=chain_checked, signatures=signatures, runs=1
        )

    monkeypatch.setattr(cli, "verify_run", verify)
    if load:
        monkeypatch.setattr(cli, "load_run", lambda p: (_run(1), [_ev({OWNED: WIDE})]))
    argv = ["tickets", str(tmp_path), "--key-id", "arn:k", "--owners", str(owners)]
    code = cli.main([*argv, "--ledger", str(ledger)])
    # The signing key is pinned, never taken from the manifest (when verification is reached).
    assert seen.get("key_id", "arn:k") == "arn:k"
    return code, ledger.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "result",
    [
        {"problems": ["r: manifest hash does not match its contents"]},
        {"problems": [], "chain_checked": False},
        {"problems": [], "signatures": 0},
    ],
    ids=["tampered", "chain-not-checked", "unsigned-run"],
)
def test_cli_refuses_runs_that_fail_verification(tmp_path, monkeypatch, capsys, result):
    code, ledger = _cli(tmp_path, monkeypatch, **result)
    assert code == 1
    assert ledger == '{"last_run": ""}'
    assert "no tickets, ledger unchanged" in capsys.readouterr().err


def test_cli_writes_the_ledger_for_verified_runs(tmp_path, monkeypatch, capsys):
    code, ledger = _cli(tmp_path, monkeypatch, [])
    assert code == 0
    (ticket,) = json.loads(ledger)["tickets"].values()
    assert ticket["owner"] == "o/r" and ticket["action"] == "terraform_pr"
    assert "NEW" in capsys.readouterr().out


@pytest.mark.parametrize(
    "text",
    [
        "[]",
        "null",
        '{"last_run": 5}',
        '{"tickets": []}',
        '{"tickets": {"a": "x"}}',
        '{"tickets": {"a": {"status": "open", "account": "111111111111"}}}',
    ],
)
def test_cli_refuses_a_malformed_ledger_and_leaves_it_unchanged(
    tmp_path, monkeypatch, capsys, text
):
    # Release review v0.4.0: these raised a traceback, the last one after rewriting the ledger.
    code, ledger = _cli(tmp_path, monkeypatch, [], ledger_text=text)
    assert (code, ledger) == (2, text)
    assert "ledger" in capsys.readouterr().err


def test_cli_does_not_write_through_a_file_at_the_old_temp_name(tmp_path, monkeypatch):
    # Release review v0.4.0: the fixed "<ledger>.tmp" name truncated whatever was there.
    other = tmp_path / "ledger.json.tmp"
    other.write_text("keep", encoding="utf-8")
    code, _ = _cli(tmp_path, monkeypatch, [])
    assert code == 0 and other.read_text(encoding="utf-8") == "keep"
    assert sorted(p.name for p in tmp_path.iterdir()) == [
        "ledger.json",
        "ledger.json.tmp",
        "owners.yaml",
    ]


def test_cli_refuses_a_store_with_a_symlink(tmp_path, monkeypatch, capsys):
    # Release review v0.4.0: copytree followed links, copying whatever they pointed at.
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (tmp_path / "link").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("creating symlinks needs a privilege here")
    code, ledger = _cli(tmp_path, monkeypatch, [])
    assert (code, ledger) == (2, '{"last_run": ""}')
    assert "link" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform != "win32", reason="directory junctions exist only on Windows")
def test_cli_refuses_a_store_with_a_junction(tmp_path, monkeypatch, capsys):
    # Release review v0.4.0: copytree recurses into junctions even with symlinks=True.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("x", encoding="utf-8")
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(tmp_path / "j"), str(outside)],
        check=True,
        capture_output=True,
    )
    code, ledger = _cli(tmp_path, monkeypatch, [])
    assert (code, ledger) == (2, '{"last_run": ""}')
    assert "link" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_cli_keeps_the_ledger_file_mode(tmp_path, monkeypatch):
    # Release review v0.4.0: the mkstemp file (0600) replaced a 0644 ledger.
    ledger = tmp_path / "ledger.json"
    ledger.write_text('{"last_run": ""}', encoding="utf-8")
    ledger.chmod(0o644)
    code, _ = _cli(tmp_path, monkeypatch, [])
    assert code == 0 and stat.S_IMODE(ledger.stat().st_mode) == 0o644


def test_extra_fields_in_a_ticket_do_not_replace_the_event():
    # Release review v0.4.0: an "event" key in a ticket overwrote the event name.
    ledger: dict = {}
    triage(_run(1), [_ev({OWNED: WIDE})], OWNERS, ledger)
    next(iter(ledger["tickets"].values()))["event"] = None
    (dup,) = triage(_run(2), [_ev({OWNED: WIDE})], OWNERS, ledger)
    assert dup["event"] == "duplicate"


def test_a_role_seen_twice_in_one_run_is_never_superseded_by_itself():
    # Release review v0.4.0: two records for one role kept only the last fingerprint as seen.
    ledger: dict = {}
    events = triage(
        _run(1), [_ev({OWNED: WIDE}), _ev({OWNED: "repo:DustyStudy/a*"})], OWNERS, ledger
    )
    assert _events(events) == ["new", "new"]
    assert [t["status"] for t in ledger["tickets"].values()] == ["open", "open"]


def test_cli_reports_malformed_signed_evidence_without_a_traceback(tmp_path, monkeypatch, capsys):
    ev = _ev({OWNED: WIDE})
    del ev.data["resources"][0]["id"]
    monkeypatch.setattr(cli, "load_run", lambda p: (_run(1), [ev]))
    code, ledger = _cli(tmp_path, monkeypatch, [], load=False)
    assert (code, ledger) == (2, '{"last_run": ""}')
    assert "error" in capsys.readouterr().err
