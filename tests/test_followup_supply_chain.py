"""Build, lock and release supply-chain guards."""

from __future__ import annotations

import re
from pathlib import Path

import botocore
import botocore.session

from scripts.build_lambda import write_zip

ROOT = Path(__file__).resolve().parents[1]


def _pins(lock: str) -> dict[str, str]:
    """name -> one logical line (version and hashes) per requirement in a lock file."""
    text = (ROOT / "requirements" / f"requirements-{lock}.txt").read_text(encoding="utf-8")
    # drop the "# via" comments, then join the backslash continuations
    lines = re.sub(r"\s*#.*", "", text).replace("\\\n", " ").splitlines()
    return {line.split("==")[0]: " ".join(line.split()) for line in lines if line.strip()}


def test_lambda_lock_is_fully_hashed() -> None:
    reqs = _pins("lambda")
    assert all("--hash=sha256:" in line for line in reqs.values())
    assert {"boto3", "botocore", "pyyaml"} <= set(reqs)


def test_lambda_zip_ships_the_botocore_the_tests_run_against() -> None:
    """The Lambda runtime's own boto3 is older than the API parameters the collectors send
    (ListCertificates CertificateKeyPairOrigins failed every run), so the zip bundles boto3
    at exactly the dev lock's versions. The moto and Stubber tests validate every collector
    call they reach against that botocore's service models, so they speak for the zip."""
    lam, dev = _pins("lambda"), _pins("dev")
    assert lam.items() <= dev.items()
    assert lam.items() <= _pins("runtime").items()  # what the release SBOM is generated from
    assert f"botocore=={botocore.__version__} " in lam["botocore"], (
        "installed botocore is not the locked one; install requirements/requirements-dev.txt"
    )
    acm = botocore.session.get_session().get_service_model("acm")
    assert (
        "CertificateKeyPairOrigins" in acm.operation_model("ListCertificates").input_shape.members
    )


def test_build_lambda_installs_only_from_the_lock() -> None:
    source = (ROOT / "scripts" / "build_lambda.py").read_text(encoding="utf-8")
    assert not re.search(r"pyyaml\s*[<>=~!]", source, re.IGNORECASE)
    assert '"--require-hashes"' in source
    assert "requirements-lambda.txt" in source
    assert "--no-build-isolation" in source


def test_lambda_zip_is_reproducible(tmp_path: Path) -> None:
    stage = tmp_path / "stage"
    (stage / "pkg" / "__pycache__").mkdir(parents=True)
    (stage / "pkg" / "b.py").write_text("b = 1\n", encoding="utf-8")
    (stage / "pkg" / "a.py").write_text("a = 1\n", encoding="utf-8")
    (stage / "pkg" / "__pycache__" / "a.pyc").write_bytes(b"x")
    (stage / "pkg-1.dist-info" / "licenses").mkdir(parents=True)
    (stage / "pkg-1.dist-info" / "licenses" / "LICENSE.txt").write_text("MIT", encoding="utf-8")
    (stage / "pkg-1.dist-info" / "METADATA").write_text("x", encoding="utf-8")
    write_zip(stage, tmp_path / "one.zip")
    (stage / "pkg" / "a.py").touch()  # a newer mtime must not change the archive
    write_zip(stage, tmp_path / "two.zip")
    assert (tmp_path / "one.zip").read_bytes() == (tmp_path / "two.zip").read_bytes()

    import zipfile

    infos = zipfile.ZipFile(tmp_path / "one.zip").infolist()
    assert [i.filename for i in infos] == [
        "pkg-1.dist-info/licenses/LICENSE.txt",  # licence texts ship, other metadata does not
        "pkg/a.py",
        "pkg/b.py",
    ]
    assert all(i.date_time == (1980, 1, 1, 0, 0, 0) for i in infos)
    assert all(i.external_attr >> 16 == 0o644 for i in infos)


def test_release_requires_a_commit_on_main_and_the_release_environment() -> None:
    workflow = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    assert 'git merge-base --is-ancestor "$GITHUB_SHA" origin/main' in workflow
    assert "fetch-depth: 0" in workflow
    assert re.search(r"^    environment: release$", workflow, re.MULTILINE)


def test_pre_commit_repos_are_pinned_to_commit_shas() -> None:
    config = (ROOT / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    revs = re.findall(r"^\s*rev:\s*(\S+)", config, re.MULTILINE)
    assert len(revs) == config.count("- repo:") == 2
    assert all(re.fullmatch(r"[0-9a-f]{40}", rev) for rev in revs)
