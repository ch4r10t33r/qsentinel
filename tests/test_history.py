"""Continuous assurance rests on knowing what changed between assessments: a fix must show as
resolved, a regression as new, and a reviewer's dismissal must never pass for a fix."""

import shutil

import pytest

from helpers import REPO, TODAY, run, system
from qsentinel import history, pipeline, review


def _copy_repo(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(REPO, repo)
    return repo


def _rerun(out):
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)


def test_a_fix_shows_as_resolved_and_a_regression_as_new(tmp_path):
    repo = _copy_repo(tmp_path)
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)}])], scope_paths=(repo,))
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)")
                    + "\n\ndef old_link():\n    return hashlib.sha1(b'x')\n")
    _rerun(out)

    _, _, found = history.compare(out)
    assert {c["algorithm"] for c in found["resolved"]} == {"MD5"}
    assert all(c["reason"] == "no longer observed" for c in found["resolved"])
    assert "SHA-1" in {c["algorithm"] for c in found["new"]}
    report = (out / "report.md").read_text()
    assert "## Changes since the previous assessment" in report and "MD5" in report.split("## Changes")[1]


def test_a_dismissal_is_reported_as_a_dismissal_not_as_a_fix(tmp_path):
    assets, _, out = run(tmp_path, [system()])
    rsa = next(a for a in assets.values() if a["algorithm"] == "RSA")
    review.decide(out, rsa["id"], approved=False, by="Asha Rao", reason="not deployed")
    pipeline.assess(out, today=TODAY)

    _, _, found = history.compare(out)
    assert [(c["algorithm"], c["reason"]) for c in found["resolved"]] == [("RSA", "dismissed by a reviewer")]


def test_reassessing_unchanged_evidence_does_not_pad_the_history(tmp_path):
    _, _, out = run(tmp_path, [system()])
    pipeline.assess(out, today=TODAY)
    assert len(history.runs(out)) == 1
    with pytest.raises(ValueError, match="needs two"):
        history.compare(out)
    assert "## Changes since" not in (out / "report.md").read_text()  # the same report as the first time


def test_first_assessment_has_no_change_section_and_records_its_readiness(tmp_path):
    _, _, out = run(tmp_path, [system()])
    assert "## Changes since" not in (out / "report.md").read_text()
    snap_run, _ = history.load(history.runs(out)[0])
    assert isinstance(snap_run["readiness_score"], int)
