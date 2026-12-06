"""Continuous assurance rests on knowing what changed between assessments: a fix must show as
resolved, a regression as new, and a reviewer's dismissal must never pass for a fix."""

import json
import shutil

import pytest
from test_dependencies import SOCKET, socket_run

from helpers import REPO, TODAY, run, system, write_manifest
from qsentinel import history, pipeline, review
from qsentinel.history import HISTORY
from qsentinel.models import Coverage, CryptoAsset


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
    snap_run, _, _ = history.load(history.runs(out)[0])
    assert isinstance(snap_run["readiness_score"], int)


def _on_copy(tmp_path):
    repo = _copy_repo(tmp_path)
    assets, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)}])],
                         scope_paths=(repo,))
    shipped = {a["id"] for a in assets.values() if not a["non_production"]}
    return repo, out, shipped


def test_a_target_that_could_not_be_scanned_is_not_reported_as_fixed(tmp_path):
    # A failed scan finds nothing; calling that remediation is the false assurance the tool exists to prevent.
    repo, out, shipped = _on_copy(tmp_path)
    shutil.rmtree(repo)
    _rerun(out)

    _, _, found = history.compare(out)
    assert found["resolved"] == []
    assert {c["id"] for c in found["unexamined"]} == shipped
    assert all(c["reason"].startswith("not re-examined (target not scanned") for c in found["unexamined"])
    section = (out / "report.md").read_text().split("## Changes since")[1].split("\n## ")[0]
    assert "0 resolved" in section and f"{len(shipped)} not re-examined" in section

    (history.runs(out)[-1] / "coverage.json").unlink()  # as a snapshot from before coverage was kept
    _, _, found = history.compare(out)
    assert found["resolved"] == [] and len(found["unexamined"]) == len(shipped)
    assert "coverage of the later assessment not recorded" in found["unexamined"][0]["reason"]


def test_code_moved_into_tests_is_reported_as_moved_not_as_fixed(tmp_path):
    repo, out, _ = _on_copy(tmp_path)
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "payments.py").rename(repo / "tests" / "payments.py")
    _rerun(out)

    _, _, found = history.compare(out)
    assert "MD5" in {c["algorithm"] for c in found["resolved"]}
    assert {c["reason"] for c in found["resolved"]} == {"moved to test or example code"}


MD5_TEST = "import hashlib\n\n\ndef test_md5():\n    hashlib.md5(b'x')\n"


def test_an_unscanned_target_is_not_resolved_by_test_code_elsewhere(tmp_path):
    # Test code on another target using the same algorithm must not turn a failed scan into a "move".
    r1, r2 = _copy_repo(tmp_path), tmp_path / "r2"
    (r2 / "tests").mkdir(parents=True)
    (r2 / "tests" / "test_md5.py").write_text(MD5_TEST)
    targets = [{"collector": "source_code", "target": str(r)} for r in (r1, r2)]
    _, _, out = run(tmp_path, [system(targets=targets)], scope_paths=(r1, r2))
    shutil.rmtree(r1)
    (r2 / "tests" / "test_md5_more.py").write_text(MD5_TEST)  # new test code with MD5, but not where r1's was
    _rerun(out)

    _, _, found = history.compare(out)
    assert found["resolved"] == []
    assert "MD5" in {c["algorithm"] for c in found["unexamined"]}


def test_a_fix_is_not_called_a_move_because_tests_already_used_the_algorithm(tmp_path):
    repo = _copy_repo(tmp_path)
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_md5.py").write_text(MD5_TEST)
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)}])],
                    scope_paths=(repo,))
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    _rerun(out)

    _, _, found = history.compare(out)
    assert [(c["algorithm"], c["reason"]) for c in found["resolved"]] == [("MD5", "no longer observed")]


def test_a_test_notebook_whose_code_moved_within_its_cell_does_not_turn_a_fix_into_a_move(tmp_path):
    """A notebook location carries its cell and line, "keys.ipynb:9 (cell 1, line 2)". Test code is compared by
    file, so an edit inside a test notebook is not test code newly using the algorithm, and the real fix still
    reads as no longer observed."""
    from test_findings import notebook

    repo = _copy_repo(tmp_path)
    (repo / "tests").mkdir(exist_ok=True)
    test_nb = repo / "tests" / "md5.ipynb"
    test_nb.write_text(notebook(("code", ["import hashlib\n", "hashlib.md5(b'x')\n"], [])))
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)}])],
                    scope_paths=(repo,))
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    test_nb.write_text(notebook(("code", ["import hashlib\n", "x = 1\n", "hashlib.md5(b'x')\n"], [])))
    _rerun(out)

    _, _, found = history.compare(out)
    assert [(c["algorithm"], c["reason"]) for c in found["resolved"]] == [("MD5", "no longer observed")]


def test_a_dependency_removed_from_a_socket_export_is_resolved(tmp_path):
    # The export was read cleanly both times, so a package gone from it is a real removal.
    out = socket_run(tmp_path)
    export = tmp_path / "repo" / "socket.ndjson"
    export.write_text("\n".join(line for line in SOCKET.splitlines() if "jsonwebtoken" not in line) + "\n")
    _rerun(out)

    _, _, found = history.compare(out)
    assert found["unexamined"] == []
    assert found["resolved"] and {c["reason"] for c in found["resolved"]} == {"no longer observed"}


def test_an_export_dropped_from_the_manifest_is_not_vouched_for_by_its_neighbour(tmp_path):
    # Another export in the same folder was read; that says nothing about the one no longer read.
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.ndjson").write_text("\n".join(line for line in SOCKET.splitlines() if "jsonwebtoken" not in line))
    (root / "b.ndjson").write_text("\n".join(line for line in SOCKET.splitlines() if "jsonwebtoken" in line))
    exports = [{"collector": "socket_report", "target": str(root / n)} for n in ("a.ndjson", "b.ndjson")]
    assets, _, out = run(tmp_path, [system(targets=exports)], scope_paths=[root])
    assert any(a["package"] and a["package"]["name"] == "jsonwebtoken" for a in assets.values())
    pipeline.collect(write_manifest(tmp_path, [system(targets=exports[:1])], [root]), out)
    pipeline.assess(out, today=TODAY)

    _, _, found = history.compare(out)
    assert not [c for c in found["resolved"] if c["algorithm"] in ("RSA", "ECDSA")]
    gone = [c for c in found["unexamined"] if c["algorithm"] in ("RSA", "ECDSA")]
    assert gone and all(str(root / "b.ndjson") in c["reason"] for c in gone)


def test_a_finding_from_two_collectors_needs_both_to_re_run(tmp_path):
    # One collector alone may not see what the other did, so its silence is not a fix.
    assets, _, _ = run(tmp_path, [system()])
    md5 = CryptoAsset(**next(a for a in assets.values() if a["algorithm"] == "MD5"))
    md5.discovery_methods = ["code_analyst", "source_code"]
    target = md5.occurrences[0].target
    source_only = [Coverage(collector="source_code", system=md5.system, target=target, ok=True)]
    both = source_only + [Coverage(collector="code_analyst", system=md5.system, target=target, ok=True)]

    found = history.changes([md5], [], source_only)
    assert found["resolved"] == []
    assert [c["reason"] for c in found["unexamined"]] == ["not re-examined (code_analyst did not re-run cleanly)"]
    assert [c["reason"] for c in history.changes([md5], [], both)["resolved"]] == ["no longer observed"]


def test_two_snapshots_in_the_same_second_keep_time_order(tmp_path):
    _, _, out = run(tmp_path, [system()])
    first = history.runs(out)[0]
    record = json.loads((out / "run.json").read_text())
    (out / HISTORY / ".partial-20200101T000000Z").mkdir()  # left by an interrupted run
    for n in (2, 3):
        (out / "run.json").write_text(json.dumps({**record, "probe": n}))  # differs, same second
        history.snapshot(out)
    assert [p.name for p in history.runs(out)] == [first.name, f"{first.name}-002", f"{first.name}-003"]
    assert json.loads((history.runs(out)[-1] / "run.json").read_text())["probe"] == 3
    assert not list((out / HISTORY).glob(".partial-*"))


def test_the_report_and_run_record_name_the_snapshot_compared_against(tmp_path):
    # Two assessments on one day are told apart only by the snapshot id, so a signed report must carry it.
    repo, out, _ = _on_copy(tmp_path)
    first = history.runs(out)[0].name
    code = repo / "payments.py"
    code.write_text(code.read_text().replace("hashlib.md5(payload)", "hashlib.sha256(payload)"))
    _rerun(out)

    assert json.loads((out / "run.json").read_text())["baseline"] == first
    assert f"`history/{first}`" in (out / "report.md").read_text()
    assert json.loads((history.runs(out)[-1] / "run.json").read_text())["baseline"] == first


def test_diff_refuses_a_from_that_is_not_earlier_than_to(tmp_path):
    # Swapped arguments would silently report every fix as a regression.
    repo, out, _ = _on_copy(tmp_path)
    (repo / "payments.py").unlink()
    _rerun(out)
    older, newer = (p.name for p in history.runs(out))
    assert history.compare(out, older, newer)[2]["resolved"]
    for frm, to in ((newer, older), (newer, newer)):
        with pytest.raises(ValueError, match="earlier"):
            history.compare(out, frm, to)


def test_stray_and_incomplete_history_entries_do_not_break_an_assessment(tmp_path):
    _, _, out = run(tmp_path, [system()])
    (out / HISTORY / "notes").mkdir()
    (out / HISTORY / "99991231T235959Z").mkdir()  # sorts last: an interrupted copy from an older version
    (out / HISTORY / "99991231T235959Z" / "run.json").write_text("{}")
    with pytest.warns(UserWarning, match="incomplete snapshot"):
        pipeline.assess(out, today=TODAY)
        assert len(history.runs(out)) == 1
    assert not list((out / HISTORY).glob(".partial-*"))


def test_an_unreadable_snapshot_stops_the_assessment_before_the_report_is_rewritten(tmp_path):
    _, _, out = run(tmp_path, [system()])
    report = (out / "report.md").read_text()
    (history.runs(out)[0] / "inventory.json").write_text("[{")
    with pytest.raises(ValueError, match="repair or remove"):
        pipeline.assess(out, today=TODAY)
    assert (out / "report.md").read_text() == report
