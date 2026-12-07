"""`--fail-on` turns an assessment into a build gate, and `--sarif` puts its findings in code scanning.

A gate is only trusted if it is exact. If it fails on what people have already settled (a risk someone
accepted, a match a `describes-crypto` marker says is documentation), teams switch it off. If it passes on
an open finding at the threshold, it lets the very change it exists to stop reach main. And a pipeline must
tell "the gate failed" apart from "the scan failed", so the two exit with different statuses. The SARIF file
is only useful if code scanning accepts it, so it is checked against the published 2.1.0 schema, vendored so
the test needs no network.
"""

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft4Validator, FormatChecker
from test_dependencies import socket_run

from helpers import TODAY, run, system
from qsentinel import pipeline, review
from qsentinel.cli import GATE_EXIT, UNSCANNED_EXIT
from qsentinel.engine.scoring import blocking
from qsentinel.models import (
    Confidence,
    Coverage,
    CryptoAsset,
    FindingKind,
    LocationKind,
    Occurrence,
    Priority,
    Review,
    Usage,
)
from qsentinel.report.sarif import to_sarif

SCHEMA = Path(__file__).parent / "data" / "sarif" / "sarif-schema-2.1.0.json"
GENUINE = "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
IMPORT = "from cryptography.hazmat.primitives.asymmetric import rsa\n"
# Built here so this file's own text never reads as a marker when qsentinel scans itself.
MARKER = "  # qsentinel: describes-crypto" + " example in the docs\n"


def _cli(*argv, cwd=None):
    return subprocess.run([sys.executable, "-m", "qsentinel.cli", *map(str, argv)],
                          capture_output=True, text=True, cwd=cwd)


def _engagement(tmp_path, files):
    repo = tmp_path / "repo"
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    _, _, out = run(tmp_path / "e", [system(targets=[{"collector": "source_code", "target": str(repo)}])],
                    scope_paths=(repo,))
    return out


def _gate(out, threshold):
    return _cli("assess", out, "--fail-on", threshold)


# --- The threshold ---

def test_the_build_fails_at_the_threshold_and_passes_when_every_finding_is_below_it(tmp_path):
    """Test code is capped at low priority. The gate must fail at low, where the finding sits, and pass at
    medium, just above it: off by one in either direction either blocks every build or none."""
    out = _engagement(tmp_path, {"tests/test_keys.py": IMPORT + GENUINE})
    found = json.loads((out / "inventory.json").read_text())
    assert [(a["priority"], a["non_production"]) for a in found if a["risk_score"] > 0] == [("low", True)]

    failed = _gate(out, "low")
    assert failed.returncode == GATE_EXIT, failed.stderr
    assert "tests/test_keys.py:2" in failed.stderr and "1 finding(s)" in failed.stderr  # says what to fix
    passed = _gate(out, "medium")
    assert passed.returncode == 0, passed.stderr
    assert "no open finding at or above it" in passed.stdout


def test_a_finding_above_the_threshold_fails_it_too(tmp_path):
    """At or above: a critical finding fails a gate set at medium."""
    out = _engagement(tmp_path, {"app.py": IMPORT + GENUINE})
    rsa = next(a for a in json.loads((out / "inventory.json").read_text()) if a["risk_score"] > 0)
    assert rsa["priority"] in ("critical", "high")
    assert _gate(out, "medium").returncode == GATE_EXIT
    assert _gate(out, rsa["priority"]).returncode == GATE_EXIT


# --- What people have settled does not fail it ---

def test_a_match_a_marker_says_describes_crypto_does_not_fail_it(tmp_path):
    """The same line, unmarked, fails the gate: so it passes because of the marker, not by chance."""
    unmarked = _engagement(tmp_path / "unmarked", {"app.py": IMPORT + GENUINE})
    assert _gate(unmarked, "low").returncode == GATE_EXIT

    marked = _engagement(tmp_path / "marked", {"app.py": IMPORT + GENUINE.rstrip("\n") + MARKER})
    result = _gate(marked, "low")
    assert result.returncode == 0, result.stderr
    coverage = json.loads((marked / "coverage.json").read_text())
    assert any(c["suppressed"] for c in coverage)  # still recorded, just not a finding


def test_an_accepted_risk_does_not_fail_it_but_the_rest_still_do(tmp_path):
    """Accepting one finding must not wave the others through: the gate fails until every finding at the
    threshold is accepted, then passes."""
    out = _engagement(tmp_path, {"app.py": IMPORT + GENUINE, "tests/test_keys.py": IMPORT + GENUINE})
    found = [a for a in json.loads((out / "inventory.json").read_text()) if a["risk_score"] > 0]
    shipped = next(a for a in found if not a["non_production"])
    review.accept(out, shipped["id"], by="Asha Rao", reason="replaced by ML-KEM in the next release")
    pipeline.assess(out, today=TODAY)

    assert _gate(out, "high").returncode == 0  # the only finding at high is accepted
    still = _gate(out, "low")
    assert still.returncode == GATE_EXIT  # the test-code finding is not accepted
    assert "tests/test_keys.py:2" in still.stderr and "app.py" not in still.stderr


def _asset(id, priority=Priority.HIGH, risk=70.0, **extra):
    return CryptoAsset(id=id, system="s", algorithm="RSA", usage=Usage.SIGNATURE, confidence=Confidence.HIGH,
                       discovery_methods=["source_code"], locations=["a.py:1"], evidence=[], observation_count=1,
                       risk_score=risk, priority=priority, **extra)


def test_only_a_persons_ruling_settles_a_finding_for_the_gate():
    """An agent's false-positive verdict is advice: the finding fails the build until a person rules. Otherwise a
    model could switch the gate off for a real finding."""
    agent_says = _asset("a", review=Review.FALSE_POSITIVE)
    person_dismissed = _asset("b", review=Review.FALSE_POSITIVE, decided_by="Asha Rao")
    person_accepted = _asset("c", review=Review.ACCEPTED, decided_by="Asha Rao")
    unattributed_accept = _asset("d", review=Review.ACCEPTED)
    harmless = _asset("e", risk=0.0)  # a resistant algorithm: inventory, not risk
    assert [a.id for a in blocking([agent_says, person_dismissed, person_accepted, unattributed_accept, harmless],
                                   Priority.LOW)] == ["a", "d"]


def test_the_threshold_is_read_in_any_case(tmp_path):
    out = _engagement(tmp_path, {"tests/test_keys.py": IMPORT + GENUINE})
    assert _gate(out, "LOW").returncode == GATE_EXIT and _gate(out, "Medium").returncode == 0


def test_the_failure_names_where_the_finding_is_open_not_where_it_was_accepted(tmp_path):
    """An acceptance lapses when the finding turns up in a new file. Pointing at the accepted file would send
    someone to the place a person already settled."""
    out = _engagement(tmp_path, {"app.py": IMPORT + GENUINE})
    rsa = next(a for a in json.loads((out / "inventory.json").read_text()) if a["risk_score"] > 0)
    review.accept(out, rsa["id"], by="Asha Rao", reason="replaced by ML-KEM in the next release")
    (tmp_path / "repo" / "billing.py").write_text(IMPORT + GENUINE)  # same finding, a new file
    pipeline.collect(tmp_path / "e" / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)

    result = _gate(out, "low")
    assert result.returncode == GATE_EXIT
    listed = result.stderr.split("fail-on")[0]
    assert "billing.py" in listed and "app.py" not in listed


# --- What was not scanned cannot pass ---

def _with_missing_target(tmp_path, files):
    repo, gone = tmp_path / "repo", tmp_path / "gone"
    for name, text in files.items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    targets = [{"collector": "source_code", "target": str(t)} for t in (repo, gone)]
    _, coverage, out = run(tmp_path / "e", [system(targets=targets)], scope_paths=(repo, gone))
    assert [c.ok for c in coverage if c.target == str(gone)] == [False]
    return out, gone


def test_a_target_that_was_not_scanned_fails_the_gate_with_its_own_status(tmp_path):
    """A repository that could not be read has no findings, and an empty result must not read as clean."""
    out, gone = _with_missing_target(tmp_path, {"README.md": "nothing to see\n"})
    result = _gate(out, "low")
    assert result.returncode == UNSCANNED_EXIT, result.stderr
    assert f"NOT SCANNED payments / source_code / {gone}" in result.stderr
    assert UNSCANNED_EXIT not in (0, 1, 2, GATE_EXIT)


def test_an_open_finding_still_reports_the_gate_status_when_a_target_was_not_scanned(tmp_path):
    out, gone = _with_missing_target(tmp_path, {"app.py": IMPORT + GENUINE})
    result = _gate(out, "low")
    assert result.returncode == GATE_EXIT
    assert str(gone) in result.stderr  # the gap is still named


def test_no_target_scanned_at_all_fails_the_gate(tmp_path):
    out = _engagement(tmp_path, {"README.md": "nothing to see\n"})
    assert _gate(out, "low").returncode == 0
    (out / "coverage.json").write_text("[]")
    result = _gate(out, "low")
    assert result.returncode == UNSCANNED_EXIT and "no target was scanned" in result.stderr


# --- Errors and the gate exit differently ---

def test_an_error_exits_1_not_the_gate_status(tmp_path):
    """A scan that could not run says nothing about findings: CI must not read it as "findings found", nor
    treat a gate failure as a broken tool."""
    out = _engagement(tmp_path, {"app.py": IMPORT + GENUINE})
    assert _gate(out, "low").returncode == GATE_EXIT  # findings that would fail the gate...
    result = _cli("assess", out, "--fail-on", "low", "--sarif", tmp_path / "no-such-dir" / "q.sarif")
    assert result.returncode == 1 and result.stderr.startswith("error: no directory")  # ...but the run failed
    assert GATE_EXIT not in (1, 2)
    assert _cli("assess", out, "--fail-on", "severe").returncode == 2  # argparse: not a priority


# --- SARIF ---

@pytest.fixture(scope="module")
def sarif_validator():
    # FormatChecker checks a format only where its library is installed (none for "uri" here): the URI tests
    # below also check the characters themselves.
    return Draft4Validator(json.loads(SCHEMA.read_text(encoding="utf-8")), format_checker=FormatChecker())


def test_the_sarif_validates_and_places_each_finding_on_its_line(tmp_path, sarif_validator):
    out = _engagement(tmp_path, {"app.py": IMPORT + GENUINE, "tests/test_keys.py": IMPORT + GENUINE})
    sarif_file = tmp_path / "qsentinel.sarif"
    # Run from the checkout, as CI does: code scanning resolves relative paths against it.
    result = _cli("assess", out, "--sarif", sarif_file, cwd=tmp_path / "repo")
    assert result.returncode == 0, result.stderr
    log = json.loads(sarif_file.read_text(encoding="utf-8"))
    errors = sorted(sarif_validator.iter_errors(log), key=str)
    assert not errors, errors[0]

    run_ = log["runs"][0]
    rules = run_["tool"]["driver"]["rules"]
    placed = {(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
               r["locations"][0]["physicalLocation"]["region"]["startLine"]): r for r in run_["results"]}
    assert set(placed) == {("app.py", 2), ("tests/test_keys.py", 2)}  # forward slashes on Windows too
    for r in placed.values():
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"] == "qsentinel/exposure/RSA"
    # Severity is the level code scanning sorts and filters by.
    assert placed[("app.py", 2)]["level"] == "error"  # high or critical
    assert placed[("tests/test_keys.py", 2)]["level"] == "note"  # test code, capped at low


def test_an_accepted_risk_is_in_the_sarif_as_suppressed_with_its_reason(tmp_path, sarif_validator):
    """Dropping it would make it look fixed; leaving it unmarked would reopen the alert a person settled."""
    out = _engagement(tmp_path, {"app.py": IMPORT + GENUINE})
    rsa = next(a for a in json.loads((out / "inventory.json").read_text()) if a["risk_score"] > 0)
    review.accept(out, rsa["id"], by="Asha Rao", reason="replaced by ML-KEM in the next release")
    pipeline.assess(out, today=TODAY)
    assets = [CryptoAsset(**a) for a in json.loads((out / "inventory.json").read_text())]
    log, _ = to_sarif(assets, tmp_path / "repo")
    assert not list(sarif_validator.iter_errors(log))
    [result] = log["runs"][0]["results"]
    [suppression] = result["suppressions"]
    assert suppression["status"] == "accepted" and "Asha Rao" in suppression["justification"]
    assert "ML-KEM" in suppression["justification"]


def _at(target, *locations, kind=LocationKind.FILE):
    return [Occurrence(target=str(target), location=loc, evidence="rsa", location_kind=kind) for loc in locations]


def _uris(log):
    return [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in log["runs"][0]["results"]]


def test_each_result_carries_its_level_rule_and_a_fingerprint_of_its_own(tmp_path, sarif_validator):
    """Code scanning sorts by level, groups by rule and tracks an alert across runs by its fingerprint: a wrong
    level hides a critical finding, a wrong rule index shows the wrong description, and two places sharing a
    fingerprint merge into one alert."""
    assets = [
        _asset("crit", Priority.CRITICAL, 95.0, occurrences=_at(tmp_path, "pay.py:3", "pay.py:40")),
        _asset("med", Priority.MEDIUM, 40.0, occurrences=_at(tmp_path, "auth.py:5")),
        _asset("md5", Priority.LOW, 10.0, occurrences=_at(tmp_path, "hash.py:1"), kind=FindingKind.DEFECT)
        .model_copy(update={"algorithm": "MD5"}),
        _asset("agent", Priority.HIGH, 70.0, occurrences=_at(tmp_path, "sig.py:9"), review=Review.FALSE_POSITIVE),
        _asset("zero", Priority.LOW, 0.0, occurrences=_at(tmp_path, "aes.py:2")),  # inventory, not an alert
    ]
    log, unplaced = to_sarif(assets, tmp_path)
    assert not list(sarif_validator.iter_errors(log)) and unplaced == 0
    run_ = log["runs"][0]
    rules = run_["tool"]["driver"]["rules"]
    by_place = {(r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                 r["locations"][0]["physicalLocation"]["region"]["startLine"]): r for r in run_["results"]}
    assert set(by_place) == {("pay.py", 3), ("pay.py", 40), ("auth.py", 5), ("hash.py", 1), ("sig.py", 9)}
    assert [by_place[p]["level"] for p in (("pay.py", 3), ("auth.py", 5), ("hash.py", 1))] == \
        ["error", "warning", "note"]
    assert sorted(r["id"] for r in rules) == ["qsentinel/defect/MD5", "qsentinel/exposure/RSA"]
    for r in run_["results"]:
        assert rules[r["ruleIndex"]]["id"] == r["ruleId"]
        assert "suppressions" not in r  # nothing here was accepted: an agent's verdict suppresses nothing
    prints = [r["partialFingerprints"]["qsentinelFinding/v1"] for r in run_["results"]]
    assert len(set(prints)) == len(prints) == 5
    assert by_place[("pay.py", 3)]["partialFingerprints"]["qsentinelFinding/v1"].startswith("crit:")


def test_a_finding_a_person_dismissed_is_not_an_open_alert(tmp_path, sarif_validator):
    """The gate ignores it; an `error` alert for it would contradict the build and the reviewer."""
    dismissed = _asset("d", occurrences=_at(tmp_path, "a.py:1"), review=Review.FALSE_POSITIVE, decided_by="Asha Rao")
    agent_only = _asset("g", occurrences=_at(tmp_path, "b.py:1"), review=Review.FALSE_POSITIVE)
    log, _ = to_sarif([dismissed, agent_only], tmp_path)
    assert not list(sarif_validator.iter_errors(log))
    assert [(r["properties"]["finding_id"], "suppressions" in r) for r in log["runs"][0]["results"]] == [("g", False)]


def test_paths_with_spaces_and_reserved_characters_become_valid_uris(tmp_path, sarif_validator):
    """A path with a space must not be cut at it, and `#` or `%` in a URI would name a different file."""
    a = _asset("p", occurrences=_at(tmp_path, "my docs/x.py:2", "docs/C#/100%.py:4", "certs/a b.pem:7 (certificate key)"))
    log, unplaced = to_sarif([a], tmp_path)
    assert not list(sarif_validator.iter_errors(log)) and unplaced == 0
    assert _uris(log) == ["my%20docs/x.py", "docs/C%23/100%25.py", "certs/a%20b.pem"]
    lines = [r["locations"][0]["physicalLocation"]["region"]["startLine"] for r in log["runs"][0]["results"]]
    assert lines == [2, 4, 7]
    for uri in _uris(log):  # RFC 3986: only unreserved, reserved and valid percent-escapes
        assert re.fullmatch(r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:@/]|%[0-9A-F]{2})+", uri), uri


def test_a_place_with_no_file_and_line_is_counted_not_silently_dropped(tmp_path, sarif_validator):
    """Code scanning needs a file and line, so a place seen only on the network cannot be an alert. The
    command says how many were left out, so nobody reads a short SARIF file as the whole picture."""
    network = _asset("n", occurrences=_at("api.example.com:443", "api.example.com:443", kind=LocationKind.NETWORK))
    in_file = _asset("f", occurrences=_at(tmp_path, "a.py:7", "notes.txt"))  # the second has no line
    log, unplaced = to_sarif([network, in_file], tmp_path)
    assert not list(sarif_validator.iter_errors(log))
    assert unplaced == 2
    assert [r["properties"]["finding_id"] for r in log["runs"][0]["results"]] == ["f"]
    assert log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 7


def test_a_file_outside_the_checkout_is_left_out_not_published_as_a_local_path(tmp_path, sarif_validator):
    """An absolute path would publish the scanning machine's layout to code scanning, and point at no file
    in the repository."""
    a = _asset("x", occurrences=_at(tmp_path / "other", "b.py:3"))
    log, unplaced = to_sarif([a], tmp_path / "checkout")
    assert not list(sarif_validator.iter_errors(log))
    assert (unplaced, log["runs"][0]["results"]) == (1, [])
    assert str(tmp_path) not in json.dumps(log)


def test_a_windows_target_is_never_written_with_backslashes_on_any_os(tmp_path, sarif_validator, monkeypatch):
    """An engagement collected on Windows may be assessed anywhere. On a POSIX host `C:\\work\\repo` is a legal
    file name, and must not be taken for a folder under the checkout."""
    monkeypatch.chdir(tmp_path)  # where a POSIX host would resolve the name, so it would land in the checkout
    a = _asset("w", occurrences=_at("C:\\work\\repo", "src/pay/keys.py:12"))
    log, unplaced = to_sarif([a], tmp_path)
    assert not list(sarif_validator.iter_errors(log))
    assert (unplaced, log["runs"][0]["results"]) == (1, [])
    assert "\\" not in json.dumps(log)


def test_a_file_targets_locations_are_resolved_beside_it(tmp_path, sarif_validator):
    """A Socket export's locations name the lockfiles beside it. Whether a target is a file is recorded at collect
    time; guessing from its name would put them under the export itself."""
    export = tmp_path / "socket-alerts.txt"
    a = _asset("s", occurrences=_at(export, "package-lock.json:3"))
    coverage = [Coverage(collector="socket_report", system="s", target=str(export), ok=True, target_is_file=True)]
    log, _ = to_sarif([a], tmp_path, coverage)
    assert not list(sarif_validator.iter_errors(log))
    assert _uris(log) == ["package-lock.json"]


def test_the_command_resolves_a_file_targets_locations_beside_it(tmp_path, sarif_validator):
    """End to end: the command hands the recorded coverage over, for an export whose name gives no hint."""
    out = socket_run(tmp_path, "socket-export.txt")
    sarif_file = tmp_path / "q.sarif"
    result = _cli("assess", out, "--sarif", sarif_file, cwd=tmp_path / "repo")
    assert result.returncode == 0, result.stderr
    log = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert not list(sarif_validator.iter_errors(log))
    assert _uris(log) and set(_uris(log)) == {"package-lock.json"}


def test_a_bad_sarif_path_is_refused_before_assessing(tmp_path):
    """Found after a long assessment, a typo in the path would waste it; and nothing is half written."""
    out = _engagement(tmp_path, {"app.py": IMPORT + GENUINE})
    (out / "report.md").unlink()
    result = _cli("assess", out, "--sarif", tmp_path / "no-such-dir" / "q.sarif")
    assert result.returncode == 1 and "no directory" in result.stderr
    assert not (out / "report.md").exists()


def test_the_sarif_path_may_not_overwrite_the_engagement(tmp_path):
    out = _engagement(tmp_path, {"app.py": IMPORT + GENUINE})
    before = (out / "inventory.json").read_text()
    result = _cli("assess", out, "--sarif", out / "inventory.json")
    assert result.returncode == 1 and "engagement's own files" in result.stderr
    assert (out / "inventory.json").read_text() == before
