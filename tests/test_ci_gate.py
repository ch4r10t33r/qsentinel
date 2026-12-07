"""`--fail-on` turns an assessment into a build gate, and `--sarif` puts its findings in code scanning.

A gate is only trusted if it is exact. If it fails on what people have already settled (a risk someone
accepted, a match a `describes-crypto` marker says is documentation), teams switch it off. If it passes on
an open finding at the threshold, it lets the very change it exists to stop reach main. And a pipeline must
tell "the gate failed" apart from "the scan failed", so the two exit with different statuses. The SARIF file
is only useful if code scanning accepts it, so it is checked against the published 2.1.0 schema, vendored so
the test needs no network.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft4Validator

from helpers import TODAY, run, system
from qsentinel import pipeline, review
from qsentinel.cli import GATE_EXIT
from qsentinel.engine.scoring import blocking
from qsentinel.models import Confidence, CryptoAsset, LocationKind, Occurrence, Priority, Review, Usage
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
    return Draft4Validator(json.loads(SCHEMA.read_text(encoding="utf-8")))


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


def test_a_finding_with_no_file_is_counted_not_silently_dropped(tmp_path, sarif_validator):
    """Code scanning needs a file and line, so a finding seen only on the network cannot be an alert. The
    command says how many were left out, so nobody reads a short SARIF file as the whole picture."""
    network = _asset("n", occurrences=[Occurrence(target="api.example.com:443", location="api.example.com:443",
                                                  evidence="TLSv1.3")])
    in_file = _asset("f", occurrences=[Occurrence(target=str(tmp_path), location="a.py:7", evidence="rsa",
                                                  location_kind=LocationKind.FILE)])
    log, unplaced = to_sarif([network, in_file], tmp_path)
    assert not list(sarif_validator.iter_errors(log))
    assert unplaced == 1
    assert [r["properties"]["finding_id"] for r in log["runs"][0]["results"]] == ["f"]
    assert log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"] == 7


def test_a_file_outside_the_checkout_gets_an_absolute_uri(tmp_path, sarif_validator):
    """A relative path is resolved against the checkout; one for a file elsewhere would point at the wrong file."""
    elsewhere = tmp_path / "other"
    a = _asset("x", occurrences=[Occurrence(target=str(elsewhere), location="b.py:3", evidence="rsa",
                                            location_kind=LocationKind.FILE)])
    log, _ = to_sarif([a], tmp_path / "checkout")
    assert not list(sarif_validator.iter_errors(log))
    uri = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri.startswith("file://") and uri == (elsewhere / "b.py").resolve().as_uri()


def test_a_windows_target_never_puts_a_backslash_in_a_uri_on_any_os(tmp_path, sarif_validator):
    """An engagement collected on Windows may be assessed anywhere. A URI with backslashes names no file code
    scanning can find, and on a POSIX host `C:\\work\\repo` is a legal file name that must not be mistaken for
    a folder under the checkout."""
    a = _asset("w", occurrences=[Occurrence(target="C:\\work\\repo", location="src/pay/keys.py:12", evidence="rsa",
                                            location_kind=LocationKind.FILE)])
    log, unplaced = to_sarif([a], tmp_path)
    assert not list(sarif_validator.iter_errors(log)) and unplaced == 0
    location = log["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "file:///C:/work/repo/src/pay/keys.py"
    assert location["region"]["startLine"] == 12


def test_the_sarif_path_may_not_overwrite_the_engagement(tmp_path):
    out = _engagement(tmp_path, {"app.py": IMPORT + GENUINE})
    before = (out / "inventory.json").read_text()
    result = _cli("assess", out, "--sarif", out / "inventory.json")
    assert result.returncode == 1 and "engagement's own files" in result.stderr
    assert (out / "inventory.json").read_text() == before
