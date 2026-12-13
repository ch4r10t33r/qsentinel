"""Readiness is judged on risk-bearing findings only (issue #86).

Resistant and post-quantum findings always score 0. Averaged in, every AES call site or SHA-256 lockfile a wider
scan finds pulled readiness up with no migration done: the example engagement read 35, its risk-bearing findings
alone 10, and the same engagement plus 200 AES findings 87. Readiness must measure the quantum-vulnerable estate,
not the size of the scan, so inventory is counted beside it instead.
"""

import json
import re
import socket
from pathlib import Path

import pytest

from helpers import TODAY, run, system
from qsentinel import history, pipeline
from qsentinel.cli import main
from qsentinel.engine.scoring import SCORING_VERSION, inventory_counts, readiness_score, score
from qsentinel.history import HISTORY
from qsentinel.knowledge import load_profile
from qsentinel.manifest import Manifest
from qsentinel.models import Confidence, CryptoAsset, Exposure, Usage
from qsentinel.report import dashboard

ROOT = Path(__file__).parent.parent
DEFAULT, CNSA = load_profile("default"), load_profile("default").model_copy(update={"cnsa_alignment": True})


def manifest():
    return Manifest.model_validate({"client_id": "t", "authorized_by": "t", "scope": {}, "systems": [
        {"name": "core", "criticality": 5, "confidentiality_years": 15},
        {"name": "wiki", "criticality": 1, "confidentiality_years": 1}]})


def finding(n, system, algorithm, exposure, usage=Usage.KEY_EXCHANGE):
    return CryptoAsset(id=f"{system}-{algorithm}-{n}", system=system, algorithm=algorithm, usage=usage,
                       exposure=exposure, confidence=Confidence.HIGH, discovery_methods=["source_code"],
                       locations=[f"app.py:{n}"], evidence=[algorithm], observation_count=1)


def risky():
    return [finding(1, "core", "RSA", Exposure.VULNERABLE), finding(2, "wiki", "ECDSA", Exposure.VULNERABLE,
                                                                     Usage.SIGNATURE),
            finding(3, "core", "MD5", Exposure.CLASSICALLY_WEAK, Usage.HASH)]


def inventory(count, system="core"):
    """Sound cryptography: AES-256 and SHA-256, alternately."""
    return [finding(100 + i, system, "AES-256", Exposure.RESISTANT, Usage.ENCRYPTION) if i % 2 else
            finding(100 + i, system, "SHA-256", Exposure.RESISTANT, Usage.HASH) for i in range(count)]


def readiness(assets, profile=DEFAULT):
    score(assets, manifest(), profile, TODAY)
    return readiness_score(assets, manifest(), profile)


def test_two_hundred_aes_and_sha256_findings_leave_readiness_unchanged():
    """Scanning more repositories full of AES must not read as migrating. The base case scores well below 100,
    so a dilution of any size would show."""
    before = readiness(risky())
    assert before is not None and before < 50
    assert readiness(risky() + inventory(200)) == before
    assert readiness(risky() + inventory(200, "wiki")) == before  # wherever it sits
    post_quantum = [finding(500 + i, "core", "ML-KEM-768", Exposure.POST_QUANTUM) for i in range(20)]
    assert readiness(risky() + post_quantum) == before


def test_readiness_is_the_criticality_weighted_average_over_risk_bearing_findings_alone():
    assets = risky() + inventory(10)
    got = readiness(assets)
    bearing = [a for a in assets if a.risk_score > 0]
    weight = {"core": 5, "wiki": 1}
    assert len(bearing) == 3
    assert got == round(100 - sum(weight[a.system] * a.risk_score for a in bearing)
                        / sum(weight[a.system] for a in bearing))


def test_with_findings_but_none_risk_bearing_readiness_is_100_and_with_none_at_all_it_is_not_applicable():
    """Only sound cryptography found: nothing found carries quantum risk, which is what 100 means. No findings
    at all: nothing to judge, so n/a (None), as before. Neither divides by zero."""
    assert readiness(inventory(5)) == 100
    assert readiness([]) is None


def test_reduced_margin_is_risk_only_where_the_profile_requires_cnsa():
    """Risk-bearing follows the active profile: AES-128 is inventory under the default profile and risk under
    CNSA 2.0, where it must move readiness."""
    aes128 = [finding(900, "core", "AES-128", Exposure.REDUCED_MARGIN, Usage.ENCRYPTION)]
    assert readiness(risky() + aes128) == readiness(risky())
    assert readiness(risky() + aes128, CNSA) != readiness(risky(), CNSA)
    assert inventory_counts(risky() + aes128, DEFAULT) == {"reduced_margin": 1}
    assert inventory_counts(risky() + aes128, CNSA) == {}


def test_inventory_is_counted_by_exposure_and_ruled_or_test_findings_are_not_counted():
    test_code = finding(950, "core", "AES-256", Exposure.RESISTANT, Usage.ENCRYPTION)
    test_code.non_production = True
    pq = finding(951, "core", "ML-KEM-768", Exposure.POST_QUANTUM)
    assert inventory_counts(risky() + inventory(4) + [pq, test_code], DEFAULT) == {"post_quantum": 1, "resistant": 4}


def test_the_example_engagement_reads_10_with_its_inventory_counted_apart(tmp_path, monkeypatch):
    """The figure the pull request states. Offline, under scoring version 1, the same findings read 23; with the
    live probe of example.com, whose TLS adds 11 AES and ChaCha20 findings and one hybrid key exchange, they read
    35. Version 2 reads 10 either way: the probe adds inventory, not risk."""
    monkeypatch.chdir(ROOT)  # the example engagement names its paths relative to the repository
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("no network")))
    out = tmp_path / "out"
    pipeline.collect(Path("examples/engagement.yaml"), out)
    pipeline.assess(out, today=TODAY)
    recorded = json.loads((out / "run.json").read_text())
    assert recorded["readiness_score"] == 10
    assert recorded["scoring_version"] == SCORING_VERSION == 2
    assert recorded["inventory_no_quantum_risk"] == {"post_quantum": 1, "reduced_margin": 1}
    report = (out / "report.md").read_text()
    assert "**Readiness score: 10/100**" in report
    assert "2 finding(s) carrying no quantum risk under this profile (1 post-quantum, 1 reduced-margin)" in report
    tile = dashboard.render(out).split("Inventory, no quantum risk</span><b>")[1]
    assert tile.startswith("2</b>")


def _as_version_1(snapshot):
    """Rewrites a recorded run.json as an assessment from before scoring versions were kept."""
    record = json.loads((snapshot / "run.json").read_text())
    del record["scoring_version"]
    (snapshot / "run.json").write_text(json.dumps(record))


def test_history_flags_readiness_scored_under_another_version_as_not_comparable(tmp_path, capsys, monkeypatch):
    _, _, out = run(tmp_path, [system()])
    _as_version_1(history.runs(out)[0])
    pipeline.assess(out, today=TODAY)  # differs from the old snapshot only in how readiness was scored
    assert len(history.runs(out)) == 2

    report = (out / "report.md").read_text().split("## Changes since")[1].split("\n## ")[0]
    assert "Readiness scores are not comparable" in report and "scoring version 1" in report
    assert "not comparable" in history.readiness_note(out)

    monkeypatch.setattr("sys.argv", ["qsentinel", "diff", str(out)])
    main()
    assert "note: Readiness scores are not comparable" in capsys.readouterr().out
    monkeypatch.setattr("sys.argv", ["qsentinel", "diff", str(out), "--json"])
    main()
    assert "scoring version 1" in json.loads(capsys.readouterr().out)["readiness_note"]

    html = dashboard.render(out)
    assert "<b>Not comparable.</b>" in html
    path = re.search(r'<path d="([^"]*)" fill="none"', html.split("<h2>Readiness score</h2>")[1]).group(1)
    assert path.count("M") == 2 and "L" not in path  # no line drawn across the change of method


@pytest.mark.parametrize("version", [1, SCORING_VERSION])
def test_assessments_scored_the_same_way_carry_no_note(tmp_path, version):
    _, _, out = run(tmp_path, [system()])
    first = history.runs(out)[0]
    if version == 1:
        _as_version_1(first)
    second = out / HISTORY / "20991231T000000Z"
    second.mkdir()
    for name in ("inventory.json", "run.json", "coverage.json"):
        (second / name).write_text((first / name).read_text())
    assert history.readiness_note(out) == ""
    assert "Not comparable" not in dashboard.render(out)
