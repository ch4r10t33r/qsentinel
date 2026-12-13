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
import yaml
from test_reviewers import engagement  # noqa: F401 - a fixture ready uses
from test_signoff_integrity import ready, refused  # noqa: F401 - ready is a fixture

from helpers import TODAY, run, system
from qsentinel import history, pipeline
from qsentinel.cli import main
from qsentinel.engine import scoring
from qsentinel.engine.scoring import SCORING_VERSION, inventory_counts, readiness_score, score
from qsentinel.history import HISTORY
from qsentinel.knowledge import load_profile
from qsentinel.manifest import Manifest, load_manifest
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


def aes128(count, system="core"):
    return [finding(900 + i, system, "AES-128", Exposure.REDUCED_MARGIN, Usage.ENCRYPTION) for i in range(count)]


def test_two_hundred_low_risk_findings_of_one_use_move_readiness_no_more_than_one():
    """Under CNSA 2.0, AES-128 carries a little risk. Averaged per finding, 200 of them took the base case from 28
    to 79: the same inflation as inventory, one step removed. A use (system, algorithm, usage) is one entry,
    however many places it is seen."""
    assert readiness(risky() + aes128(200), CNSA) == readiness(risky() + aes128(1), CNSA)


def test_a_new_low_risk_use_lowers_readiness_by_its_weighted_risk():
    """Under scoring version 2, an average, a use below the average risk raised readiness: the first AES-128
    use under CNSA took this case from 28 to 44 (issue #123). Now it can only lower it: it ranks last, so it
    takes off its risk times the next weight while the uses above it keep theirs, and it adds to the total."""
    base, added = risky(), aes128(1)
    score(base + added, manifest(), CNSA, TODAY)
    mean = sum(a.risk_score for a in base) / len(base)
    assert 0 < added[0].risk_score < mean
    worst_first, r = sorted((a.risk_score for a in base), reverse=True), added[0].risk_score
    head = 100 - sum(x / 2 ** (i + 1) for i, x in enumerate(worst_first))
    before = head * 2000 / (2000 + sum(worst_first))
    after = (head - r / 2 ** (len(base) + 1)) * 2000 / (2000 + sum(worst_first) + r)
    assert (readiness(risky(), CNSA), readiness(risky() + aes128(1), CNSA)) == (round(before), round(after))
    assert readiness(risky() + aes128(1), CNSA) < readiness(risky(), CNSA)


def test_splitting_or_merging_the_findings_of_one_use_does_not_move_readiness():
    """Averaged per finding, one RSA finding reported as 10 (one per call site) took readiness from 7 to 1."""
    one = [finding(1, "core", "RSA", Exposure.VULNERABLE), finding(3, "core", "MD5", Exposure.CLASSICALLY_WEAK,
                                                                     Usage.HASH)]
    split = [finding(1000 + i, "core", "RSA", Exposure.VULNERABLE) for i in range(10)] + one[1:]
    assert readiness(split) == readiness(one) < 50
    assert readiness(split[9:]) == readiness(split[:1] + split[10:]) == readiness(one)  # 9 of 10 fixed: still there


def test_a_use_is_scored_at_its_worst_finding():
    """Fixing the weakest instance of a use is not progress while a worse one remains."""
    m = manifest()
    worst, mild = finding(1, "core", "RSA", Exposure.VULNERABLE), finding(2, "core", "RSA", Exposure.VULNERABLE)
    worst.risk_score, mild.risk_score = 90.0, 30.0
    assert readiness_score([worst, mild], m, DEFAULT) == readiness_score([worst], m, DEFAULT) == 53  # (100 - 90/2) x 2000/2090


def test_readiness_is_the_worst_first_sum_over_risk_bearing_findings_alone():
    """(100 - (r1/2 + r2/4 + r3/8)) x 2000 / (2000 + r1 + r2 + r3), worst first (scoring version 3, issue #123);
    the inventory adds nothing to either part."""
    assets = risky() + inventory(10)
    got = readiness(assets)
    bearing = sorted((a.risk_score for a in assets if a.risk_score > 0), reverse=True)
    assert len(bearing) == 3
    assert got == round((100 - bearing[0] / 2 - bearing[1] / 4 - bearing[2] / 8) * 2000 / (2000 + sum(bearing)))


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


def test_the_example_engagement_reads_2_with_its_inventory_counted_apart(tmp_path, monkeypatch):
    """Offline, under scoring version 1, the same findings read 23; with the live probe of example.com, whose TLS
    adds 12 findings with no quantum risk, they read 35. Version 2 read 11 offline and 10 with the probe, which also
    finds real risk (the certificates' signatures and its classical key exchange): the inventory it adds does not
    move the score. Version 3 (issue #123) reads 2 offline: its worst uses are near 100, and the average no longer
    lifts it with its milder ones."""
    monkeypatch.chdir(ROOT)  # the example engagement names its paths relative to the repository
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("no network")))
    out = tmp_path / "out"
    pipeline.collect(Path("examples/engagement.yaml"), out)
    pipeline.assess(out, today=TODAY)
    recorded = json.loads((out / "run.json").read_text())
    assert recorded["readiness_score"] == 2
    assert recorded["scoring_version"] == SCORING_VERSION == 3
    assert recorded["inventory_no_quantum_risk"] == {"post_quantum": 1, "reduced_margin": 1}
    report = (out / "report.md").read_text()
    assert "**Readiness score: 2/100** (100 minus half the risk of the worst" in report
    assert "2 finding(s) carrying no quantum risk under this profile (1 post-quantum, 1 reduced-margin)" in report
    tile = dashboard.render(out).split("Inventory, no quantum risk</span><b>")[1]
    assert tile.startswith("2</b>")


def test_assess_judges_readiness_under_the_engagements_own_profile(tmp_path):
    """The example's AES is reduced margin: inventory under the built-in profiles, none of which requires CNSA
    2.0, and risk under a client profile that does. The pipeline must judge it under the manifest's profile."""
    profile = yaml.safe_load((ROOT / "src/qsentinel/knowledge/profiles/financial_services.yaml").read_text())
    path = tmp_path / "cnsa.yaml"
    path.write_text(yaml.safe_dump(profile | {"name": "cnsa", "cnsa_alignment": True}))
    found, _, out = run(tmp_path / "cnsa", [system()], profile=str(path))
    assert any(a["exposure"] == "reduced_margin" and a["risk_score"] > 0 for a in found.values())
    recorded = json.loads((out / "run.json").read_text())
    assert "reduced_margin" not in recorded["inventory_no_quantum_risk"]
    _, _, default_out = run(tmp_path / "default", [system()])
    as_default = json.loads((default_out / "run.json").read_text())
    assert as_default["inventory_no_quantum_risk"]["reduced_margin"] >= 1
    assert recorded["readiness_score"] != as_default["readiness_score"]
    assets = [CryptoAsset(**a) for a in json.loads((out / "inventory.json").read_text())]
    assert recorded["readiness_score"] == readiness_score(assets, load_manifest(out / "manifest.yaml"),
                                                          load_profile(str(path)))


def test_a_readiness_of_100_with_coverage_gaps_says_it_is_not_proof(tmp_path):
    """Only sound cryptography found, but a target could not be scanned: 100 must not read as all clear."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text("import hashlib\n\ndef digest(b):\n    return hashlib.sha256(b).hexdigest()\n")
    found, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)},
                                                   {"collector": "source_code", "target": str(tmp_path / "gone")}])],
                        scope_paths=(repo, tmp_path / "gone"))
    assert [a["exposure"] for a in found.values()] == ["resistant"]
    report = (out / "report.md").read_text()
    line = next(x for x in report.splitlines() if "Readiness score:" in x)
    assert "100/100" in line and "1 target(s) could not be scanned" in line and "not that nothing does" in line
    tile = dashboard.render(out).split("<span class=\"muted\">Readiness</span>")[1].split("</div>")[0]
    assert "1 target(s) could not be scanned" in tile


def test_full_marks_caveat_only_for_100_with_a_gap():
    from qsentinel.report.markdown import full_marks_caveat
    assert full_marks_caveat(100, 0, 0) == full_marks_caveat(99, 3, 2) == full_marks_caveat(None, 1, 0) == ""
    assert "2 area(s) were not examined" in full_marks_caveat(100, 0, 2)


def test_signoff_refuses_an_assessment_scored_under_another_version_and_says_why(ready):  # noqa: F811
    """A v0.5.1 assessment not yet signed off must be refused with the reason, not as a report that differs
    from its inputs. Without the check, an assessment whose report happens to render the same is signed off
    under a score its run.json says was computed another way."""
    out, me = ready
    record = json.loads((out / "run.json").read_text())
    del record["scoring_version"]
    (out / "run.json").write_text(json.dumps(record))
    refused(out, me, r"scored under readiness scoring version 1.*re-run `assess` with this qsentinel")


def test_the_note_names_only_the_changes_between_the_two_versions(monkeypatch):
    v1, v2, v3 = {}, {"scoring_version": 2}, {"scoring_version": 3}
    monkeypatch.setattr(scoring, "SCORING_CHANGES", scoring.SCORING_CHANGES | {3: "something else changed"})
    monkeypatch.setattr(history, "SCORING_CHANGES", scoring.SCORING_CHANGES)
    assert "no longer raise readiness" in history.incomparable_note(v1, v2)
    later = history.incomparable_note(v2, v3)
    assert "something else changed" in later and "no longer raise readiness" not in later
    assert "version 3" in history.incomparable_note(v3, v2)  # whichever is earlier
    assert history.incomparable_note(v2, v2) == ""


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
    assert "no longer raise readiness" in report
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
