"""An accepted risk is a person's decision that a real finding is tolerable, such as the SSH probe's own
one-off key exchange. It must never be confused with the two outcomes it sits between: a fix (it is still
there) or a false positive (it is real). So it never disappears from the report, never moves readiness,
creates no work, and no agent can set it."""

import json
import re
import subprocess
import sys

import pytest

from helpers import TODAY, FakeLLM, inventory, run, system
from qsentinel import history, pipeline, review
from qsentinel.decisions import Decision, DecisionStore
from qsentinel.engine.scoring import accepted, readiness_score
from qsentinel.manifest import load_manifest
from qsentinel.models import Confidence, CryptoAsset, FixRoute, Priority, Review, Usage
from qsentinel.report import backlog, dashboard

REASON = "ephemeral probe keys protect no data"


def _accept_rsa(tmp_path):
    """Run the sample, then accept its highest-scoring shipped finding (RSA at payments.py:13) and re-assess."""
    assets, _, out = run(tmp_path, [system()])
    rsa = assets[("RSA", "unknown")]
    assert rsa["priority"] == "high" and not rsa["non_production"]  # it would otherwise lead the report
    before = json.loads((out / "run.json").read_text())["readiness_score"]
    review.accept(out, rsa["id"], by="Asha Rao", reason=REASON)
    pipeline.assess(out, today=TODAY)
    return rsa, before, out


def _tile(html, name):
    return re.search(rf'<span class="muted">{name}</span><b>([^<]*)</b>', html).group(1)


def _section(report, heading):
    return report.split(f"## {heading}\n")[1].split("\n## ")[0]


def test_an_accepted_risk_stays_in_the_report_with_who_when_and_why(tmp_path):
    rsa, _, out = _accept_rsa(tmp_path)
    after = inventory(out)[("RSA", "unknown")]
    assert after["review"] == "accepted" and after["decided_by"] == "Asha Rao"
    assert after["risk_score"] == rsa["risk_score"]  # still real: accepting does not rescore it

    report = (out / "report.md").read_text()
    listed = _section(report, "Accepted risks")
    assert "payments.py:13" in listed and "Asha Rao" in listed and REASON in listed
    ruling = DecisionStore(out).latest("finding")[rsa["id"]]
    assert ruling.at[:10] in listed  # when
    assert ruling.approved  # what a version that predates `accept` reads: confirmed, still counting
    assert rsa["id"] in _section(report, "Appendix: where each finding was seen")  # still locatable

    # Not among open work in the report.
    assert "payments.py:13" not in _section(report, "Principal risks")
    assert "payments.py:13" not in _section(report, "Quantum exposure")


def test_an_accepted_risk_stays_in_the_cbom_with_its_review_state(tmp_path):
    rsa, _, out = _accept_rsa(tmp_path)
    component = next(c for c in json.loads((out / "cbom.json").read_text())["components"] if c["bom-ref"] == rsa["id"])
    props = {p["name"]: p["value"] for p in component["properties"]}
    assert props["qsentinel:review"] == "accepted"
    assert "Asha Rao" in props["qsentinel:review_note"] and REASON in props["qsentinel:review_note"]


def test_an_accepted_risk_counts_for_nothing_in_readiness(tmp_path):
    """Readiness is computed as if the finding were not there: its score, however high, neither lowers nor
    raises it. The figure the pipeline records is the one for the remaining findings."""
    rsa, before, out = _accept_rsa(tmp_path)
    assets = [CryptoAsset(**a) for a in json.loads((out / "inventory.json").read_text())]
    manifest = load_manifest(out / "manifest.yaml")
    others = [a for a in assets if a.id != rsa["id"]]
    after = json.loads((out / "run.json").read_text())["readiness_score"]
    assert after == readiness_score(others, manifest) != before

    risk = next(a for a in assets if a.id == rsa["id"])
    for score in (0.0, 50.0, 100.0):
        risk.risk_score = score
        assert readiness_score(assets, manifest) == after


def test_an_accepted_risk_is_not_a_principal_risk_nor_a_top_finding_for_the_summary(tmp_path):
    """The executive summary is drafted from these facts; an accepted risk must not lead it."""
    rsa, _, out = _accept_rsa(tmp_path)
    prompts = []
    llm = FakeLLM(lambda s, p: prompts.append(p) or "A summary.")
    pipeline.assess(out, llm=llm, today=TODAY)
    facts = json.loads(next(p for p in prompts if '"top_findings"' in p))
    assert facts["accepted_risks"] == 1
    assert not [f for f in facts["top_findings"] if f["algorithm"] == "RSA" and f["usage"] == "unknown"]
    assert facts["by_priority"].get("high", 0) == 2  # ECDSA and Ed25519; RSA was the third high


def test_an_accepted_risk_creates_no_work_and_is_not_an_unapplied_ruling(tmp_path):
    rsa, _, out = _accept_rsa(tmp_path)
    assets = [CryptoAsset(**a) for a in json.loads((out / "inventory.json").read_text())]
    assert rsa["id"] not in {fid for i in backlog.items(assets) for fid in i["finding_ids"]}
    assert backlog.unapplied(assets, DecisionStore(out).latest("finding")) == []


def test_an_accepted_risk_is_not_open_on_the_dashboard_but_is_shown(tmp_path):
    _, _, out = run(tmp_path, [system()])
    rsa = inventory(out)[("RSA", "unknown")]
    before = int(_tile(dashboard.render(out), "Critical \\+ high"))
    review.accept(out, rsa["id"], by="Asha Rao", reason=REASON)
    pipeline.assess(out, today=TODAY)
    html = dashboard.render(out)
    assert int(_tile(html, "Critical \\+ high")) == before - 1
    assert _tile(html, "Accepted risks") == "1"
    changes = html.split("<h2>Change since")[1].split("<h2>Milestones")[0]
    assert "0 resolved" in changes and "1 accepted as a risk" in changes


def test_diff_shows_an_accepted_risk_as_accepted_not_resolved(tmp_path):
    rsa, _, out = _accept_rsa(tmp_path)
    _, _, found = history.compare(out)
    assert found["resolved"] == []
    assert [(c["id"], c["algorithm"]) for c in found["accepted"]] == [(rsa["id"], "RSA")]
    assert "Asha Rao" in found["accepted"][0]["reason"] and REASON in found["accepted"][0]["reason"]
    assert "1 accepted as a risk (not resolved)" in (out / "report.md").read_text()


def test_an_agent_cannot_accept_a_risk(tmp_path):
    """The triage agent answering "accepted" gets no further than any unusable verdict: a person must look."""
    baseline, _, base_out = run(tmp_path / "a", [system()])
    llm = FakeLLM(lambda s, p: json.dumps(
        [{"id": f["id"], "verdict": "accepted", "note": "fine"} for f in json.loads(p)["findings"]]
    ) if "triage" in s else "")
    assets, _, out = run(tmp_path / "b", [system()], llm=llm)
    guessed = assets[("Ed25519", "signature")]
    assert guessed["review"] == "needs_human" and guessed["awaiting_review"]
    assert guessed["risk_score"] == baseline[("Ed25519", "signature")]["risk_score"]
    assert json.loads((out / "run.json").read_text())["readiness_score"] == \
        json.loads((base_out / "run.json").read_text())["readiness_score"]


def _asset(**extra):
    return CryptoAsset(**{
        "id": "f1", "system": "payments", "algorithm": "RSA", "usage": Usage.KEY_EXCHANGE,
        "confidence": Confidence.HIGH, "discovery_methods": ["source_code"], "locations": ["src/a.py:1"],
        "evidence": ["rsa"], "observation_count": 1, "risk_score": 60.0, "priority": Priority.HIGH,
        "fix_route": FixRoute.CODE_CHANGE, "fix_owner": "payments team",
    } | extra)


def test_an_accepted_state_without_a_person_behind_it_counts_as_open(tmp_path):
    """Whatever sets the review state, only a named person's acceptance takes a finding out of open work."""
    unowned = _asset(review=Review.ACCEPTED)
    owned = _asset(id="f2", review=Review.ACCEPTED, decided_by="Asha Rao")
    assert not accepted(unowned) and accepted(owned)
    assert {fid for i in backlog.items([unowned, owned]) for fid in i["finding_ids"]} == {"f1"}


def test_accepting_needs_a_reason_and_a_finding(tmp_path):
    _, _, out = run(tmp_path, [system()])
    rsa = inventory(out)[("RSA", "unknown")]
    for reason in ("", "   "):
        with pytest.raises(ValueError, match="needs a reason"):
            review.accept(out, rsa["id"], by="Asha Rao", reason=reason)
    with pytest.raises(ValueError, match="only a finding can be accepted"):
        review.accept(out, "not-a-finding", by="Asha Rao", reason=REASON)
    assert not (out / "decisions.jsonl").exists()


def test_older_decision_stores_load_unchanged_and_acceptance_degrades_safely(tmp_path):
    """Lines written before `accept` existed carry no verdict. And a line written now for approve or reject is
    the same shape as before, while an acceptance is stored as approved, so a version that predates it reads
    a finding that still counts rather than one that is cleared."""
    old = {"subject_type": "finding", "subject_id": "f1", "approved": False, "level": None, "by": "Asha Rao",
           "reason": "not deployed", "at": "2026-11-01T10:00:00+00:00"}
    (tmp_path / "decisions.jsonl").write_text(json.dumps(old) + "\n" + json.dumps(old | {"subject_id": "f2",
                                                                                        "approved": True}) + "\n")
    store = DecisionStore(tmp_path)
    latest = store.latest("finding")
    assert latest["f1"].review is Review.FALSE_POSITIVE and latest["f2"].review is Review.CONFIRMED

    store.add("finding", "f3", False, "Asha Rao", "dup")
    store.add("finding", "f4", True, "Asha Rao", REASON, verdict="accept")
    lines = [json.loads(line) for line in (tmp_path / "decisions.jsonl").read_text().splitlines()]
    assert set(lines[2]) == set(old)  # approve and reject lines keep the old shape
    assert lines[3]["approved"] is True and lines[3]["verdict"] == "accept"
    assert Decision(**{k: v for k, v in lines[3].items() if k != "verdict"}).review is Review.CONFIRMED
    assert store.latest("finding")["f4"].review is Review.ACCEPTED


def test_the_command_line_refuses_an_acceptance_without_a_reason(tmp_path):
    _, _, out = run(tmp_path, [system()])
    rsa = inventory(out)[("RSA", "unknown")]
    cli = [sys.executable, "-m", "qsentinel.cli", "decide", str(out), rsa["id"], "accept", "--by", "Asha Rao"]
    refused = subprocess.run(cli, capture_output=True, text=True)
    assert refused.returncode == 1 and "needs a reason" in refused.stderr
    done = subprocess.run([*cli, "--reason", REASON], capture_output=True, text=True)
    assert done.returncode == 0 and f"finding {rsa['id']} accepted by Asha Rao" in done.stdout
