"""An accepted risk is a person's decision that a real finding is tolerable, such as the SSH probe's own
one-off key exchange. It must never be confused with the two outcomes it sits between: a fix (it is still
there) or a false positive (it is real). So it never disappears from the report, never moves readiness,
creates no work, and no agent can set it."""

import json
import re
import shutil
import subprocess
import sys

import pytest
from test_findings import SERVER, code_run, tls_items

from helpers import FINDINGS, REPO, TODAY, FakeLLM, full_report, inventory, run, system, write_manifest
from qsentinel import history, pipeline, review
from qsentinel.decisions import Decision, DecisionStore, files, ruling_on
from qsentinel.engine.scoring import accepted, readiness_score
from qsentinel.knowledge import Break, load_kb, load_profile
from qsentinel.manifest import load_manifest
from qsentinel.models import Confidence, CryptoAsset, FindingKind, FixRoute, Priority, Review, Usage
from qsentinel.report import backlog, dashboard

REASON = "ephemeral probe keys protect no data"


def _accept_rsa(tmp_path):
    """Run the sample, then accept its highest-scoring shipped finding (RSA at payments.py:13) and re-assess."""
    assets, _, out = run(tmp_path, [system()])
    rsa = assets[("RSA", "unknown")]
    assert rsa["priority"] in ("critical", "high") and not rsa["non_production"]  # it would otherwise lead the report
    before = json.loads((out / "run.json").read_text())["readiness_score"]
    review.accept(out, rsa["id"], by="Asha Rao", reason=REASON)
    pipeline.assess(out, today=TODAY)
    return rsa, before, out


def _tile(html, name):
    return re.search(rf'<span class="muted">{name}</span><b>([^<]*)</b>', html).group(1)


def _section(report, heading):
    """A section's text, or "" when the report has none (sections without content are left out)."""
    heading = {"Principal risks": FINDINGS, "Quantum exposure": FINDINGS}.get(heading, heading)
    parts = report.split(f"## {heading}\n")
    return parts[1].split("\n## ")[0] if len(parts) > 1 else ""


def test_an_accepted_risk_stays_in_the_report_with_who_when_and_why(tmp_path):
    rsa, _, out = _accept_rsa(tmp_path)
    after = inventory(out)[("RSA", "unknown")]
    assert after["review"] == "accepted" and after["decided_by"] == "Asha Rao"
    assert after["risk_score"] == rsa["risk_score"]  # still real: accepting does not rescore it

    report = full_report(out)
    listed = _section(report, "Accepted risks")
    assert "payments.py:13" in listed and "Asha Rao" in listed and REASON in listed
    ruling = DecisionStore(out).latest("finding")[rsa["id"]]
    assert ruling.at[:10] in listed  # when
    assert ruling.approved  # what a version that predates `accept` reads: confirmed, still counting
    appendix = _section(report, "Appendix: where each finding was seen")
    entry = appendix.split(f"Finding id `{rsa['id']}`")[1].split("\n")[0]
    assert "Risk accepted." in entry  # still locatable, and marked as accepted there
    assert "It excludes 1 accepted risk(s), listed under Accepted risks." in report  # beside the readiness figure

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
    assert after == readiness_score(others, manifest, load_profile(manifest.profile)) != before

    risk = next(a for a in assets if a.id == rsa["id"])
    for score in (0.0, 50.0, 100.0):
        risk.risk_score = score
        assert readiness_score(assets, manifest, load_profile(manifest.profile)) == after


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
    assert "1 accepted as a risk (not resolved)" in full_report(out)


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
    seen = _asset()
    assert ruling_on(seen, latest["f1"])[0] is Review.FALSE_POSITIVE
    assert ruling_on(seen, latest["f2"])[0] is Review.CONFIRMED

    store.add("finding", "f3", False, "Asha Rao", "dup")
    store.add("finding", "f4", True, "Asha Rao", REASON, verdict="accept", files=files(seen))
    lines = [json.loads(line) for line in (tmp_path / "decisions.jsonl").read_text().splitlines()]
    assert set(lines[2]) == set(old)  # approve and reject lines keep the old shape
    assert lines[3]["approved"] is True and lines[3]["verdict"] == "accept"
    older = Decision(**{k: v for k, v in lines[3].items() if k not in ("verdict", "files")})  # as older versions see it
    assert ruling_on(seen, older)[0] is Review.CONFIRMED
    assert ruling_on(seen, store.latest("finding")["f4"])[0] is Review.ACCEPTED


def test_the_command_line_refuses_an_acceptance_without_a_reason(tmp_path):
    _, _, out = run(tmp_path, [system()])
    rsa = inventory(out)[("RSA", "unknown")]
    cli = [sys.executable, "-m", "qsentinel.cli", "decide", str(out), rsa["id"], "accept", "--by", "Asha Rao"]
    refused = subprocess.run(cli, capture_output=True, text=True)
    assert refused.returncode == 1 and "needs a reason" in refused.stderr
    done = subprocess.run([*cli, "--reason", REASON], capture_output=True, text=True)
    assert done.returncode == 0 and f"finding {rsa['id']} accepted by Asha Rao" in done.stdout


def _copied(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(REPO, repo)
    assets, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)}])],
                         scope_paths=(repo,))
    return repo, assets, out


def _readiness(out):
    return json.loads((out / "run.json").read_text())["readiness_score"]


def test_a_location_nobody_accepted_never_inherits_an_acceptance(tmp_path):
    """A finding id covers every place in the system with the same algorithm and usage. Accepting the probe's
    RSA must not accept product RSA added later: the acceptance lapses and the finding counts again."""
    repo, assets, out = _copied(tmp_path)
    rsa = assets[("RSA", "unknown")]
    open_readiness = _readiness(out)
    review.accept(out, rsa["id"], by="Asha Rao", reason="probe key only")
    pipeline.assess(out, today=TODAY)
    assert inventory(out)[("RSA", "unknown")]["review"] == "accepted" and _readiness(out) > open_readiness

    (repo / "billing.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                     "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    after = inventory(out)[("RSA", "unknown")]
    assert after["id"] == rsa["id"] and any(loc.startswith("billing.py") for loc in after["locations"])
    assert after["review"] == "needs_human" and after["awaiting_review"] and after["decided_by"] == ""
    assert "billing.py" in after["review_note"] and "Asha Rao" in after["review_note"]
    assert _readiness(out) <= open_readiness  # counts again, at least as much as before it was accepted

    report = full_report(out)
    assert "billing.py" not in _section(report, "Accepted risks")  # her name is not put against it
    assert "billing.py" in _section(report, "Findings awaiting human review")
    assert "RSA" in _section(report, "Principal risks")
    current = [CryptoAsset(**a) for a in json.loads((out / "inventory.json").read_text())]
    assert rsa["id"] in {fid for i in backlog.items(current) for fid in i["finding_ids"]}
    assert backlog.unapplied(current, DecisionStore(out).latest("finding")) == []  # re-assessing cannot change it
    _, _, found = history.compare(out)
    assert [c["id"] for c in found["reopened"]] == [rsa["id"]] and not found["new"]

    review.accept(out, rsa["id"], by="Asha Rao", reason="both are probe keys")  # a new ruling covers both files
    pipeline.assess(out, today=TODAY)
    assert inventory(out)[("RSA", "unknown")]["review"] == "accepted"
    listed = _section(full_report(out), "Accepted risks")
    assert "payments.py:13" in listed and "billing.py:2" in listed  # every accepted place, not "and 1 more"


@pytest.mark.parametrize("change,why", [
    ({"reason": ""}, "no reason"),
    ({"by": " "}, "no person"),
    ({"approved": False}, "not stored as approved"),
    ({"files": None}, "no files recorded"),
])
def test_an_incomplete_stored_acceptance_is_not_applied(tmp_path, change, why):
    """The rules hold where rulings are applied, not only where `accept` writes them: a hand-edited line
    is not an acceptance unless it is complete."""
    _, _, out = run(tmp_path, [system()])
    rsa = inventory(out)[("RSA", "unknown")]
    review.accept(out, rsa["id"], by="Asha Rao", reason=REASON)
    line = json.loads((out / "decisions.jsonl").read_text()) | change
    (out / "decisions.jsonl").write_text(json.dumps({k: v for k, v in line.items() if v is not None}) + "\n")
    pipeline.assess(out, today=TODAY)
    after = inventory(out)[("RSA", "unknown")]
    assert after["review"] == "needs_human" and after["awaiting_review"] and why in after["review_note"]
    assert "Asha Rao" not in _section(full_report(out), "Accepted risks")


def test_accept_refuses_a_blank_name(tmp_path):
    _, _, out = run(tmp_path, [system()])
    rsa = inventory(out)[("RSA", "unknown")]
    with pytest.raises(ValueError, match="name of the person"):
        review.accept(out, rsa["id"], by="  ", reason=REASON)


def test_tls_set_up_in_code_cannot_be_accepted_and_keeps_its_reviewer_ruling_column(tmp_path):
    """A TLS context set up in code (13k) has no score to accept: a person confirms what a scan or SBOM showed
    with approve. Neither `accept` nor a hand-written acceptance may turn it into an accepted risk, which
    would list it under Accepted risks with score 0 while the TLS section shows no ruling."""
    _, _, out = code_run(tmp_path, {"srv.py": SERVER})
    server = tls_items(out)["server"]
    assert server["kind"] == FindingKind.RUNTIME.value
    with pytest.raises(ValueError, match="confirm it with approve"):
        review.accept(out, server["id"], by="Asha Rao", reason=REASON)
    assert not (out / "decisions.jsonl").exists()

    seen = CryptoAsset(**server)
    DecisionStore(out).add("finding", server["id"], True, "Asha Rao", REASON, verdict="accept", files=files(seen))
    pipeline.assess(out, today=TODAY)
    after = tls_items(out)["server"]
    assert after["review"] == "needs_human" and after["awaiting_review"] and "confirm it with approve" in \
        after["review_note"]
    report = full_report(out)
    assert server["id"] not in _section(report, "Accepted risks")
    row = next(line for line in _section(report, "TLS set up in code: confirm at run time").splitlines()
               if server["id"] in line)
    assert "| none |" in row and "Asha Rao" not in row  # the Reviewer ruling column shows no ruling

    review.decide(out, server["id"], True, "Asha Rao", "scan showed X25519MLKEM768")  # the route that works
    pipeline.assess(out, today=TODAY)
    row = next(line for line in _section(full_report(out),
                                         "TLS set up in code: confirm at run time").splitlines() if server["id"] in line)
    assert "scan showed X25519MLKEM768" in row


def test_withdrawing_an_acceptance_reopens_the_finding_rather_than_adding_one(tmp_path):
    rsa, _, out = _accept_rsa(tmp_path)
    review.decide(out, rsa["id"], True, "Asha Rao", "no longer acceptable")
    pipeline.assess(out, today=TODAY)
    _, _, found = history.compare(out)
    assert found["new"] == [] and [c["id"] for c in found["reopened"]] == [rsa["id"]]
    assert "1 re-opened (accepted or rejected before)" in full_report(out)
    shown = subprocess.run([sys.executable, "-m", "qsentinel.cli", "diff", str(out)], capture_output=True, text=True)
    assert "1 re-opened (accepted or rejected before)" in shown.stdout and "reopened" in shown.stdout


def test_a_fix_made_while_accepted_is_resolved(tmp_path):
    repo, assets, out = _copied(tmp_path)
    rsa = assets[("RSA", "unknown")]
    review.accept(out, rsa["id"], by="Asha Rao", reason=REASON)
    pipeline.assess(out, today=TODAY)
    code = repo / "payments.py"
    code.write_text("\n".join(ln for ln in code.read_text().splitlines() if "rsa" not in ln.lower()) + "\n")
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    _, _, found = history.compare(out)
    assert [(c["id"], c["reason"]) for c in found["resolved"]] == [(rsa["id"], "no longer observed")]


def test_an_accepted_public_break_stays_in_the_confirmed_break_list(tmp_path, monkeypatch):
    """A person may accept a broken algorithm; the report still leads with it, marked as accepted."""
    kb = load_kb()
    kb.lookup("RSA").broken = Break(date="2027-01-01", source="test")
    monkeypatch.setattr(pipeline, "load_kb", lambda: kb)
    _, _, out = _accept_rsa(tmp_path)
    assert inventory(out)[("RSA", "unknown")]["publicly_broken"]
    banner = _section(full_report(out), "Confirmed break: contain first")
    assert "payments.py:13" in banner and "accepted by Asha Rao" in banner


def test_the_fallback_summary_names_accepted_risks_and_leaves_them_out_of_every_figure(tmp_path):
    _, _, base = run(tmp_path / "a", [system()])
    _, _, out = _accept_rsa(tmp_path / "b")

    def summary(o):
        return full_report(o).split("## Executive summary\n\n")[1].split("\n\n")[0]
    before, after = summary(base), summary(out)
    assert "1 of them are risks a named person accepted" in after and "accepted" not in before
    assert "3 use public-key" in before and "2 use public-key" in after  # RSA is vulnerable
    assert "1 of those protects data" in before  # and HNDL-exposed
    assert "No finding in the systems' own code protects data" in after and "already at risk" not in after
    assert "and 3 high" in before and "and 2 high" in after


def test_accepted_test_code_is_listed_once_and_not_counted_as_excluded_from_readiness(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(REPO, repo)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_keys.py").write_text("from cryptography.hazmat.primitives.asymmetric import dsa\n"
                                                 "k = dsa.generate_private_key(key_size=2048)\n")
    assets, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)}])],
                         scope_paths=(repo,))
    fixture = next(a for a in assets.values() if a["non_production"] and a["risk_score"] > 0)
    review.accept(out, fixture["id"], by="Asha Rao", reason="test fixture key")
    pipeline.assess(out, today=TODAY)
    report = full_report(out)
    assert "tests/test_keys.py" in _section(report, "Accepted risks")
    assert "tests/test_keys.py" not in report.split("## Accepted risks")[0]  # in no section before it
    assert "accepted risk(s), listed under" not in report  # it never counted towards readiness


def test_the_cbom_never_shows_an_agent_note_as_a_ruling(tmp_path):
    llm = FakeLLM(lambda s, p: json.dumps(
        [{"id": f["id"], "verdict": "confirmed", "note": "looks real"} for f in json.loads(p)["findings"]]
    ) if "triage" in s else "")
    assets, _, out = run(tmp_path, [system()], llm=llm)
    guessed = assets[("Ed25519", "signature")]
    assert guessed["review_note"].startswith("[AI]") and not guessed["decided_by"]
    component = next(c for c in json.loads((out / "cbom.json").read_text())["components"]
                     if c["bom-ref"] == guessed["id"])
    names = {p["name"] for p in component["properties"]}
    assert "qsentinel:review" in names and "qsentinel:review_note" not in names


def test_diff_counts_an_acceptance_on_the_command_line(tmp_path):
    _, _, out = _accept_rsa(tmp_path)
    shown = subprocess.run([sys.executable, "-m", "qsentinel.cli", "diff", str(out)], capture_output=True, text=True)
    assert "0 resolved, 1 accepted as a risk (not resolved)" in shown.stdout


def test_a_mistyped_verdict_names_the_line(tmp_path):
    _, _, out = run(tmp_path, [system()])
    rsa = inventory(out)[("RSA", "unknown")]
    review.decide(out, rsa["id"], True, "Asha Rao", "fine")
    line = {"subject_type": "finding", "subject_id": rsa["id"], "approved": True, "by": "Asha Rao",
            "reason": REASON, "at": "2026-12-01T00:00:00+00:00", "verdict": "acept"}
    with (out / "decisions.jsonl").open("a") as f:
        f.write(json.dumps(line) + "\n")
    with pytest.raises(ValueError, match=r"line 2, is not a valid decision \(verdict"):
        pipeline.assess(out, today=TODAY)


def test_the_dashboard_says_readiness_excludes_accepted_risks(tmp_path):
    _, _, out = _accept_rsa(tmp_path)
    assert re.search(r'<span class="muted">Readiness</span><b>[^<]*</b><small>excludes 1 accepted risk',
                     dashboard.render(out))


# --- A rejection (false positive) is scoped to the files seen, like an acceptance ---

BILLING = ("from cryptography.hazmat.primitives.asymmetric import rsa\n"
           "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")


def _reject_rsa(tmp_path):
    repo, assets, out = _copied(tmp_path)
    rsa = assets[("RSA", "unknown")]
    review.decide(out, rsa["id"], False, "Asha Rao", "example code only")
    pipeline.assess(out, today=TODAY)
    assert inventory(out)[("RSA", "unknown")]["review"] == "false_positive"
    return repo, rsa, out


def test_a_location_nobody_ruled_on_never_inherits_a_rejection(tmp_path):
    """A finding id covers every place with the same algorithm and usage. Calling the sample's RSA a false
    positive must not dismiss real RSA added later in another file: that would hide a new genuine use."""
    repo, rsa, out = _reject_rsa(tmp_path)
    dismissed_readiness = _readiness(out)
    (repo / "billing.py").write_text(BILLING)
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    after = inventory(out)[("RSA", "unknown")]
    assert after["id"] == rsa["id"] and any(loc.startswith("billing.py") for loc in after["locations"])
    assert after["review"] == "needs_human" and after["awaiting_review"] and after["decided_by"] == ""
    assert "Rejected as a false positive by Asha Rao" in after["review_note"] and "billing.py" in after["review_note"]
    assert _readiness(out) < dismissed_readiness  # it counts again
    report = full_report(out)
    assert "billing.py" in _section(report, "Findings awaiting human review")
    assert "RSA" in _section(report, "Principal risks")
    current = [CryptoAsset(**a) for a in json.loads((out / "inventory.json").read_text())]
    assert backlog.unapplied(current, DecisionStore(out).latest("finding")) == []  # re-assessing cannot change it

    review.decide(out, rsa["id"], False, "Asha Rao", "both are examples")  # a new ruling covers both files
    pipeline.assess(out, today=TODAY)
    assert inventory(out)[("RSA", "unknown")]["review"] == "false_positive"


def test_a_rejection_holds_while_the_finding_stays_in_the_files_ruled_on(tmp_path):
    """The other half: code moving within a file it was rejected in keeps the ruling."""
    repo, _, out = _reject_rsa(tmp_path)
    (repo / "payments.py").write_text("\n\n" + (repo / "payments.py").read_text())
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    after = inventory(out)[("RSA", "unknown")]
    assert after["locations"] == ["payments.py:15"] and after["review"] == "false_positive"


def test_a_rejection_records_the_files_and_an_approval_does_not(tmp_path):
    _, assets, out = _copied(tmp_path)
    rejected = review.decide(out, assets[("RSA", "unknown")]["id"], False, "Asha Rao", "example")
    approved = review.decide(out, assets[("MD5", "hash")]["id"], True, "Asha Rao", "real")
    assert rejected.files == [(str(tmp_path / "repo"), "payments.py")] and approved.files is None


def test_an_older_rejection_without_files_still_covers_every_place_and_says_so(tmp_path):
    """Backward compatible: a store written before rejections were scoped keeps its effect, with a note."""
    repo, assets, out = _copied(tmp_path)
    rsa = assets[("RSA", "unknown")]
    line = {"subject_type": "finding", "subject_id": rsa["id"], "approved": False, "level": None, "by": "Asha Rao",
            "reason": "example code only", "at": "2026-11-01T10:00:00+00:00"}
    with (out / "decisions.jsonl").open("a") as f:
        f.write(json.dumps(line) + "\n")
    (repo / "billing.py").write_text(BILLING)
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    after = inventory(out)[("RSA", "unknown")]
    assert after["review"] == "false_positive" and after["decided_by"] == "Asha Rao"
    assert "recorded before a rejection named its files" in after["review_note"]


def test_only_a_rejection_with_no_file_list_covers_every_place(tmp_path):
    """The legacy path is for lines without `files`, not for an empty list: a rejection recorded with no files
    (a finding seen nowhere at the time) covers nothing new, so it fails closed."""
    seen = _asset()
    empty = Decision(subject_type="finding", subject_id="f1", approved=False, by="Asha Rao", reason="example",
                     at="2026-12-01T00:00:00+00:00", files=[])
    legacy = empty.model_copy(update={"files": None})
    assert ruling_on(seen, empty)[0] is Review.NEEDS_HUMAN
    assert ruling_on(seen, legacy)[0] is Review.FALSE_POSITIVE


def test_a_lapsed_rejection_is_reopened_not_new_and_reads_well_without_a_reason(tmp_path):
    """The finding was there all along; the person who rejected it wants that history, as for a lapsed
    acceptance. A rejection's reason is optional, so the note must not show empty brackets."""
    repo, assets, out = _copied(tmp_path)
    rsa = assets[("RSA", "unknown")]
    review.decide(out, rsa["id"], False, "Asha Rao")
    pipeline.assess(out, today=TODAY)
    (repo / "billing.py").write_text(BILLING)
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    note = inventory(out)[("RSA", "unknown")]["review_note"]
    assert "for 1 file(s), but now also seen in billing.py in" in note and "()" not in note
    _, _, found = history.compare(out)
    assert [c["id"] for c in found["new"]] == []
    assert [c["id"] for c in found["reopened"]] == [rsa["id"]]
    assert found["reopened"][0]["reason"].startswith("rejected as a false positive before; now needs human")
    assert "1 re-opened (accepted or rejected before)" in full_report(out)
    assert "1 re-opened (accepted or rejected before)" in dashboard.render(out)


@pytest.mark.parametrize("verdict", ["accept", "reject"])
def test_moving_a_target_lapses_its_rulings_and_the_note_names_the_target(tmp_path, verdict):
    """After a move the file is the same one the person ruled on, under another target. A note naming the file
    alone ("now also seen in payments.py") would contradict the ruling it quotes; it must name the target."""
    repo, assets, out = _copied(tmp_path)
    rsa = assets[("RSA", "unknown")]
    if verdict == "accept":
        review.accept(out, rsa["id"], by="Asha Rao", reason="probe key only")
    else:
        review.decide(out, rsa["id"], False, "Asha Rao", "example code only")
    moved = tmp_path / "checkout-2"
    shutil.move(repo, moved)
    pipeline.collect(write_manifest(tmp_path, [system(targets=[{"collector": "source_code", "target": str(moved)}])],
                                    scope_paths=(moved,)), out)
    pipeline.assess(out, today=TODAY)
    after = inventory(out)[("RSA", "unknown")]
    assert after["review"] == "needs_human" and after["awaiting_review"]
    assert f"now also seen in payments.py in {moved}," in after["review_note"]


def test_every_count_of_accepted_risks_counts_shipped_code_and_the_list_says_how_many_are_test_code(tmp_path):
    """The dashboard tile, the note beside the readiness score and the executive summary must give one figure,
    and the list, which also holds test-code acceptances, must say why it is longer."""
    repo = tmp_path / "repo"
    shutil.copytree(REPO, repo)
    (repo / "tests").mkdir()
    (repo / "tests" / "test_keys.py").write_text("from cryptography.hazmat.primitives.asymmetric import dsa\n"
                                                 "k = dsa.generate_private_key(key_size=2048)\n")
    assets, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(repo)}])],
                         scope_paths=(repo,))
    fixture = next(a for a in assets.values() if a["non_production"] and a["risk_score"] > 0)
    for finding in (fixture, assets[("RSA", "unknown")]):
        review.accept(out, finding["id"], by="Asha Rao", reason=REASON)
    pipeline.assess(out, today=TODAY)
    report = full_report(out)
    assert _tile(dashboard.render(out), "Accepted risks") == "1"
    assert "It excludes 1 accepted risk(s)" in report and "1 of them are risks a named person accepted" in report
    listed = _section(report, "Accepted risks")
    assert "tests/test_keys.py" in listed and "payments.py:13" in listed
    assert "1 of them are in tests, examples or scripts" in listed and "are of the 1 in shipped code" in listed
