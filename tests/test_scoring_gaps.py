"""Coverage per hop, per-profile rubric calibration, sign-off on unrated activities, weighted readiness
and traffic-weighted risk."""

import json

import pytest
import yaml

from helpers import TODAY, run, system
from qsentinel import pipeline, review
from qsentinel.engine.areas import area_statuses
from qsentinel.engine.scoring import PREVALENCE_MAX, readiness_score, score
from qsentinel.knowledge import Profile, load_coverage_areas, load_profile, load_rubric
from qsentinel.manifest import Manifest
from qsentinel.models import Confidence, Coverage, CryptoAsset, Exposure, Priority, Usage


def manifest(systems, **extra):
    return Manifest.model_validate({"client_id": "t", "authorized_by": "t", "scope": {}, "systems": systems, **extra})


def statuses(m, coverage):
    return {a.id: a for a in area_statuses(load_coverage_areas(), coverage, m, {})}


def tls_scan(system_name="shop"):
    return Coverage(collector="tls_endpoint", system=system_name, target="shop.example.com:443", ok=True)


def test_an_internet_facing_scan_does_not_mark_internal_tls_examined():
    """One external probe says nothing about service-to-service hops, where most internal data travels."""
    m = manifest([{"name": "shop", "exposure": "external",
                   "targets": [{"collector": "tls_endpoint", "target": "shop.example.com:443"}]}])
    areas = statuses(m, [tls_scan()])
    assert areas["tls.external"].status == "covered" and areas["tls.internal"].status == "not_covered"
    assert areas["tls.internal"].name == "TLS in transit (internal)"


def test_a_target_declares_its_own_hop_and_an_undeclared_one_counts_for_neither():
    """Coverage is computed, not assumed: a scan whose hop nobody declared cannot settle either hop."""
    internal = manifest([{"name": "shop", "exposure": "external", "targets": [
        {"collector": "tls_endpoint", "target": "shop.example.com:443", "exposure": "internal"}]}])
    assert statuses(internal, [tls_scan()])["tls.internal"].status == "covered"

    undeclared = statuses(manifest([{"name": "shop"}]), [tls_scan()])
    assert {undeclared[i].status for i in ("tls.external", "tls.internal")} == {"not_covered"}
    assert "does not declare whether that target is external or internal" in undeclared["tls.internal"].detail


def test_an_agreed_absence_for_the_whole_area_settles_each_hop():
    """A client with no SSH at all should not have to say so twice."""
    areas = statuses(manifest([{"name": "shop"}], not_applicable={"ssh": "no SSH in this estate"}), [])
    assert areas["ssh.external"].status == areas["ssh.internal"].status == "not_applicable"


def test_a_profile_can_set_stricter_thresholds_and_the_default_keeps_the_rubric(tmp_path):
    """A regulated vertical may demand more before calling discovery done; the default must not drift."""
    assert load_rubric(load_profile("default")) == load_rubric()

    profile = load_profile("default").model_dump() | {
        "name": "strict", "rubric": {"discovery": {"thresholds": [0.6, 0.7, 0.8, 1.0]}}}
    path = tmp_path / "strict.yaml"
    path.write_text(yaml.safe_dump(profile))
    unscanned = system(name="ledger", targets=[{"collector": "source_code", "target": "/not/in/scope"}])
    _, _, default = run(tmp_path / "a", [system(), unscanned])
    _, _, strict = run(tmp_path / "b", [system(), unscanned], profile=str(path))

    def discovery(out):
        return next(r for r in json.loads((out / "run.json").read_text())["rubric"] if r["id"] == "discovery")

    assert discovery(default)["level"] == 2 and discovery(strict)["level"] == 0  # half the systems scanned
    assert "Reach 60%" in discovery(strict)["next"]
    assert "Profile `strict` sets its own thresholds or level wording for: discovery." in \
        (strict / "report.md").read_text()


@pytest.mark.parametrize("override", [
    {"nonexistent": {"thresholds": [0.1, 0.2, 0.3, 0.4]}},
    {"discovery": {"thresholds": [0.9, 0.5, 0.75, 1.0]}},  # not ascending
    {"discovery": {"levels": ["a", "b", "c", "d", "e"]}},  # evidence-scored: no wording to replace
    {"plan": {"levels": ["only one"]}},
])
def test_a_malformed_rubric_override_is_refused(override):
    """A typo in a profile must not quietly change how a client's readiness is levelled."""
    profile = Profile.model_validate(load_profile("default").model_dump() | {"rubric": override})
    with pytest.raises(ValueError):
        load_rubric(profile)


def test_a_profile_can_reword_reviewer_levels():
    """Each vertical describes its own evidence for a level, e.g. what an approved plan looks like."""
    levels = [f"telecom level {i}" for i in range(5)]
    profile = Profile.model_validate(load_profile("default").model_dump() | {"rubric": {"plan": {"levels": levels}}})
    assert next(d for d in load_rubric(profile).dimensions if d.id == "plan").levels == levels


def test_report_cannot_be_issued_while_any_activity_is_unrated(tmp_path):
    """An issued report would otherwise present milestones nobody has judged; sign-off must say what is missing."""
    _, _, out = run(tmp_path, [system()])
    for finding in review.pending(out)[1]:
        review.decide(out, finding["id"], approved=True, by="Asha Rao")
    pipeline.assess(out, today=TODAY)
    with pytest.raises(ValueError, match=r"not rated: plan \(Initial migration plan\), suppliers"):
        review.signoff(out, "Asha Rao")

    for dimension in review.unrated(out):
        review.rate(out, dimension, 0, "Asha Rao", "nothing in place yet")
    with pytest.raises(ValueError, match="not rated"):  # the report on disk does not show the ratings yet
        review.signoff(out, "Asha Rao")
    pipeline.assess(out, today=TODAY)
    review.signoff(out, "Asha Rao")
    assert (out / "report.md").read_text().startswith("> **ISSUED**")


def asset(system_name, risk=0.0, count=1, confidence=Confidence.HIGH, **extra):
    return CryptoAsset(
        id=f"{system_name}-{count}-{confidence.value}", system=system_name, algorithm="X25519",
        usage=Usage.KEY_EXCHANGE, exposure=Exposure.VULNERABLE, confidence=confidence, discovery_methods=["zeek_logs"],
        locations=["ssl.log"], evidence=["x25519"], observation_count=count, risk_score=risk, **extra,
    )


def test_readiness_weights_findings_by_system_criticality():
    """Exposure in a core payments system should move readiness more than the same exposure in a wiki. Since
    scoring version 3 criticality acts through each finding's risk score, not as a second weight (issue #123)."""
    m = manifest([{"name": "payments", "criticality": 5}, {"name": "wiki", "criticality": 1}])
    core, wiki = asset("payments"), asset("wiki")
    score([core, wiki], m, load_profile("default"), TODAY)
    assert core.risk_score > wiki.risk_score > 0
    assert readiness_score([core], m, load_profile("default")) < readiness_score([wiki], m, load_profile("default"))
    # Worst first: half the payments risk, then a quarter of the wiki's, scaled by the total.
    assert readiness_score([core, wiki], m, load_profile("default")) == round(
        (100 - core.risk_score / 2 - wiki.risk_score / 4) * 2000 / (2000 + core.risk_score + wiki.risk_score))


def test_traffic_raises_risk_within_bounds_and_never_past_the_exposure_cap():
    """A key exchange carrying millions of connections exposes more recorded data than one seen once,
    but traffic is not a public break: quantum exposure must stay a migration priority, not an emergency."""
    # One system each, so every finding is all of its system's traffic and only the volume differs.
    m = manifest([{"name": n, "criticality": 1, "confidentiality_years": 7} for n in ("a", "b", "c", "d")])
    once, busy, flood, in_code = (asset("a", count=1), asset("b", count=1000),
                                  asset("c", count=10**9), asset("d", count=1000, confidence=Confidence.MEDIUM))
    score([once, busy, flood, in_code], m, load_profile("default"), TODAY)
    assert once.risk_score < busy.risk_score <= flood.risk_score <= 100
    assert flood.risk_score == min(100, round(once.risk_score * (1 + PREVALENCE_MAX), 1))
    assert in_code.risk_score == once.risk_score  # code occurrences are not connections
    assert flood.risk_score >= 80 > once.risk_score  # traffic lifts the score into the critical band...
    assert flood.priority is Priority.HIGH  # ...but no public break exists, so the cap holds

    again = asset("b", count=1000)
    score([again], m, load_profile("default"), TODAY)
    assert again.risk_score == busy.risk_score


@pytest.mark.parametrize("target,hop", [("10.0.4.7:443", "internal"), ("8.8.8.8:443", "external"),
                                        ("[2001:4860:4860::8888]:443", "external"), ("[fd00::1]:22", "internal"),
                                        ("shop.example.com:443", None)])
def test_an_ip_address_target_shows_its_hop_but_a_hostname_is_not_guessed(target, hop):
    """Manifests written before exposure existed must not lose TLS coverage where the address itself
    says which hop it is; a hostname may resolve to either, so it still needs declaring."""
    from qsentinel.engine.areas import hop as hop_of
    m = manifest([{"name": "shop", "criticality": 3, "data_classification": "internal",
                   "targets": [{"collector": "tls_endpoint", "target": target}]}])
    assert hop_of(Coverage(collector="tls_endpoint", system="shop", target=target, ok=True), m) == hop
