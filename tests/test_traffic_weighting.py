"""Traffic share in the risk score (issue #13).

The weighting is a judgment, not yet calibrated on engagement data, so these tests pin the properties that
must hold whatever numbers a calibration settles on: traffic only ever scales a score that exposure already
gives, it is bounded, it is measured as a share of what the system does (so a longer log window does not raise
it), a ruling on one finding never moves another's score, and an engagement with no connection counts scores
exactly as it did before traffic share existed.
"""

import json
import math
import shutil
from pathlib import Path

import pytest
from pydantic import ValidationError

from helpers import TODAY
from qsentinel import pipeline
from qsentinel.engine.scoring import PREVALENCE_CEILING, PREVALENCE_MAX, readiness_score, score, traffic_shares
from qsentinel.knowledge import Profile, Traffic, load_profile
from qsentinel.manifest import Manifest
from qsentinel.models import Confidence, CryptoAsset, Exposure, Observation, Review, Usage

DATA = Path(__file__).parent / "data"


def manifest(*names, criticality=1):
    return Manifest.model_validate({"client_id": "t", "authorized_by": "t", "scope": {}, "systems": [
        {"name": n, "criticality": criticality, "confidentiality_years": 7} for n in names]})


def seen(system, algorithm="X25519", count=1, exposure=Exposure.VULNERABLE, usage=Usage.KEY_EXCHANGE,
         confidence=Confidence.HIGH, counted=True, **extra):
    """A finding seen ``count`` times; ``counted`` means those are connections from a log, not probe sightings."""
    return CryptoAsset(
        id=f"{system}-{algorithm}-{usage.value}-{count}", system=system, algorithm=algorithm, usage=usage,
        exposure=exposure, confidence=confidence, discovery_methods=["zeek_logs" if counted else "tls_endpoint"],
        locations=["ssl.log"], evidence=[algorithm], observation_count=count,
        connections=count if counted else None, **extra,
    )


DEFAULT = load_profile("default")


def scored(assets, *systems, profile="default"):
    score(assets, manifest(*systems), load_profile(profile) if isinstance(profile, str) else profile, TODAY)
    return assets


def test_a_classical_key_exchange_matters_less_once_most_of_the_traffic_is_already_hybrid():
    """The point of share: two services each carrying a million classical handshakes are not equally exposed
    if one of them already negotiates ML-KEM for 90% of its connections."""
    alone = seen("legacy", count=1_000_000)
    residue = seen("migrating", count=1_000_000)
    hybrid = seen("migrating", "X25519MLKEM768", count=9_000_000, exposure=Exposure.POST_QUANTUM)
    scored([alone, residue, hybrid], "legacy", "migrating")
    assert alone.traffic_share == 1.0 and residue.traffic_share == 0.1
    base = scored([seen("quiet")], "quiet")[0].risk_score  # same finding, seen once: no traffic weighting
    assert alone.risk_score == min(100, round(base * (1 + PREVALENCE_MAX), 1))
    assert base < residue.risk_score < alone.risk_score
    assert hybrid.risk_score == 0  # post-quantum traffic is counted in the share, never scored


def test_share_is_window_independent_so_a_longer_log_does_not_raise_the_score():
    """A week of logs has seven times the connections of a day; once the volume term is saturated the share,
    and so the score, must be the same."""
    day = scored([seen("s", count=2_000_000), seen("s", "X25519MLKEM768", count=2_000_000,
                                                    exposure=Exposure.POST_QUANTUM)], "s")[0]
    week = scored([seen("s", count=14_000_000), seen("s", "X25519MLKEM768", count=14_000_000,
                                                     exposure=Exposure.POST_QUANTUM)], "s")[0]
    assert day.traffic_share == week.traffic_share == 0.5
    assert day.risk_score == week.risk_score


def test_signature_traffic_does_not_dilute_a_key_exchange_share():
    """Every handshake has a key exchange and a certificate signature; counting them together would halve
    every share for no reason."""
    kex = seen("s", count=1000)
    sig = seen("s", "RSA", count=1000, usage=Usage.SIGNATURE)
    scored([kex, sig], "s")
    assert kex.traffic_share == sig.traffic_share == 1.0


@pytest.mark.parametrize("ruling", [Review.ACCEPTED, Review.FALSE_POSITIVE])
def test_a_ruling_on_one_finding_never_moves_another_findings_score(ruling):
    """Accepting or dismissing B is a decision about B. A's score must be what it was while B was open,
    so readiness changes only by B leaving it, as it always did."""
    def pair(rule_b):
        a, b = seen("pay", count=10_000), seen("pay", "P-256", count=10_000)
        if rule_b:
            b.review, b.decided_by = ruling, "Asha Rao"
        return scored([a, b], "pay")

    (open_a, _), (a, b) = pair(False), pair(True)
    assert a.risk_score == open_a.risk_score and a.traffic_share == 0.5
    assert readiness_score([a, b], manifest("pay"), DEFAULT) == readiness_score([a], manifest("pay"), DEFAULT)


def test_traffic_cannot_make_a_zero_score_or_an_accepted_risk_count():
    """Traffic scales exposure; it is never a reason on its own. A resistant algorithm carrying all the traffic
    stays at 0, a dismissed one stays at 0, and an accepted risk gets no uplift and stays out of readiness."""
    resistant = seen("s", "AES-256", count=10**9, usage=Usage.ENCRYPTION, exposure=Exposure.RESISTANT)
    dismissed = seen("s", "P-384", count=10**9, review=Review.FALSE_POSITIVE, decided_by="Asha Rao")
    busy_accepted = seen("s", "P-256", count=10**9, review=Review.ACCEPTED, decided_by="Asha Rao")
    scored([resistant, dismissed, busy_accepted], "s")
    assert resistant.risk_score == dismissed.risk_score == 0
    quiet_accepted = scored([seen("s", "P-256", review=Review.ACCEPTED, decided_by="A")], "s")[0]
    assert busy_accepted.risk_score == quiet_accepted.risk_score > 0  # keeps its score, gains nothing from traffic
    assert readiness_score([busy_accepted], manifest("s"), DEFAULT) is None


def test_probe_sightings_are_not_traffic_and_keep_the_weighting_from_before_share():
    """Three probes that each saw a finding once are three sightings, not three connections of a busy service.
    Without connection counts the score must be exactly what it was before share existed, whatever traffic
    other findings in the same system carry."""
    probe = seen("s", "RSA", count=3, usage=Usage.SIGNATURE, counted=False)
    other = seen("s", "ECDSA", count=3, usage=Usage.SIGNATURE, counted=False)
    loud = seen("s", "P-256", count=10**6, usage=Usage.SIGNATURE)
    scored([probe, other, loud], "s")
    alone = scored([seen("s", "RSA", count=1, usage=Usage.SIGNATURE, counted=False)], "s")[0].risk_score
    assert probe.risk_score == round(min(100.0, alone * (1 + PREVALENCE_MAX * math.log10(3) / 6)), 1)
    assert probe.risk_score == 56.7  # origin/main 4951f9f scores this finding 56.7
    assert probe.traffic_share is None and other.risk_score == probe.risk_score
    in_code = seen("s", count=50, confidence=Confidence.MEDIUM, counted=False)
    assert scored([in_code], "s")[0].risk_score == scored([seen("s", confidence=Confidence.MEDIUM, counted=False)],
                                                          "s")[0].risk_score


def test_connections_are_counted_only_from_traffic_collectors():
    """The inventory, not the test, decides what is traffic: probe and code sightings never become connections."""
    from qsentinel.engine.inventory import build_inventory
    from qsentinel.knowledge import load_kb

    def ob(collector, count, target):
        return Observation(collector=collector, system="s", target=target, location=f"{target} (x)",
                           algorithm_raw="X25519", usage=Usage.KEY_EXCHANGE, protocol="TLSv1.3",
                           confidence=Confidence.HIGH, count=count)
    [probed] = build_inventory([ob("tls_endpoint", 1, "a:443"), ob("tls_endpoint", 1, "b:443")], load_kb())
    [logged] = build_inventory([ob("tls_endpoint", 1, "a:443"), ob("zeek_logs", 500, "conn"),
                                ob("alb_logs", 20, "alb")], load_kb())
    assert (probed.observation_count, probed.connections) == (2, None)
    assert (logged.observation_count, logged.connections) == (521, 520)


def test_the_uplift_is_bounded_and_a_profile_cannot_raise_it_past_the_ceiling():
    """The calibration hook must not let a profile turn traffic into the dominant term."""
    with pytest.raises(ValidationError):
        Traffic(max_uplift=PREVALENCE_CEILING + 0.01)
    assert Traffic.model_fields["max_uplift"].metadata[-1].le == PREVALENCE_CEILING  # one bound, stated once

    default = load_profile("default")
    off = Profile(**{**default.model_dump(), "traffic": {"max_uplift": 0.0}})
    strong = Profile(**{**default.model_dump(), "traffic": {"max_uplift": PREVALENCE_CEILING, "saturation": 10}})
    base = scored([seen("s")], "s")[0].risk_score
    assert scored([seen("s", count=10**6)], "s", profile=off)[0].risk_score == base
    assert scored([seen("s", count=10)], "s", profile=strong)[0].risk_score == \
        min(100, round(base * (1 + PREVALENCE_CEILING), 1))


def test_shares_are_computed_per_system_and_test_code_apart_rulings_included():
    shares = traffic_shares([seen("a", count=30), seen("a", "P-256", count=10, review=Review.ACCEPTED, decided_by="R"),
                             seen("b", count=5), seen("a", "P-384", count=60, non_production=True),
                             seen("a", "RSA", count=99, counted=False)])
    assert shares == {"a-X25519-key_exchange-30": 0.75, "a-P-256-key_exchange-10": 0.25,
                      "b-X25519-key_exchange-5": 1.0, "a-P-384-key_exchange-60": 1.0}


# tests/data/no_counts: high-confidence findings seen two to four times by probes (no connection counts), in
# systems scored away from the 90/100 clamps, assessed with the code at origin/main 4951f9f. An engagement
# without connection counts must score exactly as it did there. Readiness was 44 there; scoring version 2
# (issue #86) counts ECDH key exchange in edge, seen on b.example (62.5) and c.example (62.0), as one use at its
# worst, 62.5, which makes it 45; scoring version 3 (issue #123) sums the uses worst first, scaled by their total,
# instead of averaging them, which makes it 38. The finding scores, which traffic weighting must not move, are as they were.
MAIN_READINESS = 38
MAIN_SCORES = {"291b3a5522ae": [62.5, "high"], "2947714c7451": [62.5, "high"], "857e5e42c5f3": [62.0, "high"],
               "888255471e91": [62.7, "high"], "ed423ca44c04": [39.6, "medium"]}


def test_an_engagement_without_connection_counts_scores_exactly_as_on_main(tmp_path):
    out = tmp_path / "out"
    shutil.copytree(DATA / "no_counts", out)
    pipeline.assess(out, today=TODAY)
    inventory = json.loads((out / "inventory.json").read_text(encoding="utf-8"))
    assert {a["id"]: [a["risk_score"], a["priority"]] for a in inventory} == MAIN_SCORES
    assert all(a["connections"] is None for a in inventory)
    assert json.loads((out / "run.json").read_text(encoding="utf-8"))["readiness_score"] == MAIN_READINESS


def test_volume_comes_from_connections_not_from_sightings_beside_them():
    """A finding seen by a thousand code or probe sightings and in ten logged connections is a quiet service."""
    mixed = seen("s", count=10)
    mixed.observation_count = 10_000
    ten = scored([seen("t", count=10)], "t")[0]
    assert scored([mixed], "s")[0].risk_score == ten.risk_score


def test_every_traffic_collector_is_a_real_collector():
    """A misspelt name here silently drops that source's connection counts from scoring, so the SIEM searches'
    counts would rank nothing; every name must be a registered collector, the SIEM ones included."""
    from qsentinel.collectors import REGISTRY
    from qsentinel.engine.scoring import TRAFFIC_COLLECTORS

    assert set(REGISTRY) >= TRAFFIC_COLLECTORS
    assert {"splunk_search", "sentinel_query"} <= TRAFFIC_COLLECTORS
