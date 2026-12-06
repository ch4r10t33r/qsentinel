"""Traffic share in the risk score (issue #13).

The weighting is a judgment, not yet calibrated on engagement data, so these tests pin the properties that
must hold whatever numbers a calibration settles on: traffic only ever scales a score that exposure already
gives, it is bounded, it is measured as a share of what the system does (so a longer log window does not raise
it), and an engagement with no connection counts scores exactly as it did before traffic was used at all.
"""

import json
import socket
from pathlib import Path

import pytest
from pydantic import ValidationError

from helpers import TODAY
from qsentinel import pipeline
from qsentinel.engine.scoring import PREVALENCE_CEILING, PREVALENCE_MAX, readiness_score, score, traffic_shares
from qsentinel.knowledge import Profile, Traffic, load_profile
from qsentinel.manifest import Manifest
from qsentinel.models import Confidence, CryptoAsset, Exposure, Review, Usage

ROOT = Path(__file__).parent.parent


def manifest(*names, criticality=1):
    return Manifest.model_validate({"client_id": "t", "authorized_by": "t", "scope": {}, "systems": [
        {"name": n, "criticality": criticality, "confidentiality_years": 7} for n in names]})


def seen(system, algorithm="X25519", count=1, exposure=Exposure.VULNERABLE, usage=Usage.KEY_EXCHANGE,
         confidence=Confidence.HIGH, **extra):
    return CryptoAsset(
        id=f"{system}-{algorithm}-{usage.value}-{count}", system=system, algorithm=algorithm, usage=usage,
        exposure=exposure, confidence=confidence, discovery_methods=["zeek_logs"], locations=["ssl.log"],
        evidence=[algorithm], observation_count=count, **extra,
    )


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


def test_a_dismissed_finding_has_no_traffic_and_takes_no_share():
    """A false positive's connections are not real traffic of that kind: they must neither score nor dilute
    the real finding beside it."""
    real = seen("s", count=1000)
    false = seen("s", "P-256", count=1000, review=Review.FALSE_POSITIVE, decided_by="Asha Rao")
    scored([real, false], "s")
    assert false.risk_score == 0 and false.traffic_share is None
    assert real.traffic_share == 1.0


def test_traffic_cannot_make_a_zero_score_or_an_accepted_risk_count():
    """Traffic scales exposure; it is never a reason on its own. A resistant algorithm carrying all the traffic
    stays at 0, and an accepted risk stays out of readiness however busy it is."""
    resistant = seen("s", "AES-256", count=10**9, usage=Usage.ENCRYPTION, exposure=Exposure.RESISTANT)
    scored([resistant], "s")
    assert resistant.risk_score == 0

    open_ = seen("s", count=10)
    quiet = scored([open_], "s")
    without = readiness_score(quiet, manifest("s"))
    busy_accepted = seen("s", "P-256", count=10**9, review=Review.ACCEPTED, decided_by="Asha Rao")
    both = scored([seen("s", count=10), busy_accepted], "s")
    assert busy_accepted.risk_score > 0  # the accepted finding keeps its score, as accepted risks do...
    assert readiness_score(both, manifest("s")) == without  # ...but no amount of traffic moves readiness
    assert busy_accepted.traffic_share is None  # it takes no share from the open finding beside it
    assert busy_accepted.risk_score == scored([seen("s", "P-256", review=Review.ACCEPTED, decided_by="A")], "s")[0].risk_score


def test_absent_counts_leave_the_score_exactly_as_it_was():
    """Static findings (code, dependencies) and a single probe carry no traffic. Their scores must not move,
    whatever traffic other findings in the same system carry."""
    in_code = seen("s", count=50, confidence=Confidence.MEDIUM)
    probe = seen("s", "P-384", count=1)
    loud = seen("s", "P-256", count=10**6)
    scored([in_code, probe, loud], "s")
    alone_code, alone_probe = scored([seen("s", count=50, confidence=Confidence.MEDIUM), seen("s", "P-384")], "s")
    assert (in_code.risk_score, probe.risk_score) == (alone_code.risk_score, alone_probe.risk_score)
    assert in_code.traffic_share is None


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


def test_shares_are_computed_per_system_and_test_code_apart():
    shares = traffic_shares([seen("a", count=30), seen("a", "P-256", count=10), seen("b", count=5),
                             seen("a", "P-384", count=60, non_production=True)])
    assert shares == {"a-X25519-key_exchange-30": 0.75, "a-P-256-key_exchange-10": 0.25,
                      "b-X25519-key_exchange-5": 1.0, "a-P-384-key_exchange-60": 1.0}


# Scores of the example engagement as computed before traffic share existed (main at 4951f9f). The example has
# no connection counts, so any change here means the new weighting moved an engagement it must not touch.
EXAMPLE_READINESS = 23
EXAMPLE_SCORES = {
    "012b9f07c309": [90.0, "high"], "09f9c2aaedc7": [90.0, "high"], "0bdbacda8812": [54.0, "medium"],
    "179169de32e6": [90.0, "medium"], "41ad118fbfcb": [100.0, "medium"], "66e9b84623a6": [100.0, "high"],
    "7eaa5c0eb347": [90.0, "high"], "8425cd54e423": [90.0, "high"], "ab1324a95795": [90.0, "medium"],
    "dedf2cad1d8c": [100.0, "medium"], "e67c8a3d1fe3": [100.0, "high"], "e6bf92588a87": [0.0, "low"],
    "edfa080270fc": [0.0, "low"], "f756c4f9d37f": [90.0, "high"],
}


def test_the_example_engagement_scores_exactly_as_before(tmp_path, monkeypatch):
    monkeypatch.chdir(ROOT)  # the example names its paths relative to the repository
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("no network")))
    out = tmp_path / "out"
    pipeline.collect(Path("examples/engagement.yaml"), out)
    pipeline.assess(out, today=TODAY)
    inventory = json.loads((out / "inventory.json").read_text(encoding="utf-8"))
    assert {a["id"]: [a["risk_score"], a["priority"]] for a in inventory} == EXAMPLE_SCORES
    assert json.loads((out / "run.json").read_text(encoding="utf-8"))["readiness_score"] == EXAMPLE_READINESS
