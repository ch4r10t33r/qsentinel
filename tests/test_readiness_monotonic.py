"""Readiness must move the right way (issue #123).

Up to scoring version 2 readiness was 100 minus an average, which is not monotonic: on apache/kafka, removing three
false positives scored below the average took readiness from 23 to 19. A reviewer who triaged false positives, or an
engineer who fixed a medium, was shown a regression, and a pile of low findings propped the score up. These tests
pin the three properties a headline score has to have, over many random estates, plus the Kafka case itself.
"""

import random

import pytest

from qsentinel.engine.scoring import SCORING_VERSION, readiness_score
from qsentinel.knowledge import load_profile
from qsentinel.manifest import Manifest
from qsentinel.models import Confidence, CryptoAsset, Exposure, Review, Usage

DEFAULT = load_profile("default")
SYSTEMS = {"core": 5, "payments": 4, "tooling": 3, "wiki": 1}
ALGORITHMS = ["RSA", "ECDSA", "X25519", "ECDH", "MD5"]
USAGES = [Usage.KEY_EXCHANGE, Usage.SIGNATURE, Usage.UNKNOWN]
TRIALS = 1500


def manifest():
    return Manifest.model_validate({"client_id": "t", "authorized_by": "t", "scope": {}, "systems": [
        {"name": name, "criticality": c} for name, c in SYSTEMS.items()]})


def finding(n, system, algorithm, usage, risk, exposure=Exposure.VULNERABLE):
    return CryptoAsset(id=f"f{n}", system=system, algorithm=algorithm, usage=usage, exposure=exposure,
                       confidence=Confidence.HIGH, discovery_methods=["source_code"], locations=[f"app.py:{n}"],
                       evidence=[algorithm], observation_count=1, risk_score=risk)


def random_finding(rng, n):
    """Risk-bearing, or now and then inventory, which must never matter. Few systems, algorithms and usages, so
    findings often share a use and the worst-finding-per-use rule is exercised too."""
    if rng.random() < 0.1:
        return finding(n, rng.choice(list(SYSTEMS)), "AES-256", Usage.ENCRYPTION, 0.0, Exposure.RESISTANT)
    return finding(n, rng.choice(list(SYSTEMS)), rng.choice(ALGORITHMS), rng.choice(USAGES),
                   round(rng.uniform(1, 100), 1), rng.choice([Exposure.VULNERABLE, Exposure.CLASSICALLY_WEAK]))


def random_estate(rng):
    return [random_finding(rng, n) for n in range(rng.randint(1, 25))]


def readiness(assets):
    return readiness_score(assets, manifest(), DEFAULT)


def trials(seed):
    rng = random.Random(seed)
    for _ in range(TRIALS):
        yield rng, random_estate(rng)


def test_removing_any_finding_never_lowers_readiness():
    """Property 1, removal: a false positive taken out, or a finding that went away because it was fixed."""
    for rng, estate in trials(1231):
        gone = rng.randrange(len(estate))
        rest = estate[:gone] + estate[gone + 1:]
        if rest:
            assert readiness(rest) >= readiness(estate), (estate[gone], estate)


@pytest.mark.parametrize("resolve", ["dismissed", "accepted", "migrated"])
def test_resolving_any_finding_never_lowers_readiness(resolve):
    """Property 1, resolution: a person dismisses or accepts it, or the use moves to post-quantum cryptography."""
    for rng, estate in trials(1232):
        target = rng.choice(estate)
        if resolve == "migrated":
            resolved = target.model_copy(update={"exposure": Exposure.POST_QUANTUM, "risk_score": 0.0})
        else:
            review = Review.FALSE_POSITIVE if resolve == "dismissed" else Review.ACCEPTED
            resolved = target.model_copy(update={"review": review, "decided_by": "Asha Rao"})
        after = [resolved if a is target else a for a in estate]
        if (score := readiness(after)) is not None:
            assert score >= readiness(estate), (target, estate)


def test_adding_any_finding_never_raises_readiness():
    """Property 2: a wider scan that finds more risk can never read as progress, however low the new risk."""
    for rng, estate in trials(1233):
        assert readiness([*estate, random_finding(rng, 999)]) <= readiness(estate), estate


def test_lowering_any_finding_risk_never_lowers_readiness():
    """Property 3: a mitigation that lowers a finding's risk, even below others in the estate, never costs points."""
    for rng, estate in trials(1234):
        target = rng.choice(estate)
        lowered = target.model_copy(update={"risk_score": round(rng.uniform(0, target.risk_score), 1)})
        assert readiness([lowered if a is target else a for a in estate]) >= readiness(estate), (target, estate)


def kafka(*, with_false_positives):
    """apache/kafka (trunk 7aff26c), its risk-bearing uses as assessed under scoring version 2. PR #120 removed the
    native-image RSA findings (78, 68) and moved the Dockerfile's RSA (62) to tests: all below the average."""
    shipped = [finding(1, "payments", "X25519", Usage.KEY_EXCHANGE, 84.0),
               finding(2, "core", "RSA", Usage.SIGNATURE, 80.0),
               finding(3, "core", "ECDSA", Usage.SIGNATURE, 80.0)]
    false_positives = [finding(4, "tooling", "RSA", Usage.UNKNOWN, 78.0),
                       finding(5, "tooling", "RSA", Usage.SIGNATURE, 68.0),
                       finding(6, "wiki", "RSA", Usage.SIGNATURE, 62.0)]
    return shipped + false_positives if with_false_positives else shipped


def test_removing_kafkas_below_average_false_positives_does_not_lower_readiness():
    before, after = kafka(with_false_positives=True), kafka(with_false_positives=False)
    # The shape of the bug: what was removed scored below the average of what was left, so the mean rose.
    mean = lambda assets: sum(a.risk_score for a in assets) / len(assets)  # noqa: E731
    assert mean(before) < mean(after)
    assert (readiness(before), readiness(after)) == (20, 28)  # 23 and 19 under scoring version 2
    assert SCORING_VERSION == 3


def test_a_few_critical_uses_score_far_below_many_low_ones_and_real_estates_do_not_saturate():
    """Monotonic alternatives such as a product or a capped sum fall to 0 for any real repository. This one is
    never below 100 minus the worst risk, so many low uses cannot outweigh a few critical ones."""
    critical = [finding(n, "core", ALGORITHMS[n], USAGES[0], 90.0) for n in range(3)]
    low = [finding(n, "wiki", ALGORITHMS[n % 5], USAGES[n % 3], 25.0) for n in range(15)]
    assert readiness(critical) == 21
    assert readiness(low) == 75
    assert readiness(critical[:1]) == 55  # one critical use, half its risk
    assert readiness(kafka(with_false_positives=True)) > 0
