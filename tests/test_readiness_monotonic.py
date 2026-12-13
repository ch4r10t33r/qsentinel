"""Readiness must move the right way (issue #123).

Up to scoring version 2 readiness was 100 minus an average, which is not monotonic: on apache/kafka, removing three
false positives scored below the average took readiness from 23 to 19. A reviewer who triaged false positives, or an
engineer who fixed a medium, was shown a regression, and a pile of low findings propped the score up. These tests
pin the three properties a headline score has to have, over many random estates, both from risks given directly and
end to end through ``score()`` with traffic counts, plus the Kafka case itself and the estates the formula was
chosen on.
"""

import random

import pytest

from helpers import TODAY
from qsentinel.engine.scoring import READINESS_TAIL, SCORING_VERSION, readiness_score, readiness_value, score
from qsentinel.knowledge import load_profile
from qsentinel.manifest import Manifest
from qsentinel.models import Confidence, CryptoAsset, Exposure, Review, Usage

DEFAULT = load_profile("default")
SYSTEMS = {"core": 5, "payments": 4, "tooling": 3, "wiki": 1}
ALGORITHMS = ["RSA", "ECDSA", "X25519", "ECDH", "MD5"]
USAGES = [Usage.KEY_EXCHANGE, Usage.SIGNATURE, Usage.UNKNOWN]
TRIALS = 3000
SCORED_TRIALS = 1000  # each runs score() twice


def manifest():
    return Manifest.model_validate({"client_id": "t", "authorized_by": "t", "scope": {}, "systems": [
        {"name": name, "criticality": c, "confidentiality_years": 7} for name, c in SYSTEMS.items()]})


def finding(n, system, algorithm, usage, risk=0.0, exposure=Exposure.VULNERABLE, connections=None):
    return CryptoAsset(id=f"f{n}", system=system, algorithm=algorithm, usage=usage, exposure=exposure,
                       confidence=Confidence.HIGH, discovery_methods=["zeek_logs" if connections else "source_code"],
                       locations=[f"app.py:{n}"], evidence=[algorithm], observation_count=connections or 1,
                       connections=connections, risk_score=risk)


def random_risk(rng):
    """Mostly anywhere in (0, 100], with the edges drawn on purpose: 0, and exactly 100, often tied."""
    roll = rng.random()
    return 0.0 if roll < 0.05 else 100.0 if roll < 0.2 else round(rng.uniform(0.1, 100), 1)


def random_finding(rng, n, *, traffic=False):
    """Risk-bearing, or now and then inventory, which must never matter. Few systems, algorithms and usages, so
    findings often share a use, and with ``traffic`` a system and usage, whose connections make up the shares."""
    system, usage = rng.choice(list(SYSTEMS)), rng.choice(USAGES)
    connections = rng.choice([None, rng.randint(2, 2_000_000)]) if traffic else None
    if rng.random() < 0.1:
        return finding(n, system, "AES-256", usage, 0.0, Exposure.RESISTANT, connections)
    exposure = rng.choice([Exposure.VULNERABLE, Exposure.CLASSICALLY_WEAK, Exposure.UNKNOWN])
    return finding(n, system, rng.choice(ALGORITHMS), usage, random_risk(rng), exposure, connections)


def readiness(assets):
    return readiness_score(assets, manifest(), DEFAULT)


def scored_readiness(assets):
    """End to end: risks computed by score() from the estate as it stands, as the pipeline does."""
    assets = [a.model_copy() for a in assets]
    score(assets, manifest(), DEFAULT, TODAY)
    return readiness(assets)


def trials(seed, count=TRIALS, *, traffic=False):
    rng = random.Random(seed)
    for _ in range(count):
        yield rng, [random_finding(rng, n, traffic=traffic) for n in range(rng.randint(1, 25))]


def without(estate, i):
    return estate[:i] + estate[i + 1:]


def replaced(estate, i, **update):
    return [a.model_copy(update=update) if j == i else a for j, a in enumerate(estate)]


def test_removing_any_finding_never_lowers_readiness():
    """Property 1, removal: a false positive taken out, or a finding that went away because it was fixed."""
    for rng, estate in trials(1231):
        i = rng.randrange(len(estate))
        if len(estate) > 1:
            assert readiness(without(estate, i)) >= readiness(estate), (estate[i], estate)


@pytest.mark.parametrize("resolve", ["dismissed", "accepted", "migrated"])
def test_resolving_any_finding_never_lowers_readiness(resolve):
    """Property 1, resolution: a person dismisses or accepts it, or the use moves to post-quantum cryptography."""
    update = {"dismissed": {"review": Review.FALSE_POSITIVE, "decided_by": "Asha Rao"},
              "accepted": {"review": Review.ACCEPTED, "decided_by": "Asha Rao"},
              "migrated": {"exposure": Exposure.POST_QUANTUM, "risk_score": 0.0}}[resolve]
    for rng, estate in trials(1232):
        i = rng.randrange(len(estate))
        if (after := readiness(replaced(estate, i, **update))) is not None:
            assert after >= readiness(estate), (estate[i], estate)


def test_adding_any_finding_never_raises_readiness():
    """Property 2: a wider scan that finds more risk can never read as progress, however low the new risk."""
    for rng, estate in trials(1233):
        assert readiness([*estate, random_finding(rng, 999)]) <= readiness(estate), estate


def test_lowering_any_finding_risk_never_lowers_readiness():
    """Property 3: a mitigation that lowers a finding's risk, even below others in the estate, never costs points."""
    for rng, estate in trials(1234):
        i = rng.randrange(len(estate))
        lowered = round(rng.uniform(0, estate[i].risk_score), 1)
        assert readiness(replaced(estate, i, risk_score=lowered)) >= readiness(estate), (estate[i], estate)


def test_removing_a_finding_never_lowers_readiness_end_to_end_with_traffic_counts():
    """A false positive a collector stops reporting takes its connections with it, which raises its siblings'
    traffic shares and so their displayed risk. Readiness must still not fall: it counts traffic by volume alone."""
    for rng, estate in trials(1235, SCORED_TRIALS, traffic=True):
        i = rng.randrange(len(estate))
        if len(estate) > 1:
            assert scored_readiness(without(estate, i)) >= scored_readiness(estate), (estate[i], estate)


def test_adding_a_finding_never_raises_readiness_end_to_end_with_traffic_counts():
    """A new finding with heavy traffic lowers its siblings' shares; readiness must not rise because of it."""
    for rng, estate in trials(1236, SCORED_TRIALS, traffic=True):
        new = random_finding(rng, 999, traffic=True)
        assert scored_readiness([*estate, new]) <= scored_readiness(estate), (new, estate)


def test_fewer_connections_never_lower_readiness_end_to_end():
    """Property 3 through score(): less traffic on a finding lowers its risk, and so cannot lower readiness."""
    for rng, estate in trials(1237, SCORED_TRIALS, traffic=True):
        i = rng.randrange(len(estate))
        if (count := estate[i].connections) and count > 2:
            fewer = rng.randint(2, count - 1)
            after = replaced(estate, i, connections=fewer, observation_count=fewer)
            assert scored_readiness(after) >= scored_readiness(estate), (estate[i], estate)


def test_moving_a_finding_to_a_less_critical_system_never_lowers_readiness_end_to_end():
    """Criticality acts through each finding's risk, computed by score(): moving a use (every finding of one
    system, algorithm and usage) from a core system to a peripheral one lowers its risk, and must not lower
    readiness. The whole use moves: moving one of its findings would leave the use behind and start another."""
    order = sorted(SYSTEMS, key=SYSTEMS.get)  # least critical first
    for rng, estate in trials(1238, SCORED_TRIALS, traffic=True):
        chosen = rng.choice(estate)
        here = order.index(chosen.system)
        if here == 0:
            continue
        to = order[rng.randrange(here)]
        use = (chosen.system, chosen.algorithm, chosen.usage)
        lower = [a.model_copy(update={"system": to}) if (a.system, a.algorithm, a.usage) == use else a
                 for a in estate]
        assert scored_readiness(lower) >= scored_readiness(estate), (chosen, to, estate)


def test_a_test_or_fixture_finding_leaves_readiness_unchanged():
    """Tests, examples and scripts protect nothing in production: however risky, they neither lower nor raise it."""
    for rng, estate in trials(1239, 500):
        fixture = random_finding(rng, 999).model_copy(update={"non_production": True, "risk_score": 100.0})
        assert readiness([*estate, fixture]) == readiness(estate)
        assert scored_readiness([*estate, fixture]) == scored_readiness(estate)


def kafka(*, with_false_positives):
    """apache/kafka (trunk 7aff26c), its risk-bearing uses. PR #120 removed the native-image RSA findings (78, 68)
    and moved the Dockerfile's RSA (62) to tests: all below the average of what was left."""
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
    assert (readiness(before), readiness(after)) == (16, 25)  # 23 and 19 under scoring version 2
    assert SCORING_VERSION == 3


def value(*groups):
    """readiness_value of ``count`` uses at ``risk`` for each (count, risk) given."""
    return readiness_value([risk for count, risk in groups for _ in range(count)])


def test_the_formula_is_exactly_the_documented_one_over_every_use():
    """Pinned to the last digit, so the worst-first sum cannot be cut short (at the top 8 uses, say) and the tail
    cannot leave any use out: (100 - (r1/2 + r2/4 + ...)) x 2000 / (2000 + r1 + r2 + ...)."""
    assert READINESS_TAIL == 2000
    assert value((10, 90)) == pytest.approx((100 - 90 * (1 - 2 ** -10)) * 2000 / 2900, rel=1e-12)
    assert value((1, 90), (200, 20)) == pytest.approx(
        (100 - 45 - 20 * (0.5 - 2 ** -201)) * 2000 / (2000 + 90 + 4000), rel=1e-12)
    assert readiness_value([]) == 100


def test_the_worst_uses_dominate_and_every_use_still_counts():
    """The estates the formula was chosen on (docs/CALIBRATION.md, issue #123)."""
    assert round(value((1, 90))) == 53
    assert round(value((30, 45))) == 33  # thirty mediums: well below one critical
    assert round(value((10, 45))) == 45  # twenty of the thirty fixed: visible progress
    assert round(value((3, 70))) == 35 and round(value((7, 75))) == 20  # a handful of highs is not near 0
    assert round(value((6, 75))) == 21  # the seventh high still shows
    assert round(value((3, 90))) == 19 > round(value((10, 90))) == 7
    # One low fixed among two hundred: small, but visible to one decimal place.
    assert value((199, 20)) - value((200, 20)) >= 0.05
