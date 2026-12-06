"""Risk scoring. Deterministic: same inventory + manifest + profile always gives the same scores."""

from __future__ import annotations

import math
from datetime import date

from ..knowledge import Profile
from ..manifest import Manifest, System
from ..models import Confidence, CryptoAsset, Exposure, FindingKind, Priority, Review, Usage
from .impact import attacker_gain

EXPOSURE_WEIGHT = {
    Exposure.VULNERABLE: 1.0,
    Exposure.CLASSICALLY_WEAK: 0.6,
    Exposure.UNKNOWN: 0.5,  # unknown is not safe: it scores until someone resolves it
    Exposure.REDUCED_MARGIN: 0.2,  # only where the profile requires CNSA 2.0; otherwise 0
    Exposure.RESISTANT: 0.0,
    Exposure.POST_QUANTUM: 0.0,
}
BANDS = [(80, Priority.CRITICAL), (60, Priority.HIGH), (30, Priority.MEDIUM)]
# No public break exists, so exposure is a migration priority and never an emergency.
# Critical is kept for defects and for exposure after a recorded public break.
EXPOSURE_CAP = Priority.HIGH
# Tests, examples and scripts protect nothing in production. They are listed, so the pattern is
# not copied into shipped code, but never ranked above low or counted in the readiness score.
NON_PRODUCTION_CAP = Priority.LOW
# A library being present does not show its vulnerable algorithms are used. Until the system's
# own code is seen using the same algorithm, a dependency finding is a lead, not a confirmed use.
UNCONFIRMED_DEPENDENCY_CAP = Priority.MEDIUM
# Usages whose compromise exposes recorded traffic. Unknown usage is treated as the worse case.
CONFIDENTIALITY = {Usage.KEY_EXCHANGE, Usage.ENCRYPTION, Usage.UNKNOWN}
_SEVERITY = list(Priority)  # most severe first
# Traffic seen using a finding raises its score by up to this share: a key exchange carrying a million
# connections matters more than one seen once. Log-scaled, so it reaches the maximum at 10^6
# connections and never outweighs exposure, criticality or urgency. Priority caps still apply after it.
PREVALENCE_MAX = 0.15
PREVALENCE_SATURATION = 1_000_000


def prevalence(asset: CryptoAsset) -> float:
    """1.0 unless the finding was observed in use; then 1 + PREVALENCE_MAX x log10(connections) / 6."""
    if asset.confidence is not Confidence.HIGH or asset.observation_count <= 1:
        return 1.0
    share = min(1.0, math.log10(asset.observation_count) / math.log10(PREVALENCE_SATURATION))
    return 1 + PREVALENCE_MAX * share


def exposure_weight(exposure: Exposure, profile: Profile) -> float:
    if exposure is Exposure.REDUCED_MARGIN and not profile.cnsa_alignment:
        return 0.0
    return EXPOSURE_WEIGHT[exposure]


def confidentiality_years(system: System, profile: Profile) -> int:
    if system.confidentiality_years is not None:
        return system.confidentiality_years
    return profile.confidentiality_years.get(system.data_classification, 0)


def band(risk_score: float, capped: bool) -> Priority:
    priority = next((p for floor, p in BANDS if risk_score >= floor), Priority.LOW)
    if capped and _SEVERITY.index(priority) < _SEVERITY.index(EXPOSURE_CAP):
        return EXPOSURE_CAP
    return priority


def score(assets: list[CryptoAsset], manifest: Manifest, profile: Profile, today: date) -> None:
    systems = {s.name: s for s in manifest.systems}
    horizon = max(1, profile.crqc_horizon_year - today.year)
    in_code = {(a.system, a.algorithm) for a in assets if a.package is None and not a.non_production}
    for asset in assets:
        # Only a direct dependency is credited with the code's use of an algorithm: a transitive one may
        # sit unused behind a library the code never calls for it.
        asset.used_in_code = asset.package is not None and bool(asset.package.direct) \
            and (asset.system, asset.algorithm) in in_code
        if dismissed(asset) or asset.kind is FindingKind.RUNTIME:  # runtime: confirmed there, not rated
            asset.hndl_exposed, asset.risk_score, asset.priority = False, 0.0, Priority.LOW
            asset.attacker_gain = ""
            continue
        system = systems[asset.system]
        shelf_life = confidentiality_years(system, profile)
        migration = profile.migration_years["vendor_managed" if system.vendor_managed else "default"]
        confidential = asset.usage in CONFIDENTIALITY
        vulnerable = asset.exposure is Exposure.VULNERABLE

        # Mosca's inequality: data recorded today is at risk if it must stay secret for longer
        # than the time left before a quantum computer, less the time needed to migrate.
        asset.hndl_exposed = vulnerable and confidential and shelf_life + migration > horizon
        # Signatures cannot be harvested, so normally only migration lead time drives their
        # urgency. Records kept as evidence are the exception: once the scheme can be forged,
        # a forged record dated in the past is indistinguishable from a genuine one.
        evidence = system.evidence_years if asset.usage is Usage.SIGNATURE else 0
        asset.evidence_exposed = vulnerable and evidence > 0 and evidence + migration > horizon
        lifetime = shelf_life if confidential else evidence
        urgency = min(1.0, (lifetime + migration) / horizon)
        if asset.publicly_broken:
            urgency = 1.0  # the time left is zero

        w = profile.weights
        asset.risk_score = round(min(
            100.0,
            100 * exposure_weight(asset.exposure, profile)
            * (w["base"] + w["criticality"] * system.criticality / 5 + w["urgency"] * urgency) * prevalence(asset),
        ), 1)
        capped = asset.kind is FindingKind.EXPOSURE and not asset.publicly_broken
        asset.priority = band(asset.risk_score, capped)
        if asset.package is not None and not asset.used_in_code and \
                _SEVERITY.index(asset.priority) < _SEVERITY.index(UNCONFIRMED_DEPENDENCY_CAP):
            asset.priority = UNCONFIRMED_DEPENDENCY_CAP
        if asset.non_production:
            asset.priority = NON_PRODUCTION_CAP
        asset.attacker_gain = attacker_gain(asset, shelf_life, evidence) if asset.risk_score > 0 else ""


def dismissed(asset: CryptoAsset) -> bool:
    """Only a person can clear a finding; an agent's false-positive verdict is advice."""
    return asset.review is Review.FALSE_POSITIVE and bool(asset.decided_by)


def accepted(asset: CryptoAsset) -> bool:
    """A person accepted the risk. The finding is real and keeps its score, and the report lists it apart,
    but it is not open work: it does not move readiness. Like dismissal, only a person can do this."""
    return asset.review is Review.ACCEPTED and bool(asset.decided_by)


def readiness_score(assets: list[CryptoAsset], manifest: Manifest) -> int | None:
    """100 = nothing found carries quantum risk. Only as good as the coverage behind it.

    100 minus the average finding score, each weighted by its system's criticality (1-5): a finding
    in a core system moves readiness five times as much as one in a peripheral system.
    Non-production findings are left out: a test fixture neither lowers nor raises readiness. So is
    what is decided at run time (a TLS context in code): averaged in, it would move the score either way.
    So are accepted risks: accepting one is a decision about it, not progress, and must neither lower nor
    raise it.
    """
    criticality = {s.name: s.criticality for s in manifest.systems}
    assets = [a for a in assets if not dismissed(a) and not accepted(a) and not a.non_production
              and a.kind is not FindingKind.RUNTIME]
    if not assets:
        return None
    weights = [criticality[a.system] for a in assets]
    return round(100 - sum(w * a.risk_score for w, a in zip(weights, assets, strict=True)) / sum(weights))
