"""Risk scoring. Deterministic: same inventory + manifest + profile always gives the same scores."""

from __future__ import annotations

from datetime import date

from ..knowledge import Profile
from ..manifest import Manifest
from ..models import CryptoAsset, Exposure, Priority, Review, Usage

EXPOSURE_WEIGHT = {
    Exposure.VULNERABLE: 1.0,
    Exposure.CLASSICALLY_WEAK: 0.6,
    Exposure.UNKNOWN: 0.5,  # unknown is not safe: it scores until someone resolves it
    Exposure.REDUCED_MARGIN: 0.2,
    Exposure.RESISTANT: 0.0,
    Exposure.POST_QUANTUM: 0.0,
}
BANDS = [(80, Priority.CRITICAL), (60, Priority.HIGH), (30, Priority.MEDIUM)]
# Usages whose compromise exposes recorded traffic. Unknown usage is treated as the worse case.
CONFIDENTIALITY = {Usage.KEY_EXCHANGE, Usage.ENCRYPTION, Usage.UNKNOWN}


def score(assets: list[CryptoAsset], manifest: Manifest, profile: Profile, today: date) -> None:
    systems = {s.name: s for s in manifest.systems}
    horizon = max(1, profile.crqc_horizon_year - today.year)
    for asset in assets:
        if dismissed(asset):
            asset.hndl_exposed, asset.risk_score, asset.priority = False, 0.0, Priority.LOW
            continue
        system = systems[asset.system]
        shelf_life = system.confidentiality_years
        if shelf_life is None:
            shelf_life = profile.confidentiality_years.get(system.data_classification, 0)
        migration = profile.migration_years["vendor_managed" if system.vendor_managed else "default"]
        confidential = asset.usage in CONFIDENTIALITY

        # Mosca's inequality: data recorded today is at risk if it must stay secret for longer
        # than the time left before a quantum computer, less the time needed to migrate.
        # Signatures cannot be harvested, so only migration lead time drives their urgency.
        asset.hndl_exposed = (
            asset.exposure is Exposure.VULNERABLE and confidential and shelf_life + migration > horizon
        )
        urgency = min(1.0, ((shelf_life + migration) if confidential else migration) / horizon)

        w = profile.weights
        asset.risk_score = round(
            100 * EXPOSURE_WEIGHT[asset.exposure]
            * (w["base"] + w["criticality"] * system.criticality / 5 + w["urgency"] * urgency),
            1,
        )
        asset.priority = next((p for floor, p in BANDS if asset.risk_score >= floor), Priority.LOW)


def dismissed(asset: CryptoAsset) -> bool:
    """Only a person can clear a finding; an agent's false-positive verdict is advice."""
    return asset.review is Review.FALSE_POSITIVE and bool(asset.decided_by)


def readiness_score(assets: list[CryptoAsset]) -> int | None:
    """100 = nothing found carries quantum risk. Only as good as the coverage behind it."""
    assets = [a for a in assets if not dismissed(a)]
    if not assets:
        return None
    return round(100 - sum(a.risk_score for a in assets) / len(assets))
