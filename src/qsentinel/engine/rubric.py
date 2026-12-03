"""Scores the readiness rubric. Deterministic: evidence dimensions are computed here,
reviewer dimensions take the level a named person recorded. Nothing is assumed met."""

from __future__ import annotations

from ..decisions import Decision
from ..knowledge import Rubric
from ..manifest import Manifest
from ..models import Coverage, CryptoAsset, Exposure
from .scoring import dismissed

MAX_LEVEL = 4


def _systems_scanned(assets, coverage, manifest) -> tuple[int, int]:
    failed = {c.system for c in coverage if not c.ok}
    return len({c.system for c in coverage if c.ok} - failed), len(manifest.systems)


def _priority_systems_protected(assets, coverage, manifest) -> tuple[int, int]:
    scanned = {c.system for c in coverage if c.ok}
    priority = [s.name for s in manifest.systems if s.criticality >= 4 and s.name in scanned]
    exposed = {a.system for a in assets if a.hndl_exposed}
    return sum(name not in exposed for name in priority), len(priority)


def _public_key_migrated(assets, coverage, manifest) -> tuple[int, int]:
    public_key = [
        a for a in assets if not dismissed(a) and a.exposure in (Exposure.VULNERABLE, Exposure.POST_QUANTUM)
    ]
    return sum(a.exposure is Exposure.POST_QUANTUM for a in public_key), len(public_key)


METRICS = {
    "systems_scanned": _systems_scanned,
    "priority_systems_protected": _priority_systems_protected,
    "public_key_migrated": _public_key_migrated,
}


def assess_rubric(
    rubric: Rubric, assets: list[CryptoAsset], coverage: list[Coverage], manifest: Manifest,
    ratings: dict[str, Decision],
) -> list[dict]:
    """One row per dimension. `level` is None when there is nothing to score it from."""
    rows = []
    for d in rubric.dimensions:
        level, next_step = None, ""
        if d.scored_by == "evidence":
            good, total = METRICS[d.metric](assets, coverage, manifest)
            if total:
                level = sum(good / total >= t for t in d.thresholds)
                evidence = f"{good} of {total} {d.measure}. {d.caveat}".strip()
                if level < MAX_LEVEL:
                    next_step = f"Reach {d.thresholds[level]:.0%} (now {good / total:.0%})."
            else:
                evidence = "Not measurable: this evidence holds nothing to score it from."
        elif rating := ratings.get(d.id):
            level = rating.level
            evidence = f"{d.levels[level]} ({rating.by}, {rating.at[:10]}: {rating.reason})"
            if level < MAX_LEVEL:
                next_step = d.levels[level + 1]
        else:
            evidence = "Not rated by a reviewer."
            next_step = f"Rate with `qsentinel rate <dir> {d.id} <0-4> --by <name> --reason <evidence>`."
        rows.append({
            "id": d.id, "name": d.name, "milestone": d.milestone, "scored_by": d.scored_by,
            "level": level, "evidence": evidence, "next": next_step,
        })
    return rows


def milestone_status(rows: list[dict], year: str) -> str:
    """A milestone is only as far along as its weakest dimension; an unscored one is not credited."""
    mine = [r for r in rows if r["milestone"] == year]
    if not mine:
        return "Not covered by the rubric"
    unscored = [r["name"] for r in mine if r["level"] is None]
    if unscored:
        return "Not evidenced: no score for " + ", ".join(unscored)
    weakest = min(mine, key=lambda r: r["level"])
    if weakest["level"] == MAX_LEVEL:
        return "Met"
    return f"Level {weakest['level']} of {MAX_LEVEL}, held back by {weakest['name']}"
