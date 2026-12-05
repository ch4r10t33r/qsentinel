"""Which areas of the estate were examined. Computed, not asserted: a collector must have run."""

from __future__ import annotations

from ..decisions import Decision
from ..knowledge import CoverageArea
from ..manifest import Manifest
from ..models import AreaStatus, Coverage


def area_statuses(
    areas: list[CoverageArea], coverage: list[Coverage], manifest: Manifest, manual: dict[str, Decision],
) -> list[AreaStatus]:
    ran = [c for c in coverage if c.ok]
    out = []
    for area in areas:
        by = sorted({f"{c.collector} on {c.system}" for c in ran if c.collector in area.covered_by})
        if by:
            status, detail = "covered", ", ".join(by)
        elif decision := manual.get(area.id):
            status, detail = "covered_manually", f"{decision.by}, {decision.at[:10]}: {decision.reason}"
        elif reason := manifest.not_applicable.get(area.id):
            status, detail = "not_applicable", reason
        else:
            status, detail = "not_covered", area.includes
        out.append(AreaStatus(id=area.id, name=area.name, status=status, detail=detail))
    return out
