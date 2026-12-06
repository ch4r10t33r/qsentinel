"""Which areas of the estate were examined. Computed, not asserted: a collector must have run."""

from __future__ import annotations

import ipaddress

from ..collectors import REGISTRY
from ..decisions import Decision
from ..knowledge import CoverageArea
from ..manifest import Manifest
from ..models import AreaStatus, Coverage

_HOP_NAME = {"external": "internet-facing", "internal": "internal"}


def hop(record: Coverage, manifest: Manifest) -> str | None:
    """The hop a collector run examined: its target's declared exposure, else its system's, else what
    an IP-address target shows (private or loopback is internal, globally routable is external). A
    hostname is not guessed: names resolve differently inside and outside a network. Nor is the address of
    a SIEM: it is where the telemetry was read, not where the connections were."""
    system = next(s for s in manifest.systems if s.name == record.system)
    target = next((t for t in system.targets if t.collector == record.collector and t.target == record.target), None)
    if declared := (target.exposure if target else None) or system.exposure:
        return declared
    if (collector := REGISTRY.get(record.collector)) and not collector.target_is_endpoint:
        return None
    host = record.target.rsplit(":", 1)[0].strip("[]") if record.target.count(":") <= 1 or "]" in record.target \
        else record.target
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    return "external" if address.is_global else "internal" if address.is_private or address.is_loopback else None


def _examined(record: Coverage, area: CoverageArea) -> bool:
    """A search that returned no SSH says nothing about SSH, though its collector could have read it."""
    collector = REGISTRY.get(record.collector)
    if not (area.protocol and collector and collector.covers_what_it_reports):
        return True
    return any(p.upper().startswith(area.protocol) for p in record.protocols)


def area_statuses(
    areas: list[CoverageArea], coverage: list[Coverage], manifest: Manifest, manual: dict[str, Decision],
) -> list[AreaStatus]:
    """One status per area, or per area and hop for areas split by exposure.

    A manual review or an agreed absence recorded against the whole area settles each of its hops.
    """
    out = []
    for area in areas:
        ran = [c for c in coverage if c.ok and c.collector in area.covered_by and _examined(c, area)]
        for area_id in area.ids:
            name, mine, undeclared = area.name, ran, []
            if area.split_by_exposure:
                wanted = area_id.rsplit(".", 1)[1]
                name = f"{area.name} ({_HOP_NAME[wanted]})"
                mine = [c for c in ran if hop(c, manifest) == wanted]
                undeclared = sorted({f"{c.collector} on {c.system}" for c in ran if hop(c, manifest) is None})
            by = sorted({f"{c.collector} on {c.system}" for c in mine})
            if by:
                status, detail = "covered", ", ".join(by)
                if all(c.collector in area.partly for c in mine):
                    detail += ". Partly: " + "; ".join(f"{name} {area.partly[name]}"
                                                      for name in sorted({c.collector for c in mine}))
            elif decision := manual.get(area_id) or manual.get(area.id):
                status, detail = "covered_manually", f"{decision.by}, {decision.at[:10]}: {decision.reason}"
            elif reason := manifest.not_applicable.get(area_id) or manifest.not_applicable.get(area.id):
                status, detail = "not_applicable", reason
            else:
                status, detail = "not_covered", area.includes
                if undeclared:
                    detail += (f". Not counted: {', '.join(undeclared)} ran, but the manifest does not declare "
                               "whether that target is external or internal")
            out.append(AreaStatus(id=area_id, name=name, status=status, detail=detail))
    return out
