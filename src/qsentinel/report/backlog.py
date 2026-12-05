"""The inventory as a migration backlog a delivery team can import into its tracker.

One work item per system, fix route and owner: findings that one change fixes belong in one
ticket, and supplier-owned findings go to that supplier. Items are ordered by their most urgent
finding, then by route, cheapest first. Only findings that carry risk in shipped code are
included; a finding still awaiting a person's ruling is included and labelled so.
"""

from __future__ import annotations

import csv
import io
import json
from collections import defaultdict

from ..engine.scoring import dismissed
from ..models import CryptoAsset, FixRoute, Priority

_PRIORITY = list(Priority)
_ROUTE = list(FixRoute)
_ROUTE_TITLE = {
    FixRoute.CONFIGURATION: "Change configuration",
    FixRoute.CERTIFICATE_REISSUE: "Reissue certificates",
    FixRoute.KEY_REPLACEMENT: "Replace keys",
    FixRoute.DEPENDENCY_UPGRADE: "Upgrade dependencies",
    FixRoute.CODE_CHANGE: "Change code",
    FixRoute.VENDOR: "Obtain a supplier plan",
    FixRoute.UNKNOWN: "Decide a remediation",
}
COLUMNS = ["Summary", "Priority", "System", "Fix route", "Owner", "Findings", "Labels", "Description", "Finding IDs"]


def _actionable(a: CryptoAsset) -> bool:
    return a.risk_score > 0 and not a.non_production and not dismissed(a)


def items(assets: list[CryptoAsset]) -> list[dict]:
    groups: dict[tuple[str, FixRoute, str], list[CryptoAsset]] = defaultdict(list)
    for a in filter(_actionable, assets):
        groups[(a.system, a.fix_route, a.fix_owner)].append(a)

    out = []
    for (system, route, owner), found in groups.items():
        found.sort(key=lambda a: (_PRIORITY.index(a.priority), -a.risk_score, a.id))
        top = found[0]
        algorithms = sorted({a.algorithm + (f"-{a.key_bits}" if a.key_bits else "") for a in found})
        labels = ["qsentinel", route.value.replace("_", "-")]
        labels += ["hndl"] if any(a.hndl_exposed for a in found) else []
        labels += ["awaiting-review"] if any(a.awaiting_review for a in found) else []
        lines = [f"{_ROUTE_TITLE[route]} in {system}: {', '.join(algorithms)}.", ""]
        for a in found:
            lines.append(f"- [{a.priority.value}] {a.algorithm} ({a.usage.value}): {a.recommendation or 'see report'}"
                         + (" (awaiting review: not yet confirmed)" if a.awaiting_review else ""))
            lines += [f"  - {loc}" for loc in a.locations]
        out.append({
            "summary": f"{system}: {_ROUTE_TITLE[route].lower()} ({', '.join(algorithms)})",
            "priority": top.priority.value,
            "system": system,
            "fix_route": route.value,
            "owner": owner,
            "findings": len(found),
            "labels": labels,
            "description": "\n".join(lines),
            "finding_ids": [a.id for a in found],
            "_order": (_PRIORITY.index(top.priority), _ROUTE.index(route), -top.risk_score, system, owner),
        })
    out.sort(key=lambda i: i["_order"])
    for i in out:
        del i["_order"]
    return out


def to_csv(backlog: list[dict]) -> str:
    """Comma-separated, one row per item; labels space-separated as Jira's importer expects."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(COLUMNS)
    for i in backlog:
        writer.writerow([i["summary"], i["priority"], i["system"], i["fix_route"], i["owner"], i["findings"],
                         " ".join(i["labels"]), i["description"], " ".join(i["finding_ids"])])
    return buf.getvalue()


def to_json(backlog: list[dict]) -> str:
    return json.dumps(backlog, indent=2)
