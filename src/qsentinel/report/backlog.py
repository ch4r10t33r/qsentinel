"""The inventory as a migration backlog a delivery team can import into its tracker.

One work item per system, fix route and owner: findings that one change fixes belong in one
ticket, and supplier-owned findings go to that supplier. Items are ordered by their most urgent
finding, then by route, cheapest first. Only findings that carry risk in shipped code are
included; a finding still awaiting a person's ruling is included and labelled so.
"""

from __future__ import annotations

import csv
import html
import io
import json
from collections import defaultdict

from ..decisions import Decision
from ..engine.scoring import dismissed
from ..models import CryptoAsset, FixRoute, Priority, Review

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
ADO_COLUMNS = ["Work Item Type", "Title", "Priority", "Tags", "Description"]
# Jira and Excel both stop at 32,767 characters a cell; leave room for the trailer and for the
# `<br>` and escapes the Azure DevOps HTML adds (about 1.5x for the shortest location lines).
DESCRIPTION_LIMIT = 20_000


def unapplied(assets: list[CryptoAsset], rulings: dict[str, Decision]) -> list[str]:
    """Findings whose latest ruling the inventory does not yet reflect: `decide` was run after `assess`."""
    by_id = {a.id: a for a in assets}
    return sorted(
        fid for fid, d in rulings.items() if fid in by_id and (
            by_id[fid].review is not (Review.CONFIRMED if d.approved else Review.FALSE_POSITIVE)
            or by_id[fid].decided_by != d.by
        )
    )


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
        lines = [f"{_ROUTE_TITLE[route]} in {system} (owner: {owner}): {', '.join(algorithms)}.", ""]
        tagged: list[tuple[str, str]] = []  # (finding id, line), so a cut can say whose locations it dropped
        for a in found:
            tagged.append((a.id, f"- [{a.priority.value}] {a.algorithm} ({a.usage.value}): "
                           f"{a.recommendation or 'see report'}"
                           + (" (awaiting review: not yet confirmed)" if a.awaiting_review else "")))
            tagged += [(a.id, f"  - {loc}") for loc in a.locations]
        size = sum(len(line) + 1 for line in lines)
        for n, (_, line) in enumerate(tagged):
            if size + len(line) + 1 > DESCRIPTION_LIMIT:
                cut = tagged[n:]
                ids = list(dict.fromkeys(fid for fid, _ in cut))
                more = sum(line.startswith("  - ") for _, line in cut)
                lines.append(f"... and {more} more location(s); see inventory.json (finding ids "
                             f"{', '.join(ids[:20])}{', ...' if len(ids) > 20 else ''})")
                break
            lines.append(line)
            size += len(line) + 1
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


def _cell(value: object) -> object:
    """Spreadsheets run a cell starting with = + - @ as a formula, and system and owner names come from
    the manifest; prefix such cells with a quote (OWASP's CSV-injection advice)."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def _csv(header: list[str], rows: list[list]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(header)
    writer.writerows([[_cell(v) for v in row] for row in rows])
    return buf.getvalue()


def to_csv(backlog: list[dict]) -> str:
    """Comma-separated, one row per item; labels space-separated as Jira's importer expects."""
    return _csv(COLUMNS, [[i["summary"], i["priority"], i["system"], i["fix_route"], i["owner"], i["findings"],
                           " ".join(i["labels"]), i["description"], " ".join(i["finding_ids"])] for i in backlog])


def to_ado(backlog: list[dict]) -> str:
    """Azure DevOps' importer: it needs a work item type, takes Priority as 1-4, tags separated by `;`,
    and the description as HTML. It rejects columns it has no field for, so system and owner stay
    in the title and description."""
    return _csv(ADO_COLUMNS, [[
        "Task", i["summary"], _PRIORITY.index(Priority(i["priority"])) + 1, "; ".join(i["labels"]),
        "<br>".join(html.escape(line) for line in i["description"].splitlines()),
    ] for i in backlog])


def to_json(backlog: list[dict]) -> str:
    return json.dumps(backlog, indent=2)
