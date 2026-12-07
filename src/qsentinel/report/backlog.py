"""The inventory as a migration backlog a delivery team can import into its tracker.

One work item per system, fix route and owner: findings that one change fixes belong in one
ticket, and supplier-owned findings go to that supplier. Items are ordered by their most urgent
finding, then by route, cheapest first. Only findings that carry risk in shipped code are
included; a finding still awaiting a person's ruling is included and labelled so, and one a person
accepted as a risk is left out.
"""

from __future__ import annotations

import csv
import html
import io
import json
from collections import defaultdict

from ..decisions import Decision, ruling_on
from ..engine.scoring import accepted, dismissed
from ..models import CryptoAsset, FixRoute, Priority
from . import recipes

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
# Jira and Excel both stop at 32,767 characters (Excel counts UTF-16 units) a cell; the cap is measured
# on the Azure DevOps HTML, the longest rendering, and leaves room for the trailer.
DESCRIPTION_LIMIT = 30_000
TITLE_LIMIT = 255  # Jira summaries and Azure DevOps titles


def unapplied(assets: list[CryptoAsset], rulings: dict[str, Decision]) -> list[str]:
    """Findings whose latest ruling the inventory does not yet reflect: `decide` was run after `assess`."""
    by_id = {a.id: a for a in assets}
    return sorted(
        fid for fid, d in rulings.items() if fid in by_id and ruling_on(by_id[fid], d)[:2] != (
            by_id[fid].review, by_id[fid].decided_by)
    )


def _html(line: str) -> str:
    return html.escape(line, quote=False)  # element text: quotes need no escaping


def _cost(line: str) -> int:
    """UTF-16 length of the line as Azure DevOps HTML, with its `<br>`; never less than the plain text."""
    return len(_html(line).encode("utf-16-le")) // 2 + len("<br>")


def _summary(system: str, route: FixRoute, algorithms: list[str]) -> str:
    head = f"{system}: {_ROUTE_TITLE[route].lower()} ("
    for n in range(len(algorithms), 0, -1):
        title = head + ", ".join(algorithms[:n]) + (f", +{len(algorithms) - n} more)" if n < len(algorithms) else ")")
        if len(title) <= TITLE_LIMIT:
            return title
    title = head + f"{len(algorithms)} algorithms)"
    return title if len(title) <= TITLE_LIMIT else title[:TITLE_LIMIT - 1] + "\u2026"


def _actionable(a: CryptoAsset) -> bool:
    return a.risk_score > 0 and not a.non_production and not dismissed(a) and not accepted(a)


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
        # How to fix comes first, once per recipe, so a long list of locations is what a cut drops.
        written: set[tuple] = set()
        for a in found:
            if a.remedy is not None and recipes.key(a.remedy) not in written:
                written.add(recipes.key(a.remedy))
                tagged.append((a.id, f"How to fix: {recipes.heading(a.remedy)}"))
                tagged += [(a.id, f"> {line}") for line in recipes.lines(a.remedy)]
        for a in found:
            tagged.append((a.id, f"- [{a.priority.value}] {a.algorithm} ({a.usage.value}): "
                           f"{a.recommendation or 'see report'}"
                           + (f" (how: {recipes.heading(a.remedy)})" if a.remedy else "")
                           + (" (awaiting review: not yet confirmed)" if a.awaiting_review else "")))
            tagged += [(a.id, f"  - {loc}") for loc in a.locations]
        size = sum(map(_cost, lines))
        for n, (_, line) in enumerate(tagged):
            if size + _cost(line) > DESCRIPTION_LIMIT:
                cut = tagged[n:]
                ids = list(dict.fromkeys(fid for fid, _ in cut))
                locations = sum(line.startswith("  - ") for _, line in cut)
                findings = sum(line.startswith("- [") for _, line in cut)
                lines.append(f"... and {findings} more finding(s) and {locations} more location(s); "
                             f"see inventory.json (finding ids {', '.join(ids[:20])}{', ...' if len(ids) > 20 else ''})")
                break
            lines.append(line)
            size += _cost(line)
        out.append({
            "summary": _summary(system, route, algorithms),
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
        "<br>".join(map(_html, i["description"].splitlines())),
    ] for i in backlog])


def to_json(backlog: list[dict]) -> str:
    return json.dumps(backlog, indent=2)
