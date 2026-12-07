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


# Room kept for the line that says what a cut left out: at most 20 finding ids, so it stays well under this.
_TRAILER_ROOM = 1_000


def _body(found: list[CryptoAsset], used: int) -> list[str]:
    """Each finding's line with its locations under it, then how to fix, once per recipe with the stacks of every
    finding that carries it. ``used`` is what the item's header already takes of the limit. What fits is chosen
    findings first, then the recipes, then the locations (inventory.json lists them all), and a trailer says what
    was left out. Only an item whose finding lines alone pass the limit loses findings."""
    budget = DESCRIPTION_LIMIT - _TRAILER_ROOM - used
    heads = {a.id: f"- [{a.priority.value}] {a.algorithm} ({a.usage.value}): {a.recommendation or 'see report'}"
                   + (f" (how: {a.remedy.title})" if a.remedy else "")
                   + (" (awaiting review: not yet confirmed)" if a.awaiting_review else "") for a in found}
    shown: list[CryptoAsset] = []
    for a in found:
        if _cost(heads[a.id]) > budget:
            break
        shown.append(a)
        budget -= _cost(heads[a.id])
    wanted = [line for r in recipes.merged([a.remedy for a in shown if a.remedy])
              for line in [f"How to fix: {recipes.heading(r)}", *(f"> {x}" for x in recipes.lines(r))]]
    recipe_lines: list[str] = []
    for line in wanted:
        if _cost(line) > budget:
            break
        recipe_lines.append(line)
        budget -= _cost(line)
    places: dict[str, list[str]] = {}
    full = True
    for a in shown:
        places[a.id] = []
        for loc in a.locations:
            line = f"  - {loc}"
            if not full or _cost(line) > budget:
                full = False
                break
            places[a.id].append(line)
            budget -= _cost(line)
    out = [line for a in shown for line in [heads[a.id], *places[a.id]]] + recipe_lines
    dropped = [a for a in found if len(places.get(a.id, [])) < len(a.locations) or a.id not in places]
    missing_findings = len(found) - len(shown)
    missing_locations = sum(len(a.locations) - len(places.get(a.id, [])) for a in found)
    missing_recipe = len(wanted) - len(recipe_lines)
    if missing_findings or missing_locations or missing_recipe:
        parts = [f"{missing_findings} more finding(s)"] if missing_findings else []
        parts += [f"{missing_locations} more location(s)"] if missing_locations else []
        parts += [f"{missing_recipe} more line(s) of how to fix (see the report's remediation recipes)"] \
            if missing_recipe else []
        ids = [a.id for a in dropped]
        out.append(f"... and {' and '.join(parts)}; see inventory.json"
                   + (f" (finding ids {', '.join(ids[:20])}{', ...' if len(ids) > 20 else ''})" if ids else ""))
    return out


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
        lines += _body(found, sum(map(_cost, lines)))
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
