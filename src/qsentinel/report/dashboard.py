"""A self-contained HTML dashboard built from an engagement's recorded assessments.

One file, no scripts and no network requests, so it can be handed to a client or published
internally as it is. Every chart has a table beside it with the same figures, and every
figure comes from the recorded assessments: nothing is computed that the reports do not show.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import Counter
from datetime import date
from html import escape
from pathlib import Path

from .. import history, reviewers
from ..collectors.source_code import NOT_FOR_SECURITY
from ..decisions import DecisionStore
from ..engine.scoring import READINESS_FORMULA, accepted, dismissed, recorded_scoring_version
from ..intel import refresh
from ..models import CryptoAsset, Priority
from ..review import ISSUED, report_body
from . import recipes
from .markdown import full_marks_caveat

_PRIORITY = list(Priority)
# Status steps for severity; low is neutral so the eye goes to what needs work. Each is at least 3:1
# against both page backgrounds, and carries a pattern too, so priority is not told by colour alone.
_COLOR = {Priority.CRITICAL: "#dc3c3d", Priority.HIGH: "#e0662f", Priority.MEDIUM: "#b47d00", Priority.LOW: "#808080"}
_MARK = {Priority.CRITICAL: "", Priority.HIGH: '<path d="M-1,1 l2,-2 M0,6 l6,-6 M5,7 l2,-2" stroke="#fff"/>',
         Priority.MEDIUM: '<circle cx="3" cy="3" r="1.3" fill="#fff"/>', Priority.LOW: '<path d="M0,3 h6" stroke="#fff"/>'}
# Findings not re-examined: hatched outline, so they read as "unknown", never as a severity or as gone.
_GAP = '<path d="M-1,1 l2,-2 M0,6 l6,-6 M5,7 l2,-2" stroke="#808080"/>'
UNEXAMINED = "not re-examined"
W, H, PAD_L, PAD_B, PAD_T = 640, 220, 40, 28, 12
GLYPH = 6.6  # width of an 11px axis character in viewBox units, generously

CSS = """
:root{--bg:#fff;--ink:#1f1f1f;--muted:#6b6b6b;--grid:#e6e6e6;--line:#2370cd;--card:#fafafa}
@media (prefers-color-scheme:dark){:root{--bg:#191919;--ink:#ececec;--muted:#a0a0a0;--grid:#333;--line:#519ced;--card:#202020}}
body{background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,sans-serif;margin:0 auto;max-width:980px;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}.muted{color:var(--muted)}
.tiles{display:flex;gap:12px;flex-wrap:wrap}.tile{background:var(--card);border-radius:8px;padding:12px 16px;min-width:140px}
.tile b{display:block;font-size:26px}table{border-collapse:collapse;width:100%;margin:8px 0}
td,th{border-bottom:1px solid var(--grid);padding:4px 8px;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:600}
svg text{fill:var(--muted);font-size:11px}.legend span{margin-right:14px}.legend svg{margin-right:4px;vertical-align:-1px}
.status{border-left:4px solid var(--muted);padding:8px 12px;background:var(--card)}.status.draft{border-color:#dc3c3d}
.tile small{display:block;color:var(--muted)}
details{margin:4px 0}summary{cursor:pointer;color:var(--muted)}
"""


def _table(header: list[str], rows: list[list]) -> str:
    head = "".join(f"<th>{escape(h)}</th>" for h in header)
    body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in r) + "</tr>" for r in rows)
    return f"<table><tr>{head}</tr>{body}</table>"


def _x(i: int, n: int) -> float:
    return PAD_L + (W - PAD_L - 10) * (i + 0.5) / n


def _y(v: float, top: float) -> float:
    return PAD_T + (H - PAD_T - PAD_B) * (1 - v / top)


def _axes(top: float, labels: list[str]) -> str:
    """Every k-th x label, counted back from the latest, so labels never overlap; each mark keeps its own tooltip."""
    ticks = [round(top * f) for f in (0, 0.5, 1)]
    out = [f'<line x1="{PAD_L}" x2="{W - 10}" y1="{_y(t, top):.1f}" y2="{_y(t, top):.1f}" stroke="var(--grid)"/>'
           f'<text x="{PAD_L - 6}" y="{_y(t, top) + 4:.1f}" text-anchor="end">{t}</text>' for t in ticks]
    n = len(labels)
    step = math.ceil((max(map(len, labels)) * GLYPH + 8) / ((W - PAD_L - 10) / n))
    out += [f'<text x="{_x(i, n):.1f}" y="{H - 8}" text-anchor="middle">{escape(lab)}</text>'
            for i, lab in enumerate(labels) if (n - 1 - i) % step == 0]
    return "".join(out)


def _labels(runs: list[dict], snaps: list[Path]) -> list[str]:
    """The shortest unique label: date, then minute, then second, then the snapshot's same-second suffix."""
    for width in (10, 16, 19):
        labels = [r["generated"][:width].replace("T", " ") for r in runs]
        if len(set(labels)) == len(labels):
            return labels
    return [lab + s.name[16:] for lab, s in zip(labels, snaps, strict=True)]  # 20261205T162941Z-002 -> -002


def _readiness_chart(points: list[tuple[str, int | None]], unseen: list[int], versions: list[int]) -> str:
    known = [(i, v) for i, (_, v) in enumerate(points) if v is not None]
    if not known:
        return "<p class='muted'>No assessment recorded a readiness score.</p>"
    n = len(points)
    # The line breaks at an assessment with no score rather than implying a value nobody measured, and where the
    # scoring version changes, rather than implying a rise or fall that is only a change of method.
    path = " ".join(f"{'L' if i and points[i - 1][1] is not None and versions[i - 1] == versions[i] else 'M'}"
                    f"{_x(i, n):.1f},{_y(v, 100):.1f}" for i, v in known)
    # A hollow dot: some findings were not re-examined, so the score may be higher than the code deserves.
    dots = "".join(f'<circle cx="{_x(i, n):.1f}" cy="{_y(v, 100):.1f}" r="5" '
                   f'fill="{"var(--bg)" if unseen[i] else "var(--line)"}" stroke="var(--line)" stroke-width="2">'
                   f"<title>{escape(points[i][0])}: {v}/100"
                   f"{f' ({unseen[i]} finding(s) {UNEXAMINED}; the score may be overstated)' if unseen[i] else ''}"
                   "</title></circle>" for i, v in known)
    latest = "n/a" if points[-1][1] is None else f"{points[-1][1]}/100"
    return (f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" '
            f'aria-label="Readiness score by assessment, latest {latest}">'
            f'{_axes(100, [p[0] for p in points])}<path d="{path}" fill="none" stroke="var(--line)" stroke-width="2"/>'
            f"{dots}</svg>")


def _version_note(loaded: list, labels: list[str]) -> str:
    """Where the scoring version changed between assessments: their scores are not comparable."""
    notes = [f"{escape(labels[i - 1])} to {escape(labels[i])}: {escape(note)}"
             for i in range(1, len(loaded)) if (note := history.incomparable_note(loaded[i - 1][0], loaded[i][0]))]
    return "".join(f'<p class="status draft"><b>Not comparable.</b> {n}</p>' for n in notes)


def _breakdown(c: Counter) -> str:
    return ", ".join(f"{c[p]} {p.value}" for p in _PRIORITY if c[p])


def _priority_chart(labels: list[str], counts: list[Counter], carried: list[Counter]) -> str:
    top = max([sum(c.values()) + sum(g.values()) for c, g in zip(counts, carried, strict=True)] + [1])
    n, bar = len(labels), min(48.0, (W - PAD_L) / len(labels) * 0.6)
    marks = []
    for i, c in enumerate(counts):
        base = 0
        for p in reversed(_PRIORITY):  # most severe on top
            if not c[p]:
                continue
            y0, y1 = _y(base, top), _y(base + c[p], top)
            marks.append(f'<rect x="{_x(i, n) - bar / 2:.1f}" y="{y1:.1f}" width="{bar:.1f}" '
                         f'height="{max(y0 - y1 - 2, 1):.1f}" rx="2" fill="url(#pq-{p.value})">'
                         f"<title>{escape(labels[i])}: {c[p]} {p.value}</title></rect>")
            base += c[p]
        if gone := sum(carried[i].values()):  # on top, apart: still there as far as anyone knows
            y0, y1 = _y(base, top), _y(base + gone, top)
            marks.append(f'<rect x="{_x(i, n) - bar / 2:.1f}" y="{y1:.1f}" width="{bar:.1f}" '
                         f'height="{max(y0 - y1 - 2, 1):.1f}" rx="2" fill="url(#pq-gap)" stroke="#808080">'
                         f"<title>{escape(labels[i])}: {gone} {UNEXAMINED} (target not scanned), last known "
                         f"{_breakdown(carried[i])}</title></rect>")
    defs = "".join(f'<pattern id="pq-{p.value}" width="6" height="6" patternUnits="userSpaceOnUse">'
                   f'<rect width="6" height="6" fill="{_COLOR[p]}"/>{_MARK[p]}</pattern>' for p in _PRIORITY)
    defs += f'<pattern id="pq-gap" width="6" height="6" patternUnits="userSpaceOnUse">{_GAP}</pattern>'
    legend = "".join(f'<span><svg width="12" height="12" aria-hidden="true"><rect width="12" height="12" rx="2" '
                     f'fill="url(#pq-{p.value})"/></svg>{p.value}</span>' for p in _PRIORITY)
    legend += ('<span><svg width="12" height="12" aria-hidden="true"><rect x="0.5" y="0.5" width="11" height="11" '
               f'rx="2" fill="url(#pq-gap)" stroke="#808080"/></svg>{UNEXAMINED} (target not scanned)</span>')
    latest = ", ".join(f"{counts[-1][p]} {p.value}" for p in _PRIORITY) + f", {sum(carried[-1].values())} {UNEXAMINED}"
    return (f'<svg width="0" height="0" aria-hidden="true"><defs>{defs}</defs></svg><div class="legend">{legend}</div>'
            f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="Findings that need work by priority '
            f'per assessment, latest {latest}">{_axes(top, labels)}{"".join(marks)}</svg>')


def _needs_work(a: CryptoAsset) -> bool:
    """The report's principal risks: shipped code, not dismissed or accepted as a risk, with some quantum risk."""
    return not a.non_production and not dismissed(a) and not accepted(a) and a.risk_score > 0


def _live(assets: list[CryptoAsset]) -> Counter:
    return Counter(a.priority for a in assets if _needs_work(a))


def _how_to_fix(assets: list[CryptoAsset]) -> str:
    """One entry per recipe the findings that need work call for, most urgent first, collapsed to its title, with
    the steps for every stack those findings were seen in."""
    grouped: dict[str, list[CryptoAsset]] = {}  # by recipe id: one entry, with every stack it was seen in
    for a in sorted(filter(_needs_work, assets), key=lambda a: (_PRIORITY.index(a.priority), -a.risk_score, a.id)):
        if a.remedy is not None:
            grouped.setdefault(a.remedy.id, []).append(a)
    if not grouped:
        return "<p>None.</p>"
    out = []
    for found in grouped.values():
        (recipe,) = recipes.merged([a.remedy for a in found])
        algorithms = ", ".join(sorted({a.algorithm for a in found}))
        body = "".join(f"<li>{escape(line)}</li>" for line in recipes.lines(recipe))
        out.append(f"<details><summary>{escape(recipes.heading(recipe))}: {len(found)} finding(s), highest "
                   f"{escape(found[0].priority.value)} ({escape(algorithms)})</summary><ul>{body}</ul></details>")
    return "".join(out)


def _carried(loaded: list) -> list[list[CryptoAsset]]:
    """Per assessment, findings that needed work and are gone only because their target was not re-scanned.

    A failed scan is not a fix (history.changes), so they stay in the counts, at their last known
    priority, until a clean scan of their target settles them.
    """
    carried: list[list[CryptoAsset]] = [[]]
    for (_, before, _), (_, after, coverage) in zip(loaded, loaded[1:], strict=False):
        prior = before + carried[-1]
        gone = {c["id"] for c in history.changes(prior, after, coverage)["unexamined"]}
        carried.append([a for a in prior if a.id in gone and _needs_work(a)])
    return carried


def _issued(out: Path, latest_generated: str) -> str | None:
    """Who signed off, if the report beside the history is the one signed off and is from the latest assessment.

    signoff records a hash of the report body; a restored or copied report.md must not lend its
    sign-off to figures nobody signed off.
    """
    out = Path(out)
    report, run_file = out / "report.md", out / "run.json"
    if not (report.is_file() and run_file.is_file()):
        return None
    text = report.read_text(encoding="utf-8")
    first, body = text.partition("\n")[0], report_body(text)
    if not first.startswith(ISSUED):  # an assessment in the signed-off one's second rewrites it as a DRAFT
        return None
    decision = DecisionStore(out).latest("report").get(hashlib.sha256(body.encode()).hexdigest())
    generated = json.loads(run_file.read_text(encoding="utf-8"))["generated"]
    if decision is None or not decision.approved or f"Generated {generated} " not in body \
            or generated < latest_generated:
        return None
    return f"Signed off by {decision.by} on {decision.at[:10]}."


def _status(out: Path, latest_generated: str, pending: int) -> str:
    """Decision 10a: every report is a draft until signed off, and the page handed to a client must say so."""
    if signed := _issued(out, latest_generated):
        return f'<p class="status"><b>Issued.</b> {escape(signed)}</p>'
    return (f'<p class="status draft"><b>DRAFT: not signed off.</b> {pending} finding(s) await review; '
            "the figures may change before the report is issued.</p>")


def _changes(before: list[CryptoAsset], after: list[CryptoAsset], coverage, since: str, before_coverage) -> str:
    """The same population as the priority chart, so a fix never shows as a new finding beside it.

    ``before`` includes findings still not re-examined from earlier assessments.
    """
    found = history.changes(before, after, coverage, before_coverage)
    was = {a.id for a in before if _needs_work(a)}
    now = {a.id for a in after if _needs_work(a)}
    new = [c for c in found["new"] if c["id"] in now]
    resolved = [c for c in found["resolved"] if c["id"] in was]
    risks = [c for c in found["accepted"] if c["id"] in was]
    reopened = [c for c in found["reopened"] if c["id"] in now]
    marked = [c for c in found["marked"] if c["id"] in was]
    unexamined = [c for c in found["unexamined"] if c["id"] in was]
    changed = [c for c in found["changed"] if c["id"] in was | now]
    rows = ([["new", c["priority"], c["system"], c["algorithm"], c["location"]] for c in new]
            + [["resolved", c["priority"], c["system"], c["algorithm"], c["reason"]] for c in resolved]
            + [["accepted", c["priority"], c["system"], c["algorithm"], c["reason"]] for c in risks]
            + [["re-opened", c["priority"], c["system"], c["algorithm"], c["reason"]] for c in reopened]
            + [["marked", c["priority"], c["system"], c["algorithm"], c["reason"]] for c in marked]
            + [["not re-examined", c["priority"], c["system"], c["algorithm"], c["reason"]] for c in unexamined]
            + [["re-rated", c["priority"], c["system"], c["algorithm"], c["change"]] for c in changed])
    return (f"<p>Among findings that need work: {len(new)} new, {len(resolved)} resolved, {len(unexamined)} not "
            f"re-examined because their target was not scanned (not counted as resolved), "
            f"{history.marked_counts([c['reason'] for c in marked])} (not counted as resolved), {len(risks)} accepted "
            f"as a risk (not counted as resolved), {len(reopened)} re-opened (accepted or rejected before), {len(changed)} re-rated "
            f"since {escape(since)}. Findings with no quantum risk are left out; the report lists every change.</p>"
            + (_table(["Change", "Priority", "System", "Algorithm", "Detail"], rows) if rows else ""))


def render(out: Path) -> str:
    snaps = history.runs(out)
    if not snaps:
        raise ValueError(f"{out} has no recorded assessment: run `qsentinel assess {out}` first")
    loaded = [history.load(s) for s in snaps]
    labels = _labels([run for run, _, _ in loaded], snaps)
    readiness = [run.get("readiness_score") for run, _, _ in loaded]
    versions = [recorded_scoring_version(run) for run, _, _ in loaded]
    counts = [_live(assets) for _, assets, _ in loaded]
    carried = _carried(loaded)
    unseen = [Counter(a.priority for a in c) for c in carried]
    run, assets, coverage = loaded[-1]

    trend = _table(["Assessment", "Readiness", *(p.value for p in _PRIORITY), f"{UNEXAMINED} (last known priority)"],
                   [[lab, "n/a" if r is None else r, *(c[p] for p in _PRIORITY),
                     f"{sum(g.values())} ({_breakdown(g)})" if g else 0]
                    for lab, r, c, g in zip(labels, readiness, counts, unseen, strict=True)])
    if len(loaded) > 1:
        changes = _changes(loaded[-2][1] + carried[-2], assets, coverage, labels[-2], loaded[-2][2])
    else:
        changes = "<p class='muted'>Only one assessment is recorded; change appears from the second.</p>"
    rubric = _table(["Milestone", "Activity", "Level (0-4)", "Basis"],
                    [[r["milestone"], r["name"], "not scored" if r["level"] is None else r["level"], r["evidence"]]
                     for r in run.get("rubric", [])])
    gaps = [a["name"] for a in run.get("areas", []) if a["status"] == "not_covered"]
    latest, gone = counts[-1], unseen[-1]
    score = readiness[-1]
    no_risk = run.get("inventory_no_quantum_risk") or {}
    risks = sum(accepted(a) and not a.non_production for a in assets)
    severe_gone = gone[Priority.CRITICAL] + gone[Priority.HIGH]
    marks = [o.suppressed for c in coverage or [] for o in c.suppressed]
    declared = marks.count(NOT_FOR_SECURITY)
    tiles = "".join(f'<div class="tile"><span class="muted">{escape(k)}</span><b>{escape(str(v))}</b>'
                    f'{f"<small>{escape(note)}</small>" if note else ""}</div>' for k, v, note in [
        ("Readiness", "n/a" if score is None else f"{score}/100",
         "; ".join(note for note in ("may be overstated: coverage gaps" if gone else "",
                                     f"excludes {risks} accepted risk(s)" if risks else "",
                                     full_marks_caveat(score, sum(not c.ok for c in coverage or []), len(gaps)),
                                     READINESS_FORMULA if score is not None else "")
                   if note)),
        ("Inventory, no quantum risk", sum(no_risk.values()),
         ", ".join(f"{v} {k.replace('_', '-')}" for k, v in no_risk.items()) + "; left out of readiness"
         if no_risk else ""),
        ("Critical + high", latest[Priority.CRITICAL] + latest[Priority.HIGH] + severe_gone,
         f"incl. {severe_gone} {UNEXAMINED}" if severe_gone else ""),
        ("Awaiting review", run.get("pending_reviews", 0), ""),
        ("Accepted risks", risks, "shipped code only, as excluded from readiness; not counted as open; "
                                  "listed in the report with any on test code"),
        ("Areas not examined", len(gaps), ""),
        ("Marked as describing crypto", len(marks) - declared,
         (f"{declared} more declared not used for security; " if declared else "")
         + f"{sum(len(c.in_comments) for c in coverage or [])} more mentioned in comments; listed in the report"),
    ])
    warning = (f'<p class="status draft"><b>Coverage gap.</b> {sum(gone.values())} finding(s) that need work were '
               f"{UNEXAMINED} in the latest assessment because their target was not scanned. They are counted at "
               "their last known priority, not as fixed.</p>" if gone else "")
    registry = reviewers.load(out)  # the root from the checked log, not as run.json says it
    recorded = run.get("reviewers_root")
    if recorded and (registry is None or recorded != {"engagement": registry.engagement, "fingerprint": registry.root}):
        raise ValueError(f"the latest assessment's run.json records reviewer root {recorded}, but the decision log's is "
                         f"{registry.root if registry else 'none'}; re-run assess")
    guidance = ""
    if info := run.get("guidance"):  # as the report header says it: which knowledge base, how old, what went wrong
        said = refresh.describe(info, run, date.fromisoformat(run["assessed_on"]))[0].replace("`", "")
        loud = info["status"] not in refresh.FRESH or info.get("warnings")
        guidance = (f'<p class="{"status draft" if loud else "muted"}">{escape(said)}'
                    + "".join(f"<br><b>{escape(w)}</b>" for w in info.get("warnings") or [])
                    + (f"<br>{len(info.get('new_items') or [])} new guidance item(s) not yet applied; listed in the report."
                       if info.get("feeds_checked") else "") + "</p>")
    root = (f" Reviewer decisions are signed under root of trust <code>{escape(registry.root)}</code> (engagement "
            f"{escape(registry.engagement)})." if registry else "")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>qsentinel: {escape(run['client_id'])}</title><style>{CSS}</style></head><body>
<h1>Post-quantum readiness: {escape(run['client_id'])}</h1>
{_status(out, run["generated"], run.get("pending_reviews", 0))}{warning}
<p class="muted">{len(snaps)} assessment(s), latest recorded {escape(run['generated'])} (a re-assessment that
changed nothing is not recorded again). Profile {escape(run['profile'])},
knowledge base {escape(run['kb_version'])}{", library advice " + escape(run["libraries_version"]) if run.get("libraries_version") else ""}. Figures cover only what was scanned; see the report's coverage section.{root}</p>
{guidance}
<div class="tiles">{tiles}</div>
<h2>Readiness score</h2>{_readiness_chart(list(zip(labels, readiness, strict=True)), [sum(g.values()) for g in unseen], versions)}{_version_note(loaded, labels)}
<h2>Findings that need work, by priority</h2>
<p class="muted">Shipped code only; findings a reviewer dismissed, or whose risk a person accepted, are left out. Findings whose target was not
scanned are shown apart, at their last known priority, until a scan settles them.</p>
{_priority_chart(labels, counts, unseen)}<details><summary>Table</summary>{trend}</details>
<h2>Change since the previous assessment</h2>{changes}
<h2>Milestones (latest assessment)</h2>{rubric}
<h2>Areas not examined</h2>{_table(["Area"], [[g] for g in gaps]) if gaps else "<p>None.</p>"}
<h2>How to fix (latest assessment)</h2>
<p class="muted">The knowledge base's recipe for each kind of finding that needs work, for the stacks it was seen in.</p>
{_how_to_fix(assets)}
</body></html>
"""
