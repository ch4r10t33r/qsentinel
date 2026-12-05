"""A self-contained HTML dashboard built from an engagement's recorded assessments.

One file, no scripts and no network requests, so it can be handed to a client or published
internally as it is. Every chart has a table beside it with the same figures, and every
figure comes from the recorded assessments: nothing is computed that the reports do not show.
"""

from __future__ import annotations

from collections import Counter
from html import escape
from pathlib import Path

from .. import history
from ..engine.scoring import dismissed
from ..models import CryptoAsset, Priority

_PRIORITY = list(Priority)
# Status steps for severity; low is neutral so the eye goes to what needs work.
_COLOR = {Priority.CRITICAL: "#dc3c3d", Priority.HIGH: "#f18a59", Priority.MEDIUM: "#fbb315", Priority.LOW: "#9a9a9a"}
W, H, PAD_L, PAD_B, PAD_T = 640, 220, 40, 28, 12

CSS = """
:root{--bg:#fff;--ink:#1f1f1f;--muted:#6b6b6b;--grid:#e6e6e6;--line:#2370cd;--card:#fafafa}
@media (prefers-color-scheme:dark){:root{--bg:#191919;--ink:#ececec;--muted:#a0a0a0;--grid:#333;--line:#519ced;--card:#202020}}
body{background:var(--bg);color:var(--ink);font:14px/1.45 system-ui,sans-serif;margin:0 auto;max-width:980px;padding:24px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:28px 0 8px}.muted{color:var(--muted)}
.tiles{display:flex;gap:12px;flex-wrap:wrap}.tile{background:var(--card);border-radius:8px;padding:12px 16px;min-width:140px}
.tile b{display:block;font-size:26px}table{border-collapse:collapse;width:100%;margin:8px 0}
td,th{border-bottom:1px solid var(--grid);padding:4px 8px;text-align:left;vertical-align:top}th{color:var(--muted);font-weight:600}
svg text{fill:var(--muted);font-size:11px}.legend span{margin-right:14px}.sw{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:4px}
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
    ticks = [round(top * f) for f in (0, 0.5, 1)]
    out = [f'<line x1="{PAD_L}" x2="{W - 10}" y1="{_y(t, top):.1f}" y2="{_y(t, top):.1f}" stroke="var(--grid)"/>'
           f'<text x="{PAD_L - 6}" y="{_y(t, top) + 4:.1f}" text-anchor="end">{t}</text>' for t in ticks]
    out += [f'<text x="{_x(i, len(labels)):.1f}" y="{H - 8}" text-anchor="middle">{escape(lab)}</text>'
            for i, lab in enumerate(labels)]
    return "".join(out)


def _readiness_chart(points: list[tuple[str, int | None]]) -> str:
    known = [(i, v) for i, (_, v) in enumerate(points) if v is not None]
    if not known:
        return "<p class='muted'>No assessment recorded a readiness score.</p>"
    n = len(points)
    path = " ".join(f"{'M' if k == 0 else 'L'}{_x(i, n):.1f},{_y(v, 100):.1f}" for k, (i, v) in enumerate(known))
    dots = "".join(f'<circle cx="{_x(i, n):.1f}" cy="{_y(v, 100):.1f}" r="5" fill="var(--line)" stroke="var(--bg)" '
                   f'stroke-width="2"><title>{escape(points[i][0])}: {v}/100</title></circle>' for i, v in known)
    return (f'<svg viewBox="0 0 {W} {H}" width="100%" role="img" aria-label="Readiness score by assessment">'
            f'{_axes(100, [p[0] for p in points])}<path d="{path}" fill="none" stroke="var(--line)" stroke-width="2"/>'
            f"{dots}</svg>")


def _priority_chart(labels: list[str], counts: list[Counter]) -> str:
    top = max([sum(c.values()) for c in counts] + [1])
    n, bar = len(labels), min(48.0, (W - PAD_L) / len(labels) * 0.6)
    marks = []
    for i, c in enumerate(counts):
        base = 0
        for p in reversed(_PRIORITY):  # most severe on top
            if not c[p]:
                continue
            y0, y1 = _y(base, top), _y(base + c[p], top)
            marks.append(f'<rect x="{_x(i, n) - bar / 2:.1f}" y="{y1:.1f}" width="{bar:.1f}" '
                         f'height="{max(y0 - y1 - 2, 1):.1f}" rx="2" fill="{_COLOR[p]}">'
                         f"<title>{escape(labels[i])}: {c[p]} {p.value}</title></rect>")
            base += c[p]
    legend = "".join(f'<span><i class="sw" style="background:{_COLOR[p]}"></i>{p.value}</span>' for p in _PRIORITY)
    return (f'<div class="legend">{legend}</div><svg viewBox="0 0 {W} {H}" width="100%" role="img" '
            f'aria-label="Findings by priority per assessment">{_axes(top, labels)}{"".join(marks)}</svg>')


def _live(assets: list[CryptoAsset]) -> Counter:
    return Counter(a.priority for a in assets if not a.non_production and not dismissed(a) and a.risk_score > 0)


def render(out: Path) -> str:
    snaps = history.runs(out)
    if not snaps:
        raise ValueError(f"{out} has no recorded assessment: run `qsentinel assess {out}` first")
    loaded = [history.load(s) for s in snaps]
    labels = [run["generated"][:10] for run, _, _ in loaded]
    if len(set(labels)) < len(labels):  # several assessments on one day: tell them apart by time
        labels = [run["generated"][:16].replace("T", " ") for run, _, _ in loaded]
    readiness = [run.get("readiness_score") for run, _, _ in loaded]
    counts = [_live(assets) for _, assets, _ in loaded]
    run, assets, coverage = loaded[-1]

    trend = _table(["Assessment", "Readiness", *(p.value for p in _PRIORITY)],
                   [[s.name, "n/a" if r is None else r, *(c[p] for p in _PRIORITY)]
                    for s, r, c in zip(snaps, readiness, counts, strict=True)])
    if len(loaded) > 1:
        found = history.changes(loaded[-2][1], assets, coverage)
        change_rows = ([["new", c["priority"], c["system"], c["algorithm"], c["location"]] for c in found["new"]]
                       + [["resolved", c["priority"], c["system"], c["algorithm"], c["reason"]]
                          for c in found["resolved"]]
                       + [["not re-examined", c["priority"], c["system"], c["algorithm"], c["reason"]]
                          for c in found["unexamined"]]
                       + [["re-rated", c["priority"], c["system"], c["algorithm"], c["change"]]
                          for c in found["changed"]])
        changes = (f"<p>{len(found['new'])} new, {len(found['resolved'])} resolved, "
                   f"{len(found['unexamined'])} not re-examined (not counted as resolved), {len(found['changed'])} "
                   f"re-rated since {escape(labels[-2])}.</p>"
                   + (_table(["Change", "Priority", "System", "Algorithm", "Detail"], change_rows) if change_rows else ""))
    else:
        changes = "<p class='muted'>Only one assessment is recorded; change appears from the second.</p>"
    rubric = _table(["Milestone", "Activity", "Level (0-4)", "Basis"],
                    [[r["milestone"], r["name"], "not scored" if r["level"] is None else r["level"], r["evidence"]]
                     for r in run.get("rubric", [])])
    gaps = [a["name"] for a in run.get("areas", []) if a["status"] == "not_covered"]
    latest = counts[-1]
    score = readiness[-1]
    tiles = "".join(f'<div class="tile"><span class="muted">{escape(k)}</span><b>{escape(str(v))}</b></div>' for k, v in [
        ("Readiness", "n/a" if score is None else f"{score}/100"),
        ("Critical + high", latest[Priority.CRITICAL] + latest[Priority.HIGH]),
        ("Awaiting review", run.get("pending_reviews", 0)),
        ("Areas not examined", len(gaps)),
    ])
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>qsentinel: {escape(run['client_id'])}</title><style>{CSS}</style></head><body>
<h1>Post-quantum readiness: {escape(run['client_id'])}</h1>
<p class="muted">{len(snaps)} assessment(s), latest {escape(run['generated'])}. Profile {escape(run['profile'])},
knowledge base {escape(run['kb_version'])}. Figures cover only what was scanned; see the report's coverage section.</p>
<div class="tiles">{tiles}</div>
<h2>Readiness score</h2>{_readiness_chart(list(zip(labels, readiness, strict=True)))}
<h2>Findings that need work, by priority</h2>
<p class="muted">Shipped code only; findings a reviewer dismissed are left out.</p>
{_priority_chart(labels, counts)}<details><summary>Table</summary>{trend}</details>
<h2>Change since the previous assessment</h2>{changes}
<h2>Milestones (latest assessment)</h2>{rubric}
<h2>Areas not examined</h2>{_table(["Area"], [[g] for g in gaps]) if gaps else "<p>None.</p>"}
</body></html>
"""
