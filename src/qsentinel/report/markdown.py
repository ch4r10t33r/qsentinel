"""The human-readable readiness report."""

from __future__ import annotations

from collections import Counter

from ..knowledge import Profile, Rubric
from ..engine.rubric import MAX_LEVEL, milestone_status
from ..engine.scoring import BANDS, EXPOSURE_WEIGHT, dismissed
from ..models import Coverage, CryptoAsset, IntelItem
from ..review import DRAFT


def _table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |" for row in rows]
    return "\n".join(lines)


def render(
    *, run: dict, summary: str, ai_drafted: bool, readiness: int | None, assets: list[CryptoAsset],
    coverage: list[Coverage], profile: Profile, intel: list[IntelItem], proposals: list[dict],
    rubric: Rubric, rubric_rows: list[dict],
) -> str:
    ranked = sorted(assets, key=lambda a: -a.risk_score)
    waiting = [a for a in assets if a.awaiting_review]
    cleared = [a for a in assets if dismissed(a)]
    exposure = Counter(a.exposure.value for a in assets if not dismissed(a))
    w = profile.weights
    parts = [
        # First line is the status banner; `qsentinel signoff` replaces it.
        f"{DRAFT} Not signed off. {len(waiting)} finding(s) await review.",
        f"# Post-Quantum Readiness Assessment: {run['client_id']}",
        f"Generated {run['generated']} by qsentinel {run['tool_version']} · knowledge base "
        f"{run['kb_version']} · profile `{profile.name}` · authorised by {run['authorized_by']}",
        "## Executive summary",
        summary + ("\n\n_AI-drafted from the figures in this report; review before issuing._" if ai_drafted else ""),
        f"**Readiness score: {'n/a' if readiness is None else f'{readiness}/100'}**, valid only for the "
        "coverage listed below.",
        "## Readiness against the NCSC milestones",
        "A milestone is only as far along as its weakest activity, and an activity with no score is not credited.",
        _table(["Year", "Source", "Target", "Status"],
               [[m["year"], m["source"], m["target"], milestone_status(rubric_rows, m["year"])]
                for m in profile.milestones]),
        f"Each activity is scored 0-{MAX_LEVEL} against rubric {rubric.version}, based on [{rubric.source}]({rubric.url}).",
        _table(["For", "Activity", "Level", "Scored by", "Evidence", "To reach the next level"],
               [[r["milestone"], r["name"], "not scored" if r["level"] is None else f"{r['level']}/{MAX_LEVEL}",
                 r["scored_by"], r["evidence"], r["next"]] for r in rubric_rows]),
        "## Exposure overview",
        _table(["Quantum exposure", "Assets"], [[k, v] for k, v in exposure.most_common()]),
        "## Prioritised findings",
        _table(
            ["Priority", "Score", "System", "Algorithm", "Usage", "Exposure", "HNDL", "Confidence", "Observed", "Seen at", "Recommendation"],
            [[
                a.priority.value, a.risk_score, a.system,
                a.algorithm + (f"-{a.key_bits}" if a.key_bits else ""), a.usage.value, a.exposure.value,
                "yes" if a.hndl_exposed else "", a.confidence.value, f"{a.observation_count:,}x",
                a.locations[0] + (f" (+{len(a.locations) - 1})" if len(a.locations) > 1 else ""),
                a.recommendation,
            ] for a in ranked if a.risk_score > 0],
        ),
        "## Findings awaiting human review",
        "Rule on each with `qsentinel decide <dir> <id> approve|reject --by <name> --reason <why>`.",
        _table(["ID", "System", "Algorithm", "Usage", "Found by", "Seen at", "Note"],
               [[a.id, a.system, a.algorithm, a.usage.value, ", ".join(a.discovery_methods), a.locations[0],
                 a.review_note] for a in waiting]) if waiting else "None.",
        "## Dismissed by a reviewer",
        _table(["System", "Algorithm", "Seen at", "Ruling"],
               [[a.system, a.algorithm, a.locations[0], a.review_note] for a in cleared]) if cleared else "None.",
        "## Coverage and blind spots",
        "Absence of a finding is not evidence of absence. This assessment covered only the targets below.",
        _table(
            ["System", "Collector", "Target", "Result", "Limitations"],
            [[c.system, c.collector, c.target,
              f"{c.observations} observation(s)" if c.ok else f"NOT SCANNED: {c.error}",
              " ".join(c.limitations)] for c in coverage],
        ),
        *([
            "Targets proposed by the planning agent and not yet approved (not scanned):",
            _table(["ID", "System", "Collector", "Target", "In scope", "Why"],
                   [[p["id"], p["system"], p["collector"], p["target"], "yes" if p["in_scope"] else "NO",
                     p["rationale"]] for p in proposals]),
        ] if proposals else []),
        "## Assumptions",
        f"- A cryptographically relevant quantum computer is assumed by {profile.crqc_horizon_year} for planning.\n"
        f"- Migration takes {profile.migration_years['default']} years, or "
        f"{profile.migration_years['vendor_managed']} for vendor-managed systems.\n"
        "- HNDL exposure uses Mosca's inequality: confidentiality lifetime + migration time > time to that horizon.",
        "## Scoring method",
        f"- Finding score = 100 x exposure weight x ({w['base']} + {w['criticality']} x system criticality / 5 "
        f"+ {w['urgency']} x urgency). The three weights come from profile `{profile.name}`.\n"
        f"- Exposure weights: {', '.join(f'{e.value} {v}' for e, v in EXPOSURE_WEIGHT.items())}.\n"
        "- Urgency = (years the data must stay confidential + migration years) / years to the assumed quantum "
        "computer, capped at 1. Signatures cannot be harvested, so for them only migration years count.\n"
        f"- Priority: {', '.join(f'{p.value} from {floor}' for floor, p in BANDS)}, otherwise low.\n"
        "- Readiness score = 100 minus the average finding score. It is an average, so read it with the findings "
        "table: one critical finding can sit behind a high score. A finding a reviewer dismissed is left out.\n"
        "- Rubric: evidence-scored activities are computed from this scan; the others are rated by a named "
        "reviewer, who must give the evidence. Thresholds and level definitions are in the rubric file.",
    ]
    if intel:
        parts += [
            "## Guidance context",
            f"Latest tracked publications per source at the time of this assessment "
            f"({len(intel)} items in the intel pack).",
            "\n".join(
                f"- {i.source}: [{i.title}]({i.url}) {i.published}"
                for source in dict.fromkeys(i.source for i in intel)
                for i in [i for i in intel if i.source == source][-3:]
            ),
        ]
    return "\n\n".join(parts) + "\n"
