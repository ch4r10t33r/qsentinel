"""The human-readable readiness report."""

from __future__ import annotations

from collections import Counter

from ..knowledge import Profile
from ..models import Coverage, CryptoAsset, IntelItem, Review


def _table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(c).replace("|", "\\|") for c in row) + " |" for row in rows]
    return "\n".join(lines)


def render(
    *, run: dict, summary: str, ai_drafted: bool, readiness: int | None, assets: list[CryptoAsset],
    coverage: list[Coverage], profile: Profile, intel: list[IntelItem],
) -> str:
    ranked = sorted(assets, key=lambda a: -a.risk_score)
    review = [a for a in assets if a.review in (Review.NEEDS_HUMAN, Review.FALSE_POSITIVE)]
    exposure = Counter(a.exposure.value for a in assets)
    parts = [
        f"# Post-Quantum Readiness Assessment: {run['client_id']}",
        f"Generated {run['generated']} by qsentinel {run['tool_version']} · knowledge base "
        f"{run['kb_version']} · profile `{profile.name}` · authorised by {run['authorized_by']}",
        "## Executive summary",
        summary + ("\n\n_AI-drafted from the figures in this report; review before issuing._" if ai_drafted else ""),
        f"**Readiness score: {'n/a' if readiness is None else f'{readiness}/100'}**, valid only for the "
        "coverage listed below.",
        "## Exposure overview",
        _table(["Quantum exposure", "Assets"], [[k, v] for k, v in exposure.most_common()]),
        "## Prioritised findings",
        _table(
            ["Priority", "Score", "System", "Algorithm", "Usage", "Exposure", "HNDL", "Confidence", "Seen at", "Recommendation"],
            [[
                a.priority.value, a.risk_score, a.system,
                a.algorithm + (f"-{a.key_bits}" if a.key_bits else ""), a.usage.value, a.exposure.value,
                "yes" if a.hndl_exposed else "", a.confidence.value,
                a.locations[0] + (f" (+{len(a.locations) - 1})" if len(a.locations) > 1 else ""),
                a.recommendation,
            ] for a in ranked if a.risk_score > 0],
        ),
        "## Findings needing human review",
        _table(["System", "Algorithm", "Status", "Note"],
               [[a.system, a.algorithm, a.review.value, a.review_note] for a in review]) if review else "None.",
        "## Coverage and blind spots",
        "Absence of a finding is not evidence of absence. This assessment covered only the targets below.",
        _table(
            ["System", "Collector", "Target", "Result", "Limitations"],
            [[c.system, c.collector, c.target,
              f"{c.observations} observation(s)" if c.ok else f"NOT SCANNED: {c.error}",
              " ".join(c.limitations)] for c in coverage],
        ),
        "## Assumptions",
        f"- A cryptographically relevant quantum computer is assumed by {profile.crqc_horizon_year} for planning.\n"
        f"- Migration takes {profile.migration_years['default']} years, or "
        f"{profile.migration_years['vendor_managed']} for vendor-managed systems.\n"
        "- HNDL exposure uses Mosca's inequality: confidentiality lifetime + migration time > time to that horizon.",
        "## Regulatory milestones",
        _table(["Year", "Source", "Target"], [[m["year"], m["source"], m["target"]] for m in profile.milestones]),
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
