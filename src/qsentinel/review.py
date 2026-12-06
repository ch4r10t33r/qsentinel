"""The human-in-the-loop gates: approve proposed targets, rule on findings, sign off the report."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from . import reviewers
from .decisions import Decision, DecisionStore, files
from .knowledge import load_coverage_areas, load_rubric
from .models import CryptoAsset, FindingKind
from .reviewers import Signer

DRAFT, ISSUED = "> **DRAFT**", "> **ISSUED**"


def load_proposals(out: Path) -> list[dict]:
    path = Path(out) / "proposals.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def approved_proposals(out: Path) -> list[dict]:
    """Proposed targets a person approved. Scope is checked again when they are collected."""
    decisions = DecisionStore(out).latest("target")
    return [p for p in load_proposals(out) if (d := decisions.get(p["id"])) and d.approved]


def pending(out: Path) -> tuple[list[dict], list[dict]]:
    """(proposed targets, findings) still waiting for a person."""
    decided = DecisionStore(out).latest("target")
    targets = [p for p in load_proposals(out) if p["id"] not in decided]
    inventory = Path(out) / "inventory.json"
    findings = [a for a in json.loads(inventory.read_text(encoding="utf-8")) if a.get("awaiting_review")] if inventory.exists() else []
    return targets, findings


def decide(out: Path, subject_id: str, approved: bool, by: str, reason: str = "",
           signer: Signer | None = None) -> Decision:
    proposal = next((p for p in load_proposals(out) if p["id"] == subject_id), None)
    if proposal:
        if approved and not proposal["in_scope"]:
            raise ValueError(
                f"{proposal['target']} is outside the authorised scope. Scope is contractual: "
                "get the client's agreement and add it to the manifest before approving."
            )
        return DecisionStore(out).add("target", subject_id, approved, by, reason, signer=signer)
    inventory = Path(out) / "inventory.json"
    found = [a for a in json.loads(inventory.read_text(encoding="utf-8")) if a["id"] == subject_id] if inventory.exists() else []
    if found:
        # A rejection covers the files the finding is seen in now, like an acceptance: if it is later seen
        # anywhere else, the rejection lapses and the finding waits for a new ruling.
        finding = CryptoAsset(**found[0])
        return DecisionStore(out).add("finding", subject_id, approved, by, reason,
                                      files=files(finding) if not approved else None, signer=signer)
    raise ValueError(f"no proposed target or finding with id {subject_id}")


def accept(out: Path, finding_id: str, by: str, reason: str, signer: Signer | None = None) -> Decision:
    """Record that a person accepts a real finding's risk. It stays listed in the report and the CBOM, apart from
    open work. Only a finding can be accepted: a target is in scope or it is not.

    The acceptance covers the files the finding is seen in now, as the last assessment recorded them. If it is
    later seen anywhere else, the acceptance lapses and the finding waits for a new ruling.
    """
    by = signer.reviewer.name if signer else by
    if not by.strip():
        raise ValueError("accepting a risk needs the name of the person accepting it")
    if not reason.strip():
        raise ValueError("accepting a risk needs a reason: say why it is acceptable")
    inventory = Path(out) / "inventory.json"
    found = [a for a in json.loads(inventory.read_text(encoding="utf-8")) if a["id"] == finding_id] if inventory.exists() else []
    if not found:
        raise ValueError(f"no finding with id {finding_id}; only a finding can be accepted")
    finding = CryptoAsset(**found[0])
    if finding.kind is FindingKind.RUNTIME:
        raise ValueError(f"{finding_id} records where TLS is set up, not a risk with a score to accept; "
                         "confirm it with approve")
    return DecisionStore(out).add("finding", finding_id, True, by, reason, verdict="accept",
                                  files=files(finding), signer=signer)


def unrated(out: Path) -> list[str]:
    """Reviewer-rated rubric dimensions nobody has rated yet."""
    rated = DecisionStore(out).latest("rubric")
    return [d.id for d in load_rubric().dimensions if d.scored_by == "reviewer" and d.id not in rated]


def rate(out: Path, dimension_id: str, level: int, by: str, reason: str, signer: Signer | None = None) -> Decision:
    """Record a reviewer's level for a rubric dimension that the scan cannot score."""
    rateable = {d.id: d for d in load_rubric().dimensions if d.scored_by == "reviewer"}
    if dimension_id not in rateable:
        raise ValueError(
            f"{dimension_id} is not a reviewer-rated dimension (those are: {', '.join(rateable)}). "
            "The others are computed from the evidence and cannot be set by hand."
        )
    if not 0 <= level < len(rateable[dimension_id].levels):
        raise ValueError(f"level must be 0 to {len(rateable[dimension_id].levels) - 1}")
    if not reason.strip():
        raise ValueError("a rating needs a reason: say what evidence supports it")
    return DecisionStore(out).add("rubric", dimension_id, True, by, reason, level, signer=signer)


def uncovered(out: Path) -> list[str]:
    """Coverage areas the last assessment found neither examined nor ruled out."""
    run = Path(out) / "run.json"
    if not run.exists():
        return []
    return [a["id"] for a in json.loads(run.read_text(encoding="utf-8")).get("areas", []) if a["status"] == "not_covered"]


def cover(out: Path, area_id: str, by: str, reason: str, signer: Signer | None = None) -> Decision:
    """Record that a person examined an area no collector reaches, e.g. code signing by interview.

    For an area split by exposure, `tls.internal` records one hop and `tls` records every hop.
    """
    areas = {i for a in load_coverage_areas() for i in {a.id, *a.ids}}
    if area_id not in areas:
        raise ValueError(f"unknown area {area_id} (known: {', '.join(sorted(areas))})")
    if not reason.strip():
        raise ValueError("a manual review needs a reason: say what was examined and how")
    return DecisionStore(out).add("area", area_id, True, by, reason, signer=signer)


def signoff(out: Path, by: str, signer: Signer | None = None) -> None:
    """Issue the report. Refused while any finding awaits review or any reviewer-rated activity is unrated.

    Both are read from the last assessment, so a ruling or rating recorded since needs `assess` re-run:
    the issued report must be the one that shows it.
    """
    out = Path(out)
    if signer is not None:
        signer.require("report")  # who may sign off is settled before whether the report is ready
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    if waiting := run["pending_reviews"]:
        raise ValueError(f"{waiting} finding(s) still await review; resolve them and re-run assess first")
    unscored = [f"{r['id']} ({r['name']})" for r in run["rubric"] if r["scored_by"] == "reviewer" and r["level"] is None]
    if unscored:
        raise ValueError(f"rubric activities not rated: {', '.join(unscored)}. Rate each with `qsentinel rate` "
                         "and re-run assess first")
    report = out / "report.md"
    _, body = report.read_text(encoding="utf-8").split("\n", 1)
    decision = DecisionStore(out).add("report", hashlib.sha256(body.encode()).hexdigest(), True, by, signer=signer,
                                      anchor=reviewers.read_anchor(out) if signer else None)
    root = reviewers.load(out).root if decision.reviewer else ""  # type: ignore[union-attr]  # signed: enrolled
    who = f"{decision.by} (reviewer {decision.reviewer}, signed under root {root})" if decision.reviewer else decision.by
    report.write_text(f"{ISSUED} Signed off by {who} on {decision.at[:10]}.\n{body}", encoding="utf-8")
