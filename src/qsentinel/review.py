"""The human-in-the-loop gates: approve proposed targets, rule on findings, sign off the report."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from .decisions import Decision, DecisionStore

DRAFT, ISSUED = "> **DRAFT**", "> **ISSUED**"


def load_proposals(out: Path) -> list[dict]:
    path = Path(out) / "proposals.json"
    return json.loads(path.read_text()) if path.exists() else []


def approved_proposals(out: Path) -> list[dict]:
    """Proposed targets a person approved. Scope is checked again when they are collected."""
    decisions = DecisionStore(out).latest("target")
    return [p for p in load_proposals(out) if (d := decisions.get(p["id"])) and d.approved]


def pending(out: Path) -> tuple[list[dict], list[dict]]:
    """(proposed targets, findings) still waiting for a person."""
    decided = DecisionStore(out).latest("target")
    targets = [p for p in load_proposals(out) if p["id"] not in decided]
    inventory = Path(out) / "inventory.json"
    findings = [a for a in json.loads(inventory.read_text()) if a.get("awaiting_review")] if inventory.exists() else []
    return targets, findings


def decide(out: Path, subject_id: str, approved: bool, by: str, reason: str = "") -> Decision:
    proposal = next((p for p in load_proposals(out) if p["id"] == subject_id), None)
    if proposal:
        if approved and not proposal["in_scope"]:
            raise ValueError(
                f"{proposal['target']} is outside the authorised scope. Scope is contractual: "
                "get the client's agreement and add it to the manifest before approving."
            )
        return DecisionStore(out).add("target", subject_id, approved, by, reason)
    inventory = Path(out) / "inventory.json"
    if inventory.exists() and any(a["id"] == subject_id for a in json.loads(inventory.read_text())):
        return DecisionStore(out).add("finding", subject_id, approved, by, reason)
    raise ValueError(f"no proposed target or finding with id {subject_id}")


def signoff(out: Path, by: str) -> None:
    """Issue the report. Refused while any finding still awaits review."""
    out = Path(out)
    waiting = json.loads((out / "run.json").read_text())["pending_reviews"]
    if waiting:
        raise ValueError(f"{waiting} finding(s) still await review; resolve them and re-run assess first")
    report = out / "report.md"
    _, body = report.read_text().split("\n", 1)
    decision = DecisionStore(out).add("report", hashlib.sha256(body.encode()).hexdigest(), True, by)
    report.write_text(f"{ISSUED} Signed off by {by} on {decision.at[:10]}.\n{body}")
