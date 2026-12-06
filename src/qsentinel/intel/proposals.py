"""Review of the intel analyst's knowledge-base proposals, inside the tool.

An accepted change is written to an overlay in the intel pack (``kb_overlay.yaml``), never to the
packaged knowledge base. The packaged files are a versioned release shared by every client, and
they are read-only inside an installed wheel or binary. The overlay travels with the intel pack,
and an assessment that uses it reports the knowledge-base version with an ``+overlay`` suffix, so
a report shows that locally accepted changes shaped it. Folding accepted changes into a release
is still a reviewed edit of ``algorithms.yaml``.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path

import yaml

from ..knowledge import Algorithm, KnowledgeBase, load_kb

PROPOSALS, DECISIONS, OVERLAY = "kb_proposals.json", "kb_decisions.jsonl", "kb_overlay.yaml"
SETTABLE = {"exposure", "nsa", "note", "broken", "replacement"}


def apply_change(kb: KnowledgeBase, proposal: dict) -> KnowledgeBase:
    """The knowledge base with one proposal's change applied. ValueError if it cannot be applied."""
    change, kind = proposal.get("change"), proposal.get("change_type")
    if not isinstance(change, dict):
        raise ValueError("the proposal has no applicable change; apply it by hand")
    algorithms = list(kb.algorithms)
    if kind == "algorithm_status":
        current, fields = kb.lookup(str(change.get("algorithm", ""))), change.get("set")
        if current is None:
            raise ValueError(f"unknown algorithm {change.get('algorithm')!r}")
        if not isinstance(fields, dict) or not fields or set(fields) - SETTABLE:
            raise ValueError(f"a status change may set only {', '.join(sorted(SETTABLE))}")
        algorithms[algorithms.index(current)] = Algorithm.model_validate(current.model_dump() | fields)
    elif kind == "new_algorithm":
        new = Algorithm.model_validate(change.get("algorithm"))
        if any(kb.lookup(n) for n in [new.name, *new.aliases]):
            raise ValueError(f"{new.name} or one of its aliases is already in the knowledge base")
        algorithms.append(new)
    else:
        raise ValueError(f"{kind} changes are applied by hand")
    return KnowledgeBase(kb.version, algorithms, kb.as_of, kb.nsa_basis, kb.containment)


def with_overlay(kb: KnowledgeBase, directory: Path | None) -> KnowledgeBase:
    """The knowledge base plus changes accepted in this intel pack, under a version that says so."""
    path = Path(directory) / OVERLAY if directory else None
    if path is None or not path.exists():
        return kb
    text = path.read_text(encoding="utf-8")
    for entry in yaml.safe_load(text)["applied"]:
        try:
            kb = apply_change(kb, entry)
        except ValueError as exc:  # e.g. a newer release already made the change
            raise ValueError(f"{path}: accepted proposal {entry['id']} no longer applies ({exc}); remove it") from exc
    version = f"{kb.version}+overlay.{hashlib.sha256(text.encode()).hexdigest()[:8]}"
    return KnowledgeBase(version, kb.algorithms, kb.as_of, kb.nsa_basis, kb.containment)


def merge(directory: Path, found: list[dict]) -> None:
    """Add new proposals to the pack, keeping earlier ones so their decisions still have a subject."""
    path = Path(directory) / PROPOSALS
    old = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    path.write_text(json.dumps(list({p["id"]: p for p in old + found}.values()), indent=2), encoding="utf-8")


def load(directory: Path) -> list[dict]:
    """Every proposal with its status: pending, accepted or rejected, and who decided when."""
    path = Path(directory) / PROPOSALS
    decisions_path = Path(directory) / DECISIONS
    lines = decisions_path.read_text(encoding="utf-8").splitlines() if decisions_path.exists() else []
    decided = {d["id"]: d for d in map(json.loads, lines)}
    proposals = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    return [p | _status(decided.get(p["id"])) for p in proposals]


def _status(decision: dict | None) -> dict:
    if decision is None:
        return {"status": "pending"}
    return {"status": "accepted" if decision["accepted"] else "rejected", "decided_by": decision["by"],
            "decided_at": decision["at"], "reason": decision["reason"], "applied": decision["applied"]}


def decide(directory: Path, proposal_id: str, accept: bool, by: str, reason: str = "") -> dict:
    """Record a person's decision; an accepted change is checked, then added to the overlay.

    A decision is final: changing a decided proposal would leave the overlay and the record of
    who decided out of step, so a changed mind needs a new proposal or a knowledge-base release.
    """
    proposal = next((p for p in load(directory) if p["id"] == proposal_id), None)
    if proposal is None:
        raise ValueError(f"no knowledge-base proposal {proposal_id} in {directory}")
    if proposal["status"] != "pending":
        raise ValueError(f"proposal {proposal_id} was already {proposal['status']} by {proposal['decided_by']}")
    if not by.strip():
        raise ValueError("a decision needs the name of the person making it")
    at = datetime.now(UTC).isoformat(timespec="seconds")
    applied = accept and proposal.get("change") is not None
    if applied:
        directory = Path(directory)
        apply_change(with_overlay(load_kb(), directory), proposal)  # refuse before recording anything
        path = directory / OVERLAY
        overlay = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {"applied": []}
        overlay["applied"].append({
            "id": proposal_id, "item_url": proposal["item_url"], "change_type": proposal["change_type"],
            "change": proposal["change"], "by": by, "at": at, "base_kb_version": load_kb().version,
        })
        path.write_text(yaml.safe_dump(overlay, sort_keys=False), encoding="utf-8")
    decision = {"id": proposal_id, "accepted": accept, "applied": applied, "by": by, "reason": reason, "at": at}
    with (Path(directory) / DECISIONS).open("a", encoding="utf-8") as f:
        f.write(json.dumps(decision) + "\n")
    return decision
