"""Review of the intel analyst's knowledge-base proposals, inside the tool.

An accepted change is written to an overlay in the intel pack (``kb_overlay.yaml``), never to the
packaged knowledge base. The packaged files are a versioned release shared by every client, and
they are read-only inside an installed wheel or binary. The overlay travels with the intel pack,
and an assessment that uses it reports the knowledge-base version with an ``+overlay`` suffix, so
a report shows that locally accepted changes shaped it.

``release`` folds the accepted changes into a new, versioned ``algorithms.yaml`` with a record of
which proposals it includes and who accepted each; installing it is a reviewed edit of the packaged
file. A release lists the proposals it includes, so an overlay that still holds them skips them.
Proposals are also listed by ``qsentinel review --intel <pack>`` and decided by ``qsentinel decide``.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path

import yaml

from ..knowledge import Algorithm, KnowledgeBase, kb_text, load_kb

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
    return KnowledgeBase(kb.version, algorithms, kb.as_of, kb.nsa_basis, kb.containment, kb.released)


def with_overlay(kb: KnowledgeBase, directory: Path | None) -> KnowledgeBase:
    """The knowledge base plus changes accepted in this intel pack, under a version that says so."""
    path = Path(directory) / OVERLAY if directory else None
    if path is None or not path.exists():
        return kb
    text = path.read_text(encoding="utf-8")
    pending = [e for e in yaml.safe_load(text)["applied"] if e["id"] not in kb.released]  # a release has the rest
    if not pending:
        return kb
    for entry in pending:
        try:
            kb = apply_change(kb, entry)
        except ValueError as exc:  # e.g. a newer release already made the change
            raise ValueError(f"{path}: accepted proposal {entry['id']} no longer applies ({exc}); remove it") from exc
    version = f"{kb.version}+overlay.{hashlib.sha256(text.encode()).hexdigest()[:8]}"
    return KnowledgeBase(version, kb.algorithms, kb.as_of, kb.nsa_basis, kb.containment, kb.released)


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


def find(directory: Path, proposal_id: str) -> dict | None:
    """One proposal with its status, or None."""
    return next((p for p in load(directory) if p["id"] == proposal_id), None)


RELEASE_NOTES = "kb_release.json"
_VERSION = re.compile(r"\d+(?:\.\d+)*")


def release(directory: Path, version: str, dest: Path, by: str) -> dict:
    """Fold the pack's accepted changes into a new knowledge-base release in ``dest``.

    Writes ``algorithms.yaml`` (the packaged file with each changed algorithm rewritten, new ones appended, the
    new version and the proposals it includes; comments elsewhere are kept) and ``kb_release.json`` (what changed,
    from which item, accepted by whom). The written file is read back and must equal the packaged knowledge base
    plus the overlay, or nothing is written. Returns the release notes.
    """
    directory, base = Path(directory), load_kb()
    if not by.strip():
        raise ValueError("a release needs the name of the person making it")
    if not _VERSION.fullmatch(version):
        raise ValueError(f"version {version!r} must be dotted numbers, such as 2026.12.7")
    if [int(n) for n in version.split(".")] <= [int(n) for n in base.version.split(".")]:
        raise ValueError(f"version {version} must come after the packaged knowledge base's {base.version}")
    path = directory / OVERLAY
    entries = yaml.safe_load(path.read_text(encoding="utf-8"))["applied"] if path.exists() else []
    entries = [e for e in entries if e["id"] not in base.released]
    if not entries:
        raise ValueError(f"{directory} holds no accepted change that the packaged knowledge base does not already include")
    target = with_overlay(base, directory)  # refuses an overlay that no longer applies
    released = [*base.released, *(e["id"] for e in entries)]
    text = _rewrite(kb_text(), base, target, version, released)
    candidate = load_kb(text)
    dump = lambda kb: [a.model_dump() for a in kb.algorithms]  # noqa: E731
    if dump(candidate) != dump(target) or candidate.version != version or candidate.released != released:
        raise ValueError("the rewritten algorithms.yaml does not read back as the accepted changes; edit it by hand")
    by_id = {p["id"]: p for p in load(directory)}
    notes = {
        "version": version, "base_version": base.version, "released_by": by,
        "released_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "changes": [{"id": e["id"], "change_type": e["change_type"], "detail": by_id.get(e["id"], {}).get("detail", ""),
                     "item_url": e["item_url"], "accepted_by": e["by"], "accepted_at": e["at"]} for e in entries],
        "pending_not_included": sum(p["status"] == "pending" for p in by_id.values()),
    }
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    (dest / "algorithms.yaml").write_bytes(text.encode("utf-8"))  # LF on every platform, like the packaged file
    (dest / RELEASE_NOTES).write_text(json.dumps(notes, indent=2) + "\n", encoding="utf-8")
    return notes


def _rewrite(text: str, base: KnowledgeBase, target: KnowledgeBase, version: str, released: list[str]) -> str:
    """``text`` with the version and released list set and each algorithm that differs from ``base`` rewritten."""
    text = re.sub(r'^version: .*$', f'version: "{version}"', text, count=1, flags=re.MULTILINE)
    line = f"released_proposals: [{', '.join(json.dumps(i) for i in released)}]  # knowledge-base proposals folded in by `qsentinel intel release`"
    if re.search(r"^released_proposals:", text, flags=re.MULTILINE):
        text = re.sub(r"^released_proposals:.*$", line, text, count=1, flags=re.MULTILINE)
    else:
        text = re.sub(r'^(version: .*)$', lambda m: f"{m.group(1)}\n{line}", text, count=1, flags=re.MULTILINE)
    lines = text.split("\n")
    for algorithm in target.algorithms:
        old = base.lookup(algorithm.name)
        if old is not None and old.name == algorithm.name and old == algorithm:
            continue
        block = _entry(algorithm)
        if old is None:  # new: appended to the algorithms list
            end = _section_end(lines, next(i for i, x in enumerate(lines) if x.startswith("algorithms:")))
            lines[end:end] = block
            continue
        start = next(i for i, x in enumerate(lines) if re.fullmatch(rf"  - name: [\"']?{re.escape(old.name)}[\"']?\s*", x))
        end = start + 1
        while end < len(lines) and not (lines[end].startswith(("  - ", "  #")) or (lines[end] and lines[end][0] != " ")):
            end += 1
        while end > start + 1 and not lines[end - 1].strip():
            end -= 1
        lines[start:end] = block
    return "\n".join(lines)


def _entry(algorithm: Algorithm) -> list[str]:
    dumped = yaml.safe_dump([algorithm.model_dump(mode="json", exclude_defaults=True)], sort_keys=False,
                            allow_unicode=True, width=110)
    return [f"  {x}" for x in dumped.rstrip("\n").split("\n")]


def _section_end(lines: list[str], header: int) -> int:
    """The index after the last non-blank line of the top-level section starting at ``header``."""
    end = header + 1
    while end < len(lines) and not (lines[end] and lines[end][0] not in " #"):
        end += 1
    while end > header + 1 and not lines[end - 1].strip():
        end -= 1
    return end
