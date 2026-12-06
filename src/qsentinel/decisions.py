"""Human decisions, kept with the engagement so later runs remember them.

Append-only: a changed mind is a new line, and the full history stays for audit.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ValidationError

from . import reviewers
from .models import CryptoAsset, FindingKind, Review

SubjectType = Literal["target", "finding", "report", "rubric", "area"]
Verdict = Literal["approve", "reject", "accept"]


class Decision(BaseModel):
    subject_type: SubjectType
    subject_id: str
    approved: bool
    level: int | None = None  # rubric ratings only
    by: str
    reason: str = ""
    at: str
    # Written only for an accepted risk; older stores, and approve and reject, leave it out and `approved` says which.
    # An acceptance is stored with approved=True, so a version that predates it reads a confirmed finding,
    # which still counts against readiness, rather than a cleared one.
    verdict: Verdict | None = None
    # Accept and reject: the (target, file) pairs the person saw. The ruling covers those and nothing else.
    # A reject recorded before rejections were scoped has none, and still covers every place (see ruling_on).
    files: list[tuple[str, str]] | None = None
    # Written only where the engagement authenticates its reviewers (reviewers.py): the enrolled reviewer's id,
    # the role the decision was made under, and their signature over the line. Older lines have none.
    reviewer: str | None = None
    role: str | None = None
    sig: str | None = None
    # A signed sign-off only: the registry and log head it was made against (reviewers.ANCHOR), so the issued
    # report's own decision says which reviewers and which decisions stood behind it.
    anchor: dict | None = None

    @property
    def ruling(self) -> Verdict:
        return self.verdict or ("approve" if self.approved else "reject")


def files(asset: CryptoAsset) -> list[tuple[str, str]]:
    """Where a finding was seen, by target and file. Lines are left out: they move when code above them changes."""
    seen = [(o.target, o.location) for o in asset.occurrences] or [("", loc) for loc in asset.locations]
    return sorted({(target, re.sub(r":\d+(?: .*)?$", "", loc)) for target, loc in seen})


def _lapsed(asset: CryptoAsset, d: Decision, what: str) -> str | None:
    """Why a ruling scoped to files no longer covers the finding (it is now seen in a file beyond them), or None.

    Each new place is named with its target: when a target is moved or renamed, the file is often one the
    ruling did cover, under the old target, and naming the file alone would read as a contradiction.
    """
    if new := [f for f in files(asset) if f not in set(d.files or [])]:
        where = ", ".join(f"{file} in {target or 'an unnamed target'}" for target, file in new)
        why = f" ({d.reason.strip()})" if d.reason.strip() else ""  # a rejection's reason is optional
        return (f"{what} by {d.by} on {d.at[:10]} for {len(d.files or [])} file(s){why}, but now also seen "
                f"in {where}, which that ruling does not cover; rule on it again.")
    return None


def ruling_on(asset: CryptoAsset, d: Decision) -> tuple[Review, str, str]:
    """(review, decided_by, note): what a person's ruling makes of the finding as it stands now.

    An acceptance is applied only if it is complete (a person, a reason, stored as approved, with the files they
    saw) and only while the finding is seen in no file beyond those. A rejection (false positive) likewise covers
    only the files it records. Otherwise the finding waits for a new ruling and counts as open: a place nobody
    looked at never inherits someone's acceptance or rejection. A rejection recorded before rejections were
    scoped records no files; it still covers every place, as it did, and its note says so.
    """
    note = f"{d.by}, {d.at[:10]}: {d.reason}".rstrip(": ")
    if d.ruling == "approve":
        return Review.CONFIRMED, d.by, note
    if d.ruling == "reject":
        if d.files is None:
            return Review.FALSE_POSITIVE, d.by, (f"{note} (recorded before a rejection named its files, so it "
                                                 "covers every place this finding is seen; rule again to scope it)")
        if why := _lapsed(asset, d, "Rejected as a false positive"):
            return Review.NEEDS_HUMAN, "", why
        return Review.FALSE_POSITIVE, d.by, note
    missing = [what for what, bad in (("no person", not d.by.strip()), ("no reason", not d.reason.strip()),
                                      ("not stored as approved", not d.approved), ("no files recorded", not d.files))
               if bad]
    if asset.kind is FindingKind.RUNTIME:  # no score to accept; a person confirms what a scan or SBOM showed
        missing.append("TLS set up in code cannot be accepted, confirm it with approve")
    if missing:
        return Review.NEEDS_HUMAN, "", f"A stored acceptance was not applied ({', '.join(missing)}); rule on it again."
    if why := _lapsed(asset, d, "Accepted"):
        return Review.NEEDS_HUMAN, "", why
    return Review.ACCEPTED, d.by, note


class DecisionStore:
    def __init__(self, directory: Path):
        self.path = Path(directory) / "decisions.jsonl"

    def add(
        self, subject_type: SubjectType, subject_id: str, approved: bool, by: str, reason: str = "", level: int | None = None,
        verdict: Verdict | None = None, files: list[tuple[str, str]] | None = None,
        signer: reviewers.Signer | None = None, anchor: dict | None = None,
    ) -> Decision:
        """Append a decision. Where reviewers are enrolled, only a signer holding the subject's role may record
        one, under their enrolled name; elsewhere ``by`` is free text, as it always was."""
        registry = reviewers.load(self.path.parent, reviewers.ENGAGEMENT_LOG)
        if registry is not None and signer is None:
            raise ValueError("this engagement authenticates its reviewers: record decisions as an enrolled "
                             "reviewer (--as <id> --key <file>), not with --by")
        if signer is not None:
            if registry is None or registry.engagement != signer.engagement:
                raise ValueError("the signing key was loaded for another engagement's reviewers")
            signer = reviewers.refresh(registry, signer)  # revoked or re-keyed since it was loaded: refused
            role, by = signer.require(subject_type), signer.reviewer.name
        decision = Decision(
            subject_type=subject_type, subject_id=subject_id, approved=approved, by=by, reason=reason, level=level,
            at=datetime.now(UTC).isoformat(timespec="seconds"), verdict=verdict, files=files,
            reviewer=signer.reviewer.id if signer else None, role=role if signer else None, anchor=anchor,
        )
        # Older lines' shape: fields a decision does not use are left out, not written as null.
        unset = {name for name in ("verdict", "files", "reviewer", "role", "sig", "anchor")
                 if getattr(decision, name) is None}
        fields = json.loads(decision.model_dump_json(exclude=unset))
        if signer is not None:
            fields |= reviewers.chain(self.path)  # its place in the log, signed with it
            decision.sig = fields["sig"] = signer.sign(fields)
        # ASCII only: a line separator such as U+2028 in a reason is escaped, so it can never split the line.
        line = json.dumps(fields, ensure_ascii=True, separators=(",", ":"))
        with self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        if registry is not None:
            reviewers.record_anchor(self.path.parent, registry)
        return decision

    def latest(self, subject_type: SubjectType) -> dict[str, Decision]:
        """The most recent decision per subject."""
        if not self.path.exists():
            return {}
        decisions, raw = [], []
        lines = reviewers.read_log(self.path)
        for n, line in enumerate(lines, 1):
            if not line:
                continue
            try:
                decisions.append(Decision.model_validate_json(line))
            except ValidationError as exc:
                problems = "; ".join(f"{'.'.join(map(str, e['loc'])) or 'line'}: {e['msg']}" for e in exc.errors())
                raise ValueError(f"{self.path}, line {n}, is not a valid decision ({problems}); "
                                 "correct or remove that line") from None
            raw.append({**json.loads(line), "_line": n})  # as written: a signature covers these fields
        if (registry := reviewers.load(self.path.parent, reviewers.ENGAGEMENT_LOG)) is not None:
            reviewers.check_log(self.path.parent, registry, lines, raw)  # raises on an unauthenticated line
        return {d.subject_id: d for d in decisions if d.subject_type == subject_type}
