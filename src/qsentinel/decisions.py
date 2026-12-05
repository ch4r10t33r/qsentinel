"""Human decisions, kept with the engagement so later runs remember them.

Append-only: a changed mind is a new line, and the full history stays for audit.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from .models import Review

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

    @property
    def ruling(self) -> Verdict:
        return self.verdict or ("approve" if self.approved else "reject")

    @property
    def review(self) -> Review:
        """The review state this ruling gives a finding."""
        return {"approve": Review.CONFIRMED, "reject": Review.FALSE_POSITIVE, "accept": Review.ACCEPTED}[self.ruling]


class DecisionStore:
    def __init__(self, directory: Path):
        self.path = Path(directory) / "decisions.jsonl"

    def add(
        self, subject_type: SubjectType, subject_id: str, approved: bool, by: str, reason: str = "", level: int | None = None,
        verdict: Verdict | None = None,
    ) -> Decision:
        decision = Decision(
            subject_type=subject_type, subject_id=subject_id, approved=approved, by=by, reason=reason, level=level,
            at=datetime.now(UTC).isoformat(timespec="seconds"), verdict=verdict,
        )
        with self.path.open("a") as f:
            f.write(decision.model_dump_json(exclude=None if verdict else {"verdict"}) + "\n")
        return decision

    def latest(self, subject_type: SubjectType) -> dict[str, Decision]:
        """The most recent decision per subject."""
        if not self.path.exists():
            return {}
        decisions = (Decision.model_validate_json(line) for line in self.path.read_text().splitlines() if line)
        return {d.subject_id: d for d in decisions if d.subject_type == subject_type}
