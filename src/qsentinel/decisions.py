"""Human decisions, kept with the engagement so later runs remember them.

Append-only: a changed mind is a new line, and the full history stays for audit.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

SubjectType = Literal["target", "finding", "report", "rubric", "area"]


class Decision(BaseModel):
    subject_type: SubjectType
    subject_id: str
    approved: bool
    level: int | None = None  # rubric ratings only
    by: str
    reason: str = ""
    at: str


class DecisionStore:
    def __init__(self, directory: Path):
        self.path = Path(directory) / "decisions.jsonl"

    def add(
        self, subject_type: SubjectType, subject_id: str, approved: bool, by: str, reason: str = "", level: int | None = None,
    ) -> Decision:
        decision = Decision(
            subject_type=subject_type, subject_id=subject_id, approved=approved, by=by, reason=reason, level=level,
            at=datetime.now(UTC).isoformat(timespec="seconds"),
        )
        with self.path.open("a") as f:
            f.write(decision.model_dump_json() + "\n")
        return decision

    def latest(self, subject_type: SubjectType) -> dict[str, Decision]:
        """The most recent decision per subject."""
        if not self.path.exists():
            return {}
        decisions = (Decision.model_validate_json(line) for line in self.path.read_text().splitlines() if line)
        return {d.subject_id: d for d in decisions if d.subject_type == subject_type}
