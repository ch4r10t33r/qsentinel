"""Versioned knowledge: algorithm classifications and per-vertical scoring profiles.

This is data, not code, so guidance changes ship as a reviewed data release and every
report can state exactly which knowledge version produced it.
"""

from __future__ import annotations

import re
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel

from ..models import Exposure


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


class Algorithm(BaseModel):
    name: str
    family: str
    exposure: Exposure
    aliases: list[str] = []
    replacement: dict[str, str] = {}  # keyed by usage, with an optional "default"
    note: str = ""


class KnowledgeBase:
    def __init__(self, version: str, algorithms: list[Algorithm]):
        self.version = version
        self.algorithms = algorithms
        self._index = {_key(n): a for a in algorithms for n in [a.name, *a.aliases]}

    def lookup(self, raw: str) -> Algorithm | None:
        return self._index.get(_key(raw))


class Profile(BaseModel):
    name: str
    description: str = ""
    crqc_horizon_year: int  # planning assumption, not a prediction
    migration_years: dict[str, int]
    confidentiality_years: dict[str, int]
    weights: dict[str, float]
    milestones: list[dict[str, str]] = []


class Dimension(BaseModel):
    id: str
    name: str
    milestone: str  # the year of the milestone this activity belongs to
    scored_by: Literal["evidence", "reviewer"]
    metric: str = ""
    measure: str = ""
    thresholds: list[float] = []  # evidence: share needed for levels 1-4
    levels: list[str] = []  # reviewer: what each of levels 0-4 means
    caveat: str = ""


class Rubric(BaseModel):
    version: str
    source: str
    url: str
    dimensions: list[Dimension]


def load_rubric() -> Rubric:
    return Rubric.model_validate(yaml.safe_load(resources.files(__package__).joinpath("rubric.yaml").read_text()))


def load_kb() -> KnowledgeBase:
    data = yaml.safe_load(resources.files(__package__).joinpath("algorithms.yaml").read_text())
    return KnowledgeBase(data["version"], [Algorithm(**a) for a in data["algorithms"]])


def load_profile(name: str) -> Profile:
    """Load a built-in profile by name, or a client-specific one by YAML path."""
    if name.endswith((".yaml", ".yml")):
        text = Path(name).read_text()
    else:
        text = resources.files(__package__).joinpath("profiles", f"{name}.yaml").read_text()
    return Profile.model_validate(yaml.safe_load(text))
