"""Collector plugin contract and registry.

A collector turns one target into Observations plus a list of its own limitations.
Third-party collectors register through the ``qsentinel.collectors`` entry-point group.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from importlib.metadata import entry_points
from typing import ClassVar

from ..models import FixRoute, Observation

REGISTRY: dict[str, type[Collector]] = {}


class Collector(ABC):
    name: ClassVar[str]
    kind: ClassVar[str]  # "host" or "path": which scope allow-list applies
    needs_llm: ClassVar[bool] = False
    fix_route: ClassVar[FixRoute] = FixRoute.UNKNOWN  # for observations that do not set their own
    # Reads source files: two such collectors at one file:line saw the same call, not two connections.
    reads_code: ClassVar[bool] = False

    def __init__(self, llm=None):
        self.llm = llm  # only LLM-based collectors use it

    @abstractmethod
    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        """Return (observations, limitations). Must be read-only."""


def register(cls: type[Collector]) -> type[Collector]:
    REGISTRY[cls.name] = cls
    return cls


from . import (  # noqa: E402,F401  (built-in collectors)
    alb_logs,
    azure_activity_logs,
    cloudtrail_kms,
    code_analyst,
    dependencies,
    gcp_audit_logs,
    semgrep,
    socket_report,
    source_code,
    ssh_endpoint,
    tls_access_logs,
    tls_endpoint,
    zeek_logs,
)

for _ep in entry_points(group="qsentinel.collectors"):
    register(_ep.load())
