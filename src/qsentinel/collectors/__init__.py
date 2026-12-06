"""Collector plugin contract and registry.

A collector turns one target into Observations plus a list of its own limitations.
Third-party collectors register through the ``qsentinel.collectors`` entry-point group.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from importlib.metadata import entry_points
from typing import ClassVar

from ..models import FixRoute, LocationKind, Observation

REGISTRY: dict[str, type[Collector]] = {}


class Collector(ABC):
    name: ClassVar[str]
    kind: ClassVar[str]  # "host", "path" or "cloud": which scope allow-list applies
    needs_llm: ClassVar[bool] = False
    fix_route: ClassVar[FixRoute] = FixRoute.UNKNOWN  # for observations that do not set their own
    # Reads source files: two such collectors at one file:line saw the same call, not two connections.
    reads_code: ClassVar[bool] = False
    # What its locations name, for observations that do not set their own: host:443 is a port, not a line.
    location_kind: ClassVar[LocationKind] = LocationKind.FILE
    # A host target is the endpoint examined. False for a service queried for others' telemetry (a SIEM):
    # its address says nothing about which hop the connections it reports were on.
    target_is_endpoint: ClassVar[bool] = True
    # What it examined is whatever its query returned: it covers an area with a protocol only if it reported it.
    covers_what_it_reports: ClassVar[bool] = False

    def __init__(self, llm=None):
        self.llm = llm  # only LLM-based collectors use it

    @abstractmethod
    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        """Return (observations, limitations). Must be read-only."""


def location_kind(o: Observation) -> LocationKind:
    """What ``o.location`` names: as recorded, else (a run from before it was recorded) the collector's kind,
    else a guess from the target alone (see ``guess_location_kind``)."""
    if o.location_kind is not None:
        return o.location_kind
    collector = REGISTRY.get(o.collector)
    return collector.location_kind if collector else guess_location_kind(o.target)


def guess_location_kind(target: str) -> LocationKind:
    """For a location whose kind nobody recorded and whose collector is not installed. Only the target is read,
    never the location, so app.py:443 under a path target stays a file position; a location under any other
    target is shown as it is, never with a line."""
    return LocationKind.FILE if target.startswith(("/", ".")) or "/" in target else LocationKind.OTHER


def register(cls: type[Collector]) -> type[Collector]:
    REGISTRY[cls.name] = cls
    return cls


from . import (  # noqa: E402,F401  (built-in collectors)
    alb_logs,
    azure_activity_logs,
    cloud_inventory,
    cloudtrail_kms,
    code_analyst,
    dependencies,
    gcp_audit_logs,
    semgrep,
    siem,
    socket_report,
    source_code,
    ssh_endpoint,
    tls_access_logs,
    tls_endpoint,
    zeek_logs,
)

for _ep in entry_points(group="qsentinel.collectors"):
    register(_ep.load())
