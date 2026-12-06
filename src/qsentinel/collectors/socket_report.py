"""Supply-chain alerts from a Socket (socket.dev) full-scan export.

Reads a file the client exports, for example ``socket scan view <scan-id> --json --stream``
or the full-scan API (``GET /v0/orgs/{org}/full-scans/{id}``), as newline-delimited JSON, a
JSON array, or an object holding the artifacts. It never calls Socket's API itself.

Every package becomes a dependency observation carrying its alerts, so crypto libraries are
assessed the same way as from a lockfile and alerts on any package can be reported.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..models import Confidence, FixRoute, Observation, Package, PackageAlert
from . import Collector, register
from .lockfiles import pypi_name

SEVERITY = {"middle": "medium"}  # Socket's name for medium


def artifacts(text: str) -> list[dict]:
    """Artifacts from newline-delimited JSON, a JSON array, or an object holding them."""
    try:
        data = json.loads(text)
    except ValueError:  # newline-delimited: one artifact per line
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    if isinstance(data, list):
        return [a for a in data if isinstance(a, dict)]
    for key in ("artifacts", "packages", "data", "results"):
        if isinstance(data.get(key), list):
            return data[key]
    return [data]


def _alert(raw: dict) -> PackageAlert:
    props = raw.get("props") or {}
    ids = [props[k] for k in ("cveId", "ghsaId") if props.get(k)]
    fix = raw.get("fix") or {}
    return PackageAlert(
        source="Socket", severity=SEVERITY.get(raw.get("severity", ""), raw.get("severity", "unknown")),
        category=raw.get("category", "other"), type=raw.get("type", ""), ids=ids,
        fix=fix.get("description", "") if isinstance(fix, dict) else "",
    )


@register
class SocketReportCollector(Collector):
    name = "socket_report"
    kind = "path"
    fix_route = FixRoute.DEPENDENCY_UPGRADE

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        path = Path(target)
        out = []
        for a in artifacts(path.read_text(encoding="utf-8")):
            if a.get("_type") or not a.get("name"):
                continue  # the trailing scores record, or not a package
            ecosystem = a.get("type", "unknown")
            name = a["name"]
            if a.get("namespace"):
                name = f"{a['namespace']}:{name}" if ecosystem == "maven" else f"{a['namespace']}/{name}"
            if ecosystem == "pypi":
                name = pypi_name(name)
            manifests = a.get("manifestFiles") or []
            where = f"{manifests[0]['file']}:{manifests[0].get('start')}" if manifests and manifests[0].get("start") \
                else manifests[0]["file"] if manifests else path.name
            package = Package(ecosystem=ecosystem, name=name, version=a.get("version"), direct=a.get("direct"),
                              dev=bool(a.get("dev")), declared_at=where,
                              alerts=[_alert(x) for x in a.get("alerts") or []])
            out.append(Observation(collector=self.name, target=target, location=where, algorithm_raw="",
                                   confidence=Confidence.MEDIUM, evidence=f"socket {ecosystem} {package.label}",
                                   package=package, non_production=package.dev))
        limitations = [
            "Alerts are as of the Socket scan that produced the file, not as of this run.",
            "Socket's alert types and severities are reported as given; qsentinel does not re-rate them.",
        ]
        if not out:
            limitations.append("The file held no packages.")
        return out, limitations
