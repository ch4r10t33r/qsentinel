"""CycloneDX 1.6 Cryptography Bill of Materials export, so the inventory is portable."""

from __future__ import annotations

from pathlib import PurePath

from .. import __version__
from ..models import Coverage, CryptoAsset, Exposure, FindingKind, Occurrence, Usage

_PRIMITIVE = {
    Usage.KEY_EXCHANGE: "key-agree",
    Usage.SIGNATURE: "signature",
    Usage.ENCRYPTION: "block-cipher",
    Usage.HASH: "hash",
    Usage.UNKNOWN: "unknown",
}


EXPORTS = (".json", ".jsonl", ".ndjson")  # a run that did not record it: a file target is guessed by its name


def location_root(target: str, is_file: bool | None = None) -> str:
    """The folder a target's file:line locations are relative to: a file target's (a Socket export's locations
    sit beside it), or the target itself. ``is_file`` is recorded at collect time (``Coverage.target_is_file``),
    since the assessment may run where the target does not exist; a run from before that guesses by suffix."""
    if is_file is None:
        is_file = PurePath(target).suffix in EXPORTS
    return str(PurePath(target).parent) if is_file else target.rstrip("/")


def _occurrence(o: Occurrence, files: dict[str, bool]) -> dict:
    """CycloneDX occurrence: file and line kept apart when the location is file:line."""
    path, _, line = o.location.partition(" ")[0].rpartition(":")
    # Only a path target has files and lines; host:443 is a port, not a line.
    if o.target.startswith(("/", ".")) and path and line.isdigit():
        return {"location": f"{location_root(o.target, files.get(o.target))}/{path}", "line": int(line),
                "additionalContext": o.evidence}
    return {"location": o.location, "additionalContext": f"{o.target}: {o.evidence}"}


def to_cbom(assets: list[CryptoAsset], client_id: str, coverage: list[Coverage] | None = None) -> dict:
    files = {c.target: c.target_is_file for c in coverage or [] if c.target_is_file is not None}
    components = []
    for a in assets:
        # qsentinel: describes-crypto-begin reads the family name of a finding
        algorithm: dict[str, str | int] = {"primitive": "kem" if a.family == "ML-KEM" else _PRIMITIVE[a.usage]}
        # qsentinel: describes-crypto-end
        if a.key_bits:
            algorithm["parameterSetIdentifier"] = str(a.key_bits)
        if a.exposure is Exposure.VULNERABLE:
            algorithm["nistQuantumSecurityLevel"] = 0
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": a.id,
            "name": a.algorithm,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algorithm},
            "evidence": {"occurrences": [_occurrence(o, files) for o in a.occurrences]
                         or [{"location": loc} for loc in a.locations]},
            "properties": [p for p in [
                {"name": "qsentinel:system", "value": a.system},
                {"name": "qsentinel:exposure", "value": a.exposure.value},
                {"name": "qsentinel:priority", "value": a.priority.value},
                {"name": "qsentinel:risk_score", "value": str(a.risk_score)},
                {"name": "qsentinel:confidence", "value": a.confidence.value},
                {"name": "qsentinel:kind", "value": a.kind.value},
                {"name": "qsentinel:nsa_status", "value": a.nsa_status.value},
                {"name": "qsentinel:origin", "value": a.origin.value},
                {"name": "qsentinel:fix_route", "value": a.fix_route.value},
                {"name": "qsentinel:non_production", "value": str(a.non_production).lower()},
                *([{"name": "qsentinel:role", "value": a.role}] if a.role else []),
                {"name": "qsentinel:review", "value": a.review.value},
                *([{"name": "qsentinel:review_note", "value": a.review_note}] if a.decided_by else []),
            # TLS set up in code is confirmed by a scan or an SBOM: it has no priority and no fix to route.
            ] if a.kind is not FindingKind.RUNTIME or p["name"] not in ("qsentinel:priority", "qsentinel:fix_route")],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "qsentinel", "version": __version__}]},
            "component": {"type": "application", "name": client_id},
        },
        "components": components,
    }
