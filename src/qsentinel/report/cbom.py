"""CycloneDX 1.6 Cryptography Bill of Materials export, so the inventory is portable."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import uuid
import warnings
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath, PureWindowsPath

from .. import __version__
from ..collectors import guess_location_kind
from ..knowledge import CbomFacts, KnowledgeBase, load_kb
from ..models import Coverage, CryptoAsset, FindingKind, LocationKind, Occurrence, Usage

# For an algorithm the knowledge base does not know: what its use alone says. An unknown cipher may not be a block
# cipher, so encryption says nothing; what the knowledge base knows is in algorithms.yaml (cbom).
_PRIMITIVE = {
    Usage.KEY_EXCHANGE: "key-agree",
    Usage.SIGNATURE: "signature",
    Usage.ENCRYPTION: "unknown",
    Usage.HASH: "hash",
    Usage.UNKNOWN: "unknown",
}
_SERIAL = re.compile(r"^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


_HOSTNAME = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_])?")  # a DNS name, not a path or a resource id
EXPORTS = (".json", ".jsonl", ".ndjson")  # a run that did not record it: a file target is guessed by its name


def location_root(target: str, is_file: bool | None = None) -> str:
    """The folder a target's file:line locations are relative to: a file target's (a Socket export's locations
    sit beside it), or the target itself. ``is_file`` is recorded at collect time (``Coverage.target_is_file``),
    since the assessment may run where the target does not exist; a run from before that guesses by suffix."""
    # In the target's own form, whatever platform assesses it: a Windows path keeps its backslashes, and a
    # POSIX path does not gain any.
    path = PureWindowsPath(target) if "\\" in target else PurePosixPath(target)
    if is_file is None:
        is_file = path.suffix in EXPORTS
    return str(path.parent) if is_file else target.rstrip("/\\")


def _host(text: str) -> str | None:
    """A host name or address as a URI writes it ([2001:db8::1] bracketed), or None if it is neither."""
    try:
        ip = ipaddress.ip_address(text.removeprefix("[").removesuffix("]"))
    except ValueError:
        return text if _HOSTNAME.fullmatch(text) else None
    return f"[{ip}]" if ip.version == 6 else str(ip)


def _endpoint(location: str, protocol: str | None) -> tuple[str, str] | None:
    """A network location as host:port with the scheme its protocol names, and what was seen there:
    ``host:443 (certificate key)`` over TLSv1.3 -> ("tls://host:443", "certificate key"). None when the
    location is not a host or host:port (a load balancer's name), so it is shown as it is."""
    place, _, what = location.partition(" (")
    head, _, port = place.rpartition(":")
    host = _host(head) if port.isdigit() and 0 < int(port) < 65536 else None
    if host is None:  # no port: a bare host, an IPv6 address among them
        host, port = _host(place), ""
    if host is None:
        return None
    upper = (protocol or "").upper()
    scheme = "ssh://" if upper.startswith("SSH") else "tls://" if upper.startswith(("TLS", "SSL")) else ""
    return f"{scheme}{host}" + (f":{port}" if port else ""), what.removesuffix(")")


def _occurrence(o: Occurrence, protocol: str | None, files: dict[str, bool]) -> dict:
    """CycloneDX occurrence. A file position keeps file and line apart; a network location is host and port,
    never a line; anything else is shown as it is. The kind is the one recorded at collect time, guessed from
    the target only for a run from before that (see ``guess_location_kind``)."""
    kind = o.location_kind or guess_location_kind(o.target)
    if kind is LocationKind.FILE:
        path, _, line = o.location.partition(" ")[0].rpartition(":")
        if path and line.isdigit():
            root = location_root(o.target, files.get(o.target))
            sep = "\\" if "\\" in root else "/"  # locations are recorded with /; joined as the target is written
            return {"location": f"{root}{sep}{path.replace('/', sep)}", "line": int(line),
                    "additionalContext": o.evidence}
    elif kind is LocationKind.NETWORK and (endpoint := _endpoint(o.location, protocol)):
        where, what = endpoint
        return {"location": where,
                "additionalContext": f"{o.target}: " + ", ".join(p for p in (protocol, what, o.evidence) if p)}
    return {"location": o.location, "additionalContext": f"{o.target}: {o.evidence}"}


def _algorithm(a: CryptoAsset, facts: CbomFacts, ec: bool) -> dict[str, str | int]:
    """CycloneDX algorithmProperties: the primitive is the algorithm's (by its use only where it has several), the
    rest as the knowledge base records them for the variant seen."""
    algorithm: dict[str, str | int] = {
        "primitive": facts.by_usage.get(a.usage.value) or facts.primitive or _PRIMITIVE[a.usage]}
    if facts.parameter_set:
        algorithm["parameterSetIdentifier"] = facts.parameter_set
    elif a.key_bits and not ec:  # an EC key's size is not its curve: told as qsentinel:key_bits instead
        algorithm["parameterSetIdentifier"] = str(a.key_bits)
    if facts.curve:
        algorithm["curve"] = facts.curve
    if facts.mode:
        algorithm["mode"] = facts.mode
    if facts.nist_level is not None:
        algorithm["nistQuantumSecurityLevel"] = facts.nist_level
    return algorithm


def previous_cbom(path: Path) -> dict | None:
    """The engagement's last CBOM, which its serial number and version continue; None if there is none.

    Read before an assessment writes anything: a CBOM that cannot be trusted stops the run with the old outputs intact,
    rather than silently restarting the serial or sending the version backwards."""
    if not path.exists():
        return None
    advice = "repair or remove it (removing it starts a new serial number)"
    try:
        bom = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read {path} ({exc}); {advice}") from exc
    problem = (
        "it is not a CycloneDX BOM" if not isinstance(bom, dict) or bom.get("bomFormat") != "CycloneDX" else
        "its version is not a whole number from 1" if type(bom.get("version")) is not int or bom["version"] < 1 else
        "its serialNumber is not a urn:uuid" if "serialNumber" in bom and not (
            isinstance(bom["serialNumber"], str) and _SERIAL.match(bom["serialNumber"])) else
        "its metadata is not an object" if not isinstance(bom.get("metadata", {}), dict) else
        "its components are not a list" if not isinstance(bom.get("components", []), list) else None)
    if problem:
        raise ValueError(f"{path}: {problem}; {advice}")
    return bom


def _engagement(previous: dict) -> str | None:
    props = previous.get("metadata", {}).get("properties", [])
    return next((p.get("value") for p in props if isinstance(p, dict) and p.get("name") == "qsentinel:engagement"),
                None) if isinstance(props, list) else None


def _lineage(previous: dict | None, components: list[dict], engagement: str) -> tuple[str, int]:
    """(serialNumber, version). One serial per engagement and output folder, kept from the CBOM written there before
    (checked by ``previous_cbom``); the version goes up by one whenever the components change and never goes back.
    A CBOM from another engagement or folder (a copied output folder) is not continued: its serial is never reused."""
    if previous is None:
        return f"urn:uuid:{uuid.uuid4()}", 1
    version = previous["version"]
    serial = previous.get("serialNumber")
    if serial is None:  # written before CBOMs had serial numbers: a new serial, the count carried on
        return f"urn:uuid:{uuid.uuid4()}", version + 1
    if _engagement(previous) != engagement:
        warnings.warn(f"the CBOM in this folder ({serial}) was written for another engagement or folder, perhaps "
                      "a copy; it gets a new serial number so the two are never confused", stacklevel=3)
        return f"urn:uuid:{uuid.uuid4()}", version + 1
    return serial, version if previous.get("components") == components else version + 1


def engagement_id(client_id: str, out: Path) -> str:
    """What a CBOM's serial number belongs to: the client and the output folder, hashed so no path is disclosed."""
    return hashlib.sha256(f"{client_id}\0{Path(out).resolve()}".encode()).hexdigest()[:16]


def to_cbom(assets: list[CryptoAsset], client_id: str, coverage: list[Coverage] | None = None,
            kb: KnowledgeBase | None = None, generated: str | None = None, previous: dict | None = None,
            engagement: str | None = None) -> dict:
    """``generated`` is the assessment's time (run.json), the CBOM's timestamp; ``previous`` the CBOM last written
    for the engagement (``previous_cbom``) and ``engagement`` its ``engagement_id``, which the serial belongs to."""
    engagement = engagement or hashlib.sha256(client_id.encode()).hexdigest()[:16]  # outside a pipeline: the client
    kb = kb or load_kb()
    files = {c.target: c.target_is_file for c in coverage or [] if c.target_is_file is not None}
    components = []
    for a in assets:
        algo = kb.lookup(a.algorithm)
        facts = algo.cbom_facts(a.variant) if algo else CbomFacts()
        ec = a.family == "ECC" and not facts.curve and bool(a.key_bits)
        crypto: dict = {"assetType": "algorithm", "algorithmProperties": _algorithm(a, facts, a.family == "ECC")}
        if facts.oid:
            crypto["oid"] = facts.oid
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": a.id,
            "name": a.algorithm,
            "cryptoProperties": crypto,
            "evidence": {"occurrences": [_occurrence(o, a.protocol, files) for o in a.occurrences]
                         or [{"location": loc} for loc in a.locations]},
            "properties": [p for p in [
                {"name": "qsentinel:system", "value": a.system},
                *([{"name": "qsentinel:variant", "value": a.variant}] if a.variant else []),
                *([{"name": "qsentinel:key_bits", "value": str(a.key_bits)}] if ec else []),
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
    serial, version = _lineage(previous, components, engagement)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial,
        "version": version,
        "metadata": {
            "timestamp": generated or datetime.now(UTC).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "qsentinel", "version": __version__}]},
            "component": {"type": "application", "name": client_id},
            "properties": [{"name": "qsentinel:engagement", "value": engagement}],
        },
        "components": components,
    }
