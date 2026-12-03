"""CycloneDX 1.6 Cryptography Bill of Materials export, so the inventory is portable."""

from __future__ import annotations

from .. import __version__
from ..models import CryptoAsset, Exposure, Usage

_PRIMITIVE = {
    Usage.KEY_EXCHANGE: "key-agree",
    Usage.SIGNATURE: "signature",
    Usage.ENCRYPTION: "block-cipher",
    Usage.HASH: "hash",
    Usage.UNKNOWN: "unknown",
}


def to_cbom(assets: list[CryptoAsset], client_id: str) -> dict:
    components = []
    for a in assets:
        algorithm = {"primitive": "kem" if a.family == "ML-KEM" else _PRIMITIVE[a.usage]}
        if a.key_bits:
            algorithm["parameterSetIdentifier"] = str(a.key_bits)
        if a.exposure is Exposure.VULNERABLE:
            algorithm["nistQuantumSecurityLevel"] = 0
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": a.id,
            "name": a.algorithm,
            "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algorithm},
            "evidence": {"occurrences": [{"location": loc} for loc in a.locations]},
            "properties": [
                {"name": "qsentinel:system", "value": a.system},
                {"name": "qsentinel:exposure", "value": a.exposure.value},
                {"name": "qsentinel:priority", "value": a.priority.value},
                {"name": "qsentinel:risk_score", "value": str(a.risk_score)},
                {"name": "qsentinel:confidence", "value": a.confidence.value},
            ],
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
