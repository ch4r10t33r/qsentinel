"""One sentence per finding saying what an attacker gains if the cryptography fails.

Deterministic templates, not model output: the sentence must follow from the same facts as
the score, so a reader can check one against the other.
"""

from __future__ import annotations

from ..models import CryptoAsset, FindingKind, Usage

CONFIDENTIALITY = {Usage.KEY_EXCHANGE, Usage.ENCRYPTION}


def attacker_gain(asset: CryptoAsset, confidentiality_years: int, evidence_years: int = 0) -> str:
    where = asset.locations[0] if asset.locations else asset.system
    name = asset.algorithm + (f"-{asset.key_bits}" if asset.key_bits else "")
    if asset.publicly_broken:
        return f"{name} is publicly broken: an attacker can defeat it at {where} now, without a quantum computer."
    if asset.kind is FindingKind.DEFECT:
        return f"{name} at {where} is weak today, without a quantum computer; replace it whatever the migration plan."
    lifetime = (
        f"{asset.system} data must stay confidential for {confidentiality_years} years"
        if confidentiality_years else f"{asset.system} data has no stated confidentiality period"
    )
    recorded = "anyone recording it now" if asset.hndl_exposed else "anyone who records it before migration"
    if asset.usage in CONFIDENTIALITY:
        return f"{recorded.capitalize()} can read what {name} protects at {where} once {name} is broken; {lifetime}."
    if asset.usage is Usage.SIGNATURE and evidence_years:
        return (f"Once {name} can be forged, an attacker can produce records signed at {where} that verify as "
                f"genuine and appear to date from any time; {asset.system} records must stand as evidence for "
                f"{evidence_years} years. Re-sign or timestamp them under a post-quantum scheme before then.")
    if asset.usage is Usage.SIGNATURE:
        return (f"Once {name} can be forged, an attacker can produce signatures that {where} accepts as genuine, "
                "for example to impersonate a server or approve a change. Data recorded today is not at risk.")
    # Unknown use is scored as the worse case, confidentiality, so the sentence says the same.
    return (f"What {name} protects at {where} is not known. If it protects data, {recorded} can read it once "
            f"{name} is broken ({lifetime}); confirm its use.")
