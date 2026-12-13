"""One sentence per finding saying what an attacker gains if the cryptography fails.

Deterministic templates, not model output: the sentence must follow from the same facts as
the score, so a reader can check one against the other.
"""

from __future__ import annotations

import re

from ..models import CryptoAsset, FindingKind, Package, Usage

CONFIDENTIALITY = {Usage.KEY_EXCHANGE, Usage.ENCRYPTION}


def attacker_gain(asset: CryptoAsset, confidentiality_years: int, evidence_years: int = 0) -> str:
    where = asset.locations[0] if asset.locations else asset.system
    name = asset.algorithm + (f"-{asset.key_bits}" if asset.key_bits else "")
    if asset.package is not None:
        # A dependency declaration is where a library is named, not code that signs, verifies or encrypts:
        # the sentence names the library and leaves the use to the code that calls it.
        return _dependency_gain(asset, name, f"{_declared(asset.package, where)} {name}", confidentiality_years,
                                evidence_years)
    if asset.publicly_broken:
        return f"{name} is publicly broken: an attacker can defeat it at {where} now, without a quantum computer."
    if asset.kind is FindingKind.DEFECT:
        return f"{name} at {where} is weak today, without a quantum computer; replace it whatever the migration plan."
    lifetime = _lifetime(asset, confidentiality_years)
    recorded = _recorded(asset)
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


_RUNTIMES = {"go": "Go", "node": "Node.js", "java": "Java", "dotnet": ".NET", "python": "Python", "openssl": "OpenSSL"}
_OS_PACKAGES = {"deb", "apk", "rpm", "alpm"}  # package-URL types of operating-system packages, as an SBOM lists them
_IMAGE_FILES = re.compile(r"(^|/)(dockerfile|containerfile)[^/]*$|\.(dockerfile|containerfile)$", re.I)


def _declared(package: Package, where: str) -> str:
    """What the declaration is, said as what it is: a library provides an algorithm, a runtime or base image ships
    it. Never the declaring file as if it signed or encrypted."""
    if package.ecosystem == "runtime":
        runtime = _RUNTIMES.get(package.name, package.name)
        image = _IMAGE_FILES.search(where.rsplit(":", 1)[0])
        return f"The {runtime} {'base image' if image else 'runtime'} declared at {where} ships"
    if package.ecosystem in _OS_PACKAGES:
        return f"The {package.name} operating-system package declared at {where} provides"
    return f"The {package.name} library declared at {where} provides"


def _lifetime(asset: CryptoAsset, confidentiality_years: int) -> str:
    return (f"{asset.system} data must stay confidential for {confidentiality_years} years"
            if confidentiality_years else f"{asset.system} data has no stated confidentiality period")


def _recorded(asset: CryptoAsset) -> str:
    return "anyone recording it now" if asset.hndl_exposed else "anyone who records it before migration"


def _dependency_gain(asset: CryptoAsset, name: str, provides: str, confidentiality_years: int,
                     evidence_years: int) -> str:
    if asset.publicly_broken:
        return (f"{provides}, which is publicly broken: an attacker can defeat it now, without a quantum computer, "
                "wherever the code uses it.")
    if asset.kind is FindingKind.DEFECT:
        return (f"{provides}, which is weak today, without a quantum computer; stop using it for this whatever the "
                "migration plan.")
    lifetime = _lifetime(asset, confidentiality_years)
    recorded = _recorded(asset)
    if asset.usage in CONFIDENTIALITY:
        return (f"{provides} for {asset.usage.value.replace('_', ' ')}. Wherever the code uses it, {recorded} can "
                f"read what it protects once {name} is broken; {lifetime}.")
    if asset.usage is Usage.SIGNATURE and evidence_years:
        return (f"{provides} signing. Once {name} can be forged, an attacker can produce records signed with it "
                f"that verify as genuine and appear to date from any time; {asset.system} records must stand as "
                f"evidence for {evidence_years} years. Re-sign or timestamp them under a post-quantum scheme "
                "before then.")
    if asset.usage is Usage.SIGNATURE:
        return (f"{provides} signing. Once {name} can be forged, an attacker can produce signatures that code "
                "relying on it accepts as genuine, for example to impersonate a server or approve a change. Data "
                "recorded today is not at risk.")
    return (f"{provides}; what the code uses it to protect is not known. If it protects data, {recorded} can read "
            f"it once {name} is broken ({lifetime}); confirm its use.")
