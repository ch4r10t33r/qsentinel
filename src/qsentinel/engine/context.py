"""Attach engagement context to findings: whose fix it is and by which route."""

from __future__ import annotations

from ..manifest import Manifest
from ..models import CryptoAsset, FixRoute, Origin


def apply_context(assets: list[CryptoAsset], manifest: Manifest) -> None:
    """Cryptography in a supplier's product is inherited: the client can only ask for the fix."""
    systems = {s.name: s for s in manifest.systems}
    for asset in assets:
        system = systems[asset.system]
        asset.origin = Origin.INHERITED if system.vendor_managed else Origin.ADDED
        asset.fix_owner = system.fix_owner
        if system.vendor_managed:
            asset.fix_route = FixRoute.VENDOR
