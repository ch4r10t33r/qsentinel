"""Normalise raw observations into one classified inventory. Fully deterministic."""

from __future__ import annotations

import hashlib
from collections import Counter

from ..knowledge import Algorithm, KnowledgeBase
from ..models import (
    Confidence,
    CryptoAsset,
    Exposure,
    FindingKind,
    FixRoute,
    NSAStatus,
    Observation,
    Readiness,
    Usage,
)

_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


def classify(asset: CryptoAsset, algo: Algorithm | None, kb: KnowledgeBase) -> None:
    """Set everything that derives from the knowledge base. The only place exposure is assigned."""
    if algo is None:
        asset.family, asset.exposure, asset.readiness, asset.recommendation = "unknown", Exposure.UNKNOWN, None, ""
        asset.nsa_status, asset.kind, asset.publicly_broken = NSAStatus.UNKNOWN, FindingKind.EXPOSURE, False
        return
    asset.algorithm, asset.family, asset.exposure = algo.name, algo.family, algo.exposure
    asset.recommendation = algo.replacement.get(asset.usage.value) or algo.replacement.get("default", "")
    asset.nsa_status = algo.nsa_status(asset.key_bits)
    asset.publicly_broken = algo.is_broken(asset.key_bits)
    asset.kind = finding_kind(asset, algo, kb)
    if algo.exposure is Exposure.VULNERABLE:
        asset.readiness = Readiness.VULNERABLE
    elif algo.exposure is Exposure.POST_QUANTUM:
        # Seen in a live handshake means enabled; seen only in code means merely capable.
        asset.readiness = Readiness.ENABLED if asset.confidence is Confidence.HIGH else Readiness.CAPABLE
    else:
        asset.readiness = None


def finding_kind(asset: CryptoAsset, algo: Algorithm, kb: KnowledgeBase) -> FindingKind:
    """A defect is wrong today whatever happens with quantum computers; everything else is exposure."""
    if algo.exposure is Exposure.CLASSICALLY_WEAK:
        return FindingKind.DEFECT
    if algo.defect_below_bits and asset.key_bits and asset.key_bits < algo.defect_below_bits:
        return FindingKind.DEFECT
    protocol = kb.lookup(asset.protocol) if asset.protocol else None
    if protocol is not None and protocol.exposure is Exposure.CLASSICALLY_WEAK:
        return FindingKind.DEFECT  # sound algorithm, negotiated over a protocol version that is not
    return FindingKind.EXPOSURE


def _fix_route(observations: list[Observation]) -> FixRoute:
    known = Counter(o.fix_route for o in observations if o.fix_route is not FixRoute.UNKNOWN)
    if not known:
        return FixRoute.UNKNOWN
    order = list(FixRoute)  # ties go to the cheaper route
    return min(known, key=lambda r: (-known[r], order.index(r)))


def build_inventory(observations: list[Observation], kb: KnowledgeBase) -> list[CryptoAsset]:
    groups: dict[tuple, list[Observation]] = {}
    for o in observations:
        algo = kb.lookup(o.algorithm_raw)
        bits = o.key_bits or kb.implied_bits(o.algorithm_raw)
        key = (o.system, algo.name if algo else o.algorithm_raw, o.usage.value, bits, o.protocol)
        groups.setdefault(key, []).append(o)

    assets = []
    for key, obs in groups.items():
        system, name, usage, bits, protocol = key
        asset = CryptoAsset(
            id=hashlib.sha1("|".join(map(str, key)).encode()).hexdigest()[:12],
            system=system, algorithm=name, usage=Usage(usage), key_bits=bits, protocol=protocol,
            confidence=max((o.confidence for o in obs), key=_RANK.__getitem__),
            discovery_methods=sorted({o.collector for o in obs}),
            locations=sorted({o.location for o in obs}),
            evidence=sorted({o.evidence for o in obs}),
            observation_count=sum(o.count for o in obs),
            llm_derived=all(o.origin == "llm" for o in obs),
            fix_route=_fix_route(obs),
        )
        classify(asset, kb.lookup(name), kb)
        assets.append(asset)
    return assets
