"""Normalise raw observations into one classified inventory. Fully deterministic."""

from __future__ import annotations

import hashlib

from ..knowledge import Algorithm, KnowledgeBase
from ..models import Confidence, CryptoAsset, Exposure, Observation, Readiness, Usage

_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


def classify(asset: CryptoAsset, algo: Algorithm | None) -> None:
    """Set everything that derives from the knowledge base. The only place exposure is assigned."""
    if algo is None:
        asset.family, asset.exposure, asset.readiness, asset.recommendation = "unknown", Exposure.UNKNOWN, None, ""
        return
    asset.algorithm, asset.family, asset.exposure = algo.name, algo.family, algo.exposure
    asset.recommendation = algo.replacement.get(asset.usage.value) or algo.replacement.get("default", "")
    if algo.exposure is Exposure.VULNERABLE:
        asset.readiness = Readiness.VULNERABLE
    elif algo.exposure is Exposure.POST_QUANTUM:
        # Seen in a live handshake means enabled; seen only in code means merely capable.
        asset.readiness = Readiness.ENABLED if asset.confidence is Confidence.HIGH else Readiness.CAPABLE
    else:
        asset.readiness = None


def build_inventory(observations: list[Observation], kb: KnowledgeBase) -> list[CryptoAsset]:
    groups: dict[tuple, list[Observation]] = {}
    for o in observations:
        algo = kb.lookup(o.algorithm_raw)
        key = (o.system, algo.name if algo else o.algorithm_raw, o.usage.value, o.key_bits, o.protocol)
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
        )
        classify(asset, kb.lookup(name))
        assets.append(asset)
    return assets
