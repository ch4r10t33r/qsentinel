"""Normalise raw observations into one classified inventory. Fully deterministic."""

from __future__ import annotations

import hashlib
import re
from collections import Counter

from ..collectors import REGISTRY, location_kind
from ..knowledge import Algorithm, KnowledgeBase
from ..models import (
    Confidence,
    CryptoAsset,
    Exposure,
    FindingKind,
    FixRoute,
    NSAStatus,
    Observation,
    Occurrence,
    Readiness,
    Usage,
)
from .scoring import TRAFFIC_COLLECTORS

_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


def classify(asset: CryptoAsset, algo: Algorithm | None, kb: KnowledgeBase) -> None:
    """Set everything that derives from the knowledge base. The only place exposure is assigned."""
    if algo is None:
        asset.family, asset.exposure, asset.readiness, asset.recommendation = "unknown", Exposure.UNKNOWN, None, ""
        asset.nsa_status, asset.kind, asset.publicly_broken = NSAStatus.UNKNOWN, FindingKind.EXPOSURE, False
        return
    asset.algorithm, asset.family, asset.exposure = algo.name, algo.family, algo.exposure
    asset.recommendation = (algo.replacement.get(asset.role or "") or algo.replacement.get(asset.usage.value)
                            or algo.replacement.get("default", ""))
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
    """A defect is wrong today whatever happens with quantum computers; what code leaves to run time is
    confirmed there; everything else is exposure."""
    if algo.runtime:
        return FindingKind.RUNTIME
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


def _place(location: str) -> tuple:
    """Sort key that puts file.ts:9 before file.ts:10."""
    return tuple(int(p) if p.isdigit() else p for p in re.split(r"(\d+)", location))


def _reads_code(collector: str) -> bool:
    return getattr(REGISTRY.get(collector), "reads_code", False)


def occurrences(obs: list[Observation]) -> list[Occurrence]:
    """Where a finding was seen. Two code readers that saw the same file:line corroborate one occurrence
    (counted as the larger of their counts, evidence joined) rather than doubling it. Other collectors'
    counts are connections, which add up even at the same place."""
    places: dict[tuple, list[Observation]] = {}
    for o in obs:
        places.setdefault((o.target, o.location), []).append(o)
    kinds = {place: location_kind(here[0]) for place, here in places.items()}
    counts: Counter = Counter()
    for (target, location), here in places.items():
        per_collector: Counter[str] = Counter()
        for o in here:
            per_collector[o.collector] += o.count
        if len(per_collector) == 1 or not all(_reads_code(c) for c in per_collector):
            for o in here:
                counts[(target, location, o.evidence)] += o.count
        else:
            counts[(target, location, "; ".join(sorted({o.evidence for o in here})))] = max(per_collector.values())
    return [Occurrence(target=t, location=loc, evidence=e, count=n, location_kind=kinds[(t, loc)])
            for (t, loc, e), n in sorted(counts.items(), key=lambda kv: (kv[0][0], _place(kv[0][1]), kv[0][2]))]


def _tls_roles(observations: list[Observation]) -> dict[tuple[str, str], str]:
    """The role of each TLS context, settled across collectors.

    At one place, a server told by any collector wins: a parser that resolves an aliased
    ``Purpose.CLIENT_AUTH`` sees a server a line reader takes for a client. A context with no role
    takes the role told at its place (a parser sees a role written on the next line; a line reader does
    not), else server if any context in its file is a server. A role is never filled in as client from
    elsewhere in the file: a server that also makes one outbound call must not read as a client and
    drop out of the scan gap. A context still without a role counts as a gap of its own.
    """
    here: dict[tuple[str, str], set[str]] = {}
    servers: set[tuple[str, str]] = set()
    for o in observations:
        if o.role:
            here.setdefault((o.target, o.location), set()).add(o.role)
            if o.role == "server":
                servers.add((o.target, o.location.rsplit(":", 1)[0]))
    out: dict[tuple[str, str], str] = {}
    for o in observations:
        if o.protocol != "TLS":
            continue
        told = here.get((o.target, o.location), set())
        if "server" in told or (not told and (o.target, o.location.rsplit(":", 1)[0]) in servers):
            out[(o.target, o.location)] = "server"
        elif told:  # only client was told here
            out[(o.target, o.location)] = "client"
    return out


def build_inventory(observations: list[Observation], kb: KnowledgeBase) -> list[CryptoAsset]:
    groups: dict[tuple, list[Observation]] = {}
    roles = _tls_roles(observations)
    for o in observations:
        if o.protocol == "TLS" and (role := roles.get((o.target, o.location))) and role != o.role:
            o = o.model_copy(update={"role": role})
        algo = kb.lookup(o.algorithm_raw)
        bits = o.key_bits or kb.implied_bits(o.algorithm_raw)
        # An algorithm with only one possible use (Ed25519 signs) fills in a use the collector could not see.
        use = algo.usage if o.usage is Usage.UNKNOWN and algo and algo.usage else o.usage
        # Production and test code stay apart, so a test fixture never hides or inflates a real finding.
        key: tuple = (o.system, algo.name if algo else o.algorithm_raw, use.value, bits, o.protocol, o.non_production)
        if o.package:  # one finding per library and version, so each has its own fix
            key += (f"{o.package.ecosystem}:{o.package.name}@{o.package.version}",)
        if o.role:  # a TLS server and a TLS client are confirmed differently
            key += (f"role:{o.role}",)
        groups.setdefault(key, []).append(o)

    assets = []
    for key, obs in groups.items():
        system, name, usage, bits, protocol, non_production = key[:6]
        seen = occurrences(obs)
        asset = CryptoAsset(
            # Production ids are unchanged from earlier versions, so recorded reviewer rulings still apply.
            # An identifier, not a security control: usedforsecurity=False, which FIPS builds require for SHA-1.
            id=hashlib.sha1("|".join(map(str, key[:5] + key[6:] if not non_production else key)).encode(),
                            usedforsecurity=False).hexdigest()[:12],
            system=system, algorithm=name, usage=Usage(usage), key_bits=bits, protocol=protocol,
            confidence=max((o.confidence for o in obs), key=_RANK.__getitem__),
            discovery_methods=sorted({o.collector for o in obs}),
            locations=sorted({o.location for o in obs}, key=_place),
            evidence=sorted({o.evidence for o in obs}),
            observation_count=sum(o.count for o in seen),
            connections=sum(o.count for o in counted) if (counted := [o for o in obs if o.collector in TRAFFIC_COLLECTORS])
            else None,
            occurrences=seen,
            llm_derived=all(o.origin == "llm" for o in obs),
            fix_route=_fix_route(obs),
            non_production=non_production,
            package=obs[0].package,
            role=obs[0].role,
        )
        classify(asset, kb.lookup(name), kb)
        assets.append(asset)
    return assets
