"""Normalise raw observations into one classified inventory. Fully deterministic."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from pathlib import PurePosixPath

from ..collectors import REGISTRY, location_kind
from ..knowledge import Algorithm, KnowledgeBase
from ..models import (
    STACKS,
    Confidence,
    CryptoAsset,
    Exposure,
    FindingKind,
    FixRoute,
    LocationKind,
    NSAStatus,
    Observation,
    Occurrence,
    Readiness,
    Recipe,
    Usage,
)
from .scoring import TRAFFIC_COLLECTORS

_RANK = {Confidence.LOW: 0, Confidence.MEDIUM: 1, Confidence.HIGH: 2}


def classify(asset: CryptoAsset, algo: Algorithm | None, kb: KnowledgeBase) -> None:
    """Set everything that derives from the knowledge base. The only place exposure is assigned."""
    if algo is None:
        asset.family, asset.exposure, asset.readiness, asset.recommendation = "unknown", Exposure.UNKNOWN, None, ""
        asset.remedy = None
        asset.nsa_status, asset.kind, asset.publicly_broken = NSAStatus.UNKNOWN, FindingKind.EXPOSURE, False
        return
    asset.algorithm, asset.family, asset.exposure = algo.name, algo.family, algo.exposure
    asset.recommendation = recommendation(asset, algo)
    asset.remedy = remedy(asset, kb.recipe(algo, asset.usage.value, asset.role, asset.protocol,
                                           certificate=asset.fix_route is FixRoute.CERTIFICATE_REISSUE))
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


_ECOSYSTEM_STACK = {"npm": "node", "pypi": "python", "golang": "go", "maven": "java", "cargo": "rust", "nuget": "dotnet"}
_RUNTIME_STACK = {"openssl": "openssl", "node": "node", "go": "go", "java": "java", "dotnet": "dotnet", "python": "python"}
_SUFFIX_STACK = {
    ".go": "go", ".py": "python", ".js": "node", ".mjs": "node", ".cjs": "node", ".ts": "node", ".mts": "node",
    ".cts": "node", ".jsx": "node", ".tsx": "node", ".java": "java", ".kt": "java", ".kts": "java", ".scala": "java",
    ".groovy": "java", ".properties": "java", ".cs": "dotnet", ".fs": "dotnet", ".vb": "dotnet", ".rs": "rust",
    ".cnf": "openssl",
}
_FILE_STACK = {"sshd_config": "openssh", "ssh_config": "openssh", "nginx.conf": "openssl", "httpd.conf": "openssl",
               "apache2.conf": "openssl", "ssl.conf": "openssl", "go.mod": "go", "cargo.toml": "rust",
               "package.json": "node", "pom.xml": "java", "build.gradle": "java", "requirements.txt": "python",
               "pyproject.toml": "python"}


def stacks(asset: CryptoAsset) -> list[str]:
    """The stacks the finding's evidence points to: its package, its protocol, its files.
    Empty when the evidence does not say (an endpoint scanned on the network could run on anything)."""
    seen: set[str] = set()
    if asset.package:
        name = asset.package.name.lower()
        stack = _RUNTIME_STACK.get(name) if asset.package.ecosystem == "runtime" else _ECOSYSTEM_STACK.get(
            asset.package.ecosystem)
        if stack:
            seen.add(stack)
    if (asset.protocol or "").upper().startswith("SSH"):
        seen.add("openssh")
    for o in _files(asset):
        if stack := _file_stack(o.location):
            seen.add(stack)
    return [s for s in STACKS if s in seen]


def _files(asset: CryptoAsset) -> list[Occurrence]:
    return [o for o in asset.occurrences if o.location_kind in (LocationKind.FILE, None)]


def _file_stack(location: str) -> str | None:
    path = PurePosixPath(re.sub(r":\d+$", "", location).replace("\\", "/"))  # file:line, any separator
    return _FILE_STACK.get(path.name.lower()) or _SUFFIX_STACK.get(path.suffix.lower())


def recommendation(asset: CryptoAsset, algo: Algorithm) -> str:
    """The knowledge base's advice for the finding's role or usage. Advice written for one stack (keyed
    stack:role, such as java:client) comes first when the finding's evidence points to that stack alone: one stack,
    and no file of a language the stacks do not cover (a .c file beside a .java one may run on OpenSSL)."""
    keys = [k for k in (asset.role or "", asset.usage.value, "default") if k]
    found = stacks(asset)
    alone = len(found) == 1 and all(_file_stack(o.location) for o in _files(asset))
    stacked = [f"{found[0]}:{k}" for k in keys] if alone else []
    return next((algo.replacement[k] for k in [*stacked, *keys] if algo.replacement.get(k)), "")


def remedy(asset: CryptoAsset, recipe: Recipe | None) -> Recipe | None:
    """The recipe as the finding carries it: only the stacks its evidence points to, or all of them if none."""
    if recipe is None:
        return None
    found = [s for s in stacks(asset) if s in recipe.stacks] or list(recipe.stacks)
    return recipe.model_copy(update={"stacks": {s: recipe.stacks[s].model_copy(deep=True) for s in found}})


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
        variants = {kb.variant(o.algorithm_raw) for o in obs}
        asset = CryptoAsset(
            # Production ids are unchanged from earlier versions, so recorded reviewer rulings still apply.
            # An identifier, not a security control: usedforsecurity=False, which FIPS builds require for SHA-1.
            id=hashlib.sha1("|".join(map(str, key[:5] + key[6:] if not non_production else key)).encode(),
                            usedforsecurity=False).hexdigest()[:12],
            system=system, algorithm=name, variant=variants.pop() if len(variants) == 1 else None, usage=Usage(usage), key_bits=bits, protocol=protocol,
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
