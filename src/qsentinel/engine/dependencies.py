"""Dependencies to findings: which declared packages bring cryptography, and what to do about each.

Collectors record packages as declared. Here they are merged across sources (a lockfile and a
Socket export may name the same package), matched against the library knowledge base, and
turned into ordinary algorithm observations, so a library's RSA is scored like any other RSA.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..knowledge import Libraries, Library
from ..models import Confidence, DependencyStatus, FixRoute, Observation, Package, Usage
from ..versions import at_least, at_least_on_line

# Most urgent first: no post-quantum version at all, then an upgrade that exists, then unknown.
STATUS_ORDER = ["no_support", "upgrade", "unknown", "supported", "post_quantum"]


@dataclass
class Declared:
    """One package in one system, merged across every file that declares it."""

    system: str
    target: str
    package: Package
    collector: str
    locations: list[str] = field(default_factory=list)
    non_production: bool = True


def merge(observations: list[Observation]) -> list[Declared]:
    found: dict[tuple, Declared] = {}
    for o in observations:
        p = o.package
        if p is None or o.algorithm_raw:
            continue
        key = (o.system, p.ecosystem, p.name.lower(), p.version)
        d = found.get(key)
        if d is None:
            d = found[key] = Declared(o.system, o.target, p.model_copy(deep=True), o.collector)
        else:
            d.package.alerts += [a for a in p.alerts if a not in d.package.alerts]
            d.package.direct = bool(d.package.direct or p.direct) if p.direct is not None else d.package.direct
        if o.location not in d.locations:
            d.locations.append(o.location)
        d.non_production = d.non_production and o.non_production
    for d in found.values():
        d.package.dev = d.non_production
    return list(found.values())


def status(lib: Library, version: str | None) -> tuple[str, str]:
    """(status, action) for one library at one version."""
    pq = lib.pq
    if lib.pq_native and not (pq and pq.from_ and not at_least(version, pq.from_)):
        return "post_quantum", f"Post-quantum library ({', '.join(lib.pq_native)}); no change needed."
    # An earlier or unpinned version of a post-quantum library is advised like any other below.
    if pq is None or (not pq.none and pq.from_ is None):
        if lib.ecosystem == "runtime":
            return "unknown", f"The {lib.name} version alone does not decide its post-quantum support. {lib.notes}".strip()
        return "unknown", f"Post-quantum support in {lib.name} not established; check with its vendor or project."
    if pq.none:
        return "no_support", f"{lib.name} offers no post-quantum algorithms; replace it" + \
            (f" with {lib.replacement}." if lib.replacement else ".")
    algorithms = ", ".join(pq.algorithms)
    assert pq.from_ is not None  # handled as unknown above
    ok = at_least(version, pq.from_)
    if ok is None:
        return "upgrade", f"Version not pinned; require {lib.name} {pq.from_} or later for {algorithms}."
    if not ok and version and pq.from_.startswith(version + "."):
        return "upgrade", (f"{version} as declared (a range or floating tag) also allows releases before "
                           f"{pq.from_}; require {lib.name} {pq.from_} or later for {algorithms}.")
    if not ok:
        return "upgrade", f"Upgrade {lib.name} to {pq.from_} or later for {algorithms}, then adopt them."
    if at_least_on_line(version, pq.tls_default_from):
        return "supported", f"This version offers {algorithms} and uses hybrid key exchange in TLS by default."
    if pq.tls_default_from and lib.ecosystem != "runtime":
        # A TLS library that offers the hybrid but prefers it by default only later (rustls 0.23.22 offers
        # X25519MLKEM768 at low priority, 0.23.27 first): its TLS stays classical unless configured, so the row
        # says upgrade, not supported. Runtimes are left out: a backport such as Oracle JDK 25.0.5 is not a floor.
        floor = " or ".join(pq.tls_default_from)
        return "upgrade", (f"This version offers {algorithms}, but its TLS lists the hybrid first by default only "
                           f"from {floor}: upgrade {lib.name} to {floor} or later.")
    return "supported", f"This version offers {algorithms}; adopt them where it is used."


def expand(observations: list[Observation], libraries: Libraries) -> tuple[list[Observation], list[DependencyStatus],
                                                                            list[Declared]]:
    """(observations for the inventory, one status per cryptographic dependency, every declared package)."""
    out = [o for o in observations if o.package is None or o.algorithm_raw]
    statuses = []
    declared = merge(observations)
    for d in declared:
        p = d.package
        lib = libraries.lookup(p.ecosystem, p.name)
        if lib is None:
            continue
        state, action = status(lib, p.version)
        if state == "upgrade" and (successor := lib.successors.get(p.name)):
            action += f" {p.name} has no release that new: switch to {successor}."
        tls_hybrid = bool(lib.pq and at_least_on_line(p.version, lib.pq.tls_default_from))
        provided = [(x.algorithm, x.usage, x.bits) for x in lib.provides]
        if lib.ecosystem == "runtime" and tls_hybrid:
            # qsentinel: describes-crypto-begin names what a runtime offers
            provided = [("X25519MLKEM768", Usage.KEY_EXCHANGE, None)]  # the runtime's default TLS key exchange
            # qsentinel: describes-crypto-end
        if state == "post_quantum":  # an earlier version may offer only drafts such as Kyber
            provided += [(a, Usage.UNKNOWN, None) for a in lib.pq_native]
        route = FixRoute.CODE_CHANGE if state == "no_support" else FixRoute.DEPENDENCY_UPGRADE
        for algorithm, usage, bits in provided:
            for location in d.locations:
                out.append(Observation(
                    collector=d.collector, system=d.system, target=d.target, location=location,
                    algorithm_raw=algorithm, usage=usage, key_bits=bits, confidence=Confidence.MEDIUM,
                    evidence=f"dependency {p.ecosystem} {p.label} ({lib.name})", fix_route=route,
                    package=p, non_production=d.non_production,
                ))
        statuses.append(DependencyStatus(
            system=d.system, package=p, locations=d.locations, library=lib.name, status=state,
            pq_from=lib.pq.from_ if lib.pq else None, pq_algorithms=(lib.pq.algorithms if lib.pq else lib.pq_native),
            brings=sorted({x.algorithm for x in lib.provides}) if not tls_hybrid or lib.ecosystem != "runtime" else [],
            action=action, verified=lib.verified, non_production=d.non_production,
        ))
    return out, statuses, declared
