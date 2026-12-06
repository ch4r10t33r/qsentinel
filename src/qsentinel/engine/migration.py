"""Migration order: what each system depends on, and what blocks it (issue #9).

A system cannot finish moving to post-quantum cryptography before what it is built on can: the libraries it
ships, the protocols it speaks, the HSM or key service that holds its keys, the vendor that runs it, and other
systems it calls. These are modelled as edges ``system -> library -> protocol -> HSM / vendor``, some read from
the evidence and the rest declared in the manifest, and the report orders the systems so that whatever a system
waits on comes first, naming what blocks it.

Deterministic: the same evidence and manifest give the same order, whatever order they were read in. A cycle
(two systems that each wait on the other) is reported, and its members are migrated in one wave.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..manifest import KINDS, Manifest, protocol_family
from ..models import CryptoAsset, DependencyStatus, FindingKind, Review

# What a node's state means for the systems that depend on it.
READY = "ready"  # nothing to wait for
UPGRADE = "upgrade"  # a post-quantum path exists; it is work, not a blocker
UNKNOWN = "unknown"  # nobody has established a post-quantum path: a blocker until someone does
BLOCKED = "blocked"  # no post-quantum path exists: a blocker
BLOCKING = (BLOCKED, UNKNOWN)

# Protocols with a standardised or widely deployed post-quantum key exchange. Anything else is unknown
# until the manifest declares it. Signatures in these protocols still depend on certificates and keys,
# which are separate findings with their own fix routes.
# Keyed by protocol family (manifest.protocol_family), so every version a collector records maps to one node.
PROTOCOLS = {
    "TLS": "hybrid ML-KEM key exchange (X25519MLKEM768) is specified for TLS 1.3 and shipped by major TLS "
           "libraries; endpoints on older versions move to TLS 1.3 to use it",
    "SSH": "hybrid ML-KEM key exchange (mlkem768x25519-sha256) is shipped by OpenSSH 9.9 and later",
}
# Collectors that read a managed key service's audit log: the keys they show live in that service.
KEY_SERVICES = {"cloudtrail_kms": "AWS KMS", "gcp_audit_logs": "Google Cloud KMS", "azure_activity_logs": "Azure Key Vault"}
_LIBRARY = {"post_quantum": READY, "supported": READY, "upgrade": UPGRADE, "no_support": BLOCKED, "unknown": UNKNOWN}


@dataclass
class Node:
    id: str  # "kind:name"
    state: str
    reason: str
    declared: bool = False

    @property
    def kind(self) -> str:
        return self.id.split(":", 1)[0]


@dataclass
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: dict[tuple[str, str], str] = field(default_factory=dict)  # (from, to) -> where the edge comes from

    def add(self, node_id: str, state: str, reason: str) -> None:
        if node_id not in self.nodes:
            self.nodes[node_id] = Node(node_id, state, reason)

    def link(self, src: str, dst: str, source: str) -> None:
        self.edges.setdefault((src, dst), source)

    def after(self, node_id: str) -> list[str]:
        return sorted(d for s, d in self.edges if s == node_id)


def build(manifest: Manifest, dependencies: list[DependencyStatus], assets: list[CryptoAsset]) -> Graph:
    """The dependency graph from the evidence and the manifest's declarations."""
    g = Graph()
    for s in manifest.systems:
        g.add(f"system:{s.name}", READY, "")
    for d in sorted(dependencies, key=lambda d: (d.system, d.library, d.package.label)):
        if d.non_production:  # test tooling does not hold up a production migration
            continue
        lib = f"library:{d.library} {d.package.version or 'unpinned'}"
        g.add(lib, _LIBRARY.get(d.status, UNKNOWN), d.action)
        g.link(f"system:{d.system}", lib, f"declared at {d.locations[0]}" if d.locations else "dependency")
    for a in sorted(assets, key=lambda a: a.id):
        if a.non_production or (a.review is Review.FALSE_POSITIVE and a.decided_by):
            continue
        if a.protocol:
            family = protocol_family(a.protocol)
            proto = f"protocol:{family}"
            known = PROTOCOLS.get(family)
            g.add(proto, UPGRADE if known else UNKNOWN,
                  known or "no post-quantum version of this protocol is known to qsentinel; declare it in the manifest")
            g.link(f"system:{a.system}", proto, f"finding {a.id}")
        for method in a.discovery_methods:
            if service := KEY_SERVICES.get(method):
                g.add(f"hsm:{service}", UNKNOWN, "no post-quantum plan recorded for this key service; declare it "
                                                 "in the manifest's components")
                if a.kind is not FindingKind.RUNTIME:
                    g.link(f"system:{a.system}", f"hsm:{service}", f"finding {a.id}")
    for s in manifest.systems:
        if s.vendor_managed:
            vendor = f"vendor:{s.vendor or 'the vendor'}"
            g.add(vendor, UNKNOWN, "no post-quantum plan recorded for this vendor; record its plan and dates in the "
                                   "manifest's components")
            g.link(f"system:{s.name}", vendor, "vendor-managed system")
        for ref in s.depends_on:
            g.add(ref, UNKNOWN, "declared in the manifest with no post-quantum status")
            g.link(f"system:{s.name}", ref, "manifest")
    for c in manifest.components:  # a declaration overrides what the evidence suggested
        node = g.nodes.get(c.id) or Node(c.id, UNKNOWN, "")
        if c.ready is not None:
            node.state = READY if c.ready else BLOCKED
        node.reason, node.declared = c.note or node.reason or "declared in the manifest", True
        g.nodes[c.id] = node
        for ref in c.depends_on:
            g.add(ref, UNKNOWN, "declared in the manifest with no post-quantum status")
            g.link(c.id, ref, "manifest")
    return g


def _components(g: Graph) -> list[list[str]]:
    """Strongly connected components, each sorted, in reverse topological order (dependencies first).

    Tarjan's algorithm, iterative so a long chain cannot exhaust the stack, visiting nodes and edges in sorted
    order so the result never depends on the order the evidence was read in.
    """
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    on_stack: set[str] = set()
    stack: list[str] = []
    found: list[list[str]] = []
    for root in sorted(g.nodes):
        if root in index:
            continue
        work = [(root, iter(g.after(root)))]
        index[root] = low[root] = len(index)
        stack.append(root)
        on_stack.add(root)
        while work:
            node, children = work[-1]
            child = next(children, None)
            if child is not None:
                if child not in index:
                    index[child] = low[child] = len(index)
                    stack.append(child)
                    on_stack.add(child)
                    work.append((child, iter(g.after(child))))
                elif child in on_stack:
                    low[node] = min(low[node], index[child])
                continue
            work.pop()
            if work:
                low[work[-1][0]] = min(low[work[-1][0]], low[node])
            if low[node] == index[node]:
                members = []
                while True:
                    member = stack.pop()
                    on_stack.discard(member)
                    members.append(member)
                    if member == node:
                        break
                found.append(sorted(members))
    return found


def _cycle_path(g: Graph, members: list[str]) -> list[str]:
    """The shortest cycle through a component's first member, for the report to name."""
    inside, start = set(members), members[0]
    paths, queue = {start: [start]}, [start]
    while queue:
        node = queue.pop(0)
        for d in g.after(node):
            if d == start:
                return [*paths[node], start]
            if d in inside and d not in paths:
                paths[d] = [*paths[node], d]
                queue.append(d)
    raise AssertionError(f"{start} is in a cycle but no path leads back to it")


def order(g: Graph) -> dict:
    """The migration plan as plain data: systems in waves, each with what it waits on and what blocks it."""
    components = _components(g)
    of = {n: i for i, members in enumerate(components) for n in members}
    cycles = [members for members in components
              if len(members) > 1 or (members[0], members[0]) in g.edges]
    cycle_of = {n: i for i, members in enumerate(cycles) for n in members}

    # A component's wave: one more than the latest wave of any system component it depends on.
    # Components come dependencies first, so each one's dependencies already have a wave.
    wave: dict[int, int] = {}
    for i, members in enumerate(components):
        before = {of[d] for m in members for d in g.after(m) if of[d] != i}
        has_system = any(g.nodes[m].kind == "system" for m in members)
        wave[i] = max((wave[j] for j in before), default=0) + (1 if has_system else 0)

    def reach(start: str) -> dict[str, list[str]]:
        """Every node reachable from ``start`` -> the shortest path to it (breadth first, sorted)."""
        paths, queue = {start: [start]}, [start]
        while queue:
            node = queue.pop(0)
            for d in g.after(node):
                if d not in paths:
                    paths[d] = [*paths[node], d]
                    queue.append(d)
        return paths

    systems = []
    for node in sorted(n for n in g.nodes if g.nodes[n].kind == "system"):
        paths = reach(node)
        waits = sorted(n for n in paths if n != node and g.nodes[n].kind == "system" and of[n] != of[node])
        blockers = [{"id": n, "state": g.nodes[n].state, "reason": g.nodes[n].reason,
                     "via": [p for p in paths[n][1:-1] if g.nodes[p].kind == "system"]}
                    for n in sorted(paths) if n != node and g.nodes[n].kind != "system" and g.nodes[n].state in BLOCKING]
        upgrades = sorted(n for n in g.after(node) if g.nodes[n].state == UPGRADE)
        systems.append({"system": node.split(":", 1)[1], "wave": wave[of[node]], "waits_on": waits,
                        "blockers": blockers, "upgrades": upgrades, "cycle": cycle_of.get(node)})
    systems.sort(key=lambda s: (s["wave"], bool(s["blockers"]), s["system"]))
    return {
        "systems": systems,
        "cycles": [_cycle_path(g, members) for members in cycles],
        "nodes": [{"id": n.id, "kind": n.kind, "state": n.state, "reason": n.reason, "declared": n.declared}
                  for n in sorted(g.nodes.values(), key=lambda n: (KINDS.index(n.kind), n.id))],
        "edges": [{"from": s, "to": d, "source": src} for (s, d), src in sorted(g.edges.items())],
    }


def plan(manifest: Manifest, dependencies: list[DependencyStatus], assets: list[CryptoAsset]) -> dict:
    return order(build(manifest, dependencies, assets))
