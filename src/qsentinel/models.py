"""The shared data contract. Every module talks to the others only through these types."""

from __future__ import annotations

from enum import Enum

from pydantic import BaseModel


class Usage(str, Enum):
    KEY_EXCHANGE = "key_exchange"
    SIGNATURE = "signature"
    ENCRYPTION = "encryption"
    HASH = "hash"
    UNKNOWN = "unknown"


class Confidence(str, Enum):
    HIGH = "high"  # observed in use (e.g. a live handshake)
    MEDIUM = "medium"  # static evidence that it could be used
    LOW = "low"  # weak evidence, e.g. a mention in a comment


class Exposure(str, Enum):
    VULNERABLE = "vulnerable"  # broken by Shor's algorithm
    REDUCED_MARGIN = "reduced_margin"  # Grover: security margin reduced, not broken
    CLASSICALLY_WEAK = "classically_weak"  # already weak without a quantum computer
    RESISTANT = "resistant"
    POST_QUANTUM = "post_quantum"
    UNKNOWN = "unknown"


class Readiness(str, Enum):
    """Readiness ladder. The skeleton can evidence the first three rungs only."""

    VULNERABLE = "vulnerable"
    CAPABLE = "pqc_capable"  # PQ algorithm present in code or libraries
    ENABLED = "pqc_enabled"  # PQ algorithm observed in use
    INTEROPERABLE = "pqc_interoperable"
    VALIDATED = "pqc_validated"


class Review(str, Enum):
    NONE = "none"
    NEEDS_HUMAN = "needs_human"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    ACCEPTED = "accepted"  # real, but a person accepted the risk: listed, never counted as open work


class Priority(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class FindingKind(str, Enum):
    """Kept apart because they are rated differently (and mixing them inflates reports)."""

    DEFECT = "defect"  # wrong today, whether or not any algorithm is ever broken
    EXPOSURE = "exposure"  # correct use of an algorithm a quantum computer (or a future result) breaks
    # Set up in code but decided at run time (a TLS context: the library picks the key exchange).
    # Inventoried and listed to confirm there, never scored: an unknown it cannot rate would only
    # pull every readiness score towards the middle.
    RUNTIME = "runtime"


class NSAStatus(str, Enum):
    """Status under NSA's CNSA 2.0 guidance as restated in advisory PP-26-4956 (December 2026)."""

    FLAGGED = "flagged"  # to be inventoried and replaced: e.g. P-256, X25519, Ed25519, RSA below 3072
    INTERIM = "interim"  # tolerated during transition: P-384, P-521, RSA and DH of 3072 bits or more
    APPROVED = "approved"  # in CNSA 2.0: AES-256, SHA-384, SHA-512
    POST_QUANTUM = "post_quantum"
    BELOW_CNSA = "below_cnsa"  # symmetric or hash choices CNSA does not list; a finding only where CNSA applies
    UNKNOWN = "unknown"  # depends on a key size or curve that was not observed


class Origin(str, Enum):
    ADDED = "added"  # the client's own choice, fixable by the client
    INHERITED = "inherited"  # comes with a supplier's product or service; the supplier owns the fix


class FixRoute(str, Enum):
    """What it takes to remediate. Orders the plan: configuration changes come first."""

    CONFIGURATION = "configuration"
    CERTIFICATE_REISSUE = "certificate_reissue"
    KEY_REPLACEMENT = "key_replacement"
    DEPENDENCY_UPGRADE = "dependency_upgrade"  # usually cheaper than changing the code that calls it
    CODE_CHANGE = "code_change"
    VENDOR = "vendor"
    UNKNOWN = "unknown"


class LocationKind(str, Enum):
    """What an observation's location names. Recorded by the collector, never read from the text:
    ``app.py:443`` and ``api.example.com:443`` look alike."""

    FILE = "file"  # file:line, or a file, relative to the target
    NETWORK = "network"  # host or host:port seen on the network, optionally followed by " (what was seen)"
    OTHER = "other"  # a name shown as it is: a cloud key, a certificate subject, a log file


class PackageAlert(BaseModel):
    """A supply-chain alert on a package, as reported by a scanner such as Socket."""

    source: str  # the tool that raised it
    severity: str  # low, medium, high, critical
    category: str  # vulnerability, supplyChainRisk, maintenance, quality, license, other
    type: str
    ids: list[str] = []  # CVE and GHSA ids
    fix: str = ""


class Package(BaseModel):
    """A dependency or runtime as declared in a lockfile, manifest, image or SBOM."""

    ecosystem: str  # npm, pypi, golang, maven, cargo, nuget, composer, gem, or runtime
    name: str
    version: str | None = None  # the lowest version a range allows, when only a range is declared
    direct: bool | None = None  # None: the files do not say
    dev: bool = False
    declared_at: str = ""  # file:line, relative to the collector target
    alerts: list[PackageAlert] = []

    @property
    def label(self) -> str:
        return f"{self.name} {self.version}" if self.version else self.name


class DependencyStatus(BaseModel):
    """A cryptographic library or runtime a system ships with, and what to do about it."""

    system: str
    package: Package
    locations: list[str]  # every file:line that declares it
    library: str  # knowledge-base name
    status: str  # post_quantum, supported, upgrade, no_support, unknown
    pq_from: str | None = None
    pq_algorithms: list[str] = []
    brings: list[str] = []  # quantum-vulnerable algorithms it offers
    action: str
    verified: bool = False
    non_production: bool = False
    used_in_code: bool = False
    finding_ids: list[str] = []


class Observation(BaseModel):
    """One raw finding from one collector. Metadata only: never key material or source text."""

    collector: str
    origin: str = "rule"  # "rule" or "llm"
    system: str = ""  # filled in by the pipeline from the manifest
    target: str
    location: str
    # Left unset, the pipeline uses the collector's; unset in runs from before it was recorded.
    location_kind: LocationKind | None = None
    algorithm_raw: str
    usage: Usage = Usage.UNKNOWN
    key_bits: int | None = None
    protocol: str | None = None
    role: str | None = None  # "server" or "client", for a TLS context when the code shows which
    confidence: Confidence = Confidence.MEDIUM
    evidence: str = ""
    count: int = 1  # connections or occurrences this observation stands for
    fix_route: FixRoute = FixRoute.UNKNOWN  # left unknown, the pipeline uses the collector's default
    non_production: bool = False  # found in tests, examples, scripts or similar
    # Set when the observation is a dependency. With no algorithm it only records the package;
    # the assessment decides from the library knowledge base what cryptography it brings.
    package: Package | None = None
    # Set when a `qsentinel: describes-crypto` marker covers the match: the marker's reason. The pipeline
    # moves such observations to the target's coverage record, so they are listed but never scored.
    suppressed: str | None = None
    # Set when the match is in a comment or docstring: listed in the report, never scored.
    in_comment: bool = False


class Coverage(BaseModel):
    """What a collector attempted, so the report can state its blind spots."""

    collector: str
    system: str
    target: str
    ok: bool
    observations: int = 0
    # Protocols of what it reported (TLSv1.3, SSH-2, ...): what a search-driven run examined depends on its results.
    protocols: list[str] = []
    limitations: list[str] = []
    error: str | None = None
    # Whether a path target is a file (a Socket export, a single log) rather than a folder, recorded when it was
    # collected, where the target exists. None for a host target, and in runs from before it was recorded.
    target_is_file: bool | None = None
    suppressed: list[Observation] = []  # matches a marker says describe cryptography, with its reason
    in_comments: list[Observation] = []  # matches in comments or docstrings: mentions, not use
    # With `--diff`: the base the change was taken from, and the files under the target it changed (relative to
    # the target, POSIX form), each renamed one mapped to its old name. None for a full scan, and for a target
    # `--diff` cannot narrow (a host, a log), which is scanned in full.
    diff_base: str | None = None
    changed: list[str] | None = None
    renamed: dict[str, str] = {}
    # Changed paths under the target that could not be scanned (a submodule whose commit moved, a nested
    # repository): the gate treats the target as not scanned.
    not_scanned: list[str] = []


class Occurrence(BaseModel):
    """One place a finding was seen: the collector target, the location within it and what matched."""

    target: str
    location: str
    evidence: str
    count: int = 1
    location_kind: LocationKind | None = None  # None in runs from before it was recorded


# Stacks a remediation recipe gives steps for, with the name a report shows for each.
STACKS = {
    "go": "Go", "python": "Python", "node": "Node.js", "java": "Java", "dotnet": ".NET", "rust": "Rust",
    "openssl": "OpenSSL and web servers", "openssh": "OpenSSH",
}


class StackFix(BaseModel):
    """How to reach a recipe's target on one stack."""

    minimum: list[str]  # the library or runtime versions that offer the target (or make it the default)
    steps: str
    remove: list[str] = []  # overrides that block the default and should be removed
    pq_path: bool = True  # False: this stack offers no post-quantum replacement yet; steps say what to do meanwhile
    sources: list[str] = []


class Recipe(BaseModel):
    """How to fix one kind of finding, from the knowledge base. On a finding, ``stacks`` holds only the stacks
    its evidence points to, or every stack when the evidence does not say."""

    id: str = ""
    title: str
    target: str
    pq_path: bool = True  # False: no post-quantum replacement yet; steps say what to do meanwhile
    steps: str = ""  # whatever the stack
    transition: list[str] = []
    sources: list[str]
    stacks: dict[str, StackFix] = {}


class CryptoAsset(BaseModel):
    """A normalised, classified and scored inventory entry."""

    id: str
    system: str
    algorithm: str
    family: str = "unknown"
    # The knowledge base's named variant (ML-KEM-768, AES-128-GCM, secp256r1) when every observation named the same one.
    variant: str | None = None
    usage: Usage
    key_bits: int | None = None
    protocol: str | None = None
    role: str | None = None  # "server" or "client", for a TLS context when the code shows which
    exposure: Exposure = Exposure.UNKNOWN
    readiness: Readiness | None = None
    confidence: Confidence
    discovery_methods: list[str]
    locations: list[str]
    evidence: list[str]
    observation_count: int
    # Connections counted by log and sensor collectors (engine.scoring.TRAFFIC_COLLECTORS); None if none saw it.
    connections: int | None = None
    # Its share of those connections for its system and usage; None without connection counts.
    traffic_share: float | None = None
    occurrences: list[Occurrence] = []  # every place it was seen, in file and line order
    package: Package | None = None  # the dependency that brings it, for findings from dependencies
    used_in_code: bool = False  # for a dependency finding: the system's own code uses the same algorithm
    llm_derived: bool = False  # no rule-based collector corroborates it
    review: Review = Review.NONE
    review_note: str = ""
    decided_by: str = ""  # set when a person, not an agent, ruled on it
    awaiting_review: bool = False
    hndl_exposed: bool = False
    risk_score: float = 0.0
    # The risk readiness counts (engine.scoring.readiness_score): risk_score with its traffic weighted as if it
    # carried all of its system's connections for its usage, since a share depends on the other findings and
    # would let removing one raise another's risk. Equal to risk_score without connection counts. None until
    # scored, when readiness falls back to risk_score.
    readiness_risk: float | None = None
    priority: Priority = Priority.LOW
    recommendation: str = ""
    remedy: Recipe | None = None  # the knowledge base's recipe for this finding, for the stacks it was seen in
    kind: FindingKind = FindingKind.EXPOSURE
    nsa_status: NSAStatus = NSAStatus.UNKNOWN
    publicly_broken: bool = False  # the knowledge base records a public break for this algorithm
    origin: Origin = Origin.ADDED
    fix_owner: str = ""
    fix_route: FixRoute = FixRoute.UNKNOWN
    attacker_gain: str = ""  # one sentence: what an attacker gets if the assumption fails
    non_production: bool = False  # every observation came from tests, examples or scripts
    evidence_exposed: bool = False  # signs records that must stay verifiable beyond the time left


class AreaStatus(BaseModel):
    """Whether one area of a typical estate was examined, so silence is never read as safety."""

    id: str
    name: str
    status: str  # "covered", "covered_manually", "not_applicable" or "not_covered"
    detail: str = ""

    @property
    def settled(self) -> bool:
        return self.status != "not_covered"


class IntelItem(BaseModel):
    """A published guidance or research item relevant to PQ migration."""

    source: str
    title: str
    url: str
    published: str = ""
    summary: str = ""
    category: str = ""  # from intel.classify: guidance, research or administrative ("" for a page of statements)
    relevance: float = 0.0  # its ranking score among the feed's items
    classified_by: str = ""  # who set category and relevance: "model" (agents.feed_triage) or "rules" (intel.classify)
