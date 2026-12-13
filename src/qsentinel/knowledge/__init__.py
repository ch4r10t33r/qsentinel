"""Versioned knowledge: algorithm classifications and per-vertical scoring profiles.

This is data, not code, so guidance changes ship as a reviewed data release and every
report can state exactly which knowledge version produced it.
"""

from __future__ import annotations

import re
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, Field, field_validator

from ..models import STACKS, Exposure, NSAStatus, Recipe, Usage


def _key(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", name.lower())


class Break(BaseModel):
    """A public, practical break. Its presence switches the report to containment first."""

    date: str
    source: str
    note: str = ""
    max_bits: int | None = None  # the break applies up to this key size; None means every size


# CycloneDX 1.6 algorithmProperties.primitive and .mode vocabularies (bom-1.6.schema.json).
PRIMITIVES = ("drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree",
              "kem", "ae", "combiner", "other", "unknown")
MODES = ("cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown")


class CbomFacts(BaseModel):
    """What the CBOM says about an algorithm, or about one named variant of it (ML-KEM-768, AES-128-GCM, P-256).

    Facts only, each from a primary source: left unset where there is none (AES without a mode has no OID)."""

    primitive: str | None = None
    by_usage: dict[str, str] = {}  # primitive for one use of an algorithm with several (RSA signs: signature)
    oid: str | None = None
    curve: str | None = None  # as https://neuromancer.sk/std/ names it, which CycloneDX recommends: secg/secp256r1
    mode: str | None = None
    parameter_set: str | None = None  # CycloneDX parameterSetIdentifier: 768 in ML-KEM-768, 128s in SLH-DSA-SHA2-128s
    nist_level: int | None = Field(default=None, ge=0, le=6)  # NIST PQC security category; 0 for classical public-key

    @field_validator("primitive")
    @classmethod
    def _primitive(cls, v: str | None) -> str | None:
        if v is not None and v not in PRIMITIVES:
            raise ValueError(f"primitive {v} is not one CycloneDX 1.6 allows")
        return v

    @field_validator("by_usage")
    @classmethod
    def _by_usage(cls, v: dict[str, str]) -> dict[str, str]:
        if bad := [f"{u}: {p}" for u, p in v.items() if u not in {x.value for x in Usage} or p not in PRIMITIVES]:
            raise ValueError(f"by_usage maps an unknown usage or primitive: {', '.join(bad)}")
        return v

    @field_validator("mode")
    @classmethod
    def _mode(cls, v: str | None) -> str | None:
        if v is not None and v not in MODES:
            raise ValueError(f"mode {v} is not one CycloneDX 1.6 allows")
        return v


class Variant(CbomFacts):
    """A named form of an algorithm: its spellings (each the algorithm's name or an alias) and what it overrides."""

    names: list[str]


class Algorithm(BaseModel):
    name: str
    family: str
    exposure: Exposure
    aliases: list[str] = []
    alias_bits: dict[str, int] = {}  # key size implied by a name, e.g. ffdhe3072 -> 3072
    # Keyed by usage or TLS role, with an optional "default"; stack:key (java:client) for one stack's advice.
    replacement: dict[str, str] = {}
    # Recipe ids, keyed like replacement, and also by usage@protocol (signature@TLS) where the protocol changes the fix.
    remediation: dict[str, str] = {}
    note: str = ""
    nsa: NSAStatus = NSAStatus.UNKNOWN
    interim_from_bits: int | None = None  # NSA treats this size and above as interim, below as flagged
    defect_below_bits: int | None = None  # below this size the use is a defect today, quantum aside
    broken: Break | None = None
    usage: Usage | None = None  # what the algorithm can only be used for, if that is fixed
    runtime: bool = False  # decided at run time, not in code: inventoried to confirm, never scored
    cbom: CbomFacts | None = None  # what the CBOM says about it, whatever the variant
    variants: list[Variant] = []  # named forms with facts of their own, told apart by the name a collector saw

    def cbom_facts(self, variant: str | None) -> CbomFacts:
        """The algorithm's facts, with the named variant's (its first name) laid over them."""
        base = self.cbom or CbomFacts()
        found = next((v for v in self.variants if v.names[0] == variant), None)
        if found is None:
            return base
        # Only what the variant says: an overlay rebuilds algorithms from model_dump(), which marks every field set,
        # so "set" cannot tell an override from an absent value; None and an empty map never override.
        override = {k: v for k, v in found.model_dump(exclude={"names"}).items() if v is not None and v != {}}
        return base.model_copy(update=override)

    def nsa_status(self, bits: int | None) -> NSAStatus:
        if self.interim_from_bits is None:
            return self.nsa
        if bits is None:
            return NSAStatus.UNKNOWN
        return NSAStatus.INTERIM if bits >= self.interim_from_bits else NSAStatus.FLAGGED

    def is_broken(self, bits: int | None) -> bool:
        if self.broken is None:
            return False
        return self.broken.max_bits is None or bits is None or bits <= self.broken.max_bits


class KnowledgeBase:
    def __init__(
        self, version: str, algorithms: list[Algorithm], as_of: str = "", nsa_basis: str = "",
        containment: list[str] | None = None, released: list[str] | None = None,
        recipes: dict[str, Recipe] | None = None,
    ):
        self.version = version
        # Knowledge-base proposals (intel/proposals.py) folded into this release: an intel pack's overlay skips them.
        self.released = released or []
        self.as_of = as_of  # date the classifications were last checked against published guidance
        self.nsa_basis = nsa_basis
        self.containment = containment or []
        self.algorithms = algorithms
        self.recipes = recipes or {}
        for recipe_id, recipe in self.recipes.items():
            if unknown := set(recipe.stacks) - set(STACKS):
                raise ValueError(f"recipe {recipe_id} names unknown stack(s) {', '.join(sorted(unknown))}")
        self._index = {_key(n): a for a in algorithms for n in [a.name, *a.aliases]}
        self._bits = {_key(n): bits for a in algorithms for n, bits in a.alias_bits.items()}
        self._variants: dict[str, str] = {}
        for a in algorithms:
            for v in a.variants:
                for n in v.names:  # a variant's spelling must find its own algorithm, or the variant is never seen
                    if self._index.get(_key(n)) is not a:
                        raise ValueError(f"variant {n} of {a.name} is not {a.name}'s name or one of its aliases")
                    self._variants[_key(n)] = v.names[0]

    def lookup(self, raw: str) -> Algorithm | None:
        return self._index.get(_key(raw))

    def recipe(self, algo: Algorithm, usage: str, role: str | None = None, protocol: str | None = None,
               certificate: bool = False) -> Recipe | None:
        """The recipe for this use of the algorithm: by TLS role, then usage over its protocol family, usage, default.

        A certificate (a finding fixed by reissuing one) counts as TLS: X.509 certificates are what the WebPKI
        recipe is about, and collectors that read them often record no protocol (Zeek x509 logs, cloud stores)."""
        family = protocol_family(protocol) or ("TLS" if certificate else None)
        keys = [role or "", f"{usage}@{family}" if family else "", usage, "default"]
        found = next((algo.remediation[k] for k in keys if k and k in algo.remediation), None)
        return self.recipes.get(found) if found else None

    def variant(self, raw: str) -> str | None:
        """The named variant ``raw`` spells (P-256 and prime256v1 -> secp256r1), if the knowledge base has one."""
        return self._variants.get(_key(raw))

    def implied_bits(self, raw: str) -> int | None:
        """Key size a name carries on its own (secp384r1, ffdhe3072), if any."""
        return self._bits.get(_key(raw))


def protocol_family(protocol: str | None) -> str | None:
    """TLS or SSH for a protocol as collectors record it (TLSv1.3, "TLSv1.0, TLSv1.1", SSLv3, SSH-2); else as given."""
    if not protocol:
        return None
    upper = protocol.strip().upper()
    if upper.startswith(("TLS", "SSL", "DTLS")):
        return "TLS"
    if upper.startswith("SSH"):
        return "SSH"
    return protocol


class DimensionOverride(BaseModel):
    """A profile's replacement for one rubric dimension's thresholds or level wording."""

    thresholds: list[float] = []
    levels: list[str] = []


class Traffic(BaseModel):
    """Overrides for the traffic weighting in engine/scoring.py: the calibration hook for issue #13.

    Bounded so that no profile can let traffic outweigh exposure, criticality or urgency.
    """

    max_uplift: float = Field(0.15, ge=0.0, le=0.25)  # 0.25: scoring.PREVALENCE_CEILING
    saturation: int = Field(1_000_000, ge=10)  # connections at which the volume term reaches 1


class Profile(BaseModel):
    name: str
    description: str = ""
    crqc_horizon_year: int  # planning assumption, not a prediction
    migration_years: dict[str, int]
    confidentiality_years: dict[str, int]
    weights: dict[str, float]
    milestones: list[dict[str, str]] = []
    # Whether the client must meet CNSA 2.0. Only then do AES-128 and SHA-256 count as findings:
    # Grover's algorithm does not make them a migration priority on its own.
    cnsa_alignment: bool = False
    # Per-vertical calibration of the readiness rubric, keyed by dimension id.
    rubric: dict[str, DimensionOverride] = {}
    # Left out, the traffic weighting uses the defaults in engine/scoring.py.
    traffic: Traffic | None = None
    # Where each value comes from, keyed by field name or `field.key` (for example `migration_years.default`).
    sources: dict[str, str] = {}


class Dimension(BaseModel):
    id: str
    name: str
    milestone: str  # the year of the milestone this activity belongs to
    scored_by: Literal["evidence", "reviewer"]
    metric: str = ""
    measure: str = ""
    thresholds: list[float] = []  # evidence: share needed for levels 1-4
    levels: list[str] = []  # reviewer: what each of levels 0-4 means
    caveat: str = ""


class Rubric(BaseModel):
    version: str
    source: str
    url: str
    dimensions: list[Dimension]


class CoverageArea(BaseModel):
    id: str
    name: str
    includes: str
    covered_by: list[str] = []  # collectors whose successful run counts as covering the area
    # Collectors in covered_by that examine only part of the area, with what they leave out. An area examined
    # by these alone is reported with that said, so a partial look never reads as a full one.
    partly: dict[str, str] = {}
    # Examined separately for internet-facing and internal hops: one external scan says nothing inside.
    split_by_exposure: bool = False
    # The protocol it is about, by prefix of an observation's protocol ("TLS", "SSH"). A collector whose results
    # depend on the search it was given counts for the area only if it reported that protocol.
    protocol: str | None = None

    @property
    def ids(self) -> list[str]:
        """The ids coverage is recorded against: the area itself, or one per hop."""
        return [f"{self.id}.{e}" for e in EXPOSURES] if self.split_by_exposure else [self.id]


EXPOSURES = ("external", "internal")


def load_coverage_areas() -> list[CoverageArea]:
    text = resources.files(__package__).joinpath("coverage_areas.yaml").read_text(encoding="utf-8")
    return [CoverageArea(**a) for a in yaml.safe_load(text)["areas"]]


def load_rubric(profile: Profile | None = None) -> Rubric:
    """The rubric, with any thresholds or level wording the profile overrides."""
    rubric = Rubric.model_validate(yaml.safe_load(resources.files(__package__).joinpath("rubric.yaml").read_text(encoding="utf-8")))
    if profile is None:
        return rubric
    dimensions = {d.id: d for d in rubric.dimensions}
    for dim_id, o in profile.rubric.items():
        if dim_id not in dimensions:
            raise ValueError(f"profile {profile.name} overrides unknown rubric dimension {dim_id}")
        d = dimensions[dim_id]
        if o.thresholds:
            if d.scored_by != "evidence" or len(o.thresholds) != len(d.thresholds) \
                    or o.thresholds != sorted(o.thresholds) or not 0 < o.thresholds[0] <= o.thresholds[-1] <= 1:
                raise ValueError(f"{dim_id}: thresholds must be {len(d.thresholds)} ascending shares in (0, 1], "
                                 "and only evidence-scored dimensions have them")
            d.thresholds = o.thresholds
        if o.levels:
            if d.scored_by != "reviewer" or len(o.levels) != len(d.levels):
                raise ValueError(f"{dim_id}: levels must give all {len(d.levels)} levels, "
                                 "and only reviewer-rated dimensions have them")
            d.levels = o.levels
    return rubric


class Provided(BaseModel):
    algorithm: str
    usage: Usage = Usage.UNKNOWN
    bits: int | None = None


class PQSupport(BaseModel):
    none: bool = False  # researched: no version offers post-quantum algorithms
    from_: str | None = Field(None, alias="from")
    algorithms: list[str] = []
    tls_default_from: list[str] = []  # one floor per release line; a single version is accepted

    @field_validator("tls_default_from", mode="before")
    @classmethod
    def _one_or_more(cls, value: object) -> object:
        return [value] if isinstance(value, str) else value


class Library(BaseModel):
    """A cryptographic library or runtime, and from which version it offers post-quantum algorithms."""

    name: str
    ecosystem: str
    packages: list[str]
    provides: list[Provided] = []
    pq: PQSupport | None = None  # None: not yet researched
    pq_native: list[str] = []
    sources: list[str] = []
    verified: bool = False
    notes: str = ""
    replacement: str = ""
    successors: dict[str, str] = {}  # package -> its successor, when the package's releases end before pq.from


class Libraries:
    def __init__(self, version: str, libraries: list[Library]):
        self.version = version
        self.libraries = libraries
        self._index = {(lib.ecosystem, _package_key(lib.ecosystem, p)): lib for lib in libraries for p in lib.packages}

    def lookup(self, ecosystem: str, name: str) -> Library | None:
        return self._index.get((ecosystem, _package_key(ecosystem, name)))


def _package_key(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "pypi" else name.lower()


def load_libraries() -> Libraries:
    data = yaml.safe_load(resources.files(__package__).joinpath("libraries.yaml").read_text(encoding="utf-8"))
    return Libraries(data["version"], [Library.model_validate(lib) for lib in data["libraries"]])


# Recorded instead of a name read from client text that the knowledge base does not know: the text itself
# could be anything (an identifier, a secret), and it would leave the client network in the evidence.
UNRECOGNISED = "unrecognised"


@cache
def _packaged() -> KnowledgeBase:
    return load_kb()


def known_name(raw: object) -> str | None:
    """The packaged knowledge base's name for ``raw``, or None if it is not an algorithm it knows."""
    algo = _packaged().lookup(raw) if isinstance(raw, str) else None
    return algo.name if algo else None


def kb_text() -> str:
    """The packaged ``algorithms.yaml``, as text."""
    return resources.files(__package__).joinpath("algorithms.yaml").read_text(encoding="utf-8")


def load_kb(text: str | None = None) -> KnowledgeBase:
    """The packaged knowledge base, or the one in ``text`` (an ``algorithms.yaml``, such as a release candidate)."""
    data = yaml.safe_load(kb_text() if text is None else text)
    kb = KnowledgeBase(
        data["version"], [Algorithm(**a) for a in data["algorithms"]], as_of=data.get("as_of", ""),
        nsa_basis=data.get("nsa_basis", ""), containment=data.get("containment", []),
        released=data.get("released_proposals", []),
        recipes={k: Recipe.model_validate(v | {"id": k}) for k, v in (data.get("recipes") or {}).items()},
    )
    for a in kb.algorithms:  # a recipe id that names nothing would silently drop the fix from every report
        if missing := set(a.remediation.values()) - set(kb.recipes):
            raise ValueError(f"{a.name} refers to unknown recipe(s) {', '.join(sorted(missing))}")
    return kb


def load_profile(name: str) -> Profile:
    """Load a built-in profile by name, or a client-specific one by YAML path."""
    if name.endswith((".yaml", ".yml")):
        text = Path(name).read_text(encoding="utf-8")
    else:
        text = resources.files(__package__).joinpath("profiles", f"{name}.yaml").read_text(encoding="utf-8")
    return Profile.model_validate(yaml.safe_load(text))
