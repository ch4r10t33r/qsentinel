"""The engagement manifest: the only thing that changes between clients."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Hop = Literal["external", "internal"]
# What a migration can wait on (engine/migration.py), as "kind:name", e.g. "hsm:Thales Luna 7".
KINDS = ("system", "library", "protocol", "hsm", "vendor")




def protocol_family(protocol: str) -> str:
    """The protocol a migration depends on, whatever version a collector recorded: TLSv1.2, TLSv1.3, SSLv3 and
    TLS are all TLS; SSH-2 is SSH. A post-quantum path belongs to the protocol (TLS 1.3 hybrid key exchange
    is the path for a TLS 1.2 endpoint too), and one declaration in the manifest must cover every version."""
    name = protocol.strip()
    if re.fullmatch(r"(?i)(?:TLS|SSL)(?:[ _-]?v?\d+(?:\.\d+)*)?", name):
        return "TLS"
    if re.fullmatch(r"(?i)SSH(?:[ _-]?v?\d+(?:\.\d+)*)?", name):
        return "SSH"
    return name


def _ref(value: str) -> str:
    kind, sep, name = value.partition(":")
    if not sep or kind not in KINDS or not name.strip():
        raise ValueError(f"{value!r} is not a dependency reference: write kind:name, kind one of {', '.join(KINDS)}")
    return f"{kind}:{protocol_family(name) if kind == 'protocol' else name.strip()}"


# An option name that says it holds a credential. The manifest is copied into the evidence bundle, so a credential
# must come from an environment variable, named by an option ending in _env.
_CREDENTIAL = re.compile(r"token|passw|secret|api_?key|bearer|authori[sz]ation|credential|cookie|session|private_?key",
                         re.IGNORECASE)
_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}")


def credential_problem(options: dict) -> str | None:
    """Why ``options`` would put a credential in the manifest, or None. Never quotes a value: it may be the secret."""
    for key, value in options.items():
        if str(key).lower().endswith("_env"):
            if not isinstance(value, str) or not _ENV_NAME.fullmatch(value):
                return (f"options.{key} must name an environment variable (capitals, digits and underscores, at "
                        "most 64 characters), not hold the credential itself")
        elif _CREDENTIAL.search(str(key)):
            return (f"options.{key} would put a credential in the manifest, which is copied into the evidence "
                    "bundle: set an environment variable and name it in options.token_env")
    return None


class Target(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)  # the refused input may be a credential

    collector: str
    target: str
    options: dict = {}
    exposure: Hop | None = None  # overrides the system's, e.g. an internal API of a public system

    @field_validator("options")
    @classmethod
    def _no_credentials(cls, options: dict) -> dict:
        if problem := credential_problem(options):
            raise ValueError(problem)
        return options


class System(BaseModel):
    """A business system and the context needed to score what is found in it."""

    name: str
    criticality: int = Field(3, ge=1, le=5)
    data_classification: str = "internal"
    confidentiality_years: int | None = None  # overrides the profile default
    # Years records signed by this system must stay verifiable as evidence (receipts, audit logs,
    # signed documents). Once a signature scheme can be forged, such records can be backdated.
    evidence_years: int = Field(0, ge=0)
    vendor_managed: bool = False
    vendor: str = ""  # who owns fixes when vendor_managed
    owner: str = ""  # who owns fixes otherwise; defaults to "<name> team"
    # Which hops its targets sit on: internet-facing ("external") or not. Coverage areas split by
    # exposure count a scan only for the hop declared here or on the target.
    exposure: Hop | None = None
    targets: list[Target] = []
    # What this system's migration waits on that the scan cannot see: other systems, an HSM, a protocol.
    depends_on: list[str] = []

    @field_validator("depends_on")
    @classmethod
    def _refs(cls, value: list[str]) -> list[str]:
        return [_ref(v) for v in value]

    @property
    def fix_owner(self) -> str:
        if self.vendor_managed:
            return self.vendor or "the vendor"
        return self.owner or f"{self.name} team"


class Scope(BaseModel):
    """Allow-list of what the client has authorised. Nothing outside it is touched."""

    hosts: list[str] = []
    paths: list[str] = []
    cloud: list[str] = []  # cloud accounts, as the inventory collectors name them: aws:<account id>/<region>, gcp:<project>

    def allows(self, kind: str, target: str) -> bool:
        if kind == "host":
            return target.rsplit(":", 1)[0] in self.hosts
        if kind == "cloud":
            return target in self.cloud
        path = Path(target).resolve()
        roots = [Path(p).resolve() for p in self.paths]
        return any(path == root or root in path.parents for root in roots)


class Component(BaseModel):
    """Something systems depend on, with its post-quantum status as the engagement established it.

    Overrides what the evidence suggested: a library the knowledge base cannot place, an HSM whose firmware
    roadmap the vendor confirmed, a protocol with no post-quantum version.
    """

    id: str  # kind:name
    ready: bool | None = None  # True: has a post-quantum path; False: has none (a blocker); None: not known
    note: str = ""  # the evidence, e.g. "vendor letter 2026-11-02: ML-DSA firmware Q3 2027"
    depends_on: list[str] = []

    @field_validator("id")
    @classmethod
    def _id(cls, value: str) -> str:
        return _ref(value)

    @field_validator("depends_on")
    @classmethod
    def _refs(cls, value: list[str]) -> list[str]:
        return [_ref(v) for v in value]


class LLMConfig(BaseModel):
    enabled: bool = False
    model: str = "claude-opus-5-5"
    # Where the model runs. bedrock and vertex keep data inside the client's own cloud tenant.
    provider: Literal["anthropic", "bedrock", "vertex"] = "anthropic"
    region: str | None = None
    project_id: str | None = None  # vertex only


class BundleConfig(BaseModel):
    # Ship the agent log whole: the model's replies, which quote client source lines. Off, the bundle
    # carries a redacted copy (hashes, file and line references, verdicts) and the full log stays here.
    include_agent_transcripts: bool = False


class GuidanceConfig(BaseModel):
    """How an assessment refreshes its guidance before it runs (``intel/refresh.py``)."""

    # Fetch nothing: assess with the cached or bundled knowledge base, and say so in the report.
    offline: bool = False
    # Where signed knowledge-base releases are fetched from instead of the qsentinel GitHub releases: an HTTPS
    # address serving algorithms.yaml and kb_release.json.
    mirror: str | None = Field(default=None, pattern=r"^https://")
    # Also read the guidance feeds and list items newer than the knowledge base (never applied to scores).
    feeds: bool = True
    # Fail the run when guidance could not be refreshed, or (max_age_days) is older than this many days.
    require_fresh: bool = False
    max_age_days: int | None = Field(default=None, ge=0)


class ReviewersConfig(BaseModel):
    # The fingerprint of the key that roots this engagement's reviewer registry (printed in the issued report).
    # Pinned, a registry rooted in any other key is refused, and so is one whose enrolments were cut out.
    root: str | None = Field(default=None, pattern=r"^ed25519:[0-9a-f]{64}$")
    # The registry's own id, printed with the root: one lead key can root several engagements, so the root alone
    # does not say which log belongs here. Required with root once reviewers are enrolled.
    engagement: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")
    # A file outside the engagement directory, somewhere only the operator can write, kept in step with the decision
    # log's head on every write and checked on every read: cutting the newest lines off is then noticed even when
    # every file in the directory is rewritten to match. Relative paths are from the engagement directory.
    head: str | None = None
    # What an issued report carries of the decision log, for verify-report: by default (redacted) the enrolments,
    # revocations and sign-off line in full and every other line by its hash, so no ruling or reason travels with
    # the report; full carries every ruling and its reason, for a reader who should see them.
    embed_log: Literal["redacted", "full"] = "redacted"


class Manifest(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)  # errors may be about an option holding a credential

    client_id: str
    profile: str = "default"
    authorized_by: str
    scope: Scope
    systems: list[System]
    # Coverage areas (knowledge/coverage_areas.yaml) agreed as absent from this estate, with the reason.
    not_applicable: dict[str, str] = {}
    components: list[Component] = []
    llm: LLMConfig = LLMConfig()
    bundle: BundleConfig = BundleConfig()
    reviewers: ReviewersConfig = ReviewersConfig()
    guidance: GuidanceConfig = GuidanceConfig()

    @model_validator(mode="after")
    def _known_systems(self) -> Manifest:
        """A system named as a dependency must be one of the manifest's: a misspelling would otherwise
        enter the migration order as a system nobody scanned."""
        names = {f"system:{s.name}" for s in self.systems}
        refs = [r for s in self.systems for r in s.depends_on] + \
            [r for c in self.components for r in (c.id, *c.depends_on)]
        if unknown := sorted({r for r in refs if r.startswith("system:") and r not in names}):
            raise ValueError(f"{', '.join(unknown)} named as a dependency but not a system in this manifest")
        return self


def load_manifest(path: Path) -> Manifest:
    return Manifest.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
