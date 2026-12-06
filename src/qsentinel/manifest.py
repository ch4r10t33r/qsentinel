"""The engagement manifest: the only thing that changes between clients."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

Hop = Literal["external", "internal"]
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

    @property
    def fix_owner(self) -> str:
        if self.vendor_managed:
            return self.vendor or "the vendor"
        return self.owner or f"{self.name} team"


class Scope(BaseModel):
    """Allow-list of what the client has authorised. Nothing outside it is touched."""

    hosts: list[str] = []
    paths: list[str] = []

    def allows(self, kind: str, target: str) -> bool:
        if kind == "host":
            return target.rsplit(":", 1)[0] in self.hosts
        path = Path(target).resolve()
        roots = [Path(p).resolve() for p in self.paths]
        return any(path == root or root in path.parents for root in roots)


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


class Manifest(BaseModel):
    model_config = ConfigDict(hide_input_in_errors=True)  # errors may be about an option holding a credential

    client_id: str
    profile: str = "default"
    authorized_by: str
    scope: Scope
    systems: list[System]
    # Coverage areas (knowledge/coverage_areas.yaml) agreed as absent from this estate, with the reason.
    not_applicable: dict[str, str] = {}
    llm: LLMConfig = LLMConfig()
    bundle: BundleConfig = BundleConfig()


def load_manifest(path: Path) -> Manifest:
    return Manifest.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
