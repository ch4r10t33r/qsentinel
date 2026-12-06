"""Authenticated reviewers and their roles (issue #8). Offline: no identity provider, nothing leaves the machine.

The engagement lead enrols each reviewer in the engagement's ``reviewers.yaml`` with an Ed25519 public key and
the roles they hold. The reviewer keeps the private key. Every decision they record carries their reviewer id
and a signature over the decision, the role it was made under and the engagement, so the log shows who decided
and cannot be extended by anyone without an enrolled key.

Roles separate the three gates: ``scope`` approves or rejects proposed targets, ``review`` rules on findings
(approve, reject, accept), rates rubric activities and records manual coverage, and ``signoff`` issues the
report. A reviewer may hold any of them.

An intel pack has a ``reviewers.yaml`` of its own, in the same format and enrolled with the same commands, whose
reviewers hold the fourth role, ``knowledge``: deciding knowledge-base proposals and releasing the knowledge base.
Its log is the pack's ``kb_decisions.jsonl``, signed and pinned exactly as an engagement's ``decisions.jsonl``.

Older engagements have no ``reviewers.yaml`` and keep working exactly as before, with free-text ``--by``. Once
the first reviewer is enrolled, the decisions already in the log are pinned by count and hash as *legacy*: they
stay in force (they were valid when made) and are shown as unauthenticated. Every line after them must be
signed by an enrolled reviewer holding the role, or the log is refused, as a malformed line is.

Each signed line also carries its line number (``seq``) and the hash of the line above it (``prev``), so a signed
line replayed, moved or removed from among the others breaks the chain. Removing lines from the end leaves the
chain whole, so the log's length and hash are also pinned outside it, in ``reviewers_anchor.json`` (updated on
every decision, and copied into ``run.json`` by ``assess``): a log shorter than that, or with other lines
there, is refused.

The anchor also records the registry's random id and the hash of ``reviewers.yaml`` as ``reviewer add`` and
``revoke`` last wrote it. A registry removed (which would bring back free-text names) or changed by any other
means (a key swapped, a reviewer re-enrolled so that a forged line is pinned as legacy) is refused until it is
restored.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, Field, field_validator

FILE = "reviewers.yaml"
ANCHOR = "reviewers_anchor.json"  # the log's head, kept outside the log so that truncating it is noticed
PASSPHRASE_ENV = "QSENTINEL_REVIEWER_PASSPHRASE"  # decrypts (and, at keygen, encrypts) a reviewer's private key
Role = Literal["scope", "review", "signoff", "knowledge"]
ROLES: tuple[Role, ...] = ("scope", "review", "signoff", "knowledge")
ROLE_FOR: dict[str, Role] = {"target": "scope", "finding": "review", "rubric": "review", "area": "review",
                             "report": "signoff", "proposal": "knowledge", "release": "knowledge"}
Log = Literal["decisions.jsonl", "kb_decisions.jsonl"]
ENGAGEMENT_LOG: Log = "decisions.jsonl"
PACK_LOG: Log = "kb_decisions.jsonl"
# The roles each kind of registry enrols: a pack decides only knowledge-base proposals, an engagement never does.
ROLES_IN: dict[str, tuple[Role, ...]] = {ENGAGEMENT_LOG: ("scope", "review", "signoff"), PACK_LOG: ("knowledge",)}
_PACK_FILES = ("kb_proposals.json", PACK_LOG, "intel.jsonl")
_ENGAGEMENT_FILES = ("manifest.yaml", ENGAGEMENT_LOG, "observations.jsonl", "inventory.json")


class RoleError(ValueError):
    """The reviewer does not hold the role the decision needs."""


class Reviewer(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    name: str = Field(min_length=1)
    roles: list[Role]
    public_key: str  # raw Ed25519 public key, base64
    # Decisions after this time are not accepted from this reviewer. To take a role away, revoke the identity
    # and enrol a new one: past decisions are checked against the roles held now.
    revoked: str | None = None
    # How many lines the log had when the reviewer was revoked: any line of theirs below that is refused, whatever
    # time it claims, since a key kept after revocation can write any time it likes. Older registries have none.
    revoked_after_line: int | None = None

    @field_validator("public_key")
    @classmethod
    def _key(cls, value: str) -> str:
        _public(value)
        return value


class Legacy(BaseModel):
    """The decisions recorded before the first reviewer was enrolled: kept, unsigned, and pinned so none can be
    added or changed among them afterwards."""

    lines: int = 0
    sha256: str = hashlib.sha256(b"").hexdigest()


class Registry(BaseModel):
    engagement: str  # random, bound into every signature so a signed line cannot be replayed into another engagement
    legacy: Legacy = Legacy()
    # The decision log this registry authenticates: an engagement's, or an intel pack's. Older registries have none.
    log: Log = ENGAGEMENT_LOG
    reviewers: list[Reviewer] = []

    def get(self, reviewer_id: str) -> Reviewer | None:
        return next((r for r in self.reviewers if r.id == reviewer_id), None)


def _public(value: str) -> Ed25519PublicKey:
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(value, validate=True))
    except ValueError as exc:
        raise ValueError(f"not a base64 Ed25519 public key: {exc}") from None


def _encode(key: Ed25519PublicKey) -> str:
    return base64.b64encode(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def load(out: Path, log: str | None = None) -> Registry | None:
    """The registry in ``out``, or None. With ``log``, refuse a registry that authenticates another kind of log
    (an intel pack's where an engagement's is expected, or the reverse). Refuses a registry that the anchor shows
    was removed or changed other than by ``enrol`` or ``revoke``."""
    path = Path(out) / FILE
    anchor = read_anchor(out)
    if not path.exists():
        if anchor and anchor.get("engagement"):
            raise ValueError(f"{path} has been removed, but {ANCHOR} shows reviewers were enrolled here; restore it "
                             "(without it, decisions would be recorded under free-text names again)")
        return None
    if anchor and anchor.get("engagement") and _sha(path.read_text(encoding="utf-8")) != anchor["reviewers_sha256"]:
        raise ValueError(f"{path} was changed other than by `qsentinel reviewer add` or `revoke` (it no longer "
                         f"matches {ANCHOR}); restore it")
    try:
        registry = Registry.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))
    except (ValueError, yaml.YAMLError) as exc:
        raise ValueError(f"{path} is not a valid reviewer registry: {exc}") from None
    if log is not None and registry.log != log:
        kinds: dict[str, str] = {PACK_LOG: "an intel pack", ENGAGEMENT_LOG: "an engagement"}
        raise ValueError(f"{path} enrols reviewers for {kinds[registry.log]}, but {out} is used as {kinds[log]} here")
    return registry


def _save(out: Path, registry: Registry) -> None:
    text = yaml.safe_dump(registry.model_dump(exclude_none=True), sort_keys=False, allow_unicode=True)
    (Path(out) / FILE).write_text(text, encoding="utf-8")


def read_log(path: Path) -> list[str]:
    """A decision log's lines, split on newlines only: a U+2028 or U+0085 inside a line is text, not a break."""
    if not Path(path).exists():
        return []
    lines = Path(path).read_text(encoding="utf-8").split("\n")
    return lines[:-1] if lines[-1] == "" else lines


def _log_lines(out: Path, log: str) -> list[str]:
    return read_log(Path(out) / log)


def _digest(lines: list[str]) -> str:
    return hashlib.sha256("".join(line + "\n" for line in lines).encode()).hexdigest()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def chain(path: Path) -> dict:
    """The ``seq`` and ``prev`` of the next line of the log at ``path``: its line number and the hash of the line
    above it (of nothing, for the first)."""
    lines = read_log(path)
    return {"seq": len(lines) + 1, "prev": _sha(lines[-1] if lines else "")}


def read_anchor(out: Path) -> dict | None:
    """The pinned head of ``out``'s decision log: the anchor file, or the copy the last ``assess`` kept in
    ``run.json`` if the file is gone."""
    for path, key in ((Path(out) / ANCHOR, None), (Path(out) / "run.json", "reviewers_anchor")):
        if path.exists():
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except ValueError as exc:
                raise ValueError(f"cannot read {path} ({exc}); restore it") from None
            if key is None or data.get(key):
                return data if key is None else data[key]
    return None


def record_anchor(out: Path, registry: Registry, keep_head: bool = False) -> None:
    """Pin the registry as it is now and the decision log's head: as it stands now (called by whatever appends to
    the log, after the log was checked), or with ``keep_head`` as last pinned (``enrol`` and ``revoke``, which do
    not check the log)."""
    lines = _log_lines(out, registry.log)
    anchor = {"engagement": registry.engagement,
              "reviewers_sha256": _sha((Path(out) / FILE).read_text(encoding="utf-8")),
              "log_lines": len(lines), "log_sha256": _digest(lines)}
    if keep_head and (old := read_anchor(out)):
        anchor |= {"log_lines": old["log_lines"], "log_sha256": old["log_sha256"]}
    (Path(out) / ANCHOR).write_text(json.dumps(anchor, indent=2) + "\n", encoding="utf-8")


def _log_for(out: Path) -> Log:
    """Which decision log a first enrolment in ``out`` authenticates: an intel pack's or an engagement's."""
    pack = [n for n in _PACK_FILES if (Path(out) / n).exists()]
    engagement = [n for n in _ENGAGEMENT_FILES if (Path(out) / n).exists()]
    if pack and engagement:
        raise ValueError(f"{out} holds both an intel pack ({', '.join(pack)}) and an engagement "
                         f"({', '.join(engagement)}); keep them in separate directories to enrol reviewers")
    return PACK_LOG if pack else ENGAGEMENT_LOG


def enrol(out: Path, reviewer_id: str, name: str, roles: list[str], public_key: str) -> Reviewer:
    """Add a reviewer. The first enrolment creates the registry and pins the decisions recorded so far."""
    registry = load(out)
    log = registry.log if registry else _log_for(out)
    allowed = ROLES_IN[log]
    if not roles:
        raise ValueError(f"give at least one role ({', '.join(allowed)})")
    if wrong := sorted(set(roles) - set(allowed)):
        where = "an intel pack" if log == PACK_LOG else "an engagement"
        raise ValueError(f"{', '.join(wrong)} is not a role in {where}; its reviewers hold {', '.join(allowed)}")
    if registry is None:
        lines = _log_lines(out, log)
        registry = Registry(engagement=secrets.token_hex(16), legacy=Legacy(lines=len(lines), sha256=_digest(lines)),
                            log=log)
    reviewer = Reviewer(id=reviewer_id, name=name, roles=sorted(set(roles), key=list(ROLES).index),  # type: ignore[arg-type]
                        public_key=public_key)
    if registry.get(reviewer_id):
        raise ValueError(f"reviewer {reviewer_id} is already enrolled; revoke it and enrol a new id to change it")
    if any(r.public_key == public_key for r in registry.reviewers):
        raise ValueError("that public key is already enrolled: each reviewer needs a key of their own")
    registry.reviewers.append(reviewer)
    _save(out, registry)
    record_anchor(out, registry, keep_head=True)
    return reviewer


def revoke(out: Path, reviewer_id: str) -> Reviewer:
    registry = load(out)
    reviewer = registry.get(reviewer_id) if registry else None
    if registry is None or reviewer is None:
        raise ValueError(f"no enrolled reviewer {reviewer_id}")
    if reviewer.revoked is None:
        reviewer.revoked = datetime.now(UTC).isoformat(timespec="seconds")
        reviewer.revoked_after_line = len(_log_lines(out, registry.log))
        _save(out, registry)
        record_anchor(out, registry, keep_head=True)
    return reviewer


def keygen(path: Path) -> str:
    """Write a new private key to ``path`` (encrypted with $QSENTINEL_REVIEWER_PASSPHRASE if set) and return the
    public key to enrol. Refuses to overwrite a file."""
    key = Ed25519PrivateKey.generate()
    passphrase = os.environ.get(PASSPHRASE_ENV)
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase.encode()) if passphrase else serialization.NoEncryption())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise ValueError(f"{path} already exists; choose another file") from None
    with os.fdopen(fd, "wb") as f:
        f.write(pem)
    return _encode(key.public_key())


@dataclass(frozen=True)
class Signer:
    """An enrolled reviewer whose private key is loaded: what records decisions in their name."""

    reviewer: Reviewer
    key: Ed25519PrivateKey
    engagement: str

    def may(self, subject_type: str) -> bool:
        return ROLE_FOR[subject_type] in self.reviewer.roles

    def require(self, subject_type: str) -> Role:
        role = ROLE_FOR[subject_type]
        if role not in self.reviewer.roles:
            raise RoleError(f"{self.reviewer.name} ({self.reviewer.id}) does not hold the {role} role, which "
                            f"{_WHAT[subject_type]} needs (holds: {', '.join(self.reviewer.roles)})")
        return role

    def sign(self, fields: dict) -> str:
        return base64.b64encode(self.key.sign(payload(fields, self.engagement))).decode()


_WHAT = {"target": "approving scope", "finding": "ruling on a finding", "rubric": "rating a rubric activity",
         "area": "recording a manual review", "report": "signing off the report",
         "proposal": "deciding a knowledge-base proposal", "release": "releasing the knowledge base"}


def signer(out: Path, reviewer_id: str, key_path: Path) -> Signer:
    """Load ``reviewer_id``'s key and check it is the one enrolled for them in this engagement."""
    registry = load(out)
    if registry is None:
        raise ValueError(f"{out} has no enrolled reviewers ({FILE}); enrol them with `qsentinel reviewer add`")
    reviewer = registry.get(reviewer_id)
    if reviewer is None:
        raise ValueError(f"{reviewer_id} is not an enrolled reviewer of this engagement")
    if reviewer.revoked:
        raise ValueError(f"reviewer {reviewer_id} was revoked on {reviewer.revoked[:10]}")
    passphrase = os.environ.get(PASSPHRASE_ENV)
    try:
        key = serialization.load_pem_private_key(Path(key_path).read_bytes(),
                                                 passphrase.encode() if passphrase else None)
    except OSError as exc:
        raise ValueError(f"cannot read {key_path}: {exc.strerror}") from None
    except (ValueError, TypeError) as exc:
        raise ValueError(f"{key_path} is not a readable private key ({exc}); if it is encrypted, set "
                         f"{PASSPHRASE_ENV}") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError(f"{key_path} is not an Ed25519 key")
    if _encode(key.public_key()) != reviewer.public_key:
        raise ValueError(f"{key_path} is not the key enrolled for {reviewer_id}")
    return Signer(reviewer, key, registry.engagement)


def refresh(registry: Registry, signer: Signer) -> Signer:
    """``signer`` as the registry stands now. A signer is loaded once (a running queue holds one for hours), so
    before each decision it is checked again: still enrolled, with the same key, not revoked, and with the roles
    the registry gives it now."""
    current = registry.get(signer.reviewer.id)
    if current is None or current.public_key != signer.reviewer.public_key:
        raise ValueError(f"{signer.reviewer.id} is no longer enrolled with this key; nothing was recorded")
    if current.revoked:
        raise ValueError(f"reviewer {current.id} was revoked on {current.revoked[:10]}; nothing was recorded")
    return Signer(current, signer.key, signer.engagement)


def payload(fields: dict, engagement: str) -> bytes:
    """The bytes a decision's signature covers: every field but the signature, and the engagement."""
    body = {k: v for k, v in fields.items() if k != "sig" and v is not None}
    return json.dumps({"engagement": engagement, "decision": body}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def check_log(out: Path, registry: Registry, lines: list[str], decisions: list[dict]) -> None:
    """Raise if the pinned legacy decisions were changed, or if a decision after them is unsigned, signed by no
    enrolled reviewer, made under a role they do not hold, or changed since it was signed.

    ``lines`` is every line of the log; ``decisions`` the parsed non-empty ones as written, each with its line
    number under ``_line``.
    """
    path = Path(out) / registry.log
    legacy = registry.legacy
    if legacy.lines > len(lines) or _digest(lines[:legacy.lines]) != legacy.sha256:
        raise ValueError(f"{path}: the {legacy.lines} decision line(s) recorded before reviewers were enrolled have "
                         f"been changed since ({FILE} pins them); restore them")
    if (anchor := read_anchor(out)) and (anchor["log_lines"] > len(lines)
                                         or _digest(lines[:anchor["log_lines"]]) != anchor["log_sha256"]):
        raise ValueError(f"{path}: the first {anchor['log_lines']} decision line(s), pinned in {ANCHOR}, have been "
                         "removed or changed since (the log was truncated or rewritten); restore them")
    latest = ""
    for d in decisions:
        if d["_line"] <= legacy.lines:
            continue
        problem = _problem(registry, d, lines)
        if problem is None and str(d.get("at", "")) < latest:
            problem = f"dated {d.get('at')}, before the signed line above it ({latest}); times only move forward"
        latest = max(latest, str(d.get("at", "")))
        if problem:
            raise ValueError(f"{path}, line {d['_line']}: {problem}. Every decision after reviewers were enrolled "
                             "must be recorded by an enrolled reviewer with their key; remove that line")


def _problem(registry: Registry, d: dict, lines: list[str]) -> str | None:
    if not d.get("reviewer") or not d.get("sig"):
        return "not signed by an enrolled reviewer"
    reviewer = registry.get(d["reviewer"])
    if reviewer is None:
        return f"signed as {d['reviewer']}, who is not enrolled"
    fields = {k: v for k, v in d.items() if k != "_line"}
    try:
        _public(reviewer.public_key).verify(base64.b64decode(d["sig"], validate=True),
                                            payload(fields, registry.engagement))
    except (InvalidSignature, ValueError):
        return f"the signature does not match {reviewer.id}'s key (the line was changed, or signed elsewhere)"
    # Every line of a pack's log is a knowledge-base decision; an engagement's line names its subject.
    role = "knowledge" if registry.log == PACK_LOG else ROLE_FOR.get(d.get("subject_type", ""))
    if d.get("role") != role or role not in reviewer.roles:
        return f"{reviewer.id} does not hold the {role} role this decision needs"
    if d.get("by") != reviewer.name:
        return f"recorded under the name {d.get('by')!r}, not {reviewer.id}'s enrolled name"
    if reviewer.revoked_after_line is not None and d["_line"] > reviewer.revoked_after_line:
        return f"recorded after {reviewer.id} was revoked (the log had {reviewer.revoked_after_line} line(s) then)"
    if reviewer.revoked and d.get("at", "") > reviewer.revoked:
        return f"recorded after {reviewer.id} was revoked"
    n = d["_line"]
    if d.get("seq") != n or d.get("prev") != _sha(lines[n - 2] if n > 1 else ""):
        return ("out of sequence: it is not chained to the line above it (a signed line was replayed, moved or "
                "removed)")
    return None


def describe(out: Path) -> str:
    """One line for `review`: whether this engagement authenticates its reviewers."""
    registry = load(out)
    if registry is None:
        return "Reviewers: not enrolled; decisions are recorded under the name given with --by"
    active = [f"{r.id} ({', '.join(r.roles)})" for r in registry.reviewers if not r.revoked]
    return f"Reviewers (decisions must be signed): {', '.join(active) or 'none active'}"
