"""Authenticated reviewers and their roles (issue #8). Offline: no identity provider, nothing leaves the machine.

The engagement lead enrols each reviewer, with an Ed25519 public key and the roles they hold, in the engagement's
decision log (copied to ``reviewers.yaml``). The reviewer keeps the private key. Every decision they record carries
their reviewer id and a signature over the decision, the role it was made under and the engagement, so the log
shows who decided and cannot be extended by anyone without an enrolled key, short of replacing the registry whole
(see the end of this note).

Roles separate the three gates: ``scope`` approves or rejects proposed targets, ``review`` rules on findings
(approve, reject, accept), rates rubric activities and records manual coverage, and ``signoff`` issues the
report. A reviewer may hold any of them.

An intel pack has a registry of its own, in the same format and enrolled with the same commands, whose
reviewers hold the fourth role, ``knowledge``: deciding knowledge-base proposals and releasing the knowledge base.
Its log is the pack's ``kb_decisions.jsonl``, signed and pinned exactly as an engagement's ``decisions.jsonl``.

Engagements that never enrolled a reviewer keep working exactly as before, with free-text ``--by``.

Enrolments are themselves lines of the log. The first is signed with the first reviewer's own key: that key's
fingerprint is the registry's *root of trust*, and the line pins the decisions already in the log by count and
hash as *legacy* (they stay in force, shown as unauthenticated). Every later enrolment or revocation is a line
signed by a reviewer holding ``signoff`` (in a pack, ``knowledge``), so nobody without an enrolled key can enrol
one. ``reviewers.yaml`` is a copy of what the log establishes and is refused if it says anything else. Every line
after the first enrolment must be signed by a reviewer enrolled at that point, under a role they hold.

Each signed line carries its line number (``seq``) and the hash of the line above it (``prev``), so a signed line
replayed, moved or removed from among the others breaks the chain. Removing lines from the end leaves the chain
whole, so the log's length and hash are also recorded outside it, in ``reviewers_anchor.json`` (on every write),
in ``run.json`` and in each assessment in ``history/``: a log that no longer starts with every recorded head is
refused, and so is a log with no enrolment where any of them, or a pinned root, shows there was one.

What this does not do: these records sit in the same directory. Someone who can rewrite every file in it can
replace the whole registry with one of their own, rooted in their own key. The root fingerprint is therefore
printed in the report and the dashboard, recorded in ``run.json``, and can be pinned (``reviewers: {root: ...}``
in the manifest, or in an intel pack's ``pack.yaml``), after which a registry with any other root is refused.
A client checks the fingerprint printed in the issued report against the one they were given.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import wraps
from pathlib import Path
from typing import Concatenate, Literal, ParamSpec, TypeVar

import yaml
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pydantic import BaseModel, Field, field_validator, model_validator

FILE = "reviewers.yaml"
LOCK = ".qsentinel.lock"  # held while a log is checked, extended and re-pinned, so writers never interleave
LOCK_TIMEOUT = 120.0  # seconds to wait for another writer before giving up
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
# Who enrols and revokes reviewers once the first is enrolled: whoever issues the report, or releases the KB.
ADMIN: dict[str, Role] = {ENGAGEMENT_LOG: "signoff", PACK_LOG: "knowledge"}
PACK_CONFIG = "pack.yaml"  # an intel pack's settings: ``reviewers: {root: <fingerprint>}`` pins its root of trust
_PACK_FILES = ("kb_proposals.json", PACK_LOG, "intel.jsonl")
_ENGAGEMENT_FILES = ("manifest.yaml", ENGAGEMENT_LOG, "observations.jsonl", "inventory.json")


class RoleError(ValueError):
    """The reviewer does not hold the role the decision needs."""


class Reviewer(BaseModel):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{0,63}$")
    name: str = Field(min_length=1)
    roles: list[Role]
    public_key: str  # raw Ed25519 public key, base64
    # When the reviewer was revoked. To take a role away, revoke the identity and enrol a new one: past decisions
    # are checked against the roles held now.
    revoked: str | None = None
    # The log line that revoked them: any line of theirs below it is refused, whatever time it claims, since a key
    # kept after revocation can write any time it likes. Set exactly when ``revoked`` is: a revocation without it
    # would refuse nothing.
    revoked_after_line: int | None = Field(default=None, ge=1)

    @field_validator("public_key")
    @classmethod
    def _key(cls, value: str) -> str:
        _public(value)
        return value

    @model_validator(mode="after")
    def _revocation(self) -> Reviewer:
        if (self.revoked is None) != (self.revoked_after_line is None):
            raise ValueError("a revoked reviewer needs both revoked and revoked_after_line (the line that revoked them)")
        return self


class Legacy(BaseModel):
    """The decisions recorded before the first reviewer was enrolled: kept, unsigned, and pinned so none can be
    added or changed among them afterwards."""

    lines: int = 0
    sha256: str = hashlib.sha256(b"").hexdigest()


class Registry(BaseModel):
    """Who may decide, as the signed enrolments in the log establish it. ``reviewers.yaml`` is a copy of this,
    checked against the log on every read."""

    engagement: str  # random, bound into every signature so a signed line cannot be replayed into another engagement
    legacy: Legacy = Legacy()
    log: Log = ENGAGEMENT_LOG  # the decision log it authenticates: an engagement's, or an intel pack's
    root: str  # fingerprint of the first reviewer's key, which signed the first enrolment: the root of trust
    reviewers: list[Reviewer] = []
    # An intel pack's legacy acceptances: proposal id to the digest of the change accepted, as the first enrolment
    # found it, so that a legacy acceptance's change cannot be rewritten afterwards.
    legacy_changes: dict[str, str] = {}
    # Which engagement (its manifest's client_id) or intel pack (its pack.yaml name) the first enrolment was made
    # for, signed with it, so that a log moved into another directory is refused there.
    identity: dict[str, str | None] = {}

    def get(self, reviewer_id: str) -> Reviewer | None:
        return next((r for r in self.reviewers if r.id == reviewer_id), None)


def _public(value: str) -> Ed25519PublicKey:
    try:
        return Ed25519PublicKey.from_public_bytes(base64.b64decode(value, validate=True))
    except ValueError as exc:
        raise ValueError(f"not a base64 Ed25519 public key: {exc}") from None


def _encode(key: Ed25519PublicKey) -> str:
    return base64.b64encode(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()


def fingerprint(public_key: str) -> str:
    """A reviewer key's fingerprint, as printed in reports and pinned in a manifest: ``ed25519:<sha256 hex>``."""
    return "ed25519:" + hashlib.sha256(base64.b64decode(public_key, validate=True)).hexdigest()


def read_log(path: Path) -> list[str]:
    """A decision log's lines, split on newlines only: a U+2028 or U+0085 inside a line is text, not a break."""
    if not Path(path).exists():
        return []
    lines = _read_text(Path(path)).split("\n")
    return lines[:-1] if lines[-1] == "" else lines


def head(lines: list[str]) -> dict:
    """A log's head: its length and the hash of its lines, as anchors record it."""
    return {"log_lines": len(lines), "log_sha256": _digest(lines)}


def _digest(lines: list[str]) -> str:
    return hashlib.sha256("".join(line + "\n" for line in lines).encode()).hexdigest()


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _log_for(out: Path) -> Log:
    """Which decision log ``out`` holds: an intel pack's or an engagement's, by the files present."""
    pack = [n for n in _PACK_FILES if (Path(out) / n).exists()]
    engagement = [n for n in _ENGAGEMENT_FILES if (Path(out) / n).exists()]
    if pack and engagement:
        raise ValueError(f"{out} holds both an intel pack ({', '.join(pack)}) and an engagement "
                         f"({', '.join(engagement)}); keep them in separate directories to enrol reviewers")
    return PACK_LOG if pack else ENGAGEMENT_LOG


def _kind(log: str) -> str:
    return "an intel pack" if log == PACK_LOG else "an engagement"


# --- reading and checking a log ---

@dataclass
class Verified:
    """A log that passed every check: the registry its enrolments establish (None where nobody is enrolled), and
    its decision lines as written, each with its line number under ``_line`` (registry events left out)."""

    registry: Registry | None
    entries: list[dict]
    lines: list[str]


def verify(out: Path, log: Log, *, start: bool = False, cache: bool = True) -> Verified:
    """Read ``out``'s log and check it whole. Raises, naming the line, on anything a reviewer did not sign after
    the first enrolment, on lines replayed, moved, removed or cut off, and on a registry, root, engagement or
    anchor that does not match the log. ``start``: the caller is about to make the first enrolment, which a pin
    alone does not refuse. ``cache=False`` leaves ``reviewers.yaml`` unchecked, for the caller rewriting it.

    Readers do not take the lock, so a writer can append to the log between this reading the log and reading its
    anchor or registry copy, and the two then disagree. On any mismatch read once more under the lock, when no
    writer is part way through: a log that was really tampered with fails that read too."""
    try:
        return _verify(out, log, start=start, cache=cache)
    except ValueError:
        if (Path(out) / LOCK).resolve() in _held.__dict__.get("paths", ()):
            raise  # this thread holds the lock already, so nothing was mid-write: the mismatch is real
        with locked(out):
            return _verify(out, log, start=start, cache=cache)


def _verify(out: Path, log: Log, *, start: bool, cache: bool) -> Verified:
    out, path = Path(out), Path(out) / log
    _check_kind(out, log)
    lines = read_log(path)
    parsed, genesis = _parse(path, lines)
    registry = None
    anchors = _anchors(out, log)
    for where, anchor in anchors:  # first: a log cut short or rewritten is named as such
        n = int(anchor.get("log_lines", 0))
        if n > len(lines) or _digest(lines[:n]) != anchor.get("log_sha256"):
            raise ValueError(f"{path}: the first {n} decision line(s), pinned in {where}, have been removed or "
                             "changed since (the log was truncated or rewritten); restore them")
    if genesis is None:
        _refuse_missing(out, log, path, anchors, start)
    else:
        registry = _replay(log, path, lines, parsed, genesis)
        _check_identity(out, log, path, registry)
        _check_pin(out, log, registry)
        for where, anchor in anchors:
            if anchor.get("engagement") != registry.engagement or anchor.get("root") != registry.root:
                raise ValueError(f"{path}: {where} records another registry (root {anchor.get('root')}) than the "
                                 f"log's ({registry.root}); restore the log")
    if cache:
        _check_cache(out, log, registry)
    return Verified(registry, [d for d in parsed if "event" not in d], lines)


def _parse(path: Path | str, lines: list[str]) -> tuple[list[dict], dict | None]:
    """The log's lines as written, each with its number under ``_line``, and its first enrolment (or None)."""
    parsed = []
    for n, line in enumerate(lines, 1):
        if not line:
            continue
        try:
            d = json.loads(line)
        except ValueError:
            d = None
        if not isinstance(d, dict):
            raise ValueError(f"{path}, line {n}, is not valid JSON; correct or remove that line")
        parsed.append({**d, "_line": n})
    genesis = next((d for d in parsed if d.get("event") == "genesis"), None)
    if stray := next((d for d in parsed if "event" in d and (genesis is None or d["_line"] < genesis["_line"])), None):
        raise ValueError(f"{path}, line {stray['_line']}: a reviewer enrolment or release recorded before the first "
                         "enrolment; remove that line")
    return parsed, genesis


def replay(lines: list[str], log: Log, where: str, hashes: list[str] | None = None) -> tuple[Registry, list[dict]]:
    """Check a copy of a log held elsewhere (such as the one an issued report carries), on its own: every line
    after the first enrolment signed by a reviewer enrolled and unrevoked at that point, under a role they hold,
    and chained to the line above. Returns the registry it establishes and its lines as parsed.

    A redacted copy gives some lines by their hash only: those are "" in ``lines``, and ``hashes`` holds every
    line's hash. A line given by its hash is never read, so it enrols, revokes and is checked as nothing: only the
    line after it, if given, is checked against its hash."""
    parsed, genesis = _parse(where, lines)
    if genesis is None:
        raise ValueError(f"{where} holds no reviewer enrolment")
    return _replay(log, where, lines, parsed, genesis, hashes), parsed


def events(lines: list[str]) -> list[int]:
    """The numbers of a log's enrolment and revocation lines (and in a pack's, its releases)."""
    return [d["_line"] for d in _parse("the decision log", lines)[0] if "event" in d]


def line_hashes(hashes: list[str]) -> str:
    """One hash over a log's line hashes, in order: what a redacted copy of the log can be checked against."""
    return _sha("".join(f"{h}\n" for h in hashes))


def _replay(log: Log, path: Path | str, lines: list[str], parsed: list[dict], genesis: dict,
            hashes: list[str] | None = None) -> Registry:
    """The registry the log's signed enrolments establish, checking every line after the first enrolment."""
    n = genesis["_line"]
    if hashes is None:
        hashes = [_sha(line) for line in lines]
        legacy = Legacy(lines=n - 1, sha256=_digest(lines[:n - 1]))
    else:  # a redacted copy gives the lines before the first enrolment by hash: only their number can be checked
        pinned = genesis.get("legacy")
        legacy = Legacy(lines=n - 1, sha256=str(pinned.get("sha256") if isinstance(pinned, dict) else ""))

    def refuse(line: int, problem: str) -> ValueError:
        return ValueError(f"{path}, line {line}: {problem}. Every line after reviewers were enrolled must be "
                          "recorded by an enrolled reviewer with their key; remove that line")

    try:
        first = Reviewer.model_validate(genesis.get("enrol"))
        registry = Registry(engagement=str(genesis.get("engagement")), legacy=legacy, log=log,
                            root=fingerprint(first.public_key), reviewers=[first],
                            legacy_changes=genesis.get("legacy_changes") or {}, identity=genesis.get("identity"))  # type: ignore[arg-type]  # validated
    except ValueError as exc:
        raise refuse(n, f"the first enrolment is malformed ({exc})") from None
    if genesis.get("log") != log or genesis.get("legacy") != legacy.model_dump():
        raise ValueError(f"{path}: the {n - 1} decision line(s) recorded before reviewers were enrolled have been "
                         "changed since the first enrolment pinned them; restore them")
    if genesis.get("reviewer") != first.id or genesis.get("by") != first.name or first.revoked:
        raise refuse(n, "the first enrolment is not signed by the reviewer it enrols")
    if problem := _signature(registry, first, genesis) or _chained(genesis, hashes):
        raise refuse(n, problem)
    latest = str(genesis.get("at", ""))
    for d in parsed:
        if d["_line"] <= n:
            continue
        problem = _problem(registry, d, hashes)
        if problem is None and str(d.get("at", "")) < latest:
            problem = f"dated {d.get('at')}, before the signed line above it ({latest}); times only move forward"
        if problem:
            raise refuse(d["_line"], problem)
        latest = str(d.get("at", ""))
    return registry


def _signature(registry: Registry, reviewer: Reviewer, d: dict) -> str | None:
    fields = {k: v for k, v in d.items() if k != "_line"}
    try:
        _public(reviewer.public_key).verify(base64.b64decode(str(d.get("sig")), validate=True),
                                            payload(fields, registry.engagement))
    except (InvalidSignature, ValueError):
        return f"the signature does not match {reviewer.id}'s key (the line was changed, or signed elsewhere)"
    return None


def _chained(d: dict, hashes: list[str]) -> str | None:
    n = d["_line"]
    if d.get("seq") != n or d.get("prev") != (hashes[n - 2] if n > 1 else _sha("")):
        return ("out of sequence: it is not chained to the line above it (a signed line was replayed, moved or "
                "removed)")
    return None


def _problem(registry: Registry, d: dict, hashes: list[str]) -> str | None:
    """What is wrong with a line after the first enrolment, or None. A valid enrolment or revocation is applied to
    ``registry``, so each line is judged by the reviewers enrolled at that point in the log."""
    if not d.get("reviewer") or not d.get("sig"):
        return "not signed by an enrolled reviewer"
    reviewer = registry.get(d["reviewer"])
    if reviewer is None:
        return f"signed as {d['reviewer']}, who is not enrolled"
    if problem := _signature(registry, reviewer, d):
        return problem
    if reviewer.revoked_after_line is not None and d["_line"] > reviewer.revoked_after_line:
        return f"recorded after {reviewer.id} was revoked (on line {reviewer.revoked_after_line})"
    event = d.get("event")
    if event is None:  # a decision. Every line of a pack's log is a knowledge-base decision.
        role = "knowledge" if registry.log == PACK_LOG else ROLE_FOR.get(d.get("subject_type", ""))
    elif event in ("enrol", "revoke"):
        role = ADMIN[registry.log]
    elif event == "release" and registry.log == PACK_LOG:
        role = "knowledge"
    else:
        return f"{event!r} is not something {_kind(registry.log)}'s log records"
    if d.get("role") != role or role not in reviewer.roles:
        return f"{reviewer.id} does not hold the {role} role this {event or 'decision'} needs"
    if d.get("by") != reviewer.name:
        return f"recorded under the name {d.get('by')!r}, not {reviewer.id}'s enrolled name"
    if problem := _chained(d, hashes):
        return problem
    if event == "enrol":
        try:
            new = Reviewer.model_validate(d.get("enrol"))
        except ValueError as exc:
            return f"the enrolment is malformed ({exc})"
        if new.revoked or set(new.roles) - set(ROLES_IN[registry.log]):
            return f"enrols roles {_kind(registry.log)} does not have, or a revoked reviewer"
        if registry.get(new.id) or any(r.public_key == new.public_key for r in registry.reviewers):
            return f"enrols {new.id} or their key a second time"
        registry.reviewers.append(new)
    elif event == "revoke":
        target = registry.get(str(d.get("revoke")))
        if target is None or target.revoked:
            return f"revokes {d.get('revoke')}, who is not an enrolled, unrevoked reviewer"
        target.revoked, target.revoked_after_line = str(d.get("at")), d["_line"]
    return None


def _pin(out: Path, log: str) -> dict[str, str]:
    """What is pinned for ``out``: ``reviewers: {root: ..., engagement: ...}`` in the engagement's manifest, or in
    an intel pack's ``pack.yaml``."""
    data = _config(out, log)
    pinned = data.get("reviewers")
    if not isinstance(pinned, dict):
        return {}
    return {k: str(pinned[k]) for k in ("root", "engagement") if pinned.get(k)}


def _config(out: Path, log: str) -> dict:
    path = Path(out) / ("manifest.yaml" if log == ENGAGEMENT_LOG else PACK_CONFIG)
    if not path.exists():
        return {}
    try:
        data = yaml.safe_load(_read_text(path)) or {}
    except yaml.YAMLError as exc:
        raise ValueError(f"cannot read {path} ({exc})") from None
    return data if isinstance(data, dict) else {}


def identity(out: Path, log: str) -> dict[str, str | None]:
    """What names the engagement or pack ``out`` is: its manifest's ``client_id``, or its ``pack.yaml`` name."""
    data = _config(out, log)
    key = "client_id" if log == ENGAGEMENT_LOG else "name"
    return {key: None if data.get(key) is None else str(data.get(key))}


def _check_identity(out: Path, log: str, path: Path, registry: Registry) -> None:
    if registry.identity != (here := identity(out, log)):
        raise ValueError(f"{path}: its reviewers were enrolled for {registry.identity}, but {out} is {here}; this log "
                         "belongs to another engagement or pack (it was moved or copied here)")


def _check_pin(out: Path, log: str, registry: Registry) -> None:
    pin, where = _pin(out, log), "manifest.yaml" if log == ENGAGEMENT_LOG else PACK_CONFIG
    if "root" in pin and pin["root"] != registry.root:
        raise ValueError(f"{Path(out) / log}: its reviewers are rooted in key {registry.root}, but the pinned root is "
                         f"{pin['root']}; this is not the registry that was agreed")
    if "engagement" in pin and pin["engagement"] != registry.engagement:
        raise ValueError(f"{Path(out) / log}: its reviewers were enrolled for registry {registry.engagement}, but the "
                         f"pinned one is {pin['engagement']}; this log belongs elsewhere (one lead key can root several)")
    if pin and "engagement" not in pin:
        raise ValueError(f"{Path(out) / where} pins the root but not the registry: one key can root several "
                         f"engagements' logs, so pin both: reviewers: {{root: '{registry.root}', engagement: "
                         f"'{registry.engagement}'}}")


def head_file(out: Path, log: str) -> Path | None:
    """Where the operator keeps a copy of the log's head outside the directory, if anywhere: ``reviewers: {head:
    <path>}`` in the manifest or ``pack.yaml``, relative to ``out`` unless absolute."""
    pinned = _config(out, log).get("reviewers")
    path = pinned.get("head") if isinstance(pinned, dict) else None
    return Path(out) / str(path) if path else None


def embeds_full_log(out: Path) -> bool:
    """Whether an issued report carries the whole decision log, every ruling and its reason (``reviewers:
    {embed_log: full}`` in the manifest), rather than the default: the log with only its enrolments, revocations
    and sign-off line in full, and every other line by its hash."""
    pinned = _config(out, ENGAGEMENT_LOG).get("reviewers")
    return isinstance(pinned, dict) and pinned.get("embed_log") == "full"


def _anchors(out: Path, log: str) -> list[tuple[str, dict]]:
    """Every record of the log's head and registry kept outside the log: the anchor file, the copy in ``run.json``,
    the copies in the assessment history, and the operator's copy (see ``head_file``)."""
    found = []
    sources = [(Path(out) / ANCHOR, None), (Path(out) / "run.json", "reviewers_anchor")]
    sources += [(p, "reviewers_anchor") for p in sorted((Path(out) / "history").glob("*/run.json"))]
    if exported := head_file(out, log):
        sources.append((exported, None))
    for path, key in sources:
        if not path.is_file():
            continue
        try:
            data = json.loads(_read_text(path))
        except ValueError as exc:
            raise ValueError(f"cannot read {path} ({exc}); restore it") from None
        anchor = data if key is None else data.get(key)
        if isinstance(anchor, dict) and anchor.get("engagement"):
            where = path.relative_to(out).as_posix() if path.is_relative_to(out) else str(path)
            found.append((where, anchor))
    return found


def _refuse_missing(out: Path, log: str, path: Path, anchors: list[tuple[str, dict]], start: bool) -> None:
    """With no enrolment in the log: refuse if anything outside it shows reviewers were enrolled here, or are to
    be (a pin), unless this is the first enrolment being made."""
    evidence = [where for where, _ in anchors]
    if (pinned := _pin(out, log).get("root")) and not start:
        evidence.append(f"the pinned root {pinned}")
    if evidence:
        raise ValueError(f"{path} holds no reviewer enrolment, but reviewers were enrolled here ({', '.join(evidence)}): "
                         "the log or its first enrolment was removed or cut short; restore it (without it, decisions "
                         "would be recorded under free-text names again)")


def _check_kind(out: Path, log: str) -> None:
    path = Path(out) / FILE
    try:
        cached = yaml.safe_load(_read_text(path)) if path.exists() else None
    except yaml.YAMLError as exc:
        raise ValueError(f"{path} is not a valid reviewer registry: {exc}") from None
    if isinstance(cached, dict) and cached.get("log", log) != log:
        raise ValueError(f"{path} enrols reviewers for {_kind(cached['log'])}, but {out} is used as {_kind(log)} here")


def _check_cache(out: Path, log: str, registry: Registry | None) -> None:
    """``reviewers.yaml`` must say what the log says. A missing copy is fine: the log is what counts."""
    path = Path(out) / FILE
    if not path.exists():
        return
    try:
        cached = Registry.model_validate(yaml.safe_load(_read_text(path)))
    except (ValueError, yaml.YAMLError) as exc:
        raise ValueError(f"{path} is not a valid reviewer registry: {exc}") from None
    if cached.log != log:
        raise ValueError(f"{path} enrols reviewers for {_kind(cached.log)}, but {out} is used as {_kind(log)} here")
    if registry is None:
        raise ValueError(f"{path} enrols reviewers, but {Path(out) / log} holds no enrolment: the log or its first "
                         "enrolment was removed or cut short; restore it")
    if cached.model_dump() != registry.model_dump():
        raise ValueError(f"{path} does not match the enrolments signed in {Path(out) / log} (it was changed by hand); "
                         "restore it, or remove it to have it rewritten by the next `qsentinel reviewer` command")


def load(out: Path, log: Log | None = None) -> Registry | None:
    """The registry ``out``'s log establishes, after checking the whole log; None where nobody is enrolled. With
    ``log``, the kind of directory it is used as (an engagement's or an intel pack's)."""
    if log is None:
        path = Path(out) / FILE
        cached = yaml.safe_load(_read_text(path)) if path.exists() else None
        log = load_log_kind(out) if isinstance(cached, dict) else _log_for(out)
    return verify(out, log).registry


def _save(out: Path, registry: Registry) -> None:
    text = yaml.safe_dump(registry.model_dump(exclude_none=True), sort_keys=False, allow_unicode=True)
    _replace(Path(out) / FILE, text)


def _read_text(path: Path) -> str:
    """``path``'s text. Windows refuses to open a file while another process is replacing it, as ``_replace``
    does to the registry copy and the anchor; that lasts milliseconds, so retry for a few seconds before giving up.
    Elsewhere the first attempt succeeds."""
    deadline = time.monotonic() + 5
    while True:
        try:
            return path.read_text(encoding="utf-8")
        except PermissionError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.01)


def _replace(path: Path, text: str) -> None:
    """Write ``path`` whole or not at all: a reader never finds it missing or half written."""
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
        # Windows refuses to replace a file another process has open, as an unlocked reader briefly does; it lets go
        # within milliseconds, so retry for a few seconds before giving up. Elsewhere the first attempt succeeds.
        deadline = time.monotonic() + 5
        while True:
            try:
                os.replace(temp, path)
                break
            except PermissionError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.01)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise


def chain(path: Path) -> dict:
    """The ``seq`` and ``prev`` of the next line of the log at ``path``: its line number and the hash of the line
    above it (of nothing, for the first)."""
    lines = read_log(path)
    return {"seq": len(lines) + 1, "prev": _sha(lines[-1] if lines else "")}


def read_anchor(out: Path) -> dict | None:
    """The anchor file's record of the registry and the log's head, or None."""
    path = Path(out) / ANCHOR
    return json.loads(_read_text(path)) if path.exists() else None


_held = threading.local()
_P = ParamSpec("_P")
_R = TypeVar("_R")


@contextmanager
def locked(out: Path) -> Iterator[None]:
    """Hold ``out``'s write lock: one writer at a time, across processes, checks the log, chains the next line to
    its last, appends it and re-pins the head. Two writers chaining to the same last line would otherwise leave a
    log every later read refuses. Reentrant within a thread; the lock goes with the process if it dies."""
    path = (Path(out) / LOCK).resolve()
    held: set[Path] = _held.__dict__.setdefault("paths", set())
    if path in held:
        yield
        return
    with path.open("a+b") as f:
        _acquire(f.fileno(), path)
        held.add(path)
        try:
            yield
        finally:
            held.discard(path)
            _release(f.fileno())


if sys.platform == "win32":
    import msvcrt

    def _acquire(fd: int, path: Path) -> None:
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)  # the first byte, as every writer locks it
                return
            except OSError:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"{path} is held by another qsentinel command; try again") from None
                time.sleep(0.05)

    def _release(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:
    import fcntl

    def _acquire(fd: int, path: Path) -> None:
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return
            except BlockingIOError:
                if time.monotonic() > deadline:
                    raise TimeoutError(f"{path} is held by another qsentinel command; try again") from None
                time.sleep(0.05)

    def _release(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


def exclusive(func: Callable[Concatenate[Path, _P], _R]) -> Callable[Concatenate[Path, _P], _R]:
    """Run ``func(out, ...)`` holding ``out``'s write lock (see ``locked``)."""
    @wraps(func)
    def run(out: Path, *args: _P.args, **kwargs: _P.kwargs) -> _R:
        with locked(out):
            return func(out, *args, **kwargs)
    return run


def _record_anchor(out: Path, registry: Registry) -> None:
    lines = read_log(Path(out) / registry.log)
    anchor = {"engagement": registry.engagement, "root": registry.root, "log_lines": len(lines),
              "log_sha256": _digest(lines)}
    _replace(Path(out) / ANCHOR, json.dumps(anchor, indent=2) + "\n")
    if exported := head_file(out, registry.log):  # the copy those who can write the directory cannot reach
        _replace(exported, json.dumps(anchor, indent=2) + "\n")


def write(out: Path, log: str, registry: Registry | None, fields: dict, signer: Signer | None) -> dict:
    """Append one line to ``out``'s log, which the caller has just verified: chained and signed by ``signer``
    where given, written in ASCII so no character in it can split the line, and then pinned in the anchor."""
    path = Path(out) / log
    fields = dict(fields)
    if signer is not None:
        fields |= chain(path)
        fields["sig"] = signer.sign(fields)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(fields, ensure_ascii=True, separators=(",", ":")) + "\n")
    if registry is not None:
        _record_anchor(out, registry)
    return fields


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


@exclusive
def enrol(out: Path, reviewer_id: str, name: str, roles: list[str], public_key: str,
          signer: Signer | None = None, key: Path | None = None) -> Reviewer:
    """Enrol a reviewer, as a signed line in the log.

    The first enrolment is signed with the new reviewer's own private key (``key``): their key becomes the root
    of trust, and the line pins the decisions recorded so far as legacy. Every later one is signed by an enrolled
    reviewer holding ``signoff`` (in an intel pack, ``knowledge``), given as ``signer``.
    """
    log = load_log_kind(out)
    registry = verify(out, log, start=True).registry
    allowed = ROLES_IN[log]
    if not roles:
        raise ValueError(f"give at least one role ({', '.join(allowed)})")
    if wrong := sorted(set(roles) - set(allowed)):
        raise ValueError(f"{', '.join(wrong)} is not a role in {_kind(log)}; its reviewers hold {', '.join(allowed)}")
    new = Reviewer(id=reviewer_id, name=name, roles=sorted(set(roles), key=list(ROLES).index),  # type: ignore[arg-type]
                   public_key=public_key)
    entry = new.model_dump(exclude_none=True)
    if registry is None:
        if key is None:
            raise ValueError(f"the first reviewer enrolled becomes the root of trust of {out}: give their private key "
                             "(--key) so that the enrolment is signed with it")
        private = _private(key)
        if _encode(private.public_key()) != public_key:
            raise ValueError(f"{key} is not the private key of the public key being enrolled")
        pin = _pin(out, log)
        if "root" in pin and fingerprint(public_key) != pin["root"]:
            raise ValueError(f"the pinned root of {out} is {pin['root']}: the first reviewer enrolled must hold that "
                             f"key, not {fingerprint(public_key)}")
        lines = read_log(Path(out) / log)
        first = Signer(new, private, pin.get("engagement") or secrets.token_hex(16))
        fields = {"event": "genesis", "engagement": first.engagement, "identity": identity(out, log), "log": log,
                  "legacy": Legacy(lines=len(lines), sha256=_digest(lines)).model_dump(), "enrol": entry,
                  "reviewer": new.id, "by": new.name, "at": _now()}
        if log == PACK_LOG:
            from qsentinel.intel.proposals import legacy_changes  # the pack module imports this one
            fields["legacy_changes"] = legacy_changes(Path(out), lines)
        write(out, log, None, fields, first)
    else:
        if signer is None:
            raise ValueError(f"{out} already enrols reviewers: another is enrolled by one holding the "
                             f"{ADMIN[log]} role (--as <id> --key <file>)")
        admin = _admin(registry, signer, log)
        if registry.get(reviewer_id):
            raise ValueError(f"reviewer {reviewer_id} is already enrolled; revoke it and enrol a new id to change it")
        if any(r.public_key == public_key for r in registry.reviewers):
            raise ValueError("that public key is already enrolled: each reviewer needs a key of their own")
        write(out, log, registry, {"event": "enrol", "enrol": entry, "reviewer": admin.reviewer.id,
                                   "role": ADMIN[log], "by": admin.reviewer.name, "at": _now()}, admin)
    _rewrite_cache(out, log)
    return new


@exclusive
def revoke(out: Path, reviewer_id: str, signer: Signer) -> Reviewer:
    """Revoke a reviewer from this point in the log on, as a line signed by one holding ``signoff`` (in an intel
    pack, ``knowledge``). Their earlier decisions stand."""
    log = load_log_kind(out)
    registry = verify(out, log).registry
    target = registry.get(reviewer_id) if registry else None
    if registry is None or target is None:
        raise ValueError(f"no enrolled reviewer {reviewer_id}")
    if target.revoked is None:
        admin = _admin(registry, signer, log)
        write(out, log, registry, {"event": "revoke", "revoke": reviewer_id, "reviewer": admin.reviewer.id,
                                   "role": ADMIN[log], "by": admin.reviewer.name, "at": _now()}, admin)
        _rewrite_cache(out, log)
    current = load(out, log)
    assert current is not None
    return current.get(reviewer_id) or target


def load_log_kind(out: Path) -> Log:
    """The kind of log ``out`` keeps: as its registry copy says, else by the files present."""
    path = Path(out) / FILE
    if path.exists():
        cached = yaml.safe_load(_read_text(path))
        if isinstance(cached, dict) and cached.get("log") in (ENGAGEMENT_LOG, PACK_LOG):
            return cached["log"]
    return _log_for(out)


def _admin(registry: Registry, signer: Signer, log: str) -> Signer:
    if registry.engagement != signer.engagement:
        raise ValueError("the signing key was loaded for another registry's reviewers")
    current = refresh(registry, signer)
    if ADMIN[log] not in current.reviewer.roles:
        raise RoleError(f"{current.reviewer.name} ({current.reviewer.id}) does not hold the {ADMIN[log]} role, which "
                        f"enrolling and revoking reviewers in {_kind(log)} needs")
    return current


def _rewrite_cache(out: Path, log: Log) -> None:
    registry = verify(out, log, cache=False).registry  # the copy is rewritten from the log, just extended
    assert registry is not None
    _save(out, registry)
    _record_anchor(out, registry)  # the first enrolment too: cutting it out alone is then noticed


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


def _private(key_path: Path) -> Ed25519PrivateKey:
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
    return key


def public_key_of(key_path: Path) -> str:
    """The public key, to enrol, of the private key in ``key_path``."""
    return _encode(_private(key_path).public_key())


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
    key = _private(key_path)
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


def verify_signature(public_key: str, fields: dict, engagement: str) -> bool:
    """Whether ``fields["sig"]`` is ``public_key``'s signature over ``fields`` for registry ``engagement``."""
    try:
        _public(public_key).verify(base64.b64decode(str(fields.get("sig")), validate=True), payload(fields, engagement))
    except (InvalidSignature, ValueError):
        return False
    return True


def payload(fields: dict, engagement: str) -> bytes:
    """The bytes a line's signature covers: every field but the signature, and the registry's id."""
    body = {k: v for k, v in fields.items() if k != "sig" and v is not None}
    return json.dumps({"engagement": engagement, "decision": body}, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode()


def describe(out: Path) -> str:
    """One line for `review`: whether this engagement authenticates its reviewers, and its root of trust."""
    registry = load(out)
    if registry is None:
        return "Reviewers: not enrolled; decisions are recorded under the name given with --by"
    active = [f"{r.id} ({', '.join(r.roles)})" for r in registry.reviewers if not r.revoked]
    return f"Reviewers (decisions must be signed, root {registry.root}): {', '.join(active) or 'none active'}"
