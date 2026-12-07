"""Review of the intel analyst's knowledge-base proposals, inside the tool.

An accepted change is written to an overlay in the intel pack (``kb_overlay.yaml``), never to the
packaged knowledge base. The packaged files are a versioned release shared by every client, and
they are read-only inside an installed wheel or binary. The overlay travels with the intel pack,
and an assessment that uses it reports the knowledge-base version with an ``+overlay`` suffix, so
a report shows that locally accepted changes shaped it.

``release`` folds the accepted changes into a new, versioned ``algorithms.yaml`` with a record of
which proposals it includes and who accepted each; installing it is a reviewed edit of the packaged
file. A release lists the proposals it includes, so an overlay that still holds them skips them.
Proposals are also listed by ``qsentinel review --intel <pack>`` and decided by ``qsentinel decide``.

A pack with enrolled reviewers (its own ``reviewers.yaml``, see ``reviewers``) takes decisions and releases only
from a reviewer holding the ``knowledge`` role, each decision signed; a release includes only proposals whose
acceptance is signed so, or was recorded before the first enrolment, and names who accepted each.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path

import yaml

from .. import reviewers
from ..knowledge import Algorithm, KnowledgeBase, kb_text, load_kb

PROPOSALS, DECISIONS, OVERLAY = "kb_proposals.json", "kb_decisions.jsonl", "kb_overlay.yaml"
SETTABLE = {"exposure", "nsa", "note", "broken", "replacement"}


def apply_change(kb: KnowledgeBase, proposal: dict) -> KnowledgeBase:
    """The knowledge base with one proposal's change applied. ValueError if it cannot be applied."""
    change, kind = proposal.get("change"), proposal.get("change_type")
    if not isinstance(change, dict):
        raise ValueError("the proposal has no applicable change; apply it by hand")
    algorithms = list(kb.algorithms)
    if kind == "algorithm_status":
        current, fields = kb.lookup(str(change.get("algorithm", ""))), change.get("set")
        if current is None:
            raise ValueError(f"unknown algorithm {change.get('algorithm')!r}")
        if not isinstance(fields, dict) or not fields or set(fields) - SETTABLE:
            raise ValueError(f"a status change may set only {', '.join(sorted(SETTABLE))}")
        algorithms[algorithms.index(current)] = Algorithm.model_validate(current.model_dump() | fields)
    elif kind == "new_algorithm":
        new = Algorithm.model_validate(change.get("algorithm"))
        if any(kb.lookup(n) for n in [new.name, *new.aliases]):
            raise ValueError(f"{new.name} or one of its aliases is already in the knowledge base")
        algorithms.append(new)
    else:
        raise ValueError(f"{kind} changes are applied by hand")
    return KnowledgeBase(kb.version, algorithms, kb.as_of, kb.nsa_basis, kb.containment, kb.released, kb.recipes)


def with_overlay(kb: KnowledgeBase, directory: Path | None) -> KnowledgeBase:
    """The knowledge base plus changes accepted in this intel pack, under a version that says so."""
    path = Path(directory) / OVERLAY if directory else None
    if path is None or not path.exists():
        return kb
    text = path.read_text(encoding="utf-8")
    pending = [e for e in yaml.safe_load(text)["applied"] if e["id"] not in kb.released]  # a release has the rest
    if not pending:
        return kb
    by_id = {p["id"]: p for p in load(path.parent)}
    for entry in pending:
        if problem := _unverified(by_id.get(entry["id"]), entry):
            raise ValueError(f"{path}: entry {entry['id']} is not an accepted proposal's change ({problem}); "
                             "remove it")
        try:
            kb = apply_change(kb, entry)
        except ValueError as exc:  # e.g. a newer release already made the change
            raise ValueError(f"{path}: accepted proposal {entry['id']} no longer applies ({exc}); remove it") from exc
    version = f"{kb.version}+overlay.{hashlib.sha256(text.encode()).hexdigest()[:8]}"
    return KnowledgeBase(version, kb.algorithms, kb.as_of, kb.nsa_basis, kb.containment, kb.released, kb.recipes)


def merge(directory: Path, found: list[dict]) -> None:
    """Add new proposals to the pack, keeping earlier ones so their decisions still have a subject."""
    path = Path(directory) / PROPOSALS
    old = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    path.write_text(json.dumps(list({p["id"]: p for p in old + found}.values()), indent=2), encoding="utf-8")


_FIELDS = {"id", "accepted", "applied", "by", "reason", "at"}


def _decisions(directory: Path) -> tuple[reviewers.Registry | None, list[dict]]:
    """The pack's registry (None without enrolled reviewers) and its decisions as written, each with its line
    number under ``_line``. Where reviewers are enrolled, raises on any line they did not sign (see reviewers)."""
    verified = reviewers.verify(directory, reviewers.PACK_LOG)
    for d in verified.entries:
        if not d.keys() >= _FIELDS:
            raise ValueError(f"{Path(directory) / DECISIONS}, line {d['_line']}, is not a valid proposal decision; "
                             "correct or remove that line")
    return verified.registry, verified.entries


def load(directory: Path) -> list[dict]:
    """Every proposal with its status: pending, accepted or rejected, and who decided when."""
    path = Path(directory) / PROPOSALS
    registry, decisions = _decisions(directory)
    decided = {d["id"]: d for d in decisions}
    proposals = json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    return [p | _status(decided.get(p["id"]), registry) for p in proposals]


def _status(decision: dict | None, registry: reviewers.Registry | None) -> dict:
    if decision is None:
        return {"status": "pending"}
    status = {"status": "accepted" if decision["accepted"] else "rejected", "decided_by": decision["by"],
              "decided_at": decision["at"], "reason": decision["reason"], "applied": decision["applied"]}
    if registry is not None:  # how the decision is authenticated; the log check has refused anything else
        legacy = decision["_line"] <= registry.legacy.lines
        digest = registry.legacy_changes.get(decision["id"]) if legacy else decision.get("change_sha256")
        status |= {"approval": "legacy" if legacy else "signed", "decided_by_reviewer": decision.get("reviewer"),
                   "change_sha256": digest}
    return status


def legacy_changes(directory: Path, lines: list[str]) -> dict[str, str]:
    """For each applied acceptance among ``lines`` (the decisions recorded before reviewers were enrolled), the
    digest of the change accepted, as the pack's proposals hold it now. The first enrolment signs these, so the
    change behind a legacy acceptance cannot be swapped afterwards, in the proposals and the overlay alike."""
    path = Path(directory) / PROPOSALS
    found = {p["id"]: p for p in json.loads(path.read_text(encoding="utf-8"))} if path.exists() else {}
    digests = {}
    for line in lines:
        d = json.loads(line) if line.strip() else {}
        if isinstance(d, dict) and d.get("accepted") and d.get("applied") and (p := found.get(d.get("id"))):
            digests[str(d["id"])] = change_digest(p.get("change_type"), p.get("change"))
    return digests


def change_digest(change_type: object, change: object) -> str:
    """What a signed acceptance binds: the change itself, so an overlay edited afterwards is not released."""
    text = json.dumps({"change_type": change_type, "change": change}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def _authorise(directory: Path, signer: reviewers.Signer | None,
               action: str) -> tuple[reviewers.Registry | None, reviewers.Signer | None]:
    """The pack's registry, after checking the whole log, and ``signer`` as the registry stands now, after
    checking they may record ``action`` (proposal or release) in it."""
    registry = reviewers.load(directory, reviewers.PACK_LOG)
    if registry is not None and signer is None:
        raise ValueError("this intel pack authenticates its reviewers: act as an enrolled reviewer "
                         "(--as <id> --key <file>), not with --by")
    if signer is not None:
        if registry is None or registry.engagement != signer.engagement:
            raise ValueError("the signing key was loaded for another intel pack's or engagement's reviewers")
        signer = reviewers.refresh(registry, signer)
        signer.require(action)
    return registry, signer


@reviewers.exclusive
def decide(directory: Path, proposal_id: str, accept: bool, by: str, reason: str = "",
           signer: reviewers.Signer | None = None) -> dict:
    """Record a person's decision; an accepted change is checked, then added to the overlay.

    A decision is final: changing a decided proposal would leave the overlay and the record of
    who decided out of step, so a changed mind needs a new proposal or a knowledge-base release.
    Where the pack enrols reviewers, only ``signer`` (holding ``knowledge``) may decide, under their enrolled
    name, and the line is signed over the decision and the change it accepts.
    """
    registry, signer = _authorise(directory, signer, "proposal")
    if signer is not None:
        by = signer.reviewer.name
    proposal = next((p for p in load(directory) if p["id"] == proposal_id), None)
    if proposal is None:
        raise ValueError(f"no knowledge-base proposal {proposal_id} in {directory}")
    if proposal["status"] != "pending":
        raise ValueError(f"proposal {proposal_id} was already {proposal['status']} by {proposal['decided_by']}")
    if not by.strip():
        raise ValueError("a decision needs the name of the person making it")
    at = datetime.now(UTC).isoformat(timespec="seconds")
    applied = accept and proposal.get("change") is not None
    if applied:
        directory = Path(directory)
        apply_change(with_overlay(load_kb(), directory), proposal)  # refuse before recording anything
        path = directory / OVERLAY
        overlay = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {"applied": []}
        overlay["applied"].append({
            "id": proposal_id, "item_url": proposal["item_url"], "change_type": proposal["change_type"],
            "change": proposal["change"], "by": by, "at": at, "base_kb_version": load_kb().version,
        })
        path.write_text(yaml.safe_dump(overlay, sort_keys=False), encoding="utf-8")
    decision = {"id": proposal_id, "accepted": accept, "applied": applied, "by": by, "reason": reason, "at": at}
    if signer is not None:
        decision |= {"change_sha256": change_digest(proposal.get("change_type"), proposal.get("change")),
                     "reviewer": signer.reviewer.id, "role": "knowledge"}
    return reviewers.write(directory, reviewers.PACK_LOG, registry, decision, signer)


def find(directory: Path, proposal_id: str) -> dict | None:
    """One proposal with its status, or None."""
    return next((p for p in load(directory) if p["id"] == proposal_id), None)


RELEASE_NOTES = "kb_release.json"
# ASCII digits only (\d would take any script's digits), and no leading zeros, so each version has one spelling.
_VERSION = re.compile(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*", re.ASCII)


@reviewers.exclusive
def release(directory: Path, version: str, dest: Path, by: str, signer: reviewers.Signer | None = None,
            force: bool = False) -> dict:
    """Fold the pack's accepted changes into a new knowledge-base release in ``dest``.

    Writes ``algorithms.yaml`` (the packaged file with each changed algorithm rewritten, new ones appended, the
    new version and the proposals it includes; comments elsewhere are kept) and ``kb_release.json`` (what changed,
    from which item, accepted by whom). The written file is read back and must equal the packaged knowledge base
    plus the overlay, or nothing is written. Returns the release notes.

    Where the pack enrols reviewers, only ``signer`` (holding ``knowledge``) may release, and every included
    proposal's acceptance must be pinned as legacy or signed by a reviewer holding ``knowledge``, for the change
    the overlay holds; the notes name that approver.
    """
    directory, base = Path(directory), load_kb()
    registry, signer = _authorise(directory, signer, "release")
    if signer is not None:
        by = signer.reviewer.name
    if not by.strip():
        raise ValueError("a release needs the name of the person making it")
    if not _VERSION.fullmatch(version):
        raise ValueError(f"version {version!r} must be dotted numbers (digits 0-9, no leading zeros), such as 2026.12.7")
    if _order(version) <= _order(base.version):
        raise ValueError(f"version {version} must come after the packaged knowledge base's {base.version}")
    _check_dest(Path(dest), force)
    path = directory / OVERLAY
    entries = yaml.safe_load(path.read_text(encoding="utf-8"))["applied"] if path.exists() else []
    entries = [e for e in entries if e["id"] not in base.released]
    if not entries:
        raise ValueError(f"{directory} holds no accepted change that the packaged knowledge base does not already include")
    by_id = {p["id"]: p for p in load(directory)}  # with reviewers enrolled, refuses a log with an unsigned line
    for e in entries:  # with_overlay refuses these too; said here in a release's terms
        if problem := _unverified(by_id.get(e["id"]), e):
            raise ValueError(f"proposal {e['id']} cannot be released: {problem}. Nothing was written")
    target = with_overlay(base, directory)  # refuses an overlay that no longer applies
    released = [*base.released, *(e["id"] for e in entries)]
    text = _rewrite(kb_text(), base, target, version, released)
    candidate = load_kb(text)
    dump = lambda kb: [a.model_dump() for a in kb.algorithms]  # noqa: E731
    if dump(candidate) != dump(target) or candidate.version != version or candidate.released != released:
        raise ValueError("the rewritten algorithms.yaml does not read back as the accepted changes; edit it by hand")
    changes = []
    for e in entries:
        change = {"id": e["id"], "change_type": e["change_type"], "detail": by_id.get(e["id"], {}).get("detail", ""),
                  "item_url": e["item_url"], "accepted_by": e["by"], "accepted_at": e["at"]}
        if registry is not None:  # the approver as the verified decision records them, not as the overlay says
            p = by_id[e["id"]]
            change |= {"accepted_by": p["decided_by"], "accepted_at": p["decided_at"],
                       "accepted_by_reviewer": p["decided_by_reviewer"], "approval": p["approval"]}
        changes.append(change)
    notes = {
        "version": version, "base_version": base.version, "released_by": by,
        "released_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "changes": changes,
        "pending_not_included": sum(p["status"] == "pending" for p in by_id.values()),
    }
    if signer is not None:
        notes["released_by_reviewer"] = signer.reviewer.id
    dest = Path(dest)
    algorithms = text.encode("utf-8")  # LF on every platform, like the packaged file
    if signer is not None and registry is not None:  # the release itself goes on record, signed, in the pack's log
        line = reviewers.write(directory, reviewers.PACK_LOG, registry, {
            "event": "release", "version": version, "algorithms_sha256": hashlib.sha256(algorithms).hexdigest(),
            "notes_sha256": _notes_digest(notes), "reviewer": signer.reviewer.id, "role": "knowledge",
            "by": signer.reviewer.name, "at": notes["released_at"], "pack": registry.engagement,
            "root": registry.root}, signer)  # the pack and root signed too, so neither can be edited
        notes["signed"] = {"pack": registry.engagement, "root": registry.root, "reviewer": signer.reviewer.id,
                           "public_key": signer.reviewer.public_key,
                           "fingerprint": reviewers.fingerprint(signer.reviewer.public_key), "line": line}
    dest.mkdir(parents=True, exist_ok=True)
    _write(dest / "algorithms.yaml", algorithms)
    _write(dest / RELEASE_NOTES, (json.dumps(notes, indent=2) + "\n").encode("utf-8"))
    return notes


def _check_dest(dest: Path, force: bool) -> None:
    """Refuse a release destination inside the installed package's knowledge directory (a release is installed
    by a reviewed change, not written over the running one), a file there that is a symbolic link (it would be
    followed elsewhere), or an existing file unless ``force``."""
    package = Path(str(resources.files("qsentinel.knowledge"))).resolve()
    if dest.resolve() == package or package in dest.resolve().parents:
        raise ValueError(f"{dest} is the installed knowledge base's own directory: write the release elsewhere and "
                         "install it in a reviewed change")
    for name in ("algorithms.yaml", RELEASE_NOTES):
        if (dest / name).is_symlink():
            raise ValueError(f"{dest / name} is a symbolic link: remove it or choose another directory")
        if (dest / name).exists() and not force:
            raise ValueError(f"{dest / name} already exists: pass --force to overwrite it")


def _write(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` without following a symbolic link put there since it was checked."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _notes_digest(notes: dict) -> str:
    """What a signed release binds of its notes: all of them but the signature block."""
    text = json.dumps({k: v for k, v in notes.items() if k != "signed"}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def read_release(dest: Path, pack: Path | None = None) -> dict:
    """A release's notes, after checking its signature where it carries one: the signed line must name this
    version, this ``algorithms.yaml`` and these notes, and verify under the key it gives. Given the intel
    ``pack`` it came from, the line must also be in that pack's (checked) log, signed by a reviewer enrolled
    there with that key, and the pack id and root it names must be that pack's; and a pack that enrols reviewers
    accepts no unsigned release. Without ``pack``, the root it names is only as the release states it."""
    dest = Path(dest)
    notes = json.loads((dest / RELEASE_NOTES).read_text(encoding="utf-8"))
    signed = notes.get("signed")
    verified = reviewers.verify(pack, reviewers.PACK_LOG) if pack is not None else None
    if signed is None:
        if verified is not None and verified.registry is not None:
            raise ValueError(f"{dest / RELEASE_NOTES} is not signed, but {pack} enrols reviewers: its releases are")
        return notes
    where = dest / RELEASE_NOTES
    try:
        line = dict(signed["line"])
        public, engagement = str(signed["public_key"]), str(signed["pack"])
    except (KeyError, TypeError, ValueError):
        raise ValueError(f"{where}: its signature block is malformed") from None
    algorithms = hashlib.sha256((dest / "algorithms.yaml").read_bytes()).hexdigest()
    problem = (
        "it does not sign a release" if line.get("event") != "release" else
        f"it signs version {line.get('version')}, not {notes.get('version')}" if line.get("version") != notes.get("version") else
        "algorithms.yaml has changed since it was signed" if line.get("algorithms_sha256") != algorithms else
        f"{RELEASE_NOTES} has changed since it was signed" if line.get("notes_sha256") != _notes_digest(notes) else
        "the key's fingerprint is not the one given" if reviewers.fingerprint(public) != signed.get("fingerprint") else
        "it was signed by another reviewer than it names" if line.get("reviewer") != signed.get("reviewer") else
        "the pack or root it names is not the one signed" if (line.get("pack"), line.get("root")) != (
            engagement, signed.get("root")) else None)
    if problem is None and not reviewers.verify_signature(public, line, engagement):
        problem = "the signature does not match the key it gives"
    if problem is None and verified is not None:
        verified_log, enrolled = Path(pack or "") / DECISIONS, verified.registry
        reviewer = enrolled.get(str(line.get("reviewer"))) if enrolled else None
        if enrolled is None or enrolled.engagement != engagement:
            problem = f"it was signed for another pack than {pack}"
        elif enrolled.root != signed.get("root"):
            problem = f"it names root {signed.get('root')}, but {pack} is rooted in {enrolled.root}"
        elif reviewer is None or reviewer.public_key != public:
            problem = f"it is not signed with a key enrolled in {pack}"
        elif not any(json.loads(raw) == line for raw in verified.lines if raw.strip().startswith("{")):
            problem = f"its line is not in {verified_log}"
    if problem:
        raise ValueError(f"{where}: the release signature does not hold ({problem})")
    return notes


def _order(version: str) -> list[int]:
    """A dotted version as numbers to compare, trailing zeros dropped: 2026.12.6.0 is 2026.12.6."""
    numbers = [int(n) for n in version.split(".")]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return numbers


def _unverified(proposal: dict | None, entry: dict) -> str | None:
    """Why an overlay entry has no accepted decision behind it, or None: it must be one of the pack's proposals,
    accepted and applied, for exactly the change the overlay holds. Where the pack enrols reviewers the log itself
    has already been checked (every decision legacy-pinned or signed by an enrolled, unrevoked ``knowledge``
    reviewer), and an acceptance must be for this change: a signed one as its line says, a legacy one as the first
    enrolment recorded it."""
    if proposal is None:
        return f"it is not among the pack's proposals ({PROPOSALS})"
    if proposal["status"] != "accepted" or not proposal["applied"]:
        return f"its recorded decision is not an applied acceptance (it is {proposal['status']})"
    if (entry.get("change_type"), entry.get("change")) != (proposal.get("change_type"), proposal.get("change")):
        return f"the change in {OVERLAY} is not the proposal that was accepted"
    if "approval" in proposal and \
            proposal.get("change_sha256") != change_digest(entry.get("change_type"), entry.get("change")):
        if proposal["approval"] == "signed":
            return f"the change in {OVERLAY} is not the one {proposal['decided_by_reviewer']} signed for"
        return (f"the change in {OVERLAY} and {PROPOSALS} is not the one accepted before reviewers were enrolled, "
                "as the first enrolment recorded it")
    return None


def _rewrite(text: str, base: KnowledgeBase, target: KnowledgeBase, version: str, released: list[str]) -> str:
    """``text`` with the version and released list set and each algorithm that differs from ``base`` rewritten."""
    text = re.sub(r'^version: .*$', f'version: "{version}"', text, count=1, flags=re.MULTILINE)
    line = f"released_proposals: [{', '.join(json.dumps(i) for i in released)}]  # knowledge-base proposals folded in by `qsentinel intel release`"
    if re.search(r"^released_proposals:", text, flags=re.MULTILINE):
        text = re.sub(r"^released_proposals:.*$", line, text, count=1, flags=re.MULTILINE)
    else:
        text = re.sub(r'^(version: .*)$', lambda m: f"{m.group(1)}\n{line}", text, count=1, flags=re.MULTILINE)
    lines = text.split("\n")
    for algorithm in target.algorithms:
        old = base.lookup(algorithm.name)
        if old is not None and old.name == algorithm.name and old == algorithm:
            continue
        block = _entry(algorithm)
        if old is None:  # new: appended to the algorithms list
            end = _section_end(lines, next(i for i, x in enumerate(lines) if x.startswith("algorithms:")))
            lines[end:end] = block
            continue
        start = next(i for i, x in enumerate(lines) if re.fullmatch(rf"  - name: [\"']?{re.escape(old.name)}[\"']?\s*", x))
        end = start + 1
        while end < len(lines) and not (lines[end].startswith(("  - ", "  #")) or (lines[end] and lines[end][0] != " ")):
            end += 1
        while end > start + 1 and not lines[end - 1].strip():
            end -= 1
        lines[start:end] = block
    return "\n".join(lines)


def _entry(algorithm: Algorithm) -> list[str]:
    dumped = yaml.safe_dump([algorithm.model_dump(mode="json", exclude_defaults=True)], sort_keys=False,
                            allow_unicode=True, width=110)
    return [f"  {x}" for x in dumped.rstrip("\n").split("\n")]


def _section_end(lines: list[str], header: int) -> int:
    """The index after the last line of the top-level section starting at ``header``: blank lines and comments
    at the left margin just before the next section (such as the one introducing ``recipes``) belong to that one."""
    end = header + 1
    while end < len(lines) and not (lines[end] and lines[end][0] not in " #"):
        end += 1
    while end > header + 1 and (not lines[end - 1].strip() or lines[end - 1].startswith("#")):
        end -= 1
    return end
