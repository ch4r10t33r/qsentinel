"""Check an issued report on its own (issue #69): what a client runs with only the report and the root of trust
the assessor gave them.

A signed sign-off appends a "Sign-off signature" section to the report: the signed sign-off line, the signer's
public key, the registry's root and id, and the decision log up to that line. By default the log is redacted:
its enrolments and revocations and the sign-off line in full, every other line by its hash. The full lines are
replayed as the engagement replays them, so the report shows that its signer was enrolled with ``signoff`` under
that root, by enrolments each signed in turn back to the root's own, and not revoked before signing; and that the
report is the one they signed.

A line given by its hash is never read: whatever it was, it enrols and revokes no one here. So that one cannot be
hidden that way, the sign-off line, signed, names the log it follows: its length, the hash over its line hashes,
and which of its lines are enrolments and revocations. Every one of those must be given in full, and nothing else
but the sign-off. What the signature cannot rule out is the signer's own lie: a key kept after its revocation can
sign a sign-off that names the revocation as a ruling, so the report verifies on its own, as one cut off above
the revocation would with the whole log. ``--previous`` with a report issued after the revocation catches both.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import zlib
from dataclasses import dataclass
from pathlib import Path

from .. import reviewers
from ..review import REDACTED, SIGNATURE, report_body

_BLOCK = re.compile(r"```json\n(.*?)\n```", re.DOTALL)
_HASHED = re.compile(re.escape(REDACTED) + "[0-9a-f]{64}")


@dataclass
class Verified:
    """An issued report whose signature holds."""

    signer: str  # the reviewer id
    name: str
    signed_at: str
    root: str
    engagement: str
    head: dict  # the decision log's length and hash at sign-off, as the report shows them
    form: str  # "redacted" or "full": what the report carries of the log
    entries: list[str | None]  # the decision log up to and including the sign-off line; None where given by hash
    hashes: list[str]  # every line's hash


def verify_report(path: Path, root: str, engagement: str | None = None, previous: Path | None = None) -> Verified:
    """Check the report at ``path`` was signed off by a reviewer enrolled with ``signoff`` under ``root`` (and,
    given, registry ``engagement``), and is unchanged since. Given the ``previous`` report issued for the same
    engagement, also check this one's decision log extends that one's: nothing recorded by then was removed, and
    no enrolment or revocation that one carries is given here by its hash only.
    Raises ValueError saying what does not hold."""
    text = Path(path).read_text(encoding="utf-8")
    checked = _verify(text, root, engagement, str(path))
    if previous is not None:
        older = _verify(Path(previous).read_text(encoding="utf-8"), root, engagement, str(previous))
        if older.engagement != checked.engagement:
            raise ValueError(f"{previous} was issued for registry {older.engagement}, not {checked.engagement}")
        if checked.hashes[:len(older.hashes)] != older.hashes:
            raise ValueError(f"the decision log in {path} does not start with the {len(older.hashes)} line(s) "
                             f"{previous} was issued on: lines recorded by then were removed or changed (rolled back)")
        for n in reviewers.events([x or "" for x in older.entries]):
            if checked.entries[n - 1] is None:
                raise ValueError(f"{path} gives line {n} of its decision log by its hash only, but {previous} shows it "
                                 "is an enrolment or revocation: it was hidden from the replay (the sign-off is forged)")
    return checked


def _verify(text: str, root: str, engagement: str | None, where: str) -> Verified:
    if SIGNATURE not in text:
        raise ValueError(f"{where} carries no sign-off signature: it is a draft, was signed off without enrolled "
                         "reviewers, or the section was removed")
    match = _BLOCK.search(text.split(SIGNATURE, 1)[1])
    try:
        block = json.loads(match.group(1)) if match else {}
        line, public, form = dict(block["line"]), str(block["public_key"]), block["log_form"]
        log = zlib.decompress(base64.b64decode(block["log"], validate=True)).decode("utf-8")
        if form not in ("redacted", "full"):
            raise ValueError
    except (ValueError, KeyError, TypeError, binascii.Error, zlib.error):
        raise ValueError(f"{where}: its sign-off signature section is malformed") from None
    raw = log.split("\n")[:-1] if log.endswith("\n") else log.split("\n")
    hashed = [form == "redacted" and _HASHED.fullmatch(x) is not None for x in raw]
    entries = [None if h else x for x, h in zip(raw, hashed, strict=True)]
    hashes = [x.removeprefix(REDACTED) if h else hashlib.sha256(x.encode()).hexdigest()
              for x, h in zip(raw, hashed, strict=True)]
    lines = [x or "" for x in entries]
    registry, parsed = reviewers.replay(lines, reviewers.ENGAGEMENT_LOG, f"{where} (its decision log)", hashes)
    if registry.root != root:
        raise ValueError(f"{where} was signed under root of trust {registry.root}, not {root}")
    if engagement is not None and registry.engagement != engagement:
        raise ValueError(f"{where} was signed for registry {registry.engagement}, not {engagement}")
    if (block.get("root"), block.get("engagement")) != (registry.root, registry.engagement):
        raise ValueError(f"{where}: the root or registry its signature section names is not its decision log's")
    last = {k: v for k, v in parsed[-1].items() if k != "_line"} if parsed else {}
    if line != last or line.get("subject_type") != "report" or line.get("approved") is not True:
        raise ValueError(f"{where}: its sign-off line is not the last line of the decision log it carries")
    _check_commitment(where, line, form, entries, hashes)
    signer = registry.get(str(line.get("reviewer")))
    if signer is None or signer.public_key != public:  # replay checked the line under the enrolled key
        raise ValueError(f"{where}: the public key it gives is not the one {line.get('reviewer')} was enrolled with")
    if reviewers.fingerprint(public) != block.get("fingerprint"):
        raise ValueError(f"{where}: the fingerprint it gives is not its public key's")
    if hashlib.sha256(report_body(text).encode()).hexdigest() != line.get("subject_id"):
        raise ValueError(f"{where} has changed since it was signed off: its text is not the text the sign-off signs")
    head = reviewers.head(lines) if form == "full" else {"log_lines": len(hashes), "last_line_sha256": hashes[-1]}
    if block.get("head") != head:
        raise ValueError(f"{where}: the log head its signature section names is not the log it carries")
    return Verified(signer.id, signer.name, str(line.get("at")), registry.root, registry.engagement, head, form,
                    entries, hashes)


def _check_commitment(where: str, line: dict, form: str, entries: list[str | None], hashes: list[str]) -> None:
    """The log carried must be the one the (signed) sign-off line names, with every enrolment and revocation in it
    given in full: one given by its hash would be skipped by the replay, so a revocation could be hidden that way."""
    anchor = line.get("anchor")
    anchor = anchor if isinstance(anchor, dict) else {}
    above = len(entries) - 1
    if anchor.get("line_hashes") != reviewers.line_hashes(hashes[:-1]):  # which counts them too
        raise ValueError(f"{where}: the decision log it carries is not the {anchor.get('log_lines')} line(s) its "
                         "sign-off line was signed over (a line was changed, added or removed)")
    named = anchor.get("events")
    if not isinstance(named, list) or not all(isinstance(n, int) and 1 <= n <= above for n in named):
        raise ValueError(f"{where}: its sign-off line does not name the log's enrolments and revocations")
    if hidden := [n for n in named if entries[n - 1] is None]:
        raise ValueError(f"{where} gives line(s) {', '.join(map(str, hidden))} of its decision log by hash only, "
                         "but the sign-off line names them as enrolments or revocations: they were hidden from the "
                         "replay")
    shown = {n for n, x in enumerate(entries[:-1], 1) if x is not None}
    actual = set(reviewers.events([x or "" for x in entries[:-1]]))
    if set(named) != actual or (form == "redacted" and shown != actual):
        raise ValueError(f"{where}: the lines its decision log gives as enrolments and revocations are not the ones "
                         "its sign-off line names")
