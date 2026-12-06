"""Check an issued report on its own (issue #69): what a client runs with only the report and the root of trust
the assessor gave them.

A signed sign-off appends a "Sign-off signature" section to the report: the signed sign-off line, the signer's
public key, the registry's root and id, and the whole decision log up to that line. The log is replayed here as
the engagement replays it, so the report shows that its signer was enrolled with ``signoff`` under that root,
by enrolments each signed in turn back to the root's own, and not revoked before signing; and that the report is
the one they signed.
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
from ..review import SIGNATURE, report_body

_BLOCK = re.compile(r"```json\n(.*?)\n```", re.DOTALL)


@dataclass
class Verified:
    """An issued report whose signature holds."""

    signer: str  # the reviewer id
    name: str
    signed_at: str
    root: str
    engagement: str
    head: dict  # the decision log's length and hash at sign-off
    lines: list[str]  # the decision log up to and including the sign-off line


def verify_report(path: Path, root: str, engagement: str | None = None, previous: Path | None = None) -> Verified:
    """Check the report at ``path`` was signed off by a reviewer enrolled with ``signoff`` under ``root`` (and,
    given, registry ``engagement``), and is unchanged since. Given the ``previous`` report issued for the same
    engagement, also check this one's decision log extends that one's: nothing recorded by then was removed.
    Raises ValueError saying what does not hold."""
    text = Path(path).read_text(encoding="utf-8")
    checked = _verify(text, root, engagement, str(path))
    if previous is not None:
        older = _verify(Path(previous).read_text(encoding="utf-8"), root, engagement, str(previous))
        if older.engagement != checked.engagement:
            raise ValueError(f"{previous} was issued for registry {older.engagement}, not {checked.engagement}")
        if checked.lines[:len(older.lines)] != older.lines:
            raise ValueError(f"the decision log in {path} does not start with the {len(older.lines)} line(s) "
                             f"{previous} was issued on: lines recorded by then were removed or changed (rolled back)")
    return checked


def _verify(text: str, root: str, engagement: str | None, where: str) -> Verified:
    if SIGNATURE not in text:
        raise ValueError(f"{where} carries no sign-off signature: it is a draft, was signed off without enrolled "
                         "reviewers, or the section was removed")
    match = _BLOCK.search(text.split(SIGNATURE, 1)[1])
    try:
        block = json.loads(match.group(1)) if match else {}
        line, public = dict(block["line"]), str(block["public_key"])
        log = zlib.decompress(base64.b64decode(block["log"], validate=True)).decode("utf-8")
    except (ValueError, KeyError, TypeError, binascii.Error, zlib.error):
        raise ValueError(f"{where}: its sign-off signature section is malformed") from None
    lines = log.split("\n")[:-1] if log.endswith("\n") else log.split("\n")
    registry, parsed = reviewers.replay(lines, reviewers.ENGAGEMENT_LOG, f"{where} (its decision log)")
    if registry.root != root:
        raise ValueError(f"{where} was signed under root of trust {registry.root}, not {root}")
    if engagement is not None and registry.engagement != engagement:
        raise ValueError(f"{where} was signed for registry {registry.engagement}, not {engagement}")
    if (block.get("root"), block.get("engagement")) != (registry.root, registry.engagement):
        raise ValueError(f"{where}: the root or registry its signature section names is not its decision log's")
    last = {k: v for k, v in parsed[-1].items() if k != "_line"} if parsed else {}
    if line != last or line.get("subject_type") != "report" or line.get("approved") is not True:
        raise ValueError(f"{where}: its sign-off line is not the last line of the decision log it carries")
    signer = registry.get(str(line.get("reviewer")))
    if signer is None or signer.public_key != public:  # replay checked the line under the enrolled key
        raise ValueError(f"{where}: the public key it gives is not the one {line.get('reviewer')} was enrolled with")
    if reviewers.fingerprint(public) != block.get("fingerprint"):
        raise ValueError(f"{where}: the fingerprint it gives is not its public key's")
    if hashlib.sha256(report_body(text).encode()).hexdigest() != line.get("subject_id"):
        raise ValueError(f"{where} has changed since it was signed off: its text is not the text the sign-off signs")
    if block.get("head") != reviewers.head(lines):
        raise ValueError(f"{where}: the log head its signature section names is not the log it carries")
    return Verified(signer.id, signer.name, str(line.get("at")), registry.root, registry.engagement,
                    reviewers.head(lines), lines)
