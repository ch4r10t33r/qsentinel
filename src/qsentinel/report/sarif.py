"""SARIF 2.1.0 export, so code scanning (``github/codeql-action/upload-sarif``) shows findings on the lines they
were seen.

One result per finding and place it was seen in a file, at its line. Only findings that carry risk are written: a
post-quantum or resistant algorithm is inventory, not an alert. A finding a person dismissed as a false positive is
left out, as it is from the ``--fail-on`` gate; an agent's false-positive verdict is advice, so such a finding stays
open. A risk a person accepted stays in, marked with a SARIF suppression that carries their reason, so it is
listed apart from open alerts rather than lost.

Only files under the checkout (the current directory) are written, as paths relative to it. A place with no file and
line (a network endpoint, a cloud key) or a file elsewhere is left out: code scanning cannot show it, and an absolute
path would publish the layout of the machine that ran the scan. ``to_sarif`` counts what it leaves out; the report
and the CBOM still list it.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from urllib.parse import quote

from .. import __version__
from ..collectors import guess_location_kind
from ..engine.scoring import accepted, dismissed
from ..models import Coverage, CryptoAsset, LocationKind, Priority
from .cbom import location_root

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
LEVEL = {Priority.CRITICAL: "error", Priority.HIGH: "error", Priority.MEDIUM: "warning", Priority.LOW: "note"}
# file:line, optionally followed by " (what was seen)". The path may itself hold spaces and colons.
_FILE_LINE = re.compile(r"(?P<path>.+?):(?P<line>\d+)(?: \(.*\))?")


def rule_id(a: CryptoAsset) -> str:
    """One rule per kind of finding and algorithm: qsentinel/exposure/RSA, qsentinel/defect/MD5."""
    return f"qsentinel/{a.kind.value}/{re.sub(r'[^A-Za-z0-9._-]+', '-', a.algorithm).strip('-') or 'unknown'}"


def _uri(root: str, path: str, base: Path) -> str | None:
    """The file relative to ``base`` (the checkout), with forward slashes and percent-encoded, or None if it is
    not under it. A target written with backslashes is a Windows path: on any other host it names nothing here."""
    if "\\" in root and os.name != "nt":
        return None
    try:
        relative = Path(root, path).resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return None
    return quote(relative, safe="/")


def _places(a: CryptoAsset, files: dict[str, bool], base: Path) -> tuple[list[tuple[str, str, int]], int]:
    """(uri, path, line) for every place the finding was seen in a file under ``base``, and how many places
    it was seen that are not."""
    placed, unplaced = [], 0
    for o in a.occurrences:
        match = _FILE_LINE.fullmatch(o.location)
        if match is None or (o.location_kind or guess_location_kind(o.target)) is not LocationKind.FILE or (uri := _uri(location_root(o.target, files.get(o.target)), match["path"], base)) is None:
            unplaced += 1
        else:
            placed.append((uri, match["path"], int(match["line"])))
    return placed, unplaced


def to_sarif(assets: list[CryptoAsset], base: Path, coverage: list[Coverage] | None = None) -> tuple[dict, int]:
    """The SARIF log, and how many places findings carrying risk were seen that it leaves out (no file and line,
    or a file outside ``base``). ``coverage`` says which targets are files, whose locations sit beside them."""
    files = {c.target: c.target_is_file for c in coverage or [] if c.target_is_file is not None}
    rules: dict[str, dict] = {}
    results, unplaced = [], 0
    for a in sorted(assets, key=lambda a: (list(Priority).index(a.priority), -a.risk_score, a.id)):
        if a.risk_score <= 0 or dismissed(a):
            continue
        places, missed = _places(a, files, base)
        unplaced += missed
        if not places:
            continue
        rid = rule_id(a)
        if rid not in rules:
            rules[rid] = {
                "id": rid,
                "name": rid.split("/", 1)[1].replace("/", "-"),
                "shortDescription": {"text": f"{a.algorithm} ({a.kind.value})"},
                "fullDescription": {"text": f"Use of {a.algorithm}, rated as a {a.kind.value} by qsentinel's "
                                            "post-quantum readiness assessment."},
                "properties": {"tags": ["security", "cryptography", "post-quantum"]},
            }
        text = f"{a.algorithm} ({a.usage.value}) in {a.system}: {a.priority.value} priority, risk {a.risk_score:g}."
        if detail := a.recommendation or a.attacker_gain:
            text += f" {detail}"
        for uri, path, line in places:
            result: dict = {
                "ruleId": rid,
                "ruleIndex": list(rules).index(rid),
                "level": LEVEL[a.priority],
                "message": {"text": text},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": max(line, 1)},
                }}],
                # The finding's id ties alerts to the inventory and to reviewers' rulings across runs; the file
                # and line tell apart the places one finding was seen.
                "partialFingerprints": {"qsentinelFinding/v1": f"{a.id}:{path}:{line}"},
                "properties": {"finding_id": a.id, "priority": a.priority.value, "risk_score": a.risk_score,
                               "system": a.system, "non_production": a.non_production},
            }
            if accepted(a):
                result["suppressions"] = [{"kind": "external", "status": "accepted",
                                           "justification": f"Risk accepted by {a.decided_by}: {a.review_note}"}]
            results.append(result)
    log = {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "qsentinel", "version": __version__, "semanticVersion": __version__,
                                "rules": list(rules.values())}},
            "results": results,
        }],
    }
    return log, unplaced
