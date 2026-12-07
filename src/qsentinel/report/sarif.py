"""SARIF 2.1.0 export, so code scanning (``github/codeql-action/upload-sarif``) shows findings on the lines they
were seen.

One result per finding and file it was seen in, at its line. Only findings that carry risk are written: a
post-quantum or resistant algorithm is inventory, not an alert. A finding seen only on the network or in a cloud
account has no file to point at, and code scanning needs one, so it is left out and counted (see ``to_sarif``);
the report and the CBOM still list it. A risk a person accepted stays in, marked with a SARIF suppression that
carries their reason, so it is listed apart from open alerts rather than lost.
"""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from urllib.parse import quote

from .. import __version__
from ..collectors import guess_location_kind
from ..engine.scoring import accepted
from ..models import CryptoAsset, LocationKind, Priority
from .cbom import location_root

SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
LEVEL = {Priority.CRITICAL: "error", Priority.HIGH: "error", Priority.MEDIUM: "warning", Priority.LOW: "note"}


def rule_id(a: CryptoAsset) -> str:
    """One rule per kind of finding and algorithm: qsentinel/exposure/RSA, qsentinel/defect/MD5."""
    return f"qsentinel/{a.kind.value}/{re.sub(r'[^A-Za-z0-9._-]+', '-', a.algorithm).strip('-') or 'unknown'}"


def _uri(root: str, path: str, base: Path) -> str:
    """The file as code scanning resolves it, always with forward slashes: relative to ``base`` (the checkout)
    when it is inside it, else an absolute file URI, else (a relative target) as it is. A target is read in its
    own form, as ``location_root`` writes it: a Windows path assessed elsewhere keeps its drive and backslashes
    apart from the host's paths, so it is never mistaken for a file under the checkout."""
    if "\\" not in root or os.name == "nt":  # a path this host can resolve
        try:
            return Path(root, path).resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            pass
    pure = PureWindowsPath(root, path) if "\\" in root or os.name == "nt" else PurePosixPath(root, path)
    if not pure.is_absolute():
        return pure.as_posix()
    posix = pure.as_posix()  # C:/work/repo/a.py or /work/repo/a.py
    return "file://" + ("" if posix.startswith("/") else "/") + quote(posix, safe="/:")


def _files(a: CryptoAsset) -> list[tuple[str, str, int]]:
    """(target, path, line) for every place the finding was seen in a file."""
    out = []
    for o in a.occurrences:
        if (o.location_kind or guess_location_kind(o.target)) is not LocationKind.FILE:
            continue
        path, _, line = o.location.partition(" ")[0].rpartition(":")
        if path and line.isdigit():
            out.append((o.target, path, int(line)))
    return out


def to_sarif(assets: list[CryptoAsset], base: Path, files: dict[str, bool] | None = None) -> tuple[dict, int]:
    """The SARIF log, and how many findings carrying risk it leaves out for want of a file location.
    ``files`` maps a target to whether it is a file (``Coverage.target_is_file``), as for the CBOM."""
    files = files or {}
    rules: dict[str, dict] = {}
    results, unplaced = [], 0
    for a in sorted(assets, key=lambda a: (list(Priority).index(a.priority), -a.risk_score, a.id)):
        if a.risk_score <= 0:
            continue
        places = _files(a)
        if not places:
            unplaced += 1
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
        for target, path, line in places:
            result: dict = {
                "ruleId": rid,
                "ruleIndex": list(rules).index(rid),
                "level": LEVEL[a.priority],
                "message": {"text": text},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _uri(location_root(target, files.get(target)), path, base)},
                    "region": {"startLine": max(line, 1)},
                }}],
                # The finding's id ties alerts to the inventory and to reviewers' rulings across runs.
                "partialFingerprints": {"qsentinelFinding/v1": f"{a.id}:{path}"},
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
