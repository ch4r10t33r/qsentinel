"""A baseline: the findings a project already has, so a pull-request check reports and gates only what is new.

``--write-baseline FILE`` (on ``run`` or ``assess``) records every place each finding is seen; ``--baseline FILE``
then reports, gates and writes to SARIF only the places that are not in it. Commit the file, or produce it from
the base branch in CI.

A place is matched on the finding's id, the file it is in (relative to its target) and what matched there, never
on its line: code added above a finding moves it without making it new. Finding ids are already stable across
runs (rulings key on them). A file renamed by the change under ``--diff`` is matched under its old name too.

Places are counted, not just named: a second RSA key generation in a file that had one is new even though an
identical one was there before. When a file holds more matching places than the baseline recorded, the later
ones in the file are the ones reported: which of two identical calls is the new one cannot be told without lines.

The file holds no absolute path, line, file or host name, or matched text (places and what matched are kept as
digests), so it can be committed, and a scan of the repository does not read it as cryptography. Under
``--diff`` a baseline in the checkout is read as of the merge base, so a PR cannot add its own findings to it.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from . import __version__
from .changed import at_merge_base, nfc
from .collectors import guess_location_kind
from .collectors.source_code import match_key
from .models import Coverage, CryptoAsset, LocationKind, Occurrence
from .report.sarif import _FILE_LINE

FORMAT = 1
MAX_COUNT = 1_000_000  # more places for one key than any repository holds: a hand-edited or corrupt file
Key = tuple[str, str, str]  # finding id, place digest, evidence digest


def _digest(text: str) -> str:
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()[:32]


def _place(o: Occurrence) -> str:
    """The file, relative to the target, in POSIX form and NFC, for a place in a file; otherwise the location (a
    host, a domain a log named). Never the target itself: it is an absolute path on the scanning machine."""
    if (o.location_kind or guess_location_kind(o.target)) is LocationKind.FILE \
            and (match := _FILE_LINE.fullmatch(o.location)):
        return nfc(match["path"].replace("\\", "/"))
    return o.location


def _key(asset_id: str, o: Occurrence, place: str | None = None) -> Key:
    # The place and what matched are kept only as digests. In clear, a file named certs/rsa-2048.pem or the API
    # rsa.generate_private_key would make the committed baseline itself read as cryptography to the next scan,
    # and a client's host names do not belong in a repository. Comparing needs neither in clear.
    return (asset_id, _digest("place:" + (_place(o) if place is None else place)),
            _digest("evidence:" + match_key(o.evidence)))


def keys(assets: list[CryptoAsset]) -> Counter[Key]:
    return Counter(_key(a.id, o) for a in assets for o in a.occurrences)


@dataclass
class Baseline:
    places: Counter[Key]
    qsentinel_version: str
    kb_version: str
    source: str  # where it was read from, for the output

    def version_note(self, kb_version: str) -> str | None:
        """Why everything may look new: finding ids derive from the knowledge base's algorithm names."""
        differ = [f"{what} {mine} (baseline: {theirs})" for what, mine, theirs in (
            ("qsentinel", __version__, self.qsentinel_version), ("knowledge base", kb_version, self.kb_version))
            if mine != theirs]
        return ("baseline written by another version, " + ", ".join(differ) + ": a finding whose id changed "
                "reads as new; rewrite the baseline if many do") if differ else None


def write(path: Path, assets: list[CryptoAsset], kb_version: str) -> int:
    """Write the baseline of ``assets``; returns how many places it records."""
    counted = keys(assets)
    entries = [{"id": i, "place": p, "evidence": e, "count": n} for (i, p, e), n in sorted(counted.items())]
    try:
        path.write_text(json.dumps({"qsentinel_baseline": FORMAT, "qsentinel_version": __version__,
                                    "kb_version": kb_version, "places": entries}, indent=2) + "\n",
                        encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot write the baseline {path}: {exc}") from exc
    return sum(counted.values())


def load(path: Path, diff_base: str | None = None) -> Baseline:
    """Read a baseline. With ``diff_base`` (a ``--diff`` scan) a baseline in the checkout is read as it was at
    the merge base: the change under review must not be able to add its own findings to it."""
    text, source = (None, "from disk") if diff_base is None else at_merge_base(path, diff_base)
    try:
        data = json.loads(path.read_text(encoding="utf-8") if text is None else text)
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read the baseline {path}: {exc}") from exc
    # type(...) is int: True and 1.0 compare equal to 1 but are no format number anyone wrote.
    if not isinstance(data, dict) or type(data.get("qsentinel_baseline")) is not int \
            or data["qsentinel_baseline"] != FORMAT or not isinstance(data.get("places"), list):
        raise ValueError(f"{path} is not a qsentinel baseline (format {FORMAT}): write one with --write-baseline")
    out: Counter[Key] = Counter()
    for e in data["places"]:
        if not (isinstance(e, dict) and all(type(e.get(k)) is str for k in ("id", "place", "evidence"))
                and type(e.get("count")) is int and 1 <= e["count"] <= MAX_COUNT):
            raise ValueError(f"{path}: malformed baseline entry {e!r} (id, place and evidence are strings; count "
                             f"is a whole number from 1 to {MAX_COUNT})")
        out[(e["id"], e["place"], e["evidence"])] += e["count"]
    return Baseline(out, str(data.get("qsentinel_version", "unknown")), str(data.get("kb_version", "unknown")),
                    source)


def new_findings(assets: list[CryptoAsset], baseline: Counter[Key],
                 coverage: list[Coverage]) -> tuple[list[CryptoAsset], int]:
    """The findings with places not in ``baseline``, each holding only those places, and how many places the
    baseline matched. A finding with no recorded place is new: it cannot be shown to be in the baseline."""
    renamed: dict[str, dict[str, str]] = {}
    for c in coverage:
        renamed.setdefault(c.target, {}).update(c.renamed)
    left = Counter(baseline)
    out, matched = [], 0
    for a in assets:
        if not a.occurrences:
            out.append(a)
            continue
        fresh = []
        for o in a.occurrences:  # in file and line order: the earlier places take the baseline's count first
            place = _place(o)
            for key in (_key(a.id, o, place), _key(a.id, o, renamed.get(o.target, {}).get(place, place))):
                if left[key] > 0:
                    left[key] -= 1
                    matched += 1
                    break
            else:
                fresh.append(o)
        if fresh:
            where = {o.location for o in fresh}
            out.append(a.model_copy(update={"occurrences": fresh,
                                            "locations": [loc for loc in a.locations if loc in where]}))
    return out, matched
