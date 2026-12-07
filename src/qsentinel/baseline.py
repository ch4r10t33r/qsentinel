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

The file holds no absolute path, line or source text (evidence is the rule and matched API name, as everywhere),
so it can be committed and shared.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .collectors import guess_location_kind
from .collectors.source_code import match_key
from .models import Coverage, CryptoAsset, LocationKind, Occurrence
from .report.sarif import _FILE_LINE

FORMAT = 1
Key = tuple[str, str, str]  # finding id, place, evidence


def _place(o: Occurrence) -> str:
    """The file, relative to the target and in POSIX form, for a place in a file; otherwise the location as it is
    (a host and port). Never the target itself: it is an absolute path on the machine that ran the scan."""
    if (o.location_kind or guess_location_kind(o.target)) is LocationKind.FILE \
            and (match := _FILE_LINE.fullmatch(o.location)):
        return match["path"].replace("\\", "/")
    return o.location


def _key(asset_id: str, o: Occurrence, place: str | None = None) -> Key:
    return asset_id, _place(o) if place is None else place, match_key(o.evidence)


def keys(assets: list[CryptoAsset]) -> Counter[Key]:
    return Counter(_key(a.id, o) for a in assets for o in a.occurrences)


def write(path: Path, assets: list[CryptoAsset]) -> int:
    """Write the baseline of ``assets``; returns how many places it records."""
    counted = keys(assets)
    entries = [{"id": i, "place": p, "evidence": e, "count": n} for (i, p, e), n in sorted(counted.items())]
    try:
        path.write_text(json.dumps({"qsentinel_baseline": FORMAT, "places": entries}, indent=2) + "\n",
                        encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"cannot write the baseline {path}: {exc}") from exc
    return sum(counted.values())


def read(path: Path) -> Counter[Key]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read the baseline {path}: {exc}") from exc
    if not isinstance(data, dict) or data.get("qsentinel_baseline") != FORMAT or not isinstance(data.get("places"), list):
        raise ValueError(f"{path} is not a qsentinel baseline (format {FORMAT}): write one with --write-baseline")
    out: Counter[Key] = Counter()
    for e in data["places"]:
        try:
            out[(str(e["id"]), str(e["place"]), str(e["evidence"]))] += int(e["count"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"{path}: malformed baseline entry {e!r}") from exc
    return out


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
