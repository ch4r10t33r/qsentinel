"""Keeps every assessment, so change between them can be shown.

``assess`` overwrites ``inventory.json`` and ``run.json``. Each assessment is also copied to
``history/<run id>/`` with the ``coverage.json`` it was made from; an assessment identical to the
previous one is not kept twice. Changes are computed on the stable finding ids, so a finding keeps its
identity across re-scans.
"""

from __future__ import annotations

import json
import re
import shutil
import warnings
from collections import Counter
from pathlib import Path

from .collectors.source_code import NOT_FOR_SECURITY, match_key
from .engine.scoring import SCORING_VERSION, accepted, dismissed
from .models import Coverage, CryptoAsset, FindingKind

HISTORY = "history"
REQUIRED = ("inventory.json", "run.json")
FILES = (*REQUIRED, "coverage.json")  # snapshots from before coverage was kept lack the last
RUN_ID = re.compile(r"^\d{8}T\d{6}Z(-\d{3})?$")
DESCRIBED, DECLARED = "marked as describing cryptography", "declared not used for security"


def marked_counts(reasons: list[str]) -> str:
    """How many of the "marked" changes (their reasons) a marker covers, and how many usedforsecurity=False
    declares: two different claims, so they are counted apart."""
    declared = sum(r.startswith(DECLARED) for r in reasons)
    return f"{len(reasons) - declared} {DESCRIBED}" + (f", {declared} {DECLARED}" if declared else "")


def suppressed_counts(suppressed: list[str | None]) -> str:
    """The same, for the reasons on a scan's suppressed matches."""
    return marked_counts([DECLARED if why == NOT_FOR_SECURITY else DESCRIBED for why in suppressed])


def _run_id(generated: str) -> str:
    """2026-12-05T10:15:00+00:00 -> 20261205T101500Z: sorts in time order and is safe as a directory name."""
    if not generated.endswith("+00:00"):
        raise ValueError(f"run time {generated} is not UTC; history names would not sort in time order")
    return generated.replace("+00:00", "Z").replace("-", "").replace(":", "")


def _comparable(run: dict) -> dict:
    # The baseline is derived from history, so leaving it out keeps a re-run of unchanged evidence identical; the
    # report's digest changes with its generation time.
    return {k: v for k, v in run.items() if k not in ("generated", "baseline", "report_sha256")}


def scoring_version(run: dict) -> int:
    """The readiness scoring version a run.json was computed under; runs from before it was recorded were 1."""
    return int(run.get("scoring_version", 1))


def incomparable_note(before: dict, after: dict) -> str:
    """What to say when two runs' readiness scores were computed differently, so their difference means nothing;
    empty when they were computed the same way."""
    if scoring_version(before) == scoring_version(after):
        return ""
    return (f"Readiness scores are not comparable across these assessments: the earlier was computed under "
            f"scoring version {scoring_version(before)}, the later under {scoring_version(after)} (the current "
            f"version is {SCORING_VERSION}). Since version 2, findings with no quantum risk (resistant, "
            "post-quantum) are counted apart and no longer raise readiness; see docs/CALIBRATION.md.")


def runs(out: Path) -> list[Path]:
    """Snapshots, oldest first. Anything else under history/ is ignored, an incomplete snapshot with a warning."""
    root = Path(out) / HISTORY
    if not root.exists():
        return []
    found = []
    for p in sorted(root.iterdir()):
        if not (p.is_dir() and RUN_ID.match(p.name)):
            continue
        if missing := [n for n in REQUIRED if not (p / n).is_file()]:
            warnings.warn(f"skipping {p}: incomplete snapshot, no {', '.join(missing)}", stacklevel=2)
            continue
        found.append(p)
    return found


def _read(snapshot_dir: Path, name: str):
    try:
        return json.loads((snapshot_dir / name).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read {snapshot_dir / name} ({exc}); repair or remove {snapshot_dir}") from exc


def _same(snapshot_dir: Path, run: dict, inventory: str, coverage: str) -> bool:
    if not (snapshot_dir / "coverage.json").is_file():
        return False
    return (_read(snapshot_dir, "inventory.json") == json.loads(inventory)
            and _read(snapshot_dir, "coverage.json") == json.loads(coverage)
            and _comparable(_read(snapshot_dir, "run.json")) == _comparable(run))


def baseline(out: Path, run: dict, inventory: str, coverage: str) -> Path | None:
    """The assessment to report change against: the latest one that differs from this one.

    Re-assessing unchanged evidence therefore reproduces the earlier report, change section included.
    """
    found = runs(out)
    if found and _same(found[-1], run, inventory, coverage):
        found = found[:-1]
    return found[-1] if found else None


def snapshot(out: Path) -> Path | None:
    """Copy the current assessment into history. Returns None when it matches the latest snapshot."""
    out = Path(out)
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    found = runs(out)
    if found and _same(found[-1], run, (out / "inventory.json").read_text(encoding="utf-8"), (out / "coverage.json").read_text(encoding="utf-8")):
        return None
    base = _run_id(run["generated"])
    dest, n = out / HISTORY / base, 1
    while dest.exists():  # two assessments in the same second
        n += 1
        dest = out / HISTORY / f"{base}-{n:03d}"  # zero-padded so names sort in time order
    # Built aside and renamed into place, so an interrupted copy never looks like a snapshot.
    for stale in (out / HISTORY).glob(".partial-*"):  # left by an interrupted run
        shutil.rmtree(stale, ignore_errors=True)
    partial = out / HISTORY / f".partial-{dest.name}"
    partial.mkdir(parents=True)
    for name in FILES:
        shutil.copy(out / name, partial / name)
    partial.rename(dest)
    return dest


def load(snapshot_dir: Path) -> tuple[dict, list[CryptoAsset], list[Coverage] | None]:
    """Run record, findings and coverage; coverage is None for snapshots taken before it was kept."""
    try:
        assets = [CryptoAsset(**a) for a in _read(snapshot_dir, "inventory.json")]
        coverage = ([Coverage(**c) for c in _read(snapshot_dir, "coverage.json")]
                    if (snapshot_dir / "coverage.json").is_file() else None)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{snapshot_dir} is not a readable snapshot ({exc}); repair or remove it") from exc
    return _read(snapshot_dir, "run.json"), assets, coverage


def resolve(out: Path, name: str | None, offset: int) -> Path:
    """A snapshot by name, or by position from the newest (offset -1 is the newest)."""
    found = runs(out)
    if name:
        match = [p for p in found if p.name == name]
        if not match:
            raise ValueError(f"no assessment {name} in {Path(out) / HISTORY}; have: {', '.join(p.name for p in found)}")
        return match[0]
    if len(found) < -offset:
        raise ValueError(f"{out} has {len(found)} recorded assessment(s); a comparison needs two")
    return found[offset]


def _live(assets: list[CryptoAsset]) -> dict[str, CryptoAsset]:
    """Findings that count: shipped code, not dismissed by a person, not accepted as a risk, and rated (TLS set
    up in code is listed to confirm at run time, not a finding that can be new, resolved or re-rated)."""
    return {a.id: a for a in assets if not a.non_production and not dismissed(a) and not accepted(a)
            and a.kind is not FindingKind.RUNTIME}


def _identity(a: CryptoAsset) -> tuple:
    """What a finding is, apart from whether it is in shipped code (which changes its id)."""
    package = f"{a.package.ecosystem}:{a.package.name}@{a.package.version}" if a.package else None
    return a.system, a.algorithm, a.usage, a.key_bits, a.protocol, package


def _unscanned(a: CryptoAsset, coverage: list[Coverage]) -> str | None:
    """Why the later assessment cannot vouch for the finding being gone, or None if it scanned all of it cleanly.

    Every target it was seen on, and every collector that found it, must have re-run cleanly: one
    collector alone may not see what another did. Targets are matched exactly, as the manifest names them.
    """
    targets = sorted({o.target for o in a.occurrences})
    if not targets:
        return "target not scanned: unknown target"
    mine = [c for c in coverage if c.system == a.system and c.collector in a.discovery_methods and c.target in targets]
    if gaps := [t for t in targets if not (found := [c for c in mine if c.target == t]) or not all(c.ok for c in found)]:
        return f"target not scanned: {', '.join(gaps)}"
    if idle := [m for m in a.discovery_methods if not any(c.ok for c in mine if c.collector == m)]:
        return f"{', '.join(idle)} did not re-run cleanly"
    return None


def _test_files(assets: list[CryptoAsset]) -> dict[tuple, set[tuple[str, str]]]:
    """Test-code findings by identity, with the (target, file) pairs they were seen in."""
    found: dict[tuple, set[tuple[str, str]]] = {}
    for a in assets:
        if a.non_production:
            found.setdefault(_identity(a), set()).update(
                (o.target, _file(o.location)) for o in a.occurrences)
    return found


def _file(location: str) -> str:
    """src/app.py:12 (certificate key) -> src/app.py"""
    return re.sub(r":\d+(?: .*)?$", "", location)


def changes(before: list[CryptoAsset], after: list[CryptoAsset],
            coverage: list[Coverage] | None, before_coverage: list[Coverage] | None = None) -> dict[str, list[dict]]:
    """New, resolved, accepted, marked, not re-examined and re-rated findings between two assessments.

    ``coverage`` is the later assessment's, ``before_coverage`` the earlier one's. A finding that is gone
    counts as resolved only if the later assessment scanned every target it was seen on: a failed scan is
    not a fix. With no coverage recorded, nothing that is gone can be called resolved. A finding that is
    gone because a ``qsentinel: describes-crypto`` marker now covers where it was seen is "marked", not
    resolved: someone asserted it describes cryptography, and the change says so with their reason. A
    covering marker is not counted only when the marked matches with the same evidence in that file are
    exactly as in the earlier assessment and none is where the finding was, so deleting a real call beside an
    example that was already marked is resolved (see ``marked_reason``). Without the earlier coverage (a
    snapshot from before it was kept), any covering marker counts: such a fix then shows as marked, which
    understates progress but hides nothing. One a person
    accepted as a risk is "accepted": it is still there, so it is never called resolved. One whose acceptance
    was withdrawn or lapsed is "re-opened", not new: it was there all along. So is one a person had
    rejected as a false positive whose rejection was withdrawn or lapsed. One that was accepted and is
    now gone is judged like any other gone finding, so a fix made while it was accepted shows as resolved.
    """
    old, new = _live(before), _live(after)
    dismissed_now = {a.id for a in after if dismissed(a)}
    accepted_now = {a.id: a for a in after if accepted(a)}
    accepted_before = {a.id: a for a in before if accepted(a) and not a.non_production}
    rejected_before = {a.id for a in before if dismissed(a) and not a.non_production}
    present = {a.id for a in after}
    tests_before, tests_after = _test_files(before), _test_files(after)

    def moved(a: CryptoAsset) -> bool:
        """Test code now has it in a file on one of its targets where it was not before."""
        targets = {o.target for o in a.occurrences}
        fresh = tests_after.get(_identity(a), set()) - tests_before.get(_identity(a), set())
        return any(t in targets for t, _ in fresh)

    def row(a: CryptoAsset, **extra) -> dict:
        return {"id": a.id, "system": a.system, "algorithm": a.algorithm, "usage": a.usage.value,
                "priority": a.priority.value, "exposure": a.exposure.value,
                "location": next(iter(a.locations), ""), **extra}

    # Matched by file and by what matched (rule and token), not by line: adding a -begin or -file marker
    # adds a line above the code, which moves it. Tokens are compared as recorded now (see match_key), so
    # an earlier snapshot's longer tokens still match.
    def covered(cov: list[Coverage] | None) -> dict[tuple, Counter[str]]:
        """(system, target, file, evidence) -> how many marked matches there are for each marker reason."""
        found: dict[tuple, Counter[str]] = {}
        for c in cov or []:
            for o in c.suppressed:
                key = (c.system, o.target, _file(o.location), match_key(o.evidence))
                found.setdefault(key, Counter())[o.suppressed or ""] += 1
        return found

    now, earlier = covered(coverage), covered(before_coverage)
    here = {(c.system, o.target, o.location, match_key(o.evidence)): o.suppressed
            for c in coverage or [] for o in c.suppressed}

    def marked_reason(a: CryptoAsset) -> str | None:
        """The reason of the marker that took a gone finding away, or None if no marker did.

        A marker took it away when one now covers the very place it was seen, or when the marked matches with
        its evidence in that file differ in any way from before (another reason, more or fewer of one). Only if
        they are exactly as before, none where the finding was, did the marker play no part: a marked example
        already there did not take the finding away, so deleting the real call beside it is a fix. The
        ambiguous cases read as marked, which may understate a fix but never calls a marked call resolved.
        """
        for o in a.occurrences:
            for evidence in map(match_key, o.evidence.split("; ")):
                key = (a.system, o.target, _file(o.location), evidence)
                if key not in now:
                    continue
                if reason := here.get((a.system, o.target, o.location, evidence)):
                    return reason
                if before_coverage is None or now[key] != earlier.get(key):
                    grew = [r for r in now[key] if now[key][r] > earlier.get(key, Counter())[r]]
                    return (grew or list(now[key]))[0] or None
        return None

    resolved, unexamined, marked, accepted_ = [], [], [], []
    gone = (old.keys() - new.keys()) | (accepted_before.keys() - present)
    for fid in sorted(gone | (accepted_before.keys() & dismissed_now)):
        a = old.get(fid) or accepted_before[fid]
        if fid in dismissed_now:
            resolved.append(row(a, reason="dismissed by a reviewer"))
        elif fid in accepted_now:
            accepted_.append(row(accepted_now[fid], reason=f"risk accepted ({accepted_now[fid].review_note})"))
        # Coverage first: a finding whose targets were not scanned is resolved by no route.
        elif coverage is None:
            unexamined.append(row(a, reason="not re-examined (coverage of the later assessment not recorded)"))
        elif gap := _unscanned(a, coverage):
            unexamined.append(row(a, reason=f"not re-examined ({gap})"))
        elif why := marked_reason(a):
            marked.append(row(a, reason=f"{DECLARED} (usedforsecurity=False)" if why == NOT_FOR_SECURITY
                              else f"{DESCRIBED} ({why})"))
        elif moved(a):
            resolved.append(row(a, reason="moved to test or example code"))
        else:
            resolved.append(row(a, reason="no longer observed"))

    changed = []
    for fid in sorted(old.keys() & new.keys()):
        a, b = old[fid], new[fid]
        shifts = [f"{field} {getattr(a, field).value} -> {getattr(b, field).value}"
                  for field in ("priority", "exposure") if getattr(a, field) != getattr(b, field)]
        if shifts:
            changed.append(row(b, change="; ".join(shifts)))
    return {
        "new": [row(new[i]) for i in sorted(new.keys() - old.keys() - accepted_before.keys() - rejected_before)],
        "resolved": resolved,
        "accepted": accepted_,
        "reopened": [row(new[i], reason=f"{'accepted' if i in accepted_before else 'rejected as a false positive'} "
                         f"before; now {new[i].review.value.replace('_', ' ')}"
                         + (f" ({new[i].review_note})" if new[i].review_note else ""))
                     for i in sorted(new.keys() & (accepted_before.keys() | rejected_before))],
        "marked": marked,
        "unexamined": unexamined,
        "changed": changed,
    }


def _pair(out: Path, frm: str | None, to: str | None) -> tuple[Path, Path]:
    to_dir = resolve(out, to, -1)
    from_dir = resolve(out, frm, -2) if frm or to is None else _before(out, to_dir)
    found = runs(out)
    if found.index(from_dir) >= found.index(to_dir):
        raise ValueError(f"--from {from_dir.name} must be an earlier assessment than --to {to_dir.name}")
    return from_dir, to_dir


def compare(out: Path, frm: str | None = None, to: str | None = None) -> tuple[str, str, dict[str, list[dict]]]:
    """Changes between two recorded assessments: by default the previous and the latest."""
    from_dir, to_dir = _pair(out, frm, to)
    _, after, coverage = load(to_dir)
    _, before, before_coverage = load(from_dir)
    return from_dir.name, to_dir.name, changes(before, after, coverage, before_coverage)


def readiness_note(out: Path, frm: str | None = None, to: str | None = None) -> str:
    """``incomparable_note`` for the two assessments ``compare`` would compare."""
    from_dir, to_dir = _pair(out, frm, to)
    return incomparable_note(_read(from_dir, "run.json"), _read(to_dir, "run.json"))


def _before(out: Path, snapshot_dir: Path) -> Path:
    found = runs(out)
    i = found.index(snapshot_dir)
    if i == 0:
        raise ValueError(f"{snapshot_dir.name} is the first recorded assessment; nothing precedes it")
    return found[i - 1]
