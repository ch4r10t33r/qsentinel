"""Keeps every assessment, so change between them can be shown.

``assess`` overwrites ``inventory.json`` and ``run.json``. Each assessment is also copied to
``history/<run id>/``; an assessment identical to the previous one is not kept twice. Changes are
computed on the stable finding ids, so a finding keeps its identity across re-scans.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from .engine.scoring import dismissed
from .models import CryptoAsset

HISTORY = "history"
FILES = ("inventory.json", "run.json")


def _run_id(generated: str) -> str:
    """2026-12-05T10:15:00+00:00 -> 20261205T101500Z: sorts in time order and is safe as a directory name."""
    return generated.replace("+00:00", "Z").replace("-", "").replace(":", "")


def _comparable(run: dict) -> dict:
    return {k: v for k, v in run.items() if k != "generated"}


def runs(out: Path) -> list[Path]:
    """Snapshots, oldest first."""
    root = Path(out) / HISTORY
    return sorted(p for p in root.iterdir() if p.is_dir()) if root.exists() else []


def _same(snapshot_dir: Path, run: dict, inventory: str) -> bool:
    return ((snapshot_dir / "inventory.json").read_text() == inventory
            and _comparable(json.loads((snapshot_dir / "run.json").read_text())) == _comparable(run))


def baseline(out: Path, run: dict, inventory: str) -> Path | None:
    """The assessment to report change against: the latest one that differs from this one.

    Re-assessing unchanged evidence therefore reproduces the earlier report, change section included.
    """
    found = runs(out)
    if found and _same(found[-1], run, inventory):
        found = found[:-1]
    return found[-1] if found else None


def snapshot(out: Path) -> Path | None:
    """Copy the current assessment into history. Returns None when it matches the latest snapshot."""
    out = Path(out)
    run = json.loads((out / "run.json").read_text())
    found = runs(out)
    if found and _same(found[-1], run, (out / "inventory.json").read_text()):
        return None
    base = _run_id(run["generated"])
    dest, n = out / HISTORY / base, 1
    while dest.exists():  # two assessments in the same second
        n += 1
        dest = out / HISTORY / f"{base}-{n:03d}"  # zero-padded so names sort in time order
    dest.mkdir(parents=True)
    for name in FILES:
        shutil.copy(out / name, dest / name)
    return dest


def load(snapshot_dir: Path) -> tuple[dict, list[CryptoAsset]]:
    run = json.loads((snapshot_dir / "run.json").read_text())
    assets = [CryptoAsset(**a) for a in json.loads((snapshot_dir / "inventory.json").read_text())]
    return run, assets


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
    """Findings that count: shipped code, not dismissed by a person."""
    return {a.id: a for a in assets if not a.non_production and not dismissed(a)}


def changes(before: list[CryptoAsset], after: list[CryptoAsset]) -> dict[str, list[dict]]:
    """New, resolved and re-rated findings between two assessments."""
    old, new = _live(before), _live(after)
    dismissed_now = {a.id for a in after if dismissed(a)}

    def row(a: CryptoAsset, **extra) -> dict:
        return {"id": a.id, "system": a.system, "algorithm": a.algorithm, "usage": a.usage.value,
                "priority": a.priority.value, "exposure": a.exposure.value, "location": a.locations[0], **extra}

    changed = []
    for fid in sorted(old.keys() & new.keys()):
        a, b = old[fid], new[fid]
        moved = [f"{field} {getattr(a, field).value} -> {getattr(b, field).value}"
                 for field in ("priority", "exposure") if getattr(a, field) != getattr(b, field)]
        if moved:
            changed.append(row(b, change="; ".join(moved)))
    return {
        "new": [row(new[i]) for i in sorted(new.keys() - old.keys())],
        "resolved": [row(old[i], reason="dismissed by a reviewer" if i in dismissed_now else "no longer observed")
                     for i in sorted(old.keys() - new.keys())],
        "changed": changed,
    }


def compare(out: Path, frm: str | None = None, to: str | None = None) -> tuple[str, str, dict[str, list[dict]]]:
    """Changes between two recorded assessments: by default the previous and the latest."""
    to_dir = resolve(out, to, -1)
    from_dir = resolve(out, frm, -2) if frm or to is None else _before(out, to_dir)
    return from_dir.name, to_dir.name, changes(load(from_dir)[1], load(to_dir)[1])


def _before(out: Path, snapshot_dir: Path) -> Path:
    found = runs(out)
    i = found.index(snapshot_dir)
    if i == 0:
        raise ValueError(f"{snapshot_dir.name} is the first recorded assessment; nothing precedes it")
    return found[i - 1]
