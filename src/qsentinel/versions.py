"""Version comparison for dependency and runtime pins. Numeric parts only: 1.10 is after 1.9."""

from __future__ import annotations

import re


def _key(version: str | None) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version or "")[:4])


def at_least(version: str | None, minimum: str) -> bool | None:
    """Whether ``version`` is ``minimum`` or later. None when the version is not known."""
    if not version or not re.search(r"\d", version):
        return None
    have, need = _key(version), _key(minimum)
    width = max(len(have), len(need))
    return have + (0,) * (width - len(have)) >= need + (0,) * (width - len(need))
