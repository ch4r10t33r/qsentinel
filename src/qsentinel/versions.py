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


def at_least_on_line(version: str | None, floors: list[str]) -> bool | None:
    """Whether ``version`` has a change that shipped on several release lines, one floor per line.

    A version is compared with the floor of its own major line (22.20.0 for 22.x); a line with no
    floor of its own counts only if it is past every listed floor (26.x, but not 23.x, for 22.20.0 and 24.5.0).
    """
    if not floors or not version or not re.search(r"\d", version):
        return None
    major = _key(version)[0]
    line = [f for f in floors if _key(f)[0] == major]
    return at_least(version, line[0] if line else max(floors, key=_key))
