"""The files a change touches, for a pull-request scan (``--diff <base>``).

What changed is what lies between the merge base of ``<base>`` and HEAD and the working tree, plus files git does
not track yet: in CI the working tree is the PR's head, and on a laptop an uncommitted or new file is part of the
change too. A deleted file has nothing left to scan. A renamed file is scanned under its new name and remembers
its old one, so a baseline still recognises what it held.

Anything that would leave the change unknown fails loudly instead of scanning nothing: a target outside a git work
tree, git missing, and a base the clone does not hold (a shallow CI checkout fetches one commit by default).
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath


@dataclass
class Changes:
    """What changed under one target: files relative to it, in POSIX form, and the old name of each renamed one."""

    base: str
    merge_base: str
    files: list[str]
    renamed: dict[str, str] = field(default_factory=dict)  # new name -> old name, both relative to the target


def _git(cwd: Path, *argv: str) -> str:
    try:
        done = subprocess.run(["git", "-C", str(cwd), *argv], capture_output=True, text=True, encoding="utf-8",
                              errors="surrogateescape")
    except FileNotFoundError:
        raise ValueError("--diff needs git, which is not installed") from None
    if done.returncode:
        raise _GitError(done.stderr.strip() or f"git {argv[0]} exited with status {done.returncode}")
    return done.stdout


class _GitError(Exception):
    pass


def changed_under(target: str, base: str) -> Changes:
    """The files changed under ``target`` (a folder) since the merge base of ``base`` and HEAD."""
    if base.startswith("-"):
        raise ValueError(f"--diff {base}: a base ref cannot start with '-'")
    root = Path(target)
    if not root.is_dir():
        raise ValueError(f"--diff: {target} is not a folder, so what changed under it cannot be told")
    try:
        prefix = _git(root, "rev-parse", "--show-prefix").strip()
    except _GitError as exc:
        raise ValueError(f"--diff: {target} is not in a git work tree, so what changed cannot be told; scan it "
                         f"without --diff ({exc})") from None
    try:
        _git(root, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
        merge_base = _git(root, "merge-base", base, "HEAD").strip()
    except _GitError:
        shallow = _git(root, "rev-parse", "--is-shallow-repository").strip() == "true"
        raise ValueError(
            f"--diff {base}: " + ("this clone is shallow and does not hold the base or its merge base with HEAD"
                                  if shallow else "no such commit, or it shares no history with HEAD, in this clone")
            + f" ({target}). Nothing was scanned. Fetch it first: with actions/checkout set fetch-depth: 0, or run "
              f"`git fetch origin <branch>` and pass origin/<branch>") from None
    # -z: names exactly as stored (spaces, quotes, non-ASCII), never quoted. Diffing the working tree against the
    # merge base covers committed and uncommitted changes alike; --no-relative ignores a diff.relative setting,
    # so names are always from the top of the work tree.
    raw = _git(root, "diff", "--name-status", "-z", "-M", "--no-relative", "--no-ext-diff", merge_base, "--")
    untracked = _git(root, "ls-files", "-z", "--others", "--exclude-standard", "--full-name")
    fields = raw.split("\0")
    files: set[str] = set()
    renamed: dict[str, str] = {}
    i = 0
    while i < len(fields) and fields[i]:
        status = fields[i]
        if status[0] in "RC":  # renamed or copied: old name, then new name
            old, new = fields[i + 1], fields[i + 2]
            i += 3
            if status[0] == "R":
                renamed[new] = old
            files.add(new)
            continue
        files.add(fields[i + 1])  # a deleted one too, dropped below with anything else no longer on disk
        i += 2
    files |= {p for p in untracked.split("\0") if p}

    def under(path: str) -> str | None:
        return path[len(prefix):] if path.startswith(prefix) else None

    mine = sorted(r for p in files if (r := under(p)) is not None and (root / r).is_file())
    return Changes(base=base, merge_base=merge_base, files=mine, renamed={
        new_r: old_r for new, old in renamed.items()
        if (new_r := under(new)) is not None and (old_r := under(old)) is not None and new_r in mine
    })


def outside(location: str, files: frozenset[PurePosixPath]) -> bool:
    """Whether a ``file:line`` location (as a code collector writes it, relative to its target) names a file not
    in ``files``. A location that does not read as file:line is never outside: it is kept, not silently dropped."""
    from .report.sarif import _FILE_LINE
    match = _FILE_LINE.fullmatch(location)
    return match is not None and PurePosixPath(match["path"].replace("\\", "/")) not in files
