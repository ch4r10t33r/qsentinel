"""The files a change touches, for a pull-request scan (``--diff <base>``).

What changed is what lies between the merge base of ``<base>`` and HEAD and the working tree, plus files git does
not track yet: in CI the working tree is the PR's head, and on a laptop an uncommitted or new file is part of the
change too. A deleted file has nothing left to scan. A renamed file is scanned under its new name and remembers
its old one, so a baseline still recognises what it held.

Anything that would leave the change unknown fails loudly instead of scanning nothing: a target outside a git work
tree, git missing, and a base the clone does not hold (a shallow CI checkout fetches one commit by default). A
changed path that is not a file to read (a submodule, whose commit moved, or a nested repository) is listed as
not scanned, which the gate never passes.

Names are compared in Unicode NFC: git on macOS reports names composed, while the file system may hold them
decomposed, and a name that matches neither way would never be read.
"""

from __future__ import annotations

import subprocess
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

GITLINK = "160000"  # the mode git gives a submodule's commit


def nfc(name: str) -> str:
    return unicodedata.normalize("NFC", name)


@dataclass
class Changes:
    """What changed under one target, relative to it in POSIX form and NFC: files to scan, the old name of each
    renamed one, and changed paths that cannot be scanned (submodules, nested repositories)."""

    base: str
    merge_base: str
    files: list[str]
    renamed: dict[str, str] = field(default_factory=dict)  # new name -> old name
    not_scanned: list[str] = field(default_factory=list)


class _GitError(Exception):
    pass


def _git(cwd: Path, *argv: str) -> str:
    try:
        done = subprocess.run(["git", "-C", str(cwd), *argv], capture_output=True, text=True, encoding="utf-8",
                              errors="surrogateescape")
    except FileNotFoundError:
        raise ValueError("--diff needs git, which is not installed") from None
    if done.returncode:
        raise _GitError(done.stderr.strip() or f"git {argv[0]} exited with status {done.returncode}")
    return done.stdout


def _prefix(folder: Path, what: str) -> str:
    """``folder``'s path from the top of its work tree ("" at the top, else ending in /)."""
    try:
        return _git(folder, "rev-parse", "--show-prefix").strip()
    except _GitError as exc:
        raise ValueError(f"--diff: {what} is not in a git work tree, so what changed cannot be told; scan it "
                         f"without --diff ({exc})") from None


def merge_base(folder: Path, base: str, what: str) -> str:
    """The merge base of ``base`` and HEAD in ``folder``'s repository; a clear error when the clone lacks it."""
    if base.startswith("-"):  # it would be read as an option by git
        raise ValueError(f"--diff {base}: a base ref cannot start with '-'")
    try:
        _git(folder, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}")
        return _git(folder, "merge-base", base, "HEAD").strip()
    except _GitError:
        shallow = _git(folder, "rev-parse", "--is-shallow-repository").strip() == "true"
        raise ValueError(
            f"--diff {base}: " + ("this clone is shallow and does not hold the base or its merge base with HEAD"
                                  if shallow else "no such commit, or it shares no history with HEAD, in this clone")
            + f" ({what}). Nothing was scanned. Fetch it first: with actions/checkout set fetch-depth: 0, or run "
              f"`git fetch origin <branch>` and pass origin/<branch>") from None


def changed_under(target: str, base: str) -> Changes:
    """The files changed under ``target`` (a folder) since the merge base of ``base`` and HEAD."""
    root = Path(target)
    if not root.is_dir():
        raise ValueError(f"--diff: {target} is not a folder, so what changed under it cannot be told")
    prefix = nfc(_prefix(root, target))
    mb = merge_base(root, base, target)
    # --raw -z: each entry's modes (a submodule's is 160000) and its names exactly as stored, never quoted.
    # Diffing the working tree against the merge base covers committed and uncommitted changes alike;
    # --no-relative ignores a diff.relative setting, so names are always from the top of the work tree.
    raw = _git(root, "diff", "--raw", "-z", "-M", "--no-relative", "--no-ext-diff", "--abbrev=40", mb, "--")
    untracked = _git(root, "ls-files", "-z", "--others", "--exclude-standard", "--full-name")
    fields = raw.split("\0")
    files: set[str] = set()
    gitlinks: set[str] = set()
    renamed: dict[str, str] = {}
    i = 0
    while i < len(fields) and fields[i].startswith(":"):
        old_mode, new_mode, *_, status = fields[i][1:].split()
        if status[0] in "RC":  # renamed or copied: old name, then new name
            old, new = nfc(fields[i + 1]), nfc(fields[i + 2])
            i += 3
            if status[0] == "R":
                renamed[new] = old
        else:
            new = nfc(fields[i + 1])
            i += 2
        if GITLINK in (old_mode, new_mode) and status[0] != "D":
            gitlinks.add(new)
        else:
            files.add(new)  # a deleted one too, dropped below with anything else no longer on disk
    for p in untracked.split("\0"):
        if p:  # a nested repository nobody added is listed as its folder, with a trailing /
            (gitlinks if p.endswith("/") else files).add(nfc(p.rstrip("/")))

    def under(path: str) -> str | None:
        return path[len(prefix):] if path.startswith(prefix) else None

    mine = sorted(r for p in files if (r := under(p)) is not None and (root / r).is_file())
    return Changes(base=base, merge_base=mb, files=mine, renamed={
        new_r: old_r for new, old in renamed.items()
        if (new_r := under(new)) is not None and (old_r := under(old)) is not None and new_r in mine
    }, not_scanned=sorted(r for p in gitlinks if (r := under(p)) is not None))


def at_merge_base(path: Path, base: str) -> tuple[str | None, str]:
    """A file as it was at the merge base of ``base`` and HEAD, so a change cannot rewrite what it is judged
    against. Returns (text, how it was read): the text is None when the file is outside any work tree or
    ignored by git, which the change cannot have edited, so it is to be read from disk. Fails when the change
    added or edited it."""
    folder = path.parent
    if not folder.is_dir():
        raise ValueError(f"no folder {folder} holding {path.name}")
    try:
        prefix = _git(folder, "rev-parse", "--show-prefix").strip()
    except _GitError:
        return None, "outside any git work tree"
    mb = merge_base(folder, base, str(path))
    name = f"{prefix}{path.name}"
    try:
        return _git(folder, "show", f"{mb}:{name}"), f"as of the merge base {mb[:12]}"
    except _GitError:
        pass
    try:
        # Without --no-index: a file the change force-added under an ignored path is tracked, so not ignored.
        _git(folder, "check-ignore", "-q", "--", path.name)
        return None, "ignored by git"
    except _GitError:
        raise ValueError(f"{path} is not in the merge base {mb[:12]} of {base}: a baseline the change itself "
                         "adds cannot vouch for the change. Commit it to the base branch first, or produce it "
                         "outside the checkout (from a scan of the base)") from None


def outside(location: str, files: frozenset[PurePosixPath]) -> bool:
    """Whether a ``file:line`` location (as a code collector writes it, relative to its target) names a file not
    in ``files`` (NFC). A location that does not read as file:line is never outside: it is kept, not dropped."""
    from .report.sarif import _FILE_LINE
    match = _FILE_LINE.fullmatch(location)
    return match is not None and PurePosixPath(nfc(match["path"].replace("\\", "/"))) not in files
