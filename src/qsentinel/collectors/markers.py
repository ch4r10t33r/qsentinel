"""Which parts of a source file can use cryptography, and which only describe it.

Code that names an algorithm is not always code that uses one: a comment, a docstring, a lookup
table of algorithm names or a detection rule describes cryptography. Two things keep those from
being reported as use.

Comments and docstrings. ``split_lines`` separates each line into the code that can run and the
comment text beside it, for the comment syntax of the file's language: ``#``, ``//``, ``/* */``,
``--``, ``%``, ``;`` and ``<!-- -->``, and Python docstrings (a triple-quoted string that starts a
statement). It tracks string literals so ``"http://..."`` or ``"#fff"`` is not taken for a
comment. Where it cannot tell (an unbalanced quote, a language it has no syntax for), the text
stays code: a doubtful line is reported, never hidden.

Markers. A comment containing ``qsentinel: describes-crypto <reason>`` says what is matched there
describes cryptography rather than using it. ``Markers`` reads them:

- ``qsentinel: describes-crypto <reason>``: the line it is on.
- ``qsentinel: describes-crypto-begin <reason>`` ... ``qsentinel: describes-crypto-end``: the lines
  from the first to the second, inclusive. A block never closed is not honoured.
- ``qsentinel: describes-crypto-file <reason>``: the whole file. Only honoured in the first
  ``FILE_MARKER_LINES`` lines, so it cannot be slipped in at the bottom of a file.

The reason is mandatory. A marker without one, a stray ``-end``, a nested ``-begin`` or a
misplaced ``-file`` is not honoured, and the collector reports it. A marker only counts at the
start of a comment (in files with no comment syntax, such as JSON, anywhere on the line), so a
string or a sentence that mentions the marker, such as a test fixture or this docstring, does not
suppress anything. Nothing a marker
covers is dropped: collectors report each match with the reason, and the report lists them.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

FILE_MARKER_LINES = 10
REASON_LIMIT = 160  # the reason is copied into the report; keep it a sentence, not a paragraph
_MARKER = re.compile(r"qsentinel:\s*describes-crypto(?P<scope>-begin|-end|-file)?(?![\w-])(?P<reason>.*)")
_CLOSERS = re.compile(r"(?:\*/|-->|\"\"\"|''')\s*$")
_LEADERS = re.compile(r"^(?:\s|#|//|/\*|\*|--|%|;|<!--|\"\"\"|''')*")


@dataclass(frozen=True)
class Syntax:
    line: tuple[str, ...] = ()  # tokens that start a comment running to the end of the line
    block: tuple[str, str] | None = None
    full_line: tuple[str, ...] = ()  # tokens that start a comment only at the start of a line
    docstrings: bool = False  # Python: a triple-quoted string that starts a statement is a docstring
    backtick: bool = False  # `...` is a string that may span lines (JavaScript, TypeScript, Go)


_C = Syntax(line=("//",), block=("/*", "*/"))
_JS = Syntax(line=("//",), block=("/*", "*/"), backtick=True)
_HASH = Syntax(line=("#",))
_INI = Syntax(line=("#",), full_line=(";",))
SYNTAX: dict[str, Syntax] = {
    ".py": Syntax(line=("#",), docstrings=True),
    **dict.fromkeys((".java", ".kt", ".kts", ".scala", ".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm", ".cs",
                     ".rs", ".swift", ".dart", ".gradle"), _C),
    **dict.fromkeys((".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".go"), _JS),
    ".php": Syntax(line=("//", "#"), block=("/*", "*/")),
    **dict.fromkeys((".rb", ".sh", ".bash", ".zsh", ".pl", ".ex", ".exs", ".ps1", ".yaml", ".yml", ".toml",
                     ".conf", ".properties"), _HASH),
    **dict.fromkeys((".cfg", ".cnf", ".ini"), _INI),
    **dict.fromkeys((".tf", ".tfvars", ".hcl"), Syntax(line=("#", "//"), block=("/*", "*/"))),
    ".lua": Syntax(line=("--",)),
    ".erl": Syntax(line=("%",)),
    **dict.fromkeys((".xml", ".plist"), Syntax(block=("<!--", "-->"))),
}
_NAMED = {"sshd_config": _HASH, "ssh_config": _HASH, "Dockerfile": _HASH, "Caddyfile": _HASH,
          "haproxy.cfg": _INI, "openssl.cnf": _INI}


def syntax_for(path: Path) -> Syntax | None:
    """The comment syntax of a file, or None where it has none this module knows (JSON, PEM)."""
    if path.name in _NAMED:
        return _NAMED[path.name]
    if path.name.endswith(("Dockerfile", ".dockerfile", ".Caddyfile")):
        return _HASH
    return SYNTAX.get(path.suffix)


@dataclass(frozen=True)
class Line:
    code: str  # what can run: comments and docstrings removed
    comment: str  # comment and docstring text on this line, one segment per comment, joined by newlines


def split_lines(text: str, syntax: Syntax | None) -> list[Line]:
    """Each line of ``text`` split into code and comment. With no syntax, every line is both."""
    if syntax is None:
        return [Line(line, line) for line in text.splitlines()]
    out = []
    depth = 0  # open brackets: a string inside them is an argument or a value, not a docstring
    state: str | None = None  # an open block comment, docstring or multi-line string, by its closing token
    in_comment = False  # whether that open construct is a comment (block or docstring) or code (a string)
    for raw in text.splitlines():
        code: list[str] = []
        comment: list[str] = []
        i = 0
        quote: str | None = None
        while i < len(raw):
            if state is not None:  # inside something opened on an earlier line or earlier on this one
                end = raw.find(state, i)
                stop = len(raw) if end < 0 else end + len(state)
                (comment if in_comment else code).append(raw[i:stop] + ("\n" if in_comment else ""))
                i = stop
                if end >= 0:
                    state = None
                continue
            ch = raw[i]
            if quote is not None:
                code.append(ch)
                if ch == "\\" and i + 1 < len(raw):
                    code.append(raw[i + 1])
                    i += 1
                elif ch == quote:
                    quote = None
                i += 1
                continue
            rest = raw[i:]
            if syntax.docstrings and rest[:3] in ('"""', "'''"):
                before = raw[:i].strip()
                in_comment = depth == 0 and before in ("", "r", "u", "b", "R", "U", "B")
                if in_comment and before:
                    code.pop()  # the string prefix belongs to the docstring
                state = rest[:3]
                (comment if in_comment else code).append(rest[:3])
                i += 3
                continue
            if syntax.block and rest.startswith(syntax.block[0]):
                state, in_comment = syntax.block[1], True
                comment.append(syntax.block[0])
                i += len(syntax.block[0])
                continue
            if any(rest.startswith(t) for t in syntax.line) and (
                    not rest.startswith("#") or i == 0 or raw[i - 1].isspace()):
                comment.append(rest)
                break
            if not raw[:i].strip() and any(rest.startswith(t) for t in syntax.full_line):
                comment.append(rest)
                break
            if syntax.backtick and ch == "`":
                state, in_comment = "`", False
                code.append(ch)
                i += 1
                continue
            if ch in "\"'":
                quote = ch
            elif syntax.docstrings and ch in "([{":
                depth += 1
            elif syntax.docstrings and ch in ")]}":
                depth = max(0, depth - 1)
            code.append(ch)
            i += 1
        out.append(Line("".join(code), "".join(comment)))
    return out


@dataclass
class Markers:
    """The markers in one file: which lines they cover and with what reason, and which are not honoured."""

    file_reason: str | None = None
    reasons: dict[int, str] = field(default_factory=dict)  # line number (from 1) -> reason
    problems: list[tuple[int, str]] = field(default_factory=list)  # (line number, why it is not honoured)

    @classmethod
    def parse(cls, lines: list[Line]) -> Markers:
        found = cls()
        line_reasons: dict[int, str] = {}
        block_reasons: dict[int, str] = {}
        opened: tuple[int, str] | None = None
        for n, line in enumerate(lines, 1):
            if line.code == line.comment:  # a file with no comment syntax: anywhere on the line
                m = _MARKER.search(line.comment)
            else:
                m = next((m for segment in line.comment.split("\n")
                          if (m := _MARKER.match(_LEADERS.sub("", segment)))), None)
            if m is None:
                continue
            scope = m["scope"] or ""
            reason = _CLOSERS.sub("", m["reason"]).strip(" \t:-—")[:REASON_LIMIT]
            if scope != "-end" and not re.search(r"[^\W\d_]{2,}", reason):
                found.problems.append((n, f"describes-crypto{scope} marker has no reason; not honoured"))
                continue
            if scope == "-file":
                if n > FILE_MARKER_LINES:
                    found.problems.append((n, f"describes-crypto-file marker is not in the first {FILE_MARKER_LINES} "
                                              "lines; not honoured"))
                elif found.file_reason is None:
                    found.file_reason = reason
            elif scope == "-begin":
                if opened is not None:
                    found.problems.append((n, "describes-crypto-begin inside another block; not honoured"))
                else:
                    opened = (n, reason)
            elif scope == "-end":
                if opened is None:
                    found.problems.append((n, "describes-crypto-end without a begin"))
                else:
                    block_reasons.update(dict.fromkeys(range(opened[0], n + 1), opened[1]))
                    opened = None
            else:
                line_reasons[n] = reason
        if opened is not None:
            found.problems.append((opened[0], "describes-crypto-begin never closed; not honoured"))
        found.reasons = block_reasons | line_reasons  # the narrowest marker's reason wins
        return found

    def reason(self, line: int) -> str | None:
        """Why line ``line`` describes cryptography rather than using it, or None if no marker covers it."""
        return self.reasons.get(line) or self.file_reason


def read(path: Path, text: str) -> tuple[list[Line], Markers]:
    lines = split_lines(text, syntax_for(path))
    return lines, Markers.parse(lines)


@dataclass
class Tally:
    """What a collector left out of its findings because of comments and markers, for its limitations."""

    in_comments: list[str] = field(default_factory=list)  # locations of matches in comments or docstrings
    suppressed: int = 0
    problems: list[str] = field(default_factory=list)  # "file:line: why the marker is not honoured"

    def add_problems(self, relative: Path, markers: Markers) -> None:
        self.problems += [f"{relative}:{n}: {why}" for n, why in markers.problems]

    def limitations(self) -> list[str]:
        out = []
        if self.in_comments:
            out.append(f"{len(self.in_comments)} match(es) in comments or docstrings were not counted as use, "
                       f"for example at {', '.join(self.in_comments[:3])}.")
        if self.suppressed:
            out.append(f"{self.suppressed} match(es) on lines marked `qsentinel: describes-crypto` were not counted "
                       "as use; the report lists each with the marker's reason.")
        if self.problems:
            out.append(f"{len(self.problems)} describes-crypto marker(s) not honoured, so what they cover is "
                       f"reported: {'; '.join(self.problems)}.")
        return out
