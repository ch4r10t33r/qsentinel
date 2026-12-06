"""Which parts of a source file can use cryptography, and which only describe it.

Code that names an algorithm is not always code that uses one: a comment, a docstring, a lookup
table of algorithm names or a detection rule describes cryptography. Two things keep those from
being reported as use, and neither hides anything: what they cover is listed in the report.

Comments and docstrings. ``split_lines`` separates each line into the code that can run and the
comment text beside it, for the comment syntax of the file's language: ``#``, ``//``, ``/* */``,
``--``, ``%``, ``;`` and ``<!-- -->``, and Python docstrings. It fails safe: a misreading must
leave code as code, never turn it into comment.

- A comment that runs over several lines (``/*``, ``<!--``, a docstring) is recognised only when
  its opening token is the first thing on the line. A ``/*`` later in a line counts only if its
  ``*/`` is on the same line; otherwise the whole line stays code and nothing carries over.
- A Python docstring is a triple-quoted string that is the first statement after a line ending in
  ``:`` (or the first statement of the file), outside brackets and line continuations. Any other
  triple-quoted string is code.
- A comment to the end of the line needs whitespace or the start of the line before its token, so
  ``\\//`` in a regular expression, ``$%`` in Erlang or ``${v#x}`` in a shell is code.
- Strings are tracked, including those that span lines: triple-quoted strings (Python, Kotlin,
  Swift, Java, Scala, Dart, C# 11), backtick strings (JavaScript, TypeScript, Go), C++ raw strings
  with or without an encoding prefix, Rust raw strings, C# verbatim strings, PHP and Rust quoted
  strings, Lua long strings, heredocs (shell, Terraform, Ruby, Perl, PHP), XML CDATA and YAML block
  scalars. Everything inside them is code.
- Last line of defence, for strings it does not track (JSX text, a language's rarer forms): inside a
  comment carried from an earlier line, other than a docstring, a line that looks like code (a call,
  an assignment, ``::``, ``->``, a trailing ``;``, ``new``, ``import``, ``require``, a ``key: value,``
  field of an object or struct literal, also after a JSDoc `` * ``) is kept as
  ``Line.suspect``, and collectors report matches there as low-confidence use. Prose in a real block
  comment, such as "uses RSA", stays a mention.

Markers. A comment that starts with ``qsentinel: describes-crypto`` says the matches it covers
describe cryptography rather than use it. A marker covers exactly its scope, whatever is on the
lines inside it, and every match it covers is listed in the report with its reason:

- ``qsentinel: describes-crypto <reason>``: the line it is on.
- ``qsentinel: describes-crypto-begin <reason>`` ... ``qsentinel: describes-crypto-end``: the lines
  from the first to the second, inclusive. An ``-end`` closes the nearest ``-begin`` before it; a
  ``-begin`` that no ``-end`` closes is not honoured, and covers nothing.
- ``qsentinel: describes-crypto-file <reason>``: the whole file. Only honoured in the first
  ``FILE_MARKER_LINES`` lines, so it cannot be slipped in at the bottom of a file.

The reason is mandatory. A marker without one, an unclosed ``-begin``, a stray ``-end`` or a
misplaced ``-file`` is not honoured, and the collector reports it. A marker counts only at the
start of a comment (in files with no comment syntax, such as JSON, anywhere on the line), so a
string or a sentence that mentions the marker, such as a test fixture or this docstring, does not
suppress anything.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import PurePath

FILE_MARKER_LINES = 10
REASON_LIMIT = 160  # the reason is copied into the report; keep it a sentence, not a paragraph
_MARKER = re.compile(r"qsentinel:\s*describes-crypto(?P<scope>-begin|-end|-file)?(?![\w-])(?P<reason>.*)")
_CLOSERS = re.compile(r"(?:\*/|-->|\"\"\"|''')\s*$")
_LEADERS = re.compile(r"^(?:\s|#|//|/\*|\*|--|%|;|<!--|\"\"\"|''')*")
_STRING_PREFIX = re.compile(r"(?i)^(?:[rubf]|rb|br|fr|rf)?$")
# <<EOF, <<-'EOF', <<~EOS, <<<EOT; with a space only before an upper-case word (`cat << EOF`, not `a << b`).
_HEREDOC = re.compile(r"<<<?[-~]?(?:(['\"]?)([A-Za-z_]\w*)\1|\s+(['\"]?)([A-Z_][A-Z0-9_]*)\3(?!\w))")
_YAML_BLOCK = re.compile(r"(?:^|:|^\s*-)\s*[|>][-+0-9]*\s*$")
_LUA_LONG = re.compile(r"\[(=*)\[")
# A line that looks like code: a call, an assignment, a path (::), an arrow, a statement end, new, import, or a
# field of an object or struct literal (`algorithm: "RS256",`, Go `MinVersion: tls.VersionTLS10,`), also after a
# JSDoc or Javadoc ` * `: one key, then a quoted string (the comma optional, so the last field counts) or a single
# bare token followed by a comma. Prose such as "Supported: RSA, ECDSA," has a comma inside the value, and
# "Default: RSA" a bare token with no comma: both stay mentions.
_CODE_LIKE = re.compile(r"\b[A-Za-z_]\w*\(|(?<![=!<>:])=(?![=>])|::|->|;\s*$|\bnew\s|\b(?:import|require)\b"
                        r"""|^\s*(?:\*\s+)?["']?[A-Za-z_][\w-]*["']?\s*:\s*"""
                        r"""(?:(?:"[^"]*"|'[^']*'|`[^`]*`)\s*,?|[\w.$-]+\s*,)\s*$""")


@dataclass(frozen=True)
class Syntax:
    line: tuple[str, ...] = ()  # tokens that start a comment running to the end of the line
    block: tuple[str, str] | None = None
    full_line: tuple[str, ...] = ()  # tokens that start a comment only at the start of a line
    docstrings: bool = False  # Python: a triple-quoted string that starts a body is a docstring
    strings: tuple[tuple[str, str], ...] = ()  # (open, close) of strings that may span lines: """...""", CDATA
    carry_quotes: str = ""  # quotes whose strings may span lines without a backslash (PHP, Rust)
    rust_raw: bool = False  # r"...", r#"..."#, br#"..."#
    backtick: bool = False  # `...` is a string that may span lines (JavaScript, TypeScript, Go)
    heredoc: bool = False  # <<EOF ... EOF is a string (shell, Terraform, Ruby, Perl, PHP)
    cpp_raw: bool = False  # R"delim( ... )delim", also with an encoding prefix (u8R, uR, UR, LR)
    verbatim: bool = False  # C# @"..." with "" as the only escape
    lua_long: bool = False  # [[ ... ]] and [==[ ... ]==]
    yaml_block: bool = False  # key: | followed by more-indented lines
    not_comment: tuple[str, ...] = ()  # prefixes of a line token that are not a comment (PHP #[Attribute])


_C = Syntax(line=("//",), block=("/*", "*/"))
_CPP = Syntax(line=("//",), block=("/*", "*/"), cpp_raw=True)
_DQ3 = ('"""', '"""')
_TRIPLE = Syntax(line=("//",), block=("/*", "*/"), strings=(_DQ3,))
_JS = Syntax(line=("//",), block=("/*", "*/"), backtick=True)
_HASH = Syntax(line=("#",))
_SHELL = Syntax(line=("#",), heredoc=True)
_YAML = Syntax(line=("#",), yaml_block=True)
_INI = Syntax(line=("#",), full_line=(";",))
_PYTHON = Syntax(line=("#",), docstrings=True)
# By lower-case suffix. .vue and .svelte are their <script> blocks and .ipynb its code cells, as
# source_code.readable extracts them: pass that text, not the file's.
SYNTAX: dict[str, Syntax] = {
    **dict.fromkeys((".py", ".pyx", ".pxd", ".pxi", ".ipynb"), _PYTHON),
    **dict.fromkeys((".c", ".h", ".m"), _C),
    ".rs": Syntax(line=("//",), block=("/*", "*/"), carry_quotes='"', rust_raw=True),
    **dict.fromkeys((".cc", ".cpp", ".hpp", ".mm"), _CPP),
    ".cs": Syntax(line=("//",), block=("/*", "*/"), verbatim=True, strings=(_DQ3,)),
    **dict.fromkeys((".java", ".kt", ".kts", ".scala", ".swift", ".gradle", ".groovy", ".gvy"), _TRIPLE),
    ".dart": Syntax(line=("//",), block=("/*", "*/"), strings=(_DQ3, ("'''", "'''"))),
    **dict.fromkeys((".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".go", ".vue", ".svelte"), _JS),
    ".php": Syntax(line=("//", "#"), block=("/*", "*/"), heredoc=True, not_comment=("#[",), carry_quotes="\"'"),
    **dict.fromkeys((".sh", ".bash", ".zsh", ".rb", ".pl"), _SHELL),
    **dict.fromkeys((".ex", ".exs", ".ps1", ".toml", ".conf", ".properties"), _HASH),
    **dict.fromkeys((".yaml", ".yml"), _YAML),
    **dict.fromkeys((".cfg", ".cnf", ".ini"), _INI),
    **dict.fromkeys((".tf", ".tfvars", ".hcl"), Syntax(line=("#", "//"), block=("/*", "*/"), heredoc=True)),
    ".lua": Syntax(line=("--",), lua_long=True),
    ".erl": Syntax(line=("%",)),
    **dict.fromkeys((".xml", ".plist"), Syntax(block=("<!--", "-->"), strings=(("<![CDATA[", "]]>"),))),
}
_NAMED = {"sshd_config": _HASH, "ssh_config": _HASH, "Dockerfile": _SHELL, "Caddyfile": _HASH,
          "haproxy.cfg": _INI, "openssl.cnf": _INI}


def syntax_for(path: PurePath) -> Syntax | None:
    """The comment syntax of a file, or None where it has none this module knows (JSON, PEM)."""
    if path.name in _NAMED:
        return _NAMED[path.name]
    if path.name.endswith(("Dockerfile", ".dockerfile")):
        return _SHELL
    if path.name.endswith(".Caddyfile"):
        return _HASH
    return SYNTAX.get(path.suffix.lower())


@dataclass(frozen=True)
class Line:
    code: str  # what can run: comments and docstrings removed
    comment: str  # comment and docstring text on this line, one segment per comment, joined by newlines
    # Text of a comment carried from an earlier line that looks like code (a call, an assignment, ...).
    # The comment may be a misread string the splitter does not track, so a match here is reported as
    # low-confidence use, never only as a mention.
    suspect: str = ""


def _close_verbatim(raw: str, i: int) -> int:
    """Index just past the quote closing a C# verbatim string that runs from ``i``, or -1."""
    while (j := raw.find('"', i)) >= 0:
        if raw[j + 1:j + 2] == '"':
            i = j + 2
            continue
        return j + 1
    return -1


class _Splitter:
    """Line-by-line state. ``carry`` is what is open at the end of a line: a comment (only if it opened
    at the start of a line, see the module docstring) or a string (always code)."""

    def __init__(self, syntax: Syntax):
        self.s = syntax
        self.carry: tuple[str, str] | None = None  # (kind, closing token); kind "comment", "string", "verbatim"
        self.heredoc: str | None = None  # the word that ends an open heredoc
        self.yaml_indent: int | None = None  # indentation of the line that opened a YAML block scalar
        self.depth = 0  # open brackets (Python), so a string inside them is never a docstring
        # The last code line ended with ":" (or there was none): a docstring may follow. A line continued
        # with a backslash never ends with ":", so a string on the next line is never a docstring.
        self.after_colon = True

    def split(self, raw: str) -> Line:
        if self.heredoc is not None:
            if raw.strip() == self.heredoc:
                self.heredoc = None
            return Line(raw, "")
        if self.yaml_indent is not None:
            if not raw.strip() or len(raw) - len(raw.lstrip()) > self.yaml_indent:
                return Line(raw, "")
            self.yaml_indent = None
        code: list[str] = []
        comment: list[str] = []
        suspect: list[str] = []
        quote: str | None = None
        saw_doc = False  # a docstring opened, continued or closed on this line
        i = 0
        if self.carry and self.carry[0] == "quote":
            quote, self.carry = self.carry[1], None
        while i < len(raw):
            if self.carry is not None:  # inside a comment or string opened earlier
                kind, close = self.carry
                end = _close_verbatim(raw, i) if kind == "verbatim" else raw.find(close, i)
                stop = len(raw) if end < 0 else (end if kind == "verbatim" else end + len(close))
                if kind == "comment":
                    doc = close in ('"""', "'''")
                    looks_like_code = not doc and _CODE_LIKE.search(raw[i:end if end >= 0 else len(raw)])
                    (suspect if looks_like_code else comment).append(raw[i:stop] + "\n")
                    saw_doc = saw_doc or doc
                else:
                    code.append(raw[i:stop])
                i = stop
                if end >= 0:
                    self.carry = None
                continue
            ch, rest = raw[i], raw[i:]
            if quote is not None:
                code.append(ch)
                if ch == "\\" and i + 1 < len(raw):
                    code.append(raw[i + 1])
                    i += 1
                elif ch == quote:
                    quote = None
                i += 1
                continue
            at_start = not raw[:i].strip()
            if (pair := next((p for p in self.s.strings if rest.startswith(p[0])), None)) is not None:
                code.append(pair[0])
                self.carry = ("string", pair[1])
                i += len(pair[0])
                continue
            if self.s.docstrings and rest[:3] in ('"""', "'''"):
                before = "".join(code).rstrip()
                prefix = re.search(r"[A-Za-z]*$", before).group(0)  # type: ignore[union-attr]
                docstring = (self.s.docstrings and self.depth == 0 and self.after_colon
                             and not before[:len(before) - len(prefix)].strip() and _STRING_PREFIX.match(prefix))
                if docstring:
                    del code[len(code) - len(prefix):]  # one character per entry before the first token
                    comment.append(rest[:3])
                    saw_doc = True
                    self.carry = ("comment", rest[:3])
                else:
                    code.append(rest[:3])
                    self.carry = ("string", rest[:3])
                i += 3
                continue
            if self.s.block and rest.startswith(self.s.block[0]):
                shut = raw.find(self.s.block[1], i + len(self.s.block[0]))
                if shut >= 0:  # opens and closes on this line: a comment, and the code after it is read
                    stop = shut + len(self.s.block[1])
                    comment.append(raw[i:stop] + "\n")
                    i = stop
                    continue
                if at_start:  # a comment over several lines, recognised only from the start of a line
                    comment.append(rest + "\n")
                    self.carry = ("comment", self.s.block[1])
                    break
                # Mid-line and unclosed: could be a regular expression, a glob or a string this does not
                # track. The line stays code and nothing carries over.
                return Line(raw, "")
            if any(rest.startswith(t) for t in self.s.line) and (at_start or raw[i - 1].isspace()) \
                    and not any(rest.startswith(t) for t in self.s.not_comment):
                comment.append(rest)
                break
            if at_start and any(rest.startswith(t) for t in self.s.full_line):
                comment.append(rest)
                break
            if self.s.backtick and ch == "`":
                code.append(ch)
                self.carry = ("string", "`")
                i += 1
                continue
            if self.s.rust_raw and (m := re.match(r'b?r(#*)"', rest)) and \
                    (i == 0 or not (raw[i - 1].isalnum() or raw[i - 1] == "_")):
                code.append(m.group(0))
                self.carry = ("string", '"' + m.group(1))
                i += len(m.group(0))
                continue
            if self.s.cpp_raw and (m := re.match(r'(?:u8|[uUL])?R"([^()\\\s]{0,16})\(', rest)) and \
                    (i == 0 or not (raw[i - 1].isalnum() or raw[i - 1] == "_")):
                code.append(m.group(0))
                self.carry = ("string", f'){m.group(1)}"')
                i += len(m.group(0))
                continue
            if self.s.verbatim and (m := re.match(r'(?:\$@|@\$|@)"', rest)):
                code.append(m.group(0))
                self.carry = ("verbatim", '"')
                i += len(m.group(0))
                continue
            if self.s.lua_long and (m := _LUA_LONG.match(rest)):
                code.append(m.group(0))
                self.carry = ("string", f"]{m.group(1)}]")
                i += len(m.group(0))
                continue
            if self.s.heredoc and (m := _HEREDOC.match(rest)):
                self.heredoc = m.group(2) or m.group(4)
                code.append(m.group(0))
                i += len(m.group(0))
                continue
            if ch in "\"'":
                quote = ch
            elif self.s.docstrings and ch in "([{":
                self.depth += 1
            elif self.s.docstrings and ch in ")]}":
                self.depth = max(0, self.depth - 1)
            code.append(ch)
            i += 1
        if quote is not None and (raw.endswith("\\") or quote in self.s.carry_quotes):
            self.carry = ("quote", quote)  # a string continued onto the next line
        text = "".join(code)
        if self.s.docstrings and text.strip():
            stripped = text.rstrip()
            self.after_colon = stripped.endswith(":")
        elif saw_doc:
            self.after_colon = False  # a docstring was the statement; another string after it is code
        if self.s.yaml_block and _YAML_BLOCK.search(text):
            self.yaml_indent = len(raw) - len(raw.lstrip())
        return Line(text, "".join(comment), "".join(suspect))


def split_lines(text: str, syntax: Syntax | None) -> list[Line]:
    """Each line of ``text`` split into code and comment. With no syntax, every line is both."""
    if syntax is None:
        return [Line(line, line) for line in text.splitlines()]
    splitter = _Splitter(syntax)
    return [splitter.split(raw) for raw in text.splitlines()]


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
                m = next((m for segment in (line.comment + "\n" + line.suspect).split("\n")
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
                if opened is not None:  # the earlier begin was never closed: it alone is refused
                    found.problems.append((opened[0], "describes-crypto-begin never closed (another begin follows "
                                                      f"at line {n}); not honoured"))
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


def read(path: PurePath, text: str) -> tuple[list[Line], Markers]:
    lines = split_lines(text, syntax_for(path))
    return lines, Markers.parse(lines)


@dataclass
class Tally:
    """What a collector left out of its findings because of comments and markers, for its limitations."""

    in_comments: int = 0
    suppressed: int = 0
    problems: list[str] = field(default_factory=list)  # "file:line: why the marker is not honoured"

    def add_problems(self, relative: PurePath, markers: Markers, at: Callable[[int], object] = str) -> None:
        """``at`` gives a line's location: a notebook's lines are numbered within its code cells."""
        self.problems += [f"{relative}:{at(n)}: {why}" for n, why in markers.problems]

    def limitations(self) -> list[str]:
        out = []
        if self.in_comments:
            out.append(f"{self.in_comments} match(es) in comments or docstrings were not counted as use; the report "
                       "lists each as mentioned in a comment.")
        if self.suppressed:
            out.append(f"{self.suppressed} match(es) on lines marked `qsentinel: describes-crypto` were not counted "
                       "as use; the report lists each with the marker's reason.")
        if self.problems:
            out.append(f"{len(self.problems)} describes-crypto marker(s) not honoured, so what they would cover is "
                       f"reported: {'; '.join(self.problems)}.")
        return out
