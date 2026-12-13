"""Readers for dependency lockfiles, manifests, runtime pins and SBOMs.

Each reader takes a file's path and text and returns the packages it declares, with the line
that declares each, so a finding can point at the line to change. Readers never resolve
anything over the network: what the files say is what is reported.
"""

from __future__ import annotations

import bisect
import json
import os
import re
import shutil
import subprocess
import tempfile
import tomllib
from collections.abc import Callable
from pathlib import Path
from xml.etree import ElementTree

import yaml

from ..models import Package
from ..versions import _key

Reader = Callable[[Path, str], list[Package]]


def _line(text: str, needle: str, start: int = 0) -> int | None:
    i = text.find(needle, start)
    return None if i < 0 else text.count("\n", 0, i) + 1


def _at(path: Path, text: str, *needles: str) -> str:
    for needle in needles:
        if (n := _line(text, needle)) is not None:
            return f"{path.name}:{n}"
    return path.name


def pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _pkg(ecosystem: str, name: str, version: str | None, path: Path, text: str, *needles: str,
         direct: bool | None = None, dev: bool = False) -> Package:
    return Package(ecosystem=ecosystem, name=name, version=version or None, direct=direct, dev=dev,
                   declared_at=_at(path, text, *needles))


# --- npm ---

def _package_json_direct(path: Path) -> tuple[set[str], set[str]]:
    """(runtime, dev) dependency names from the package.json beside a lockfile."""
    manifest = path.parent / "package.json"
    if not manifest.is_file():
        return set(), set()
    try:
        data = json.loads(manifest.read_text(encoding="utf-8"))
    except ValueError:
        return set(), set()
    runtime = set(data.get("dependencies") or {}) | set(data.get("optionalDependencies") or {}) \
        | set(data.get("peerDependencies") or {})
    return runtime, set(data.get("devDependencies") or {})


def package_lock(path: Path, text: str) -> list[Package]:
    data = json.loads(text)
    out = []
    if "packages" in data:  # lockfile v2 and v3
        for key, entry in data["packages"].items():
            if not key or "node_modules/" not in key or entry.get("link"):
                continue
            name = key.rsplit("node_modules/", 1)[1]
            top = key == f"node_modules/{name}"
            out.append(_pkg("npm", name, entry.get("version"), path, text, f'"{key}"',
                            direct=None if top else False, dev=bool(entry.get("dev"))))
    else:  # lockfile v1: nested "dependencies"
        def walk(deps: dict, top: bool) -> None:
            for name, entry in deps.items():
                out.append(_pkg("npm", name, entry.get("version"), path, text, f'"{name}": {{',
                                direct=None if top else False, dev=bool(entry.get("dev"))))
                walk(entry.get("dependencies") or {}, False)
        walk(data.get("dependencies") or {}, True)
    return _mark_direct(path, out)


def _mark_direct(path: Path, packages: list[Package]) -> list[Package]:
    runtime, dev = _package_json_direct(path)
    for p in packages:
        if p.direct is None and (runtime or dev):
            p.direct = p.name in runtime or p.name in dev
    return packages


_PNPM_KEY = re.compile(r"^/?(?P<name>@?[^@/][^@]*?)[@/](?P<version>\d[^(/]*)")


def pnpm_lock(path: Path, text: str) -> list[Package]:
    data = yaml.safe_load(text) or {}
    direct: dict[str, bool] = {}
    for importer in (data.get("importers") or {"": data}).values():
        for section, dev in (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True)):
            for name in (importer or {}).get(section) or {}:
                direct.setdefault(name, dev)
    out = []
    for key, entry in (data.get("packages") or {}).items():
        if not (m := _PNPM_KEY.match(str(key))):
            continue
        name = m["name"]
        out.append(_pkg("npm", name, m["version"], path, text, str(key),
                        direct=name in direct, dev=bool((entry or {}).get("dev")) or direct.get(name, False)))
    return out


_YARN_HEADER = re.compile(r'^"?(?P<name>@?[^@"\s]+)@[^\n]*:\s*$')
_YARN_VERSION = re.compile(r'^\s+version:?\s+"?(?P<version>[^"\s]+)"?')


def yarn_lock(path: Path, text: str) -> list[Package]:
    out, name, lineno = [], None, 0
    for n, line in enumerate(text.splitlines(), 1):
        if m := _YARN_HEADER.match(line):
            name, lineno = m["name"], n
        elif name and (m := _YARN_VERSION.match(line)):
            out.append(Package(ecosystem="npm", name=name, version=m["version"], declared_at=f"{path.name}:{lineno}"))
            name = None
    return _mark_direct(path, out)


_JSONC_TRAILING_COMMA = re.compile(r'("(?:[^"\\]|\\.)*")|,(\s*[}\]])')
_DEP_SECTIONS = ("dependencies", "optionalDependencies", "peerDependencies")


def _bun_names(key: str) -> list[str]:
    """'a/@s/b/c' -> ['a', '@s/b', 'c']: the chain of package names a nested bun.lock key is made of."""
    names: list[str] = []
    for part in key.split("/"):
        if names and names[-1].startswith("@") and "/" not in names[-1]:
            names[-1] += "/" + part
        else:
            names.append(part)
    return names


def _bun_data(text: str) -> dict:
    return json.loads(_JSONC_TRAILING_COMMA.sub(lambda m: m[1] or m[2], text))


def bun_workspaces(text: str) -> set[str]:
    """The workspace folders a bun.lock covers, relative to it ('' is the folder it is in)."""
    return set(_bun_data(text).get("workspaces") or {})


def bun_packages(path: Path, text: str, include: Callable[[str], bool] | None = None) -> list[Package]:
    """Bun's text lockfile (bun.lock, JSON with trailing commas). One lockfile serves a whole
    monorepo; `include` picks the workspaces (by folder) whose dependencies to list, so each
    package of a monorepo can be assessed as its own system. A package reachable only from
    devDependencies is marked dev; nested keys ('parent/child') are copies not hoisted to the top."""
    data = _bun_data(text)
    workspaces: dict[str, dict] = {k: v or {} for k, v in (data.get("workspaces") or {}).items()
                                   if include is None or include(k)}
    entries: dict[str, list] = data.get("packages") or {}
    workspace_of = {e[0].split("@workspace:", 1)[0]: e[0].split("@workspace:", 1)[1]
                    for e in entries.values() if e and "@workspace:" in e[0]}
    every = data.get("workspaces") or {}

    def resolve(parent: str, name: str) -> str | None:
        chain = _bun_names(parent) if parent else []
        while True:  # Node's lookup: the nearest nested copy, then the hoisted one
            key = "/".join([*chain, name])
            if key in entries:
                return key
            if not chain:
                return None
            chain.pop()

    def reach(roots: list[str]) -> set[str]:
        seen: set[str] = set()
        todo = [("", n) for n in roots]
        while todo:
            parent, name = todo.pop()
            if (key := resolve(parent, name)) is None or key in seen:
                continue
            seen.add(key)
            if name in workspace_of:  # another workspace: its own runtime dependencies ship too
                ws = every.get(workspace_of[name]) or {}
                todo += [("", n) for s in _DEP_SECTIONS for n in ws.get(s) or {}]
                continue
            info = next((x for x in entries[key][1:] if isinstance(x, dict)), {})
            todo += [(key, n) for s in _DEP_SECTIONS for n in info.get(s) or {}]
        return seen

    runtime = reach([n for ws in workspaces.values() for s in _DEP_SECTIONS for n in ws.get(s) or {}])
    development = reach([n for ws in workspaces.values() for n in ws.get("devDependencies") or {}])
    direct = {n for ws in workspaces.values() for s in (*_DEP_SECTIONS, "devDependencies") for n in ws.get(s) or {}}
    out = []
    for key, entry in entries.items():
        if not entry or "@workspace:" in entry[0] or "@" not in entry[0][1:]:
            continue
        if include is not None and key not in runtime | development:
            continue
        name, version = entry[0].rsplit("@", 1)
        out.append(_pkg("npm", name, version, path, text, f'"{key}": [',
                        direct=len(_bun_names(key)) == 1 and name in direct, dev=key not in runtime))
    return out


def bun_lock(path: Path, text: str) -> list[Package]:
    return bun_packages(path, text)


class Unreadable(Exception):
    """A file this reader recognises but cannot read here; the message says what to do instead."""


def bun_lockb(path: Path, text: str) -> list[Package]:
    """Bun's binary lockfile (before Bun 1.2). Bun prints it as a Yarn v1 lockfile without touching
    the network; it runs on a copy in an empty folder, so no project config or script is loaded."""
    if (path.parent / "bun.lock").is_file():
        return []  # Bun reads the text lockfile when both exist
    bun = shutil.which("bun")
    if bun is None:
        raise Unreadable("binary Bun lockfile and no `bun` on PATH; install Bun, or run "
                         "`bun install --save-text-lockfile --lockfile-only` in the repository to write bun.lock")
    with tempfile.TemporaryDirectory() as tmp:
        shutil.copyfile(path, Path(tmp) / "bun.lockb")
        done = subprocess.run([bun, "./bun.lockb"], cwd=tmp, capture_output=True, text=True, encoding="utf-8", timeout=120,
                              env={"PATH": os.environ.get("PATH", ""), "HOME": tmp, "NO_COLOR": "1"})
    if done.returncode != 0 or "yarn lockfile" not in done.stdout:
        raise Unreadable(f"`bun ./bun.lockb` failed: {(done.stderr or done.stdout).strip()[:200]}")
    packages = yarn_lock(path, done.stdout)
    for p in packages:
        p.declared_at = path.name  # the printed lines are not the file's lines
    return packages


def package_json(path: Path, text: str) -> list[Package]:
    """Declared ranges, used only where no lockfile sits beside it; also the Node version pin."""
    data = json.loads(text)
    out = []
    if not any((path.parent / lock).is_file() for lock in ("package-lock.json", "pnpm-lock.yaml", "yarn.lock",
                                                         "npm-shrinkwrap.json", "bun.lock", "bun.lockb")):
        for section, dev in (("dependencies", False), ("optionalDependencies", False), ("devDependencies", True)):
            for name, spec in (data.get(section) or {}).items():
                out.append(_pkg("npm", name, _version(str(spec)), path, text, f'"{name}"', direct=True, dev=dev))
    if node := (data.get("engines") or {}).get("node"):
        out.append(_pkg("runtime", "node", _version(str(node)), path, text, '"node"', direct=True))
    return out


# --- Python ---

def _toml_packages(ecosystem: str, path: Path, text: str, direct: set[str]) -> list[Package]:
    data = tomllib.loads(text)
    out, pos = [], 0
    for entry in data.get("package") or []:
        name = entry.get("name", "")
        needle = f'name = "{name}"'
        line = _line(text, needle, pos)
        pos = text.find(needle, pos) + 1 if line else pos
        key = pypi_name(name) if ecosystem == "pypi" else name
        source = entry.get("source") or {}
        if isinstance(source, dict) and (source.get("virtual") or source.get("editable")):
            continue  # the project itself
        out.append(Package(ecosystem=ecosystem, name=key, version=entry.get("version"),
                           direct=(key in direct) if direct else None,
                           dev=entry.get("category") == "dev",
                           declared_at=f"{path.name}:{line}" if line else path.name))
    return out


def _pyproject_direct(path: Path) -> set[str]:
    manifest = path.parent / "pyproject.toml"
    if not manifest.is_file():
        return set()
    data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    specs = list((data.get("project") or {}).get("dependencies") or [])
    for extra in ((data.get("project") or {}).get("optional-dependencies") or {}).values():
        specs += extra
    specs += list(((data.get("tool") or {}).get("poetry") or {}).get("dependencies") or {})
    return {pypi_name(re.split(r"[\s<>=!~;\[(]", s, maxsplit=1)[0]) for s in specs if s}


def uv_lock(path: Path, text: str) -> list[Package]:
    return _toml_packages("pypi", path, text, _pyproject_direct(path))


def poetry_lock(path: Path, text: str) -> list[Package]:
    return _toml_packages("pypi", path, text, _pyproject_direct(path))


_REQUIREMENT = re.compile(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?P<spec>[=<>!~][^;#]*)?")


def requirements(path: Path, text: str) -> list[Package]:
    dev = bool(re.search(r"dev|test|lint|doc", path.name))
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.strip().startswith(("#", "-")) or not (m := _REQUIREMENT.match(line)):
            continue
        out.append(Package(ecosystem="pypi", name=pypi_name(m["name"]), version=_version(m["spec"] or ""),
                           direct=True, dev=dev, declared_at=f"{path.name}:{n}"))
    return out


def pyproject(path: Path, text: str) -> list[Package]:
    """Declared ranges where no lockfile sits beside it; also the Python version."""
    data = tomllib.loads(text)
    project = data.get("project") or {}
    out = []
    if not any((path.parent / lock).is_file() for lock in ("uv.lock", "poetry.lock", "Pipfile.lock")):
        specs = [(s, False) for s in project.get("dependencies") or []]
        for extra, items in (project.get("optional-dependencies") or {}).items():
            specs += [(s, bool(re.search(r"dev|test|lint|doc", extra))) for s in items]
        for spec, dev in specs:
            if m := _REQUIREMENT.match(spec):
                out.append(_pkg("pypi", pypi_name(m["name"]), _version(m["spec"] or ""), path, text, f'"{spec}',
                                direct=True, dev=dev))
    if python := project.get("requires-python"):
        out.append(_pkg("runtime", "python", _version(python), path, text, "requires-python", direct=True))
    return out


def pipfile_lock(path: Path, text: str) -> list[Package]:
    data = json.loads(text)
    out = []
    for section, dev in (("default", False), ("develop", True)):
        for name, entry in (data.get(section) or {}).items():
            out.append(_pkg("pypi", pypi_name(name), _version(entry.get("version", "")), path, text, f'"{name}"',
                            dev=dev))
    return out


# --- Go, Rust, Ruby, PHP ---

_GO_REQUIRE = re.compile(r"^\s*(?:require\s+)?(?P<module>[a-z0-9.\-]+\.[a-z]{2,}/\S+)\s+(?P<version>v\S+)(?P<rest>.*)$")


def go_mod(path: Path, text: str) -> list[Package]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"^\s*(?:go|toolchain\s+go)\s*(\d+\.\d+(?:\.\d+)?)\s*$", line):
            out.append(Package(ecosystem="runtime", name="go", version=m[1], direct=True,
                               declared_at=f"{path.name}:{n}"))
        elif m := _GO_REQUIRE.match(line):
            out.append(Package(ecosystem="golang", name=m["module"], version=m["version"].lstrip("v"),
                               direct="// indirect" not in m["rest"], declared_at=f"{path.name}:{n}"))
    # "go" is the minimum language version, "toolchain" the Go actually used: keep the higher.
    pins = sorted((p for p in out if p.ecosystem == "runtime"), key=lambda p: _key(p.version))
    return [p for p in out if p.ecosystem != "runtime"] + pins[-1:]


def cargo_lock(path: Path, text: str) -> list[Package]:
    direct: set[str] = set()
    manifest = path.parent / "Cargo.toml"
    if manifest.is_file():
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            direct |= set(data.get(section) or {})
        direct |= set(((data.get("workspace") or {}).get("dependencies")) or {})
    return _toml_packages("cargo", path, text, direct)


def gemfile_lock(path: Path, text: str) -> list[Package]:
    direct = set(re.findall(r"^  ([A-Za-z0-9_.-]+)", text.split("DEPENDENCIES", 1)[1], re.M)) \
        if "DEPENDENCIES" in text else set()
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"^    (?P<name>[A-Za-z0-9_.-]+) \((?P<version>[^)]+)\)$", line):
            out.append(Package(ecosystem="gem", name=m["name"], version=m["version"].split("-")[0],
                               direct=m["name"] in direct if direct else None, declared_at=f"{path.name}:{n}"))
    return out


def composer_lock(path: Path, text: str) -> list[Package]:
    data = json.loads(text)
    out = []
    for section, dev in (("packages", False), ("packages-dev", True)):
        for entry in data.get(section) or []:
            name = entry.get("name", "")
            out.append(_pkg("composer", name, str(entry.get("version", "")).lstrip("v"), path, text,
                            f'"name": "{name}"', dev=dev))
    return out


# --- Java and .NET ---

_POM_NS = re.compile(r"\{[^}]*\}")


def pom_xml(path: Path, text: str) -> list[Package]:
    root = ElementTree.fromstring(text)
    for el in root.iter():
        el.tag = _POM_NS.sub("", el.tag)
    props = {el.tag: (el.text or "").strip() for p in root.findall("properties") for el in p}

    def resolve(value: str | None) -> str | None:
        return re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m[1], m[0]), value or "") or None

    out = []
    for dep in root.iter("dependency"):
        group, artifact = resolve(dep.findtext("groupId")), resolve(dep.findtext("artifactId"))
        if not group or not artifact:
            continue
        version = resolve(dep.findtext("version"))
        out.append(_pkg("maven", f"{group}:{artifact}", version if version and "${" not in version else None,
                        path, text, f"<artifactId>{dep.findtext('artifactId')}</artifactId>", direct=True,
                        dev=(dep.findtext("scope") or "") == "test"))
    for prop in ("maven.compiler.release", "maven.compiler.target", "java.version"):
        if props.get(prop):
            out.append(_pkg("runtime", "java", props[prop], path, text, f"<{prop}>", direct=True))
            break
    return out


# --- Gradle ---
#
# Gradle builds name their libraries in several ways: literal 'group:artifact:version' strings,
# strings that interpolate a version kept elsewhere ("g:a:$versions.x", from an ext block, a map in
# an applied script, or gradle.properties), map notation (group: 'g', name: 'a', version: '1'),
# and accessors into a version catalog or a libs map (libs.jackson.databind). A build file is read
# with what the build's own files define; nothing else (plugins, the network) is evaluated. The
# scripts are tokenized once, so every step is linear in their size. What cannot be worked out is
# still listed, with an unknown version, and said in a note: never dropped.

_GRADLE_MAX_BYTES = 2_000_000  # a build script or catalog larger than this is not read
_GRADLE_MAX_DEPTH = 16  # nested apply from: levels followed
_GRADLE_MAX_SCRIPTS = 256  # applied scripts read for one build file

_TOKEN = re.compile(r"""
    (?P<str>\"\"\"[\s\S]*?(?:\"\"\"|\Z)|'''[\s\S]*?(?:'''|\Z)|"(?:[^"\\\n]|\\.)*(?:"|$)|'(?:[^'\\\n]|\\.)*(?:'|$))
  | (?P<comment>//[^\n]*|/\*[\s\S]*?(?:\*/|\Z))
  | (?P<name>[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*)
  | (?P<num>\d[\w.]*)
  | (?P<op>==|!=|<=|>=|\+=|->|\?\.|[^\s\w])
""", re.X | re.M)  # unterminated strings and comments end at the line or file end: never rescanned
_GRADLE_COORD = re.compile(
    r"(?P<group>[A-Za-z$][\w.\-${}]*):(?P<artifact>[\w.\-${}]+)(?::(?P<version>[^:@]+))?(?::[\w.\-]+)?(?:@\w+)?")
_GRADLE_CONF = re.compile(
    r"(?i)(?:implementation|api|compileonly|runtimeonly|compile|runtime|classpath|processor|platform|kapt|ksp)$")
_SCOPE = re.compile(r"^(?:(?:rootProject|project)\.)?(?:ext\.|extra\.)?")
_DECL = {"def", "val", "var", "final", "String", "private"}
# Calls that wrap a coordinate without being its configuration: testImplementation platform('g:bom:1').
_WRAPPERS = {"platform", "enforcedPlatform", "listOf", "setOf", "arrayOf", "mutableListOf", "mutableSetOf",
             "testFixtures", "variantOf"}
_NOT_CONF = {"return", "in", "new", "if", "else", "assert", "throw", "println", "print", "case", "when", "is", "as",
             *_DECL}
_ACCESSOR_SUFFIX = {"get", "asProvider", "version"}  # libs.x.get(): still library x
_DYNAMIC_VERSION = re.compile(r"[\[\]\(\),+]|^latest\.")


class _Tok:
    __slots__ = ("kind", "text", "start")

    def __init__(self, kind: str, text: str, start: int) -> None:
        self.kind, self.text, self.start = kind, text, start


def _tokens(text: str) -> tuple[list[_Tok], list[int], list[int]]:
    """The script's tokens (comments left out), each one's enclosing open bracket, and each
    bracket's partner (-1 where there is none)."""
    toks = [_Tok(m.lastgroup or "", m[0], m.start()) for m in _TOKEN.finditer(text) if m.lastgroup != "comment"]
    parent, match = [-1] * len(toks), [-1] * len(toks)
    stack: list[int] = []
    for i, t in enumerate(toks):
        parent[i] = stack[-1] if stack else -1
        if t.kind == "op" and t.text in ("(", "[", "{"):
            stack.append(i)
        elif t.kind == "op" and t.text in (")", "]", "}") and stack:
            j = stack.pop()
            match[i], match[j] = j, i
            parent[i] = stack[-1] if stack else -1
    return toks, parent, match


def _str_value(tok: _Tok) -> tuple[str, bool]:
    """A string token's content, and whether it interpolates ($ is live only in double quotes)."""
    s, q = tok.text, tok.text[0]
    width = 3 if s.startswith(q * 3) and len(s) >= 3 else 1
    body = s[width:]
    if len(body) >= width and body.endswith(q * width):
        body = body[:-width]
    return body, q == '"'


def _expr(tok: _Tok) -> str | None:
    """One value token as kept for later resolution: a string ("$..." kept for interpolation; a $ in
    single quotes escaped), a reference to another name (as ${name}), or None."""
    if tok.kind == "str":
        body, live = _str_value(tok)
        return body if live else body.replace("$", "\\$")
    if tok.kind == "name" and tok.text not in ("true", "false", "null"):
        return "${" + tok.text + "}"
    return None


def _ends_statement(text: str, toks: list[_Tok], i: int) -> bool:
    """Whether token i is the last of its statement."""
    if i + 1 >= len(toks):
        return True
    t, nxt = toks[i], toks[i + 1]
    return nxt.text in (";", "}") or "\n" in text[t.start + len(t.text):nxt.start]


def _starts_statement(text: str, toks: list[_Tok], i: int) -> bool:
    if i == 0:
        return True
    prev = toks[i - 1]
    return prev.text in ("{", ";", "}") or "\n" in text[prev.start + len(prev.text):toks[i].start]


def _map_entries(toks: list[_Tok], parent: list[int], open_: int, close: int) -> dict[str, str | None]:
    """[k: v, ...] or mapOf("k" to v, ...): each key and its value (None when not a plain value)."""
    out: dict[str, str | None] = {}
    entry: list[_Tok] = []
    for i in range(open_ + 1, close + 1):
        if i == close or (toks[i].text == "," and parent[i] == open_):
            if len(entry) >= 3 and entry[0].kind in ("name", "str") and entry[1].text in (":", "to"):
                key = _str_value(entry[0])[0] if entry[0].kind == "str" else entry[0].text
                out[key] = _expr(entry[2]) if len(entry) == 3 else None
            entry = []
        else:
            entry.append(toks[i])
    return out


def _script_vars(text: str, into: dict, kotlin: bool) -> None:
    """Add to `into` what a build script assigns: scalars, and maps of versions or coordinates.
    A name the script assigns twice with values that differ (if/else branches, say) is unknown:
    which branch runs is decided when the build runs, so neither is assumed."""
    toks, parent, match = _tokens(text)
    assigned: set[tuple[int, str]] = set()
    ambiguous: set[tuple[int, str]] = set()

    def put(target: dict, key: str, value: str | None) -> None:
        here = (id(target), key)
        if here in assigned and (here in ambiguous or _interpolate(target.get(key), into, kotlin)
                                 != _interpolate(value, into, kotlin)):
            ambiguous.add(here)
            value = None
        assigned.add(here)
        target[key] = value

    n = len(toks)
    for i, t in enumerate(toks):
        if t.kind != "name" or t.text in _DECL:
            continue
        # set("name", value), ext.set(...), extra.set(...)
        if t.text in ("set", "ext.set", "extra.set", "project.ext.set") and i + 4 < n and toks[i + 1].text == "(" \
                and toks[i + 2].kind == "str" and toks[i + 3].text == ",":
            close = match[i + 1]
            put(into, _str_value(toks[i + 2])[0], _expr(toks[i + 4]) if close == i + 5 else None)
            continue
        # val name by extra(value)
        if i + 4 < n and toks[i + 1].text == "by" and toks[i + 2].text == "extra" and toks[i + 3].text == "(":
            put(into, t.text, _expr(toks[i + 4]) if match[i + 3] == i + 5 else None)
            continue
        start = i - 1 if i and toks[i - 1].text in _DECL else i
        if not _starts_statement(text, toks, start):
            continue
        lhs, k = _SCOPE.sub("", t.text), i + 1
        key = None
        if k + 2 < n and toks[k].text == "[" and toks[k + 1].kind == "str" and toks[k + 2].text == "]":
            key, k = _str_value(toks[k + 1])[0], k + 3
        if k + 1 >= n or toks[k].text not in ("=", "+="):
            continue
        op, v = toks[k].text, k + 1
        if lhs in ("ext", "extra") and key:
            lhs, key = key, None
        parts = lhs.split(".") + ([key] if key else [])
        opener = v if toks[v].text == "[" else v + 1 if (
            toks[v].text in ("mapOf", "mutableMapOf", "hashMapOf", "linkedMapOf") and v + 1 < n
            and toks[v + 1].text == "(") else None
        if opener is not None and len(parts) == 1:
            close = match[opener]
            body = range(opener + 1, close if close > 0 else n)
            if toks[opener].text == "[" and not any(toks[j].text == ":" and parent[j] == opener for j in body):
                continue  # a list, not a map: read where it is used as a dependency
            entries = _map_entries(toks, parent, opener, close if close > 0 else n)
            existing = into.get(parts[0])
            if op == "+=" and isinstance(existing, dict):
                existing.update(entries)
            else:
                into[parts[0]] = entries
            continue
        value = _expr(toks[v]) if _ends_statement(text, toks, v) else None
        if value and (ref := re.fullmatch(r"\$\{(.+)\}", value)) and isinstance(_lookup(into, ref[1]), dict):
            into[".".join(parts)] = _lookup(into, ref[1])  # another name for a map (ext.x = rootProject.x)
            continue
        if len(parts) == 2 and isinstance(into.get(parts[0]), dict):
            put(into[parts[0]], parts[1], value)
        else:
            put(into, ".".join(parts), value)


def _lookup(scope: dict, chain: str) -> str | None | dict:
    chain = _SCOPE.sub("", chain)
    if chain in scope:
        return scope[chain]
    head, _, rest = chain.partition(".")
    value = scope.get(head)
    if isinstance(value, dict) and rest:
        return value.get(rest)
    return None


def _interpolate(raw: str | None, scope: dict, kotlin: bool, depth: int = 0) -> str | None:
    """`raw` with its $name, $map.key and ${...} references filled in; None if any is unknown.
    Kotlin templates take one name ($a.b is $a then ".b"); Groovy's take a dotted chain."""
    if raw is None or depth > 8:
        return None
    missing = False

    def fill(m: re.Match[str]) -> str:
        nonlocal missing
        value = _lookup(scope, m["braced"] or m["bare"])
        resolved = _interpolate(value, scope, kotlin, depth + 1) if isinstance(value, str) else None
        if resolved is None:
            missing = True
            return m[0]
        return resolved
    bare = r"[A-Za-z_]\w*" if kotlin else r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*"
    out = re.sub(r"(?<!\\)\$(?:\{(?P<braced>[^}]+)\}|(?P<bare>" + bare + "))", fill, raw)
    return None if missing else out.replace("\\$", "$")


def _gradle_root(path: Path) -> Path:
    """The folder of the build `path` belongs to: the nearest one up with a settings script,
    stopping at the repository's top; the build file's own folder if there is none."""
    for folder in (path.parent, *path.parent.parents):
        if (folder / "settings.gradle").is_file() or (folder / "settings.gradle.kts").is_file():
            return folder
        if (folder / ".git").exists():
            break
    return path.parent


def _label(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix() if path.is_relative_to(root) else path.name


def _read_build_file(path: Path, root: Path, notes: list[str]) -> str | None:
    """A file of the build, or None (with a note) when it is outside the build or too large."""
    label = _label(path, root)
    if not path.resolve().is_relative_to(root.resolve()):
        notes.append(f"{label} points outside the build and was not read.")
        return None
    if path.stat().st_size > _GRADLE_MAX_BYTES:
        notes.append(f"{label} is larger than {_GRADLE_MAX_BYTES // 1_000_000} MB and was not read.")
        return None
    return path.read_text(encoding="utf-8", errors="ignore")


def _apply_refs(text: str) -> list[tuple[str | None, bool, str]]:
    """What `apply from:` names in a script: (path text or None if computed, interpolates, base),
    base being 'root' for rootProject.file(...) and 'project' otherwise."""
    toks, _, _ = _tokens(text)
    out: list[tuple[str | None, bool, str]] = []
    n = len(toks)
    for i, t in enumerate(toks):
        if t.text != "apply":
            continue
        k = i + 2 if i + 1 < n and toks[i + 1].text == "(" else i + 1
        if not (k + 1 < n and toks[k].text == "from" and toks[k + 1].text in (":", "=")):
            continue
        k += 2
        base = "project"
        if k + 1 < n and toks[k].text in ("file", "project.file", "rootProject.file") and toks[k + 1].text == "(":
            base, k = ("root" if toks[k].text.startswith("rootProject") else "project"), k + 2
        if k < n and toks[k].kind == "str":
            out.append((*_str_value(toks[k]), base))
        else:
            out.append((None, False, base))
    return out


def _applied(text: str, label: str, project_dir: Path, root: Path, seen: set[Path],
             notes: list[str]) -> list[tuple[Path, str]]:
    """The scripts a script applies (apply from: ...), with their text, in the order Gradle runs
    them (depth first). Paths resolve against the project's folder, as Gradle's project.file()
    does, also inside an applied script. Only files of the build are read; what is not followed is
    said in `notes`."""
    def targets(script_text: str, script_label: str) -> list[Path]:
        out = []
        for ref, live, base in _apply_refs(script_text):
            def skip(why: str, shown: str | None = ref) -> None:
                notes.append(f"{script_label}: apply from {shown!r} not followed ({why}).")
            if ref is None:
                skip("the path is computed when the build runs", "<expression>")
                continue
            path = ref
            if live:
                path = re.sub(r"\$\{?(?:rootDir|rootProject\.projectDir|rootProject\.rootDir)\}?",
                              lambda _: root.as_posix(), path)
                path = re.sub(r"\$\{?(?:projectDir|project\.projectDir)\}?", lambda _: project_dir.as_posix(), path)
            path = path.replace("\\\\", "/").replace("\\", "/")
            if re.match(r"(?i)[a-z][a-z0-9+.\-]*://", path):
                skip("a URL; nothing is fetched")
            elif "$" in path:
                skip("it uses a value set when the build runs")
            elif re.match(r"[A-Za-z]:/", path) and os.name != "nt":
                skip("a Windows drive path")
            else:
                script = ((root if base == "root" else project_dir) / path).resolve()
                if not script.is_relative_to(root.resolve()):
                    skip("outside the build")
                elif not script.is_file():
                    skip("not found")
                else:
                    out.append(script)
        return out

    out: list[tuple[Path, str]] = []
    stack = [(p, 1) for p in reversed(targets(text, label))]
    while stack:
        script, depth = stack.pop()
        if script in seen:
            continue  # applied already: a cycle, or applied twice
        seen.add(script)
        if depth > _GRADLE_MAX_DEPTH:
            notes.append(f"apply from: is nested more than {_GRADLE_MAX_DEPTH} levels deep; "
                         f"{_label(script, root)} and what it applies were not read.")
            continue
        if len(out) >= _GRADLE_MAX_SCRIPTS:
            notes.append(f"More than {_GRADLE_MAX_SCRIPTS} scripts are applied; the rest were not read.")
            break
        script_text = _read_build_file(script, root, notes)
        if script_text is None:
            continue
        out.append((script, script_text))
        stack += [(p, depth + 1) for p in reversed(targets(script_text, _label(script, root)))]
    return out


def _gradle_scope(path: Path, text: str, root: Path, notes: list[str]) -> dict:
    """What the build's own scripts define, as seen from build file `path`."""
    scope: dict = {}
    props = root / "gradle.properties"
    if props.is_file() and (props_text := _read_build_file(props, root, notes)) is not None:
        for line in props_text.splitlines():
            if (m := re.match(r"\s*([\w.\-]+)\s*[=:]\s*(.*?)\s*$", line)) and not line.lstrip().startswith(("#", "!")):
                scope[m[1]] = m[2].replace("$", "\\$")  # a properties value is text: no interpolation
    seen: set[Path] = {path.resolve()}
    scripts: list[tuple[Path, str]] = []
    for name in ("build.gradle", "build.gradle.kts"):
        top = root / name
        if top.is_file() and top.resolve() not in seen:
            seen.add(top.resolve())
            if (top_text := _read_build_file(top, root, notes)) is not None:
                scripts += [*_applied(top_text, name, root, root, seen, notes), (top, top_text)]
    scripts += _applied(text, _label(path, root), path.parent, root, seen, notes)
    for script, script_text in scripts:
        _script_vars(script_text, scope, script.suffix == ".kts")
    _script_vars(text, scope, path.suffix == ".kts")
    return scope


def _accessor(alias: str) -> str:
    return re.sub(r"[-_.]", ".", alias)


def _catalog(root: Path, notes: list[str]) -> tuple[dict[str, tuple[str, str | None]], dict[str, list[str]]]:
    """gradle/libs.versions.toml as (alias -> (group:artifact, version), bundle -> aliases), with
    aliases in accessor form (jackson-databind -> jackson.databind). An entry that is not a library
    is skipped with a note; references to it are then listed as unresolved."""
    path = root / "gradle" / "libs.versions.toml"
    label = "gradle/libs.versions.toml"
    if not path.is_file() or (text := _read_build_file(path, root, notes)) is None:
        return {}, {}
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise Unreadable(f"{label} is not valid TOML ({exc})") from exc
    sections = {s: data.get(s, {}) for s in ("versions", "libraries", "bundles")}
    for section, value in sections.items():
        if not isinstance(value, dict):
            raise Unreadable(f"{label}: [{section}] is not a table")
    versions = sections["versions"]

    def version(v: object, depth: int = 0) -> str | None:
        if isinstance(v, str):
            return v
        if isinstance(v, dict) and depth < 4:
            if isinstance(v.get("ref"), str):
                return version(versions.get(v["ref"]), depth + 1)
            for key in ("prefer", "require", "strictly"):  # prefer is what resolves when it fits
                if isinstance(v.get(key), str):
                    return str(v[key])
        return None

    libraries: dict[str, tuple[str, str | None]] = {}
    origin: dict[str, str] = {}
    for alias, entry in sections["libraries"].items():
        coord: tuple[str, str | None] | None = None
        if isinstance(entry, str):
            parts = entry.split(":")
            if len(parts) in (2, 3) and all(parts[:2]):
                coord = (f"{parts[0]}:{parts[1]}", parts[2] if len(parts) == 3 else None)
        elif isinstance(entry, dict):
            module, group, name = entry.get("module"), entry.get("group"), entry.get("name")
            if isinstance(module, str) and module.count(":") == 1 and all(module.split(":")):
                coord = (module, version(entry.get("version")))
            elif module is None and isinstance(group, str) and isinstance(name, str) and group and name:
                coord = (f"{group}:{name}", version(entry.get("version")))
        if coord is None:
            notes.append(f"{label}: library {alias!r} does not name a group and artifact; skipped.")
            continue
        key = _accessor(alias)
        if key in libraries:
            notes.append(f"{label}: libraries {origin[key]!r} and {alias!r} are the same accessor (libs.{key}); "
                         f"the first is used.")
            continue
        libraries[key], origin[key] = coord, alias
    bundles: dict[str, list[str]] = {}
    for bundle, aliases in sections["bundles"].items():
        if not isinstance(aliases, list) or not all(isinstance(a, str) for a in aliases):
            notes.append(f"{label}: bundle {bundle!r} is not a list of library names; skipped.")
            continue
        bundles[_accessor(bundle)] = [_accessor(a) for a in aliases]
    return libraries, bundles


def _coordinate(coord: str, scope: dict, kotlin: bool, live: bool) -> tuple[str, str | None] | None:
    """(group:artifact, version) of a dependency string; the version None when it is not given
    or cannot be resolved. None when the string is not a coordinate."""
    m = _GRADLE_COORD.fullmatch(coord)
    if not m:
        return None
    if not live:  # '...' does not interpolate: a $ left in it is not a version
        return f"{m['group']}:{m['artifact']}", m["version"] if m["version"] and "$" not in m["version"] else None
    group = _interpolate(m["group"], scope, kotlin) or m["group"]
    artifact = _interpolate(m["artifact"], scope, kotlin) or m["artifact"]
    return f"{group}:{artifact}", _interpolate(m["version"], scope, kotlin) if m["version"] else None


def _fixed(version: str | None) -> tuple[str | None, bool]:
    """A declared version as one version, and whether it was dynamic. '1.0!!' (strictly 1.0) is
    1.0; a range, '1.+' or 'latest.release' is no one version."""
    if not version:
        return None, False
    if "!!" in version:
        strict, _, prefer = version.partition("!!")
        version = prefer or strict
    return (None, True) if _DYNAMIC_VERSION.search(version) else (version, False)


def _context(toks: list[_Tok], parent: list[int], match: list[int], i: int,
             depth: int = 0) -> tuple[str, str] | None:
    """What token i is an argument of: ('conf', configuration) for a dependency declaration,
    ('const', name) for an element of a value assigned to a name, or None (a comparison, a map
    value, an expression)."""
    if depth > 32 or i <= 0:
        return None
    prev = toks[i - 1]
    if prev.kind == "name":  # command form: implementation 'g:a:1'
        seg = prev.text.rsplit(".", 1)[-1]
        return None if seg in _NOT_CONF else ("conf", seg)
    if prev.text in ("(", ",", "["):
        k = parent[i]
        if k < 0:
            return None
        if toks[k].text == "[":
            return _context(toks, parent, match, k, depth + 1)
        if toks[k].text == "(" and k > 0:
            callee = toks[k - 1]
            if callee.kind == "str":  # Kotlin: "implementation"("g:a:1")
                return ("conf", _str_value(callee)[0])
            if callee.kind == "name":
                seg = callee.text.rsplit(".", 1)[-1]
                if seg in _WRAPPERS:
                    return _context(toks, parent, match, k - 1, depth + 1)
                return None if seg in _NOT_CONF else ("conf", seg)
        return None
    if prev.text in ("=", "+=") and i >= 2 and toks[i - 2].kind == "name":
        return ("const", _SCOPE.sub("", toks[i - 2].text))
    if prev.text == "+" and i >= 2:  # a + [b]: the context of the whole sum
        j = i - 2
        if toks[j].text in (")", "]") and match[j] >= 0:
            j = match[j] - (1 if toks[match[j]].text == "(" and match[j] > 0 and toks[match[j] - 1].kind == "name" else 0)
        return _context(toks, parent, match, j, depth + 1)
    return None


def gradle(path: Path, text: str) -> list[Package]:
    return gradle_read(path, text)[0]


def gradle_read(path: Path, text: str) -> tuple[list[Package], list[str]]:
    """The packages a Gradle build file declares, and notes on what could not be read or settled."""
    notes: list[str] = []
    if len(text) > _GRADLE_MAX_BYTES:
        return [], [f"{path.name} is larger than {_GRADLE_MAX_BYTES // 1_000_000} MB and was not read."]
    kotlin = path.suffix == ".kts"
    root = _gradle_root(path)
    label = _label(path, root)
    scope = _gradle_scope(path, text, root, notes)
    libraries, bundles = _catalog(root, notes)
    # Maps whose values are coordinates can be named like a catalog: libs.jose4j, deps.jetty.
    maps = {"libs"} | {k for k, v in scope.items() if isinstance(v, dict)
                       and any(isinstance(x, str) and _GRADLE_COORD.fullmatch(x) for x in v.values())}

    def from_map(head: str, accessor: str) -> list[tuple[str, str | None]]:
        """What head.<accessor> names. A shorter prefix is taken only when what follows it is an
        accessor suffix (libs.x.get()), so an undefined libs.kotlin.stdlib is not libs.kotlin."""
        parts = accessor.split(".")
        mapping: dict = scope[head] if isinstance(scope.get(head), dict) else {}
        for n in range(len(parts), 0, -1):
            if any(rest not in _ACCESSOR_SUFFIX for rest in parts[n:]):
                break
            key = ".".join(parts[:n])
            if key in mapping:
                raw = mapping[key]
                coord = _coordinate(raw, scope, kotlin, True) if isinstance(raw, str) else None
                return [coord] if coord else [(f"{head}.{key}", None)]
            if head == "libs" and key in libraries:
                return [libraries[key]]
            if head == "libs" and key.startswith("bundles.") and key[8:] in bundles:
                return [libraries.get(a, (f"libs.{a}", None)) for a in bundles[key[8:]]]
        return [(f"{head}.{accessor}", None)]  # not defined by the build's files: listed, not dropped

    toks, parent, match = _tokens(text)
    line_starts = [0] + [m.end() for m in re.finditer("\n", text)]
    n = len(toks)
    # (name, version, context, line, versionless): every library-like thing in a declaring context
    found: list[tuple[str, str | None, tuple[str, str], int, bool]] = []
    for i, t in enumerate(toks):
        items: list[tuple[str, str | None]] = []
        versionless = False
        if t.kind == "str":
            body, live = _str_value(t)
            if ":" in body and (coord := _coordinate(body, scope, kotlin, live)):
                items, versionless = [coord], body.count(":") < 2
        elif t.kind == "name" and "." in t.text and t.text.split(".", 1)[0] in maps \
                and not (i + 1 < n and toks[i + 1].text in ("=", "+=")):
            head, accessor = t.text.split(".", 1)
            if head == "libs" and accessor.split(".")[0] in ("versions", "plugins"):
                continue
            if head == "libs" and accessor in ("findLibrary", "findBundle") and i + 2 < n \
                    and toks[i + 1].text == "(" and toks[i + 2].kind == "str":
                accessor = ("bundles." if accessor == "findBundle" else "") + _accessor(_str_value(toks[i + 2])[0])
            items = from_map(head, accessor)
        elif t.text == "group" and i + 6 < n and toks[i + 1].text in (":", "=") and toks[i + 2].kind == "str" \
                and toks[i + 3].text == "," and toks[i + 4].text == "name" and toks[i + 5].text in (":", "=") \
                and toks[i + 6].kind == "str":  # map notation: group: 'g', name: 'a', version: '1'
            (group, live), (artifact, _) = _str_value(toks[i + 2]), _str_value(toks[i + 6])
            version = None
            if i + 10 < n and toks[i + 7].text == "," and toks[i + 8].text == "version" and toks[i + 10].kind == "str":
                version = _str_value(toks[i + 10])[0]
            coord = _coordinate(f"{group}:{artifact}" + (f":{version}" if version else ""), scope, kotlin, live)
            items, versionless = ([coord] if coord else []), version is None
        if items and (ctx := _context(toks, parent, match, i)):
            line = bisect.bisect_right(line_starts, t.start)
            found += [(name, version, ctx, line, versionless) for name, version in items]

    # A list or value assigned to a name is declared where the name is used: its configurations,
    # through other names it is part of, decide whether it is test-only.
    consts = {ctx[1] for _, _, ctx, _, _ in found if ctx[0] == "const"}
    used_as: dict[str, set[str]] = {c: set() for c in consts}
    part_of: dict[str, set[str]] = {c: set() for c in consts}
    for i, t in enumerate(toks):
        name = _SCOPE.sub("", t.text) if t.kind == "name" else ""
        if name in consts and not (i + 1 < n and toks[i + 1].text in ("=", "+=")):
            if (ctx := _context(toks, parent, match, i)) and ctx[0] == "conf":
                used_as[name].add(ctx[1])
            elif ctx and ctx[0] == "const" and ctx[1] != name:
                part_of[name].add(ctx[1])

    def confs(const: str, seen: set[str]) -> set[str]:
        out = set(used_as.get(const, ()))
        for whole in part_of.get(const, ()):
            if whole not in seen:
                out |= confs(whole, seen | {whole})
        return out

    out: list[Package] = []
    dynamic: dict[str, str] = {}
    unused: set[str] = set()
    for name, raw_version, (kind, where), line, versionless in found:
        configurations = {where} if kind == "conf" else confs(where, {where})
        if versionless and not any(_GRADLE_CONF.search(c) for c in configurations):
            continue  # 'a:b' outside a dependency configuration may be a task path or a label
        if kind == "const" and not configurations:
            unused.add(where)
        version, is_dynamic = _fixed(raw_version)
        if is_dynamic and raw_version:
            dynamic[name] = raw_version
        out.append(Package(ecosystem="maven", name=name, version=version, direct=True,
                           dev=bool(configurations) and all(c.lower().startswith("test") for c in configurations),
                           declared_at=f"{path.name}:{line}"))
    out.sort(key=lambda p: int(p.declared_at.rsplit(":", 1)[1]))
    if dynamic:
        notes.append(f"{label}: dynamic versions or ranges, listed with an unknown version: "
                     + ", ".join(f"{k} ({v})" for k, v in sorted(dynamic.items())) + ".")
    if unused:
        notes.append(f"{label}: {', '.join(sorted(unused))} list libraries but are not used in this file, so whether "
                     f"they are test-only is not known; they are listed as shipped.")
    for n_, line_text in enumerate(text.splitlines(), 1):
        if java := re.search(r"(?:languageVersion|JavaVersion)\D{0,20}?(\d{1,2})\b", line_text):
            out.append(Package(ecosystem="runtime", name="java", version=java[1], direct=True,
                               declared_at=f"{path.name}:{n_}"))
    return out, notes


def nuget_lock(path: Path, text: str) -> list[Package]:
    out = []
    for framework in (json.loads(text).get("dependencies") or {}).values():
        for name, entry in framework.items():
            out.append(_pkg("nuget", name, entry.get("resolved"), path, text, f'"{name}"',
                            direct=entry.get("type") == "Direct"))
    return out


def csproj(path: Path, text: str) -> list[Package]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.search(r'<PackageReference\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?', line):
            out.append(Package(ecosystem="nuget", name=m[1], version=m[2], direct=True,
                               declared_at=f"{path.name}:{n}"))
        if m := re.search(r"<TargetFrameworks?>[^<]*?net(\d+\.\d+)", line):
            out.append(Package(ecosystem="runtime", name="dotnet", version=m[1], direct=True,
                               declared_at=f"{path.name}:{n}"))
    return out


# --- Runtimes pinned outside a package manifest ---

# Official image names and the runtime their tag versions.
_IMAGES = {
    "node": "node", "python": "python", "golang": "go", "eclipse-temurin": "java", "openjdk": "java",
    "amazoncorretto": "java", "maven": "java", "gradle": "java", "dotnet/aspnet": "dotnet",
    "dotnet/runtime": "dotnet", "dotnet/sdk": "dotnet",
}


def dockerfile(path: Path, text: str) -> list[Package]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        m = re.match(r"^\s*FROM\s+(?:--platform=\S+\s+)?(?P<image>[^\s:@]+)(?::(?P<tag>[^\s@]+))?", line, re.I)
        if not m:
            continue
        image = m["image"].split("/", 1)[1] if m["image"].startswith("mcr.microsoft.com/") else m["image"]
        image = image.removeprefix("library/").removeprefix("docker.io/library/")
        runtime = _IMAGES.get(image)
        if runtime and m["tag"] and (version := _version(m["tag"])):
            if runtime == "java" and image in ("maven", "gradle"):
                found = re.search(r"(?:jdk|temurin|corretto)-?(\d+)", m["tag"])
                version = found[1] if found else None
            if version:
                out.append(Package(ecosystem="runtime", name=runtime, version=version, direct=True,
                                   declared_at=f"{path.name}:{n}"))
    return out


def version_file(runtime: str) -> Reader:
    def read(path: Path, text: str) -> list[Package]:
        version = _version(text.strip().splitlines()[0]) if text.strip() else None
        return [Package(ecosystem="runtime", name=runtime, version=version, direct=True,
                        declared_at=f"{path.name}:1")] if version else []
    return read


_TOOL_VERSIONS = {"nodejs": "node", "node": "node", "python": "python", "golang": "go", "go": "go",
                  "java": "java", "dotnet": "dotnet", "dotnet-core": "dotnet"}


def tool_versions(path: Path, text: str) -> list[Package]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        parts = line.split()
        if len(parts) >= 2 and parts[0] in _TOOL_VERSIONS and (version := _version(parts[1])):
            out.append(Package(ecosystem="runtime", name=_TOOL_VERSIONS[parts[0]], version=version, direct=True,
                               declared_at=f"{path.name}:{n}"))
    return out


# --- SBOMs ---

_PURL = re.compile(r"^pkg:(?P<type>[^/]+)/(?P<path>[^@?#]+)(?:@(?P<version>[^?#]+))?")


def from_purl(purl: str) -> tuple[str, str, str | None] | None:
    """(ecosystem, name, version) from a package URL. Maven names become group:artifact."""
    if not (m := _PURL.match(purl)):
        return None
    from urllib.parse import unquote
    name = unquote(m["path"])
    ecosystem = m["type"]
    if ecosystem == "maven":
        name = name.replace("/", ":")
    elif ecosystem == "pypi":
        name = pypi_name(name)
    return ecosystem, name, unquote(m["version"]) if m["version"] else None


def sbom(path: Path, text: str) -> list[Package]:
    """CycloneDX or SPDX JSON. Only components with a package URL are read."""
    data = json.loads(text)
    out = []
    entries = [c.get("purl") for c in data.get("components") or []]
    for p in data.get("packages") or []:  # SPDX
        purl = next((r.get("referenceLocator") for r in p.get("externalRefs") or []
                     if r.get("referenceType") == "purl"), None)
        entries.append(purl)
    for purl in entries:
        if purl and (parsed := from_purl(purl)):
            ecosystem, pname, version = parsed
            out.append(_pkg(ecosystem, pname, version, path, text, purl))
    return out


# --- Which reader for which file ---

READERS: dict[str, Reader] = {
    "package-lock.json": package_lock, "npm-shrinkwrap.json": package_lock, "pnpm-lock.yaml": pnpm_lock,
    "yarn.lock": yarn_lock, "bun.lock": bun_lock, "bun.lockb": bun_lockb, "package.json": package_json,
    "uv.lock": uv_lock, "poetry.lock": poetry_lock, "Pipfile.lock": pipfile_lock, "pyproject.toml": pyproject,
    "go.mod": go_mod, "Cargo.lock": cargo_lock, "Gemfile.lock": gemfile_lock, "composer.lock": composer_lock,
    "pom.xml": pom_xml, "build.gradle": gradle, "build.gradle.kts": gradle, "packages.lock.json": nuget_lock,
    ".nvmrc": version_file("node"), ".node-version": version_file("node"),
    ".python-version": version_file("python"), ".tool-versions": tool_versions,
    "bom.json": sbom, "sbom.json": sbom,
}


def reader_for(path: Path) -> Reader | None:
    name = path.name
    if name in READERS:
        return READERS[name]
    if re.fullmatch(r"requirements[\w.-]*\.(?:txt|in)", name):
        return requirements
    if name.endswith((".cdx.json", ".spdx.json", ".bom.json")):
        return sbom
    if name.endswith(".csproj") or name.endswith(".fsproj"):
        return csproj
    if name == "Dockerfile" or name.endswith((".Dockerfile", ".dockerfile")) or name.startswith("Dockerfile."):
        return dockerfile
    return None


# --- Versions ---

def _version(spec: str) -> str | None:
    """The lowest version a pin or range allows: '>=22' -> '22', '^1.2.3' -> '1.2.3', '24-alpine' -> '24'."""
    m = re.search(r"\d+(?:\.\d+)*", spec)
    return m[0] if m else None
