"""Readers for dependency lockfiles, manifests, runtime pins and SBOMs.

Each reader takes a file's path and text and returns the packages it declares, with the line
that declares each, so a finding can point at the line to change. Readers never resolve
anything over the network: what the files say is what is reported.
"""

from __future__ import annotations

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


# Gradle builds name their libraries three ways: literal 'group:artifact:version' strings,
# strings that interpolate a version kept elsewhere in the build ("g:a:$versions.x", from an
# ext block, a versions map in an applied script, or gradle.properties), and accessors into a
# version catalog or a libs map (libs.jackson.databind). A build file is read with what the
# build's own scripts define; nothing outside the build (plugins, the network) is evaluated.
# A coordinate whose version cannot be worked out is still listed, with an unknown version.

_GRADLE_STRING = re.compile(r"""(?P<conf>\w+)\s*\(?\s*(?P<q>['"])(?P<coord>[^'"\s]+?)(?P=q)""")
_GRADLE_COORD = re.compile(r"(?P<group>[\w.\-${}]+):(?P<artifact>[\w.\-${}]+)(?::(?P<version>[^:@]+))?(?::[\w.\-]+)?(?:@\w+)?")
_GRADLE_CONF = re.compile(r"(?i)(?:implementation|api|compileonly|runtimeonly|compile|runtime|classpath|processor|platform|kapt|ksp)$")
_GRADLE_REF = re.compile(r"(?:(?P<conf>\w+)\s*\(?\s*)?\blibs((?:\.[A-Za-z_]\w*)+)")
_GRADLE_APPLY = re.compile(r"""apply\s*\(?\s*from\s*[:=]\s*(?:file\(\s*)?(['"])(?P<path>[^'"]+)\1""")
_GROOVY_STRING = re.compile(r'"""(?:.|\n)*?"""|\'\'\'(?:.|\n)*?\'\'\'|"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')
_SCRIPT_TOKEN = re.compile(_GROOVY_STRING.pattern + r"|//[^\n]*|/\*(?:.|\n)*?\*/")
_SCOPE = re.compile(r"^(?:(?:rootProject|project)\.)?(?:ext\.|extra\.)?")
_ASSIGN = re.compile(r"""(?m)^[ \t]*(?:(?:def|val|var|String|final)\s+)?(?P<lhs>[A-Za-z_][\w.]*(?:\[\s*['"][\w.\-]+['"]\s*\])?)\s*(?P<op>\+?=)(?!=)\s*""")
_EXTRA_SET = re.compile(r"""(?:\bset|\bextra\.set|\bext\.set)\s*\(\s*['"](?P<name>[\w.\-]+)['"]\s*,\s*""")
_BY_EXTRA = re.compile(r"""\bval\s+(?P<name>\w+)\s+by\s+extra\s*\(\s*""")


def _blank_comments(text: str) -> str:
    """The text with comments replaced by spaces (newlines kept, so line numbers still hold)."""
    def blank(m: re.Match[str]) -> str:
        s = m[0]
        return re.sub(r"[^\n]", " ", s) if s.startswith("/") else s
    return _SCRIPT_TOKEN.sub(blank, text)


def _literal(expr: str) -> tuple[str, bool] | None:
    """A string literal's content and whether it interpolates ($ is live only in double quotes)."""
    expr = expr.strip()
    if m := _GROOVY_STRING.fullmatch(expr):
        quote = m[0][0]
        width = 3 if m[0].startswith(quote * 3) else 1
        return m[0][width:-width], quote == '"'
    return None


def _expression(expr: str) -> str | None:
    """A value as it is kept for later resolution: a string literal ("$..." kept for interpolation),
    a reference to another variable (as ${name}), or None when it is computed some other way."""
    if (lit := _literal(expr)) is not None:
        text, live = lit
        return text if live else text.replace("$", "\\$")
    expr = expr.strip()
    if re.fullmatch(r"[A-Za-z_][\w.]*", expr) and expr not in ("true", "false", "null"):
        return "${" + expr + "}"
    return None


def _balanced(text: str, start: int, open_: str, close: str) -> int:
    """The index just past the bracket that closes the one at `start`, skipping strings."""
    depth, i = 0, start
    while i < len(text):
        if m := _GROOVY_STRING.match(text, i):
            i = m.end()
            continue
        if text[i] == open_:
            depth += 1
        elif text[i] == close:
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(text)


def _split_top(body: str) -> list[str]:
    """`body` split at the commas that are not inside brackets or strings."""
    parts, depth, last, i = [], 0, 0, 0
    while i < len(body):
        if m := _GROOVY_STRING.match(body, i):
            i = m.end()
            continue
        c = body[i]
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            parts.append(body[last:i])
            last = i + 1
        i += 1
    parts.append(body[last:])
    return [p.strip() for p in parts if p.strip()]


def _map_entries(body: str, kotlin: bool) -> dict[str, str | None]:
    out: dict[str, str | None] = {}
    for part in _split_top(body):
        sep = re.match(r"""\s*(['"]?)(?P<key>[\w.\-]+)\1\s*""" + (r"to\b" if kotlin else ":"), part)
        if sep:
            out[sep["key"]] = _expression(part[sep.end():])
    return out


def _line_end(text: str, start: int) -> str:
    end = text.find("\n", start)
    return text[start:end if end >= 0 else len(text)]


def _script_vars(text: str, into: dict, kotlin: bool) -> None:
    """Add to `into` what a build script assigns: scalars, and maps of versions or coordinates.
    A name the script assigns twice with values that differ (if/else branches, say) is unknown:
    which branch runs is decided when the build runs, so neither is assumed."""
    text = _blank_comments(text)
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

    for m in _ASSIGN.finditer(text):
        lhs = _SCOPE.sub("", m["lhs"])
        parts = re.sub(r"""\[\s*['"]([\w.\-]+)['"]\s*\]""", r".\1", lhs).split(".")
        rest = text[m.end():]
        opener = re.match(r"\[|(?:mutableMapOf|mapOf|hashMapOf)\s*\(", rest)
        if opener and len(parts) == 1:
            start = m.end() + opener.end() - 1
            close = "]" if text[start] == "[" else ")"
            entries = _map_entries(text[start + 1:_balanced(text, start, text[start], close) - 1], kotlin)
            existing = into.get(parts[0])
            if m["op"] == "+=" and isinstance(existing, dict):
                existing.update(entries)
            else:
                into[parts[0]] = entries
            continue
        value = _expression(_line_end(text, m.end()).rstrip(" ;"))
        if value and (ref := re.fullmatch(r"\$\{(.+)\}", value)) and isinstance(_lookup(into, ref[1]), dict):
            into[".".join(parts)] = _lookup(into, ref[1])  # another name for a map (ext.x = rootProject.x)
            continue
        if len(parts) == 2 and isinstance(into.get(parts[0]), dict):
            put(into[parts[0]], parts[1], value)
        else:
            put(into, ".".join(parts), value)
    for pattern in (_EXTRA_SET, _BY_EXTRA):
        for m in pattern.finditer(text):
            end = _balanced(text, m.end() - 1, "(", ")") - 1
            put(into, m["name"], _expression(text[m.end():end]))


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
    """`raw` with its $name, $map.key and ${...} references filled in; None if any is unknown."""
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


def _applied(path: Path, text: str, root: Path, seen: set[Path]) -> list[Path]:
    """The scripts `path` applies (apply from: ...), in order, depth first, within `root`."""
    out = []
    for m in _GRADLE_APPLY.finditer(_blank_comments(text)):
        ref = re.sub(r"\$\{?(?:rootDir|rootProject\.projectDir|rootProject\.rootDir)\}?", lambda _: root.as_posix(), m["path"])
        ref = re.sub(r"\$\{?(?:projectDir|project\.projectDir)\}?", lambda _: path.parent.as_posix(), ref)
        if "$" in ref or ref.startswith(("http:", "https:")):
            continue
        script = (path.parent / ref).resolve()
        if script in seen or not script.is_file() or not script.is_relative_to(root.resolve()):
            continue
        seen.add(script)
        out += [script, *_applied(script, script.read_text(encoding="utf-8", errors="ignore"), root, seen)]
    return out


def _catalog(root: Path) -> tuple[dict[str, tuple[str, str | None]], dict[str, list[str]]]:
    """gradle/libs.versions.toml as (alias -> (group:artifact, version), bundle -> aliases), with
    aliases in accessor form (jackson-databind -> jackson.databind)."""
    path = root / "gradle" / "libs.versions.toml"
    if not path.is_file():
        return {}, {}
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise Unreadable(f"gradle/libs.versions.toml is not valid TOML ({exc})") from exc

    def version(v: object) -> str | None:
        if isinstance(v, str):
            return v
        if isinstance(v, dict):
            if "ref" in v:
                return version((data.get("versions") or {}).get(v["ref"]))
            for key in ("strictly", "require", "prefer"):
                if isinstance(v.get(key), str):
                    return str(v[key])
        return None

    libraries: dict[str, tuple[str, str | None]] = {}
    for alias, entry in (data.get("libraries") or {}).items():
        if isinstance(entry, str):
            group, artifact, *ver = entry.split(":")
            name, ver_ = f"{group}:{artifact}", (ver[0] if ver else None)
        elif isinstance(entry, dict):
            name = entry.get("module") or f"{entry.get('group')}:{entry.get('name')}"
            ver_ = version(entry.get("version"))
        else:
            continue
        libraries[_accessor(alias)] = (name, ver_)
    bundles = {_accessor(b): [_accessor(a) for a in aliases]
               for b, aliases in (data.get("bundles") or {}).items() if isinstance(aliases, list)}
    return libraries, bundles


def _accessor(alias: str) -> str:
    return re.sub(r"[-_.]", ".", alias)


def _gradle_scope(path: Path, text: str) -> tuple[dict, Path]:
    """What the build's own scripts define, as seen from build file `path`."""
    root = _gradle_root(path)
    scope: dict = {}
    props = root / "gradle.properties"
    if props.is_file():
        for line in props.read_text(encoding="utf-8", errors="ignore").splitlines():
            if (m := re.match(r"\s*([\w.\-]+)\s*[=:]\s*(.*?)\s*$", line)) and not line.lstrip().startswith(("#", "!")):
                scope[m[1]] = m[2].replace("$", "\\$")
    seen: set[Path] = {path.resolve()}
    scripts: list[Path] = []
    for name in ("build.gradle", "build.gradle.kts"):
        top = root / name
        if top.is_file() and top.resolve() != path.resolve():
            seen.add(top.resolve())
            top_text = top.read_text(encoding="utf-8", errors="ignore")
            scripts += [*_applied(top, top_text, root, seen), top]
    scripts += _applied(path, text, root, seen)
    for script in scripts:
        _script_vars(script.read_text(encoding="utf-8", errors="ignore"), scope, script.suffix == ".kts")
    _script_vars(text, scope, path.suffix == ".kts")
    return scope, root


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


def gradle(path: Path, text: str) -> list[Package]:
    kotlin = path.suffix == ".kts"
    scope, root = _gradle_scope(path, text)
    libraries, bundles = _catalog(root)
    libs_map: dict[str, str | None] = scope["libs"] if isinstance(scope.get("libs"), dict) else {}

    def from_libs(accessor: str) -> list[tuple[str, str | None]] | None:
        """What libs.<accessor> names: the longest prefix that is a library or a bundle
        (so libs.x.get() and libs.x.asProvider() still resolve), or None."""
        parts = accessor.split(".")
        for n in range(len(parts), 0, -1):
            key = ".".join(parts[:n])
            if key in libs_map:
                raw = libs_map[key]
                coord = _coordinate(raw, scope, kotlin, True) if raw else None
                return [coord] if coord else None
            if key in libraries:
                return [libraries[key]]
            if key.startswith("bundles.") and key[8:] in bundles:
                return [libraries[a] for a in bundles[key[8:]] if a in libraries]
        return None

    out = []
    for n, line in enumerate(_blank_comments(text).splitlines(), 1):
        found: list[tuple[str, str | None, str]] = []
        for m in _GRADLE_STRING.finditer(line):
            coord = _coordinate(m["coord"], scope, kotlin, m["q"] == '"')
            # 'group:artifact' with no version is a dependency only in a dependency configuration
            # (its version then comes from a platform or BOM); elsewhere it may be a task path or a label.
            if coord and (m["coord"].count(":") >= 2 or _GRADLE_CONF.search(m["conf"])):
                found.append((*coord, m["conf"]))
        if libs_map or libraries:
            for m in _GRADLE_REF.finditer(line):
                accessor = m[2][1:]
                if accessor.startswith(("versions.", "plugins.")):
                    continue
                resolved = from_libs(accessor)
                if resolved is None:  # a reference the build's scripts do not define: listed, not dropped
                    resolved = [(f"libs.{accessor}", None)]
                found += [(*c, m["conf"] or "") for c in resolved]
        for name, version, conf in found:
            out.append(Package(ecosystem="maven", name=name, version=version, direct=True,
                               dev=conf.lower().startswith("test"), declared_at=f"{path.name}:{n}"))
        if java := re.search(r"(?:languageVersion|JavaVersion)\D{0,20}?(\d{1,2})\b", line):
            out.append(Package(ecosystem="runtime", name="java", version=java[1], direct=True,
                               declared_at=f"{path.name}:{n}"))
    return out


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
