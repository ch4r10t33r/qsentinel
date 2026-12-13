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
from collections.abc import Callable, Iterable
from contextvars import ContextVar
from functools import lru_cache
from pathlib import Path
from xml.etree import ElementTree
from xml.parsers import expat

import yaml

from ..models import Package
from ..versions import _key

Reader = Callable[[Path, str], list[Package]]


class Found(list[Package]):
    """What a reader found, with notes on declarations it read but could not list or resolve
    (a reference whose name a build property leaves open, say). The collector puts them in coverage."""

    def __init__(self, packages: Iterable[Package] = (), notes: Iterable[str] = ()) -> None:
        super().__init__(packages)
        self.notes = list(notes)


# The folder being scanned. Readers that look beyond the file they read (a parent POM, a
# Directory.Build.props above) stay within the repository; outside a git checkout, within this.
SCAN_ROOT: ContextVar[Path | None] = ContextVar("SCAN_ROOT", default=None)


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

# Readers of XML build files parse them with expat directly, so each element keeps the line it
# starts on. Entity declarations are refused: no POM or MSBuild file needs one.
Element = ElementTree.Element


_MAX_BUILD_FILE = 4_000_000  # bytes; no POM or MSBuild file comes near this


def _read(path: Path) -> str:
    """A build file's text, decoded by its byte order mark (Visual Studio may save UTF-16)."""
    if path.stat().st_size > _MAX_BUILD_FILE:
        raise Unreadable(f"{path.name} is larger than {_MAX_BUILD_FILE // 1_000_000} MB")
    data = path.read_bytes()
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="ignore")
    return data.decode("utf-8-sig", errors="ignore")


def _parse_xml(path: Path, text: str) -> tuple[Element, dict[Element, int]]:
    """The document's root element and the line each element starts on."""
    if "\x00" in text and path.is_file():  # UTF-16 read as UTF-8: read it again by its byte order mark
        text = _read(path)
    if len(text) > _MAX_BUILD_FILE:
        raise Unreadable(f"{path.name} is larger than {_MAX_BUILD_FILE // 1_000_000} MB")
    builder = ElementTree.TreeBuilder()
    lines: dict[Element, int] = {}
    parser = expat.ParserCreate()

    def start(tag: str, attrs: dict[str, str]) -> None:
        lines[builder.start(tag, attrs)] = parser.CurrentLineNumber

    def no_entities(*_: object) -> None:
        raise Unreadable(f"{path.name} declares XML entities")

    parser.StartElementHandler = start
    parser.EndElementHandler = builder.end
    parser.CharacterDataHandler = builder.data
    parser.EntityDeclHandler = no_entities
    try:
        parser.Parse(text.lstrip("﻿"), True)
    except expat.ExpatError as exc:
        raise Unreadable(f"{path.name} is not well-formed XML ({exc})") from exc
    return builder.close(), lines


def _repo_top(path: Path) -> Path:
    """The folder no search from `path` goes above: the repository it is in (the nearest folder up
    holding .git); outside one, the folder being scanned, or else the file's own folder."""
    for folder in (path.parent, *path.parent.parents):
        if (folder / ".git").exists():
            return folder
    root = SCAN_ROOT.get()
    if root is not None and path.resolve().is_relative_to(root.resolve()):
        return root.resolve()
    return path.parent


def _inside(path: Path, top: Path) -> bool:
    """Whether `path`, symbolic links followed, is within `top`."""
    return path.resolve().is_relative_to(top.resolve())


def _pinned(value: str | None) -> str | None:
    """A NuGet or Maven version as one version: an exact version as it is, a range as its lower
    bound. None where there is no such version: a range with no lower bound ([,2.0]), a floating
    version (1.*), or Maven's LATEST and RELEASE."""
    v = (value or "").strip()
    if not v or v.upper() in ("LATEST", "RELEASE") or "*" in v:
        return None
    if v[0] in "[(":
        return v[1:].split(",", 1)[0].strip().rstrip("])") or None
    return v


def _relative_to(path: Path, other: Path) -> str:
    """`other` as a location relative to the folder of `path` (../pom.xml), with / on every platform."""
    return Path(os.path.relpath(other, path.parent)).as_posix()


# Maven: a POM's versions often come from elsewhere in the build: <properties> here or in a
# parent POM, ${project.version}, or <dependencyManagement> here, in a parent, or in a BOM it
# imports. Parents and BOMs are followed only where they are in the repository (a parent by its
# <relativePath>, default ../pom.xml; a BOM when it is a module of the same build). What lies
# outside it would need the network, so a version it would supply is left unknown.

_POM_REF = re.compile(r"\$\{([^}]+)\}")


def _text(el: Element | None, tag: str) -> str | None:
    found = el.find(tag) if el is not None else None
    return (found.text or "").strip() or None if found is not None else None


class _Pom:
    """One POM file, parsed, with the coordinates it declares (inheriting groupId and version)."""

    def __init__(self, path: Path, text: str) -> None:
        self.path, self.text = path, text
        self.root, self.lines = _parse_xml(path, text)
        parent = self.root.find("parent")
        self.parent = parent
        self.group = _text(self.root, "groupId") or _text(parent, "groupId")
        self.artifact = _text(self.root, "artifactId")
        self.version = _text(self.root, "version") or _text(parent, "version")

    def properties(self) -> dict[str, str | None]:
        props: dict[str, str | None] = {el.tag: (el.text or "").strip() for p in self.root.findall("properties") for el in p}
        # A profile's properties apply only when the profile is active, which is decided when the
        # build runs: a property a profile sets to something else is unknown.
        for profile in self.root.findall("profiles/profile"):
            for el in profile.findall("properties/*"):
                if props.get(el.tag) != (el.text or "").strip():
                    props[el.tag] = None
        return props


def _load_pom(path: Path) -> _Pom:
    """A POM read from disk, parsed once however many modules ask for it while it is unchanged."""
    stat = path.stat()
    return _cached_pom(path.resolve(), stat.st_mtime_ns, stat.st_size)


@lru_cache(maxsize=512)
def _cached_pom(path: Path, mtime_ns: int, size: int) -> _Pom:
    return _Pom(path, _read(path))


def _local_parent(pom: _Pom, top: Path) -> _Pom | None:
    """The parent POM of `pom` where it is in the repository and names the same coordinates."""
    if pom.parent is None:
        return None
    rel = pom.parent.find("relativePath")
    ref = "../pom.xml" if rel is None else (rel.text or "").strip()
    if not ref:  # <relativePath/>: the parent comes from a repository
        return None
    candidate = pom.path.parent / ref
    if candidate.is_dir():
        candidate = candidate / "pom.xml"
    if not candidate.is_file() or not _inside(candidate, top):
        return None
    parent = _load_pom(candidate)
    if (parent.group, parent.artifact) != (_text(pom.parent, "groupId"), _text(pom.parent, "artifactId")):
        return None
    return parent


class _PomModel:
    """What a POM resolves to with the POMs in the repository: its properties and managed versions."""

    def __init__(self, pom: _Pom, top: Path, stack: tuple[Path, ...] = ()) -> None:
        self.pom = pom
        self.chain = [pom]  # the POM, then its local parents
        while len(self.chain) < 32 and (parent := _local_parent(self.chain[-1], top)) is not None:
            if parent.path.resolve() in {p.path.resolve() for p in self.chain}:
                break
            self.chain.append(parent)
        self.props: dict[str, str | None] = {}
        self.defined_in: dict[str, _Pom] = {}
        for p in reversed(self.chain):  # a child's value overrides its parent's
            for name, value in p.properties().items():
                self.props[name], self.defined_in[name] = value, p
        built_in = {"groupId": pom.group, "artifactId": pom.artifact, "version": pom.version,
                    "parent.groupId": _text(pom.parent, "groupId"), "parent.version": _text(pom.parent, "version")}
        for key, value in built_in.items():
            if value:
                self.props[f"project.{key}"] = self.props[f"pom.{key}"] = value
        if pom.version:
            self.props["version"] = pom.version
        # Managed versions by group:artifact:type:classifier (a test-jar or a classifier is managed apart).
        # A profile's dependencyManagement is not used: whether a profile is active is decided when the build runs.
        self.managed: dict[str, str | None] = {}
        imports: list[tuple[_Pom, Element]] = []
        for p in self.chain:  # the child's entry wins over its parent's
            for dep in p.root.findall("dependencyManagement/dependencies/dependency"):
                key = self.key(dep)
                if (dep.findtext("scope") or "").strip() == "import":
                    imports.append((p, dep))
                elif key not in self.managed:
                    self.managed[key] = self.version_of(dep)
        for _, dep in imports:  # what a BOM manages fills in only what is not managed here
            bom = self.reactor_module(dep, top, stack)
            if bom is not None:
                for key, version in bom.managed.items():
                    self.managed.setdefault(key, version)

    def interpolate(self, raw: str | None, depth: int = 0) -> str | None:
        """`raw` with its ${...} filled in; None if one is not defined in the build's POMs."""
        if raw is None or depth > 8:
            return None
        missing = False

        def fill(m: re.Match[str]) -> str:
            nonlocal missing
            value = self.interpolate(self.props.get(m[1]), depth + 1)
            if value is None:
                missing = True
                return m[0]
            return value
        out = _POM_REF.sub(fill, raw)
        return None if missing else out

    def name(self, dep: Element) -> str:
        group, artifact = _text(dep, "groupId") or "", _text(dep, "artifactId") or ""
        return f"{self.interpolate(group) or group}:{self.interpolate(artifact) or artifact}"

    def key(self, dep: Element) -> str:
        """group:artifact:type:classifier, with Maven's defaults (jar, no classifier)."""
        kind, classifier = _text(dep, "type"), _text(dep, "classifier")
        return (f"{self.name(dep)}:{self.interpolate(kind) or kind or 'jar'}"
                f":{self.interpolate(classifier) or classifier or ''}")

    def version_of(self, dep: Element) -> str | None:
        raw = _text(dep, "version")
        if raw is None:
            return self.managed.get(self.key(dep))
        return _pinned(self.interpolate(raw))

    def reactor_module(self, dep: Element, top: Path, stack: tuple[Path, ...]) -> _PomModel | None:
        """The model of an imported BOM where it is a module of this build."""
        wanted = (self.interpolate(_text(dep, "groupId")), self.interpolate(_text(dep, "artifactId")))
        version = self.interpolate(_text(dep, "version"))
        for path in _modules(self.chain[-1].path, top):
            if path.resolve() in stack or path.resolve() == self.pom.path.resolve():
                continue
            try:
                module = _load_pom(path)
            except (Unreadable, OSError):
                continue
            if (module.group, module.artifact) == wanted:
                model = _PomModel(module, top, (*stack, self.pom.path.resolve()))
                if version is not None and model.interpolate(module.version) not in (None, version):
                    return None  # another version of it, not the one in this build
                return model
        return None


def _modules(root_pom: Path, top: Path, seen: set[Path] | None = None) -> list[Path]:
    """The POMs of the build `root_pom` aggregates (its <modules>, recursively)."""
    seen = set() if seen is None else seen
    seen.add(root_pom.resolve())
    try:
        root = _load_pom(root_pom).root
    except (Unreadable, OSError):
        return []
    out = []
    for el in [*root.findall("modules/module"), *root.findall("profiles/profile/modules/module")]:
        path = root_pom.parent / (el.text or "").strip()
        path = path / "pom.xml" if path.is_dir() else path
        if path.is_file() and path.resolve() not in seen and _inside(path, top):
            out += [path, *_modules(path, top, seen)]
    return out


def pom_xml(path: Path, text: str) -> list[Package]:
    path = path.resolve()
    model = _PomModel(_Pom(path, text), _repo_top(path))
    root, lines = model.pom.root, model.pom.lines
    out = Found()
    profile_managed = set(root.findall("profiles/profile/dependencyManagement/dependencies/dependency"))
    if profile_managed:
        ids = sorted({p.findtext("id") or "?" for p in root.findall("profiles/profile")
                      if p.find("dependencyManagement") is not None})
        out.notes.append(f"the dependencyManagement of profile {', '.join(ids)} is neither listed nor used to resolve "
                         "versions (whether a profile is active is decided when the build runs)")
    for dep in root.iter("dependency"):
        group, artifact = _text(dep, "groupId"), _text(dep, "artifactId")
        if not group or not artifact or dep in profile_managed:
            continue
        anchor = dep.find("artifactId")
        out.append(Package(ecosystem="maven", name=model.name(dep), version=model.version_of(dep), direct=True,
                           dev=(dep.findtext("scope") or "").strip() == "test",
                           declared_at=f"{path.name}:{lines[anchor if anchor is not None else dep]}"))
    for prop in ("maven.compiler.release", "maven.compiler.target", "java.version"):
        if version := model.interpolate(model.props.get(prop)):
            where = model.defined_in.get(prop, model.pom)
            el = where.root.find(f"properties/{prop}")
            file = path.name if where is model.pom else _relative_to(path, where.path)
            out.append(Package(ecosystem="runtime", name="java", version=version, direct=True,
                               declared_at=f"{file}:{where.lines[el]}" if el is not None else file))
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
            if entry.get("type") == "Project":  # another project of the same solution, not a package
                continue
            out.append(_pkg("nuget", name, entry.get("resolved"), path, text, f'"{name}"',
                            direct=entry.get("type") == "Direct"))
    return out


# .NET: MSBuild files are evaluated the way MSBuild orders them, from the repository's own files:
# the nearest Directory.Build.props up the tree, the nearest Directory.Packages.props, the project,
# then the nearest Directory.Build.targets, with the files each imports. All properties are
# evaluated first, in that order (a later assignment wins), then the items. Central package
# management (PackageVersion, VersionOverride, PackageReference Update) supplies versions a
# reference does not carry. Nothing an SDK, a NuGet feed or a build would add is evaluated, and
# environment variables are not read: a version that depends on them is left unknown, never kept
# as the literal $(...).

_MSBUILD_SLOTS = ("Directory.Build.props", "Directory.Packages.props", None, "Directory.Build.targets")
_MSBUILD_REF = re.compile(r"\$\((?P<name>[A-Za-z_][\w.\-]*)\)")
_MSBUILD_FUNCTION = re.compile(
    r"""\$\(\[MSBuild\]::(?P<fn>GetPathOfFileAbove|GetDirectoryNameOfFileAbove)\(\s*'(?P<a>[^']*)'\s*(?:,\s*'(?P<b>[^']*)'\s*)?\)\)""",
    re.I)
_IF_EMPTY = re.compile(r"""^\s*'\$\((?P<name>[\w.\-]+)\)'\s*==\s*''\s*$""")
_TFM_PROPERTIES = {"targetframework", "targetframeworks", "targetframeworkversion"}


def _above(start: Path, name: str, top: Path) -> Path | None:
    """The nearest file called `name` in `start` or a folder above it, within the repository.
    None if it is a link to somewhere outside: MSBuild would read it, this does not."""
    for folder in (start, *start.parents):
        if (folder / name).is_file():
            return folder / name if _inside(folder / name, top) else None
        if folder.resolve() == top.resolve():
            break
    return None


_CLAUSE = re.compile(r"""^(?P<neg>!)?\s*Exists\(\s*'(?P<path>[^']*)'\s*\)$|^'(?P<a>[^']*)'\s*(?P<op>==|!=)\s*'(?P<b>[^']*)'$""",
                     re.I)


class _MSBuild:
    """The properties and items an MSBuild file sees, from the files MSBuild would read with it."""

    def __init__(self, path: Path, text: str) -> None:
        self.path, self.top = path, _repo_top(path)
        self.props: dict[str, str | None] = {}  # by name, case-insensitive; None: unknown
        self.items: list[tuple[Path, Element, int, bool, bool]] = []  # (file, element, line, from the file read, conditional)
        self.frameworks: list[tuple[Path, int, str]] = []  # every value a target framework property is given
        self.notes: list[str] = []  # declarations in the file read that are not listed or not resolved
        own = path.name if path.name in _MSBUILD_SLOTS else None
        files: list[Path | None] = []
        for slot in _MSBUILD_SLOTS:
            if slot is None:
                files.append(path if own is None else None)
            elif slot == own:
                files.append(path)
            else:
                files.append(_above(path.parent, slot, self.top))
        self.props.update({"msbuildprojectdirectory": str(path.parent) + os.sep, "msbuildprojectname": path.stem,
                           "msbuildprojectfile": path.name, "msbuildprojectfullpath": str(path)})
        seen: set[Path] = set()
        for file in files:
            if file is not None:
                self.walk(file, text if file == path else None, file == path, seen)

    def expand(self, raw: str | None, this: Path, partial: bool = False) -> str | None:
        """`raw` with $(Name) and the path functions filled in; None if any is unknown
        (with `partial`, unknown references are dropped instead)."""
        if raw is None:
            return None
        missing = False

        def function(m: re.Match[str]) -> str:
            nonlocal missing
            if m["fn"].lower() == "getpathoffileabove":
                name, start = m["a"], m["b"] if m["b"] is not None else str(this.parent)
            else:
                start, name = m["a"], m["b"] or ""
            start_dir = self.expand(start, this)
            found = _above(Path(start_dir), name, self.top) if start_dir and name else None
            if found is None:
                missing = True
                return ""
            return str(found) if m["fn"].lower() == "getpathoffileabove" else str(found.parent)

        def ref(m: re.Match[str]) -> str:
            nonlocal missing
            key = m["name"].lower()
            value = {"msbuildthisfiledirectory": str(this.parent) + os.sep, "msbuildthisfile": this.name,
                     "msbuildthisfilefullpath": str(this)}.get(key, self.props.get(key))
            if value is None:
                missing = True
                return ""
            return value
        out = _MSBUILD_REF.sub(ref, _MSBUILD_FUNCTION.sub(function, raw))
        if "$(" in out or "@(" in out or "%(" in out:  # other property functions and item references
            missing = True
        return out if partial or not missing else None

    def condition(self, condition: str | None, file: Path) -> bool | None:
        """Whether an import's condition holds, where the build files settle it: Exists(...) and
        '...' == '...' (or !=), joined by and. None where it is decided when the build runs."""
        text = (condition or "").strip()
        if not text:
            return True
        if re.search(r"\sor\s", text, re.I):
            return None
        for part in re.split(r"\s+and\s+", text, flags=re.I):
            part = part.strip()
            while part.startswith("(") and part.endswith(")"):
                part = part[1:-1].strip()
            if not (m := _CLAUSE.match(part)):
                return None
            if m["path"] is not None:
                target = self.expand(m["path"], file)
                if target is None:
                    return None
                holds = (file.parent / target.replace("\\", "/")).exists() != bool(m["neg"])
            else:
                a, b = self.expand(m["a"], file), self.expand(m["b"], file)
                if a is None or b is None:
                    return None
                holds = (a.lower() == b.lower()) == (m["op"] == "==")
            if not holds:
                return False
        return True

    def walk(self, file: Path, text: str | None, own: bool, seen: set[Path]) -> None:
        resolved = file.resolve()
        if resolved in seen:
            return
        seen.add(resolved)
        if text is None:
            text = _read(file)
        root, lines = _parse_xml(file, text)
        for el in root:
            tag = el.tag
            if tag == "PropertyGroup":
                for prop in el:
                    self.assign(file, prop, lines[prop], " ".join(filter(None, (el.get("Condition"), prop.get("Condition")))))
            elif tag == "ItemGroup":
                self.items += [(file, item, lines[item], own, bool(el.get("Condition") or item.get("Condition")))
                               for item in el]
            elif tag == "Choose" and own:  # <When> conditions are not evaluated: say what is in them
                names = sorted({i.get("Include") or i.get("Update") or "" for i in el.iter()
                                if i.tag in ("PackageReference", "PackageVersion", "GlobalPackageReference")} - {""})
                if names:
                    self.notes.append(f"packages inside <Choose> (line {lines[el]}), which is not evaluated: {', '.join(names)}")
            elif tag in ("Import", "ImportGroup"):
                group = self.condition(el.get("Condition"), file) if tag == "ImportGroup" else True
                for imp in ([el] if tag == "Import" else el.findall("Import")):
                    raw = imp.get("Project") or ""
                    if imp.get("Sdk") or "*" in raw:
                        continue
                    holds = self.condition(imp.get("Condition"), file) if group else group
                    target = self.expand(raw, file)
                    if holds is False:
                        continue
                    if holds is None or target is None:
                        if own:
                            why = "its path is not settled" if target is None else "its condition is decided when the build runs"
                            self.notes.append(f"the import of {raw} (line {lines[imp]}) is not read: {why}")
                        continue
                    target_path = (file.parent / target.replace("\\", "/"))
                    if target_path.is_file() and _inside(target_path, self.top):
                        self.walk(target_path, None, own, seen)

    def assign(self, file: Path, prop: Element, line: int, condition: str) -> None:
        key = prop.tag.lower()
        raw = (prop.text or "").strip()
        if key in _TFM_PROPERTIES:  # every framework a project can target is listed, conditional or not
            self.frameworks.append((file, line, self.expand(raw, file, partial=True) or ""))
        value = self.expand(raw, file)
        if not condition.strip():
            self.props[key] = value
        elif (m := _IF_EMPTY.match(condition)) and m["name"].lower() == key:
            if self.props.get(key, "") == "":  # a default: applies only where nothing set it (unknown is not empty)
                self.props[key] = value
        elif self.props.get(key) != value:
            self.props[key] = None  # whether the condition holds is decided when the build runs

    def packages(self) -> list[tuple[str, str | None, Path, int]]:
        """(name, version, file, line) for each PackageReference the file read declares."""
        central: dict[str, str | None] = {}
        refs: list[dict] = []  # PackageReference items, in evaluation order

        def version(item: Element, file: Path, attr: str) -> tuple[bool, str | None]:
            raw = item.get(attr)
            if raw is None and (child := item.find(attr)) is not None:
                raw = (child.text or "").strip()
            if raw is None:
                return False, None
            return True, _pinned(self.expand(raw, file))

        for file, item, line, own, conditional in self.items:
            kind = item.tag
            if kind not in ("PackageReference", "PackageVersion", "GlobalPackageReference"):
                continue
            has, value = version(item, file, "Version")
            has_override, override = version(item, file, "VersionOverride")
            for action in ("Include", "Update", "Remove"):
                if (raw := item.get(action)) is None:
                    continue
                if (expanded := self.expand(raw, file)) is None:  # never a package named "$(Name)"
                    if own:
                        self.notes.append(f"a {kind} {action}=\"{raw}\" (line {line}) whose name the build files do not settle")
                    continue
                for name in [n.strip() for n in expanded.split(";") if n.strip()]:
                    key = name.lower()
                    if kind == "PackageVersion":
                        if action == "Remove" and not conditional:
                            central.pop(key, None)
                        elif action == "Update" and has and not conditional:
                            central[key] = value
                        elif action != "Remove" and has:  # a second or conditional version: unknown unless the same
                            central[key] = value if key not in central or central[key] == value else None
                    elif action == "Include":
                        refs.append({"key": key, "name": name, "version": value if has else None, "has": has,
                                     "override": override, "has_override": has_override, "file": file, "line": line,
                                     "list": own, "global": kind == "GlobalPackageReference"})
                    else:
                        for ref in refs:
                            if ref["key"] != key:
                                continue
                            if action == "Remove":
                                ref["removed"] = ref.get("removed", False) or not conditional
                                continue
                            for present, new, flag, field in ((has, value, "has", "version"),
                                                              (has_override, override, "has_override", "override")):
                                if present:  # an update under a condition to something else: unknown
                                    same = ref[flag] and ref[field] == new
                                    ref[field], ref[flag] = (new if not conditional or same else None), True
        cpm = (self.props.get("managepackageversionscentrally") or "").lower() == "true"
        out = []
        for ref in refs:
            if not ref["list"] or ref.get("removed"):
                continue
            version_ = ref["version"]
            if cpm and ref["has_override"]:  # an override whose value is unknown is unknown, not the central one
                version_ = ref["override"]
            elif not ref["has"] and (cpm or ref["global"]):
                version_ = central.get(ref["key"])
            out.append((ref["name"], version_, ref["file"], ref["line"]))
        return out


def _frameworks(value: str) -> list[tuple[str, str]]:
    """(runtime, version) for each target framework moniker in a TargetFramework(s) value.
    .NET Framework (net48, v4.7.2), .NET and .NET Core (net8.0, netcoreapp3.1) and .NET Standard
    are different runtimes and are named apart; an unknown moniker is skipped."""
    out = []
    for tfm in re.split(r"[;\s]+", value.strip()):
        tfm = tfm.lower().split("-", 1)[0]
        if m := re.fullmatch(r"net(coreapp)?(\d+)\.(\d+)", tfm):  # .NET Core, .NET 5 and later (net4.8 is Framework)
            out.append(("dotnet" if m[1] or int(m[2]) >= 5 else "dotnet-framework", f"{m[2]}.{m[3]}"))
        elif m := re.fullmatch(r"netstandard(\d+\.\d+)", tfm):
            out.append(("netstandard", m[1]))
        elif m := re.fullmatch(r"net(\d)(\d)(\d?)", tfm):
            out.append(("dotnet-framework", ".".join(filter(None, m.groups()))))
        elif m := re.fullmatch(r"v(\d+\.\d+(?:\.\d+)?)", tfm):  # TargetFrameworkVersion, old-style projects
            out.append(("dotnet-framework", m[1]))
    return out


def csproj(path: Path, text: str) -> list[Package]:
    """A project file (.csproj, .fsproj, .vbproj), or a Directory.Build.props/.targets or
    Directory.Packages.props: the packages it references, with versions as its build resolves them."""
    path = path.resolve()  # imports and the files above are found from absolute paths
    build = _MSBuild(path, text)

    def where(file: Path, line: int) -> str:
        return f"{path.name if file == path else _relative_to(path, file)}:{line}"
    refs = build.packages()
    out = Found(notes=build.notes)
    out += [Package(ecosystem="nuget", name=name, version=version, direct=True, declared_at=where(file, line))
           for name, version, file, line in refs]
    seen: set[tuple[str, str]] = set()
    for file, line, value in build.frameworks:
        for runtime, version in _frameworks(value):
            if (runtime, version) not in seen:
                seen.add((runtime, version))
                out.append(Package(ecosystem="runtime", name=runtime, version=version, direct=True,
                                   declared_at=where(file, line)))
    return out


def packages_config(path: Path, text: str) -> list[Package]:
    """.NET Framework's packages.config: every package the project restores, transitive ones included."""
    root, lines = _parse_xml(path, text)
    return [Package(ecosystem="nuget", name=el.get("id", ""), version=el.get("version") or None,
                    dev=(el.get("developmentDependency") or "").lower() == "true", declared_at=f"{path.name}:{lines[el]}")
            for el in root.iter("package") if el.get("id")]


def paket_lock(path: Path, text: str) -> list[Package]:
    """Paket's lockfile: the NuGet packages of each group, at four spaces' indent under NUGET."""
    direct: set[str] = set()
    manifest = path.parent / "paket.dependencies"
    if manifest.is_file():
        direct = {m[1].lower() for m in re.finditer(r"(?m)^\s*nuget\s+([\w.\-]+)",
                                                     manifest.read_text(encoding="utf-8", errors="ignore"))}
    out, group, section = [], "main", ""
    for n, line in enumerate(text.splitlines(), 1):
        if m := re.match(r"^GROUP\s+(\S+)", line):
            group = m[1]
        elif re.match(r"^[A-Z]+\s*$", line):
            section = line.strip()
        elif section == "NUGET" and (m := re.match(r"^    (?P<name>[\w.\-]+) \((?P<version>[^)]+)\)", line)):
            out.append(Package(ecosystem="nuget", name=m["name"], version=m["version"],
                               direct=m["name"].lower() in direct if direct else None,
                               dev=bool(re.search(r"dev|test|lint|doc|build", group, re.I)),
                               declared_at=f"{path.name}:{n}"))
    return out


def global_json(path: Path, text: str) -> list[Package]:
    """The .NET SDK a repository pins. The SDK is not the runtime a project targets (an SDK
    builds for older frameworks too), so it is recorded under its own name."""
    version = ((json.loads(text) or {}).get("sdk") or {}).get("version")
    return [_pkg("runtime", "dotnet-sdk", str(version), path, text, '"version"', direct=True)] if version else []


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
    "Directory.Build.props": csproj, "Directory.Build.targets": csproj, "Directory.Packages.props": csproj,
    "packages.config": packages_config, "paket.lock": paket_lock, "global.json": global_json,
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
    if name.endswith((".csproj", ".fsproj", ".vbproj")):
        return csproj
    if name == "Dockerfile" or name.endswith((".Dockerfile", ".dockerfile")) or name.startswith("Dockerfile."):
        return dockerfile
    return None


# --- Versions ---

def _version(spec: str) -> str | None:
    """The lowest version a pin or range allows: '>=22' -> '22', '^1.2.3' -> '1.2.3', '24-alpine' -> '24'."""
    m = re.search(r"\d+(?:\.\d+)*", spec)
    return m[0] if m else None
