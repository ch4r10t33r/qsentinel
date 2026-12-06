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


_GRADLE = re.compile(r"""(?P<conf>\w+)\s*\(?\s*['"](?P<group>[\w.\-]+):(?P<artifact>[\w.\-]+):(?P<version>[\w.\-+]+)['"]""")


def gradle(path: Path, text: str) -> list[Package]:
    out = []
    for n, line in enumerate(text.splitlines(), 1):
        for m in _GRADLE.finditer(line):
            out.append(Package(ecosystem="maven", name=f"{m['group']}:{m['artifact']}", version=m["version"],
                               direct=True, dev=m["conf"].lower().startswith("test"),
                               declared_at=f"{path.name}:{n}"))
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
