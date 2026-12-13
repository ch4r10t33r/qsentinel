"""Discovery of dependencies and runtimes: what a repository's lockfiles, manifests, images and
SBOMs say it ships with.

Records every declared package, not only cryptographic ones, so that the assessment can match
them against the library knowledge base when it runs, and re-match them when that knowledge
base is updated, without collecting again. Nothing is downloaded or resolved over the network.
"""

from __future__ import annotations

import os
import posixpath
from collections import Counter
from pathlib import Path, PurePosixPath

from ..models import Confidence, FixRoute, Observation
from . import Collector, lockfiles, register
from .lockfiles import reader_for
from .source_code import SKIP_DIRS, is_non_production, is_tests_target, tests_target_limitation

LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb", "uv.lock", "poetry.lock",
             "Pipfile.lock", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json", "go.mod", "paket.lock",
             "packages.config"}


@register
class DependenciesCollector(Collector):
    name = "dependencies"
    kind = "path"
    fix_route = FixRoute.DEPENDENCY_UPGRADE

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        root = Path(target)
        if not root.is_dir():
            raise FileNotFoundError(f"{root} is not a directory")
        exclude = {Path(p) for p in options.get("exclude", [])}
        out: list[Observation] = []
        read: Counter[str] = Counter()
        failed: list[str] = []
        notes: list[str] = []
        unresolved: set[str] = set()  # Gradle coordinates whose version or name the build's scripts do not settle
        unsettled: dict[str, set[str]] = {"nuget": set(), "maven": set()}  # packages whose version the build files do not settle
        unlisted: list[str] = []  # declarations a reader read but could not list or resolve, with the file

        def excluded(relative: Path) -> bool:
            return any(relative.is_relative_to(e) for e in exclude)

        def record(packages: list, folder: str, test_code: bool) -> None:
            for p in packages:
                # A version set in a shared build file is located there (../Directory.Packages.props:4).
                p.declared_at = posixpath.normpath(f"{folder}/{p.declared_at}") if folder not in ("", ".") else p.declared_at
                out.append(Observation(
                    collector=self.name, target=target, location=p.declared_at, algorithm_raw="",
                    confidence=Confidence.MEDIUM, evidence=f"{p.ecosystem} {p.label}", package=p,
                    non_production=p.dev or test_code,
                ))

        files = [p for p in sorted(root.rglob("*")) if p.is_file() and not SKIP_DIRS & set(p.relative_to(root).parts)
                 and not excluded(p.relative_to(root)) and reader_for(p) is not None]
        # A Bun monorepo has one lockfile for all its workspaces: list for each lockfile only the
        # workspaces this target holds and does not exclude, and for a target that is one workspace
        # of a monorepo, read the monorepo's lockfile from above it.
        covered: set[Path] = set()  # workspace folders whose npm packages a bun.lock has listed
        bun_locks = [(p, p.relative_to(root).parent) for p in files if p.name == "bun.lock"]
        if not any(folder == Path(".") for _, folder in bun_locks) and (above := _enclosing_bun_lock(root)):
            bun_locks.append(above)
        for path, folder in bun_locks:
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
                wanted = {w for w in lockfiles.bun_workspaces(text)
                          if (root / folder / w).resolve().is_relative_to(root.resolve())
                          and not excluded((root / folder / w).resolve().relative_to(root.resolve()))}
                packages = lockfiles.bun_packages(path, text, include=wanted.__contains__)
            except Exception as exc:
                failed.append(f"{_posix(os.path.relpath(path, root))} ({type(exc).__name__})")
                continue
            read["bun.lock"] += 1
            covered |= {(root / folder / w).resolve() for w in wanted}
            if not path.is_relative_to(root):
                notes.append(f"Dependencies are read from the monorepo lockfile {_posix(os.path.relpath(path, root))}, "
                             f"limited to the workspaces in this target ({', '.join(sorted(wanted)) or 'none'}).")
            record(packages, _posix(os.path.relpath(path.parent, root)), False)

        for path in files:
            relative = PurePosixPath(path.relative_to(root).as_posix())
            if path.name == "bun.lock":
                continue
            reader = reader_for(path)
            assert reader is not None
            scope = lockfiles.SCAN_ROOT.set(root)  # outside a git checkout, readers look no higher than the target
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
                if reader is lockfiles.gradle:
                    packages, gradle_notes = lockfiles.gradle_read(path, text)
                    notes += [f"Gradle: {n}" for n in gradle_notes if f"Gradle: {n}" not in notes]
                else:
                    packages = reader(path, text)
            except lockfiles.Unreadable as exc:
                failed.append(f"{relative} ({exc})")
                continue
            except Exception as exc:  # one malformed file must not hide the others
                failed.append(f"{relative} ({type(exc).__name__})")
                continue
            finally:
                lockfiles.SCAN_ROOT.reset(scope)
            read[path.name] += 1
            if reader is lockfiles.gradle:
                unresolved |= {p.name for p in packages
                               if p.ecosystem == "maven" and (not p.version or "$" in p.name or p.name.startswith("libs."))}
            unlisted += [f"{relative}: {note}" for note in getattr(packages, "notes", [])]
            if reader in (lockfiles.csproj, lockfiles.pom_xml):
                ecosystem = "nuget" if reader is lockfiles.csproj else "maven"
                unsettled[ecosystem] |= {p.name for p in packages if p.ecosystem == ecosystem and not p.version}
            if path.name == "package.json" and path.parent.resolve() in covered:
                packages = [p for p in packages if p.ecosystem != "npm"]  # the lockfile has the exact versions
            record(packages, relative.parent.as_posix(), is_non_production(relative, is_tests_target(root, options)))
        limitations = [
            "Reads what lockfiles, manifests, images and SBOMs declare; nothing is resolved over the network.",
            "A library being present does not show its quantum-vulnerable algorithms are used.",
            "Where only a manifest range is declared (no lockfile), the lowest version the range allows is assessed.",
            "Operating-system packages (for example the OpenSSL in a base image) are not read; supply an SBOM for them.",
        ]
        if not read:
            limitations.append("No lockfile, manifest, image or SBOM was found.")
        elif not LOCKFILES & set(read):
            limitations.append("No lockfile was found, so transitive dependencies are not listed.")
        limitations += notes
        if unresolved:
            limitations.append(
                f"Gradle declares {len(unresolved)} librar{'y' if len(unresolved) == 1 else 'ies'} whose version or name its "
                f"own scripts do not settle (set by a plugin, a platform or BOM, a dynamic version or range, or a value computed when the build runs); "
                f"listed with what is known: {', '.join(sorted(unresolved))}.")
        for ecosystem, why in (
            ("nuget", ".NET projects reference {n} package{s} whose version the repository's MSBuild files do not settle "
                      "(no central PackageVersion, a property they do not define, a value that depends on a condition, "
                      "or a floating version or range with no lower bound)"),
            ("maven", "Maven POMs declare {n} librar{ies} whose version the POMs in the repository do not settle "
                      "(managed by a parent POM or imported BOM that is not in the repository, a property they do not "
                      "define, one a profile changes, LATEST or RELEASE, or a range with no lower bound)"),
        ):
            if names := unsettled[ecosystem]:
                n = len(names)
                limitations.append(why.format(n=n, s="" if n == 1 else "s", ies="y" if n == 1 else "ies")
                                   + f"; they are listed with no version: {', '.join(sorted(names))}.")
        if unlisted:
            limitations.append(f"Read but not listed or not resolved: {'; '.join(unlisted)}.")
        if failed:
            limitations.append(f"Could not read: {', '.join(failed)}.")
        if is_tests_target(root, options):
            limitations.append(tests_target_limitation(root))
        return out, limitations


def _posix(relative: str) -> str:
    """A relative path as locations write it, with / on every platform."""
    return Path(relative).as_posix()


def _enclosing_bun_lock(root: Path) -> tuple[Path, Path] | None:
    """The bun.lock of the monorepo `root` is a workspace of, with its folder relative to `root`;
    the search stops at the repository's top (the folder holding .git)."""
    here = root.resolve()
    for parent in here.parents:
        lock = parent / "bun.lock"
        if lock.is_file():
            try:
                workspaces = lockfiles.bun_workspaces(lock.read_text(encoding="utf-8", errors="ignore"))
            except ValueError:
                return None
            inside = any((parent / w).resolve().is_relative_to(here) for w in workspaces if w)
            return (lock, Path(os.path.relpath(parent, here))) if inside else None
        if (parent / ".git").exists():
            return None
    return None
