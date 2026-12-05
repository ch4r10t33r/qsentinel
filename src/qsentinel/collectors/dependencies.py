"""Discovery of dependencies and runtimes: what a repository's lockfiles, manifests, images and
SBOMs say it ships with.

Records every declared package, not only cryptographic ones, so that the assessment can match
them against the library knowledge base when it runs, and re-match them when that knowledge
base is updated, without collecting again. Nothing is downloaded or resolved over the network.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from ..models import Confidence, FixRoute, Observation
from . import Collector, register
from .lockfiles import reader_for
from .source_code import SKIP_DIRS, is_non_production

LOCKFILES = {"package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "uv.lock", "poetry.lock",
             "Pipfile.lock", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json", "go.mod"}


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
        for path in sorted(root.rglob("*")):
            relative = path.relative_to(root)
            if not path.is_file() or SKIP_DIRS & set(relative.parts) \
                    or any(relative.is_relative_to(e) for e in exclude) or (reader := reader_for(path)) is None:
                continue
            try:
                packages = reader(path, path.read_text(errors="ignore"))
            except Exception as exc:  # one malformed file must not hide the others
                failed.append(f"{relative} ({type(exc).__name__})")
                continue
            read[path.name] += 1
            folder = relative.parent
            test_code = is_non_production(relative)
            for p in packages:
                p.declared_at = str(folder / p.declared_at) if str(folder) != "." else p.declared_at
                out.append(Observation(
                    collector=self.name, target=target, location=p.declared_at, algorithm_raw="",
                    confidence=Confidence.MEDIUM, evidence=f"{p.ecosystem} {p.label}", package=p,
                    non_production=p.dev or test_code,
                ))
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
        if failed:
            limitations.append(f"Could not read: {', '.join(failed)}.")
        return out, limitations
