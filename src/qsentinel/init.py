"""`qsentinel init`: write an engagement manifest for one repository by asking a few questions."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
from collections.abc import Callable
from datetime import date
from importlib import resources
from pathlib import Path

import yaml

from .collectors.source_code import SKIP_DIRS, non_production_dir
from .knowledge import load_profile
from .manifest import Manifest

Ask = Callable[[str], str]
# A repository given by link rather than path: https://, ssh:// or scp-style git@host:owner/repo.
REMOTE = re.compile(r"^(?:https?://|ssh://|git@)[^\s]+$")
CLASSIFICATIONS = ("public", "internal", "confidential", "restricted")
PROVIDERS = ("anthropic", "bedrock", "vertex")


def builtin_profiles() -> dict[str, str]:
    """Built-in profile names and their one-line descriptions."""
    out = {}
    for entry in sorted(resources.files("qsentinel.knowledge").joinpath("profiles").iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".yaml"):
            out[entry.name[:-5]] = (yaml.safe_load(entry.read_text(encoding="utf-8")) or {}).get("description", "")
    return out


def repo_name(repo: str) -> str:
    """'https://github.com/acme/payments.git' or 'git@gitlab.com:acme/payments' or '/src/payments' -> 'payments'."""
    return re.split(r"[/:]", repo.rstrip("/"))[-1].removesuffix(".git") or "repo"


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "client"


# A folder holding one of these is a project of its own, and becomes a system.
PROJECT_FILES = ("package.json", "pyproject.toml", "setup.py", "go.mod", "Cargo.toml", "pom.xml", "build.gradle",
                 "build.gradle.kts", "Gemfile", "composer.json", "mix.exs", "Package.swift")


def _project_name(folder: Path) -> str | None:
    """The name a project gives itself in its project file, if it gives one."""
    def read(name: str) -> str:
        return (folder / name).read_text(encoding="utf-8", errors="ignore")
    try:
        if (folder / "package.json").is_file():
            return json.loads(read("package.json")).get("name")
        if (folder / "pyproject.toml").is_file():
            data = tomllib.loads(read("pyproject.toml"))
            return data.get("project", {}).get("name") or data.get("tool", {}).get("poetry", {}).get("name")
        if (folder / "Cargo.toml").is_file():
            return tomllib.loads(read("Cargo.toml")).get("package", {}).get("name")
        if (folder / "go.mod").is_file() and (m := re.search(r"^module\s+(\S+)", read("go.mod"), re.MULTILINE)):
            # A major-version suffix (example.com/app/v2) is not the module's name.
            return re.sub(r"/v\d+$", "", m[1].rstrip("/")).rsplit("/", 1)[-1]
        if (folder / "pom.xml").is_file() and (m := re.search(r"<artifactId>([^<]+)</artifactId>", read("pom.xml"))):
            return m[1]
    except (ValueError, OSError):  # a malformed project file still marks a project; it just gives no name
        return None
    return None


def _is_project(files: list[str]) -> bool:
    return any(f in PROJECT_FILES or f.endswith((".csproj", ".fsproj")) for f in files)


def detect_systems(root: Path) -> list[dict]:
    """One system per project in the repository: each folder with a project file, outside tests, examples,
    vendored and build folders. A project inside another is excluded from the outer one's scan, so nothing is
    counted twice. The repository root is a system too when it is a project or has files no project holds."""
    root = root.resolve()
    projects: list[Path] = []
    for here, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")
                         and not non_production_dir(d))
        if Path(here) != root and _is_project(files):
            projects.append(Path(here))
    systems: list[dict] = []
    for folder in [root, *projects]:
        inner = [p for p in projects if p != folder and folder in p.parents]
        # Only the nearest projects are excluded: an exclusion of packages/a also covers packages/a/b.
        nearest = [p for p in inner if not any(q in p.parents for q in inner)]
        if folder == root and not _is_project(os.listdir(root)) and not _has_own_files(root, nearest):
            continue
        name = _project_name(folder) or (folder.name if folder != root else repo_name(str(root)))
        systems.append({"name": name, "path": folder,
                        "exclude": [p.relative_to(folder).as_posix() for p in nearest]})
    seen: dict[str, int] = {}
    for system in systems:  # two projects with one name stay apart: the folder is added to the later one's
        seen[system["name"]] = seen.get(system["name"], 0) + 1
        if seen[system["name"]] > 1:
            system["name"] += f" ({system['path'].relative_to(root).as_posix()})"
    return systems


def _has_own_files(root: Path, excluded: list[Path]) -> bool:
    """Whether the root holds files other than those of the excluded projects, besides dotfiles and tests."""
    for here, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".") and Path(here, d) not in excluded
                   and not non_production_dir(d)]
        if any(not f.startswith(".") for f in files):
            return True
    return False


class Interview:
    """Asks one question at a time, with the default in brackets, until the answer is acceptable."""

    def __init__(self, ask: Ask, say: Callable[[str], None]):
        self.ask, self.say = ask, say

    def text(self, question: str, default: str | None = None, check: Callable[[str], str | None] | None = None) -> str:
        while True:
            answer = self.ask(f"{question}{f' [{default}]' if default else ''}: ").strip() or (default or "")
            problem = "an answer is required" if not answer else check(answer) if check else None
            if not problem:
                return answer
            self.say(f"  {problem}")

    def choice(self, question: str, options: tuple[str, ...] | list[str], default: str) -> str:
        return self.text(f"{question} ({'/'.join(options)})", default,
                         lambda a: None if a in options else f"choose one of: {', '.join(options)}")

    def yes(self, question: str, default: bool) -> bool:
        answer = self.text(f"{question} (y/n)", "y" if default else "n",
                           lambda a: None if a.lower() in ("y", "yes", "n", "no") else "answer y or n")
        return answer.lower() in ("y", "yes")


def _clone(url: str, into: Path, iv: Interview) -> Path | None:
    """Shallow-clone `url` into `into`, or reuse a checkout already there. None if it cannot."""
    if into.exists() and any(into.iterdir()):
        if (into / ".git").exists() and iv.yes(f"{into} already holds a checkout. Use it as it is?", True):
            return into
        iv.say(f"  {into} is not empty; choose another folder.")
        return None
    if shutil.which("git") is None:
        iv.say("  git is not installed: install it, or clone the repository yourself and give its path.")
        return None
    iv.say(f"  Cloning {url} into {into} ...")
    done = subprocess.run(["git", "clone", "--depth", "1", url, str(into)], capture_output=True, text=True)
    if done.returncode != 0:
        iv.say(f"  git clone failed: {(done.stderr or done.stdout).strip().splitlines()[-1:] or ['no output']}"[:300])
        return None
    return into


def _repository(iv: Interview) -> tuple[Path, str]:
    """The local checkout to scan, cloning a remote one first, and the repository's name."""
    while True:
        repo = iv.text("Repository to scan: a local path, or a GitHub/GitLab link")
        if REMOTE.match(repo):
            name = repo_name(repo)
            into = Path(iv.text("Clone it into", f"repos/{name}")).expanduser()
            if (path := _clone(repo, into, iv)) is not None:
                return path.resolve(), name
            continue
        path = Path(repo).expanduser()
        if path.is_dir():
            return path.resolve(), path.resolve().name
        iv.say(f"  {path} is not a folder on this machine.")


def _profile(iv: Interview) -> str:
    profiles = builtin_profiles()
    iv.say("Profiles (how findings are scored for a sector):")
    for name, description in profiles.items():
        iv.say(f"  {name}: {description}")

    def check(answer: str) -> str | None:
        if answer in profiles:
            return None
        if not Path(answer).expanduser().is_file():
            return f"choose one of {', '.join(profiles)}, or give the path to a profile YAML"
        try:
            load_profile(str(Path(answer).expanduser().resolve()))
        except Exception as exc:  # a malformed profile must be caught here, not on the first run
            return f"that profile cannot be used: {exc}"
        return None

    answer = iv.text("Profile", "default", check)
    return answer if answer in profiles else str(Path(answer).expanduser().resolve())


def _llm(iv: Interview) -> dict:
    iv.say("With the LLM on, finding metadata (algorithm names, file paths, hostnames) and, for the code analyst,\n"
           "source files are sent to the model provider. Off, nothing leaves this machine.")
    if not iv.yes("Enable the LLM?", False):
        return {"enabled": False}
    llm: dict = {"enabled": True, "provider": iv.choice("Provider", PROVIDERS, "anthropic")}
    if llm["provider"] in ("bedrock", "vertex"):
        llm["region"] = iv.text("Region", "us-east-1" if llm["provider"] == "bedrock" else "global")
    if llm["provider"] == "vertex":
        llm["project_id"] = iv.text("Google Cloud project ID")
    return llm


def interview(ask: Ask = input, say: Callable[[str], None] = print) -> tuple[dict, str]:
    """The manifest as a dict, after validation, and the name of the repository it scans."""
    iv = Interview(ask, say)
    path, name = _repository(iv)
    client = iv.text("Client or project ID", slug(name))
    detected = detect_systems(path)
    iv.say(f"Found {len(detected)} system(s) in {path}:")
    for system in detected:
        where = system["path"].relative_to(path).as_posix()
        iv.say(f"  {system['name']}: {'(repository root)' if where == '.' else where}"
               f"{'; its scan leaves out ' + ', '.join(system['exclude']) if system['exclude'] else ''}")
    iv.say("Criticality (1 low to 5 business-critical) and data classification set how findings are scored.")
    same = iv.yes("Use criticality 3 and classification 'internal' for all of them?", True)
    systems = []
    for system in detected:
        criticality, classification = 3, "internal"
        if not same:
            criticality = int(iv.choice(f"{system['name']}: criticality", ("1", "2", "3", "4", "5"), "3"))
            classification = iv.choice(f"{system['name']}: data classification", CLASSIFICATIONS, "internal")
        options = {"exclude": system["exclude"]} if system["exclude"] else {}
        systems.append({
            "name": system["name"], "criticality": criticality, "data_classification": classification,
            # A copy per target: a shared dict would be written as a YAML anchor and alias, hard to edit by hand.
            "targets": [{"collector": c, "target": str(system["path"]),
                         **({"options": {k: list(v) for k, v in options.items()}} if options else {})}
                        for c in ("source_code", "dependencies")],
        })
    profile = _profile(iv)
    authorized_by = iv.text("Authorized by (who approved this scan, e.g. 'Jane Doe, CISO')")
    llm = _llm(iv)
    manifest = {
        "client_id": client,
        "profile": profile,
        "authorized_by": authorized_by,
        "scope": {"paths": [str(path)]},
        "systems": systems,
        "llm": llm,
    }
    Manifest.model_validate(manifest)  # the same checks `run` makes, before anything is written
    return manifest, name


def write(manifest: dict, file: Path) -> None:
    header = (f"# Written by `qsentinel init` on {date.today().isoformat()}. Edit freely: the README's\n"
              "# 'Engagement manifest' section lists every field. Only what scope lists is ever touched.\n")
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(header + yaml.safe_dump(manifest, sort_keys=False, allow_unicode=True), encoding="utf-8")


def main(file: Path, ask: Ask = input, say: Callable[[str], None] = print) -> Path | None:
    """Run the interview and write the manifest; None if the user chose not to overwrite an existing file."""
    manifest, _ = interview(ask, say)
    iv = Interview(ask, say)
    file = Path(iv.text("Write the manifest to", str(file))).expanduser()
    if file.exists() and not iv.yes(f"{file} exists. Overwrite it?", False):
        say("Nothing written.")
        return None
    write(manifest, file)
    say(f"\nWrote {file}. Next:\n  qsentinel run {file} -o runs/{manifest['client_id']}")
    return file
