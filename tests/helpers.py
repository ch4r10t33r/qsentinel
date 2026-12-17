"""Helpers shared by the test modules: run an engagement end to end on a temporary directory."""

import json
from datetime import date
from pathlib import Path

import yaml

from qsentinel import pipeline

REPO = Path(__file__).parent.parent / "examples" / "sample_repo"
TODAY = date(2026, 12, 3)


class FakeLLM:
    model = "fake"

    def __init__(self, reply):
        self.reply = reply

    def complete(self, system, prompt):
        return self.reply(system, prompt) if callable(self.reply) else self.reply


def write_manifest(tmp_path, systems, scope_paths=(REPO,), **extra):
    tmp_path.mkdir(exist_ok=True)
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(yaml.safe_dump({
        "client_id": "test", "authorized_by": "tester",
        "scope": {"paths": [str(p) for p in scope_paths]},
        "systems": systems,
        **extra,
    }))
    return manifest


def inventory(out):
    assets = json.loads((out / "inventory.json").read_text())
    return {(a["algorithm"], a["usage"]): a for a in assets}


def run(tmp_path, systems, scope_paths=(REPO,), llm=None, **extra):
    out = tmp_path / "out"
    coverage = pipeline.collect(write_manifest(tmp_path, systems, scope_paths, **extra), out, llm=llm)
    pipeline.assess(out, llm=llm, today=TODAY)
    return inventory(out), coverage, out


def system(**overrides):
    base = {
        "name": "payments", "criticality": 5, "confidentiality_years": 15,
        "targets": [{"collector": "source_code", "target": str(REPO)}],
    }
    return base | overrides


def _lead_key(out, tmp_path):
    import hashlib
    return Path(tmp_path) / f"lead-{hashlib.sha256(str(Path(out).resolve()).encode()).hexdigest()[:8]}.key"


def lead(out, tmp_path):
    """The reviewer who roots ``out``'s registry: enrolled first, with their own key, holding the role that enrols
    and revokes others (signoff; in an intel pack, knowledge)."""
    from qsentinel import reviewers
    key = _lead_key(out, tmp_path)
    if reviewers.load(out) is None:
        role = reviewers.ADMIN[reviewers.load_log_kind(out)]
        reviewers.enrol(out, "lead", "The Lead", [role], reviewers.keygen(key), key=key)
    return reviewers.signer(out, "lead", key)


def enrol_reviewer(out, tmp_path, reviewer_id, roles, name=None, key=None, public=None):
    """Enrol a reviewer as the lead does (see ``lead``), with a new key unless ``key`` and ``public`` are given,
    and load them as a signer."""
    from qsentinel import reviewers
    if key is None or public is None:
        key = key or Path(tmp_path) / f"{reviewer_id}.key"
        public = reviewers.keygen(key)
    reviewers.enrol(out, reviewer_id, name or reviewer_id.title(), list(roles), public, signer=lead(out, tmp_path))
    return reviewers.signer(out, reviewer_id, key)


def revoke_reviewer(out, tmp_path, reviewer_id):
    from qsentinel import reviewers
    return reviewers.revoke(out, reviewer_id, lead(out, tmp_path))


def full_report(out) -> str:
    """The report and its details file together: a test about a section need not know which file holds it."""
    out = Path(out)
    details = out / "report-details.md"
    return (out / "report.md").read_text(encoding="utf-8") + "\n\n" + (
        details.read_text(encoding="utf-8") if details.exists() else "")


FINDINGS = "Findings in the systems' own code"  # the report's table of findings in shipped code


def section(report: str, heading: str) -> str:
    """A report section's text, or "" when the report has none (sections without content are left out)."""
    parts = report.split(f"## {heading}\n")
    return parts[1].split("\n## ")[0] if len(parts) > 1 else ""
