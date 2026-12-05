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
