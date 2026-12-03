"""The two stages. ``collect`` runs inside the client network; ``assess`` runs anywhere.

They share only the evidence bundle on disk, so an air-gapped collection can be assessed
elsewhere and re-assessed later against a newer knowledge base without rescanning.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import Path

from . import __version__, intel
from .agents import LLM, AgentLog, AnthropicLLM
from .agents.narrative import draft_summary
from .agents.triage import triage
from .collectors import REGISTRY
from .engine.inventory import build_inventory
from .engine.scoring import readiness_score, score
from .knowledge import load_kb, load_profile
from .manifest import load_manifest
from .models import Coverage, Exposure, Observation, Review
from .report.cbom import to_cbom
from .report.markdown import render


def collect(manifest_path: Path, out: Path) -> list[Coverage]:
    manifest = load_manifest(manifest_path)
    out.mkdir(parents=True, exist_ok=True)
    shutil.copy(manifest_path, out / "manifest.yaml")

    observations: list[Observation] = []
    coverage: list[Coverage] = []
    for system in manifest.systems:
        for t in system.targets:
            record = Coverage(collector=t.collector, system=system.name, target=t.target, ok=False)
            coverage.append(record)
            collector = REGISTRY.get(t.collector)
            if collector is None:
                record.error = "unknown collector"
            elif not manifest.scope.allows(collector.kind, t.target):
                record.error = "outside the authorised scope"
            else:
                try:
                    found, record.limitations = collector().collect(t.target, t.options)
                except Exception as exc:  # unreachable hosts are expected; record and move on
                    record.error = f"{type(exc).__name__}: {exc}"
                    continue
                for o in found:
                    o.system = system.name
                observations += found
                record.ok, record.observations = True, len(found)

    (out / "observations.jsonl").write_text("".join(o.model_dump_json() + "\n" for o in observations))
    (out / "coverage.json").write_text(json.dumps([c.model_dump() for c in coverage], indent=2))
    return coverage


def assess(out: Path, intel_dir: Path | None = None, llm: LLM | None = None, today: date | None = None) -> Path:
    manifest = load_manifest(out / "manifest.yaml")
    bundle = (out / "observations.jsonl").read_text()
    observations = [Observation.model_validate_json(line) for line in bundle.splitlines() if line]
    coverage = [Coverage(**c) for c in json.loads((out / "coverage.json").read_text())]
    kb, profile = load_kb(), load_profile(manifest.profile)
    if llm is None and manifest.llm.enabled:
        llm = AnthropicLLM(manifest.llm.model)
    log = AgentLog(out / "agent_log.jsonl")

    assets = build_inventory(observations, kb)
    triage(assets, kb, llm, log)
    score(assets, manifest, profile, today or date.today())
    readiness = readiness_score(assets)

    facts = {
        "client": manifest.client_id,
        "systems": len(manifest.systems),
        "assets": len(assets),
        "readiness_score": readiness,
        "vulnerable": sum(a.exposure is Exposure.VULNERABLE for a in assets),
        "hndl_exposed": sum(a.hndl_exposed for a in assets),
        "by_priority": dict(Counter(a.priority.value for a in assets)),
        "needs_review": sum(a.review is Review.NEEDS_HUMAN for a in assets),
        "coverage_gaps": sum(not c.ok for c in coverage),
        "top_findings": [
            {"system": a.system, "algorithm": a.algorithm, "usage": a.usage.value, "priority": a.priority.value}
            for a in sorted(assets, key=lambda a: -a.risk_score)[:5]
        ],
    }
    summary, ai_drafted = draft_summary(facts, llm, log)

    items = intel.load(intel_dir) if intel_dir else []
    run = {
        "client_id": manifest.client_id,
        "authorized_by": manifest.authorized_by,
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tool_version": __version__,
        "kb_version": kb.version,
        "profile": profile.name,
        "llm_model": llm.model if llm else None,
        "intel_items": len(items),
        "observations_sha256": hashlib.sha256(bundle.encode()).hexdigest(),
        "manifest_sha256": hashlib.sha256((out / "manifest.yaml").read_bytes()).hexdigest(),
    }
    (out / "run.json").write_text(json.dumps(run, indent=2))
    (out / "inventory.json").write_text(json.dumps([a.model_dump(mode="json") for a in assets], indent=2))
    (out / "cbom.json").write_text(json.dumps(to_cbom(assets, manifest.client_id), indent=2))
    report = out / "report.md"
    report.write_text(render(
        run=run, summary=summary, ai_drafted=ai_drafted, readiness=readiness,
        assets=assets, coverage=coverage, profile=profile, intel=items,
    ))
    return report
