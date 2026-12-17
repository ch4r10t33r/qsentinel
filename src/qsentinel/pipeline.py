"""The two stages. ``collect`` runs inside the client network; ``assess`` runs anywhere.

They share only the evidence bundle on disk, so an air-gapped collection can be assessed
elsewhere and re-assessed later against a newer knowledge base without rescanning.
"""

from __future__ import annotations

import hashlib
import json
import shutil
from collections import Counter
from datetime import UTC, date, datetime
from pathlib import Path, PurePosixPath

from . import __version__, history, intel, review, reviewers
from .agents import LLM, AgentLog, AnthropicLLM, Cached, parse_json_list
from .agents.narrative import draft_summary
from .agents.planner import propose_targets
from .agents.triage import triage
from .bundle import transcripts
from .changed import Changes, changed_under, outside
from .collectors import REGISTRY
from .collectors.source_code import ONLY
from .decisions import DecisionStore, ruling_on
from .engine.areas import area_statuses
from .engine.context import apply_context
from .engine.dependencies import expand
from .engine.inventory import build_inventory
from .engine.migration import plan as migration_plan
from .engine.rubric import Evidence, assess_rubric
from .engine.scoring import SCORING_VERSION, accepted, dismissed, inventory_counts, readiness_score, score
from .intel import refresh
from .intel.proposals import with_overlay
from .intel.refresh import Guidance
from .knowledge import load_coverage_areas, load_kb, load_libraries, load_profile, load_rubric
from .manifest import LLMConfig, Manifest, Target, load_manifest
from .models import Coverage, CryptoAsset, Exposure, FindingKind, FixRoute, Observation, Origin, Review
from .report.cbom import engagement_id, previous_cbom, to_cbom
from .report.markdown import DETAILS, in_own_exposure, render


def make_llm(manifest: Manifest) -> LLM | None:
    return llm_from(manifest.llm)


def llm_from(c: LLMConfig) -> LLM | None:
    """The model an ``llm`` configuration names, or None when it is not enabled."""
    return AnthropicLLM(c.model, c.provider, c.region, c.project_id) if c.enabled else None


def plan(manifest_path: Path, out: Path, documents: list[Path], llm: LLM | None = None) -> list[dict]:
    """Have the planner agent propose extra targets from client documents, for human approval."""
    manifest = load_manifest(manifest_path)
    llm = llm or make_llm(manifest)
    if llm is None:
        raise ValueError("planning needs the LLM enabled in the manifest")
    out.mkdir(parents=True, exist_ok=True)
    found = propose_targets(
        manifest, {p.name: p.read_text(encoding="utf-8", errors="ignore") for p in documents}, llm, AgentLog(out / "agent_log.jsonl")
    )
    merged = {p["id"]: p for p in review.load_proposals(out) + found}
    (out / "proposals.json").write_text(json.dumps(list(merged.values()), indent=2), encoding="utf-8")
    return found


def collect(manifest_path: Path, out: Path, llm: LLM | None = None, diff: str | None = None) -> list[Coverage]:
    """Scan every target. With ``diff`` (a git base ref), code targets are limited to the files changed since it;
    other targets cannot be, and are scanned in full, saying so."""
    manifest = load_manifest(manifest_path)
    out.mkdir(parents=True, exist_ok=True)
    if Path(manifest_path).resolve() != (out / "manifest.yaml").resolve():
        shutil.copy(manifest_path, out / "manifest.yaml")
    # Agent-proposed targets join the plan only once a person has approved them.
    # The scope check below still applies to them.
    targets = {s.name: list(s.targets) for s in manifest.systems}
    for p in review.approved_proposals(out):
        targets[p["system"]].append(Target(collector=p["collector"], target=p["target"]))

    # Build the model client only if an LLM-based collector is actually planned.
    if any(getattr(REGISTRY.get(t.collector), "needs_llm", False) for ts in targets.values() for t in ts):
        llm = llm or make_llm(manifest)
        if llm is not None:
            # A reply is reused only while the file and its context are unchanged; "[]" (nothing found) is an
            # answer worth keeping, a reply that is not a JSON list is not.
            llm = Cached(llm, AgentLog(out / "agent_log.jsonl"), "code_analyst",
                         usable=lambda r: r.strip() == "[]" or bool(parse_json_list(r)))

    # Every code target's change is worked out before anything is scanned: a base the clone lacks fails the run
    # at once, not after hours of scanning, and never as an empty scan that passes.
    changes: dict[str, Changes] = {}
    if diff is not None:
        for ts in targets.values():
            for t in ts:
                c = REGISTRY.get(t.collector)
                if c is not None and c.reads_code and manifest.scope.allows(c.kind, t.target) \
                        and t.target not in changes:
                    changes[t.target] = changed_under(t.target, diff)

    observations: list[Observation] = []
    coverage: list[Coverage] = []
    for system in manifest.systems:
        for t in targets[system.name]:
            record = Coverage(collector=t.collector, system=system.name, target=t.target, ok=False)
            coverage.append(record)
            collector = REGISTRY.get(t.collector)
            change = changes.get(t.target) if collector is not None and collector.reads_code else None
            options = t.options if change is None else {**t.options, ONLY: change.files}
            if collector is None:
                record.error = "unknown collector"
            elif not manifest.scope.allows(collector.kind, t.target):
                record.error = "outside the authorised scope"
            else:
                if collector.kind == "path":  # the assessment may run where the target does not exist
                    record.target_is_file = Path(t.target).is_file()
                try:
                    found, record.limitations = collector(llm).collect(t.target, options)
                except Exception as exc:  # unreachable hosts are expected; record and move on
                    record.error = f"{type(exc).__name__}: {exc}"
                    continue
                if change is not None:
                    # Collectors that cannot be told which files to read (Semgrep reads the whole target) are
                    # held to the change here.
                    keep = frozenset(map(PurePosixPath, change.files))
                    found = [o for o in found if not outside(o.location, keep)]
                    record.diff_base, record.changed, record.renamed = diff, change.files, change.renamed
                    record.not_scanned = change.not_scanned
                    record.limitations.insert(0, f"--diff {diff}: only the {len(change.files)} file(s) changed "
                                                 f"since {change.merge_base[:12]} were scanned.")
                    if change.not_scanned:
                        record.limitations.insert(1, f"NOT SCANNED: {len(change.not_scanned)} changed path(s) "
                                                     "that are no file to read (a submodule or nested repository): "
                                                     f"{', '.join(change.not_scanned)}. Scan them on their own.")
                elif diff is not None:
                    record.limitations.insert(0, f"--diff {diff}: {t.collector} cannot be limited to changed "
                                                 "files, so this target was scanned in full.")
                for o in found:
                    o.system = system.name
                    if o.fix_route is FixRoute.UNKNOWN:
                        o.fix_route = collector.fix_route
                    if o.location_kind is None:
                        o.location_kind = collector.location_kind
                # A mention in a comment, or a match a marker says describes cryptography, is kept in
                # coverage and listed in the report, never in the findings.
                record.in_comments = [o for o in found if o.in_comment]
                record.suppressed = [o for o in found if o.suppressed is not None and not o.in_comment]
                found = [o for o in found if o.suppressed is None and not o.in_comment]
                observations += found
                record.ok, record.observations = True, len(found)
                record.protocols = sorted({o.protocol for o in found if o.protocol})

    (out / "observations.jsonl").write_text("".join(o.model_dump_json() + "\n" for o in observations), encoding="utf-8")
    (out / "coverage.json").write_text(json.dumps([c.model_dump() for c in coverage], indent=2), encoding="utf-8")
    return coverage


class _Replayed:
    """Stands in for the model when a report is re-rendered: answers come only from the agent cache, as the
    assessment stored them, and any question not asked then fails (so the re-rendered report differs)."""

    def __init__(self, model: str):
        self.model = model

    def complete(self, system: str, prompt: str) -> str:
        raise RuntimeError("not answered when the report was assessed")


class _Unrecorded(AgentLog):
    """The agent log, read for its cache but not added to: re-rendering asks nothing new."""

    def record(self, *args: object, **kwargs: object) -> None:
        pass


def assess(out: Path, intel_dir: Path | None = None, llm: LLM | None = None, today: date | None = None,
           allow_llm: bool = True, guidance: Guidance | None = None) -> Path:
    """``allow_llm=False`` ignores the manifest's ``llm`` block: the intake assesses manifests that
    arrived from the client network, and those must not decide how the operator's credentials are spent.
    ``guidance`` is what ``intel.refresh.refresh`` found: its knowledge base is assessed with, and the report says
    how current it is; without it the bundled knowledge base is used and the report says nothing was refreshed."""
    _assess(Path(out), intel_dir, llm, today or date.today(), allow_llm, None, guidance)
    return Path(out) / "report.md"


def rerender(out: Path) -> str:
    """The report the last assessment would write, computed again from the engagement's inputs as they are now:
    the manifest, the observations, the verified decision log and the intel pack it used, at the same time and
    date, with the model's answers reused from the agent cache. ``signoff`` compares it with ``report.md``.
    Readiness is computed under the current scoring version whatever run.json recorded, and the report names that
    version, so ``signoff`` refuses a run scored under another one before re-rendering it."""
    out = Path(out)
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    if "assessed_on" not in run:
        raise ValueError("run.json does not say when the assessment was made (it predates re-rendering); re-run assess")
    llm = _Replayed(run["llm_model"]) if run.get("llm_model") else None
    intel_dir = Path(run["intel_dir"]) if run.get("intel_dir") else None
    return _assess(out, intel_dir, llm, date.fromisoformat(run["assessed_on"]), False, run)


def _at_risk_group(a: CryptoAsset) -> str:
    """The table a finding is listed in, for the summary's at-risk counts: the Quantum exposure table (its At risk
    now column), dependencies, exposure owned by suppliers, or defects. TLS set up in code is never at risk."""
    if a.package is not None:
        return "dependency"
    if in_own_exposure(a):
        return "own"
    if a.kind is FindingKind.EXPOSURE and a.origin is Origin.INHERITED:
        return "supplier"
    return "defect" if a.kind is FindingKind.DEFECT else "runtime"


def _assess(out: Path, intel_dir: Path | None, llm: LLM | None, today: date, allow_llm: bool,
            replay: dict | None, guidance: Guidance | None = None) -> str:
    """Assess ``out`` and write its outputs; or, given the ``replay`` of an earlier run.json, only return the report
    that run would have written, writing nothing."""
    manifest = load_manifest(out / "manifest.yaml")
    bundle = (out / "observations.jsonl").read_text(encoding="utf-8")
    observations = [Observation.model_validate_json(line) for line in bundle.splitlines() if line]
    coverage = [Coverage(**c) for c in json.loads((out / "coverage.json").read_text(encoding="utf-8"))]
    if replay is not None:  # the knowledge base the run used, read again from the engagement, never fetched
        guidance_info = replay.get("guidance")
        base = refresh.replayed(out, guidance_info) if guidance_info else load_kb()
    else:
        guidance_info = guidance.info if guidance else None
        base = guidance.kb if guidance else load_kb()
    # Only the signed release (or the bundled knowledge base) is assessed with: the feed items guidance_info lists
    # are shown in the report, never applied.
    kb, profile = with_overlay(base, intel_dir), load_profile(manifest.profile)
    llm = llm or (make_llm(manifest) if allow_llm else None)
    log = AgentLog(out / "agent_log.jsonl") if replay is None else _Unrecorded(out / "agent_log.jsonl")

    libraries = load_libraries()
    observations, dependencies, declared = expand(observations, libraries)
    assets = build_inventory(observations, kb)
    apply_context(assets, manifest)
    by_package = {(d.system, d.package.ecosystem, d.package.name, d.package.version): d for d in dependencies}
    for a in assets:
        if a.package and (d := by_package.get((a.system, a.package.ecosystem, a.package.name, a.package.version))):
            a.recommendation = d.action
    triage(assets, kb, llm, log)

    # Human gate. An LLM cannot vouch for an LLM-only finding, and a person's ruling
    # overrides whatever any agent said.
    rulings = DecisionStore(out).latest("finding")
    for a in assets:
        if a.llm_derived:
            a.review, a.review_note = Review.NEEDS_HUMAN, "Found by LLM analysis only; a reviewer must confirm it."
        if ruling := rulings.get(a.id):
            a.review, a.decided_by, a.review_note = ruling_on(a, ruling)
        a.awaiting_review = a.review is Review.NEEDS_HUMAN or (
            a.review is Review.FALSE_POSITIVE and not a.decided_by
        )
    waiting = sum(a.awaiting_review for a in assets)

    score(assets, manifest, profile, today)
    for d in dependencies:
        mine = [a for a in assets if a.package and a.system == d.system and a.package.name == d.package.name
                and a.package.version == d.package.version and a.package.ecosystem == d.package.ecosystem]
        d.finding_ids = [a.id for a in mine]
        d.used_in_code = any(a.used_in_code for a in mine)
    alerted = [x for x in declared if x.package.alerts]
    migration = migration_plan(manifest, dependencies, assets)
    readiness = readiness_score(assets, manifest, profile)
    no_risk = inventory_counts(assets, profile)  # left out of readiness, reported beside it
    shipped = [a for a in assets if not a.non_production]
    # Rated findings only: TLS set up in code is counted on its own, below.
    rated = [a for a in shipped if a.kind is not FindingKind.RUNTIME]
    # The summary's figures leave accepted risks out, all of them alike, and say how many there are.
    open_ = [a for a in shipped if not accepted(a)]
    decisions = DecisionStore(out)
    areas = area_statuses(load_coverage_areas(), coverage, manifest, decisions.latest("area"))
    rubric = load_rubric(profile)
    rubric_rows = assess_rubric(rubric, Evidence(shipped, coverage, manifest, areas), decisions.latest("rubric"))

    facts = {
        "client": manifest.client_id,
        "systems": len(manifest.systems),
        "assets": sum(not dismissed(a) for a in rated),
        "non_production_assets": len(assets) - len(shipped),
        "readiness_score": readiness,
        "inventory_no_quantum_risk": no_risk,
        "vulnerable": sum(a.exposure is Exposure.VULNERABLE for a in open_),
        "defects": sum(a.kind is FindingKind.DEFECT and a.risk_score > 0 for a in open_),
        "publicly_broken": sum(a.publicly_broken for a in open_),
        # The two counts the At risk now column shows (HNDL, evidence), then the same for each other table a
        # finding at risk can sit in, so every finding at risk is counted once.
        "hndl_exposed": sum(a.hndl_exposed for a in open_ if _at_risk_group(a) == "own"),
        "evidence_exposed": sum(a.evidence_exposed for a in open_ if _at_risk_group(a) == "own"),
        **{f"{g}_{k}_exposed": sum(getattr(a, f"{k}_exposed") for a in open_ if _at_risk_group(a) == g)
           for g in ("dependency", "supplier", "defect") for k in ("hndl", "evidence")},
        "crypto_dependencies": {s: sum(d.status == s for d in dependencies if not d.non_production)
                                for s in ("no_support", "upgrade", "unknown", "supported", "post_quantum")},
        "packages_with_high_alerts": sum(any(x.severity in ("high", "critical") for x in d.package.alerts)
                                         for d in alerted),
        "by_priority": dict(Counter(a.priority.value for a in rated if not accepted(a))),
        "accepted_risks": len(shipped) - len(open_),
        "needs_review": waiting,
        "tls_set_up_in_code_to_confirm": sum(a.kind is FindingKind.RUNTIME and not dismissed(a) for a in shipped),
        "coverage_gaps": sum(not c.ok for c in coverage),
        "areas_not_examined": [a.name for a in areas if not a.settled],
        "top_findings": [
            {"system": a.system, "algorithm": a.algorithm, "usage": a.usage.value, "priority": a.priority.value}
            for a in sorted((a for a in rated if not accepted(a)), key=lambda a: -a.risk_score)[:5]
        ],
    }
    summary, ai_drafted = draft_summary(facts, llm, log, kb.version)

    items = intel.load(intel_dir) if intel_dir else []
    run = {
        "client_id": manifest.client_id,
        "authorized_by": manifest.authorized_by,
        "generated": replay["generated"] if replay else datetime.now(UTC).isoformat(timespec="seconds"),
        "assessed_on": today.isoformat(),  # the date findings were scored on, so the report can be re-rendered
        "intel_dir": str(intel_dir) if intel_dir else None,
        "tool_version": __version__,
        "kb_version": kb.version,
        "libraries_version": libraries.version,
        "kb_as_of": kb.as_of,
        "intel_synced": intel.last_synced(intel_dir) if intel_dir else None,
        "guidance": guidance_info,
        "areas": [a.model_dump() for a in areas],
        "profile": profile.name,
        "rubric_version": rubric.version,
        "rubric_overrides": sorted(profile.rubric),
        "rubric": rubric_rows,
        "llm_model": llm.model if llm else None,
        "intel_items": len(items),
        "pending_reviews": waiting,
        "readiness_score": readiness,
        "scoring_version": SCORING_VERSION,
        "inventory_no_quantum_risk": no_risk,
        "migration": migration,
        "observations_sha256": hashlib.sha256(bundle.encode()).hexdigest(),
        "manifest_sha256": hashlib.sha256((out / "manifest.yaml").read_bytes()).hexdigest(),
        "agent_transcripts": transcripts(out),
    }
    if anchor := reviewers.read_anchor(out):  # a copy, so that removing the anchor file alone is noticed
        run["reviewers_anchor"] = anchor
    if registry := reviewers.load(out):  # what a client checks the issued report's root against
        run["reviewers_root"] = {"engagement": registry.engagement, "fingerprint": registry.root}
    if replay is not None:  # as they stood when assessed: they record the run, not its inputs
        for key in ("reviewers_anchor", "agent_transcripts"):
            run.pop(key, None)
            if key in replay:
                run[key] = replay[key]
    inventory = json.dumps([a.model_dump(mode="json") for a in assets], indent=2)
    # History is read before anything is written, so a bad snapshot stops the run with the old outputs intact.
    # So is the last CBOM, which the new one's serial number and version continue.
    last_cbom = previous_cbom(out / "cbom.json") if replay is None else None
    changes = None
    previous = history.baseline(out, run, inventory, (out / "coverage.json").read_text(encoding="utf-8"))
    run["baseline"] = previous.name if previous else None  # the history/ snapshot the change section is against
    if previous:
        before_run, before, before_coverage = history.load(previous)
        changes = {"since": before_run["generated"], "snapshot": previous.name,
                   "readiness_note": history.incomparable_note(before_run, run),
                   **history.changes(before, assets, coverage, before_coverage)}
    text, details = render(
        run=run, summary=summary, ai_drafted=ai_drafted, readiness=readiness,
        assets=assets, coverage=coverage, profile=profile, intel=items,
        proposals=review.pending(out)[0], rubric=rubric, rubric_rows=rubric_rows, areas=areas, kb=kb,
        dependencies=dependencies, alerted=alerted, changes=changes, migration=migration,
    )
    if replay is not None:
        return text
    if guidance is not None:
        refresh.keep(guidance, out)
    (out / "run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")
    (out / "inventory.json").write_text(inventory, encoding="utf-8")
    (out / "dependencies.json").write_text(json.dumps({
        "libraries_version": libraries.version,
        "cryptographic": [d.model_dump(mode="json") for d in dependencies],
        "alerts": [{"system": d.system, "package": d.package.model_dump(mode="json"), "locations": d.locations}
                   for d in alerted],
    }, indent=2), encoding="utf-8")
    cbom = to_cbom(assets, manifest.client_id, coverage, kb=kb, generated=str(run["generated"]), previous=last_cbom,
                   engagement=engagement_id(manifest.client_id, out))
    (out / "cbom.json").write_text(json.dumps(cbom, indent=2), encoding="utf-8")
    (out / DETAILS).write_bytes(details.encode("utf-8"))  # as hashed: no newline translation on Windows
    (out / "report.md").write_text(text, encoding="utf-8")
    run["report_sha256"] = review.report_digest(text)  # signoff signs only the report this assessment wrote
    (out / "run.json").write_text(json.dumps(run, indent=2), encoding="utf-8")
    # A --diff scan saw only the files a change touched: recorded in history, every finding elsewhere would read as
    # resolved in `qsentinel diff`.
    if not any(c.changed is not None for c in coverage):
        history.snapshot(out)
    return text
