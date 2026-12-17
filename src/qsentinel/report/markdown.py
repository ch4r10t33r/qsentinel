"""The human-readable readiness report. Each section is its own function, in report order."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter, defaultdict
from datetime import date

from ..engine.rubric import MAX_LEVEL, milestone_status
from ..engine.scoring import (
    BANDS,
    EXPOSURE_CAP,
    EXPOSURE_WEIGHT,
    PREVALENCE_MAX,
    PREVALENCE_SATURATION,
    READINESS_FORMULA,
    READINESS_TAIL,
    SCORING_VERSION,
    accepted,
    dismissed,
    unattributed,
)
from ..history import marked_counts, suppressed_counts
from ..intel import refresh
from ..knowledge import KnowledgeBase, Profile, Rubric
from ..models import (
    AreaStatus,
    Coverage,
    CryptoAsset,
    DependencyStatus,
    FindingKind,
    FixRoute,
    IntelItem,
    Origin,
    Priority,
    Review,
)
from ..review import DRAFT
from . import recipes

_SEVERITY = list(Priority)
_ROUTE_ORDER = list(FixRoute)
_AREA_STATUS = {
    "covered": "Examined", "covered_manually": "Examined manually",
    "not_applicable": "Not applicable", "not_covered": "NOT EXAMINED",
}


def _table(header: list[str], rows: list[list]) -> str:
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(str(c).replace("|", "\\|").replace("\n", " ") for c in row) + " |" for row in rows]
    return "\n".join(lines)


def _name(a: CryptoAsset) -> str:
    return a.algorithm + (f"-{a.key_bits}" if a.key_bits else "")


def _seen(a: CryptoAsset) -> str:
    return a.locations[0] + (f" and {len(a.locations) - 1} more (appendix)" if len(a.locations) > 1 else "")


def _refs(scored: list[CryptoAsset], test_code: list[CryptoAsset], risks: list[CryptoAsset]) -> dict[str, str]:
    """Short references (F1, F2, ...) in report order: production, then test code, then accepted risks. Each
    points to its entry in the appendix, which lists every place the finding was seen."""
    return {a.id: f"F{n}" for n, a in enumerate(_ranked(scored) + _ranked(test_code) + _ranked(risks), 1)}


def _recipe_refs(scored: list[CryptoAsset], assets: list[CryptoAsset]) -> dict[str, str]:
    """Short references (R1, R2, ...) to the remediation recipes, by finding id, in report order: findings, then
    TLS contexts to confirm. Findings with the same recipe for the same stacks share one."""
    numbers: dict[tuple, str] = {}
    out = {}
    for a in _ranked(scored) + _to_confirm(assets):
        if a.remedy is not None:
            out[a.id] = numbers.setdefault(recipes.key(a.remedy), f"R{len(numbers) + 1}")
    return out


def _advice(a: CryptoAsset, rrefs: dict[str, str]) -> str:
    """The finding's recommendation, and the recipe that says how to carry it out."""
    if a.id not in rrefs:
        return a.recommendation
    return f"{a.recommendation} (how: recipe {rrefs[a.id]})" if a.recommendation else f"How: recipe {rrefs[a.id]}"


_MD_SPECIAL = re.compile(r"(https?://\S+)|([\\`*_<>\[\]#|~])")


def _md(text: str) -> str:
    """Knowledge-base text as literal Markdown: `ecdh-sha2-*, diffie-hellman-*` must not turn into emphasis and lose
    its wildcards. Links are left as they are, so they stay clickable."""
    return _MD_SPECIAL.sub(lambda m: m.group(1) or "\\" + m.group(2), text)


def _recipes(scored: list[CryptoAsset], assets: list[CryptoAsset], refs: dict[str, str],
             rrefs: dict[str, str]) -> list[str]:
    if not rrefs:
        return []
    by_ref: dict[str, list[CryptoAsset]] = defaultdict(list)
    for a in _ranked(scored) + _to_confirm(assets):
        if a.id in rrefs:
            by_ref[rrefs[a.id]].append(a)
    parts = ["## Remediation recipes",
             "How to carry out each recommendation, from the knowledge base: the target, the minimum library or "
             "runtime version on each stack the finding was seen in (every stack, where the evidence does not say), "
             "the overrides to remove, and how to make the change without breaking peers."]
    for ref, found in by_ref.items():
        recipe = found[0].remedy
        assert recipe is not None
        applies = ", ".join(refs.get(a.id, f"TLS context {a.id}") for a in found)
        parts.append(f"### {ref}. {_md(recipes.heading(recipe))}\n\nApplies to: {applies}.\n\n"
                     + "\n".join(f"- {_md(line)}" for line in recipes.lines(recipe)))
    return parts


def _ranked(assets: list[CryptoAsset]) -> list[CryptoAsset]:
    return sorted(assets, key=lambda a: (_SEVERITY.index(a.priority), -a.risk_score))


def _libraries(run: dict) -> str:
    """The library knowledge base the dependency advice came from: shipped with qsentinel, not refreshed with the
    signed knowledge-base releases, so it is named apart (absent from runs before it was recorded)."""
    return f" · library advice {run['libraries_version']}" if run.get("libraries_version") else ""


def _header(run: dict, profile: Profile, waiting: int) -> list[str]:
    details: list[str] = []
    if run.get("guidance"):  # refreshed before the run: which knowledge base, from where, how old, what went wrong
        freshness, *details = refresh.describe(run["guidance"], run, date.fromisoformat(run["assessed_on"]))
        if run.get("intel_synced"):
            freshness += f" Intel pack synced {run['intel_synced'][:10]}."
    elif run.get("intel_synced"):  # an assessment that did not refresh (a library call, the intake, an older run)
        freshness = f"Guidance checked {run['intel_synced'][:10]} from the intel pack."
    else:
        freshness = (f"Guidance was not refreshed for this run: the assessment rests on knowledge base "
                     f"{run['kb_version']}, last checked {run.get('kb_as_of') or 'on an unknown date'}.")
    return [
        # First line is the status banner; `qsentinel signoff` replaces it.
        f"{DRAFT} Not signed off. {waiting} finding(s) await review.",
        f"# Post-Quantum Readiness Assessment: {run['client_id']}",
        f"Generated {run['generated']} by qsentinel {run['tool_version']} · knowledge base "
        f"{run['kb_version']}{_libraries(run)} · profile `{profile.name}` · authorised by {run['authorized_by']}",
        # How current the guidance is belongs in the details, unless it was not refreshed or raised a warning.
        *([f"_{freshness}_", *(d for d in details if d.startswith("**"))]
          if _guidance_problem(run) else []),
        *([f"_Reviewer decisions are signed under root of trust `{root['fingerprint']}` (engagement "
           f"{root['engagement']}): check it against the fingerprint agreed with the assessor._"]
          if (root := run.get("reviewers_root")) else []),
    ]


def _guidance_problem(run: dict) -> bool:
    """Whether the main report must say how current the guidance is: it was not refreshed, or it warned."""
    info = run.get("guidance")
    return bool(info and (info.get("status") not in ("refreshed", "up_to_date") or info.get("warnings")))


def _guidance_details(run: dict) -> list[str]:
    """The details file's account of which knowledge base the assessment used and how current it was."""
    if run.get("guidance"):
        lines = refresh.describe(run["guidance"], run, date.fromisoformat(run["assessed_on"]))
    elif run.get("intel_synced"):
        lines = [f"Guidance checked {run['intel_synced'][:10]} from the intel pack."]
    else:
        lines = [f"Guidance was not refreshed for this run: the assessment rests on knowledge base "
                 f"{run['kb_version']}, last checked {run.get('kb_as_of') or 'on an unknown date'}."]
    return ["## Knowledge base and guidance", *lines]


def _confirmed_break(scored: list[CryptoAsset], risks: list[CryptoAsset], kb: KnowledgeBase) -> list[str]:
    # An accepted risk stays here: a person may accept a broken algorithm, but the report never hides one.
    broken = [a for a in scored + risks if a.publicly_broken]
    if not broken:
        return []
    return [
        "## Confirmed break: contain first",
        "The knowledge base records a public, practical break of an algorithm this estate uses. "
        "Contain before migrating:",
        "\n".join(f"{n}. {step}" for n, step in enumerate(kb.containment, 1)),
        _table(["System", "Algorithm", "Seen at", "Owner", "Ruling"],
               [[a.system, _name(a), _seen(a), a.fix_owner, f"accepted by {a.decided_by}" if accepted(a) else ""]
                for a in _ranked(broken)]),
    ]


def _milestones(profile: Profile, rubric: Rubric, rows: list[dict]) -> list[str]:
    return [
        "## Readiness against the NCSC milestones",
        "A milestone is only as far along as its weakest activity, and an activity with no score is not credited.",
        _table(["Year", "Source", "Target", "Status"],
               [[m["year"], m["source"], m["target"], milestone_status(rows, m["year"])] for m in profile.milestones]),
        f"Each activity is scored 0-{MAX_LEVEL} against rubric {rubric.version}, based on [{rubric.source}]({rubric.url})."
        + (f" Profile `{profile.name}` sets its own thresholds or level wording for: {', '.join(sorted(profile.rubric))}."
           if profile.rubric else ""),
        _table(["For", "Activity", "Level", "Scored by", "Evidence", "To reach the next level"],
               [[r["milestone"], r["name"], "not scored" if r["level"] is None else f"{r['level']}/{MAX_LEVEL}",
                 r["scored_by"], r["evidence"], r["next"]] for r in rows]),
    ]


def _principal_risks(scored: list[CryptoAsset], refs: dict[str, str]) -> list[str]:
    top = [a for a in _ranked(scored) if a.priority in (Priority.CRITICAL, Priority.HIGH)]
    return [
        "## Principal risks",
        "What an attacker gains through each critical or high finding if its cryptography fails.",
        "\n".join(f"- **{refs[a.id]}: {a.priority.value}, {a.system}, {_name(a)}.** {a.attacker_gain}"
                  for a in top) or "None.",
    ]


def _where(scored: list[CryptoAsset], test_code: list[CryptoAsset], risks: list[CryptoAsset],
           refs: dict[str, str]) -> list[str]:
    """Every place each finding was seen, so an engineer can go straight to the line to change."""
    parts = ["## Appendix: where each finding was seen",
             "Every location, in file and line order, with the rule and text that matched. Locations are relative "
             "to the target shown, or to its folder when the target is an export file (such as a Socket scan). "
             "The finding id is the one `qsentinel decide` takes."]
    for a in _ranked(scored) + _ranked(test_code) + _ranked(risks):
        rows: list[list] = []
        target = None
        for o in a.occurrences:
            if o.target != target:
                target = o.target
                rows.append([f"**{target}**", "", ""])
            rows.append([o.location, o.evidence, o.count])
        parts.append(f"### {refs[a.id]}: {a.priority.value}, {a.system}, {_name(a)} ({a.usage.value})\n\n"
                     f"Finding id `{a.id}`. Seen in {len(a.occurrences)} place(s), {a.observation_count:,} time(s)."
                     + ("" if not a.non_production else " Non-production code.")
                     + (" Risk accepted." if accepted(a) else "")
                     + (f"\n\n{a.attacker_gain}" if a.attacker_gain and not a.non_production else ""))
        parts.append(_table(["Location", "Matched", "Times"], rows) if rows else
                     "Locations: " + ", ".join(a.locations))
    return parts


def _defects(scored: list[CryptoAsset], refs: dict[str, str], rrefs: dict[str, str]) -> list[str]:
    defects = [a for a in _ranked(scored) if a.kind is FindingKind.DEFECT]
    return [
        "## Defects",
        "Wrong today, whether or not a quantum computer is ever built. Fix these on the normal security timetable.",
        _table(["Ref", "Priority", "Score", "System", "Algorithm", "Usage", "Protocol", "Seen at", "Fix route",
                "Owner", "Recommendation"],
               [[refs[a.id], a.priority.value, a.risk_score, a.system, _name(a), a.usage.value, a.protocol or "",
                 _seen(a),
                 a.fix_route.value, a.fix_owner, _advice(a, rrefs)] for a in defects]) if defects else "None.",
    ]


def in_own_exposure(a: CryptoAsset) -> bool:
    """A finding the Quantum exposure table lists: the summary counts its At risk now column from the same test."""
    return a.kind is FindingKind.EXPOSURE and a.origin is Origin.ADDED and a.package is None


def _exposure(scored: list[CryptoAsset], kb: KnowledgeBase, refs: dict[str, str], rrefs: dict[str, str]) -> list[str]:
    own = [a for a in _ranked(scored) if in_own_exposure(a)]
    return [
        "## Quantum exposure",
        f"In the system's own code, configuration and traffic (dependencies are listed in the next section). "
        f"Correct use of algorithms a quantum computer breaks. Rated as migration priority and capped at "
        f"{EXPOSURE_CAP.value} while no break is public. NSA status follows {kb.nsa_basis}.",
        "HNDL marks data recorded today that must outlast the migration; evidence marks signed records that must "
        "stay verifiable beyond it.",
        _table(["Ref", "Priority", "Score", "System", "Algorithm", "Usage", "Exposure", "NSA status", "At risk now",
                "Confidence", "Observed", "Seen at", "Fix route", "Owner", "Recommendation"],
               [[refs[a.id], a.priority.value, a.risk_score, a.system, _name(a), a.usage.value, a.exposure.value,
                 a.nsa_status.value, _at_risk_now(a), a.confidence.value,
                 f"{a.observation_count:,}x", _seen(a), a.fix_route.value, a.fix_owner, _advice(a, rrefs)]
                for a in own]) if own else "None.",
    ]


def _to_confirm(assets: list[CryptoAsset]) -> list[CryptoAsset]:
    """TLS set up in the shipped code, which the code alone cannot settle."""
    return [a for a in assets if a.kind is FindingKind.RUNTIME and not a.non_production and not dismissed(a)]


def _endpoint_scans(coverage: list[Coverage]) -> dict[str, list[str]]:
    """The tls_endpoint targets each system scanned cleanly."""
    scans: dict[str, list[str]] = defaultdict(list)
    for c in coverage:
        if c.ok and c.collector == "tls_endpoint":
            scans[c.system].append(c.target)
    return scans


def _ruled(a: CryptoAsset) -> bool:
    """A person recorded what a scan or SBOM showed for it."""
    return a.review is Review.CONFIRMED and bool(a.decided_by)


def _unexamined(assets: list[CryptoAsset]) -> tuple[dict[str, int], dict[str, int]]:
    """Places by system of TLS servers, and of contexts whose role the code does not show, that no
    person has confirmed at run time.

    A tls_endpoint scan in the same system does not count: qsentinel cannot tell which server in the
    code a host and port reach, so only a reviewer's ruling settles one.
    """
    servers: Counter[str] = Counter()
    unknown: Counter[str] = Counter()
    for a in _to_confirm(assets):
        if not _ruled(a) and a.role != "client":
            (servers if a.role == "server" else unknown)[a.system] += len(a.locations)
    return dict(servers), dict(unknown)


def _runtime(assets: list[CryptoAsset], coverage: list[Coverage], rrefs: dict[str, str] | None = None) -> list[str]:
    found = _to_confirm(assets)
    if not found:
        return []
    rrefs = rrefs or {}
    scans = _endpoint_scans(coverage)
    rows = []
    for a in sorted(found, key=lambda a: (a.system, a.role or "~", a.locations[0])):
        if a.role == "client":
            scan = "not applicable: the server it connects to picks the group"
        elif a.system in scans:
            scan = (f"not confirmed: this system's tls_endpoint scan ({', '.join(sorted(scans[a.system]))}) "
                    "may not reach this server")
        else:
            scan = "NO: no tls_endpoint scan of this system"
        rows.append([a.system, a.role or "not shown in code",
                     "set in code" if "set in code" in a.algorithm else "by the TLS library at run time",
                     ", ".join(a.locations), scan, a.review_note if _ruled(a) else "none", _advice(a, rrefs),
                     a.id])
    return [
        "## TLS set up in code: confirm at run time",
        "The system terminates or originates TLS here. What it negotiates is decided by the TLS library linked "
        "at run time and the certificate deployed, not by the code, so these are not scored and do not move the "
        "readiness score: confirm each as its action says. Groups the code names, and TLS 1.0/1.1 floors, are "
        "rated above as findings of their own. qsentinel cannot tell which server in the code a tls_endpoint "
        "host reaches, so record what the scan or SBOM showed with "
        "`qsentinel decide <dir> <id> approve --by <name> --reason <what it showed>`: the ruling is shown here "
        "and the server no longer counts as not examined. Use `reject` only if the code is not a TLS context "
        "at all.",
        _table(["System", "Role", "Key exchange decided", "Seen at", "Scanned with tls_endpoint",
                "Reviewer ruling", "Action", "Finding id"], rows),
    ]


def _at_risk_now(a: CryptoAsset) -> str:
    return "HNDL" if a.hndl_exposed else "evidence" if a.evidence_exposed else ""


def _non_production(found: list[CryptoAsset], refs: dict[str, str]) -> list[str]:
    if not found:
        return []
    return [
        "## Tests, examples and scripts",
        "Found in code that does not ship. Listed so the pattern is not copied into production; ranked low and left "
        "out of the readiness score and what to fix first.",
        _table(["Ref", "System", "Algorithm", "Usage", "Kind", "Observed", "Seen at"],
               [[refs[a.id], a.system, _name(a), a.usage.value, a.kind.value, f"{a.observation_count:,}x", _seen(a)]
                for a in _ranked(found)]),
    ]


_STATUS = {
    "no_support": "none in any version", "upgrade": "in a later version", "unknown": "not yet established",
    "supported": "in this version", "post_quantum": "post-quantum library",
}


def _dependencies(deps: list[DependencyStatus], refs: dict[str, str],
                  elsewhere: list[tuple[str, str, str]] = ()) -> list[str]:  # type: ignore[assignment]
    if not deps:
        return []
    order = ["no_support", "upgrade", "unknown", "supported", "post_quantum"]
    rows = []
    for d in sorted(deps, key=lambda d: (d.non_production, order.index(d.status), d.system, d.package.name)):
        p = d.package
        direct = "" if p.direct is None else "direct" if p.direct else "transitive"
        rows.append([
            ", ".join(sorted((refs[i] for i in d.finding_ids if i in refs), key=lambda f: int(f[1:]))), d.system, p.name + (" (dev/test)" if d.non_production else ""),
            p.version or "unpinned", direct, "; ".join(d.locations), ", ".join(d.brings) or "-",
            _STATUS[d.status] + ("" if d.verified or d.status in ("unknown", "post_quantum") else " (unconfirmed)"),
            "yes" if d.used_in_code else "", d.action,
        ])
    return [
        "## Cryptographic dependencies",
        "Libraries and runtimes each system ships with that provide cryptography, from lockfiles, manifests, images "
        "and SBOMs. *Used in code* means the dependency is direct and the system's own code, in a language that can "
        "call it (Python for PyPI, JavaScript or TypeScript for npm, and so on), or its configuration was seen "
        "using the same algorithm; otherwise a dependency finding is ranked no higher than medium, because a library being present "
        "does not show its vulnerable algorithms are used. Post-quantum versions come from the library knowledge base, which cites a "
        "source for each.",
        _table(["Refs", "System", "Package", "Version", "Direct", "Declared at", "Brings", "Post-quantum support",
                "Used in code", "Action"], rows),
        *([f"Not attributed to any dependency: code using an algorithm a direct dependency provides, in a language "
           f"none of them can be called from: {'; '.join(f'{s} {a} at {loc}' for s, a, loc in elsewhere)}."]
          if elsewhere else []),
    ]


_SEVERITIES = ["critical", "high", "medium", "low"]


def _supply_chain(alerted: list, deps: list[DependencyStatus]) -> list[str]:
    if not alerted:
        return []
    crypto = {(d.system, d.package.ecosystem, d.package.name, d.package.version) for d in deps}
    rows, minor = [], 0
    for d in alerted:
        p = d.package
        is_crypto = (d.system, p.ecosystem, p.name, p.version) in crypto
        for a in p.alerts:
            if a.severity not in ("critical", "high"):
                minor += 1
                continue
            rows.append((_SEVERITIES.index(a.severity), not is_crypto, [
                a.severity, d.system, p.name + (" (crypto)" if is_crypto else ""), p.version or "",
                "" if p.direct is None else "direct" if p.direct else "transitive", a.category, a.type,
                ", ".join(a.ids), a.fix, "; ".join(d.locations), a.source,
            ]))
    rows.sort(key=lambda r: (r[0], r[1], r[2][1], r[2][2]))
    return [
        "## Supply-chain alerts",
        "High and critical alerts raised on dependencies by the supply-chain scanner, as of its scan; cryptographic "
        f"libraries first. {minor} lower-severity alert(s) are in `dependencies.json`.",
        _table(["Severity", "System", "Package", "Version", "Direct", "Category", "Type", "IDs", "Fix", "Declared at",
                "Source"], [r[2] for r in rows]) if rows else "No high or critical alerts.",
    ]


def _suppliers(scored: list[CryptoAsset], refs: dict[str, str]) -> list[str]:
    inherited = [a for a in scored if a.kind is FindingKind.EXPOSURE and a.origin is Origin.INHERITED]
    if not inherited:
        return []
    groups: dict[tuple[str, str], list[CryptoAsset]] = defaultdict(list)
    for a in inherited:
        groups[(a.fix_owner, a.system)].append(a)
    rows = []
    for (owner, system), found in sorted(groups.items(), key=lambda g: _SEVERITY.index(_ranked(g[1])[0].priority)):
        rows.append([owner, system, len(found), _ranked(found)[0].priority.value,
                     ", ".join(sorted({_name(a) for a in found})), "yes" if any(a.hndl_exposed for a in found) else "",
                     ", ".join(refs[a.id] for a in _ranked(found))])
    return [
        "## Exposure owned by suppliers",
        "Cryptography inside products and services the client does not control. Reported once per supplier: "
        "the action is to ask each for its post-quantum plan and dates, and to record the answer in the "
        "supplier rubric activity.",
        _table(["Supplier", "System", "Findings", "Highest priority", "Algorithms", "HNDL", "Refs"], rows),
    ]


def _routes(scored: list[CryptoAsset]) -> list[str]:
    counts: dict[FixRoute, Counter] = defaultdict(Counter)
    owners: dict[FixRoute, set[str]] = defaultdict(set)
    for a in scored:
        counts[a.fix_route][a.priority] += 1
        owners[a.fix_route].add(a.fix_owner)
    rows = [[route.value, *(counts[route][p] for p in _SEVERITY), ", ".join(sorted(owners[route]))]
            for route in sorted(counts, key=_ROUTE_ORDER.index)]
    return [
        "## Remediation routes",
        "What each fix takes, cheapest first. Configuration changes can usually start this quarter.",
        _table(["Route", *(p.value for p in _SEVERITY), "Owners"], rows) if rows else "None.",
    ]


def _migration(migration: dict | None) -> list[str]:
    if not migration or not migration["systems"]:
        return []

    def name(ref: str) -> str:
        return ref.removeprefix("system:")

    rows = []
    for s in migration["systems"]:
        blockers = "; ".join(
            f"{b['id']} ({b['state']}" + (f", through {', '.join(name(v) for v in b['via'])}" if b["via"] else "") + ")"
            for b in s["blockers"])
        rows.append([s["wave"], s["system"], ", ".join(name(w) for w in s["waits_on"]) or "-",
                     ", ".join(s["upgrades"]) or "-", blockers or "nothing recorded"])
    held = {n["id"]: [s["system"] for s in migration["systems"] if any(b["id"] == n["id"] for b in s["blockers"])]
            for n in migration["nodes"] if n["kind"] != "system"}
    blocking = [n for n in migration["nodes"] if held.get(n["id"])]
    return [
        "## Migration order",
        "Systems in the order to migrate them. A system comes after every system it waits on; systems in the same "
        "wave can move in parallel. *Blocked*: the component has no post-quantum path. *Unknown*: nobody has "
        "established one yet. Either holds up every system that depends on it, directly or through another system, "
        "until it is resolved or recorded in the manifest's `components`. Upgrades have a known path: they are work "
        "to schedule first, not blockers. Dependencies come from lockfiles and SBOMs, protocols and key services from "
        "the findings, vendors from vendor-managed systems, and the rest from the manifest's `depends_on`.",
        _table(["Wave", "System", "Migrate after", "Upgrade first", "Blocked by"], rows),
        *([_table(["Blocker", "State", "Why", "Holds up"],
                  [[n["id"], n["state"], n["reason"], ", ".join(held[n["id"]])] for n in blocking])] if blocking else []),
        *([("Cycles: these depend on each other, so each cycle is planned as one wave until a dependency is broken: "
            + "; ".join(" -> ".join(c) for c in migration["cycles"]) + ".")] if migration["cycles"] else []),
    ]


def _review(waiting: list[CryptoAsset], cleared: list[CryptoAsset]) -> list[str]:
    return [
        "## Findings awaiting human review",
        "Rule on each with `qsentinel decide <dir> <id> approve|reject|accept --by <name> --reason <why>`.",
        _table(["ID", "System", "Algorithm", "Usage", "Found by", "Seen at", "Note"],
               [[a.id, a.system, a.algorithm, a.usage.value, ", ".join(a.discovery_methods), a.locations[0],
                 a.review_note] for a in waiting]) if waiting else "None.",
        "## Dismissed by a reviewer",
        _table(["System", "Algorithm", "Seen at", "Ruling"],
               [[a.system, a.algorithm, a.locations[0], a.review_note] for a in cleared]) if cleared else "None.",
    ]


def _accepted(risks: list[CryptoAsset], refs: dict[str, str]) -> list[str]:
    return [
        "## Accepted risks",
        "Real findings a named person accepted, with when and why, and every place each was seen. They keep their "
        "score here but are left out of the readiness score, what to fix first, the findings table, the executive "
        "summary's figures and the backlog. The algorithm is still in use, so they still count in the exposure "
        "overview, in the confirmed-break list if it has a public break, and in the rubric's public-key migration "
        "and priority-system protection measures. An acceptance covers only the files listed, in the target "
        "they were seen in: if the finding is seen anywhere else, or its target is moved or renamed, it lapses "
        "and the finding waits for a new ruling. Revisit each when its reason stops holding."
        + (f" {test_code} of them are in tests, examples or scripts, which never count towards readiness; the "
           "count beside the readiness score, the executive summary's and the dashboard's are of the "
           f"{len(risks) - test_code} in shipped code." if (test_code := sum(a.non_production for a in risks)) else ""),
        _table(["Ref", "Priority", "Score", "Kind", "System", "Algorithm", "Usage", "Seen at",
                "Accepted (who, when: why)"],
               [[refs[a.id], a.priority.value, a.risk_score, a.kind.value, a.system, _name(a), a.usage.value,
                 ", ".join(a.locations), a.review_note] for a in _ranked(risks)]) if risks else "None.",
    ]


# How the agent log travels, from bundle.transcripts: said whenever client source text leaves in it.
TRANSCRIPTS = {
    "full": "SOURCE TEXT LEFT THE CLIENT NETWORK: the evidence bundle this assessment was made from carried the "
            "agents' full transcripts (`agent_log.jsonl`), which quote client source lines. Its signed index says "
            "so: the engagement manifest set `bundle.include_agent_transcripts`, or the bundle predates redaction.",
    "full when packed": "The engagement manifest sets `bundle.include_agent_transcripts`: an evidence bundle made "
                        "from this directory carries the agents' full transcripts (`agent_log.jsonl`), which "
                        "quote client source lines.",
}


def _coverage(areas: list[AreaStatus], coverage: list[Coverage], proposals: list[dict],
              unexamined: tuple[dict[str, int], dict[str, int]], transcripts: str | None = None) -> list[str]:
    servers, unknown = unexamined
    return [
        "## Coverage and blind spots",
        "Absence of a finding is not evidence of absence. Each area of a typical estate, and whether it was "
        "examined. Record a manual review with `qsentinel cover <dir> <area> --by <name> --reason <how>`.",
        *([TRANSCRIPTS[transcripts]] if transcripts in TRANSCRIPTS else []),
        _table(["Area", "Status", "Detail"], [[a.name, _AREA_STATUS[a.status], a.detail] for a in areas]),
        *([
            "NOT EXAMINED: TLS servers found in code that no scan is confirmed to have reached: "
            + ", ".join(f"{s} ({n} place(s))" for s, n in sorted(servers.items()))
            + ". Their key exchange and certificate are unknown until scanned (see TLS set up in code)."
        ] if servers else []),
        *([
            "NOT EXAMINED: TLS contexts whose role (server or client) the code does not show: "
            + ", ".join(f"{s} ({n} place(s))" for s, n in sorted(unknown.items()))
            + ". If one is a server, its key exchange is unknown until scanned (see TLS set up in code)."
        ] if unknown else []),
        "Targets scanned:",
        _table(
            ["System", "Collector", "Target", "Result", "Limitations"],
            [[c.system, c.collector, c.target,
              (f"{c.observations} observation(s)"
               + (f", {suppressed_counts([o.suppressed for o in c.suppressed])}" if c.suppressed else "")
               + (f", {len(c.in_comments)} mentioned in comments" if c.in_comments else ""))
              if c.ok else f"NOT SCANNED: {c.error}",
              " ".join(c.limitations)] for c in coverage],
        ),
        *_described(coverage),
        *([
            "Targets proposed by the planning agent and not yet approved (not scanned):",
            _table(["ID", "System", "Collector", "Target", "In scope", "Why"],
                   [[p["id"], p["system"], p["collector"], p["target"], "yes" if p["in_scope"] else "NO",
                     p["rationale"]] for p in proposals]),
        ] if proposals else []),
    ]


def _plain(text: str) -> str:
    """Text from the scanned code (a marker's reason, a file name), shown as written: no markdown or HTML."""
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return re.sub(r"([\\`*_\[\]()#!~])", r"\\\1", text)


def _not_use(rows_by: dict[tuple, list], last: str) -> str:
    rows = [[_plain(system), _plain(file),
             ", ".join(sorted({ln for ln, _, _ in hits}, key=lambda n: int(n) if n.isdigit() else 0)),
             ", ".join(sorted({a for _, a, _ in hits})), ", ".join(sorted({c for _, _, c in hits})),
             *([_plain(why)] if last else [])]
            for (system, file, why), hits in sorted(rows_by.items(), key=lambda kv: kv[0][:2])]
    return _table(["System", "File", "Lines", "Algorithms named", "Found by", *([last] if last else [])], rows)


def _described(coverage: list[Coverage]) -> list[str]:
    """Matches in comments, and matches a `qsentinel: describes-crypto` marker covers: not findings, but
    never out of sight, so a misread comment or a wrong marker can still be caught."""
    marked: dict[tuple, list] = defaultdict(list)
    mentioned: dict[tuple, list] = defaultdict(list)
    for c in coverage:
        for o in c.suppressed + c.in_comments:
            file, _, line = o.location.partition(":")
            into = mentioned if o.in_comment else marked
            into[(c.system, file, "" if o.in_comment else o.suppressed or "")].append(
                (line.split(" ")[0], o.algorithm_raw, c.collector))
    out = []
    if mentioned:
        out += ["Mentioned in a comment or docstring, not used: these are not findings and do not count towards "
                "the score. A line misread as a comment would show here:", _not_use(mentioned, "")]
    if marked:
        out += ["Marked as describing cryptography rather than using it, by a `qsentinel: describes-crypto` marker, "
                "or declared not used for security, by `usedforsecurity=False` on an MD5 or SHA-1 call. The code "
                "says why; these are not findings and do not count towards the score. Check each reason holds:",
                _not_use(marked, "Reason given")]
    return out


def _inventory_note(counts: dict[str, int]) -> str:
    """Beside the readiness score: the inventory it leaves out, so a larger scan of sound cryptography reads as
    inventory and not as progress."""
    if not counts:
        return ""
    kinds = ", ".join(f"{n} {exposure.replace('_', '-')}" for exposure, n in counts.items())
    return (f" It is computed over risk-bearing findings only: {sum(counts.values())} finding(s) carrying no "
            f"quantum risk under this profile ({kinds}) are inventory, counted here and left out of it.")


def full_marks_caveat(readiness: int | None, unscanned: int, unexamined: int) -> str:
    """Beside a readiness of 100 when coverage is incomplete: no risk was found, which is not the same as none."""
    if readiness != 100 or not (unscanned or unexamined):
        return ""
    gaps = " and ".join(part for part in (f"{unscanned} target(s) could not be scanned" if unscanned else "",
                                          f"{unexamined} area(s) were not examined" if unexamined else "") if part)
    return (f"No risk-bearing finding was found, but {gaps}: 100 means nothing found carries quantum risk, "
            "not that nothing does.")


def _full_marks_caveat(readiness: int | None, unscanned: int, unexamined: int) -> str:
    return f" **{caveat}**" if (caveat := full_marks_caveat(readiness, unscanned, unexamined)) else ""


def _changes(changes: dict | None) -> list[str]:
    if changes is None:
        return []
    new, resolved, changed = changes["new"], changes["resolved"], changes["changed"]
    unexamined, marked = changes["unexamined"], changes.get("marked", [])
    risks, reopened = changes.get("accepted", []), changes.get("reopened", [])
    gap = (f", {len(unexamined)} not re-examined because what found them did not re-scan cleanly (not counted as "
           "resolved)" if unexamined else "")
    head = (f"## Changes since the previous assessment\n\nCompared with assessment `history/{changes['snapshot']}` "
            f"of {changes['since'][:10]}, kept in this assessment directory: {len(new)} new, {len(resolved)} "
            f"resolved{gap}, {marked_counts([c['reason'] for c in marked])} (not resolved), {len(risks)} accepted "
            f"as a risk (not resolved), {len(reopened)} re-opened (accepted or rejected before), {len(changed)} re-rated. Tests, examples and scripts are left out. List every change "
            "with `qsentinel diff <dir>`.")
    if note := changes.get("readiness_note"):
        head += f"\n\n**{note}**"
    if not (new or resolved or risks or reopened or marked or unexamined or changed):
        return [head]
    rows = ([["new", c["priority"], c["system"], c["algorithm"], c["location"], ""] for c in new]
            + [["resolved", c["priority"], c["system"], c["algorithm"], c["location"], c["reason"]] for c in resolved]
            + [["accepted", c["priority"], c["system"], c["algorithm"], c["location"], c["reason"]] for c in risks]
            + [["re-opened", c["priority"], c["system"], c["algorithm"], c["location"], c["reason"]] for c in reopened]
            + [["marked", c["priority"], c["system"], c["algorithm"], c["location"], _plain(c["reason"])]
               for c in marked]
            + [["not re-examined", c["priority"], c["system"], c["algorithm"], c["location"], c["reason"]]
               for c in unexamined]
            + [["re-rated", c["priority"], c["system"], c["algorithm"], c["location"], c["change"]] for c in changed])
    return [head, _table(["Change", "Priority", "System", "Algorithm", "Location", "Detail"], rows)]


def _method(profile: Profile) -> list[str]:
    w = profile.weights
    margin = ("count, because this profile requires CNSA 2.0" if profile.cnsa_alignment
              else "score 0, because Grover's algorithm does not make them a migration priority on its own")
    return [
        "## Assumptions",
        f"- A cryptographically relevant quantum computer is assumed by {profile.crqc_horizon_year} for planning. "
        "This is the assumption that matters most: if an undisclosed result behind recent advisories is classical, "
        "the time left may be shorter, and no score here should be read as permission to wait.\n"
        f"- Migration takes {profile.migration_years['default']} years, or "
        f"{profile.migration_years['vendor_managed']} for vendor-managed systems.\n"
        "- HNDL exposure uses Mosca's inequality: confidentiality lifetime + migration time > time to that horizon.",
        "## Scoring method",
        f"- Finding score = 100 x exposure weight x ({w['base']} + {w['criticality']} x system criticality / 5 "
        f"+ {w['urgency']} x urgency). The three weights come from profile `{profile.name}`.\n"
        f"- Exposure weights: {', '.join(f'{e.value} {v}' for e, v in EXPOSURE_WEIGHT.items())}. "
        f"Reduced-margin algorithms such as AES-128 {margin}.\n"
        "- Urgency = (years the data must stay confidential + migration years) / years to the assumed quantum "
        "computer, capped at 1. Signatures cannot be harvested, so for them only migration years count, unless the "
        "system keeps signed records as evidence: then the years they must stay verifiable count, because a "
        "forgeable scheme lets an attacker backdate records.\n"
        f"- Priority: {', '.join(f'{p.value} from {floor}' for floor, p in BANDS)}, otherwise low. Quantum exposure "
        f"is capped at {EXPOSURE_CAP.value} while no break is public; critical is kept for defects and for "
        "algorithms with a recorded public break.\n"
        "- Defects are uses that are weak today (for example SHA-1, RSA under 2048 bits, TLS 1.0); exposure is "
        "correct use of an algorithm a quantum computer breaks. Supplier-owned exposure is reported once per supplier.\n"
        "- Findings in tests, examples and scripts (recognised by path) are ranked low and reported separately; "
        "they do not count towards the readiness score.\n"
        "- Dependencies are matched against a knowledge base of cryptographic libraries and runtimes. Each brings "
        "the algorithms it offers into the inventory; until the system's own code is seen using the same algorithm, "
        "such a finding is ranked no higher than medium.\n"
        f"- Findings with connection counts from logs or the sensor are scaled by traffic: x (1 + {_most(profile)} x "
        f"volume x share), where volume = log10(connections) / {math.log10(_saturation(profile)):.0f} (at most 1, from "
        f"{_saturation(profile):,} connections) and share is the finding's part of every connection counted for the "
        "same system and usage, accepted and dismissed findings included, so a ruling on one finding never moves "
        "another's score. An accepted risk gets no uplift. Other findings observed in use more than once (by probes) "
        f"are scaled x (1 + {_most(profile)} x log10(times seen) / {math.log10(_saturation(profile)):.0f}). So at most "
        f"x {1 + _most(profile)}, and at most 100; a finding that scores 0 stays 0. Priority caps apply after it, so "
        "traffic alone never makes quantum exposure critical. These weights are not yet calibrated on engagement "
        "data.\n"
        f"- Readiness score (scoring version {SCORING_VERSION}) = {READINESS_FORMULA}: (100 - (r1/2 + r2/4 + "
        f"r3/8 + ...)) x {READINESS_TAIL:,} / ({READINESS_TAIL:,} + r1 + r2 + ...), risks worst first. The worst "
        "uses dominate, and every use counts a little, so fixing any one shows. Fixing, dismissing or lowering any "
        "risk never lowers it, and a new one never raises it. A system's criticality is already in each risk. "
        "Traffic counts by volume alone: a finding's share of its system's connections depends on the others, so "
        "it ranks findings but does not move readiness. A use is a system, algorithm and usage, scored at its "
        "worst finding, so how many places it is seen does not move the score. Findings with no quantum risk "
        "under this profile (resistant, post-quantum) are inventory: counted beside the score and left out of it. "
        "With findings but none risk-bearing it is 100. An assessment scored under an earlier version is not "
        "comparable, and is scored again this way when re-assessed. A finding a "
        "reviewer dismissed, or whose "
        "risk a person accepted, is left out; the exposure overview and the rubric still count an accepted risk, "
        "because the algorithm is still in use.\n"
        "- Rubric: evidence-scored activities are computed from this scan; the others are rated by a named "
        "reviewer, who must give the evidence. Thresholds and level definitions are in the rubric file, unless the "
        "profile overrides them. The report cannot be signed off while any reviewer-rated activity is unrated.\n"
        "- Areas listed with internet-facing and internal rows are examined per hop: a scan counts only for the "
        "exposure the manifest declares for its target or system, and for neither if none is declared.",
    ]


def _most(profile: Profile) -> float:
    return profile.traffic.max_uplift if profile.traffic else PREVALENCE_MAX


def _saturation(profile: Profile) -> int:
    return profile.traffic.saturation if profile.traffic else PREVALENCE_SATURATION


def _guidance(intel: list[IntelItem]) -> list[str]:
    if not intel:
        return []
    return [
        "## Guidance context",
        f"Latest tracked publications per source at the time of this assessment ({len(intel)} items in the intel pack).",
        "\n".join(
            f"- {i.source}: [{i.title}]({i.url}) {i.published}"
            for source in dict.fromkeys(i.source for i in intel)
            for i in [i for i in intel if i.source == source][-3:]
        ),
    ]


DETAILS = "report-details.md"
_DETAILS_LINE = re.compile(r"^Details: `report-details\.md`, SHA-256 `([0-9a-f]{64})`", re.MULTILINE)


def details_digest(report: str) -> str | None:
    """The SHA-256 of the details file a report names, so a check can tell the details were not changed."""
    m = _DETAILS_LINE.search(report)
    return m.group(1) if m else None


def _counts(scored: list[CryptoAsset], test_code: list[CryptoAsset], exposure: Counter) -> list[str]:
    by = Counter(a.priority for a in scored)
    line = " · ".join(f"**{by[p]} {p.value}**" if p in (Priority.CRITICAL, Priority.HIGH) else f"{by[p]} {p.value}"
                      for p in _SEVERITY)
    held = ", ".join(f"{n} {k.replace('_', '-')}" for k, n in exposure.most_common())
    return [f"Findings in shipped code: {line}."
            + (f" Cryptographic assets by quantum exposure: {held}." if held else "")
            + (f" A further {len(test_code)} in tests, examples and scripts do not count (see the details)."
               if test_code else "")]


def _action_of(a: CryptoAsset, rrefs: dict[str, str]) -> tuple[str, str]:
    """The fix a finding needs, as a key and the words for it: findings that one change fixes share a key."""
    if a.id in rrefs and a.remedy is not None:
        return rrefs[a.id], recipes.heading(a.remedy)
    text = a.recommendation or f"{a.fix_route.value.replace('_', ' ')} ({a.fix_owner})"
    return text, text


def _actions(scored: list[CryptoAsset], rrefs: dict[str, str]) -> tuple[list[str], dict[str, str]]:
    """Fixes, not findings: each row is one change and the findings it closes, most urgent first."""
    groups: dict[str, list[CryptoAsset]] = defaultdict(list)
    words: dict[str, str] = {}
    for a in scored:
        key, text = _action_of(a, rrefs)
        groups[key].append(a)
        words[key] = text
    order = sorted(groups, key=lambda k: (_SEVERITY.index(_ranked(groups[k])[0].priority), -len(groups[k])))
    numbers = {k: f"A{n}" for n, k in enumerate(order, 1)}
    by_finding = {a.id: numbers[k] for k, found in groups.items() for a in found}
    rows = []
    for k in order:
        found = _ranked(groups[k])
        systems = sorted({a.system for a in found})
        rows.append([numbers[k], found[0].priority.value, _md(words[k]),
                     f"{len(found)} in {len(systems)} system(s): {', '.join(systems[:3])}"
                     + (f" and {len(systems) - 3} more" if len(systems) > 3 else ""),
                     ", ".join(sorted({a.fix_route.value.replace('_', ' ') for a in found})),
                     ", ".join(sorted({_at_risk_now(a) for a in found} - {""})),
                     f"recipe {k}" if k in rrefs.values() else ""])
    section = ["## What to fix first",
               "Each row is one change and the findings it closes, most urgent first. *At risk now*: HNDL means data "
               "sent today could be recorded and read once the algorithm is broken; evidence means signed records "
               "must stay verifiable beyond the migration. Either cannot wait for it. Recipes, with the steps for "
               "each stack, are in the details.",
               _table(["Fix", "Priority", "Change", "Findings", "Route", "At risk now", "How"], rows)
               if rows else "Nothing to fix: no risk-bearing finding in shipped code."]
    return section, by_finding


def _findings(scored: list[CryptoAsset], refs: dict[str, str], fixes: dict[str, str]) -> list[str]:
    own = [a for a in _ranked(scored) if a.kind is FindingKind.DEFECT or in_own_exposure(a)]
    if not own:
        return []
    return [
        "## Findings in the systems' own code",
        "*Weak today* findings are wrong whether or not a quantum computer is built; fix them on the normal "
        "security timetable. Every place each one was seen, and what an attacker gains, is in the details under "
        "its reference.",
        _table(["Ref", "Priority", "Type", "System", "Algorithm", "Use", "At risk now", "Seen at", "Fix"],
               [[refs[a.id], a.priority.value, "weak today" if a.kind is FindingKind.DEFECT else "quantum",
                 a.system, _name(a), a.usage.value.replace("_", " "), _at_risk_now(a),
                 a.locations[0] + (f" (+{len(a.locations) - 1})" if len(a.locations) > 1 else ""),
                 fixes.get(a.id, "")] for a in own]),
    ]


def _library_rows(deps: list[DependencyStatus]) -> list[str]:
    """Each library once, with the systems that ship it: one upgrade fixes it everywhere."""
    shipped = [d for d in deps if not d.non_production]
    if not shipped:
        return []
    order = ["no_support", "upgrade", "unknown", "supported", "post_quantum"]
    groups: dict[tuple, list[DependencyStatus]] = defaultdict(list)
    for d in shipped:
        groups[(d.package.ecosystem, d.package.name, d.package.version, d.status, d.action)].append(d)
    rows = []
    for (eco, name, version, status, action), found in sorted(
            groups.items(), key=lambda g: (order.index(g[0][3]), -len(g[1]), g[0][1])):
        systems = sorted({d.system for d in found})
        brings = sorted({b for d in found for b in d.brings})
        rows.append([f"{name} ({eco})", version or "unpinned", ", ".join(brings) or "-", _STATUS[status],
                     "yes" if any(d.used_in_code for d in found) else "",
                     f"{len(systems)}: {', '.join(systems[:3])}" + (" and more" if len(systems) > 3 else ""),
                     action])
    dev = len({(d.package.name, d.package.version) for d in deps if d.non_production})
    return [
        "## Cryptographic libraries",
        "Each library once, with the systems that ship it. *Used in code*: the systems' own code was seen using an "
        "algorithm it provides; otherwise its findings rank no higher than medium. Every declaration, per system, "
        "is in the details." + (f" {dev} more are used only in development or tests." if dev else ""),
        _table(["Library", "Version", "Brings", "Post-quantum support", "Used in code", "Systems", "Action"], rows),
    ]


def _changed(changes: dict | None) -> bool:
    """Whether the change section has anything to say: a change, or a note on comparing the scores."""
    if not changes:
        return False
    return bool(changes.get("readiness_note")) or any(
        changes.get(k) for k in ("new", "resolved", "changed", "unexamined", "marked", "accepted", "reopened"))


def _review_short(waiting: list[CryptoAsset], cleared: list[CryptoAsset]) -> list[str]:
    """The review sections that have something in them: "None." is left to the details' coverage of the run."""
    parts = _review(waiting, cleared)
    split = parts.index("## Dismissed by a reviewer")
    return (parts[:split] if waiting else []) + (parts[split:] if cleared else [])


def _milestones_short(profile: Profile, rubric: Rubric, rows: list[dict]) -> list[str]:
    unrated = [r for r in rows if r["scored_by"] == "reviewer" and r["level"] is None]
    shown = [r for r in rows if r not in unrated]
    return [
        "## Readiness against the NCSC milestones",
        _table(["Year", "Target", "Status"],
               [[m["year"], m["target"], milestone_status(rows, m["year"])] for m in profile.milestones]),
        _table(["Activity", "Level", "Evidence", "To reach the next level"],
               [[r["name"], "not scored" if r["level"] is None else f"{r['level']}/{MAX_LEVEL}", r["evidence"],
                 r["next"]] for r in shown]),
        *([f"Still to be rated by a reviewer: {', '.join(r['name'] for r in unrated)}. Rate each with "
           "`qsentinel rate <dir> <activity> <0-4> --by <name> --reason <evidence>`."] if unrated else []),
        f"Scored 0-{MAX_LEVEL} against rubric {rubric.version}, based on [{rubric.source}]({rubric.url})."
        + (f" Profile `{profile.name}` sets its own thresholds or level wording for: {', '.join(sorted(profile.rubric))}."
           if profile.rubric else ""),
    ]


def _coverage_short(areas: list[AreaStatus], coverage: list[Coverage], proposals: list[dict],
                    unexamined: tuple[dict[str, int], dict[str, int]], transcripts: str | None) -> list[str]:
    servers, unknown = unexamined
    done = [a.name for a in areas if a.settled]
    missing = [a.name for a in areas if not a.settled]
    failed = [c for c in coverage if not c.ok]
    return [
        "## Coverage",
        "A finding missing from this report is not evidence that it is absent: only what was examined is covered. "
        + f"Examined or not applicable: {len(done)} of {len(areas)} areas ({', '.join(done) or 'none'}). "
        + (f"NOT EXAMINED: {', '.join(missing)}. " if missing else "")
        + f"{len(coverage) - len(failed)} of {len(coverage)} target(s) scanned."
        + (" Record a manual review with `qsentinel cover <dir> <area> --by <name> --reason <how>`." if missing else ""),
        *([TRANSCRIPTS[transcripts]] if transcripts in TRANSCRIPTS else []),
        *(["NOT SCANNED: " + "; ".join(f"{c.system} / {c.collector} / {c.target}: {c.error}" for c in failed)]
          if failed else []),
        *(["NOT EXAMINED: TLS servers found in code that no scan is confirmed to have reached: "
           + ", ".join(f"{s} ({n} place(s))" for s, n in sorted(servers.items())) + "."] if servers else []),
        *(["NOT EXAMINED: TLS contexts whose role the code does not show: "
           + ", ".join(f"{s} ({n} place(s))" for s, n in sorted(unknown.items())) + "."] if unknown else []),
        *([f"{len(proposals)} target(s) proposed by the planning agent await approval and were not scanned."]
          if proposals else []),
    ]


def render(
    *, run: dict, summary: str, ai_drafted: bool, readiness: int | None, assets: list[CryptoAsset],
    coverage: list[Coverage], profile: Profile, intel: list[IntelItem], proposals: list[dict],
    rubric: Rubric, rubric_rows: list[dict], areas: list[AreaStatus], kb: KnowledgeBase,
    dependencies: list[DependencyStatus] | None = None, alerted: list | None = None,
    changes: dict | None = None, migration: dict | None = None,
) -> tuple[str, str]:
    """The report and its details file: the report is what a reader acts on and what is signed off; it records
    the details file's SHA-256, so the details are covered too."""
    waiting = [a for a in assets if a.awaiting_review]
    cleared = [a for a in assets if dismissed(a)]
    # Accepted risks are listed in their own section, whatever their score, and in no other findings table
    # except the confirmed-break list.
    risks = [a for a in assets if accepted(a)]
    excluded = sum(not a.non_production for a in risks)  # test code is out of readiness anyway
    scored = [a for a in assets if a.risk_score > 0 and not a.non_production and not accepted(a)]
    test_code = [a for a in assets if a.risk_score > 0 and a.non_production and not accepted(a)]
    exposure = Counter(a.exposure.value for a in assets
                       if not dismissed(a) and not a.non_production and a.kind is not FindingKind.RUNTIME)
    refs = _refs(scored, test_code, risks)
    rrefs = _recipe_refs(scored, assets)
    fix_first, fixes = _actions(scored, rrefs)
    unexamined = _unexamined(assets)
    details = [
        f"# Details: Post-Quantum Readiness Assessment: {run['client_id']}",
        f"The supporting detail for `report.md` of {run['generated']}, which records this file's SHA-256: every "
        "place each finding was seen, the remediation recipes, each system's libraries, full coverage and the "
        "scoring method.",
        *_guidance_details(run),
        *_recipes(scored, assets, refs, rrefs),
        *_routes(scored),
        *_migration(migration),
        *_dependencies(dependencies or [], refs, unattributed(assets)),
        *_non_production(test_code, refs),
        *_coverage(areas, coverage, proposals, unexamined, run.get("agent_transcripts")),
        *_method(profile),
        *_guidance(intel),
        *_where(scored, test_code, risks, refs),
    ]
    details_text = "\n\n".join(details) + "\n"
    parts = [
        *_header(run, profile, len(waiting)),
        *_confirmed_break(scored, risks, kb),
        "## Executive summary",
        summary + ("\n\n_AI-drafted from the figures in this report; review before issuing._" if ai_drafted else ""),
        f"**Readiness score: {'n/a' if readiness is None else f'{readiness}/100'}**, valid only for what was "
        "examined (see Coverage). 100 means no quantum risk was found; the method is in the details."
        + (f" It excludes {excluded} accepted risk(s), listed under Accepted risks." if excluded else "")
        + _inventory_note(run.get("inventory_no_quantum_risk") or {})
        + _full_marks_caveat(readiness, sum(not c.ok for c in coverage), sum(not a.settled for a in areas)),
        *_counts(scored, test_code, exposure),
        *(_changes(changes) if _changed(changes) else []),
        *fix_first,
        *_findings(scored, refs, fixes),
        *_library_rows(dependencies or []),
        *_supply_chain(alerted or [], dependencies or []),
        *_suppliers(scored, refs),
        *_runtime(assets, coverage, rrefs),
        *_milestones_short(profile, rubric, rubric_rows),
        *_review_short(waiting, cleared),
        *(_accepted(risks, refs) if risks else []),
        *_coverage_short(areas, coverage, proposals, unexamined, run.get("agent_transcripts")),
        f"Details: `{DETAILS}`, SHA-256 `{hashlib.sha256(details_text.encode()).hexdigest()}`.",
    ]
    return "\n\n".join(parts) + "\n", details_text
