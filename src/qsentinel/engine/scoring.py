"""Risk scoring. Deterministic: same inventory + manifest + profile always gives the same scores."""

from __future__ import annotations

import math
import re
from datetime import date

from ..collectors.source_code import CODE
from ..knowledge import Profile
from ..manifest import Manifest, System
from ..models import Confidence, CryptoAsset, Exposure, FindingKind, Priority, Review, Usage
from .impact import attacker_gain

EXPOSURE_WEIGHT = {
    Exposure.VULNERABLE: 1.0,
    Exposure.CLASSICALLY_WEAK: 0.6,
    Exposure.UNKNOWN: 0.5,  # unknown is not safe: it scores until someone resolves it
    Exposure.REDUCED_MARGIN: 0.2,  # only where the profile requires CNSA 2.0; otherwise 0
    Exposure.RESISTANT: 0.0,
    Exposure.POST_QUANTUM: 0.0,
}
BANDS = [(80, Priority.CRITICAL), (60, Priority.HIGH), (30, Priority.MEDIUM)]
# No public break exists, so exposure is a migration priority and never an emergency.
# Critical is kept for defects and for exposure after a recorded public break.
EXPOSURE_CAP = Priority.HIGH
# Tests, examples and scripts protect nothing in production. They are listed, so the pattern is
# not copied into shipped code, but never ranked above low or counted in the readiness score.
NON_PRODUCTION_CAP = Priority.LOW
# A library being present does not show its vulnerable algorithms are used. Until the system's
# own code is seen using the same algorithm, a dependency finding is a lead, not a confirmed use.
UNCONFIRMED_DEPENDENCY_CAP = Priority.MEDIUM
# Usages whose compromise exposes recorded traffic. Unknown usage is treated as the worse case.
CONFIDENTIALITY = {Usage.KEY_EXCHANGE, Usage.ENCRYPTION, Usage.UNKNOWN}
_SEVERITY = list(Priority)  # most severe first
# Traffic weighting (issue #13). Two cases, told apart by whether a finding has connection counts:
# - Connection counts (``CryptoAsset.connections``, counted only from TRAFFIC_COLLECTORS: logs and the sensor):
#   raised by up to PREVALENCE_MAX x volume x share, where
#     volume = log10(connections) / log10(PREVALENCE_SATURATION), at most 1: is there enough traffic to mean anything;
#     share  = its connections / every connection counted for the same system and usage, whatever their exposure
#              and whatever a person ruled: how much of what the system does this way is exposed.
#   Share, not a raw count, because a count grows with the length of the log window. A finding a person accepted
#   gets no uplift, but its traffic stays in the share of the others, so no ruling moves another finding's score.
# - No connection counts (code, dependencies, probes, inventories): the weighting is exactly as it was before
#   share existed, 1 + PREVALENCE_MAX x log10(observations) / log10(PREVALENCE_SATURATION) for a high-confidence
#   finding seen more than once, so an engagement without logs scores as it always did.
# Either way it is a multiplier, so a finding that scores 0 (resistant, dismissed, TLS set up in code) stays 0, and
# readiness still leaves out accepted risks. Priority caps apply after it.
# These numbers are a judgment, not calibrated on engagement data: see docs/CALIBRATION.md, "Traffic weighting".
# A profile can override them in a `traffic:` block (the calibration hook), never past PREVALENCE_CEILING.
PREVALENCE_MAX = 0.15
PREVALENCE_SATURATION = 1_000_000
PREVALENCE_CEILING = 0.25  # the most any profile may set; knowledge.Traffic enforces it
# Collectors whose observation counts are connections seen in traffic, not places or probes.
TRAFFIC_COLLECTORS = frozenset({"zeek_logs", "tls_access_logs", "alb_logs", "cloudtrail_kms", "gcp_audit_logs",
                                "azure_activity_logs", "splunk_search", "sentinel_query"})
# Which source files can call a dependency, by the ecosystems the dependencies collector reads. Code in one
# language never shows that a library of another is used: webhooks.js signing with Ed25519 says nothing
# about the Python `cryptography` package. Runtimes go by their language. Only source code is judged by
# language: a match anywhere else (a configuration file such as application.yml choosing a JWT algorithm,
# a file qsentinel reads as no language) still counts for every dependency of its system, as it always did.
# Suffixes in lower case. .vue and .svelte are read as their <script> blocks, .ipynb as its code cells and Cython
# (.pyx, .pxd, .pxi) as Python, so each goes with its language's packages.
_JS = frozenset({".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".vue", ".svelte"})
_PY = frozenset({".py", ".pyi", ".pyx", ".pxd", ".pxi", ".ipynb"})
_GO, _JVM = frozenset({".go"}), frozenset({".java", ".kt", ".kts", ".scala", ".groovy", ".gvy"})
_DOTNET = frozenset({".cs"})
LANGUAGES: dict[str, frozenset[str]] = {
    "pypi": _PY, "npm": _JS, "golang": _GO, "maven": _JVM, "nuget": _DOTNET,
    "cargo": frozenset({".rs"}), "gem": frozenset({".rb"}), "composer": frozenset({".php"}),
}
RUNTIME_LANGUAGES: dict[str, frozenset[str]] = {"python": _PY, "node": _JS, "go": _GO, "java": _JVM, "dotnet": _DOTNET}


def traffic_shares(assets: list[CryptoAsset]) -> dict[str, float]:
    """Finding id -> its share of the connections counted for its system and usage, for findings with counts.

    Counted production and test code apart, whatever their exposure (a key exchange that carries 10% of a
    system's handshakes, the rest already hybrid, is a smaller exposure than one that carries all of them) and
    whatever a person ruled, so that accepting or dismissing one finding never changes another's score.
    """
    def key(a: CryptoAsset) -> tuple:
        return a.system, a.usage, a.non_production

    seen = [a for a in assets if a.confidence is Confidence.HIGH and a.connections]
    totals: dict[tuple, int] = {}
    for a in seen:
        totals[key(a)] = totals.get(key(a), 0) + (a.connections or 0)
    return {a.id: (a.connections or 0) / totals[key(a)] for a in seen}


def prevalence(asset: CryptoAsset, share: float | None = None, profile: Profile | None = None) -> float:
    """The traffic multiplier (see above). ``share`` is the finding's entry in ``traffic_shares``; a finding with
    connection counts and no share given counts as all of its system's traffic."""
    if asset.confidence is not Confidence.HIGH or asset.observation_count <= 1:
        return 1.0
    traffic = profile.traffic if profile is not None and profile.traffic is not None else None
    most = traffic.max_uplift if traffic else PREVALENCE_MAX
    saturation = traffic.saturation if traffic else PREVALENCE_SATURATION
    if not asset.connections:  # no traffic counted: the weighting from before share, unchanged
        return 1 + most * min(1.0, math.log10(asset.observation_count) / math.log10(saturation))
    if accepted(asset):  # a decision about it, not more exposure
        return 1.0
    volume = min(1.0, math.log10(asset.connections) / math.log10(saturation))
    return 1 + most * volume * (1.0 if share is None else share)


def exposure_weight(exposure: Exposure, profile: Profile) -> float:
    if exposure is Exposure.REDUCED_MARGIN and not profile.cnsa_alignment:
        return 0.0
    return EXPOSURE_WEIGHT[exposure]


def confidentiality_years(system: System, profile: Profile) -> int:
    if system.confidentiality_years is not None:
        return system.confidentiality_years
    return profile.confidentiality_years.get(system.data_classification, 0)


def band(risk_score: float, capped: bool) -> Priority:
    priority = next((p for floor, p in BANDS if risk_score >= floor), Priority.LOW)
    if capped and _SEVERITY.index(priority) < _SEVERITY.index(EXPOSURE_CAP):
        return EXPOSURE_CAP
    return priority


def _suffix(location: str) -> str:
    """payments.py:13 -> .py; App.PY:2 -> .py; example.com:443 (certificate key) -> .com, which no language claims."""
    file = re.sub(r":\d+(?: .*)?$", "", location)
    return "." + file.rsplit(".", 1)[1].lower() if "." in file.rsplit("/", 1)[-1] else ""


def languages(asset: CryptoAsset) -> frozenset[str]:
    """The file suffixes whose code can use a dependency finding's package; none for an ecosystem no
    language is mapped to (an SBOM's deb or generic package)."""
    if asset.package is None:
        return frozenset()
    if asset.package.ecosystem == "runtime":
        return RUNTIME_LANGUAGES.get(asset.package.name.lower(), frozenset())
    return LANGUAGES.get(asset.package.ecosystem, frozenset())


def credits(dependency: CryptoAsset, location: str) -> bool:
    """Whether a match at ``location`` can show that ``dependency``'s package is used: any match that is not
    source code, and source code only in a language that can call the package."""
    suffix = _suffix(location)
    return suffix not in CODE or suffix in languages(dependency)


def _in_code(assets: list[CryptoAsset]) -> dict[tuple[str, str], set[str]]:
    """(system, algorithm) -> where shipped code (or configuration) uses it."""
    found: dict[tuple[str, str], set[str]] = {}
    for a in assets:
        if a.package is None and not a.non_production:
            found.setdefault((a.system, a.algorithm), set()).update(o.location for o in a.occurrences)
    return found


def unattributed(assets: list[CryptoAsset]) -> list[tuple[str, str, str]]:
    """(system, algorithm, location) of shipped source code using an algorithm that a direct dependency of the
    same system provides, in a language none of those dependencies can be called from: webhooks.js beside a
    Python package, a C file or a shell script. Before matching by language such code was credited to the
    dependency; now it is credited to none, and the report lists it rather than guess. Configuration is never
    listed: it still counts (see ``credits``)."""
    deps: dict[tuple[str, str], list[CryptoAsset]] = {}
    for a in assets:
        if a.package is not None and a.package.direct and not a.non_production:
            deps.setdefault((a.system, a.algorithm), []).append(a)
    return sorted({(a.system, a.algorithm, o.location) for a in assets
                   if a.package is None and not a.non_production and (a.system, a.algorithm) in deps
                   for o in a.occurrences if not any(credits(d, o.location) for d in deps[(a.system, a.algorithm)])})


def score(assets: list[CryptoAsset], manifest: Manifest, profile: Profile, today: date) -> None:
    systems = {s.name: s for s in manifest.systems}
    horizon = max(1, profile.crqc_horizon_year - today.year)
    in_code = _in_code(assets)
    shares = traffic_shares(assets)
    for asset in assets:
        asset.traffic_share = round(shares[asset.id], 4) if asset.id in shares else None
        # Only a direct dependency is credited with the code's use of an algorithm: a transitive one may
        # sit unused behind a library the code never calls for it. Source code counts only in a language that
        # can call the package; configuration counts for every package.
        asset.used_in_code = asset.package is not None and bool(asset.package.direct) \
            and any(credits(asset, loc) for loc in in_code.get((asset.system, asset.algorithm), ()))
        if dismissed(asset) or asset.kind is FindingKind.RUNTIME:  # runtime: confirmed there, not rated
            asset.hndl_exposed, asset.risk_score, asset.priority = False, 0.0, Priority.LOW
            asset.readiness_risk = 0.0
            asset.attacker_gain = ""
            continue
        system = systems[asset.system]
        shelf_life = confidentiality_years(system, profile)
        migration = profile.migration_years["vendor_managed" if system.vendor_managed else "default"]
        confidential = asset.usage in CONFIDENTIALITY
        vulnerable = asset.exposure is Exposure.VULNERABLE

        # Mosca's inequality: data recorded today is at risk if it must stay secret for longer
        # than the time left before a quantum computer, less the time needed to migrate.
        asset.hndl_exposed = vulnerable and confidential and shelf_life + migration > horizon
        # Signatures cannot be harvested, so normally only migration lead time drives their
        # urgency. Records kept as evidence are the exception: once the scheme can be forged,
        # a forged record dated in the past is indistinguishable from a genuine one.
        evidence = system.evidence_years if asset.usage is Usage.SIGNATURE else 0
        asset.evidence_exposed = vulnerable and evidence > 0 and evidence + migration > horizon
        lifetime = shelf_life if confidential else evidence
        urgency = min(1.0, (lifetime + migration) / horizon)
        if asset.publicly_broken:
            urgency = 1.0  # the time left is zero

        w = profile.weights
        base = 100 * exposure_weight(asset.exposure, profile) \
            * (w["base"] + w["criticality"] * system.criticality / 5 + w["urgency"] * urgency)
        asset.risk_score = round(min(100.0, base * prevalence(asset, shares.get(asset.id), profile)), 1)
        # Readiness must not move when another finding comes or goes (issue #123), so it counts no share.
        asset.readiness_risk = round(min(100.0, base * prevalence(asset, None, profile)), 1)
        capped = asset.kind is FindingKind.EXPOSURE and not asset.publicly_broken
        asset.priority = band(asset.risk_score, capped)
        if asset.package is not None and not asset.used_in_code and \
                _SEVERITY.index(asset.priority) < _SEVERITY.index(UNCONFIRMED_DEPENDENCY_CAP):
            asset.priority = UNCONFIRMED_DEPENDENCY_CAP
        if asset.non_production:
            asset.priority = NON_PRODUCTION_CAP
        asset.attacker_gain = attacker_gain(asset, shelf_life, evidence) if asset.risk_score > 0 else ""


def dismissed(asset: CryptoAsset) -> bool:
    """Only a person can clear a finding; an agent's false-positive verdict is advice."""
    return asset.review is Review.FALSE_POSITIVE and bool(asset.decided_by)


def accepted(asset: CryptoAsset) -> bool:
    """A person accepted the risk. The finding is real and keeps its score, and the report lists it apart,
    but it is not open work: it does not move readiness. Like dismissal, only a person can do this."""
    return asset.review is Review.ACCEPTED and bool(asset.decided_by)


def blocking(assets: list[CryptoAsset], threshold: Priority) -> list[CryptoAsset]:
    """The findings that fail a build gated at ``threshold`` (``--fail-on``): those carrying risk at or above it
    that no person has dismissed or accepted. Matches a ``qsentinel: describes-crypto`` marker covers never
    become findings (the pipeline moves them to coverage), so they cannot fail it either. An agent's
    false-positive verdict is advice, not a dismissal: such a finding still fails the build until a person rules."""
    return [a for a in assets if a.risk_score > 0 and not dismissed(a) and not accepted(a)
            and _SEVERITY.index(a.priority) <= _SEVERITY.index(threshold)]


# How readiness_score is computed, recorded in run.json as ``scoring_version``. Scores computed under different
# versions are not comparable, and history, diff and the dashboard say so. Runs recorded before this was kept
# have none and were version 1.
# 1: 100 minus the criticality-weighted average risk over every rated finding, inventory included.
# 2: the same average over risk-bearing uses of cryptography, one per system, algorithm and usage (issue #86), so
#    neither inventory nor the number of places a use is seen can move it.
# 3: worst first (half the worst use's risk, a quarter of the next, and so on), scaled down by the total risk of
#    every use, instead of an average (issue #123), and with no traffic share, so removing or lowering a risk never
#    lowers readiness and adding one never raises it.
SCORING_VERSION = 3
# What each version changed, said when history compares scores across it.
SCORING_CHANGES = {
    2: "findings with no quantum risk (resistant, post-quantum) are counted apart and no longer raise readiness, "
       "and each use of cryptography (system, algorithm, usage) counts once however many places it is seen",
    3: "readiness is 100 minus a worst-first sum of the uses' risks (half the worst, a quarter of the next, and so "
       "on), scaled by 2,000 / (2,000 + their total risk), instead of their average, so fixing or dismissing a "
       "finding can no longer lower it",
}
# The tail: readiness is scaled by READINESS_TAIL / (READINESS_TAIL + the total risk of every use), so every use
# counts a little and a total of 2,000 halves it. Chosen on the estates in docs/CALIBRATION.md, not calibrated.
READINESS_TAIL = 2000
# How readiness is computed, in one sentence, for the report and the dashboard.
READINESS_FORMULA = ("100 minus half the risk of the worst risk-bearing use of cryptography, a quarter of the next "
                     "worst, an eighth of the one after and so on, multiplied by 2,000 / (2,000 + the total risk of "
                     "all of them)")


def recorded_scoring_version(run: dict) -> int:
    """The scoring version a run.json was computed under; runs from before it was recorded were 1."""
    return int(run.get("scoring_version", 1))


def readiness_counted(assets: list[CryptoAsset]) -> list[CryptoAsset]:
    """The findings readiness is judged on: shipped, rated, and neither dismissed nor accepted by a person."""
    return [a for a in assets if not dismissed(a) and not accepted(a) and not a.non_production
            and a.kind is not FindingKind.RUNTIME]


def risk_bearing(asset: CryptoAsset, profile: Profile) -> bool:
    """Whether the active profile gives the finding's exposure any weight: resistant and post-quantum findings,
    and reduced-margin ones where CNSA 2.0 does not apply, are inventory, not risk."""
    return exposure_weight(asset.exposure, profile) > 0


def inventory_counts(assets: list[CryptoAsset], profile: Profile) -> dict[str, int]:
    """Exposure -> how many of the findings readiness is judged on carry no quantum risk under ``profile``.
    Reported beside readiness, which leaves them out."""
    counts: dict[str, int] = {}
    for a in readiness_counted(assets):
        if not risk_bearing(a, profile):
            counts[a.exposure.value] = counts.get(a.exposure.value, 0) + 1
    return dict(sorted(counts.items()))


def readiness_value(risks: list[float]) -> float:
    """Readiness before rounding, from the risks of the risk-bearing uses: 100 - (r1/2 + r2/4 + r3/8 + ...), worst
    first, times READINESS_TAIL / (READINESS_TAIL + r1 + r2 + ...). Both factors are at least 0 and neither rises
    when a risk is added or raised, so neither does their product (see readiness_score)."""
    worst_first = sorted(risks, reverse=True)
    head = 100 - sum(risk / 2 ** (rank + 1) for rank, risk in enumerate(worst_first))
    return head * READINESS_TAIL / (READINESS_TAIL + sum(worst_first))


def readiness_score(assets: list[CryptoAsset], manifest: Manifest, profile: Profile) -> int | None:
    """100 = nothing found carries quantum risk. Only as good as the coverage behind it.

    The worst uses dominate: 100 minus half the risk of the worst risk-bearing use of cryptography, a quarter of
    the next worst, an eighth of the one after, and so on. Every use then counts a little: that is multiplied by
    2,000 / (2,000 + the total risk of all the uses), so fixing one medium among thirty shows, and thirty mediums
    score well below one critical (issue #123; the estates are in docs/CALIBRATION.md).
    Unlike an average (scoring versions 1 and 2), it is monotonic: removing, resolving or lowering the risk of any
    finding never lowers readiness, and adding one never raises it. The worst-first sum equals a quarter of the
    worst risk, plus an eighth of the two worst together, plus a sixteenth of the three worst together, and so on,
    so it never falls when a risk goes or is lowered; the total never rises; both factors stay at least 0.
    Each finding counts at ``readiness_risk``, its risk with traffic weighted by volume alone: a traffic share
    depends on the other findings, so removing one would raise the others' risk.
    A use is a system, algorithm and usage (RSA for key exchange in payments), scored at its worst finding. So
    the number of places a use is seen (call sites, files, repositories, lockfiles) does not move readiness:
    seen once or 200 times, split into many findings or merged into one, it is one entry, and it stops counting
    only when its last finding goes. A system's criticality is already in each finding's risk score, so it is
    not weighted again here. Findings whose exposure the profile gives no weight (resistant, post-quantum,
    reduced margin without CNSA 2.0) are inventory, counted apart (issue #86). See docs/CALIBRATION.md.
    With findings but none risk-bearing, it is 100; with no findings at all, None (n/a): nothing was found to judge.
    Non-production findings are left out: a test fixture neither lowers nor raises readiness. So is
    what is decided at run time (a TLS context in code). So are accepted risks: they are listed apart and are
    not open work. Leaving one out raises readiness as fixing it would, so the report says how many accepted
    risks the score excludes.
    """
    counted = readiness_counted(assets)
    if not counted:
        return None
    uses: dict[tuple[str, str, Usage], float] = {}
    for a in counted:
        if risk_bearing(a, profile):
            key = (a.system, a.algorithm, a.usage)
            risk = a.risk_score if a.readiness_risk is None else a.readiness_risk
            uses[key] = max(uses.get(key, 0.0), risk)
    return round(readiness_value(list(uses.values())))
