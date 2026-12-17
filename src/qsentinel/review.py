"""The human-in-the-loop gates: approve proposed targets, rule on findings, sign off the report."""

from __future__ import annotations

import base64
import hashlib
import json
import zlib
from pathlib import Path

from . import reviewers
from .decisions import Decision, DecisionStore, files
from .engine.scoring import SCORING_VERSION, recorded_scoring_version
from .knowledge import load_coverage_areas, load_rubric
from .models import CryptoAsset, FindingKind
from .reviewers import Signer

DRAFT, ISSUED = "> **DRAFT**", "> **ISSUED**"
# Opens the block `signoff` appends to an issued report: the signed sign-off line, the signer's public key and the
# registry's root, so the report carries what is needed to check its signature.
SIGNATURE = "\n## Sign-off signature\n"


def report_body(text: str) -> str:
    """What a sign-off covers: the report without its status line and without the signature block."""
    _, _, body = text.partition("\n")
    return body.split(SIGNATURE, 1)[0]


def report_digest(text: str) -> str:
    return hashlib.sha256(report_body(text).encode()).hexdigest()


def load_proposals(out: Path) -> list[dict]:
    path = Path(out) / "proposals.json"
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def approved_proposals(out: Path) -> list[dict]:
    """Proposed targets a person approved. Scope is checked again when they are collected."""
    decisions = DecisionStore(out).latest("target")
    return [p for p in load_proposals(out) if (d := decisions.get(p["id"])) and d.approved]


def pending(out: Path) -> tuple[list[dict], list[dict]]:
    """(proposed targets, findings) still waiting for a person."""
    decided = DecisionStore(out).latest("target")
    targets = [p for p in load_proposals(out) if p["id"] not in decided]
    inventory = Path(out) / "inventory.json"
    findings = [a for a in json.loads(inventory.read_text(encoding="utf-8")) if a.get("awaiting_review")] if inventory.exists() else []
    return targets, findings


def decide(out: Path, subject_id: str, approved: bool, by: str, reason: str = "",
           signer: Signer | None = None) -> Decision:
    proposal = next((p for p in load_proposals(out) if p["id"] == subject_id), None)
    if proposal:
        if approved and not proposal["in_scope"]:
            raise ValueError(
                f"{proposal['target']} is outside the authorised scope. Scope is contractual: "
                "get the client's agreement and add it to the manifest before approving."
            )
        return DecisionStore(out).add("target", subject_id, approved, by, reason, signer=signer)
    inventory = Path(out) / "inventory.json"
    found = [a for a in json.loads(inventory.read_text(encoding="utf-8")) if a["id"] == subject_id] if inventory.exists() else []
    if found:
        # A rejection covers the files the finding is seen in now, like an acceptance: if it is later seen
        # anywhere else, the rejection lapses and the finding waits for a new ruling.
        finding = CryptoAsset(**found[0])
        return DecisionStore(out).add("finding", subject_id, approved, by, reason,
                                      files=files(finding) if not approved else None, signer=signer)
    raise ValueError(f"no proposed target or finding with id {subject_id}")


def accept(out: Path, finding_id: str, by: str, reason: str, signer: Signer | None = None) -> Decision:
    """Record that a person accepts a real finding's risk. It stays listed in the report and the CBOM, apart from
    open work. Only a finding can be accepted: a target is in scope or it is not.

    The acceptance covers the files the finding is seen in now, as the last assessment recorded them. If it is
    later seen anywhere else, the acceptance lapses and the finding waits for a new ruling.
    """
    by = signer.reviewer.name if signer else by
    if not by.strip():
        raise ValueError("accepting a risk needs the name of the person accepting it")
    if not reason.strip():
        raise ValueError("accepting a risk needs a reason: say why it is acceptable")
    inventory = Path(out) / "inventory.json"
    found = [a for a in json.loads(inventory.read_text(encoding="utf-8")) if a["id"] == finding_id] if inventory.exists() else []
    if not found:
        raise ValueError(f"no finding with id {finding_id}; only a finding can be accepted")
    finding = CryptoAsset(**found[0])
    if finding.kind is FindingKind.RUNTIME:
        raise ValueError(f"{finding_id} records where TLS is set up, not a risk with a score to accept; "
                         "confirm it with approve")
    return DecisionStore(out).add("finding", finding_id, True, by, reason, verdict="accept",
                                  files=files(finding), signer=signer)


def unrated(out: Path) -> list[str]:
    """Reviewer-rated rubric dimensions nobody has rated yet."""
    rated = DecisionStore(out).latest("rubric")
    return [d.id for d in load_rubric().dimensions if d.scored_by == "reviewer" and d.id not in rated]


def rate(out: Path, dimension_id: str, level: int, by: str, reason: str, signer: Signer | None = None) -> Decision:
    """Record a reviewer's level for a rubric dimension that the scan cannot score."""
    rateable = {d.id: d for d in load_rubric().dimensions if d.scored_by == "reviewer"}
    if dimension_id not in rateable:
        raise ValueError(
            f"{dimension_id} is not a reviewer-rated dimension (those are: {', '.join(rateable)}). "
            "The others are computed from the evidence and cannot be set by hand."
        )
    if not 0 <= level < len(rateable[dimension_id].levels):
        raise ValueError(f"level must be 0 to {len(rateable[dimension_id].levels) - 1}")
    if not reason.strip():
        raise ValueError("a rating needs a reason: say what evidence supports it")
    return DecisionStore(out).add("rubric", dimension_id, True, by, reason, level, signer=signer)


def uncovered(out: Path) -> list[str]:
    """Coverage areas the last assessment found neither examined nor ruled out."""
    run = Path(out) / "run.json"
    if not run.exists():
        return []
    return [a["id"] for a in json.loads(run.read_text(encoding="utf-8")).get("areas", []) if a["status"] == "not_covered"]


def cover(out: Path, area_id: str, by: str, reason: str, signer: Signer | None = None) -> Decision:
    """Record that a person examined an area no collector reaches, e.g. code signing by interview.

    For an area split by exposure, `tls.internal` records one hop and `tls` records every hop.
    """
    areas = {i for a in load_coverage_areas() for i in {a.id, *a.ids}}
    if area_id not in areas:
        raise ValueError(f"unknown area {area_id} (known: {', '.join(sorted(areas))})")
    if not reason.strip():
        raise ValueError("a manual review needs a reason: say what was examined and how")
    return DecisionStore(out).add("area", area_id, True, by, reason, signer=signer)


def signoff(out: Path, by: str, signer: Signer | None = None) -> None:
    """Issue the report. Refused while any finding awaits review or any reviewer-rated activity is unrated.

    Both are read from the last assessment, so a ruling or rating recorded since needs `assess` re-run:
    the issued report must be the one that shows it.
    """
    out = Path(out)
    if signer is not None:
        signer.require("report")  # who may sign off is settled before whether the report is ready
    with reviewers.locked(out):  # the sign-off line read back below is the one just written
        _signoff(out, by, signer)


def _signoff(out: Path, by: str, signer: Signer | None) -> None:
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    if waiting := run["pending_reviews"]:
        raise ValueError(f"{waiting} finding(s) still await review; resolve them and re-run assess first")
    unscored = [f"{r['id']} ({r['name']})" for r in run["rubric"] if r["scored_by"] == "reviewer" and r["level"] is None]
    if unscored:
        raise ValueError(f"rubric activities not rated: {', '.join(unscored)}. Rate each with `qsentinel rate` "
                         "and re-run assess first")
    _check_run(out, run)
    report = out / "report.md"
    text = report.read_text(encoding="utf-8")
    body = report_body(text)
    if run.get("report_sha256") != report_digest(text):
        raise ValueError(f"{report} is not the report the last assessment wrote (it was changed since, or the "
                         "assessment recorded no digest of it); re-run assess and sign off the report it writes")
    if (version := recorded_scoring_version(run)) != SCORING_VERSION:
        # Re-rendering would compute readiness the current way and differ for that reason alone; say so.
        raise ValueError(f"{out / 'run.json'} was scored under readiness scoring version {version}, and this "
                         f"qsentinel scores under version {SCORING_VERSION} (see docs/CALIBRATION.md): re-run "
                         "`assess` with this qsentinel and sign off the report it writes")
    from .pipeline import rerender  # the pipeline imports this module
    from .report.markdown import DETAILS, details_digest
    details = out / DETAILS
    if (digest := details_digest(text)) is not None and (
            not details.exists() or hashlib.sha256(details.read_bytes()).hexdigest() != digest):
        raise ValueError(f"{details} is not the details file the last assessment wrote (it is missing or was changed "
                         "since): re-run assess and sign off the report it writes")
    if rerender(out) != text:
        raise ValueError(f"{report} is not the report the engagement's inputs produce: re-rendered from the manifest, "
                         "observations, decision log and intel pack as they are now, it differs (they or the report "
                         "changed since the last assessment, or a model answer it used is no longer in agent_cache/); "
                         "re-run assess and sign off the report it writes")
    registry = reviewers.load(out)
    anchor = None
    if signer:  # the signed line names the log it follows, so a report cannot carry another, or hide a line of it
        before = reviewers.read_log(out / reviewers.ENGAGEMENT_LOG)
        anchor = (reviewers.read_anchor(out) or {}) | {
            "events": reviewers.events(before), "line_hashes": reviewers.line_hashes([_sha(x) for x in before])}
    decision = DecisionStore(out).add("report", hashlib.sha256(body.encode()).hexdigest(), True, by, signer=signer,
                                      anchor=anchor)
    if registry is None or decision.reviewer is None:
        report.write_text(f"{ISSUED} Signed off by {decision.by} on {decision.at[:10]}.\n{body}", encoding="utf-8")
        return
    lines = reviewers.read_log(out / reviewers.ENGAGEMENT_LOG)
    full = reviewers.embeds_full_log(out)
    # As read and hashed, whatever line endings the OS wrote.
    log = "".join(f"{x}\n" for x in embedded(lines, full)).encode("utf-8")
    signer_key = registry.get(decision.reviewer).public_key  # type: ignore[union-attr]  # enrolled: it just signed
    head = log_head(lines, full)
    block = {"line": json.loads(lines[-1]), "public_key": signer_key, "fingerprint": reviewers.fingerprint(signer_key),
             "root": registry.root, "engagement": registry.engagement, "head": head,
             "log_form": "full" if full else "redacted", "log": base64.b64encode(zlib.compress(log, 9)).decode("ascii")}
    if full:
        carried = ("the whole decision log up to it (`log`, compressed, `log_form` full): every ruling and its reason, "
                   "for whoever this report reaches")
        shown = f"SHA-256 of its lines `{head['log_sha256']}`"
    else:
        carried = ("the decision log up to it, redacted (`log`, compressed, `log_form` redacted): the enrolments, "
                   "revocations and this sign-off line in full, and every other line by its SHA-256 only, so that no "
                   "ruling or reason is disclosed")
        shown = f"SHA-256 of its last line `{head['last_line_sha256']}`"
    who = f"{decision.by} (reviewer {decision.reviewer}, signed under root {registry.root})"
    report.write_text(f"{ISSUED} Signed off by {who} on {decision.at[:10]}.\n{body}{SIGNATURE}\n"
                      "The sign-off line as recorded in the engagement's `decisions.jsonl`, with the signer's public key, "
                      f"the registry's root of trust and {carried}. With them `qsentinel verify-report report.md --root "
                      "<fingerprint>` can check, from this report alone, that the signer was enrolled with `signoff` "
                      "under that root and not revoked. It signs the SHA-256 of this report above this section (less the "
                      "first line), as `subject_id`.\n\n"
                      f"Decision log head at sign-off: {head['log_lines']} lines, {shown}. The log in any later issued "
                      "report must start with these lines (`verify-report --previous`).\n\n"
                      f"```json\n{json.dumps(block, indent=2)}\n```\n", encoding="utf-8")


REDACTED = "sha256:"  # a line an issued report gives by its hash only. A log line is a JSON object: never this


def embedded(lines: list[str], full: bool) -> list[str]:
    """The decision log as an issued report carries it: whole, or with every line but its enrolments, revocations
    and last line (the sign-off) given by its hash, which is all verify-report needs to replay who could sign."""
    if full:
        return lines
    keep = {*reviewers.events(lines), len(lines)}
    return [line if n in keep else f"{REDACTED}{_sha(line)}" for n, line in enumerate(lines, 1)]


def log_head(lines: list[str], full: bool) -> dict:
    """The head an issued report shows: with the whole log, its length and hash as anchors record them; redacted,
    its length and its last line's hash, which, each line naming the hash of the one above it, stands for them all."""
    return reviewers.head(lines) if full else {"log_lines": len(lines), "last_line_sha256": _sha(lines[-1])}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def _check_run(out: Path, run: dict) -> None:
    """The last assessment's record must be of these inputs and of this engagement's registry."""
    inputs = {"manifest_sha256": (out / "manifest.yaml", lambda p: p.read_bytes()),  # as assess hashed each
              "observations_sha256": (out / "observations.jsonl", lambda p: p.read_text(encoding="utf-8").encode())}
    for key, (path, read) in inputs.items():
        if path.exists() and run.get(key) != hashlib.sha256(read(path)).hexdigest():
            raise ValueError(f"{path.name} has changed since the last assessment; re-run assess first")
    registry = reviewers.load(out)
    recorded = run.get("reviewers_root")
    actual = {"engagement": registry.engagement, "fingerprint": registry.root} if registry else None
    if recorded != actual:
        raise ValueError(f"run.json records reviewer root {recorded}, but the decision log's is {actual}; re-run assess")
