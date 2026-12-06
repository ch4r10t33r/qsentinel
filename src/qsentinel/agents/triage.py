"""Triage agent: resolves findings the deterministic engine could not settle.

Guardrails: it can attach a review verdict and map an unrecognised name onto an algorithm
that already exists in the knowledge base. It can never set an exposure itself, change a
score, or remove a finding. A "false positive" verdict is a flag for a human to confirm.
"""

from __future__ import annotations

import json

from ..engine.inventory import classify
from ..knowledge import KnowledgeBase
from ..models import Confidence, CryptoAsset, Exposure, FindingKind, Review
from . import LLM, AgentLog, cached_complete, parse_json_list

SYSTEM = """You triage findings from a cryptographic discovery scan.
For each finding decide whether it is a real use of cryptography in the system.
Reply with only a JSON list, one object per finding:
{"id": "...", "verdict": "confirmed" | "false_positive" | "needs_human",
 "algorithm": "<a name from allowed_algorithms, or null>", "note": "<one sentence>"}
Set "algorithm" only when the finding's algorithm is unrecognised and you are sure which
allowed algorithm it denotes. If the evidence is insufficient, answer "needs_human"."""


def triage(assets: list[CryptoAsset], kb: KnowledgeBase, llm: LLM | None, log: AgentLog) -> None:
    # A TLS context in code is confirmed at run time, by a scan or an SBOM, not by reading the code again.
    queue = [a for a in assets if a.kind is not FindingKind.RUNTIME
             and (a.exposure is Exposure.UNKNOWN or a.confidence is Confidence.LOW)]
    if not queue:
        return

    verdicts: dict[str, dict] = {}
    fallback_note = "No LLM configured; manual triage required."
    if llm is not None:
        prompt = json.dumps({
            "allowed_algorithms": [a.name for a in kb.algorithms],
            "findings": [
                a.model_dump(mode="json", include={
                    "id", "system", "algorithm", "usage", "protocol", "confidence",
                    "discovery_methods", "locations", "evidence",
                })
                for a in queue
            ],
        })
        try:
            raw = cached_complete(llm, log, "triage", SYSTEM, prompt, kb.version, lambda r: bool(parse_json_list(r)),
                                  refs=[a.id for a in queue])
        except Exception as exc:  # an LLM outage must not sink the assessment
            fallback_note = f"LLM triage failed ({exc}); manual triage required."
        else:
            verdicts = {v["id"]: v for v in parse_json_list(raw) if isinstance(v.get("id"), str)}
            fallback_note = "LLM gave no usable verdict; manual triage required."

    # Accepting a risk is a person's call, like dismissing a finding; an agent may not even propose it.
    allowed = {r.value for r in Review} - {Review.NONE.value, Review.ACCEPTED.value}
    for asset in queue:
        verdict = verdicts.get(asset.id)
        if not verdict or verdict.get("verdict") not in allowed:
            asset.review, asset.review_note = Review.NEEDS_HUMAN, fallback_note
            continue
        asset.review = Review(verdict["verdict"])
        asset.review_note = f"[AI] {verdict.get('note', '')}".strip()
        algo = kb.lookup(verdict.get("algorithm") or "")
        # Only an unrecognised name is mapped: a name the knowledge base knows keeps its classification.
        if algo and asset.exposure is Exposure.UNKNOWN and kb.lookup(asset.algorithm) is None:
            classify(asset, algo, kb)  # exposure still comes from the knowledge base, not the model
