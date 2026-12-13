"""Narrative agent: drafts the executive summary from computed facts only."""

from __future__ import annotations

import json

from . import LLM, AgentLog, cached_complete

SYSTEM = """You write the executive summary of a post-quantum readiness assessment for a board audience.
Use only the facts in the JSON you are given. Do not add numbers, systems, dates or claims
that are not in it. Three short paragraphs: where the organisation stands, what matters most,
what to do next. Plain prose, no headings or bullet points."""


def draft_summary(facts: dict, llm: LLM | None, log: AgentLog, kb_version: str = "") -> tuple[str, bool]:
    """Return (summary, ai_drafted)."""
    if llm is not None:
        prompt = json.dumps(facts)
        try:
            # The facts and the knowledge base that produced them are the whole input, so the summary is
            # reused only while both are unchanged.
            text = cached_complete(llm, log, "narrative", SYSTEM, prompt, kb_version,
                                   usable=lambda t: bool(t.strip())).strip()
        except Exception:
            text = ""
        if text:
            return text, True

    p = facts["by_priority"]
    accepted = facts.get("accepted_risks", 0)
    return (
        f"{facts['assets']} cryptographic assets were identified across {facts['systems']} system(s). "
        + (f"{accepted} of them are risks a named person accepted; they are listed in the report and left out of "
           "the figures that follow and of the readiness score. " if accepted else "")
        + f"{facts['vulnerable']} use public-key algorithms that a quantum computer would break. "
        + _at_risk_now(facts)
        + f"{p.get('critical', 0)} finding(s) are critical priority and {p.get('high', 0)} high. "
        f"{facts['needs_review']} finding(s) need manual review and {facts['coverage_gaps']} target(s) "
        f"could not be scanned; see coverage before relying on the readiness score."
        + (f" {n} TLS setup(s) found in code are listed to confirm at run time; they are not scored."
           if (n := facts.get("tls_set_up_in_code_to_confirm")) else "")
    ), False


def _at_risk_now(facts: dict) -> str:
    """The figures the At risk now column shows, each said only when it is true, then those of the other tables
    (dependencies, suppliers, defects), so every finding at risk is counted once."""
    hndl, evidence = facts["hndl_exposed"], facts.get("evidence_exposed", 0)
    if hndl:
        text = (f"In the systems' own code, {hndl} of those {'protects' if hndl == 1 else 'protect'} data that must "
                "stay confidential beyond the planning horizon, so traffic recorded today is already at risk. ")
    else:
        text = ("No finding in the systems' own code protects data that must stay confidential beyond the planning "
                "horizon. ")
    if evidence:
        text += (f"{evidence} {'finding signs' if evidence == 1 else 'findings sign'} records that must stay "
                 "verifiable as evidence beyond the planning horizon, so a forged record could pass as genuine once "
                 "the algorithm is broken. ")
    for group, where in (("dependency", "from dependencies (libraries, runtimes and images) {be} at risk where the "
                                        "code uses them"),
                         ("supplier", "owned by suppliers {be} at risk too, and the supplier owns the fix"),
                         ("defect", "among the defects {be} at risk too")):
        h, e = facts.get(f"{group}_hndl_exposed", 0), facts.get(f"{group}_evidence_exposed", 0)
        if h or e:
            parts = [f"{h} for long-lived confidential data"] if h else []
            parts += [f"{e} for records kept as evidence"] if e else []
            more = f"{h + e} more {'finding' if h + e == 1 else 'findings'}"
            text += f"{more} {where.format(be='is' if h + e == 1 else 'are')} ({' and '.join(parts)}). "
    return text
