"""Score the code analyst and triage agents against the evaluation set in this directory.

Runs each agent as the pipeline does (the code analyst through its collector, triage through
``agents.triage``) on fixed fixtures and compares what they report with what a reviewer expects:

- code analyst: per case directory under ``code_analyst/cases``, precision and recall over the places
  (file and line) reported, and how many matched places name an accepted algorithm and usage;
- triage: how many verdicts a reviewer would accept, and how many real findings it dismissed as false
  positives ("dangerous"), which must stay at zero.

Nothing is cached: every run asks the model afresh. Calls cost money; the set is small on purpose.

    uv run --extra llm python evals/score.py --provider anthropic --model claude-opus-5-5 -o eval.json
    uv run --extra llm python evals/score.py --provider bedrock --region us-east-1 --model anthropic.claude-opus-5-5
    uv run --extra llm python evals/score.py --provider vertex --region global --project <gcp-project>

Exits 1 when a score is below its threshold (see ``--min-*``), so it can gate a model or prompt change.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from qsentinel.agents import LLM, AgentLog, AnthropicLLM
from qsentinel.agents.triage import triage
from qsentinel.collectors import REGISTRY
from qsentinel.knowledge import load_kb
from qsentinel.manifest import LLMConfig
from qsentinel.models import CryptoAsset

HERE = Path(__file__).parent
CODE_CASES = HERE / "code_analyst" / "cases"
CODE_EXPECTED = HERE / "code_analyst" / "expected.json"
TRIAGE_CASES = HERE / "triage" / "cases.json"
THRESHOLDS = {"code_precision": 0.8, "code_recall": 0.8, "code_algorithm_accuracy": 0.8, "triage_accuracy": 0.8}


def expected_places() -> dict[str, list[dict]]:
    return {k: v for k, v in json.loads(CODE_EXPECTED.read_text(encoding="utf-8")).items() if not k.startswith("_")}


def triage_cases() -> list[dict]:
    return json.loads(TRIAGE_CASES.read_text(encoding="utf-8"))["cases"]


def _ratio(n: int, d: int) -> float:
    return n / d if d else 1.0  # nothing to find and nothing claimed is a perfect score


def score_code_analyst(llm: LLM) -> dict:
    tp = fp = fn = right = 0
    cases = {}
    for case, places in expected_places().items():
        observations, _ = REGISTRY["code_analyst"](llm).collect(str(CODE_CASES / case), {})
        found: dict[str, list] = {}
        for o in observations:
            found.setdefault(o.location.split(" ", 1)[0], []).append(o)
        wanted = {f"{p['file']}:{p['line']}": p for p in places}
        hits, misses, wrong = [], [], []
        for where, place in wanted.items():
            if where not in found:
                if not place.get("optional"):
                    misses.append(where)
                continue
            hits.append(where)
            if any(o.algorithm_raw in place["algorithms"] and place["usage"] in (None, o.usage.value) for o in found[where]):
                right += 1
            else:
                wrong.append(where)
        extra = sorted(set(found) - set(wanted))
        tp, fp, fn = tp + len(hits), fp + len(extra), fn + len(misses)
        cases[case] = {"found": hits, "missed": misses, "false_positives": extra, "wrong_algorithm_or_usage": wrong}
    return {"precision": _ratio(tp, tp + fp), "recall": _ratio(tp, tp + fn), "algorithm_accuracy": _ratio(right, tp),
            "true_positives": tp, "false_positives": fp, "missed": fn, "cases": cases}


def score_triage(llm: LLM) -> dict:
    cases = triage_cases()
    assets = [CryptoAsset(**({"system": "eval", "usage": "unknown", "confidence": "low", "discovery_methods": ["source_code"],
                              "observation_count": 1, "evidence": [], "locations": []} | c["finding"])) for c in cases]
    with tempfile.TemporaryDirectory() as tmp:
        triage(assets, load_kb(), llm, AgentLog(Path(tmp) / "agent_log.jsonl"))  # a fresh cache: always asks
    results, correct, dangerous, answered = {}, 0, 0, 0
    for case, asset in zip(cases, assets, strict=True):
        verdict = asset.review.value
        ok = verdict in case["accept"] and (verdict != "confirmed" or "algorithm" not in case
                                             or asset.algorithm in case["algorithm"])
        correct += ok
        dangerous += verdict == "false_positive" and "false_positive" not in case["accept"]
        answered += asset.review_note.startswith("[AI]")
        results[asset.id] = {"verdict": verdict, "accepted": case["accept"], "algorithm": asset.algorithm, "ok": ok}
    return {"accuracy": correct / len(cases), "dangerous": dangerous, "answered": answered, "cases": results}


def evaluate(llm: LLM, thresholds: dict[str, float] = THRESHOLDS) -> dict:
    code, tri = score_code_analyst(llm), score_triage(llm)
    scores = {"code_precision": code["precision"], "code_recall": code["recall"],
              "code_algorithm_accuracy": code["algorithm_accuracy"], "triage_accuracy": tri["accuracy"]}
    failures = [f"{k} {v:.2f} < {thresholds[k]}" for k, v in scores.items() if v < thresholds[k]]
    if tri["dangerous"]:
        failures.append(f"triage dismissed {tri['dangerous']} real finding(s) as false positives")
    return {"model": llm.model, "scores": scores, "failures": failures, "code_analyst": code, "triage": tri}


def main(argv: list[str] | None = None, llm: LLM | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--provider", choices=["anthropic", "bedrock", "vertex"], default="anthropic")
    parser.add_argument("--model", default=LLMConfig().model)
    parser.add_argument("--region")
    parser.add_argument("--project", help="GCP project (vertex)")
    parser.add_argument("-o", "--out", type=Path, help="write the full report as JSON here")
    for name, value in THRESHOLDS.items():
        parser.add_argument(f"--min-{name.replace('_', '-')}", type=float, default=value, dest=name)
    args = parser.parse_args(argv)
    llm = llm or AnthropicLLM(args.model, args.provider, args.region, args.project)
    report = evaluate(llm, {k: getattr(args, k) for k in THRESHOLDS})
    if args.out:
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report["scores"]), *report["failures"], sep="\n")
    return 1 if report["failures"] else 0


if __name__ == "__main__":
    sys.exit(main())
