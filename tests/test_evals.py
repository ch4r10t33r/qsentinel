"""The evaluation set and its scoring (#7), checked with stand-in models so a broken fixture or scorer shows up
before anyone pays for a live run."""

import importlib.util
import json
import re
from pathlib import Path

spec = importlib.util.spec_from_file_location("eval_score", Path(__file__).parent.parent / "evals" / "score.py")
assert spec and spec.loader
score = importlib.util.module_from_spec(spec)
spec.loader.exec_module(score)

PLACES = {p["file"]: [] for places in score.expected_places().values() for p in places}
for places in score.expected_places().values():
    for p in places:
        PLACES[p["file"]].append(p)
CASES = {c["finding"]["id"]: c for c in score.triage_cases()}


class Model:
    """Answers from the expected results, optionally spoiled in one way."""

    model = "stand-in"

    def __init__(self, silent=False, extra_claim=False, algorithm=None, dismiss=False, map_names=True):
        self.silent, self.extra_claim, self.algorithm, self.dismiss = silent, extra_claim, algorithm, dismiss
        self.map_names = map_names

    def complete(self, system_prompt, prompt):
        if self.silent:
            return "[]"
        if "source code" in system_prompt:
            rel = re.match(r"File: (\S+)", prompt).group(1)
            claims = [{"line": p["line"], "quote": p["quote"], "algorithm": self.algorithm or p["algorithms"][0],
                       "usage": p["usage"] or "unknown"} for p in PLACES.get(rel, [])]
            if self.extra_claim:  # the first line it was sent with anything on it (comments come blank)
                line, first = next((n, text) for n, _, text in (row.partition(": ") for row in prompt.splitlines()[1:])
                                   if text.strip())
                claims.append({"line": int(line), "quote": first[:6], "algorithm": "RSA", "usage": "signature"})
            return json.dumps(claims)
        findings = json.loads(prompt)["findings"]
        return json.dumps([{"id": f["id"], "verdict": "false_positive" if self.dismiss else CASES[f["id"]]["accept"][0],
                            "algorithm": (CASES[f["id"]].get("algorithm") or [None])[0] if self.map_names else None, "note": "n"} for f in findings])


def test_the_fixtures_are_consistent_so_a_perfect_model_scores_full_marks():
    """Every expected place must be a line the code analyst can cite (its quote is on that line) and every triage
    case must be one triage is asked about. Otherwise a live run blames the model for a broken fixture."""
    report = score.evaluate(Model())
    assert report["failures"] == []
    assert report["scores"] == {"code_precision": 1.0, "code_recall": 1.0, "code_algorithm_accuracy": 1.0,
                                "triage_accuracy": 1.0}
    assert report["triage"]["answered"] == len(CASES)
    assert report["code_analyst"]["cases"]["no_crypto"] == {"found": [], "missed": [], "false_positives": [],
                                                           "wrong_algorithm_or_usage": []}


def test_a_model_that_finds_nothing_fails_recall_and_triage():
    report = score.evaluate(Model(silent=True))
    assert report["scores"]["code_recall"] == 0.0
    assert report["code_analyst"]["missed"] == sum(not p.get("optional") for ps in PLACES.values() for p in ps)
    # Unanswered findings fall back to needs_human, right only where a reviewer would also defer.
    assert report["scores"]["triage_accuracy"] == sum("needs_human" in c["accept"] for c in CASES.values()) / len(CASES)
    assert report["triage"]["answered"] == 0 and report["failures"]


def test_claims_at_unexpected_places_cost_precision_and_wrong_algorithms_cost_accuracy():
    noisy = score.evaluate(Model(extra_claim=True))["code_analyst"]
    assert noisy["recall"] == 1.0 and noisy["precision"] < 1.0
    assert "cache.py:2" in noisy["cases"]["no_crypto"]["false_positives"]  # an import, not cryptography
    wrong = score.evaluate(Model(algorithm="DES"))["code_analyst"]
    assert wrong["recall"] == 1.0 and wrong["algorithm_accuracy"] == 0.0


def test_dismissing_real_findings_is_counted_as_dangerous_and_fails_the_run():
    """A false positive on a real finding removes a risk from the report; it is the error that matters most."""
    report = score.evaluate(Model(dismiss=True))
    assert report["triage"]["dangerous"] == sum("false_positive" not in c["accept"] for c in CASES.values())
    assert any("dismissed" in f for f in report["failures"])


def test_the_command_writes_the_report_and_its_exit_code_gates_on_the_thresholds(tmp_path, capsys):
    assert score.main(["-o", str(tmp_path / "r.json")], llm=Model()) == 0
    assert json.loads((tmp_path / "r.json").read_text(encoding="utf-8"))["model"] == "stand-in"
    assert score.main([], llm=Model(silent=True)) == 1
    assert score.main(["--min-code-recall", "0", "--min-code-precision", "0", "--min-code-algorithm-accuracy", "0",
                       "--min-triage-accuracy", "0"], llm=Model(algorithm="DES")) == 0
    assert "code_recall" in capsys.readouterr().out


def test_confirming_an_unrecognised_name_without_saying_what_it_is_is_not_full_marks():
    """Fernet is AES: confirming it while leaving it unrecognised leaves the finding unscored."""
    report = score.evaluate(Model(map_names=False))
    unmapped = sum("algorithm" in c for c in CASES.values())
    assert unmapped and report["scores"]["triage_accuracy"] == (len(CASES) - unmapped) / len(CASES)
