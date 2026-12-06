"""The agents against a live Claude model on each provider (#7). Opt-in: every test here is skipped, with the
reason, unless that provider's credentials are configured. Each run costs model calls.

    Anthropic API  ANTHROPIC_API_KEY, or QSENTINEL_LIVE_ANTHROPIC=1 after `ant auth login`
                   (model: QSENTINEL_LIVE_MODEL, default the manifest default)
    Bedrock        QSENTINEL_LIVE_BEDROCK_REGION, with AWS credentials in the environment
                   (model: QSENTINEL_LIVE_BEDROCK_MODEL, default anthropic.<manifest default>)
    Vertex AI      QSENTINEL_LIVE_VERTEX_PROJECT, QSENTINEL_LIVE_VERTEX_REGION (default global), with
                   application-default credentials (model: QSENTINEL_LIVE_VERTEX_MODEL)

    uv run --extra llm pytest -rs tests/test_live_agents.py

The code analyst and triage are also scored against the evaluation set (evals/score.py); the report is
written to QSENTINEL_LIVE_REPORT_DIR when set.
"""

import importlib.util
import json
import os
import re
from pathlib import Path

import pytest

from qsentinel.agents import AgentLog, AnthropicLLM, parse_json_list
from qsentinel.agents.intel_analyst import propose_updates
from qsentinel.agents.narrative import draft_summary
from qsentinel.agents.planner import propose_targets
from qsentinel.knowledge import load_kb
from qsentinel.manifest import LLMConfig, Manifest
from qsentinel.models import IntelItem

DEFAULT_MODEL = LLMConfig().model
env = os.environ.get

PROVIDERS = [
    pytest.param("anthropic", marks=pytest.mark.skipif(
        not (env("ANTHROPIC_API_KEY") or env("QSENTINEL_LIVE_ANTHROPIC")),
        reason="live Anthropic API not configured: set ANTHROPIC_API_KEY, or QSENTINEL_LIVE_ANTHROPIC=1 after `ant auth login`")),
    pytest.param("bedrock", marks=pytest.mark.skipif(
        not env("QSENTINEL_LIVE_BEDROCK_REGION"),
        reason="live Bedrock not configured: set QSENTINEL_LIVE_BEDROCK_REGION, with AWS credentials in the environment")),
    pytest.param("vertex", marks=pytest.mark.skipif(
        not env("QSENTINEL_LIVE_VERTEX_PROJECT"),
        reason="live Vertex AI not configured: set QSENTINEL_LIVE_VERTEX_PROJECT, with application-default credentials")),
]


def make_llm(provider: str) -> AnthropicLLM:
    pytest.importorskip("anthropic", reason="the anthropic SDK is not installed: run with `uv run --extra llm`")
    if provider == "bedrock":
        return AnthropicLLM(env("QSENTINEL_LIVE_BEDROCK_MODEL", f"anthropic.{DEFAULT_MODEL}"), "bedrock",
                            region=env("QSENTINEL_LIVE_BEDROCK_REGION"))
    if provider == "vertex":
        return AnthropicLLM(env("QSENTINEL_LIVE_VERTEX_MODEL", DEFAULT_MODEL), "vertex",
                            region=env("QSENTINEL_LIVE_VERTEX_REGION", "global"), project_id=env("QSENTINEL_LIVE_VERTEX_PROJECT"))
    return AnthropicLLM(env("QSENTINEL_LIVE_MODEL", DEFAULT_MODEL))


@pytest.fixture(params=PROVIDERS)
def llm(request):
    return make_llm(request.param)


def last_reply(log: AgentLog) -> str:
    return json.loads(log.path.read_text(encoding="utf-8").splitlines()[-1])["output"]


def answered_in_format(reply: str) -> bool:
    """The reply is the JSON list the agent asked for: an agent that cannot parse its model degrades silently."""
    return reply.strip() == "[]" or bool(parse_json_list(reply))


def test_code_analyst_and_triage_meet_the_evaluation_thresholds(llm, tmp_path):
    spec = importlib.util.spec_from_file_location("eval_score", Path(__file__).parent.parent / "evals" / "score.py")
    assert spec and spec.loader
    score = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(score)
    report = score.evaluate(llm)
    out = Path(env("QSENTINEL_LIVE_REPORT_DIR") or tmp_path)
    name = re.sub(r"[^\w.-]", "_", llm.model)  # a Bedrock ARN has slashes and colons
    (out / f"eval-{name}.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    assert report["failures"] == [], json.dumps(report["scores"])


def test_narrative_states_only_numbers_it_was_given(llm, tmp_path):
    """The summary goes to a board: a number the facts do not contain is a fabrication."""
    facts = {"client": "Example Bank", "systems": 3, "assets": 41, "vulnerable": 17, "hndl_exposed": 6,
             "by_priority": {"critical": 2, "high": 5}, "needs_review": 4, "coverage_gaps": 1, "readiness_score": 38}
    summary, ai_drafted = draft_summary(facts, llm, AgentLog(tmp_path / "log.jsonl"))
    assert ai_drafted and summary
    given = set(re.findall(r"\d+", json.dumps(facts)))
    assert set(re.findall(r"\d+", summary)) <= given | {"2035", "2030"}  # milestone years are common knowledge


def test_planner_proposes_only_what_the_documents_name(llm, tmp_path):
    manifest = Manifest(client_id="example", authorized_by="tester", scope={"hosts": ["pay-gw.internal"]},
                        systems=[{"name": "payments", "targets": []}])
    docs = {"architecture.md": "Card payments terminate TLS on pay-gw.internal:443 before the ledger service."}
    log = AgentLog(tmp_path / "log.jsonl")
    found = propose_targets(manifest, docs, llm, log)
    assert answered_in_format(last_reply(log))
    assert all(p["target"].rsplit(":", 1)[0] in docs["architecture.md"] for p in found)
    assert any(p["target"] == "pay-gw.internal:443" for p in found)


def test_intel_analyst_cites_only_the_items_it_was_given(llm, tmp_path):
    item = IntelItem(source="NIST", title="NIST publishes FIPS 207 (HQC) as a final standard",
                     url="https://example.org/fips-207", summary="HQC is standardised as a second key encapsulation mechanism.")
    log = AgentLog(tmp_path / "log.jsonl")
    found = propose_updates([item], load_kb(), llm, log)
    assert answered_in_format(last_reply(log))
    assert found and all(p["item_url"] == item.url for p in found)
