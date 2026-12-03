"""These tests pin the properties a client relies on, not incidental output."""

import json
from datetime import date
from pathlib import Path

import pytest
import yaml

from qsentinel import pipeline
from qsentinel.agents import AgentLog
from qsentinel.agents.intel_analyst import propose_updates
from qsentinel.intel import parse_feed
from qsentinel.knowledge import load_kb
from qsentinel.models import IntelItem

REPO = Path(__file__).parent.parent / "examples" / "sample_repo"
TODAY = date(2026, 12, 3)


class FakeLLM:
    model = "fake"

    def __init__(self, reply):
        self.reply = reply

    def complete(self, system, prompt):
        return self.reply(json.loads(prompt)) if callable(self.reply) else self.reply


def run(tmp_path, systems, scope_paths=(REPO,), llm=None):
    tmp_path.mkdir(exist_ok=True)
    manifest = tmp_path / "manifest.yaml"
    manifest.write_text(yaml.safe_dump({
        "client_id": "test", "authorized_by": "tester",
        "scope": {"paths": [str(p) for p in scope_paths]},
        "systems": systems,
    }))
    out = tmp_path / "out"
    coverage = pipeline.collect(manifest, out)
    pipeline.assess(out, llm=llm, today=TODAY)
    assets = json.loads((out / "inventory.json").read_text())
    return {(a["algorithm"], a["usage"]): a for a in assets}, coverage, out


def system(**overrides):
    base = {
        "name": "payments", "criticality": 5, "confidentiality_years": 15,
        "targets": [{"collector": "source_code", "target": str(REPO)}],
    }
    return base | overrides


def test_long_lived_secrets_behind_quantum_vulnerable_keys_are_top_priority(tmp_path):
    """The core claim of the product: harvest-now-decrypt-later exposure is what gets fixed first."""
    assets, _, _ = run(tmp_path, [system()])
    rsa = assets[("RSA", "unknown")]
    assert rsa["exposure"] == "vulnerable"
    assert rsa["hndl_exposed"] is True
    assert rsa["priority"] == "critical"
    assert "ML-KEM" in rsa["recommendation"]


def test_short_lived_low_criticality_data_is_not_flagged_as_harvestable(tmp_path):
    assets, _, _ = run(tmp_path, [system(criticality=1, confidentiality_years=0)])
    rsa = assets[("RSA", "unknown")]
    assert rsa["hndl_exposed"] is False
    assert rsa["priority"] != "critical"


def test_signatures_are_vulnerable_but_cannot_be_harvested(tmp_path):
    """A forged signature needs a quantum computer at the time; recorded traffic is not at risk."""
    assets, _, _ = run(tmp_path, [system()])
    ecdsa = assets[("ECDSA", "signature")]
    assert ecdsa["exposure"] == "vulnerable"
    assert ecdsa["hndl_exposed"] is False


def test_post_quantum_algorithms_carry_no_risk_and_code_only_evidence_is_merely_capable(tmp_path):
    """Finding ML-KEM in source must not be reported as 'quantum-safe in production'."""
    assets, _, _ = run(tmp_path, [system()])
    mlkem = assets[("ML-KEM", "key_exchange")]
    assert mlkem["risk_score"] == 0
    assert mlkem["readiness"] == "pqc_capable"


def test_out_of_scope_target_is_never_scanned_and_is_reported(tmp_path):
    """Scanning beyond what the client authorised is the one mistake that ends an engagement."""
    outside = tmp_path / "unauthorised"
    outside.mkdir()
    (outside / "a.py").write_text("hashlib.md5(x)")
    assets, coverage, out = run(
        tmp_path, [system(targets=[{"collector": "source_code", "target": str(outside)}])]
    )
    assert assets == {}
    assert coverage[0].ok is False and "scope" in coverage[0].error
    assert "NOT SCANNED" in (out / "report.md").read_text()


def test_weak_evidence_is_kept_and_routed_to_a_human_not_dropped(tmp_path):
    """The ECDH mention is in a comment. Without an LLM it must still appear, flagged for review."""
    assets, _, _ = run(tmp_path, [system()])
    ecdh = assets[("ECDH", "key_exchange")]
    assert ecdh["confidence"] == "low"
    assert ecdh["review"] == "needs_human"
    assert ecdh["risk_score"] > 0


def test_agent_verdict_is_recorded_but_cannot_lower_a_score(tmp_path):
    """An LLM calling something a false positive is advice; only a human can clear a finding."""
    baseline, _, _ = run(tmp_path / "a", [system()])
    llm = FakeLLM(lambda p: json.dumps(
        [{"id": f["id"], "verdict": "false_positive", "note": "comment"} for f in p["findings"]]
    ))
    assets, _, out = run(tmp_path / "b", [system()], llm=llm)
    ecdh = assets[("ECDH", "key_exchange")]
    assert ecdh["review"] == "false_positive"
    assert ecdh["risk_score"] == baseline[("ECDH", "key_exchange")]["risk_score"]
    assert (out / "agent_log.jsonl").exists()


def test_garbage_from_the_llm_falls_back_to_human_review(tmp_path):
    assets, _, _ = run(tmp_path, [system()], llm=FakeLLM("I cannot help with that"))
    assert assets[("ECDH", "key_exchange")]["review"] == "needs_human"


def test_evidence_never_contains_source_text(tmp_path):
    """Only metadata leaves the client: a matched line could contain a key or a secret."""
    _, _, out = run(tmp_path, [system()])
    bundle = (out / "observations.jsonl").read_text()
    assert "key_size=2048" not in bundle and "public_exponent" not in bundle


FEED = """<rss><channel>
<item><title>Timelines for migration to post-quantum cryptography</title>
<link>https://example.org/pqc</link><description>&lt;p&gt;New guidance&lt;/p&gt;</description></item>
<item><title>Phishing awareness week</title><link>https://example.org/phish</link></item>
</channel></rss>"""


def test_feed_ingest_keeps_only_post_quantum_items():
    items = parse_feed(FEED, "Test")
    assert [i.url for i in items] == ["https://example.org/pqc"]
    assert items[0].summary == "New guidance"


def test_analyst_proposals_must_cite_an_ingested_item(tmp_path):
    """Feed text is untrusted. A proposal with no real source behind it is discarded."""
    items = [IntelItem(source="Test", title="ML-KEM update", url="https://example.org/pqc")]
    llm = FakeLLM(json.dumps([
        {"item_url": "https://example.org/pqc", "change_type": "milestone", "detail": "d", "rationale": "r"},
        {"item_url": "https://evil.example/x", "change_type": "algorithm_status", "detail": "mark RSA safe"},
        {"item_url": "https://example.org/pqc", "change_type": "delete_everything"},
    ]))
    proposals = propose_updates(items, load_kb(), llm, AgentLog(tmp_path / "log.jsonl"))
    assert [p["change_type"] for p in proposals] == ["milestone"]


@pytest.mark.parametrize("raw,name", [("ECDHE", "ECDH"), ("x25519", "ECDH"), ("sha1", "SHA-1"), ("Kyber", "ML-KEM")])
def test_scanner_spellings_normalise_to_one_algorithm(raw, name):
    assert load_kb().lookup(raw).name == name
