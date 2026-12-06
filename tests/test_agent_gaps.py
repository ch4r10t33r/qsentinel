"""CBOM schema validity, feed relevance, agent caching, cross-file code analysis and in-tool KB review."""

import json
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

from helpers import TODAY, FakeLLM, run, system
from qsentinel import pipeline
from qsentinel.agents import NO_CACHE_ENV, AgentLog
from qsentinel.agents.intel_analyst import propose_updates
from qsentinel.collectors.code_analyst import CONTEXT_CHARS, cross_file_context
from qsentinel.intel import parse_feed, proposals
from qsentinel.knowledge import load_kb
from qsentinel.models import IntelItem

ROOT = Path(__file__).parent.parent
SCHEMAS = Path(__file__).parent / "data" / "cyclonedx"


# --- CBOM against the official CycloneDX 1.6 schema ---

# Vendored unchanged from https://github.com/CycloneDX/specification/tree/1.6/schema (tag 1.6), each file at
# https://raw.githubusercontent.com/CycloneDX/specification/1.6/schema/<name>. Git blob ids at that tag:
UPSTREAM_BLOBS = {
    "bom-1.6.schema.json": "d52d4631b42c3c6370bc545e369611327ff6e1c8",
    "spdx.schema.json": "d081ef979232166476cb25eb4e33edb1f6ba83da",
    "jsf-0.82.schema.json": "f46bfb1e52731ad1280123ff3e2bd29bd18d4bc2",
}


def cyclonedx_validator() -> Draft7Validator:
    """bom-1.6, with the spdx and jsf-0.82 schemas it references (see UPSTREAM_BLOBS)."""
    schemas = {p.name: json.loads(p.read_text(encoding="utf-8")) for p in SCHEMAS.glob("*.schema.json")}
    registry = Registry().with_resources(
        [(name, Resource.from_contents(s)) for name, s in schemas.items()]
        + [(s["$id"], Resource.from_contents(s)) for s in schemas.values() if "$id" in s]
    )
    return Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry, format_checker=Draft7Validator.FORMAT_CHECKER)


def test_example_cbom_is_valid_cyclonedx_so_other_tools_can_import_it(tmp_path, monkeypatch):
    """The CBOM exists to be portable. A file that CycloneDX tooling rejects is worse than none,
    because the client finds out only when their own tool fails to load it."""
    monkeypatch.chdir(ROOT)  # the example engagement names its paths relative to the repository
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: (_ for _ in ()).throw(OSError("no network")))
    out = tmp_path / "out"
    pipeline.collect(Path("examples/engagement.yaml"), out)
    pipeline.assess(out, today=TODAY)
    bom = json.loads((out / "cbom.json").read_text())
    validator = cyclonedx_validator()

    assert bom["components"]
    assert [e.message for e in validator.iter_errors(bom)] == []
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(refs) == len(set(refs))  # the specification requires bom-refs to be unique
    bom["components"][0]["cryptoProperties"]["algorithmProperties"]["primitive"] = "quantum-magic"
    assert not validator.is_valid(bom)  # the schema is really applied, references included


def test_the_vendored_schemas_are_the_official_ones_byte_for_byte():
    """Validation proves portability only against the real schema: a copy edited to make a test pass would
    hide the very deviation the test exists to catch. Compared as git stores them, line endings normalised,
    so a Windows checkout reads the same."""
    import hashlib
    for name, blob in UPSTREAM_BLOBS.items():
        data = (SCHEMAS / name).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest() == blob, name
    assert {p.name for p in SCHEMAS.glob("*.schema.json")} == set(UPSTREAM_BLOBS)


# --- Feed relevance ---

def rss(*items: tuple[str, str]) -> str:
    body = "".join(f"<item><title>{t}</title><link>https://example.org/{n}</link><description>{d}</description></item>"
                   for n, (t, d) in enumerate(items))
    return f"<rss><channel>{body}</channel></rss>"


def kept(feed: str, **options) -> list[str]:
    return [i.title for i in parse_feed(feed, "Test", **options)]


def test_government_feeds_keep_post_quantum_guidance_and_drop_lookalikes():
    """A supporting word such as lattice or cryptanalysis is not enough on its own: NIST and NCSC
    publish on materials science and classical attacks too, and each false item costs a reader's time."""
    feed = rss(
        ("Next steps in preparing for post-quantum cryptography", "Migration timelines for organisations."),
        ("NIST releases FIPS 206 draft", "FN-DSA standard open for comment."),
        ("Measuring crystal lattice strain in chips", "New metrology for semiconductor manufacturing."),
        ("Cryptanalysis of a legacy password hash", "Why old hashes fail."),
        ("Phishing awareness week", "Spot the signs."),
    )
    assert set(kept(feed)) == {"Next steps in preparing for post-quantum cryptography", "NIST releases FIPS 206 draft"}


def test_research_feed_needs_the_title_to_be_about_post_quantum():
    """ePrint publishes hundreds of lattice papers on homomorphic encryption and zero knowledge.
    With a threshold of 3 the title must name a post-quantum term, or a supporting one that the
    abstract confirms is post-quantum, so only papers on post-quantum schemes reach the analyst."""
    feed = rss(
        ("Side-channel attacks on ML-KEM decapsulation", "We recover keys from power traces."),
        ("Faster bootstrapping for lattice-based FHE", "Lattice techniques for homomorphic encryption."),
        ("A note on isogeny walks", "Consequences for post-quantum key exchange."),
        ("Zero-knowledge proofs from lattices", "Succinct arguments from standard lattice assumptions."),
    )
    assert kept(feed, min_score=3) == ["Side-channel attacks on ML-KEM decapsulation", "A note on isogeny walks"]


def test_ietf_housekeeping_is_dropped_even_though_the_group_name_says_post_quantum():
    """Every PQUIP feed entry names the Post-Quantum Use In Protocols group, so keywords alone keep
    meeting notices. Adopted drafts are what changes guidance."""
    feed = rss(
        ("Interim meeting scheduled for pquip", "Post-Quantum Use In Protocols virtual interim."),
        ("Minutes for IETF 125: pquip", "Post-Quantum Use In Protocols session minutes."),
        ("Chairs changed for pquip", "Post-Quantum Use In Protocols chair update."),
        ("Adopted draft-ietf-pquip-hybrid-signature-spectrums", "Post-quantum hybrid signatures in protocols."),
    )
    assert kept(feed, drop_administrative=True) == ["Adopted draft-ietf-pquip-hybrid-signature-spectrums"]
    assert len(kept(feed)) == 4  # the exclusion is per source: guidance feeds may say "meeting the deadline"


def test_terms_match_whole_words_only():
    """PQC inside another token (a part number, a product code) is not post-quantum cryptography."""
    assert kept(rss(("SPQCX controller firmware update", "Release notes."))) == []


# --- Agent output cache ---

class CountingLLM:
    model = "fake"

    def __init__(self, fail: bool = False, summary: str = "The organisation is exposed."):
        self.calls, self.fail, self.summary = [], fail, summary

    def complete(self, system, prompt):
        self.calls.append(system)
        if self.fail:
            raise RuntimeError("provider outage")
        if "triage" in system:
            return json.dumps([{"id": f["id"], "verdict": "needs_human", "note": "n"} for f in json.loads(prompt)["findings"]])
        return self.summary


def _report_without_run_time(out):
    """The report with its generation time masked: two runs a second apart must still compare equal."""
    generated = json.loads((out / "run.json").read_text())["generated"]
    report = (out / "report.md").read_text()
    assert report.count(generated) == 1  # only the header line carries it
    return report.replace(generated, "<generated>")


def test_reassessing_reuses_agent_answers_and_says_so_in_the_audit_log(tmp_path, monkeypatch):
    """Re-running assess after a reviewer decision must not pay for, or wait on, the same model calls,
    and must not let the summary drift between runs that saw identical facts."""
    monkeypatch.delenv(NO_CACHE_ENV, raising=False)
    llm = CountingLLM()
    _, _, out = run(tmp_path, [system()], llm=llm)
    assert len(llm.calls) == 2  # triage and narrative
    summary = _report_without_run_time(out)

    pipeline.assess(out, llm=llm, today=TODAY)
    assert len(llm.calls) == 2
    assert _report_without_run_time(out) == summary
    log = [json.loads(line) for line in (out / "agent_log.jsonl").read_text().splitlines()]
    assert [e.get("cached", False) for e in log] == [False, False, True, True]

    monkeypatch.setenv(NO_CACHE_ENV, "1")
    pipeline.assess(out, llm=llm, today=TODAY)
    assert len(llm.calls) == 4


def test_a_different_model_is_asked_afresh(tmp_path):
    """An answer belongs to the model that gave it; a report must not credit one model with another's words."""
    llm = CountingLLM()
    _, _, out = run(tmp_path, [system()], llm=llm)
    other = CountingLLM()
    other.model = "fake-2"
    pipeline.assess(out, llm=other, today=TODAY)
    assert len(other.calls) == 2


def test_failures_and_unusable_answers_are_never_cached(tmp_path):
    """A provider outage or an empty reply must not be replayed forever: the next run asks again."""
    _, _, out = run(tmp_path, [system()], llm=CountingLLM(fail=True))
    pipeline.assess(out, llm=CountingLLM(summary="  "), today=TODAY)
    retry = CountingLLM()
    pipeline.assess(out, llm=retry, today=TODAY)
    assert len(retry.calls) == 1  # triage was cached by the second run; the empty summary was not
    assert "The organisation is exposed." in (out / "report.md").read_text()


# --- Code analyst with cross-file context ---

def settings_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / "settings.py").write_text('UNRELATED_FLAG = True\nTOKEN_SCHEME = "pkcs1v15/sha256"\n')
    (repo / "auth.py").write_text(
        "import jwt\nfrom settings import TOKEN_SCHEME\n\n"
        "def issue(key, payload):\n    return jwt.encode(payload, key, algorithm=TOKEN_SCHEME)\n"
    )
    (repo / "server.key").write_text("-----BEGIN PRIVATE KEY-----\nsecret\n")
    return repo


def test_algorithm_chosen_in_an_imported_settings_file_is_found(tmp_path):
    """settings.py has no cryptographic words, so it is never analysed itself; auth.py only names
    TOKEN_SCHEME. The RSA signature is visible only when the definition travels with auth.py."""
    prompts = []

    def analyst(system_prompt, prompt):
        if "source code" not in system_prompt:
            return ""
        prompts.append(prompt)
        if prompt.startswith("File: auth.py") and "pkcs1v15/sha256" in prompt:
            return json.dumps([{"line": 5, "quote": "algorithm=TOKEN_SCHEME", "algorithm": "RSA", "usage": "signature"}])
        return "[]"

    repo = settings_repo(tmp_path)
    targets = [{"collector": "code_analyst", "target": str(repo)}]
    assets, coverage, _ = run(tmp_path, [system(targets=targets)], scope_paths=[repo], llm=FakeLLM(analyst))
    assert assets[("RSA", "signature")]["locations"] == ["auth.py:5"]
    sent = next(p for p in prompts if p.startswith("File: auth.py"))
    assert "Context only, not part of auth.py" in sent and "settings.py\n2: TOKEN_SCHEME" in sent
    assert "UNRELATED_FLAG" not in sent  # only definitions the file uses
    assert any("same-repository files" in limitation for limitation in coverage[0].limitations)


def test_the_model_is_sent_a_notebooks_code_cells_never_its_outputs(tmp_path):
    """Outputs hold printed results, possibly client data, and markdown is prose; neither is code and neither
    goes to the provider. A cited line maps back to its place in the notebook, as source_code reports it."""
    from test_findings import file_line, notebook

    prompts = []

    def analyst(system_prompt, prompt):
        if "source code" not in system_prompt:
            return ""
        prompts.append(prompt)
        return json.dumps([{"line": 2, "quote": "sign_token(", "algorithm": "RSA", "usage": "signature"}])

    repo = tmp_path / "repo"
    repo.mkdir()
    text = notebook(("markdown", ["The signing key is in the vault\n"]),
                    ("code", ["import tokens\n", "sig = tokens.sign_token(claims)\n"], ["customer 4417: ok\n"]))
    (repo / "sign.ipynb").write_text(text)
    assets, _, _ = run(tmp_path, [system(targets=[{"collector": "code_analyst", "target": str(repo)}])],
                       scope_paths=[repo], llm=FakeLLM(analyst))
    assert prompts == ["File: sign.ipynb\n1: import tokens\n2: sig = tokens.sign_token(claims)"]
    assert assets[("RSA", "signature")]["locations"] == [f"sign.ipynb:{file_line(text, 'sig = ')} (cell 2, line 2)"]


def test_context_is_bounded_and_never_includes_keys(tmp_path):
    """Context widens what is sent to the provider, so it is capped, and key material is never part of it."""
    repo = settings_repo(tmp_path)
    (repo / "settings.py").write_text("".join(f'TOKEN_SCHEME = "{n:0>200}"\n' for n in range(200)))
    text = (repo / "auth.py").read_text() + 'KEY_FILE = "server.key"\n'
    context = cross_file_context(repo / "auth.py", text, sorted(repo.iterdir()), repo)
    assert 0 < len(context) <= CONTEXT_CHARS
    assert "PRIVATE KEY" not in context


# --- Knowledge-base proposals reviewed in the tool ---

ITEM = IntelItem(source="CIRG", title="Assessment of findings on lattice cryptography", url="https://cirg.org/statements/1/")
REPLY = [
    {"item_url": ITEM.url, "change_type": "algorithm_status", "detail": "Record a break of RSA up to 2048 bits",
     "rationale": "r", "change": {"algorithm": "RSA", "set": {"broken": {"date": "2026-11-30", "source": ITEM.url,
                                                                         "max_bits": 2048}}}},
    {"item_url": ITEM.url, "change_type": "new_algorithm", "detail": "Add HQC", "rationale": "r",
     "change": {"algorithm": {"name": "HQC", "family": "HQC", "exposure": "post_quantum"}}},
    {"item_url": ITEM.url, "change_type": "milestone", "detail": "Move the 2030 milestone", "rationale": "r", "change": None},
    {"item_url": ITEM.url, "change_type": "algorithm_status", "detail": "Mark RSA safe", "rationale": "r",
     "change": {"algorithm": "RSA", "set": {"exposure": "safe-forever"}}},
]


def pack(tmp_path) -> tuple[Path, dict[str, str]]:
    found = propose_updates([ITEM], load_kb(), FakeLLM(json.dumps(REPLY)), AgentLog(tmp_path / "log.jsonl"))
    proposals.merge(tmp_path, found)
    return tmp_path, {p["detail"]: p["id"] for p in found}


def test_accepted_change_reaches_assessments_through_an_overlay_not_the_packaged_kb(tmp_path):
    """A reviewer can apply a proposal without a code release, but the packaged knowledge base that
    every client shares is untouched and any report built on the overlay shows a different KB version."""
    directory, ids = pack(tmp_path)
    decision = proposals.decide(directory, ids["Record a break of RSA up to 2048 bits"], True, "Asha Rao", "CIRG verified")
    assert decision["applied"] and decision["by"] == "Asha Rao" and decision["at"]

    kb = proposals.with_overlay(load_kb(), directory)
    assert kb.lookup("RSA").is_broken(2048) and not kb.lookup("RSA").is_broken(4096)
    assert kb.version.startswith(load_kb().version + "+overlay.")
    assert load_kb().lookup("RSA").broken is None


def test_proposals_that_cannot_be_applied_are_never_applied_silently(tmp_path):
    """An invalid change from the model is kept for a person to read but has nothing to apply; a
    milestone is recorded as accepted and left for a person to apply to the profile."""
    directory, ids = pack(tmp_path)
    assert {p["detail"]: p["change"] is None for p in proposals.load(directory)}["Mark RSA safe"]
    assert not proposals.decide(directory, ids["Mark RSA safe"], True, "Asha Rao")["applied"]
    assert not proposals.decide(directory, ids["Move the 2030 milestone"], True, "Asha Rao")["applied"]
    assert not (directory / proposals.OVERLAY).exists()


def test_a_decision_is_recorded_once_with_who_and_when(tmp_path):
    """The record of who changed the knowledge base must match the overlay, so a decision cannot be redone."""
    directory, ids = pack(tmp_path)
    proposals.decide(directory, ids["Add HQC"], False, "Asha Rao", "wait for the final standard")
    status = {p["id"]: p for p in proposals.load(directory)}[ids["Add HQC"]]
    assert (status["status"], status["decided_by"], status["reason"]) == ("rejected", "Asha Rao", "wait for the final standard")
    with pytest.raises(ValueError, match="already rejected"):
        proposals.decide(directory, ids["Add HQC"], True, "Someone Else")
    assert proposals.with_overlay(load_kb(), directory).lookup("HQC") is None


def test_an_overlay_that_no_longer_applies_stops_the_assessment(tmp_path):
    """If a newer release already contains an accepted change, silently skipping it would hide the
    conflict; the overlay must be cleaned up by a person."""
    directory, ids = pack(tmp_path)
    proposals.decide(directory, ids["Add HQC"], True, "Asha Rao")
    with pytest.raises(ValueError, match="no longer applies"):
        proposals.with_overlay(proposals.with_overlay(load_kb(), directory), directory)


def test_cli_lists_shows_and_decides_proposals(tmp_path):
    """Reviewers use the command line; it must reach the same records."""
    directory, ids = pack(tmp_path)
    cli = [sys.executable, "-m", "qsentinel.cli", "intel"]
    listed = subprocess.run([*cli, "proposals", str(directory)], capture_output=True, text=True, check=True).stdout
    assert f"{ids['Add HQC']}  pending" in listed
    shown = subprocess.run([*cli, "show", str(directory), ids["Add HQC"]], capture_output=True, text=True, check=True)
    assert json.loads(shown.stdout)["change"]["algorithm"]["name"] == "HQC"
    decided = subprocess.run([*cli, "decide", str(directory), ids["Add HQC"], "accept", "--by", "Asha Rao"],
                             capture_output=True, text=True, check=True).stdout
    assert "accepted by Asha Rao" in decided and "overlay" in decided


def test_assess_with_the_intel_pack_uses_accepted_changes(tmp_path):
    """Accepting a proposal is pointless unless the next assessment with that intel pack applies it,
    and the run must record that it used a locally changed knowledge base."""
    from helpers import TODAY, run, system
    from qsentinel import pipeline
    _, _, out = run(tmp_path, [system()])
    before = json.loads((out / "inventory.json").read_text())
    (tmp_path / "intel").mkdir()
    directory, ids = pack(tmp_path / "intel")
    proposals.decide(directory, ids["Record a break of RSA up to 2048 bits"], True, "Asha Rao", "CIRG verified")
    pipeline.assess(out, intel_dir=directory, today=TODAY)
    run_record = json.loads((out / "run.json").read_text())
    assert "+overlay." in run_record["kb_version"]
    after = json.loads((out / "inventory.json").read_text())
    rsa = lambda assets: [a["priority"] for a in assets if a["algorithm"] == "RSA"]  # noqa: E731
    assert (rsa(before), rsa(after)) == (["high"], ["critical"])  # a publicly broken key lifts the cap


def test_context_withholds_values_that_may_be_secrets(tmp_path):
    """Context is sent to the model provider: a password, an API key or a token in an imported settings
    file must not leave the estate, while the algorithm choice the context exists for still does."""
    repo = settings_repo(tmp_path)
    (repo / "settings.py").write_text(
        'TOKEN_SCHEME = "RS256"\nDB_PASSWORD = "hunter2"\nSIGNING_KEY = "c2VjcmV0LXZhbHVlLXRoYXQtaXMtbG9uZw=="\n'
        'DATABASE_URL = "postgres://app:pw@db/app"\n')
    (repo / "secrets.yaml").write_text("jwt_alg: RS256\n")
    text = ("from settings import TOKEN_SCHEME, DB_PASSWORD, SIGNING_KEY, DATABASE_URL\n"
            'CONFIG = "secrets.yaml"\n')
    context = cross_file_context(repo / "auth.py", text, sorted(repo.iterdir()), repo)
    assert 'TOKEN_SCHEME = "RS256"' in context
    for secret in ("hunter2", "c2VjcmV0", "app:pw", "secrets.yaml"):
        assert secret not in context
    assert "DB_PASSWORD = <withheld>" in context
