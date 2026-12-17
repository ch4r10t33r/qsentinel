"""What a sign-off signs (third review of PR #67).

signoff signed whatever report.md held, after checking only run.json's counts, and the root printed in the
report and dashboard came from run.json unchecked. Someone with write access but no key could therefore leave
a fabricated report, naming another root, for the lead to sign. A sign-off now covers only the report the last
assessment wrote, of the inputs it read, under the registry the log establishes; and the issued report carries
the signed line and the keys needed to check it.
"""

import hashlib
import json
import re
import shutil

import pytest
from test_reviewers import engagement, enrol  # noqa: F401 - engagement is a fixture

from helpers import TODAY, FakeLLM
from qsentinel import pipeline, review, reviewers
from qsentinel.report import dashboard

FAKE_ROOT = "ed25519:" + "a" * 64


@pytest.fixture
def ready(engagement, tmp_path):  # noqa: F811
    """An assessed engagement with nothing left to review, and a reviewer who may sign it off."""
    out, _ = engagement
    me = enrol(out, tmp_path, "chief", ["review", "signoff"])
    for finding in review.pending(out)[1]:
        review.decide(out, finding["id"], True, "", signer=me)
    for dimension in review.unrated(out):
        review.rate(out, dimension, 1, "", "rated for this test", signer=me)
    pipeline.assess(out, today=TODAY)
    return out, me


def refused(out, me, match):
    before = (out / "report.md").read_bytes(), (out / "decisions.jsonl").read_bytes()
    with pytest.raises(ValueError, match=match):
        review.signoff(out, "", signer=me)
    assert ((out / "report.md").read_bytes(), (out / "decisions.jsonl").read_bytes()) == before  # nothing signed


def test_a_report_left_for_the_lead_to_sign_is_refused(ready):
    """The reviewer's attack: run.json says nothing is pending, the report claims another root and no findings."""
    out, me = ready
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    (out / "run.json").write_text(json.dumps({k: v for k, v in run.items() if k != "report_sha256"}), encoding="utf-8")
    (out / "report.md").write_text(f"> **DRAFT** x\n# Report\n_root of trust `{FAKE_ROOT}`_\nReadiness: 100/100.\n",
                                   encoding="utf-8")
    refused(out, me, "is not the report the last assessment wrote")


def test_a_report_edited_after_assess_is_refused(ready):
    out, me = ready
    text = (out / "report.md").read_text(encoding="utf-8")
    (out / "report.md").write_text(text.replace("Post-Quantum Readiness", "Post-Quantum Readiness (all fixed)"),
                                   encoding="utf-8")
    refused(out, me, "is not the report the last assessment wrote")


def test_inputs_changed_since_assess_are_refused(ready):
    out, me = ready
    with (out / "manifest.yaml").open("a", encoding="utf-8") as f:
        f.write("# edited\n")
    refused(out, me, "manifest.yaml has changed since the last assessment")


def test_a_root_recorded_in_run_json_must_be_the_logs(ready):
    out, me = ready
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    run["reviewers_root"] = {"engagement": "agreed", "fingerprint": FAKE_ROOT}
    (out / "run.json").write_text(json.dumps(run), encoding="utf-8")
    refused(out, me, "run.json records reviewer root .* but the decision log's is")
    [latest] = sorted((out / "history").glob("*/run.json"))[-1:]  # what the dashboard reads
    (latest.parent / "run.json").write_text(json.dumps({**json.loads(latest.read_text(encoding="utf-8")),
                                                        "reviewers_root": run["reviewers_root"]}), encoding="utf-8")
    with pytest.raises(ValueError, match="records reviewer root"):  # nor does the dashboard print it
        dashboard.render(out)


def test_a_report_replaced_with_its_digest_is_refused_because_signoff_re_renders_it(ready):
    """Whoever rewrites report.md can recompute its digest in run.json too (here, naming another root); sign-off
    renders the report again from the verified inputs and refuses one that differs."""
    out, me = ready
    text = (out / "report.md").read_text(encoding="utf-8").replace(reviewers.load(out).root, FAKE_ROOT)
    (out / "report.md").write_text(text, encoding="utf-8")
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    (out / "run.json").write_text(json.dumps({**run, "report_sha256": review.report_digest(text)}), encoding="utf-8")
    refused(out, me, "is not the report the engagement's inputs produce")


def test_a_changed_or_missing_details_file_is_refused(ready):
    """The details hold every location and the scoring method a reader checks the report against: sign-off covers
    them through the SHA-256 the report records, so an edited details file cannot ride on a signed report."""
    out, me = ready
    details = out / "report-details.md"
    original = details.read_bytes()
    details.write_bytes(original.replace(b"## Scoring method", b"## Scoring method (edited)"))
    refused(out, me, "report-details.md is not the details file the last assessment wrote")
    details.unlink()
    refused(out, me, "report-details.md is not the details file the last assessment wrote")


def test_the_issued_report_carries_its_signed_sign_off(ready):
    out, me = ready
    review.signoff(out, "", signer=me)
    issued = (out / "report.md").read_text(encoding="utf-8")
    block = json.loads(re.search(r"```json\n(.*?)\n```", issued.split(review.SIGNATURE, 1)[1], re.DOTALL).group(1))
    registry = reviewers.load(out)
    line = json.loads(reviewers.read_log(out / "decisions.jsonl")[-1])
    assert block["line"] == line and line["subject_type"] == "report"
    assert (block["root"], block["engagement"]) == (registry.root, registry.engagement)
    assert block["public_key"] == registry.get("chief").public_key
    assert block["fingerprint"] == reviewers.fingerprint(block["public_key"])
    assert reviewers.verify_signature(block["public_key"], line, block["engagement"])
    assert line["subject_id"] == hashlib.sha256(review.report_body(issued).encode()).hexdigest()  # this report
    assert "<b>Issued.</b>" in dashboard.render(out)  # the block is not part of what was signed


def model_assessed(engagement, tmp_path):  # noqa: F811
    out, _ = engagement
    me = enrol(out, tmp_path, "chief", ["review", "signoff"])
    for finding in review.pending(out)[1]:
        review.decide(out, finding["id"], True, "", signer=me)
    for dimension in review.unrated(out):
        review.rate(out, dimension, 1, "", "rated for this test", signer=me)
    pipeline.assess(out, llm=FakeLLM("A summary the model drafted for this test."), today=TODAY)
    assert "A summary the model drafted for this test." in (out / "report.md").read_text(encoding="utf-8")
    return out, me


def test_a_model_drafted_report_is_re_rendered_from_the_model_answers_the_assessment_stored(engagement, tmp_path):  # noqa: F811
    """Sign-off renders the report again without asking the model anything: answers come from agent_cache/,
    as the assessment stored them. Without them, the report cannot be shown to follow from its inputs."""
    out, me = model_assessed(engagement, tmp_path)
    agent_log = (out / "agent_log.jsonl").read_bytes()
    review.signoff(out, "", signer=me)
    assert (out / "agent_log.jsonl").read_bytes() == agent_log  # nothing asked, nothing recorded
    assert (out / "report.md").read_text(encoding="utf-8").startswith(review.ISSUED)


def test_without_the_stored_model_answers_sign_off_is_refused(engagement, tmp_path):  # noqa: F811
    out, me = model_assessed(engagement, tmp_path)
    shutil.rmtree(out / "agent_cache")
    refused(out, me, "is not the report the engagement's inputs produce")


def test_inputs_changed_with_their_recorded_digests_are_refused(ready):
    """Rewriting an input and the digest run.json keeps of it still changes what the report re-renders to."""
    out, me = ready
    decided = (out / "decisions.jsonl").read_bytes()
    manifest = (out / "manifest.yaml").read_text(encoding="utf-8")
    (out / "manifest.yaml").write_text(manifest.replace("criticality: 5", "criticality: 1"), encoding="utf-8")
    assert (out / "manifest.yaml").read_text(encoding="utf-8") != manifest
    run = json.loads((out / "run.json").read_text(encoding="utf-8"))
    run["manifest_sha256"] = hashlib.sha256((out / "manifest.yaml").read_bytes()).hexdigest()
    (out / "run.json").write_text(json.dumps(run), encoding="utf-8")
    refused(out, me, "is not the report the engagement's inputs produce")
    assert (out / "decisions.jsonl").read_bytes() == decided
