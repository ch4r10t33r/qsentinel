"""A client checks an issued report with only the report and the root of trust (issue #69).

The report carries its signed sign-off line, the signer's key and the decision log up to that line.
`verify-report` replays that log: the signer must have been enrolled with `signoff` under the root, by signed
enrolments back to the root's own, and not revoked before signing; and the report must be the text they signed.
A report also records the log's head, so a client holding an earlier report can tell a later one was issued on
a log with lines removed.
"""

import base64
import json
import re
import shutil
import zlib

import pytest
from test_kb_release import cli
from test_reviewers import engagement  # noqa: F401 - a fixture used by ready
from test_signoff_integrity import ready  # noqa: F401 - a fixture

from helpers import TODAY, enrol_reviewer, revoke_reviewer
from qsentinel import pipeline, review, reviewers
from qsentinel.report.verify import verify_report


def issue(out, me):
    review.signoff(out, "", signer=me)
    return (out / "report.md").read_text(encoding="utf-8")


def block_of(text):
    return json.loads(re.search(r"```json\n(.*?)\n```", text.split(review.SIGNATURE, 1)[1], re.DOTALL).group(1))


def log_of(block):
    return zlib.decompress(base64.b64decode(block["log"])).decode("utf-8").splitlines()


def with_block(text, block):
    head, tail = text.split(review.SIGNATURE, 1)
    tail = re.sub(r"```json\n.*?\n```", lambda _: f"```json\n{json.dumps(block, indent=2)}\n```", tail, flags=re.DOTALL)
    return head + review.SIGNATURE + tail


def with_log(block, lines):
    """``block`` carrying ``lines`` as its log, its sign-off line and head following them."""
    return block | {"log": base64.b64encode(zlib.compress("".join(f"{x}\n" for x in lines).encode())).decode(),
                    "line": json.loads(lines[-1]), "head": reviewers.head(lines)}


def check(tmp_path, text, root, **kwargs):
    path = tmp_path / "delivered.md"
    path.write_text(text, encoding="utf-8")
    return verify_report(path, root, **kwargs)


def test_an_issued_report_verifies_with_only_the_root(ready, tmp_path):  # noqa: F811
    out, me = ready
    text = issue(out, me)
    registry = reviewers.load(out)
    path = tmp_path / "client" / "report.md"
    path.parent.mkdir()
    path.write_text(text, encoding="utf-8")  # the report alone, away from the engagement directory
    checked = verify_report(path, registry.root, registry.engagement)
    assert (checked.signer, checked.root) == ("chief", registry.root)
    assert checked.head == reviewers.head(reviewers.read_log(out / "decisions.jsonl"))
    result = cli("verify-report", str(path), "--root", registry.root)
    assert result.returncode == 0 and "verified:" in result.stdout and "enrolled with signoff" in result.stdout


def test_a_report_without_a_signature_is_refused(ready, tmp_path):  # noqa: F811
    out, me = ready
    root = reviewers.load(out).root
    draft = (out / "report.md").read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="carries no sign-off signature"):
        check(tmp_path, draft, root)
    stripped = issue(out, me).split(review.SIGNATURE, 1)[0]
    result = cli("verify-report", str(out / "report.md"), "--root", root, check=False)
    assert result.returncode == 0
    (out / "report.md").write_text(stripped, encoding="utf-8")
    result = cli("verify-report", str(out / "report.md"), "--root", root, check=False)
    assert result.returncode == 1 and "carries no sign-off signature" in result.stderr


def test_the_root_and_registry_must_be_the_ones_agreed(ready, tmp_path):  # noqa: F811
    """A registry started over under someone else's key verifies on its own; only the agreed root says whose."""
    out, me = ready
    text = issue(out, me)
    with pytest.raises(ValueError, match="was signed under root of trust .*, not ed25519:0000"):
        check(tmp_path, text, "ed25519:" + "0" * 64)
    with pytest.raises(ValueError, match="was signed for registry .*, not 0123"):
        check(tmp_path, text, reviewers.load(out).root, engagement="0123456789abcdef0123456789abcdef")


def test_an_edited_report_is_refused(ready, tmp_path):  # noqa: F811
    out, me = ready
    text = issue(out, me)
    edited = text.replace("Post-Quantum Readiness Assessment", "Post-Quantum Readiness Assessment (all fixed)", 1)
    with pytest.raises(ValueError, match="has changed since it was signed off"):
        check(tmp_path, edited, reviewers.load(out).root)


def test_a_forged_signature_is_refused(ready, tmp_path):  # noqa: F811
    out, me = ready
    text = issue(out, me)
    block = block_of(text)
    lines = log_of(block)
    forged = json.loads(lines[-1]) | {"sig": base64.b64encode(b"\0" * 64).decode()}
    with pytest.raises(ValueError, match="the signature does not match chief's key"):
        check(tmp_path, with_block(text, with_log(block, [*lines[:-1], json.dumps(forged)])), reviewers.load(out).root)


def test_a_swapped_key_is_refused(ready, tmp_path):  # noqa: F811
    """Re-signing the sign-off with one's own key, and giving that key, does not make it the enrolled one."""
    out, me = ready
    text = issue(out, me)
    block, root = block_of(text), reviewers.load(out).root
    key = tmp_path / "mallory.key"
    public = reviewers.keygen(key)
    mallory = reviewers.Signer(me.reviewer.model_copy(update={"public_key": public}), reviewers._private(key),
                               me.engagement)
    lines = log_of(block)
    line = {k: v for k, v in json.loads(lines[-1]).items() if k != "sig"}
    resigned = with_log(block, [*lines[:-1], json.dumps(line | {"sig": mallory.sign(line)})])
    swapped = resigned | {"public_key": public, "fingerprint": reviewers.fingerprint(public)}
    with pytest.raises(ValueError, match="the signature does not match chief's key"):
        check(tmp_path, with_block(text, swapped), root)
    only_key = block | {"public_key": public, "fingerprint": reviewers.fingerprint(public)}
    with pytest.raises(ValueError, match="is not the one chief was enrolled with"):
        check(tmp_path, with_block(text, only_key), root)


def sign_off_line(out, signer, text):
    """A sign-off line as `signoff` writes it, recorded by ``signer`` whatever roles they hold."""
    return reviewers.write(out, reviewers.ENGAGEMENT_LOG, reviewers.load(out), {
        "subject_type": "report", "subject_id": review.report_digest(text), "approved": True,
        "by": signer.reviewer.name, "reason": "", "at": "2999-01-01T00:00:00+00:00", "reviewer": signer.reviewer.id,
        "role": "signoff", "anchor": reviewers.read_anchor(out)}, signer)


def forged_report(out, text, signer):
    """``text`` issued with a sign-off section for the log as it now stands."""
    lines = reviewers.read_log(out / "decisions.jsonl")
    block = with_log({"public_key": signer.reviewer.public_key, "fingerprint": reviewers.fingerprint(
        signer.reviewer.public_key), "root": reviewers.fingerprint(lead_key(out)), "engagement": signer.engagement},
        lines)
    return with_block(text.split(review.SIGNATURE, 1)[0] + review.SIGNATURE + "\n```json\n{}\n```\n", block)


def lead_key(out):
    genesis = next(json.loads(x) for x in reviewers.read_log(out / "decisions.jsonl") if '"genesis"' in x)
    return genesis["enrol"]["public_key"]


def test_a_signer_enrolled_without_signoff_is_refused(ready, tmp_path):  # noqa: F811
    out, me = ready
    text = (out / "report.md").read_text(encoding="utf-8")
    reviewer = enrol_reviewer(out, tmp_path, "rita", ["review"])  # may rule on findings, not sign off
    sign_off_line(out, reviewer, text)
    with pytest.raises(ValueError, match="rita does not hold the signoff role"):
        check(tmp_path, forged_report(out, text, reviewer), reviewers.fingerprint(lead_key(out)))


def test_a_signer_revoked_before_signing_is_refused(ready, tmp_path):  # noqa: F811
    """A key kept after revocation can still sign; the line's place in the log, below the revocation, says no."""
    out, me = ready
    text = (out / "report.md").read_text(encoding="utf-8")
    revoke_reviewer(out, tmp_path, "chief")
    sign_off_line(out, me, text)
    with pytest.raises(ValueError, match="recorded after chief was revoked"):
        check(tmp_path, forged_report(out, text, me), reviewers.fingerprint(lead_key(out)))


def test_a_head_that_is_not_the_logs_is_refused(ready, tmp_path):  # noqa: F811
    out, me = ready
    text = issue(out, me)
    block = block_of(text) | {"head": {"log_lines": 1, "log_sha256": "0" * 64}}
    with pytest.raises(ValueError, match="the log head its signature section names is not the log it carries"):
        check(tmp_path, with_block(text, block), reviewers.load(out).root)


def test_a_later_report_issued_on_a_rolled_back_log_is_caught_with_the_earlier_one(ready, tmp_path):  # noqa: F811
    """Inside the directory, cutting off the sign-off line and rewriting the anchor to match goes unnoticed. The
    client's copy of the earlier report is outside it: the later report's log must start with that one's."""
    out, me = ready
    review.rate(out, "plan", 3, "", "a written plan was shown", signer=me)  # the ruling that is later cut
    pipeline.assess(out, today=TODAY)
    first = tmp_path / "first.md"
    first.write_text(issue(out, me), encoding="utf-8")
    root = reviewers.load(out).root
    log = reviewers.read_log(out / "decisions.jsonl")
    kept = log[:-2]  # the rating and the sign-off cut off, and every record of the head in the directory to match
    (out / "decisions.jsonl").write_text("".join(f"{x}\n" for x in kept), encoding="utf-8")
    anchor = json.loads((out / reviewers.ANCHOR).read_text(encoding="utf-8")) | reviewers.head(kept)
    (out / reviewers.ANCHOR).write_text(json.dumps(anchor), encoding="utf-8")
    (out / "run.json").unlink()
    shutil.rmtree(out / "history")
    pipeline.assess(out, today=TODAY)
    second = tmp_path / "second.md"
    second.write_text(issue(out, me), encoding="utf-8")
    verify_report(second, root)  # on its own it holds
    with pytest.raises(ValueError, match=r"does not start with the \d+ line\(s\) .*\(rolled back\)"):
        verify_report(second, root, previous=first)
    result = cli("verify-report", str(second), "--root", root, "--previous", str(first), check=False)
    assert result.returncode == 1 and "rolled back" in result.stderr


def test_a_later_report_on_an_extended_log_passes_with_the_earlier_one(ready, tmp_path):  # noqa: F811
    out, me = ready
    first = tmp_path / "first.md"
    first.write_text(issue(out, me), encoding="utf-8")
    review.rate(out, "plan", 2, "", "re-rated", signer=me)
    pipeline.assess(out, today=TODAY)
    second = tmp_path / "second.md"
    second.write_text(issue(out, me), encoding="utf-8")
    checked = verify_report(second, reviewers.load(out).root, previous=first)
    assert checked.head["log_lines"] > block_of(first.read_text(encoding="utf-8"))["head"]["log_lines"]


def test_a_head_kept_outside_the_directory_catches_lines_cut_off_inside_it(ready, tmp_path):  # noqa: F811
    """With `reviewers: {head: <path>}`, every write also records the head where the operator alone can write,
    and every read checks it: rewriting every file in the directory to match a shorter log is then noticed."""
    out, me = ready
    outside = tmp_path / "operator" / "acme.head.json"
    outside.parent.mkdir()
    with (out / "manifest.yaml").open("a", encoding="utf-8") as f:
        f.write(f"reviewers:\n  head: '{outside.as_posix()}'\n")
    review.rate(out, "plan", 3, "", "a written plan was shown", signer=me)
    log = reviewers.read_log(out / "decisions.jsonl")
    assert json.loads(outside.read_text(encoding="utf-8"))["log_lines"] == len(log)
    (out / "decisions.jsonl").write_text("".join(f"{x}\n" for x in log[:-1]), encoding="utf-8")
    anchor = json.loads((out / reviewers.ANCHOR).read_text(encoding="utf-8")) | reviewers.head(log[:-1])
    (out / reviewers.ANCHOR).write_text(json.dumps(anchor), encoding="utf-8")
    (out / "run.json").unlink()
    shutil.rmtree(out / "history")
    with pytest.raises(ValueError, match=f"pinned in {re.escape(str(outside))}, have been removed or changed"):
        reviewers.load(out)


def test_the_sign_off_line_shown_must_be_the_signed_one_in_the_log(ready, tmp_path):  # noqa: F811
    """The section's `line` is what names the signed hash; one edited to match an edited report, beside the real
    log, must not pass."""
    out, me = ready
    text = issue(out, me)
    edited = text.replace("Post-Quantum Readiness Assessment", "Post-Quantum Readiness Assessment (all fixed)", 1)
    block = block_of(text)
    block["line"] = block["line"] | {"subject_id": review.report_digest(edited)}
    with pytest.raises(ValueError, match="its sign-off line is not the last line of the decision log it carries"):
        check(tmp_path, with_block(edited, block), reviewers.load(out).root)


@pytest.mark.parametrize(("field", "value", "problem"), [
    ("root", "ed25519:" + "0" * 64, "the root or registry its signature section names is not its decision log's"),
    ("engagement", "0" * 32, "the root or registry its signature section names is not its decision log's"),
    ("fingerprint", "ed25519:" + "0" * 64, "the fingerprint it gives is not its public key's"),
])
def test_what_the_section_shows_a_reader_must_match_what_was_checked(ready, tmp_path, field, value, problem):  # noqa: F811
    out, me = ready
    text = issue(out, me)
    with pytest.raises(ValueError, match=problem):
        check(tmp_path, with_block(text, block_of(text) | {field: value}), reviewers.load(out).root)
