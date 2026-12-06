"""The signed decision log as a record (issue #8, adversarial review of PR #67).

Signing each line proves who wrote it, not that the log as a whole is the one they wrote: an old signed line
appended again, lines reordered, or the newest lines cut off would each change a ruling with every remaining
signature valid. Each line is therefore chained to the one above it, and the log's head is pinned outside it.
"""

import hashlib
import json
import os

import pytest
from test_reviewers import append, engagement, enrol, lines  # noqa: F401 - engagement is a fixture

from helpers import TODAY, enrol_reviewer, revoke_reviewer
from qsentinel import pipeline, review, reviewers
from qsentinel.decisions import DecisionStore
from qsentinel.manifest import load_manifest
from qsentinel.report import dashboard


@pytest.fixture
def two_rulings(engagement, tmp_path):  # noqa: F811
    """Alice rejects a finding as a false positive; Bob later confirms it, so it stands confirmed."""
    out, assets = engagement
    finding = assets[("Ed25519", "signature")]["id"]
    alice = enrol(out, tmp_path, "alice", ["review"])
    bob = enrol(out, tmp_path, "bob", ["review"])
    review.decide(out, finding, False, "", "looks like a false positive", signer=alice)
    review.decide(out, finding, True, "", "it is real", signer=bob)
    assert DecisionStore(out).latest("finding")[finding].ruling == "approve"
    return out, finding


def test_an_old_signed_line_appended_again_is_refused(two_rulings):
    out, _ = two_rulings
    append(out, lines(out)[4])  # Alice's rejection (line 5), replayed after Bob's confirmation
    with pytest.raises(ValueError, match="line 7: out of sequence"):
        DecisionStore(out).latest("finding")


def test_signed_lines_reordered_are_refused_even_without_the_anchor(two_rulings):
    out, _ = two_rulings
    *before, alice, bob = lines(out)  # legacy, genesis, two enrolments, then the rulings on lines 5 and 6
    (out / "decisions.jsonl").write_text("\n".join([*before, bob, alice]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="pinned in reviewers_anchor.json"):
        DecisionStore(out).latest("finding")
    (out / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="line 5: out of sequence"):
        DecisionStore(out).latest("finding")


def test_cutting_off_the_newest_line_is_refused(two_rulings):
    """Truncation leaves every remaining line and the chain intact; only the head pinned outside the log shows it."""
    out, _ = two_rulings
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"first 6 decision line\(s\), pinned in reviewers_anchor.json"):
        DecisionStore(out).latest("finding")


def test_assess_keeps_a_copy_of_the_head_so_removing_the_anchor_file_too_is_noticed(two_rulings):
    out, _ = two_rulings
    pipeline.assess(out, today=TODAY)
    assert json.loads((out / "run.json").read_text(encoding="utf-8"))["reviewers_anchor"]["log_lines"] == 6
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")
    (out / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="pinned in run.json"):
        DecisionStore(out).latest("finding")


@pytest.mark.parametrize("separator", [" ", " ", "\u0085", "\x1c"])
def test_a_line_separator_in_a_reason_keeps_the_log_readable(engagement, tmp_path, separator):  # noqa: F811
    """Text pasted into a reason can carry Unicode line separators. Splitting on them would cut a signed line
    in two and make the whole log unreadable, stopping assess and the queue for everyone."""
    out, assets = engagement
    finding = assets[("Ed25519", "signature")]["id"]
    me = enrol(out, tmp_path, "arao", ["review"])
    review.decide(out, finding, True, "", f"first{separator}second", signer=me)
    review.decide(out, assets[("RSA", "unknown")]["id"], True, "", "after it", signer=me)
    assert separator not in (out / "decisions.jsonl").read_text(encoding="utf-8")  # written escaped
    assert DecisionStore(out).latest("finding")[finding].reason == f"first{separator}second"


def test_an_older_line_with_a_raw_separator_is_still_one_line(engagement):  # noqa: F811
    out, assets = engagement
    finding = assets[("Ed25519", "signature")]["id"]
    line = json.dumps({"subject_type": "finding", "subject_id": finding, "approved": True, "by": "Old",
                       "reason": "a b", "at": "2026-01-01T00:00:00+00:00"}, ensure_ascii=False)
    append(out, line)
    assert DecisionStore(out).latest("finding")[finding].reason == "a b"


def signed(signer, out, **fields):
    """A finding ruling signed by ``signer`` and chained to the end of ``out``'s log, as `decide` would write it,
    but with any fields (such as the time) the key holder chooses."""
    line = {"subject_type": "finding", "subject_id": "abc", "approved": False, "by": signer.reviewer.name,
            "reason": "false positive", "at": "2026-01-01T00:00:00+00:00", "reviewer": signer.reviewer.id,
            "role": "review", **reviewers.chain(out / "decisions.jsonl")} | fields
    return json.dumps({**line, "sig": signer.sign(line)})


def test_a_revoked_key_cannot_write_by_backdating_its_line(two_rulings, tmp_path):
    """Revocation is for a key that may be in the wrong hands, and whoever holds it chooses the time on what it
    signs. What counts is where the line sits in the log: anything below the point of revocation is refused."""
    out, _ = two_rulings
    bob = reviewers.signer(out, "bob", tmp_path / "bob.key")
    revoke_reviewer(out, tmp_path, "bob")
    DecisionStore(out).latest("finding")  # Bob's ruling from before the revocation stands
    earliest = json.loads(lines(out)[-1])["at"]
    append(out, signed(bob, out, at=earliest))  # dated no later than his last real ruling
    with pytest.raises(ValueError, match=r"line 8: recorded after bob was revoked \(on line 7\)"):
        DecisionStore(out).latest("finding")


def test_a_signed_line_dated_before_the_one_above_it_is_refused(two_rulings, tmp_path):
    out, _ = two_rulings
    alice = reviewers.signer(out, "alice", tmp_path / "alice.key")
    append(out, signed(alice, out, at="2026-01-01T00:00:00+00:00"))
    with pytest.raises(ValueError, match="line 7: dated 2026-01-01T00:00:00\\+00:00, before the signed line above"):
        DecisionStore(out).latest("finding")
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")
    append(out, signed(alice, out, at="2999-01-01T00:00:00+00:00"))  # forward in time is how a log grows
    DecisionStore(out).latest("finding")


# --- the registry itself ---

def test_removing_the_registry_file_changes_nothing_because_the_log_holds_the_enrolments(two_rulings, tmp_path):
    """reviewers.yaml is only a copy of what the signed log says: without it, free-text names stay refused, and the
    next reviewer command writes it again."""
    out, finding = two_rulings
    (out / reviewers.FILE).unlink()
    with pytest.raises(ValueError, match="authenticates its reviewers"):
        review.decide(out, finding, False, "Mallory", "forged")
    assert DecisionStore(out).latest("finding")[finding].ruling == "approve"
    enrol_reviewer(out, tmp_path, "carol", ["review"], "Carol")
    assert reviewers.load(out).get("carol") and (out / reviewers.FILE).exists()


def without_enrolments(out):
    """Cut the log back to the lines from before anyone was enrolled, and remove the registry and anchor: what
    is left looks like an engagement that never enrolled reviewers."""
    (out / "decisions.jsonl").write_text(lines(out)[0] + "\n", encoding="utf-8")
    (out / reviewers.FILE).unlink()
    (out / reviewers.ANCHOR).unlink()


def test_cutting_out_every_enrolment_is_noticed_from_the_copies_assess_keeps(two_rulings, tmp_path):
    out, finding = two_rulings
    pipeline.assess(out, today=TODAY)
    pipeline.assess(out, today=TODAY)  # the first run is moved into history/
    without_enrolments(out)
    public = reviewers.keygen(tmp_path / "m.key")
    for where in ("run.json", "history/"):
        with pytest.raises(ValueError, match=f"pinned in {where}.*truncated or rewritten"):
            review.decide(out, finding, False, "Mallory", "forged")
        with pytest.raises(ValueError, match=f"pinned in {where}"):  # nor can a new root be started
            reviewers.enrol(out, "mallory", "M", ["signoff"], public, key=tmp_path / "m.key")
        (out / "run.json").unlink(missing_ok=True)  # the copies in history/ still show it


def test_a_pinned_root_is_the_only_registry_accepted(two_rulings, tmp_path):
    """Without a pin, someone who can rewrite every file can start over with their own key. With the root pinned
    in the manifest, the cut is noticed and a registry rooted in any other key is refused."""
    out, finding = two_rulings
    registry = reviewers.load(out)
    root, pin = registry.root, f"reviewers:\n  root: '{registry.root}'\n  engagement: '{registry.engagement}'\n"
    manifest = out / "manifest.yaml"
    original = manifest.read_text(encoding="utf-8")
    manifest.write_text(original + "reviewers:\n  root: 'ed25519:abc'\n", encoding="utf-8")
    with pytest.raises(ValueError, match="reviewers.root"):  # a mistyped pin stops the run rather than pinning nothing
        load_manifest(manifest)
    manifest.write_text(original + pin, encoding="utf-8")
    assert load_manifest(manifest).reviewers.root == root
    DecisionStore(out).latest("finding")
    without_enrolments(out)
    with pytest.raises(ValueError, match=f"the pinned root {root}"):
        review.decide(out, finding, False, "Mallory", "forged")
    (out / "manifest.yaml").write_text(original, encoding="utf-8")  # unpinned, the attacker starts over ...
    key = tmp_path / "m.key"
    reviewers.enrol(out, "mallory", "M", ["signoff"], reviewers.keygen(key), key=key)
    assert reviewers.load(out).root != root  # ... under another root, which is what clients check the report for
    manifest.write_text(original + pin, encoding="utf-8")
    with pytest.raises(ValueError, match="but the pinned root is"):
        DecisionStore(out).latest("finding")


def test_a_registry_changed_by_hand_is_refused_but_add_and_revoke_keep_it_valid(two_rulings, tmp_path):
    """Swapping in one's own key under an enrolled reviewer's id would let one sign as them."""
    out, finding = two_rulings
    enrol_reviewer(out, tmp_path, "carol", ["review"], "Carol")
    revoke_reviewer(out, tmp_path, "carol")
    DecisionStore(out).latest("finding")  # both went through the commands: still valid
    path = out / reviewers.FILE
    original = path.read_text(encoding="utf-8")
    alice_key = reviewers.load(out).get("alice").public_key
    path.write_text(original.replace(alice_key, reviewers.keygen(tmp_path / "mallory.key")), encoding="utf-8")
    with pytest.raises(ValueError, match="does not match the enrolments signed in"):
        reviewers.signer(out, "alice", tmp_path / "mallory.key")
    with pytest.raises(ValueError, match="does not match the enrolments signed in"):
        DecisionStore(out).latest("finding")
    path.write_text(original, encoding="utf-8")
    DecisionStore(out).latest("finding")


def test_a_signed_sign_off_records_the_registry_and_log_it_was_made_against(engagement, tmp_path):  # noqa: F811
    out, _ = engagement
    me = enrol(out, tmp_path, "chief", ["review", "signoff"])
    for finding in review.pending(out)[1]:
        review.decide(out, finding["id"], True, "", signer=me)
    for dimension in review.unrated(out):
        review.rate(out, dimension, 1, "", "rated for this test", signer=me)
    pipeline.assess(out, today=TODAY)
    before = reviewers.read_anchor(out)
    log = lines(out)
    review.signoff(out, "", signer=me)
    report = json.loads(lines(out)[-1])
    # Also the log's enrolments and revocations, and a hash over its line hashes, for a redacted copy (issue #69).
    commitment = {"events": reviewers.events(log),
                  "line_hashes": reviewers.line_hashes([hashlib.sha256(x.encode()).hexdigest() for x in log])}
    assert report["subject_type"] == "report" and report["anchor"] == before | commitment
    assert before["engagement"] == reviewers.load(out).engagement and before["log_lines"] == len(lines(out)) - 1


def test_the_root_of_trust_is_printed_where_a_client_can_check_it(engagement, tmp_path):  # noqa: F811
    """Without a pinned root, someone able to rewrite the whole directory can start a registry over under their
    own key. The root's fingerprint is printed in the report, the issued line and the dashboard, and kept in
    run.json, so a client who agreed the fingerprint with the assessor can see the decisions are under it."""
    out, _ = engagement
    me = enrol(out, tmp_path, "chief", ["review", "signoff"])
    registry = reviewers.load(out)
    root = registry.root
    assert root == reviewers.fingerprint(registry.get("lead").public_key)  # the first reviewer's key
    for finding in review.pending(out)[1]:
        review.decide(out, finding["id"], True, "", signer=me)
    for dimension in review.unrated(out):
        review.rate(out, dimension, 1, "", "rated for this test", signer=me)
    pipeline.assess(out, today=TODAY)
    assert json.loads((out / "run.json").read_text(encoding="utf-8"))["reviewers_root"] == {
        "engagement": registry.engagement, "fingerprint": root}
    assert f"root of trust `{root}`" in (out / "report.md").read_text(encoding="utf-8")
    assert f"root of trust <code>{root}</code>" in dashboard.render(out)
    review.signoff(out, "", signer=me)
    assert f"signed under root {root}" in (out / "report.md").read_text(encoding="utf-8").splitlines()[0]


def test_enrolling_or_revoking_does_not_re_pin_a_log_that_was_cut_short(two_rulings, tmp_path):
    """add and revoke append to the log, so they verify it first: otherwise cutting lines off and then enrolling
    someone would make the shorter log the one on record."""
    out, _ = two_rulings
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")
    pinned = r"first 6 decision line\(s\), pinned in reviewers_anchor.json"
    with pytest.raises(ValueError, match=pinned):
        enrol_reviewer(out, tmp_path, "carol", ["review"], "Carol")
    with pytest.raises(ValueError, match=pinned):
        revoke_reviewer(out, tmp_path, "bob")
    with pytest.raises(ValueError, match=pinned):
        DecisionStore(out).latest("finding")


def test_a_signer_loaded_before_revocation_records_nothing_after_it(two_rulings, tmp_path):
    """A running queue loads its reviewer once. Revoked meanwhile, it must be refused before writing: a line
    written anyway would be refused on every later read, stopping assess for everyone until removed by hand."""
    out, finding = two_rulings
    alice = reviewers.signer(out, "alice", tmp_path / "alice.key")
    revoke_reviewer(out, tmp_path, "alice")
    before = lines(out)
    with pytest.raises(ValueError, match="alice was revoked on .*; nothing was recorded"):
        review.decide(out, finding, False, "", "after revocation", signer=alice)
    assert lines(out) == before
    DecisionStore(out).latest("finding")


def test_a_decision_is_never_appended_to_a_log_that_was_cut_short(two_rulings, tmp_path):
    """Appending re-pins the log's head. Were the log not checked first, the next honest decision after a line
    was cut off would pin the shorter log, and the cut ruling would be gone without trace."""
    out, finding = two_rulings
    alice = reviewers.signer(out, "alice", tmp_path / "alice.key")  # loaded once, as a running queue does
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")  # Bob's ruling cut
    before = (out / "decisions.jsonl").read_bytes()
    with pytest.raises(ValueError, match=r"first 6 decision line\(s\), pinned in reviewers_anchor.json"):
        review.decide(out, finding, False, "", "an honest ruling", signer=alice)
    assert (out / "decisions.jsonl").read_bytes() == before


def test_a_registry_rewrite_waits_out_a_reader_holding_the_file(tmp_path, monkeypatch):
    """On Windows a reader that has reviewers.yaml open makes the replace fail for a moment; giving up at once
    would fail an honest enrolment or decision whenever someone was reading the log."""
    real, refusals = os.replace, []

    def held_twice(src, dst):
        if len(refusals) < 2:
            refusals.append(dst)
            raise PermissionError(13, "Access is denied")
        real(src, dst)

    monkeypatch.setattr(reviewers.os, "replace", held_twice)
    target = tmp_path / "reviewers.yaml"
    reviewers._replace(target, "a: 1\n")
    assert target.read_text(encoding="utf-8") == "a: 1\n"
    assert len(refusals) == 2
    assert not list(tmp_path.glob(".reviewers.yaml.*"))  # no temporary file left behind


def test_a_registry_rewrite_still_fails_loud_if_the_file_stays_held(tmp_path, monkeypatch):
    """The wait is bounded: a file held for good must raise, not hang the command."""
    def always_held(src, dst):
        raise PermissionError(13, "Access is denied")

    clock = iter(range(0, 1000, 3))
    monkeypatch.setattr(reviewers.os, "replace", always_held)
    monkeypatch.setattr(reviewers.time, "monotonic", lambda: next(clock))
    waits = []

    def sleep(seconds):
        waits.append(seconds)
        assert len(waits) < 10_000, "the retry never gave up"

    monkeypatch.setattr(reviewers.time, "sleep", sleep)
    with pytest.raises(PermissionError):
        reviewers._replace(tmp_path / "reviewers.yaml", "a: 1\n")
    assert not list(tmp_path.glob(".reviewers.yaml.*"))
