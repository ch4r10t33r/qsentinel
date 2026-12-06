"""The signed decision log as a record (issue #8, adversarial review of PR #67).

Signing each line proves who wrote it, not that the log as a whole is the one they wrote: an old signed line
appended again, lines reordered, or the newest lines cut off would each change a ruling with every remaining
signature valid. Each line is therefore chained to the one above it, and the log's head is pinned outside it.
"""

import json

import pytest
from test_reviewers import append, engagement, enrol, lines  # noqa: F401 - engagement is a fixture

from helpers import TODAY
from qsentinel import pipeline, review, reviewers
from qsentinel.decisions import DecisionStore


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
    append(out, lines(out)[1])  # Alice's rejection, replayed after Bob's confirmation
    with pytest.raises(ValueError, match="line 4: out of sequence"):
        DecisionStore(out).latest("finding")


def test_signed_lines_reordered_are_refused_even_without_the_anchor(two_rulings):
    out, _ = two_rulings
    legacy, alice, bob = lines(out)
    (out / "decisions.jsonl").write_text("\n".join([legacy, bob, alice]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="pinned in reviewers_anchor.json"):
        DecisionStore(out).latest("finding")
    (out / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="line 2: out of sequence"):
        DecisionStore(out).latest("finding")


def test_cutting_off_the_newest_line_is_refused(two_rulings):
    """Truncation leaves every remaining line and the chain intact; only the head pinned outside the log shows it."""
    out, _ = two_rulings
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match=r"first 3 decision line\(s\), pinned in reviewers_anchor.json"):
        DecisionStore(out).latest("finding")


def test_assess_keeps_a_copy_of_the_head_so_removing_the_anchor_file_too_is_noticed(two_rulings):
    out, _ = two_rulings
    pipeline.assess(out, today=TODAY)
    assert json.loads((out / "run.json").read_text(encoding="utf-8"))["reviewers_anchor"]["log_lines"] == 3
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")
    (out / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="pinned in reviewers_anchor.json"):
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
    reviewers.revoke(out, "bob")
    DecisionStore(out).latest("finding")  # Bob's ruling from before the revocation stands
    earliest = json.loads(lines(out)[-1])["at"]
    append(out, signed(bob, out, at=earliest))  # dated no later than his last real ruling
    with pytest.raises(ValueError, match=r"line 4: recorded after bob was revoked \(the log had 3 line"):
        DecisionStore(out).latest("finding")


def test_a_signed_line_dated_before_the_one_above_it_is_refused(two_rulings, tmp_path):
    out, _ = two_rulings
    alice = reviewers.signer(out, "alice", tmp_path / "alice.key")
    append(out, signed(alice, out, at="2026-01-01T00:00:00+00:00"))
    with pytest.raises(ValueError, match="line 4: dated 2026-01-01T00:00:00\\+00:00, before the signed line above"):
        DecisionStore(out).latest("finding")
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")
    append(out, signed(alice, out, at="2999-01-01T00:00:00+00:00"))  # forward in time is how a log grows
    DecisionStore(out).latest("finding")


# --- the registry itself ---

def test_removing_the_registry_does_not_bring_back_free_text_names(two_rulings, tmp_path):
    out, finding = two_rulings
    (out / reviewers.FILE).unlink()
    with pytest.raises(ValueError, match="reviewers.yaml has been removed"):
        review.decide(out, finding, False, "Mallory", "forged")
    with pytest.raises(ValueError, match="reviewers.yaml has been removed"):
        DecisionStore(out).latest("finding")
    # Nor can a new registry be started over the old log, pinning whatever was written as legacy.
    with pytest.raises(ValueError, match="reviewers.yaml has been removed"):
        reviewers.enrol(out, "alice", "Alice", ["review"], reviewers.keygen(tmp_path / "mallory.key"))


def test_assess_keeps_the_registry_anchor_so_removing_both_files_is_still_noticed(two_rulings):
    out, finding = two_rulings
    pipeline.assess(out, today=TODAY)
    anchor = json.loads((out / "run.json").read_text(encoding="utf-8"))["reviewers_anchor"]
    assert anchor["engagement"] == reviewers.load(out).engagement
    (out / reviewers.FILE).unlink()
    (out / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="reviewers.yaml has been removed"):
        review.decide(out, finding, False, "Mallory", "forged")


def test_a_registry_changed_by_hand_is_refused_but_add_and_revoke_keep_it_valid(two_rulings, tmp_path):
    """Swapping in one's own key under an enrolled reviewer's id would let one sign as them."""
    out, finding = two_rulings
    reviewers.enrol(out, "carol", "Carol", ["review"], reviewers.keygen(tmp_path / "carol.key"))
    reviewers.revoke(out, "carol")
    DecisionStore(out).latest("finding")  # both went through the commands: still valid
    path = out / reviewers.FILE
    original = path.read_text(encoding="utf-8")
    alice_key = reviewers.load(out).get("alice").public_key
    path.write_text(original.replace(alice_key, reviewers.keygen(tmp_path / "mallory.key")), encoding="utf-8")
    with pytest.raises(ValueError, match="changed other than by `qsentinel reviewer add` or `revoke`"):
        reviewers.signer(out, "alice", tmp_path / "mallory.key")
    with pytest.raises(ValueError, match="changed other than by"):
        DecisionStore(out).latest("finding")
    path.write_text(original, encoding="utf-8")
    DecisionStore(out).latest("finding")


def test_a_signed_sign_off_records_the_registry_and_log_it_was_made_against(engagement, tmp_path):  # noqa: F811
    out, _ = engagement
    me = enrol(out, tmp_path, "lead", ["review", "signoff"])
    for finding in review.pending(out)[1]:
        review.decide(out, finding["id"], True, "", signer=me)
    for dimension in review.unrated(out):
        review.rate(out, dimension, 1, "", "rated for this test", signer=me)
    pipeline.assess(out, today=TODAY)
    before = reviewers.read_anchor(out)
    review.signoff(out, "", signer=me)
    report = json.loads(lines(out)[-1])
    assert report["subject_type"] == "report" and report["anchor"] == before
    assert before["engagement"] == reviewers.load(out).engagement and before["log_lines"] == len(lines(out)) - 1


def test_enrolling_or_revoking_does_not_re_pin_a_log_that_was_cut_short(two_rulings, tmp_path):
    """add and revoke do not read the log, so they must not move its pinned head: otherwise cutting lines off
    and then enrolling someone would make the shorter log the one on record."""
    out, _ = two_rulings
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")
    reviewers.enrol(out, "carol", "Carol", ["review"], reviewers.keygen(tmp_path / "carol.key"))
    reviewers.revoke(out, "carol")
    with pytest.raises(ValueError, match=r"first 3 decision line\(s\), pinned in reviewers_anchor.json"):
        DecisionStore(out).latest("finding")


def test_a_signer_loaded_before_revocation_records_nothing_after_it(two_rulings, tmp_path):
    """A running queue loads its reviewer once. Revoked meanwhile, it must be refused before writing: a line
    written anyway would be refused on every later read, stopping assess for everyone until removed by hand."""
    out, finding = two_rulings
    alice = reviewers.signer(out, "alice", tmp_path / "alice.key")
    reviewers.revoke(out, "alice")
    before = lines(out)
    with pytest.raises(ValueError, match="alice was revoked on .*; nothing was recorded"):
        review.decide(out, finding, False, "", "after revocation", signer=alice)
    assert lines(out) == before
    DecisionStore(out).latest("finding")
