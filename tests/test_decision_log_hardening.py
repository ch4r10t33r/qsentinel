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
