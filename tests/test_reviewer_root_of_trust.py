"""Who may enrol reviewers (review of PR #67, follow-up).

A registry anyone could write was no root of trust: someone with write access but no key could enrol
themselves, re-pin a truncated log, edit a reviewer's roles or key, or remove the registry to bring back
free-text names. Enrolments are now signed lines of the log, rooted in the first reviewer's key, and every
record of the log kept outside it must agree with it. These are those attacks, each refused.
"""

import json

import pytest
from test_reviewers import engagement, enrol, lines  # noqa: F401 - engagement is a fixture

from helpers import TODAY, lead
from qsentinel import pipeline, review, reviewers
from qsentinel.decisions import DecisionStore


@pytest.fixture
def signed_engagement(engagement, tmp_path):  # noqa: F811
    out, assets = engagement
    alice = enrol(out, tmp_path, "alice", ["review"])
    review.decide(out, assets[("Ed25519", "signature")]["id"], True, "", "real", signer=alice)
    return out, assets


def test_nobody_without_an_admin_key_can_enrol_themselves(signed_engagement, tmp_path):
    out, _ = signed_engagement
    key = tmp_path / "mallory.key"
    public = reviewers.keygen(key)
    with pytest.raises(ValueError, match="already enrols reviewers"):
        reviewers.enrol(out, "mallory", "Mallory", ["review", "signoff"], public)
    with pytest.raises(ValueError, match="already enrols reviewers"):  # nor root a second registry
        reviewers.enrol(out, "mallory", "Mallory", ["review", "signoff"], public, key=key)
    alice = reviewers.signer(out, "alice", tmp_path / "alice.key")
    with pytest.raises(reviewers.RoleError, match="does not hold the signoff role"):  # an enrolled reviewer
        reviewers.enrol(out, "mallory", "Mallory", ["review"], public, signer=alice)
    # An enrolment line written by hand, signed with the newcomer's own key, is refused on read.
    entry = {"id": "mallory", "name": "Mallory", "roles": ["signoff"], "public_key": public}
    self_signed = reviewers.Signer(reviewers.Reviewer(**entry), reviewers._private(key), lead(out, tmp_path).engagement)
    reviewers.write(out, reviewers.ENGAGEMENT_LOG, None, {"event": "enrol", "enrol": entry, "reviewer": "mallory",
                                                         "role": "signoff", "by": "Mallory",
                                                         "at": "2999-01-01T00:00:00+00:00"}, self_signed)
    (out / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="signed as mallory, who is not enrolled"):
        DecisionStore(out).latest("finding")


def test_editing_the_registry_changes_nothing_the_log_says(signed_engagement, tmp_path):
    """A role escalated, a revocation undone or a key swapped in reviewers.yaml (and the anchor recomputed to
    match) is refused: the registry is derived from the signed log, and the copy must agree with it."""
    out, assets = signed_engagement
    registry = reviewers.load(out)
    registry.get("alice").roles = ["scope", "review", "signoff"]
    reviewers._save(out, registry)
    reviewers._record_anchor(out, registry)
    with pytest.raises(ValueError, match="does not match the enrolments signed"):
        reviewers.signer(out, "alice", tmp_path / "alice.key")
    (out / reviewers.FILE).unlink()  # without the copy, alice holds what she was enrolled with
    alice = reviewers.signer(out, "alice", tmp_path / "alice.key")
    with pytest.raises(reviewers.RoleError):
        review.signoff(out, "", signer=alice)


def test_cutting_the_log_and_re_pinning_the_anchor_is_caught_by_the_copies_assess_keeps(signed_engagement):
    out, _ = signed_engagement
    pipeline.assess(out, today=TODAY)
    registry = reviewers.load(out)
    (out / "decisions.jsonl").write_text("\n".join(lines(out)[:-1]) + "\n", encoding="utf-8")
    reviewers._record_anchor(out, registry)  # the anchor file rewritten to match, without a key
    with pytest.raises(ValueError, match="pinned in run.json"):
        reviewers.load(out)
    with pytest.raises(ValueError, match="pinned in run.json"):
        DecisionStore(out).latest("finding")


def test_removing_the_registry_and_anchor_keeps_the_log_authenticated(signed_engagement, tmp_path):
    """Free-text names come back only if the log has no enrolment, and the enrolment is in the log itself."""
    out, assets = signed_engagement
    (out / reviewers.FILE).unlink()
    (out / reviewers.ANCHOR).unlink()
    assert reviewers.load(out) is not None
    with pytest.raises(ValueError, match="authenticates its reviewers"):
        review.decide(out, assets[("RSA", "unknown")]["id"], True, "Alice (lead)", "forged")
    before = lines(out)
    with pytest.raises(ValueError, match="already enrols reviewers"):  # re-enrolling would pin a forgery as legacy
        reviewers.enrol(out, "alice2", "Alice", ["review"], reviewers.keygen(tmp_path / "a2.key"),
                        key=tmp_path / "a2.key")
    assert lines(out) == before


def test_cutting_out_the_first_enrolment_alone_is_noticed(engagement, tmp_path):  # noqa: F811
    """The first enrolment is pinned in the anchor as soon as it is written, before anything else is."""
    out, _ = engagement
    lead(out, tmp_path)
    assert json.loads((out / reviewers.ANCHOR).read_text(encoding="utf-8"))["log_lines"] == len(lines(out))
    (out / "decisions.jsonl").write_text("".join(f"{line}\n" for line in lines(out)[:-1]), encoding="utf-8")
    (out / reviewers.FILE).unlink()
    with pytest.raises(ValueError, match="pinned in reviewers_anchor.json"):
        DecisionStore(out).latest("finding")


def test_an_enrolment_signed_by_a_reviewer_without_the_admin_role_is_refused(signed_engagement, tmp_path):
    out, _ = signed_engagement
    alice = reviewers.signer(out, "alice", tmp_path / "alice.key")
    entry = {"id": "mallory", "name": "Mallory", "roles": ["signoff"], "public_key": reviewers.keygen(tmp_path / "m")}
    reviewers.write(out, reviewers.ENGAGEMENT_LOG, None, {"event": "enrol", "enrol": entry, "reviewer": "alice",
                                                         "role": "review",  # the role she holds "by": "Alice",
                                                         "at": "2999-01-01T00:00:00+00:00"}, alice)
    (out / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="does not hold the signoff role this enrol needs"):
        DecisionStore(out).latest("finding")


def test_the_first_enrolment_cannot_be_edited_to_give_its_reviewer_more(signed_engagement):
    out, _ = signed_engagement
    log = lines(out)
    [index] = [i for i, line in enumerate(log) if json.loads(line).get("event") == "genesis"]
    genesis = json.loads(log[index])
    genesis["enrol"]["roles"] = ["scope", "review", "signoff"]
    log[index] = json.dumps(genesis, separators=(",", ":"))
    (out / "decisions.jsonl").write_text("".join(f"{line}\n" for line in log), encoding="utf-8")
    for name in (reviewers.FILE, reviewers.ANCHOR):
        (out / name).unlink()
    with pytest.raises(ValueError, match=f"line {index + 1}"):
        DecisionStore(out).latest("finding")


def test_a_revocation_always_says_which_line_revoked(signed_engagement, tmp_path):
    """What a revocation refuses is every line of theirs below the one that revoked them; a revocation recorded
    without that line would refuse nothing. There are no older registries to accept it from."""
    out, _ = signed_engagement
    public = reviewers.load(out).get("alice").public_key
    with pytest.raises(ValueError, match="needs both revoked and revoked_after_line"):
        reviewers.Reviewer(id="alice", name="Alice", roles=["review"], public_key=public, revoked="2026-12-06")
    with pytest.raises(ValueError, match="needs both revoked and revoked_after_line"):
        reviewers.Reviewer(id="alice", name="Alice", roles=["review"], public_key=public, revoked_after_line=5)
    path = out / reviewers.FILE
    path.write_text(path.read_text(encoding="utf-8").replace("  roles:\n  - review\n",
                                                             "  revoked: '2026-12-06'\n  roles:\n  - review\n", 1),
                    encoding="utf-8")
    assert "revoked:" in path.read_text(encoding="utf-8")
    with pytest.raises(ValueError, match="not a valid reviewer registry"):
        DecisionStore(out).latest("finding")
