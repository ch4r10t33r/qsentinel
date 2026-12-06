"""Authenticated reviewers and roles (issue #8).

A sign-off is only worth something if it says who signed and that they were entitled to. So once an engagement
enrols reviewers, every decision must be signed by an enrolled key holding the role for that gate, and the log
must refuse anything else: an unsigned line, a changed line, a role claimed but not held, a line copied from
another engagement. Engagements recorded before this keep working with their free-text names, and their old
decisions stay in force but can no longer be added to or edited.
"""

import json
import subprocess
import sys

import pytest

from helpers import TODAY, enrol_reviewer, inventory, lead, revoke_reviewer, run, system
from qsentinel import pipeline, review, reviewers
from qsentinel.decisions import DecisionStore
from qsentinel.reviewers import RoleError


@pytest.fixture
def engagement(tmp_path):
    """The sample engagement, assessed, with a legacy (free-text) ruling already recorded on one finding."""
    assets, _, out = run(tmp_path, [system()])
    legacy = assets[("RSA", "unknown")]
    review.decide(out, legacy["id"], True, "Old Reviewer", "seen in code review")
    return out, assets


def enrol(out, tmp_path, reviewer_id, roles, name=None):
    return enrol_reviewer(out, tmp_path, reviewer_id, roles, name)


def lines(out):
    return (out / "decisions.jsonl").read_text(encoding="utf-8").splitlines()


def append(out, line):
    with (out / "decisions.jsonl").open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def test_without_enrolled_reviewers_free_text_names_still_work(engagement):
    out, assets = engagement
    assert not (out / reviewers.FILE).exists()
    review.decide(out, assets[("Ed25519", "signature")]["id"], True, "Anyone At All")
    pipeline.assess(out, today=TODAY)
    assert inventory(out)[("Ed25519", "signature")]["decided_by"] == "Anyone At All"


def test_enrolling_keeps_earlier_decisions_in_force_but_closes_the_log_to_unsigned_ones(engagement, tmp_path):
    """Earlier rulings were valid when made; re-doing them would be churn. But after enrolment, a free-text name
    is exactly what this exists to stop, whether it arrives through the API or is appended by hand."""
    out, assets = engagement
    enrol(out, tmp_path, "arao", ["review"])
    pipeline.assess(out, today=TODAY)
    assert inventory(out)[("RSA", "unknown")]["decided_by"] == "Old Reviewer"  # the legacy ruling still applies

    with pytest.raises(ValueError, match="authenticates its reviewers"):
        review.decide(out, assets[("Ed25519", "signature")]["id"], True, "Anyone At All")
    legacy_line = lines(out)[0]
    append(out, legacy_line.replace("Old Reviewer", "Hand Written"))
    with pytest.raises(ValueError, match="line 4: not signed by an enrolled reviewer"):
        DecisionStore(out).latest("finding")


def test_a_legacy_decision_cannot_be_edited_after_enrolment(engagement, tmp_path):
    out, _ = engagement
    enrol(out, tmp_path, "arao", ["review"])
    edited = [lines(out)[0].replace("seen in code review", "anything"), *lines(out)[1:]]
    (out / "decisions.jsonl").write_text("\n".join(edited) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="pinned in reviewers_anchor.json, have been removed or changed"):
        DecisionStore(out).latest("finding")
    (out / reviewers.ANCHOR).unlink()  # and the first enrolment's own pin, without the anchor
    with pytest.raises(ValueError, match="recorded before reviewers were enrolled have been changed"):
        DecisionStore(out).latest("finding")


def test_a_signed_decision_names_the_enrolled_reviewer_and_applies(engagement, tmp_path):
    out, assets = engagement
    asha = enrol(out, tmp_path, "arao", ["review"], name="Asha Rao")
    target = assets[("Ed25519", "signature")]["id"]
    d = review.accept(out, target, "ignored when signed", "verifies webhooks only", signer=asha)
    assert (d.by, d.reviewer, d.role) == ("Asha Rao", "arao", "review") and d.sig
    pipeline.assess(out, today=TODAY)
    after = inventory(out)[("Ed25519", "signature")]
    assert after["review"] == "accepted" and after["decided_by"] == "Asha Rao"


@pytest.mark.parametrize("roles,action", [
    (["scope", "signoff"], lambda out, s, ids: review.decide(out, ids["finding"], True, "", signer=s)),
    (["review", "signoff"], lambda out, s, ids: review.decide(out, ids["target"], True, "", signer=s)),
    (["scope"], lambda out, s, ids: review.rate(out, "plan", 1, "", "a plan exists", signer=s)),
    (["scope"], lambda out, s, ids: review.cover(out, "code_signing", "", "interviewed", signer=s)),
    (["scope", "review"], lambda out, s, ids: review.signoff(out, "", signer=s)),
])
def test_each_gate_needs_its_own_role(engagement, tmp_path, roles, action):
    """Scope approval, finding review and sign-off are different responsibilities; holding one must not grant
    another, and nothing may be written when the role is missing."""
    out, assets = engagement
    (out / "proposals.json").write_text(json.dumps([{"id": "p1", "system": "payments", "collector": "source_code",
                                                     "target": "x", "in_scope": True, "rationale": "r"}]))
    someone = enrol(out, tmp_path, "someone", roles)
    before = lines(out)
    with pytest.raises(RoleError):
        action(out, someone, {"finding": assets[("RSA", "unknown")]["id"], "target": "p1"})
    assert lines(out) == before


def test_a_changed_signed_line_is_refused(engagement, tmp_path):
    out, assets = engagement
    asha = enrol(out, tmp_path, "arao", ["review"])
    review.decide(out, assets[("Ed25519", "signature")]["id"], False, "", "false positive", signer=asha)
    signed = lines(out)[-1]
    (out / "decisions.jsonl").write_text("\n".join([*lines(out)[:-1], signed.replace('"approved":false', '"approved":true')]) + "\n",
                                         encoding="utf-8")
    with pytest.raises(ValueError, match="pinned in reviewers_anchor.json, have been removed or changed"):
        DecisionStore(out).latest("finding")
    (out / reviewers.ANCHOR).unlink()  # the signature alone still refuses it
    with pytest.raises(ValueError, match="signature does not match"):
        DecisionStore(out).latest("finding")


def test_a_role_cannot_be_claimed_by_signing_it_oneself(engagement, tmp_path):
    """A reviewer holds a key, so they can sign any line they like. What they sign must still be checked against
    the roles the registry gives them."""
    out, _ = engagement
    asha = enrol(out, tmp_path, "arao", ["review"], name="Asha Rao")
    fields = {"subject_type": "report", "subject_id": "x" * 64, "approved": True, "level": None, "by": "Asha Rao",
              "reason": "", "at": "2026-12-06T00:00:00+00:00", "reviewer": "arao", "role": "signoff"}
    append(out, json.dumps({**fields, "sig": asha.sign(fields)}))
    with pytest.raises(ValueError, match="does not hold the signoff role"):
        DecisionStore(out).latest("report")


def test_a_reviewer_cannot_sign_under_someone_elses_name(engagement, tmp_path):
    out, assets = engagement
    asha = enrol(out, tmp_path, "arao", ["review"], name="Asha Rao")
    fields = {"subject_type": "finding", "subject_id": assets[("Ed25519", "signature")]["id"], "approved": True,
              "level": None, "by": "The CISO", "reason": "", "at": "2026-12-06T00:00:00+00:00", "reviewer": "arao",
              "role": "review"}
    append(out, json.dumps({**fields, "sig": asha.sign(fields)}))
    with pytest.raises(ValueError, match="not arao's enrolled name"):
        DecisionStore(out).latest("finding")


def test_a_signed_line_cannot_be_replayed_into_another_engagement(engagement, tmp_path):
    """The same reviewer, with the same key, enrolled in two engagements: a line signed in one must not count in
    the other, where nobody made that decision."""
    out, assets = engagement
    key = tmp_path / "shared.key"
    public = reviewers.keygen(key)
    enrol_reviewer(out, tmp_path, "arao", ["review"], "Asha Rao", key=key, public=public)
    review.decide(out, assets[("Ed25519", "signature")]["id"], True, "", signer=reviewers.signer(out, "arao", key))
    other = tmp_path / "other"
    other.mkdir()
    enrol_reviewer(other, tmp_path, "arao", ["review"], "Asha Rao", key=key, public=public)
    append(other, lines(out)[-1])
    with pytest.raises(ValueError, match="signature does not match"):
        DecisionStore(other).latest("finding")


def test_only_the_enrolled_key_signs_and_a_revoked_reviewer_cannot(engagement, tmp_path):
    out, _ = engagement
    enrol(out, tmp_path, "arao", ["review"])
    stranger = tmp_path / "stranger.key"
    reviewers.keygen(stranger)
    with pytest.raises(ValueError, match="not the key enrolled for arao"):
        reviewers.signer(out, "arao", stranger)
    with pytest.raises(ValueError, match="not an enrolled reviewer"):
        reviewers.signer(out, "nobody", stranger)
    revoke_reviewer(out, tmp_path, "arao")
    with pytest.raises(ValueError, match="revoked"):
        reviewers.signer(out, "arao", tmp_path / "arao.key")


def test_a_decision_dated_after_revocation_is_refused(engagement, tmp_path):
    out, assets = engagement
    asha = enrol(out, tmp_path, "arao", ["review"], name="Asha Rao")
    review.decide(out, assets[("Ed25519", "signature")]["id"], True, "", signer=asha)
    DecisionStore(out).latest("finding")  # made while enrolled: valid
    revoke_reviewer(out, tmp_path, "arao")
    DecisionStore(out).latest("finding")  # and still valid after revocation
    fields = {"subject_type": "finding", "subject_id": "abc", "approved": True, "level": None, "by": "Asha Rao",
              "reason": "", "at": "2999-01-01T00:00:00+00:00", "reviewer": "arao", "role": "review"}
    append(out, json.dumps({**fields, "sig": asha.sign(fields)}))  # the key leaked, or was kept
    with pytest.raises(ValueError, match="after arao was revoked"):
        DecisionStore(out).latest("finding")


def test_an_encrypted_key_needs_its_passphrase(engagement, tmp_path, monkeypatch):
    out, _ = engagement
    monkeypatch.setenv(reviewers.PASSPHRASE_ENV, "correct horse")
    key = tmp_path / "locked.key"
    enrol_reviewer(out, tmp_path, "arao", ["review"], "Asha Rao", key=key)
    assert b"ENCRYPTED" in key.read_bytes()
    assert reviewers.signer(out, "arao", key).reviewer.id == "arao"
    monkeypatch.delenv(reviewers.PASSPHRASE_ENV)
    with pytest.raises(ValueError, match="encrypted"):
        reviewers.signer(out, "arao", key)


def test_keygen_never_overwrites_a_key(tmp_path):
    key = tmp_path / "k"
    reviewers.keygen(key)
    with pytest.raises(ValueError, match="already exists"):
        reviewers.keygen(key)


def test_one_key_per_reviewer_and_one_id_per_identity(engagement, tmp_path):
    out, _ = engagement
    public = reviewers.keygen(tmp_path / "k")
    enrol_reviewer(out, tmp_path, "arao", ["review"], "Asha Rao", key=tmp_path / "k", public=public)
    with pytest.raises(ValueError, match="already enrolled"):
        reviewers.enrol(out, "bob", "Bob", ["review"], public, signer=lead(out, tmp_path))
    with pytest.raises(ValueError, match="already enrolled"):
        reviewers.enrol(out, "arao", "Asha Rao", ["signoff"], reviewers.keygen(tmp_path / "k2"), signer=lead(out, tmp_path))


def cli(*args):
    return subprocess.run([sys.executable, "-m", "qsentinel.cli", *map(str, args)], capture_output=True, text=True)


def test_the_cli_takes_a_free_text_name_or_an_enrolled_key_never_both(engagement, tmp_path):
    out, assets = engagement
    finding = assets[("Ed25519", "signature")]["id"]
    refused = cli("decide", out, finding, "approve", "--as", "arao", "--key", tmp_path / "none.key")
    assert refused.returncode == 1 and "no enrolled reviewers" in refused.stderr

    key = tmp_path / "arao.key"
    made = cli("reviewer", "keygen", "-o", key)
    public = made.stdout.strip().splitlines()[-1]
    refused = cli("reviewer", "add", out, "--id", "arao", "--name", "Asha Rao", "--role", "review",
                  "--public-key", public)
    assert refused.returncode == 1 and "root of trust" in refused.stderr  # the first enrolment needs its own key
    added = cli("reviewer", "add", out, "--id", "arao", "--name", "Asha Rao", "--role", "review", "--key", key)
    assert added.returncode == 0 and "Root of trust: ed25519:" in added.stdout, added.stderr
    refused = cli("decide", out, finding, "approve", "--by", "Asha Rao")
    assert refused.returncode == 1 and "instead of --by" in refused.stderr
    done = cli("decide", out, finding, "approve", "--as", "arao", "--key", key)
    assert done.returncode == 0, done.stderr
    assert json.loads(lines(out)[-1])["reviewer"] == "arao"
    refused = cli("signoff", out, "--as", "arao", "--key", key)
    assert refused.returncode == 1 and "does not hold the signoff role" in refused.stderr
