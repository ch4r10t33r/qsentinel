"""Signed knowledge-base decisions (issue #8, for intel packs).

A knowledge-base release changes every client's scores, so who accepted each change must be as trustworthy as
who signed off a report. An intel pack enrols its own reviewers, holding the ``knowledge`` role; once it does,
every proposal decision must be signed by one of them, and a release includes only changes whose acceptance is
signed so, or was recorded before the first enrolment. A pack without reviewers works as it always did.
"""

import hashlib
import json

import pytest
import yaml
from test_agent_gaps import pack
from test_kb_release import BREAK, HQC, cli, next_version

from helpers import enrol_reviewer, lead, revoke_reviewer
from qsentinel import reviewers
from qsentinel.intel import proposals
from qsentinel.knowledge import load_kb


@pytest.fixture
def kb_pack(tmp_path):
    (tmp_path / "pack").mkdir()
    return pack(tmp_path / "pack")


def enrol(directory, tmp_path, reviewer_id="arao", name="Asha Rao", roles=("knowledge",), key=None, public=None):
    """Enrol a reviewer with a new key, or with ``key`` and its ``public`` key, and load them as a signer."""
    if key is None:
        key = tmp_path / f"{reviewer_id}.key"
        public = reviewers.keygen(key)
    return enrol_reviewer(directory, tmp_path, reviewer_id, roles, name, key=key, public=public)


def log(directory):
    return (directory / proposals.DECISIONS).read_text(encoding="utf-8").splitlines()


def decisions_in(directory):
    """The log's decision lines, leaving out the enrolments recorded in it."""
    return [line for line in log(directory) if "event" not in json.loads(line)]


def rewrite(directory, lines):
    (directory / proposals.DECISIONS).write_text("".join(line + "\n" for line in lines), encoding="utf-8")


def append(directory, line):
    with (directory / proposals.DECISIONS).open("a", encoding="utf-8") as f:
        f.write(line + "\n")


def signed_line(signer, proposal_id, after=None, **overrides):
    """A proposal decision as `decide` writes it, signed by ``signer`` for whatever registry it was loaded from,
    chained to the end of the log in ``after`` (a pack directory), or as the first line."""
    place = reviewers.chain(after / proposals.DECISIONS) if after else {"seq": 1, "prev": hashlib.sha256(b"").hexdigest()}
    fields = {"id": proposal_id, "accepted": False, "applied": False, "by": signer.reviewer.name, "reason": "",
              "at": "2026-12-06T00:00:00+00:00", "change_sha256": "0" * 64, "reviewer": signer.reviewer.id,
              "role": "knowledge", **place} | overrides
    fields["sig"] = signer.sign(fields)
    return json.dumps(fields)


# --- without reviewers: unchanged ---

def test_a_pack_without_reviewers_still_takes_free_text_names_and_writes_the_old_line(kb_pack, tmp_path):
    directory, ids = kb_pack
    proposals.decide(directory, ids[BREAK], True, "Asha Rao", "CIRG verified")
    assert set(json.loads(log(directory)[0])) == {"id", "accepted", "applied", "by", "reason", "at"}
    notes = proposals.release(directory, next_version(), tmp_path / "rel", "Release Manager")
    assert notes["changes"][0]["accepted_by"] == "Asha Rao" and "approval" not in notes["changes"][0]
    assert "released_by_reviewer" not in notes


# --- enrolment ---

def test_a_pack_enrols_only_knowledge_reviewers_and_an_engagement_never_does(kb_pack, tmp_path):
    """The roles gate different things: a findings reviewer is not thereby entitled to change the knowledge base
    every client is scored against, and a knowledge reviewer has no say over an engagement."""
    directory, ids = kb_pack
    with pytest.raises(ValueError, match="review is not a role in an intel pack"):
        enrol(directory, tmp_path, "crao", roles=("review",))
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    with pytest.raises(ValueError, match="knowledge is not a role in an engagement"):
        enrol(engagement, tmp_path, "brao", roles=("knowledge",))
    enrol(directory, tmp_path)
    assert reviewers.load(directory).log == proposals.DECISIONS
    # A registry edited by hand to give a pack reviewer another role is refused: the log says what they hold.
    path = directory / reviewers.FILE
    path.write_text(path.read_text(encoding="utf-8").replace("- knowledge", "- review"), encoding="utf-8")
    with pytest.raises(ValueError, match="does not match the enrolments signed"):
        reviewers.signer(directory, "arao", tmp_path / "arao.key")
    path.unlink()
    # Nor can a signed enrolment give a pack reviewer a role a pack does not have.
    boss = lead(directory, tmp_path)
    entry = {"id": "crao", "name": "C", "roles": ["review"], "public_key": reviewers.keygen(tmp_path / "c.key")}
    reviewers.write(directory, reviewers.PACK_LOG, None, {"event": "enrol", "enrol": entry, "reviewer": "lead",
                                                         "role": "knowledge", "by": boss.reviewer.name,
                                                         "at": "2999-01-01T00:00:00+00:00"}, boss)
    with pytest.raises(ValueError, match="line 3: enrols roles an intel pack does not have"):
        proposals.load(directory)


def test_enrolment_keeps_earlier_decisions_in_force_but_refuses_free_text_and_edits(kb_pack, tmp_path):
    directory, ids = kb_pack
    proposals.decide(directory, ids[BREAK], True, "Old Reviewer", "CIRG verified")
    enrol(directory, tmp_path)
    status = {p["id"]: p for p in proposals.load(directory)}[ids[BREAK]]
    assert (status["status"], status["approval"], status["decided_by"]) == ("accepted", "legacy", "Old Reviewer")

    with pytest.raises(ValueError, match="authenticates its reviewers"):
        proposals.decide(directory, ids[HQC], True, "Anyone At All")
    assert len(decisions_in(directory)) == 1 and not any(e["id"] == ids[HQC] for e in yaml.safe_load(
        (directory / proposals.OVERLAY).read_text(encoding="utf-8"))["applied"])  # nothing written when refused

    rewrite(directory, [log(directory)[0].replace("CIRG verified", "anything"), *log(directory)[1:]])
    with pytest.raises(ValueError, match="pinned in reviewers_anchor.json, have been removed or changed"):
        proposals.load(directory)
    (directory / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="recorded before reviewers were enrolled have been changed"):
        proposals.load(directory)


def test_a_signed_decision_names_the_reviewer_and_is_accepted(kb_pack, tmp_path):
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    decision = proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    line = json.loads(log(directory)[-1])
    assert (line["by"], line["reviewer"], line["role"]) == ("Asha Rao", "arao", "knowledge") and line["sig"]
    assert decision["by"] == "Asha Rao"
    status = {p["id"]: p for p in proposals.load(directory)}[ids[BREAK]]
    assert (status["approval"], status["decided_by_reviewer"]) == ("signed", "arao")


# --- lines the log refuses, each named ---

@pytest.mark.parametrize("tamper, problem", [
    ("forged", "line 4: the signature does not match arao's key"),
    ("edited", "line 3: the signature does not match arao's key"),
    ("unsigned", "line 4: not signed by an enrolled reviewer"),
    ("wrong role", "line 4: arao does not hold the knowledge role"),
    ("not enrolled", "line 4: signed as mallory, who is not enrolled"),
    ("renamed", "line 4: recorded under the name 'Someone Else'"),
])
def test_a_line_not_signed_by_a_knowledge_reviewer_is_refused_and_named(kb_pack, tmp_path, tamper, problem):
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    first = json.loads(log(directory)[-1])
    if tamper == "forged":
        append(directory, json.dumps(first | {"id": ids[HQC], "sig": first["sig"]}))
    elif tamper == "edited":
        rewrite(directory, [*log(directory)[:-1], json.dumps(first | {"reason": "edited"})])
        (directory / reviewers.ANCHOR).unlink()  # caught by the anchor too; here, by the signature
    elif tamper == "unsigned":
        append(directory, json.dumps({"id": ids[HQC], "accepted": False, "applied": False, "by": "Asha Rao",
                                      "reason": "", "at": first["at"]}))
    elif tamper == "wrong role":
        append(directory, signed_line(me, ids[HQC], directory, role="review"))
    elif tamper == "not enrolled":
        append(directory, signed_line(me, ids[HQC], directory, reviewer="mallory"))
    else:
        append(directory, signed_line(me, ids[HQC], directory, by="Someone Else"))
    with pytest.raises(ValueError, match=problem):
        proposals.load(directory)


def test_a_revoked_reviewer_decisions_before_revocation_stand_and_later_ones_are_refused(kb_pack, tmp_path):
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    revoke_reviewer(directory, tmp_path, "arao")
    assert {p["id"]: p["status"] for p in proposals.load(directory)}[ids[BREAK]] == "accepted"
    with pytest.raises(ValueError, match="revoked"):
        reviewers.signer(directory, "arao", tmp_path / "arao.key")
    append(directory, signed_line(me, ids[HQC], directory, at="2999-01-01T00:00:00+00:00"))  # a key kept after revocation
    with pytest.raises(ValueError, match="line 5: recorded after arao was revoked"):
        proposals.load(directory)


def test_a_line_signed_for_an_engagement_or_another_pack_is_refused_here(kb_pack, tmp_path):
    """The same person, with the same key, may review an engagement and a pack. A line they signed there must not
    count here: the signature binds each registry's own random id."""
    directory, ids = kb_pack
    key = tmp_path / "shared.key"
    public = reviewers.keygen(key)
    here = enrol(directory, tmp_path, key=key, public=public)
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    there = enrol(engagement, tmp_path, roles=("review",), key=key, public=public)
    (tmp_path / "other").mkdir()
    other_pack, _ = pack(tmp_path / "other")
    elsewhere = enrol(other_pack, tmp_path, key=key, public=public)
    assert here.reviewer.public_key == there.reviewer.public_key == elsewhere.reviewer.public_key

    with pytest.raises(ValueError, match="another intel pack's or engagement's"):
        proposals.decide(directory, ids[BREAK], True, "", signer=there)
    original = log(directory)
    for replayed in (signed_line(there, ids[BREAK], directory), signed_line(elsewhere, ids[BREAK], directory)):
        append(directory, replayed)
        with pytest.raises(ValueError, match="line 3: the signature does not match arao's key"):
            proposals.load(directory)
        rewrite(directory, original)
    # The same fields signed for this pack are accepted: only the binding differs.
    append(directory, signed_line(here, ids[BREAK], directory, at="2999-01-01T00:00:00+00:00"))
    assert {p["id"]: p["status"] for p in proposals.load(directory)}[ids[BREAK]] == "rejected"


# --- releases ---

def test_a_release_names_the_verified_approver_and_is_made_by_a_knowledge_reviewer(kb_pack, tmp_path):
    directory, ids = kb_pack
    proposals.decide(directory, ids[HQC], True, "Old Reviewer", "FIPS 207 final")  # before enrolment: legacy
    me = enrol(directory, tmp_path)
    proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    with pytest.raises(ValueError, match="authenticates its reviewers"):
        proposals.release(directory, next_version(), tmp_path / "rel", "Release Manager")
    notes = proposals.release(directory, next_version(), tmp_path / "rel", "", signer=me)
    assert (notes["released_by"], notes["released_by_reviewer"]) == ("Asha Rao", "arao")
    assert [(c["id"], c["accepted_by"], c["accepted_by_reviewer"], c["approval"]) for c in notes["changes"]] == [
        (ids[HQC], "Old Reviewer", None, "legacy"), (ids[BREAK], "Asha Rao", "arao", "signed")]


def test_a_release_refuses_an_approval_appended_unsigned_after_enrolment(kb_pack, tmp_path):
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    # An acceptance written by hand, with its overlay entry, as `decide --by` would have.
    proposal = {p["id"]: p for p in proposals.load(directory)}[ids[HQC]]
    append(directory, json.dumps({"id": ids[HQC], "accepted": True, "applied": True, "by": "Mallory",
                                  "reason": "", "at": "2026-12-06T00:00:00+00:00"}))
    overlay = yaml.safe_load((directory / proposals.OVERLAY).read_text(encoding="utf-8"))
    overlay["applied"].append({"id": ids[HQC], "item_url": proposal["item_url"], "change_type": proposal["change_type"],
                               "change": proposal["change"], "by": "Mallory", "at": "2026-12-06T00:00:00+00:00"})
    (directory / proposals.OVERLAY).write_text(yaml.safe_dump(overlay, sort_keys=False), encoding="utf-8")
    with pytest.raises(ValueError, match="line 4: not signed by an enrolled reviewer"):
        proposals.release(directory, next_version(), tmp_path / "rel", "", signer=me)
    assert not (tmp_path / "rel").exists()


def _add_to_overlay(directory, proposal, **overrides):
    overlay = yaml.safe_load((directory / proposals.OVERLAY).read_text(encoding="utf-8"))
    overlay["applied"].append({"id": proposal["id"], "item_url": proposal["item_url"],
                               "change_type": proposal["change_type"], "change": proposal["change"],
                               "by": "Asha Rao", "at": "2026-12-06T00:00:00+00:00"} | overrides)
    (directory / proposals.OVERLAY).write_text(yaml.safe_dump(overlay, sort_keys=False), encoding="utf-8")


def test_a_release_refuses_an_overlay_change_nobody_signed_for(kb_pack, tmp_path):
    """The overlay is a plain file. A change slipped into it, or altered after it was accepted, has no signed
    acceptance behind it, however the log reads."""
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    by_id = {p["id"]: p for p in proposals.load(directory)}
    rel = tmp_path / "rel"

    _add_to_overlay(directory, by_id[ids[HQC]])  # never decided
    with pytest.raises(ValueError, match=f"proposal {ids[HQC]} cannot be released: .* not an applied acceptance"):
        proposals.release(directory, next_version(), rel, "", signer=me)

    # Undo, then alter the accepted change in the overlay and in the proposals file alike.
    overlay = yaml.safe_load((directory / proposals.OVERLAY).read_text(encoding="utf-8"))
    overlay["applied"] = [e for e in overlay["applied"] if e["id"] == ids[BREAK]]
    overlay["applied"][0]["change"]["set"]["broken"]["max_bits"] = 4096
    (directory / proposals.OVERLAY).write_text(yaml.safe_dump(overlay, sort_keys=False), encoding="utf-8")
    with pytest.raises(ValueError, match="is not the proposal that was accepted"):
        proposals.release(directory, next_version(), rel, "", signer=me)
    found = json.loads((directory / proposals.PROPOSALS).read_text(encoding="utf-8"))
    next(p for p in found if p["id"] == ids[BREAK])["change"]["set"]["broken"]["max_bits"] = 4096
    (directory / proposals.PROPOSALS).write_text(json.dumps(found), encoding="utf-8")
    with pytest.raises(ValueError, match="is not the one arao signed for"):
        proposals.release(directory, next_version(), rel, "", signer=me)
    assert not rel.exists()


# --- the command line ---

def test_the_cli_enrols_pack_reviewers_and_decides_and_releases_signed(kb_pack, tmp_path):
    directory, ids = kb_pack
    key = tmp_path / "arao.key"
    public = cli("reviewer", "keygen", "-o", str(key)).stdout.strip().splitlines()[-1]
    added = cli("reviewer", "add", str(directory), "--id", "arao", "--name", "Asha Rao", "--role", "knowledge",
                "--public-key", public, "--key", str(key)).stdout  # the first reviewer signs with their own key
    assert f"Root of trust: {reviewers.fingerprint(public)}" in added

    refused = cli("intel", "decide", str(directory), ids[BREAK], "accept", "--by", "Asha Rao", check=False)
    assert refused.returncode == 1 and "use --as <id> --key <file> instead of --by" in refused.stderr
    shown = cli("intel", "decide", str(directory), ids[BREAK], "accept", "--as", "arao", "--key", str(key)).stdout
    assert "accepted by Asha Rao" in shown
    (tmp_path / "eng").mkdir()
    refused = cli("decide", str(tmp_path / "eng"), ids[HQC], "approve", "--by", "Asha Rao", "--intel", str(directory),
                  check=False)
    assert refused.returncode == 1 and "this intel pack authenticates its reviewers" in refused.stderr
    cli("decide", str(tmp_path / "eng"), ids[HQC], "approve", "--intel", str(directory), "--as", "arao", "--key", str(key))
    assert [json.loads(line)["reviewer"] for line in decisions_in(directory)] == ["arao", "arao"]

    refused = cli("intel", "release", str(directory), "--version", next_version(), "--by", "Release Manager",
                  "-o", str(tmp_path / "rel"), check=False)
    assert refused.returncode == 1 and "instead of --by" in refused.stderr
    cli("intel", "release", str(directory), "--version", next_version(), "--as", "arao", "--key", str(key),
        "-o", str(tmp_path / "rel"))
    notes = json.loads((tmp_path / "rel" / proposals.RELEASE_NOTES).read_text(encoding="utf-8"))
    assert {c["accepted_by_reviewer"] for c in notes["changes"]} == {"arao"}


def test_a_pack_registry_does_not_authenticate_an_engagement_or_the_reverse(kb_pack, tmp_path):
    """Each registry pins and checks one log. Read against the other kind of directory it would check the wrong
    file, and pass lines nobody signed."""
    from qsentinel.decisions import DecisionStore
    directory, _ = kb_pack
    enrol(directory, tmp_path)
    with pytest.raises(ValueError, match="enrols reviewers for an intel pack, but .* is used as an engagement"):
        DecisionStore(directory).add("finding", "0123456789ab", True, "Anyone")
    engagement = tmp_path / "engagement"
    engagement.mkdir()
    enrol(engagement, tmp_path, "brao", roles=("review",))
    with pytest.raises(ValueError, match="enrols reviewers for an engagement, but .* is used as an intel pack"):
        proposals.load(engagement)


def test_a_pack_log_is_chained_and_its_head_pinned_like_an_engagements(kb_pack, tmp_path):
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    proposals.decide(directory, ids[HQC], False, "", "draft", signer=me)
    proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    *enrolments, first, second = log(directory)
    append(directory, first)
    with pytest.raises(ValueError, match="line 5: out of sequence"):
        proposals.load(directory)
    rewrite(directory, [*enrolments, first])  # the acceptance cut off
    with pytest.raises(ValueError, match="pinned in reviewers_anchor.json"):
        proposals.load(directory)


def test_a_line_separator_in_a_proposal_reason_keeps_the_pack_readable(kb_pack, tmp_path):
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    proposals.decide(directory, ids[HQC], False, "", "a b\u0085c", signer=me)
    assert {p["id"]: p for p in proposals.load(directory)}[ids[HQC]]["reason"] == "a b\u0085c"


def test_a_line_from_a_forked_copy_of_the_log_breaks_the_chain(kb_pack, tmp_path):
    """Two copies of a pack that went separate ways each hold valid signed lines numbered alike. Splicing one
    copy's line into the other keeps every signature and line number valid; only the hash of the line above
    shows that the next line was not written after it."""
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    enrolments = log(directory)
    proposals.decide(directory, ids[HQC], True, "", "in one copy", signer=me)
    forked = log(directory)[-1]
    rewrite(directory, enrolments)
    (directory / reviewers.ANCHOR).unlink()
    (directory / proposals.OVERLAY).unlink()
    proposals.decide(directory, ids[HQC], False, "", "in the other", signer=me)
    proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    rewrite(directory, [*enrolments, forked, log(directory)[-1]])
    (directory / reviewers.ANCHOR).unlink()  # caught by the anchor too; here, by the chain alone
    with pytest.raises(ValueError, match="line 4: out of sequence"):
        proposals.load(directory)


def test_a_line_pushed_down_by_an_inserted_blank_line_is_out_of_sequence(kb_pack, tmp_path):
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    proposals.decide(directory, ids[HQC], False, "", "draft", signer=me)
    *enrolments, decision = log(directory)
    rewrite(directory, [*enrolments, "", decision])
    (directory / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="line 4: out of sequence"):
        proposals.load(directory)


def test_a_pack_signer_loaded_before_revocation_records_nothing_after_it(kb_pack, tmp_path):
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    revoke_reviewer(directory, tmp_path, "arao")
    with pytest.raises(ValueError, match="arao was revoked on .*; nothing was recorded"):
        proposals.decide(directory, ids[BREAK], True, "", signer=me)
    assert decisions_in(directory) == [] and not (directory / proposals.OVERLAY).exists()


def test_deciding_a_proposal_with_a_key_where_the_pack_enrols_nobody_is_a_clear_error(kb_pack, tmp_path):
    directory, ids = kb_pack
    (tmp_path / "eng").mkdir()
    refused = cli("decide", str(tmp_path / "eng"), ids[BREAK], "approve", "--intel", str(directory),
                  "--as", "arao", "--key", str(tmp_path / "none.key"), check=False)
    assert refused.returncode == 1 and "has no enrolled reviewers" in refused.stderr
    assert "Traceback" not in refused.stderr


def test_a_pack_root_pinned_in_pack_yaml_refuses_a_restarted_registry(kb_pack, tmp_path):
    """A pack directory is as easy to rewrite as an engagement's: pinned in pack.yaml, its root is the only one
    accepted, and cutting out its enrolments is noticed even with every other record removed too."""
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    registry = reviewers.load(directory)
    root, pin = registry.root, f"reviewers:\n  root: '{registry.root}'\n  engagement: '{registry.engagement}'\n"
    (directory / reviewers.PACK_CONFIG).write_text(pin, encoding="utf-8")
    proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    for name in (proposals.DECISIONS, reviewers.FILE, reviewers.ANCHOR, proposals.OVERLAY):
        (directory / name).unlink()
    with pytest.raises(ValueError, match=f"the pinned root {root}"):
        proposals.load(directory)
    key = tmp_path / "m.key"
    with pytest.raises(ValueError, match=f"the pinned root {root}"):  # nor can a new registry be started
        reviewers.enrol(directory, "mallory", "M", ["knowledge"], reviewers.keygen(key), key=key)
    (directory / reviewers.PACK_CONFIG).unlink()
    reviewers.enrol(directory, "mallory", "M", ["knowledge"], reviewers.public_key_of(key), key=key)
    (directory / reviewers.PACK_CONFIG).write_text(pin, encoding="utf-8")
    with pytest.raises(ValueError, match="but the pinned root is"):
        proposals.load(directory)


def swap_change(directory, proposal_id, change):
    """Rewrite an accepted proposal's change in both kb_proposals.json and kb_overlay.yaml, so they agree."""
    found = json.loads((directory / proposals.PROPOSALS).read_text(encoding="utf-8"))
    for p in found:
        if p["id"] == proposal_id:
            p["change"] = change
    (directory / proposals.PROPOSALS).write_text(json.dumps(found), encoding="utf-8")
    overlay = yaml.safe_load((directory / proposals.OVERLAY).read_text(encoding="utf-8"))
    for e in overlay["applied"]:
        if e["id"] == proposal_id:
            e["change"] = change
    (directory / proposals.OVERLAY).write_text(yaml.safe_dump(overlay), encoding="utf-8")


def test_the_change_behind_a_legacy_acceptance_cannot_be_swapped_after_enrolment(kb_pack, tmp_path):
    """A legacy acceptance is unsigned, so before this its change could be rewritten in the proposals and the
    overlay together and released under the old reviewer's name (marking RSA quantum-safe, say). The first
    enrolment signs each legacy acceptance's change digest; release and the overlay check it."""
    directory, ids = kb_pack
    proposals.decide(directory, ids[BREAK], True, "Old Reviewer", "CIRG verified")
    me = enrol(directory, tmp_path)
    genesis = json.loads(log(directory)[1])
    accepted = next(p for p in proposals.load(directory) if p["id"] == ids[BREAK])
    assert genesis["legacy_changes"] == {ids[BREAK]: proposals.change_digest(accepted["change_type"],
                                                                             accepted["change"])}
    swap_change(directory, ids[BREAK], {"algorithm": "RSA", "set": {"exposure": "resistant", "note": "quantum-safe"}})
    dest = tmp_path / "release"
    with pytest.raises(ValueError, match=f"proposal {ids[BREAK]} cannot be released: .*accepted before reviewers"):
        proposals.release(directory, next_version(), dest, "", signer=me)
    assert not dest.exists()
    with pytest.raises(ValueError, match="accepted before reviewers were enrolled"):
        proposals.with_overlay(load_kb(), directory)
    swap_change(directory, ids[BREAK], accepted["change"])  # as accepted: released, as legacy
    notes = proposals.release(directory, next_version(), dest, "", signer=me)
    assert [(c["id"], c["approval"]) for c in notes["changes"]] == [(ids[BREAK], "legacy")]


def test_the_recorded_legacy_digests_are_covered_by_the_first_enrolments_signature(kb_pack, tmp_path):
    directory, ids = kb_pack
    proposals.decide(directory, ids[BREAK], True, "Old Reviewer", "CIRG verified")
    enrol(directory, tmp_path)
    lines = log(directory)
    genesis = json.loads(lines[1])
    genesis["legacy_changes"][ids[BREAK]] = "0" * 64
    rewrite(directory, [lines[0], json.dumps(genesis, separators=(",", ":")), *lines[2:]])
    for name in (reviewers.FILE, reviewers.ANCHOR):
        (directory / name).unlink()
    with pytest.raises(ValueError, match="line 2: the signature does not match lead's key"):
        proposals.load(directory)
