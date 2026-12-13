"""Knowledge-base proposals in the review/decide flow, and versioned knowledge-base releases (#17)."""

import json
import os
import re
import subprocess
import sys
from importlib import resources
from pathlib import Path

import pytest
import yaml
from test_agent_gaps import pack

from helpers import run, system
from qsentinel import knowledge
from qsentinel.intel import proposals
from qsentinel.knowledge import kb_text, load_kb

CLI = [sys.executable, "-m", "qsentinel.cli"]
BREAK, HQC, SAFE, MILESTONE = ("Record a break of RSA up to 2048 bits", "Add HQC", "Mark RSA safe", "Move the 2030 milestone")


def next_version() -> str:
    *head, last = load_kb().version.split(".")
    return ".".join([*head, str(int(last) + 1)])


def cli(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run([*CLI, *args], capture_output=True, text=True, check=check, encoding="utf-8")


def test_review_lists_open_proposals_and_decide_settles_them_beside_findings(tmp_path):
    """A reviewer works through one queue: targets, findings and knowledge-base proposals are listed by `review`
    and settled by `decide`, so a proposal is not left in a file nobody opens."""
    _, _, out = run(tmp_path, [system()])
    (tmp_path / "intel").mkdir()
    directory, ids = pack(tmp_path / "intel")

    listed = cli("review", str(out), "--intel", str(directory)).stdout
    assert "Knowledge-base proposals awaiting a decision: 4" in listed
    assert f"{ids[BREAK]}  algorithm_status: {BREAK} (applied on acceptance)" in listed
    assert f"{ids[MILESTONE]}  milestone: {MILESTONE} (apply by hand once accepted)" in listed

    approved = cli("decide", str(out), ids[BREAK], "approve", "--by", "Asha Rao", "--intel", str(directory)).stdout
    assert "accepted by Asha Rao" in approved and "overlay" in approved
    rejected = cli("decide", str(out), ids[HQC], "reject", "--by", "Asha Rao", "--reason", "draft", "--intel", str(directory))
    assert "rejected by Asha Rao" in rejected.stdout
    status = {p["id"]: p["status"] for p in proposals.load(directory)}
    assert (status[ids[BREAK]], status[ids[HQC]]) == ("accepted", "rejected")
    assert proposals.with_overlay(load_kb(), directory).lookup("RSA").is_broken(2048)
    assert not (out / "decisions.jsonl").exists()  # the pack's record, not the engagement's, holds these

    assert "awaiting a decision: 2" in cli("review", str(out), "--intel", str(directory)).stdout
    # An id the pack does not hold is still an engagement's target or finding.
    unknown = cli("decide", str(out), "0123456789ab", "approve", "--by", "Asha Rao", "--intel", str(directory), check=False)
    assert unknown.returncode == 1 and "no proposed target or finding" in unknown.stderr


def accepted_pack(tmp_path):
    tmp_path.mkdir()
    directory, ids = pack(tmp_path)
    proposals.decide(directory, ids[BREAK], True, "Asha Rao", "CIRG verified")
    proposals.decide(directory, ids[HQC], True, "Ben Ode", "FIPS 207 final")
    return directory, ids


def test_a_release_carries_the_remediation_recipes_unchanged(tmp_path):
    """Recipes live in algorithms.yaml, so a release (and its signature) covers them. Rewriting an algorithm a
    proposal changed (RSA here) must keep which recipes it points to, and no recipe may be lost or altered."""
    directory, _ = accepted_pack(tmp_path / "pack")
    proposals.release(directory, next_version(), tmp_path / "rel", "Release Manager")
    released, packaged = load_kb((tmp_path / "rel" / "algorithms.yaml").read_text(encoding="utf-8")), load_kb()
    assert released.recipes == packaged.recipes and released.recipes
    assert released.lookup("RSA").remediation == packaged.lookup("RSA").remediation != {}


def test_a_release_folds_accepted_changes_into_a_new_version_with_who_accepted_each(tmp_path):
    """The overlay serves one intel pack; every client gets a change only through a release. The release must be
    exactly the packaged knowledge base plus what people accepted, under a new version, and say who accepted what."""
    directory, ids = accepted_pack(tmp_path / "pack")
    version = next_version()
    notes = proposals.release(directory, version, tmp_path / "rel", "Release Manager")

    text = (tmp_path / "rel" / "algorithms.yaml").read_text(encoding="utf-8")
    kb = load_kb(text)
    assert kb.version == version and kb.released == [ids[BREAK], ids[HQC]]
    assert kb.lookup("RSA").is_broken(2048) and not kb.lookup("RSA").is_broken(4096)
    assert kb.lookup("HQC") is not None
    assert [a.name for a in kb.algorithms] == [a.name for a in load_kb().algorithms] + ["HQC"]
    assert load_kb().lookup("RSA").broken is None  # the packaged file is not touched

    # A reviewable diff: the header, comments and every unchanged entry are kept as they were.
    before, after = kb_text().splitlines(), text.splitlines()
    assert after[0] == before[0] and "  # --- Public-key algorithms broken by Shor's algorithm ---" in after
    # version, released list, RSA rewritten (with its 6-line remediation map, its CBOM facts and the break) and HQC
    assert len(set(after) - set(before)) <= 22
    assert after.index("  - name: HQC") < after.index("recipes:")  # appended to the algorithms, not the recipes

    assert notes["base_version"] == load_kb().version and notes["released_by"] == "Release Manager"
    assert [(c["id"], c["accepted_by"]) for c in notes["changes"]] == [(ids[BREAK], "Asha Rao"), (ids[HQC], "Ben Ode")]
    assert notes["pending_not_included"] == 2  # "Mark RSA safe" and the milestone
    assert json.loads((tmp_path / "rel" / proposals.RELEASE_NOTES).read_text(encoding="utf-8")) == notes


def test_once_a_release_is_installed_the_overlay_skips_what_it_includes(tmp_path, monkeypatch):
    """Without this, every pack that accepted a change would stop assessments with "no longer applies" the day
    the release that contains it ships."""
    directory, ids = accepted_pack(tmp_path / "pack")
    version = next_version()
    proposals.release(directory, version, tmp_path / "rel", "Release Manager")
    installed = load_kb((tmp_path / "rel" / "algorithms.yaml").read_text(encoding="utf-8"))

    assert proposals.with_overlay(installed, directory).version == version
    with pytest.raises(ValueError, match="no longer applies"):  # without the release's list, the clash is reported
        proposals.with_overlay(proposals.with_overlay(load_kb(), directory), directory)

    # Installed as the packaged file, the same pack has nothing left to release.
    text = (tmp_path / "rel" / "algorithms.yaml").read_text(encoding="utf-8")
    monkeypatch.setattr(knowledge, "kb_text", lambda: text)
    monkeypatch.setattr(proposals, "kb_text", lambda: text)
    with pytest.raises(ValueError, match="no accepted change"):
        proposals.release(directory, next_version(), tmp_path / "rel2", "Release Manager")


def test_a_release_is_refused_rather_than_written_wrong(tmp_path, monkeypatch):
    """A knowledge base release changes every client's scores, so anything doubtful writes nothing."""
    directory, _ = accepted_pack(tmp_path / "pack")
    dest = tmp_path / "rel"
    with pytest.raises(ValueError, match="must come after"):
        proposals.release(directory, load_kb().version, dest, "Release Manager")
    with pytest.raises(ValueError, match="dotted numbers"):
        proposals.release(directory, "next", dest, "Release Manager")
    with pytest.raises(ValueError, match="name of the person"):
        proposals.release(directory, next_version(), dest, " ")
    (tmp_path / "empty").mkdir()
    empty, _ = pack(tmp_path / "empty")
    with pytest.raises(ValueError, match="no accepted change"):
        proposals.release(empty, next_version(), dest, "Release Manager")
    # The rewritten file is read back and compared with the accepted changes before anything is written.
    monkeypatch.setattr(proposals, "_entry", lambda algorithm: [f"  - name: {algorithm.name}", "    family: x",
                                                                  "    exposure: unknown"])
    with pytest.raises(ValueError, match="does not read back"):
        proposals.release(directory, next_version(), dest, "Release Manager")
    assert not dest.exists()


def test_cli_makes_a_release(tmp_path):
    directory, _ = accepted_pack(tmp_path / "pack")
    shown = cli("intel", "release", str(directory), "--version", next_version(), "--by", "Release Manager",
                "-o", str(tmp_path / "rel")).stdout
    assert "with 2 accepted change(s)" in shown and "2 proposal(s) still pending" in shown
    assert load_kb((tmp_path / "rel" / "algorithms.yaml").read_text(encoding="utf-8")).lookup("HQC") is not None


def _overlay_entry(directory, proposal_id, change, change_type="algorithm_status"):
    path = directory / proposals.OVERLAY
    overlay = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {"applied": []}
    overlay["applied"].append({"id": proposal_id, "item_url": "https://example/x", "change_type": change_type,
                               "change": change, "by": "Asha Rao", "at": "2026-12-01T00:00:00+00:00"})
    path.write_text(yaml.safe_dump(overlay, sort_keys=False), encoding="utf-8")


@pytest.mark.parametrize("case", ["rejected", "never proposed", "pending", "changed after acceptance"])
def test_only_changes_people_accepted_reach_a_release_or_an_assessment(tmp_path, case):
    """The overlay is a plain file in the pack. An entry for a proposal that was rejected, never decided or never
    made, or a change edited after it was accepted, is nobody's decision, and must not change every client's
    scores through a release, nor one client's through `assess --intel`."""
    directory, ids = accepted_pack(tmp_path / "pack")
    safe = {"algorithm": "RSA", "set": {"exposure": "safe"}}
    if case == "rejected":
        proposals.decide(directory, ids[SAFE], False, "Asha Rao", "nonsense")
        _overlay_entry(directory, ids[SAFE], safe)
        problem = "not an applied acceptance (it is rejected)"
    elif case == "never proposed":
        _overlay_entry(directory, "ghost", safe)
        problem = "not among the pack's proposals"
    elif case == "pending":
        _overlay_entry(directory, ids[SAFE], safe)
        problem = "not an applied acceptance (it is pending)"
    else:
        overlay = yaml.safe_load((directory / proposals.OVERLAY).read_text(encoding="utf-8"))
        overlay["applied"][0]["change"]["set"]["broken"]["max_bits"] = 4096
        (directory / proposals.OVERLAY).write_text(yaml.safe_dump(overlay, sort_keys=False), encoding="utf-8")
        problem = "is not the proposal that was accepted"
    with pytest.raises(ValueError, match=re.escape(problem)):
        proposals.release(directory, next_version(), tmp_path / "rel", "Release Manager")
    assert not (tmp_path / "rel").exists()
    with pytest.raises(ValueError, match=re.escape(problem)):
        proposals.with_overlay(load_kb(), directory)


def test_a_version_equal_to_the_packaged_one_with_trailing_zeros_is_not_newer(tmp_path):
    directory, _ = accepted_pack(tmp_path / "pack")
    with pytest.raises(ValueError, match="must come after"):
        proposals.release(directory, load_kb().version + ".0", tmp_path / "rel", "Release Manager")


@pytest.mark.parametrize("version", ["2026.\u0661\u0662.7", "2026.1\u0662.7", "2026.12.\uff17", "2026.012.7",
                                     "2026.12.07", "02027"])
def test_a_release_version_has_one_spelling_in_ascii_digits(tmp_path, version):
    """int() reads Arabic-Indic or full-width digits and ignores leading zeros, so such a version would compare as
    newer while reading as something else, or name a release that another spelling already names."""
    (tmp_path / "pack").mkdir()
    directory, ids = pack(tmp_path / "pack")
    proposals.decide(directory, ids[BREAK], True, "Old Reviewer", "CIRG verified")
    with pytest.raises(ValueError, match="must be dotted numbers"):
        proposals.release(directory, version, tmp_path / "rel", "Release Manager")
    assert not (tmp_path / "rel").exists()
    proposals.release(directory, "2027.1.0", tmp_path / "rel", "Release Manager")  # ordinary versions still do


def test_a_release_does_not_overwrite_an_earlier_one_unless_forced(tmp_path):
    directory, _ = accepted_pack(tmp_path / "pack")
    dest = tmp_path / "rel"
    proposals.release(directory, "2027.1", dest, "Release Manager")
    first = (dest / proposals.RELEASE_NOTES).read_bytes()
    with pytest.raises(ValueError, match="already exists: pass --force"):
        proposals.release(directory, "2027.2", dest, "Release Manager")
    assert (dest / proposals.RELEASE_NOTES).read_bytes() == first
    assert proposals.release(directory, "2027.2", dest, "Release Manager", force=True)["version"] == "2027.2"


@pytest.mark.skipif(not hasattr(os, "symlink") or os.name == "nt", reason="symbolic links need privileges on Windows")
def test_a_release_never_writes_through_a_symbolic_link(tmp_path):
    directory, _ = accepted_pack(tmp_path / "pack")
    """A link left in the output directory would carry the write to whatever it points at."""
    dest, victim = tmp_path / "rel", tmp_path / "elsewhere.txt"
    dest.mkdir()
    victim.write_text("keep me\n", encoding="utf-8")
    (dest / "algorithms.yaml").symlink_to(victim)
    for force in (False, True):
        with pytest.raises(ValueError, match="is a symbolic link"):
            proposals.release(directory, "2027.1", dest, "Release Manager", force=force)
    assert victim.read_text(encoding="utf-8") == "keep me\n"


def test_a_release_is_never_written_into_the_installed_knowledge_base(tmp_path):
    directory, _ = accepted_pack(tmp_path / "pack")
    """Writing over the running knowledge base would install unreviewed changes; a release goes in by review."""
    package = Path(str(resources.files("qsentinel.knowledge")))
    before = (package / "algorithms.yaml").read_bytes()
    dests = [package, package / "profiles"]
    if hasattr(os, "symlink") and os.name != "nt":
        dests.append(tmp_path / "looks-elsewhere")
        dests[-1].symlink_to(package, target_is_directory=True)
    try:
        for dest in dests:
            with pytest.raises(ValueError, match="installed knowledge base's own directory"):
                proposals.release(directory, "2027.1", dest, "Release Manager", force=True)
    finally:  # should the guard ever break, leave the installed package as it was for every other test
        written = [package / "algorithms.yaml", *(d / n for d in dests[:2] for n in ("kb_release.json",))]
        changed = (package / "algorithms.yaml").read_bytes() != before
        (package / "algorithms.yaml").write_bytes(before)
        for path in written[1:]:
            path.unlink(missing_ok=True)
        (package / "profiles" / "algorithms.yaml").unlink(missing_ok=True)
    assert not changed
