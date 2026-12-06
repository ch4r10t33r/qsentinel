"""A knowledge-base release is itself signed (review of PR #67, follow-up).

kb_release.json named the releasing reviewer, but nothing tied that name, the notes or the algorithms.yaml
beside them to a key: anyone could edit a release on its way to being installed. `intel release` now appends
a signed `release` line to the pack's log, binding the version and both files' digests, and copies it into
kb_release.json, so a release can be checked on its own and against the pack it came from.
"""

import hashlib
import json

import pytest
from test_kb_release import BREAK, cli, next_version
from test_kb_reviewers import enrol, kb_pack, log  # noqa: F401 - kb_pack is a fixture

from qsentinel import reviewers
from qsentinel.intel import proposals


@pytest.fixture
def released(kb_pack, tmp_path):  # noqa: F811
    directory, ids = kb_pack
    me = enrol(directory, tmp_path)
    proposals.decide(directory, ids[BREAK], True, "", "CIRG verified", signer=me)
    dest = tmp_path / "rel"
    notes = proposals.release(directory, next_version(), dest, "", signer=me)
    return directory, dest, notes


def test_a_release_is_recorded_signed_in_the_pack_log_and_in_its_notes(released):
    directory, dest, notes = released
    line = json.loads(log(directory)[-1])
    assert (line["event"], line["version"], line["reviewer"], line["role"]) == (
        "release", notes["version"], "arao", "knowledge")
    assert line["algorithms_sha256"] == hashlib.sha256((dest / "algorithms.yaml").read_bytes()).hexdigest()
    signed = json.loads((dest / proposals.RELEASE_NOTES).read_text(encoding="utf-8"))["signed"]
    registry = reviewers.load(directory)
    assert signed["line"] == line and signed["pack"] == registry.engagement and signed["root"] == registry.root
    assert signed["fingerprint"] == reviewers.fingerprint(registry.get("arao").public_key)
    proposals.read_release(dest)
    proposals.read_release(dest, directory)
    proposals.load(directory)  # the release line is one the pack's log accepts


def edit_json(path, change):
    data = json.loads(path.read_text(encoding="utf-8"))
    change(data)
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize(("tamper", "problem"), [
    (lambda dest: (dest / "algorithms.yaml").write_text(
        (dest / "algorithms.yaml").read_text(encoding="utf-8").replace("ML-KEM", "Kyber"), encoding="utf-8"),
     "algorithms.yaml has changed since it was signed"),
    (lambda dest: edit_json(dest / proposals.RELEASE_NOTES,
                            lambda n: n["changes"][0].update(accepted_by="Someone Else")),
     "kb_release.json has changed since it was signed"),
    (lambda dest: edit_json(dest / proposals.RELEASE_NOTES, lambda n: n.update(version="2999.1")),
     "it signs version"),
    (lambda dest: edit_json(dest / proposals.RELEASE_NOTES, lambda n: n["signed"]["line"].update(at="2999")),
     "the signature does not match the key it gives"),
])
def test_a_release_changed_after_signing_is_refused(released, tamper, problem):
    _, dest, _ = released
    tamper(dest)
    with pytest.raises(ValueError, match=f"release signature does not hold \\({problem}"):
        proposals.read_release(dest)


def test_a_release_re_signed_with_another_key_holds_only_until_checked_against_the_pack(released, tmp_path):
    """Anyone can sign a release with a key of their own; the pack's log says whose keys count."""
    directory, dest, notes = released
    key = tmp_path / "mallory.key"
    public = reviewers.keygen(key)
    mallory = reviewers.Signer(reviewers.Reviewer(id="arao", name="Asha Rao", roles=["knowledge"], public_key=public),
                               reviewers._private(key), notes["signed"]["pack"])

    def resign(n):
        line = {k: v for k, v in n["signed"]["line"].items() if k != "sig"}
        n["signed"] |= {"public_key": public, "fingerprint": reviewers.fingerprint(public),
                        "line": {**line, "sig": mallory.sign(line)}}
    edit_json(dest / proposals.RELEASE_NOTES, resign)
    proposals.read_release(dest)  # self-consistent on its own
    with pytest.raises(ValueError, match="not signed with a key enrolled in"):
        proposals.read_release(dest, directory)


def test_a_pack_that_enrols_reviewers_accepts_no_unsigned_release(released):
    directory, dest, _ = released
    edit_json(dest / proposals.RELEASE_NOTES, lambda n: n.pop("signed"))
    proposals.read_release(dest)  # an unsigned release, as from a pack without reviewers, still reads
    with pytest.raises(ValueError, match="is not signed, but .* enrols reviewers"):
        proposals.read_release(dest, directory)


def test_a_signed_line_cut_from_the_log_fails_the_check_against_the_pack(released):
    directory, dest, _ = released
    (directory / proposals.DECISIONS).write_text("".join(f"{x}\n" for x in log(directory)[:-1]), encoding="utf-8")
    (directory / reviewers.ANCHOR).unlink()
    with pytest.raises(ValueError, match="its line is not in"):
        proposals.read_release(dest, directory)


def test_the_cli_checks_a_release(released):
    directory, dest, notes = released
    out = cli("intel", "verify-release", str(dest), "--pack", str(directory)).stdout
    assert f"knowledge base {notes['version']}: signature holds" in out and notes["signed"]["root"] in out
    (dest / "algorithms.yaml").write_text("tampered\n", encoding="utf-8")
    failed = cli("intel", "verify-release", str(dest), check=False)
    assert failed.returncode != 0 and "algorithms.yaml has changed since it was signed" in failed.stderr


def test_the_root_a_release_names_is_signed_and_checked_against_the_pack(released, tmp_path):
    """The root is what a client compares with the one agreed. Outside the signed line it could be edited, and
    `verify-release --pack` would have printed it unchecked (the reviewer's attack)."""
    directory, dest, notes = released
    line = notes["signed"]["line"]
    registry = reviewers.load(directory)
    assert (line["pack"], line["root"]) == (registry.engagement, registry.root)
    edit_json(dest / proposals.RELEASE_NOTES, lambda n: n["signed"].update(root="ed25519:" + "0" * 64))
    with pytest.raises(ValueError, match="the pack or root it names is not the one signed"):
        proposals.read_release(dest)
    out = cli("intel", "verify-release", str(dest), "--pack", str(directory), check=False)
    assert out.returncode != 0 and "0" * 64 not in out.stdout


def test_a_release_line_naming_another_root_is_refused_against_the_pack(released, tmp_path):
    """Even a line an enrolled reviewer signed and recorded in the pack's log must name the pack's own root."""
    directory, dest, notes = released
    me = reviewers.signer(directory, "arao", tmp_path / "arao.key")
    fake = "ed25519:" + "1" * 64
    fields = {k: v for k, v in notes["signed"]["line"].items() if k not in ("seq", "prev", "sig")} | {"root": fake}
    line = reviewers.write(directory, reviewers.PACK_LOG, reviewers.load(directory), fields, me)
    edit_json(dest / proposals.RELEASE_NOTES, lambda n: n["signed"].update(root=fake, line=line))
    proposals.read_release(dest)  # consistent on its own
    with pytest.raises(ValueError, match=f"it names root {fake}, but .* is rooted in"):
        proposals.read_release(dest, directory)


def test_the_cli_prints_the_root_only_as_checked(released):
    directory, dest, _ = released
    root = reviewers.load(directory).root
    checked = cli("intel", "verify-release", str(dest), "--pack", str(directory)).stdout
    assert f"pack root of trust {root} (checked against" in checked
    alone = cli("intel", "verify-release", str(dest)).stdout
    assert "as the release states it, unchecked" in alone
