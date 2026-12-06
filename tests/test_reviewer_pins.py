"""Which registry belongs in this directory (third review of PR #67).

One lead key can root the registries of several engagements. Pinning only that key's fingerprint therefore did
not say which log belonged here: another engagement's log, rooted in the same key but enrolling someone else,
could be copied in and pass. The first enrolment now signs the engagement's identity (its manifest's client_id,
or a pack's name), and a pin names the registry as well as the root.
"""

import json
import shutil

import pytest

from qsentinel import reviewers
from qsentinel.decisions import DecisionStore


def engagement(path, client="acme", pin=""):
    path.mkdir()
    (path / "manifest.yaml").write_text(f"client_id: {client}\n{pin}", encoding="utf-8")
    return path


def pin_of(registry):
    return f"reviewers:\n  root: '{registry.root}'\n  engagement: '{registry.engagement}'\n"


@pytest.fixture
def keys(tmp_path):
    (tmp_path / "keys").mkdir()
    return {who: (tmp_path / "keys" / f"{who}.key", reviewers.keygen(tmp_path / "keys" / f"{who}.key"))
            for who in ("lead", "mallory")}


def two_engagements(tmp_path, keys, client_b="acme"):
    """A and B, both rooted in the lead's key; in A, the lead also enrolled Mallory with signoff."""
    a, b = engagement(tmp_path / "a"), engagement(tmp_path / "b", client_b)
    for e in (a, b):
        reviewers.enrol(e, "lead", "The Lead", ["signoff", "review"], keys["lead"][1], key=keys["lead"][0])
    lead_a = reviewers.signer(a, "lead", keys["lead"][0])
    reviewers.enrol(a, "mal", "Mallory", ["signoff", "review"], keys["mallory"][1], signer=lead_a)
    return a, b


def transplant(source, dest):
    """What someone who can write ``dest`` but holds no key there does: copy in another engagement's log."""
    for name in ("decisions.jsonl", reviewers.FILE, reviewers.ANCHOR):
        shutil.copy(source / name, dest / name)


def test_a_log_rooted_in_the_same_key_is_refused_where_the_registry_is_pinned(tmp_path, keys):
    a, b = two_engagements(tmp_path, keys)
    (b / "manifest.yaml").write_text("client_id: acme\n" + pin_of(reviewers.load(b)), encoding="utf-8")
    reviewers.load(b)
    transplant(a, b)
    with pytest.raises(ValueError, match="but the pinned one is .*one lead key can root several"):
        reviewers.signer(b, "mal", keys["mallory"][0])


def test_a_pin_of_the_root_alone_is_refused_once_reviewers_are_enrolled(tmp_path, keys):
    """The reviewer's attack: B pinned only the root, and A's log, same root and same client, passed."""
    a, b = two_engagements(tmp_path, keys)
    root = reviewers.load(b).root
    (b / "manifest.yaml").write_text(f"client_id: acme\nreviewers:\n  root: '{root}'\n", encoding="utf-8")
    transplant(a, b)
    with pytest.raises(ValueError, match="pins the root but not the registry"):
        reviewers.signer(b, "mal", keys["mallory"][0])
    (a / "manifest.yaml").write_text(f"client_id: acme\nreviewers:\n  root: '{root}'\n", encoding="utf-8")
    with pytest.raises(ValueError, match="pins the root but not the registry"):  # nor its own log, until pinned whole
        reviewers.load(a)


def test_a_log_moved_to_another_clients_engagement_is_refused_even_unpinned(tmp_path, keys):
    a, b = two_engagements(tmp_path, keys, client_b="globex")
    transplant(a, b)
    with pytest.raises(ValueError, match=r"enrolled for \{'client_id': 'acme'\}, but .* is \{'client_id': 'globex'\}"):
        DecisionStore(b).latest("finding")


def test_the_identity_is_signed_with_the_first_enrolment(tmp_path, keys):
    a, b = two_engagements(tmp_path, keys, client_b="globex")
    transplant(a, b)
    log = (b / "decisions.jsonl").read_text(encoding="utf-8").splitlines()
    genesis = json.loads(log[0])
    genesis["identity"] = {"client_id": "globex"}
    (b / "decisions.jsonl").write_text("\n".join([json.dumps(genesis), *log[1:]]) + "\n", encoding="utf-8")
    for name in (reviewers.FILE, reviewers.ANCHOR):
        (b / name).unlink()
    with pytest.raises(ValueError, match="line 1: the signature does not match lead's key"):
        DecisionStore(b).latest("finding")


def test_a_root_pinned_before_the_first_enrolment_decides_who_may_make_it(tmp_path, keys):
    """Pinning first leaves no window in which whoever enrols first becomes the root."""
    engagement_id = "0123456789abcdef0123456789abcdef"
    root = reviewers.fingerprint(keys["lead"][1])
    out = engagement(tmp_path / "e", pin=f"reviewers:\n  root: '{root}'\n  engagement: '{engagement_id}'\n")
    with pytest.raises(ValueError, match="holds no reviewer enrolment, but .*the pinned root"):
        DecisionStore(out).add("finding", "f1", True, "Anyone", "free text, though reviewers are expected")
    with pytest.raises(ValueError, match="must hold that key"):
        reviewers.enrol(out, "mal", "Mallory", ["signoff"], keys["mallory"][1], key=keys["mallory"][0])
    assert not (out / "decisions.jsonl").exists()
    reviewers.enrol(out, "lead", "The Lead", ["signoff"], keys["lead"][1], key=keys["lead"][0])
    registry = reviewers.load(out)
    assert (registry.root, registry.engagement) == (root, engagement_id)  # the pinned registry, as pinned


def test_a_pack_log_moved_into_another_pack_is_refused(tmp_path, keys):
    one, two = tmp_path / "one", tmp_path / "two"
    for pack, name in ((one, "pqc-intel"), (two, "other-intel")):
        pack.mkdir()
        (pack / "kb_proposals.json").write_text("[]", encoding="utf-8")
        (pack / reviewers.PACK_CONFIG).write_text(f"name: {name}\n", encoding="utf-8")
        reviewers.enrol(pack, "lead", "The Lead", ["knowledge"], keys["lead"][1], key=keys["lead"][0])
    for name in ("kb_decisions.jsonl", reviewers.FILE, reviewers.ANCHOR):
        shutil.copy(one / name, two / name)
    with pytest.raises(ValueError, match="enrolled for \\{'name': 'pqc-intel'\\}"):
        reviewers.load(two)
