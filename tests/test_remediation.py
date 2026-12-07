"""Remediation recipes say how to fix a finding, not only what to move to. A finding with no recipe leaves
the team to research the fix itself, and a recipe for the wrong stack or one that is never shown helps no one."""

import json

import pytest
import yaml

from helpers import REPO, run, system
from qsentinel.engine.inventory import classify
from qsentinel.knowledge import kb_text, load_kb
from qsentinel.models import STACKS, Confidence, CryptoAsset, Exposure, LocationKind, Occurrence, Package, Usage
from qsentinel.report import backlog, dashboard, recipes

# Exposure classes that call for a change: everything but resistant and post-quantum.
NEEDS_A_FIX = {Exposure.VULNERABLE, Exposure.REDUCED_MARGIN, Exposure.CLASSICALLY_WEAK, Exposure.UNKNOWN}


def missing_recipes(kb):
    """(algorithm, usage) pairs that need a fix and have no recipe, for every usage the algorithm can have."""
    return [(a.name, u.value) for a in kb.algorithms if a.exposure in NEEDS_A_FIX
            for u in ([a.usage] if a.usage else list(Usage)) if kb.recipe(a, u.value) is None]


def test_every_algorithm_that_needs_a_fix_has_a_recipe_for_every_usage():
    assert missing_recipes(load_kb()) == []


def test_a_vulnerable_algorithm_without_a_recipe_is_caught():
    """The check above must be able to fail: an algorithm added without a recipe is reported."""
    data = yaml.safe_load(kb_text())
    data["algorithms"].append({"name": "NewCurve", "family": "ECC", "exposure": "vulnerable", "usage": "signature"})
    rsa = next(a for a in data["algorithms"] if a["name"] == "RSA")
    del rsa["remediation"]["encryption"], rsa["remediation"]["default"]
    assert set(missing_recipes(load_kb(yaml.safe_dump(data)))) == {
        ("NewCurve", "signature"), ("RSA", "encryption"), ("RSA", "hash"), ("RSA", "unknown")}


def test_a_recipe_id_that_names_nothing_is_refused_when_the_knowledge_base_loads():
    data = yaml.safe_load(kb_text())
    data["algorithms"][0]["remediation"]["default"] = "no-such-recipe"
    with pytest.raises(ValueError, match="unknown recipe"):
        load_kb(yaml.safe_dump(data))


def test_post_quantum_recipes_cover_every_stack_with_a_version_and_a_source():
    """A vulnerable algorithm's recipe either gives a post-quantum route on every stack, each with the minimum
    version it needs and where that version was read, or says plainly there is no post-quantum path yet."""
    kb = load_kb()
    used = {r for a in kb.algorithms if a.exposure is Exposure.VULNERABLE for r in a.remediation.values()}
    assert {"pq-key-exchange", "pq-signature", "tls-certificate"} <= used
    for recipe in map(kb.recipes.get, used):
        assert recipe.sources and all(s.startswith("https://") for s in recipe.sources), recipe.id
        if not recipe.pq_path:
            continue
        assert set(recipe.stacks) == set(STACKS), recipe.id
        for name, fix in recipe.stacks.items():
            assert fix.minimum and fix.steps and fix.sources, (recipe.id, name)


def test_key_exchange_goes_hybrid_and_signature_verifiers_switch_first():
    kb = load_kb()
    kx, sig = kb.recipe(kb.lookup("X25519"), "key_exchange"), kb.recipe(kb.lookup("ECDSA"), "signature")
    assert kx.target.startswith("Hybrid X25519MLKEM768")
    assert "GODEBUG=tlsmlkem=0" in " ".join(kx.stacks["go"].remove)
    assert any("KexAlgorithms" in r for r in kx.stacks["openssh"].remove)
    assert "ML-DSA" in sig.target and "SLH-DSA" in sig.target
    notes = " ".join(sig.transition)
    assert "Verifiers first" in notes and "kid" in notes and "HS256" in notes and "TODO(pqc)" in notes


def test_a_tls_certificate_is_told_to_stay_classical_not_to_migrate():
    """No browser accepts a post-quantum certificate yet: advising one would break the site."""
    kb = load_kb()
    recipe = kb.recipe(kb.lookup("RSA"), "signature", protocol="TLS")
    assert recipe.id == "tls-certificate" and not recipe.pq_path
    assert kb.recipe(kb.lookup("RSA"), "signature").id == "pq-signature"


def _asset(algorithm, usage, locations=(), kind=LocationKind.FILE, **extra):
    asset = CryptoAsset(id="x", system="s", algorithm=algorithm, usage=usage, confidence=Confidence.MEDIUM,
                        discovery_methods=["source_code"], locations=list(locations), evidence=[],
                        observation_count=1, occurrences=[Occurrence(target="t", location=loc, evidence="",
                                                                     location_kind=kind) for loc in locations],
                        **extra)
    kb = load_kb()
    classify(asset, kb.lookup(algorithm), kb)
    return asset


@pytest.mark.parametrize(("where", "extra", "expected"), [
    (["svc/main.go:12"], {}, ["go"]),
    (["api\\server.ts:3", "lib/sign.py:9"], {}, ["python", "node"]),
    (["etc/ssh/sshd_config:4"], {}, ["openssh"]),
    ([], {"package": Package(ecosystem="cargo", name="rustls", version="0.23.0")}, ["rust"]),
])
def test_a_finding_carries_the_steps_for_the_stacks_it_was_seen_in(where, extra, expected):
    assert list(_asset("ECDH", Usage.KEY_EXCHANGE, where, **extra).remedy.stacks) == expected


def test_a_finding_whose_stack_is_unknown_carries_every_stack():
    """An endpoint seen on the network could run on anything: a guess would hide the right steps."""
    asset = _asset("ECDH", Usage.KEY_EXCHANGE, ["api.example.com:443"], kind=LocationKind.NETWORK)
    assert set(asset.remedy.stacks) == set(STACKS)


def test_a_finding_the_knowledge_base_does_not_know_has_no_recipe():
    assert _asset("Mystery", Usage.UNKNOWN).remedy is None


@pytest.fixture(scope="module")
def assessed(tmp_path_factory):
    _, _, out = run(tmp_path_factory.mktemp("remediation"), [system(targets=[
        {"collector": "source_code", "target": str(REPO)}, {"collector": "dependencies", "target": str(REPO)}])])
    return out


def test_the_report_links_each_finding_to_its_recipe_and_spells_the_recipe_out(assessed):
    report = (assessed / "report.md").read_text(encoding="utf-8")
    assets = [CryptoAsset(**a) for a in json.loads((assessed / "inventory.json").read_text(encoding="utf-8"))]
    titles = {recipes.heading(a.remedy) for a in assets if a.risk_score > 0 and not a.non_production and a.remedy}
    assert titles, "the sample repository should produce findings with recipes"
    section = report.split("## Remediation recipes")[1]
    for title in titles:
        assert f". {title}" in section
    assert "(how: recipe R1)" in report.split("## Remediation recipes")[0]
    assert "### R1. Move signatures to ML-DSA, verifiers first (Python)" in section
    assert "Python: needs" in section and "Node.js: needs" in section and "Applies to: F" in section


def test_each_backlog_item_says_how_to_fix_within_the_tracker_limit(assessed):
    assets = [CryptoAsset(**a) for a in json.loads((assessed / "inventory.json").read_text(encoding="utf-8"))]
    work = backlog.items(assets)
    assert work
    for item in work:
        found = [a for a in assets if a.id in item["finding_ids"] and a.remedy]
        for a in found:
            assert f"How to fix: {recipes.heading(a.remedy)}" in item["description"]
            assert f"> Target: {a.remedy.target}" in item["description"]
        assert item["description"].count("How to fix:") == len({(a.remedy.id, tuple(a.remedy.stacks)) for a in found})
        assert len(item["description"]) <= backlog.DESCRIPTION_LIMIT


def test_a_long_backlog_item_keeps_the_recipe_and_cuts_locations():
    """A cut must drop locations, which inventory.json still lists, before it drops how to fix."""
    asset = _asset("ECDH", Usage.KEY_EXCHANGE, [f"svc/f{n}.go:{n}" for n in range(5000)])
    asset.risk_score = 50
    (item,) = backlog.items([asset])
    assert "How to fix: Move key exchange to hybrid ML-KEM (Go)" in item["description"] and "Go: needs Go 1.24" in item[
        "description"]
    assert "and 0 more finding(s) and" in item["description"]
    assert len(backlog.to_ado([item])) < 32_767


def test_the_dashboard_lists_how_to_fix_what_needs_work(assessed):
    html = dashboard.render(assessed).split("<h2>How to fix (latest assessment)</h2>")[1]
    assets = [CryptoAsset(**a) for a in json.loads((assessed / "inventory.json").read_text(encoding="utf-8"))]
    for a in assets:
        if a.risk_score > 0 and not a.non_production and a.remedy:
            assert recipes.heading(a.remedy) in html
