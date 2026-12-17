"""Remediation recipes say how to fix a finding, not only what to move to. A finding with no recipe leaves
the team to research the fix itself, and a recipe for the wrong stack or one that is never shown helps no one."""

import json
import re

import pytest
import yaml
from test_cbom_locations import SSL, zeek_run
from test_tls_scan import chain_files, tls_server  # noqa: F401  (chain_files is a fixture)

from helpers import REPO, full_report, run, system
from qsentinel.engine.inventory import build_inventory, classify
from qsentinel.knowledge import kb_text, load_kb, protocol_family
from qsentinel.models import (
    STACKS,
    Confidence,
    CryptoAsset,
    Exposure,
    LocationKind,
    Observation,
    Occurrence,
    Package,
    Usage,
)
from qsentinel.report import backlog, dashboard, markdown, recipes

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
    report = full_report(assessed)
    assets = [CryptoAsset(**a) for a in json.loads((assessed / "inventory.json").read_text(encoding="utf-8"))]
    titles = {recipes.heading(a.remedy) for a in assets if a.risk_score > 0 and not a.non_production and a.remedy}
    assert titles, "the sample repository should produce findings with recipes"
    section = report.split("## Remediation recipes")[1]
    for title in titles:
        assert f". {title}" in section
    assert "| recipe R1 |" in (assessed / "report.md").read_text()  # the fix table points to the recipe
    assert "### R1. Move signatures to ML-DSA, verifiers first (Python)" in section
    assert "Python: needs" in section and "Node.js: needs" in section and "Applies to: F" in section


def _cost(description):
    """What the description costs in Azure DevOps, the longest rendering, as the backlog measures it."""
    return sum(backlog._cost(line) for line in description.splitlines())


def test_each_backlog_item_says_how_to_fix_once_per_recipe(assessed):
    assets = [CryptoAsset(**a) for a in json.loads((assessed / "inventory.json").read_text(encoding="utf-8"))]
    work = backlog.items(assets)
    assert work
    for item in work:
        found = [a for a in assets if a.id in item["finding_ids"] and a.remedy]
        for r in recipes.merged([a.remedy for a in found]):
            assert item["description"].count(f"How to fix: {r.title}") == 1
            assert f"How to fix: {recipes.heading(r)}" in item["description"]
            assert f"> Target: {r.target}" in item["description"]
        assert _cost(item["description"]) <= backlog.DESCRIPTION_LIMIT


def _seen_in(name, *files, locations=()):
    asset = _asset("ECDH", Usage.KEY_EXCHANGE, [*files, *locations])
    asset.id, asset.risk_score = name, 50
    return asset


def test_findings_in_different_stacks_share_one_recipe_and_every_finding_keeps_its_line():
    """Ten findings seen in different subsets of stacks once filled the item with eight copies of the key-exchange
    recipe and no finding at all. The recipe is written once with the union of their stacks; the findings always
    fit, and a cut takes locations (listed in inventory.json) before anything else."""
    exts = ["go", "py", "ts", "java", "cs", "rs", "cnf"]
    found = [_seen_in(f"f{n}", *(f"src/m{n}.{e}:1" for e in exts[n % 7:n % 7 + 1 + n % 3]),
                      locations=[f"svc/deep/path/to/module{n}/k{i}.go:{i}" for i in range(400)]) for n in range(10)]
    assert len({tuple(a.remedy.stacks) for a in found}) > 5
    (item,) = backlog.items(found)
    text = item["description"]
    assert text.count("How to fix: ") == 1 and "How to fix: Move key exchange to hybrid ML-KEM" in text
    union = {s for a in found for s in a.remedy.stacks}
    assert all(f"> {STACKS[s]}: " in text for s in union)
    assert all(f"- [{a.priority.value}] ECDH" in text for a in found) and text.count("- [") == 10
    assert "more location(s); see inventory.json" in text and "finding(s)" not in text.split("... and")[1]
    assert _cost(text) <= backlog.DESCRIPTION_LIMIT
    assert len(backlog.to_ado([item]).encode("utf-16-le")) // 2 < 32_767


def test_a_long_backlog_item_keeps_the_recipe_and_cuts_locations():
    """A cut must drop locations, which inventory.json still lists, before it drops how to fix."""
    asset = _seen_in("big", locations=[f"svc/f{n}.go:{n}" for n in range(5000)])
    (item,) = backlog.items([asset])
    text = item["description"]
    assert "How to fix: Move key exchange to hybrid ML-KEM (Go)" in text and "Go: needs Go 1.24" in text
    shown = text.count("  - svc/")
    assert 0 < shown < 5000 and f"... and {5000 - shown} more location(s); see inventory.json (finding ids big)" in text
    assert _cost(text) <= backlog.DESCRIPTION_LIMIT


def test_the_dashboard_lists_each_recipe_once_with_every_stack_it_was_seen_in(assessed):
    html = dashboard.render(assessed).split("<h2>How to fix (latest assessment)</h2>")[1]
    assets = [CryptoAsset(**a) for a in json.loads((assessed / "inventory.json").read_text(encoding="utf-8"))]
    found = [a.remedy for a in assets if a.risk_score > 0 and not a.non_production and a.remedy]
    assert len({r.id for r in found}) < len({recipes.key(r) for r in found}), "needs a recipe seen in two stacks"
    for r in recipes.merged(found):
        assert html.count(f"<summary>{r.title}") == 1 and f"<summary>{recipes.heading(r)}:" in html


def _recipes_by_algorithm(out):
    """(algorithm, usage, protocol) -> recipe id for every finding in the run's inventory."""
    return {(a["algorithm"], a["usage"], a["protocol"]): (a["remedy"] or {}).get("id")
            for a in json.loads((out / "inventory.json").read_text(encoding="utf-8"))}


def test_a_scanned_server_certificate_is_told_to_stay_classical(tmp_path, chain_files):  # noqa: F811
    """tls_endpoint records the protocol as the negotiated version (TLSv1.3), not "TLS". The certificate must still
    get the WebPKI recipe: telling a site to put an ML-DSA certificate on its server would break every browser."""
    with tls_server(chain_files) as port:
        _, _, out = run(tmp_path, [system(targets=[{"collector": "tls_endpoint", "target": f"127.0.0.1:{port}",
                                                    "options": {"timeout": 2}}])],
                        scope_paths=[], scope={"hosts": ["127.0.0.1"]})
    found = {k: v for k, v in _recipes_by_algorithm(out).items() if k[1] == "signature"}
    assert found and all(k[2].startswith("TLSv") for k in found)
    assert set(found.values()) == {"tls-certificate"}, found


def test_a_certificate_seen_without_a_protocol_is_told_to_stay_classical(tmp_path):
    """Zeek's x509 log (and cloud certificate stores) give no protocol: being a certificate is enough."""
    _, _, out = zeek_run(tmp_path, SSL, x509=[{"certificate.subject": "CN=api.example.com",
                                              "certificate.key_type": "rsa", "certificate.key_length": 2048}])
    assert _recipes_by_algorithm(out)[("RSA", "signature", None)] == "tls-certificate"


@pytest.mark.parametrize(("protocol", "family"), [
    ("TLSv1.3", "TLS"), ("TLSv1.0, TLSv1.1", "TLS"), ("SSLv3", "TLS"), ("SSH-2", "SSH"), ("TLS", "TLS"), (None, None)])
def test_a_protocol_is_matched_by_its_family(protocol, family):
    assert protocol_family(protocol) == family


def test_recipe_text_reaches_the_markdown_report_literally():
    """`ecdh-sha2-*, diffie-hellman-*` unescaped renders as emphasis and the wildcards vanish, so the reader would
    leave the very override the recipe says to remove. Links stay unescaped so they still work."""
    asset = _asset("ECDH", Usage.KEY_EXCHANGE, ["etc/ssh/sshd_config:4"])
    section = "\n\n".join(markdown._recipes([asset], [], {asset.id: "F1"}, {asset.id: "R1"}))
    assert "ecdh-sha2-\\*, diffie-hellman-\\*" in section and "ecdh-sha2-*," not in section
    assert "https://www.openssh.org/releasenotes.html" in section and "https:\\/\\/" not in section
    assert "\\_" not in "".join(re.findall(r"https://\S+", section))


def _stack_text(recipe_id, stack):
    fix = load_kb().recipes[recipe_id].stacks[stack]
    return " ".join([*fix.minimum, *fix.remove, fix.steps])


def test_recipes_state_versions_as_their_sources_do():
    """Each was wrong once; a recipe that names the wrong release sends a team to upgrade to one that does not help.
    .NET: MLDsa has no [Experimental] attribute in .NET 10, SlhDsa does (learn.microsoft.com API pages, net-10.0).
    Node.js: ML-DSA sign and verify in node:crypto from 24.6.0, WebCrypto from 24.7.0 (release notes).
    cryptography: wheels ship OpenSSL 4.0 from 47.0.0; 48.0.0 enables ML-KEM/ML-DSA with OpenSSL 3.5+ (changelog).
    rustls: 0.23.48 prefers X25519MLKEM768 with aws-lc-rs whatever the features (release notes)."""
    dotnet = _stack_text("pq-signature", "dotnet")
    assert "MLDsa and SlhDsa (marked experimental)" not in dotnet and "SlhDsa (marked experimental)" in dotnet
    node = _stack_text("pq-signature", "node")
    assert "Node.js 24.6.0: ML-DSA keys, sign and verify in node:crypto" in node and "24.7.0: ML-DSA in WebCrypto" in node
    for recipe_id in ("pq-key-exchange", "pq-signature"):
        python = _stack_text(recipe_id, "python")
        assert "OpenSSL 3.5 wheels" not in python and "OpenSSL 4.0 from 47.0.0" in python
    rust = _stack_text("pq-key-exchange", "rust")
    assert "rustls 0.23.48" in rust and "on rustls 0.23.27 to 0.23.47, default-features = false" in rust


def test_library_notes_agree_with_the_corrected_recipes():
    """libraries.yaml is shown to clients next to the recipes. If its notes still carry the claims the recipes
    corrected, the report contradicts itself and a client may act on the wrong one (same sources as above)."""
    from qsentinel.knowledge import load_libraries

    notes = {lib.name: lib.notes for lib in load_libraries().libraries}
    assert "OpenSSL 3.5 wheels" not in notes["cryptography"] and "OpenSSL 4.0 from 47.0.0" in notes["cryptography"]
    assert "ML-DSA and SLH-DSA are marked experimental" not in notes[".NET"] and "MLDsa is supported" in notes[".NET"]
    assert "24.6.0 adds ML-DSA to node:crypto" in notes["Node.js"]


@pytest.mark.parametrize(("location", "role", "jdk"), [
    ("src/Tls.java:4", None, True), ("src/Tls.kt:4", "client", True), ("src/Tls.scala:4", "server", True),
    ("srv.py:2", None, False), ("srv.go:7", "client", False),
    ("Tls.java:4", "client", False),  # the same context seen in C# too: neither stack's advice alone
    ("Tls.java:5", "client", False),  # ... or beside C, which the stacks do not cover and may run on OpenSSL
    ("application.properties:3", None, True),  # Java's configuration format
    ("app/src/main/java/com/example/Tls.java:4", "client", True),  # Android too, told Android uses Conscrypt
])
def test_tls_advice_written_for_one_stack_is_given_only_to_that_stack(location, role, jdk):
    """#115: the JDK advice is for findings whose evidence is JVM code alone; everything else keeps the
    TLS-library advice its role gets."""
    seen = [location] + {"Tls.java:4": ["Tls.cs:9"], "Tls.java:5": ["native/tls.c:12"]}.get(location, [])
    observations = [Observation(collector="semgrep", system="s", target="/r", location=loc, role=role,
                                algorithm_raw="TLS key exchange", usage=Usage.KEY_EXCHANGE, protocol="TLS")
                    for loc in seen]
    [asset] = build_inventory(observations, load_kb())
    assert ("JSSE" in asset.recommendation) is jdk
    if jdk:  # the caveat and the older-JDK option the issue asked for, in every role's text
        assert "unless another provider such as Conscrypt, BoringSSL or wolfJSSE is installed (Android uses " \
               "Conscrypt)" in " ".join(asset.recommendation.split())
        assert "Bouncy Castle 1.87's JSSE provider (BCJSSE) offers the hybrid by default" in asset.recommendation
        assert "Oracle JDK 21 and earlier do not" in asset.recommendation and "OpenSSL" not in asset.recommendation
    if role == "client" and not jdk:
        assert "OpenSSL 3.5 and later offer X25519MLKEM768 first" in asset.recommendation
