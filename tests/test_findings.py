"""How findings are rated and reported: defects vs exposure, NSA status, ownership, coverage."""

import hashlib
import json
import os
from datetime import UTC
from pathlib import Path, PurePosixPath

import pytest
import yaml

from helpers import FINDINGS, TODAY, FakeLLM, full_report, inventory, run, section, system, write_manifest
from qsentinel import history, intel, knowledge, pipeline, review
from qsentinel.agents import AgentLog
from qsentinel.agents.triage import triage
from qsentinel.collectors.source_code import SourceCodeCollector, is_non_production, is_tests_target
from qsentinel.knowledge import Algorithm, Break, KnowledgeBase, load_kb
from qsentinel.models import Confidence, Coverage, CryptoAsset, Exposure, Usage
from qsentinel.report import markdown

# sha256 (first 16 hex digits) of algorithms.yaml without its version and as_of lines, at KB 2026.12.13.1.
KB_DIGEST = "0deab5cbe7bdb53e"


def repo(tmp_path, files: dict[str, str]):
    root = tmp_path / "repo"
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text)
    return root


def code_run(tmp_path, files, **system_overrides):
    root = repo(tmp_path, files)
    target = [{"collector": "source_code", "target": str(root)}]
    return run(tmp_path, [system(targets=target, **system_overrides)], scope_paths=[root])


def by_name(out):
    """Assets keyed by (algorithm, key bits)."""
    return {(a["algorithm"], a["key_bits"]): a for a in json.loads((out / "inventory.json").read_text())}


# --- Defects and exposure are rated differently ---

def test_weak_today_is_a_defect_and_can_be_critical_while_quantum_exposure_stops_at_high(tmp_path):
    """RSA-1024 is broken without a quantum computer; RSA-2048 is only exposed. Mixing them inflates reports."""
    _, _, out = code_run(tmp_path, {"keys.py": (
        "rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
    )})
    assets = by_name(out)
    weak, exposed = assets[("RSA", 1024)], assets[("RSA", 2048)]
    assert weak["kind"] == "defect" and weak["priority"] == "critical"
    assert exposed["kind"] == "exposure" and exposed["priority"] == "high"
    report = full_report(out)
    defects = "\n".join(r for r in section(report, FINDINGS).splitlines() if "| weak today |" in r)
    assert "RSA-1024" in defects and "RSA-2048" not in defects


def test_legacy_protocol_in_configuration_is_a_defect(tmp_path):
    _, _, out = code_run(tmp_path, {"nginx.conf": "ssl_protocols TLSv1 TLSv1.2 TLSv1.3;\n"})
    legacy = by_name(out)[("Legacy TLS", None)]
    assert legacy["kind"] == "defect" and legacy["fix_route"] == "configuration"


def test_aes_128_is_not_a_finding_unless_the_client_must_meet_cnsa(tmp_path):
    """Grover's algorithm does not make AES-128 a migration priority; CNSA 2.0 does, where it applies."""
    files = {"c.py": "cipher = algorithms.AES(key)\n"}
    _, _, plain = code_run(tmp_path / "plain", files)
    assert by_name(plain)[("AES", None)]["risk_score"] == 0

    profile = tmp_path / "cnsa.yaml"
    data = yaml.safe_load((pipeline.Path(pipeline.__file__).parent / "knowledge/profiles/default.yaml").read_text())
    profile.write_text(yaml.safe_dump({**data, "name": "cnsa", "cnsa_alignment": True}))
    root = repo(tmp_path / "cnsa", files)
    _, _, cnsa = run(tmp_path / "cnsa", [system(targets=[{"collector": "source_code", "target": str(root)}])],
                     scope_paths=[root], profile=str(profile))
    assert by_name(cnsa)[("AES", None)]["risk_score"] > 0


# --- NSA status depends on the curve or key size ---

@pytest.mark.parametrize("line,key,status", [
    ('alg = "ES256"', ("ECDSA", 256), "flagged"),
    ('alg = "ES384"', ("ECDSA", 384), "interim"),
    ("openssl req -newkey rsa:3072", ("RSA", 3072), "interim"),
    ("openssl req -newkey rsa:2048", ("RSA", 2048), "flagged"),
    ("k = X25519PrivateKey.generate()", ("X25519", None), "flagged"),
    ("s = key.sign(data, ec.ECDSA(SHA256()))", ("ECDSA", None), "unknown"),
    ("ssl_ecdh_curve X25519MLKEM768:X25519;", ("X25519MLKEM768", None), "post_quantum"),
])
def test_nsa_status_follows_the_curve_or_key_size(tmp_path, line, key, status):
    _, _, out = code_run(tmp_path, {"app.conf": line + "\n"})
    assert by_name(out)[key]["nsa_status"] == status


@pytest.mark.parametrize("line,bits", [
    ("  Rsa2048_OaepSha1_B64 = 4,", 2048),             # Bitwarden's EncString types
    ("case EncryptionType.RSA_OAEP_4096_SHA256:", 4096),
    ('scheme: "rsa-3072-oaep"', 3072),
])
def test_an_rsa_oaep_scheme_named_in_an_identifier_is_found_as_encryption(tmp_path, line, bits):
    """Applications that hand cryptography to a library (or a WebAssembly SDK) often show it only as the name
    of a scheme in an enum or a switch. RSA-OAEP encrypts keys, so whatever it wraps can be recorded today and
    read once RSA falls: missing it hides the harvest-now-decrypt-later risk that matters most."""
    _, _, out = code_run(tmp_path, {"enc.ts": line + "\n"})
    rsa = by_name(out)[("RSA", bits)]
    assert rsa["hndl_exposed"] is not False and rsa["usage"] == "encryption"


def test_a_key_size_glued_to_a_name_is_still_read(tmp_path):
    """RSA_4096_SIGN and Rsa2048_B64 carry the size as plainly as rsa:2048 does."""
    _, _, out = code_run(tmp_path, {"k.cs": "var t = KeyType.RSA_4096_SIGN;\nconst x = Rsa2048_B64;\n"})
    assert {("RSA", 4096), ("RSA", 2048)} <= set(by_name(out))


# --- A recorded public break changes the report ---

def test_a_public_break_lifts_the_cap_and_puts_containment_first(tmp_path, monkeypatch):
    kb = load_kb()
    kb.lookup("ECDSA").broken = Break(date="2027-01-01", source="test", max_bits=256)
    monkeypatch.setattr(pipeline, "load_kb", lambda: kb)
    _, _, out = code_run(tmp_path, {"t.py": 'a = "ES256"\nb = "ES384"\n'})
    assets = by_name(out)
    assert assets[("ECDSA", 256)]["publicly_broken"] and assets[("ECDSA", 256)]["priority"] == "critical"
    assert not assets[("ECDSA", 384)]["publicly_broken"]
    report = full_report(out)
    assert report.index("## Confirmed break: contain first") < report.index("## Executive summary")


def test_no_break_means_no_containment_section(tmp_path):
    _, _, out = code_run(tmp_path, {"t.py": 'a = "ES256"\n'})
    assert "Confirmed break" not in full_report(out)


# --- Who owns the fix, and by which route ---

def test_supplier_owned_exposure_is_attributed_to_the_supplier_and_reported_once(tmp_path):
    assets, _, out = run(tmp_path, [system(vendor_managed=True, vendor="Acme Payments Ltd")])
    rsa = assets[("RSA", "unknown")]
    assert rsa["origin"] == "inherited" and rsa["fix_route"] == "vendor" and rsa["fix_owner"] == "Acme Payments Ltd"
    report = full_report(out)
    assert section(report, "Exposure owned by suppliers").count("Acme Payments Ltd") == 1
    assert "Acme Payments Ltd" not in section(report, FINDINGS)


def test_own_findings_name_the_owning_team(tmp_path):
    assets, _, _ = run(tmp_path, [system(owner="Payments platform team")])
    assert assets[("RSA", "unknown")]["fix_owner"] == "Payments platform team"


def test_each_finding_says_what_an_attacker_gains(tmp_path):
    """A high finding must say what failure would give an attacker, in words that match its score."""
    assets, _, out = run(tmp_path, [system()])
    rsa = assets[("RSA", "unknown")]["attacker_gain"]
    assert "not known" in rsa and "anyone recording it now" in rsa  # unknown use is scored as the worse case
    assert "Data recorded today is not at risk" in assets[("ECDSA", "signature")]["attacker_gain"]
    assert assets[("ECDSA", "signature")]["attacker_gain"] in full_report(out)  # under the finding, in the details


def test_certificate_files_are_parsed_and_routed_to_reissue(tmp_path):
    from datetime import datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP384R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=1)).sign(key, hashes.SHA384()))
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    _, _, out = code_run(tmp_path, {"server.crt": pem, "server.key": "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIA==\n"})
    found = by_name(out)[("ECDSA", 384)]
    assert found["fix_route"] == "certificate_reissue" and found["nsa_status"] == "interim"
    assert "MHcCAQEEIA" not in (out / "observations.jsonl").read_text()


def test_sshd_configuration_lists_each_algorithm(tmp_path):
    _, _, out = code_run(tmp_path, {"sshd_config": (
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256,diffie-hellman-group1-sha1\n"
        "HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256\n"
    )})
    assets = by_name(out)
    assert assets[("X25519MLKEM768", None)]["risk_score"] == 0
    assert assets[("DH", 1024)]["kind"] == "defect"
    assert assets[("ECDSA", 256)]["nsa_status"] == "flagged"


# --- Coverage areas: silence is never read as safety ---

def test_unexamined_areas_are_reported_and_hold_back_discovery(tmp_path):
    assets, _, out = run(tmp_path, [system()])
    areas = {a["id"]: a["status"] for a in json.loads((out / "run.json").read_text())["areas"]}
    assert areas["application_code"] == "covered" and areas["vpn"] == "not_covered"
    assert "| VPN and remote access | NOT EXAMINED |" in full_report(out)
    assert "vpn" in review.uncovered(out)


def test_manual_review_and_agreed_absence_settle_an_area(tmp_path):
    _, _, out = run(tmp_path, [system()], not_applicable={"dnssec": "no signed zones"})
    review.cover(out, "vpn", "Asha Rao", "IKEv2 groups read from the gateway configuration")
    pipeline.assess(out, today=TODAY)
    areas = {a["id"]: a for a in json.loads((out / "run.json").read_text())["areas"]}
    assert areas["vpn"]["status"] == "covered_manually" and "Asha Rao" in areas["vpn"]["detail"]
    assert areas["dnssec"]["status"] == "not_applicable"


def test_manual_review_needs_a_known_area_and_a_reason(tmp_path):
    _, _, out = run(tmp_path, [system()])
    with pytest.raises(ValueError, match="unknown area"):
        review.cover(out, "mainframe", "Asha Rao", "looked")
    with pytest.raises(ValueError, match="reason"):
        review.cover(out, "vpn", "Asha Rao", " ")


# --- Guidance freshness ---

CIRG_PAGE = """<html><body><ul>
<li><a href="statements/1/">Initial Assessment of Anthropic&rsquo;s Findings on Lattice Cryptography</a>
<time class="date" datetime="2026-11-30">November 30, 2026</time></li>
<li><a href="/about/">About</a></li></ul></body></html>"""


def test_publishers_without_a_feed_are_read_from_their_page():
    items = intel.parse_links(CIRG_PAGE, "CIRG", "https://cirg.org/", r"statements/\d+/?$")
    assert [(i.url, i.published) for i in items] == [("https://cirg.org/statements/1/", "2026-11-30")]
    assert items[0].title.startswith("Initial Assessment of Anthropic")


def test_report_says_when_guidance_was_not_refreshed(tmp_path):
    _, _, out = run(tmp_path, [system()])
    assert "Guidance was not refreshed for this run" in full_report(out)
    assert inventory(out)  # the assessment still runs without an intel pack


# --- Signatures in TypeScript and Python, found by what the code calls ---

@pytest.mark.parametrize("files,key", [
    ({"sign.ts": 'import { sign } from "node:crypto";\n// ed25519 keys\nconst s = sign(null, data, key);\n'},
     ("Ed25519", None)),
    ({"web.ts": "await crypto.subtle.sign({ name: 'Ed25519' }, key, data);\n"}, ("Ed25519", None)),
    ({"k.py": "from cryptography.hazmat.primitives.asymmetric.ed448 import Ed448PublicKey\n"}, ("Ed25519", None)),
])
def test_edwards_signatures_are_found_and_rated_as_signatures(tmp_path, files, key):
    """Ed25519 is the default signature in modern code; missing it hides most of a codebase's signing."""
    _, _, out = code_run(tmp_path, files)
    found = by_name(out)[key]
    assert found["usage"] == "signature" and found["exposure"] == "vulnerable"


def test_a_null_digest_sign_call_is_low_confidence_unless_the_file_names_the_curve(tmp_path):
    """sign(null, ...) is Ed25519 or Ed448 only by convention; a reviewer should confirm a bare call."""
    _, _, out = code_run(tmp_path, {"a.ts": "const s = sign(null, data, key);\n"})
    assert by_name(out)[("Ed25519", None)]["confidence"] == "low"


def test_one_line_is_one_finding_per_algorithm(tmp_path):
    _, _, out = code_run(tmp_path, {"k.py": 'k = Ed25519PrivateKey.generate()  # "ed25519"\n'})
    assert by_name(out)[("Ed25519", None)]["observation_count"] == 1


# --- Legacy protocol names: a setting in configuration, often just a label in code ---

def test_a_version_lookup_table_in_code_is_not_a_legacy_protocol_finding(tmp_path):
    """A JA4 fingerprint table naming TLSv1 does not enable TLS 1.0; reporting it as a defect is noise."""
    _, _, out = code_run(tmp_path, {"ja4.ts": 'const NEGOTIATED = { "10": "TLSv1", "s3": "SSLv3" };\n'})
    assert ("Legacy TLS", None) not in by_name(out)


@pytest.mark.parametrize("line", [
    "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1)", "tls.Config{MinVersion: tls.VersionTLS10}",
    "https.createServer({ minVersion: 'TLSv1' })",
])
def test_code_that_sets_a_legacy_version_is_still_a_defect(tmp_path, line):
    _, _, out = code_run(tmp_path, {"srv.ts" if "create" in line else "srv.py": line + "\n"})
    assert by_name(out)[("Legacy TLS", None)]["kind"] == "defect"


# --- Tests, examples and scripts ---

def test_test_code_is_listed_apart_and_never_moves_the_readiness_score(tmp_path):
    """Test keys protect nothing; counting them would make a codebase look worse, or hide a real finding."""
    root = repo(tmp_path, {"app.py": "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"})
    (root / "tests").mkdir()
    (root / "tests" / "test_keys.py").write_text("rsa.generate_private_key(public_exponent=65537, key_size=1024)\n")
    (root / "scripts").mkdir()
    (root / "scripts" / "gen.py").write_text("hashlib.md5(b'x')\n")
    target = [{"collector": "source_code", "target": str(root)}]
    _, _, out = run(tmp_path, [system(targets=target)], scope_paths=[root])
    assets = by_name(out)
    assert not assets[("RSA", 2048)]["non_production"]
    assert assets[("RSA", 1024)]["non_production"] and assets[("RSA", 1024)]["priority"] == "low"
    assert assets[("MD5", None)]["non_production"]

    report = full_report(out)
    listed = section(report, "Tests, examples and scripts")
    assert "RSA-1024" in listed and "RSA-2048" not in listed
    assert "RSA-1024" not in section(report, FINDINGS) + section(report, "What to fix first")

    _, _, alone = code_run(tmp_path / "alone", {"app.py": "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"})
    assert _readiness(report) == _readiness(full_report(alone))


def test_a_target_scoped_as_a_tests_folder_is_test_code_whatever_the_file_type(tmp_path):
    """Issue #113: a manifest that scopes repo/tests as a path of its own reads tests/docker/Dockerfile as
    docker/Dockerfile. The ssh-keygen in that system-test image protects nothing that ships; ranked high it
    buried real findings. The target's own folder name counts, as a tests/ folder below the target does, and
    the report says so, since a whole target leaves the score on its name alone."""
    source = tmp_path / "source"
    (source / "tests" / "docker").mkdir(parents=True)
    (source / "tests" / "docker" / "Dockerfile").write_text("RUN ssh-keygen -m PEM -t rsa -b 2048 -f /root/.ssh/id_rsa\n")
    (source / "app").mkdir()
    (source / "app" / "Dockerfile").write_text("RUN ssh-keygen -t rsa -b 3072 -f /etc/ssh/key\n")
    targets = [{"collector": "source_code", "target": str(source / "tests")},
               {"collector": "source_code", "target": str(source / "app")}]
    _, _, out = run(tmp_path, [system(targets=targets)], scope_paths=[source / "tests", source / "app"])
    assets = by_name(out)
    assert assets[("RSA", 2048)]["non_production"] and assets[("RSA", 2048)]["priority"] == "low"
    assert not assets[("RSA", 3072)]["non_production"]  # a target with another name still ships
    report = full_report(out)
    listed = section(report, "Tests, examples and scripts")
    assert "docker/Dockerfile:1" in listed and "RSA-3072" not in listed
    note = "The target folder is named 'tests'"
    assert note in report and note in (out / "coverage.json").read_text()
    assert report.count(note) == 1  # the app target says nothing of the kind


@pytest.mark.parametrize("name", ["scripts", "docs", "demo", "spec", "examples", "samples"])
def test_a_production_target_named_like_a_non_production_folder_still_ships(tmp_path, name):
    """A service scoped as .../scripts or .../docs may well ship: below a target those folders mark tooling and
    documentation, but as the target's own name they would hide every finding of a production system."""
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(tmp_path / name)}])],
                    scope_paths=[_rsa_target(tmp_path, name)])
    assert not by_name(out)[("RSA", 2048)]["non_production"]


def test_a_target_that_ships_can_say_so_whatever_its_name(tmp_path):
    """The escape hatch: a production service that happens to be called testing is marked `production: true`."""
    target = [{"collector": "source_code", "target": str(tmp_path / "testing"), "options": {"production": True}}]
    _, _, out = run(tmp_path, [system(targets=target)], scope_paths=[_rsa_target(tmp_path, "testing")])
    assert not by_name(out)[("RSA", 2048)]["non_production"]
    assert "The target folder is named" not in full_report(out)


def _rsa_target(tmp_path, name):
    root = tmp_path / name
    root.mkdir()
    (root / "app.py").write_text("rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
    return root


@pytest.mark.parametrize(("name", "options", "expected"), [
    ("tests", {}, True), ("Testing", {}, True), ("system-tests", {}, True), ("e2e", {}, True),
    ("integration-tests", {}, True), ("test", {}, True),
    ("tests", {"production": True}, False),
    ("scripts", {}, False), ("docs", {}, False), ("examples", {}, False), ("demo", {}, False),
    ("spec", {}, False), ("docker", {}, False), ("latest", {}, False),  # a folder name, not a word inside one
])
def test_only_clear_test_names_mark_a_whole_target(tmp_path, name, options, expected):
    (tmp_path / name).mkdir()
    assert is_tests_target(tmp_path / name, options) is expected


@pytest.mark.parametrize(("relative", "expected"), [
    ("tests/docker/Dockerfile", True),    # #113's file, scanned from the repository root
    ("core/src/test/resources/Dockerfile", True),
    ("system-tests/Dockerfile", True),
    ("testing/run.sh", True),
    ("src/main/Dockerfile", False),
    ("latest/Dockerfile", False),
])
def test_test_folders_are_recognised_at_any_depth_whatever_the_file_type(relative, expected):
    assert is_non_production(PurePosixPath(relative)) is expected


@pytest.mark.parametrize(("relative", "expected"), [
    # Seen in Bitwarden's repositories: test helpers, test projects, load tests, data seeders and stories
    ("libs/core-test-utils/src/keys.ts", True),
    ("apps/desktop/native-messaging-test-runner/src/main.ts", True),
    ("bitwarden_license/test/SSO.Test/Util.cs", True),
    ("src/Sso.IntegrationTest/Keys.cs", True),
    ("perf/MicroBenchmarks/Rsa.cs", True),
    ("util/SeederApi/Keys.cs", True),
    ("db/seeds/keys.rb", True),
    ("libs/importer/src/importers/spec-data/export.json.ts", True),
    ("libs/components/.storybook/main.ts", False),  # dot-folders are skipped before this is asked
    ("libs/storybook/src/main.ts", True),
    ("certs/dev-server.shared.pem", True),          # a certificate named for development or testing
    ("tls/localhost.crt", True),
    ("crates/fido/src/authenticator/flow_tests.rs", True),  # Rust test modules
    ("crates/fido/src/tests.rs", True),
    # Production names that only look alike
    ("src/latest/Keys.cs", False),
    ("src/contest/rsa.ts", False),
    ("src/Testimonials/rsa.ts", False),
    ("certs/server.pem", False),
    ("src/devices/rsa.ts", False),
    ("src/dev-tools/rsa.ts", False),                # a folder: only certificate files are judged by name
])
def test_test_helpers_load_tests_seeders_and_dev_certificates_are_not_production(relative, expected):
    """Ranked among production findings, a test fixture or a development certificate is the first thing an
    expert reader spots, and it makes them doubt the rest of the report."""
    assert is_non_production(PurePosixPath(relative)) is expected


# --- Files that list class names are not cryptographic use (#112) ---

# An excerpt of apache/kafka's docker/native/native-image-configs/reflect-config.json.
REFLECT_CONFIG = """[
{
  "name":"java.security.interfaces.RSAPrivateKey"
},
{
  "name":"java.security.interfaces.RSAPublicKey",
  "allPublicMethods":true
},
{
  "name":"java.security.interfaces.ECPublicKey"
},
{
  "name":"sun.security.rsa.RSASignature$SHA256withRSA",
  "methods":[{"name":"<init>","parameterTypes":[] }]
}
]
"""
KEEP = """# keep the key classes for reflection
-keep class java.security.interfaces.RSAPublicKey { *; }
-keepclassmembers class sun.security.rsa.RSASignature$SHA256withRSA {
    public <init>();
}
-dontwarn java.security.interfaces.**
"""


def _collect(root, files):
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text)
    return SourceCodeCollector().collect(str(root), {})


def test_native_image_and_keep_rule_files_list_classes_and_are_never_findings(tmp_path):
    """Two false highs on Kafka came from class names kept for GraalVM reflection. Naming RSAPublicKey so the
    native image can load it reflectively is not a use of RSA; neither is a ProGuard rule that keeps it."""
    meta = "src/main/resources/META-INF/native-image/org.example/app/"
    found, limitations = _collect(tmp_path, {
        "native-image-configs/reflect-config.json": REFLECT_CONFIG,
        "native-image-configs/jni-config.json": REFLECT_CONFIG,
        "native-image-configs/resource-config.json": '{"resources":{"includes":[{"pattern":"RSAPublicKey"}]},"bundles":[]}',
        # As Kafka's: foreign calls only.
        "native-image-configs/reachability-metadata.json":
            '{"foreign": {"downcalls": [{"returnType": "void", "parameterTypes": ["java.security.interfaces.RSAKey"]}]}}',
        meta + "native-image.properties": "Args = --initialize-at-build-time=java.security.interfaces.RSAPublicKey\n",
        meta + "proxy-config.json": '[{"interfaces":["java.security.interfaces.RSAKey"]}]',
        "proguard.cfg": KEEP,
        "app/r8-rules.cfg": KEEP,
    })
    assert found == []
    [listed] = [lim for lim in limitations if "listing class names" in lim]
    assert listed.startswith("8 file(s)") and "app/r8-rules.cfg" in listed and meta + "proxy-config.json" in listed


@pytest.mark.parametrize(("name", "text"), [
    ("sub/reflect-config.json", '{"signer": "SHA256withRSA"}'),                     # the name, not the shape
    ("reflect-config.json", '[{"name": "x", "signer": "SHA256withRSA"}]'),          # a key native-image lacks
    ("reflect-config.json", '[{"signer": "SHA256withRSA"}]'),                       # names no class
    ("reflect-config.json", '[{"condition": {"typeReachable": "SHA256withRSA"}}]'),  # native-image keys, no class
    ("reflect-config.json", '["SHA256withRSA"]'),                                   # entries not objects
    ("reflect-config.json", '{"reflection": [], "signer": "SHA256withRSA"}'),       # one section, one other key
    ("reflect-config.json", '[{"name": "a"}, {"signer": "SHA256withRSA"}]'),        # every entry, not the first
    ("META-INF/native-image/Crypto.java", 'KeyPairGenerator.getInstance("RSA");'),  # code is code anywhere
    ("r8-router.conf", "ssl_ciphers AES128-SHA;\nsigner SHA256withRSA;\n"),         # the name, not the rules
    ("proguard-ssl.cfg", "-dontwarn x\nsigner SHA256withRSA;\n"),                   # one line is not an option
    ("proguard-ssl.cfg", "-verbose\n-signer SHA256withRSA\n"),                      # options, but no keep rule
    ("r800.cfg", "-keep class SHA256withRSA\n"),                                    # not a ProGuard or R8 name
])
def test_files_that_only_look_like_class_lists_are_still_read(tmp_path, name, text):
    """Each file shares a name, a folder or a format with a class list but is not one: skipping it would hide
    the cryptography it names, so every one must still give its finding."""
    found, limitations = _collect(tmp_path, {name: text})
    assert {o.algorithm_raw for o in found} == {"RSA"}
    assert not any("listing class names" in lim for lim in limitations)


def test_the_kafka_excerpt_gives_findings_when_it_is_not_a_class_list(tmp_path):
    """The control for the positive test: the same text under another name is read and found, so it is the
    file's kind, not the rules, that keeps a reflect-config.json out."""
    found, _ = _collect(tmp_path, {"classes.json": REFLECT_CONFIG, "rules.txt.cfg": KEEP})
    assert {o.location.split(":")[0] for o in found if o.algorithm_raw == "RSA"} == {"classes.json", "rules.txt.cfg"}


def test_an_empty_or_hostile_config_neither_counts_as_a_class_list_nor_stops_the_scan(tmp_path):
    """An empty list names nothing, so it is read like any file rather than counted as skipped. JSON nested
    deeply enough to exhaust Python's recursion must not abort the target: every other file is still read."""
    found, limitations = _collect(tmp_path, {
        "a/reflect-config.json": "[]",
        "b/reflect-config.json": "[" * 200_000,
        "app.py": "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
    })
    assert [o.location for o in found if o.algorithm_raw == "RSA"] == ["app.py:1"]
    assert not any("listing class names" in lim for lim in limitations)


def test_skipped_class_lists_are_named_in_the_coverage_and_the_report(tmp_path):
    """A reader must be able to check what was left out: the files, not only how many, up to a limit. The ones
    named are the first in sorted order whatever order the file system lists folders in, so two runs over the
    same tree say the same thing."""
    files = {f"m{n:02}/reflect-config.json": REFLECT_CONFIG for n in range(12)}
    root = repo(tmp_path, {"app.py": "x = 1\n"})
    for name, text in files.items():
        (root / name).parent.mkdir()
        (root / name).write_text(text)
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(root)}])],
                    scope_paths=[root])
    for where in ((out / "coverage.json").read_text(), full_report(out)):
        assert "12 file(s) listing class names" in where
        assert "m00/reflect-config.json" in where and "m09/reflect-config.json" in where
        assert "m10/reflect-config.json" not in where and "and 2 more" in where


def _readiness(report: str) -> str:
    return report.split("**Readiness score: ")[1].split("**")[0]


def test_excluded_directories_are_not_read_and_the_report_says_so(tmp_path):
    root = repo(tmp_path, {"app.py": "x = 1\n"})
    (root / "third_party").mkdir()
    (root / "third_party" / "lib.py").write_text("hashlib.md5(b'x')\n")
    target = [{"collector": "source_code", "target": str(root), "options": {"exclude": ["third_party"]}}]
    _, _, out = run(tmp_path, [system(targets=target)], scope_paths=[root])
    assert ("MD5", None) not in by_name(out)
    assert "third_party" in full_report(out)


# --- Signatures kept as evidence ---

def test_signed_records_kept_as_evidence_are_urgent_and_say_why(tmp_path):
    """A receipt signed with Ed25519 can be forged and backdated once Ed25519 falls, so its shelf life counts."""
    files = {"r.py": "k = Ed25519PrivateKey.generate()\n"}
    _, _, plain = code_run(tmp_path / "plain", files)
    _, _, kept = code_run(tmp_path / "kept", files, evidence_years=10)
    before, after = by_name(plain)[("Ed25519", None)], by_name(kept)[("Ed25519", None)]
    assert not before["evidence_exposed"] and after["evidence_exposed"]
    assert after["risk_score"] > before["risk_score"]
    assert "backdate" not in before["attacker_gain"] and "10 years" in after["attacker_gain"]
    assert "| evidence |" in full_report(kept)


# --- The report says where: every location, with what matched ---

def test_report_lists_every_location_of_every_finding_in_line_order(tmp_path):
    """A finding an engineer cannot locate cannot be fixed: no location may be summarised away."""
    lines = ["x = 1\n"] * 12
    for n in (2, 9, 10):
        lines[n - 1] = 'alg = "ES256"\n'
    _, _, out = code_run(tmp_path, {"jwt.py": "".join(lines), "b.py": 'alg = "ES256"\n'})
    finding = by_name(out)[("ECDSA", 256)]
    report = full_report(out)
    appendix = report[report.index("## Appendix: where each finding was seen"):]
    entry = appendix[appendix.index(f"Finding id `{finding['id']}`"):]
    order = [entry.index(f"| jwt.py:{n} |") for n in (2, 9, 10)]
    assert order == sorted(order)  # 9 before 10, not string order
    assert "| b.py:1 | rule:jwt-ecdsa match:\"ES256\" | 1 |" in entry
    assert "| F1 |" in section(report, FINDINGS) and "### F1: high" in appendix


def test_cbom_occurrences_carry_file_and_line(tmp_path):
    _, _, out = code_run(tmp_path, {"jwt.py": 'x = 1\nalg = "ES256"\n'})
    component = next(c for c in json.loads((out / "cbom.json").read_text())["components"] if c["name"] == "ECDSA")
    occurrence = component["evidence"]["occurrences"][0]
    assert occurrence["location"].endswith(f"{os.sep}jwt.py") and occurrence["line"] == 2


# --- More ways code names its cryptography ---

@pytest.mark.parametrize("name,line,key,usage", [
    ("sso.ts", 'const kty = { RS256: "RSA", ES256: "EC" }[alg];', ("RSA", None), "signature"),
    ("app.yaml", "jwt:\n  algorithm: RS256", ("RSA", None), "signature"),
    ("door.php", "$sig = sodium_crypto_sign_detached($msg, $sk);", ("Ed25519", None), "signature"),
    ("v.go", "ok := ecdsa.VerifyASN1(pub, digest, sig)", ("ECDSA", None), "signature"),
    ("w.ts", "await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, data);", ("RSA", None), "encryption"),
    ("c.cs", "using var rsa = RSA.Create(3072);", ("RSA", None), "unknown"),
    ("k.rs", "let pair = signature::Ed25519KeyPair::from_pkcs8(&doc); verify(&signature::ED25519, m, s)",
     ("Ed25519", None), "signature"),
    ("s.java", 'Signature.getInstance("SHA256withRSA")', ("RSA", None), "signature"),
    ("enc.ts", 'createCipheriv("aes-256-gcm", key, iv)', ("AES-256", None), "encryption"),
])
def test_cryptography_is_found_however_the_language_names_it(tmp_path, name, line, key, usage):
    _, _, out = code_run(tmp_path, {name: line + "\n"})
    assert by_name(out)[key]["usage"] == usage


def test_a_curve_named_beside_its_use_is_one_finding_not_two(tmp_path):
    _, _, out = code_run(tmp_path, {"sso.ts": 'if (alg === "ES256" && crv === "P-256") verify();\n'})
    assets = by_name(out)
    assert ("ECDSA", 256) in assets and ("ECC", 256) not in assets


def test_hmac_sha1_is_inventoried_but_not_a_defect_unlike_sha1(tmp_path):
    """HMAC needs only a pseudo-random hash; calling TOTP's HMAC-SHA1 weak would be a false alarm."""
    _, _, out = code_run(tmp_path, {"totp.ts": 'createHmac("sha1", key)\ncreateHash("sha1")\n'})
    assets = by_name(out)
    assert assets[("HMAC-SHA1", None)]["risk_score"] == 0
    assert assets[("SHA-1", None)]["kind"] == "defect"


@pytest.mark.parametrize("files,legacy", [
    ({"envoy.yaml": "tls_minimum_protocol_version: TLSv1_2\n"}, False),
    ({"envoy.yaml": "tls_minimum_protocol_version: TLSv1_0\n"}, True),
    ({"Caddyfile": "tls {\n  protocols tls1.1 tls1.3\n}\n"}, True),
])
def test_legacy_tls_spellings_in_configuration(tmp_path, files, legacy):
    _, _, out = code_run(tmp_path, files)
    assert (("Legacy TLS", None) in by_name(out)) is legacy


def test_caddy_and_envoy_curve_lists_are_read(tmp_path):
    _, _, out = code_run(tmp_path, {"Caddyfile": "tls {\n  curves x25519mlkem768 x25519\n}\n",
                                    "envoy.yaml": "ecdh_curves: [X25519MLKEM768, P-256]\n"})
    assets = by_name(out)
    assert assets[("X25519MLKEM768", None)]["risk_score"] == 0 and ("X25519", None) in assets


# --- Keys embedded in configuration and data ---

def _public_pem(key) -> str:
    from cryptography.hazmat.primitives import serialization
    return key.public_key().public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def test_public_keys_embedded_in_json_and_toml_are_parsed_for_algorithm_and_size(tmp_path):
    """A pinned verification key in configuration is cryptography in production, whatever the file type."""
    from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

    rsa_pem = _public_pem(rsa.generate_private_key(public_exponent=65537, key_size=2048))
    ed_pem = _public_pem(ed25519.Ed25519PrivateKey.generate())
    _, _, out = code_run(tmp_path, {
        "trust.json": json.dumps({"issuer_key": rsa_pem}) + "\n",  # line breaks escaped as \n
        "wrangler.toml": f'[vars]\nLOG_KEY = """\n{ed_pem}"""\n',
    })
    assets = by_name(out)
    assert assets[("RSA", 2048)]["fix_route"] == "key_replacement"
    assert assets[("Ed25519", None)]["locations"] == ["wrangler.toml:3 (public key)"]


def test_placeholders_and_pem_patterns_are_not_keys_or_errors(tmp_path):
    _, _, out = code_run(tmp_path, {
        "wrangler.toml": "KEY = \"\"\"\n-----BEGIN PUBLIC KEY-----\nREPLACE WITH THE LOG'S PUBLIC KEY\n"
                         "-----END PUBLIC KEY-----\n\"\"\"\n",
        "w.ts": "text.matchAll(/-----BEGIN PUBLIC KEY-----[\\s\\S]+?-----END PUBLIC KEY-----/g)\n",
    })
    assert "could not be parsed" not in full_report(out)


def test_test_vectors_are_not_production(tmp_path):
    root = repo(tmp_path, {})
    (root / "vectors").mkdir()
    (root / "vectors" / "sigs.json").write_text('{"alg": "ES256"}\n')
    target = [{"collector": "source_code", "target": str(root)}]
    _, _, out = run(tmp_path, [system(targets=target)], scope_paths=[root])
    assert by_name(out)[("ECDSA", 256)]["non_production"]


def test_a_setting_written_in_code_is_fixed_by_a_code_change(tmp_path):
    """The fix route decides who is asked to act: an ops team cannot change an algorithm hard-coded in source."""
    _, _, out = code_run(tmp_path, {"sso.ts": 'const ALG = "RS256";\n', "auth.yaml": "algorithm: RS256\n"})
    routes = {o["fix_route"] for o in map(json.loads, (out / "observations.jsonl").read_text().splitlines())}
    assert routes == {"code_change", "configuration"}


def test_source_in_languages_not_read_is_reported_not_silently_skipped(tmp_path):
    """A Clojure service with no findings must not read as a service with no cryptography. Upper case is the
    same language: Main.HS counts with Main.hs."""
    _, _, out = code_run(tmp_path, {
        "signer.clj": "(Signature/getInstance \"SHA256withRSA\")\n",
        "keys.clj": "(def k 1)\n", "Main.HS": "main = pure ()\n",
        "app.py": "x = 1\n", "logo.png": "", "README.md": "RSA\n",
    })
    report = full_report(out)
    assert "NOT READ: 3 source file(s)" in report and ".clj (2), .hs (1)" in report
    assert ".png" not in report and ".md (" not in report  # only source code counts as unread


def test_a_fully_read_repository_reports_nothing_unread(tmp_path):
    _, _, out = code_run(tmp_path, {"app.py": "x = 1\n"})
    assert "NOT READ" not in full_report(out)


# --- Components, notebooks, Cython, Groovy and upper-case suffixes (issue #59) ---
# Each was skipped (or only counted as not read): cryptography used only from them was not found at all, so a
# dependency used only from them stayed capped at medium with nothing saying why.

def notebook(*cells, language="python") -> str:
    """An nbformat 4 notebook as Jupyter writes it (indent=1, one JSON line per source line). A cell is
    (cell_type, source lines) or (cell_type, source lines, outputs' text)."""
    out = []
    for cell in cells:
        kind, source, *printed = cell
        out.append({"cell_type": kind, "metadata": {}, "source": source} | (
            {"execution_count": 1, "outputs": [{"output_type": "stream", "name": "stdout", "text": t} for t in printed]}
            if kind == "code" else {}))
    meta = {"kernelspec": {"language": language, "name": language, "display_name": language}}
    return json.dumps({"cells": out, "metadata": meta, "nbformat": 4, "nbformat_minor": 5}, indent=1) + "\n"


def file_line(text: str, needle: str) -> int:
    """The line of ``text`` (counted from 1) that holds ``needle``, which must occur once."""
    assert text.count(needle) == 1
    return text[:text.index(needle)].count("\n") + 1


def found(tmp_path, files) -> dict[str, set[str]]:
    """What source_code reports as use, by location."""
    from qsentinel.collectors.source_code import SourceCodeCollector

    root = repo(tmp_path, files)
    seen: dict[str, set[str]] = {}
    for o in SourceCodeCollector().collect(str(root), {})[0]:
        if o.suppressed is None and not o.in_comment:
            seen.setdefault(o.location, set()).add(o.algorithm_raw)
    return seen


RSA_PY = "rsa.generate_private_key(public_exponent=65537, key_size=2048)"


@pytest.mark.parametrize(("name", "text", "location"), [
    ("Signer.groovy", "import java.security.*\ndef g = KeyPairGenerator.getInstance(\"RSA\")\n", "Signer.groovy:2"),
    ("deploy.gvy", "def s = Signature.getInstance('x')\ndef g = KeyPairGenerator.getInstance(\"RSA\")\n", "deploy.gvy:2"),
    ("fast.pyx", f"cimport cython\ncdef object k = {RSA_PY}\n", "fast.pyx:2"),
    ("keys.pxd", f"cdef class K:\n    pass\nk = {RSA_PY}\n", "keys.pxd:3"),
    ("helpers.pxi", f"k = {RSA_PY}\n", "helpers.pxi:1"),
    ("App.PY", f"import x\nk = {RSA_PY}\n", "App.PY:2"),
    ("Keys.JAVA", 'class K {\n  Object g = KeyPairGenerator.getInstance("RSA");\n}\n', "Keys.JAVA:2"),
    ("Sign.Ts", 'const k = generateKeyPairSync("rsa", { modulusLength: 2048 });\n', "Sign.Ts:1"),
])
def test_cryptography_in_groovy_cython_and_upper_case_suffixes_is_found(tmp_path, name, text, location):
    assert "RSA" in found(tmp_path, {name: text}).get(location, set())


def test_upper_case_code_is_read_as_code_not_configuration(tmp_path):
    """Rules differ by file kind: a TLS context is only read in code, a bare TLSv1 only in configuration (in code it
    is as often a log label). Srv.PY is Python and must get Python's rules."""
    seen = found(tmp_path, {"Srv.PY": "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nLABEL = 'TLSv1'\n"})
    assert seen == {"Srv.PY:2": {"TLS key exchange"}}


def test_groovy_reads_strings_as_code_and_comments_as_mentions(tmp_path):
    """Groovy is read with the Java-family syntax: a triple-quoted string is code (a Gradle or Jenkins
    script often holds a command in one), a // comment a mention."""
    text = ('def cmd = """\nssh-keygen -t rsa -b 1024\n"""\n'
            '// KeyPairGenerator.getInstance("EC") was the old way\n')
    files = {"Jenkins.groovy": text}
    assert found(tmp_path, files) == {"Jenkins.groovy:2": {"RSA"}}
    from qsentinel.collectors.source_code import SourceCodeCollector

    mentioned = {o.location for o in SourceCodeCollector().collect(str(tmp_path / "repo"), {})[0] if o.in_comment}
    assert mentioned == {"Jenkins.groovy:4"}


VUE = """<template>
  <p>Signed with RSA: {{ createHash("md5") }}</p>
  <!-- generateKeyPairSync("dsa") -->
</template>

<script setup lang="ts">
import { createHash } from "node:crypto"
const digest = createHash("sha1").update(body).digest("hex")
</script>

<style scoped>
.rsa { content: 'createHash("md5")'; }
</style>
"""


def test_only_a_components_script_blocks_are_read_at_their_own_lines(tmp_path):
    """The template, markup and style of a .vue or .svelte file are not code: an algorithm named there (text
    shown to a user, a CSS class) would be a false finding. The script keeps the file's line numbers, so the
    location is where a reader finds the call."""
    svelte = ('<script context="module">\n  export const alg = "ES256"\n</script>\n'
              '<h1>createHash("md5") is not used</h1>\n'
              '<script>import { createHash } from "crypto"; const h = createHash("sha1")</script>\n')
    assert found(tmp_path, {"Login.vue": VUE, "Token.svelte": svelte}) == {
        "Login.vue:8": {"sha1"}, "Token.svelte:2": {"ES256"}, "Token.svelte:5": {"sha1"}}


def test_a_component_with_no_script_block_has_nothing_to_report(tmp_path):
    assert found(tmp_path, {"Card.vue": '<template><p>createHash("md5") RS256</p></template>\n'}) == {}


def test_a_notebooks_code_cells_are_read_and_its_markdown_and_outputs_are_not(tmp_path):
    """A notebook is JSON: its markdown cells are prose and its outputs are printed results (possibly data). Only
    the code cells are Python. Each location is the line of the .ipynb file holding the code, so an editor opens
    there and the CBOM keeps a real file:line, with the cell and the line within it for a reader of the notebook."""
    text = notebook(
        ("markdown", ["# Key generation\n", f"Call `{RSA_PY}`.\n"]),
        ("code", ["import hashlib\n", "digest = hashlib.sha1(data).hexdigest()\n"], ['hashlib.md5(b"x")\n']),
        ("raw", ['createHash("md5")\n']),
        ("code", ["from cryptography.hazmat.primitives.asymmetric import rsa\n", "\n", f"key = {RSA_PY}"], []),
    )
    assert found(tmp_path, {"keys.ipynb": text}) == {
        f"keys.ipynb:{file_line(text, 'hashlib.sha1')} (cell 2, line 2)": {"sha1"},
        f"keys.ipynb:{file_line(text, 'key = rsa.')} (cell 4, line 3)": {"RSA"},
    }


def test_a_cell_stored_as_one_string_still_gives_each_line_its_place(tmp_path):
    """nbformat also allows a cell's source as a single string. Its lines share one line of the file, so the
    cell line is what tells them apart."""
    text = json.dumps({"cells": [{"cell_type": "code", "source": f"import hashlib\nh = hashlib.sha1(d)\nk = {RSA_PY}\n",
                                  "metadata": {}, "outputs": [], "execution_count": None}],
                       "metadata": {}, "nbformat": 4, "nbformat_minor": 5})
    assert found(tmp_path, {"one.ipynb": text}) == {"one.ipynb:1 (cell 1, line 2)": {"sha1"},
                                                    "one.ipynb:1 (cell 1, line 3)": {"RSA"}}


def test_a_notebook_that_cannot_be_read_as_python_is_reported_not_skipped(tmp_path):
    """An R notebook read as Python would credit its code to PyPI packages; a broken file read as nothing would
    look like a notebook with no cryptography. Both are said to be not read, by name."""
    _, _, out = code_run(tmp_path, {"model.ipynb": notebook(("code", ["library(openssl)\n", "rsa_keygen()\n"]),
                                                            language="R"),
                                    "broken.ipynb": '{"cells": [',
                                    "fine.ipynb": notebook(("code", ["x = 1\n"]))})
    report = full_report(out)
    assert "NOT READ: 2 notebook(s) whose code cells could not be read as Python" in report
    assert "model.ipynb (its language is R)" in report and "broken.ipynb (not valid JSON)" in report
    assert "fine.ipynb" not in report


def test_components_notebooks_cython_and_groovy_are_no_longer_counted_as_not_read(tmp_path):
    _, _, out = code_run(tmp_path, {"A.vue": "<script>const a = 1</script>\n", "B.svelte": "<p>hi</p>\n",
                                    "c.pyx": "x = 1\n", "D.groovy": "def d = 1\n", "e.ipynb": notebook(),
                                    "F.GVY": "def f = 1\n", "page.astro": "---\n---\n"})
    report = full_report(out)
    assert "NOT READ: 1 source file(s)" in report and ".astro (1)" in report  # the one language still not read


def test_a_notebook_finding_keeps_a_real_file_and_line_in_the_cbom(tmp_path):
    text = notebook(("markdown", ["intro\n"]), ("code", ["import hashlib\n", "h = hashlib.sha1(d)\n"], []))
    _, _, out = code_run(tmp_path, {"analysis.ipynb": text})
    component = next(c for c in json.loads((out / "cbom.json").read_text())["components"] if c["name"] == "SHA-1")
    occurrence = component["evidence"]["occurrences"][0]
    assert occurrence["location"].endswith(f"{os.sep}analysis.ipynb")
    assert occurrence["line"] == file_line(text, "hashlib.sha1")


# --- TLS set up in code: the code shows a TLS endpoint, the library decides its key exchange ---

SERVER = ("import ssl\n"
          "server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
          "server.minimum_version = ssl.TLSVersion.TLSv1_2\n"
          "server.load_cert_chain(cert, key)\n"
          "conn = server.wrap_socket(sock, server_side=True)\n")
CLIENT = "import ssl\nclient = ssl.create_default_context()\nout = client.wrap_socket(sock, server_hostname=host)\n"
RSA = "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


def tls_items(out):
    """TLS contexts in the inventory, keyed by role."""
    assets = json.loads((out / "inventory.json").read_text())
    return {a["role"]: a for a in assets if a["protocol"] == "TLS"}


def readiness(out):
    return json.loads((out / "run.json").read_text())["readiness_score"]


def test_tls_contexts_are_listed_by_role_to_confirm_and_never_scored(tmp_path):
    """The code shows the endpoint, not what it negotiates: an item to confirm, not a risk to rate."""
    _, _, out = code_run(tmp_path, {"srv.py": SERVER, "cli.py": CLIENT})
    items = tls_items(out)
    assert set(items) == {"server", "client"}  # minimum_version and load_cert_chain belong to the file's server
    assert items["server"]["locations"] == ["srv.py:2", "srv.py:3", "srv.py:4", "srv.py:5"]
    assert items["client"]["locations"] == ["cli.py:2", "cli.py:3"]
    for a in items.values():
        assert (a["kind"], a["risk_score"], a["exposure"], a["algorithm"]) == ("runtime", 0, "unknown",
                                                                              "TLS key exchange")
        # Without an LLM, nothing to triage: the item is confirmed by a scan or an SBOM, not by a reviewer queue.
        assert a["review"] == "none" and not a["awaiting_review"]


def test_tls_in_code_neither_raises_nor_lowers_readiness(tmp_path):
    """Averaged in, an unknown pulled a weak system up and a sound one down."""
    _, _, rsa_only = code_run(tmp_path / "a", {"k.py": RSA})
    _, _, with_tls = code_run(tmp_path / "b", {"k.py": RSA, "srv.py": SERVER, "cli.py": CLIENT})
    assert readiness(with_tls) == readiness(rsa_only) is not None
    report = full_report(with_tls)
    counts = next(line for line in report.splitlines() if line.startswith("Findings in shipped code"))
    rated = section(report, FINDINGS) + section(report, "What to fix first")
    assert "TLS key exchange" not in rated and "unknown" not in counts


def test_the_report_lists_each_tls_context_with_an_action_for_its_role_and_the_scan_gap(tmp_path):
    _, _, out = code_run(tmp_path, {"srv.py": SERVER, "cli.py": CLIENT})
    report = full_report(out)
    section = report[report.index("## TLS set up in code: confirm at run time"):report.index("## Remediation")]
    server = next(line for line in section.splitlines() if "| server |" in line)
    client = next(line for line in section.splitlines() if "| client |" in line)
    assert "not by this code" in server and "Scan the endpoint with tls_endpoint" in server
    assert "NO: no tls_endpoint scan" in server
    assert "Confirm the library version with an SBOM" in client and "tls_endpoint scan" not in client
    coverage = report[report.index("## Coverage and blind spots"):]
    assert "NOT EXAMINED: TLS servers found in code that no scan is confirmed to have reached: payments " \
        "(4 place(s))" in coverage
    assert "TLS contexts whose role" not in coverage


def test_a_client_only_system_has_no_tls_scan_gap(tmp_path):
    _, _, out = code_run(tmp_path, {"cli.py": CLIENT})
    report = full_report(out)
    assert "TLS servers found in code" not in report and "TLS contexts whose role" not in report


SERVES_AND_CALLS_OUT = ("import ssl\n"
                        "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS)\n"
                        "ctx.load_cert_chain('c.pem', 'k.pem')\n"
                        "httpd.socket = ctx.wrap_socket(httpd.socket)\n"
                        "up = ssl.create_default_context()\n")


def test_a_server_that_also_calls_out_is_not_taken_for_a_client(tmp_path):
    """One outbound call in a server's file must not relabel the server a client: a client needs no scan,
    so the server would drop out of the coverage gap unexamined."""
    _, _, out = code_run(tmp_path, {"srv.py": SERVES_AND_CALLS_OUT})
    items = tls_items(out)
    assert items["client"]["locations"] == ["srv.py:5"]
    assert items[None]["locations"] == ["srv.py:2", "srv.py:3", "srv.py:4"]
    coverage = full_report(out).split("## Coverage and blind spots")[1]
    assert "NOT EXAMINED: TLS contexts whose role (server or client) the code does not show: payments " \
           "(3 place(s))" in coverage


def test_a_context_of_unknown_role_is_a_gap_but_not_called_a_server(tmp_path):
    """The code may not show whether a context serves or connects: it is a gap, said as such."""
    _, _, out = code_run(tmp_path, {"srv.py": "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS)\n"})
    coverage = full_report(out).split("## Coverage and blind spots")[1]
    assert "TLS servers found in code" not in coverage
    assert "TLS contexts whose role (server or client) the code does not show: payments (1 place(s))" in coverage


def test_an_outbound_call_added_to_a_server_file_changes_no_finding(tmp_path):
    """Role is part of a TLS item's id: had the server been relabelled, the diff would show it resolved."""
    root = repo(tmp_path, {"srv.py": SERVER})
    manifest = write_manifest(tmp_path, [system(targets=[{"collector": "source_code", "target": str(root)}])],
                              [root])
    out = tmp_path / "out"
    pipeline.collect(manifest, out)
    pipeline.assess(out, today=TODAY)
    before = tls_items(out)["server"]["id"]
    (root / "srv.py").write_text(SERVER + "up = ssl.create_default_context()\n")
    pipeline.collect(manifest, out)
    pipeline.assess(out, today=TODAY)
    after = tls_items(out)
    assert after["server"]["id"] == before and after["client"]["locations"] == ["srv.py:6"]
    _, _, changes = history.compare(out)
    assert not any(changes.values())


def _report_parts(out, coverage):
    assets = [CryptoAsset(**a) for a in json.loads((out / "inventory.json").read_text())]
    return markdown._runtime(assets, coverage), markdown._unexamined(assets)


def test_a_tls_endpoint_scan_elsewhere_in_the_system_does_not_examine_a_server_in_code(tmp_path):
    """qsentinel cannot tell which server a host and port reach: a scan of another host is no evidence."""
    _, _, out = code_run(tmp_path, {"srv.py": SERVER})
    scan = Coverage(collector="tls_endpoint", system="payments", target="example.com:443", ok=True)
    section, (servers, _) = _report_parts(out, [scan])
    row = next(line for line in section[-1].splitlines() if "| server |" in line)
    assert "not confirmed: this system's tls_endpoint scan (example.com:443)" in row and "| yes |" not in row
    assert servers == {"payments": 4}


def test_a_reviewer_ruling_on_a_tls_server_is_shown_and_closes_its_gap(tmp_path):
    """The reviewer maps a scan or SBOM to the server; approve records it and the item stays in view."""
    _, _, out = code_run(tmp_path, {"srv.py": SERVER, "cli.py": "import ssl\nctx = ssl.SSLContext()\n"})
    server = tls_items(out)["server"]
    review.decide(out, server["id"], True, "alice", "scan showed X25519MLKEM768")
    pipeline.assess(out, today=TODAY)
    report = full_report(out)
    section = report[report.index("## TLS set up in code"):report.index("## Remediation")]
    row = next(line for line in section.splitlines() if server["id"] in line)
    assert "alice" in row and "scan showed X25519MLKEM768" in row
    coverage = report[report.index("## Coverage and blind spots"):]
    assert "TLS servers found in code" not in coverage
    assert "TLS contexts whose role (server or client) the code does not show: payments (1 place(s))" in coverage
    assert tls_items(out)["server"]["risk_score"] == 0


def test_the_summary_agent_is_given_rated_findings_only(tmp_path):
    """TLS to confirm has no priority to report: as a low finding it would fill the top findings of a
    system with few rated ones and inflate the asset counts the summary states."""
    seen = []

    def reply(system_prompt, prompt):
        seen.append(prompt)
        return "Summary."

    root = repo(tmp_path, {"k.py": RSA, "srv.py": SERVER, "cli.py": CLIENT})
    run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(root)}])], scope_paths=[root],
        llm=FakeLLM(reply))
    facts = next(json.loads(p) for p in seen if p.startswith("{") and '"top_findings"' in p)
    assert facts["assets"] == 1 and sum(facts["by_priority"].values()) == 1
    assert [f["algorithm"] for f in facts["top_findings"]] == ["RSA"]
    assert facts["tls_set_up_in_code_to_confirm"] == 2


def test_tls_in_code_is_kept_out_of_asset_counts_and_the_summary_facts(tmp_path):
    """The summary and its counts are about rated findings; TLS to confirm is counted on its own."""
    _, _, out = code_run(tmp_path, {"k.py": RSA, "srv.py": SERVER, "cli.py": CLIENT})
    report = full_report(out)
    assert "1 cryptographic assets were identified" in report
    assert "2 TLS setup(s) found in code are listed to confirm at run time" in report
    cbom = json.loads((out / "cbom.json").read_text())
    props = [{p["name"]: p["value"] for p in c["properties"]} for c in cbom["components"]
             if c["name"] == "TLS key exchange"]
    assert sorted(p["qsentinel:role"] for p in props) == ["client", "server"]
    for p in props:
        assert p["qsentinel:kind"] == "runtime"
        assert "qsentinel:fix_route" not in p and "qsentinel:priority" not in p


def test_groups_set_anywhere_in_the_file_are_said_to_be_set_in_code(tmp_path):
    """set_ecdh_curve is usually on its own line: the item must not claim the library decides."""
    _, _, out = code_run(tmp_path, {"srv.py": SERVER + 'server.set_ecdh_curve("secp384r1")\n'})
    server = tls_items(out)["server"]
    assert server["algorithm"] == "TLS key exchange set in code"
    assert server["recommendation"].startswith("The code sets the key-exchange groups")
    assert "decided by the TLS library" not in server["recommendation"]
    assert by_name(out)[("ECDH", 384)]["risk_score"] > 0  # the named group is rated as itself


@pytest.mark.parametrize("line", ['os.environ["OPENSSL_CONF"] = str(HERE / "openssl-pq.cnf")',
                                  "os.environ.setdefault('OPENSSL_CONF', CONF)"])
def test_groups_set_through_an_openssl_configuration_file_are_not_said_to_be_the_library_s(tmp_path, line):
    """A server whose code points OpenSSL at a configuration file may pin its groups there: the item must
    not claim the library's defaults decide them."""
    _, _, out = code_run(tmp_path, {"srv.py": "import os\n" + line + "\n" + SERVER})
    server = tls_items(out)["server"]
    assert (server["algorithm"], server["confidence"]) == ("TLS key exchange set in code", "low")
    assert "OPENSSL_CONF" in server["recommendation"] and "decided by the TLS library" not in server["recommendation"]


def test_openssl_conf_goes_by_source_order_not_run_time_as_documented(tmp_path):
    """ARCHITECTURE 13k (N7) documents this limit; if it changes, change the documentation with it. Set in a
    function defined above the context but called after it, the setting is still credited, at low confidence
    so it is listed rather than trusted. Defined below the context, it is not credited: the cautious way."""
    setter = 'import os\ndef configure():\n    os.environ["OPENSSL_CONF"] = CONF\n'
    _, _, out = code_run(tmp_path / "above", {"srv.py": setter + SERVER + "configure()\n"})
    assert (tls_items(out)["server"]["algorithm"], tls_items(out)["server"]["confidence"]) == \
        ("TLS key exchange set in code", "low")
    _, _, out = code_run(tmp_path / "below", {"srv.py": SERVER + setter})
    assert tls_items(out)["server"]["algorithm"] == "TLS key exchange"


@pytest.mark.parametrize("pin", ['# call server.set_ecdh_curve("secp384r1") to pin the group',
                                 'server.set_ecdh_curve("secp384r1")  # qsentinel: describes-crypto example only'])
def test_groups_named_only_in_a_comment_or_a_marked_line_are_not_set_in_code(tmp_path, pin):
    """Only code that runs sets the groups: a comment or a line marked as describing cryptography
    must not tell the reader the code decides them."""
    _, _, out = code_run(tmp_path, {"srv.py": SERVER + pin + "\n"})
    assert tls_items(out)["server"]["algorithm"] == "TLS key exchange"


def test_a_tls_context_in_a_docstring_is_a_mention_not_an_item(tmp_path):
    _, _, out = code_run(tmp_path, {"doc.py": 'def serve():\n    """Wrap with ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)."""\n'
                                              "    return None\n"})
    assert not tls_items(out)
    assert "TLS servers found in code" not in full_report(out)


def test_a_modern_tls_floor_is_not_a_defect(tmp_path):
    _, _, out = code_run(tmp_path, {"srv.py": "ctx.minimum_version = ssl.TLSVersion.TLSv1_2\n"})
    assert ("Legacy TLS", None) not in by_name(out)
    assert tls_items(out)[None]["kind"] == "runtime"


@pytest.mark.parametrize("line", ["ctx.minimum_version = ssl.TLSVersion.TLSv1",
                                  "ctx.maximum_version = TLSVersion.TLSv1_1",
                                  "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)"])
def test_a_legacy_tls_floor_in_python_is_a_defect_beside_the_tls_context(tmp_path, line):
    _, _, out = code_run(tmp_path, {"srv.py": line + "\n"})
    legacy = by_name(out)[("Legacy TLS", None)]
    assert legacy["kind"] == "defect" and legacy["risk_score"] > 0
    assert None in tls_items(out)


def test_a_legacy_floor_on_a_server_s_line_keeps_its_own_id(tmp_path):
    """Role tells TLS contexts apart; a defect on the same line is the same defect, whatever the role."""
    _, _, out = code_run(tmp_path, {"srv.py": SERVER.replace("TLSv1_2", "TLSv1")})
    legacy = by_name(out)[("Legacy TLS", None)]
    assert legacy["role"] is None and legacy["locations"] == ["srv.py:3"]
    _, _, alone = code_run(tmp_path / "b", {"srv.py": "\n\nserver.minimum_version = ssl.TLSVersion.TLSv1\n"})
    assert by_name(alone)[("Legacy TLS", None)]["id"] == legacy["id"]


def test_comparing_against_a_legacy_version_is_not_setting_it(tmp_path):
    _, _, out = code_run(tmp_path, {"srv.py": "if a.minimum_version == ssl.TLSVersion.TLSv1:\n"
                                              '    raise ValueError("refuse TLS 1.0")\n'})
    assert ("Legacy TLS", None) not in by_name(out)


def test_the_lowest_version_the_library_allows_is_a_possible_legacy_floor(tmp_path):
    """MINIMUM_SUPPORTED is TLS 1.0 on some OpenSSL builds and security levels, not on others."""
    _, _, out = code_run(tmp_path, {"srv.py": "ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED\n"})
    legacy = by_name(out)[("Legacy TLS", None)]
    assert legacy["kind"] == "defect" and legacy["confidence"] == "low"


@pytest.mark.parametrize("line,key", [('ctx.set_ecdh_curve("prime256v1")', ("ECDH", 256)),
                                      ("ctx.set_ecdh_curve('secp384r1')", ("ECDH", 384))])
def test_a_curve_set_on_a_tls_context_is_reported_as_that_key_exchange(tmp_path, line, key):
    """set_ecdh_curve names the group, so the finding is that curve, not a context to confirm."""
    _, _, out = code_run(tmp_path, {"srv.py": line + "\n"})
    assets = by_name(out)
    assert assets[key]["usage"] == "key_exchange"
    assert not tls_items(out) and ("ECC", key[1]) not in assets


def test_a_curve_the_code_does_not_name_is_still_set_in_code(tmp_path):
    _, _, out = code_run(tmp_path, {"srv.py": "ctx.set_ecdh_curve(settings.curve)\n"})
    assert tls_items(out)[None]["algorithm"] == "TLS key exchange set in code"


@pytest.mark.parametrize("line", [
    "s = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)",
    "uvicorn.run(app, host='0.0.0.0', ssl_keyfile='k.pem', ssl_certfile='c.pem')",
    'app.run(ssl_context=("cert.pem", "key.pem"))',
])
def test_python_tls_servers_are_recognised_as_servers(tmp_path, line):
    _, _, out = code_run(tmp_path, {"srv.py": line + "\n"})
    assert set(tls_items(out)) == {"server"}


def test_gunicorn_s_certificate_setting_is_a_server_only_in_its_configuration_file(tmp_path):
    _, _, out = code_run(tmp_path, {"gunicorn.conf.py": 'bind = "0.0.0.0:443"\ncertfile = "/etc/ssl/server.pem"\n',
                                    "client.py": 'certfile = "/etc/client/client.pem"\n'})
    assert set(tls_items(out)) == {"server"} and tls_items(out)["server"]["locations"] == ["gunicorn.conf.py:2"]


def test_a_gunicorn_configuration_under_another_name_gives_no_tls_item_as_documented(tmp_path):
    """ARCHITECTURE 13k and the README (N8) document this gap; if it closes, change the documentation with it."""
    conf = 'bind = "0.0.0.0:443"\ncertfile = "/etc/ssl/server.pem"\nkeyfile = "/etc/ssl/server.key"\n'
    _, _, out = code_run(tmp_path, {"web.py": conf})  # loaded with gunicorn -c web.py
    assert tls_items(out) == {}


def test_a_mutual_tls_client_is_not_reported_as_an_unexamined_server(tmp_path):
    _, _, out = code_run(tmp_path, {"app.py": 'import ssl\ncertfile = "/etc/client/client.pem"\n'
                                              "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n"
                                              "ctx.load_cert_chain(certfile)\n"
                                              'conn = ctx.wrap_socket(sock, server_hostname="api")\n'})
    assert "server" not in tls_items(out)
    assert "TLS servers found in code" not in full_report(out)


def test_a_purpose_on_the_next_line_does_not_make_a_server_a_client(tmp_path):
    """A line reader cannot see a role written on the next line, so it must not guess one."""
    _, _, out = code_run(tmp_path, {"srv.py": "s = ssl.create_default_context(\n"
                                              "    purpose=ssl.Purpose.CLIENT_AUTH)\n"})
    assert set(tls_items(out)) == {None}


def test_the_knowledge_base_version_changes_with_its_content():
    """Assessments record the knowledge-base version and the agent cache keys on it: a content change
    without a new version would pass off different ratings as the same. Bump both together."""
    text = (Path(knowledge.__file__).parent / "algorithms.yaml").read_text()
    body = "\n".join(line for line in text.splitlines() if not line.startswith(("version:", "as_of:")))
    assert (load_kb().version, hashlib.sha256(body.encode()).hexdigest()[:16]) == ("2026.12.13.1", KB_DIGEST)


def test_triage_never_reclassifies_an_algorithm_the_knowledge_base_knows(tmp_path):
    """A model may map an unrecognised name onto a known algorithm; it must not rewrite a recognised one,
    least of all into a post-quantum algorithm that then scores 0."""
    def answer_x25519mlkem768(system_prompt, prompt):
        return json.dumps([{"id": f["id"], "verdict": "confirmed", "algorithm": "X25519MLKEM768",
                            "note": "OpenSSL 3.5 negotiates the hybrid group by default."}
                           for f in json.loads(prompt)["findings"]])
    kb = load_kb()
    known = Algorithm(name="Opaque scheme", family="test", exposure=Exposure.UNKNOWN)
    kb = KnowledgeBase(kb.version, [*kb.algorithms, known])
    recognised = CryptoAsset(id="a", system="s", algorithm="Opaque scheme", usage=Usage.KEY_EXCHANGE,
                             confidence=Confidence.MEDIUM, discovery_methods=["x"], locations=["a.py:1"],
                             evidence=[], observation_count=1)
    unrecognised = recognised.model_copy(update={"id": "b", "algorithm": "kyberish-768"})
    triage([recognised, unrecognised], kb, FakeLLM(answer_x25519mlkem768), AgentLog(tmp_path / "log.jsonl"))
    assert (recognised.algorithm, recognised.exposure.value) == ("Opaque scheme", "unknown")
    assert (unrecognised.algorithm, unrecognised.exposure.value) == ("X25519MLKEM768", "post_quantum")


def test_a_model_answering_for_tls_in_code_changes_nothing(tmp_path):
    def answer_x25519mlkem768(system_prompt, prompt):
        if "triage" not in system_prompt:
            return "Summary."
        return json.dumps([{"id": f["id"], "verdict": "confirmed", "algorithm": "X25519MLKEM768", "note": "n"}
                           for f in json.loads(prompt)["findings"]])
    root = repo(tmp_path, {"srv.py": "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"})
    _, _, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(root)}])],
                    scope_paths=[root], llm=FakeLLM(answer_x25519mlkem768))
    server = tls_items(out)["server"]
    assert (server["algorithm"], server["exposure"], server["review"]) == ("TLS key exchange", "unknown", "none")


# --- The executive summary's at-risk figures (#114) ---

def _summary_for(**counts):
    from qsentinel.agents.narrative import draft_summary
    facts = {"assets": 9, "systems": 1, "vulnerable": 8, "by_priority": {}, "needs_review": 0, "coverage_gaps": 0,
             "hndl_exposed": 0, "evidence_exposed": 0, **counts}
    return draft_summary(facts, None, AgentLog(Path("never-written.jsonl")))[0]  # no model: nothing is logged


@pytest.mark.parametrize(("hndl", "evidence", "says", "never"), [
    (0, 0, ["No finding in the systems' own code protects data"], ["already at risk", "sign records", "signs records"]),
    (1, 0, ["1 of those protects data", "already at risk"], ["No finding", "sign records", "signs records"]),
    (3, 0, ["3 of those protect data", "already at risk"], ["No finding", "sign records", "signs records"]),
    (0, 1, ["No finding in the systems' own code protects data", "1 finding signs records"], ["already at risk"]),
    (0, 4, ["No finding in the systems' own code protects data", "4 findings sign records"], ["already at risk"]),
    (2, 4, ["2 of those protect data", "already at risk", "4 findings sign records"], ["No finding"]),
])
def test_the_summary_says_traffic_is_at_risk_only_when_a_finding_puts_it_at_risk(hndl, evidence, says, never):
    """Saying "traffic recorded today is already at risk" beside a count of 0 tells a board the opposite of the
    findings; signed records kept as evidence are a risk of their own and get their own count."""
    text = _summary_for(hndl_exposed=hndl, evidence_exposed=evidence)
    assert all(s in text for s in says) and not any(n in text for n in never)


def test_dependency_findings_at_risk_are_counted_apart_from_the_own_code_column():
    text = _summary_for(dependency_hndl_exposed=3, dependency_evidence_exposed=8)
    assert "No finding in the systems' own code protects data" in text
    assert ("11 more findings from dependencies (libraries, runtimes and images) are at risk where the code uses "
            "them (3 for long-lived confidential data and 8 for records kept as evidence)") in text
    assert "dependencies" not in _summary_for()


@pytest.mark.parametrize(("counts", "says"), [
    ({"supplier_hndl_exposed": 1}, "1 more finding owned by suppliers is at risk too, and the supplier owns the fix "
                                   "(1 for long-lived confidential data)"),
    ({"supplier_hndl_exposed": 2, "supplier_evidence_exposed": 1},
     "3 more findings owned by suppliers are at risk too, and the supplier owns the fix (2 for long-lived "
     "confidential data and 1 for records kept as evidence)"),
    ({"defect_hndl_exposed": 1}, "1 more finding among the defects is at risk too (1 for long-lived confidential "
                                 "data)"),
    ({"dependency_evidence_exposed": 1}, "1 more finding from dependencies (libraries, runtimes and images) is at "
                                         "risk where the code uses them (1 for records kept as evidence)"),
])
def test_findings_at_risk_outside_the_own_code_table_are_still_counted(counts, says):
    """The own-code figure can truthfully be none while a supplier's product or a defect leaves recorded traffic
    exposed: the summary must not stop at "No finding in the systems' own code"."""
    text = _summary_for(**counts)
    assert "No finding in the systems' own code protects data" in text and says in text


def _every_at_risk_finding_is_counted(out) -> None:
    """Each finding at risk is in exactly one of the summary's counts, whichever table lists it: the figures the
    summary states add up to the inventory's."""
    import re
    summary = full_report(out).split("## Executive summary\n\n")[1].split("\n\n")[0]
    own_hndl = re.search(r"(\d+) of those protects? data", summary)
    own_evidence = re.search(r"(\d+) findings? signs? records", summary)
    stated = {"hndl": (int(own_hndl[1]) if own_hndl else 0)
                      + sum(map(int, re.findall(r"(\d+) for long-lived confidential data", summary))),
              "evidence": (int(own_evidence[1]) if own_evidence else 0)
                          + sum(map(int, re.findall(r"(\d+) for records kept as evidence", summary)))}
    found = json.loads((out / "inventory.json").read_text())
    open_ = [a for a in found if not a["non_production"] and not (a["review"] == "accepted" and a["decided_by"])]
    assert stated == {k: sum(a[f"{k}_exposed"] for a in open_) for k in ("hndl", "evidence")}


def _column_counts(report: str) -> tuple[int, int]:
    table = section(report, FINDINGS)  # the quantum rows: the summary's figures count those
    rows = [line.split(" | ") for line in table.splitlines() if line.startswith("| F") and "| quantum |" in line]
    header = next(line for line in table.splitlines() if line.startswith("| Ref")).split(" | ")
    col = [r[header.index("At risk now")] for r in rows]
    return col.count("HNDL"), col.count("evidence")


@pytest.mark.parametrize("evidence_years", [0, 10])
def test_the_summary_counts_are_the_at_risk_now_column(tmp_path, evidence_years):
    """The reader checks the summary against the table: both figures must be the column's, whatever they are."""
    files = {"r.py": "k = Ed25519PrivateKey.generate()\n",
             "kx.py": "from cryptography.hazmat.primitives.asymmetric import x25519\nx25519.X25519PrivateKey.generate()\n"}
    _, _, out = code_run(tmp_path, files, evidence_years=evidence_years, confidentiality_years=20)
    report = full_report(out)
    hndl, evidence = _column_counts(report)
    summary = report.split("## Executive summary\n\n")[1].split("\n\n")[0]
    assert hndl == 1 and evidence == (1 if evidence_years else 0)  # the fixture exercises both columns
    assert "1 of those protects data" in summary
    assert ("1 finding signs records" in summary) is bool(evidence)
    _every_at_risk_finding_is_counted(out)


def test_supplier_owned_exposure_at_risk_is_in_the_summary(tmp_path):
    """#114 review: supplier-owned RSA marked "yes" (HNDL) in Exposure owned by suppliers must be counted."""
    assets, _, out = run(tmp_path, [system(vendor_managed=True, vendor="Acme Payments Ltd")])
    inherited = [a for a in assets.values() if a["origin"] == "inherited" and a["hndl_exposed"]]
    assert inherited  # the fixture has supplier-owned findings at risk
    report = full_report(out)
    summary = report.split("## Executive summary\n\n")[1].split("\n\n")[0]
    n = len(inherited)
    assert f"{n} more finding{'' if n == 1 else 's'} owned by suppliers {'is' if n == 1 else 'are'} at risk" in summary
    _every_at_risk_finding_is_counted(out)


def test_a_defect_at_risk_is_in_the_summary(tmp_path):
    """RSA-1024 of unknown use is a defect and, scored as the worse case, at risk now: the Defects table has no
    At risk now column, so the summary counts it on its own."""
    _, _, out = code_run(tmp_path, {"keys.py": "rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"},
                         confidentiality_years=20)
    weak = by_name(out)[("RSA", 1024)]
    assert weak["kind"] == "defect" and weak["hndl_exposed"]
    summary = full_report(out).split("## Executive summary\n\n")[1].split("\n\n")[0]
    assert "No finding in the systems' own code protects data" in summary
    assert "1 more finding among the defects is at risk too (1 for long-lived confidential data)" in summary
    _every_at_risk_finding_is_counted(out)
