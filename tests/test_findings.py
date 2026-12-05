"""How findings are rated and reported: defects vs exposure, NSA status, ownership, coverage."""

import json
from datetime import UTC

import pytest
import yaml

from helpers import TODAY, inventory, run, system
from qsentinel import intel, pipeline, review
from qsentinel.knowledge import Break, load_kb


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
    report = (out / "report.md").read_text()
    defects = report[report.index("## Defects"):report.index("## Quantum exposure")]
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


# --- A recorded public break changes the report ---

def test_a_public_break_lifts_the_cap_and_puts_containment_first(tmp_path, monkeypatch):
    kb = load_kb()
    kb.lookup("ECDSA").broken = Break(date="2027-01-01", source="test", max_bits=256)
    monkeypatch.setattr(pipeline, "load_kb", lambda: kb)
    _, _, out = code_run(tmp_path, {"t.py": 'a = "ES256"\nb = "ES384"\n'})
    assets = by_name(out)
    assert assets[("ECDSA", 256)]["publicly_broken"] and assets[("ECDSA", 256)]["priority"] == "critical"
    assert not assets[("ECDSA", 384)]["publicly_broken"]
    report = (out / "report.md").read_text()
    assert report.index("## Confirmed break: contain first") < report.index("## Executive summary")


def test_no_break_means_no_containment_section(tmp_path):
    _, _, out = code_run(tmp_path, {"t.py": 'a = "ES256"\n'})
    assert "Confirmed break" not in (out / "report.md").read_text()


# --- Who owns the fix, and by which route ---

def test_supplier_owned_exposure_is_attributed_to_the_supplier_and_reported_once(tmp_path):
    assets, _, out = run(tmp_path, [system(vendor_managed=True, vendor="Acme Payments Ltd")])
    rsa = assets[("RSA", "unknown")]
    assert rsa["origin"] == "inherited" and rsa["fix_route"] == "vendor" and rsa["fix_owner"] == "Acme Payments Ltd"
    report = (out / "report.md").read_text()
    suppliers = report[report.index("## Exposure owned by suppliers"):report.index("## Remediation routes")]
    assert suppliers.count("Acme Payments Ltd") == 1
    exposure = report[report.index("## Quantum exposure"):report.index("## Exposure owned by suppliers")]
    assert "Acme Payments Ltd" not in exposure


def test_own_findings_name_the_owning_team(tmp_path):
    assets, _, _ = run(tmp_path, [system(owner="Payments platform team")])
    assert assets[("RSA", "unknown")]["fix_owner"] == "Payments platform team"


def test_each_finding_says_what_an_attacker_gains(tmp_path):
    """A high finding must say what failure would give an attacker, in words that match its score."""
    assets, _, out = run(tmp_path, [system()])
    rsa = assets[("RSA", "unknown")]["attacker_gain"]
    assert "not known" in rsa and "anyone recording it now" in rsa  # unknown use is scored as the worse case
    assert "Data recorded today is not at risk" in assets[("ECDSA", "signature")]["attacker_gain"]
    assert "## Principal risks" in (out / "report.md").read_text()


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
    assert "| VPN and remote access | NOT EXAMINED |" in (out / "report.md").read_text()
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
    assert "Guidance was not refreshed for this run" in (out / "report.md").read_text()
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

    report = (out / "report.md").read_text()
    section = report[report.index("## Tests, examples and scripts"):report.index("## Remediation routes")]
    assert "RSA-1024" in section and "RSA-2048" not in section
    assert "RSA-1024" not in report[report.index("## Principal risks"):report.index("## Tests, examples")]

    _, _, alone = code_run(tmp_path / "alone", {"app.py": "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"})
    assert _readiness(report) == _readiness((alone / "report.md").read_text())


def _readiness(report: str) -> str:
    return report.split("**Readiness score: ")[1].split("**")[0]


def test_excluded_directories_are_not_read_and_the_report_says_so(tmp_path):
    root = repo(tmp_path, {"app.py": "x = 1\n"})
    (root / "third_party").mkdir()
    (root / "third_party" / "lib.py").write_text("hashlib.md5(b'x')\n")
    target = [{"collector": "source_code", "target": str(root), "options": {"exclude": ["third_party"]}}]
    _, _, out = run(tmp_path, [system(targets=target)], scope_paths=[root])
    assert ("MD5", None) not in by_name(out)
    assert "third_party" in (out / "report.md").read_text()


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
    assert "| evidence |" in (kept / "report.md").read_text()


# --- The report says where: every location, with what matched ---

def test_report_lists_every_location_of_every_finding_in_line_order(tmp_path):
    """A finding an engineer cannot locate cannot be fixed: no location may be summarised away."""
    lines = ["x = 1\n"] * 12
    for n in (2, 9, 10):
        lines[n - 1] = 'alg = "ES256"\n'
    _, _, out = code_run(tmp_path, {"jwt.py": "".join(lines), "b.py": 'alg = "ES256"\n'})
    finding = by_name(out)[("ECDSA", 256)]
    report = (out / "report.md").read_text()
    appendix = report[report.index("## Appendix: where each finding was seen"):]
    entry = appendix[appendix.index(f"Finding id `{finding['id']}`"):]
    order = [entry.index(f"| jwt.py:{n} |") for n in (2, 9, 10)]
    assert order == sorted(order)  # 9 before 10, not string order
    assert "| b.py:1 | rule:jwt-ecdsa match:\"ES256\" | 1 |" in entry
    exposure = report[report.index("## Quantum exposure"):report.index("## Appendix")]
    assert "| F1 |" in exposure and "### F1: high" in appendix


def test_cbom_occurrences_carry_file_and_line(tmp_path):
    _, _, out = code_run(tmp_path, {"jwt.py": 'x = 1\nalg = "ES256"\n'})
    component = next(c for c in json.loads((out / "cbom.json").read_text())["components"] if c["name"] == "ECDSA")
    occurrence = component["evidence"]["occurrences"][0]
    assert occurrence["location"].endswith("/jwt.py") and occurrence["line"] == 2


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
    assert "could not be parsed" not in (out / "report.md").read_text()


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
    """A Groovy service with no findings must not read as a service with no cryptography."""
    _, _, out = code_run(tmp_path, {
        "Signer.groovy": "def sig = Signature.getInstance('SHA256withRSA')\n",
        "Keys.groovy": "def k = 1\n", "Main.hs": "main = pure ()\n",
        "app.py": "x = 1\n", "logo.png": "", "README.md": "RSA\n",
    })
    report = (out / "report.md").read_text()
    assert "NOT READ: 3 source file(s)" in report and ".groovy (2), .hs (1)" in report
    assert ".png" not in report and ".md (" not in report  # only source code counts as unread


def test_a_fully_read_repository_reports_nothing_unread(tmp_path):
    _, _, out = code_run(tmp_path, {"app.py": "x = 1\n"})
    assert "NOT READ" not in (out / "report.md").read_text()
