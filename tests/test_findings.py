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
