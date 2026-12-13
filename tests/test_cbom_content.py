"""Issue #89: what the CBOM says about each algorithm must be right, because GRC tools and migration teams import it
and act on it. The primitive is the algorithm's, not its use's (ChaCha20-Poly1305 is authenticated encryption, not a
block cipher); post-quantum algorithms carry their NIST security category; curves are named, not given as a size;
OIDs are given where the algorithm has one; and successive CBOMs of an engagement can be told apart."""

import json
import re

import pytest
from test_agent_gaps import cyclonedx_validator

from helpers import TODAY, run, system
from qsentinel import pipeline
from qsentinel.collectors.common import ssh_cipher, suite_findings
from qsentinel.collectors.semgrep import _algorithm as semgrep_name
from qsentinel.engine.inventory import build_inventory
from qsentinel.intel import proposals
from qsentinel.knowledge import Algorithm, KnowledgeBase, load_kb
from qsentinel.models import Exposure, Observation, Usage
from qsentinel.report import cbom as cbom_module
from qsentinel.report.cbom import engagement_id, previous_cbom, to_cbom

KB = load_kb()
# Post-quantum algorithms NIST assigns no security category: listed here, with the source, rather than given one.
NO_CATEGORY = {"LMS": "NIST SP 800-208 assigns LMS, HSS and XMSS no security category"}


def cbom(*seen, **kw):
    """The CBOM for observations given as (name as a collector saw it, usage[, key bits]), all in one system."""
    observations = [Observation(collector="tls_endpoint", system="web", target="example.com:443",
                                location=f"example.com:443 ({i})", algorithm_raw=s[0], usage=s[1],
                                key_bits=s[2] if len(s) > 2 else None) for i, s in enumerate(seen)]
    return to_cbom(build_inventory(observations, KB), "client", kb=KB, generated="2026-12-13T10:00:00+00:00", **kw)


def one(*seen):
    """The only component, as (algorithmProperties, oid or None, properties)."""
    [c] = cbom(*seen)["components"]
    props = {p["name"]: p["value"] for p in c["properties"]}
    return c["cryptoProperties"]["algorithmProperties"], c["cryptoProperties"].get("oid"), props


def suite(name, protocol="TLSv1.2"):
    """The bulk cipher's component for a negotiated suite, as the TLS collectors record it."""
    [(raw, usage, _)] = [f for f in suite_findings(name, protocol) if f[1] is Usage.ENCRYPTION]
    return one((raw, usage))


# --- The knowledge base: every algorithm the CBOM rests on has the facts it needs ---------------------------------

def gaps(kb: KnowledgeBase) -> list[str]:
    """What the CBOM would leave out or get wrong for this knowledge base."""
    out = []
    for a in kb.algorithms:
        forms = [(a.name, a.cbom_facts(None))] + [(v.names[0], a.cbom_facts(v.names[0])) for v in a.variants]
        if a.exposure in (Exposure.VULNERABLE, Exposure.POST_QUANTUM):
            for name, facts in forms:
                if not facts.primitive:
                    out.append(f"{name}: no primitive")
        if a.exposure is Exposure.POST_QUANTUM and a.name not in NO_CATEGORY:
            out += [f"{name}: no NIST level" for name, facts in forms if facts.nist_level is None]
        if a.exposure is Exposure.VULNERABLE:  # classical public-key: broken by Shor, no category met
            out += [f"{name}: NIST level {facts.nist_level}, not 0" for name, facts in forms if facts.nist_level != 0]
    return out


def test_every_vulnerable_or_post_quantum_algorithm_has_a_primitive_and_its_nist_level():
    """A vulnerable algorithm with no primitive reads as 'unknown' in the client's GRC tool, and a post-quantum one
    with no level cannot be told from a classical one by the very field CycloneDX has for it."""
    assert gaps(KB) == []


@pytest.mark.parametrize("name, field", [("RSA", "primitive"), ("ML-KEM", "nist_level"), ("ECDH", "nist_level")])
def test_the_gap_check_catches_a_missing_fact(name, field):
    """The check above would fail if an algorithm lost the fact: it is not vacuous."""
    algorithms = []
    for a in KB.algorithms:
        if a.name == name:
            a = Algorithm.model_validate(a.model_dump() | {
                "cbom": a.cbom.model_dump() | {field: None},
                "variants": [v.model_dump() | {field: None} for v in a.variants]})
        algorithms.append(a)
    assert any(g.startswith(name) for g in gaps(KnowledgeBase(KB.version, algorithms, recipes=KB.recipes)))


def test_oids_are_dotted_and_no_two_algorithms_share_one():
    """A copy-pasted OID would silently call one algorithm another in every client's inventory."""
    seen: dict[str, str] = {}
    for a in KB.algorithms:
        for name, facts in [(a.name, a.cbom)] + [(v.names[0], v) for v in a.variants]:
            if facts and facts.oid:
                assert re.fullmatch(r"[0-2](\.(0|[1-9]\d*))+", facts.oid), name
                assert seen.setdefault(facts.oid, name) == name, f"{name} and {seen[facts.oid]} share {facts.oid}"


def test_a_variant_spelled_with_a_name_its_algorithm_does_not_have_is_refused():
    """A variant no lookup can reach would never be seen, so its facts would silently never apply."""
    data = KB.lookup("ML-KEM").model_dump() | {"variants": [{"names": ["ML-KEM-2048"], "nist_level": 5}]}
    with pytest.raises(ValueError, match="ML-KEM-2048"):
        KnowledgeBase(KB.version, [Algorithm.model_validate(data)])


# --- primitive: the algorithm's, not its use's ----------------------------------------------------------------------

def test_chacha20_poly1305_is_authenticated_encryption_and_chacha20_alone_a_stream_cipher():
    algorithm, oid, _ = suite("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
    assert algorithm["primitive"] == "ae"
    assert oid == "1.2.840.113549.1.9.16.3.18"  # id-alg-AEADChaCha20Poly1305, RFC 8103
    assert one(("ChaCha20", Usage.ENCRYPTION))[0]["primitive"] == "stream-cipher"


@pytest.mark.parametrize("name, protocol, oid", [
    ("TLS_AES_128_GCM_SHA256", "TLSv1.3", "2.16.840.1.101.3.4.1.6"),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLSv1.2", "2.16.840.1.101.3.4.1.46"),
])
def test_aes_gcm_is_authenticated_encryption_with_its_mode_and_oid(name, protocol, oid):
    algorithm, got, _ = suite(name, protocol)
    assert (algorithm["primitive"], algorithm["mode"], got) == ("ae", "gcm", oid)


def test_aes_cbc_stays_a_block_cipher_with_no_mode_claimed():
    """CBC is not authenticated: calling it ae would hide exactly the suites a migration team should retire."""
    algorithm, oid, _ = suite("TLS_RSA_WITH_AES_128_CBC_SHA")
    assert algorithm == {"primitive": "block-cipher", "parameterSetIdentifier": "128"} and oid is None


def test_one_aes_finding_seen_as_both_gcm_and_cbc_claims_neither_mode():
    """A finding that covers both is described only by what is true of both: AES-128, a block cipher."""
    algorithm, oid, _ = one(("AES-128-GCM", Usage.ENCRYPTION), ("AES-128", Usage.ENCRYPTION))
    assert algorithm["primitive"] == "block-cipher" and "mode" not in algorithm and oid is None


@pytest.mark.parametrize("usage, primitive", [
    (Usage.KEY_EXCHANGE, "pke"),  # RSA key transport encrypts the premaster secret: it agrees nothing
    (Usage.ENCRYPTION, "pke"),
    (Usage.SIGNATURE, "signature"),
    (Usage.UNKNOWN, "pke"),
])
def test_rsa_is_public_key_encryption_or_signature_never_key_agreement_or_unknown(usage, primitive):
    algorithm, oid, _ = one(("RSA", usage, 2048))
    assert algorithm["primitive"] == primitive
    assert oid == "1.2.840.113549.1.1.1"  # rsaEncryption, RFC 8017


def test_an_algorithm_the_knowledge_base_does_not_know_is_not_called_a_block_cipher():
    assert one(("Camellia-256", Usage.ENCRYPTION))[0]["primitive"] == "unknown"


# --- nistQuantumSecurityLevel -------------------------------------------------------------------------------------

@pytest.mark.parametrize("raw, level, parameter_set, oid", [
    ("ML-KEM-512", 1, "512", "2.16.840.1.101.3.4.4.1"),
    ("ML-KEM-768", 3, "768", "2.16.840.1.101.3.4.4.2"),
    ("MLKEM1024", 5, "1024", "2.16.840.1.101.3.4.4.3"),
    ("ML-DSA-44", 2, "44", "2.16.840.1.101.3.4.3.17"),
    ("ML-DSA-65", 3, "65", "2.16.840.1.101.3.4.3.18"),
    ("ML-DSA-87", 5, "87", "2.16.840.1.101.3.4.3.19"),
    ("SLH-DSA-SHA2-128s", 1, "SHA2-128s", "2.16.840.1.101.3.4.3.20"),
    ("SLH-DSA-SHAKE-192f", 3, "SHAKE-192f", "2.16.840.1.101.3.4.3.29"),
    ("SLH-DSA-SHA2-256f", 5, "SHA2-256f", "2.16.840.1.101.3.4.3.25"),
])
def test_a_post_quantum_parameter_set_carries_its_fips_category_and_oid(raw, level, parameter_set, oid):
    """FIPS 203 table 2, FIPS 204 table 1, FIPS 205 table 2; OIDs from the NIST Computer Security Objects Register."""
    algorithm, got, props = one((raw, Usage.UNKNOWN))
    assert (algorithm["nistQuantumSecurityLevel"], algorithm["parameterSetIdentifier"], got) == (level, parameter_set, oid)
    assert props["qsentinel:variant"] == raw if raw != "MLKEM1024" else props["qsentinel:variant"] == "ML-KEM-1024"


def test_a_post_quantum_algorithm_with_no_parameter_set_seen_claims_only_the_weakest_category():
    """ML-KEM seen without its set may be ML-KEM-512: claiming more would overstate the client's protection."""
    algorithm, oid, _ = one(("ML-KEM", Usage.KEY_EXCHANGE))
    assert (algorithm["primitive"], algorithm["nistQuantumSecurityLevel"], oid) == ("kem", 1, None)


def test_hybrid_key_exchange_has_the_category_of_its_ml_kem():
    assert one(("X25519MLKEM768", Usage.KEY_EXCHANGE))[0]["nistQuantumSecurityLevel"] == 3
    assert one(("SecP384r1MLKEM1024", Usage.KEY_EXCHANGE))[0]["nistQuantumSecurityLevel"] == 5


@pytest.mark.parametrize("raw, usage", [("RSA", Usage.SIGNATURE), ("ECDH", Usage.KEY_EXCHANGE),
                                        ("X25519", Usage.KEY_EXCHANGE), ("Ed25519", Usage.SIGNATURE)])
def test_classical_public_key_meets_no_category(raw, usage):
    assert one((raw, usage))[0]["nistQuantumSecurityLevel"] == 0


def test_symmetric_and_hash_algorithms_claim_no_post_quantum_category():
    for raw, usage in (("AES-256", Usage.ENCRYPTION), ("SHA-256", Usage.HASH)):
        assert "nistQuantumSecurityLevel" not in one((raw, usage))[0]


# --- curves -------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("raw, curve", [("secp256r1", "secg/secp256r1"), ("P-384", "secg/secp384r1"),
                                        ("prime256v1", "secg/secp256r1"), ("secp521r1", "secg/secp521r1")])
def test_a_named_curve_is_given_as_its_curve_not_as_a_size(raw, curve):
    algorithm, oid, _ = one((raw, Usage.KEY_EXCHANGE))
    assert algorithm["curve"] == curve and "parameterSetIdentifier" not in algorithm
    assert oid == "1.3.132.1.12"  # id-ecDH, RFC 5480


def test_an_ec_key_whose_curve_was_not_seen_names_no_curve_and_keeps_its_size_as_a_property():
    """A 256-bit EC key may be on secp256r1, secp256k1 or brainpoolP256r1: the size is kept, the curve not guessed."""
    algorithm, _, props = one(("ECDHE", Usage.KEY_EXCHANGE, 256))
    assert "curve" not in algorithm and "parameterSetIdentifier" not in algorithm
    assert props["qsentinel:key_bits"] == "256"


def test_one_finding_seen_by_curve_name_and_by_size_alone_names_no_curve():
    algorithm, _, _ = one(("secp256r1", Usage.KEY_EXCHANGE), ("ECDHE", Usage.KEY_EXCHANGE, 256))
    assert "curve" not in algorithm


# --- collectors keep what tells the variants apart ----------------------------------------------------------------

@pytest.mark.parametrize("name, expected", [
    ("aes256-gcm@openssh.com", "AES-256-GCM"), ("aes128-ctr", "AES-128"),
    ("chacha20-poly1305@openssh.com", "ChaCha20-Poly1305"),
])
def test_ssh_ciphers_keep_their_aead_mode(name, expected):
    assert ssh_cipher(name) == expected


@pytest.mark.parametrize("raw, parse, expected", [
    ("Aes256Gcm", "aead", "AES-256-GCM"), ("ChaCha20Poly1305", "aead", "ChaCha20-Poly1305"),
    ("XChaCha20Poly1305", "aead", "XChaCha20-Poly1305"),  # not RFC 8439's construction: no RFC 8103 OID
    ("AesGcm", "dotnet", "AES-GCM"), ("Aes", "dotnet", "AES"), ("ChaCha20Poly1305", "dotnet", "ChaCha20-Poly1305"),
])
def test_semgrep_names_keep_their_aead_mode(raw, parse, expected):
    assert semgrep_name(raw, parse) == expected
    assert KB.lookup(expected) is not None


def test_xchacha20_poly1305_is_authenticated_encryption_without_chacha20_poly1305s_oid():
    algorithm, oid, _ = one(("XChaCha20-Poly1305", Usage.ENCRYPTION))
    assert algorithm["primitive"] == "ae" and oid is None


# --- the document: serial number, timestamp, version --------------------------------------------------------------

def test_a_cbom_has_a_serial_number_and_the_assessments_time():
    bom = cbom(("RSA", Usage.SIGNATURE))
    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}", bom["serialNumber"])
    assert (bom["version"], bom["metadata"]["timestamp"]) == (1, "2026-12-13T10:00:00+00:00")


def test_the_version_goes_up_when_the_engagements_inventory_changes_and_the_serial_stays():
    first = cbom(("RSA", Usage.SIGNATURE))
    second = cbom(("RSA", Usage.SIGNATURE), ("ML-KEM-768", Usage.KEY_EXCHANGE), previous=first)
    third = cbom(("ML-KEM-768", Usage.KEY_EXCHANGE), previous=second)
    assert [b["version"] for b in (first, second, third)] == [1, 2, 3]
    assert first["serialNumber"] == second["serialNumber"] == third["serialNumber"]


def test_re_assessing_unchanged_evidence_keeps_the_version_and_takes_the_new_assessments_time():
    """A re-run that saw nothing new is not a new revision of the inventory; its timestamp is still its own, the same
    as run.json's, so the CBOM always says when the assessment behind it ran."""
    first = cbom(("RSA", Usage.SIGNATURE))
    again = to_cbom(build_inventory([Observation(collector="tls_endpoint", system="web", target="example.com:443",
                                                 location="example.com:443 (0)", algorithm_raw="RSA",
                                                 usage=Usage.SIGNATURE)], KB),
                    "client", kb=KB, generated="2026-12-14T09:00:00+00:00", previous=first)
    assert (again["serialNumber"], again["version"]) == (first["serialNumber"], 1)
    assert again["metadata"]["timestamp"] == "2026-12-14T09:00:00+00:00"
    assert again["components"] == first["components"]


def test_a_cbom_from_before_serial_numbers_is_continued_with_a_new_serial_and_a_higher_version():
    """v0.5.1 wrote version 1 and no serial: upgrading must neither stop the run nor send the version back."""
    old = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "metadata": {}, "components": []}
    bom = cbom(("RSA", Usage.SIGNATURE), previous=old)
    assert bom["version"] == 2 and bom["serialNumber"].startswith("urn:uuid:")


def test_a_cbom_copied_from_another_engagement_or_folder_never_lends_its_serial(recwarn):
    """Two engagements must never carry one BOM serial: a copied output folder starts its own, said out loud, and the
    version still only goes up."""
    original = cbom(("RSA", Usage.SIGNATURE), engagement="engagement-a")
    copy = cbom(("RSA", Usage.SIGNATURE), previous=original, engagement="engagement-b")
    assert copy["serialNumber"] != original["serialNumber"] and copy["version"] == 2
    assert any("another engagement or folder" in str(w.message) for w in recwarn)
    same = cbom(("RSA", Usage.SIGNATURE), previous=original, engagement="engagement-a")
    assert same["serialNumber"] == original["serialNumber"]


def test_the_engagement_is_the_client_and_the_output_folder(tmp_path):
    assert engagement_id("bank", tmp_path / "a") == engagement_id("bank", tmp_path / "a")
    assert len({engagement_id("bank", tmp_path / "a"), engagement_id("bank", tmp_path / "b"),
                engagement_id("insurer", tmp_path / "a")}) == 3


@pytest.mark.parametrize("text, problem", [
    ('{"bomFormat": "CycloneDX", "version": 3, "compon', "cannot read"),  # truncated by an interrupted write
    ("[1]", "not a CycloneDX BOM"),
    ('{"bomFormat": "CycloneDX", "version": 2, "metadata": []}', "metadata is not an object"),
    ('{"bomFormat": "CycloneDX", "version": true}', "version is not a whole number"),
    ('{"bomFormat": "CycloneDX", "version": 0}', "version is not a whole number"),
    ('{"bomFormat": "CycloneDX", "version": 2, "serialNumber": "not-a-urn"}', "serialNumber is not a urn:uuid"),
    ('{"bomFormat": "CycloneDX", "version": 2, "components": {}}', "components are not a list"),
])
def test_a_cbom_that_cannot_be_trusted_is_refused_not_silently_restarted(tmp_path, text, problem):
    """Silently starting again would change the serial and send the version back to 1."""
    path = tmp_path / "cbom.json"
    path.write_text(text)
    with pytest.raises(ValueError, match=problem):
        previous_cbom(path)


def test_a_corrupt_cbom_stops_the_assessment_before_it_writes_anything(tmp_path):
    _, _, out = run(tmp_path, [system()])
    (out / "cbom.json").write_text("[1]")
    before = {p.name: p.read_bytes() for p in out.iterdir() if p.is_file()}
    with pytest.raises(ValueError, match="repair or remove"):
        pipeline.assess(out, today=TODAY)
    assert {p.name: p.read_bytes() for p in out.iterdir() if p.is_file()} == before


def test_a_cbom_with_every_corrected_field_validates_against_cyclonedx_1_6():
    bom = cbom(("secp384r1", Usage.KEY_EXCHANGE), ("AES-256-GCM", Usage.ENCRYPTION), ("ML-KEM-1024", Usage.KEY_EXCHANGE),
               ("SLH-DSA-SHAKE-256s", Usage.SIGNATURE), ("RSA", Usage.KEY_EXCHANGE, 2048), ("ECDHE", Usage.KEY_EXCHANGE, 521))
    assert {"curve", "mode", "nistQuantumSecurityLevel", "parameterSetIdentifier"} <= {
        k for c in bom["components"] for k in c["cryptoProperties"]["algorithmProperties"]}
    assert all("oid" in c["cryptoProperties"] for c in bom["components"][:5])
    assert [e.message for e in cyclonedx_validator().iter_errors(json.loads(json.dumps(bom)))] == []


def test_successive_assessments_of_an_engagement_keep_the_serial_and_count_up_the_version(tmp_path, monkeypatch):
    """End to end: the pipeline reads the CBOM it wrote before. Evidence that changes makes a new version; a re-run of
    unchanged evidence does not, and the timestamp is the assessment's own (run.json), not the time of writing."""
    class Stopped(cbom_module.datetime):  # a clock the CBOM must not use: the assessment's time is in run.json
        @classmethod
        def now(cls, tz=None):
            return cbom_module.datetime(2000, 1, 1, tzinfo=tz)
    monkeypatch.setattr(cbom_module, "datetime", Stopped)
    _, _, out = run(tmp_path, [system()])
    first = json.loads((out / "cbom.json").read_text())
    assert first["metadata"]["timestamp"] == json.loads((out / "run.json").read_text())["generated"]
    pipeline.assess(out, today=TODAY)
    again = json.loads((out / "cbom.json").read_text())
    assert (again["serialNumber"], again["version"], again["components"]) == (
        first["serialNumber"], first["version"], first["components"])
    assert again["metadata"]["timestamp"] == json.loads((out / "run.json").read_text())["generated"]
    observations = out / "observations.jsonl"
    observations.write_text("\n".join(observations.read_text().splitlines()[1:]) + "\n")
    pipeline.assess(out, today=TODAY)
    changed = json.loads((out / "cbom.json").read_text())
    assert (changed["serialNumber"], changed["version"]) == (first["serialNumber"], first["version"] + 1)


def test_an_accepted_intel_change_keeps_every_variants_facts():
    """An intel pack's accepted change rebuilds the algorithm from its dump (proposals.apply_change, run by with_overlay
    in every assessment with a pack). That must not turn a variant's absent fields into overrides: ML-KEM-768 would
    lose kem and read as key agreement, AES-128-GCM its key size, and RSA its signature primitive."""
    kb = KB
    for name in ("ML-KEM", "AES-128", "RSA"):
        kb = proposals.apply_change(kb, {"change_type": "algorithm_status",
                                         "change": {"algorithm": name, "set": {"note": "reviewed"}}})
    assert kb.lookup("ML-KEM").note == "reviewed"  # the change did apply
    for raw, _ in (("ML-KEM-768", Usage.KEY_EXCHANGE), ("AES-128-GCM", Usage.ENCRYPTION), ("RSA", Usage.SIGNATURE)):
        algo = kb.lookup(raw)
        assert algo.cbom_facts(kb.variant(raw)) == KB.lookup(raw).cbom_facts(KB.variant(raw)), raw
    observations = [Observation(collector="tls_endpoint", system="web", target="t", location="t (1)",
                                algorithm_raw="ML-KEM-768", usage=Usage.KEY_EXCHANGE)]
    [c] = to_cbom(build_inventory(observations, kb), "client", kb=kb, generated="2026-12-13T10:00:00+00:00")["components"]
    assert c["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"


def _certificate(curve):
    """A self-signed certificate on an EC key on ``curve``."""
    from datetime import UTC, datetime, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    key = ec.generate_private_key(curve)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "t")])
    now = datetime.now(UTC)
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))


def test_an_ecdsa_certificate_key_on_a_nist_curve_is_given_its_curve():
    from cryptography.hazmat.primitives.asymmetric import ec

    from qsentinel.collectors.common import certificate_findings
    [(raw, bits, _), _] = certificate_findings(_certificate(ec.SECP384R1()))
    algorithm, _, _ = one((raw, Usage.SIGNATURE, bits))
    assert algorithm["curve"] == "secg/secp384r1"
    # secp256k1 is not secp256r1: its key keeps its size and no curve is claimed for it
    [(raw, bits, _), _] = certificate_findings(_certificate(ec.SECP256K1()))
    assert raw == "ECDSA" and "curve" not in one((raw, Usage.SIGNATURE, bits))[0]


def test_an_ssh_ecdsa_host_key_is_given_the_curve_its_name_carries():
    from qsentinel.collectors.common import ssh_host_key
    raw, bits = ssh_host_key("ecdsa-sha2-nistp521")
    assert one((raw, Usage.SIGNATURE, bits))[0]["curve"] == "secg/secp521r1"


@pytest.mark.parametrize("raw, usage, curve", [
    ("Ed25519", Usage.SIGNATURE, "other/Ed25519"), ("Ed448", Usage.SIGNATURE, "other/Ed448"),
    ("X25519", Usage.KEY_EXCHANGE, "other/Curve25519"), ("X448", Usage.KEY_EXCHANGE, "other/Curve448"),
])
def test_the_25519_and_448_algorithms_name_their_curve(raw, usage, curve):
    """As neuromancer.sk/std names them (std-curves, other/), the source CycloneDX 1.6 recommends."""
    assert one((raw, usage))[0]["curve"] == curve


def test_eddsa_alone_names_no_curve():
    """EdDSA in a JWT may be Ed25519 or Ed448."""
    assert "curve" not in one(("EdDSA", Usage.SIGNATURE))[0]


def test_a_ccm_8_suite_has_aes_ccms_oid_because_the_tag_length_is_a_parameter_of_it():
    """RFC 5084 3.1: one id-aes128-CCM for every tag length (aes-ICVlen 4 to 16), so CCM_8 is not a different OID."""
    algorithm, oid, _ = suite("TLS_AES_128_CCM_8_SHA256", "TLSv1.3")
    assert (algorithm["primitive"], algorithm["mode"], oid) == ("ae", "ccm", "2.16.840.1.101.3.4.1.7")
