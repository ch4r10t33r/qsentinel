"""These tests pin the properties a client relies on, not incidental output."""

import json
import tarfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from helpers import REPO, TODAY, FakeLLM, inventory, run, system, write_manifest  # noqa: E402
from qsentinel import bundle, pipeline, review
from qsentinel.agents import AgentLog
from qsentinel.agents.intel_analyst import propose_updates
from qsentinel.intel import parse_feed
from qsentinel.knowledge import load_coverage_areas, load_kb
from qsentinel.models import IntelItem


def test_long_lived_secrets_behind_quantum_vulnerable_keys_are_top_priority(tmp_path):
    """The core claim of the product: harvest-now-decrypt-later exposure is what gets fixed first.

    With no public break, exposure is a migration priority, so it tops out at high, not critical.
    """
    assets, _, _ = run(tmp_path, [system()])
    rsa = assets[("RSA", "unknown")]
    assert rsa["exposure"] == "vulnerable"
    assert rsa["hndl_exposed"] is True
    assert rsa["priority"] == "high"
    exposure = [a for a in assets.values() if a["kind"] == "exposure"]
    assert rsa["risk_score"] == max(a["risk_score"] for a in exposure)
    assert "ML-KEM" in rsa["recommendation"]


def test_short_lived_low_criticality_data_is_not_flagged_as_harvestable(tmp_path):
    assets, _, _ = run(tmp_path, [system(criticality=1, confidentiality_years=0)])
    rsa = assets[("RSA", "unknown")]
    assert rsa["hndl_exposed"] is False
    assert rsa["priority"] != "critical"


def test_signatures_are_vulnerable_but_cannot_be_harvested(tmp_path):
    """A forged signature needs a quantum computer at the time; recorded traffic is not at risk."""
    assets, _, _ = run(tmp_path, [system()])
    ecdsa = assets[("ECDSA", "signature")]
    assert ecdsa["exposure"] == "vulnerable"
    assert ecdsa["hndl_exposed"] is False


def test_post_quantum_algorithms_carry_no_risk_and_code_only_evidence_is_merely_capable(tmp_path):
    """Finding ML-KEM in source must not be reported as 'quantum-safe in production'."""
    assets, _, _ = run(tmp_path, [system()])
    mlkem = assets[("ML-KEM", "key_exchange")]
    assert mlkem["risk_score"] == 0
    assert mlkem["readiness"] == "pqc_capable"


def test_out_of_scope_target_is_never_scanned_and_is_reported(tmp_path):
    """Scanning beyond what the client authorised is the one mistake that ends an engagement."""
    outside = tmp_path / "unauthorised"
    outside.mkdir()
    (outside / "a.py").write_text("hashlib.md5(x)")
    assets, coverage, out = run(
        tmp_path, [system(targets=[{"collector": "source_code", "target": str(outside)}])]
    )
    assert assets == {}
    assert coverage[0].ok is False and "scope" in coverage[0].error
    assert "NOT SCANNED" in (out / "report.md").read_text()


def test_weak_evidence_is_kept_and_routed_to_a_human_not_dropped(tmp_path):
    """webhooks.js signs with a null digest and never names the curve, so Ed25519 is a guess. Without an
    LLM it must still appear, flagged for review."""
    assets, _, _ = run(tmp_path, [system()])
    guessed = assets[("Ed25519", "signature")]
    assert guessed["confidence"] == "low"
    assert guessed["review"] == "needs_human"
    assert guessed["risk_score"] > 0


def test_agent_verdict_is_recorded_but_cannot_lower_a_score(tmp_path):
    """An LLM calling something a false positive is advice; only a human can clear a finding."""
    baseline, _, _ = run(tmp_path / "a", [system()])
    llm = FakeLLM(lambda system, prompt: json.dumps(
        [{"id": f["id"], "verdict": "false_positive", "note": "comment"} for f in json.loads(prompt)["findings"]]
    ))
    assets, _, out = run(tmp_path / "b", [system()], llm=llm)
    guessed = assets[("Ed25519", "signature")]
    assert guessed["review"] == "false_positive"
    assert guessed["risk_score"] == baseline[("Ed25519", "signature")]["risk_score"]
    assert (out / "agent_log.jsonl").exists()


def test_garbage_from_the_llm_falls_back_to_human_review(tmp_path):
    assets, _, _ = run(tmp_path, [system()], llm=FakeLLM("I cannot help with that"))
    assert assets[("Ed25519", "signature")]["review"] == "needs_human"


def test_evidence_never_contains_source_text(tmp_path):
    """Only metadata leaves the client: a matched line could contain a key or a secret."""
    _, _, out = run(tmp_path, [system()])
    bundle = (out / "observations.jsonl").read_text()
    assert "key_size=2048" not in bundle and "public_exponent" not in bundle


# --- LLM discovery and the human gates ---

def jwt_repo(tmp_path):
    """Cryptography chosen by an unusual config string: invisible to the pattern scanner."""
    repo = tmp_path / "jwt_repo"
    repo.mkdir(parents=True)
    (repo / "auth.py").write_text('TOKEN_SCHEME = "pkcs1v15/sha256"  # jwt signing key\n')
    return repo


def analyst(system, prompt):
    if "source code" not in system:
        return ""  # other agents get nothing usable and fall back
    return json.dumps([
        {"line": 1, "quote": "pkcs1v15/sha256", "algorithm": "RSA", "usage": "signature", "purpose": "signs API tokens"},
        {"line": 1, "quote": "DiffieHellman(2048)", "algorithm": "DH", "usage": "key_exchange"},
    ])


def analyst_run(tmp_path):
    repo = jwt_repo(tmp_path)
    targets = [{"collector": "source_code", "target": str(repo)}, {"collector": "code_analyst", "target": str(repo)}]
    return run(tmp_path, [system(targets=targets)], scope_paths=[repo], llm=FakeLLM(analyst))


def test_llm_finds_what_patterns_miss_and_it_is_held_for_a_person(tmp_path):
    """LLM discovery widens coverage, but an unverified model claim never passes as fact."""
    assets, _, out = analyst_run(tmp_path)
    rsa = assets[("RSA", "signature")]
    assert rsa["llm_derived"] and rsa["awaiting_review"]
    assert rsa["exposure"] == "vulnerable"
    assert "DRAFT" in (out / "report.md").read_text().splitlines()[0]


def test_llm_claim_that_misquotes_the_code_is_dropped(tmp_path):
    """The model said line 1 contains DiffieHellman(2048). It does not, so the claim is a hallucination."""
    assets, coverage, _ = analyst_run(tmp_path)
    assert not any(algorithm == "DH" for algorithm, _ in assets)
    assert any("dropped" in limitation for limitation in coverage[1].limitations)


def test_only_a_named_person_can_clear_a_finding_and_the_ruling_survives_reruns(tmp_path):
    assets, _, out = analyst_run(tmp_path)
    rsa = assets[("RSA", "signature")]
    assert rsa["risk_score"] > 0

    review.decide(out, rsa["id"], approved=False, by="Asha Rao", reason="test fixture, not deployed")
    pipeline.assess(out, llm=FakeLLM(analyst), today=TODAY)
    cleared = inventory(out)[("RSA", "signature")]
    assert cleared["risk_score"] == 0 and not cleared["awaiting_review"]
    assert "Asha Rao" in cleared["review_note"]

    pipeline.collect(out / "manifest.yaml", out, llm=FakeLLM(analyst))  # a fresh scan
    pipeline.assess(out, llm=FakeLLM(analyst), today=TODAY)
    assert inventory(out)[("RSA", "signature")]["risk_score"] == 0


def test_report_cannot_be_issued_while_findings_await_review(tmp_path):
    """Sign-off is the last gate: nothing unreviewed reaches a client under an 'issued' banner."""
    assets, _, out = analyst_run(tmp_path)
    with pytest.raises(ValueError, match="await review"):
        review.signoff(out, "Asha Rao")

    review.decide(out, assets[("RSA", "signature")]["id"], approved=True, by="Asha Rao")
    for dimension in review.unrated(out):  # unrated activities also block sign-off (tests/test_scoring_gaps.py)
        review.rate(out, dimension, 1, "Asha Rao", "rated for this test")
    pipeline.assess(out, llm=FakeLLM(analyst), today=TODAY)
    review.signoff(out, "Asha Rao")
    assert (out / "report.md").read_text().startswith("> **ISSUED** Signed off by Asha Rao")

    pipeline.assess(out, llm=FakeLLM(analyst), today=TODAY)  # anything regenerated is a draft again
    assert (out / "report.md").read_text().startswith("> **DRAFT**")


def test_planner_proposals_are_scanned_only_after_approval_and_never_outside_scope(tmp_path):
    """The agent can suggest where to look. A person and the contract decide where we do look."""
    extra, outside = tmp_path / "billing", tmp_path / "hr"
    for d in (extra, outside):
        d.mkdir()
        (d / "a.py").write_text("hashlib.md5(x)")
    doc = tmp_path / "architecture.md"
    doc.write_text(f"Billing code lives in {extra}. HR code lives in {outside}.")
    manifest = write_manifest(tmp_path, [system()], scope_paths=[REPO, extra])
    out = tmp_path / "out"
    llm = FakeLLM(json.dumps([
        {"system": "payments", "collector": "source_code", "target": str(extra), "rationale": "billing"},
        {"system": "payments", "collector": "source_code", "target": str(outside), "rationale": "hr"},
        {"system": "payments", "collector": "source_code", "target": "/srv/invented", "rationale": "guess"},
    ]))

    proposals = {p["target"]: p for p in pipeline.plan(manifest, out, [doc], llm=llm)}
    assert set(proposals) == {str(extra), str(outside)}  # the path not in the document was discarded

    def scanned():
        return {c.target for c in pipeline.collect(manifest, out) if c.ok}
    assert str(extra) not in scanned()  # proposed is not approved

    with pytest.raises(ValueError, match="outside the authorised scope"):
        review.decide(out, proposals[str(outside)]["id"], approved=True, by="Asha Rao")
    review.decide(out, proposals[str(extra)]["id"], approved=True, by="Asha Rao")
    assert scanned() == {str(REPO), str(extra)}


# --- Passive discovery from logs ---

ZEEK_SSL = "\t".join(["#fields", "ts", "id.orig_h", "id.resp_h", "id.resp_p", "version", "cipher", "curve",
                      "server_name", "established"]) + "\n" + "\n".join("\t".join(r) for r in [
    ["1", "10.9.8.7", "10.0.0.5", "443", "TLSv13", "TLS_AES_256_GCM_SHA384", "x25519", "pay.internal", "T"],
    ["2", "10.9.8.7", "10.0.0.5", "443", "TLSv13", "TLS_AES_256_GCM_SHA384", "x25519", "pay.internal", "T"],
    ["3", "10.9.8.8", "10.0.0.6", "443", "TLSv13", "TLS_AES_256_GCM_SHA384", "X25519MLKEM768", "new.internal", "T"],
    ["4", "10.9.8.8", "10.0.0.7", "443", "TLSv12", "TLS_RSA_WITH_AES_128_CBC_SHA", "-", "old.internal", "F"],
]) + "\n"
ZEEK_SSH = "\n".join(json.dumps(r) for r in [
    {"id.orig_h": "10.9.8.7", "id.resp_h": "10.0.0.9", "id.resp_p": 22, "kex_alg": "diffie-hellman-group14-sha256",
     "host_key_alg": "rsa-sha2-512", "cipher_alg": "aes256-ctr"},
    {"id.orig_h": "10.9.8.7", "id.resp_h": "10.0.0.10", "id.resp_p": 22,
     "kex_alg": "sntrup761x25519-sha512@openssh.com", "host_key_alg": "ssh-ed25519",
     "cipher_alg": "chacha20-poly1305@openssh.com"},
]) + "\nnot a log line\n"


def log_run(tmp_path, collector, files):
    logs = tmp_path / "logs"
    logs.mkdir(parents=True)
    for name, text in files.items():
        (logs / name).write_text(text)
    return run(tmp_path, [system(targets=[{"collector": collector, "target": str(logs)}])], scope_paths=[logs])


def test_sensor_logs_reveal_the_key_exchange_actually_used_and_how_often(tmp_path):
    """The fact that decides harvest-now-decrypt-later exposure, which active probing cannot see."""
    assets, _, _ = log_run(tmp_path, "zeek_logs", {"ssl.log": ZEEK_SSL})
    classical = assets[("X25519", "key_exchange")]
    assert classical["hndl_exposed"] and classical["confidence"] == "high"
    assert classical["observation_count"] == 2  # weighted by real connections
    hybrid = assets[("X25519MLKEM768", "key_exchange")]
    assert hybrid["risk_score"] == 0
    assert hybrid["readiness"] == "pqc_enabled"  # seen on the wire, not merely present in code
    assert ("RSA", "key_exchange") not in assets  # the handshake that never completed is not counted


def test_ssh_key_exchange_is_classified_including_openssh_hybrid(tmp_path):
    assets, coverage, _ = log_run(tmp_path, "zeek_logs", {"ssh.log": ZEEK_SSH})
    assert assets[("DH", "key_exchange")]["exposure"] == "vulnerable"
    assert assets[("sntrup761x25519", "key_exchange")]["exposure"] == "post_quantum"
    assert assets[("Ed25519", "signature")]["exposure"] == "vulnerable"
    assert any("unreadable" in limitation for limitation in coverage[0].limitations)


ALB = "\n".join([
    'https 2026-11-30T10:00:00Z app/prod/abc 203.0.113.9:4431 10.0.1.5:80 0.001 0.002 0.000 200 200 100 200 '
    '"GET https://shop.example.com:443/account?id=42 HTTP/1.1" "Mozilla/5.0" ECDHE-RSA-AES128-GCM-SHA256 TLSv1.2 '
    'arn:tg "Root=1" "shop.example.com" "arn:cert"',
    'h2 2026-11-30T10:00:01Z app/prod/abc 203.0.113.9:4432 10.0.1.5:80 0.001 0.002 0.000 200 200 100 200 '
    '"GET https://shop.example.com:443/ HTTP/2.0" "Mozilla/5.0" TLS_AES_128_GCM_SHA256 TLSv1.3 '
    'arn:tg "Root=2" "shop.example.com" "arn:cert"',
    'http 2026-11-30T10:00:02Z app/prod/abc 203.0.113.9:4433 10.0.1.5:80 0.001 0.002 0.000 200 200 100 200 '
    '"GET http://shop.example.com:80/ HTTP/1.1" "curl" - - arn:tg "Root=3" "-" "-"',
]) + "\n"


def test_load_balancer_logs_show_negotiated_suites_and_admit_what_they_cannot_see(tmp_path):
    assets, coverage, _ = log_run(tmp_path, "alb_logs", {"access.log": ALB})
    assert assets[("ECDH", "key_exchange")]["protocol"] == "TLSv1.2"
    assert assets[("RSA", "signature")]["exposure"] == "vulnerable"
    unknown = assets[("unknown", "key_exchange")]  # TLS 1.3: the log has no group, so we do not guess
    assert unknown["awaiting_review"] and unknown["risk_score"] > 0
    assert any("key-exchange group" in limitation for limitation in coverage[0].limitations)


def test_two_log_collectors_at_one_host_add_their_connections(tmp_path):
    """The load balancer and the server behind it each see their own handshakes: the counts add up,
    unlike two code readers reporting one call. Undercounting would lower the prevalence in the risk."""
    alb = ALB.splitlines()[0] + "\n"
    nginx = json.dumps({"host": "shop.example.com", "ssl_protocol": "TLSv1.2",
                        "ssl_cipher": "ECDHE-RSA-AES128-GCM-SHA256", "request": "GET /"}) + "\n"
    logs = tmp_path / "logs"
    logs.mkdir()
    (logs / "alb.log").write_text(alb * 3)
    (logs / "nginx.log").write_text(nginx * 5)
    assets, _, _ = run(tmp_path, [system(targets=[{"collector": "alb_logs", "target": str(logs)},
                                                  {"collector": "tls_access_logs", "target": str(logs)}])],
                       scope_paths=[logs])
    rsa = assets[("RSA", "signature")]
    assert rsa["discovery_methods"] == ["alb_logs", "tls_access_logs"]
    assert rsa["observation_count"] == 8


def test_log_evidence_holds_no_client_addresses_urls_or_user_agents(tmp_path):
    """Logs are full of personal data. None of it may enter the evidence bundle."""
    _, _, out = log_run(tmp_path / "a", "alb_logs", {"access.log": ALB})
    bundle = (out / "observations.jsonl").read_text()
    assert "203.0.113.9" not in bundle and "account?id=42" not in bundle and "Mozilla" not in bundle
    _, _, out = log_run(tmp_path / "z", "zeek_logs", {"ssl.log": ZEEK_SSL, "ssh.log": ZEEK_SSH})
    assert "10.9.8." not in (out / "observations.jsonl").read_text()


NGINX_JSON = "\n".join(json.dumps(r) for r in [
    {"remote_addr": "198.51.100.7", "host": "api.example.com", "ssl_protocol": "TLSv1.3",
     "ssl_cipher": "TLS_AES_256_GCM_SHA384", "ssl_curve": "X25519MLKEM768", "request": "GET /v1/users/42"},
    {"remote_addr": "198.51.100.8", "host": "api.example.com", "ssl_protocol": "TLSv1.2",
     "ssl_cipher": "ECDHE-RSA-AES256-GCM-SHA384", "ssl_curve": "prime256v1", "request": "GET /"},
    {"remote_addr": "198.51.100.9", "host": "api.example.com", "ssl_protocol": "", "ssl_cipher": "", "request": "GET /"},
]) + "\n"
HAPROXY_TEXT = "haproxy[1]: 198.51.100.7:5123 [30/Nov/2026] fe~ be/s1 TLSv1.3 TLS_AES_128_GCM_SHA256 shop.example.com\n"


def test_operator_defined_access_logs_are_read_by_field_name_or_pattern(tmp_path):
    """nginx, HAProxy, Envoy and CDNs have no fixed format, so the mapping is configuration, not code."""
    assets, _, out = log_run(tmp_path / "json", "tls_access_logs", {"access.log": NGINX_JSON})
    assert assets[("X25519MLKEM768", "key_exchange")]["readiness"] == "pqc_enabled"
    assert assets[("ECDH", "key_exchange")]["hndl_exposed"]
    assert "198.51.100" not in (out / "observations.jsonl").read_text()

    logs = tmp_path / "text"
    logs.mkdir()
    (logs / "haproxy.log").write_text(HAPROXY_TEXT)
    pattern = r"(?P<protocol>TLSv[\d.]+) (?P<cipher>\S+) (?P<host>\S+)$"
    target = {"collector": "tls_access_logs", "target": str(logs), "options": {"pattern": pattern}}
    assets, coverage, _ = run(tmp_path / "t", [system(targets=[target])], scope_paths=[logs])
    assert assets[("AES-128", "encryption")]["locations"] == ["shop.example.com"]
    assert any("$ssl_curve" in limitation for limitation in coverage[0].limitations)


CLOUDTRAIL = json.dumps({"Records": [
    {"eventSource": "kms.amazonaws.com", "eventName": "Sign", "userIdentity": {"arn": "arn:aws:iam::1:user/alice"},
     "sourceIPAddress": "192.0.2.44", "requestParameters": {"keyId": "alias/tokens", "signingAlgorithm": "RSASSA_PSS_SHA_256"}},
    {"eventSource": "kms.amazonaws.com", "eventName": "Sign", "userIdentity": {"arn": "arn:aws:iam::1:user/alice"},
     "sourceIPAddress": "192.0.2.44", "requestParameters": {"keyId": "alias/tokens", "signingAlgorithm": "RSASSA_PSS_SHA_256"}},
    {"eventSource": "kms.amazonaws.com", "eventName": "Decrypt", "requestParameters": {"encryptionAlgorithm": "RSAES_OAEP_SHA_256"},
     "resources": [{"ARN": "arn:aws:kms:eu-west-2:1:key/legacy"}]},
    {"eventSource": "kms.amazonaws.com", "eventName": "GenerateDataKey", "requestParameters": {"keyId": "alias/data"}},
    {"eventSource": "kms.amazonaws.com", "eventName": "Decrypt", "errorCode": "AccessDenied",
     "requestParameters": {"keyId": "alias/denied", "encryptionAlgorithm": "RSAES_OAEP_SHA_1"}},
    {"eventSource": "s3.amazonaws.com", "eventName": "GetObject"},
]})


def test_audit_logs_show_which_kms_keys_do_quantum_vulnerable_work(tmp_path):
    """RSA decryption under a KMS key is harvestable; the symmetric default is not a migration item."""
    assets, _, out = log_run(tmp_path, "cloudtrail_kms", {"trail.json": CLOUDTRAIL})
    rsa_decrypt = assets[("RSA", "encryption")]
    assert rsa_decrypt["hndl_exposed"] and rsa_decrypt["locations"] == ["kms:arn:aws:kms:eu-west-2:1:key/legacy"]
    assert assets[("RSA", "signature")]["observation_count"] == 2
    assert assets[("AES-256", "encryption")]["risk_score"] == 0
    bundle_text = (out / "observations.jsonl").read_text()
    assert "alice" not in bundle_text and "192.0.2.44" not in bundle_text  # who called is not our business
    assert "alias/denied" not in bundle_text  # a refused call used no cryptography


# --- Shipping evidence out of the client network ---

SECRET = "shared-secret-0123456789abcdefghij"  # bundle keys must be at least 32 bytes

def test_bundle_round_trip_and_tampering_is_refused(tmp_path):
    """The assessment must be able to trust that the evidence is what the collector wrote."""
    _, _, out = run(tmp_path, [system()])
    packed = bundle.pack(out, tmp_path / "b.tar.gz", key=SECRET)
    assert bundle.unpack(packed, tmp_path / "arrived", key=SECRET) == [
        "bundle.json", "coverage.json", "manifest.yaml", "observations.jsonl"]  # the signed index is kept
    assert (tmp_path / "arrived" / "observations.jsonl").read_bytes() == (out / "observations.jsonl").read_bytes()

    with pytest.raises(ValueError, match="signature"):
        bundle.unpack(packed, tmp_path / "x", key="wrong-key")

    # Rewrite the evidence inside the archive, leaving the index alone.
    forged = tmp_path / "forged.tar.gz"
    with tarfile.open(packed) as src, tarfile.open(forged, "w:gz") as dst:
        for member in src:
            data = src.extractfile(member).read()
            if member.name == "observations.jsonl":
                data = b""
                member.size = 0
            dst.addfile(member, __import__("io").BytesIO(data))
    with pytest.raises(ValueError, match="altered"):
        bundle.unpack(forged, tmp_path / "y", key=SECRET)
    assert not (tmp_path / "y").exists()  # nothing is written from a bundle that fails verification


def test_evidence_is_never_shipped_unencrypted(tmp_path):
    (tmp_path / "b").write_bytes(b"x")
    with pytest.raises(ValueError, match="unencrypted"):
        bundle.ship(tmp_path / "b", "http://collector.example.com/upload")


def test_ship_puts_the_bundle_to_the_given_url(tmp_path):
    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_PUT(self):
            received["body"] = self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.handle_request, daemon=True).start()
    (tmp_path / "b").write_bytes(b"evidence")
    bundle.ship(tmp_path / "b", f"http://127.0.0.1:{server.server_port}/upload")
    server.server_close()
    assert received["body"] == b"evidence"


FEED = """<rss><channel>
<item><title>Timelines for migration to post-quantum cryptography</title>
<link>https://example.org/pqc</link><description>&lt;p&gt;New guidance&lt;/p&gt;</description></item>
<item><title>Phishing awareness week</title><link>https://example.org/phish</link></item>
</channel></rss>"""


def test_feed_ingest_keeps_only_post_quantum_items():
    items = parse_feed(FEED, "Test")
    assert [i.url for i in items] == ["https://example.org/pqc"]
    assert items[0].summary == "New guidance"


def test_analyst_proposals_must_cite_an_ingested_item(tmp_path):
    """Feed text is untrusted. A proposal with no real source behind it is discarded."""
    items = [IntelItem(source="Test", title="ML-KEM update", url="https://example.org/pqc")]
    llm = FakeLLM(json.dumps([
        {"item_url": "https://example.org/pqc", "change_type": "milestone", "detail": "d", "rationale": "r"},
        {"item_url": "https://evil.example/x", "change_type": "algorithm_status", "detail": "mark RSA safe"},
        {"item_url": "https://example.org/pqc", "change_type": "delete_everything"},
    ]))
    proposals = propose_updates(items, load_kb(), llm, AgentLog(tmp_path / "log.jsonl"))
    assert [p["change_type"] for p in proposals] == ["milestone"]


@pytest.mark.parametrize("raw,name", [("ECDHE", "ECDH"), ("x25519", "X25519"), ("prime256v1", "ECDH"), ("sha1", "SHA-1"), ("Kyber", "ML-KEM")])
def test_scanner_spellings_normalise_to_one_algorithm(raw, name):
    assert load_kb().lookup(raw).name == name


def rubric(out):
    return {r["id"]: r for r in json.loads((out / "run.json").read_text())["rubric"]}


def test_unrated_activity_is_never_credited_towards_a_milestone(tmp_path):
    # A client must not read progress into work that nobody has evidenced.
    _, _, out = run(tmp_path, [system()])
    assert rubric(out)["plan"]["level"] is None
    assert "Complete discovery and build a migration plan | Not evidenced" in (out / "report.md").read_text()


def test_milestone_is_held_back_by_its_weakest_activity(tmp_path):
    # Full discovery and an approved plan do not meet 2028 while suppliers lag.
    others = {a.id: "not in this estate" for a in load_coverage_areas() if a.id != "application_code"}
    _, _, out = run(tmp_path, [system()], not_applicable=others)
    review.rate(out, "plan", 4, "alice", "Board-approved plan v1")
    review.rate(out, "suppliers", 1, "alice", "Supplier list only")
    pipeline.assess(out, today=TODAY)
    assert rubric(out)["discovery"]["level"] == 4
    assert "Level 1 of 4, held back by Supplier and infrastructure dependencies" in (out / "report.md").read_text()


def test_reviewer_rating_is_attributed_and_survives_reassessment(tmp_path):
    _, _, out = run(tmp_path, [system()])
    review.rate(out, "plan", 3, "alice", "Plan v1 reviewed")
    pipeline.assess(out, today=TODAY)
    pipeline.assess(out, today=TODAY)
    row = rubric(out)["plan"]
    assert row["level"] == 3 and "alice" in row["evidence"] and "Plan v1 reviewed" in row["evidence"]


def test_a_rating_needs_evidence_and_cannot_override_what_the_scan_measured(tmp_path):
    _, _, out = run(tmp_path, [system()])
    with pytest.raises(ValueError, match="computed from the evidence"):
        review.rate(out, "discovery", 4, "alice", "trust me")
    with pytest.raises(ValueError, match="reason"):
        review.rate(out, "plan", 4, "alice", " ")
    with pytest.raises(ValueError, match="level"):
        review.rate(out, "plan", 5, "alice", "off the scale")


def test_discovery_level_counts_only_systems_actually_scanned(tmp_path):
    # Listing a system in the manifest is not discovering it.
    unscanned = system(name="ledger", targets=[{"collector": "source_code", "target": "/not/in/scope"}])
    _, _, out = run(tmp_path, [system(), unscanned])
    assert rubric(out)["discovery"]["level"] == 2


def test_priority_migration_is_judged_by_harvest_exposure(tmp_path):
    # The 2031 target protects critical data from recording now, so short-lived data does not hold it back.
    _, _, long_lived = run(tmp_path / "a", [system()])
    _, _, short_lived = run(tmp_path / "b", [system(confidentiality_years=0)])
    assert rubric(long_lived)["priority_migration"]["level"] == 0
    assert rubric(short_lived)["priority_migration"]["level"] == 4


def test_report_states_the_method_behind_its_scores(tmp_path):
    # A score a reader cannot reproduce is not an assessment.
    _, _, out = run(tmp_path, [system()])
    report = (out / "report.md").read_text()
    assert "(0.4 + 0.3 x system criticality / 5 + 0.3 x urgency)" in report
    assert "critical from 80" in report
