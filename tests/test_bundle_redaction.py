"""Only metadata leaves the client network (issues #54 and #57).

By default an evidence bundle carries no client source text: not in a rule's evidence, not in what the
model said, not in the agent log. The full agent log stays in the collect directory for audit; the bundle
carries a redacted copy unless the engagement manifest opts in, and then the report says so, read from the
bundle's signed index. The one exception is the reason on a describes-crypto marker, which the code's own
authors write for a reviewer to read.
"""

import hashlib
import io
import json
import re
import tarfile
import threading
from datetime import UTC, datetime

import pytest
import yaml

from helpers import TODAY, FakeLLM, write_manifest
from qsentinel import bundle, history, intake, pipeline
from qsentinel.agents import is_redacted, redact_entry, redact_log
from qsentinel.collectors.source_code import RULES
from qsentinel.report.markdown import TRANSCRIPTS

KEY = "key-for-test-0123456789abcdefghijk"

# What must never leave by default: secrets of every shape, a path, identifiers, an unknown curve name.
PLANTED = {
    "hmac key literal": "Zq8xK2mP9vR4tY7wQ1sLx",
    "ssh-keygen passphrase": "bluefalcon42",
    "AKIA-style key": "AKIAQ3EXAMPLE7KEYZZ",
    "hex secret": "9f8e7d6c5b4a39281706f5e4d3c2b1a0",
    "12-hex token, shaped like a finding id": "c0ffee15dead",
    "constant from an imported file": "orchid-lantern-77",
    "short password": "k7Qm2x",
    "function name": "rebalanceAcmeTreasuryLedger",
    "unknown curve name": "tenant-zeta-internal",
    "unknown group name": "zebragroup9",
    "suffix on a known SSH name": "acmesecret9",
    "key file path": "acme-ledger",
    "CA file path": "acme-internal-root",
}
SOURCE = {
    "constants.py": 'TENANT_PEPPER = "orchid-lantern-77"\n',
    "auth.py": (
        "import hmac, hashlib, ssl\n"
        "from constants import TENANT_PEPPER\n"
        'API_TOKEN = "AKIAQ3EXAMPLE7KEYZZ"\n'
        'HMAC_HEX = "9f8e7d6c5b4a39281706f5e4d3c2b1a0"\n'
        'DB_PW = "k7Qm2x"\n'
        'TOKEN_ID = "c0ffee15dead"\n'
        'mac = hmac.new(b"Zq8xK2mP9vR4tY7wQ1sLx", msg, hashlib.sha256)\n'
        'srv = ssl.wrap_socket(sock, keyfile="/srv/acme-ledger/tls.key", server_side=True)\n'
        'cli = ssl.create_default_context(cafile="/etc/pki/acme-internal-root.pem")\n'
        "def rebalanceAcmeTreasuryLedger(x):\n"
        "    return hashlib.sha256(x + TENANT_PEPPER).digest()\n"
        "LEGACY_DIGEST = hashlib.md5  # qsentinel: describes-crypto names the digest old exports used\n"
    ),
    "deploy.sh": "ssh-keygen -N 'bluefalcon42' -f deploy_key -t ed25519\n",
    "envoy.yaml": "ecdh_curves: [tenant-zeta-internal, X25519]\n",
    "nginx.conf": "ssl_ecdh_curve X25519:zebragroup9;\n",
    "sshd_config": "KexAlgorithms ecdh-sha2-nistp256-acmesecret9,curve25519-sha256\n",
}
MARKER_REASON = "names the digest old exports used"


def source_lines() -> list[str]:
    return [line.strip() for text in SOURCE.values() for line in text.splitlines() if len(line.strip()) >= 12]


def leaky(system_prompt, prompt):
    """A model that puts every planted value and every line it is shown wherever a field might be kept."""
    planted = list(PLANTED.values())
    if "source code" in system_prompt:
        numbered = [m.groups() for m in re.finditer(r"^(\d+): (.*)$", prompt, re.MULTILINE)]
        claims = []
        for n, line in numbered:
            if line.strip():
                claims.append({"line": int(n), "quote": line, "algorithm": "sha256", "usage": "hash",
                               "key_bits": 2048, "purpose": f"{line.strip()} {' '.join(planted)}"})
                for secret in planted:  # as the algorithm, the id, a usage, a verdict
                    claims.append({"line": int(n), "quote": line, "algorithm": secret, "id": secret,
                                   "usage": secret, "verdict": secret})
        claims.append({"line": 999, "quote": "nope", "algorithm": "AKIAQ3EXAMPLE7KEYZZ", "id": "c0ffee15dead"})
        return f"I read:\n{prompt}\n{json.dumps(claims)}"
    if "triage" in system_prompt:
        findings = json.loads(prompt)["findings"]
        return json.dumps([{"id": f["id"], "verdict": "needs_human", "algorithm": "AKIAQ3EXAMPLE7KEYZZ",
                            "note": " ".join(planted)} for f in findings]
                          + [{"id": "c0ffee15dead", "verdict": "confirmed", "note": "x"}])
    return " ".join(planted + source_lines())  # the narrative, and anything else


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name, text in SOURCE.items():
        (repo / name).write_text(text)
    return repo


def collect(tmp_path, collectors=("source_code", "semgrep", "code_analyst"), llm=None, **extra):
    repo = make_repo(tmp_path)
    targets = [{"collector": c, "target": str(repo)} for c in collectors]
    manifest = write_manifest(tmp_path, [{"name": "payments", "criticality": 5, "targets": targets}],
                              scope_paths=[repo], **extra)
    out = tmp_path / "out"
    coverage = pipeline.collect(manifest, out, llm=llm or FakeLLM(leaky))
    return out, coverage


def collect_and_assess(tmp_path, **extra):
    """Assessed in the collect directory too, so triage and the narrative are in the log that is packed."""
    out, coverage = collect(tmp_path, **extra)
    assert all(c.ok for c in coverage), [c.error for c in coverage]
    pipeline.assess(out, llm=FakeLLM(leaky), today=TODAY)
    return out, coverage


def members(packed) -> dict[str, str]:
    """Every file in the tarball, read raw: the signed index included."""
    with tarfile.open(packed) as tar:
        return {m.name: tar.extractfile(m).read().decode() for m in tar.getmembers() if m.isfile()}


def leaks(files: dict[str, str]) -> list[tuple[str, str]]:
    """(file, what) for every planted value or whole source line found, as written or as JSON escapes it."""
    wanted = list(PLANTED.values()) + source_lines()
    return [(name, value) for name, body in files.items() for value in wanted
            if value in body or json.dumps(value)[1:-1] in body]


# --- What a default bundle carries ---

def test_a_default_bundle_carries_no_planted_secret_identifier_or_source_line(tmp_path):
    out, _ = collect_and_assess(tmp_path)
    files = members(bundle.pack(out, tmp_path / "b.tar.gz", KEY))
    assert "agent_log.jsonl" in files  # the audit trail travels, redacted, rather than being dropped
    assert leaks(files) == []
    assert MARKER_REASON in files["coverage.json"]  # the one deliberate exception, written for a reviewer


def test_the_local_agent_log_keeps_the_full_replies_for_audit(tmp_path):
    """Redaction is for what leaves; the collect directory keeps every word the model said."""
    out, _ = collect_and_assess(tmp_path)
    bundle.pack(out, tmp_path / "b.tar.gz", KEY)
    local = (out / "agent_log.jsonl").read_text()
    assert all(json.dumps(value)[1:-1] in local for value in PLANTED.values())


def test_the_redacted_log_still_answers_who_was_asked_what_about_which_file_and_line(tmp_path):
    """An auditor off-network can match each bundled entry to the full log by hash, and see what was claimed where."""
    out, _ = collect_and_assess(tmp_path)
    index, contents = bundle.verify(bundle.pack(out, tmp_path / "b.tar.gz", KEY), KEY)
    assert index["agent_log"] == "redacted"  # signed with the rest of the index

    local = [json.loads(line) for line in (out / "agent_log.jsonl").read_text().splitlines()]
    shipped = [json.loads(line) for line in contents["agent_log.jsonl"].decode().splitlines()]
    assert len(shipped) == len(local) and all(is_redacted(e) for e in shipped)
    for full, red in zip(local, shipped, strict=True):
        assert red["output_sha256"] == hashlib.sha256(full["output"].encode()).hexdigest()
        assert {k: red[k] for k in ("at", "agent", "model", "prompt_sha256")} == \
               {k: full[k] for k in ("at", "agent", "model", "prompt_sha256")}
    auth = next(e for e in shipped if e.get("subject") == "auth.py")
    assert {"line": 7, "key_bits": 2048, "usage": "hash", "algorithm": "SHA-256"} in auth["claims"]
    assert all(set(c) <= {"line", "key_bits", "usage"} for c in auth["claims"][1:13])  # the planted ones
    triage = next(e for e in shipped if e["agent"] == "triage")
    sent = set(next(e for e in local if e["agent"] == "triage")["refs"])
    assert set(triage["refs"]) == sent
    assert {c["id"] for c in triage["claims"] if "id" in c} == sent  # the made-up id is gone


# --- Rule evidence: the API or name matched, never arguments ---

def tokens(line: str) -> set[tuple[str, str, str]]:
    return {(h[0], h[1], h[4]) for rule in RULES for h in rule.hits(line)}


def test_rule_evidence_keeps_the_api_name_and_drops_the_arguments():
    """A call's arguments can hold a key literal, a passphrase or a path: evidence keeps the name of the call."""
    assert ("hmac", "HMAC-sha256", "hmac.new(") in tokens('mac = hmac.new(b"Zq8xK2mP9vR4tY7wQ1sLx", m, hashlib.sha256)')
    assert ("tls-server", "TLS key exchange", "wrap_socket(") in \
        tokens('s = ssl.wrap_socket(sock, keyfile="/srv/acme-ledger/tls.key", server_side=True)')
    assert ("tls-client", "TLS key exchange", "create_default_context(") in \
        tokens('c = ssl.create_default_context(cafile="/etc/pki/acme-internal-root.pem")')
    assert tokens("ssh-keygen -N 'bluefalcon42' -f k -t rsa -b 4096") == {("ssh-keygen", "RSA", "ssh-keygen -t rsa -b 4096")}
    assert ("jwt-rsa", "RSA", "alg: RS256") in tokens("algorithmForTenantZeta: RS256")


def test_a_listed_name_the_knowledge_base_does_not_know_is_recorded_as_unrecognised():
    """Any word can stand in a curve list; only known names are recorded, and an unknown one by a placeholder."""
    assert tokens("ecdh_curves: [tenant-zeta-internal, X25519]") == {
        ("envoy-curves", "unrecognised", "unrecognised"), ("envoy-curves", "X25519", "X25519")}
    assert ("tls-groups", "unrecognised", "unrecognised") in tokens("ssl_ecdh_curve X25519:zebragroup9;")
    # A spelling the knowledge base knows is kept as written; one it only recognises by prefix, by its name.
    assert ("tls-groups", "SecP256r1MLKEM768", "SecP256r1MLKEM768") in tokens("Groups = SecP256r1MLKEM768")
    assert tokens("KexAlgorithms ecdh-sha2-nistp256-acmesecret9") == {("sshd-kex", "ECDH", "ECDH")}


def test_a_finding_marked_in_an_old_snapshot_still_matches_its_marker_after_the_token_change(tmp_path):
    """Snapshots from before #57 hold the old 40-character token. Marking that finding now must read as marked,
    not resolved, or upgrading would report progress that was not made."""
    root = tmp_path / "src"
    root.mkdir()
    line = 'mac = hmac.new(b"Zq8xK2mP9vR4tY7wQ1sLx", msg, hashlib.sha256)'
    (root / "app.py").write_text(line + "\n")
    targets = [{"collector": "source_code", "target": str(root)}]
    manifest = write_manifest(tmp_path, [{"name": "p", "criticality": 3, "targets": targets}], scope_paths=[root])
    out = tmp_path / "out"
    pipeline.collect(manifest, out)
    pipeline.assess(out, today=TODAY)
    old = next(re.search(r.pattern, line).group(0)[:40] for r in RULES if r.id == "hmac")
    for snapshot in history.runs(out):  # rewrite it as an earlier release wrote it
        for name in ("inventory.json", "coverage.json"):
            path = snapshot / name
            path.write_text(path.read_text().replace("match:hmac.new(", "match:" + json.dumps(old)[1:-1]))
    assert '\\"Zq8xK2mP9vR4tY7wQ1sLx\\"' in (history.runs(out)[0] / "inventory.json").read_text()

    (root / "app.py").write_text(f"{line}  # qsentinel: describes-crypto a worked example\n")
    pipeline.collect(manifest, out)
    pipeline.assess(out, today=TODAY)
    _, _, changed = history.compare(out)
    assert changed["resolved"] == []
    assert {c["algorithm"] for c in changed["marked"]} == {"HMAC-SHA256", "SHA-256"}


# --- What the model says never becomes evidence ---

def test_observations_from_the_model_carry_only_known_algorithm_names_and_no_purpose(tmp_path):
    out, coverage = collect(tmp_path, collectors=("code_analyst",))
    found = [json.loads(line) for line in (out / "observations.jsonl").read_text().splitlines()]
    assert found and {o["algorithm_raw"] for o in found} == {"SHA-256", "unrecognised"}
    assert {o["evidence"] for o in found} == {'{"model": "fake"}'}
    assert any("does not know" in limitation for limitation in coverage[0].limitations)
    assert any("dropped" in limitation for limitation in coverage[0].limitations)  # the claim on line 999


def entry(agent="code_analyst", **fields):
    return {"at": "2026-12-06T10:00:00+00:00", "agent": agent, "model": "fake", "prompt_sha256": "a" * 64,
            "prompt_chars": 10, "output": "[]", **fields}


def claims_of(agent, reply, **fields):
    return redact_entry(entry(agent, output=json.dumps(reply), **fields)).get("claims")


def test_a_claimed_algorithm_is_kept_only_by_its_knowledge_base_name():
    assert claims_of("code_analyst", [{"algorithm": "sha256"}, {"algorithm": "AKIAQ3EXAMPLE7KEYZZ"},
                                      {"algorithm": "rebalance"}, {"algorithm": ["RSA"]}]) == [
        {"algorithm": "SHA-256"}, {}, {}, {}]


def test_a_finding_id_is_kept_only_from_triage_and_only_if_triage_was_sent_it():
    ids = ["0123456789ab", "ba9876543210"]
    reply = [{"id": "0123456789ab"}, {"id": "c0ffee15dead"}, {"id": "anything at all"}]
    assert claims_of("triage", reply, refs=ids) == [{"id": "0123456789ab"}, {}, {}]
    assert claims_of("code_analyst", reply, refs=ids) == [{}, {}, {}]
    assert "refs" not in redact_entry(entry("code_analyst", refs=ids))
    assert "refs" not in redact_entry(entry("triage", refs=["not-an-id"]))


def test_usage_and_verdict_are_kept_only_from_their_closed_sets():
    reply = [{"usage": "signature", "verdict": "confirmed"}, {"usage": "k7Qm2x", "verdict": "bluefalcon42"},
             {"line": True, "key_bits": "2048"}]
    assert claims_of("triage", reply) == [{"usage": "signature", "verdict": "confirmed"}, {}, {}]


@pytest.mark.parametrize("subject, kept", [
    ("src/auth.py", True), ('auth.py" secret="x', False), ("a.py\nAPI_TOKEN = 1", False),
    ("x = hmac.new(k)", False), ("a" * 513, False),
])
def test_the_subject_is_kept_only_as_a_plain_path_from_code_analyst(subject, kept):
    assert ("subject" in redact_entry(entry(subject=subject))) is kept
    assert "subject" not in redact_entry(entry("planner", subject="src/auth.py"))


def test_redaction_is_idempotent_and_what_it_keeps_passes_the_intakes_check():
    raw = entry("triage", refs=["0123456789ab"], output=json.dumps([{"id": "0123456789ab", "verdict": "confirmed",
                                                                     "algorithm": "x25519", "note": "k7Qm2x"}]),
                cached=True, extra="dropped")
    once = redact_entry(raw)
    assert redact_entry(once) == once and is_redacted(once)
    assert not is_redacted(raw)
    assert not is_redacted(once | {"note": "k7Qm2x"})
    assert not is_redacted(once | {"claims": [{"id": "0123456789ab", "note": "k7Qm2x"}]})
    assert not is_redacted(once | {"claims": [{"algorithm": "AKIAQ3EXAMPLE7KEYZZ"}]})
    assert not is_redacted({k: v for k, v in once.items() if k != "redacted"})


# --- Opting in, and the report reading the signed index ---

def report_after_unpack(tmp_path, packed):
    arrived = tmp_path / "arrived"
    bundle.unpack(packed, arrived, KEY)
    assert json.loads((arrived / bundle.INDEX).read_text())["index"] == bundle.verify(packed, KEY)[0]
    pipeline.assess(arrived, today=TODAY)
    return (arrived / "report.md").read_text()


def test_opting_in_ships_the_full_transcripts_and_both_reports_say_so(tmp_path):
    """Shipping quotations is the engagement's decision, written in its manifest, and never silent."""
    out, _ = collect_and_assess(tmp_path, bundle={"include_agent_transcripts": True})
    assert TRANSCRIPTS["full when packed"] in (out / "report.md").read_text()
    packed = bundle.pack(out, tmp_path / "b.tar.gz", KEY)
    assert bundle.verify(packed, KEY)[0]["agent_log"] == "full"
    assert {name for name, _ in leaks(members(packed))} == {"agent_log.jsonl"}
    assert TRANSCRIPTS["full"] in report_after_unpack(tmp_path, packed)


def test_the_report_follows_what_was_packed_not_what_the_manifest_said_at_collect_time(tmp_path):
    """Opting in after collect still shows; opting out after collect does not claim a full log was shipped."""
    out, _ = collect(tmp_path, collectors=("code_analyst",))
    manifest = yaml.safe_load((out / "manifest.yaml").read_text())
    (out / "manifest.yaml").write_text(yaml.safe_dump(manifest | {"bundle": {"include_agent_transcripts": True}}))
    assert TRANSCRIPTS["full"] in report_after_unpack(tmp_path / "late", bundle.pack(out, tmp_path / "l.tar.gz", KEY))

    (out / "manifest.yaml").write_text(yaml.safe_dump(manifest | {"bundle": {"include_agent_transcripts": False}}))
    report = report_after_unpack(tmp_path / "off", bundle.pack(out, tmp_path / "o.tar.gz", KEY))
    assert not any(text in report for text in TRANSCRIPTS.values())


def test_a_partial_code_analyst_run_and_planner_entries_are_reported_under_the_opt_in(tmp_path):
    """The notice depends on the log that travelled, not on whether a collector finished."""
    calls = []

    def fails_on_the_second_file(system_prompt, prompt):
        calls.append(prompt)
        if len(calls) > 1:
            raise RuntimeError("provider outage")
        return leaky(system_prompt, prompt)

    out, coverage = collect(tmp_path, collectors=("code_analyst",), llm=FakeLLM(fails_on_the_second_file),
                            bundle={"include_agent_transcripts": True})
    assert not coverage[0].ok
    assert TRANSCRIPTS["full"] in report_after_unpack(tmp_path / "partial", bundle.pack(out, tmp_path / "p.tar.gz", KEY))

    docs = tmp_path / "estate.md"
    docs.write_text(f"Our gateway key is {PLANTED['AKIA-style key']}.")
    planned = tmp_path / "planned"
    manifest = write_manifest(tmp_path / "plan", [{"name": "payments", "targets": []}],
                              bundle={"include_agent_transcripts": True})
    pipeline.plan(manifest, planned, [docs], llm=FakeLLM(lambda s, p: f"[] {PLANTED['AKIA-style key']}"))
    pipeline.collect(manifest, planned)
    packed = bundle.pack(planned, tmp_path / "plan.tar.gz", KEY)
    assert PLANTED["AKIA-style key"] in members(packed)["agent_log.jsonl"]
    assert TRANSCRIPTS["full"] in report_after_unpack(tmp_path / "plan-arrived", packed)


# --- The index's word is checked, and old bundles still read ---

def forge(out, dest, agent_log: str, form):
    """A bundle signed with the right key whose index says ``form`` over ``agent_log``."""
    data = {n: (out / n).read_bytes() for n in ("manifest.yaml", "observations.jsonl", "coverage.json")}
    data["agent_log.jsonl"] = agent_log.encode()
    index = {"tool_version": "0.0.0", "created": datetime.now(UTC).isoformat(timespec="microseconds"),
             "files": {n: hashlib.sha256(b).hexdigest() for n, b in data.items()}}
    if form is not None:
        index["agent_log"] = form
    envelope = json.dumps({"index": index, "hmac": bundle._mac(index, KEY)}).encode()
    with tarfile.open(dest, "w:gz") as tar:
        for name, body in [(bundle.INDEX, envelope), *data.items()]:
            info = tarfile.TarInfo(name)
            info.size = len(body)
            tar.addfile(info, io.BytesIO(body))
    return dest


def test_an_index_that_calls_a_full_log_redacted_is_refused_by_verify_and_the_intake(tmp_path):
    """Whoever holds the key can sign any label; the intake checks the log itself before it lands."""
    out, _ = collect(tmp_path, collectors=("code_analyst",))
    full = (out / "agent_log.jsonl").read_text()
    lie = forge(out, tmp_path / "lie.tar.gz", full, "redacted")
    with pytest.raises(ValueError, match="redacted, but"):
        bundle.verify(lie, KEY)
    with lie.open("rb") as upload, pytest.raises(ValueError, match="redacted, but"):
        intake.receive(tmp_path / "intake", {"test": KEY}, "test", "lie.tar.gz", upload, threading.Lock())
    assert not (tmp_path / "intake" / "test" / "observations.jsonl").exists()

    honest = forge(out, tmp_path / "honest.tar.gz", redact_log(full), "redacted")
    with honest.open("rb") as upload:
        engagement = intake.receive(tmp_path / "intake", {"test": KEY}, "test", "h.tar.gz", upload, threading.Lock())
    assert json.loads((engagement / bundle.INDEX).read_text())["index"]["agent_log"] == "redacted"
    pipeline.assess(engagement, today=TODAY)
    assert not any(text in (engagement / "report.md").read_text() for text in TRANSCRIPTS.values())


def test_old_bundles_with_a_full_agent_log_still_unpack_assess_and_say_what_they_carried(tmp_path):
    """Evidence already delivered stays readable, and the report says it carried the log whole."""
    out, _ = collect(tmp_path, collectors=("code_analyst",))
    old = forge(out, tmp_path / "old.tar.gz", (out / "agent_log.jsonl").read_text(), None)
    assert TRANSCRIPTS["full"] in report_after_unpack(tmp_path, old)
    arrived = tmp_path / "arrived"
    assert leaks(members(bundle.pack(arrived, tmp_path / "again.tar.gz", KEY))) == []  # re-packed: redacted


def test_removing_the_redaction_makes_the_leak_check_fail(tmp_path, monkeypatch):
    """The leak test must be able to fail: without redaction the bundle does carry planted values."""
    out, _ = collect_and_assess(tmp_path)
    monkeypatch.setattr(bundle, "redact_log", lambda text: text)
    assert leaks(members(bundle.pack(out, tmp_path / "b.tar.gz", KEY)))
