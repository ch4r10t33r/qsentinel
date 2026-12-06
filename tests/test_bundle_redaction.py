"""Only metadata leaves the client network (issue #54).

With the LLM on, code_analyst runs inside ``collect`` and the model's replies quote the client's source.
The full agent log stays in the collect directory for audit; the evidence bundle carries a redacted copy
unless the engagement manifest opts in, and then the report says so.
"""

import hashlib
import io
import json
import re
import tarfile
from datetime import UTC, datetime

import pytest
import yaml

from helpers import TODAY, FakeLLM, write_manifest
from qsentinel import bundle, pipeline
from qsentinel.pipeline import TRANSCRIPTS

KEY = "key-for-test-0123456789abcdefghijk"

# A small repository whose lines a careless bundle would carry: calls, a config string, a comment mention
# and a marker. No square brackets, so the fake model's chatter cannot upset the JSON it wraps.
SOURCE = {
    "auth.py": (
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "TOKEN_SCHEME = 'pkcs1v15/sha256'  # client-specific jwt signing scheme\n"
        "def issue_signing_key_for_tenant(tenant_id):\n"
        "    return rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "# the old code used hashlib.md5 here before the 2024 audit\n"
    ),
    "vault.py": (
        "import hashlib\n"
        "def fingerprint_customer_record(record_bytes):\n"
        "    return hashlib.sha1(record_bytes).hexdigest()\n"
        "LEGACY_DIGEST = hashlib.md5  # qsentinel: describes-crypto names the digest old exports used\n"
    ),
    "settings.yaml": "tls_ciphers: ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-SHA\nsession_secret_rotation_days: 30\n",
}


def source_lines() -> list[str]:
    """Every non-trivial line of the repository: what must never appear in a bundle."""
    return [line.strip() for text in SOURCE.values() for line in text.splitlines() if len(line.strip()) >= 12]


def leaky(system_prompt, prompt):
    """A model that quotes as much of the file as it can: in the reply, in each claim's fields, around the JSON."""
    if "source code" not in system_prompt:
        # Triage and the narrative get quotations too, in case the assessment ran in the collect directory.
        return " ".join(source_lines())
    numbered = [m.groups() for m in re.finditer(r"^(\d+): (.*)$", prompt, re.MULTILINE)]
    claims = []
    for n, line in numbered:
        if line.strip():
            claims.append({"line": int(n), "quote": line, "algorithm": "RSA", "usage": "signature",
                           "key_bits": 2048, "purpose": line.strip()})
            claims.append({"line": int(n), "quote": line, "algorithm": line.strip()[:40], "usage": "hash"})
    file_text = "\n".join(line for _, line in numbered)
    return f"I read this file:\n{file_text}\nFindings follow.\n{json.dumps(claims)}"


def make_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for name, text in SOURCE.items():
        (repo / name).write_text(text)
    return repo


def collect(tmp_path, **extra):
    repo = make_repo(tmp_path)
    targets = [{"collector": c, "target": str(repo)} for c in ("source_code", "semgrep", "code_analyst")]
    systems = [{"name": "payments", "criticality": 5, "targets": targets}]
    manifest = write_manifest(tmp_path, systems, scope_paths=[repo], **extra)
    out = tmp_path / "out"
    coverage = pipeline.collect(manifest, out, llm=FakeLLM(leaky))
    assert all(c.ok for c in coverage), [c.error for c in coverage]
    return out, coverage


def members(packed) -> dict[str, str]:
    """Every file in the tarball, read raw: the signed index included."""
    with tarfile.open(packed) as tar:
        return {m.name: tar.extractfile(m).read().decode() for m in tar.getmembers() if m.isfile()}


def leaks(files: dict[str, str]) -> list[tuple[str, str]]:
    """(file, source line) for every line found, as written or as JSON escapes it."""
    return [(name, line) for name, body in files.items() for line in source_lines()
            if line in body or json.dumps(line)[1:-1] in body]


def test_a_bundle_made_with_the_code_analyst_on_carries_no_line_of_the_scanned_repository(tmp_path):
    out, _ = collect(tmp_path)
    packed = bundle.pack(out, tmp_path / "b.tar.gz", KEY)

    files = members(packed)
    assert "agent_log.jsonl" in files  # the audit trail travels, redacted, rather than being dropped
    assert leaks(files) == []


def test_the_local_agent_log_keeps_the_full_replies_for_audit(tmp_path):
    """Redaction is for what leaves; the collect directory keeps every word the model said."""
    out, _ = collect(tmp_path)
    bundle.pack(out, tmp_path / "b.tar.gz", KEY)
    local = (out / "agent_log.jsonl").read_text()
    assert all(line in local or json.dumps(line)[1:-1] in local for line in source_lines())


def test_the_redacted_log_still_answers_who_was_asked_what_about_which_file_and_line(tmp_path):
    """An auditor off-network can match each bundled entry to the full log by hash, and see what was claimed where."""
    out, _ = collect(tmp_path)
    index, contents = bundle.verify(bundle.pack(out, tmp_path / "b.tar.gz", KEY), KEY)
    assert index["agent_log"] == "redacted"  # signed with the rest of the index

    local = [json.loads(line) for line in (out / "agent_log.jsonl").read_text().splitlines()]
    shipped = [json.loads(line) for line in contents["agent_log.jsonl"].decode().splitlines()]
    assert len(shipped) == len(local)
    for full, red in zip(local, shipped, strict=True):
        assert red["redacted"] and "output" not in red
        assert red["output_sha256"] == hashlib.sha256(full["output"].encode()).hexdigest()
        assert {k: red[k] for k in ("at", "agent", "model", "prompt_sha256")} == \
               {k: full[k] for k in ("at", "agent", "model", "prompt_sha256")}
    auth = next(e for e in shipped if e.get("subject") == "auth.py")
    assert {"line": 4, "key_bits": 2048, "usage": "signature", "algorithm": "RSA"} in auth["claims"]


def test_observations_from_the_model_never_carry_its_quotations(tmp_path):
    """A claim's purpose or algorithm that copies the file is source text in the findings: withheld or dropped."""
    out, coverage = collect(tmp_path)
    found = [json.loads(line) for line in (out / "observations.jsonl").read_text().splitlines()]
    llm = [o for o in found if o["origin"] == "llm"]
    assert llm and all(json.loads(o["evidence"])["purpose"] == "" for o in llm)
    assert {o["algorithm_raw"] for o in llm} == {"RSA"}
    analyst = next(c for c in coverage if c.collector == "code_analyst")
    assert any("purpose withheld" in limitation for limitation in analyst.limitations)


def test_the_marker_reason_is_the_one_piece_of_source_text_a_bundle_carries(tmp_path):
    """A describes-crypto reason is copied so a reviewer sees why a match was set aside; nothing else is."""
    out, _ = collect(tmp_path)
    files = members(bundle.pack(out, tmp_path / "b.tar.gz", KEY))
    assert "names the digest old exports used" in files["coverage.json"]


def test_opting_in_ships_the_full_transcripts_and_the_report_says_so(tmp_path):
    """Shipping quotations is the engagement's decision, written in its manifest, and never silent."""
    out, coverage = collect(tmp_path, bundle={"include_agent_transcripts": True})
    analyst = next(c for c in coverage if c.collector == "code_analyst")
    assert TRANSCRIPTS in analyst.limitations

    packed = bundle.pack(out, tmp_path / "b.tar.gz", KEY)
    index, _ = bundle.verify(packed, KEY)
    assert index["agent_log"] == "full"
    assert {name for name, _ in leaks(members(packed))} == {"agent_log.jsonl"}

    arrived = tmp_path / "arrived"
    bundle.unpack(packed, arrived, KEY)
    pipeline.assess(arrived, today=TODAY)
    assert TRANSCRIPTS in (arrived / "report.md").read_text()


def test_removing_the_redaction_makes_the_leak_check_fail(tmp_path, monkeypatch):
    """The leak test above must be able to fail: without redaction the bundle does carry source lines."""
    out, _ = collect(tmp_path)
    monkeypatch.setattr(bundle, "redact_log", lambda text: text)
    assert leaks(members(bundle.pack(out, tmp_path / "b.tar.gz", KEY)))


def pack_as_before_54(out, dest, key):
    """How bundles were packed before redaction: the full agent log, and no agent_log entry in the index."""
    names = ["manifest.yaml", "observations.jsonl", "coverage.json", "agent_log.jsonl"]
    index = {"tool_version": "0.0.0", "created": datetime.now(UTC).isoformat(timespec="microseconds"),
             "files": {n: hashlib.sha256((out / n).read_bytes()).hexdigest() for n in names}}
    envelope = json.dumps({"index": index, "hmac": bundle._mac(index, key)}).encode()
    with tarfile.open(dest, "w:gz") as tar:
        info = tarfile.TarInfo(bundle.INDEX)
        info.size = len(envelope)
        tar.addfile(info, io.BytesIO(envelope))
        for name in names:
            tar.add(out / name, arcname=name)
    return dest


@pytest.mark.parametrize("repack", [False, True])
def test_old_bundles_with_a_full_agent_log_still_unpack_and_assess(tmp_path, repack):
    """Evidence already delivered must stay readable: the agent log's form is not something assess depends on."""
    out, _ = collect(tmp_path)
    old = pack_as_before_54(out, tmp_path / "old.tar.gz", KEY)
    arrived = tmp_path / "arrived"
    assert "agent_log.jsonl" in bundle.unpack(old, arrived, KEY)
    if repack:  # and a bundle from this release re-packed from it is redacted like any other
        manifest = yaml.safe_load((arrived / "manifest.yaml").read_text())
        assert "bundle" not in manifest
        assert leaks(members(bundle.pack(arrived, tmp_path / "again.tar.gz", KEY))) == []
    pipeline.assess(arrived, today=TODAY)
    assert (arrived / "report.md").exists()
