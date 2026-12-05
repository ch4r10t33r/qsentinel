"""The Semgrep collector exists to read what patterns cannot: a key size held in a constant, calls
rather than comments. It must also never turn a failed scan into a clean one."""

import json
import os
import shutil
import subprocess

import pytest

from helpers import run, system
from qsentinel.collectors import semgrep
from qsentinel.collectors.semgrep import SemgrepCode
from qsentinel.collectors.source_code import MAX_BYTES

BINARY = os.environ.get("QSENTINEL_SEMGREP") or shutil.which("semgrep")
# CI sets QSENTINEL_REQUIRE_SEMGREP so these tests fail there rather than being skipped unnoticed.
needs_semgrep = pytest.mark.skipif(
    not BINARY and not os.environ.get("QSENTINEL_REQUIRE_SEMGREP"),
    reason="Semgrep not installed; set QSENTINEL_SEMGREP or install semgrep",
)

CODE = {
    "app.py": "from cryptography.hazmat.primitives.asymmetric import rsa\nSIZE = 3072\n"
              "def k():\n    return rsa.generate_private_key(public_exponent=65537, key_size=SIZE)\n"
              "# rsa.generate_private_key(public_exponent=65537, key_size=1024)\n",
    "Keys.java": 'import java.security.*;\nclass Keys {\n  void m() throws Exception {\n'
                 '    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n    g.initialize(2048);\n'
                 '    Signature s = Signature.getInstance("SHA256withECDSA");\n  }\n}\n',
    "main.go": 'package main\nimport ("crypto/ecdh"; "crypto/md5")\nfunc main() { ecdh.P384(); md5.Sum(nil) }\n',
    "k.ts": 'import * as crypto from "crypto";\nconst bits = 4096;\n'
            'crypto.generateKeyPairSync("rsa", { modulusLength: bits });\n',
}


def _scan(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    found, limitations = SemgrepCode().collect(str(tmp_path), {"semgrep": BINARY})
    return {(o.location, o.algorithm_raw, o.usage.value, o.key_bits) for o in found}, found, limitations


@needs_semgrep
def test_key_sizes_held_in_constants_are_read_and_comments_are_not_calls(tmp_path):
    found, _, _ = _scan(tmp_path, CODE)
    assert ("app.py:4", "RSA", "unknown", 3072) in found
    assert ("k.ts:3", "RSA", "unknown", 4096) in found
    assert not any(loc == "app.py:5" for loc, *_ in found)  # the commented-out 1024-bit call


@needs_semgrep
def test_each_language_reports_the_algorithm_not_the_api_name(tmp_path):
    found, _, _ = _scan(tmp_path, CODE)
    assert ("Keys.java:4", "RSA", "unknown", 2048) in found
    assert ("Keys.java:6", "ECDSA", "signature", None) in found
    assert ("main.go:3", "ECDH", "key_exchange", 384) in found
    assert ("main.go:3", "md5", "hash", None) in found


@needs_semgrep
def test_evidence_names_the_rule_and_never_the_source(tmp_path):
    _, observations, limitations = _scan(tmp_path, CODE)
    assert observations and all(o.evidence.startswith("rule:semgrep/") and "generate" not in o.evidence
                                for o in observations)
    assert any("scanned 4 file(s)" in lim for lim in limitations)


@needs_semgrep
def test_a_rule_semgrep_cannot_run_fails_the_target_instead_of_reporting_it_clean(tmp_path, monkeypatch):
    bad = tmp_path / "rules.yaml"
    bad.write_text("rules:\n  - id: broken\n    languages: [python]\n    severity: INFO\n    message: x\n"
                   "    pattern: 'foo((('\n    metadata: {qsentinel: {algorithm: RSA, usage: unknown}}\n")
    monkeypatch.setattr(semgrep, "RULES", bad)
    (tmp_path / "code").mkdir()
    with pytest.raises(RuntimeError, match="could not run the rules"):
        _scan(tmp_path / "code", {"a.py": "x = 1\n"})


def test_without_semgrep_the_target_is_reported_not_scanned(tmp_path, monkeypatch):
    monkeypatch.setattr(semgrep.shutil, "which", lambda _: None)
    _, coverage, _ = run(tmp_path, [system(targets=[{"collector": "semgrep", "target": str(tmp_path)}])],
                         scope_paths=(tmp_path,))
    assert not coverage[0].ok and "semgrep is not installed" in coverage[0].error


@needs_semgrep
def test_a_backslash_in_a_matched_literal_does_not_fail_the_whole_target(tmp_path):
    # The matched text is data: read as a regex template, one odd literal threw away the whole tree.
    found, _, _ = _scan(tmp_path, {"h.js": 'const c = require("crypto");\nc.createHash("md\\g5");\n'})
    assert ("h.js:2", "md\\g5", "hash", None) in found


@needs_semgrep
def test_a_size_the_code_does_not_state_is_unknown_never_the_stronger_branch(tmp_path):
    # Reporting 2048 or 4096 here would hide a 1024-bit key, a defect today.
    found, _, _ = _scan(tmp_path, {
        "c.py": "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
                "k = rsa.generate_private_key(public_exponent=65537, key_size=2048 if a else 1024)\n"
                "key2048 = ec.SECP256R1\nj = ec.generate_private_key(key2048())\n",
        "c.js": 'const crypto = require("crypto");\n'
                'crypto.generateKeyPairSync("rsa", { modulusLength: process.env.BITS ? 4096 : 1024 });\n',
    })
    assert ("c.py:2", "RSA", "unknown", None) in found
    assert ("c.py:4", "ECC", "unknown", None) in found  # digits in an identifier are not a key size
    assert ("c.js:2", "RSA", "unknown", None) in found
    assert not any(bits for loc, _, _, bits in found if loc in ("c.py:2", "c.py:4", "c.js:2"))


@needs_semgrep
def test_two_calls_on_one_line_are_two_observations(tmp_path):
    # Minified code puts many calls on a line; a sized match must not swallow its neighbour.
    found, _, _ = _scan(tmp_path, {"m.py": "import os\nfrom cryptography.hazmat.primitives.asymmetric import rsa\n"
                                           "x = rsa.generate_private_key(public_exponent=65537, key_size=4096); "
                                           "y = rsa.generate_private_key(public_exponent=65537, "
                                           "key_size=int(os.environ['Y']))\n"})
    assert ("m.py:3", "RSA", "unknown", 4096) in found
    assert ("m.py:3", "RSA", "unknown", None) in found


@needs_semgrep
def test_positional_key_sizes_are_read(tmp_path):
    found, _, _ = _scan(tmp_path, {"p.py": "from cryptography.hazmat.primitives.asymmetric import rsa\n"
                                           "from Crypto.PublicKey import RSA\n"
                                           "a = rsa.generate_private_key(65537, 1024)\nb = RSA.generate(1024)\n"})
    assert ("p.py:3", "RSA", "unknown", 1024) in found
    assert ("p.py:4", "RSA", "unknown", 1024) in found


@needs_semgrep
def test_hash_names_match_whatever_their_case_or_hyphen(tmp_path):
    found, _, _ = _scan(tmp_path, {"h.py": 'import hashlib\nhashlib.new("SHA1")\nhashlib.new("sha-1")\n'})
    assert ("h.py:2", "sha1", "hash", None) in found
    assert ("h.py:3", "sha-1", "hash", None) in found


@needs_semgrep
def test_python_dsa_dh_pycryptodome_and_pkcs1v15_encryption_are_found(tmp_path):
    found, _, limitations = _scan(tmp_path, {"q.py": (
        "from cryptography.hazmat.primitives.asymmetric import dsa, dh, padding\n"
        "from Crypto.PublicKey import ECC, DSA\nfrom Crypto.Cipher import PKCS1_v1_5\n"
        "a = dsa.generate_private_key(key_size=1024)\n"
        "b = dh.generate_parameters(generator=2, key_size=2048)\n"
        'c = ECC.generate(curve="P-384")\n'
        "d = DSA.generate(1024)\n"
        "e = pub.encrypt(m, padding.PKCS1v15())\n"
        "f = PKCS1_v1_5.new(key)\n"
        'g = ECC.generate(curve="Ed25519")\n')})
    assert ("q.py:4", "DSA", "signature", 1024) in found
    assert ("q.py:5", "DH", "key_exchange", 2048) in found
    assert ("q.py:6", "ECC", "unknown", 384) in found
    assert ("q.py:7", "DSA", "signature", 1024) in found
    assert ("q.py:8", "RSA", "encryption", None) in found
    assert ("q.py:9", "RSA", "encryption", None) in found
    assert ("q.py:10", "Ed25519", "signature", None) in found
    assert not any(loc == "q.py:10" and alg == "ECC" for loc, alg, _, _ in found)
    assert any("PyCryptodome" in lim and "DSA, DH" in lim for lim in limitations)


@needs_semgrep
def test_a_file_too_large_to_scan_is_reported_not_scanned(tmp_path):
    # Decision 6: a skipped file must show in coverage, not read as scanned and clean.
    big = 'crypto.createHash("md5");\n' + "//" + "x" * MAX_BYTES + "\n"
    found, _, limitations = _scan(tmp_path, {"big.js": big, "small.js": 'crypto.createHash("sha1");\n'})
    assert not any(loc.startswith("big.js") for loc, *_ in found)
    assert any("scanned 1 file(s)" in lim for lim in limitations)
    assert any(lim.startswith("NOT SCANNED: 1 file(s)") for lim in limitations)


@needs_semgrep
def test_files_semgrep_chooses_not_to_read_are_reported_not_scanned(tmp_path):
    # Semgrep 1.188 does not read .mts or .cts; a file it skips must not pass for scanned and clean.
    call = 'crypto.createHash("md5");\n'
    found, _, limitations = _scan(tmp_path, {"a.mts": call, "b.cts": call, "c.ts": call})
    assert any(loc == "c.ts:1" for loc, *_ in found)
    assert any(lim.startswith("NOT SCANNED: 2 file(s) Semgrep did not read") and ".mts (1)" in lim
               and ".cts (1)" in lim for lim in limitations)


@needs_semgrep
def test_files_the_manifest_excludes_are_not_reported_as_skipped(tmp_path):
    # Excludes are globs at any depth, as Semgrep reads them; an excluded file is not a coverage gap.
    (tmp_path / "pkg" / "gen").mkdir(parents=True)
    (tmp_path / "pkg" / "gen" / "big.js").write_text("//" + "x" * MAX_BYTES + "\n")
    (tmp_path / "app.bundle.js").write_text("//" + "x" * MAX_BYTES + "\n")
    (tmp_path / "a.mts").write_text("x = 1\n")
    (tmp_path / "ok.js").write_text("x = 1\n")
    _, limitations = SemgrepCode().collect(str(tmp_path), {"semgrep": BINARY,
                                                            "exclude": ["gen", "*.bundle.js", "*.mts"]})
    assert not any(lim.startswith("NOT SCANNED") for lim in limitations)


@needs_semgrep
def test_one_call_seen_by_both_code_collectors_is_one_occurrence(tmp_path):
    # Both are meant to run on the same tree; corroboration must not double the count.
    code = tmp_path / "code"
    code.mkdir()
    (code / "K.java").write_text('import java.security.*;\nclass K {\n  void m() throws Exception {\n'
                                 '    KeyPairGenerator.getInstance("EC");\n  }\n}\n')
    assets, _, _ = run(tmp_path, [system(targets=[
        {"collector": "source_code", "target": str(code)},
        {"collector": "semgrep", "target": str(code), "options": {"semgrep": BINARY}},
    ])], scope_paths=(code,))
    ecc = next(a for a in assets.values() if a["locations"] == ["K.java:4"])
    assert ecc["discovery_methods"] == ["semgrep", "source_code"]
    assert ecc["observation_count"] == 1 and len(ecc["occurrences"]) == 1


@needs_semgrep
def test_a_rule_whose_name_ends_in_a_number_is_not_mistaken_for_a_size_copy(tmp_path, monkeypatch):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules:\n  - id: py-thing-768\n    languages: [python]\n    severity: INFO\n    message: x\n"
                     "    pattern: hashlib.md5()\n    metadata: {qsentinel: {algorithm: MD5, usage: hash}}\n")
    monkeypatch.setattr(semgrep, "RULES", rules)
    (tmp_path / "code").mkdir()
    _, observations, _ = _scan(tmp_path / "code", {"a.py": "import hashlib\nhashlib.md5()\n"})
    assert [o.evidence for o in observations] == ["rule:semgrep/py-thing-768"]


def _fake_semgrep(monkeypatch, report):
    monkeypatch.setattr(semgrep.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, json.dumps(report), ""))


def test_an_unreported_scan_count_is_not_presented_as_zero_and_errors_count_files(tmp_path, monkeypatch):
    # "scanned 0 file(s)" beside findings would contradict itself; three errors in one file are one file.
    _fake_semgrep(monkeypatch, {"results": [], "errors": [{"path": "a.py", "level": "warn"}] * 3})
    _, limitations = SemgrepCode().collect(str(tmp_path), {"semgrep": "semgrep"})
    assert "Semgrep did not report the number of files it scanned." in limitations
    assert "Semgrep could not fully parse or scan 1 file(s)." in limitations


def test_the_temporary_rules_file_is_removed_even_if_writing_it_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(semgrep.tempfile, "tempdir", str(tmp_path))
    monkeypatch.setattr(semgrep.yaml, "safe_dump", lambda *a, **k: (_ for _ in ()).throw(OSError("disk full")))
    (tmp_path / "code").mkdir()
    with pytest.raises(OSError):
        SemgrepCode().collect(str(tmp_path / "code"), {"semgrep": "semgrep"})
    assert [p.name for p in tmp_path.iterdir()] == ["code"]
