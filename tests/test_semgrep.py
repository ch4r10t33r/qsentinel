"""The Semgrep collector exists to read what patterns cannot: a key size held in a constant, calls
rather than comments. It must also never turn a failed scan into a clean one."""

import os
import shutil

import pytest

from helpers import run, system
from qsentinel.collectors import semgrep
from qsentinel.collectors.semgrep import SemgrepCode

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
