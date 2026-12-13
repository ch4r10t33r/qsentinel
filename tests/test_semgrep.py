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
    # The matched text is data: read as a regex template, one odd literal threw away the whole tree. It is not
    # a name the knowledge base knows, so it is recorded as unrecognised: the literal stays in the client network.
    found, _, _ = _scan(tmp_path, {"h.js": 'const c = require("crypto");\nc.createHash("md\\g5");\n'})
    assert ("h.js:2", "unrecognised", "hash", None) in found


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
def test_python_with_an_upper_case_suffix_is_reported_not_scanned(tmp_path):
    """Semgrep 1.188 skips App.PY; source_code reads it (#59), but Semgrep's coverage must not claim it."""
    call = "import hashlib\nhashlib.md5(b'x')\n"
    found, _, limitations = _scan(tmp_path, {"App.PY": call, "low.py": call})
    assert {loc for loc, *_ in found} == {"low.py:2"}
    assert any(lim.startswith("NOT SCANNED: 1 file(s) Semgrep did not read: .PY (1)") for lim in limitations)


@needs_semgrep
def test_formats_only_source_code_reads_are_not_semgrep_coverage_gaps(tmp_path):
    """Components, notebooks, Cython and Groovy are read by source_code alone; Semgrep's coverage says so rather
    than listing each as a file it skipped."""
    call = "import hashlib\nhashlib.md5(b'x')\n"
    found, _, limitations = _scan(tmp_path, {"A.vue": f"<script>\n{call}</script>\n", "b.pyx": call,
                                             "c.ipynb": "{}", "D.groovy": call, "e.svelte": "<p/>\n"})
    assert not found and not any(lim.startswith("NOT SCANNED") for lim in limitations)
    assert any(".vue and .svelte components, notebooks, Cython and Groovy, are read by the source_code collector"
               in lim for lim in limitations)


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


# --- TLS set up in code ---

CTX, PINNED = "TLS key exchange", "TLS key exchange set in code"
TLS_FIXTURES = {
    "python": ("srv.py", (
        "import ssl\n"
        "import uvicorn\n"
        "server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
        "server.minimum_version = ssl.TLSVersion.TLSv1_2\n"
        "server.load_cert_chain(cert, key)\n"
        "client = ssl.create_default_context()\n"
        "auth = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)\n"
        "old = ssl.SSLContext(ssl.PROTOCOL_TLS)\n"
        "old.minimum_version = ssl.TLSVersion.TLSv1\n"
        "if old.maximum_version == ssl.TLSVersion.TLSv1_1:\n"
        "    raise ValueError('refuse TLS 1.1')\n"
        "low = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)\n"
        "low.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED\n"
        "uvicorn.run(app, ssl_keyfile='k.pem', ssl_certfile='c.pem')\n"
        "app.run(ssl_context=('c.pem', 'k.pem'))\n"
    ), {
        ("srv.py:3", CTX, "py-tls-server", "server"), ("srv.py:4", CTX, "py-tls-context", None),
        ("srv.py:5", CTX, "py-tls-context", None), ("srv.py:6", CTX, "py-tls-client", "client"),
        ("srv.py:7", CTX, "py-tls-server", "server"), ("srv.py:8", CTX, "py-tls-context", None),
        ("srv.py:9", CTX, "py-tls-context", None), ("srv.py:9", "Legacy TLS", "py-tls-legacy", None),
        ("srv.py:12", CTX, "py-tls-context", None), ("srv.py:12", "Legacy TLS", "py-tls-legacy", None),
        ("srv.py:13", CTX, "py-tls-context", None), ("srv.py:13", "Legacy TLS", "py-tls-lowest-floor", None),
        ("srv.py:14", CTX, "py-tls-server-certfile", "server"),
        ("srv.py:15", CTX, "py-tls-server-ssl-context", "server"),
    }),
    "python, groups set": ("pin.py", (
        "import ssl\n"
        "server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
        'server.set_ecdh_curve("prime256v1")\n'
        'server.set_ecdh_curve("X25519")\n'
        "server.set_ecdh_curve(CURVE)\n"
    ), {
        ("pin.py:2", PINNED, "py-tls-server", "server"), ("pin.py:3", "ECDH-256", "py-tls-curve-nist", None),
        ("pin.py:4", "X25519", "py-tls-curve-x", None), ("pin.py:5", PINNED, "py-tls-curve-unread", None),
    }),
    "python, gunicorn": ("gunicorn.conf.py", "bind = '0.0.0.0:443'\ncertfile = '/etc/ssl/server.pem'\n",
                         {("gunicorn.conf.py:2", CTX, "py-tls-server-gunicorn", "server")}),
    "python, OpenSSL configuration": ("conf.py", (
        "import os\nimport ssl\n"
        'os.environ["OPENSSL_CONF"] = "openssl-pq.cnf"\n'
        "server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
    ), {("conf.py:4", PINNED, "py-tls-server", "server")}),  # the setting marks the file and is no finding
    "go": ("main.go", (
        'package main\n\nimport "crypto/tls"\n\nfunc main() {\n'
        "\tcfg := &tls.Config{\n"
        "\t\tMinVersion:       tls.VersionTLS10,\n"
        "\t\tCurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384},\n"
        "\t}\n"
        '\tln, _ := tls.Listen("tcp", ":443", cfg)\n'
        '\tc, _ := tls.Dial("tcp", "h:443", &tls.Config{MinVersion: tls.VersionTLS13})\n'
        "\t_, _ = ln, c\n}\n"
    ), {
        ("main.go:6", PINNED, "go-tls-config", None), ("main.go:7", "Legacy TLS", "go-tls-legacy", None),
        ("main.go:8", "X25519MLKEM768", "go-tls-curve-other", None),
        ("main.go:8", "ECDH-384", "go-tls-curve-nist", None),
        ("main.go:10", PINNED, "go-tls-server", "server"), ("main.go:11", PINNED, "go-tls-client", "client"),
    }),
    "go, groups assigned": ("srv.go", (
        'package main\n\nimport "crypto/tls"\n\nfunc main() {\n'
        "\tcfg := &tls.Config{MinVersion: tls.VersionTLS12}\n"
        "\tcfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}\n"
        "\tcfg.MaxVersion = tls.VersionTLS11\n"
        '\tln, _ := tls.Listen("tcp", ":443", cfg)\n'
        "\t_ = ln\n}\n"
    ), {
        ("srv.go:6", PINNED, "go-tls-config", None), ("srv.go:7", "X25519MLKEM768", "go-tls-curve-other", None),
        ("srv.go:8", "Legacy TLS", "go-tls-legacy", None), ("srv.go:9", PINNED, "go-tls-server", "server"),
    }),
    "go, library groups": ("lib.go", (
        'package main\n\nimport "crypto/tls"\n\nfunc main() {\n'
        '\tln, _ := tls.Listen("tcp", ":443", &tls.Config{MinVersion: tls.VersionTLS12})\n'
        "\t_ = ln\n}\n"
    ), {("lib.go:6", CTX, "go-tls-server", "server")}),
    "go, http client": ("cli.go", (
        'package main\n\nimport (\n\t"crypto/tls"\n\t"net/http"\n)\n\n'
        "var c = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}}\n"
        "\nfunc f() {\n\tt := &http.Transport{}\n\tt.TLSClientConfig = &tls.Config{}\n\tcfg := &tls.Config{}\n"
        "\t_ = cfg\n}\n"
    ), {  # the config an HTTP transport offers servers is a client's; a config on its own shows no role
        ("cli.go:8", CTX, "go-tls-client", "client"), ("cli.go:8", CTX, "go-tls-config", None),
        ("cli.go:12", CTX, "go-tls-client", "client"), ("cli.go:12", CTX, "go-tls-config", None),
        ("cli.go:13", CTX, "go-tls-config", None),
    }),
    "javascript": ("srv.js", (
        'const tls = require("tls");\n'
        'const s = tls.createServer({ key, cert, minVersion: "TLSv1.1" });\n'
        'const c = tls.connect(443, "h", { minVersion: "TLSv1.3" });\n'
        "const ctx = tls.createSecureContext({ maxVersion: 'TLSv1' });\n"
    ), {
        ("srv.js:2", CTX, "js-tls-server", "server"), ("srv.js:2", "Legacy TLS", "js-tls-legacy", None),
        ("srv.js:3", CTX, "js-tls-client", "client"), ("srv.js:4", CTX, "js-tls-context", None),
        ("srv.js:4", "Legacy TLS", "js-tls-legacy", None),
    }),
    "typescript": ("srv.ts", 'import * as https from "https";\nhttps.createServer({ minVersion: "TLSv1.2" }, app);\n',
                   {("srv.ts:2", CTX, "js-tls-server", "server")}),
    "java": ("T.java", (
        "import javax.net.ssl.SSLContext;\nclass T {\n  void m() throws Exception {\n"
        '    SSLContext a = SSLContext.getInstance("TLSv1.3");\n'
        '    SSLContext b = SSLContext.getInstance("TLSv1.1");\n'
        '    SSLContext c = SSLContext.getInstance("SSL");\n  }\n}\n'
    ), {
        ("T.java:4", CTX, "java-tls-context", None), ("T.java:5", CTX, "java-tls-context", None),
        ("T.java:5", "Legacy TLS", "java-tls-legacy", None), ("T.java:6", CTX, "java-tls-context", None),
    }),
}


@needs_semgrep
@pytest.mark.parametrize("fixture", sorted(TLS_FIXTURES))
def test_each_language_s_tls_rules_match_its_fixture(tmp_path, fixture):
    """A TLS endpoint and its role, a legacy floor that is set (not compared), named curves, and whether the
    file sets its groups. TLS 1.2 and 1.3 floors, and Java's "SSL" (any version the JDK allows), are not
    legacy; MINIMUM_SUPPORTED is a possible legacy floor, at low confidence."""
    name, text, expected = TLS_FIXTURES[fixture]
    _, observations, _ = _scan(tmp_path, {name: text})
    found = {(o.location, o.algorithm_raw + (f"-{o.key_bits}" if o.key_bits else ""),
              o.evidence.removeprefix("rule:semgrep/"), o.role) for o in observations}
    assert found == expected
    assert all(o.protocol == "TLS" for o in observations if o.algorithm_raw in (CTX, PINNED))
    low = {o.evidence for o in observations if o.confidence.value == "low"}
    if fixture == "python, OpenSSL configuration":  # the configuration file is not read
        assert low == {"rule:semgrep/py-tls-server"}
    else:
        assert low <= {"rule:semgrep/py-tls-lowest-floor"}
    if fixture == "python":
        assert any(o.confidence.value == "low" for o in observations)


@needs_semgrep
def test_tls_seen_by_both_code_collectors_counts_once(tmp_path):
    # source_code and semgrep both read Python TLS contexts, legacy floors and curves; together they must
    # corroborate each line, not report it twice, and agree on the role even where only one could see it.
    code = tmp_path / "code"
    code.mkdir()
    (code / "srv.py").write_text(
        "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\nctx.minimum_version = ssl.TLSVersion.TLSv1\n"
        "ctx.load_cert_chain(cert, key)\nconn = ctx.wrap_socket(sock, server_side=True)\n"
        'ctx.set_ecdh_curve("secp384r1")\n')
    (code / "auth.py").write_text("import ssl\nauth = ssl.create_default_context(\n"
                                  "    purpose=ssl.Purpose.CLIENT_AUTH)\n")
    assets, _, _ = run(tmp_path, [system(targets=[
        {"collector": "source_code", "target": str(code)},
        {"collector": "semgrep", "target": str(code), "options": {"semgrep": BINARY}},
    ])], scope_paths=(code,))
    server, auth = assets[(PINNED, "key_exchange")], assets[(CTX, "key_exchange")]
    assert (server["role"], server["locations"]) == ("server", ["srv.py:2", "srv.py:3", "srv.py:4", "srv.py:5"])
    assert (auth["role"], auth["locations"]) == ("server", ["auth.py:2"])  # only Semgrep sees the purpose
    legacy, curve = assets[("Legacy TLS", "unknown")], assets[("ECDH", "key_exchange")]
    assert (legacy["locations"], legacy["kind"], curve["locations"], curve["key_bits"]) == (
        ["srv.py:3"], "defect", ["srv.py:6"], 384)
    for a in (server, auth, legacy, curve):
        assert a["discovery_methods"] == ["semgrep", "source_code"]
        assert a["observation_count"] == len(a["occurrences"]) == len(a["locations"])
    assert len(assets) == 4


def _both(tmp_path, files):
    code = tmp_path / "code"
    code.mkdir()
    for name, text in files.items():
        (code / name).write_text(text)
    assets, _, _ = run(tmp_path, [system(targets=[
        {"collector": "source_code", "target": str(code)},
        {"collector": "semgrep", "target": str(code), "options": {"semgrep": BINARY}},
    ])], scope_paths=(code,))
    return assets


@needs_semgrep
def test_where_the_code_collectors_disagree_on_a_role_the_server_is_kept(tmp_path):
    """Semgrep resolves an aliased Purpose and sees a server; the line reader takes it for a client.
    One place is one TLS item, and a server must not be reported as a client that needs no scan."""
    assets = _both(tmp_path, {"srv.py": "import ssl\nfrom ssl import Purpose as P\n"
                                        "ctx = ssl.create_default_context(P.CLIENT_AUTH)\n"})
    tls = [a for a in assets.values() if a["protocol"] == "TLS"]
    assert [(a["role"], a["locations"]) for a in tls] == [("server", ["srv.py:3"])]
    assert tls[0]["discovery_methods"] == ["semgrep", "source_code"]


@needs_semgrep
def test_groups_set_on_a_marked_line_do_not_make_the_file_set_its_groups(tmp_path):
    """A marker says the line only describes cryptography; Semgrep's match there must not pin the file."""
    assets = _both(tmp_path, {"srv.py": "import ssl\nserver = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
                                        "server.set_ecdh_curve(CURVE)  # qsentinel: describes-crypto example\n"})
    tls = [a for a in assets.values() if a["protocol"] == "TLS"]
    assert [(a["algorithm"], a["locations"]) for a in tls] == [("TLS key exchange", ["srv.py:2"])]


@needs_semgrep
def test_a_legacy_setting_split_over_lines_is_one_place(tmp_path):
    """Both code collectors put a setting on its value's line, so they corroborate it, not double it."""
    assets = _both(tmp_path, {"a.py": "import ssl\nctx = ssl.SSLContext(\n    ssl.PROTOCOL_TLSv1_1,\n)\n"
                                      "s = ssl.wrap_socket(sock,\n                    ssl_version=ssl.PROTOCOL_TLSv1)\n"})
    legacy = assets[("Legacy TLS", "unknown")]
    assert legacy["locations"] == ["a.py:3", "a.py:6"]
    assert legacy["discovery_methods"] == ["semgrep", "source_code"]



SERVER_PY = "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"


@needs_semgrep
@pytest.mark.parametrize("before,after,expected", [
    ('os.environ["OPENSSL_CONF"] = "/etc/ssl/pq.cnf"\n', "", (PINNED, "low")),
    ("os.environ.setdefault('OPENSSL_CONF', CONF)\n", "", (PINNED, "low")),
    ('os.putenv("OPENSSL_CONF", CONF)\n', "", (PINNED, "low")),
    ('os.environ["OPENSSL_CONF"] = ""\n', "", (CTX, "medium")),  # applies no configuration
    ("", 'os.environ["OPENSSL_CONF"] = "/etc/ssl/pq.cnf"\n', (CTX, "medium")),  # too late: OpenSSL has read it
    # ignored for later contexts too, once OpenSSL has read it
    ("", 'os.environ["OPENSSL_CONF"] = "/etc/ssl/pq.cnf"\nctx.load_cert_chain(cert, key)\n', (CTX, "medium")),
    ('del os.environ["OPENSSL_CONF"]\n', "", (CTX, "medium")),
    ('conf = os.environ["OPENSSL_CONF"]\n', "", (CTX, "medium")),
    ('print(os.environ["OPENSSL_CONF"])\n', "", (CTX, "medium")),
    ('subprocess.run(cmd, env={**os.environ, "OPENSSL_CONF": "/etc/ssl/pq.cnf"})\n', "", (CTX, "medium")),
])
def test_only_pointing_openssl_at_a_configuration_before_the_first_context_may_set_its_groups(
        tmp_path, before, after, expected):
    """OpenSSL reads OPENSSL_CONF when the first context is made, and "" applies nothing. Both code
    collectors must agree, or one line becomes two items; the file it names is not read, so low."""
    assets = _both(tmp_path, {"app.py": "import os, ssl, subprocess\n" + before + SERVER_PY + after})
    tls = [a for a in assets.values() if a["protocol"] == "TLS"]
    assert [(a["algorithm"], a["confidence"]) for a in tls] == [expected]
    assert tls[0]["discovery_methods"] == ["semgrep", "source_code"]


@needs_semgrep
def test_a_client_with_a_certificate_is_not_a_server(tmp_path):
    """A certfile variable in client code is a client certificate (mutual TLS): gunicorn's setting is
    read only from a gunicorn configuration file."""
    _both(tmp_path, {"app.py": "import ssl\ncertfile = \"/etc/client/client.pem\"\n"
                               "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\nctx.load_cert_chain(certfile)\n"
                               "conn = ctx.wrap_socket(sock, server_hostname=\"api\")\n"})
    found = json.loads((tmp_path / "out" / "inventory.json").read_text())
    roles = {a["role"] for a in found if a["protocol"] == "TLS"}
    assert "server" not in roles and "client" in roles


# --- Issue #10: the languages and libraries Semgrep had no rules for ---

MORE_LANGUAGES = {
    "Keys.cs": "using System.Security.Cryptography;\nclass K {\n  const int Bits = 3072;\n  void M() {\n"
               "    var a = RSA.Create(Bits);\n    var b = ECDsa.Create(ECCurve.NamedCurves.nistP384);\n"
               "    var c = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);\n    var d = SHA1.Create();\n"
               "    var e = new AesGcm(new byte[32]);\n    var f = TripleDES.Create();\n    // RSA.Create(1024);\n  }\n}\n",
    "keys.php": "<?php\n$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);\n"
                "$h = hash('sha1', $data);\n$m = md5_file($path);\n$x = hash_hmac('sha256', $data, $key);\n"
                "$c = openssl_encrypt($data, 'aes-128-cbc', $key);\n$kp = sodium_crypto_box_keypair();\n"
                "$s = sodium_crypto_sign_detached($msg, $sk);\n$b = sodium_crypto_secretbox($msg, $nonce, $key);\n",
    "main.rs": "use ring::{agreement, signature};\nconst BITS: usize = 2048;\nfn main() {\n"
               "    let k = rsa::RsaPrivateKey::new(&mut rng, BITS);\n"
               "    let a = &signature::ECDSA_P384_SHA384_ASN1_SIGNING;\n    let b = &agreement::ECDH_P256;\n"
               "    let c = &agreement::X25519;\n    let d = sha1::Sha1::new();\n    let e = Aes256Gcm::new(&key);\n"
               "    let f = p256::ecdsa::SigningKey::random(&mut rng);\n"
               "    let g = ed25519_dalek::SigningKey::generate(&mut rng);\n}\n",
    "box.c": "#include <sodium.h>\nint main(void) {\n  crypto_box_keypair(pk, sk);\n  crypto_sign_keypair(pk2, sk2);\n"
             "  crypto_aead_aes256gcm_encrypt(c, &n, m, mlen, 0, 0, 0, nonce, key);\n  return 0;\n}\n",
    "nacl_use.py": "import nacl.public, nacl.signing\nk = nacl.public.PrivateKey.generate()\n"
                   "s = nacl.signing.SigningKey.generate()\n",
    "w.js": "const sodium = require('libsodium-wrappers');\nconst kp = sodium.crypto_box_keypair();\n",
}


@needs_semgrep
def test_csharp_php_rust_and_libsodium_calls_are_read_with_their_sizes(tmp_path):
    """Before these rules a C#, PHP or Rust repository scanned by Semgrep alone came back empty, which reads as
    no cryptography. Sizes come through constants (Bits, BITS) and curve names, as for the other languages."""
    found, _, limitations = _scan(tmp_path, MORE_LANGUAGES)
    expected = {
        ("Keys.cs:5", "RSA", "unknown", 3072), ("Keys.cs:6", "ECDSA", "signature", 384),
        ("Keys.cs:7", "ECDH", "key_exchange", 256), ("Keys.cs:8", "SHA1", "hash", None),
        ("Keys.cs:9", "AES-GCM", "encryption", None), ("Keys.cs:10", "TripleDES", "encryption", None),
        ("keys.php:2", "RSA", "unknown", None), ("keys.php:3", "sha1", "hash", None), ("keys.php:4", "md5", "hash", None),
        ("keys.php:5", "HMAC-sha256", "hash", None), ("keys.php:6", "aes-128", "encryption", None),
        ("keys.php:7", "X25519", "key_exchange", None), ("keys.php:8", "Ed25519", "signature", None),
        ("keys.php:9", "ChaCha20", "encryption", None),
        ("main.rs:4", "RSA", "unknown", 2048), ("main.rs:5", "ECDSA", "signature", 384),
        ("main.rs:6", "ECDH", "key_exchange", 256), ("main.rs:7", "X25519", "key_exchange", None),
        ("main.rs:8", "Sha1", "hash", None), ("main.rs:9", "AES-256-GCM", "encryption", None),
        ("main.rs:10", "ECDSA", "signature", 256), ("main.rs:11", "Ed25519", "signature", None),
        ("box.c:3", "X25519", "key_exchange", None), ("box.c:4", "Ed25519", "signature", None),
        ("box.c:5", "AES-256", "encryption", None),
        ("nacl_use.py:2", "X25519", "key_exchange", None), ("nacl_use.py:3", "Ed25519", "signature", None),
        ("w.js:2", "X25519", "key_exchange", None),
    }
    assert found == expected  # nothing else: the commented-out RSA.Create(1024) is not a call
    assert any("scanned 6 file(s)" in lim for lim in limitations)
    assert not any(lim.startswith("NOT SCANNED") for lim in limitations)


@needs_semgrep
def test_a_semgrep_run_counts_as_examining_application_code(tmp_path):
    """Run alone, Semgrep must not leave the application code area reported as never examined, nor as fully
    examined: configuration, certificates and keys are left to source_code. Beside source_code it is full."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / "a.py").write_text("import hashlib\nhashlib.md5(b'x')\n", encoding="utf-8")
    _, _, out = run(tmp_path, [system(targets=[{"collector": "semgrep", "target": str(root),
                                                "options": {"semgrep": BINARY}}])], scope_paths=[root])
    areas = {a["id"]: a for a in json.loads((out / "run.json").read_text(encoding="utf-8"))["areas"]}
    assert areas["application_code"]["status"] == "covered"
    assert "Partly: semgrep parses code calls only" in areas["application_code"]["detail"]
    _, _, out = run(tmp_path / "both", [system(targets=[{"collector": "semgrep", "target": str(root),
                                                         "options": {"semgrep": BINARY}},
                                                        {"collector": "source_code", "target": str(root)}])],
                    scope_paths=[root])
    areas = {a["id"]: a for a in json.loads((out / "run.json").read_text(encoding="utf-8"))["areas"]}
    assert "Partly" not in areas["application_code"]["detail"]



@needs_semgrep
@pytest.mark.parametrize("suffix", [".cs", ".php", ".rs", ".c"])
def test_a_skipped_file_in_a_new_language_is_reported_not_scanned(tmp_path, suffix):
    """Coverage must know these languages too, or a file Semgrep skipped would pass for scanned and clean."""
    _, _, limitations = _scan(tmp_path, {f"big{suffix}": "//" + "x" * MAX_BYTES + "\n"})
    assert any(lim.startswith("NOT SCANNED: 1 file(s)") for lim in limitations)



@needs_semgrep
def test_dotnet_keys_made_with_platform_defaults_or_cng_classes_are_found(tmp_path):
    """ECDsa.Create() and new RSACng(2048) are the common .NET forms; missing them leaves a C# service's keys out of
    the inventory. A size the code does not state is unknown: the default differs by platform."""
    code = ("using System.Security.Cryptography;\nclass B {\n  void M() {\n    var a = ECDsa.Create();\n"
            "    var b = ECDiffieHellman.Create();\n    var c = new RSACng(2048);\n    var d = new ECDsaCng(256);\n"
            "    var e = new DSACryptoServiceProvider();\n    var f = new ECDiffieHellmanCng();\n    var g = RSA.Create();\n"
            "    var h = new ECDiffieHellmanCng(ECCurve.NamedCurves.nistP384);\n  }\n}\n")
    found, _, _ = _scan(tmp_path, {"B.cs": code})
    assert found == {
        ("B.cs:4", "ECDSA", "signature", None), ("B.cs:5", "ECDH", "key_exchange", None),
        ("B.cs:6", "RSA", "unknown", 2048), ("B.cs:7", "ECDSA", "signature", 256),
        ("B.cs:8", "DSA", "signature", None), ("B.cs:9", "ECDH", "key_exchange", None),
        ("B.cs:10", "RSA", "unknown", None), ("B.cs:11", "ECDH", "key_exchange", 384),
    }


JAVA_TLS = ("import javax.net.ssl.SSLContext;\nclass Tls {\n  SSLContext m() throws Exception {\n"
            '    return SSLContext.getInstance("TLSv1.3");\n  }\n}\n')


@needs_semgrep
@pytest.mark.parametrize(("name", "text", "stack"), [
    ("Tls.java", JAVA_TLS, "java"),
    ("srv.py", "import ssl\nctx = ssl.SSLContext(ssl.PROTOCOL_TLS)\n", "python"),
])
def test_tls_set_up_in_code_is_told_to_check_the_tls_stack_that_runs_it(tmp_path, name, text, stack):
    """#115: a JVM application's TLS key exchange is decided by the JDK's JSSE provider, so a Java SSLContext is
    told which JDK offers the hybrid group, which overrides to remove and the Bouncy Castle JSSE option, and is
    never told to check its OpenSSL version. Python's ssl does use OpenSSL and keeps that advice."""
    code = tmp_path / "code"
    code.mkdir()
    (code / name).write_text(text)
    assets, _, out = run(tmp_path, [system(targets=[
        {"collector": "semgrep", "target": str(code), "options": {"semgrep": BINARY}}])], scope_paths=(code,))
    ctx = assets[(CTX, "key_exchange")]
    report = (out / "report.md").read_text()
    row = next(line for line in report.split("## TLS set up in code")[1].splitlines() if ctx["id"][:12] in line)
    recipe = report.split("Move key exchange to hybrid ML-KEM")[1].split("\n### ")[0]
    if stack == "java":
        for says in ("JDK's TLS provider (JSSE)", "JDK 27", "Oracle JDK 25.0.5", "jdk.tls.namedGroups",
                     "SSLParameters.setNamedGroups", "BCJSSE"):
            assert says in ctx["recommendation"] and says in row
        assert "OpenSSL" not in ctx["recommendation"] and "OpenSSL" not in row
        assert recipe.startswith(" (Java)") and "Bouncy Castle 1.87" in recipe and "- Python:" not in recipe
    else:
        assert "OpenSSL 3.5 and later offer X25519MLKEM768 first" in ctx["recommendation"]
        assert "JSSE" not in ctx["recommendation"] and "JSSE" not in row
        assert recipe.startswith(" (Python)") and "- Java:" not in recipe
