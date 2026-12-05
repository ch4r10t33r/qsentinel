"""Code that describes cryptography (comments, docstrings, lookup tables, detection rules) is not code
that uses it. Reporting descriptions as use buries real findings and makes a library look used.
But a marker that hides findings is a control: it must give a reason, stay inside its scope, and
leave every match it covers visible in the report."""

import json

import pytest
from test_semgrep import BINARY, needs_semgrep

from helpers import run, system
from qsentinel.collectors.semgrep import SemgrepCode
from qsentinel.collectors.source_code import SourceCodeCollector

# Markers are built here so that this file's own text never reads as one when qsentinel scans itself.
M = "qsentinel: describes-crypto"
GENUINE = "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"


def _write(tmp_path, files):
    root = tmp_path / "repo"
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text)
    return root


def _collect(tmp_path, files):
    found, limitations = SourceCodeCollector().collect(str(_write(tmp_path, files)), {})
    reported = {(o.location, o.algorithm_raw) for o in found if o.suppressed is None}
    suppressed = {(o.location, o.algorithm_raw): o.suppressed for o in found if o.suppressed is not None}
    return reported, suppressed, " ".join(limitations)


# --- Comments and docstrings ---

COMMENTED = {
    "a.py": '"""Signs with RSA. Was ec.ECDH( before."""\n'
            "# key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
            "def f():\n    '''\n    Uses hashlib.md5 for nothing.\n    '''\n    return 1\n",
    "b.ts": '// createHash("md5") was removed\n/* generateKeyPairSync("rsa")\n * crypto_box\n */\nconst x = 1;\n',
    "c.go": "package main\n// ecdsa.Sign is not called here\nfunc main() {}\n",
    "D.java": '/** Uses getInstance("MD5") in the old version. */\nclass D {}\n',
    "e.yaml": "# ssl_protocols TLSv1\nkey: value  # alg: RS256\n",
}


def test_a_mention_in_a_comment_or_docstring_is_not_use(tmp_path):
    reported, suppressed, limitations = _collect(tmp_path, COMMENTED)
    assert reported == set() and suppressed == {}
    # Not silently dropped: the collector says how many it left out, and where to look.
    assert "match(es) in comments or docstrings were not counted as use" in limitations
    assert "a.py:1" in limitations


def test_code_beside_a_comment_and_comment_markers_inside_strings_are_still_read(tmp_path):
    reported, _, _ = _collect(tmp_path, {
        "a.py": GENUINE.rstrip("\n") + "  # signing key\n"
                'h = hashlib.md5(b"#not a comment")\n'
                'X = (\n    """kept as data"""\n)\nd = hashlib.sha1(x)\n',
        "b.js": 'const u = "http://example.com"; crypto.createHash("md5");\n',
    })
    assert {("a.py:1", "RSA"), ("a.py:2", "md5"), ("a.py:6", "sha1"), ("b.js:1", "md5")} <= reported


# --- Markers ---

def test_a_genuine_use_in_the_same_file_as_a_marked_table_is_still_reported(tmp_path):
    reported, suppressed, limitations = _collect(tmp_path, {"kv.py": (
        f"# {M}-begin names Key Vault logs, mapped to sizes\n"
        '_CURVE_BITS = {"P-256": 256, "P-384": 384}\n'
        'OAEP = ("RSA-OAEP",)\n'
        f"# {M}-end\n"
        + GENUINE +
        f'LABEL = "ES256"  # {M} a label shown to users\n'
        'jwt_alg = "ES384"\n'
    )})
    assert ("kv.py:5", "RSA") in reported  # after the block
    assert ("kv.py:7", "ES384") in reported  # the line after a line marker
    assert suppressed == {
        ("kv.py:2", "ECC"): "names Key Vault logs, mapped to sizes",
        ("kv.py:3", "RSA"): "names Key Vault logs, mapped to sizes",
        ("kv.py:6", "ES256"): "a label shown to users",
    }
    assert "3 match(es) on lines marked" in limitations


@pytest.mark.parametrize("marker", [f"// {M}", f"// {M}   ", f"// {M}: --", f"/* {M} */"])
def test_a_marker_without_a_reason_is_reported_and_not_honoured(tmp_path, marker):
    reported, suppressed, limitations = _collect(tmp_path, {"t.c": f'const char *alg = "ES256"; {marker}\n'})
    assert ("t.c:1", "ES256") in reported and not suppressed
    assert "not honoured" in limitations and "t.c:1: describes-crypto marker has no reason" in limitations


def test_a_marker_cannot_reach_beyond_its_scope(tmp_path):
    reported, suppressed, limitations = _collect(tmp_path, {
        # A block never closed would cover the rest of the file, so it covers nothing.
        "open.py": f"# {M}-begin a table that never ends\nNAMES = ['ES256']\n" + GENUINE,
        # A file marker must be at the top, where a reviewer looks; one at the bottom covers nothing.
        "late.py": GENUINE + "\n" * 12 + f"# {M}-file slipped in at the end\n",
        # An end with no begin, or a begin inside a block, is reported.
        "stray.py": f"# {M}-end\n# {M}-begin outer table\n# {M}-begin inner\nA = 'ES256'\n# {M}-end\n",
        # The marker text inside a string is data, not a marker, and another file's markers do not apply.
        "fixture.py": f'TEXT = "# {M}-file not a marker"\n' + GENUINE,
        "marked.py": f"# {M}-file a whole file of names\nA = 'ES512'\n",
    })
    assert {("open.py:3", "RSA"), ("open.py:2", "ES256"), ("late.py:1", "RSA"), ("fixture.py:2", "RSA")} <= reported
    assert suppressed == {("stray.py:4", "ES256"): "outer table", ("marked.py:2", "ES512"): "a whole file of names"}
    for problem in ("open.py:1: describes-crypto-begin never closed", "late.py:14: describes-crypto-file marker is "
                    "not in the first 10 lines", "stray.py:1: describes-crypto-end without a begin",
                    "stray.py:3: describes-crypto-begin inside another block"):
        assert problem in limitations


@needs_semgrep
def test_semgrep_honours_the_same_markers(tmp_path):
    root = _write(tmp_path, {"app.py": (
        "import hashlib\n"
        f"hashlib.md5(b'')  # {M} documents the call in a rule example\n"
        "hashlib.md5(b'')\n"
        "hashlib.sha1(b'')  # " + M + "\n"
    )})
    found, limitations = SemgrepCode().collect(str(root), {"semgrep": BINARY})
    by_line = {(o.location, o.suppressed) for o in found}
    assert by_line == {("app.py:2", "documents the call in a rule example"), ("app.py:3", None), ("app.py:4", None)}
    assert "app.py:4: describes-crypto marker has no reason" in " ".join(limitations)


# --- The report and the inventory ---

def test_marked_matches_are_listed_in_the_report_and_never_scored(tmp_path):
    root = _write(tmp_path, {"kv.py": f'_CURVE_BITS = {{"P-256": 256}}  # {M} curve names the logs use\n' + GENUINE})
    assets, coverage, out = run(tmp_path, [system(targets=[{"collector": "source_code", "target": str(root)}])],
                                scope_paths=[root])
    assert ("ECC", "unknown") not in assets and ("RSA", "unknown") in assets
    assert len(coverage[0].suppressed) == 1 and coverage[0].observations == 1
    report = (out / "report.md").read_text()
    assert "1 observation(s), 1 marked as describing cryptography" in report
    assert "| payments | kv.py | 1 | ECC | source_code | curve names the logs use |" in report


def test_a_library_is_not_used_in_code_because_of_a_marked_table(tmp_path):
    """A table of names must not lift a dependency's cap: only code that calls the algorithm does."""
    def rsa_dependency(label, code):
        root = _write(tmp_path / label, {"requirements.txt": "cryptography==46.0.0\n", "names.py": code})
        targets = [{"collector": c, "target": str(root)} for c in ("dependencies", "source_code")]
        _, _, out = run(tmp_path / label, [system(targets=targets)], scope_paths=[root])
        return next(a for a in json.loads((out / "inventory.json").read_text())
                    if a["package"] and a["algorithm"] == "RSA")

    assert not rsa_dependency("marked", f"# {M}-file a table of algorithm names\nNAMES = ('RSA_2048',)\n")["used_in_code"]
    assert rsa_dependency("unmarked", "NAMES = ('RSA_2048',)\n")["used_in_code"]
