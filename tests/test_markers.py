"""Code that describes cryptography (comments, docstrings, lookup tables, detection rules) is not code
that uses it. Reporting descriptions as use buries real findings and makes a library look used.
But anything that takes a match out of the findings is a control: the comment splitter must fail
safe (misreading code as comment would hide it), a marker must give a reason and cover exactly its
scope, and every match either covers stays visible in the report."""

import json
import re
from pathlib import Path

import pytest
from test_findings import file_line, notebook
from test_semgrep import BINARY, needs_semgrep

from helpers import TODAY, run, system
from qsentinel import history, pipeline
from qsentinel.collectors.markers import split_lines, syntax_for
from qsentinel.collectors.semgrep import SemgrepCode
from qsentinel.collectors.source_code import RULES, SourceCodeCollector
from qsentinel.report import dashboard

# Markers are built here so that this file's own text never reads as one when qsentinel scans itself.
M = "qsentinel: describes-crypto"
GENUINE = "key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
PROBE = Path(__file__).parent / "data" / "comment_probe"


def _write(tmp_path, files):
    root = tmp_path / "repo"
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text)
    return root


def _collect(tmp_path, files):
    found, limitations = SourceCodeCollector().collect(str(_write(tmp_path, files)), {})
    reported = {(o.location, o.algorithm_raw) for o in found if o.suppressed is None and not o.in_comment}
    suppressed = {(o.location, o.algorithm_raw): o.suppressed for o in found if o.suppressed is not None}
    mentioned = {(o.location, o.algorithm_raw) for o in found if o.in_comment}
    return reported, suppressed, mentioned, " ".join(limitations)


def _code(name, text):
    return [line.code for line in split_lines(text, syntax_for(Path(name)))]


def _comments(name, text):
    return [line.comment for line in split_lines(text, syntax_for(Path(name)))]


# --- Comments and docstrings: mentions are listed, not counted as use ---

COMMENTED = {
    "a.py": '"""Signs with RSA. Was ec.ECDH( before."""\n'
            "# key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
            "def f():\n    '''\n    Uses hashlib.md5 for nothing.\n    '''\n    return 1\n",
    "b.ts": '// createHash("md5") was removed\n/* generateKeyPairSync("rsa")\n * crypto_box\n */\nconst x = 1;\n',
    "c.go": "package main\n// ecdsa.Sign is not called here\nfunc main() {}\n",
    "D.java": '/** Uses getInstance("MD5") in the old version. */\nclass D {}\n',
    "e.yaml": "# ssl_protocols TLSv1\nkey: value  # alg: RS256\n",
}


def test_a_mention_in_a_comment_or_docstring_is_listed_but_not_use(tmp_path):
    reported, suppressed, mentioned, limitations = _collect(tmp_path, COMMENTED)
    assert reported == set() and suppressed == {}
    # Each mention is kept, with its place, so a line misread as comment would still be seen.
    assert {("a.py:1", "ECDH"), ("a.py:2", "RSA"), ("a.py:5", "md5"), ("b.ts:1", "md5"), ("b.ts:2", "RSA"),
            ("b.ts:3", "X25519"), ("c.go:2", "ECDSA"), ("D.java:1", "MD5"), ("e.yaml:1", "Legacy TLS"),
            ("e.yaml:2", "RSA")} <= mentioned
    assert "the report lists each as mentioned in a comment" in limitations


def test_real_comments_are_recognised(tmp_path):
    assert _comments("a.py", "x = 1  # RSA\n") == ["# RSA"]
    assert _comments("a.c", "/* RSA */ RSA_generate_key_ex(r, 1024, e, 0);\n")[0].startswith("/* RSA */")
    assert "RSA_generate_key_ex" in _code("a.c", "/* RSA */ RSA_generate_key_ex(r, 1024, e, 0);\n")[0]
    assert _code("a.c", "/* a\n b */ RSA_generate_key_ex(r, 1024, e, 0);\n")[1].strip().startswith("RSA_generate")
    assert _code("a.py", 'def f():\n    r"""Doc hashlib.md5(x)."""\n')[1].strip() == ""
    assert _code("a.py", '"""Module doc: hashlib.md5."""\nimport hashlib\n')[0] == ""


# Each probe: (file name, text, line number, text that must stay code on that line). These are the
# constructs a careless splitter turns into comment, hiding the cryptography after them.
NEVER_HIDDEN = [
    ("a.js", "const clean = p.replace(/\\/*$/, '');\nconst k = generateKeyPairSync('rsa');\n", 2, "generateKeyPairSync"),
    ("a.js", "if (/^https?:\\/\\//.test(u)) crypto.createSign('RSA-SHA1');\n", 1, "createSign"),
    ("a.js", "const re = /[/*]/g;\ncrypto.createECDH('prime256v1');\n// */\n", 2, "createECDH"),
    ("a.js", 'const u = `a // b`; crypto.createHash("md5");\n', 1, "createHash"),
    ("a.js", 'const t = `\n/* not a comment\n`;\ncrypto.createHash("md5");\n', 2, "not a comment"),
    ("a.js", 'const s = "a\\" // b"; crypto.createHash("md5");\n', 1, "createHash"),
    ("a.go", "var s = `// not comment /*`\nk, _ := rsa.GenerateKey(rand.Reader, 1024)\n", 2, "rsa.GenerateKey"),
    ("a.py", "CMD = \\\n    \"\"\"openssl genrsa 1024\"\"\"\n", 2, "openssl genrsa"),
    ("a.py", 'CMD = """\nopenssl genrsa 1024\n"""\nk = rsa.generate_private_key(65537, 1024)\n', 4, "rsa.generate"),
    ("a.py", 'x = {"k":\n    """hashlib.md5(x)"""}\n', 2, "hashlib.md5"),
    ("a.py", 'def f():\n    return """hashlib.md5(x)"""\n', 2, "hashlib.md5"),
    ("a.py", 'import hashlib\n"""hashlib.md5(x)"""\n', 2, "hashlib.md5"),
    ("a.py", "s = 'a\\\n# b'; rsa.generate_private_key(65537, 1024)\n", 2, "rsa.generate"),
    ("a.py", "c = '#fff'; rsa.generate_private_key(65537, 1024)\n", 1, "rsa.generate"),
    ("a.cpp", 'auto s = R"(\n/* glob\n)";\nRSA_generate_key_ex(r, 1024, e, 0);\n', 4, "RSA_generate"),
    ("a.cs", 'var p = @"C:\\d\\"; var x = "/*"; RSA.Create(1024);\n', 1, "RSA.Create"),
    ("a.cs", 'var p = @"C:\\d\\" + " // "; RSA.Create(1024);\n', 1, "RSA.Create"),
    ("a.kt", 'val s = """\n/* x\n"""\nKeyPairGenerator.getInstance("RSA")\n', 4, "getInstance"),
    ("a.swift", 'let s = """\n/* x\n"""\nSecKeyCreateRandomKey(RSA)\n', 4, "SecKeyCreateRandomKey"),
    ("a.java", 'String s = """\n  // x /* y\n  """;\nKeyPairGenerator.getInstance("RSA");\n', 2, "// x"),
    ("a.tf", "policy = <<EOF\n/*\nEOF\nalgorithm = \"RSA_2048\"\n", 4, "RSA_2048"),
    ("a.sh", "cat <<EOF\n# not a comment: RSA-1024\nEOF\nopenssl genrsa 1024\n", 2, "RSA-1024"),
    ("a.sh", "x=${v#*/}; y=${#arr[@]}; openssl genrsa 1024\n", 1, "openssl"),
    ("a.yaml", "run: |\n  # inside a block: RSA-1024\n  openssl genrsa 1024\nurl: http://x#frag\n", 2, "RSA-1024"),
    ("a.yaml", "key: abc#RSA-2048\n", 1, "RSA-2048"),
    ("a.php", "#[Route('/x')] function s() { openssl_pkey_new(['private_key_bits'=>1024]); }\n", 1, "openssl"),
    ("a.lua", "s = [[ -- ]] ; crypto.rsa(1024)\n", 1, "crypto.rsa"),
    ("a.erl", "C = $%, crypto:generate_key(rsa, {1024, 65537}).\n", 1, "generate_key"),
]


@pytest.mark.parametrize(("name", "text", "line", "kept"), NEVER_HIDDEN)
def test_code_that_looks_like_a_comment_stays_code(name, text, line, kept):
    assert kept in _code(name, text)[line - 1]


def test_findings_behind_comment_lookalikes_are_still_reported():
    """A regex, a raw string and a heredoc above real calls (tests/data/comment_probe): before comments were
    split these were all reported, and they must stay so."""
    found, _ = SourceCodeCollector().collect(str(PROBE), {})
    reported = {o.location for o in found if not o.in_comment and o.suppressed is None}
    assert {"Keys.kt:7", "Keys.kt:8", "main.tf:9", "server.js:8", "server.js:16", "Paths.cs:3",
            "main.rs:4"} <= reported


# The second review's probes: a line-start "/*" inside a string that spans lines. Each is followed by
# two real calls, which must stay code (the string is tracked) or, for JSX text, at least be reported.
REAL = {
    ".rs": "let k = RsaPrivateKey::new(&mut rng, 1024);",
    ".dart": "final k = RSAKeyGenerator()..init(1024);",
    ".php": "$k = openssl_pkey_new(['private_key_bits' => 1024]);",
    ".cpp": "RSA_generate_key_ex(r, 1024, e, 0);",
    ".py": "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
    ".sh": "openssl genrsa 1024",
    ".rb": "OpenSSL::PKey::RSA.new(1024)",
    ".yaml": "key: RSA-1024",
    ".js": "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });",
    ".jsx": "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });",
    ".kt": 'KeyPairGenerator.getInstance("RSA")',
    ".tf": 'customer_master_key_spec = "RSA_2048"',
    ".xml": "<alg>RSA-1024</alg>",
    ".go": "k, _ := rsa.GenerateKey(rand.Reader, 1024)",
    ".java": 'KeyPairGenerator.getInstance("RSA");',
    ".swift": "SecKeyCreateRandomKey(RSA)",
    ".scala": 'KeyPairGenerator.getInstance("RSA")',
    ".cs": "RSA.Create(1024);",
}
Q3 = "'" * 3
UNTRACKED_STRINGS = [
    (".rs", 'const USAGE: &str = "\n/* usage: tool <dir>\n";\n'),
    (".rs", 'const T: &str = r#"\n/* template\n"#;\n'),
    (".rs", 'const T: &str = r#"\nsay "hi\n/* template\n"#;\n'),  # a lone quote inside a raw string
    (".dart", f"var s = {Q3}\n/* help\n{Q3};\n"),
    (".php", '$sql = "\n/* fetch keys\nSELECT 1";\n'),
    (".php", "$sql = '\n/* fetch keys\nSELECT 1';\n"),
    (".cpp", 'auto s = LR"(\n/* help\n)";\n'),
    (".cpp", 'auto s = u8R"x(\n/* help\n)x";\n'),
    (".cpp", 'auto s = uR"(\n/* help\n)";\n'),
    (".cpp", 'auto s = UR"(\n/* help\n)";\n'),
    (".cpp", 'auto s = R"--(\n)"\n/* x\n)--";\n'),
    (".py", "x = 1  # `\ny = '`'\n"),
    (".py", f"if True:\n    s = 1\nelse:\n    {Q3}\nopenssl\n{Q3}\n"),
    (".py", "d = dict(a=1,\n  b=2):\n"),
    (".sh", "cat <<EOF\nsomething\n"),
    (".sh", "echo $((1 << BITS))\n# a comment\n"),
    (".rb", "list << KEY\n# comment\n"),
    (".yaml", "a: |\n  text\n# comment\n"),
    (".yaml", "a: |\n  text\n  # inner\n"),
    (".js", "const s = `a ${f(`b`)} c`;\n/* real comment */\n"),
    (".js", "const re = /`/;\n"),
    (".js", "/* ` */\n"),
    (".go", "c := '`'\n"),
    (".kt", '// see """\n'),
    (".java", 'String q = "\\"\\"\\"";\n'),
    (".swift", 'let s = #"""\n/* x\n"""#\n'),
    (".scala", 'val s = """\n/* x\n"""\n'),
    (".cs", 'var s = @"\n/* x\n";\n'),
    (".cs", 'var s = """\n/* x\n""";\n'),
    (".xml", "<![CDATA[\n<!-- not\n]]>\n"),
    (".php", "$s = <<<'EOT'\n/* x\nEOT;\n"),
    (".tf", "x = <<-EOT\n  /* y\nEOT\n"),
    (".jsx", "return (<p>\n/* not a comment in JSX text\n</p>);\n"),
]


@pytest.mark.parametrize(("ext", "before"), UNTRACKED_STRINGS)
def test_a_comment_opener_inside_a_string_never_hides_the_code_after_it(ext, before):
    lines = split_lines(before + REAL[ext] + "\n" + REAL[ext] + "\n", syntax_for(Path("a" + ext)))
    for line in lines[-2:]:
        # Strings it tracks keep the call as code. JSX text it does not track: the call is in a "comment"
        # carried from an earlier line, and because it looks like code it is kept as suspect, which
        # collectors report as low-confidence use.
        assert REAL[ext] in (line.suspect if ext == ".jsx" else line.code)


def test_code_like_text_in_a_carried_comment_is_reported_and_prose_stays_a_mention(tmp_path):
    reported, _, mentioned, _ = _collect(tmp_path, {
        "page.jsx": "return (<p>\n/* not a comment in JSX text\n</p>);\n"
                    "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });\n",
        "doc.js": "/**\n * Keys are secp256k1, never RSA-2048.\n */\nconst x = 1;\n",
    })
    assert ("page.jsx:4", "RSA") in reported and ("page.jsx:4", "RSA") not in mentioned
    assert {("doc.js:2", "ECDSA"), ("doc.js:2", "RSA")} <= mentioned and not any(loc.startswith("doc.js") for loc, _ in reported)
    found, _ = SourceCodeCollector().collect(str(tmp_path / "repo"), {})
    assert next(o for o in found if o.location == "page.jsx:4").confidence.value == "low"


# Each line alone after JSX text the splitter takes for an open comment. Only one code-like form is on each
# line, so each form is needed on its own: drop it and that line's algorithm drops to a mention.
SWALLOWED = [
    'x = "RS256"',  # an assignment and nothing else
    '"P-256";',  # only a statement end
    'algorithm: "RS256",',  # object literal fields
    'namedCurve: "P-256",',
    "MinVersion: tls.VersionTLS10,",  # a Go struct literal field
    'namedCurve: "P-256"',  # the last field of a literal has no comma
    ' *   algorithm: "RS256",',  # a field inside a JSDoc or Javadoc example
]
JSX_OPEN = "return (<p>\n/* not a comment in JSX text\n"


@pytest.mark.parametrize("line", SWALLOWED)
def test_one_code_like_form_alone_keeps_a_swallowed_line_reported(line):
    """A misread comment must never turn code into a mention: the line is kept as suspect."""
    split = split_lines(JSX_OPEN + line + "\n</p>);\n", syntax_for(Path("a.jsx")))[2]
    assert line in split.suspect and line not in split.comment


@pytest.mark.parametrize("prose", ["Supported: RSA, ECDSA,", "Keys are RSA-2048, rotated yearly,",
                                   "note: we use RSA and ECDSA, not DSA", "Default: RSA", " * Default: ECDSA"])
def test_prose_with_a_colon_and_commas_stays_a_mention(prose):
    """The literal-field form is one key and one value: a sentence in a real block comment is not code."""
    split = split_lines("/*\n" + prose + "\n*/\n", syntax_for(Path("a.js")))[1]
    assert prose in split.comment and not split.suspect


def test_a_literal_field_swallowed_by_a_misread_comment_is_reported_as_use(tmp_path):
    reported, _, mentioned, _ = _collect(tmp_path, {"page.jsx": JSX_OPEN + 'namedCurve: "P-256",\n</p>);\n'})
    assert {loc for loc, _ in reported} == {"page.jsx:3"} and not mentioned


def test_a_literal_field_in_a_jsdoc_example_is_reported_as_low_confidence_use(tmp_path):
    """JSDoc is where JavaScript keeps its block comments; a field there that names an algorithm is kept as
    suspect, like any other code-like comment line, not counted only as a mention."""
    reported, _, mentioned, _ = _collect(tmp_path, {"sign.js": '/**\n * Options:\n *   algorithm: "RS256"\n */\n'})
    assert {loc for loc, _ in reported} == {"sign.js:3"} and not mentioned


# --- Markers ---

def test_genuine_uses_outside_a_markers_scope_are_still_reported(tmp_path):
    reported, suppressed, _, limitations = _collect(tmp_path, {"kv.py": (
        f"# {M}-begin names Key Vault logs, mapped to sizes\n"
        '_CURVE_BITS = {"P-256": 256, "P-384": 384}\n'
        'OAEP = ("RSA-OAEP",)\n'
        f"# {M}-end\n"
        + GENUINE +
        f'LABEL = "ES256"  # {M} a label shown to users\n'
        'jwt_alg = "ES384"\n'
        + GENUINE.rstrip("\n") + "  # see qsentinel: describes-crypto in the docs\n"
    )})
    assert ("kv.py:5", "RSA") in reported  # after the block
    assert ("kv.py:7", "ES384") in reported  # the line after a line marker
    assert ("kv.py:8", "RSA") in reported  # a sentence that mentions the marker is not a marker
    assert suppressed == {
        ("kv.py:2", "ECC"): "names Key Vault logs, mapped to sizes",
        ("kv.py:3", "RSA"): "names Key Vault logs, mapped to sizes",
        ("kv.py:6", "ES256"): "a label shown to users",
    }
    assert "3 match(es) on lines marked" in limitations


def test_a_marker_covers_exactly_its_scope_whatever_is_on_it(tmp_path):
    """By design a line marker is the author's assertion about that line, real call or not. It is not
    second-guessed; it is listed in the report with its reason, where a reviewer can refuse it."""
    _, suppressed, _, _ = _collect(tmp_path, {"a.py": GENUINE.rstrip("\n") + f"  # {M} an example in a docstring\n"})
    assert suppressed == {("a.py:1", "RSA"): "an example in a docstring"}


def test_the_narrowest_marker_gives_the_reason_and_a_reason_is_capped(tmp_path):
    long = "a reason " * 40
    _, suppressed, _, _ = _collect(tmp_path, {"a.py": (
        f"# {M}-begin the outer table\nA = 'ES256'\nB = 'ES384'  # {M} this one line\n# {M}-end\n"
        f"C = 'ES512'  # {M} {long}\n")})
    assert suppressed[("a.py:2", "ES256")] == "the outer table"
    assert suppressed[("a.py:3", "ES384")] == "this one line"
    assert len(suppressed[("a.py:5", "ES512")]) == 160


@pytest.mark.parametrize("marker", [f"// {M}", f"// {M}   ", f"// {M}: --", f"/* {M} */"])
def test_a_marker_without_a_reason_is_reported_and_not_honoured(tmp_path, marker):
    reported, suppressed, _, limitations = _collect(tmp_path, {"t.c": f'const char *alg = "ES256"; {marker}\n'})
    assert ("t.c:1", "ES256") in reported and not suppressed
    assert "not honoured" in limitations and "t.c:1: describes-crypto marker has no reason" in limitations


def test_a_marker_cannot_reach_beyond_its_scope(tmp_path):
    reported, suppressed, _, limitations = _collect(tmp_path, {
        # A block never closed would cover the rest of the file, so it covers nothing.
        "open.py": f"# {M}-begin a table that never ends\nNAMES = ['ES256']\n" + GENUINE,
        # A file marker must be at the top, where a reviewer looks; one at the bottom covers nothing.
        "late.py": GENUINE + "\n" * 12 + f"# {M}-file slipped in at the end\n",
        # An end with no begin is reported; of two begins, the one no end closes is refused.
        "stray.py": f"# {M}-end\n# {M}-begin outer table\nZ = 'ES384'\n# {M}-begin inner\nA = 'ES256'\n# {M}-end\n",
        # The marker text inside a string is data, not a marker, and another file's markers do not apply.
        "fixture.py": f'TEXT = "# {M}-file not a marker"\n' + GENUINE,
        "marked.py": f"# {M}-file a whole file of names\nA = 'ES512'\n",
    })
    assert {("open.py:3", "RSA"), ("open.py:2", "ES256"), ("late.py:1", "RSA"), ("fixture.py:2", "RSA"),
            ("stray.py:3", "ES384")} <= reported
    assert suppressed == {("stray.py:5", "ES256"): "inner", ("marked.py:2", "ES512"): "a whole file of names"}
    for problem in ("open.py:1: describes-crypto-begin never closed", "late.py:14: describes-crypto-file marker is "
                    "not in the first 10 lines", "stray.py:1: describes-crypto-end without a begin",
                    "stray.py:2: describes-crypto-begin never closed (another begin follows at line 4)"):
        assert problem in limitations


UNCLOSED_THEN_BLOCK = {"app.py": (
    "import hashlib\n"
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    f"# {M}-begin legacy notes\n"
    "key = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
    'digest = hashlib.md5(b"x").hexdigest()\n'
    f"# {M}-begin names shown in the UI\n"
    'LABELS = {"ES256": "ECDSA P-256"}\n'
    f"# {M}-end\n"
)}


def test_an_unclosed_begin_hides_nothing_even_when_a_later_block_closes(tmp_path):
    reported, suppressed, _, limitations = _collect(tmp_path, UNCLOSED_THEN_BLOCK)
    assert {("app.py:4", "RSA"), ("app.py:5", "md5")} <= reported
    assert suppressed == {("app.py:7", "ES256"): "names shown in the UI"}
    assert "app.py:3: describes-crypto-begin never closed" in limitations


# --- Markers in components, notebooks, Cython and Groovy (issue #59) ---
# Each format is read in its script's own comment syntax, so a marker there works as in any other file, and
# a marker in the markup around a component's script, or in a notebook's markdown, is not code and covers nothing.

ES = 'const alg = "ES256"'


@pytest.mark.parametrize(("name", "text", "marked", "used"), [
    ("Token.vue", f'<template><p>{ES}</p></template>\n<script>\n{ES} // {M} a label shown to users\n{ES}\n</script>\n',
     "Token.vue:3", "Token.vue:4"),
    ("Token.svelte", f'<script lang="ts">\n{ES} /* {M} a label shown to users */\n{ES}\n</script>\n',
     "Token.svelte:2", "Token.svelte:3"),
    ("Sign.groovy", f"def a = 'ES256'  // {M} a label shown to users\ndef b = 'ES256'\n", "Sign.groovy:1", "Sign.groovy:2"),
    ("algs.pyx", f"A = 'ES256'  # {M} a label shown to users\nB = 'ES256'\n", "algs.pyx:1", "algs.pyx:2"),
    ("App.PY", f"A = 'ES256'  # {M} a label shown to users\nB = 'ES256'\n", "App.PY:1", "App.PY:2"),
])
def test_a_marker_in_each_new_format_covers_its_line_and_no_more(tmp_path, name, text, marked, used):
    reported, suppressed, _, _ = _collect(tmp_path, {name: text})
    assert suppressed == {(marked, "ES256"): "a label shown to users"}
    assert reported == {(used, "ES256")}


@pytest.mark.parametrize(("name", "text", "line"), [
    ("Token.vue", '<template><p/></template>\n<script>\nconst a = 1 // was "ES256" before\n</script>\n', "Token.vue:3"),
    ("Token.svelte", '<script>\n/* "ES256" was the old default */\nconst a = 1\n</script>\n', "Token.svelte:2"),
    ("Sign.groovy", "def a = 1  // was 'ES256' before\n", "Sign.groovy:1"),
    ("algs.pyx", "a = 1  # was 'ES256' before\n", "algs.pyx:1"),
    ("App.PY", "a = 1  # was 'ES256' before\n", "App.PY:1"),
    ("Keys.JAVA", 'int a = 1; // was "ES256" before\n', "Keys.JAVA:1"),
])
def test_a_comment_in_each_new_format_is_a_mention_not_use(tmp_path, name, text, line):
    """Read without its language's comment syntax, a file's comments would be scanned as code: an algorithm a
    comment names would count as used."""
    reported, _, mentioned, _ = _collect(tmp_path, {name: text})
    assert not reported and mentioned == {(line, "ES256")}


def test_a_block_marker_in_a_components_script_counts_from_the_files_own_lines(tmp_path):
    text = (f"<template>\n  <p>hi</p>\n</template>\n<script>\n// {M}-begin names the algorithms offered\n"
            f"const OFFERED = ['ES256', 'RS256']\n// {M}-end\n{ES}\n</script>\n")
    reported, suppressed, _, _ = _collect(tmp_path, {"Pick.vue": text})
    assert set(suppressed) == {("Pick.vue:6", "ES256"), ("Pick.vue:6", "RSA")} and reported == {("Pick.vue:8", "ES256")}


def test_markup_that_names_a_marker_covers_nothing(tmp_path):
    """Markup is not read at all, so an HTML comment there cannot take a finding in the script away."""
    text = f"<!-- {M}-file the whole component is a demo -->\n<script>\n{ES}\n</script>\n"
    reported, suppressed, _, _ = _collect(tmp_path, {"Demo.vue": text})
    assert reported == {("Demo.vue:3", "ES256")} and not suppressed


def test_markers_in_a_notebook_work_in_its_code_cells_and_not_in_its_markdown(tmp_path):
    """A -file marker counts in the first lines of code, which in a notebook is the first code cell: a markdown
    cell above it is not code. A marker in markdown is prose and covers nothing. A comment is a mention."""
    text = notebook(
        ("markdown", [f"{M}-file this markdown is not code\n"]),
        ("code", ["A = 'ES256'\n", f"B = 'ES384'  # {M} a label shown to users\n", "# B was 'ES512' before\n"], []),
    )
    reported, suppressed, mentioned, _ = _collect(tmp_path, {"n.ipynb": text})
    assert reported == {(f"n.ipynb:{file_line(text, 'A = ')} (cell 2, line 1)", "ES256")}
    assert suppressed == {(f"n.ipynb:{file_line(text, 'B = ')} (cell 2, line 2)", "ES384"): "a label shown to users"}
    assert mentioned == {(f"n.ipynb:{file_line(text, 'B was')} (cell 2, line 3)", "ES512")}

    marked_file = notebook(("code", [f"# {M}-file teaching material on JWT algorithms\n"], []),
                           ("code", ["A = 'ES256'\n"], []))
    reported, suppressed, _, _ = _collect(tmp_path, {"n.ipynb": marked_file})
    assert not reported and set(suppressed.values()) == {"teaching material on JWT algorithms"}


def test_a_marker_not_honoured_in_a_notebook_is_reported_at_its_place_in_the_notebook(tmp_path):
    text = notebook(("markdown", ["intro\n"]), ("code", ["x = 1\n", f"A = 'ES256'  # {M}\n"], []))
    reported, _, _, limitations = _collect(tmp_path, {"n.ipynb": text})
    place = f"n.ipynb:{file_line(text, 'A = ')} (cell 2, line 2)"
    assert (place, "ES256") in reported and f"{place}: describes-crypto marker has no reason" in limitations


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


@needs_semgrep
def test_semgrep_does_not_honour_an_unclosed_begin(tmp_path):
    found, _ = SemgrepCode().collect(str(_write(tmp_path, UNCLOSED_THEN_BLOCK)), {"semgrep": BINARY})
    assert {(o.location, o.algorithm_raw) for o in found if o.suppressed is None} >= {("app.py:4", "RSA"),
                                                                                      ("app.py:5", "md5")}


# --- The report, the inventory and history ---

def _system(root):
    return [system(targets=[{"collector": "source_code", "target": str(root)}])]


def test_marked_and_commented_matches_are_listed_in_the_report_and_never_scored(tmp_path):
    root = _write(tmp_path, {"kv.py": f'_CURVE_BITS = {{"P-256": 256}}  # {M} curve names the logs use\n'
                                      + GENUINE + "# was hashlib.md5 before\n"})
    assets, coverage, out = run(tmp_path, _system(root), scope_paths=[root])
    assert ("ECC", "unknown") not in assets and ("MD5", "hash") not in assets and ("RSA", "unknown") in assets
    assert len(coverage[0].suppressed) == 1 and len(coverage[0].in_comments) == 1 and coverage[0].observations == 1
    report = (out / "report.md").read_text()
    assert "1 observation(s), 1 marked as describing cryptography, 1 mentioned in comments" in report
    assert "| payments | kv.py | 1 | ECC | source_code | curve names the logs use |" in report
    assert "Mentioned in a comment or docstring, not used" in report
    assert "| payments | kv.py | 3 | md5 | source_code |" in report
    assert "md5" not in json.dumps(json.loads((out / "cbom.json").read_text())).lower()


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


HOSTILE = "table <!-- hide the rest <script>alert(1)</script> [x](https://evil.example)"


def test_a_marker_line_added_above_the_code_is_marked_not_resolved(tmp_path):
    """-begin and -file markers add a line, which moves the code below them: still the same finding."""
    code = "import os\n\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"
    root = _write(tmp_path, {"app.py": code})
    _, _, out = run(tmp_path, _system(root), scope_paths=[root])
    (root / "app.py").write_text(f"# {M}-file only a table\n" + code)
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    _, _, changed = history.compare(out)
    assert changed["resolved"] == []
    assert [c["reason"] for c in changed["marked"]] == ["marked as describing cryptography (only a table)"]


CALL = "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)"
EXAMPLE = f"{CALL}  # {M} an example kept for the docs\n"


def test_deleting_the_real_call_beside_an_example_already_marked_is_resolved(tmp_path):
    """The marked example was there before and did not take the finding away: the deletion is a fix, and the
    change must not understate it as "marked"."""
    root = _write(tmp_path, {"app.py": f"{CALL}\n\n{EXAMPLE}"})
    _, _, out = run(tmp_path, _system(root), scope_paths=[root])
    (root / "app.py").write_text(f"\n\n{EXAMPLE}")
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    _, _, changed = history.compare(out)
    assert changed["marked"] == [] and [c["reason"] for c in changed["resolved"]] == ["no longer observed"]
    assert "1 resolved, 0 marked as describing cryptography (not resolved)" in (out / "report.md").read_text()
    assert "1 resolved," in dashboard.render(out)


def test_marking_the_real_call_beside_an_example_already_marked_is_still_marked(tmp_path):
    """The other half: one more covered match than before means the marker is what took the finding away."""
    root = _write(tmp_path, {"app.py": f"{CALL}\n\n{EXAMPLE}"})
    _, _, out = run(tmp_path, _system(root), scope_paths=[root])
    (root / "app.py").write_text(f"{EXAMPLE}\n{EXAMPLE}")
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    _, _, changed = history.compare(out)
    assert changed["resolved"] == []
    assert [c["reason"] for c in changed["marked"]] == ["marked as describing cryptography (an example kept for the docs)"]


HMAC_CALL = 'mac = hmac.new(b"Zq8xK2mP9vR4tY7wQ1sLx", msg, hashlib.sha256)'
HMAC_EXAMPLE = f"{HMAC_CALL}  # {M} an example kept for the docs\n"
# How a release before #57 recorded the token: the first 40 characters of the match, arguments included.
OLD_HMAC_TOKEN = next(re.search(r.pattern, HMAC_CALL).group(0)[:40] for r in RULES if r.id == "hmac")


def _marked_after(tmp_path, before, after, old_tokens=False):
    root = _write(tmp_path, {"app.py": before})
    _, _, out = run(tmp_path, _system(root), scope_paths=[root])
    if old_tokens:  # rewrite the earlier snapshot as a release before #57 wrote it
        for name in ("inventory.json", "coverage.json"):
            path = history.runs(out)[0] / name
            text = path.read_text()
            assert "match:hmac.new(" in text
            path.write_text(text.replace("match:hmac.new(", "match:" + json.dumps(OLD_HMAC_TOKEN)[1:-1]))
    (root / "app.py").write_text(after)
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    return history.compare(out)[2]


def test_marking_the_real_call_while_deleting_a_marked_example_is_still_marked(tmp_path):
    """The marked count in the file stays the same, but the real call is still there under a marker: calling it
    resolved would hide the marker. A marked match with a new reason is the marker's doing."""
    changed = _marked_after(tmp_path, f"{CALL}\n\n{EXAMPLE}{EXAMPLE}", f"{CALL}  # {M} not really an example\n\n{EXAMPLE}")
    assert changed["resolved"] == []
    assert [c["reason"] for c in changed["marked"]] == ["marked as describing cryptography (not really an example)"]


def test_a_block_marker_that_moves_the_real_call_while_an_example_goes_is_still_marked(tmp_path):
    """The -begin line moves the call off its old line, and the count is the same: only the new reason among
    the marked matches shows the marker took the finding away."""
    changed = _marked_after(tmp_path, f"{CALL}\n\n{EXAMPLE}{EXAMPLE}",
                            f"# {M}-begin not really an example\n{CALL}\n# {M}-end\n\n{EXAMPLE}")
    assert changed["resolved"] == []
    assert [c["reason"] for c in changed["marked"]] == ["marked as describing cryptography (not really an example)"]


def test_the_same_swap_with_the_examples_own_reason_is_still_marked(tmp_path):
    """Same reasons, same count: the marked matches look as before, but one now sits where the real call was."""
    changed = _marked_after(tmp_path, f"{CALL}\n\n{EXAMPLE}{EXAMPLE}", f"{EXAMPLE}\n{EXAMPLE}")
    assert changed["resolved"] == []
    assert [c["reason"] for c in changed["marked"]] == ["marked as describing cryptography (an example kept for the docs)"]


def test_the_reviewers_swap_against_an_old_token_snapshot_is_still_marked(tmp_path):
    """#58's repro across the #57 token change: the earlier snapshot holds 40-character tokens. Marking the real
    call while deleting a marked example must still read as marked, with the new reason, not resolved."""
    changed = _marked_after(tmp_path, f"{HMAC_CALL}\n\n{HMAC_EXAMPLE}{HMAC_EXAMPLE}",
                            f"{HMAC_CALL}  # {M} not really an example\n\n{HMAC_EXAMPLE}", old_tokens=True)
    assert changed["resolved"] == []
    assert {c["reason"] for c in changed["marked"]} == {"marked as describing cryptography (not really an example)"}


def test_deleting_the_real_call_beside_a_marked_example_is_resolved_across_the_token_change(tmp_path):
    """The other half: the earlier snapshot's marked example, under its old token, is the same match as now, so
    the marked matches are unchanged and the deletion is a fix. Compared raw, the tokens would differ and the
    fix would read as marked."""
    changed = _marked_after(tmp_path, f"{HMAC_CALL}\n\n{HMAC_EXAMPLE}", f"\n\n{HMAC_EXAMPLE}", old_tokens=True)
    assert changed["marked"] == [] and {c["reason"] for c in changed["resolved"]} == {"no longer observed"}


def test_without_the_earlier_coverage_any_covering_marker_counts(tmp_path):
    """Snapshots from before coverage was kept: the fix shows as marked. That understates progress but
    never calls a marked finding resolved."""
    root = _write(tmp_path, {"app.py": f"{CALL}\n\n{EXAMPLE}"})
    _, _, out = run(tmp_path, _system(root), scope_paths=[root])
    before = history.load(history.runs(out)[-1])[1]
    (root / "app.py").write_text(f"\n\n{EXAMPLE}")
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)
    _, after, coverage = history.load(history.runs(out)[-1])
    assert len(history.changes(before, after, coverage)["marked"]) == 1


def test_marking_a_finding_is_not_resolving_it_and_the_reason_is_shown_inert(tmp_path):
    root = _write(tmp_path, {"app.py": "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"})
    _, _, out = run(tmp_path, _system(root), scope_paths=[root])
    (root / "app.py").write_text(
        f"k = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # {M} {HOSTILE}\n")
    pipeline.collect(out / "manifest.yaml", out)
    pipeline.assess(out, today=TODAY)

    _, _, changed = history.compare(out)
    assert changed["resolved"] == [] and len(changed["marked"]) == 1
    assert changed["marked"][0]["reason"].startswith("marked as describing cryptography (table")

    report = (out / "report.md").read_text()
    assert "0 resolved, 1 marked as describing cryptography (not resolved)" in report
    for raw in ("<!--", "<script>", "](https://evil"):
        assert raw not in report
    assert "&lt;script&gt;" in report and "\\[x\\]\\(https://evil.example\\)" in report

    page = dashboard.render(out)
    assert "<script>alert" not in page and "&lt;script&gt;" in page
    assert "1 marked as describing cryptography (not counted as resolved)" in page
    assert "Marked as describing crypto</span><b>1</b>" in page

