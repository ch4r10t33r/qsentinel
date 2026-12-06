"""The code analyst sees the wrappers a file calls in other files of the repository, within a budget (#16)."""

import gzip
import json

import pytest

from helpers import FakeLLM, run, system
from qsentinel import bundle
from qsentinel.collectors.code_analyst import CONTEXT_CHARS, WRAPPER_LINES, cross_file_context, sanitise


def tokens_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / "tokens.py").write_text(
        "import jwt\n\n"
        "def make_token(claims):\n"
        "    # the scheme every service uses\n"
        '    return jwt.encode(claims, PRIVATE_PEM, algorithm="RS256")\n\n'
        "def format_name(user):\n"
        "    return user.title()\n\n"
        "def unused_helper(data):\n"
        "    return jwt.decode(data)\n"
    )
    (repo / "views.py").write_text(
        "from tokens import make_token, format_name\n\n"
        "def login(user):\n"
        "    return {'name': format_name(user), 'token': make_token({'sub': user})}\n"
    )
    return repo


def test_a_wrapper_defined_in_an_imported_file_is_found_where_it_is_called(tmp_path):
    """views.py only calls make_token; the RSA signature is chosen inside it, in tokens.py. Without the
    wrapper's body the model sees a helper call and cannot say which algorithm the login path relies on."""
    prompts = []

    def analyst(system_prompt, prompt):
        if "source code" not in system_prompt:
            return ""
        prompts.append(prompt)
        if prompt.startswith("File: views.py") and 'algorithm="RS256"' in prompt:
            return json.dumps([{"line": 4, "quote": "make_token(", "algorithm": "RSA", "usage": "signature"}])
        return "[]"

    repo = tokens_repo(tmp_path)
    targets = [{"collector": "code_analyst", "target": str(repo)}]
    assets, _, _ = run(tmp_path, [system(targets=targets)], scope_paths=[repo], llm=FakeLLM(analyst))
    assert "views.py:4" in assets[("RSA", "signature")]["locations"]


def test_only_wrappers_the_file_calls_and_that_touch_cryptography_are_sent(tmp_path):
    """Context goes to the model provider and costs tokens, so a called helper with nothing cryptographic in
    it, and a cryptographic function the file never calls, stay out."""
    repo = tokens_repo(tmp_path)
    text = (repo / "views.py").read_text()
    context = cross_file_context(repo / "views.py", text, sorted(repo.iterdir()), repo)
    assert "3: def make_token(claims):" in context and '5:     return jwt.encode(claims, PRIVATE_PEM, algorithm="RS256")' in context
    assert "format_name" not in context
    assert "unused_helper" not in context


def test_wrappers_in_brace_languages_are_sent_with_their_closing_brace(tmp_path):
    """JavaScript, TypeScript and Go wrappers end at a brace, not a dedent."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "crypto.js").write_text(
        "const crypto = require('crypto');\n"
        "export function sealBox(data) {\n"
        "  const c = crypto.createCipheriv('aes-128-cbc', KEY, IV);\n"
        "  return c.update(data);\n"
        "}\n"
        "export function other() {\n  return 1;\n}\n"
    )
    text = "import { sealBox } from './crypto';\nsealBox(payload);\n"
    context = cross_file_context(repo / "app.js", text, sorted(repo.iterdir()), repo)
    assert context.splitlines()[1:] == [
        "1: const crypto = require(<withheld>);", "2: export function sealBox(data) {", "3:   const c = crypto.createCipheriv('aes-128-cbc', KEY, IV);",
        "4:   return c.update(data);", "5: }",
    ]


def test_a_long_wrapper_is_cut_and_the_whole_context_stays_within_budget(tmp_path):
    """One huge function must not crowd out every other definition, and the total stays capped."""
    repo = tmp_path / "repo"
    repo.mkdir()
    body = "".join(f"    step_{n} = hashlib.sha256(step_{n - 1}).digest()\n" for n in range(1, 200))
    (repo / "hashing.py").write_text("import hashlib\n\ndef derive(seed):\n" + body)
    text = "from hashing import derive\nkey = derive(b'x')\n"
    context = cross_file_context(repo / "app.py", text, sorted(repo.iterdir()), repo)
    assert len(context.splitlines()) == 1 + 1 + WRAPPER_LINES  # header, the def line, the capped body
    assert len(context) <= CONTEXT_CHARS


def test_secrets_inside_a_wrapper_are_withheld(tmp_path):
    """A wrapper often holds the key it signs with; that value must not leave the estate."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "signer.py").write_text(
        "import hmac\n\ndef sign_body(body):\n"
        '    secret = "s3cr3t-value"\n'
        '    token = "dGhpcy1pcy1hLWxvbmctb3BhcXVlLXRva2Vu"\n'
        "    return hmac.new(secret, body, 'sha256')\n"
    )
    text = "from signer import sign_body\nsig = sign_body(b'x')\n"
    context = cross_file_context(repo / "app.py", text, sorted(repo.iterdir()), repo)
    assert "hmac.new(secret, body, 'sha256')" in context
    assert "s3cr3t" not in context and "dGhpcy1p" not in context


SECRETS = ("wh-k3y-9f8e7d6c", "Sup3r-S3cr3t-2026", "hunter2hunter2", "tmpl-s3cret", "go-raw-s3cret", "rust-raw-s3cret",
           "multi-line-s3cret", "fstr-s3cret", "db.internal", "k3ymaterial")


def secrets_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / "crypto_util.py").write_text(
        "import hmac, hashlib, jwt\n\n"
        "def sign_webhook(body):\n"
        '    key = b"wh-k3y-9f8e7d6c"\n'
        "    return hmac.new(key, body, hashlib.sha256).hexdigest()\n\n"
        "def make_token(payload):\n"
        '    return jwt.encode(payload, "Sup3r-S3cr3t-2026", algorithm="HS256")\n\n'
        "def connect_db():\n"
        '    return psycopg.connect(host="db.internal", password="hunter2hunter2", sslmode="require")\n\n'
        "def sealed(data):\n"
        '    banner = f"fstr-s3cret {data}"; tag = "AES-k3ymaterial"; note = "r s a"\n'
        '    pem = """\n    multi-line-s3cret\n    """\n'
        '    return AESGCM(load(pem)).encrypt(data, "aes-256-gcm", curve="P-256", digest=\'SHA256\')\n'
    )
    (repo / "service.py").write_text("from crypto_util import sign_webhook, make_token, connect_db, sealed\n\n"
                                     "sign_webhook(b'x'); make_token({}); connect_db(); sealed(b'y')\n")
    (repo / "seal.js").write_text("const crypto = require('crypto');\n"
                                  "export function sealIt(d) {\n  const k = `tmpl-s3cret-${d}`;\n"
                                  "  return crypto.createCipheriv('aes-128-cbc', k, iv);\n}\n")
    (repo / "client.js").write_text("import { sealIt } from './seal';\nsealIt(x);\n")
    (repo / "keys.go").write_text("package keys\n\nfunc SignBlob(b []byte) []byte {\n"
                                  "\treturn hmacSign(`go-raw-s3cret`, b)\n}\n")
    (repo / "main.go").write_text('package main\n\nimport "example.org/keys"\n\nvar s = keys.SignBlob(nil)\n')
    (repo / "signer.rs").write_text('pub fn sign_it(b: &[u8]) -> Vec<u8> {\n    hmac_sign(r#"rust-raw-s3cret"#, b)\n}\n')
    (repo / "lib.rs").write_text("use crate::signer;\nfn go() { signer::sign_it(b\"x\"); }\n")
    return repo


def test_quoted_values_in_context_are_withheld_unless_they_name_an_algorithm(tmp_path):
    """A wrapper's body holds the key it signs with and the password it connects with, in literals of every
    kind and under any name. Only a literal that merely names an algorithm, which is what the context is for,
    goes to the model provider; the rest is withheld, and line numbers still match the file."""
    repo = secrets_repo(tmp_path)
    files = sorted(repo.iterdir())
    context = "\n".join(cross_file_context(repo / name, (repo / name).read_text(), files, repo)
                        for name in ("service.py", "client.js", "main.go", "lib.rs"))
    for secret in SECRETS:
        assert secret not in context, secret
    assert '8:     return jwt.encode(payload, <withheld>, algorithm="HS256")' in context
    assert "4:     key = <withheld>" in context
    assert "r s a" not in context  # loosely spelled names are not names: the lookup ignores spaces
    assert '18:     return AESGCM(load(pem)).encrypt(data, "aes-256-gcm", curve="P-256", digest=\'SHA256\')' in context
    assert "crypto.createCipheriv('aes-128-cbc', k, iv)" in context
    assert "hmacSign(<withheld>, b)" in context and "hmac_sign(<withheld>, b)" in context


def test_secrets_in_wrappers_reach_neither_the_provider_nor_the_log_nor_the_bundle(tmp_path):
    """End to end: what the code analyst sends, what the agent log keeps and what the bundle carries."""
    sent = []

    def analyst(system_prompt, prompt):
        sent.append(prompt)
        return "[]"

    repo = secrets_repo(tmp_path)
    targets = [{"collector": "code_analyst", "target": str(repo)}]
    _, _, out = run(tmp_path, [system(targets=targets)], scope_paths=[repo], llm=FakeLLM(analyst))
    context = [p.split("Context only", 1)[1] for p in sent if "Context only" in p]
    assert len(context) >= 4  # each caller was sent its wrapper
    packed = gzip.decompress(bundle.pack(out, tmp_path / "b.tar.gz").read_bytes())
    log = (out / "agent_log.jsonl").read_text(encoding="utf-8")
    for secret in SECRETS:
        assert not any(secret in c for c in context), secret
        assert secret not in log and secret.encode() not in packed


# Every value a review found leaking through the quoted-literal rule (#16): unquoted configuration values,
# numeric keys, XML and plist text, YAML block scalars, comments, heredocs, literals that desync a naive lexer,
# and secrets dressed up as algorithm names.
LEAKS = ("tok_9fK2xQ", "K3yForHmac99", "Hunter2Prod", "Zq7mK2pX9a", "q83vEjRWeJA", "Bl0ckS3cret", "s3cond-l1ne",
         "db.internal.example", "0x13", "0xbe", "1f2e3d4c5b", "190, 239", "65537", "hmacKey123", "CDataS3cret",
         "PlistS3cret", "C0mmentS3cret", "Sl4shS3cret", "Bl0ckC0mment", "H3redocS3cret", "Verb4timS3cret",
         "R4wS3cret", "C0ntinued", "a.E/s", "A.E/S", "r.S_a")


def leaks_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    files = {
        "app.yaml": "jwt:\n  algorithm: RS256\n  key_size: 2048\n  curve: P-256\n  enabled: true\n"
                    "  token: tok_9fK2xQ\n  hmac_key: K3yForHmac99\n  pwd: Hunter2Prod\nseed: q83vEjRWeJA=\n"
                    "db:\n  notes: |\n    Bl0ckS3cret\n    s3cond-l1ne: of the note\n  host: db.internal.example\npin: 4096\n",
        "jwt.json": '{\n  "alg": "RS256",\n  "secret_v": "Hunter2Prod"\n}\n',
        "app.properties": "jwt.alg=HS256\njwt.signing.key=Zq7mK2pX9a\n",
        "settings.xml": "<settings>\n  <alg>RS256</alg>\n  <password>Hunter2Prod!</password>\n  <key>hmacKey123</key>\n"
                        "  <blob><![CDATA[CDataS3cret]]></blob>\n</settings>\n",
        "Info.plist": "<dict>\n<key>APISecret</key>\n<string>PlistS3cret</string>\n</dict>\n",
        "main.tf": 'policy = <<EOF\nH3redocS3cret\nEOF\nalgorithm = "RSA"\n',
        "keys.py": "import hmac, hashlib\n\n"
                   "SIGNING_KEY = 0x1f2e3d4c5b6a7980ab\n"
                   "AES_KEY = bytes([19, 55, 190, 239, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12])\n"
                   "KEY_SIZE = 2048\nRSA_BITS = 4096\n"
                   'MODE = "a.E/s-2_5+6-G.c/M"\nPUNCT = "A.E/S-2_5+6"\nLOOSE = "r.S_a"\nCIPHER = "aes-128-cbc"\n\n'
                   "def sign(body):\n"
                   "    # old key was C0mmentS3cret, rotate\n"
                   "    pair = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
                   "    return hmac.new(SIGNING_KEY, body, hashlib.sha256).digest()\n",
        "Keys.java": "package acme;\n\nclass Keys {\n"
                     "    static final byte[] HMAC_KEY = {0x13, 0x37, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04};\n}\n",
        "Db.cs": 'class Db {\n    public static string Folder = @"C:\\data\\" + "Verb4timS3cret";\n}\n',
        "vault.rs": 'pub fn seal_it(d: &[u8]) -> Vec<u8> {\n    let k = (r"C:\\dir\\", "R4wS3cret");\n'
                    "    hmac_sign(k, d)\n}\n",
        "banner.js": "export function sealBanner(d) { // Sl4shS3cret\n  /* Bl0ckC0mment\n     more */\n"
                     "  return crypto.createHmac('sha256', BANNER).update(d);\n}\n"
                     'export const BANNER = "C0ntinued\\\nS3cret";\n',
        "app.py": "import keys\n\nkeys.sign(b'x')\nprint(keys.SIGNING_KEY, keys.AES_KEY, keys.KEY_SIZE, keys.RSA_BITS, keys.MODE,"
                  " keys.PUNCT, keys.LOOSE, keys.CIPHER)\n"
                  "for f in ('app.yaml', 'app.properties', 'settings.xml', 'Info.plist', 'main.tf', 'jwt.json'):\n    open(f)\n",
        "App.java": "import acme.Keys;\n\nclass App { byte[] k = Keys.HMAC_KEY; }\n",
        "Main.cs": "using Db;\n\nclass M { string s = Db.Folder; }\n",
        "main.rs": "use vault::seal_it;\nfn go() { seal_it(b\"x\"); }\n",
        "client.js": "import { BANNER, sealBanner } from './banner';\nsealBanner(BANNER);\n",
    }
    for name, text in files.items():
        (repo / name).write_text(text, encoding="utf-8")
    return repo


def leaks_context(tmp_path):
    repo = leaks_repo(tmp_path)
    files = sorted(repo.iterdir())
    return {name: cross_file_context(repo / name, (repo / name).read_text(encoding="utf-8"), files, repo)
            for name in ("app.py", "App.java", "Main.cs", "main.rs", "client.js")}


def test_everything_that_could_be_a_secret_is_withheld_from_context(tmp_path):
    """The default is inverted: a value reaches the model provider only if it names an algorithm or is a key size,
    so a secret is withheld whatever its key is called, however it is written and wherever in the file it is."""
    context = leaks_context(tmp_path)
    for name, sent in context.items():
        assert sent, name  # each file was given its context: withholding is not achieved by sending nothing
        for secret in LEAKS:
            assert secret not in sent, (name, secret)


def test_context_keeps_algorithm_names_and_key_sizes(tmp_path):
    """What the context is for still gets through: algorithm identifiers, curve names and named key sizes."""
    context = leaks_context(tmp_path)
    py = context["app.py"].splitlines()
    for line in ["2:   algorithm: RS256", "3:   key_size: 2048", "4:   curve: P-256", "5:   enabled: true",
                 "6:   token: <withheld>", "8:   pwd: <withheld>", "9: seed: <withheld>", "11:   notes: |",
                 "12:     <withheld>", "13:     <withheld>", "14:   host: <withheld>", "15: pin: <withheld>",
                 "1: jwt.alg=HS256", '2:   "alg": "RS256",', "2: jwt.signing.key=<withheld>",
                 "2:   <alg>RS256</alg>", "3:   <password><withheld></password>", "5:   <blob><withheld></blob>",
                 "3: <string><withheld></string>", '4: algorithm = "RSA"',
                 "3: SIGNING_KEY = <withheld>", "4: AES_KEY = bytes([<withheld>])", "5: KEY_SIZE = 2048",
                 "6: RSA_BITS = 4096", "7: MODE = <withheld>", "8: PUNCT = <withheld>", "9: LOOSE = <withheld>",
                 '10: CIPHER = "aes-128-cbc"',
                 "14:     pair = rsa.generate_private_key(public_exponent=<withheld>, key_size=2048)"]:
        assert line in py, line
    assert "13:" not in context["app.py"].split("--- keys.py", 1)[1]  # the comment line is dropped, not blanked
    assert "4:     static final byte[] HMAC_KEY = {<withheld>};" in context["App.java"]
    assert "2:     public static string Folder = <withheld> + <withheld>;" in context["Main.cs"]
    assert "2:     let k = (<withheld>);"  # a run of withheld values is one in context["main.rs"]
    assert context["client.js"].splitlines()[1:] == [
        "1: export function sealBanner(d) { ", "4:   return crypto.createHmac('sha256', BANNER).update(d);", "5: }",
        "6: export const BANNER = <withheld>"]


def test_withheld_values_reach_neither_the_provider_nor_the_log_nor_the_bundle(tmp_path):
    """End to end over the same repository: what is sent, what the agent log keeps, what the bundle carries."""
    sent = []

    def analyst(system_prompt, prompt):
        sent.append(prompt)
        return "[]"

    repo = leaks_repo(tmp_path)
    targets = [{"collector": "code_analyst", "target": str(repo)}]
    _, _, out = run(tmp_path, [system(targets=targets)], scope_paths=[repo], llm=FakeLLM(analyst))
    context = [p.split("Context only", 1)[1] for p in sent if "Context only" in p]
    assert any("SIGNING_KEY = <withheld>" in c for c in context)  # the context did go out
    packed = gzip.decompress(bundle.pack(out, tmp_path / "b.tar.gz").read_bytes())
    log = (out / "agent_log.jsonl").read_text(encoding="utf-8")
    for secret in LEAKS:
        assert not any(secret in c for c in context), secret
        assert secret not in log and secret.encode() not in packed, secret


@pytest.mark.parametrize("suffix, text, kept", [
    (".sh", 'export ALG=sha256\nPASSPHRASE=H3redocS3cret\ncat <<-"EOF"\n  Hunter2Prod\n  EOF\nopenssl genrsa 2048\n',
     ["export ALG=sha256", "PASSPHRASE=<withheld>", "", "", ""]),
    (".properties", "jwt.alg=HS256\napp.secret=abc\\\n  Hunter2:Prod\njwt.key.size=2048\n",
     ["jwt.alg=HS256", "app.secret=<withheld>", "  <withheld>", "jwt.key.size=2048"]),
    (".cs", 'var a = @"say ""Hunter2Prod"" \\";\nvar alg = "SHA256";\n', ["var a = <withheld>;", 'var alg = "SHA256";']),
    (".rs", 'let a = r#"Hunter2Prod "\\"#;\nlet c = \'"\';\nfn f<\'a>(k: &\'a [u8]) -> &\'a str { "sha256" }\n',
     ["let a = <withheld>;", "let c = <withheld>;", "fn f<'a>(k: &'a [u8]) -> &'a str { \"sha256\" }"]),
    (".rb", 'SQL = <<~EOS\n  Hunter2\n  Prod\n  EOS\nALG = "sha256"\n', ["SQL = <<~EOS", "", "", "", 'ALG = "sha256"']),
    (".py", 'a = """\nHunter2Prod\n"""\nalg = "sha256"  # Hunter2Prod\n', ["a = <withheld>", "", "", 'alg = "sha256"  ']),
])
def test_each_language_is_read_without_losing_sync(suffix, text, kept):
    """Heredocs, line continuations, C# verbatim and Rust raw strings and multi-line literals are read as their
    language reads them, so the secret is withheld and the algorithm name after it is still kept. Every line of
    the file keeps its place, so line numbers in the context still match."""
    lines = sanitise(text, suffix, suffix in {".properties"})
    assert not any(secret in line for line in lines for secret in ("Hunter2", "Prod", "H3redocS3cret"))
    assert len(lines) == text.count("\n") + 1
    for line in kept:
        assert line in lines, (line, lines)


def test_only_exact_algorithm_names_pass():
    """A name passes only as the knowledge base, the JOSE list or cipher-plus-modes spell it, so punctuation or
    extra parts cannot carry data past the check; case and the hyphen in a knowledge-base name do not matter."""
    for name in ("SHA-256", "sha256", "sha_256", "RS256", "eddsa", "aes-128-cbc", "AES-256-GCM", "P-256"):
        assert sanitise(f'x = "{name}"', ".py", False) == [f'x = "{name}"'], name
    for name in ("A.E/S-2_5+6", "r.S_a", "rsa ", "sha-2-5-6", "aes-128-cbc-Hunter2", "RS256x", "aes-cbc-cbc2"):
        assert sanitise(f'x = "{name}"', ".py", False) == ["x = <withheld>"], name


def test_a_number_is_kept_only_as_a_named_key_size():
    """key_size=2048 and RSA_BITS = 4096 say how strong a key is; anything else numeric could be key material."""
    lines = sanitise("KEY_SIZE = 2048\nRSA_BITS = 4096\nkeyLength: 256\nf(key_size=16384)\nf(key_size=16385)\n"
                     "PIN = 4096\nsize = 0x800\nbits = 2048.0\nn = 0\nsize = 0\n# key bits\n4093\n", ".py", False)
    assert lines == ["KEY_SIZE = 2048", "RSA_BITS = 4096", "keyLength: 256", "f(key_size=16384)",
                     "f(key_size=<withheld>)", "PIN = <withheld>", "size = <withheld>", "bits = <withheld>",
                     "n = <withheld>", "size = <withheld>", "", "<withheld>", ""]
