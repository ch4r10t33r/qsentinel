"""What the code analyst sends the model provider: the analysed file and its context, sanitised by allow-list.

A secret may sit in any literal form a language has, in a comment, in a configuration value or in a key file;
none of it may leave the client. What the model needs to find cryptography (algorithm identifiers, key sizes,
names and code structure) must still get through, or the analyst is blind.
"""

import gzip
import json
import re
from types import SimpleNamespace

import pytest

from helpers import FakeLLM, run, system
from qsentinel import bundle
from qsentinel.collectors import code_analyst
from qsentinel.collectors.code_analyst import cross_file_context, sanitise
from qsentinel.collectors.source_code import iter_source_files

SECRET = "Hunter2xyz"


def primary_repo(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    (repo / "server.key").write_text(f"-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEI{SECRET}AAAA\n"
                                     "-----END PRIVATE KEY-----\n", encoding="utf-8")
    (repo / "secrets.yaml").write_text(f"jwt_secret: {SECRET}\n", encoding="utf-8")
    (repo / "prod.tfvars").write_text(f'db_password = "{SECRET}"\n', encoding="utf-8")
    (repo / "application.properties").write_text(f"ssl.keystore.password={SECRET}\nssl.protocol=TLSv1.2\n",
                                                 encoding="utf-8")
    (repo / "app.py").write_text(f'import jwt\n\n# the old signing key was {SECRET}\nKEY = "{SECRET}"\n'
                                 'TOKEN = jwt.encode({}, KEY, algorithm="RS256")\n', encoding="utf-8")
    return repo


def test_the_analysed_file_is_sanitised_and_key_files_are_never_sent(tmp_path):
    """The file under analysis goes through the same allow-list as its context; keys, certificates and secrets
    files are not sent at all. The model cites lines of what it was sent, which are the file's own lines, so a
    finding still points at the right line, and a claim quoting a dropped comment is rejected."""
    sent = []

    def analyst(system_prompt, prompt):
        if "source code" not in system_prompt:
            return ""
        sent.append(prompt)
        if prompt.startswith("File: app.py"):
            return json.dumps([{"line": 5, "quote": 'algorithm="RS256"', "algorithm": "RSA", "usage": "signature"},
                               {"line": 3, "quote": "signing key", "algorithm": "AES", "usage": "encryption"}])
        return "[]"

    repo = primary_repo(tmp_path)
    _, _, out = run(tmp_path, [system(targets=[{"collector": "code_analyst", "target": str(repo)}])],
                    scope_paths=[repo], llm=FakeLLM(analyst))
    files = sorted(p.splitlines()[0] for p in sent)
    assert files == ["File: app.py", "File: application.properties"]
    app = next(p for p in sent if p.startswith("File: app.py")).splitlines()
    assert app[1:] == ["1: import jwt", "2: ", "3: ", "4: KEY = <withheld>",
                       '5: TOKEN = jwt.encode({}, KEY, algorithm="RS256")']
    props = next(p for p in sent if p.startswith("File: application.properties"))
    assert "1: ssl.keystore.password=<withheld>" in props and "2: ssl.protocol=TLSv1.2" in props
    observations = [json.loads(line) for line in (out / "observations.jsonl").read_text(encoding="utf-8").splitlines()]
    llm = [o for o in observations if o["origin"] == "llm"]
    assert [(o["location"], o["algorithm_raw"]) for o in llm] == [("app.py:5", "RSA")]
    packed = gzip.decompress(bundle.pack(out, tmp_path / "b.tar.gz").read_bytes())
    log = (out / "agent_log.jsonl").read_text(encoding="utf-8")
    assert not any(SECRET in p for p in sent)
    assert SECRET not in log and SECRET.encode() not in packed


# Every literal form a review found leaking, each followed by an algorithm name that must still be read as one:
# the scanner must find where the literal ends, nested interpolation included, not just withhold it.
FORMS = [
    (".py", 'K = f"{os.getenv("HMAC", "Hunter2xyz")}"'),
    (".py", "K = f\"{d['Hunter2xyz']:>{w}}\""),
    (".py", "K = Rb'Hunter2xyz'"),
    (".kt", 'val k = "${System.getenv("JWT") ?: "Hunter2xyz"}"'),
    (".kt", 'val k = """Hunter2xyz"""'),
    (".cs", 'var k = $"{"Hunter2xyz"}";'),
    (".cs", 'var k = $@"{"x"}\\" + "Hunter2xyz";'),
    (".cs", 'var k = """\nHunter2xyz\n""";'),
    (".swift", 'let k = "\\("Hunter2xyz")"'),
    (".swift", 'let k = #"Hunter2xyz"\\"#'),
    (".dart", "const k = '${'Hunter2xyz'}';"),
    (".dart", "const k = r'Hunter2xyz\\';"),
    (".js", "const k = `${`Hunter2xyz`}`;"),
    (".js", "const re = /Hunter2xyz/g;"),
    (".js", "const re = /\"/; const pw = 'Hunter2xyz';"),
    (".ts", "const re = [/'/, 'Hunter2xyz'];"),
    (".rb", "k = %q(Hunter2xyz)"),
    (".rb", "k = %(Hunter2 xyz)"),
    (".rb", "k = %Q{a {b} Hunter2xyz}"),
    (".rb", "k = %w[Hunter2xyz other]"),
    (".rb", "k = :Hunter2xyz"),
    (".rb", "=begin\nHunter2xyz\n=end"),
    (".rb", 'k = "#{ENV.fetch("K", "Hunter2xyz")}"'),
    (".lua", "local k = [[Hunter2xyz]]"),
    (".lua", "local k = [==[Hunter2xyz]]x]==]"),
    (".lua", "--[[\nHunter2xyz\n]]"),
    (".groovy", "def k = /Hunter2xyz/"),
    (".groovy", "def k = $/Hunter2xyz/$"),
    (".pl", "my $k = q{Hunter2xyz};"),
    (".pl", "my $k = qq(Hunter2xyz);"),
    (".pl", "$x =~ s/a/Hunter2xyz/;"),
    (".pl", "$x =~ s{a}{Hunter2xyz};"),
    (".ex", "k = ~s(Hunter2xyz)"),
    (".ex", 'k = ~S"""\nHunter2xyz\n"""'),
    (".ps1", "$k = @'\nit's Hunter2 xyz\n'@"),
    (".ps1", '$k = @"\nHunter2xyz\n"@'),
    (".ps1", "<#\nHunter2xyz\n#>"),
    (".ps1", "$k = 'it''s Hunter2xyz'"),
    (".cpp", 'auto k = R"x(Hun")ter2xyz)x";'),
    (".cpp", 'auto k = u8"Hunter2xyz";'),
    (".cpp", 'auto k = L"Hunter2xyz";'),
    (".rs", "fn f<'a>(x: &'a str) { let k = r#\"Hunter2xyz\"#; }"),
    (".go", "k := `Hunter2xyz\nmore`"),
    (".sh", 'K="$(echo "Hunter2xyz")"'),
    (".sh", "K='Hunter2xyz\nmore'"),
    (".tf", 'k = "${lookup(m, "Hunter2xyz")}"'),
    (".php", '$k = "{$a["Hunter2xyz"]}";'),
    (".java", 'String k = """\n    Hunter2xyz\n    """;'),
    (".xml", "<k><![CDATA[Hunter2xyz]]></k>"),
    (".py", "k = f(x)#Hunter2xyz"),  # a comment needs no space before it
    (".py", "x = a \\ Hunter2xyz"),  # a backslash mid-line: not something code has, so the rest is withheld
    (".js", "const k = «Hunter2xyz»;"),  # nor this
]


@pytest.mark.parametrize("suffix, text", FORMS)
def test_every_literal_form_is_withheld_and_reading_stays_in_sync(suffix, text):
    """No form of literal, comment or interpolation carries a value out, and the algorithm name on the next line
    is still kept, so the scanner knew where the form ended rather than withholding everything after it."""
    lines = sanitise(text + '\na = "sha256"', suffix, False)
    assert not any(re.search("Hun|ter2|xyz", line) for line in lines), lines
    assert len(lines) == len((text + "\na").splitlines())
    assert lines[-1].endswith('"sha256"'), lines


@pytest.mark.parametrize("suffix, text", [
    (".py", 'k = f"{{Hunter2xyz"; a = "sha256"'),  # a doubled brace is a brace, not interpolation
    (".py", 'k = f"{d["}Hunter2xyz"]}"; a = "sha256"'),  # a brace in a nested string does not end the code
    (".swift", 'let k = #"Hunter2xyz\\"#; let a = "sha256"'),
    (".cpp", 'auto k = R"x(Hun")ter2xyz)x"; auto a = "sha256";'),
    (".cs", 'var k = @"C:\\Hunter2xyz\\"; var a = "sha256";'),
    (".lua", 'local k = [[Hunter2xyz]] local a = "sha256"'),
])
def test_a_literal_ends_where_its_language_ends_it(suffix, text):
    """What follows a literal on the same line is read as code again, so the algorithm name after it is kept."""
    line = sanitise(text, suffix, False)[0]
    assert not re.search("Hun|ter2|xyz", line) and line.endswith(('"sha256"', '"sha256";')), line


@pytest.mark.parametrize("suffix, text, config, expected", [
    (".xml", "<!-- Hunter2xyz -->\n<alg>RS256</alg>", True, ["", "<alg>RS256</alg>"]),
    (".ini", "; old Hunter2xyz\n[server]\nssl_protocols = TLSv1.3", True, ["", "[server]", "ssl_protocols = TLSv1.3"]),
    (".js", "x = a / b / c", False, ["x = a / b / c"]),  # division, not a regular expression
    (".sh", "openssl req \\\n  -newkey rsa:2048", False, ["openssl req \\", "  -newkey rsa:2048"]),
    (".yaml", "Hunter2xyz: x", True, ["<withheld>: <withheld>"]),
])
def test_structure_is_read_as_structure(suffix, text, config, expected):
    """Comments are dropped, section headers and command continuations stay, a key that is a value is withheld."""
    assert sanitise(text, suffix, config) == expected


@pytest.mark.parametrize("suffix, text", [
    (".py", 'ALG = "RS256"'), (".py", 'C = "aes-256-gcm"'), (".py", 'S = "sha256WithRSAEncryption"'),
    (".py", 'CURVE = "prime256v1"'), (".py", 'K = "ML-KEM-768"'), (".py", 'S = "TLS_AES_128_GCM_SHA256"'),
    (".py", 'S = "ECDHE-RSA-AES128-GCM-SHA256"'), (".java", 'Cipher.getInstance("AES/GCM/NoPadding")'),
    (".java", 'Signature.getInstance("SHA256withRSA")'), (".java", 'SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")'),
    (".java", 'Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding")'), (".java", "kpg.initialize(2048);"),
    (".go", "rsa.GenerateKey(rand.Reader, 2048)"), (".py", "RSA.generate(2048)"),
    (".py", "rsa.generate_private_key(public_exponent=65537, key_size=2048)"),
    (".js", "generateKeyPairSync('rsa', { modulusLength: 4096 })"), (".py", 'hashlib.new("sha3-256")'),
    (".js", "crypto.createCipheriv('chacha20-poly1305', k, iv)"),
    (".yaml", "ssl_ciphers: ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"),
    (".conf", "ssl_protocols TLSv1.2 TLSv1.3;"), (".conf", "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com"),
    (".conf", "KexAlgorithms curve25519-sha256,mlkem768x25519-sha256"), (".yaml", "rsa:\n  bits: 4096"),
    (".json", '{"alg": "ES256", "kty": "EC", "crv": "P-256"}'), (".tf", 'key_spec = "RSA_2048"'),
    (".tf", 'ecdsa_curve = "P384"'), ("", "RUN openssl genrsa -out k.pem 2048"),
    (".sh", "openssl req -newkey rsa:2048 -sha256"), (".py", 'KDF = "argon2id"'), (".py", 'P = "pbkdf2_sha256"'),
])
def test_what_the_analyst_needs_is_kept_whole(suffix, text):
    """Algorithm identifiers as Java, OpenSSL, TLS, SSH and JOSE spell them, key sizes given by name or as an
    argument where cryptography is named, and the keys of inline objects reach the model exactly as written."""
    assert sanitise(text, suffix, suffix in {".yaml", ".json", ".tf", ".conf"}) == text.splitlines()


@pytest.mark.parametrize("suffix, text, expected", [
    (".py", 'A = "A.E/S-2_5+6"', "A = <withheld>"),  # punctuation is not a separator between words it lacks
    (".py", 'A = "r.S_a"', "A = <withheld>"),
    (".py", 'A = "RSA-Hunter2xyz"', "A = <withheld>"),
    (".py", 'A = "4096"', "A = <withheld>"),
    (".py", 'A = "rsa%aes"', "A = <withheld>"),  # words are joined only by separators  # a size alone is a number, not a name
    (".py", "PIN = 4096", "PIN = <withheld>"),  # a standard size, but nothing on the line is cryptography
    (".py", "PIN_LENGTH = 4821", "PIN_LENGTH = <withheld>"),  # named like a size, but no size is 4821
    (".py", "kpg.initialize(2049)", "kpg.initialize(<withheld>)"),
    (".py", "seed(public_exponent=12345)", "seed(public_exponent=<withheld>)"),
    (".json", '{"alg": "ES256", "Hunter2xyz": "x"}', '{"alg": "ES256", <withheld> <withheld>}'),
    (".sh", "openssl enc -aes-256-cbc -k Hunter2xyz", "openssl enc -aes-256-cbc -k <withheld>"),
    (".sh", "mysql -pHunter2xyz", "<withheld> <withheld>"),
    (".sh", "curl -u admin:Hunter2xyz https://x", "<withheld> -u <withheld> <withheld>"),
    ("", "ENV PW=Hunter2xyz", "ENV <withheld>"),
    (".xml", '<pw value=Hunter2xyz alg="RS256"/>', '<pw value=<withheld> alg="RS256"/>'),
    (".xml", "<?pi Hunter2xyz?>", "<?pi <withheld>?>"),
])
def test_values_that_only_look_like_what_is_kept_are_withheld(suffix, text, expected):
    """The allow-list is exact: no added punctuation, no unnamed numbers, no keys or options that are values."""
    assert sanitise(text, suffix, suffix in {".json", ".xml"}) == [expected]


def test_configuration_known_by_name_is_read_as_configuration(tmp_path):
    """A Dockerfile is configuration whatever it is called: its values are judged, not passed as code."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "build.dockerfile").write_text(f"RUN openssl genrsa -out k.pem 2048\nENV PW={SECRET}\n", encoding="utf-8")
    main = "import ssl\nopen('build.dockerfile')\n"
    (repo / "main.py").write_text(main, encoding="utf-8")
    context = cross_file_context(repo / "main.py", main, list(iter_source_files(repo)), repo).splitlines()
    assert context == ["--- build.dockerfile", "1: RUN openssl genrsa -out k.pem 2048", "2: ENV <withheld>"]


def test_wrappers_keep_their_names_and_arguments(tmp_path):
    """Only literals are withheld: a parameter named secret, a key size and the algorithm stay, so the model can
    tell what the wrapper does."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "cryptolib.py").write_text(
        "from cryptography.hazmat.primitives.asymmetric import rsa\nimport jwt\n\n"
        "def make_keys():\n    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "    return private_key\n\n"
        "def make_token(payload, secret):\n    return jwt.encode(payload, secret, algorithm=\"HS256\")\n",
        encoding="utf-8")
    main = "from cryptolib import make_keys, make_token\nmake_keys(); make_token({}, s)\n"
    (repo / "main.py").write_text(main, encoding="utf-8")
    context = cross_file_context(repo / "main.py", main, list(iter_source_files(repo)), repo).splitlines()
    assert context == ["--- cryptolib.py", "4: def make_keys():",
                       "5:     private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)",
                       "6:     return private_key", "8: def make_token(payload, secret):",
                       '9:     return jwt.encode(payload, secret, algorithm="HS256")']


def test_one_letter_and_spaced_names_are_not_words(monkeypatch):
    """A vocabulary word of one letter would let any text of those letters through, and a name with spaces is a
    description ("Legacy TLS"), not an identifier; neither may come from the knowledge base into the allow-list."""
    kb = SimpleNamespace(algorithms=[SimpleNamespace(name="Legacy TLS", aliases=["a", "e", "rsa"])])
    monkeypatch.setattr(code_analyst, "load_kb", lambda: kb)
    code_analyst._vocabulary.cache_clear()
    try:
        assert code_analyst._algorithm_name("rsa")
        assert not code_analyst._algorithm_name("rsa-a-e") and not code_analyst._algorithm_name("legacy tls")
    finally:
        code_analyst._vocabulary.cache_clear()
