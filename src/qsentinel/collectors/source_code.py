"""Passive discovery: pattern scan of a source tree for cryptography in code, configuration and files.

Deliberately simple. It is the reference implementation of the collector contract; a
Semgrep- or CodeQL-backed collector should replace it for real engagements. It reads code,
configuration (sshd, nginx, Apache, OpenSSL, Terraform, JWT settings), and certificates and
public keys in PEM form wherever they appear (certificate files, JSON, TOML, string literals),
which it parses for algorithm and key size. Private keys are recognised by their header and
never parsed.

Tests, examples, scripts and fixtures are marked non-production, so they can be reported apart
from the code that ships. ``options.exclude`` lists further directories, relative to the target,
to leave out entirely.
"""

from __future__ import annotations

import base64
import binascii
import json
import json.scanner
import os
import re
import unicodedata
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePath, PurePosixPath

from cryptography import x509
from cryptography.hazmat.primitives.serialization import load_der_public_key

from ..knowledge import UNRECOGNISED, known_name
from ..models import Confidence, FixRoute, Observation, Usage
from . import Collector, markers, register
from .common import certificate_findings, public_key_algorithm, ssh_host_key, ssh_kex

CODE = {".py", ".java", ".kt", ".kts", ".scala", ".go", ".c", ".h", ".cc", ".cpp", ".hpp", ".m", ".mm", ".cs",
        ".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".rs", ".rb", ".php", ".swift", ".dart",
        ".ex", ".exs", ".erl", ".lua", ".pl", ".sh", ".bash", ".zsh", ".ps1", ".groovy", ".gvy", ".pyx", ".pxd",
        ".pxi", ".vue", ".svelte", ".ipynb"}
CONFIG = {".yaml", ".yml", ".json", ".toml", ".conf", ".cnf", ".cfg", ".ini", ".tf", ".tfvars", ".hcl",
          ".properties", ".xml", ".plist", ".gradle"}
CERTIFICATES = {".pem", ".crt", ".cer", ".pub", ".key"}
# Read through ``readable``: only the <script> blocks of a component, only the code cells of a notebook.
SCRIPT_BLOCKS, NOTEBOOKS = {".vue", ".svelte"}, {".ipynb"}
# Source code this collector does not read. Counted and reported, so a repository mostly in one of
# these languages is not mistaken for one with little cryptography. Suffixes are compared in lower case,
# here and in CODE, CONFIG and CERTIFICATES, so App.PY is read and Main.HS counted.
UNREAD_SOURCE = {
    ".fs", ".fsx", ".fsi", ".vb", ".vbs", ".bas", ".hs", ".lhs", ".ml", ".mli", ".clj",
    ".cljs", ".cljc", ".edn", ".r", ".jl", ".sol", ".vy", ".nim", ".cr", ".zig", ".d", ".v", ".sv", ".vhd",
    ".vhdl", ".scm", ".rkt", ".lisp", ".lsp", ".el", ".pas", ".pp", ".f", ".f90", ".f95", ".cob", ".cbl",
    ".abap", ".cls", ".trigger", ".apex", ".elm", ".purs", ".hx", ".odin", ".gleam", ".jsl", ".tcl", ".awk",
    ".asm", ".s", ".wat", ".move", ".cairo", ".ada", ".adb", ".ads", ".pl6", ".raku", ".nix", ".coffee",
    ".astro",
}
CONFIG_NAMES = {"sshd_config", "ssh_config", "Dockerfile", "Caddyfile", "haproxy.cfg", "openssl.cnf"}
CONFIG_SUFFIX_NAMES = (".Caddyfile", ".dockerfile", "Dockerfile")
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "__pycache__", ".terraform"}
MAX_BYTES = 1_000_000
# Path segments and file names that mark code as not shipped to production.
NON_PRODUCTION_DIRS = {"test", "tests", "__tests__", "spec", "examples", "example", "scripts", "fixtures",
                       "testdata", "docs", "demo", "e2e", "benchmarks", "vectors", "test-vectors",
                       "testvectors", "mocks", "mock", "samples", "sample", "__mocks__", "stories",
                       "testing", "system-tests", "integration-tests", "integration_tests", "functional-tests",
                       "acceptance-tests", "e2e-tests", "test-common", "test-utils", "testutils"}
# Names that make a whole target test code when the target folder itself is called that (issue #113), as
# when a manifest scopes repo/tests as a path of its own. Deliberately narrower than NON_PRODUCTION_DIRS: a
# service scoped as .../docs, .../scripts, .../examples or .../demo may well ship, and every finding of a target
# marked this way leaves the score. A target's `production: true` option overrides it.
TEST_TARGET_NAMES = {"test", "tests", "__tests__", "testing", "e2e", "e2e-tests", "system-tests",
                     "integration-tests", "integration_tests", "functional-tests", "acceptance-tests",
                     "test-common", "test-utils", "testutils"}
PRODUCTION = "production"
NON_PRODUCTION_FILE = re.compile(r"(?:^test_.*\.py$|_tests?\.\w+$|^tests\.rs$|\.(?:test|spec)\.\w+$|^conftest\.py$)")
# Folder names that mark test and tooling code by their shape, not one exact name: test helpers and runners
# (core-test-utils, native-messaging-test-runner), test projects (SSO.Test, Sso.IntegrationTest), benchmarks and
# load tests (MicroBenchmarks, perf), data seeders (Seeder, SeederApi, seeds), stories and test data (spec-data).
# A test word counts only after a separator, so latest, contest and Testimonials stay production.
NON_PRODUCTION_DIR_NAME = re.compile(
    r"(?i)^(?:.+[-_.])?(?:integration)?tests?(?:[-_.]?(?:utils?|helpers?|support|runner|common|data))?$"
    r"|^\w*benchmarks?$|^(?:perf|bench|storybook|seeds?)$|^seeders?\w*$|^spec[-_]?data$")
# A certificate or key file named for development or testing: dev-server.pem, localhost.crt, snakeoil.key.
NON_PRODUCTION_CERTIFICATE = re.compile(
    r"(?i)(?:^|[-_.])(?:dev|devel|development|test|testing|example|sample|dummy|fake|localhost|self-?signed|snakeoil)"
    r"(?=[-_.])")
# Files that list class names for a build tool rather than use them (issue #112): GraalVM native-image
# configuration, and ProGuard or R8 keep rules. A class such as java.security.interfaces.RSAPublicKey kept
# for reflection is not a use of RSA. These files are not scanned; the limitations name them.
NATIVE_IMAGE_CONFIGS = {"reflect-config.json", "resource-config.json", "jni-config.json", "proxy-config.json",
                        "serialization-config.json", "predefined-classes-config.json", "reachability-metadata.json"}
# A list entry names a class (or a proxy's interfaces) and has no key outside these: a list of objects with
# any other key, such as {"name": "x", "algorithm": "RSA"}, is not native-image configuration and is read.
_NATIVE_IMAGE_NAMES = {"name", "type", "interfaces", "classes"}
_NATIVE_IMAGE_ENTRY = _NATIVE_IMAGE_NAMES | {
    "condition", "methods", "queriedMethods", "fields", "allDeclaredConstructors", "allPublicConstructors",
    "allDeclaredMethods", "allPublicMethods", "allDeclaredFields", "allPublicFields", "allDeclaredClasses",
    "allPublicClasses", "allRecordComponents", "allPermittedSubclasses", "allNestMembers", "allSigners",
    "queryAllDeclaredConstructors", "queryAllPublicConstructors", "queryAllDeclaredMethods",
    "queryAllPublicMethods", "unsafeAllocated", "customTargetConstructorClass", "jniAccessible", "serializable"}
# Every key of a document that is an object.
_NATIVE_IMAGE_TOP = {"resources", "bundles", "reflection", "jni", "serialization", "types",
                     "lambdaCapturingTypes", "proxies", "globs", "foreign"}
NATIVE_IMAGE_DIR_SUFFIXES = {".json", ".properties"}  # under META-INF/native-image/; code there is read
KEEP_RULES = re.compile(r"(?i)^(?:proguard|r8)(?:[-_.][\w.-]*)?\.(?:cfg|conf)$")
# A ProGuard or R8 rules file, once comments and {...} member lists are removed: every line an option
# (-word ...), at least one of them a keep or warning rule.
_KEEP_OPTION = re.compile(r"^-[a-z]+\b")
_KEEP_RULE = re.compile(r"^-(?:keep\w*|dontwarn|dontnote|assumenosideeffects|assumevalues|if)\b")
MAX_NAMED = 10  # skipped files named in a limitation, before "and n more"
# qsentinel: describes-crypto-begin detection rules: patterns and tables of algorithm names, not their use
EDWARDS = re.compile(r"(?i)\bed(?:25519|448)\b|\beddsa\b")
# A PEM block, possibly inside a JSON or code string where line breaks are written as \\n.
PEM = re.compile(r"-----BEGIN (CERTIFICATE|PUBLIC KEY)-----(.*?)-----END \1-----", re.DOTALL)
# Key size stated next to an RSA or DH call, e.g. key_size=2048, -b 4096, modulusLength: 3072.
SIZE = re.compile(r"(?:key_?size|modulusLength|keysize|-b)\s*[=:]?\s*(\d{3,5})\b", re.IGNORECASE)
CURVE = re.compile(r"(?:SECP|P-?|nistp|prime)(256|384|521)", re.IGNORECASE)
# Names captured by a rule's "alg" group, mapped to knowledge-base names.
ALGORITHMS = {
    "rsa": "RSA", "ec": "ECC", "ecdsa": "ECDSA", "ed25519": "Ed25519", "x25519": "X25519",
    "dsa": "DSA", "dh": "DH", "es256": "ES256", "es384": "ES384", "es512": "ES512",
    "ed448": "Ed448", "x448": "X448",
}

Hit = tuple[str, str, Usage, int | None, str, FixRoute]  # rule id, algorithm, usage, bits, token, route
Mapper = Callable[[str], tuple[str, int | None] | None]


@dataclass(frozen=True)
class Rule:
    """One pattern. Alternatives inside it may name groups starting "alg" (algorithm) and "bits"."""

    id: str
    # None: the "alg" group, mapped through ALGORITHMS. A template such as "HMAC-{alg}": the group
    # as written, for the knowledge base to resolve. Otherwise a fixed name.
    algorithm: str | None
    usage: Usage
    pattern: re.Pattern[str]
    route: FixRoute = FixRoute.CODE_CHANGE
    files: str = "any"  # "code", "config" or "any": a bare word means different things in each

    def hits(self, line: str) -> list[Hit]:
        out: list[Hit] = []
        for m in self.pattern.finditer(line):
            groups = {k: v for k, v in m.groupdict().items() if v}
            alg = next((v for k, v in groups.items() if k.startswith("alg")), "")
            bits = next((v for k, v in groups.items() if k.startswith("bits")), None)
            if self.algorithm is None:
                algorithm = ALGORITHMS.get(alg.lower())
            elif "{alg}" in self.algorithm:
                algorithm = self.algorithm.format(alg=alg) if alg else None
            else:
                algorithm = self.algorithm
            if algorithm is None:
                continue
            bits = bits or _size_hint(algorithm, line)
            out.append((self.id, algorithm, self.usage, int(bits) if bits else None,
                        _token(self.id, m.group(0), alg, bits), self.route))
        return out


@dataclass(frozen=True)
class ListRule:
    """A configuration line listing algorithm names, each of which becomes its own hit."""

    id: str
    pattern: re.Pattern[str]  # every alternative captures the list in a group starting with "list"
    separator: str
    mapper: Mapper
    usage: Usage
    files: str = "config"

    def hits(self, line: str) -> list[Hit]:
        m = self.pattern.search(line)
        if m is None:
            return []
        listed = next(v for k, v in m.groupdict().items() if v and k.startswith("list"))
        out: list[Hit] = []
        for name in (n.strip() for n in listed.split(self.separator)):
            if mapped := self.mapper(name):
                # Any word can stand in a list: only a name the knowledge base knows is recorded, as written
                # if it knows that spelling (SecP256r1MLKEM768), else by its own name (ecdh-sha2-nistp256: ECDH).
                if (known := known_name(mapped[0])) is None:
                    out.append((self.id, UNRECOGNISED, self.usage, None, UNRECOGNISED, FixRoute.CONFIGURATION))
                else:
                    token = name[:40] if known_name(name) else known
                    out.append((self.id, mapped[0], self.usage, mapped[1], token, FixRoute.CONFIGURATION))
        return out


# Evidence records which API or name a rule matched, never the call's arguments or other text on the line:
# those can hold key literals, passphrases, paths and identifiers, and evidence leaves the client network.
_ARGUMENTS = re.compile(r"\(.*", re.DOTALL)
_ALG_SETTING = re.compile(r"\balg\w*(?=\s*[:=])")  # a setting named alg..., matched only for its prefix


def _token(rule_id: str, text: str, alg: str = "", bits: object = None) -> str:
    if rule_id == "ssh-keygen":  # the options that choose the key, not the passphrase or file beside them
        return f"ssh-keygen -t {alg}" + (f" -b {bits}" if bits else "")
    return _ALG_SETTING.sub("alg", _ARGUMENTS.sub("(", text))[:40]


def match_key(evidence: str) -> str:
    """Evidence as compared between assessments. Before issue #57 the token was the first 40 characters of
    the match, arguments included; this maps old and new evidence alike to what is recorded now (ssh-keygen
    to the command alone, since an old token may have been cut before its -t), so a marked finding in an
    earlier snapshot still matches the marker that covers it now."""
    rule, sep, token = evidence.partition(" match:")
    if not sep or not rule.startswith("rule:"):
        return evidence
    rule_id = rule.removeprefix("rule:")
    if rule_id == "ssh-keygen":
        token = "ssh-keygen"
    elif mapper := _LIST_MAPPERS.get(rule_id):
        token = (known_name(mapped[0]) if (mapped := mapper(token)) else None) or UNRECOGNISED
    else:
        token = _token(rule_id, token)
    return f"{rule} match:{token}"


def _size_hint(algorithm: str, line: str) -> str | None:
    if algorithm in ("RSA", "DH", "DSA"):
        m = SIZE.search(line)
    elif algorithm in ("ECDSA", "ECDH", "ECC"):
        m = CURVE.search(line)
    else:
        return None
    return m.group(1) if m else None


def _tls_group(name: str) -> tuple[str, int | None] | None:
    return None if name.lower() in ("", "auto") else (name, None)


def _r(rid: str, algorithm: str | None, usage: Usage, pattern: str, route: FixRoute = FixRoute.CODE_CHANGE,
       files: str = "any") -> Rule:
    return Rule(rid, algorithm, usage, re.compile(pattern), route, files)


CFG, KEY = FixRoute.CONFIGURATION, FixRoute.KEY_REPLACEMENT
# A TLS context set up in Python code (ssl, or a server's certificate settings). The code shows that the
# system terminates or originates TLS, and often in which role, but the key exchange is negotiated by the
# TLS library linked at run time. It is reported as TLS_CONTEXT, or TLS_PINNED when the file sets the
# groups with set_ecdh_curve: an item to confirm at run time, protocol TLS, never scored. A curve the code
# names is its own finding. First, so a named curve is read as a key exchange, not a bare name.
TLS_CONTEXT, TLS_PINNED = "TLS key exchange", "TLS key exchange set in code"
TLS_ROLES = {"tls-server": "server", "tls-client": "client", "tls-server-gunicorn": "server"}
PINS_GROUPS = re.compile(r"\.set_ecdh_curve\(")  # a file that sets its TLS groups, named or not
# Points OpenSSL at a configuration file, which can set the groups: an assignment of something other than
# "" (which applies none). OpenSSL reads it when the first context is made, so it counts only before that.
SETS_OPENSSL_CONF = re.compile(
    r"\benviron\[\s*(['\"])OPENSSL_CONF\1\s*\]\s*=(?!=)\s*(?!(['\"])\2)\S"
    r"|\b(?:environ\.setdefault|putenv)\(\s*(['\"])OPENSSL_CONF\3\s*,\s*(?!(['\"])\4)\S")
# gunicorn reads certfile = "..." from its configuration file; elsewhere such a name is anyone's variable.
GUNICORN_CONFIG = re.compile(r"(?i)gunicorn.*\.py$")
RULES: list[Rule | ListRule] = [
    _r("tls-curve", "ECDH", Usage.KEY_EXCHANGE,
       r"\.set_ecdh_curve\(\s*['\"](?:prime(?P<bits>256)v1|secp(?P<bits2>256|384|521)r1)['\"]", files="code"),
    _r("tls-curve", None, Usage.KEY_EXCHANGE, r"\.set_ecdh_curve\(\s*['\"](?P<alg>(?i:x25519|x448))['\"]",
       files="code"),
    _r("tls-server", TLS_CONTEXT, Usage.KEY_EXCHANGE,
       r"\bSSLContext\(\s*(?:ssl\.)?PROTOCOL_TLS_SERVER\b|\bcreate_default_context\([^)]*\bPurpose\.CLIENT_AUTH\b"
       r"|\bwrap_socket\([^)]*\bserver_side\s*=\s*True\b"
       # uvicorn's ssl_certfile setting, Flask's ssl_context as a (cert, key) pair or "adhoc"
       r"|\bssl_certfile\s*=|\bssl_context\s*=\s*\(?\s*['\"]", files="code"),
    # gunicorn's certfile, kept only in a gunicorn configuration file (see GUNICORN_CONFIG)
    _r("tls-server-gunicorn", TLS_CONTEXT, Usage.KEY_EXCHANGE, r"^\s*certfile\s*=\s*['\"]", files="code"),
    _r("tls-client", TLS_CONTEXT, Usage.KEY_EXCHANGE,
       # A create_default_context call that closes on this line: one that does not may name its purpose below.
       r"\bSSLContext\(\s*(?:ssl\.)?PROTOCOL_TLS_CLIENT\b|\bcreate_default_context\([^()]*(?:\([^()]*\)[^()]*)*\)"
       r"|\bwrap_socket\([^)]*\bserver_hostname\s*=", files="code"),
    _r("tls-context", TLS_CONTEXT, Usage.KEY_EXCHANGE,
       r"\bSSLContext\(|\bcreate_default_context\(|\.wrap_socket\(|\.load_cert_chain\(|\.set_ecdh_curve\("
       r"|\.(?:minimum|maximum)_version\s*=\s*(?:ssl\.)?TLSVersion\.", files="code"),
    # Library calls
    _r("rsa", "RSA", Usage.UNKNOWN,
       r"\bRSA\.generate\(|rsa\.generate_private_key|getInstance\(\"RSA|rsa\.GenerateKey|RSA_generate_key"
       r"|\bRSA(?:CryptoServiceProvider|\.Create\()|\bR[Ss][Aa](?:Private|Public)Key\b|OPENSSL_KEYTYPE_RSA\b"
       r"|\bsignature::RSA_|\brsa::"),
    _r("rsa-sign", "RSA", Usage.SIGNATURE,
       r"with(?:RSA|RSAandMGF1)\b|\brsa\.(?:Sign|Verify)(?:PKCS1v15|PSS)\b|\bpadding\.PSS\("
       r"|['\"](?:RSASSA-PKCS1-v1_5|RSA-PSS)['\"]"),
    _r("rsa-encrypt", "RSA", Usage.ENCRYPTION,
       r"\brsa\.(?:Encrypt|Decrypt)(?:OAEP|PKCS1v15)\b|\bpadding\.OAEP\(|\b(?:publicEncrypt|privateDecrypt)\("
       r"|['\"]RSA-OAEP(?:-256)?['\"]|\bopenssl_(?:public_encrypt|private_decrypt)\("),
    _r("ecdsa", "ECDSA", Usage.SIGNATURE,
       r"\becdsa\.(?:Sign|GenerateKey|Verify|SignASN1|VerifyASN1)\b|ec\.ECDSA\(|with(?:ECDSA|ecdsa)|ECDSA_(?:sign|verify)"
       r"|\bECDsa\.Create\(|['\"]ECDSA['\"]|\bsignature::ECDSA_P(?P<bits>256|384)|\bp(?P<bits2>256|384|521)::ecdsa\b"),
    _r("ecdh", "ECDH", Usage.KEY_EXCHANGE,
       r"ec\.ECDH\(|getInstance\(\"ECDH|\becdh\.(?!X25519\b)|createECDH\(|\bECDiffieHellman\b|['\"]ECDH['\"]"
       r"|\bagreement::ECDH_P(?P<bits>256|384)|\becdh\.P(?P<bits2>256|384|521)\(\)"),
    _r("x25519", "X25519", Usage.KEY_EXCHANGE,
       r"curve25519\.|nacl\.public|nacl\.box\b|\b(?:sodium_)?crypto_(?:box|kx|scalarmult)\w*|\becdh\.X25519\(\)"
       r"|\bagreement::X25519\b|\bx25519_dalek\b"),
    _r("ed25519", "Ed25519", Usage.SIGNATURE,
       r"ed25519\.(?:GenerateKey|Sign|Verify|NewKeyFromSeed)\b|nacl\.signing|nacl\.sign\b"
       r"|\b(?:sodium_)?crypto_sign(?:_\w+)?\b|\bsignature::ED25519\b|\bed25519_dalek\b"),
    _r("dsa-key", "DSA", Usage.SIGNATURE, r"OPENSSL_KEYTYPE_DSA\b|\bdsa\.generate_private_key"),
    _r("ec-key", "ECC", Usage.UNKNOWN, r"OPENSSL_KEYTYPE_EC\b"),
    _r("edwards-key", None, Usage.UNKNOWN, r"\b(?P<alg>Ed25519|Ed448|X25519|X448)(?:Private|Public)Key\b"),
    # Node signs with Ed25519 and Ed448 by passing no digest: sign(null, data, key). Only the key
    # says which; the collector lowers confidence when the file never names an Edwards curve.
    _r("node-eddsa", "Ed25519", Usage.SIGNATURE, r"\b(?:sign|verify)(?:Sync)?\(\s*null\s*,", files="code"),
    # A curve named as a string: WebCrypto {name: "Ed25519"}, key types, algorithm settings.
    _r("curve-name", None, Usage.UNKNOWN, r"['\"](?P<alg>ed25519|Ed25519|ed448|Ed448|x25519|X25519|x448|X448)['\"]"),
    _r("dh", "DH", Usage.KEY_EXCHANGE, r"getInstance\(\"(DH|DiffieHellman)\"|dh\.generate_parameters|createDiffieHellman\("),
    _r("ec-curve", "ECC", Usage.UNKNOWN, r"ec\.SECP(?P<bits>256|384|521)R1\(|elliptic\.P(?P<bits2>256|384|521)\(\)"),
    _r("keypair", None, Usage.UNKNOWN,
       r"generateKeyPair(?:Sync)?\(\s*['\"](?P<alg>rsa|ec|ed25519|x25519|dsa|dh)['\"]"
       r"|KeyPairGenerator\.getInstance\(\"(?P<alg2>EC)\""),
    _r("md5", "MD5", Usage.HASH, r"getInstance\(\"MD5\"|\bMD5_Init"),
    _r("sha1", "SHA-1", Usage.HASH, r"getInstance\(\"SHA-?1\""),
    # Hashes named in the call: kept in the inventory even when sound, so it is complete.
    _r("hash", "{alg}", Usage.HASH,
       r"\bhashlib\.(?P<alg>md5|sha1|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512|blake2b|blake2s)\b"
       r"|\bcreateHash\(\s*['\"](?P<alg2>md5|sha1|sha256|sha384|sha512|sha3-256|sha3-384|sha3-512)['\"]"
       r"|\bMessageDigest\.getInstance\(\"(?P<alg3>MD5|SHA-?1|SHA-?256|SHA-?384|SHA-?512)\""
       r"|\b(?P<alg4>md5|sha1|sha256|sha512)\.(?:New|Sum\d*)\("
       r"|\bsubtle\.digest\(\s*['\"](?P<alg5>SHA-(?:1|256|384|512))['\"]"
       r"|\bhash(?:_file|_init)?\(\s*['\"](?P<alg6>md5|sha1|sha256|sha384|sha512|sha3-256|sha3-512)['\"]"),
    _r("hmac", "HMAC-{alg}", Usage.HASH,
       r"\bcreateHmac\(\s*['\"](?P<alg>md5|sha1|sha256|sha384|sha512)['\"]"
       r"|\bhmac\.(?:new|digest)\([^)]*?(?:hashlib\.|['\"])(?P<alg2>md5|sha1|sha256|sha384|sha512)\b"
       r"|\bMac\.getInstance\(\"Hmac(?P<alg3>MD5|SHA1|SHA256|SHA384|SHA512)\""
       r"|\bhmac\.New\(\s*(?P<alg4>md5|sha1|sha256|sha512)\.New"
       r"|\bhash_hmac\(\s*['\"](?P<alg5>md5|sha1|sha256|sha384|sha512)['\"]"),
    _r("aes", "AES", Usage.ENCRYPTION,
       r"algorithms\.AES\(|getInstance\(\"AES|aes\.NewCipher\(|AES\.new\(|\bAES(?:GCM|CCM|SIV|OCB3)\("),
    _r("chacha", "ChaCha20", Usage.ENCRYPTION,
       r"\bChaCha20Poly1305\(|\bchacha20poly1305\.New|\b(?:sodium_)?crypto_aead_x?chacha20poly1305\w*"
       r"|\b(?:sodium_)?crypto_secretbox\w*|nacl\.secret\b|nacl\.secretbox\b"),
    _r("aes-sodium", "AES-256", Usage.ENCRYPTION, r"\b(?:sodium_)?crypto_aead_aes256gcm\w*"),
    _r("cipher", "{alg}", Usage.ENCRYPTION,
       r"\bcreate(?:Dec|C)ipheriv\(\s*['\"](?P<alg>aes-(?:128|192|256)|des-ede3|chacha20|rc4|des|bf)(?:-[\w-]+)?['\"]"
       r"|\bgetInstance\(\"(?P<alg2>DESede|DES|RC4|ARCFOUR|Blowfish)[/\"]"),
    _r("ml-kem", "ML-KEM", Usage.KEY_EXCHANGE, r"(?i)\bml[-_]?kem|\bkyber"),
    _r("hybrid-kex", "X25519MLKEM768", Usage.KEY_EXCHANGE, r"(?i)X25519MLKEM768|SecP256r1MLKEM768"),
    _r("ml-dsa", "ML-DSA", Usage.SIGNATURE, r"(?i)\bml[-_]?dsa|\bdilithium"),
    _r("slh-dsa", "SLH-DSA", Usage.SIGNATURE, r"(?i)\bslh[-_]?dsa|\bsphincs"),
    # Tokens and key specifications in code or configuration
    # JWT algorithm names: quoted, as an object key ({ RS256: ... }) or as an unquoted setting value.
    _r("jwt-rsa", "RSA", Usage.SIGNATURE,
       r"['\"](?:RS|PS)(?:256|384|512)['\"]|\b(?:RS|PS)(?:256|384|512)\s*:(?!:)"
       r"|\balg\w*\s*[:=]\s*\[?\s*(?:RS|PS)(?:256|384|512)\b", CFG),
    _r("jwt-ecdsa", None, Usage.SIGNATURE,
       r"['\"](?P<alg>ES256|ES384|ES512)['\"]|\b(?P<alg2>ES256|ES384|ES512)\s*:(?!:)"
       r"|\balg\w*\s*[:=]\s*\[?\s*(?P<alg3>ES256|ES384|ES512)\b", CFG),
    _r("jwt-eddsa", "Ed25519", Usage.SIGNATURE,
       r"['\"]EdDSA['\"]|\bEdDSA\s*:(?!:)|\balg\w*\s*[:=]\s*\[?\s*EdDSA\b", CFG),
    _r("curve-nist", "ECC", Usage.UNKNOWN,
       r"['\"](?:P-|secp|prime|nistp)(?P<bits>256|384|521)(?:r1|v1)?['\"]"),
    # An RSA-OAEP scheme named in an identifier or setting (Rsa2048_OaepSha1_B64, RSA_OAEP_4096_SHA256): code that
    # hands encryption to a library or SDK often shows it only as such a name. Before rsa-size, which skips these.
    _r("rsa-oaep-name", "RSA", Usage.ENCRYPTION,
       r"(?i)\brsa[_-]?(?P<bits>1024|2048|3072|4096)[_-]?oaep|\brsa[_-]?oaep[_-]?(?P<bits2>1024|2048|3072|4096)(?!\d)"),
    # The size may be glued to a name by an underscore (RSA_4096_SIGN, Rsa2048_B64), where \b would not end it.
    _r("rsa-size", "RSA", Usage.UNKNOWN, r"(?i)\brsa[:_-]?(?P<bits>1024|2048|3072|4096)(?!\d)(?![_-]?oaep)", KEY),
    _r("kms-ecc", "ECC", Usage.UNKNOWN, r"\bECC_NIST_P(?P<bits>256|384|521)\b", KEY),
    _r("secp256k1", "ECDSA", Usage.SIGNATURE, r"\bECC_SECG_P256K1\b|\bsecp256k1\b", KEY),
    _r("ssh-keygen", None, Usage.SIGNATURE, r"ssh-keygen\b[^\n]*?-t\s+(?P<alg>rsa|ecdsa|ed25519|dsa)\b", KEY),
    # Bare version names only in configuration: in code they are as often a lookup table or a
    # log label as a setting. Code is matched on the APIs that set a version.
    _r("legacy-tls", "Legacy TLS", Usage.UNKNOWN,
       r"\b(?:SSLv3|TLSv1(?:[._][01])?)(?![.\d_])|\btls1[._][01]\b|\bTLS1[01]\b", CFG, files="config"),
    _r("legacy-tls-api", "Legacy TLS", Usage.UNKNOWN,
       r"\bVersionTLS1[01]\b|PROTOCOL_(?:TLSv1(?:_1)?|SSLv3)\b"
       r"|_version\s*=\s*(?:ssl\.)?TLSVersion\.(?:TLSv1(?:_1)?|SSLv3)\b"
       r"|\b(?:min|max)Version\s*:\s*['\"](?:TLSv1(?:\.1)?|SSLv3)['\"]|SSLContext\.getInstance\(\"(?:TLSv1(?:\.1)?|SSLv3)\"",
       CFG, files="code"),
    # The lowest version the linked library allows: TLS 1.0 on some builds and security levels. Low confidence.
    _r("tls-lowest-floor", "Legacy TLS", Usage.UNKNOWN,
       r"\bminimum_version\s*=\s*(?:ssl\.)?TLSVersion\.MINIMUM_SUPPORTED\b", CFG, files="code"),
    # Private keys: the header only. Their presence in a repository is itself worth knowing.
    _r("private-key", None, Usage.UNKNOWN, r"-----BEGIN (?P<alg>RSA|EC|DSA) PRIVATE KEY-----", KEY),
    # Configuration that lists algorithms
    ListRule("sshd-kex", re.compile(r"^\s*KexAlgorithms\s+[+\-^]?(?P<list>\S+)"), ",", ssh_kex, Usage.KEY_EXCHANGE),
    ListRule("sshd-hostkey", re.compile(r"^\s*(?:HostKeyAlgorithms|PubkeyAcceptedAlgorithms)\s+[+\-^]?(?P<list>\S+)"),
             ",", ssh_host_key, Usage.SIGNATURE),
    ListRule("tls-groups", re.compile(
        r"\bssl_ecdh_curve\s+(?P<list>[\w:\-]+)|\bssl_conf_command\s+(?:Groups|Curves)\s+(?P<list2>[\w:\-]+)"
        r"|\bSSLOpenSSLConfCmd\s+(?:Groups|Curves)\s+(?P<list3>[\w:\-]+)|^\s*(?:Groups|Curves)\s*=\s*(?P<list4>[\w:\-]+)"),
        ":", _tls_group, Usage.KEY_EXCHANGE),
    # Caddy (curves x25519 secp256r1) and Envoy (ecdh_curves: [X25519MLKEM768, X25519]).
    ListRule("caddy-curves", re.compile(r"^\s*curves\s+(?P<list>[\w ]+?)\s*$"), " ", _tls_group, Usage.KEY_EXCHANGE),
    ListRule("envoy-curves", re.compile(r"\becdh_curves\s*:\s*\[(?P<list>[^\]]+)\]"), ",",
             lambda n: _tls_group(n.strip(" '\"")), Usage.KEY_EXCHANGE),
]
_LIST_MAPPERS = {r.id: r.mapper for r in RULES if isinstance(r, ListRule)}


# Python's hashlib takes usedforsecurity=False for a digest that protects nothing (an identifier, a cache
# key); FIPS builds refuse MD5 and SHA-1 without it. That is a claim the code makes, like a describes-crypto
# marker, so it is handled the same way: not a finding, but listed with this reason where a reviewer sees it.
NOT_FOR_SECURITY = "usedforsecurity=False: the code declares this hash is not used for security"
_DECLARABLE = re.compile(r"\bhashlib\.(?:md5|sha1)\s*\(")
# The value must be exactly False, ending at a comma or the call's closing parenthesis: `False if f else True`
# and `False or True` are True at run time, and a name (`=flag`) is not followed, so those stay findings.
_KEYWORD = re.compile(r"\busedforsecurity\s*=\s*False\s*(?:,|\Z)")
_CALL_LINES = 20  # how far a call's arguments are followed over later lines


def declared_not_for_security(code: list[str], index: int, token: str) -> bool:
    """Whether the hashlib.md5/sha1 call matched as ``token`` on ``code[index]`` passes usedforsecurity=False
    as one of its own arguments, on any line up to its closing parenthesis. Strings are skipped, so a
    parenthesis inside one does not end the call; anything the walk cannot follow counts as not declared,
    so the hash stays a finding."""
    start = code[index].find(token)
    opened = _DECLARABLE.match(code[index], start) if start >= 0 else None
    if opened is None:
        return False
    text = "\n".join([code[index][opened.end():], *code[index + 1:index + _CALL_LINES]])
    depth, quote, i, top = 1, "", 0, []
    while i < len(text) and depth:
        c = text[i]
        if quote:
            if c == "\\":
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif depth == 1:
            top.append(c)
        if depth == 1 and c in "([{)]}'\"" and not quote:
            top.append(" ")  # keep tokens at the call's own level apart from nested ones
        i += 1
    return depth == 0 and _KEYWORD.search("".join(top)) is not None


def scan_line(line: str, files: str = "code") -> list[Hit]:
    """Hits on one line of a "code" or "config" file, one per algorithm (the first rule wins)."""
    out: dict[str, Hit] = {}
    for rule in RULES:
        if rule.files in ("any", files):
            for hit in rule.hits(line):
                out.setdefault(hit[1], hit)
    if "ECC" in out and {"ECDSA", "ECDH", "ES256", "ES384", "ES512"} & out.keys():
        del out["ECC"]  # the curve named beside a specific use is that use's curve, not another key
    if any(hit[0] == "tls-curve" for hit in out.values()):
        out.pop(TLS_CONTEXT, None)  # the code names the group, so the key exchange is known
    return list(out.values())
# qsentinel: describes-crypto-end


def is_non_production(relative: PurePath, tests_target: bool = False) -> bool:
    """Tests, examples, scripts and fixtures, judged by file name and by the folders above the file below the
    target; or every file, when the target itself is a tests folder (``is_tests_target``). Findings marked here
    are listed apart and leave the score: a production file wrongly marked is a risk hidden, so folders above
    the target are not looked at (a checkout may sit anywhere, under a folder that happens to be called test)."""
    return tests_target or any(non_production_dir(p) for p in relative.parts[:-1]) or \
        bool(NON_PRODUCTION_FILE.search(relative.name)) or \
        (relative.suffix.lower() in CERTIFICATES and bool(NON_PRODUCTION_CERTIFICATE.search(relative.name)))


def non_production_dir(name: str) -> bool:
    """Whether a folder of this name holds tests, examples, benchmarks, seeders or other code that is not shipped."""
    return name.lower() in NON_PRODUCTION_DIRS or bool(NON_PRODUCTION_DIR_NAME.match(name))


def is_tests_target(root: Path, options: dict) -> bool:
    """Whether the target folder's own name marks all of it as tests (issue #113): a manifest that scopes
    repo/tests as its own path reads tests/docker/Dockerfile as docker/Dockerfile. Only the clear test names of
    TEST_TARGET_NAMES count, and a target's ``production: true`` option turns it off."""
    return options.get(PRODUCTION) is not True and root.resolve().name.lower() in TEST_TARGET_NAMES


def tests_target_limitation(root: Path) -> str:
    """The limitation a collector reports for a target ``is_tests_target`` marks, so it is never silent."""
    return (f"The target folder is named {root.resolve().name!r}: everything found in it is counted as test code, "
            "listed apart from production and left out of the score. If it ships, set `production: true` in "
            "the target's options.")


def _native_image_shape(text: str) -> bool:
    """JSON in the shape of native-image configuration: a non-empty list of entries that each name a class and
    use only native-image keys, or a non-empty object whose every key is a native-image section. An empty list
    or object names nothing, so it is read like any file (and has nothing to find); invalid or too deeply
    nested JSON is read too."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return False
    if isinstance(data, dict):
        return bool(data) and data.keys() <= _NATIVE_IMAGE_TOP
    return isinstance(data, list) and bool(data) and all(
        isinstance(e, dict) and bool(e.keys() & _NATIVE_IMAGE_NAMES) and e.keys() <= _NATIVE_IMAGE_ENTRY for e in data)


def _keep_rules(text: str) -> bool:
    """ProGuard or R8 rules: see _KEEP_OPTION and _KEEP_RULE."""
    lines = [line.strip() for line in re.sub(r"\{[^{}]*\}", "", re.sub(r"#.*", "", text)).splitlines()]
    lines = [line for line in lines if line]
    return bool(lines) and all(_KEEP_OPTION.match(line) for line in lines) and any(_KEEP_RULE.match(line) for line in lines)


def lists_classes(relative: PurePath, text: str) -> bool:
    """A file that lists class names for a build tool rather than using them (see NATIVE_IMAGE_CONFIGS): a
    .json or .properties file under META-INF/native-image/; a file with a native-image configuration name
    holding JSON of that shape; or a file named for ProGuard or R8 holding only their rules."""
    parts = [p.lower() for p in relative.parts[:-1]]
    if relative.suffix.lower() in NATIVE_IMAGE_DIR_SUFFIXES and any(
            a == "meta-inf" and b == "native-image" for a, b in zip(parts, parts[1:], strict=False)):
        return True
    if KEEP_RULES.search(relative.name):
        return _keep_rules(text)
    return relative.name.lower() in NATIVE_IMAGE_CONFIGS and _native_image_shape(text)


def named(paths: list[str]) -> str:
    """Up to MAX_NAMED paths in sorted order, then how many more: the walk's folder order depends on the file
    system, so without sorting, which paths are named would differ between machines."""
    paths = sorted(paths)
    more = len(paths) - MAX_NAMED
    return ", ".join(paths[:MAX_NAMED]) + (f" and {more} more" if more > 0 else "")


# The option the pipeline sets for `--diff`: the changed files under the target, relative to it, in POSIX form.
ONLY = "only"


def only_files(options: dict) -> frozenset[PurePosixPath] | None:
    """The files `--diff` limits a code collector to, or None for a full scan."""
    return None if (only := options.get(ONLY)) is None else frozenset(PurePosixPath(_nfc(p)) for p in only)


def _nfc(name: str) -> str:
    """Names compared in NFC: git on macOS reports them composed, the file system may hold them decomposed."""
    return unicodedata.normalize("NFC", name)


def iter_source_files(root: Path, exclude: frozenset[Path] = frozenset(),
                      unread: Counter[str] | None = None, only: frozenset[PurePosixPath] | None = None) -> Iterator[Path]:
    """Files to scan. Source files in languages it does not read are counted in ``unread``, by extension. With
    ``only`` (``--diff``), just those files, relative to ``root``: the rest of the walk, excludes and skipped
    folders included, is the same, so a changed file is read exactly as a full scan reads it. A file in ``only``
    the walk never reaches, outside the folders it skips, fails the scan: it would otherwise go unread unnoticed."""
    if not root.is_dir():
        raise FileNotFoundError(f"{root} is not a directory")
    reached: set[PurePosixPath] = set()
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath).relative_to(root)
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and here / d not in exclude]
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if only is not None:
                if (relative := PurePosixPath(_nfc((here / filename).as_posix()))) not in only:
                    continue
                reached.add(relative)
            if path.suffix.lower() in CODE | CONFIG | CERTIFICATES or path.name in CONFIG_NAMES \
                    or path.name.endswith(CONFIG_SUFFIX_NAMES):
                yield path
            elif unread is not None and path.suffix.lower() in UNREAD_SOURCE:
                unread[path.suffix.lower()] += 1
    if only is not None and (missed := sorted(str(p) for p in only - reached if not any(
            part in SKIP_DIRS for part in p.parts[:-1]) and not any(Path(q) in exclude for q in p.parents))):
        raise FileNotFoundError(f"changed file(s) the scan did not reach: {', '.join(missed)}")


class NotRead(ValueError):
    """A notebook whose code cells cannot be read as Python: another language, or not notebook JSON."""


_SCRIPT = re.compile(r"<script\b[^>]*>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_NOT_LINE_BREAK = re.compile(r"[^\n\r\v\f\x1c-\x1e\x85  ]")  # str.splitlines() breaks on these


class _At(str):
    """A JSON string value, with the offset of its opening quote in the document."""

    at: int


def _string_at(s: str, end: int, strict: bool = True) -> tuple[str, int]:
    value, stop = json.decoder.scanstring(s, end, strict)  # type: ignore[attr-defined]
    out = _At(value)
    out.at = end - 1
    return out, stop


def _notebook(text: str) -> tuple[str, list[str]]:
    """The code cells of a Jupyter notebook as Python, and each line's location within the file:
    ``<line of the .ipynb file>`` followed by ``(cell <n>, line <m>)``, both counted from 1, n among all
    cells as the notebook shows them. The file line is where the source line is stored, so the location
    opens at the code in an editor and stays a file:line for the CBOM; the cell and line say where it is
    in the notebook. Markdown and raw cells, and outputs, are left out."""
    decoder = json.JSONDecoder()
    decoder.parse_string = _string_at  # type: ignore[attr-defined]
    decoder.scan_once = json.scanner.py_make_scanner(decoder)  # type: ignore[attr-defined]
    try:
        notebook = decoder.decode(text)
    except ValueError as e:
        raise NotRead("not valid JSON") from e
    cells = notebook.get("cells") if isinstance(notebook, dict) else None
    if not isinstance(cells, list):
        raise NotRead("no cells (not an nbformat 4 notebook)")
    meta = notebook.get("metadata") or {}
    language = ((meta.get("kernelspec") or {}).get("language") or (meta.get("language_info") or {}).get("name")
                or "python")
    if not str(language).lower().startswith("python"):
        raise NotRead(f"its language is {language}")
    lines: list[str] = []
    places: list[str] = []
    for n, cell in enumerate(cells, 1):
        if not isinstance(cell, dict) or cell.get("cell_type") != "code":
            continue
        source = cell.get("source", [])
        parts = [p for p in ([source] if isinstance(source, str) else source) if isinstance(p, _At)]
        starts, offset = [], 0  # (offset in the cell's code, line of the file) of each stored string
        for part in parts:
            starts.append((offset, text.count("\n", 0, part.at) + 1))
            offset += len(part)
        offset = 0
        for m, piece in enumerate("".join(parts).splitlines(keepends=True), 1):
            owner = next(line for start, line in reversed(starts) if start <= offset)
            lines.append(piece.splitlines()[0])
            places.append(f"{owner} (cell {n}, line {m})")
            offset += len(piece)
    return "\n".join(lines), places


def readable(path: Path, text: str) -> tuple[str, list[str] | None]:
    """What of a file is read as code, and for a notebook the location of each of its lines (else None:
    line n is at n). A .vue or .svelte component's <script> blocks, read as JavaScript or TypeScript, with
    everything else (template, markup, style) blanked so the line numbers stay those of the file. A
    notebook's code cells (see ``_notebook``); raises NotRead for one that cannot be read as Python. Any
    other file as it is."""
    suffix = path.suffix.lower()
    if suffix in SCRIPT_BLOCKS:
        out, end = [], 0
        for m in _SCRIPT.finditer(text):
            out += [_NOT_LINE_BREAK.sub("", text[end:m.start(1)]), m.group(1)]
            end = m.end(1)
        return "".join([*out, _NOT_LINE_BREAK.sub("", text[end:])]), None
    if suffix in NOTEBOOKS:
        return _notebook(text)
    return text, None


@register
class SourceCodeCollector(Collector):
    name = "source_code"
    kind = "path"
    fix_route = FixRoute.CODE_CHANGE
    reads_code = True

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        root = Path(target)
        exclude = frozenset(Path(p) for p in options.get("exclude", []))
        out: list[Observation] = []
        skipped = unreadable = not_for_security = 0
        class_lists: list[str] = []
        tests_target = is_tests_target(root, options)
        unread: Counter[str] = Counter()
        notebooks: list[str] = []  # "file (why)" for each notebook not read
        tally = markers.Tally()
        for path in iter_source_files(root, exclude, unread, only_files(options)):
            if path.stat().st_size > MAX_BYTES:
                skipped += 1
                continue
            relative = PurePosixPath(path.relative_to(root).as_posix())  # a location reads the same on Windows
            non_production = is_non_production(relative, tests_target)
            try:
                text, places = readable(path, path.read_text(encoding="utf-8", errors="ignore"))
            except NotRead as e:
                notebooks.append(f"{relative} ({e})")
                continue
            if lists_classes(relative, text):
                class_lists.append(str(relative))
                continue

            def at(lineno: int, places: list[str] | None = places) -> str:
                return places[lineno - 1] if places else str(lineno)

            found, bad = self._pem(target, relative, text, at)
            unreadable += bad
            out += [o.model_copy(update={"non_production": non_production}) for o in found]
            files = "code" if path.suffix.lower() in CODE else "config"
            names_edwards = EDWARDS.search(text) is not None
            lines, marks = markers.read(path, text)
            tally.add_problems(relative, marks, at)
            # Groups set in code that runs: not in a comment, and not where a marker says the code only
            # describes cryptography.
            pins_groups = any(PINS_GROUPS.search(line.code) for lineno, line in enumerate(lines, 1)
                              if marks.reason(lineno) is None)
            gunicorn = GUNICORN_CONFIG.search(path.name) is not None
            seen_context = openssl_conf = False
            code = [line.code for line in lines]
            for lineno, line in enumerate(lines, 1):
                reason = marks.reason(lineno)
                if not seen_context and reason is None and SETS_OPENSSL_CONF.search(line.code):
                    openssl_conf = True
                # Code; code-like text in a comment carried from an earlier line (maybe a misread string,
                # so reported, at low confidence); and comment text, listed as mentions.
                used = [("code", h) for h in scan_line(line.code, files)] + \
                    [("suspect", h) for h in scan_line(line.suspect, files)]
                mentions = scan_line(line.comment, files) if line.comment != line.code else []
                tally.in_comments += len(mentions)
                tally.suppressed += len(used) if reason is not None else 0
                for kind, (rule_id, algorithm, usage, bits, token, route) in used + [("comment", h) for h in mentions]:
                    in_comment = kind == "comment"
                    if rule_id == "tls-server-gunicorn" and not gunicorn:
                        continue
                    guessed = (rule_id == "node-eddsa" and not names_edwards) or kind == "suspect" \
                        or rule_id == "tls-lowest-floor"
                    if algorithm == TLS_CONTEXT and not in_comment:
                        seen_context = True
                    if algorithm == TLS_CONTEXT and (pins_groups or openssl_conf):
                        algorithm = TLS_PINNED
                        # The configuration file is not read: it may set the groups, or something else.
                        guessed = guessed or not pins_groups
                    if files == "code" and route is FixRoute.CONFIGURATION:
                        route = FixRoute.CODE_CHANGE  # a setting written in code changes with the code
                    why = None if in_comment else reason
                    if why is None and kind == "code" and rule_id == "hash" \
                            and declared_not_for_security(code, lineno - 1, token):
                        why = NOT_FOR_SECURITY
                        not_for_security += 1
                    out.append(Observation(
                        collector=self.name, target=target, location=f"{relative}:{at(lineno)}",
                        algorithm_raw=algorithm, usage=usage, key_bits=bits, fix_route=route,
                        protocol="TLS" if algorithm in (TLS_CONTEXT, TLS_PINNED) else None,
                        role=TLS_ROLES.get(rule_id),
                        confidence=Confidence.LOW if guessed or in_comment else Confidence.MEDIUM,
                        # Rule id and matched token only: the source line itself may hold secrets.
                        evidence=f"rule:{rule_id} match:{token}", non_production=non_production,
                        suppressed=why, in_comment=in_comment,
                    ))
        limitations = [
            "Pattern-based: misses cryptography reached through wrappers, reflection or configuration.",
            "Shows what code and configuration could use, not what runs in production.",
            "Dependencies are not resolved: cryptography inside third-party libraries is not attributed.",
            "Tests, examples and scripts are recognised by path and file name; other non-production code is not.",
            *tally.limitations(),
        ]
        if unread:
            listed = ", ".join(f"{ext} ({n})" for ext, n in sorted(unread.items(), key=lambda kv: (-kv[1], kv[0])))
            limitations.append(
                f"NOT READ: {sum(unread.values())} source file(s) in languages this collector does not read: {listed}. "
                "Cryptography in them is not in this report; review them by hand or with another tool."
            )
        if notebooks:
            limitations.append(f"NOT READ: {len(notebooks)} notebook(s) whose code cells could not be read as Python: "
                               f"{'; '.join(notebooks)}. Cryptography in them is not in this report.")
        if exclude:
            limitations.append(f"Excluded by the manifest: {', '.join(sorted(map(str, exclude)))}.")
        if skipped:
            limitations.append(f"{skipped} file(s) over {MAX_BYTES} bytes were skipped.")
        if unreadable:
            limitations.append(f"{unreadable} PEM certificate(s) or public key(s) could not be parsed.")
        if tests_target:
            limitations.append(tests_target_limitation(root))
        if class_lists:
            limitations.append(f"{len(class_lists)} file(s) listing class names for a build tool (GraalVM native-image "
                               "configuration, ProGuard or R8 rules) were not read: a class such as RSAPublicKey "
                               f"kept there is not a use of RSA. {named(class_lists)}.")
        if not_for_security:
            limitations.append(f"{not_for_security} MD5 or SHA-1 call(s) declared usedforsecurity=False were not "
                               "counted as findings; the report lists each, with the reason.")
        return out, limitations

    def _pem(self, target: str, relative: PurePath, text: str,
             at: Callable[[int], str] = str) -> tuple[list[Observation], int]:
        """Certificates and public keys in PEM form, wherever they appear. Returns (found, unparsable)."""
        out: list[Observation] = []
        bad = 0
        for m in PEM.finditer(text):
            # Inside a JSON or code string the line breaks are the two characters \\n.
            body = re.sub(r"\s", "", m.group(2).replace("\\n", "").replace("\\r", ""))
            if not re.fullmatch(r"[A-Za-z0-9+/]{40,}={0,2}", body):
                continue  # a placeholder, template or pattern that looks for PEM text, not a key
            where = f"{relative}:{at(text.count(chr(10), 0, m.start()) + 1)}"
            try:
                der = base64.b64decode(body, validate=True)
                if m.group(1) == "CERTIFICATE":
                    cert = x509.load_der_x509_certificate(der)
                    found = [(alg, bits, f"certificate {what}", FixRoute.CERTIFICATE_REISSUE,
                              f"certificate, expires {cert.not_valid_after_utc.date()}")
                             for alg, bits, what in certificate_findings(cert)]
                else:
                    alg, bits = public_key_algorithm(load_der_public_key(der))
                    found = [(alg, bits, "public key", FixRoute.KEY_REPLACEMENT, "PEM public key")]
            except (ValueError, binascii.Error, TypeError):
                bad += 1
                continue
            for alg, bits, what, route, evidence in found:
                out.append(Observation(
                    collector=self.name, target=target, location=f"{where} ({what})", algorithm_raw=alg,
                    usage=Usage.SIGNATURE if what.startswith("certificate") else Usage.UNKNOWN,
                    key_bits=bits, confidence=Confidence.MEDIUM, evidence=evidence, fix_route=route,
                ))
        return out, bad
