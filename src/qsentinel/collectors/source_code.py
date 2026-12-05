"""Passive discovery: pattern scan of a source tree for cryptography in code, configuration and files.

Deliberately simple. It is the reference implementation of the collector contract; a
Semgrep- or CodeQL-backed collector should replace it for real engagements. It reads code,
configuration (sshd, nginx, Apache, OpenSSL, Terraform, JWT settings) and certificate files,
whose keys it parses. Private key files are recognised by their header and never parsed.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from cryptography import x509

from ..models import Confidence, FixRoute, Observation, Usage
from . import Collector, register
from .common import certificate_findings, ssh_host_key, ssh_kex

CODE = {".py", ".java", ".kt", ".go", ".c", ".h", ".cc", ".cpp", ".cs", ".js", ".ts", ".rs", ".rb", ".php", ".swift"}
CONFIG = {".yaml", ".yml", ".json", ".toml", ".conf", ".cnf", ".cfg", ".ini", ".tf", ".properties", ".xml"}
CERTIFICATES = {".pem", ".crt", ".cer"}
CONFIG_NAMES = {"sshd_config", "ssh_config", "Dockerfile"}
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "__pycache__", ".terraform"}
MAX_BYTES = 1_000_000
COMMENT = re.compile(r"^\s*(#|//|\*|/\*|;)")
# Key size stated next to an RSA or DH call, e.g. key_size=2048, -b 4096, modulusLength: 3072.
SIZE = re.compile(r"(?:key_?size|modulusLength|keysize|-b)\s*[=:]?\s*(\d{3,5})\b", re.IGNORECASE)
CURVE = re.compile(r"(?:SECP|P-?|nistp|prime)(256|384|521)", re.IGNORECASE)
# Names captured by a rule's "alg" group, mapped to knowledge-base names.
ALGORITHMS = {
    "rsa": "RSA", "ec": "ECC", "ecdsa": "ECDSA", "ed25519": "Ed25519", "x25519": "X25519",
    "dsa": "DSA", "dh": "DH", "es256": "ES256", "es384": "ES384", "es512": "ES512",
}

Hit = tuple[str, str, Usage, int | None, str, FixRoute]  # rule id, algorithm, usage, bits, token, route
Mapper = Callable[[str], tuple[str, int | None] | None]


@dataclass(frozen=True)
class Rule:
    """One pattern. Alternatives inside it may name their groups alg, alg2 (algorithm) and bits, bits2."""

    id: str
    algorithm: str | None  # None: taken from the "alg" group
    usage: Usage
    pattern: re.Pattern[str]
    route: FixRoute = FixRoute.CODE_CHANGE

    def hits(self, line: str) -> list[Hit]:
        out: list[Hit] = []
        for m in self.pattern.finditer(line):
            groups = {k: v for k, v in m.groupdict().items() if v}
            algorithm = self.algorithm or ALGORITHMS.get((groups.get("alg") or groups.get("alg2") or "").lower())
            if algorithm is None:
                continue
            bits = groups.get("bits") or groups.get("bits2") or _size_hint(algorithm, line)
            out.append((self.id, algorithm, self.usage, int(bits) if bits else None, m.group(0)[:40], self.route))
        return out


@dataclass(frozen=True)
class ListRule:
    """A configuration line listing algorithm names, each of which becomes its own hit."""

    id: str
    pattern: re.Pattern[str]  # every alternative captures the list in a group starting with "list"
    separator: str
    mapper: Mapper
    usage: Usage

    def hits(self, line: str) -> list[Hit]:
        m = self.pattern.search(line)
        if m is None:
            return []
        listed = next(v for k, v in m.groupdict().items() if v and k.startswith("list"))
        out: list[Hit] = []
        for name in (n.strip() for n in listed.split(self.separator)):
            if mapped := self.mapper(name):
                out.append((self.id, mapped[0], self.usage, mapped[1], name[:40], FixRoute.CONFIGURATION))
        return out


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


def _r(rid: str, algorithm: str | None, usage: Usage, pattern: str, route: FixRoute = FixRoute.CODE_CHANGE) -> Rule:
    return Rule(rid, algorithm, usage, re.compile(pattern), route)


CFG, KEY = FixRoute.CONFIGURATION, FixRoute.KEY_REPLACEMENT
RULES: list[Rule | ListRule] = [
    # Library calls
    _r("rsa", "RSA", Usage.UNKNOWN,
       r"\bRSA\.generate\(|rsa\.generate_private_key|getInstance\(\"RSA|rsa\.GenerateKey|RSA_generate_key"),
    _r("ecdsa", "ECDSA", Usage.SIGNATURE, r"\becdsa\.(Sign|GenerateKey)|ec\.ECDSA\(|with(ECDSA|ecdsa)|ECDSA_sign"),
    _r("ecdh", "ECDH", Usage.KEY_EXCHANGE, r"ec\.ECDH\(|getInstance\(\"ECDH|\becdh\.|createECDH\("),
    _r("x25519", "X25519", Usage.KEY_EXCHANGE, r"X25519PrivateKey|curve25519\.|nacl\.public|crypto_box"),
    _r("ed25519", "Ed25519", Usage.SIGNATURE, r"Ed25519PrivateKey|ed25519\.(GenerateKey|Sign|NewKeyFromSeed)|nacl\.signing"),
    _r("dh", "DH", Usage.KEY_EXCHANGE, r"getInstance\(\"(DH|DiffieHellman)\"|dh\.generate_parameters|createDiffieHellman\("),
    _r("ec-curve", "ECC", Usage.UNKNOWN, r"ec\.SECP(?P<bits>256|384|521)R1\(|elliptic\.P(?P<bits2>256|384|521)\(\)"),
    _r("keypair", None, Usage.UNKNOWN,
       r"generateKeyPair(?:Sync)?\(\s*['\"](?P<alg>rsa|ec|ed25519|x25519|dsa|dh)['\"]"
       r"|KeyPairGenerator\.getInstance\(\"(?P<alg2>EC)\""),
    _r("md5", "MD5", Usage.HASH, r"hashlib\.md5\b|getInstance\(\"MD5\"|\bmd5\.New\(|\bMD5_Init|createHash\(['\"]md5"),
    _r("sha1", "SHA-1", Usage.HASH, r"hashlib\.sha1\b|getInstance\(\"SHA-?1\"|\bsha1\.New\(|createHash\(['\"]sha1"),
    _r("aes", "AES", Usage.ENCRYPTION, r"algorithms\.AES\(|getInstance\(\"AES|aes\.NewCipher\(|AES\.new\("),
    _r("ml-kem", "ML-KEM", Usage.KEY_EXCHANGE, r"(?i)\bml[-_]?kem|\bkyber"),
    _r("hybrid-kex", "X25519MLKEM768", Usage.KEY_EXCHANGE, r"(?i)X25519MLKEM768|SecP256r1MLKEM768"),
    _r("ml-dsa", "ML-DSA", Usage.SIGNATURE, r"(?i)\bml[-_]?dsa|\bdilithium"),
    _r("slh-dsa", "SLH-DSA", Usage.SIGNATURE, r"(?i)\bslh[-_]?dsa|\bsphincs"),
    # Tokens and key specifications in code or configuration
    _r("jwt-rsa", "RSA", Usage.SIGNATURE, r"['\"](?:RS|PS)(?:256|384|512)['\"]", CFG),
    _r("jwt-ecdsa", None, Usage.SIGNATURE, r"['\"](?P<alg>ES256|ES384|ES512)['\"]", CFG),
    _r("jwt-eddsa", "Ed25519", Usage.SIGNATURE, r"['\"]EdDSA['\"]", CFG),
    _r("rsa-size", "RSA", Usage.UNKNOWN, r"(?i)\brsa[:_-]?(?P<bits>1024|2048|3072|4096)\b", KEY),
    _r("kms-ecc", "ECC", Usage.UNKNOWN, r"\bECC_NIST_P(?P<bits>256|384|521)\b", KEY),
    _r("secp256k1", "ECDSA", Usage.SIGNATURE, r"\bECC_SECG_P256K1\b|\bsecp256k1\b", KEY),
    _r("ssh-keygen", None, Usage.SIGNATURE, r"ssh-keygen\b[^\n]*?-t\s+(?P<alg>rsa|ecdsa|ed25519|dsa)\b", KEY),
    _r("legacy-tls", "Legacy TLS", Usage.UNKNOWN,
       r"\b(?:SSLv3|TLSv1(?:\.[01])?)(?![.\d])|\bVersionTLS1[01]\b|PROTOCOL_TLSv1(?:_1)?\b", CFG),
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
]


def scan_line(line: str) -> list[Hit]:
    return [hit for rule in RULES for hit in rule.hits(line)]


def iter_source_files(root: Path) -> Iterator[Path]:
    if not root.is_dir():
        raise FileNotFoundError(f"{root} is not a directory")
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in sorted(filenames):
            path = Path(dirpath) / filename
            if path.suffix in CODE | CONFIG | CERTIFICATES or path.name in CONFIG_NAMES:
                yield path


@register
class SourceCodeCollector(Collector):
    name = "source_code"
    kind = "path"
    fix_route = FixRoute.CODE_CHANGE

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        root = Path(target)
        out: list[Observation] = []
        skipped = unreadable = 0
        for path in iter_source_files(root):
            if path.stat().st_size > MAX_BYTES:
                skipped += 1
                continue
            relative = path.relative_to(root)
            text = path.read_text(errors="ignore")
            if path.suffix in CERTIFICATES and "BEGIN CERTIFICATE" in text:
                try:
                    out += self._certificates(target, relative, text)
                except ValueError:
                    unreadable += 1
            for lineno, line in enumerate(text.splitlines(), 1):
                for rule_id, algorithm, usage, bits, token, route in scan_line(line):
                    out.append(Observation(
                        collector=self.name, target=target, location=f"{relative}:{lineno}",
                        algorithm_raw=algorithm, usage=usage, key_bits=bits, fix_route=route,
                        confidence=Confidence.LOW if COMMENT.match(line) else Confidence.MEDIUM,
                        # Rule id and matched token only: the source line itself may hold secrets.
                        evidence=f"rule:{rule_id} match:{token}",
                    ))
        limitations = [
            "Pattern-based: misses cryptography reached through wrappers, reflection or configuration.",
            "Shows what code and configuration could use, not what runs in production.",
            "Dependencies are not resolved: cryptography inside third-party libraries is not attributed.",
        ]
        if skipped:
            limitations.append(f"{skipped} file(s) over {MAX_BYTES} bytes were skipped.")
        if unreadable:
            limitations.append(f"{unreadable} certificate file(s) could not be parsed.")
        return out, limitations

    def _certificates(self, target: str, relative: Path, text: str) -> list[Observation]:
        out = []
        for n, cert in enumerate(x509.load_pem_x509_certificates(text.encode()), 1):
            for algorithm, bits, what in certificate_findings(cert):
                out.append(Observation(
                    collector=self.name, target=target, location=f"{relative} (certificate {n}, {what})",
                    algorithm_raw=algorithm, usage=Usage.SIGNATURE, key_bits=bits, confidence=Confidence.MEDIUM,
                    evidence=f"certificate file, expires {cert.not_valid_after_utc.date()}",
                    fix_route=FixRoute.CERTIFICATE_REISSUE,
                ))
        return out
