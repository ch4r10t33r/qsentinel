"""Passive discovery: pattern scan of a source tree for cryptographic API usage.

Deliberately simple. It is the reference implementation of the collector contract; a
Semgrep- or CodeQL-backed collector should replace it for real engagements.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from ..models import Confidence, Observation, Usage
from . import Collector, register

EXTENSIONS = {".py", ".java", ".kt", ".go", ".c", ".h", ".cc", ".cpp", ".cs", ".js", ".ts", ".rs"}
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "dist", "build", "__pycache__"}
MAX_BYTES = 1_000_000
COMMENT = re.compile(r"^\s*(#|//|\*|/\*)")

# (rule id, algorithm, usage, pattern)
RULES = [
    ("rsa", "RSA", Usage.UNKNOWN,
     r"\bRSA\.generate\(|rsa\.generate_private_key|getInstance\(\"RSA|rsa\.GenerateKey|RSA_generate_key"),
    ("ecdsa", "ECDSA", Usage.SIGNATURE, r"\becdsa\.(Sign|GenerateKey)|ec\.ECDSA\(|with(ECDSA|ecdsa)|ECDSA_sign"),
    ("ecdh", "ECDH", Usage.KEY_EXCHANGE, r"ec\.ECDH\(|X25519PrivateKey|getInstance\(\"ECDH|\becdh\.|curve25519\."),
    ("dh", "DH", Usage.KEY_EXCHANGE, r"getInstance\(\"(DH|DiffieHellman)\"|dh\.generate_parameters"),
    ("md5", "MD5", Usage.HASH, r"hashlib\.md5\b|getInstance\(\"MD5\"|\bmd5\.New\(|\bMD5_Init"),
    ("sha1", "SHA-1", Usage.HASH, r"hashlib\.sha1\b|getInstance\(\"SHA-?1\"|\bsha1\.New\("),
    ("aes", "AES", Usage.ENCRYPTION, r"algorithms\.AES\(|getInstance\(\"AES|aes\.NewCipher\(|AES\.new\("),
    ("ml-kem", "ML-KEM", Usage.KEY_EXCHANGE, r"(?i)\bml[-_]?kem|\bkyber"),
    ("ml-dsa", "ML-DSA", Usage.SIGNATURE, r"(?i)\bml[-_]?dsa|\bdilithium"),
]
COMPILED = [(rid, algo, usage, re.compile(pattern)) for rid, algo, usage, pattern in RULES]


@register
class SourceCodeCollector(Collector):
    name = "source_code"
    kind = "path"

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        root = Path(target)
        if not root.is_dir():
            raise FileNotFoundError(f"{target} is not a directory")
        out, skipped = [], 0
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for filename in filenames:
                path = Path(dirpath) / filename
                if path.suffix not in EXTENSIONS:
                    continue
                if path.stat().st_size > MAX_BYTES:
                    skipped += 1
                    continue
                for lineno, line in enumerate(path.read_text(errors="ignore").splitlines(), 1):
                    for rule_id, algo, usage, pattern in COMPILED:
                        if match := pattern.search(line):
                            out.append(Observation(
                                collector=self.name, target=target,
                                location=f"{path.relative_to(root)}:{lineno}",
                                algorithm_raw=algo, usage=usage,
                                confidence=Confidence.LOW if COMMENT.match(line) else Confidence.MEDIUM,
                                # Rule id and matched token only: the source line itself may hold secrets.
                                evidence=f"rule:{rule_id} match:{match.group(0)[:40]}",
                            ))
        limitations = [
            "Pattern-based: misses cryptography reached through wrappers, reflection or configuration.",
            "Shows what code could use, not what runs in production.",
        ]
        if skipped:
            limitations.append(f"{skipped} file(s) over {MAX_BYTES} bytes were skipped.")
        return out, limitations
