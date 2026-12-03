"""Helpers shared by the collectors that read TLS handshakes or log files."""

from __future__ import annotations

import gzip
import re
from pathlib import Path

from ..models import Confidence, Usage


def open_text(path: Path):
    opener = gzip.open if path.suffix == ".gz" else open
    return opener(path, "rt", errors="ignore")


def log_files(target: str) -> list[Path]:
    root = Path(target)
    if root.is_file():
        return [root]
    if not root.is_dir():
        raise FileNotFoundError(f"{target} does not exist")
    return sorted(p for p in root.rglob("*") if p.is_file())


def normalise_protocol(protocol: str) -> str:
    """Zeek writes TLSv13 where everything else writes TLSv1.3."""
    return f"{protocol[:5]}.{protocol[5:]}" if re.fullmatch(r"TLSv1\d", protocol) else protocol


def suite_findings(suite: str, protocol: str, group: str | None = None) -> list[tuple[str, Usage, Confidence]]:
    """Break a negotiated cipher suite (IANA or OpenSSL spelling) into (algorithm, usage, confidence).

    ``group`` is the key-exchange group when the source recorded it. TLS 1.3 suite names do not
    carry one, so without it the key exchange is reported as unknown rather than guessed.
    """
    name = suite.upper().replace("-", "_").removeprefix("TLS_")
    tls13 = normalise_protocol(protocol).endswith("1.3")
    out = []

    if group:
        out.append((group, Usage.KEY_EXCHANGE, Confidence.HIGH))
    elif tls13:
        out.append(("unknown", Usage.KEY_EXCHANGE, Confidence.LOW))
    if not tls13:
        kex = "ECDH" if name.startswith("ECDHE_") else "DH" if name.startswith("DHE_") else "RSA"
        if not group:
            out.append((kex, Usage.KEY_EXCHANGE, Confidence.HIGH))
        auth_part = name if kex == "RSA" else name.split("_", 1)[1]
        if auth_part.startswith("ECDSA"):
            out.append(("ECDSA", Usage.SIGNATURE, Confidence.HIGH))
        elif auth_part.startswith("RSA") or kex == "RSA":
            out.append(("RSA", Usage.SIGNATURE, Confidence.HIGH))

    if m := re.search(r"AES_?(128|256)", name):
        bulk = f"AES-{m.group(1)}"
    elif "CHACHA20" in name:
        bulk = "ChaCha20"
    elif "3DES" in name:
        bulk = "3DES"
    else:
        bulk = suite
    out.append((bulk, Usage.ENCRYPTION, Confidence.HIGH))
    return out
