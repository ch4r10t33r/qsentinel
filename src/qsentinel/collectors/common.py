"""Helpers shared by the collectors that read TLS handshakes or log files."""

from __future__ import annotations

import gzip
import re
import warnings
from pathlib import Path
from typing import IO

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dh, dsa, ec, ed448, ed25519, rsa, x448, x25519

from ..models import Confidence, FixRoute, Usage

# SSH names that negotiate protocol behaviour rather than an algorithm.
_SSH_PSEUDO = ("ext-info-", "kex-strict-")
_SSH_DH_GROUP_BITS = {"1": 1024, "14": 2048, "15": 3072, "16": 4096, "17": 6144, "18": 8192}


def open_text(path: Path) -> IO[str]:
    opener = gzip.open if path.suffix == ".gz" else open
    return opener(path, "rt", encoding="utf-8", errors="ignore")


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


# qsentinel: describes-crypto-begin classifies algorithm names and parsed keys; nothing here signs, encrypts or agrees keys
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

    if m := re.search(r"AES_?(128|256)", name):  # the AEAD mode is named so the CBOM can call it ae
        mode = "-GCM" if "_GCM" in name else "-CCM" if "_CCM" in name else ""
        bulk = f"AES-{m.group(1)}{mode}"
    elif "CHACHA20" in name:
        bulk = "ChaCha20-Poly1305" if "POLY1305" in name else "ChaCha20"
    elif "3DES" in name:
        bulk = "3DES"
    elif "RC4" in name:
        bulk = "RC4"
    else:
        bulk = suite
    out.append((bulk, Usage.ENCRYPTION, Confidence.HIGH))
    return out


def ssh_kex(name: str) -> tuple[str, int | None] | None:
    """SSH key-exchange method name -> (algorithm, key bits). None for protocol pseudo-names."""
    if name.startswith(_SSH_PSEUDO):
        return None
    if "mlkem768x25519" in name:
        return "X25519MLKEM768", None
    if "mlkem" in name:
        return "ML-KEM", None
    if "sntrup" in name:
        return "sntrup761x25519", None
    if name.startswith("curve25519"):
        return "X25519", None
    if name.startswith("curve448"):
        return "X448", None
    if m := re.match(r"ecdh-sha2-nistp(\d+)", name):
        return "ECDH", int(m.group(1))
    if m := re.match(r"diffie-hellman-group(\d+)-", name):
        return "DH", _SSH_DH_GROUP_BITS.get(m.group(1))
    if name.startswith("diffie-hellman"):
        return "DH", None  # group exchange: size chosen per connection
    return name, None


def ssh_host_key(name: str) -> tuple[str, int | None] | None:
    """SSH host-key or signature algorithm name -> (algorithm, key bits)."""
    if name.startswith(_SSH_PSEUDO):
        return None
    if "ed25519" in name:
        return "Ed25519", None
    if "ed448" in name:
        return "Ed448", None
    if m := re.search(r"ecdsa-sha2-nistp(\d+)", name):  # the curve is in the name: nistp256 is P-256
        return _ECDSA_ON.get(f"secp{m.group(1)}r1", "ECDSA"), int(m.group(1))
    for token, algorithm in (("rsa", "RSA"), ("dss", "DSA")):
        if token in name:
            return algorithm, None  # RSA names carry the hash, not the key size
    return name, None


def ssh_cipher(name: str) -> str:
    if m := re.match(r"aes(128|192|256)(-gcm)?", name):  # aes128-gcm@openssh.com is AEAD; aes128-ctr is not
        return f"AES-{m.group(1)}" + ("-GCM" if m.group(2) else "")
    if name.startswith("chacha20"):
        return "ChaCha20-Poly1305" if "poly1305" in name else "ChaCha20"
    return "3DES" if name.startswith("3des") else name


def ssh_findings(kex: str | None, host_key: str | None, cipher: str | None) -> list[tuple[str, Usage, int | None, str, FixRoute]]:
    """(algorithm, usage, key bits, name as recorded, fix route) for one SSH connection's negotiated algorithms,
    as a sensor or SIEM records them. A host key is replaced, not reconfigured."""
    out = []
    for value, mapper, usage, route in (
        (kex, ssh_kex, Usage.KEY_EXCHANGE, FixRoute.CONFIGURATION),
        (host_key, ssh_host_key, Usage.SIGNATURE, FixRoute.KEY_REPLACEMENT),
        (cipher, lambda n: (ssh_cipher(n), None), Usage.ENCRYPTION, FixRoute.CONFIGURATION),
    ):
        if value and (mapped := mapper(value)):
            out.append((mapped[0], usage, mapped[1], value, route))
    return out


def public_key_algorithm(key: object) -> tuple[str, int | None]:
    """(algorithm, key bits) of a parsed public key. An EC key alone does not say whether it signs
    or agrees keys, so it is reported as ECC."""
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECC", key.key_size
    with warnings.catch_warnings():  # the library warns on merely naming DSA and DH
        warnings.simplefilter("ignore")
        if isinstance(key, dsa.DSAPublicKey):
            return "DSA", key.key_size
        if isinstance(key, dh.DHPublicKey):
            return "DH", key.key_size
    for kind, name in ((ed25519.Ed25519PublicKey, "Ed25519"), (ed448.Ed448PublicKey, "Ed448"),
                       (x25519.X25519PublicKey, "X25519"), (x448.X448PublicKey, "X448")):
        if isinstance(key, kind):
            return name, None
    if ml_dsa := re.fullmatch(r"MLDSA(44|65|87)PublicKey", type(key).__name__):  # by name: newer cryptography only
        return f"ML-DSA-{ml_dsa[1]}", None
    return type(key).__name__, None


# ECDSA on a curve the knowledge base names (see ECDSA's variants in algorithms.yaml); any other curve stays ECDSA.
_ECDSA_ON = {"secp256r1": "ECDSA-P256", "secp384r1": "ECDSA-P384", "secp521r1": "ECDSA-P521"}


def certificate_findings(cert: x509.Certificate) -> list[tuple[str, int | None, str]]:
    """(algorithm, key bits, what) for a certificate's own key and the issuer's signature on it."""
    key = cert.public_key()
    name, bits = public_key_algorithm(key)
    if name == "ECC":  # a certificate key signs; on a NIST curve it is named, so the CBOM can give the curve
        name = _ECDSA_ON.get(key.curve.name, "ECDSA") if isinstance(key, ec.EllipticCurvePublicKey) else "ECDSA"
    own = (name, bits)
    sig = cert.signature_algorithm_oid._name
    lowered = sig.lower()
    issuer = "RSA" if "rsa" in lowered else "ECDSA" if "ecdsa" in lowered else "Ed25519" if "ed25519" in lowered else sig
    return [(own[0], own[1], "certificate key"), (issuer, None, "issuer signature")]
# qsentinel: describes-crypto-end
