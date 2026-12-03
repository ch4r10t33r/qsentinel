"""Active discovery: one TLS handshake per endpoint, recording what was negotiated."""

from __future__ import annotations

import re
import socket
import ssl

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from ..models import Confidence, Observation, Usage
from . import Collector, register


@register
class TLSEndpointCollector(Collector):
    name = "tls_endpoint"
    kind = "host"

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        host, _, port = target.partition(":")
        # Inventory, not trust evaluation: accept any certificate so self-signed estates are covered.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, int(port or 443)), timeout=options.get("timeout", 5)) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                cipher, version, _ = tls.cipher()
                cert = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
                group = tls.group() if hasattr(tls, "group") else None

        def obs(algorithm: str, usage: Usage, where: str, **kw) -> Observation:
            return Observation(
                collector=self.name, target=target, location=f"{target} ({where})",
                algorithm_raw=algorithm, usage=usage, protocol=version,
                confidence=kw.pop("confidence", Confidence.HIGH), evidence=kw.pop("evidence", cipher), **kw,
            )

        out, limitations = [], [
            "Only the suite this client negotiated is recorded; other suites the server accepts are not enumerated.",
            "Only the leaf certificate is inspected, not the full chain.",
        ]

        key = cert.public_key()
        if isinstance(key, rsa.RSAPublicKey):
            out.append(obs("RSA", Usage.SIGNATURE, "certificate key", key_bits=key.key_size))
        elif isinstance(key, ec.EllipticCurvePublicKey):
            out.append(obs("ECDSA", Usage.SIGNATURE, "certificate key", key_bits=key.key_size))
        elif isinstance(key, ed25519.Ed25519PublicKey):
            out.append(obs("Ed25519", Usage.SIGNATURE, "certificate key"))
        else:
            out.append(obs(type(key).__name__, Usage.SIGNATURE, "certificate key"))

        sig = cert.signature_algorithm_oid._name
        issuer_algo = "RSA" if "rsa" in sig.lower() else "ECDSA" if "ecdsa" in sig.lower() else sig
        out.append(obs(issuer_algo, Usage.SIGNATURE, "issuer signature", evidence=sig))

        if group:
            out.append(obs(group, Usage.KEY_EXCHANGE, "key exchange", evidence=group))
        elif version == "TLSv1.3":
            # TLS 1.3 suite names omit the key-exchange group and this Python cannot report it.
            out.append(obs("unknown", Usage.KEY_EXCHANGE, "key exchange", confidence=Confidence.LOW))
            limitations.append("TLS 1.3 key-exchange group not observable here; use a testssl.sh-based collector.")
        else:
            kex = "ECDH" if cipher.startswith("ECDHE") else "DH" if cipher.startswith("DHE") else "RSA"
            out.append(obs(kex, Usage.KEY_EXCHANGE, "key exchange"))

        if m := re.search(r"AES_?(128|256)", cipher):
            out.append(obs(f"AES-{m.group(1)}", Usage.ENCRYPTION, "bulk cipher"))
        elif "CHACHA20" in cipher:
            out.append(obs("ChaCha20", Usage.ENCRYPTION, "bulk cipher"))
        else:
            out.append(obs(cipher, Usage.ENCRYPTION, "bulk cipher"))
        return out, limitations
