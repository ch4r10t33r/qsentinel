"""Active discovery: one TLS handshake per endpoint, plus key-exchange probes for TLS 1.3."""

from __future__ import annotations

import socket
import ssl

from cryptography import x509

from ..models import Confidence, FixRoute, LocationKind, Observation, Usage
from . import Collector, register
from .common import certificate_findings, suite_findings
from .tls_probe import CLASSICAL, GROUPS, POST_QUANTUM, ProbeError, accepted_groups, probe


@register
class TLSEndpointCollector(Collector):
    name = "tls_endpoint"
    kind = "host"
    fix_route = FixRoute.CONFIGURATION
    location_kind = LocationKind.NETWORK

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        host, _, port_text = target.partition(":")
        port, timeout = int(port_text or 443), options.get("timeout", 5)
        # Inventory, not trust evaluation: accept any certificate so self-signed estates are covered.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock, \
                ctx.wrap_socket(sock, server_hostname=host) as tls:
            negotiated, der = tls.cipher(), tls.getpeercert(binary_form=True)
        if negotiated is None or der is None:
            raise ConnectionError("handshake completed without a cipher or certificate")
        cipher, version, _ = negotiated
        cert = x509.load_der_x509_certificate(der)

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
        for algorithm, bits, what in certificate_findings(cert):
            out.append(obs(
                algorithm, Usage.SIGNATURE, what, key_bits=bits, fix_route=FixRoute.CERTIFICATE_REISSUE,
                evidence=cert.signature_algorithm_oid._name if what == "issuer signature" else cipher,
            ))

        tls13 = version == "TLSv1.3"
        if tls13 and options.get("probe_groups", True):
            found, note = self._key_exchange(host, port, timeout, obs)
            out += found
            limitations += note
        # Server authentication is already covered, with key size, by the certificate above.
        for algorithm, usage, confidence in suite_findings(cipher, version):
            if usage is Usage.ENCRYPTION:
                out.append(obs(algorithm, usage, "bulk cipher"))
            elif usage is Usage.KEY_EXCHANGE and not (tls13 and any(o.usage is usage for o in out)):
                out.append(obs(algorithm, usage, "key exchange", confidence=confidence))
                if confidence is Confidence.LOW:
                    limitations.append("TLS 1.3 key-exchange group could not be probed; use network sensor logs.")
        return out, limitations

    @staticmethod
    def _key_exchange(host: str, port: int, timeout: float, obs) -> tuple[list[Observation], list[str]]:
        """The server's preference with and without post-quantum groups, then every group it accepts."""
        try:
            modern = probe(host, port, POST_QUANTUM + CLASSICAL, timeout)
            legacy = probe(host, port, CLASSICAL, timeout)
            accepted = accepted_groups(host, port, POST_QUANTUM + CLASSICAL, timeout)
        except (OSError, ProbeError) as exc:
            return [], [f"Key-exchange probe failed ({exc}); the TLS 1.3 group is reported as unknown."]
        out = []
        if modern.group:
            out.append(obs(modern.group, Usage.KEY_EXCHANGE, "key exchange, server's first choice",
                           evidence=f"probe: chose {modern.group} from post-quantum and classical groups"))
        if legacy.group and legacy.group != modern.group:
            out.append(obs(legacy.group, Usage.KEY_EXCHANGE, "key exchange, clients without post-quantum support",
                           evidence=f"probe: chose {legacy.group} from classical groups only"))
        for code in accepted:
            if code not in (modern.selected, legacy.selected):
                group = GROUPS.get(code, f"group 0x{code:04x}")
                out.append(obs(group, Usage.KEY_EXCHANGE, "key exchange, supported but not first choice",
                               evidence=f"probe: accepted {group} when offered alone"))
        return out, [
            "Every listed group was offered alone; the server's preference is shown separately. "
            "Groups the probe does not know are not tried.",
        ]
