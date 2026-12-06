"""Active discovery: one TLS handshake per endpoint, then (see ``tls_scan``) every protocol version, cipher
suite and group the server accepts and the certificate chain it sends, plus key-exchange probes for TLS 1.3.
A server that refuses TLS 1.2 and 1.3 is enumerated with the hand-built hellos alone and reported as legacy TLS.
``options.enumerate: false`` records only the negotiated suite."""

from __future__ import annotations

import socket
import ssl

from cryptography import x509

from ..models import Confidence, FixRoute, LocationKind, Observation, Usage
from . import Collector, register
from .common import certificate_findings, suite_findings
from .tls_probe import CLASSICAL, GROUPS, POST_QUANTUM, ProbeError, accepted_groups, probe
from .tls_scan import SUITES, TLS13_SUITES, scan

# OpenSSL's reasons when the server answers below TLS 1.2, or alerts that it speaks neither TLS 1.2 nor 1.3.
_VERSION_REFUSED = {"UNSUPPORTED_PROTOCOL", "TLSV1_ALERT_PROTOCOL_VERSION"}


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
        scanned = legacy_only = None
        try:
            with socket.create_connection((host, port), timeout=timeout) as sock, \
                    ctx.wrap_socket(sock, server_hostname=host) as tls:
                negotiated, der = tls.cipher(), tls.getpeercert(binary_form=True)
                # Python 3.13+: the chain as sent, whatever the version. Used when no TLS 1.2 handshake shows it.
                sent = tls.get_unverified_chain() if hasattr(tls, "get_unverified_chain") else []
        except ssl.SSLError as exc:
            if exc.reason not in _VERSION_REFUSED:
                raise  # network, certificate, timeout and other handshake failures are not a version question
            # The server refused TLS 1.2 and 1.3. Python's ssl will not go lower; the hand-built hellos do.
            if not options.get("enumerate", True):
                raise ConnectionError(f"the server offers only legacy TLS (1.1 or older): it refused TLS 1.2 and "
                                      f"1.3 ({exc.reason}); with enumeration off nothing is recorded") from exc
            legacy_only = exc
            try:
                scanned = scan(host, port, timeout, False)
            except (OSError, ProbeError) as scan_exc:
                raise ConnectionError(f"the server refused TLS 1.2 and 1.3 ({exc.reason}) and the legacy TLS "
                                      f"enumeration failed ({scan_exc})") from exc
            if not scanned.suites:
                raise
            version = next(iter(scanned.suites))  # the newest version that answered
            negotiated = (scanned.suites[version][0], version, 0)
            first = next(iter(scanned.chains.values()), [])  # every chain the scan saw is inspected below
            der, sent = (first[0] if first else None), []
        if negotiated is None or der is None:
            raise ConnectionError("handshake completed without a cipher or certificate")
        cipher, version, _ = negotiated
        tls13 = version == "TLSv1.3"

        def obs(algorithm: str, usage: Usage, where: str, **kw) -> Observation:
            return Observation(
                collector=self.name, target=target, location=f"{target} ({where})",
                algorithm_raw=algorithm, usage=usage, protocol=kw.pop("protocol", version),
                confidence=kw.pop("confidence", Confidence.HIGH), evidence=kw.pop("evidence", cipher), **kw,
            )

        out: list[Observation] = []
        limitations: list[str] = []
        if legacy_only is not None:
            versions = ", ".join(scanned.suites) if scanned else version
            out.append(obs("Legacy TLS", Usage.UNKNOWN, "protocol versions", protocol=versions,
                           evidence=f"scan: refused TLS 1.2 and 1.3 ({legacy_only.reason}); accepted only {versions}"))
        elif options.get("enumerate", True):
            try:
                scanned = scan(host, port, timeout, tls13)
            except (OSError, ProbeError) as exc:
                limitations.append(f"Suite enumeration failed ({exc}); only the negotiated suite is recorded.")
        # The real handshake's chain first, then the one the scan saw for each authentication type (an RSA and an
        # ECDSA certificate on one server); a certificate in more than one is inspected once.
        scanned_chains = list(scanned.chains.values()) if scanned else []
        seen: set[bytes] = set()
        for chain in [sent or [der], *scanned_chains]:
            for depth, cert_der in enumerate(chain):
                if cert_der in seen:
                    continue
                seen.add(cert_der)
                cert = x509.load_der_x509_certificate(cert_der)
                place = "" if depth == 0 else f"chain certificate {depth} ({cert.subject.rfc4514_string()}) "
                for algorithm, bits, what in certificate_findings(cert):
                    out.append(obs(
                        algorithm, Usage.SIGNATURE, place + what, key_bits=bits,
                        fix_route=FixRoute.CERTIFICATE_REISSUE,
                        evidence=cert.signature_algorithm_oid._name if what == "issuer signature" else cipher,
                    ))
        limitations.append("The chain is inspected as the server sent it; a root it leaves out is not seen."
                           if sent or scanned_chains else "Only the leaf certificate is inspected, not the full chain.")

        if tls13 and options.get("probe_groups", True):
            found, note = self._key_exchange(host, port, timeout, obs)
            out += found
            limitations += note
        groups12 = scanned.tls12_groups if scanned else []
        for code in groups12:
            out.append(obs(GROUPS[code], Usage.KEY_EXCHANGE, "TLSv1.2 key exchange group", protocol="TLSv1.2",
                           evidence=f"scan: accepted {GROUPS[code]} with ECDHE suites when offered alone"))
        suites = scanned.suites if scanned else {version: [cipher]}
        if scanned:
            limitations.append(f"Every accepted suite is listed from the {len(SUITES) + len(TLS13_SUITES)} the scan "
                               "offers; suites it does not know are not tried. A DHE suite's group size is not read.")
        else:
            limitations.append("Only the suite this client negotiated is recorded; "
                               "other suites the server accepts are not enumerated.")
        for protocol, names in suites.items():
            for suite in names:
                label = f"{protocol} {suite}, " if scanned else ""
                # Server authentication is already covered, with key size, by the certificate above.
                for algorithm, usage, confidence in suite_findings(suite, protocol):
                    if usage is Usage.ENCRYPTION:
                        out.append(obs(algorithm, usage, label + "bulk cipher", protocol=protocol, evidence=suite))
                    elif usage is not Usage.KEY_EXCHANGE:
                        continue
                    elif protocol == "TLSv1.3" and any(o.usage is usage and o.protocol == protocol for o in out):
                        continue  # the probed groups say more than the suite
                    elif algorithm == "ECDH" and groups12 and protocol == "TLSv1.2":
                        continue  # the TLS 1.2 groups above name the curves
                    else:
                        out.append(obs(algorithm, usage, label + "key exchange", protocol=protocol,
                                       confidence=confidence, evidence=suite))
                        if confidence is Confidence.LOW and not any("could not be probed" in n for n in limitations):
                            limitations.append(
                                "TLS 1.3 key-exchange group could not be probed; use network sensor logs.")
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
