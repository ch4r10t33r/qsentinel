"""Passive discovery from a network sensor the client already runs.

Reads Zeek ``ssl``, ``ssh`` and ``x509`` logs (TSV or JSON, optionally gzipped) and reports what
was actually negotiated on the wire, including the key-exchange group that active probing and
most other logs cannot show. Client addresses are never read into the evidence.
"""

from __future__ import annotations

import json
from collections import Counter

from ..models import Confidence, FixRoute, LocationKind, Observation, Usage
from . import Collector, register
from .common import log_files, normalise_protocol, open_text, ssh_cipher, ssh_host_key, ssh_kex, suite_findings

_UNSET = {None, "", "-", "(empty)"}
_CERT_ROUTE = FixRoute.CERTIFICATE_REISSUE


def read_zeek(path):
    """Yield one dict per record, or None for a line that cannot be parsed."""
    fields = None
    with open_text(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if line.startswith("{"):
                try:
                    yield json.loads(line)
                except ValueError:
                    yield None
            elif line.startswith("#fields"):
                fields = line.split("\t")[1:]
            elif line and not line.startswith("#"):
                yield dict(zip(fields, line.split("\t"), strict=False)) if fields else None


def _get(row: dict, key: str):
    value = row.get(key)
    return None if value in _UNSET else value


@register
class ZeekLogsCollector(Collector):
    name = "zeek_logs"
    kind = "path"
    fix_route = FixRoute.CONFIGURATION
    location_kind = LocationKind.NETWORK

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        # key: (location, protocol, algorithm, usage, key_bits, confidence, evidence, fix route) -> connections
        seen: Counter = Counter()
        bad, no_group = 0, 0
        for path in log_files(target):
            kind = next((k for k in ("ssl", "ssh", "x509") if path.name.startswith(k)), None)
            if kind is None:
                continue
            for row in read_zeek(path):
                if row is None:
                    bad += 1
                elif kind == "ssl":
                    cipher, version = _get(row, "cipher"), _get(row, "version")
                    if not cipher or not version or row.get("established") in ("F", False):
                        continue
                    curve = _get(row, "curve")
                    protocol = normalise_protocol(version)
                    no_group += protocol.endswith("1.3") and not curve
                    where = f"{_get(row, 'server_name') or row.get('id.resp_h')}:{row.get('id.resp_p')}"
                    evidence = cipher + (f" group:{curve}" if curve else "")
                    for algorithm, usage, confidence in suite_findings(cipher, protocol, curve):
                        seen[(where, protocol, algorithm, usage, None, confidence, evidence, FixRoute.CONFIGURATION)] += 1
                elif kind == "ssh":
                    where = f"{row.get('id.resp_h')}:{row.get('id.resp_p')}"
                    for field, mapper, usage, route in (
                        ("kex_alg", ssh_kex, Usage.KEY_EXCHANGE, FixRoute.CONFIGURATION),
                        ("host_key_alg", ssh_host_key, Usage.SIGNATURE, FixRoute.KEY_REPLACEMENT),
                        ("cipher_alg", lambda n: (ssh_cipher(n), None), Usage.ENCRYPTION, FixRoute.CONFIGURATION),
                    ):
                        if (value := _get(row, field)) and (mapped := mapper(value)):
                            algorithm, ssh_bits = mapped
                            seen[(where, "SSH-2", algorithm, usage, ssh_bits, Confidence.HIGH, value, route)] += 1
                else:
                    where = f"certificate {_get(row, 'certificate.subject') or 'unknown subject'}"[:120]
                    if key_type := _get(row, "certificate.key_type"):
                        # qsentinel: describes-crypto-begin names the key type Zeek logged
                        algorithm = {"rsa": "RSA", "ecdsa": "ECDSA", "dsa": "DSA"}.get(key_type, key_type)
                        # qsentinel: describes-crypto-end
                        bits = _get(row, "certificate.key_length")
                        bits = int(bits) if str(bits).isdigit() else None
                        seen[(where, None, algorithm, Usage.SIGNATURE, bits, Confidence.HIGH, "certificate key", _CERT_ROUTE)] += 1
                    if sig := _get(row, "certificate.sig_alg"):
                        # qsentinel: describes-crypto-begin names the signature algorithm Zeek logged
                        algorithm = "RSA" if "rsa" in sig.lower() else "ECDSA" if "ecdsa" in sig.lower() else sig
                        # qsentinel: describes-crypto-end
                        seen[(where, None, algorithm, Usage.SIGNATURE, None, Confidence.HIGH, sig, _CERT_ROUTE)] += 1

        out = [
            Observation(
                collector=self.name, target=target, location=where, protocol=protocol, algorithm_raw=algorithm,
                usage=usage, key_bits=bits, confidence=confidence, evidence=evidence, count=count, fix_route=route,
                # An x509 row (no protocol) is placed by its certificate's subject, not by an endpoint.
                location_kind=LocationKind.OTHER if protocol is None else None,
            )
            for (where, protocol, algorithm, usage, bits, confidence, evidence, route), count in seen.items()
        ]
        limitations = [
            "Covers only traffic that passed the sensor during the period the logs span.",
            "TLS 1.3 encrypts certificates, so they do not appear in x509 logs.",
        ]
        if no_group:
            limitations.append(
                f"{no_group} TLS 1.3 connection(s) had no key-exchange group recorded; "
                "a newer Zeek version logs it in the curve field."
            )
        if bad:
            limitations.append(f"{bad} unreadable log line(s) were skipped.")
        return out, limitations
