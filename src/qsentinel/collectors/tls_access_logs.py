"""Discovery from web server, proxy and CDN access logs.

nginx, HAProxy and Envoy all log whatever the operator configured, so there is no fixed format
to parse. This collector reads JSON lines using well-known field names (override with the
``fields`` option), or any text format given a ``pattern`` option: a regular expression with
named groups ``protocol``, ``cipher`` and optionally ``host`` and ``group``.
"""

from __future__ import annotations

import json
import re
from collections import Counter

from ..models import FixRoute, LocationKind, Observation
from . import Collector, register
from .common import log_files, normalise_protocol, open_text, suite_findings

# Field names in order of preference: nginx/custom, Envoy, Cloudflare Logpush, HAProxy.
DEFAULT_FIELDS = {
    "protocol": ["ssl_protocol", "tls_version", "downstream_tls_version", "ClientSSLProtocol", "sslv"],
    "cipher": ["ssl_cipher", "tls_cipher", "downstream_tls_cipher", "ClientSSLCipher", "sslc"],
    "host": ["host", "server_name", "authority", "http_host", "ClientRequestHost"],
    "group": ["ssl_curve", "tls_group", "ssl_group"],
}
_UNSET = {None, "", "-", "none", "NONE"}


class TLSTally:
    """Connections counted by (location, protocol, suite, group, location kind): one access-log line or one
    SIEM result row at a time, read through ``get`` (a field name such as "protocol" -> its value)."""

    def __init__(self) -> None:
        self.seen: Counter = Counter()
        self.no_group = 0  # TLS 1.3 connections with no key-exchange group recorded

    def add(self, get, fallback: str, count: int = 1, port=None) -> bool:
        """Count ``count`` connections; False, counting nothing, if the record has no TLS protocol or cipher.
        ``fallback`` names where they were seen when the record has no host: a name, not an endpoint."""
        protocol, cipher = get("protocol"), get("cipher")
        if protocol in _UNSET or cipher in _UNSET:
            return False
        group = None if get("group") in _UNSET else get("group")
        protocol = normalise_protocol(str(protocol))
        if protocol.endswith("1.3") and not group:
            self.no_group += count
        host = get("host")
        where = (fallback, LocationKind.OTHER) if host in _UNSET else \
            (str(host) if port in _UNSET else f"{host}:{port}", None)
        self.seen[(where[0], protocol, str(cipher), group, where[1])] += count
        return True

    def observations(self, collector: str, target: str) -> list[Observation]:
        return [
            Observation(
                collector=collector, target=target, location=host, protocol=protocol, algorithm_raw=algorithm,
                usage=usage, confidence=confidence, evidence=cipher + (f" group:{group}" if group else ""), count=count,
                location_kind=kind,
            )
            for (host, protocol, cipher, group, kind), count in self.seen.items()
            for algorithm, usage, confidence in suite_findings(cipher, protocol, group)
        ]


@register
class TLSAccessLogsCollector(Collector):
    name = "tls_access_logs"
    kind = "path"
    fix_route = FixRoute.CONFIGURATION
    location_kind = LocationKind.NETWORK

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        fields = {k: [options["fields"][k]] if k in options.get("fields", {}) else v for k, v in DEFAULT_FIELDS.items()}
        pattern = re.compile(options["pattern"]) if options.get("pattern") else None

        tally = TLSTally()
        bad = no_tls = 0
        for path in log_files(target):
            with open_text(path) as f:
                for line in f:
                    if not line.strip():
                        continue
                    if pattern:
                        match = pattern.search(line)
                        row = match.groupdict() if match else None
                        get = (lambda k, r=row: r.get(k)) if row else None
                    else:
                        try:
                            row = json.loads(line)
                        except ValueError:
                            row = None
                        get = (lambda k, r=row: next((r[n] for n in fields[k] if n in r), None)) if isinstance(row, dict) else None
                    if get is None:
                        bad += 1
                        continue
                    # Without a host, the log file's name stands in for it.
                    no_tls += not tally.add(get, path.name)

        out = tally.observations(self.name, target)
        limitations = ["Covers only connections logged during the period the files span."]
        if tally.no_group:
            limitations.append(
                f"{tally.no_group} TLS 1.3 connection(s) had no key-exchange group logged, so it is reported as unknown. "
                "nginx can log it with $ssl_curve."
            )
        if no_tls:
            limitations.append(f"{no_tls} line(s) had no TLS protocol or cipher (plain HTTP, or the fields are not logged).")
        if bad:
            limitations.append(f"{bad} line(s) did not match the expected format and were skipped.")
        return out, limitations
