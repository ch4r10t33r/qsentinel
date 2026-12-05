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

from ..models import FixRoute, Observation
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


@register
class TLSAccessLogsCollector(Collector):
    name = "tls_access_logs"
    kind = "path"
    fix_route = FixRoute.CONFIGURATION

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        fields = {k: [options["fields"][k]] if k in options.get("fields", {}) else v for k, v in DEFAULT_FIELDS.items()}
        pattern = re.compile(options["pattern"]) if options.get("pattern") else None

        seen: Counter = Counter()  # (host, protocol, cipher, group) -> connections
        bad = no_tls = no_group = 0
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
                    protocol, cipher = get("protocol"), get("cipher")
                    if protocol in _UNSET or cipher in _UNSET:
                        no_tls += 1
                        continue
                    group = None if get("group") in _UNSET else get("group")
                    protocol = normalise_protocol(str(protocol))
                    no_group += protocol.endswith("1.3") and not group
                    host = get("host")
                    seen[(path.name if host in _UNSET else str(host), protocol, str(cipher), group)] += 1

        out = [
            Observation(
                collector=self.name, target=target, location=host, protocol=protocol, algorithm_raw=algorithm,
                usage=usage, confidence=confidence, evidence=cipher + (f" group:{group}" if group else ""), count=count,
            )
            for (host, protocol, cipher, group), count in seen.items()
            for algorithm, usage, confidence in suite_findings(cipher, protocol, group)
        ]
        limitations = ["Covers only connections logged during the period the files span."]
        if no_group:
            limitations.append(
                f"{no_group} TLS 1.3 connection(s) had no key-exchange group logged, so it is reported as unknown. "
                "nginx can log it with $ssl_curve."
            )
        if no_tls:
            limitations.append(f"{no_tls} line(s) had no TLS protocol or cipher (plain HTTP, or the fields are not logged).")
        if bad:
            limitations.append(f"{bad} line(s) did not match the expected format and were skipped.")
        return out, limitations
