"""Discovery from AWS Application Load Balancer access logs.

Shows which protocol versions and cipher suites real client connections negotiated, and how
often. Client addresses, URLs and user agents are not read into the evidence.
"""

from __future__ import annotations

import csv
from collections import Counter

from ..models import FixRoute, LocationKind, Observation
from . import Collector, register
from .common import log_files, open_text, suite_findings

# Positions in an ALB access log entry (space-separated, quoted strings).
ELB, CIPHER, PROTOCOL, DOMAIN = 2, 14, 15, 18


@register
class ALBLogsCollector(Collector):
    name = "alb_logs"
    kind = "path"
    fix_route = FixRoute.CONFIGURATION
    location_kind = LocationKind.NETWORK

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        seen: Counter = Counter()  # (where, protocol, cipher) -> connections
        bad = 0
        for path in log_files(target):
            with open_text(path) as f:
                for row in csv.reader(f, delimiter=" ", quotechar='"'):
                    if len(row) <= PROTOCOL:
                        bad += bool(row)
                        continue
                    if row[CIPHER] == "-":  # plain HTTP listener
                        continue
                    domain = row[DOMAIN] if len(row) > DOMAIN and row[DOMAIN] != "-" else row[ELB]
                    seen[(domain, row[PROTOCOL], row[CIPHER])] += 1

        out = [
            Observation(
                collector=self.name, target=target, location=where, protocol=protocol, algorithm_raw=algorithm,
                usage=usage, confidence=confidence, evidence=cipher, count=count,
            )
            for (where, protocol, cipher), count in seen.items()
            for algorithm, usage, confidence in suite_findings(cipher, protocol)
        ]
        limitations = [
            "Covers only connections logged during the period the files span.",
            "ALB logs do not record the key-exchange group, so TLS 1.3 key exchange is reported as unknown; "
            "check the listener's security policy or use network sensor logs.",
            "Certificate key type and size are not in these logs.",
        ]
        if bad:
            limitations.append(f"{bad} unreadable log line(s) were skipped.")
        return out, limitations
