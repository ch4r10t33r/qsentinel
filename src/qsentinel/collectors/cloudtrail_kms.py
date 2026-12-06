"""Discovery from AWS CloudTrail: which KMS keys are used, with which algorithms, how often.

Reads CloudTrail log files (``{"Records": [...]}``, optionally gzipped). Caller identities and
source addresses are not read into the evidence.
"""

from __future__ import annotations

import json
from collections import Counter

from ..models import Confidence, FixRoute, LocationKind, Observation, Usage
from . import Collector, register
from .common import log_files, open_text

SYMMETRIC_CALLS = {"Encrypt", "Decrypt", "ReEncrypt", "GenerateDataKey", "GenerateDataKeyWithoutPlaintext"}


# qsentinel: describes-crypto-begin maps the key specs and signing algorithms KMS logs to knowledge-base names
def _signing(name: str) -> str:
    return "RSA" if name.startswith("RSASSA") else "ECDSA" if name.startswith("ECDSA") else \
        "ML-DSA" if name.startswith("ML_DSA") else name


def _key_spec(spec: str, key_usage: str | None) -> tuple[str, Usage, int | None] | None:
    if spec.startswith("RSA_"):
        usage = Usage.SIGNATURE if key_usage == "SIGN_VERIFY" else Usage.ENCRYPTION if key_usage else Usage.UNKNOWN
        return "RSA", usage, int(spec[4:]) if spec[4:].isdigit() else None
    if spec.startswith("ECC_"):
        return ("ECDH", Usage.KEY_EXCHANGE, None) if key_usage == "KEY_AGREEMENT" else ("ECDSA", Usage.SIGNATURE, None)
    if spec.startswith("ML_DSA"):
        return "ML-DSA", Usage.SIGNATURE, None
    if spec == "SYMMETRIC_DEFAULT":
        return "AES-256", Usage.ENCRYPTION, None
    return None  # HMAC and other key types carry no quantum-relevant algorithm choice
# qsentinel: describes-crypto-end


@register
class CloudTrailKMSCollector(Collector):
    name = "cloudtrail_kms"
    kind = "path"
    fix_route = FixRoute.KEY_REPLACEMENT
    location_kind = LocationKind.OTHER

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        seen: Counter = Counter()  # (key, algorithm, usage, bits, evidence) -> calls
        bad = 0
        for path in log_files(target):
            try:
                with open_text(path) as f:
                    records = json.load(f)["Records"]
            except (ValueError, KeyError, TypeError):
                bad += 1
                continue
            for record in records:
                if record.get("eventSource") != "kms.amazonaws.com" or record.get("errorCode"):
                    continue
                params = record.get("requestParameters") or {}
                event = record.get("eventName", "")
                resources = record.get("resources") or [{}]
                key = f"kms:{params.get('keyId') or resources[0].get('ARN') or 'unknown key'}"

                found: list[tuple[str, Usage, int | None, str]] = []
                if name := params.get("signingAlgorithm"):
                    found.append((_signing(name), Usage.SIGNATURE, None, name))
                if name := params.get("keyAgreementAlgorithm"):
                    found.append((name, Usage.KEY_EXCHANGE, None, name))
                name = params.get("encryptionAlgorithm")
                if name is None and event in SYMMETRIC_CALLS:
                    name = "SYMMETRIC_DEFAULT"  # what KMS uses when the caller does not say
                if name:
                    algorithm = "AES-256" if name == "SYMMETRIC_DEFAULT" else "RSA" if name.startswith("RSAES") else name
                    found.append((algorithm, Usage.ENCRYPTION, None, name))
                spec = params.get("keySpec") or params.get("customerMasterKeySpec")
                if spec and (mapped := _key_spec(spec, params.get("keyUsage"))):
                    found.append((*mapped, spec))
                for algorithm, usage, bits, detail in found:
                    seen[(key, algorithm, usage, bits, f"{event} {detail}")] += 1

        out = [
            Observation(
                collector=self.name, target=target, location=key, algorithm_raw=algorithm, usage=usage,
                key_bits=bits, confidence=Confidence.HIGH, evidence=evidence, count=count,
            )
            for (key, algorithm, usage, bits, evidence), count in seen.items()
        ]
        limitations = [
            "Covers only KMS calls made during the period the files span; keys not used in it do not appear.",
            "Shows that a key was used, not what the data keys it wraps go on to protect.",
        ]
        if bad:
            limitations.append(f"{bad} file(s) were not CloudTrail log files and were skipped.")
        return out, limitations
