"""Discovery from Google Cloud audit logs: which Cloud KMS keys are used, with which algorithms, how often.

Reads Cloud Audit Logs ``LogEntry`` records for ``cloudkms.googleapis.com``: a JSON array (as
``gcloud logging read --format=json`` writes), a single entry, or one entry per line (Cloud Storage
log sinks), optionally gzipped. Algorithms come from the ``CryptoKeyVersionAlgorithm`` names that
key-creation and key-reading calls carry; sign, decrypt and decapsulate calls, which do not log
the algorithm, borrow it from such a record about the same key. Caller identities and addresses
are not read into the evidence.
"""

from __future__ import annotations

import json
import re
from collections import Counter

from ..models import Confidence, FixRoute, LocationKind, Observation, Usage
from . import Collector, register
from .common import log_files, open_text

SYMMETRIC_CALLS = {"Encrypt", "Decrypt"}  # only symmetric keys accept these
KEY_CALLS = {"AsymmetricSign", "AsymmetricDecrypt", "Decapsulate", "MacSign", "MacVerify", "RawEncrypt", "RawDecrypt"}


def _entries(path) -> list[dict] | None:
    with open_text(path) as f:
        text = f.read()
    try:
        data = json.loads(text)
        return data if isinstance(data, list) else [data] if isinstance(data, dict) else None
    except ValueError:
        pass
    try:  # one entry per line
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    except ValueError:
        return None


# qsentinel: describes-crypto-begin maps the algorithm names Cloud KMS logs to knowledge-base names
def _algorithm(name: str) -> tuple[str, Usage, int | None] | None:
    """A Cloud KMS CryptoKeyVersionAlgorithm name -> (algorithm, usage, key bits)."""
    if name == "GOOGLE_SYMMETRIC_ENCRYPTION":
        return "AES-256", Usage.ENCRYPTION, None
    if m := re.match(r"AES_(128|256)_", name):
        return f"AES-{m.group(1)}", Usage.ENCRYPTION, None
    if m := re.match(r"RSA_(SIGN|DECRYPT)_\w*?_(\d{4})", name):
        return "RSA", Usage.SIGNATURE if m.group(1) == "SIGN" else Usage.ENCRYPTION, int(m.group(2))
    if m := re.match(r"EC_SIGN_(?:P|SECP)(256|384)", name):
        return "ECDSA", Usage.SIGNATURE, int(m.group(1))
    if name == "EC_SIGN_ED25519":
        return "Ed25519", Usage.SIGNATURE, None
    if m := re.match(r"KEM_ECDH_P(256|384)", name):
        return "ECDH", Usage.KEY_EXCHANGE, int(m.group(1))
    if name.startswith("ML_KEM") or name == "KEM_XWING":  # X-Wing: ML-KEM-768 combined with X25519
        return "ML-KEM", Usage.KEY_EXCHANGE, None
    if "ML_DSA" in name:
        return "ML-DSA", Usage.SIGNATURE, None
    if "SLH_DSA" in name:
        return "SLH-DSA", Usage.SIGNATURE, None
    return None  # HMAC and external keys carry no quantum-relevant algorithm choice
# qsentinel: describes-crypto-end


def _logged_algorithm(payload: dict) -> str | None:
    request, response = payload.get("request") or {}, payload.get("response") or {}
    for holder in (request.get("cryptoKey"), request.get("cryptoKeyVersion"), response, response.get("primary")):
        holder = holder or {}
        if name := holder.get("algorithm") or (holder.get("versionTemplate") or {}).get("algorithm"):
            return name
    return None


@register
class GCPAuditLogsCollector(Collector):
    name = "gcp_audit_logs"
    kind = "path"
    fix_route = FixRoute.KEY_REPLACEMENT
    location_kind = LocationKind.OTHER

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        calls: list[tuple[str, str, str | None]] = []  # (key, method, algorithm logged with the call)
        known: dict[str, str] = {}  # key -> algorithm from any entry that carried it
        bad = 0
        for path in log_files(target):
            entries = _entries(path)
            if entries is None:
                bad += 1
                continue
            for entry in entries:
                payload = entry.get("protoPayload") or {}
                if payload.get("serviceName") != "cloudkms.googleapis.com" or (payload.get("status") or {}).get("code"):
                    continue
                method = payload.get("methodName", "").rsplit(".", 1)[-1]
                resource = payload.get("resourceName") or ""
                if "/cryptoKeys/" not in resource:  # CreateCryptoKey is logged against the key ring
                    created = (payload.get("response") or {}).get("name") or ""
                    key_id = (payload.get("request") or {}).get("cryptoKeyId")
                    resource = created if "/cryptoKeys/" in created else f"{resource}/cryptoKeys/{key_id}" if key_id else resource
                key = f"cloudkms:{resource.split('/cryptoKeyVersions/')[0] or 'unknown key'}"
                if name := _logged_algorithm(payload):
                    known[key] = name
                calls.append((key, method, name))

        seen: Counter = Counter()  # (key, algorithm, usage, bits, evidence) -> calls
        unresolved = 0
        for key, method, name in calls:
            if name is None and method in SYMMETRIC_CALLS:
                name = known.get(key, "GOOGLE_SYMMETRIC_ENCRYPTION")
            elif name is None and method in KEY_CALLS:
                name = known.get(key)
                unresolved += name is None
            if name and (mapped := _algorithm(name)):
                seen[(key, *mapped, f"{method} {name}")] += 1

        out = [
            Observation(
                collector=self.name, target=target, location=key, algorithm_raw=alg, usage=usage,
                key_bits=bits, confidence=Confidence.HIGH, evidence=evidence, count=count,
            )
            for (key, alg, usage, bits, evidence), count in seen.items()
        ]
        limitations = [
            "Covers only Cloud KMS calls made during the period the files span; keys not used in it do not appear.",
            "Sign, decrypt and other key-use calls are Data Access logs, which Google Cloud does not "
            "record unless they are enabled for Cloud KMS.",
            "Shows that a key was used, not what the data keys it wraps go on to protect.",
        ]
        if unresolved:
            limitations.append(
                f"{unresolved} key-use call(s) do not log the algorithm and no other entry in the files described "
                "the key; include its CreateCryptoKey, GetCryptoKey or GetPublicKey entries in the export."
            )
        if bad:
            limitations.append(f"{bad} file(s) were not Cloud Audit Log exports and were skipped.")
        return out, limitations
