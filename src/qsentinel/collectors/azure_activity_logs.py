"""Discovery from Azure Key Vault audit logs: which vault keys are used, with which algorithms, how often.

Reads Key Vault ``AuditEvent`` resource logs exported by Azure Monitor diagnostic settings, either
as ``{"records": [...]}`` (Event Hubs, some storage exports) or one record per line (storage
``PT1H.json`` blobs), optionally gzipped. The key's type, size and curve come from
``properties.keyProperties`` and the operation's algorithm from ``properties.algorithm`` where the
record carries them; other calls on the same key borrow what an earlier record said about it.
Caller identities and addresses are not read into the evidence.
"""

from __future__ import annotations

import json
import re
from collections import Counter

from ..models import Confidence, FixRoute, LocationKind, Observation, Usage
from . import Collector, register
from .common import log_files, open_text

SIGN_OPS = {"KeySign", "KeyVerify"}
ENCRYPT_OPS = {"KeyEncrypt", "KeyDecrypt", "KeyWrap", "KeyUnwrap"}
# qsentinel: describes-crypto-begin curve names Key Vault logs, mapped to sizes
_CURVE_BITS = {"P-256": 256, "P-256K": 256, "P-384": 384, "P-521": 521}
# qsentinel: describes-crypto-end


def _records(path) -> list[dict] | None:
    with open_text(path) as f:
        text = f.read()
    try:
        data = json.loads(text)
        return data["records"] if isinstance(data, dict) else data if isinstance(data, list) else None
    except (ValueError, KeyError):
        pass
    try:  # one record per line
        return [json.loads(line) for line in text.splitlines() if line.strip()]
    except ValueError:
        return None


# qsentinel: describes-crypto-begin maps the algorithm names Key Vault logs to knowledge-base names
def _algorithm(name: str) -> tuple[str, Usage, int | None] | None:
    """A JSON Web Algorithm name, as Key Vault uses them, -> (algorithm, usage, key bits)."""
    if name[:2] in ("RS", "PS") and name[2:].isdigit():
        return "RSA", Usage.SIGNATURE, None  # the digits are the hash, not the key size
    if m := re.fullmatch(r"ES(256K?|384|512)", name):
        return "ECDSA", Usage.SIGNATURE, {"512": 521}.get(m.group(1), int(m.group(1)[:3]))
    if name.startswith(("RSA1_5", "RSA-OAEP")):
        return "RSA", Usage.ENCRYPTION, None
    if m := re.match(r"(?:CKM_AES|A)(128|192|256)?", name):
        return f"AES-{m.group(1)}" if m.group(1) else "AES", Usage.ENCRYPTION, None
    return None
# qsentinel: describes-crypto-end


def _key(props: dict, operation: str) -> tuple[str, Usage, int | None] | None:
    """keyProperties -> (algorithm, usage, key bits). Usage comes from the operation where it says."""
    kind = str(props.get("type") or props.get("kty") or "").removesuffix("-HSM")
    size = str(props.get("size") or props.get("keySize"))
    bits = int(size) if size.isdigit() else None
    if kind == "RSA":
        usage = Usage.SIGNATURE if operation in SIGN_OPS else Usage.ENCRYPTION if operation in ENCRYPT_OPS else Usage.UNKNOWN
        return "RSA", usage, bits
    if kind == "EC":
        # qsentinel: describes-crypto-begin names the key type Key Vault logged
        return "ECDSA", Usage.SIGNATURE, _CURVE_BITS.get(props.get("curve") or props.get("crv") or "")
        # qsentinel: describes-crypto-end
    if kind == "oct":
        return (f"AES-{bits}" if bits in (128, 192, 256) else "AES"), Usage.ENCRYPTION, None
    return None


@register
class AzureActivityLogsCollector(Collector):
    name = "azure_activity_logs"
    kind = "path"
    fix_route = FixRoute.KEY_REPLACEMENT
    location_kind = LocationKind.OTHER

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        calls: list[tuple[str, str, dict]] = []  # (key, operation, properties)
        known: dict[str, dict] = {}  # key -> keyProperties from any record that carried them
        bad = 0
        for path in log_files(target):
            records = _records(path)
            if records is None:
                bad += 1
                continue
            for record in records:
                operation = record.get("operationName", "")
                props = record.get("properties") or {}
                status = str(props.get("httpStatusCode") or record.get("resultSignature") or "")
                if not operation.startswith("Key") or record.get("resultType") not in (None, "Success") \
                        or status[:1] in ("4", "5"):
                    continue
                uri = props.get("id") or (props.get("requestUri") or "").split("?")[0]
                m = re.match(r"https://[^/]+/keys/[^/]+", uri)
                key = f"keyvault:{m.group(0) if m else uri or record.get('resourceId') or 'unknown key'}"
                if key_props := props.get("keyProperties"):
                    known[key] = key_props
                calls.append((key, operation, props))

        seen: Counter = Counter()  # (key, algorithm, usage, bits, evidence) -> calls
        unresolved = 0
        for key, operation, props in calls:
            found: list[tuple[str, Usage, int | None, str]] = []
            if (name := props.get("algorithm")) and (mapped := _algorithm(name)):
                found.append((*mapped, name))
            key_props = props.get("keyProperties") or known.get(key)
            if key_props and (mapped := _key(key_props, operation)):
                found.append((*mapped, str(key_props.get("type") or key_props.get("kty"))))
            if not found and operation in SIGN_OPS | ENCRYPT_OPS | {"KeyCreate", "KeyImport"}:
                unresolved += 1
            for algorithm, usage, bits, detail in found:
                seen[(key, algorithm, usage, bits, f"{operation} {detail}")] += 1

        out = [
            Observation(
                collector=self.name, target=target, location=key, algorithm_raw=algorithm, usage=usage,
                key_bits=bits, confidence=Confidence.HIGH, evidence=evidence, count=count,
            )
            for (key, algorithm, usage, bits, evidence), count in seen.items()
        ]
        limitations = [
            "Covers only Key Vault calls made during the period the files span; keys not used in it do not appear.",
            "Shows that a key was used, not what the data keys it wraps go on to protect.",
            "Reads Key Vault AuditEvent resource logs only; Azure Activity log (control-plane) records "
            "do not say which algorithm a key uses and are skipped.",
        ]
        if unresolved:
            limitations.append(
                f"{unresolved} key operation(s) logged neither an algorithm nor the key's type, and no other "
                "record in the files described the key; export logs that include KeyCreate or KeyGet for it."
            )
        if bad:
            limitations.append(f"{bad} file(s) were not Azure resource log files and were skipped.")
        return out, limitations
