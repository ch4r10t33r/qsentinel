"""Azure and Google Cloud key audit logs, and a passive sensor that can run permanently.

The log samples are hand-written in the documented formats (Azure Key Vault AuditEvent resource
logs; Google Cloud Audit Logs LogEntry for cloudkms.googleapis.com), not captured from live tenants.
"""

import json
import os
import subprocess
import time
from pathlib import Path

import yaml

from helpers import run, system

SENSOR = Path(__file__).parent.parent / "deploy" / "sensor"
VAULT = "https://payments-kv.vault.azure.net"
WHO = {"callerIpAddress": "192.0.2.44", "identity": {"claim": {"upn": "alice@contoso.com"}}}


def azure(operation, key, status=200, **props):
    return {"time": "2026-11-30T10:00:00Z", "category": "AuditEvent", "operationName": operation,
            "resultType": "Success" if status < 400 else "Forbidden", "resultSignature": str(status), **WHO,
            "resourceId": "/SUBSCRIPTIONS/1/RESOURCEGROUPS/PAY/PROVIDERS/MICROSOFT.KEYVAULT/VAULTS/PAYMENTS-KV",
            "properties": {"id": f"{VAULT}/keys/{key}/0f1e2d", "httpStatusCode": status,
                           "requestUri": f"{VAULT}/keys/{key}/0f1e2d/sign?api-version=7.5", **props}}


AZURE_HOURLY_BLOB = "\n".join(json.dumps(r) for r in [  # storage export: one record per line
    azure("KeyCreate", "tokens", keyProperties={"type": "RSA-HSM", "size": 2048}),
    azure("KeySign", "tokens"),
    azure("KeySign", "tokens"),
    azure("KeyUnwrap", "legacy", keyProperties={"type": "RSA", "size": 2048}),
    azure("KeyDecrypt", "denied", status=403, keyProperties={"type": "RSA", "size": 1024}),
    azure("SecretGet", "db-password"),
])
AZURE_EVENT_HUB = json.dumps({"records": [  # event hub export: wrapped in records[]
    azure("KeyCreate", "signer", keyProperties={"type": "EC-HSM", "curve": "P-256"}),
    azure("KeyWrap", "dek", keyProperties={"type": "oct-HSM", "size": 256}),
    azure("KeySign", "mystery"),
]})


def test_azure_key_vault_logs_show_which_vault_keys_do_quantum_vulnerable_work(tmp_path):
    """Key Vault is where Azure workloads keep their RSA and EC keys; RSA unwrapping is harvestable,
    a refused call used no cryptography, and who called is not ours to collect."""
    logs = tmp_path / "logs"
    logs.mkdir(parents=True)
    (logs / "PT1H.json").write_text(AZURE_HOURLY_BLOB)
    (logs / "hub.json").write_text(AZURE_EVENT_HUB)
    assets, coverage, out = run(tmp_path, [system(targets=[{"collector": "azure_activity_logs", "target": str(logs)}])],
                                scope_paths=[logs])
    unwrap = assets[("RSA", "encryption")]
    assert unwrap["hndl_exposed"] and unwrap["locations"] == [f"keyvault:{VAULT}/keys/legacy"]
    assert assets[("RSA", "signature")]["observation_count"] == 2  # signing calls borrow the key's type from KeyCreate
    assert assets[("ECDSA", "signature")]["exposure"] == "vulnerable"
    assert assets[("AES-256", "encryption")]["risk_score"] == 0
    assert any("1 key operation(s)" in limitation for limitation in coverage[0].limitations)  # the mystery key
    evidence = (out / "observations.jsonl").read_text()
    assert "alice" not in evidence and "192.0.2.44" not in evidence and "denied" not in evidence
    assert "db-password" not in evidence


def gcp(method, resource, code=0, request=None, response=None):
    return {"logName": "projects/pay/logs/cloudaudit.googleapis.com%2Fdata_access", "severity": "INFO",
            "protoPayload": {"@type": "type.googleapis.com/google.cloud.audit.AuditLog",
                             "serviceName": "cloudkms.googleapis.com", "methodName": method,
                             "resourceName": f"projects/pay/locations/europe-west2/keyRings/prod{resource}",
                             "status": {"code": code} if code else {},
                             "authenticationInfo": {"principalEmail": "alice@example.com"},
                             "requestMetadata": {"callerIp": "192.0.2.44"},
                             "request": request or {}, "response": response or {}}}


RING = "projects/pay/locations/europe-west2/keyRings/prod"
GCP_SINK = "\n".join(json.dumps(e) for e in [  # Cloud Storage sink: one LogEntry per line
    gcp("CreateCryptoKey", "", request={"cryptoKeyId": "tokens", "cryptoKey": {
        "purpose": "ASYMMETRIC_SIGN", "versionTemplate": {"algorithm": "EC_SIGN_P256_SHA256"}}}),
    *[gcp("AsymmetricSign", "/cryptoKeys/tokens/cryptoKeyVersions/1")] * 3,
    gcp("CreateCryptoKey", "", request={"cryptoKeyId": "pq-tokens", "cryptoKey": {
        "purpose": "ASYMMETRIC_SIGN", "versionTemplate": {"algorithm": "PQ_SIGN_ML_DSA_65"}}},
        response={"name": f"{RING}/cryptoKeys/pq-tokens"}),
    gcp("AsymmetricSign", "/cryptoKeys/pq-tokens/cryptoKeyVersions/1"),
    gcp("GetPublicKey", "/cryptoKeys/archive/cryptoKeyVersions/2",
        response={"algorithm": "RSA_DECRYPT_OAEP_3072_SHA256", "pem": "-----BEGIN PUBLIC KEY-----..."}),
    gcp("AsymmetricDecrypt", "/cryptoKeys/archive/cryptoKeyVersions/2"),
    gcp("Encrypt", "/cryptoKeys/data"),
    gcp("Decrypt", "/cryptoKeys/denied", code=7),
    gcp("AsymmetricSign", "/cryptoKeys/mystery/cryptoKeyVersions/1"),
    {"protoPayload": {"serviceName": "storage.googleapis.com", "methodName": "storage.objects.get"}},
])


def test_gcp_audit_logs_show_which_cloud_kms_keys_do_quantum_vulnerable_work(tmp_path):
    """Sign and decrypt calls do not log the algorithm, so they take it from the key's creation or
    public-key record; a post-quantum key in use is evidence of readiness, not a finding."""
    logs = tmp_path / "logs"
    logs.mkdir(parents=True)
    (logs / "cloudaudit.googleapis.com_data_access_000.json").write_text(GCP_SINK)
    assets, coverage, out = run(tmp_path, [system(targets=[{"collector": "gcp_audit_logs", "target": str(logs)}])],
                                scope_paths=[logs])
    signing = assets[("ECDSA", "signature")]
    assert signing["locations"] == [f"cloudkms:{RING}/cryptoKeys/tokens"] and signing["observation_count"] == 4
    archive = assets[("RSA", "encryption")]
    assert archive["hndl_exposed"]
    pq = assets[("ML-DSA", "signature")]
    assert pq["risk_score"] == 0 and pq["readiness"] == "pqc_enabled"
    assert assets[("AES-256", "encryption")]["risk_score"] == 0
    assert any("1 key-use call(s)" in limitation for limitation in coverage[0].limitations)  # the mystery key
    evidence = (out / "observations.jsonl").read_text()
    assert "alice" not in evidence and "192.0.2.44" not in evidence and "denied" not in evidence


# --- Passive sensor running permanently ---

def test_sensor_rotates_and_expires_its_logs(tmp_path):
    """A permanent sensor must not fill its disk: Zeek rotates hourly and the expire service deletes
    rotated logs past the retention period, without touching the open logs or Zeek's own state."""
    compose = yaml.safe_load((SENSOR / "docker-compose.yml").read_text())
    expire = compose["services"]["expire"]
    assert "zeek-logs:/logs" in expire["volumes"] and "zeek-logs:/logs" in compose["services"]["sensor"]["volumes"]
    assert "Log::default_rotation_interval" in (SENSOR / "qsentinel.zeek").read_text()

    old = time.time() - 31 * 86400
    for name in ("ssl.2026-10-01-00-00-00.log", "x509.2026-10-01-00-00-00.log.gz", "ssl.log", ".state/seen.log"):
        (tmp_path / name).parent.mkdir(exist_ok=True)
        (tmp_path / name).write_text("{}\n")
    for name in ("ssl.2026-10-01-00-00-00.log", "x509.2026-10-01-00-00-00.log.gz", ".state/seen.log"):
        os.utime(tmp_path / name, (old, old))
    (tmp_path / "ssl.2026-12-01-00-00-00.log").write_text("{}\n")  # rotated, but inside retention
    subprocess.run(["sh", str(SENSOR / "expire-logs.sh"), str(tmp_path)], check=True,
                   env={**os.environ, "RETENTION_DAYS": "30"}, capture_output=True)
    left = sorted(p.relative_to(tmp_path).as_posix() for p in tmp_path.rglob("*") if p.is_file())
    assert left == [".state/seen.log", "ssl.2026-12-01-00-00-00.log", "ssl.log"]


def test_rotated_sensor_logs_are_still_read(tmp_path):
    """Rotation renames ssl.log to ssl.<time>.log; the collector must still find the handshakes in them."""
    logs = tmp_path / "logs"
    logs.mkdir(parents=True)
    row = {"id.resp_h": "10.0.0.5", "id.resp_p": 443, "version": "TLSv13", "cipher": "TLS_AES_256_GCM_SHA384",
           "curve": "x25519", "server_name": "pay.internal", "established": True}
    (logs / "ssl.2026-12-05-11-00-00.log").write_text(json.dumps(row) + "\n")
    (logs / "ssl.log").write_text(json.dumps(row) + "\n")
    assets, _, _ = run(tmp_path, [system(targets=[{"collector": "zeek_logs", "target": str(logs)}])], scope_paths=[logs])
    assert assets[("X25519", "key_exchange")]["observation_count"] == 2
