"""Read-only inventory from cloud APIs: KMS keys, managed certificates and load balancer TLS policies.

Unlike the audit-log collectors, which see only keys used in the period the logs span, these list what
exists. One collector per provider; the target names the account and the scope must list it under
``cloud``:

* ``aws_inventory``, target ``aws:<account id>/<region>``: KMS keys, ACM certificates, ELBv2 HTTPS/TLS listener
  policies. The account the credentials resolve to (sts:GetCallerIdentity) must be the one named, or nothing is
  read: the ambient credential chain could otherwise point at an account nobody authorised.
* ``azure_inventory``, target ``azure:<subscription id>``: Key Vault keys and certificates, Application
  Gateway SSL policies. Every request names the subscription, or a vault listed under it; a next-page link is
  followed only on the host it came from, so a token is never sent elsewhere.
* ``gcp_inventory``, target ``gcp:<project id>``: Cloud KMS key versions, Certificate Manager and Compute
  SSL certificates, Compute SSL policies and the HTTPS/SSL proxies left on Google's default policy.

Credentials come only from each SDK's standard chain (boto3's default chain, azure-identity's
DefaultAzureCredential, google-auth's application default credentials): nothing is read from the manifest.
Every call is a list, describe or get. Install the SDK with ``pip install qsentinel[aws]`` (or ``[azure]``,
``[gcp]``); without it the target is reported as not collected. Key material is never requested: public
key sizes come from key metadata, and a certificate is parsed for its key and issuer signature only.
"""

from __future__ import annotations

import base64
import json
import re
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from typing import Any

from cryptography import x509

from .. import net
from ..models import Confidence, FixRoute, LocationKind, Observation, Usage
from . import Collector, register
from .cloudtrail_kms import _key_spec
from .common import certificate_findings, suite_findings

Get = Callable[[str], dict]
AzureGet = Callable[[str, str], dict]  # (url, audience: "arm" or "vault") -> JSON

# qsentinel: describes-crypto-begin key specs, curve names and policy fields each provider reports, mapped to names
_ACM_KEY_TYPES = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]
_CURVE_BITS = {"P-256": 256, "P-256K": 256, "P-384": 384, "P-521": 521, "prime256v1": 256, "secp384r1": 384,
               "secp521r1": 521}
_LEGACY = {"TLSv1", "TLSv1.0", "TLSv1.1", "TLSv1_0", "TLSv1_1", "TLS_1_0", "TLS_1_1"}


def _aws_key(spec: str, key_usage: str | None) -> tuple[str, Usage, int | None] | None:
    if spec.startswith("HMAC"):
        return None  # no quantum-relevant choice
    mapped = _key_spec(spec, key_usage)
    if mapped and mapped[0] in ("ECDSA", "ECDH") and (m := re.search(r"P(\d{3})", spec)):
        return mapped[0], mapped[1], int(m[1])
    return mapped or (spec, Usage.UNKNOWN, None)


def _acm_key(algorithm: str) -> tuple[str, int | None]:
    """ACM's KeyAlgorithm: RSA_2048 -> (RSA, 2048), EC_prime256v1 -> (ECDSA, 256)."""
    kind, _, size = algorithm.partition("_")
    if kind == "RSA" and size.isdigit():
        return "RSA", int(size)
    return ("ECDSA", _CURVE_BITS.get(size)) if kind == "EC" else (algorithm, None)


def _signature(name: str) -> str:
    """SHA256WITHRSA -> RSA, SHA384WITHECDSA -> ECDSA."""
    upper = name.upper()
    return "ECDSA" if "ECDSA" in upper else "RSA" if "RSA" in upper else name


def _azure_key(key: dict) -> tuple[str, Usage, int | None]:
    """A Key Vault JSON web key: its type, curve or modulus, and the operations it allows."""
    kty, ops = key.get("kty", ""), set(key.get("key_ops") or [])
    signs, encrypts = bool(ops & {"sign", "verify"}), bool(ops & {"encrypt", "decrypt", "wrapKey", "unwrapKey"})
    if kty.startswith("RSA"):
        n = base64.urlsafe_b64decode(key.get("n", "") + "==")
        usage = Usage.SIGNATURE if signs and not encrypts else Usage.ENCRYPTION if encrypts and not signs else \
            Usage.UNKNOWN
        return "RSA", usage, len(n.lstrip(b"\x00")) * 8 or None
    if kty.startswith("EC"):
        return "ECDSA", Usage.SIGNATURE, _CURVE_BITS.get(key.get("crv", ""))
    if kty.startswith("oct"):
        return "AES", Usage.ENCRYPTION, None
    return kty or "unknown", Usage.UNKNOWN, None


def _gcp_key(algorithm: str) -> tuple[str, Usage, int | None] | None:
    """A Cloud KMS CryptoKeyVersionAlgorithm: RSA_SIGN_PSS_3072_SHA256 -> (RSA, signature, 3072)."""
    bits = int(m[1]) if (m := re.search(r"_(\d{4})(?:_|$)", algorithm)) else None
    if algorithm.startswith("HMAC_"):
        return None
    if algorithm == "GOOGLE_SYMMETRIC_ENCRYPTION" or algorithm.startswith("AES_256"):
        return "AES-256", Usage.ENCRYPTION, None
    if algorithm.startswith("AES_128"):
        return "AES-128", Usage.ENCRYPTION, None
    if algorithm.startswith("RSA_SIGN"):
        return "RSA", Usage.SIGNATURE, bits
    if algorithm.startswith("RSA_DECRYPT"):
        return "RSA", Usage.ENCRYPTION, bits
    if algorithm == "EC_SIGN_ED25519":
        return "Ed25519", Usage.SIGNATURE, None
    if m := re.match(r"EC_SIGN_(?:P|SECP)(\d{3})", algorithm):
        return "ECDSA", Usage.SIGNATURE, int(m[1])
    if algorithm.startswith("PQ_SIGN_ML_DSA"):
        return "ML-DSA", Usage.SIGNATURE, None
    if algorithm.startswith("PQ_SIGN_SLH_DSA"):
        return "SLH-DSA", Usage.SIGNATURE, None
    if algorithm.startswith("ML_KEM") or algorithm == "KEM_XWING":
        return "ML-KEM", Usage.KEY_EXCHANGE, None
    return algorithm, Usage.UNKNOWN, None


def _policy(suites: list[str], protocols: list[str], post_quantum: bool = False) -> list[tuple[str, Usage, str]]:
    """(algorithm, usage, protocol) a TLS policy allows: its key exchanges and bulk ciphers, a legacy protocol
    floor, and a post-quantum hybrid when the policy says it offers one. Server authentication is the
    certificate's, inventoried with the certificate."""
    out: set[tuple[str, Usage, str]] = set()
    for suite in suites:
        protocol = "TLSv1.3" if "_WITH_" not in suite and suite.upper().startswith("TLS_") else "TLSv1.2"
        for algorithm, usage, _ in suite_findings(suite, protocol):
            if usage is not Usage.SIGNATURE and not (algorithm == "unknown" and post_quantum):
                out.add((algorithm, usage, protocol))
    if post_quantum:
        out.add(("X25519MLKEM768", Usage.KEY_EXCHANGE, "TLSv1.3"))
    if legacy := sorted(set(protocols) & _LEGACY):
        out.add(("Legacy TLS", Usage.UNKNOWN, ", ".join(legacy)))
    return sorted(out, key=lambda t: (t[2], t[1].value, t[0]))
# qsentinel: describes-crypto-end


def _certificates(pem_or_der: bytes) -> list[x509.Certificate]:
    if pem_or_der.lstrip().startswith(b"-----BEGIN"):
        return x509.load_pem_x509_certificates(pem_or_der)
    return [x509.load_der_x509_certificate(pem_or_der)]


class _CloudCollector(Collector):
    kind = "cloud"
    fix_route = FixRoute.KEY_REPLACEMENT
    location_kind = LocationKind.OTHER
    prefix: str

    def account(self, target: str) -> str:
        provider, _, account = target.partition(":")
        if provider != self.prefix or not account:
            raise ValueError(f"target must be {self.prefix}:<{self._names}>, not {target!r}")
        return account

    _names = "account"

    def _obs(self, target: str, location: str, algorithm: str, usage: Usage, bits: int | None, evidence: str,
             **kw) -> Observation:
        return Observation(collector=self.name, target=target, location=location, algorithm_raw=algorithm,
                           usage=usage, key_bits=bits, confidence=kw.pop("confidence", Confidence.HIGH),
                           evidence=evidence, **kw)

    def _certificate(self, target: str, location: str, certs: list[x509.Certificate], note: str) -> list[Observation]:
        out = []
        for depth, cert in enumerate(certs):
            place = location if depth == 0 else f"{location} (chain certificate {depth}, " \
                                                 f"{cert.subject.rfc4514_string()})"
            for algorithm, bits, what in certificate_findings(cert):
                out.append(self._obs(target, place, algorithm, Usage.SIGNATURE, bits, f"{note}: {what}",
                                     fix_route=FixRoute.CERTIFICATE_REISSUE))
        return out

    def _policy(self, target: str, location: str, name: str, suites: list[str], protocols: list[str],
                post_quantum: bool = False) -> list[Observation]:
        return [self._obs(target, location, algorithm, usage, None, f"TLS policy {name}", protocol=protocol,
                          fix_route=FixRoute.CONFIGURATION)
                for algorithm, usage, protocol in _policy(suites, protocols, post_quantum)]


# --- AWS ---

def _aws_client(service: str, region: str) -> Any:
    """A boto3 client with boto3's default credential chain (environment, profile, SSO, instance role)."""
    try:
        import boto3
    except ImportError as exc:
        raise RuntimeError("boto3 is not installed: pip install 'qsentinel[aws]'") from exc
    return boto3.client(service, region_name=region)


def _pages(call: Callable[..., dict], items: str, token_in: str, token_out: str, **kw) -> Iterator[dict]:
    token = None
    while True:
        page = call(**kw, **({token_in: token} if token else {}))
        yield from page.get(items, [])
        if not (token := page.get(token_out)):
            return


@register
class AWSInventoryCollector(_CloudCollector):
    name, prefix, _names = "aws_inventory", "aws", "account id>/<region"

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        account, _, region = self.account(target).partition("/")
        if not re.fullmatch(r"\d{12}", account) or not region:
            raise ValueError(f"target must be aws:<account id>/<region>, not {target!r}")
        caller = _aws_client("sts", region).get_caller_identity()
        if caller.get("Account") != account:
            raise PermissionError(f"the AWS credentials are for account {caller.get('Account')}, not {account}: "
                                  "nothing was read")
        kms, acm, elb = (_aws_client(s, region) for s in ("kms", "acm", "elbv2"))
        out: list[Observation] = []
        for key in _pages(kms.list_keys, "Keys", "Marker", "NextMarker"):
            meta = kms.describe_key(KeyId=key["KeyId"])["KeyMetadata"]
            spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec", "")
            if mapped := _aws_key(spec, meta.get("KeyUsage")):
                state = f"{meta.get('KeyManager', 'CUSTOMER').lower()}-managed, {meta.get('KeyState', 'unknown')}"
                out.append(self._obs(target, f"kms:{meta['Arn']}", *mapped, f"KMS {spec} {meta.get('KeyUsage')} "
                                     f"({state})"))
        for summary in _pages(acm.list_certificates, "CertificateSummaryList", "NextToken", "NextToken",
                              Includes={"keyTypes": _ACM_KEY_TYPES}):
            cert = acm.describe_certificate(CertificateArn=summary["CertificateArn"])["Certificate"]
            where, note = f"acm:{cert['CertificateArn']}", f"ACM {cert.get('DomainName', '')}".rstrip()
            algorithm, bits = _acm_key(cert.get("KeyAlgorithm", ""))
            out.append(self._obs(target, where, algorithm, Usage.SIGNATURE, bits, f"{note}: certificate key",
                                 fix_route=FixRoute.CERTIFICATE_REISSUE))
            if sig := cert.get("SignatureAlgorithm"):
                out.append(self._obs(target, where, _signature(sig), Usage.SIGNATURE, None,
                                     f"{note}: issuer signature {sig}", fix_route=FixRoute.CERTIFICATE_REISSUE))
        policies: dict[str, dict] = {}
        for lb in _pages(elb.describe_load_balancers, "LoadBalancers", "Marker", "NextMarker"):
            for listener in _pages(elb.describe_listeners, "Listeners", "Marker", "NextMarker",
                                   LoadBalancerArn=lb["LoadBalancerArn"]):
                name = listener.get("SslPolicy")
                if listener.get("Protocol") not in ("HTTPS", "TLS") or not name:
                    continue
                if name not in policies:
                    policies[name] = elb.describe_ssl_policies(Names=[name])["SslPolicies"][0]
                policy = policies[name]
                out += self._policy(target, f"elbv2:{lb['LoadBalancerName']}:{listener['Port']}", name,
                                    [c["Name"] for c in policy.get("Ciphers", [])], policy.get("SslProtocols", []),
                                    post_quantum="-PQ-" in name)
        return out, [
            "Lists ELBv2 (Application and Network Load Balancer) listeners only: Classic Load Balancers, "
            "CloudFront and API Gateway are not read.",
            "A post-quantum ELB policy is recognised by its name (-PQ-); the classical groups it also accepts "
            "are not listed by AWS.",
            "Covers this region only; KMS and ACM keys in other regions need their own target.",
        ]


# --- Azure ---

_SCOPES = {"arm": "https://management.azure.com/.default", "vault": "https://vault.azure.net/.default"}


def _azure_session(target: str) -> AzureGet:
    """GET JSON with tokens from azure-identity's DefaultAzureCredential (environment, managed identity, CLI), for
    the audience the caller names: Resource Manager or Key Vault."""
    try:
        from azure.identity import DefaultAzureCredential
    except ImportError as exc:
        raise RuntimeError("azure-identity is not installed: pip install 'qsentinel[azure]'") from exc
    credential = DefaultAzureCredential()

    def get(url: str, audience: str) -> dict:
        if urllib.parse.urlsplit(url).scheme != "https":
            raise ValueError(f"refusing to send a token over {url!r}")
        token = credential.get_token(_SCOPES[audience]).token
        request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(request, timeout=30, context=net.tls_context()) as response:
            return json.load(response)
    return get


def _origin(url: str) -> tuple[str, str]:
    parts = urllib.parse.urlsplit(url)
    return parts.scheme, (parts.hostname or "").lower()


def _azure_list(get: AzureGet, url: str, audience: str) -> Iterator[dict]:
    """Every item across pages. A next-page link to another host is refused: following it would hand the token
    to whoever wrote the link."""
    origin = _origin(url)
    while url:
        page = get(url, audience)
        yield from page.get("value", [])
        url = page.get("nextLink") or ""
        if url and _origin(url) != origin:
            raise PermissionError(f"next-page link {url!r} leaves {origin[1]}; not followed")


ARM = "https://management.azure.com"
_VAULT_API, _ARM_VAULT_API, _NETWORK_API = "7.4", "2023-07-01", "2023-09-01"


@register
class AzureInventoryCollector(_CloudCollector):
    name, prefix, _names = "azure_inventory", "azure", "subscription id"

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        subscription = self.account(target)
        get = _azure_session(target)
        out: list[Observation] = []
        vaults = f"{ARM}/subscriptions/{subscription}/providers/Microsoft.KeyVault/vaults?api-version={_ARM_VAULT_API}"
        for vault in _azure_list(get, vaults, "arm"):
            uri = vault["properties"]["vaultUri"].rstrip("/")
            # Each item is fetched from its own vault by name, never from a URL an item carries.
            for item in _azure_list(get, f"{uri}/keys?api-version={_VAULT_API}", "vault"):
                name = urllib.parse.quote(item["kid"].rstrip("/").rsplit("/", 1)[-1])
                key = get(f"{uri}/keys/{name}?api-version={_VAULT_API}", "vault")["key"]
                algorithm, usage, bits = _azure_key(key)
                out.append(self._obs(target, f"keyvault:{vault['name']}/keys/{name}",
                                     algorithm, usage, bits, f"Key Vault {key.get('kty')} key "
                                     f"{key.get('crv') or ''}".rstrip()))
            for item in _azure_list(get, f"{uri}/certificates?api-version={_VAULT_API}", "vault"):
                name = urllib.parse.quote(item["id"].rstrip("/").rsplit("/", 1)[-1])
                cer = get(f"{uri}/certificates/{name}?api-version={_VAULT_API}", "vault")["cer"]
                out += self._certificate(target, f"keyvault:{vault['name']}/certificates/{name}",
                                         _certificates(base64.b64decode(cer)), "Key Vault certificate")
        gateways = (f"{ARM}/subscriptions/{subscription}/providers/Microsoft.Network/applicationGateways"
                    f"?api-version={_NETWORK_API}")
        limitations = [
            "Lists Key Vault vaults and Application Gateways: Managed HSM, Front Door and API Management are not read.",
        ]
        for gateway in _azure_list(get, gateways, "arm"):
            policy = gateway.get("properties", {}).get("sslPolicy") or {}
            name = policy.get("policyName") or ""
            if policy.get("policyType") == "Predefined" and name:
                predefined = get(f"{ARM}/subscriptions/{subscription}/providers/Microsoft.Network/"
                                 f"applicationGatewayAvailableSslOptions/default/predefinedPolicies/{name}"
                                 f"?api-version={_NETWORK_API}", "arm")
                policy = predefined.get("properties", {}) | {"policyName": name}
            elif not policy:
                limitations.append(f"Application Gateway {gateway['name']} sets no SSL policy, so Azure's default "
                                   "applies; its suites depend on the API version and are not listed.")
                continue
            out += self._policy(target, f"appgw:{gateway['name']}", name or policy.get("policyType", "custom"),
                                policy.get("cipherSuites", []), [policy.get("minProtocolVersion", "")])
        return out, limitations


# --- Google Cloud ---

def _gcp_session(target: str) -> Get:
    """GET JSON with google-auth's application default credentials, read-only scope."""
    try:
        import google.auth
        from google.auth.transport.requests import AuthorizedSession
    except ImportError as exc:
        raise RuntimeError("google-auth is not installed: pip install 'qsentinel[gcp]'") from exc
    credentials, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform.read-only"])
    session = AuthorizedSession(credentials)

    def get(url: str) -> dict:
        response = session.get(url, timeout=30)
        response.raise_for_status()
        return response.json()
    return get


def _gcp_list(get: Get, url: str, items: str) -> Iterator[dict]:
    token = ""
    while True:
        page = get(url + (("&" if "?" in url else "?") + f"pageToken={token}" if token else ""))
        yield from page.get(items, [])
        if not (token := page.get("nextPageToken", "")):
            return


def _gcp_aggregated(get: Get, url: str, items: str) -> Iterator[dict]:
    """Every item of a Compute aggregated list, across its global and regional scopes."""
    token = ""
    while True:
        page = get(url + (f"?pageToken={token}" if token else ""))
        for scoped in (page.get("items") or {}).values():
            yield from scoped.get(items, [])
        if not (token := page.get("nextPageToken", "")):
            return


KMS, CERTS, COMPUTE = ("https://cloudkms.googleapis.com/v1", "https://certificatemanager.googleapis.com/v1",
                       "https://compute.googleapis.com/compute/v1")


@register
class GCPInventoryCollector(_CloudCollector):
    name, prefix, _names = "gcp_inventory", "gcp", "project id"

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        project = self.account(target)
        get = _gcp_session(target)
        out: list[Observation] = []
        for location in _gcp_list(get, f"{KMS}/projects/{project}/locations", "locations"):
            for ring in _gcp_list(get, f"{KMS}/{location['name']}/keyRings", "keyRings"):
                for key in _gcp_list(get, f"{KMS}/{ring['name']}/cryptoKeys", "cryptoKeys"):
                    for version in _gcp_list(get, f"{KMS}/{key['name']}/cryptoKeyVersions", "cryptoKeyVersions"):
                        if version.get("state", "").startswith("DESTROY"):
                            continue
                        if mapped := _gcp_key(version.get("algorithm", "")):
                            out.append(self._obs(target, f"kms:{version['name']}", *mapped,
                                                 f"Cloud KMS {version['algorithm']} ({version.get('state')}, "
                                                 f"{version.get('protectionLevel', 'SOFTWARE')})"))
        for cert in _gcp_list(get, f"{CERTS}/projects/{project}/locations/-/certificates", "certificates"):
            if pem := cert.get("pemCertificate"):
                out += self._certificate(target, f"certificatemanager:{cert['name']}", _certificates(pem.encode()),
                                         "Certificate Manager certificate")
        for cert in _gcp_aggregated(get, f"{COMPUTE}/projects/{project}/aggregated/sslCertificates",
                                    "sslCertificates"):
            if pem := cert.get("certificate"):
                out += self._certificate(target, f"sslcertificate:{cert['name']}", _certificates(pem.encode()),
                                         f"Compute SSL certificate ({cert.get('type', 'SELF_MANAGED').lower()})")
        for policy in _gcp_aggregated(get, f"{COMPUTE}/projects/{project}/aggregated/sslPolicies", "sslPolicies"):
            out += self._policy(target, f"sslpolicy:{policy['name']}", f"{policy['name']} ({policy.get('profile')})",
                                policy.get("enabledFeatures", []), [policy.get("minTlsVersion", "")])
        proxies = list(_gcp_aggregated(get, f"{COMPUTE}/projects/{project}/aggregated/targetHttpsProxies",
                                       "targetHttpsProxies"))
        proxies += _gcp_list(get, f"{COMPUTE}/projects/{project}/global/targetSslProxies", "items")
        for proxy in proxies:
            if not proxy.get("sslPolicy"):
                out.append(self._obs(target, f"proxy:{proxy['name']}", "Legacy TLS", Usage.UNKNOWN, None,
                                     "no SSL policy: Google's default (COMPATIBLE profile, TLS 1.0 minimum)",
                                     protocol="TLSv1.0", fix_route=FixRoute.CONFIGURATION))
        return out, [
            "An SSL policy is listed whether or not a proxy uses it; a proxy with none is listed on its own.",
            "Google-managed certificates appear once provisioned; ones still provisioning have no certificate yet.",
        ]
