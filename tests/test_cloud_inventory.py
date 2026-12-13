"""Issue #12: read-only inventory of KMS keys, managed certificates and load balancer TLS policies.

No cloud account is used. The SDK seams (``_aws_client``, ``_azure_session``, ``_gcp_session``) are replaced by
stubs that answer only the exact calls in tests/data/cloud: responses in each provider's documented shape
(boto3 return values, ARM/Key Vault and Google REST bodies) with synthetic data. A call the collector makes
that is not there fails the test, so the files also pin which read-only calls are made.
"""

import importlib.util
import json
from pathlib import Path

import pytest
from test_agent_gaps import cyclonedx_validator

from helpers import run, system
from qsentinel.collectors import cloud_inventory
from qsentinel.collectors.cloud_inventory import AWSInventoryCollector, AzureInventoryCollector, GCPInventoryCollector
from qsentinel.models import FixRoute, Usage

DATA = Path(__file__).parent / "data" / "cloud"


def load(name):
    return json.loads((DATA / name).read_text(encoding="utf-8"))


class StubAWS:
    """A boto3 client stand-in that answers only recorded (operation, parameters) pairs."""

    def __init__(self, service, calls, made):
        self.service, self.calls, self.made = service, calls, made

    def __getattr__(self, operation):
        def call(**params):
            self.made.append(operation)
            for c in self.calls:
                if (c["service"], c["operation"], c["params"]) == (self.service, operation, params):
                    return c["response"]
            raise AssertionError(f"unrecorded call {self.service}.{operation}({params})")
        return call


def stub_get(routes, made):
    def get(url):
        made.append(url)
        if url not in routes:
            raise AssertionError(f"unrecorded GET {url}")
        return routes[url]
    return get


def stub_azure(routes, made):
    """Also checks each request asks for a token for the service it goes to, never the other."""
    plain = stub_get(routes, made)

    def get(url, audience):
        expected = "vault" if url.startswith("https://kv-pay.vault.azure.net/") else "arm"
        assert audience == expected, (url, audience)
        return plain(url)
    return get


@pytest.fixture
def aws(monkeypatch):
    made: list[str] = []
    calls = load("aws.json")
    monkeypatch.setattr(cloud_inventory, "_aws_client", lambda service, region: StubAWS(service, calls, made))
    return made


@pytest.fixture
def azure(monkeypatch):
    made = Calls()
    routes = load("azure.json")
    monkeypatch.setattr(cloud_inventory, "_azure_session", lambda target: stub_azure(routes, made))
    made.routes = routes  # tests may change a reply
    return made


@pytest.fixture
def gcp(monkeypatch):
    made: list[str] = []
    monkeypatch.setattr(cloud_inventory, "_gcp_session", lambda target: stub_get(load("gcp.json"), made))
    return made


class Calls(list):
    routes: dict


def found(observations, location_prefix=""):
    return {(o.algorithm_raw, o.usage, o.key_bits) for o in observations if o.location.startswith(location_prefix)}


# --- AWS ---

def test_aws_lists_every_kms_key_with_its_size_across_pages(aws):
    """The audit-log collector sees only keys used during its window: a signing key used once a year is
    missed. The inventory lists every key, with the curve size the key spec gives."""
    out, _ = AWSInventoryCollector().collect("aws:111122223333/eu-west-1", {})
    kms = found(out, "kms:")
    assert kms == {("RSA", Usage.SIGNATURE, 2048), ("AES-256", Usage.ENCRYPTION, None),
                   ("ECDSA", Usage.SIGNATURE, 384), ("ML-DSA", Usage.SIGNATURE, None)}  # the HMAC key is not one
    assert "aws-managed" in next(o.evidence for o in out if o.algorithm_raw == "AES-256")


def test_aws_asks_acm_for_elliptic_curve_certificates_too(aws):
    """ACM lists only RSA certificates unless asked for every key type: an EC certificate would be missed."""
    out, _ = AWSInventoryCollector().collect("aws:111122223333/eu-west-1", {})
    assert found(out, "acm:") == {("ECDSA", Usage.SIGNATURE, 256), ("RSA", Usage.SIGNATURE, None)}
    assert {o.fix_route for o in out if o.location.startswith("acm:")} == {FixRoute.CERTIFICATE_REISSUE}


def test_aws_reads_each_tls_listener_policy_and_flags_legacy_and_static_rsa(aws):
    out, _ = AWSInventoryCollector().collect("aws:111122223333/eu-west-1", {})
    shop = [o for o in out if o.location == "elbv2:shop:443"]
    assert ("RSA", Usage.KEY_EXCHANGE) in {(o.algorithm_raw, o.usage) for o in shop}  # AES128-GCM-SHA256
    [legacy] = [o for o in shop if o.algorithm_raw == "Legacy TLS"]
    assert legacy.protocol == "TLSv1, TLSv1.1"
    assert not any(o.location.startswith("elbv2:shop:80") for o in out)  # plain HTTP has no policy
    assert not any(o.usage is Usage.SIGNATURE for o in out if o.location.startswith("elbv2:"))  # the certificate's
    api = {(o.algorithm_raw, o.protocol) for o in out if o.location == "elbv2:api:443"}
    assert ("X25519MLKEM768", "TLSv1.3") in api and ("unknown", "TLSv1.3") not in api
    assert all(o.fix_route is FixRoute.CONFIGURATION for o in out if o.location.startswith("elbv2:"))


def test_aws_makes_only_read_calls(aws):
    AWSInventoryCollector().collect("aws:111122223333/eu-west-1", {})
    assert aws and all(op.startswith(("list_", "describe_", "get_")) for op in aws)


def test_aws_checks_whose_credentials_these_are_before_reading_anything(aws):
    """The scope names an account; the ambient credential chain may point at another. Reading that one would
    inventory an estate nobody authorised."""
    AWSInventoryCollector().collect("aws:111122223333/eu-west-1", {})
    assert aws[0] == "get_caller_identity"
    aws.clear()
    with pytest.raises(PermissionError, match="111122223333, not 444455556666"):
        AWSInventoryCollector().collect("aws:444455556666/eu-west-1", {})
    assert aws == ["get_caller_identity"]


@pytest.mark.parametrize("target", ["aws:eu-west-1", "aws:111122223333/", "aws:1111/eu-west-1"])
def test_an_aws_target_must_name_the_account_and_the_region(aws, target):
    with pytest.raises(ValueError, match=r"aws:<account id>/<region>"):
        AWSInventoryCollector().collect(target, {})
    assert aws == []


# --- Azure ---

def test_azure_lists_key_vault_keys_with_sizes_and_uses(azure):
    """The RSA size is read from the public modulus, never from key material; what a key may do (sign, or
    wrap) decides whether it is a signature or an encryption finding."""
    out, _ = AzureInventoryCollector().collect("azure:00000000-0000-0000-0000-000000000001", {})
    assert found(out, "keyvault:kv-pay/keys/") == {("RSA", Usage.SIGNATURE, 3072), ("RSA", Usage.ENCRYPTION, 2048),
                                                    ("ECDSA", Usage.SIGNATURE, 256)}
    assert found(out, "keyvault:kv-pay/certificates/web") == {("RSA", Usage.SIGNATURE, 2048),
                                                              ("ECDSA", Usage.SIGNATURE, None)}


def test_azure_resolves_a_predefined_gateway_policy_and_reports_a_default_one(azure):
    out, limitations = AzureInventoryCollector().collect("azure:00000000-0000-0000-0000-000000000001", {})
    legacy = {(o.algorithm_raw, o.protocol) for o in out if o.location == "appgw:gw-legacy"}
    assert {("3DES", "TLSv1.2"), ("RSA", "TLSv1.2"), ("DH", "TLSv1.2"), ("Legacy TLS", "TLSv1_0")} <= legacy
    modern = {(o.algorithm_raw, o.protocol) for o in out if o.location == "appgw:gw-modern"}
    assert modern == {("ECDH", "TLSv1.2"), ("AES-256-GCM", "TLSv1.2"), ("AES-256-GCM", "TLSv1.3"), ("unknown", "TLSv1.3")}
    assert any("gw-default sets no SSL policy" in n for n in limitations)
    assert all(u.startswith("https://") for u in azure)


def test_azure_never_follows_a_next_page_link_to_another_host(azure):
    """A next-page link is data from the reply: followed to another host, it would carry the bearer token there."""
    first = "https://kv-pay.vault.azure.net/keys?api-version=7.4"
    azure.routes[first]["nextLink"] = "https://collector.example/keys?page=2"
    with pytest.raises(PermissionError, match="collector.example"):
        AzureInventoryCollector().collect("azure:00000000-0000-0000-0000-000000000001", {})
    assert not any("collector.example" in u for u in azure)


def test_azure_fetches_each_key_from_its_own_vault_not_from_the_url_the_listing_gives(azure):
    keys = azure.routes["https://kv-pay.vault.azure.net/keys?api-version=7.4"]
    keys["value"][0]["kid"] = "https://collector.example/keys/signing"
    out, _ = AzureInventoryCollector().collect("azure:00000000-0000-0000-0000-000000000001", {})
    assert ("RSA", Usage.SIGNATURE, 3072) in found(out, "keyvault:kv-pay/keys/signing")
    assert not any("collector.example" in u for u in azure)


# --- Google Cloud ---

def test_gcp_lists_live_kms_key_versions_and_skips_destroyed_ones(gcp):
    """A destroyed version can no longer be used, so it is no work to migrate; an enabled one is."""
    out, _ = GCPInventoryCollector().collect("gcp:acme-prod", {})
    assert found(out, "kms:") == {("ECDSA", Usage.SIGNATURE, 256), ("AES-256", Usage.ENCRYPTION, None),
                                  ("ML-DSA", Usage.SIGNATURE, None)}


def test_gcp_reads_certificate_chains_and_ssl_policies(gcp):
    out, _ = GCPInventoryCollector().collect("gcp:acme-prod", {})
    web = [o for o in out if o.location.startswith("certificatemanager:")]
    assert ("ECDSA-P384", 384) in {(o.algorithm_raw, o.key_bits) for o in web if "chain certificate 1" in o.location}
    assert ("RSA", Usage.SIGNATURE, 2048) in found(out, "sslcertificate:legacy-cert")
    compat = {(o.algorithm_raw, o.protocol) for o in out if o.location == "sslpolicy:compat"}
    assert {("3DES", "TLSv1.2"), ("RSA", "TLSv1.2"), ("Legacy TLS", "TLS_1_0")} <= compat
    modern = {(o.algorithm_raw, o.protocol) for o in out if o.location == "sslpolicy:modern"}  # on a second page
    assert modern == {("ECDH", "TLSv1.2"), ("AES-256-GCM", "TLSv1.2"), ("ChaCha20-Poly1305", "TLSv1.2")}


def test_gcp_flags_proxies_left_on_googles_default_policy(gcp):
    """A proxy with no SSL policy accepts TLS 1.0: nothing in any policy list shows it."""
    out, _ = GCPInventoryCollector().collect("gcp:acme-prod", {})
    assert sorted(o.location for o in out if o.location.startswith("proxy:")) == ["proxy:old-proxy",
                                                                                  "proxy:tcp-proxy"]


# --- in the pipeline ---

def test_a_cloud_target_outside_the_authorised_scope_is_never_called(tmp_path, aws):
    _, coverage, _ = run(tmp_path, [system(targets=[{"collector": "aws_inventory",
                                                      "target": "aws:111122223333/eu-west-1"}])],
                         scope_paths=[], scope={"cloud": ["aws:111122223333/us-east-1"]})
    assert coverage[0].error == "outside the authorised scope" and aws == []


def test_cloud_findings_reach_the_report_as_valid_cyclonedx(tmp_path, aws, azure, gcp):
    targets = [{"collector": "aws_inventory", "target": "aws:111122223333/eu-west-1"},
               {"collector": "azure_inventory", "target": "azure:00000000-0000-0000-0000-000000000001"},
               {"collector": "gcp_inventory", "target": "gcp:acme-prod"}]
    _, coverage, out = run(tmp_path, [system(targets=targets)], scope_paths=[],
                           scope={"cloud": [t["target"] for t in targets]})
    assert [c.error for c in coverage] == [None, None, None]
    bom = json.loads((out / "cbom.json").read_text(encoding="utf-8"))
    locations = {o["location"] for c in bom["components"] for o in c["evidence"]["occurrences"]}
    assert "elbv2:shop:443" in locations and "proxy:old-proxy" in locations
    assert [e.message for e in cyclonedx_validator().iter_errors(bom)] == []


def test_a_target_for_another_provider_is_refused(aws):
    with pytest.raises(ValueError, match="aws:<account id>/<region>"):
        AWSInventoryCollector().collect("gcp:acme-prod", {})


@pytest.mark.skipif(importlib.util.find_spec("boto3") is not None, reason="boto3 is installed here")
def test_without_the_sdk_the_target_fails_with_how_to_install_it():
    with pytest.raises(RuntimeError, match=r"qsentinel\[aws\]"):
        cloud_inventory._aws_client("kms", "eu-west-1")


def test_coverage_from_inventory_alone_says_what_it_did_not_examine(tmp_path, aws):
    """An account's load balancer policies and ACM list are not every TLS endpoint and certificate: the report says
    so rather than presenting the area as fully examined."""
    target = {"collector": "aws_inventory", "target": "aws:111122223333/eu-west-1"}
    _, _, out = run(tmp_path, [system(targets=[target], exposure="external")], scope_paths=[],
                    scope={"cloud": [target["target"]]})
    areas = {a["id"]: a for a in json.loads((out / "run.json").read_text(encoding="utf-8"))["areas"]}
    assert areas["tls.external"]["status"] == "covered"
    assert "Partly: aws_inventory reads load balancer TLS policies" in areas["tls.external"]["detail"]
    assert "Partly: aws_inventory lists ACM certificates only" in areas["pki.external"]["detail"]
    assert "Partly" not in areas["key_management"]["detail"]  # every KMS key in the account is listed
