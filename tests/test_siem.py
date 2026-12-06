"""Splunk and Microsoft Sentinel searches, against a local HTTPS server that answers like the real APIs.

No real SIEM was available. The recorded responses in data/siem are hand-written in the documented shapes:
Splunk ``search/v2/jobs/export`` with ``output_mode=json`` (one ``{"preview", "result"}`` object per line) and
``saved/searches/{name}`` (an Atom-style ``entry[].content``); the Log Analytics query API's
``{"tables": [{"columns", "rows"}]}`` and Entra ID's client-credentials token reply. The server is HTTPS with
its own CA, so certificate verification is exercised, not bypassed.
"""

import ipaddress
import json
import ssl
import tarfile
import threading
import urllib.error
import urllib.parse
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from helpers import run, system
from qsentinel import bundle
from qsentinel.collectors.siem import SentinelQueryCollector, SplunkSearchCollector
from qsentinel.models import FixRoute, LocationKind, Usage

DATA = Path(__file__).parent / "data" / "siem"
TOKEN = "splunk-test-token-6c1f0e2a9b"
AAD_TOKEN = "aad-test-token-0d4b7e91"
CLIENT_SECRET = "sp-test-secret-77a1c3"
WORKSPACE = "11111111-2222-3333-4444-555555555555"


@pytest.fixture(scope="module")
def ca(tmp_path_factory):
    """A CA and a server certificate for 127.0.0.1 signed by it."""
    root = tmp_path_factory.mktemp("ca")
    now = datetime.now(UTC)

    def cert(subject, issuer, key, signer, ca_cert, sans=()):
        builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer).public_key(key.public_key())
                   .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(days=1))
                   .not_valid_after(now + timedelta(days=1))
                   .add_extension(x509.BasicConstraints(ca=ca_cert, path_length=None), critical=True)
                   .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=ca_cert, crl_sign=ca_cert,
                                                content_commitment=False, key_encipherment=False,
                                                data_encipherment=False, key_agreement=False, encipher_only=False,
                                                decipher_only=False), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False))
        if not ca_cert:
            builder = builder.add_extension(x509.SubjectAlternativeName(
                [x509.IPAddress(ipaddress.ip_address(s)) for s in sans]), critical=False).add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), critical=False).add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        return builder.sign(signer, hashes.SHA256())

    ca_key, leaf_key = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test SIEM CA")])
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    ca_cert = cert(ca_name, ca_name, ca_key, ca_key, True)
    leaf = cert(leaf_name, ca_name, leaf_key, ca_key, False, ["127.0.0.1"])
    (root / "ca.pem").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    (root / "server.pem").write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
    (root / "server.key").write_bytes(leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return root


class FakeSIEM:
    """Answers each (method, path) from ``routes`` and records every request it was sent."""

    def __init__(self, ca_dir: Path):
        self.routes: dict[tuple[str, str], tuple[int, dict, bytes]] = {}
        self.requests: list[dict] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length).decode() if length else ""
                fake.requests.append({"method": self.command, "path": self.path, "headers": dict(self.headers),
                                      "body": body})
                status, headers, payload = fake.routes.get((self.command, self.path.split("?")[0]),
                                                           (404, {}, b'{"messages":[{"type":"ERROR","text":"no route"}]}'))
                if callable(payload):
                    payload = payload(fake.requests[-1])
                self.send_response(status)
                for k, v in headers.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(ca_dir / "server.pem", ca_dir / "server.key")
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.target = f"127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, args=(0.05,), daemon=True)
        self.thread.start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join()


@pytest.fixture
def siem(ca):
    fake = FakeSIEM(ca)
    yield fake
    fake.close()


@pytest.fixture
def env(monkeypatch):
    for name in ("SPLUNK_TOKEN", "SENTINEL_TOKEN", "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SPLUNK_TOKEN", TOKEN)
    return monkeypatch


EXPORT = "/services/search/v2/jobs/export"
SENTINEL_PATH = f"/v1/workspaces/{WORKSPACE}/query"


def splunk(siem, ca, **options):
    return SplunkSearchCollector().collect(siem.target, {"ca_file": str(ca / "ca.pem"), **options})


def sentinel(siem, ca, **options):
    return SentinelQueryCollector().collect(siem.target, {"ca_file": str(ca / "ca.pem"), "workspace": WORKSPACE,
                                                          "query": "TlsSummary", **options})


def by(found):
    return {(o.location, o.algorithm_raw, o.usage): o for o in found}


def form(request):
    return {k: v[0] for k, v in urllib.parse.parse_qs(request["body"]).items()}


# --- Splunk ---

def test_splunk_results_become_the_observations_the_access_log_collector_makes(siem, ca, env):
    siem.routes[("POST", EXPORT)] = (200, {"Content-Type": "application/json"}, (DATA / "splunk_export.jsonl").read_bytes())
    found, limitations = splunk(siem, ca, query="index=web | stats count by ssl_protocol ssl_cipher ssl_curve host")
    seen = by(found)

    # The group is read where the SIEM has it, and a stats count weights the row: 1200 connections, not one.
    hybrid = seen[("pay.example.com", "X25519MLKEM768", Usage.KEY_EXCHANGE)]
    assert (hybrid.count, hybrid.protocol, hybrid.location_kind) == (1200, "TLSv1.3", None)
    # TLS 1.2 suites are split as tls_access_logs splits them; a multivalue host stands as its first value.
    assert {k[1:] for k in seen if k[0] == "legacy.example.com"} == {
        ("ECDH", Usage.KEY_EXCHANGE), ("RSA", Usage.SIGNATURE), ("AES-128", Usage.ENCRYPTION)}
    assert seen[("legacy.example.com", "ECDH", Usage.KEY_EXCHANGE)].count == 35
    # A preview row is a partial result Splunk later replaces; counting it would double the connections.
    assert not any(o.location == "preview.example.com" for o in found)
    # TLS 1.3 without a group is not guessed.
    assert seen[("api.example.com:8443", "unknown", Usage.KEY_EXCHANGE)].count == 7
    assert any(t.startswith("7 TLS 1.3 connection(s) had no key-exchange group") for t in limitations)
    # SSH rows, placed by Zeek's responder address and port; a host key is replaced, not reconfigured.
    host_key = seen[("10.1.2.3:22", "RSA", Usage.SIGNATURE)]
    assert (host_key.protocol, host_key.count, host_key.fix_route, host_key.evidence) == \
        ("SSH-2", 40, FixRoute.KEY_REPLACEMENT, "ssh-rsa")
    assert seen[("10.1.2.3:22", "X25519", Usage.KEY_EXCHANGE)].fix_route is FixRoute.CONFIGURATION
    # A row with no host is placed by the search, as a name rather than an endpoint.
    nameless = seen[(f"{siem.target} search", "RSA", Usage.KEY_EXCHANGE)]
    assert (nameless.count, nameless.location_kind) == (2, LocationKind.OTHER)
    assert any(t.startswith("5000 connection(s) in the results had neither") for t in limitations)

    (request,) = siem.requests
    assert request["method"] == "POST" and request["path"] == EXPORT
    assert request["headers"]["Authorization"] == f"Bearer {TOKEN}"
    sent = form(request)
    assert sent["search"].startswith("search index=web")  # the REST API needs the generating command spelled out
    assert (sent["output_mode"], sent["earliest_time"], sent["latest_time"]) == ("json", "-7d", "now")
    assert "(-7d to now)" in limitations[0]


def test_a_saved_search_runs_the_text_that_was_checked_over_its_own_time_range(siem, ca, env):
    definition = json.loads((DATA / "splunk_saved_search.json").read_text())
    path = "/servicesNS/-/search/saved/searches/PQC%20TLS%20inventory"
    siem.routes[("GET", path)] = (200, {}, json.dumps(definition).encode())
    siem.routes[("POST", EXPORT)] = (200, {}, (DATA / "splunk_export.jsonl").read_bytes())
    splunk(siem, ca, saved_search="PQC TLS inventory")

    get, export = siem.requests
    assert get["method"] == "GET" and get["path"] == path + "?output_mode=json"
    sent = form(export)
    assert sent["search"] == "search " + definition["entry"][0]["content"]["search"]
    assert (sent["earliest_time"], sent["latest_time"]) == ("-30d@d", "now")


@pytest.mark.parametrize("query", [
    "index=web | stats count by host | collect index=summary",
    "index=web | outputlookup tls.csv",
    "index=web | sendemail to=x@example.com",
    "index=web | delete",
    "index=web [| inputlookup a.csv | outputlookup b.csv]",
    "index=web | OUTPUTCSV out",
    "index=web | `my_macro`",
])
def test_a_search_that_could_write_send_or_hide_commands_is_refused_before_any_request(siem, ca, env, query):
    with pytest.raises(ValueError, match="command|macro"):
        splunk(siem, ca, query=query)
    assert siem.requests == []


def test_reading_tables_from_a_lookup_is_not_mistaken_for_writing(siem, ca, env):
    siem.routes[("POST", EXPORT)] = (200, {}, b"")
    splunk(siem, ca, query="| inputlookup tls_hosts.csv | search collector=yes")  # "collect" only as a word
    assert len(siem.requests) == 1


def test_a_saved_search_that_writes_is_refused_after_reading_it_and_never_run(siem, ca, env):
    definition = json.loads((DATA / "splunk_saved_search.json").read_text())
    definition["entry"][0]["content"]["search"] += " | outputlookup tls_summary.csv"
    siem.routes[("GET", "/servicesNS/-/search/saved/searches/s")] = (200, {}, json.dumps(definition).encode())
    with pytest.raises(ValueError, match="outputlookup"):
        splunk(siem, ca, saved_search="s")
    assert [r["method"] for r in siem.requests] == ["GET"]


def test_a_fatal_message_in_the_stream_fails_the_run_instead_of_reporting_a_partial_inventory(siem, ca, env):
    stream = (b'{"preview":false,"offset":0,"result":{"ssl_protocol":"TLSv1.2","ssl_cipher":"AES256-SHA"}}\n'
              b'{"messages":[{"type":"FATAL","text":"Search auto-canceled"}]}\n')
    siem.routes[("POST", EXPORT)] = (200, {}, stream)
    with pytest.raises(RuntimeError, match="Search auto-canceled"):
        splunk(siem, ca, query="index=web")


def test_a_stream_cut_off_mid_row_fails_the_run(siem, ca, env):
    siem.routes[("POST", EXPORT)] = (200, {}, b'{"preview":false,"offset":0,"result":{"ssl_proto')
    with pytest.raises(RuntimeError, match="cut off"):
        splunk(siem, ca, query="index=web")


def test_a_warning_in_the_stream_is_kept_as_a_limitation(siem, ca, env):
    siem.routes[("POST", EXPORT)] = (200, {}, b'{"messages":[{"type":"WARN","text":"Search truncated at 50000"}]}\n')
    _, limitations = splunk(siem, ca, query="index=web")
    assert "Splunk warned: Search truncated at 50000" in limitations
    assert "The search returned no rows." in limitations


# --- credentials ---

@pytest.mark.parametrize("key", ["token", "Password", "client_secret"])
def test_a_credential_written_into_the_manifest_is_refused_and_not_repeated(siem, ca, env, key):
    """The manifest is copied into the evidence bundle, so a token in it would leave the client network."""
    with pytest.raises(ValueError, match="token_env") as info:
        splunk(siem, ca, query="index=web", **{key: "literal-credential-value"})
    assert "literal-credential-value" not in str(info.value)
    assert siem.requests == []


def test_the_token_is_read_from_the_variable_the_options_name(siem, ca, env):
    env.setenv("ACME_SPLUNK", "another-token-1234")
    siem.routes[("POST", EXPORT)] = (200, {}, b"")
    splunk(siem, ca, query="index=web", token_env="ACME_SPLUNK")
    assert siem.requests[0]["headers"]["Authorization"] == "Bearer another-token-1234"
    env.delenv("ACME_SPLUNK")
    with pytest.raises(ValueError, match="ACME_SPLUNK is not set"):
        splunk(siem, ca, query="index=web", token_env="ACME_SPLUNK")


def test_an_error_body_that_echoes_the_token_is_redacted(siem, ca, env):
    siem.routes[("POST", EXPORT)] = (401, {}, lambda r: json.dumps({"messages": [
        {"type": "ERROR", "text": f"call not properly authenticated: {r['headers']['Authorization']}"}]}).encode())
    with pytest.raises(RuntimeError) as info:
        splunk(siem, ca, query="index=web")
    assert "HTTP 401" in str(info.value) and "call not properly authenticated" in str(info.value)
    assert TOKEN not in str(info.value)


# --- transport ---

def test_the_server_certificate_is_verified(siem, ca, env):
    """Without the CA that signed it, the self-hosted certificate is refused and nothing is sent."""
    with pytest.raises(urllib.error.URLError, match="CERTIFICATE_VERIFY_FAILED"):
        SplunkSearchCollector().collect(siem.target, {"query": "index=web"})
    assert siem.requests == []


def test_a_redirect_is_not_followed_so_the_token_never_reaches_another_host(siem, ca, env):
    other = FakeSIEM(ca)
    try:
        siem.routes[("POST", EXPORT)] = (302, {"Location": f"https://{other.target}/steal"}, b"")
        with pytest.raises(RuntimeError, match="HTTP 302"):
            splunk(siem, ca, query="index=web")
        assert other.requests == []
    finally:
        other.close()


# --- Sentinel ---

def test_sentinel_rows_become_the_same_observations(siem, ca, env):
    env.setenv("SENTINEL_TOKEN", AAD_TOKEN)
    siem.routes[("POST", SENTINEL_PATH)] = (200, {}, (DATA / "sentinel_query.json").read_bytes())
    found, limitations = sentinel(siem, ca, timespan="P30D")
    seen = by(found)

    assert seen[("portal.example.com", "secp384r1", Usage.KEY_EXCHANGE)].count == 310  # summarize count() -> count_
    assert seen[("portal.example.com", "ECDSA", Usage.SIGNATURE)].count == 12
    dh = seen[("bastion.example.com:22", "DH", Usage.KEY_EXCHANGE)]
    assert (dh.key_bits, dh.count, dh.protocol) == (2048, 9, "SSH-2")
    assert seen[("bastion.example.com:22", "ECDSA", Usage.SIGNATURE)].key_bits == 256

    (request,) = siem.requests
    assert request["headers"]["Authorization"] == f"Bearer {AAD_TOKEN}"
    assert json.loads(request["body"]) == {"query": "TlsSummary", "timespan": "P30D"}
    assert "(P30D)" in limitations[0]


def test_a_partial_sentinel_result_is_reported_not_passed_off_as_complete(siem, ca, env):
    env.setenv("SENTINEL_TOKEN", AAD_TOKEN)
    body = json.loads((DATA / "sentinel_query.json").read_text())
    body["error"] = {"code": "PartialError", "message": "Query result set has exceeded the internal limit"}
    siem.routes[("POST", SENTINEL_PATH)] = (200, {}, json.dumps(body).encode())
    found, limitations = sentinel(siem, ca)
    assert found
    assert any("partial result: Query result set has exceeded" in t for t in limitations)


def test_without_a_token_sentinel_signs_in_as_the_service_principal_from_the_environment(siem, ca, env):
    env.setenv("AZURE_TENANT_ID", "contoso-tenant")
    env.setenv("AZURE_CLIENT_ID", "app-id")
    env.setenv("AZURE_CLIENT_SECRET", CLIENT_SECRET)
    siem.routes[("POST", "/contoso-tenant/oauth2/v2.0/token")] = (200, {}, json.dumps(
        {"token_type": "Bearer", "expires_in": 3599, "access_token": AAD_TOKEN}).encode())
    siem.routes[("POST", SENTINEL_PATH)] = (200, {}, (DATA / "sentinel_query.json").read_bytes())
    sentinel(siem, ca, authority=siem.target)

    sign_in, query = siem.requests
    assert form(sign_in) == {"grant_type": "client_credentials", "client_id": "app-id",
                             "client_secret": CLIENT_SECRET, "scope": "https://api.loganalytics.io/.default"}
    assert "Authorization" not in sign_in["headers"]
    assert query["headers"]["Authorization"] == f"Bearer {AAD_TOKEN}"


def test_a_failed_sign_in_names_what_is_missing_and_never_repeats_the_secret(siem, ca, env):
    env.setenv("AZURE_CLIENT_SECRET", CLIENT_SECRET)
    with pytest.raises(ValueError, match="AZURE_TENANT_ID, AZURE_CLIENT_ID") as info:
        sentinel(siem, ca)
    assert CLIENT_SECRET not in str(info.value)
    env.setenv("AZURE_TENANT_ID", "t")
    env.setenv("AZURE_CLIENT_ID", "c")
    siem.routes[("POST", "/t/oauth2/v2.0/token")] = (401, {}, json.dumps(
        {"error": {"message": f"AADSTS7000215: Invalid client secret provided: {CLIENT_SECRET}"}}).encode())
    with pytest.raises(RuntimeError, match="AADSTS7000215") as info:
        sentinel(siem, ca, authority=siem.target)
    assert CLIENT_SECRET not in str(info.value)


def test_sentinel_needs_a_workspace_and_a_query(siem, ca, env):
    env.setenv("SENTINEL_TOKEN", AAD_TOKEN)
    with pytest.raises(ValueError, match="options.workspace is required"):
        sentinel(siem, ca, workspace="")
    assert siem.requests == []


# --- end to end ---

def _engagement(siem, ca, tmp_path, scope_hosts, **target):
    return run(tmp_path, [system(targets=[{"collector": "splunk_search", "target": siem.target, **target,
                                           "options": {"query": "index=web", "ca_file": str(ca / "ca.pem")}}])],
               scope={"hosts": scope_hosts, "paths": []})


def test_an_engagement_collects_from_splunk_and_ships_no_credential(siem, ca, env, tmp_path):
    siem.routes[("POST", EXPORT)] = (200, {}, (DATA / "splunk_export.jsonl").read_bytes())
    assets, coverage, out = _engagement(siem, ca, tmp_path, ["127.0.0.1"], exposure="internal")
    assert coverage[0].ok, coverage[0].error
    assert ("X25519MLKEM768", "key_exchange") in assets
    packed = bundle.pack(out, tmp_path / "bundle.tar.gz")
    with tarfile.open(packed) as tar:
        shipped = b"".join(tar.extractfile(m).read() for m in tar.getmembers())
    assert shipped and TOKEN.encode() not in shipped
    areas = {a["id"]: a["status"] for a in json.loads((out / "run.json").read_text())["areas"]}
    assert areas["tls.internal"] == areas["ssh.internal"] == "covered"


def test_the_siems_own_address_does_not_decide_which_hop_its_telemetry_covers(siem, ca, env, tmp_path):
    """127.0.0.1 is where the SIEM answers, not where the connections it logged were."""
    siem.routes[("POST", EXPORT)] = (200, {}, (DATA / "splunk_export.jsonl").read_bytes())
    _, coverage, out = _engagement(siem, ca, tmp_path, ["127.0.0.1"])
    assert coverage[0].ok
    areas = {a["id"]: a for a in json.loads((out / "run.json").read_text())["areas"]}
    assert areas["tls.internal"]["status"] == "not_covered"
    assert "does not declare whether that target is external or internal" in areas["tls.internal"]["detail"]


def test_a_siem_outside_the_scope_is_never_contacted(siem, ca, env, tmp_path):
    _, coverage, _ = _engagement(siem, ca, tmp_path, ["splunk.example.com"])
    assert coverage[0].error == "outside the authorised scope"
    assert siem.requests == []
