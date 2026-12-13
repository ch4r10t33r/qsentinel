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
from pydantic import ValidationError

from helpers import run, system
from qsentinel import bundle
from qsentinel.collectors import siem as siem_module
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
    # TLS 1.2 suites are split as tls_access_logs splits them; a multivalue field repeating one value is that value.
    assert {k[1:] for k in seen if k[0] == "legacy.example.com"} == {
        ("ECDH", Usage.KEY_EXCHANGE), ("RSA", Usage.SIGNATURE), ("AES-128-GCM", Usage.ENCRYPTION)}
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
    # Two ciphers in one row cannot be paired with its protocol and count: not counted, and said so, so RC4 is not
    # silently dropped while AES is reported (or the other way round).
    assert not any(o.location == "old.example.com" for o in found)
    assert any(t.startswith("1 row(s) had several values in one field") for t in limitations)
    assert not any("did not mark its last row" in t for t in limitations)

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
    "index=web | stats count by ssl_cipher | summaryindex index=summary",  # collect under another name
    "index=web | outputlookup tls.csv",
    "index=web | OUTPUTCSV out",
    "index=web | sendemail to=x@example.com",
    "index=web | delete",
    "| makeresults | runshellscript evil.sh 1 2 3 4 5 6 7 8",
    "| savedsearch writes_to_index",  # runs text that was never checked
    "| from savedsearch:writes_to_index",
    "index=web | union savedsearch:writes_to_index",
    "| makeresults | outputtelemetry input=x type=event component=a.b",
    '| dbxquery connection=prod query="DELETE FROM users"',
    "index=web | dbxoutput output=myout",
    "| rest /services/storage/passwords",
    "index=web | map search=\"search index=x\"",
    "index=web | my_app_custom_command",
    "index=web [| inputlookup a.csv | outputlookup b.csv]",
    "index=web | appendpipe [outputlookup b.csv]",  # appendpipe's body is commands, with no leading pipe
    "index=web | appendpipe [stats count | collect index=x]",
    "index=web | append [search index=a | sendemail to=x@example.com]",
    "index=web | join host [search index=a | stats count by host | outputlookup j.csv]",
    "index=web [ outputlookup foo.csv ]",  # a bare word opening a subsearch must say whether it is a command
    "index=web `tls_indexes` | stats count",  # a macro as an argument: only its expansion would show
    'index=web | eval x="unterminated',
    "index=web | stats count | ",
    "index=web ] | collect index=x",
])
def test_a_search_with_any_command_not_known_to_only_read_is_refused_before_any_request(siem, ca, env, query):
    with pytest.raises(ValueError, match="command|macro|subsearch|unterminated|unmatched"):
        splunk(siem, ca, query=query)
    assert siem.requests == []


@pytest.mark.parametrize("query", [
    'index=web ssl_cipher="a | collect index=x"',  # a pipe inside a quoted value is not a command
    'index=web msg="say \\"| delete\\" twice" | stats count by host',  # nor one after an escaped quote
    "| inputlookup tls_hosts.csv | search collector=yes",  # "collect" only as a word
    "index=web [search index=dns | fields host] | stats count by ssl_protocol ssl_cipher host",
    "index=web | appendpipe [stats count by host | eval x=1]",
    "index=web | join host [| inputlookup hosts.csv | fields host] | table host ssl_protocol ssl_cipher",
    "| tstats count from datamodel=Web by Web.ssl_protocol",
    "SEARCH index=web | Stats count by ssl_cipher",
])
def test_searches_that_only_read_are_run(siem, ca, env, query):
    siem.routes[("POST", EXPORT)] = (200, {}, b"")
    splunk(siem, ca, query=query)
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


def test_a_stream_ending_between_rows_without_its_last_row_mark_is_reported(siem, ca, env):
    rows = (DATA / "splunk_export.jsonl").read_bytes().splitlines(keepends=True)
    siem.routes[("POST", EXPORT)] = (200, {}, b"".join(rows[:-1]))  # cut where a line ends: every line parses
    found, limitations = splunk(siem, ca, query="index=web")
    assert found
    assert any("did not mark its last row" in t for t in limitations)


def test_a_warning_in_the_stream_is_kept_as_a_limitation(siem, ca, env):
    siem.routes[("POST", EXPORT)] = (200, {}, b'{"messages":[{"type":"WARN","text":"Search truncated at 50000"}]}\n')
    _, limitations = splunk(siem, ca, query="index=web")
    assert "Splunk warned: Search truncated at 50000" in limitations
    assert "The search returned no rows." in limitations


# --- credentials ---

LITERAL = "LITERAL-REAL-SPLUNK-TOKEN-123"


@pytest.mark.parametrize("key", ["token", "Password", "client_secret", "access_token", "splunk_token", "bearer",
                                 "api_token", "apiKey", "Authorization"])
def test_a_credential_in_the_manifest_stops_the_run_before_anything_is_collected_or_bundled(
        siem, ca, env, tmp_path, key):
    """The manifest is copied into the evidence bundle, so a token in it would leave the client network: the run
    must fail when the manifest is loaded, before the copy, and the error must not repeat the value."""
    with pytest.raises(ValidationError) as info:
        _engagement(siem, ca, tmp_path, ["127.0.0.1"], options={key: LITERAL})
    assert LITERAL not in str(info.value) and key in str(info.value)
    assert not (tmp_path / "out" / "manifest.yaml").exists()
    assert siem.requests == []
    with pytest.raises(ValueError) as direct:  # and a collector called without a manifest refuses it too
        splunk(siem, ca, query="index=web", **{key: LITERAL})
    assert LITERAL not in str(direct.value)


def test_a_token_pasted_where_a_variable_name_belongs_is_refused_and_not_repeated(siem, ca, env, tmp_path):
    with pytest.raises(ValidationError) as info:
        _engagement(siem, ca, tmp_path, ["127.0.0.1"], options={"token_env": "eyJhbGciOi.secret-part"})
    assert "eyJhbGciOi" not in str(info.value) and "token_env" in str(info.value)
    assert not (tmp_path / "out" / "manifest.yaml").exists()


def test_the_token_is_read_from_the_variable_the_options_name(siem, ca, env):
    env.setenv("ACME_SPLUNK", "another-token-1234")
    siem.routes[("POST", EXPORT)] = (200, {}, b"")
    splunk(siem, ca, query="index=web", token_env="ACME_SPLUNK")
    assert siem.requests[0]["headers"]["Authorization"] == "Bearer another-token-1234"
    env.delenv("ACME_SPLUNK")
    with pytest.raises(ValueError, match="the environment variable options.token_env names is not set") as info:
        splunk(siem, ca, query="index=web", token_env="ACME_SPLUNK")
    assert "ACME_SPLUNK" not in str(info.value)  # a name from the options is never quoted: it may be the token


def test_an_error_body_that_echoes_the_token_is_redacted(siem, ca, env):
    siem.routes[("POST", EXPORT)] = (401, {}, lambda r: json.dumps({"messages": [
        {"type": "ERROR", "text": f"call not properly authenticated: {r['headers']['Authorization']}"}]}).encode())
    with pytest.raises(RuntimeError) as info:
        splunk(siem, ca, query="index=web")
    assert "HTTP 401" in str(info.value) and "call not properly authenticated" in str(info.value)
    assert TOKEN not in str(info.value)


def test_a_token_echoed_url_encoded_is_redacted_too(siem, ca, env):
    env.setenv("SPLUNK_TOKEN", "abc+/=def")
    siem.routes[("POST", EXPORT)] = (401, {}, json.dumps(
        {"messages": [{"type": "ERROR", "text": "bad token abc%2B%2F%3Ddef or abc%2B%2F%3Ddef"}]}).encode())
    with pytest.raises(RuntimeError) as info:
        splunk(siem, ca, query="index=web")
    assert "abc" not in str(info.value) and "[redacted]" in str(info.value)


# --- transport ---

def test_the_server_certificate_is_verified(siem, ca, env):
    """Without the CA that signed it, the self-hosted certificate is refused and nothing is sent."""
    with pytest.raises(urllib.error.URLError) as refused:  # the OS trust store words it its own way (#128)
        SplunkSearchCollector().collect(siem.target, {"query": "index=web"})
    assert isinstance(refused.value.reason, ssl.SSLCertVerificationError), refused.value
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
    assert seen[("bastion.example.com:22", "ECDSA-P256", Usage.SIGNATURE)].key_bits == 256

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
    env.setattr(siem_module, "AUTHORITIES", {siem.target})  # the fake answers as the sign-in host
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
    env.setattr(siem_module, "AUTHORITIES", {siem.target})
    with pytest.raises(RuntimeError, match="AADSTS7000215") as info:
        sentinel(siem, ca, authority=siem.target)
    assert CLIENT_SECRET not in str(info.value)


def test_the_client_secret_is_sent_only_to_an_entra_id_sign_in_host(siem, ca, env, tmp_path):
    """options.authority is not checked against the scope, so only the known sign-in hosts may receive the secret:
    here the query host is in scope, and an authority on another host must not be contacted."""
    env.setenv("AZURE_TENANT_ID", "t")
    env.setenv("AZURE_CLIENT_ID", "c")
    env.setenv("AZURE_CLIENT_SECRET", CLIENT_SECRET)
    other = FakeSIEM(ca)
    try:
        other.routes[("POST", "/t/oauth2/v2.0/token")] = (200, {}, json.dumps({"access_token": AAD_TOKEN}).encode())
        _, coverage, _ = run(tmp_path, [system(targets=[{
            "collector": "sentinel_query", "target": siem.target, "exposure": "internal",
            "options": {"workspace": WORKSPACE, "query": "x", "authority": f"localhost:{other.httpd.server_address[1]}",
                        "ca_file": str(ca / "ca.pem")}}])], scope={"hosts": ["127.0.0.1"], "paths": []})
        assert "options.authority must be an Entra ID sign-in host" in coverage[0].error
        assert CLIENT_SECRET not in coverage[0].error
        assert other.requests == [] and siem.requests == []
    finally:
        other.close()


def test_a_union_of_tables_reads_each_row_from_the_column_that_has_its_value(siem, ca, env):
    """``union nginx, zeek_ssl`` returns both tables' columns, the other table's empty: an empty ssl_protocol must
    not hide Zeek's version, nor an empty host hide id.resp_h."""
    env.setenv("SENTINEL_TOKEN", AAD_TOKEN)
    columns = ["ssl_protocol", "ssl_cipher", "host", "version", "cipher", "curve", "id.resp_h", "id.resp_p"]
    rows = [["TLSv1.2", "ECDHE-RSA-AES128-GCM-SHA256", "web.example.com", None, None, None, None, None],
            [None, "", None, "TLSv13", "TLS_AES_128_GCM_SHA256", "x25519", "10.0.0.9", 443]]
    body = {"tables": [{"name": "PrimaryResult", "columns": [{"name": c, "type": "string"} for c in columns],
                        "rows": rows}]}
    siem.routes[("POST", SENTINEL_PATH)] = (200, {}, json.dumps(body).encode())
    found, limitations = sentinel(siem, ca)
    seen = by(found)
    assert seen[("10.0.0.9:443", "x25519", Usage.KEY_EXCHANGE)].protocol == "TLSv1.3"
    assert ("web.example.com", "ECDH", Usage.KEY_EXCHANGE) in seen
    assert not any("neither" in t for t in limitations)


@pytest.mark.parametrize("count", [True, 1.5, "1e3", "35.0", float("inf"), 10**13, -4, 0, "", "x"])
def test_a_count_that_is_not_a_plain_whole_number_counts_once_and_is_reported(siem, ca, env, count):
    env.setenv("SENTINEL_TOKEN", AAD_TOKEN)
    body = {"tables": [{"name": "PrimaryResult", "columns": [{"name": c, "type": "string"} for c in
                                                             ("ssl_protocol", "ssl_cipher", "host", "count_")],
                        "rows": [["TLSv1.2", "AES256-SHA", "h.example.com", count]]}]}
    siem.routes[("POST", SENTINEL_PATH)] = (200, {}, json.dumps(body).encode())  # inf is sent as Infinity
    found, limitations = sentinel(siem, ca)
    assert {o.count for o in found} == {1}
    assert (count == "") != any("count that is not a positive whole number" in t for t in limitations)


def test_sentinel_needs_a_workspace_and_a_query(siem, ca, env):
    env.setenv("SENTINEL_TOKEN", AAD_TOKEN)
    with pytest.raises(ValueError, match="options.workspace is required"):
        sentinel(siem, ca, workspace="")
    assert siem.requests == []


# --- end to end ---

def _engagement(siem, ca, tmp_path, scope_hosts, options=None, **target):
    options = {"query": "index=web", "ca_file": str(ca / "ca.pem"), **(options or {})}
    return run(tmp_path, [system(targets=[{"collector": "splunk_search", "target": siem.target, **target,
                                           "options": options}])],
               scope={"hosts": scope_hosts, "paths": []})


def _areas(out):
    return {a["id"]: a for a in json.loads((out / "run.json").read_text())["areas"]}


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


def test_a_search_covers_only_the_protocols_it_returned(siem, ca, env, tmp_path):
    """A web-log search examines no SSH, and a search that matched nothing examines nothing: neither may mark the
    area covered, or a blind spot reads as examined."""
    line = {"preview": False, "lastrow": True,
            "result": {"ssl_protocol": "TLSv1.2", "ssl_cipher": "ECDHE-RSA-AES128-GCM-SHA256", "host": "a"}}
    siem.routes[("POST", EXPORT)] = (200, {}, json.dumps(line).encode() + b"\n")
    _, coverage, out = _engagement(siem, ca, tmp_path / "tls", ["127.0.0.1"], exposure="internal")
    assert coverage[0].protocols == ["TLSv1.2"]
    areas = _areas(out)
    assert (areas["tls.internal"]["status"], areas["ssh.internal"]["status"]) == ("covered", "not_covered")

    siem.routes[("POST", EXPORT)] = (200, {}, b"")
    _, coverage, out = _engagement(siem, ca, tmp_path / "none", ["127.0.0.1"], exposure="internal")
    assert coverage[0].ok
    areas = _areas(out)
    assert areas["tls.internal"]["status"] == areas["ssh.internal"]["status"] == "not_covered"


def test_a_siem_outside_the_scope_is_never_contacted(siem, ca, env, tmp_path):
    _, coverage, _ = _engagement(siem, ca, tmp_path, ["splunk.example.com"])
    assert coverage[0].error == "outside the authorised scope"
    assert siem.requests == []
