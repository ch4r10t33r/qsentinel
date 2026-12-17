"""Outbound HTTPS verifies TLS against the OS trust store, through contexts made in one place, and a failed guidance
fetch is said briefly in the report (issue #128).

In v0.7.0 the standalone executables could not verify any certificate, so guidance was never refreshed there, and
page 1 of every report repeated the raw, markdown-escaped SSL exception once per source. What a client relies on:
verification is never off (an untrusted certificate is refused), every fetch path uses the same context, and the
report names each cause once while run.json and stderr keep the full error."""

import ast
import datetime as dt
import importlib.util
import json
import ssl
import sys
import threading
import types
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import truststore
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from helpers import REPO, TODAY, full_report, system, write_manifest
from qsentinel import bundle, cli, intel, net, pipeline
from qsentinel.collectors import cloud_inventory, siem
from qsentinel.intel import refresh

SRC = Path(net.__file__).parent

CERT_ERROR = ("SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to "
              "get local issuer certificate (_ssl.c:1010)')")
FEEDS = ["UK NCSC", "NSA", "NIST", "CIRG", "IRTF CFRG", "IETF PQUIP", "IACR ePrint"]


def test_the_shared_context_verifies_against_the_os_trust_store():
    context = net.tls_context()
    assert isinstance(context, truststore.SSLContext), "the OS store, not OpenSSL's compiled-in CA path"
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname, "verification is never off"
    assert net.tls_context() is context, "one context for every fetch"


class _Answer:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, *n):
        return b""


def _https_handlers(opener):
    return [h._context for h in opener.handlers if isinstance(h, urllib.request.HTTPSHandler)]


def test_every_guidance_fetch_path_uses_the_shared_context_and_https_only_redirects(monkeypatch):
    for opener in (refresh._OPENER, net.https_opener()):
        assert _https_handlers(opener) == [net.tls_context()]
        assert any(isinstance(h, net.HttpsOnly) for h in opener.handlers), "no redirect away from HTTPS"
    opened = []
    monkeypatch.setattr(net, "https_opener", lambda: types.SimpleNamespace(
        open=lambda request, timeout: (opened.append(request.full_url), _Answer())[1]))
    intel._download("https://example.test/feed")
    assert opened == ["https://example.test/feed"], "intel sync fetches through net.https_opener"


def test_bundle_upload_verifies_with_the_os_store_and_tls_1_3(tmp_path, monkeypatch):
    seen = []
    monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout, context=None: (seen.append(context),
                                                                                           _Answer())[1])
    (tmp_path / "b.tgz").write_bytes(b"x")
    bundle.ship(tmp_path / "b.tgz", "https://intake.example.test/upload")
    assert isinstance(seen[0], truststore.SSLContext) and seen[0].verify_mode == ssl.CERT_REQUIRED
    assert seen[0].minimum_version == ssl.TLSVersion.TLSv1_3
    assert net.tls_context().minimum_version != ssl.TLSVersion.TLSv1_3, "the shared context is not changed"


def test_siem_verifies_with_the_os_store_unless_given_its_own_ca(tmp_path):
    assert _https_handlers(siem.Client({}).opener) == [net.tls_context()]
    cert, _ = _self_signed(tmp_path)
    (context,) = _https_handlers(siem.Client({"ca_file": str(cert)}).opener)
    assert not isinstance(context, truststore.SSLContext) and context.cert_store_stats()["x509"] == 1, \
        "a SIEM's ca_file replaces the store"
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


def test_azure_inventory_verifies_with_the_os_store(monkeypatch):
    identity = types.ModuleType("azure.identity")
    identity.DefaultAzureCredential = lambda: types.SimpleNamespace(
        get_token=lambda scope: types.SimpleNamespace(token="t"))
    monkeypatch.setitem(sys.modules, "azure", types.ModuleType("azure"))
    monkeypatch.setitem(sys.modules, "azure.identity", identity)
    seen = []

    class Body(_Answer):
        def read(self, *n):
            return b"{}"
    monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout, context=None: (seen.append(context),
                                                                                           Body())[1])
    cloud_inventory._azure_session("sub")("https://management.azure.com/x", "arm")
    assert seen == [net.tls_context()]


# Files that may make a TLS context of their own: net.py (the client contexts), the intake (a server context) and the
# tls_endpoint scanner (it inventories certificates, so it must accept any).
OWN_CONTEXTS = {"net.py", "intake.py", "collectors/tls_endpoint.py"}
RAW = {"create_default_context", "SSLContext", "_create_unverified_context", "_create_default_https_context"}
NEEDS_CONTEXT = {"urlopen", "HTTPSHandler", "HTTPSConnection"}


def test_no_https_client_makes_its_own_tls_context():
    """A new client that builds its own context, or opens HTTPS without one, would use OpenSSL's compiled-in CA
    path again and fail in the executables as v0.7.0 did. Use net.tls_context(), net.client_context() or
    net.https_opener()."""
    found = []
    for path in sorted(SRC.rglob("*.py")):
        name = path.relative_to(SRC).as_posix()
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, (ast.Import, ast.ImportFrom)):
                modules = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                found += [f"{name}: imports {m}" for m in modules if m.split(".")[0] in ("requests", "httpx", "urllib3")]
            if not isinstance(node, ast.Call):
                continue
            called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if called in RAW and name not in OWN_CONTEXTS:
                found.append(f"{name}:{node.lineno}: {called}()")
            if called in NEEDS_CONTEXT and not any(k.arg == "context" for k in node.keywords):
                found.append(f"{name}:{node.lineno}: {called}() without context=")
    assert found == []


def _self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = dt.datetime.now(dt.UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = tmp_path / "cert.pem", tmp_path / "key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_path, key_path


@pytest.fixture
def untrusted_server(tmp_path):
    """An HTTPS server on this machine whose certificate no trust store holds."""
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"must never be read")

        def log_message(self, *args):
            pass

    class Server(ThreadingHTTPServer):
        def handle_error(self, request, client_address):
            pass  # the client refusing the handshake is the point

    server = Server(("localhost", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*_self_signed(tmp_path))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"https://localhost:{server.server_address[1]}/"
    server.shutdown()
    server.server_close()


def test_an_untrusted_certificate_is_refused(untrusted_server):
    with pytest.raises(refresh.FetchError) as caught:
        refresh.get(untrusted_server, 1000)
    assert refresh.fetch_cause(str(caught.value)) == "TLS certificate could not be verified", str(caught.value)
    with pytest.raises(urllib.error.URLError, match="(?i)certificate|SSLCertVerification"):
        intel._download(untrusted_server)


def test_fetch_causes_are_named_briefly():
    url = "https://example.test/a"
    assert refresh.fetch_cause(f"{url}: {CERT_ERROR}") == "TLS certificate could not be verified"
    assert refresh.fetch_cause(f"error: {url}: HTTP Error 404: Not Found") == "HTTP error 404"
    assert refresh.fetch_cause("error: no answer within 45 s") == "timed out"
    assert refresh.fetch_cause(f"{url}: gaierror(8, 'nodename nor servname provided, or not known')") == \
        "host name could not be resolved"
    assert refresh.fetch_cause(f"{url}: ConnectionRefusedError(61, 'Connection refused')") == "connection failed"
    assert refresh.fetch_cause("the release could not be stored in the cache /c (disk full)") is None


@pytest.mark.parametrize("error,cause", [
    ("error: https://x.org/tls-news/feed: HTTP Error 404: Not Found", "HTTP error 404"),
    ("https://ssl.example/timeout-notes: ConnectionRefusedError(61, 'Connection refused')", "connection failed"),
    ("the release source could not be read (https://tls.example/releases?per_page=50: HTTP Error 503: x)",
     "HTTP error 503"),
    ("error: https://x.test/certificate verify failed/rss: HTTP Error 500: oops", "HTTP error 500"),
    ("error: https://x.test/a: weird thing", None),
])
def test_a_cause_is_read_from_the_error_never_from_the_address(error, cause):
    """A feed whose address says tls, ssl or certificate is not thereby failing TLS: naming the wrong cause would
    send a client to fix a trust store that works."""
    assert refresh.fetch_cause(error) == cause


def test_an_unrecognised_feed_error_is_named():
    text = refresh._failed_feeds({"A": "error: https://a.test/rss: weird thing", "B": "ok: 0 new"})
    assert text == "other error: weird thing (1 source: A)"


def _failing_everywhere(monkeypatch):
    """Every source fails as the v0.7.0 executables did, but one feed answers 404."""
    sources = [{"name": n, "url": f"https://feed{i}.test/rss"} for i, n in enumerate(FEEDS)]
    sources.append({"name": "Gone", "url": "https://gone.test/rss"})

    def get(url, limit):
        if url == "https://gone.test/rss":
            raise refresh.FetchError(f"{url}: HTTP Error 404: Not Found")
        raise refresh.FetchError(f"{url}: {CERT_ERROR}")
    monkeypatch.setattr(refresh, "get", get)
    monkeypatch.setattr(refresh, "default_sources", lambda: sources)


def test_a_report_names_each_fetch_failure_once_and_run_json_keeps_it_whole(tmp_path, monkeypatch):
    _failing_everywhere(monkeypatch)
    out = tmp_path / "out"
    pipeline.collect(write_manifest(tmp_path, [system()], (REPO,)), out)
    pipeline.assess(out, today=TODAY, guidance=refresh.refresh(refresh.Settings(), cache=tmp_path / "c"))

    report = full_report(out)
    assert "CERTIFICATE_VERIFY_FAILED" not in report and "\\_ssl" not in report, "no raw exception in the report"
    assert ("Guidance was NOT refreshed (the release source could not be reached: TLS certificate could not be "
            "verified; the full error is in run.json).") in report
    assert (f"Feeds not read: TLS certificate could not be verified (7 sources: {', '.join(FEEDS)}); "
            "HTTP error 404 (1 source: Gone); the full errors are in run.json.") in report, \
        "one entry per cause, however many sources failed the same way"
    details = (out / "report-details.md").read_text(encoding="utf-8")
    assert details.count("TLS certificate could not be verified") == 2, "once for the release, once for the feeds"
    assert "Guidance was NOT refreshed" in (out / "report.md").read_text(), "a failed refresh is in the report too"

    guidance = json.loads((out / "run.json").read_text(encoding="utf-8"))["guidance"]
    assert CERT_ERROR in guidance["reason"] and "api.github.com" in guidance["reason"]
    assert guidance["feeds"]["NSA"] == f"error: https://feed1.test/rss: {CERT_ERROR}"
    assert guidance["feeds"]["Gone"] == "error: https://gone.test/rss: HTTP Error 404: Not Found"


def test_stderr_keeps_each_full_fetch_error(tmp_path, monkeypatch, capsys):
    _failing_everywhere(monkeypatch)
    monkeypatch.delenv(refresh.OFFLINE_ENV)
    out = tmp_path / "out"
    pipeline.collect(write_manifest(tmp_path, [system()], (REPO,)), out)
    monkeypatch.setattr(sys, "argv", ["qsentinel", "assess", str(out)])
    cli.main()
    err = capsys.readouterr().err
    assert f"  the release source could not be read ({refresh.DEFAULT_SOURCE}: {CERT_ERROR})" in err
    assert f"  feed NSA: error: https://feed1.test/rss: {CERT_ERROR}" in err
    assert "  feed Gone: error: https://gone.test/rss: HTTP Error 404: Not Found" in err


def test_server_text_on_stderr_cannot_drive_the_terminal(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(refresh, "default_sources", lambda: [{"name": "Evil\x1b]0;x\x07", "url": "https://e.test/r"}])
    monkeypatch.setattr(refresh, "get", lambda url, limit: (_ for _ in ()).throw(
        refresh.FetchError(f"{url}: bad\x1b[2J\rcleared")))
    monkeypatch.delenv(refresh.OFFLINE_ENV)
    out = tmp_path / "out"
    pipeline.collect(write_manifest(tmp_path, [system()], (REPO,)), out)
    monkeypatch.setattr(sys, "argv", ["qsentinel", "assess", str(out)])
    cli.main()
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\r" not in err and "\x07" not in err
    assert "bad [2J cleared" in err
    report = full_report(out)
    assert "\x1b" not in report and "\x07" not in report, "nor into the report, which is printed and viewed"


def test_linux_without_ca_bundle_is_told_what_to_install(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(ssl, "get_default_verify_paths", lambda: types.SimpleNamespace(cafile=None, capath=None))
    monkeypatch.setattr(net.os.path, "isfile", lambda path: False)
    assert "ca-certificates" in net.missing_ca_hint()
    monkeypatch.setattr(net.os.path, "isfile", lambda path: path == "/etc/pki/tls/cert.pem")
    assert net.missing_ca_hint() is None, "a bundle where truststore looks is enough"
    monkeypatch.setattr(sys, "platform", "darwin")
    assert net.missing_ca_hint() is None, "macOS and Windows use the OS store, not files"


def _smoke_check():
    spec = importlib.util.spec_from_file_location("check_guidance_tls",
                                                  SRC.parent.parent / "packaging" / "check_guidance_tls.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.problem


def test_the_release_smoke_check_fails_only_when_the_executable_cannot_verify():
    """The release must fail for the #128 bug, but not because one third-party feed has an expired certificate."""
    problem = _smoke_check()
    cert = f"error: https://f.test/rss: {CERT_ERROR}"
    expired = ("error: https://f.test/rss: SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate "
               "verify failed: certificate has expired (_ssl.c:1010)')")
    fresh = {"status": "up_to_date", "reason": ""}
    assert problem({"guidance": fresh | {"feeds": {"A": "ok: 0 new", "B": expired, "C": "error: no answer"}}}) is None
    assert "every guidance feed" in problem({"guidance": fresh | {"feeds": {"A": cert, "B": expired}}})
    assert "releases API" in problem({"guidance": {"status": "fetch_failed", "reason": cert, "feeds": {}}})
    assert "no guidance feed" in problem({"guidance": fresh | {"feeds": {}}})
