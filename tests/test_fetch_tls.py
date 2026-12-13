"""Guidance fetches verify TLS against the OS trust store, through one shared context, and a failed fetch is said
briefly in the report (issue #128).

In v0.7.0 the standalone executables could not verify any certificate, so guidance was never refreshed there, and
page 1 of every report repeated the raw, markdown-escaped SSL exception once per source. What a client relies on:
verification is never off (an untrusted certificate is refused), every fetch path uses the same context, and the
report names each cause once while run.json and stderr keep the full error."""

import datetime as dt
import json
import ssl
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import truststore
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from helpers import REPO, TODAY, system, write_manifest
from qsentinel import cli, intel, pipeline
from qsentinel.intel import net, refresh

CERT_ERROR = ("SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: unable to "
              "get local issuer certificate (_ssl.c:1010)')")
FEEDS = ["UK NCSC", "NSA", "NIST", "CIRG", "IRTF CFRG", "IETF PQUIP", "IACR ePrint"]


def test_the_shared_context_verifies_against_the_os_trust_store():
    context = net.tls_context()
    assert isinstance(context, truststore.SSLContext), "the OS store, not OpenSSL's compiled-in CA path"
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname, "verification is never off"
    assert net.tls_context() is context, "one context for every fetch"


def test_every_guidance_fetch_path_uses_the_shared_context(monkeypatch):
    handlers = [h for h in refresh._OPENER.handlers if isinstance(h, urllib.request.HTTPSHandler)]
    assert [h._context for h in handlers] == [net.tls_context()], \
        "release listing, release assets and feeds all go through refresh.get's opener"

    seen = []

    class Answer:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self):
            return b""

    monkeypatch.setattr(urllib.request, "urlopen", lambda request, timeout, context=None: (seen.append(context),
                                                                                           Answer())[1])
    intel._download("https://example.test/feed")
    assert seen == [net.tls_context()], "intel sync fetches with the same context"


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


def test_fetch_causes_are_named_briefly():
    url = "https://example.test/a"
    assert refresh.fetch_cause(f"{url}: {CERT_ERROR}") == "TLS certificate could not be verified"
    assert refresh.fetch_cause(f"error: {url}: HTTP Error 404: Not Found") == "HTTP error 404"
    assert refresh.fetch_cause("error: no answer within 45 s") == "timed out"
    assert refresh.fetch_cause(f"{url}: gaierror(8, 'nodename nor servname provided, or not known')") == \
        "host name could not be resolved"
    assert refresh.fetch_cause(f"{url}: ConnectionRefusedError(61, 'Connection refused')") == "connection failed"
    assert refresh.fetch_cause("the release could not be stored in the cache /c (disk full)") is None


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

    report = (out / "report.md").read_text(encoding="utf-8")
    assert "CERTIFICATE_VERIFY_FAILED" not in report and "\\_ssl" not in report, "no raw exception in the report"
    assert ("Guidance was NOT refreshed (the release source could not be reached: TLS certificate could not be "
            "verified; the full error is in run.json).") in report
    assert (f"Feeds not read: TLS certificate could not be verified (7 sources: {', '.join(FEEDS)}); "
            "HTTP error 404 (1 source: Gone); the full errors are in run.json.") in report, \
        "one entry per cause, however many sources failed the same way"
    assert report.count("TLS certificate could not be verified") == 2, "once for the release, once for the feeds"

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
