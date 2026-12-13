"""The TLS client contexts every outbound HTTPS request uses (issue #128): guidance releases and feeds, ``intel sync``,
bundle upload, the SIEM client and the Azure inventory.

Certificates are verified against the operating system's trust store through ``truststore`` (macOS Security
framework, Windows CryptoAPI, the distribution's CA bundle on Linux), so corporate roots and TLS-inspecting proxies
the OS trusts work too. Python's own default store does not do: the standalone executables carry an OpenSSL that
looks for CA files where the build machine kept them, finds none, and so every fetch failed verification in v0.7.0.
Verification is never turned off. Raw contexts are made here only (a test checks), apart from the intake's server
context and the tls_endpoint scanner, which inventories certificates without trusting them.
"""

from __future__ import annotations

import functools
import os
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

import truststore


def client_context(cafile: str | None = None, minimum: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    """A new client context that verifies the server's certificate and host name: against the OS trust store, or
    against ``cafile`` alone when one is given (it replaces the store, as a SIEM's private CA does)."""
    context = ssl.create_default_context(cafile=cafile) if cafile else truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if minimum is not None:
        context.minimum_version = minimum
    return context


@functools.cache
def tls_context() -> ssl.SSLContext:
    """The shared OS-trust-store context (PROTOCOL_TLS_CLIENT: CERT_REQUIRED and check_hostname)."""
    return client_context()


class HttpsOnly(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to another HTTPS address."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if urlparse(newurl).scheme != "https":
            raise urllib.error.URLError(f"{req.full_url} redirects to {newurl}, which is not HTTPS")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def https_opener() -> urllib.request.OpenerDirector:
    """An opener that verifies with the shared context and refuses redirects away from HTTPS."""
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context()), HttpsOnly)


# truststore's own list of where Linux distributions keep their CA bundle (truststore/_openssl.py).
_LINUX_CA_FILES = ("/etc/ssl/cert.pem", "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", "/etc/pki/tls/cert.pem",
                   "/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/ca-bundle.pem")


def missing_ca_hint() -> str | None:
    """On Linux with no CA bundle anywhere truststore looks, what to install; else None."""
    if not sys.platform.startswith("linux"):
        return None
    defaults = ssl.get_default_verify_paths()
    if defaults.cafile or defaults.capath or any(os.path.isfile(f) for f in _LINUX_CA_FILES):
        return None
    return "no CA certificates were found on this machine: install the ca-certificates package"
