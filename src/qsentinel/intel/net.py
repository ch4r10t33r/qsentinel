"""The one TLS context every guidance fetch uses (issue #128): the release API, its assets, the feeds and
``intel sync``.

Certificates are verified against the operating system's trust store through ``truststore`` (macOS Security
framework, Windows CryptoAPI, the distribution's CA bundle on Linux), so corporate roots and TLS-inspecting proxies
the OS trusts work too. Python's own default store does not do: the standalone executables carry an OpenSSL that
looks for CA files where the build machine kept them, finds none, and so every fetch failed verification in v0.7.0.
Verification is never turned off.
"""

from __future__ import annotations

import functools
import ssl

import truststore


@functools.cache
def tls_context() -> ssl.SSLContext:
    """A client context that verifies the server's certificate and host name against the OS trust store."""
    return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # PROTOCOL_TLS_CLIENT: CERT_REQUIRED and check_hostname
