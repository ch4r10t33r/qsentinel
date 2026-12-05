"""A long-lived endpoint that receives evidence bundles from scheduled collectors.

``collect --ship`` PUTs a bundle to a URL. Pre-signed object-store URLs expire, so a collector on
a schedule needs somewhere permanent to send to. The intake accepts ``PUT /<client_id>/<name>.tar.gz``,
and only from a client it holds a key for:

- every bundle must be signed with that client's key, so a bundle cannot be planted, altered in
  transit, or sent by one client into another client's engagement;
- the manifest inside must name the same client;
- the bundle is kept under ``<root>/<client_id>/inbox/`` and unpacked into ``<root>/<client_id>/``,
  which is that client's engagement directory: reviewer decisions and history there are kept.

The client network still only makes outbound HTTPS requests. Serve TLS here with ``--cert`` and
``--key``, or put the intake behind a TLS-terminating proxy; it refuses to listen in plain HTTP on
anything but localhost.
"""

from __future__ import annotations

import re
import ssl
import sys
import tempfile
import threading
from collections.abc import Callable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

from . import bundle
from .manifest import load_manifest

_PATH = re.compile(r"^/(?P<client>[A-Za-z0-9][A-Za-z0-9_-]{0,63})/(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\.tar\.gz)$")
MAX_BYTES = 512 * 1024 * 1024


def load_keys(path: Path) -> dict[str, str]:
    """YAML mapping of client_id to that client's bundle key. Keep the file readable by the intake only."""
    keys = yaml.safe_load(Path(path).read_text()) or {}
    if not isinstance(keys, dict) or not all(isinstance(v, str) and v for v in keys.values()):
        raise ValueError(f"{path} must map each client_id to a non-empty key")
    return {str(k): v for k, v in keys.items()}


def receive(root: Path, keys: dict[str, str], client: str, name: str, data: bytes) -> Path:
    """Verify one bundle and unpack it into the client's engagement directory.

    Raises PermissionError for a client with no key, ValueError (or a tar error) for a bundle that does not verify.
    """
    key = keys.get(client)
    if key is None:
        raise PermissionError(f"no key for client {client}")
    with tempfile.TemporaryDirectory() as tmp:
        staged = Path(tmp) / name
        staged.write_bytes(data)
        bundle.unpack(staged, Path(tmp) / "check", key)  # verify signature and hashes before touching anything
        claimed = load_manifest(Path(tmp) / "check" / "manifest.yaml").client_id
        if claimed != client:
            raise ValueError(f"bundle is for client {claimed!r}, not {client!r}")
        engagement = Path(root) / client
        inbox = engagement / "inbox"
        inbox.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        (inbox / f"{stamp}-{name}").write_bytes(data)
        bundle.unpack(staged, engagement, key)
    return engagement


def make_handler(root: Path, keys: dict[str, str], on_received: Callable[[Path], None] | None = None,
                 max_bytes: int = MAX_BYTES) -> type[BaseHTTPRequestHandler]:
    lock = threading.Lock()  # one bundle at a time: two unpacking into one engagement would mix

    class Handler(BaseHTTPRequestHandler):
        def _reply(self, code: int, message: str) -> None:
            body = (message + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_PUT(self) -> None:  # noqa: N802 (http.server's naming)
            match = _PATH.match(self.path)
            if not match:
                return self._reply(404, "expected PUT /<client_id>/<name>.tar.gz")
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._reply(411, "Content-Length required")
            if length > max_bytes:
                return self._reply(413, f"bundle larger than {max_bytes} bytes")
            data = self.rfile.read(length)
            with lock:
                try:
                    engagement = receive(root, keys, match["client"], match["name"], data)
                except PermissionError as exc:
                    return self._reply(403, str(exc))
                except Exception as exc:  # a malformed or tampered bundle; say why, keep serving
                    return self._reply(400, f"refused: {exc}")
                if on_received:
                    try:
                        on_received(engagement)
                    except Exception as exc:  # the evidence is safe; report that assessment failed
                        return self._reply(202, f"received; assessment failed: {type(exc).__name__}: {exc}")
            self._reply(201, "received")

        def do_GET(self) -> None:  # noqa: N802
            self._reply(405, "this endpoint only receives bundles")

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            sys.stderr.write(f"{self.address_string()} {format % args}\n")

    return Handler


def serve(root: Path, keys: dict[str, str], host: str, port: int, cert: Path | None = None,
          key: Path | None = None, on_received: Callable[[Path], None] | None = None) -> None:
    if not cert and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("refusing plain HTTP on a non-local address: give --cert and --key, "
                         "or bind to 127.0.0.1 behind a TLS-terminating proxy")
    server = ThreadingHTTPServer((host, port), make_handler(root, keys, on_received))
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    print(f"intake listening on {'https' if cert else 'http'}://{host}:{port}/<client_id>/<name>.tar.gz")
    server.serve_forever()
