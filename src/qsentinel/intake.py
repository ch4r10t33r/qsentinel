"""A long-lived endpoint that receives evidence bundles from scheduled collectors.

``collect --ship`` PUTs a bundle to a URL. Pre-signed object-store URLs expire, so a collector on
a schedule needs somewhere permanent to send to. The intake accepts ``PUT /<client_id>/<name>.tar.gz``,
and only from a client it holds a key for:

- every bundle must be signed with that client's key, so a bundle cannot be planted, altered in
  transit, or sent by one client into another client's engagement;
- the manifest inside must name the same client;
- a bundle must be newer (by its signed ``created`` time) than the last one accepted for that client,
  so replaying an old bundle cannot roll the evidence back;
- the bundle is kept under ``<root>/<client_id>/inbox/`` and its evidence replaces the evidence in
  ``<root>/<client_id>/``, which is that client's engagement directory. Only the collect-side files are
  replaced: reviewer decisions, history and the assessment's own ``agent_log.jsonl`` are never touched.
  The collector's agent log, if the bundle has one, is kept as ``collect_agent_log.jsonl``.

The client network still only makes outbound HTTPS requests. Serve TLS here with ``--cert`` and
``--key``, or put the intake behind a TLS-terminating proxy; it refuses to listen in plain HTTP on
anything but localhost. Anyone who can reach the port is treated as hostile until a bundle verifies:
connections are capped and time out, and nothing is inflated beyond the index before the signature checks.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import traceback
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import BinaryIO

import yaml

from . import bundle
from .manifest import Manifest

_CLIENT = r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}"
_PATH = re.compile(rf"^/(?P<client>{_CLIENT})/(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}}\.tar\.gz)$")
MAX_BYTES = 64 * 1024 * 1024  # a bundle as sent; real ones are kilobytes to a few megabytes
MAX_EXPANDED = 256 * 1024 * 1024  # a bundle once inflated, after its signature has checked
TIMEOUT = 60  # seconds a connection may sit idle, in the TLS handshake or between bytes
MAX_CONNECTIONS = 16
STATE = "intake_state.json"  # the signed `created` time of the last bundle accepted
COLLECT_LOG = "collect_agent_log.jsonl"
# Where each bundle file lands in the engagement. The collector's agent log is renamed so it can
# never replace the assessment's append-only audit log.
_STORED_AS = {"manifest.yaml": "manifest.yaml", "observations.jsonl": "observations.jsonl",
              "coverage.json": "coverage.json", "agent_log.jsonl": COLLECT_LOG}


class UnknownClient(Exception):
    """No key is held for this client_id. Kept apart from PermissionError, which is the operator's filesystem."""


class Stale(ValueError):
    """The bundle is not newer than the last one accepted for this client: a replay, or out of order."""


def load_keys(path: Path) -> dict[str, str]:
    """YAML mapping of client_id to that client's bundle key. Keep the file readable by the intake only."""
    keys = yaml.safe_load(Path(path).read_text()) or {}
    if not isinstance(keys, dict) or not all(isinstance(v, str) and v for v in keys.values()):
        raise ValueError(f"{path} must map each client_id to a non-empty key")
    bad = [k for k in keys if not re.fullmatch(_CLIENT, str(k))]
    if bad:  # such a client could never be addressed in a URL
        raise ValueError(f"{path}: client ids must be letters, digits, '-' or '_' (not {bad})")
    return {str(k): v for k, v in keys.items()}


_guard = threading.Lock()
_locks: dict[str, threading.Lock] = {}


def client_lock(client: str) -> threading.Lock:
    """One delivery or assessment at a time per engagement; other clients are not held up."""
    with _guard:
        return _locks.setdefault(client, threading.Lock())


def receive(root: Path, keys: dict[str, str], client: str, name: str, upload: BinaryIO,
            limit: int = MAX_EXPANDED) -> Path:
    """Verify one bundle and replace the evidence in the client's engagement directory with it.

    Raises UnknownClient for a client with no key, Stale for a replayed bundle, and ValueError for a
    bundle that does not verify. Anything else is the intake's own fault.
    """
    key = keys.get(client)
    if key is None:
        raise UnknownClient(client)
    index, contents = bundle.verify(upload, key, limit)  # no lock: this touches nothing shared
    claimed = Manifest.model_validate(yaml.safe_load(contents["manifest.yaml"])).client_id
    if claimed != client:
        raise ValueError(f"bundle is for client {claimed!r}, not {client!r}")
    created = datetime.fromisoformat(str(index.get("created")))
    if created.tzinfo is None:
        raise ValueError("bundle has no timezone on its creation time")

    engagement = Path(root) / client
    with client_lock(client):
        state = engagement / STATE
        if state.exists() and created <= datetime.fromisoformat(json.loads(state.read_text())["created"]):
            raise Stale(f"bundle created {created.isoformat()} is not newer than the last one accepted")
        engagement.mkdir(parents=True, exist_ok=True)
        # Write everything into a staging directory first, so a full disk or a crash leaves the
        # previous delivery whole; then move it in with renames, which do not fail for lack of space.
        staging = Path(tempfile.mkdtemp(prefix=".incoming-", dir=engagement))
        try:
            for member, data in contents.items():
                (staging / _STORED_AS[member]).write_bytes(data)
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
            kept = f"{stamp}-{uuid.uuid4().hex[:8]}-{name}"
            upload.seek(0)
            with open(staging / kept, "wb") as copy:
                shutil.copyfileobj(upload, copy)
            (staging / STATE).write_text(json.dumps({"created": created.isoformat()}))
            (engagement / "inbox").mkdir(exist_ok=True)
            for stored in _STORED_AS.values():
                if (staging / stored).exists():
                    os.replace(staging / stored, engagement / stored)
                else:  # a delivery without it must not leave the previous one's beside its evidence
                    (engagement / stored).unlink(missing_ok=True)
            os.replace(staging / STATE, state)
            os.replace(staging / kept, engagement / "inbox" / kept)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
    return engagement


def make_handler(root: Path, keys: dict[str, str], on_received: Callable[[Path], None] | None = None,
                 max_bytes: int = MAX_BYTES, max_expanded: int = MAX_EXPANDED,
                 timeout: float = TIMEOUT) -> type[BaseHTTPRequestHandler]:
    idle = timeout

    class Handler(BaseHTTPRequestHandler):
        timeout = idle  # applied to each socket by StreamRequestHandler.setup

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
            declared = self.headers.get("Content-Length", "")
            if not re.fullmatch(r"[0-9]{1,15}", declared) or int(declared) == 0:
                return self._reply(411, "a positive Content-Length is required")
            length = int(declared)
            if length > max_bytes:
                return self._reply(413, f"bundle larger than {max_bytes} bytes")
            client = match["client"]
            with tempfile.TemporaryFile() as upload:
                remaining = length
                while remaining:
                    chunk = self.rfile.read(min(remaining, 64 * 1024))
                    if not chunk:
                        return self._reply(400, "body shorter than its Content-Length")
                    upload.write(chunk)
                    remaining -= len(chunk)
                upload.seek(0)
                try:
                    engagement = receive(root, keys, client, match["name"], upload, max_expanded)
                except UnknownClient:
                    return self._reply(403, "no key is held for this client")
                except Stale as exc:
                    self.log_message("refused %s: %s", client, exc)
                    return self._reply(409, "refused: not newer than the last bundle accepted for this client")
                except (ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError) as exc:  # details stay here
                    self.log_message("refused %s: %s", client, exc)
                    return self._reply(400, "refused: the bundle did not verify")
                except Exception:
                    self.log_message("failed to store a bundle for %s:\n%s", client, traceback.format_exc())
                    return self._reply(500, "the intake could not store the bundle")
            if not on_received:
                return self._reply(201, "received")
            # Reply first: assessment can take minutes and the collector only waits so long.
            self._reply(202, "received; assessing")
            threading.Thread(target=self._assess, args=(client, engagement), daemon=True).start()

        def _assess(self, client: str, engagement: Path) -> None:
            assert on_received is not None
            with client_lock(client):  # a later delivery must not replace evidence mid-assessment
                try:
                    on_received(engagement)
                except Exception:
                    self.log_message("assessment of %s failed:\n%s", client, traceback.format_exc())

        def do_GET(self) -> None:  # noqa: N802
            self._reply(405, "this endpoint only receives bundles")

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            sys.stderr.write(f"{self.address_string()} {format % args}\n")

    return Handler


class Server(ThreadingHTTPServer):
    """Caps connections, and does the TLS handshake in each connection's own thread, with a timeout,
    so one silent client cannot stall the accept loop."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler],
                 context: ssl.SSLContext | None = None, max_connections: int = MAX_CONNECTIONS,
                 timeout: float = TIMEOUT) -> None:
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self.context, self.handshake_timeout = context, timeout
        self.slots = threading.BoundedSemaphore(max_connections)
        super().__init__(address, handler)

    def process_request(self, request, client_address) -> None:
        if not self.slots.acquire(blocking=False):
            if self.context is None:
                with contextlib.suppress(OSError):
                    request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def finish_request(self, request, client_address) -> None:
        if self.context is None:
            return super().finish_request(request, client_address)
        request.settimeout(self.handshake_timeout)
        try:
            tls = self.context.wrap_socket(request, server_side=True, do_handshake_on_connect=False)
        except OSError:
            return
        try:
            tls.do_handshake()
            super().finish_request(tls, client_address)
        except OSError:  # a failed or abandoned handshake, or the client went away
            pass
        finally:
            tls.close()


def make_server(root: Path, keys: dict[str, str], host: str, port: int, cert: Path | None = None,
                key: Path | None = None, on_received: Callable[[Path], None] | None = None,
                max_bytes: int = MAX_BYTES, max_expanded: int = MAX_EXPANDED, timeout: float = TIMEOUT,
                max_connections: int = MAX_CONNECTIONS) -> Server:
    if not cert and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("refusing plain HTTP on a non-local address: give --cert and --key, "
                         "or bind to 127.0.0.1 behind a TLS-terminating proxy")
    context = None
    if cert:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(cert, key)
    handler = make_handler(root, keys, on_received, max_bytes, max_expanded, timeout)
    return Server((host, port), handler, context, max_connections, timeout)


def serve(root: Path, keys: dict[str, str], host: str, port: int, cert: Path | None = None,
          key: Path | None = None, on_received: Callable[[Path], None] | None = None) -> None:
    server = make_server(root, keys, host, port, cert, key, on_received)
    shown = f"[{host}]" if ":" in host else host
    print(f"intake listening on {'https' if cert else 'http'}://{shown}:{port}/<client_id>/<name>.tar.gz")
    server.serve_forever()
