"""A long-lived endpoint that receives evidence bundles from scheduled collectors.

``collect --ship`` PUTs a bundle to a URL. Pre-signed object-store URLs expire, so a collector on
a schedule needs somewhere permanent to send to. The intake accepts ``PUT /<client_id>/<name>.tar.gz``,
and only from a client it holds a key for:

- every bundle must be signed with that client's key, so a bundle cannot be planted, altered in
  transit, or sent by one client into another client's engagement;
- the manifest inside must name the same client;
- a bundle must be newer (by its signed ``created`` time) than the last one accepted for that client,
  so replaying an old bundle cannot roll the evidence back, and not dated in the future, so one bundle
  cannot lock out every later one. Sending the bundle last accepted again is answered 200, not refused,
  so a collector that retries after a lost reply does not report a failure;
- the bundle is kept under ``<root>/<client_id>/inbox/`` and its evidence replaces the evidence in
  ``<root>/<client_id>/``, which is that client's engagement directory. Only the collect-side files are
  replaced: reviewer decisions, history and the assessment's own ``agent_log.jsonl`` are never touched.
  The collector's agent log, if the bundle has one, is kept as ``collect_agent_log.jsonl``, and the signed
  index as ``bundle.json``. A bundle whose index says its agent log is redacted is refused if it is not.

The client network still only makes outbound HTTPS requests. Serve TLS here with ``--cert`` and
``--key``, or put the intake behind a TLS-terminating proxy; it refuses to listen in plain HTTP on
anything but localhost. Anyone who can reach the port is treated as hostile until a bundle verifies:
connections are capped, time out when idle and have a deadline for the whole request, and nothing is
inflated beyond the index before the signature checks. Each source address may hold only a few of the
connections, so one sender reconnecting as fast as it is cut cannot take every slot. That is no rate
limit, and a sender with many addresses can still fill the slots: an internet-facing intake must run
behind a proxy that has one.

While a client's engagement is being assessed (or written), a delivery for it gets 503 with Retry-After
rather than waiting, and ``bundle.ship`` retries.

TLS is post-quantum by default. The intake needs OpenSSL 3.5 or later, accepts only TLS 1.3, and accepts
only the hybrid ML-KEM key-exchange groups, so traffic recorded today cannot be decrypted by a future
quantum computer. Python's ssl module cannot restrict a server's groups, so ``qsentinel intake`` restarts
itself under the OpenSSL configuration in ``knowledge/openssl-pq.cnf`` (see ``cli``), and ``serve``
checks at startup, with a classical-only handshake against its own context, that it is refused. The
certificate's key should be ML-DSA; ``serve`` says what it is.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import shutil
import socket
import ssl
import sys
import tempfile
import threading
import time
import traceback
import uuid
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import BinaryIO

import yaml
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from . import bundle
from .collectors import tls_probe
from .manifest import Manifest

_CLIENT = r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}"
_PATH = re.compile(rf"^/(?P<client>{_CLIENT})/(?P<name>[A-Za-z0-9][A-Za-z0-9_.-]{{0,127}}\.tar\.gz)$")
MAX_BYTES = 64 * 1024 * 1024  # a bundle as sent; real ones are kilobytes to a few megabytes
MAX_EXPANDED = 256 * 1024 * 1024  # a bundle once inflated, after its signature has checked
TIMEOUT = 60  # seconds a connection may sit idle, in the TLS handshake or between bytes
DEADLINE = 300  # seconds for a whole request, so trickling a byte at a time cannot hold a slot for ever
MAX_CONNECTIONS = 16
MAX_PER_ADDRESS = 3  # of MAX_CONNECTIONS, so a sender reconnecting as fast as it is cut leaves room for others
RETRY_AFTER = 30  # seconds a collector is told to wait while its engagement is busy
CLOCK_SKEW = timedelta(minutes=10)  # how far ahead of the intake's clock a bundle may be dated
DRAIN = 2.0  # seconds spent discarding the body before an early reply, so the client sees it, not a reset
UNKNOWN_LENGTH = 1 << 62  # a body of unstated size, drained until it stops, ends or DRAIN runs out
STATE = "intake_state.json"  # the signed `created` time and hash of the last bundle accepted
COLLECT_LOG = "collect_agent_log.jsonl"
# Where each bundle file lands in the engagement. The collector's agent log is renamed so it can
# never replace the assessment's append-only audit log.
_STORED_AS = {"manifest.yaml": "manifest.yaml", "observations.jsonl": "observations.jsonl",
              "coverage.json": "coverage.json", "agent_log.jsonl": COLLECT_LOG,
              bundle.INDEX: bundle.INDEX}  # the signed index: the assessment reads how the agent log travelled
PQ_CONF = Path(__file__).parent / "knowledge" / "openssl-pq.cnf"  # hybrid-only groups, TLS 1.3 only
ML_DSA = {"2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
          "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}  # by OID, so older cryptography releases still name them
MAKE_CERT = ("openssl req -x509 -newkey mldsa65 -days 365 -nodes -subj /CN=<host> "
             "-addext subjectAltName=DNS:<host> -keyout key.pem -out cert.pem   # OpenSSL 3.5 or later")


class UnknownClient(Exception):
    """No key is held for this client_id. Kept apart from PermissionError, which is the operator's filesystem."""


class Stale(ValueError):
    """The bundle is not newer than the last one accepted for this client: a replay, or out of order."""


class AlreadyReceived(Exception):
    """The bundle is the one last accepted for this client: a retry after a lost reply, so not a failure."""


class Busy(Exception):
    """The client's engagement is being written or assessed; the collector should retry later."""


class CorruptState(Exception):
    """The intake's own record for a client cannot be read: the operator's fault, not the client's."""


def load_keys(path: Path) -> dict[str, str]:
    """YAML mapping of client_id to that client's bundle key. Keep the file readable by the intake only."""
    keys = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(keys, dict) or not all(isinstance(v, str) and v for v in keys.values()):
        raise ValueError(f"{path} must map each client_id to a non-empty key")
    bad = [k for k in keys if not re.fullmatch(_CLIENT, str(k))]
    if bad:  # such a client could never be addressed in a URL
        raise ValueError(f"{path}: client ids must be letters, digits, '-' or '_' (not {bad})")
    weak = sorted(str(k) for k, v in keys.items() if bundle.key_problem(v))
    if weak:
        raise ValueError(f"{path}: the keys for {', '.join(weak)} are shorter than {bundle.MIN_KEY_BYTES} bytes; "
                         f"generate a new key for each with: {bundle.MAKE_KEY}")
    return {str(k): v for k, v in keys.items()}


class ClientLocks:
    """One delivery or assessment at a time per engagement; other clients are not held up."""

    def __init__(self) -> None:
        self._guard = threading.Lock()
        self._locks: dict[str, threading.Lock] = {}

    def __call__(self, client: str) -> threading.Lock:
        with self._guard:
            return self._locks.setdefault(client, threading.Lock())


def _last_accepted(state: Path) -> tuple[datetime, str] | None:
    if not state.exists():
        return None
    try:
        record = json.loads(state.read_text(encoding="utf-8"))
        return datetime.fromisoformat(record["created"]), str(record.get("sha256", ""))
    except (ValueError, KeyError, TypeError) as exc:
        raise CorruptState(f"{state} cannot be read ({exc}): fix or delete it") from None


def receive(root: Path, keys: dict[str, str], client: str, name: str, upload: BinaryIO,
            lock: threading.Lock, limit: int = MAX_EXPANDED) -> Path:
    """Verify one bundle and replace the evidence in the client's engagement directory with it.

    Raises UnknownClient for a client with no key, Stale for a replayed bundle, AlreadyReceived for the
    bundle last accepted, Busy if the engagement is locked, and ValueError for a bundle that does not
    verify. Anything else is the intake's own fault.
    """
    key = keys.get(client)
    if key is None:
        raise UnknownClient(client)
    envelope, contents = bundle.open_bundle(upload, key, limit)  # no lock: this touches nothing shared
    index = envelope["index"]
    claimed = Manifest.model_validate(yaml.safe_load(contents["manifest.yaml"])).client_id
    if claimed != client:
        raise ValueError(f"bundle is for client {claimed!r}, not {client!r}")
    created = datetime.fromisoformat(str(index.get("created")))
    if created.tzinfo is None:
        raise ValueError("bundle has no timezone on its creation time")
    if created > datetime.now(UTC) + CLOCK_SKEW:  # accepted, it would make every later bundle look stale
        raise ValueError(f"bundle is dated {created.isoformat()}, in the future")
    upload.seek(0)
    sha = hashlib.sha256()
    for chunk in iter(lambda: upload.read(64 * 1024), b""):
        sha.update(chunk)
    digest = sha.hexdigest()

    engagement = Path(root) / client
    if not lock.acquire(blocking=False):  # waiting could outlast the collector's patience, holding a slot
        raise Busy(client)
    try:
        state = engagement / STATE
        last = _last_accepted(state)
        if last and created == last[0] and digest == last[1]:
            raise AlreadyReceived(client)
        if last and created <= last[0]:
            raise Stale(f"bundle created {created.isoformat()} is not newer than the last one accepted")
        engagement.mkdir(parents=True, exist_ok=True)
        # Write everything into a staging directory first, so a full disk or a crash leaves the
        # previous delivery whole; then move it in with renames, which do not fail for lack of space.
        staging = Path(tempfile.mkdtemp(prefix=".incoming-", dir=engagement))
        try:
            for member, data in contents.items():
                (staging / _STORED_AS[member]).write_bytes(data)
            (staging / bundle.INDEX).write_text(json.dumps(envelope, indent=2), encoding="utf-8")
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S.%fZ")
            kept = f"{stamp}-{uuid.uuid4().hex[:8]}-{name}"
            upload.seek(0)
            with open(staging / kept, "wb") as copy:
                shutil.copyfileobj(upload, copy)
            (staging / STATE).write_text(json.dumps({"created": created.isoformat(), "sha256": digest}), encoding="utf-8")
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
    finally:
        lock.release()
    return engagement


def make_handler(root: Path, keys: dict[str, str], on_received: Callable[[Path], None] | None = None,
                 max_bytes: int = MAX_BYTES, max_expanded: int = MAX_EXPANDED,
                 timeout: float = TIMEOUT) -> type[BaseHTTPRequestHandler]:
    idle = timeout
    shared = ClientLocks()

    class Handler(BaseHTTPRequestHandler):
        timeout = idle  # applied to each socket by StreamRequestHandler.setup
        locks = shared

        def _reply(self, code: int, message: str) -> None:
            body = (message + "\n").encode()
            self.send_response(code)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _early(self, code: int, message: str, pending: int) -> None:
            """Reply before reading the body, after discarding what of it arrives within DRAIN seconds:
            closing with unread data makes the client see a reset instead of the reply."""
            stop = time.monotonic() + DRAIN
            with contextlib.suppress(OSError):
                self.connection.settimeout(0.5)
                while pending > 0 and time.monotonic() < stop and (chunk := self.rfile.read1(min(pending, 1 << 16))):
                    pending -= len(chunk)
            self._reply(code, message)

        def do_PUT(self) -> None:  # noqa: N802 (http.server's naming)
            match = _PATH.match(self.path)
            declared = self.headers.get("Content-Length", "")
            valid = re.fullmatch(r"[0-9]{1,15}", declared) is not None
            if not match:  # a malformed length is drained as for the 411 below, or the sender may see a reset
                return self._early(404, "expected PUT /<client_id>/<name>.tar.gz",
                                   int(declared) if valid else UNKNOWN_LENGTH)
            if not valid or int(declared) == 0:  # how much body follows is unknown: drain what comes within DRAIN
                return self._early(411, "a positive Content-Length is required", UNKNOWN_LENGTH)
            length = int(declared)
            if length > max_bytes:
                return self._early(413, f"bundle larger than {max_bytes} bytes", length)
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
                    engagement = receive(root, keys, client, match["name"], upload, self.locks(client), max_expanded)
                except UnknownClient:  # answered as a bad signature is, so client ids cannot be probed
                    self.log_message("refused %s: no key is held for this client", client)
                    return self._reply(400, "refused: the bundle did not verify")
                except AlreadyReceived:
                    return self._reply(200, "already received")
                except Busy:
                    self.send_response(503)
                    self.send_header("Retry-After", str(RETRY_AFTER))
                    self.send_header("Content-Length", "0")
                    return self.end_headers()
                except Stale as exc:
                    self.log_message("refused %s: %s", client, exc)
                    return self._reply(409, "refused: not newer than the last bundle accepted for this client")
                except (ValueError, KeyError, TypeError, AttributeError, yaml.YAMLError) as exc:  # details stay here
                    self.log_message("refused %s: %s", client, exc)
                    return self._reply(400, "refused: the bundle did not verify")
                except CorruptState as exc:
                    self.log_message("operator action needed: %s", exc)
                    return self._reply(500, "the intake could not store the bundle")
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
            with self.locks(client):  # a later delivery gets 503 rather than replacing evidence mid-assessment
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
    """Caps connections, in all and per source address, and does the TLS handshake in each connection's
    own thread, with a timeout, so one silent client cannot stall the accept loop."""

    daemon_threads = True

    def __init__(self, address: tuple[str, int], handler: type[BaseHTTPRequestHandler],
                 context: ssl.SSLContext | None = None, max_connections: int = MAX_CONNECTIONS,
                 timeout: float = TIMEOUT, deadline: float = DEADLINE, max_per_address: int = MAX_PER_ADDRESS) -> None:
        if ":" in address[0]:
            self.address_family = socket.AF_INET6
        self.context, self.handshake_timeout, self.deadline = context, timeout, deadline
        self.slots = threading.BoundedSemaphore(max_connections)
        self.refusing = threading.BoundedSemaphore(max_connections)  # 503s being sent, each for up to DRAIN
        self.max_per_address, self.per_address, self.per_address_lock = max_per_address, Counter[str](), threading.Lock()
        super().__init__(address, handler)

    def _take(self, address: str) -> bool:
        """A slot for a connection from ``address``: its own share first, so a sender at its cap uses up none."""
        with self.per_address_lock:
            if self.per_address[address] >= self.max_per_address:
                return False
            if not self.slots.acquire(blocking=False):
                return False
            self.per_address[address] += 1
            return True

    def _give_back(self, address: str) -> None:
        with self.per_address_lock:
            self.per_address[address] -= 1
            if not self.per_address[address]:
                del self.per_address[address]
            self.slots.release()

    def process_request(self, request, client_address) -> None:
        if not self._take(client_address[0]):
            # TLS cannot be answered without a handshake here. The 503 is sent from a thread of its own,
            # never this accept loop, and if too many are being sent already the connection is just closed.
            if self.context is None and self.refusing.acquire(blocking=False):
                threading.Thread(target=self._turn_away, args=(request,), daemon=True).start()
            else:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._give_back(client_address[0])
            raise

    def _turn_away(self, request) -> None:
        """Answer 503, then discard the request for up to DRAIN seconds. Closing with it unread resets the
        connection, and on Windows a reset discards the 503 before the client has read it."""
        try:
            with contextlib.suppress(OSError):
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nRetry-After: 5\r\nContent-Length: 0\r\n\r\n")
                request.shutdown(socket.SHUT_WR)
                stop = time.monotonic() + DRAIN
                while (left := stop - time.monotonic()) > 0:
                    request.settimeout(left)
                    if not request.recv(64 * 1024):
                        break
        finally:
            self.shutdown_request(request)
            self.refusing.release()

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._give_back(client_address[0])

    def finish_request(self, request, client_address) -> None:
        # The idle timeout restarts with every byte, so the whole-request deadline is enforced by
        # shutting the connection down from outside; a duplicate handle survives the TLS wrap.
        handle = request.dup()
        watchdog = threading.Timer(self.deadline, _cut, (handle,))
        watchdog.daemon = True
        watchdog.start()
        try:
            self._finish(request, client_address)
        finally:
            watchdog.cancel()
            handle.close()

    def _finish(self, request, client_address) -> None:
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


def _cut(sock: socket.socket) -> None:
    with contextlib.suppress(OSError):
        sock.shutdown(socket.SHUT_RDWR)


def tls_context(cert: Path, key: Path | None, allow_classical: bool = False) -> ssl.SSLContext:
    """TLS 1.3 only. Refuses an OpenSSL too old for post-quantum key exchange unless ``allow_classical``."""
    if ssl.OPENSSL_VERSION_INFO < bundle.PQ_OPENSSL and not allow_classical:
        raise ValueError(f"{ssl.OPENSSL_VERSION} cannot offer post-quantum key exchange: run the intake on a Python "
                         "linked against OpenSSL 3.5 or later (the container image is), or pass --allow-classical-tls "
                         "to accept classical key exchange, which a future quantum computer could decrypt")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3  # TLS 1.2 has no hybrid key exchange
    context.load_cert_chain(cert, key)
    return context


def make_server(root: Path, keys: dict[str, str], host: str, port: int, cert: Path | None = None,
                key: Path | None = None, on_received: Callable[[Path], None] | None = None,
                max_bytes: int = MAX_BYTES, max_expanded: int = MAX_EXPANDED, timeout: float = TIMEOUT,
                max_connections: int = MAX_CONNECTIONS, deadline: float = DEADLINE,
                allow_classical: bool = False, max_per_address: int = MAX_PER_ADDRESS) -> Server:
    if not cert and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("refusing plain HTTP on a non-local address: give --cert and --key, "
                         "or bind to 127.0.0.1 behind a TLS-terminating proxy")
    context = tls_context(cert, key, allow_classical) if cert else None
    handler = make_handler(root, keys, on_received, max_bytes, max_expanded, timeout)
    return Server((host, port), handler, context, max_connections, timeout, deadline, max_per_address)


def certificate_key(cert: Path) -> str:
    """The algorithm of the (first) certificate's key: ML-DSA-65, ECDSA secp256r1, RSA-2048 and so on."""
    leaf = x509.load_pem_x509_certificate(Path(cert).read_bytes())
    oid = leaf.public_key_algorithm_oid
    # qsentinel: describes-crypto-begin names the operator's certificate key for the startup log; uses none
    if oid.dotted_string in ML_DSA:
        return ML_DSA[oid.dotted_string]
    with contextlib.suppress(Exception):  # a key type this cryptography release cannot load: name the OID
        public = leaf.public_key()
        if isinstance(public, ec.EllipticCurvePublicKey):
            return f"ECDSA {public.curve.name}"
        if isinstance(public, rsa.RSAPublicKey):
            return f"{'RSA-PSS' if oid.dotted_string == '1.2.840.113549.1.1.10' else 'RSA'}-{public.key_size}"
    # qsentinel: describes-crypto-end
    return oid._name if oid._name != "Unknown OID" else oid.dotted_string


def key_exchange(context: ssl.SSLContext, timeout: float = 5.0) -> str:
    """Which key exchanges ``context`` agrees: "hybrid-only", "classical" or "inconclusive".

    Python cannot read the groups OpenSSL was configured with, so this tests the behaviour, over loopback,
    and differentially: a refusal of classical groups proves nothing unless the same probe is answered when
    it offers hybrid groups. A server can refuse a probe for other reasons, such as a certificate whose
    signature scheme the probe does not offer, and would then look hybrid-only whatever its groups.
    So a classical probe answered with a group means "classical"; a classical probe refused with an alert
    means "hybrid-only" only if the hybrid probe was answered with a group; anything else, including an
    answer that cannot be read, is "inconclusive".
    """
    classical = _probe_self(context, tls_probe.CLASSICAL, timeout)
    if classical is not None and classical.selected is not None:
        return "classical"
    hybrid = _probe_self(context, tls_probe.POST_QUANTUM, timeout)
    if classical is not None and classical.alert is not None and hybrid is not None and hybrid.selected is not None:
        return "hybrid-only"
    return "inconclusive"


def _probe_self(context: ssl.SSLContext, groups: list[int], timeout: float) -> tls_probe.ProbeResult | None:
    """Send ``context`` one ClientHello offering ``groups``; None if no TLS answer could be read."""
    with socket.create_server(("127.0.0.1", 0)) as listener:
        listener.settimeout(timeout)

        def answer() -> None:
            with contextlib.suppress(OSError):
                conn, _ = listener.accept()
                conn.settimeout(timeout)
                with context.wrap_socket(conn, server_side=True):
                    pass

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        try:
            return tls_probe.probe("127.0.0.1", listener.getsockname()[1], groups, timeout)
        except (OSError, tls_probe.ProbeError):
            return None
        finally:
            thread.join(timeout)


def _warn(message: str) -> None:
    sys.stderr.write(f"WARNING: {message}\n")


def check_tls(context: ssl.SSLContext, cert: Path, allow_classical: bool = False) -> None:
    """Say what the intake's TLS protects against, and refuse to start if it accepts a classical key
    exchange without ``allow_classical``. An OPENSSL_CONF the operator set is used only if it is readable and
    the check finds it hybrid-only: an environment variable must not be a second, silent escape hatch."""
    algorithm = certificate_key(cert)
    print(f"intake TLS: TLS 1.3 only; {ssl.OPENSSL_VERSION}; certificate key {algorithm}", file=sys.stderr)
    if not algorithm.startswith("ML-DSA"):
        _warn(f"the certificate key is {algorithm}, not ML-DSA, so a future quantum computer could impersonate "
              f"the intake. Make an ML-DSA certificate with:\n    {MAKE_CERT}")
    if allow_classical:
        _warn("--allow-classical-tls: classical key exchange is accepted, so a delivery recorded today could be "
              "decrypted by a future quantum computer. Remove the flag once clients and OpenSSL support ML-KEM.")
        return
    configured = os.environ.get("OPENSSL_CONF") or None  # empty is unset to OpenSSL too
    ours = configured is not None and Path(configured).resolve() == PQ_CONF.resolve()
    if configured and not ours:
        try:
            Path(configured).read_bytes()
        except OSError as exc:  # OpenSSL then quietly falls back to defaults that allow classical groups
            raise ValueError(f"OPENSSL_CONF={configured} cannot be read ({exc.strerror}): fix it, unset it to use "
                             "the bundled hybrid-only configuration, or pass --allow-classical-tls") from None
    verdict = key_exchange(context)
    if verdict == "inconclusive":
        source = f"OPENSSL_CONF={configured}" if configured and not ours else "the OpenSSL configuration"
        raise ValueError(
            f"the startup check could not complete a hybrid ML-KEM handshake with this intake, so it cannot tell "
            f"whether classical key exchange is refused. Either {source} allows no hybrid ML-KEM group, or the "
            f"certificate ({algorithm}) needs a signature scheme the check does not offer, or a SignatureAlgorithms "
            "setting excludes them. Use an ML-DSA, ECDSA (P-256, P-384, P-521 or brainpool), Ed25519, Ed448 or RSA "
            "certificate, or pass --allow-classical-tls")
    classical = verdict == "classical"
    if configured and not ours:
        if classical:
            raise ValueError(f"OPENSSL_CONF={configured} lets the intake accept a classical key exchange: allow only "
                             f"the hybrid ML-KEM groups there (as {PQ_CONF} does), unset it to use that file, or pass "
                             "--allow-classical-tls")
        print(f"intake TLS: OPENSSL_CONF is {configured}, so the key-exchange groups are your responsibility; "
              "a classical-only handshake was refused", file=sys.stderr)
        return
    if classical:
        raise ValueError("this intake would accept a classical key exchange: start it with `qsentinel intake`, which "
                         f"restarts itself under {PQ_CONF}, or set OPENSSL_CONF to that file, "
                         "or pass --allow-classical-tls")
    print("intake TLS: hybrid post-quantum key exchange only (X25519MLKEM768, SecP256r1MLKEM768, "
          "SecP384r1MLKEM1024); a classical-only handshake was refused", file=sys.stderr)


def serve(root: Path, keys: dict[str, str], host: str, port: int, cert: Path | None = None,
          key: Path | None = None, on_received: Callable[[Path], None] | None = None,
          allow_classical: bool = False, max_per_address: int = MAX_PER_ADDRESS) -> None:
    server = make_server(root, keys, host, port, cert, key, on_received, allow_classical=allow_classical,
                         max_per_address=max_per_address)
    if cert and server.context:
        try:
            check_tls(server.context, cert, allow_classical)
        except Exception:
            server.server_close()
            raise
    shown = f"[{host}]" if ":" in host else host
    print(f"intake listening on {'https' if cert else 'http'}://{shown}:{server.server_address[1]}"
          "/<client_id>/<name>.tar.gz", flush=True)  # the bound port, which differs from `port` when that is 0
    server.serve_forever()
