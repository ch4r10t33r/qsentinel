"""Scheduled collection is only safe if the intake accepts nothing it cannot authenticate: a bundle
must be signed by its own client's key, land only in that client's engagement, and never disturb the
reviewer decisions or audit log already recorded there. The port faces client networks, so whoever
reaches it is assumed hostile: one connection must not stall the rest, and nothing may cost memory or
disk in proportion to what an unauthenticated sender chooses."""

import contextlib
import gzip
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tarfile
import threading
import time
import types
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from helpers import TODAY, run, system
from qsentinel import bundle, cli, history, intake, pipeline
from qsentinel.decisions import DecisionStore

KEYS = {"test": "key-for-test-0123456789abcdefghijk", "other": "key-for-other-0123456789abcdefghij"}  # 32+ bytes


@pytest.fixture(scope="module")
def collected(tmp_path_factory):
    _, _, out = run(tmp_path_factory.mktemp("collector"), [system()])  # client_id "test"
    (out / "agent_log.jsonl").unlink(missing_ok=True)
    return out


def _start(tmp_path, on_received=None, **limits):
    root = tmp_path / "intake"
    httpd = intake.make_server(root, KEYS, "127.0.0.1", 0, on_received=on_received, **limits)
    threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True).start()
    return httpd, root, f"http://127.0.0.1:{httpd.server_address[1]}"


@pytest.fixture
def server(tmp_path):
    httpd, root, base = _start(tmp_path)
    yield root, base, []
    httpd.shutdown()


@pytest.fixture
def assessing(tmp_path):
    """A delivery right after one that is being assessed gets 503, so only tests about that use this."""
    assessed = []
    httpd, root, base = _start(tmp_path, assessed.append)
    yield root, base, assessed
    httpd.shutdown()


_packed = iter(range(10**6))


def _bundle(tmp_path, collected, key, agent_log=None):
    out = tmp_path / f"out{next(_packed)}"
    shutil.copytree(collected, out)
    if agent_log is not None:
        (out / "agent_log.jsonl").write_text(agent_log)
    return bundle.pack(out, out / "b.tar.gz", key)


def _status(packed, url):
    try:
        bundle.ship(packed, url)
        return 201
    except urllib.error.HTTPError as exc:
        return exc.code


def _put(base, path, body, length=None, timeout=5):
    """A raw request, so the headers can be whatever a hostile client sends."""
    host, port = base.removeprefix("http://").split(":")
    with socket.create_connection((host, int(port)), timeout=timeout) as s:
        # The server may answer and close before taking the whole body; its reply is still readable.
        with contextlib.suppress(OSError):
            s.sendall(f"PUT {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body) if length is None else length}"
                      "\r\nConnection: close\r\n\r\n".encode() + body)
            s.shutdown(socket.SHUT_WR)
        reply = b""
        while chunk := s.recv(4096):
            reply += chunk
    return int(reply.split()[1]), reply.decode(errors="replace")


def _wait(predicate, seconds=5.0):
    deadline = time.monotonic() + seconds
    while not (done := predicate()) and time.monotonic() < deadline:
        time.sleep(0.02)
    return done


def test_a_signed_bundle_lands_in_its_engagement_and_keeps_earlier_decisions(tmp_path, collected, assessing):
    root, base, assessed = assessing
    engagement = root / "test"
    engagement.mkdir(parents=True)
    DecisionStore(engagement).add("finding", "abc123", False, "Asha Rao", reason="not deployed")
    before = (engagement / "decisions.jsonl").read_text()

    assert _status(_bundle(tmp_path, collected, KEYS["test"]), f"{base}/test/nightly.tar.gz") == 201
    assert (engagement / "observations.jsonl").exists() and list((engagement / "inbox").iterdir())
    assert (engagement / "decisions.jsonl").read_text() == before
    assert _wait(lambda: assessed == [engagement])
    pipeline.assess(engagement, today=TODAY)  # the received evidence is assessable as it is


@pytest.mark.parametrize("key", [None, "wrong-key-0123456789abcdefghijklm", KEYS["other"]])
def test_unsigned_altered_or_foreign_bundles_are_refused_and_nothing_is_written(tmp_path, collected, assessing, key):
    root, base, assessed = assessing
    assert _status(_bundle(tmp_path, collected, key), f"{base}/test/nightly.tar.gz") == 400
    assert not (root / "test").exists() and not assessed


def test_one_clients_key_cannot_deliver_into_another_clients_engagement(tmp_path, collected, server):
    root, base, _ = server
    # Signed with the other client's key and sent to its address, but the manifest names "test".
    assert _status(_bundle(tmp_path, collected, KEYS["other"]), f"{base}/other/nightly.tar.gz") == 400
    assert not (root / "other").exists() and not (root / "test").exists()


@pytest.mark.parametrize("path,code", [("/stranger/b.tar.gz", 400), ("/test/../escape.tar.gz", 404),
                                       ("/test/b.zip", 404)])
def test_unknown_clients_and_odd_paths_are_refused(tmp_path, collected, server, path, code):
    root, base, _ = server
    assert _status(_bundle(tmp_path, collected, KEYS["test"]), base + path) == code
    assert not any(root.rglob("*.tar.gz")) if root.exists() else True


def test_plain_http_is_refused_on_a_reachable_address(tmp_path):
    with pytest.raises(ValueError, match="plain HTTP"):
        intake.serve(tmp_path, KEYS, "0.0.0.0", 0)


# --- Hostile connections ---

def _self_signed(tmp_path):
    crypto = pytest.importorskip("cryptography")
    del crypto
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    return tmp_path / "c.pem", tmp_path / "k.pem"


def test_a_client_that_never_finishes_the_tls_handshake_does_not_stall_the_others(tmp_path):
    cert, key = _self_signed(tmp_path)
    # allow_classical: this is about stalled handshakes, so it also runs where OpenSSL predates ML-KEM.
    httpd = intake.make_server(tmp_path / "intake", KEYS, "127.0.0.1", 0, cert, key, timeout=30, allow_classical=True)
    threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True).start()
    port = httpd.server_address[1]
    context = ssl.create_default_context(cafile=cert)
    context.check_hostname = False
    try:
        with socket.create_connection(("127.0.0.1", port)):  # connects, then says nothing
            time.sleep(0.2)
            with pytest.raises(urllib.error.HTTPError) as answered:
                urllib.request.urlopen(f"https://127.0.0.1:{port}/x", context=context, timeout=3)
            assert answered.value.code == 405
    finally:
        httpd.shutdown()


def test_a_silent_connection_is_dropped_after_the_timeout(tmp_path):
    httpd, _, base = _start(tmp_path, timeout=0.3)
    try:
        port = int(base.rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=5) as s:
            s.sendall(b"PUT /test/b.tar.gz HTTP/1.1\r\nContent-Length: 100\r\n\r\nonly-some")  # then stalls
            started = time.monotonic()
            while s.recv(4096):
                pass
            assert time.monotonic() - started < 3
    finally:
        httpd.shutdown()


def test_connections_beyond_the_cap_are_turned_away_while_the_server_stays_up(tmp_path):
    httpd, _, base = _start(tmp_path, timeout=2, max_connections=1)
    port = int(base.rsplit(":", 1)[1])
    try:
        with socket.create_connection(("127.0.0.1", port)):  # holds the only slot
            time.sleep(0.2)
            assert _put(base, "/test/b.tar.gz", b"x")[0] == 503
        assert _wait(lambda: _put(base, "/x/y", b"")[0] == 404)  # the slot comes back
    finally:
        httpd.shutdown()


def test_a_sender_turned_away_sees_the_503_even_if_its_request_arrives_after_it(tmp_path):
    """`ship` retries only on a 503. Closed with the request still to arrive, the connection is reset, and
    a reset can discard the 503 before the sender reads it (always, on Windows): the sender would give up."""
    httpd, _, base = _start(tmp_path, timeout=2, max_connections=1)
    port = int(base.rsplit(":", 1)[1])
    try:
        with socket.create_connection(("127.0.0.1", port)), \
                socket.create_connection(("127.0.0.1", port), timeout=5) as late:
            time.sleep(0.3)  # the 503 is sent before any of the request arrives
            with contextlib.suppress(OSError):
                late.sendall(b"PUT /test/b.tar.gz HTTP/1.1\r\nContent-Length: 1\r\n\r\nx")
            time.sleep(0.3)  # the request reaches the server before the sender reads
            reply = b""
            while chunk := late.recv(4096):
                reply += chunk
            assert reply.split()[1] == b"503"
    finally:
        httpd.shutdown()


def test_a_sender_reconnecting_from_one_address_cannot_starve_another(tmp_path):
    """No authentication is needed to open a connection, so without a per-address share 20 senders
    reconnecting as fast as they are cut held all 16 slots and no collector could deliver."""
    httpd, _, base = _start(tmp_path)  # the defaults: 16 connections, 3 per address
    port = int(base.rsplit(":", 1)[1])
    hostile_ports: set[int] = set()
    accept = httpd.get_request

    def labelled():  # every test connection is from 127.0.0.1: tell the hostile one's by its source port
        sock, (_, client_port, *rest) = accept()
        return sock, ("203.0.113.66" if client_port in hostile_ports else "198.51.100.7", client_port, *rest)

    httpd.get_request = labelled
    stop = threading.Event()

    def hostile():
        while not stop.is_set():
            with socket.socket() as s, contextlib.suppress(OSError):
                s.bind(("127.0.0.1", 0))
                hostile_ports.add(s.getsockname()[1])
                s.connect(("127.0.0.1", port))
                s.settimeout(0.2)
                while not stop.is_set():  # silent, holding the connection until the server cuts it
                    try:
                        if not s.recv(4096):
                            break
                    except TimeoutError:
                        continue
            stop.wait(0.05)  # not faster: a full listen queue resets connections whatever the cap

    senders = [threading.Thread(target=hostile, daemon=True) for _ in range(20)]
    try:
        for t in senders:
            t.start()
        assert _wait(lambda: len(hostile_ports) > 40)  # turned away and reconnecting
        assert [_put(base, "/x/y", b"")[0] for _ in range(10)] == [404] * 10  # every one served
    finally:
        stop.set()
        for t in senders:
            t.join(5)

    def served_from_the_hostile_address():
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            hostile_ports.add(s.getsockname()[1])
            s.connect(("127.0.0.1", port))
            s.sendall(b"PUT /x/y HTTP/1.1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            return s.recv(4096).split()[1] == b"404"

    try:  # its share comes back once it lets go: the address is capped, not banned
        assert _wait(served_from_the_hostile_address)
    finally:
        httpd.shutdown()


@pytest.mark.parametrize("length", ["-1", "abc", "0", "+5", "1e3"])
def test_a_content_length_that_is_not_a_positive_number_is_refused(tmp_path, collected, length):
    httpd, root, base = _start(tmp_path, max_bytes=100)
    try:
        body = _bundle(tmp_path, collected, KEYS["test"]).read_bytes()  # larger than max_bytes
        assert _put(base, "/test/b.tar.gz", body, length=length)[0] == 411
        assert _put(base, "/test/b.tar.gz", body)[0] == 413
        assert not root.exists()
    finally:
        httpd.shutdown()


def _archive(members):
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
        for info, content in members:
            tar.addfile(info, io.BytesIO(content) if content is not None else None)
    return data.getvalue()


def test_nothing_is_inflated_before_the_signature_checks():
    # 64 MiB of zeros ahead of the index: refused at its header, never read.
    pad = tarfile.TarInfo("pad")
    pad.size = 64 << 20
    raw = io.BytesIO()
    with gzip.GzipFile(fileobj=raw, mode="wb", compresslevel=1) as gz, tarfile.open(fileobj=gz, mode="w|") as tar:
        tar.addfile(pad, io.BytesIO(bytes(pad.size)))
    with pytest.raises(ValueError, match="missing bundle.json"):
        bundle.verify(io.BytesIO(raw.getvalue()), "k")

    # A header that inflates to megabytes is refused once it passes the pre-signature allowance.
    index = tarfile.TarInfo(bundle.INDEX)
    index.pax_headers = {"comment": "a" * (4 << 20)}
    index.size = 2
    with pytest.raises(ValueError, match="size limit"):
        bundle.verify(io.BytesIO(_archive([(index, b"{}")])), "k")


def test_a_signed_bundle_that_inflates_past_the_limit_is_refused(tmp_path, collected):
    httpd, root, base = _start(tmp_path, max_expanded=1024)
    try:
        assert _status(_bundle(tmp_path, collected, KEYS["test"]), f"{base}/test/b.tar.gz") == 400
        assert not root.exists()
    finally:
        httpd.shutdown()


# --- What a delivery may change ---

def test_a_bundle_never_touches_the_engagements_audit_log(tmp_path, collected, server):
    root, base, _ = server
    engagement = root / "test"
    engagement.mkdir(parents=True)
    audit = '{"agent": "triage"}\n{"agent": "narrative"}\n'
    (engagement / "agent_log.jsonl").write_text(audit)

    with_log = _bundle(tmp_path, collected, KEYS["test"], agent_log='{"agent": "forged"}\n')
    assert _status(with_log, f"{base}/test/a.tar.gz") == 201
    assert (engagement / "agent_log.jsonl").read_text() == audit
    assert json.loads((engagement / intake.COLLECT_LOG).read_text())["agent"] == "forged"  # redacted when packed

    # The collector's log describes one delivery: a later one without a log must not inherit it.
    assert _status(_bundle(tmp_path, collected, KEYS["test"]), f"{base}/test/b.tar.gz") == 201
    assert not (engagement / intake.COLLECT_LOG).exists()
    assert (engagement / "agent_log.jsonl").read_text() == audit


def test_replaying_an_old_bundle_cannot_roll_the_evidence_back(tmp_path, collected, server):
    root, base, _ = server
    old = _bundle(tmp_path, collected, KEYS["test"])
    new = _bundle(tmp_path, collected, KEYS["test"])
    assert _status(new, f"{base}/test/nightly.tar.gz") == 201
    assert _status(old, f"{base}/test/nightly.tar.gz") == 409
    assert _put(base, "/test/nightly.tar.gz", new.read_bytes())[0] == 200  # a retry, not a replay
    assert len(list((root / "test" / "inbox").iterdir())) == 1


def test_two_deliveries_with_one_name_are_both_kept(tmp_path, collected, server):
    root, base, _ = server
    for _ in range(2):
        assert _status(_bundle(tmp_path, collected, KEYS["test"]), f"{base}/test/nightly.tar.gz") == 201
    assert len(list((root / "test" / "inbox").iterdir())) == 2


def test_a_failure_halfway_through_leaves_the_previous_delivery_whole(tmp_path, collected, server, monkeypatch):
    root, base, _ = server
    engagement = root / "test"
    assert _status(_bundle(tmp_path, collected, KEYS["test"]), f"{base}/test/a.tar.gz") == 201
    before = {p.name: p.read_bytes() for p in engagement.iterdir() if p.is_file()}

    real = Path.write_bytes

    def disk_full(self, data):
        if self.name == "coverage.json":
            raise OSError(28, "No space left on device")
        return real(self, data)

    monkeypatch.setattr(Path, "write_bytes", disk_full)
    later = tmp_path / "later"
    shutil.copytree(collected, later)
    (later / "observations.jsonl").write_text("")
    packed = bundle.pack(later, later / "b.tar.gz", KEYS["test"])
    code, reply = _put(base, "/test/b.tar.gz", packed.read_bytes())
    assert code == 500 and str(root) not in reply and "space" not in reply
    assert {p.name: p.read_bytes() for p in engagement.iterdir() if p.is_file()} == before
    assert len(list((engagement / "inbox").iterdir())) == 1 and not list(engagement.glob(".incoming-*"))


@pytest.mark.skipif(os.name == "nt", reason="the fault is made with chmod, which cannot make a directory "
                                            "read-only on Windows")
def test_the_intakes_own_faults_are_not_reported_as_the_clients(tmp_path, collected, server):
    root, base, _ = server
    root.mkdir()
    root.chmod(0o500)  # the operator's mistake, not the client's
    try:
        code, reply = _put(base, "/test/b.tar.gz", _bundle(tmp_path, collected, KEYS["test"]).read_bytes())
    finally:
        root.chmod(0o700)
    assert code == 500 and str(tmp_path) not in reply


# --- Assessment ---

def test_an_assessment_holds_up_neither_its_own_reply_nor_another_clients_delivery(tmp_path, collected):
    release = threading.Event()
    httpd, root, base = _start(tmp_path, lambda engagement: engagement.name == "test" and release.wait(10))
    other = tmp_path / "other"
    shutil.copytree(collected, other)
    manifest = yaml.safe_load((other / "manifest.yaml").read_text())
    (other / "manifest.yaml").write_text(yaml.safe_dump(manifest | {"client_id": "other"}))
    try:
        started = time.monotonic()
        assert _status(_bundle(tmp_path, collected, KEYS["test"]), f"{base}/test/a.tar.gz") == 201  # 202
        assert _status(bundle.pack(other, other / "b.tar.gz", KEYS["other"]), f"{base}/other/a.tar.gz") == 201
        assert time.monotonic() - started < 5  # both answered while "test" is still being assessed
        assert (root / "other" / "observations.jsonl").exists()
    finally:
        release.set()
        httpd.shutdown()


def test_assessing_a_delivery_ignores_the_llm_settings_it_arrived_with(tmp_path, collected, monkeypatch):
    engagement = tmp_path / "engagement"
    shutil.copytree(collected, engagement)
    manifest = yaml.safe_load((engagement / "manifest.yaml").read_text())
    (engagement / "manifest.yaml").write_text(yaml.safe_dump(manifest | {"llm": {"enabled": True}}))
    (tmp_path / "keys.yaml").write_text(yaml.safe_dump(KEYS))

    def spend(*args, **kwargs):
        raise AssertionError("a client's manifest made the intake call a model")

    captured = {}
    monkeypatch.setattr(pipeline, "AnthropicLLM", spend)
    monkeypatch.setattr(intake, "serve", lambda *a, on_received, **k: captured.update(on_received=on_received))
    monkeypatch.setattr(sys, "argv", ["qsentinel", "intake", "--root", str(tmp_path), "--keys",
                                      str(tmp_path / "keys.yaml"), "--assess"])
    cli.main()
    shutil.rmtree(engagement / history.HISTORY, ignore_errors=True)
    captured["on_received"](engagement)  # assesses without a model, rather than raising
    assert len(history.runs(engagement)) == 1  # and is recorded like any other assessment


# --- Configuration ---

def test_a_key_for_a_client_id_no_url_can_name_is_refused(tmp_path):
    (tmp_path / "keys.yaml").write_text(yaml.safe_dump({"acme corp": "k"}))
    with pytest.raises(ValueError, match="client ids"):
        intake.load_keys(tmp_path / "keys.yaml")


def test_the_intake_listens_on_ipv6_localhost(tmp_path):
    try:
        socket.socket(socket.AF_INET6).bind(("::1", 0))
    except OSError:
        pytest.skip("::1 not configured here")
    httpd = intake.make_server(tmp_path, KEYS, "::1", 0)
    threading.Thread(target=httpd.serve_forever, args=(0.05,), daemon=True).start()
    try:
        with pytest.raises(urllib.error.HTTPError) as answered:
            urllib.request.urlopen(f"http://[::1]:{httpd.server_address[1]}/x", timeout=3)
        assert answered.value.code == 405
    finally:
        httpd.shutdown()


# --- Second review ---

def test_a_bundle_dated_in_the_future_is_refused_so_it_cannot_lock_the_client_out(tmp_path, collected, server,
                                                                                  monkeypatch):
    root, base, _ = server

    class Later(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime(2099, 1, 1, tzinfo=UTC)

    monkeypatch.setattr(bundle, "datetime", Later)
    future = _bundle(tmp_path, collected, KEYS["test"])
    monkeypatch.undo()
    assert _status(future, f"{base}/test/a.tar.gz") == 400
    assert _status(_bundle(tmp_path, collected, KEYS["test"]), f"{base}/test/b.tar.gz") == 201


def test_a_connection_that_trickles_bytes_is_cut_at_the_deadline(tmp_path):
    httpd, _, base = _start(tmp_path, timeout=5, deadline=0.5)
    port = int(base.rsplit(":", 1)[1])
    try:
        with socket.create_connection(("127.0.0.1", port)) as s:
            s.sendall(b"PUT /test/b.tar.gz HTTP/1.1\r\nContent-Length: 1000\r\n\r\n")
            s.settimeout(0.1)
            started, open_ = time.monotonic(), True
            while open_ and time.monotonic() - started < 4:
                try:
                    s.sendall(b"x")  # well inside the idle timeout every time
                    open_ = s.recv(4096) != b""
                except TimeoutError:
                    continue
                except OSError:
                    open_ = False
            assert not open_ and time.monotonic() - started < 3
    finally:
        httpd.shutdown()


def test_a_delivery_during_an_assessment_is_told_to_retry_and_a_retry_of_a_landed_bundle_is_not_a_failure(
        tmp_path, collected):
    release = threading.Event()
    httpd, root, base = _start(tmp_path, lambda engagement: release.wait(10))
    try:
        first, second = (_bundle(tmp_path, collected, KEYS["test"]) for _ in range(2))
        assert _put(base, "/test/a.tar.gz", first.read_bytes())[0] == 202
        assert _wait(lambda: httpd.RequestHandlerClass.locks("test").locked())  # assessment under way
        started = time.monotonic()
        code, reply = _put(base, "/test/b.tar.gz", second.read_bytes())
        assert code == 503 and "Retry-After: 30" in reply and time.monotonic() - started < 2  # no waiting
        release.set()
        assert _wait(lambda: _put(base, "/test/b.tar.gz", second.read_bytes())[0] == 202)
        assert _put(base, "/test/b.tar.gz", second.read_bytes())[0] == 200  # the retry after a lost reply
        assert _put(base, "/test/a.tar.gz", first.read_bytes())[0] == 409  # an older one is still a replay
        assert len(list((root / "test" / "inbox").iterdir())) == 2
    finally:
        release.set()
        httpd.shutdown()


def test_the_collector_retries_while_its_engagement_is_busy(tmp_path, collected, monkeypatch):
    release = threading.Event()
    httpd, root, base = _start(tmp_path, lambda engagement: release.wait(10))
    waited = []

    def sleep(seconds):
        waited.append(seconds)
        release.set()
        assert _wait(lambda: not httpd.RequestHandlerClass.locks("test").locked())

    try:
        assert _status(_bundle(tmp_path, collected, KEYS["test"]), f"{base}/test/a.tar.gz") == 201
        assert _wait(lambda: httpd.RequestHandlerClass.locks("test").locked())
        monkeypatch.setattr(bundle, "time", types.SimpleNamespace(sleep=sleep))
        bundle.ship(_bundle(tmp_path, collected, KEYS["test"]), f"{base}/test/b.tar.gz")
        assert waited == [30] and len(list((root / "test" / "inbox").iterdir())) == 2
    finally:
        release.set()
        httpd.shutdown()


@pytest.mark.parametrize("length", ["abc", "0", "-1"])
def test_a_bad_content_length_with_a_large_body_is_answered_411_rather_than_reset(tmp_path, length):
    """Issue #37: the 411 reply did not drain the body, so a sender with a malformed Content-Length and a large
    body saw a connection reset and no reason. It is drained, as for 404 and 413, within DRAIN seconds."""
    httpd, root, base = _start(tmp_path, max_bytes=100)
    try:
        for _ in range(5):
            assert _put(base, "/test/b.tar.gz", bytes(16 << 20), length=length)[0] == 411
        assert not root.exists()
    finally:
        httpd.shutdown()


class _Busy:
    """A stand-in intake answering 503 (Retry-After: 30) to the first ``busy`` PUTs, then 201; it counts PUTs."""

    def __init__(self, busy: int):
        import http.server

        owner, self.busy, self.puts = self, busy, 0

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_PUT(self):  # noqa: N802
                self.rfile.read(int(self.headers["Content-Length"]))
                owner.puts += 1
                self.send_response(503 if owner.puts <= owner.busy else 201)
                self.send_header("Retry-After", "30")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.httpd.serve_forever, args=(0.05,), daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}/test/b.tar.gz"


@pytest.fixture
def no_sleep(monkeypatch):
    slept: list[float] = []
    monkeypatch.setattr(bundle, "time", types.SimpleNamespace(sleep=slept.append))
    return slept


def test_ship_refuses_zero_attempts_rather_than_report_a_delivery_it_never_made(tmp_path):
    """Issue #37: ship(attempts=0) returned without sending or raising, which the collector reads as delivered."""
    intake_ = _Busy(0)
    (tmp_path / "b.tar.gz").write_bytes(b"x")
    try:
        for attempts in (0, -1):
            with pytest.raises(ValueError, match="attempts must be at least 1"):
                bundle.ship(tmp_path / "b.tar.gz", intake_.url, attempts=attempts)
        assert intake_.puts == 0
        bundle.ship(tmp_path / "b.tar.gz", intake_.url, attempts=1)
        assert intake_.puts == 1
    finally:
        intake_.httpd.shutdown()


def test_ship_given_attempts_tries_that_many_times_whatever_wait_is_left(tmp_path, no_sleep):
    """attempts still caps the uploads (tests and callers use attempts=1 for a single try)."""
    intake_ = _Busy(10**6)
    (tmp_path / "b.tar.gz").write_bytes(b"x")
    try:
        with pytest.raises(bundle.StillBusy):
            bundle.ship(tmp_path / "b.tar.gz", intake_.url, attempts=2)
        assert intake_.puts == 2 and no_sleep == [30]
    finally:
        intake_.httpd.shutdown()


def test_ship_outlasts_an_assessment_longer_than_two_minutes_by_default(tmp_path, no_sleep):
    """An assessment with the LLM allowed can keep the engagement busy for many minutes. The old default gave up
    after about two (four waits of 30 s) and reported a failure; the default now waits up to BUSY_WAIT."""
    intake_ = _Busy(10)  # five minutes of 503s
    (tmp_path / "b.tar.gz").write_bytes(b"x")
    try:
        bundle.ship(tmp_path / "b.tar.gz", intake_.url)
        assert intake_.puts == 11 and sum(no_sleep) == 300
    finally:
        intake_.httpd.shutdown()


def test_ship_stops_at_its_total_busy_wait_and_says_the_next_run_will_deliver(tmp_path, no_sleep):
    """The total wait is what is configured, not a count of tries, and giving up says the evidence is not lost."""
    intake_ = _Busy(10**6)
    (tmp_path / "b.tar.gz").write_bytes(b"x")
    try:
        with pytest.raises(bundle.StillBusy) as raised:
            bundle.ship(tmp_path / "b.tar.gz", intake_.url, busy_wait=100)
        assert no_sleep == [30, 30, 30] and intake_.puts == 4  # a fourth wait would pass 100 s
        assert raised.value.code == 503 and "next scheduled run will deliver" in str(raised.value)
        no_sleep.clear()
        with pytest.raises(bundle.StillBusy):
            bundle.ship(tmp_path / "b.tar.gz", intake_.url)
        assert sum(no_sleep) == bundle.BUSY_WAIT
        with pytest.raises(ValueError, match="busy_wait"):
            bundle.ship(tmp_path / "b.tar.gz", intake_.url, busy_wait=-1)
    finally:
        intake_.httpd.shutdown()


def test_collect_ship_takes_the_busy_wait_and_reports_giving_up_as_an_error_not_a_traceback(tmp_path, collected):
    """A scheduled collector's log should say plainly that this run's delivery waits for the next run."""
    intake_ = _Busy(10**6)
    try:
        env = {**os.environ, "QSENTINEL_SHIP_URL": intake_.url, "QSENTINEL_BUNDLE_KEY": KEYS["test"]}
        done = subprocess.run([sys.executable, "-m", "qsentinel.cli", "collect", str(collected / "manifest.yaml"),
                               "-o", str(tmp_path / "out"), "--ship", "--busy-wait", "0"],
                              capture_output=True, text=True, env=env, timeout=120)
        assert done.returncode == 1 and intake_.puts == 1  # no wait allowed: one try
        assert done.stderr.startswith("error: ") and "next scheduled run will deliver" in done.stderr
        assert "Traceback" not in done.stderr
    finally:
        intake_.httpd.shutdown()


def test_an_oversized_upload_is_answered_413_rather_than_reset(tmp_path):
    httpd, root, base = _start(tmp_path, max_bytes=100)
    try:
        for _ in range(5):
            assert _put(base, "/test/b.tar.gz", bytes(16 << 20))[0] == 413
    finally:
        httpd.shutdown()


def test_an_unreadable_intake_record_is_the_operators_fault(tmp_path, collected, server):
    root, base, _ = server
    (root / "test").mkdir(parents=True)
    (root / "test" / intake.STATE).write_text("not json")
    code, reply = _put(base, "/test/b.tar.gz", _bundle(tmp_path, collected, KEYS["test"]).read_bytes())
    assert code == 500 and "intake_state" not in reply


def test_each_server_has_its_own_locks(tmp_path):
    first, _, _ = _start(tmp_path / "a")
    second, _, _ = _start(tmp_path / "b")
    try:
        with first.RequestHandlerClass.locks("test"):
            assert not second.RequestHandlerClass.locks("test").locked()
    finally:
        first.shutdown()
        second.shutdown()


@pytest.mark.parametrize("length", ["abc", "-1", "1e9"])
def test_a_wrong_path_with_a_bad_content_length_is_answered_404_rather_than_reset(tmp_path, length):
    """Issue #63: the 404 drained nothing when Content-Length was malformed, so a sender with a large body saw a
    connection reset rather than the reason (a wrong path). The body is drained as for the 411, within DRAIN."""
    httpd, root, base = _start(tmp_path, max_bytes=100)
    try:
        for _ in range(5):
            assert _put(base, "/test/b.zip", bytes(16 << 20), length=length)[0] == 404
        assert not root.exists()
    finally:
        httpd.shutdown()
