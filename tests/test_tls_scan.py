"""Issue #11: the TLS collector lists every protocol version, suite and group a server accepts, and the chain it
sends, not only what one client happened to negotiate. Tested against local Python ssl servers."""

import contextlib
import datetime
import json
import socket
import ssl
import threading
import time

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from test_agent_gaps import cyclonedx_validator
from test_probes import serve_once

from helpers import run, system
from qsentinel.collectors.common import suite_findings
from qsentinel.collectors.tls_endpoint import TLSEndpointCollector
from qsentinel.collectors.tls_probe import ProbeError
from qsentinel.collectors.tls_scan import legacy_handshake, legacy_hello, legacy_suites, scan
from qsentinel.models import Usage


def _cert(subject, key, issuer, issuer_key, ca):
    now = datetime.datetime.now(datetime.UTC)
    name = lambda cn: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])  # noqa: E731
    return (x509.CertificateBuilder().subject_name(name(subject)).issuer_name(name(issuer))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
            .sign(issuer_key, hashes.SHA256()))


@pytest.fixture(scope="module")
def chain_files(tmp_path_factory):
    """A leaf (RSA 2048) issued by an intermediate (ECDSA P-384) issued by a root (ECDSA P-521). The server
    sends the leaf and the intermediate, as servers do; the root it leaves out."""
    root_key, mid_key = ec.generate_private_key(ec.SECP521R1()), ec.generate_private_key(ec.SECP384R1())
    leaf_key = rsa.generate_private_key(65537, 2048)
    mid = _cert("Test Intermediate", mid_key, "Test Root", root_key, ca=True)
    leaf = _cert("localhost", leaf_key, "Test Intermediate", mid_key, ca=False)
    folder = tmp_path_factory.mktemp("pki")
    chain, key = folder / "chain.pem", folder / "key.pem"
    chain.write_bytes(b"".join(c.public_bytes(serialization.Encoding.PEM) for c in (leaf, mid)))
    key.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return chain, key


@pytest.fixture(scope="module")
def ecdsa_files(tmp_path_factory):
    """A self-signed ECDSA P-256 certificate, to serve beside the RSA one."""
    key = ec.generate_private_key(ec.SECP256R1())
    folder = tmp_path_factory.mktemp("ecdsa")
    chain, key_file = folder / "chain.pem", folder / "key.pem"
    chain.write_bytes(_cert("localhost", key, "localhost", key, ca=False).public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return chain, key_file


@contextlib.contextmanager
def tls_server(chain_files, *, ciphers=None, curve=None, minimum=None, maximum=None, also=None,
               server_order=False):
    """A local TLS server that completes or refuses as many handshakes as it is sent, until the test ends."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*chain_files)
    if also:
        ctx.load_cert_chain(*also)
    if server_order:
        ctx.options |= ssl.OP_CIPHER_SERVER_PREFERENCE
    if ciphers:
        ctx.set_ciphers(ciphers)
    if curve:
        ctx.set_ecdh_curve(curve)
    if minimum:
        ctx.minimum_version = minimum
    if maximum:
        ctx.maximum_version = maximum
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(64)
    listener.settimeout(0.2)
    stop = threading.Event()

    def handle(conn):
        with conn, contextlib.suppress(OSError):
            conn.settimeout(2)
            with ctx.wrap_socket(conn, server_side=True):
                pass

    def loop():
        # One thread per connection, so a slow handshake never fills the backlog (a refused connect is a reset).
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            threading.Thread(target=handle, args=(conn,), daemon=True).start()

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join()
        listener.close()


def where(found, algorithm, usage=None):
    return sorted(o.location for o in found if o.algorithm_raw == algorithm and (usage is None or o.usage is usage))


def test_every_accepted_tls12_suite_and_group_is_listed_not_only_the_negotiated_one(chain_files):
    """A client that negotiates ECDHE says nothing of the static-RSA suite the same server still accepts: that
    suite has no forward secrecy, so recorded traffic is decrypted by whoever later breaks the one RSA key."""
    ciphers = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:AES256-SHA"
    with tls_server(chain_files, ciphers=ciphers, curve="secp384r1", maximum=ssl.TLSVersion.TLSv1_2) as port:
        found, limitations = TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})
    suites = {o.evidence for o in found if o.usage is Usage.ENCRYPTION}
    assert suites == {"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
                      "TLS_RSA_WITH_AES_256_CBC_SHA"}
    assert {o.algorithm_raw for o in found if o.usage is Usage.ENCRYPTION} == {"AES-128-GCM", "ChaCha20-Poly1305", "AES-256"}  # AEAD named (#89)
    assert [o.evidence for o in found if o.algorithm_raw == "RSA" and o.usage is Usage.KEY_EXCHANGE] == [
        "TLS_RSA_WITH_AES_256_CBC_SHA"]
    # The ECDHE curve is named (P-384, sized by the knowledge base), not left as a bare ECDH.
    kex = [o for o in found if o.usage is Usage.KEY_EXCHANGE and o.algorithm_raw != "RSA"]
    assert [(o.algorithm_raw, o.protocol) for o in kex] == [("secp384r1", "TLSv1.2")]
    assert all(o.protocol == "TLSv1.2" for o in found)  # the server refuses TLS 1.0 and 1.1
    assert not any("Only the suite" in n for n in limitations)


def test_the_chain_is_read_past_the_leaf_and_the_unsent_root_is_not_invented(chain_files):
    """An intermediate CA key signs every leaf under it: replacing the leaves while it stays classical leaves
    the chain forgeable. A root the server does not send cannot be seen, and is said not to be."""
    with tls_server(chain_files, maximum=ssl.TLSVersion.TLSv1_2) as port:
        found, limitations = TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})
    ecdsa = [o for o in found if o.algorithm_raw == "ECDSA-P384" and o.key_bits]  # curve named (#89)
    assert [(o.key_bits, o.location.split("(", 1)[1]) for o in ecdsa] == [
        (384, "chain certificate 1 (CN=Test Intermediate) certificate key)")]
    assert [o.key_bits for o in found if o.location.endswith("(certificate key)")] == [2048]
    assert not any(o.key_bits == 521 for o in found)
    assert "a root it leaves out is not seen" in " ".join(limitations)
    assert not any("Only the leaf" in n for n in limitations)
    # Read from the TLS 1.2 handshake itself, so it does not depend on Python 3.13's get_unverified_chain.
    with tls_server(chain_files, maximum=ssl.TLSVersion.TLSv1_2) as port:
        sent = scan("127.0.0.1", port, 2, tls13=False).chains["RSA"]
    assert [x509.load_der_x509_certificate(c).subject.rfc4514_string() for c in sent] == [
        "CN=localhost", "CN=Test Intermediate"]


def test_tls13_suites_are_enumerated_alongside_tls12(chain_files):
    with tls_server(chain_files) as port:
        found, _ = TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})
    by_protocol: dict[str, set[str]] = {}
    for o in found:
        if o.usage is Usage.ENCRYPTION:
            by_protocol.setdefault(o.protocol, set()).add(o.evidence)
    # Python's ssl cannot narrow TLS 1.3 suites, so a server offers OpenSSL's three defaults.
    assert by_protocol["TLSv1.3"] == {"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384",
                                      "TLS_CHACHA20_POLY1305_SHA256"}
    assert "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" in by_protocol["TLSv1.2"]
    assert where(found, "unknown") == []  # the probed TLS 1.3 groups replace the suite's unknown


def test_a_tls13_only_server_has_its_chain_read_from_the_handshake_where_python_allows(chain_files):
    with tls_server(chain_files, minimum=ssl.TLSVersion.TLSv1_3) as port:
        found, limitations = TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})
    assert {o.protocol for o in found} == {"TLSv1.3"}
    intermediate = [o for o in found if "chain certificate 1" in o.location and o.key_bits == 384]
    if hasattr(ssl.SSLSocket, "get_unverified_chain"):  # Python 3.13+
        assert intermediate
    else:
        assert not intermediate and "Only the leaf certificate is inspected, not the full chain." in limitations


@pytest.mark.filterwarnings("ignore:ssl.TLSVersion.TLSv1:DeprecationWarning")
def test_legacy_protocol_versions_are_found_with_their_suites(chain_files):
    """TLS 1.0 and 1.1 still accepted beside TLS 1.2 and 1.3 are findings a modern client never sees: it
    negotiates the newest. They are told by the protocol of the suites accepted there."""
    seclevel0 = "AES128-SHA:@SECLEVEL=0"
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client.check_hostname, client.verify_mode = False, ssl.CERT_NONE
    client.minimum_version = client.maximum_version = ssl.TLSVersion.TLSv1
    client.set_ciphers(seclevel0)
    with tls_server(chain_files, ciphers=seclevel0, minimum=ssl.TLSVersion.TLSv1) as port:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=2) as s, client.wrap_socket(s):
                pass
        except (ssl.SSLError, OSError):
            pytest.skip("this OpenSSL build cannot serve TLS 1.0")
        found, _ = TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})
    legacy = {(o.protocol, o.evidence) for o in found if o.usage is Usage.ENCRYPTION and o.protocol != "TLSv1.3"}
    assert legacy == {(v, "TLS_RSA_WITH_AES_128_CBC_SHA") for v in ("TLSv1.0", "TLSv1.1", "TLSv1.2")}


def test_without_enumeration_only_the_negotiated_suite_is_recorded_and_said_so(chain_files):
    with tls_server(chain_files, maximum=ssl.TLSVersion.TLSv1_2) as port:
        found, limitations = TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2, "enumerate": False})
    assert len({o.evidence for o in found if o.usage is Usage.ENCRYPTION}) == 1
    assert any("Only the suite this client negotiated" in n for n in limitations)


def test_the_scan_findings_are_valid_cyclonedx(tmp_path, chain_files):
    with tls_server(chain_files) as port:
        target = f"127.0.0.1:{port}"
        _, _, out = run(tmp_path, [system(targets=[{"collector": "tls_endpoint", "target": target,
                                                    "options": {"timeout": 2}}])],
                        scope_paths=[], scope={"hosts": ["127.0.0.1"]})
    bom = json.loads((out / "cbom.json").read_text(encoding="utf-8"))
    locations = {o["location"] for c in bom["components"] for o in c["evidence"]["occurrences"]}
    assert f"tls://{target}" in locations
    assert [e.message for e in cyclonedx_validator().iter_errors(bom)] == []


# --- the scan's reading of replies ---

def test_a_server_that_hangs_up_without_answering_refuses_the_offer():
    port = serve_once(b"")
    assert legacy_handshake("127.0.0.1", port, legacy_hello(None, 0x0303, [0x002F], [0x0017]), 2) is None


def test_a_reply_that_is_not_a_server_hello_is_an_error_not_a_refusal():
    port = serve_once(b"\x16\x03\x03\x00\x04\x0b\x00\x00\x00")  # a Certificate first
    with pytest.raises(ProbeError):
        legacy_handshake("127.0.0.1", port, legacy_hello(None, 0x0303, [0x002F], [0x0017]), 2)


def server_hello(suite: int, version: int = 0x0303) -> bytes:
    body = version.to_bytes(2, "big") + b"\x00" * 32 + b"\x00" + suite.to_bytes(2, "big") + b"\x00"
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body + b"\x0e\x00\x00\x00"  # and ServerHelloDone
    return b"\x16\x03\x03" + len(handshake).to_bytes(2, "big") + handshake


def test_a_suite_the_scan_did_not_offer_is_an_error_not_a_finding():
    """Reporting a suite we never offered would put a made-up algorithm in the inventory."""
    port = serve_once(server_hello(0x1301))
    with pytest.raises(ProbeError, match="not offered"):
        legacy_suites("127.0.0.1", port, 0x0303, 2)


def test_a_server_answering_at_a_lower_version_does_not_count_as_speaking_the_offered_one():
    port = serve_once(server_hello(0x002F, version=0x0302))
    assert legacy_suites("127.0.0.1", port, 0x0303, 2) == ([], {})


def test_an_rc4_suite_is_reported_as_rc4_not_as_its_suite_name():
    """The enumeration offers RC4 suites so that a server still accepting them is found; the knowledge base
    must recognise what it found."""
    assert ("RC4", Usage.ENCRYPTION) in [(a, u) for a, u, _ in suite_findings("TLS_RSA_WITH_RC4_128_SHA", "TLSv1.2")]


def test_a_server_with_an_rsa_and_an_ecdsa_certificate_has_both_inspected(chain_files, ecdsa_files):
    """Each certificate goes out only with its own suites. Reading one chain would drop the other key, which
    clients that offer only that suite type are authenticated with."""
    ciphers = "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256"
    with tls_server(chain_files, also=ecdsa_files, ciphers=ciphers, maximum=ssl.TLSVersion.TLSv1_2,
                    server_order=True) as port:
        found, _ = TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})
    leaves = sorted((o.algorithm_raw, o.key_bits) for o in found if o.location.endswith("(certificate key)"))
    assert leaves == [("ECDSA-P256", 256), ("RSA", 2048)]


def test_a_server_trickling_empty_records_cannot_hold_the_scan():
    """Empty records add no bytes, so only a deadline and a record cap end the read."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    stop = threading.Event()

    def trickle():
        conn, _ = listener.accept()
        with conn, contextlib.suppress(OSError):
            conn.recv(65536)
            while not stop.is_set():
                conn.sendall(b"\x16\x03\x03\x00\x00")
                time.sleep(0.01)

    thread = threading.Thread(target=trickle, daemon=True)
    thread.start()
    started = time.monotonic()
    try:
        with pytest.raises(ProbeError):
            legacy_handshake("127.0.0.1", listener.getsockname()[1],
                             legacy_hello(None, 0x0303, [0x002F], [0x0017]), timeout=5)
    finally:
        stop.set()
        thread.join()
        listener.close()
    assert time.monotonic() - started < 3  # the record cap ends it well inside the timeout


def test_the_deadline_covers_the_whole_exchange_not_each_read():
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    stop = threading.Event()

    def slow():
        conn, _ = listener.accept()
        with conn, contextlib.suppress(OSError):
            conn.recv(65536)
            for _ in range(4):  # under the record cap, each well inside the per-read timeout
                if stop.wait(0.2):
                    return
                conn.sendall(b"\x16\x03\x03\x00\x00")
            stop.wait(10)  # then stall: the last read gets only what is left of the timeout

    thread = threading.Thread(target=slow, daemon=True)
    thread.start()
    started = time.monotonic()
    try:
        with pytest.raises((ProbeError, OSError)):  # out of time, between reads or during one
            legacy_handshake("127.0.0.1", listener.getsockname()[1],
                             legacy_hello(None, 0x0303, [0x002F], [0x0017]), timeout=1)
    finally:
        stop.set()
        thread.join()
        listener.close()
    assert time.monotonic() - started < 1.5




# --- a server that speaks only TLS 1.0 (issue #11) ---
# Recent OpenSSL will not serve TLS 1.0, so this fake answers with constructed records: a ServerHello at TLS 1.0,
# the Certificate message (the same in TLS 1.0 to 1.2) and ServerHelloDone. It never completes a handshake.

_PROTOCOL_VERSION_ALERT = b"\x15\x03\x01\x00\x02\x02\x46"
_HANDSHAKE_FAILURE_ALERT = b"\x15\x03\x01\x00\x02\x02\x28"


def _client_hello(data: bytes) -> tuple[int, list[int], set[int]]:
    """(client_version, offered suites, extension types) of a ClientHello in one record."""
    body = data[9:]
    pos = 2 + 32
    pos += 1 + body[pos]
    n = int.from_bytes(body[pos:pos + 2], "big")
    suites = [int.from_bytes(body[i:i + 2], "big") for i in range(pos + 2, pos + 2 + n, 2)]
    pos += 2 + n
    pos += 1 + body[pos]
    end, pos, kinds = pos + 2 + int.from_bytes(body[pos:pos + 2], "big"), pos + 2, set()
    while pos < end:
        kinds.add(int.from_bytes(body[pos:pos + 2], "big"))
        pos += 4 + int.from_bytes(body[pos + 2:pos + 4], "big")
    return int.from_bytes(body[:2], "big"), suites, kinds


def _tls10_flight(suite: int, chain: list[bytes]) -> bytes:
    hello = b"\x03\x01" + b"\x00" * 32 + b"\x00" + suite.to_bytes(2, "big") + b"\x00"
    certs = b"".join(len(c).to_bytes(3, "big") + c for c in chain)
    certificate = len(certs).to_bytes(3, "big") + certs
    handshake = b"".join(bytes([kind]) + len(body).to_bytes(3, "big") + body
                         for kind, body in ((2, hello), (11, certificate), (14, b"")))
    return b"\x16\x03\x01" + len(handshake).to_bytes(2, "big") + handshake


@pytest.fixture(scope="module")
def chain_der(chain_files):
    return [x509.load_pem_x509_certificate(b"-----BEGIN" + pem).public_bytes(serialization.Encoding.DER)
            for pem in chain_files[0].read_bytes().split(b"-----BEGIN")[1:]]


@contextlib.contextmanager
def tls10_only_server(chain, to_modern_client=_PROTOCOL_VERSION_ALERT, suites=(0x002F, 0x000A)):
    """Answers every hand-built hello (no supported_versions extension) at TLS 1.0 with the first of ``suites``
    offered, as a TLS 1.0-only server negotiates down. A hello with supported_versions (Python's ssl, TLS 1.2
    minimum) gets ``to_modern_client``."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(16)
    listener.settimeout(0.2)
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except OSError:
                continue
            with conn, contextlib.suppress(OSError, IndexError):
                conn.settimeout(2)
                _, offered, extensions = _client_hello(conn.recv(65536))
                if 0x002B in extensions:
                    conn.sendall(to_modern_client)
                elif chosen := [s for s in suites if s in offered]:
                    conn.sendall(_tls10_flight(chosen[0], chain))
                else:
                    conn.sendall(_HANDSHAKE_FAILURE_ALERT)

    thread = threading.Thread(target=loop, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join()
        listener.close()


@pytest.mark.parametrize("to_modern_client", [_PROTOCOL_VERSION_ALERT, _tls10_flight(0x002F, [])],
                         ids=["protocol_version alert", "ServerHello at TLS 1.0"])
def test_a_tls10_only_server_is_enumerated_and_reported_as_legacy_tls_not_a_collector_error(chain_der,
                                                                                            to_modern_client):
    """A server that speaks nothing newer than TLS 1.0 is the worst case the scan exists for; a modern client's
    refused handshake must not hide it behind a collector error. Its suites and chain are read from the hand-built
    hellos and the legacy protocol itself is a finding."""
    with tls10_only_server(chain_der, to_modern_client) as port:
        found, limitations = TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})
    assert [(o.algorithm_raw, o.usage, o.protocol) for o in found if o.algorithm_raw == "Legacy TLS"] == [
        ("Legacy TLS", Usage.UNKNOWN, "TLSv1.0")]
    assert {(o.protocol, o.evidence) for o in found if o.usage is Usage.ENCRYPTION} == {
        ("TLSv1.0", "TLS_RSA_WITH_AES_128_CBC_SHA"), ("TLSv1.0", "TLS_RSA_WITH_3DES_EDE_CBC_SHA")}
    assert {o.protocol for o in found} == {"TLSv1.0"}
    # The chain comes from the TLS 1.0 Certificate message: the leaf and the intermediate.
    assert [o.key_bits for o in found if o.location.endswith("(certificate key)")] == [2048]
    assert [o.key_bits for o in found if "chain certificate 1" in o.location and o.key_bits] == [384]
    assert "a root it leaves out is not seen" in " ".join(limitations)


def test_a_tls10_only_server_is_scored_as_a_defect_through_the_pipeline(tmp_path, chain_der):
    """Legacy TLS is wrong today whatever happens with quantum computers: it must be rated as a defect, like
    a legacy protocol floor found anywhere else, and the run must record the target as covered."""
    with tls10_only_server(chain_der) as port:
        assets, coverage, _ = run(tmp_path, [system(targets=[{"collector": "tls_endpoint",
                                                              "target": f"127.0.0.1:{port}",
                                                              "options": {"timeout": 2}}])],
                                  scope_paths=[], scope={"hosts": ["127.0.0.1"]})
    assert [c.ok for c in coverage] == [True], [c.error for c in coverage]
    legacy = [a for (name, _), a in assets.items() if name == "Legacy TLS"]
    assert [(a["kind"], a["protocol"]) for a in legacy] == [("defect", "TLSv1.0")]


def test_a_tls10_only_server_without_enumeration_fails_saying_it_offers_only_legacy_tls(chain_der):
    with tls10_only_server(chain_der) as port, pytest.raises(ConnectionError, match="only legacy TLS"):
        TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2, "enumerate": False})


def test_a_handshake_failure_that_is_not_about_the_version_still_fails_as_before(chain_der):
    """Only a refused protocol version sends the collector to the legacy hellos. A server that refuses the
    handshake for another reason (here no shared suite) is reported as the failure it is, even though this one
    would answer a TLS 1.0 hello: guessing otherwise would inventory an endpoint the scan did not understand."""
    with tls10_only_server(chain_der, to_modern_client=_HANDSHAKE_FAILURE_ALERT) as port, \
            pytest.raises(ssl.SSLError, match="HANDSHAKE_FAILURE"):
        TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})


def test_a_version_refusal_from_a_server_that_answers_no_legacy_hello_either_keeps_the_original_error(chain_der):
    with tls10_only_server(chain_der, suites=()) as port, pytest.raises(ssl.SSLError, match="PROTOCOL_VERSION"):
        TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})
