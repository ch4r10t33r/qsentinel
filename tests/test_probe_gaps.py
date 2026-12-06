"""Probes that look past the server's first answer: every TLS group it accepts, and SSH host-key sizes."""

import base64
import contextlib
import shutil
import socket
import struct
import subprocess
import threading
import time

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from test_probes import hello_retry, kexinit_packet, offered_groups

from qsentinel.collectors.ssh_endpoint import SSHEndpointCollector
from qsentinel.collectors.tls_probe import CLASSICAL, GROUPS, POST_QUANTUM, accepted_groups, probe

X25519, SECP384R1, X25519MLKEM768 = 0x001D, 0x0018, 0x11EC


def serve(handle, connections: int) -> int:
    """A TCP server handing each of ``connections`` connections to ``handle``. Returns its port."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(connections)

    def loop():
        with listener:
            for _ in range(connections):
                conn, _ = listener.accept()
                with conn, contextlib.suppress(OSError):
                    handle(conn)
                    # Then read what the client sent until it closes: closing with it unread is a reset, and
                    # on Windows a reset discards what the client has not read yet.
                    conn.shutdown(socket.SHUT_WR)
                    conn.settimeout(2)
                    while conn.recv(4096):
                        pass

    threading.Thread(target=loop, daemon=True).start()
    return listener.getsockname()[1]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for(port: int) -> None:
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    pytest.skip("local server did not start")


# --- TLS ---

def honours_client_order(supported: set[int]):
    """A TLS 1.3 stand-in that, like OpenSSL, asks for the client's first group it supports."""
    def handle(conn):
        groups, _ = offered_groups(conn.recv(65536))
        chosen = next((g for g in groups if g in supported), None)
        conn.sendall(hello_retry(chosen) if chosen else b"\x15\x03\x03\x00\x02\x02\x28")
    return handle


def test_every_accepted_group_is_found_not_only_the_one_the_probe_order_reveals():
    """A server answering in client order shows one group to a many-group probe, yet a client whose key
    share is for another supported group negotiates that group. Migration planning needs all of them:
    a classical group still accepted is what clients without post-quantum support will use."""
    groups = POST_QUANTUM + CLASSICAL
    port = serve(honours_client_order({X25519, SECP384R1}), connections=1 + len(groups))
    assert probe("127.0.0.1", port, groups).selected == X25519  # all one probe can see
    assert accepted_groups("127.0.0.1", port, groups) == [X25519, SECP384R1]


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs the openssl command")
def test_accepted_groups_against_a_real_tls_server(tmp_path):
    """The stand-in encodes our reading of RFC 8446; a real server checks that one-group-at-a-time
    offers are answered as assumed, including post-quantum hybrids the local Python ssl lacks."""
    key, cert, port = tmp_path / "k.pem", tmp_path / "c.pem", free_port()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", key, "-out", cert, "-subj", "/CN=localhost", "-days", "1"],
                   check=True, capture_output=True)
    server = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", cert, "-key", key,
                               "-tls1_3", "-groups", "secp384r1:X25519MLKEM768", "-quiet"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for(port)
        found = accepted_groups("127.0.0.1", port, POST_QUANTUM + CLASSICAL)
    finally:
        server.kill()
    if X25519MLKEM768 not in found:
        pytest.skip("this openssl lacks X25519MLKEM768")
    assert [GROUPS[g] for g in found] == ["X25519MLKEM768", "secp384r1"]


@pytest.mark.skipif(not shutil.which("openssl"), reason="needs the openssl command")
def test_the_tls_collector_reports_every_accepted_group(tmp_path):
    """The report, not just the probe, must list each classical group a server still accepts: each one
    is a path by which a client's traffic can be harvested now and decrypted later."""
    from qsentinel.collectors.tls_endpoint import TLSEndpointCollector
    from qsentinel.models import Usage
    key, cert, port = tmp_path / "k.pem", tmp_path / "c.pem", free_port()
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                    "-keyout", key, "-out", cert, "-subj", "/CN=localhost", "-days", "1"],
                   check=True, capture_output=True)
    server = subprocess.Popen(["openssl", "s_server", "-accept", f"127.0.0.1:{port}", "-cert", cert, "-key", key,
                               "-tls1_3", "-groups", "X25519MLKEM768:secp384r1:secp256r1", "-quiet"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for(port)
        found, _ = TLSEndpointCollector().collect(f"127.0.0.1:{port}", {"timeout": 2})
    finally:
        server.kill()
    groups = {o.algorithm_raw: o.location for o in found if o.usage is Usage.KEY_EXCHANGE}
    if "X25519MLKEM768" not in groups:
        pytest.skip("this openssl lacks X25519MLKEM768")
    assert {"secp384r1", "secp256r1"} <= set(groups)
    assert "first choice" in groups["X25519MLKEM768"]


# --- SSH ---

def ssh_string(b: bytes) -> bytes:
    return struct.pack("!I", len(b)) + b


def packets(data: bytes) -> list[int]:
    """Message numbers of the unencrypted packets in ``data``."""
    out = []
    while len(data) >= 6:
        (length,) = struct.unpack_from("!I", data)
        out.append(data[5])
        data = data[4 + length:]
    return out


def rsa_host(bits: int, received: list[int]):
    """An SSH stand-in with one RSA host key: answers the key-exchange init with that key, records
    the client's messages and hangs up, as a server does when the client abandons the exchange."""
    public = rsa.generate_private_key(65537, bits).public_key().public_bytes(Encoding.OpenSSH, PublicFormat.OpenSSH)
    blob = base64.b64decode(public.split()[1])
    offer = kexinit_packet(["curve25519-sha256"], ["rsa-sha2-512", "rsa-sha2-256"], ["aes128-ctr"])

    def handle(conn):
        conn.sendall(b"SSH-2.0-OpenSSH_9.9 test\r\n" + offer)
        data = b""
        while 30 not in (seen := packets(data.split(b"\r\n", 1)[-1])):
            if not (chunk := conn.recv(65536)):
                return
            data += chunk
        received.extend(seen)
        reply = b"\x1f" + ssh_string(blob) + ssh_string(b"\x00" * 32) + ssh_string(b"sig")
        padding = 8 - (len(reply) + 5) % 8 + 8
        conn.sendall(struct.pack("!IB", len(reply) + padding + 1, padding) + reply + b"\x00" * padding)
    return handle


def test_rsa_host_key_size_is_read_without_authenticating():
    """RSA host keys below 3072 bits are a classical weakness a host-key name cannot reveal; the key
    is in the server's key-exchange reply, so its size is known without credentials. The client
    sends only KEXINIT and its ephemeral key, never a service or authentication request."""
    received: list[int] = []
    port = serve(rsa_host(2048, received), connections=2)
    found, limitations = SSHEndpointCollector().collect(f"127.0.0.1:{port}", {})
    host_keys = {(o.algorithm_raw, o.key_bits) for o in found if o.usage.value == "signature"}
    assert host_keys == {("RSA", 2048)}
    assert set(received) == {20, 30}  # KEXINIT, KEX_ECDH_INIT: no SERVICE_REQUEST (5), no USERAUTH (50)
    assert not any("could not be read" in note for note in limitations)


def test_unreadable_host_key_is_reported_not_silently_sized():
    """If the extra connection fails, the host key is still listed by name and the gap is stated, so
    an unknown RSA size is not mistaken for an inspected one."""
    offer = kexinit_packet(["curve25519-sha256"], ["rsa-sha2-512"], ["aes128-ctr"])
    port = serve(lambda conn: conn.sendall(b"SSH-2.0-OpenSSH_9.9 test\r\n" + offer), connections=2)
    found, limitations = SSHEndpointCollector().collect(f"127.0.0.1:{port}", {})
    assert {(o.algorithm_raw, o.key_bits) for o in found if o.usage.value == "signature"} == {("RSA", None)}
    assert any("ssh-rsa host key could not be read" in note for note in limitations)


@pytest.mark.skipif(not (shutil.which("sshd") or shutil.which("/usr/sbin/sshd")) or not shutil.which("ssh-keygen"),
                    reason="needs OpenSSH sshd and ssh-keygen")
def test_host_key_sizes_against_a_real_sshd(tmp_path):
    """A real OpenSSH server checks the abbreviated key exchange is accepted as far as its reply."""
    sshd = shutil.which("sshd") or "/usr/sbin/sshd"
    for kind, extra in (("rsa", ["-b", "3072"]), ("ed25519", [])):
        subprocess.run(["ssh-keygen", "-q", "-t", kind, *extra, "-N", "", "-f", tmp_path / kind], check=True)
    config = tmp_path / "sshd_config"
    config.write_text(f"HostKey {tmp_path / 'rsa'}\nHostKey {tmp_path / 'ed25519'}\nPidFile none\nUsePAM no\n")
    port = free_port()
    server = subprocess.Popen([sshd, "-D", "-e", "-f", config, "-p", str(port), "-o", "ListenAddress=127.0.0.1"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for(port)
        found, _ = SSHEndpointCollector().collect(f"127.0.0.1:{port}", {})
    finally:
        server.kill()
    host_keys = {(o.algorithm_raw, o.key_bits) for o in found if o.usage.value == "signature"}
    assert ("RSA", 3072) in host_keys and ("Ed25519", None) in host_keys
    assert all("key-exchange reply" in o.evidence for o in found if o.usage.value == "signature")
