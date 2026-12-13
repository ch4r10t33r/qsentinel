"""Active probes against stand-in servers: what is offered and chosen, never key material."""

import socket
import struct
import threading

import pytest

from qsentinel.collectors.ssh_endpoint import SSHEndpointCollector, parse_kexinit
from qsentinel.collectors.tls_probe import (
    CLASSICAL,
    POST_QUANTUM,
    X25519MLKEM768,
    ProbeError,
    client_hello,
    parse_reply,
    probe,
)

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def serve_once(reply: bytes, read_first: bool = True) -> int:
    """A one-connection TCP server that answers with ``reply``. Returns its port."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)

    def handle():
        conn, _ = listener.accept()
        with conn:
            if read_first:
                conn.recv(65536)
            conn.sendall(reply)
        listener.close()

    threading.Thread(target=handle, daemon=True).start()
    return listener.getsockname()[1]


def hello_retry(group: int, version: int = 0x0304) -> bytes:
    extensions = struct.pack("!HHH", 0x002B, 2, version) + struct.pack("!HHH", 0x0033, 2, group)
    body = b"\x03\x03" + HRR_RANDOM + b"\x00" + b"\x13\x01" + b"\x00" + struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x02" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


# --- TLS ---

def offered_groups(hello: bytes) -> tuple[list[int], bytes]:
    """(supported_groups, key_share data) from a ClientHello record."""
    body = hello[9:]
    offset = 2 + 32
    offset += 1 + body[offset]
    (n,) = struct.unpack_from("!H", body, offset)
    offset += 2 + n + 2
    (ext_len,) = struct.unpack_from("!H", body, offset)
    offset += 2
    groups, share = [], b""
    end = offset + ext_len
    while offset < end:
        kind, length = struct.unpack_from("!HH", body, offset)
        data = body[offset + 4: offset + 4 + length]
        if kind == 0x000A:
            groups = [struct.unpack_from("!H", data, 2 + 2 * i)[0] for i in range(len(data) // 2 - 1)]
        if kind == 0x0033:
            share = data
        offset += 4 + length
    return groups, share


def test_client_hello_offers_groups_but_sends_no_key_material():
    groups, share = offered_groups(client_hello("example.com", POST_QUANTUM + CLASSICAL))
    assert groups == POST_QUANTUM + CLASSICAL
    assert share == b"\x00\x00"  # an empty key_share list: nothing to attack, nothing to log


def test_hello_retry_reveals_the_group_the_server_wants():
    result = parse_reply(0x16, hello_retry(X25519MLKEM768)[5:])
    assert result.tls13 and result.group == "X25519MLKEM768"


def test_refusal_and_older_versions_are_reported_not_guessed():
    assert parse_reply(0x15, b"\x02\x28") .alert == 40
    assert not parse_reply(0x16, hello_retry(0x001D, version=0x0303)[5:]).tls13
    with pytest.raises(ProbeError):
        parse_reply(0x16, b"\x0b\x00\x00\x00")


def test_probe_round_trip_against_a_stand_in_server():
    port = serve_once(hello_retry(0x001D))
    assert probe("127.0.0.1", port, CLASSICAL).group == "X25519"


# --- SSH ---

def name_list(names: list[str]) -> bytes:
    raw = ",".join(names).encode()
    return struct.pack("!I", len(raw)) + raw


def kexinit_packet(kex, host_keys, ciphers) -> bytes:
    payload = b"\x14" + b"\x00" * 16 + name_list(kex) + name_list(host_keys) + name_list(ciphers) * 2
    payload += name_list(["hmac-sha2-256"]) * 2 + name_list(["none"]) * 2 + name_list([]) * 2 + b"\x00" + b"\x00" * 4
    padding = 8 - (len(payload) + 5) % 8 + 4
    return struct.pack("!IB", len(payload) + padding + 1, padding) + payload + b"\x00" * padding


def test_ssh_server_offer_is_classified_without_authenticating():
    packet = kexinit_packet(
        ["mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group1-sha1", "ext-info-s"],
        ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512"],
        ["chacha20-poly1305@openssh.com", "aes128-ctr"],
    )
    port = serve_once(b"SSH-2.0-OpenSSH_9.9 test\r\n" + packet)
    found, limitations = SSHEndpointCollector().collect(f"127.0.0.1:{port}", {})
    seen = {(o.algorithm_raw, o.key_bits, o.usage.value) for o in found}
    assert ("X25519MLKEM768", None, "key_exchange") in seen
    assert ("DH", 1024, "key_exchange") in seen
    assert ("ECDSA-P256", 256, "signature") in seen  # nistp256 names the curve
    assert not any("ext-info" in o.algorithm_raw for o in found)
    assert all("OpenSSH_9.9" in o.evidence for o in found)
    assert {o.fix_route.value for o in found if o.usage.value == "signature"} == {"key_replacement"}


def test_malformed_ssh_reply_is_an_error_not_an_empty_result():
    with pytest.raises(Exception, match="KEXINIT"):
        parse_kexinit(b"\x15" + b"\x00" * 40)
