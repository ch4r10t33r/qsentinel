"""Minimal TLS 1.3 probe: which key-exchange group does a server choose?

Sends one ClientHello listing groups but carrying no key shares. A TLS 1.3 server must then
answer with a HelloRetryRequest naming the group it wants (RFC 8446, section 4.1.4), or refuse.
No key material is sent or derived and the connection is closed after the first reply, so the
probe works for post-quantum groups whatever the local TLS library supports.

``probe`` with many groups shows the server's own preference. A server that honours a client's
key share may settle on another group it supports, so ``accepted_groups`` offers each group alone.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
from dataclasses import dataclass

# qsentinel: describes-crypto-begin TLS group code points and names the probe offers and reports
GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "X25519", 0x001E: "X448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096", 0x0103: "ffdhe6144", 0x0104: "ffdhe8192",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
}
POST_QUANTUM = [0x11EC, 0x11EB, 0x11ED, 0x0201, 0x0202, 0x0200]
CLASSICAL = [0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104]
X25519MLKEM768 = 0x11EC
# qsentinel: describes-crypto-end

_HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
_SUITES = [0x1301, 0x1302, 0x1303]
# Every scheme a TLS 1.3 server certificate can need: a server refuses a hello that offers none its
# certificate can sign with, whatever groups it allows. So, besides the common ones: ML-DSA (0x0904-0x0906),
# RSA-PSS keys (rsa_pss_pss, 0x0809-0x080B) and brainpool ECDSA (0x081A-0x081C).
_SIGNATURE_ALGORITHMS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601,
                         0x0904, 0x0905, 0x0906,
                         0x0809, 0x080A, 0x080B,
                         0x081A, 0x081B, 0x081C]
_EXT_SERVER_NAME, _EXT_GROUPS, _EXT_SIG_ALGS, _EXT_VERSIONS, _EXT_KEY_SHARE = 0x0000, 0x000A, 0x000D, 0x002B, 0x0033
_HANDSHAKE, _ALERT = 0x16, 0x15
_MAX_RECORD = 16_384 + 2048


class ProbeError(Exception):
    """The server's reply could not be read as TLS."""


@dataclass(frozen=True)
class ProbeResult:
    tls13: bool
    selected: int | None = None  # group code the server asked for
    suite: int | None = None  # cipher suite the server chose
    alert: int | None = None  # TLS alert description, when the server refused

    @property
    def group(self) -> str | None:
        if self.selected is None:
            return None
        return GROUPS.get(self.selected, f"group 0x{self.selected:04x}")


def _u16(n: int) -> bytes:
    return struct.pack("!H", n)


def _vec8(b: bytes) -> bytes:
    return bytes([len(b)]) + b


def _vec16(b: bytes) -> bytes:
    return _u16(len(b)) + b


def _extension(kind: int, data: bytes) -> bytes:
    return _u16(kind) + _vec16(data)


def client_hello(server_name: str | None, groups: list[int], suites: list[int] | None = None) -> bytes:
    """A TLS 1.3-only ClientHello offering ``groups`` (and ``suites``) with an empty key_share list."""
    extensions = b""
    if server_name:
        try:
            ipaddress.ip_address(server_name)  # SNI must not carry an address
        except ValueError:
            name = server_name.encode("idna")
            extensions += _extension(_EXT_SERVER_NAME, _vec16(b"\x00" + _vec16(name)))
    extensions += _extension(_EXT_VERSIONS, _vec8(b"\x03\x04"))
    extensions += _extension(_EXT_GROUPS, _vec16(b"".join(_u16(g) for g in groups)))
    extensions += _extension(_EXT_SIG_ALGS, _vec16(b"".join(_u16(s) for s in _SIGNATURE_ALGORITHMS)))
    extensions += _extension(_EXT_KEY_SHARE, _vec16(b""))
    body = (
        b"\x03\x03" + os.urandom(32) + _vec8(os.urandom(32))  # legacy version, random, session id
        + _vec16(b"".join(_u16(s) for s in suites or _SUITES)) + b"\x01\x00" + _vec16(extensions)
    )
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return bytes([_HANDSHAKE]) + b"\x03\x01" + _vec16(handshake)


def parse_reply(record_type: int, payload: bytes) -> ProbeResult:
    """Read the server's first record: a refusal, or a (retry) ServerHello naming a group."""
    if record_type == _ALERT:
        if len(payload) < 2:
            raise ProbeError("truncated alert")
        return ProbeResult(tls13=False, alert=payload[1])
    if record_type != _HANDSHAKE or len(payload) < 4 or payload[0] != 0x02:
        raise ProbeError("first reply is not a ServerHello")
    hello = payload[4:]
    try:
        random = hello[2:34]
        offset = 34
        offset += 1 + hello[offset]  # session id
        (suite,) = struct.unpack_from("!H", hello, offset)
        offset += 2 + 1  # cipher suite, compression
        (ext_len,) = struct.unpack_from("!H", hello, offset)
        offset += 2
        end = offset + ext_len
        version = selected = None
        while offset + 4 <= end:
            kind, length = struct.unpack_from("!HH", hello, offset)
            data = hello[offset + 4: offset + 4 + length]
            offset += 4 + length
            if kind == _EXT_VERSIONS and len(data) >= 2:
                (version,) = struct.unpack_from("!H", data)
            elif kind == _EXT_KEY_SHARE and len(data) >= 2:
                (selected,) = struct.unpack_from("!H", data)  # HRR: the group; ServerHello: its share
    except (IndexError, struct.error) as exc:
        raise ProbeError("malformed ServerHello") from exc
    if version != 0x0304:
        return ProbeResult(tls13=False)
    if random != _HRR_RANDOM and selected is None:
        raise ProbeError("TLS 1.3 ServerHello without a key share")
    return ProbeResult(tls13=True, selected=selected, suite=suite)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ProbeError("connection closed by the server")
        data += chunk
    return data


def probe(host: str, port: int, groups: list[int], timeout: float = 5.0, suites: list[int] | None = None) -> ProbeResult:
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(client_hello(host, groups, suites))
        header = _recv_exact(sock, 5)
        record_type, _version, length = struct.unpack("!BHH", header)
        if length > _MAX_RECORD:
            raise ProbeError("oversized TLS record")
        return parse_reply(record_type, _recv_exact(sock, length))


def accepted_groups(host: str, port: int, groups: list[int], timeout: float = 5.0) -> list[int]:
    """Every group in ``groups`` the server accepts, offering each alone: one handshake per group.

    A server supporting the only group offered must ask for it; otherwise it refuses."""
    return [g for g in groups if probe(host, port, [g], timeout).selected == g]
