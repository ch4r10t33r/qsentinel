"""Full TLS enumeration: every protocol version, cipher suite and group a server accepts, and its chain.

Like ``tls_probe``, it sends hand-built ClientHellos and reads only the server's plaintext replies, so it
covers suites and versions the local TLS library has disabled (RC4, 3DES, TLS 1.0) and needs no key material.

* TLS 1.0 to 1.2 suites: offer every known suite at one version, note the one the server picks, offer the
  rest again, until the server refuses. The server's preference order does not matter: each accepted suite is
  removed in turn, so all are found.
* TLS 1.3 suites: the same, read from the HelloRetryRequest a hello without key shares draws.
* TLS 1.2 groups: ECDHE suites with one group at a time; a ServerHello means the group is accepted.
* The certificate chain: the Certificate message of a TLS 1.2 handshake, sent in the clear (TLS 1.3 encrypts
  it; the collector reads a TLS 1.3-only server's chain from its own handshake where Python allows).
"""

from __future__ import annotations

import ipaddress
import os
import socket
import struct
import time
from dataclasses import dataclass, field

from .tls_probe import _SIGNATURE_ALGORITHMS, ProbeError, _recv_exact, probe

# qsentinel: describes-crypto-begin IANA cipher suite and group code points the scan offers and reports by name
SUITES = {
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xC0AC: "TLS_ECDHE_ECDSA_WITH_AES_128_CCM", 0xC0AD: "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
    0xC023: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xC024: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
    0xC027: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xC028: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
    0xC009: "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xC00A: "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", 0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", 0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0x009E: "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 0x009F: "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCAA: "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0x0067: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", 0x006B: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
    0x0033: "TLS_DHE_RSA_WITH_AES_128_CBC_SHA", 0x0039: "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
    0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC09C: "TLS_RSA_WITH_AES_128_CCM", 0xC09D: "TLS_RSA_WITH_AES_256_CCM",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003D: "TLS_RSA_WITH_AES_256_CBC_SHA256",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA", 0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0x0004: "TLS_RSA_WITH_RC4_128_MD5",
}
TLS13_SUITES = {0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
                0x1303: "TLS_CHACHA20_POLY1305_SHA256", 0x1304: "TLS_AES_128_CCM_SHA256",
                0x1305: "TLS_AES_128_CCM_8_SHA256"}
EC_GROUPS = [0x001D, 0x0017, 0x0018, 0x0019, 0x001E]  # X25519, secp256r1, secp384r1, secp521r1, X448
ALL_GROUPS = EC_GROUPS + [0x0100, 0x0101, 0x0102, 0x0103, 0x0104]  # and the ffdhe groups
# qsentinel: describes-crypto-end
VERSIONS = {0x0301: "TLSv1.0", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2"}
_HANDSHAKE, _ALERT = 0x16, 0x15
_SERVER_HELLO, _CERTIFICATE, _SERVER_HELLO_DONE = 2, 11, 14
_MAX_FLIGHT = 256 * 1024  # bound what is read before the Certificate message
_MAX_RECORD = 16_384 + 2048
_MAX_RECORDS = 64  # empty records add no bytes: bound their number too


@dataclass
class ScanResult:
    suites: dict[str, list[str]] = field(default_factory=dict)  # protocol version -> accepted suite names
    tls12_groups: list[int] = field(default_factory=list)
    # One chain (DER, leaf first, as sent over TLS 1.2) per authentication type among the accepted suites: a
    # server with an RSA and an ECDSA certificate sends each only with its own suites.
    chains: dict[str, list[bytes]] = field(default_factory=dict)


def authentication(suite: str) -> str:
    """The certificate type a TLS 1.2 suite needs: TLS_ECDHE_ECDSA_... -> ECDSA, TLS_DHE_DSS_... -> DSS, else RSA."""
    return "ECDSA" if "_ECDSA_" in suite else "DSS" if "_DSS_" in suite else "RSA"


def _u16(n: int) -> bytes:
    return struct.pack("!H", n)


def _ext(kind: int, data: bytes) -> bytes:
    return _u16(kind) + _u16(len(data)) + data


def legacy_hello(server_name: str | None, version: int, suites: list[int], groups: list[int]) -> bytes:
    """A ClientHello for TLS 1.0 to 1.2: no supported_versions extension, so a TLS 1.3 server answers at ``version``
    or below."""
    extensions = b""
    if server_name:
        try:
            ipaddress.ip_address(server_name)  # SNI must not carry an address
        except ValueError:
            name = server_name.encode("idna")
            extensions += _ext(0x0000, _u16(len(name) + 3) + b"\x00" + _u16(len(name)) + name)
    extensions += _ext(0x000A, _u16(2 * len(groups)) + b"".join(_u16(g) for g in groups))
    extensions += _ext(0x000B, b"\x01\x00")  # EC point formats: uncompressed
    extensions += _ext(0x000D, _u16(2 * len(_SIGNATURE_ALGORITHMS)) + b"".join(_u16(s) for s in _SIGNATURE_ALGORITHMS))
    body = (_u16(version) + os.urandom(32) + b"\x00"  # random, empty session id
            + _u16(2 * len(suites)) + b"".join(_u16(s) for s in suites) + b"\x01\x00"
            + _u16(len(extensions)) + extensions)
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return bytes([_HANDSHAKE]) + b"\x03\x01" + _u16(len(handshake)) + handshake


@dataclass(frozen=True)
class LegacyReply:
    version: int
    suite: int
    chain: list[bytes]


def _certificates(body: bytes) -> list[bytes]:
    try:
        total = int.from_bytes(body[:3], "big")
        data, out = body[3: 3 + total], []
        while data:
            n = int.from_bytes(data[:3], "big")
            if n == 0 or len(data) < 3 + n:
                raise ProbeError("malformed Certificate message")
            out.append(data[3: 3 + n])
            data = data[3 + n:]
    except IndexError as exc:
        raise ProbeError("malformed Certificate message") from exc
    return out


def legacy_handshake(host: str, port: int, hello: bytes, timeout: float) -> LegacyReply | None:
    """Send ``hello`` and read the server's flight up to its Certificate (or ServerHelloDone). None when the
    server refuses: an alert, or the connection closed before any ServerHello. ``timeout`` bounds the whole
    exchange, not only each read, so a server trickling records cannot hold the collector."""
    deadline = time.monotonic() + timeout
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(hello)
        buffer, read, records, reply = b"", 0, 0, None
        while read < _MAX_FLIGHT:
            records += 1
            if records > _MAX_RECORDS:
                raise ProbeError("too many records before the server's Certificate")
            if (left := deadline - time.monotonic()) <= 0:
                raise ProbeError("server took too long to send its Certificate")
            sock.settimeout(left)
            try:
                header = _recv_exact(sock, 5)
            except ProbeError:
                if reply is None:
                    return None  # closed without answering: a refusal
                raise
            record_type, _, length = struct.unpack("!BHH", header)
            if length > _MAX_RECORD:
                raise ProbeError("oversized TLS record")
            payload = _recv_exact(sock, length)
            read += length
            if record_type == _ALERT and reply is None:
                return None
            if record_type != _HANDSHAKE:
                raise ProbeError("unexpected record before the server's Certificate")
            buffer += payload
            while len(buffer) >= 4 and len(buffer) >= 4 + (size := int.from_bytes(buffer[1:4], "big")):
                kind, body, buffer = buffer[0], buffer[4: 4 + size], buffer[4 + size:]
                if kind == _SERVER_HELLO:
                    if len(body) < 38 or len(body) < 38 + body[34]:
                        raise ProbeError("malformed ServerHello")
                    (version,) = struct.unpack_from("!H", body)
                    (suite,) = struct.unpack_from("!H", body, 35 + body[34])
                    reply = LegacyReply(version, suite, [])
                elif reply is None:
                    raise ProbeError("first reply is not a ServerHello")
                elif kind == _CERTIFICATE:
                    return LegacyReply(reply.version, reply.suite, _certificates(body))
                elif kind == _SERVER_HELLO_DONE:
                    return reply  # an anonymous suite: no certificate
        raise ProbeError("server flight too long")


def legacy_suites(host: str, port: int, version: int, timeout: float) -> tuple[list[int], dict[str, list[bytes]]]:
    """Every suite in ``SUITES`` the server accepts at ``version``, in the order it chose them, and the chain it
    sent with the first suite of each authentication type."""
    remaining, accepted, chains = list(SUITES), [], dict[str, list[bytes]]()
    while remaining:
        reply = legacy_handshake(host, port, legacy_hello(host, version, remaining, ALL_GROUPS), timeout)
        if reply is None or reply.version != version:
            break  # refused, or the server does not speak this version
        if reply.suite not in remaining:
            raise ProbeError(f"server chose suite 0x{reply.suite:04x}, which was not offered")
        accepted.append(reply.suite)
        remaining.remove(reply.suite)
        if reply.chain:
            chains.setdefault(authentication(SUITES[reply.suite]), reply.chain)
    return accepted, chains


def tls12_groups(host: str, port: int, ecdhe_suites: list[int], timeout: float) -> list[int]:
    """The elliptic-curve groups the server accepts for TLS 1.2 ECDHE, offering each alone with only ECDHE suites:
    a server without the group must refuse rather than fall back to another key exchange."""
    out = []
    for group in EC_GROUPS:
        reply = legacy_handshake(host, port, legacy_hello(host, 0x0303, ecdhe_suites, [group]), timeout)
        if reply is not None and reply.version == 0x0303:
            out.append(group)
    return out


def tls13_suites(host: str, port: int, timeout: float) -> list[int]:
    """Every TLS 1.3 suite the server accepts, read from the suite of its HelloRetryRequest."""
    remaining, accepted = list(TLS13_SUITES), []
    while remaining:
        result = probe(host, port, ALL_GROUPS, timeout, suites=remaining)
        if not result.tls13 or result.suite not in remaining:
            break
        accepted.append(result.suite)
        remaining.remove(result.suite)
    return accepted


def scan(host: str, port: int, timeout: float, tls13: bool) -> ScanResult:
    out = ScanResult()
    if tls13:
        out.suites["TLSv1.3"] = [TLS13_SUITES[s] for s in tls13_suites(host, port, timeout)]
    for version, label in reversed(VERSIONS.items()):  # the chains from the newest version that answers
        accepted, chains = legacy_suites(host, port, version, timeout)
        if accepted:
            out.suites[label] = [SUITES[s] for s in accepted]
            out.chains = chains | out.chains
            if version == 0x0303 and (ecdhe := [s for s in accepted if "_ECDHE_" in SUITES[s]]):
                out.tls12_groups = tls12_groups(host, port, ecdhe, timeout)
    return out
