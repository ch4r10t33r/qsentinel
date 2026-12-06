"""Active discovery: the algorithms an SSH server offers, and its host keys.

The probe exchanges version strings, reads the server's SSH_MSG_KEXINIT and disconnects. Host keys
(and so RSA key sizes) travel in the server's key-exchange reply, before any authentication: for
each host-key type offered, one more connection sends a throwaway elliptic-curve public key, reads
the key from the reply and disconnects before any session key is derived. It never authenticates.
"""

from __future__ import annotations

import base64
import os
import socket
import struct

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_ssh_public_key

from ..models import Confidence, FixRoute, LocationKind, Observation, Usage
from . import Collector, register
from .common import public_key_algorithm, ssh_cipher, ssh_host_key, ssh_kex

_BANNER = b"SSH-2.0-qsentinel_probe\r\n"
_KEXINIT, _KEX_ECDH_INIT, _KEX_ECDH_REPLY = 20, 30, 31
_SKIPPABLE = {2, 4}  # SSH_MSG_IGNORE, SSH_MSG_DEBUG
_ECDH: dict[str, type[ec.EllipticCurve] | None] = {
    "curve25519-sha256": None, "curve25519-sha256@libssh.org": None,
    "ecdh-sha2-nistp256": ec.SECP256R1, "ecdh-sha2-nistp384": ec.SECP384R1, "ecdh-sha2-nistp521": ec.SECP521R1,
}
_MAX_HOST_KEYS = 6  # bound the extra connections
_MAX_PREAMBLE = 8192  # RFC 4253 allows lines before the version string; bound them
_MAX_PACKET = 35_000
_LISTS = ["kex", "host_key", "cipher_c2s", "cipher_s2c", "mac_c2s", "mac_s2c",
          "compression_c2s", "compression_s2c", "language_c2s", "language_s2c"]


class SSHProbeError(Exception):
    pass


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    if not payload or payload[0] != _KEXINIT:
        raise SSHProbeError("first packet is not SSH_MSG_KEXINIT")
    offset, lists = 17, {}  # message type and 16-byte cookie
    try:
        for name in _LISTS:
            (length,) = struct.unpack_from("!I", payload, offset)
            raw = payload[offset + 4: offset + 4 + length]
            if len(raw) != length:
                raise SSHProbeError("truncated name-list")
            lists[name] = [n for n in raw.decode("ascii").split(",") if n]
            offset += 4 + length
    except (struct.error, UnicodeDecodeError) as exc:
        raise SSHProbeError("malformed SSH_MSG_KEXINIT") from exc
    return lists


class _Reader:
    def __init__(self, sock: socket.socket):
        self.sock, self.buffer = sock, b""

    def _fill(self) -> None:
        chunk = self.sock.recv(4096)
        if not chunk:
            raise SSHProbeError("connection closed by the server")
        self.buffer += chunk

    def line(self) -> bytes:
        while b"\n" not in self.buffer:
            if len(self.buffer) > _MAX_PREAMBLE:
                raise SSHProbeError("no SSH version string")
            self._fill()
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.rstrip(b"\r")

    def exact(self, n: int) -> bytes:
        while len(self.buffer) < n:
            self._fill()
        data, self.buffer = self.buffer[:n], self.buffer[n:]
        return data


def _packet(reader: _Reader) -> bytes:
    """One unencrypted binary packet's payload."""
    (length,) = struct.unpack("!I", reader.exact(4))
    if not 5 <= length <= _MAX_PACKET:
        raise SSHProbeError("implausible packet length")
    packet = reader.exact(length)
    return packet[1: length - packet[0]]  # strip padding-length byte and padding


def _send(sock: socket.socket, payload: bytes) -> None:
    padding = 8 - (len(payload) + 5) % 8
    padding += 8 if padding < 4 else 0
    sock.sendall(struct.pack("!IB", len(payload) + padding + 1, padding) + payload + os.urandom(padding))


def _string(b: bytes) -> bytes:
    return struct.pack("!I", len(b)) + b


def _open(sock: socket.socket) -> tuple[_Reader, str, dict[str, list[str]]]:
    """Exchange version strings and read the server's KEXINIT: (reader, software, offered name-lists)."""
    sock.sendall(_BANNER)
    reader, seen = _Reader(sock), 0
    while not (banner := reader.line()).startswith(b"SSH-"):
        seen += len(banner)
        if seen > _MAX_PREAMBLE:
            raise SSHProbeError("no SSH version string")
    if not banner.startswith(b"SSH-2.0-") and not banner.startswith(b"SSH-1.99-"):
        raise SSHProbeError(f"unsupported SSH version {banner[:20]!r}")
    software = banner.decode("ascii", "replace").split("-", 2)[-1][:60]
    return reader, software, parse_kexinit(_packet(reader))


def read_server(host: str, port: int, timeout: float = 5.0) -> tuple[str, dict[str, list[str]]]:
    """(server software, offered name-lists)."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        _, software, offered = _open(sock)
        return software, offered


def fetch_host_key(host: str, port: int, algorithm: str, timeout: float = 5.0) -> bytes:
    """The host-key blob the server sends for ``algorithm`` in its key-exchange reply."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        reader, _, offered = _open(sock)
        kex = next((k for k in offered["kex"] if k in _ECDH), None)
        if kex is None:
            raise SSHProbeError("server offers no elliptic-curve key exchange to read the host key with")
        # Mirror the server's lists so negotiation succeeds; only kex and host key are pinned.
        ours = offered | {"kex": [kex], "host_key": [algorithm], "language_c2s": [], "language_s2c": []}
        _send(sock, bytes([_KEXINIT]) + os.urandom(16)
              + b"".join(_string(",".join(ours[n]).encode()) for n in _LISTS) + b"\x00" * 5)
        curve = _ECDH[kex]
        if curve is None:
            point = x25519.X25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        else:
            point = ec.generate_private_key(curve()).public_key().public_bytes(
                Encoding.X962, PublicFormat.UncompressedPoint)
        _send(sock, bytes([_KEX_ECDH_INIT]) + _string(point))
        for _ in range(8):
            payload = _packet(reader)
            if payload[:1] == bytes([_KEX_ECDH_REPLY]):
                try:
                    (length,) = struct.unpack_from("!I", payload, 1)
                except struct.error as exc:
                    raise SSHProbeError("malformed key-exchange reply") from exc
                if len(blob := payload[5: 5 + length]) != length:
                    raise SSHProbeError("truncated host key")
                return blob
            if not payload or payload[0] not in _SKIPPABLE:
                raise SSHProbeError(f"unexpected message {payload[:1].hex()} instead of the key-exchange reply")
        raise SSHProbeError("no key-exchange reply")


def host_key_bits(blob: bytes) -> int | None:
    """Key size of an SSH public-key blob, when the library can parse it."""
    try:
        (length,) = struct.unpack_from("!I", blob)
        key = load_ssh_public_key(blob[4: 4 + length] + b" " + base64.b64encode(blob))
    except (struct.error, ValueError, UnsupportedAlgorithm):
        return None
    return public_key_algorithm(key)[1]


def _family(name: str) -> str:
    """Host-key algorithms that share one key: ssh-rsa, rsa-sha2-256 and rsa-sha2-512 all use the RSA key."""
    return "ssh-rsa" if name in ("ssh-rsa", "rsa-sha2-256", "rsa-sha2-512") else name


@register
class SSHEndpointCollector(Collector):
    name = "ssh_endpoint"
    kind = "host"
    fix_route = FixRoute.CONFIGURATION
    location_kind = LocationKind.NETWORK

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        host, _, port = target.partition(":")
        software, offered = read_server(host, int(port or 22), options.get("timeout", 5))

        families = dict.fromkeys(_family(n) for n in offered["host_key"]
                                 if ssh_host_key(n) is not None and "-cert-" not in n)
        bits: dict[str, int | None] = {}
        notes = []
        for family in list(families)[:_MAX_HOST_KEYS]:
            name = next(n for n in offered["host_key"] if _family(n) == family)
            try:
                bits[family] = host_key_bits(fetch_host_key(host, int(port or 22), name, options.get("timeout", 5)))
            except (OSError, SSHProbeError) as exc:
                notes.append(f"The {family} host key could not be read ({exc}); its size is taken from the name only.")
        if len(families) > _MAX_HOST_KEYS:
            notes.append(f"Only the first {_MAX_HOST_KEYS} host-key types were read.")

        out = []

        def add(names: list[str], mapper, usage: Usage, what: str, route: FixRoute) -> None:
            for name in names:
                if (mapped := mapper(name)) is None:
                    continue
                algorithm, key_bits = mapped
                out.append(Observation(
                    collector=self.name, target=target, location=f"{target} ({what})", algorithm_raw=algorithm,
                    usage=usage, key_bits=key_bits, protocol="SSH-2", confidence=Confidence.HIGH,
                    evidence=f"offered {name} by {software}"
                    + ("; key read from the key-exchange reply" if _family(name) in bits else ""),
                    fix_route=route,
                ))

        def host_key(name: str) -> tuple[str, int | None] | None:
            if (mapped := ssh_host_key(name)) is None:
                return None
            return mapped[0], bits.get(_family(name)) or mapped[1]

        add(offered["kex"], ssh_kex, Usage.KEY_EXCHANGE, "key exchange offered", FixRoute.CONFIGURATION)
        add(offered["host_key"], host_key, Usage.SIGNATURE, "host key", FixRoute.KEY_REPLACEMENT)
        ciphers = dict.fromkeys(offered["cipher_s2c"] + offered["cipher_c2s"])
        add(list(ciphers), lambda n: (ssh_cipher(n), None), Usage.ENCRYPTION, "cipher offered",
            FixRoute.CONFIGURATION)
        return out, [
            "Lists what the server offers; each client negotiates from this list by its own preference, "
            "so classical methods still offered are used by clients without post-quantum support.",
            "Host keys are read from the key-exchange reply before authentication; host-key certificates "
            "are listed by name only.",
            *notes,
        ]
