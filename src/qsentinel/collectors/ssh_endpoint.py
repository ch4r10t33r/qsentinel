"""Active discovery: the algorithms an SSH server offers, read from its first key-exchange message.

The probe exchanges version strings, reads the server's SSH_MSG_KEXINIT and disconnects. It
never authenticates and sends no key material.
"""

from __future__ import annotations

import socket
import struct

from ..models import Confidence, FixRoute, Observation, Usage
from . import Collector, register
from .common import ssh_cipher, ssh_host_key, ssh_kex

_BANNER = b"SSH-2.0-qsentinel_probe\r\n"
_KEXINIT = 20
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


def read_server(host: str, port: int, timeout: float = 5.0) -> tuple[str, dict[str, list[str]]]:
    """(server software, offered name-lists)."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(_BANNER)
        reader, seen = _Reader(sock), 0
        while not (banner := reader.line()).startswith(b"SSH-"):
            seen += len(banner)
            if seen > _MAX_PREAMBLE:
                raise SSHProbeError("no SSH version string")
        if not banner.startswith(b"SSH-2.0-") and not banner.startswith(b"SSH-1.99-"):
            raise SSHProbeError(f"unsupported SSH version {banner[:20]!r}")
        (length,) = struct.unpack("!I", reader.exact(4))
        if not 5 <= length <= _MAX_PACKET:
            raise SSHProbeError("implausible packet length")
        packet = reader.exact(length)
        payload = packet[1: length - packet[0]]  # strip padding-length byte and padding
        software = banner.decode("ascii", "replace").split("-", 2)[-1][:60]
        return software, parse_kexinit(payload)


@register
class SSHEndpointCollector(Collector):
    name = "ssh_endpoint"
    kind = "host"
    fix_route = FixRoute.CONFIGURATION

    def collect(self, target: str, options: dict) -> tuple[list[Observation], list[str]]:
        host, _, port = target.partition(":")
        software, offered = read_server(host, int(port or 22), options.get("timeout", 5))

        out = []

        def add(names: list[str], mapper, usage: Usage, what: str, route: FixRoute) -> None:
            for name in names:
                if (mapped := mapper(name)) is None:
                    continue
                algorithm, bits = mapped
                out.append(Observation(
                    collector=self.name, target=target, location=f"{target} ({what})", algorithm_raw=algorithm,
                    usage=usage, key_bits=bits, protocol="SSH-2", confidence=Confidence.HIGH,
                    evidence=f"offered {name} by {software}", fix_route=route,
                ))

        add(offered["kex"], ssh_kex, Usage.KEY_EXCHANGE, "key exchange offered", FixRoute.CONFIGURATION)
        add(offered["host_key"], ssh_host_key, Usage.SIGNATURE, "host key", FixRoute.KEY_REPLACEMENT)
        ciphers = dict.fromkeys(offered["cipher_s2c"] + offered["cipher_c2s"])
        add(list(ciphers), lambda n: (ssh_cipher(n), None), Usage.ENCRYPTION, "cipher offered",
            FixRoute.CONFIGURATION)
        return out, [
            "Lists what the server offers; each client negotiates from this list by its own preference, "
            "so classical methods still offered are used by clients without post-quantum support.",
            "Host keys are listed by signature algorithm; RSA key sizes are not visible without authenticating.",
        ]
