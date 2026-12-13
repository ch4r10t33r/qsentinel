"""No test reaches the network for guidance.

Every assessment the tests run, in-process or through the command line in a subprocess (which inherits the
environment), is offline and caches in its own temporary directory. In-process, any connection beyond this
machine fails outright, so a test that forgets to replace ``refresh.get`` fails instead of fetching.
"""

import socket

import pytest

_LOCAL = {"localhost", "127.0.0.1", "::1", "0.0.0.0", "", None}


@pytest.fixture(autouse=True)
def _guidance_offline(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("QSENTINEL_OFFLINE", "1")
    monkeypatch.setenv("QSENTINEL_CACHE_DIR", str(tmp_path_factory.mktemp("qsentinel-cache")))


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    resolve, connect = socket.getaddrinfo, socket.socket.connect

    def getaddrinfo(host, *args, **kwargs):
        if host not in _LOCAL:
            raise OSError(f"tests may not reach the network ({host})")
        return resolve(host, *args, **kwargs)

    def guarded(self, address):
        if isinstance(address, tuple) and address[0] not in _LOCAL:
            raise OSError(f"tests may not reach the network ({address[0]})")
        return connect(self, address)

    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", guarded)
