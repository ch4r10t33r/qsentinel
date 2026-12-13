"""No test reaches the network for guidance: every assessment the tests run, in-process or through the command
line in a subprocess (which inherits the environment), is offline and caches in its own temporary directory."""

import pytest


@pytest.fixture(autouse=True)
def _guidance_offline(monkeypatch, tmp_path_factory):
    monkeypatch.setenv("QSENTINEL_OFFLINE", "1")
    monkeypatch.setenv("QSENTINEL_CACHE_DIR", str(tmp_path_factory.mktemp("qsentinel-cache")))
