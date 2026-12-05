"""Scheduled collection is only safe if the intake accepts nothing it cannot authenticate: a bundle
must be signed by its own client's key, land only in that client's engagement, and never disturb the
reviewer decisions already recorded there."""

import threading
import urllib.error
from http.server import ThreadingHTTPServer

import pytest

from helpers import TODAY, run, system
from qsentinel import bundle, intake, pipeline
from qsentinel.decisions import DecisionStore

KEYS = {"test": "key-for-test", "other": "key-for-other"}


@pytest.fixture
def server(tmp_path):
    root = tmp_path / "intake"
    assessed = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), intake.make_handler(root, KEYS, assessed.append))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield root, f"http://127.0.0.1:{httpd.server_address[1]}", assessed
    httpd.shutdown()


def _bundle(tmp_path, key):
    _, _, out = run(tmp_path / "collector", [system()])  # client_id "test"
    return bundle.pack(out, tmp_path / "b.tar.gz", key)


def _status(packed, url):
    try:
        bundle.ship(packed, url)
        return 201
    except urllib.error.HTTPError as exc:
        return exc.code


def test_a_signed_bundle_lands_in_its_engagement_and_keeps_earlier_decisions(tmp_path, server):
    root, base, assessed = server
    engagement = root / "test"
    engagement.mkdir(parents=True)
    DecisionStore(engagement).add("finding", "abc123", False, "Asha Rao", reason="not deployed")
    before = (engagement / "decisions.jsonl").read_text()

    assert _status(_bundle(tmp_path, KEYS["test"]), f"{base}/test/nightly.tar.gz") == 201
    assert (engagement / "observations.jsonl").exists() and list((engagement / "inbox").iterdir())
    assert (engagement / "decisions.jsonl").read_text() == before
    assert assessed == [engagement]
    pipeline.assess(engagement, today=TODAY)  # the received evidence is assessable as it is


@pytest.mark.parametrize("key", [None, "wrong-key", KEYS["other"]])
def test_unsigned_altered_or_foreign_bundles_are_refused_and_nothing_is_written(tmp_path, server, key):
    root, base, assessed = server
    assert _status(_bundle(tmp_path, key), f"{base}/test/nightly.tar.gz") == 400
    assert not (root / "test").exists() and not assessed


def test_one_clients_key_cannot_deliver_into_another_clients_engagement(tmp_path, server):
    root, base, _ = server
    # Signed with the other client's key and sent to its address, but the manifest names "test".
    assert _status(_bundle(tmp_path, KEYS["other"]), f"{base}/other/nightly.tar.gz") == 400
    assert not (root / "other").exists() and not (root / "test").exists()


@pytest.mark.parametrize("path,code", [("/stranger/b.tar.gz", 403), ("/test/../escape.tar.gz", 404),
                                       ("/test/b.zip", 404)])
def test_unknown_clients_and_odd_paths_are_refused(tmp_path, server, path, code):
    root, base, _ = server
    assert _status(_bundle(tmp_path, KEYS["test"]), base + path) == code
    assert not any(root.rglob("*.tar.gz")) if root.exists() else True


def test_plain_http_is_refused_on_a_reachable_address(tmp_path):
    with pytest.raises(ValueError, match="plain HTTP"):
        intake.serve(tmp_path, KEYS, "0.0.0.0", 0)
