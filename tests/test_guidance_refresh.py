"""Automatic guidance refresh (issue #122). What a client relies on: only a signed, pinned, newer knowledge-base
release changes scores; anything else falls back to the cached or bundled knowledge base and the report says so,
loudly for a bad signature; unreviewed feed items are listed and never applied. No test touches the network: the
one function that fetches (``refresh.get``) is replaced."""

import json
import subprocess
import sys
from datetime import date

import pytest

from helpers import REPO, TODAY, inventory, system, write_manifest
from qsentinel import pipeline, reviewers
from qsentinel.intel import refresh
from qsentinel.knowledge import kb_text, load_kb
from qsentinel.report import dashboard

BUNDLED = load_kb()
NEWER = "2099.1.1"  # after any bundled version
OLDER = "2000.1.1"  # before any bundled version
MARKER = "Use the reviewed replacement from release 2099.1.1"
RSA_DEFAULT = "default: ML-KEM (FIPS 203) for key establishment, ML-DSA (FIPS 204) for signatures"
LISTING = refresh.DEFAULT_SOURCE


def _text(version: str) -> str:
    """The bundled algorithms.yaml under another version, with RSA's advice changed so its use is visible."""
    text = kb_text().replace(f'version: "{BUNDLED.version}"', f'version: "{version}"', 1)
    assert RSA_DEFAULT in text
    return text.replace(RSA_DEFAULT, f"default: {MARKER}", 1)


@pytest.fixture
def key(tmp_path, monkeypatch):
    """A signing key, pinned in place of the build's (empty) list of release keys."""
    monkeypatch.delenv(reviewers.PASSPHRASE_ENV, raising=False)
    path = tmp_path / "kb-signing.pem"
    fingerprint = reviewers.fingerprint(reviewers.keygen(path))
    monkeypatch.setattr(refresh, "trusted_keys", lambda: {fingerprint})
    return path


def _release(tmp_path, key, version, name="rel"):
    dest = tmp_path / name
    refresh.sign_release(dest, _text(version), key, "kb workflow")
    return dest


def _github(release, tag=None, feeds=None):
    """What the network would answer: a GitHub release listing with one kb release, and the feeds."""
    tag = tag or f"kb-{json.loads((release / 'kb_release.json').read_text())['version']}"
    base = f"https://github.com/ch4r10t33r/qsentinel/releases/download/{tag}"
    pages = {
        LISTING: json.dumps([
            {"tag_name": "v0.6.0", "assets": []},
            {"tag_name": tag, "draft": False, "prerelease": False, "assets": [
                {"name": "algorithms.yaml", "browser_download_url": f"{base}/algorithms.yaml"},
                {"name": "kb_release.json", "browser_download_url": f"{base}/kb_release.json"}]},
        ]).encode(),
        f"{base}/algorithms.yaml": (release / "algorithms.yaml").read_bytes(),
        f"{base}/kb_release.json": (release / "kb_release.json").read_bytes(),
    }
    return pages | (feeds or {})


def _serve(monkeypatch, pages):
    asked = []

    def get(url, limit):
        asked.append(url)
        if url not in pages:
            raise refresh.FetchError(f"{url}: unreachable in this test")
        return pages[url]
    monkeypatch.setattr(refresh, "get", get)
    return asked


def _online(**overrides):
    return refresh.Settings(feeds=False) if not overrides else refresh.Settings(**({"feeds": False} | overrides))


def _header(guidance, today=TODAY):
    return refresh.describe(guidance.info, {"kb_version": guidance.kb.version, "kb_as_of": guidance.kb.as_of}, today)


def test_a_newer_verified_release_is_used_and_cached(tmp_path, key, monkeypatch):
    _serve(monkeypatch, _github(_release(tmp_path, key, NEWER)))
    cache = tmp_path / "cache"
    guidance = refresh.refresh(_online(), cache=cache)
    assert guidance.kb.version == NEWER
    assert guidance.info["status"] == "refreshed" and guidance.info["kb_source"] == "release"
    assert guidance.kb.lookup("RSA").replacement["default"] == MARKER
    assert _header(guidance)[0].startswith("Guidance refreshed ")
    assert (cache / "kb" / NEWER / "algorithms.yaml").exists()

    # Offline next time: the verified copy in the cache is reused, and the header says nothing was fetched.
    asked = _serve(monkeypatch, {})
    again = refresh.refresh(_online(offline=True), cache=cache)
    assert asked == []
    assert again.kb.version == NEWER and again.info["status"] == "offline"
    assert "NOT refreshed (offline" in _header(again)[0] and "cached signed release" in _header(again)[0]


def test_an_older_release_is_ignored_never_a_downgrade(tmp_path, key, monkeypatch):
    _serve(monkeypatch, _github(_release(tmp_path, key, OLDER)))
    guidance = refresh.refresh(_online(), cache=tmp_path / "cache")
    assert guidance.kb.version == BUNDLED.version
    assert guidance.info["kb_source"] == "bundled" and guidance.info["status"] == "up_to_date"
    assert "no signed release is newer than the bundled" in _header(guidance)[0]


def test_a_release_whose_signature_fails_is_rejected_loudly(tmp_path, key, monkeypatch):
    release = _release(tmp_path, key, NEWER)
    algorithms = release / "algorithms.yaml"
    algorithms.write_text(algorithms.read_text().replace(MARKER, "Keep RSA", 1))  # altered after signing
    _serve(monkeypatch, _github(release))
    cache = tmp_path / "cache"
    guidance = refresh.refresh(_online(), cache=cache)
    assert guidance.kb.version == BUNDLED.version, "an altered release must never be assessed with"
    assert guidance.info["status"] == "signature_rejected"
    assert any("WARNING" in w and "NOT used" in w and "changed since it was signed" in w for w in guidance.warnings)
    header = _header(guidance)
    assert "NOT refreshed (the newest release failed verification" in header[0]
    assert any(line.startswith("**WARNING") for line in header)
    assert not (cache / "kb" / NEWER).exists(), "a rejected release must not be cached"


def test_a_release_signed_by_a_key_not_pinned_is_rejected(tmp_path, key, monkeypatch):
    _serve(monkeypatch, _github(_release(tmp_path, key, NEWER)))
    monkeypatch.setattr(refresh, "trusted_keys", lambda: {"ed25519:" + "0" * 64})
    guidance = refresh.refresh(_online(), cache=tmp_path / "cache")
    assert guidance.kb.version == BUNDLED.version and guidance.info["status"] == "signature_rejected"
    assert any("does not pin" in w for w in guidance.warnings)


def test_a_cached_release_altered_on_disk_is_not_used(tmp_path, key, monkeypatch):
    _serve(monkeypatch, _github(_release(tmp_path, key, NEWER)))
    cache = tmp_path / "cache"
    refresh.refresh(_online(), cache=cache)
    cached = cache / "kb" / NEWER / "algorithms.yaml"
    cached.write_text(cached.read_text().replace(MARKER, "Keep RSA", 1))
    guidance = refresh.refresh(_online(offline=True), cache=cache)
    assert guidance.kb.version == BUNDLED.version
    assert any("cached knowledge-base release" in w for w in guidance.warnings)


def test_offline_fetches_nothing_and_says_so(tmp_path, monkeypatch):
    asked = _serve(monkeypatch, {})
    guidance = refresh.refresh(refresh.Settings(offline=True), cache=tmp_path / "cache")
    assert asked == [], "offline must not fetch the release source or any feed"
    assert guidance.info["status"] == "offline" and guidance.kb.version == BUNDLED.version
    assert _header(guidance)[0].startswith("Guidance was NOT refreshed (offline, so nothing was fetched")
    assert "Fell back to the bundled knowledge base" in _header(guidance)[0]


def test_a_fetch_failure_falls_back_to_the_cache_then_the_bundle(tmp_path, key, monkeypatch):
    cache = tmp_path / "cache"
    _serve(monkeypatch, {})
    guidance = refresh.refresh(_online(), cache=cache)
    assert guidance.info["status"] == "fetch_failed" and guidance.kb.version == BUNDLED.version
    assert "NOT refreshed (the release source could not be reached" in _header(guidance)[0]
    assert "Fell back to the bundled knowledge base" in _header(guidance)[0]

    _serve(monkeypatch, _github(_release(tmp_path, key, NEWER)))
    refresh.refresh(_online(), cache=cache)
    _serve(monkeypatch, {})
    guidance = refresh.refresh(_online(), cache=cache)
    assert guidance.info["status"] == "fetch_failed" and guidance.kb.version == NEWER
    assert "Fell back to the cached signed release" in _header(guidance)[0]


def test_a_mirror_replaces_the_default_source(tmp_path, key, monkeypatch):
    release = _release(tmp_path, key, NEWER)
    mirror = "https://kb.example.internal/qsentinel"
    asked = _serve(monkeypatch, {f"{mirror}/algorithms.yaml": (release / "algorithms.yaml").read_bytes(),
                                 f"{mirror}/kb_release.json": (release / "kb_release.json").read_bytes()})
    guidance = refresh.refresh(_online(mirror=mirror), cache=tmp_path / "cache")
    assert guidance.kb.version == NEWER and guidance.info["source"] == mirror
    assert LISTING not in asked


def test_only_https_is_fetched():
    with pytest.raises(refresh.FetchError, match="not an HTTPS address"):
        refresh.get("http://example.com/algorithms.yaml", 10)


FEED = """<?xml version="1.0"?><rss version="2.0"><channel><title>NIST</title>
<item><title>NIST finalises post-quantum migration guidance for ML-KEM</title>
<link>https://nist.example/new</link><pubDate>Mon, 01 Jan 2099 00:00:00 GMT</pubDate></item>
<item><title>Post-quantum standard FIPS 203 published</title>
<link>https://nist.example/old</link><pubDate>Mon, 01 Jan 2024 00:00:00 GMT</pubDate></item>
</channel></rss>"""
SOURCES = [{"name": "NIST", "url": "https://nist.example/rss.xml"}, {"name": "Dead", "url": "https://dead.example/rss"}]


def test_new_feed_items_are_listed_but_change_no_score(tmp_path, monkeypatch):
    out = tmp_path / "out"
    pipeline.collect(write_manifest(tmp_path, [system()], (REPO,)), out)
    pipeline.assess(out, today=TODAY, guidance=refresh.refresh(refresh.Settings(offline=True), cache=tmp_path / "c"))
    before = inventory(out)

    _serve(monkeypatch, {SOURCES[0]["url"]: FEED.encode()})
    monkeypatch.setattr(refresh, "default_sources", lambda: SOURCES)
    guidance = refresh.refresh(refresh.Settings(), cache=tmp_path / "c")
    assert [i["url"] for i in guidance.info["new_items"]] == ["https://nist.example/new"], \
        "only items published after the knowledge base's as_of date are new"
    assert guidance.info["feeds"]["Dead"].startswith("error"), "a dead feed is noted"
    pipeline.assess(out, today=TODAY, guidance=guidance)  # a dead feed does not fail the run

    after = inventory(out)
    assert {k: (a["risk_score"], a["priority"], a["recommendation"]) for k, a in after.items()} == \
           {k: (a["risk_score"], a["priority"], a["recommendation"]) for k, a in before.items()}
    report = (out / "report.md").read_text()
    assert "New guidance, not yet applied: 1 item(s)" in report
    assert "[NIST finalises post-quantum migration guidance for ML-KEM](https://nist.example/new)" in report
    assert "Feeds not read: Dead" in report
    run = json.loads((out / "run.json").read_text())
    assert run["guidance"]["new_items"][0]["url"] == "https://nist.example/new"
    assert run["kb_version"] == BUNDLED.version


def test_the_release_used_is_recorded_scored_with_and_re_rendered(tmp_path, key, monkeypatch):
    _serve(monkeypatch, _github(_release(tmp_path, key, NEWER)))
    guidance = refresh.refresh(_online(), cache=tmp_path / "cache")
    out = tmp_path / "out"
    pipeline.collect(write_manifest(tmp_path, [system()], (REPO,)), out)
    pipeline.assess(out, today=TODAY, guidance=guidance)
    assert MARKER in inventory(out)[("RSA", "unknown")]["recommendation"], "the release's advice is applied"
    run = json.loads((out / "run.json").read_text())
    assert run["kb_version"] == NEWER and run["guidance"]["status"] == "refreshed"
    report = (out / "report.md").read_text()
    assert "_Guidance refreshed " in report and "Guidance was not refreshed for this run" not in report
    assert "Guidance refreshed" in dashboard.render(out)
    # Re-rendering (what signoff compares) reads the release kept in the engagement, not the network or the cache.
    _serve(monkeypatch, {})
    assert pipeline.rerender(out) == report
    (out / refresh.RELEASE_DIR / "algorithms.yaml").write_text(_text(NEWER).replace(MARKER, "Keep RSA", 1))
    with pytest.raises(ValueError, match="changed since it was signed"):
        pipeline.rerender(out)


def test_require_fresh_guidance():
    stale = {"status": "offline", "reason": "offline: nothing was fetched", "kb_version": "1", "kb_as_of": "2026-01-01"}
    fresh = stale | {"status": "up_to_date", "reason": ""}
    required = refresh.Settings(require_fresh=True)
    assert refresh.freshness_problem(stale, refresh.Settings(), TODAY) is None, "not required, never fails"
    assert "could not be refreshed" in refresh.freshness_problem(stale, required, TODAY)
    assert refresh.freshness_problem(fresh, required, TODAY) is None
    aged = refresh.Settings(require_fresh=True, max_age_days=30)
    assert "older than 30 day(s)" in refresh.freshness_problem(fresh, aged, date(2026, 3, 1))
    assert refresh.freshness_problem(fresh, aged, date(2026, 1, 31)) is None, "30 days old is not older than 30"


def test_settings_merge_flags_environment_and_manifest(monkeypatch):
    monkeypatch.delenv(refresh.OFFLINE_ENV, raising=False)
    monkeypatch.delenv(refresh.MIRROR_ENV, raising=False)
    assert refresh.settings({"offline": True}).offline
    assert refresh.settings({}, max_age_days=7) == refresh.Settings(require_fresh=True, max_age_days=7)
    assert refresh.settings({"max_age_days": 5}).require_fresh
    monkeypatch.setenv(refresh.MIRROR_ENV, "https://env.example")
    assert refresh.settings({"mirror": "https://manifest.example"}).mirror == "https://env.example"
    assert refresh.settings({}, mirror="https://flag.example").mirror == "https://flag.example"


def _cli(*args):
    return subprocess.run([sys.executable, "-m", "qsentinel.cli", *map(str, args)], capture_output=True, text=True)


def test_require_fresh_guidance_fails_the_run_before_assessing(tmp_path):
    out = tmp_path / "out"
    pipeline.collect(write_manifest(tmp_path, [system()], (REPO,)), out)  # tests run offline (conftest)
    result = _cli("assess", out, "--require-fresh-guidance")
    assert result.returncode == 1
    assert "--require-fresh-guidance: guidance could not be refreshed" in result.stderr
    assert "nothing was assessed" in result.stderr and not (out / "report.md").exists()

    result = _cli("assess", out)  # without it, the same offline run goes on and says so
    assert result.returncode == 0, result.stderr
    assert "Guidance was NOT refreshed (offline" in result.stderr
    assert "Guidance was NOT refreshed (offline" in (out / "report.md").read_text()


def test_publish_signs_the_bundled_knowledge_base_so_assessments_accept_it(tmp_path, key):
    notes = refresh.publish(tmp_path / "rel", key, "kb workflow")
    assert notes["version"] == BUNDLED.version and "warning" not in notes
    meta, kb = refresh.verify(tmp_path / "rel", f"kb-{BUNDLED.version}")
    assert kb.version == BUNDLED.version and meta["signed"]["reviewer"] == refresh.PUBLISHER
    with pytest.raises(ValueError, match="already exists"):
        refresh.publish(tmp_path / "rel", key, "kb workflow")


def test_a_release_under_another_tag_is_rejected(tmp_path, key, monkeypatch):
    """A signed older knowledge base re-tagged as a newer release must not pass for that release."""
    _serve(monkeypatch, _github(_release(tmp_path, key, NEWER), tag="kb-2099.2.1"))
    guidance = refresh.refresh(_online(), cache=tmp_path / "cache")
    assert guidance.info["status"] == "signature_rejected" and guidance.kb.version == BUNDLED.version
    assert any("tagged kb-2099.2.1 but holds version 2099.1.1" in w for w in guidance.warnings)
