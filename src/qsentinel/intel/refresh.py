"""Refresh reviewed guidance before an assessment (issue #122).

Only a signed, human-reviewed knowledge-base release may change scores. Before ``assess`` or ``run``, the newest
release is fetched (by default from the qsentinel GitHub releases tagged ``kb-YYYY.MM.DD``, or from a mirror) and
used only when its signature verifies under a key pinned in the tool and it is newer than the bundled knowledge
base: it never downgrades. Verified releases are cached per user and checked again whenever they are read.

The guidance feeds (``sources.yaml``) are also read, classified by the rules alone, and items published since the
knowledge base in use are listed as new guidance, not yet applied: they never change a score.

Whatever happens (offline, a fetch failure, a release whose signature does not hold), the assessment goes on with
the cached or bundled knowledge base and says which, and how old it is. Only HTTPS is fetched, redirects included,
with size limits and timeouts, and nothing at all when the deployment is offline.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import os
import re
import shutil
import sys
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import wait as wait_for
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from email.utils import parsedate_to_datetime
from importlib import resources
from pathlib import Path
from urllib.parse import urlparse

import yaml

from .. import net
from ..knowledge import KnowledgeBase, kb_text, load_kb
from . import default_sources, parse_feed, parse_links
from .proposals import _VERSION, RELEASE_NOTES, _order, read_release

REPOSITORY = "ch4r10t33r/qsentinel"
DEFAULT_SOURCE = f"https://api.github.com/repos/{REPOSITORY}/releases?per_page=50"
OFFLINE_ENV = "QSENTINEL_OFFLINE"
MIRROR_ENV = "QSENTINEL_KB_MIRROR"
CACHE_ENV = "QSENTINEL_CACHE_DIR"
KEYS_FILE = "kb_signing_keys.yaml"  # in the knowledge package: fingerprints of the keys that may sign a release
RELEASE_DIR = "kb_release"  # in an engagement: the release an assessment used, so a re-render reads the same one
TAG = re.compile(r"^kb-((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))*)$", re.ASCII)
TIMEOUT = 10  # seconds a connection or a read may stall
FETCH_DEADLINE = 30.0  # seconds one fetch may take in all, however slowly the server trickles its answer
FEEDS_DEADLINE = 45.0  # seconds all the feeds may take together
CHUNK = 64 << 10
TRUTHY = ("1", "true", "yes", "y", "on")
TOKEN_ENV = "GITHUB_TOKEN"  # sent to api.github.com only, when set, to lift the unauthenticated rate limit
LIMITS = {"listing": 1 << 20, "algorithms": 2 << 20, "notes": 256 << 10, "feed": 5 << 20}
MAX_NEW_ITEMS = 20
# What the check found. Fresh, for --require-fresh-guidance: the source was read in this run, and the knowledge base
# in use is the newest it offers ("refreshed": a release fetched and verified now) or nothing it offers is newer than
# the bundled one ("up_to_date"). "cached_newer" is not fresh: the source was read but offers nothing as new as the
# cached release in use (a release withdrawn, or a mirror behind), so that release was not confirmed in this run.
FRESH = ("refreshed", "up_to_date")


class FetchError(Exception):
    """A source could not be read: unreachable, not HTTPS, too large, or not what it should be."""


class RejectedRelease(Exception):
    """A release was fetched but is not trusted: its signature does not hold, or its key is not pinned."""


@dataclass
class Settings:
    offline: bool = False
    mirror: str | None = None
    feeds: bool = True
    require_fresh: bool = False
    max_age_days: int | None = None


@dataclass
class Guidance:
    """What the refresh found: ``info`` goes into ``run.json`` as ``guidance``; ``kb`` is the knowledge base to
    assess with, before any intel-pack overlay; ``release`` holds the files of a signed release when one is used."""

    info: dict
    kb: KnowledgeBase
    release: Path | None = None
    warnings: list[str] = field(default_factory=list)


def settings(manifest_guidance: dict | None, *, offline: bool = False, mirror: str | None = None,
             require_fresh: bool | None = None, max_age_days: int | None = None) -> Settings:
    """The refresh settings: a command-line flag wins over the environment, which wins over the manifest. Offline
    from any of them is offline."""
    m = manifest_guidance or {}
    env_offline = os.environ.get(OFFLINE_ENV, "").strip().lower() in TRUTHY
    return Settings(
        offline=offline or env_offline or bool(m.get("offline")),
        mirror=mirror or os.environ.get(MIRROR_ENV) or m.get("mirror"),
        feeds=bool(m.get("feeds", True)),
        require_fresh=bool(require_fresh or max_age_days is not None or m.get("require_fresh")
                           or m.get("max_age_days") is not None),
        max_age_days=max_age_days if max_age_days is not None else m.get("max_age_days"),
    )


def trusted_keys() -> set[str]:
    """Fingerprints of the keys pinned in this build of qsentinel as allowed to sign a knowledge-base release."""
    data = yaml.safe_load(resources.files("qsentinel.knowledge").joinpath(KEYS_FILE).read_text(encoding="utf-8"))
    return set((data or {}).get("fingerprints") or [])


def cache_dir() -> Path:
    """Where verified releases are kept for this user: ``$QSENTINEL_CACHE_DIR``, else the platform's cache
    directory (``%LOCALAPPDATA%`` on Windows, ``~/Library/Caches`` on macOS, ``$XDG_CACHE_HOME`` or ``~/.cache``)."""
    if override := os.environ.get(CACHE_ENV):
        return Path(override)
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "qsentinel" / "Cache"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Caches" / "qsentinel"
    return Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache") / "qsentinel"


_OPENER = net.https_opener()


def get(url: str, limit: int) -> bytes:
    """``url``'s body: HTTPS only (redirects too), at most ``limit`` bytes, each read within ``TIMEOUT`` seconds and
    the whole within ``FETCH_DEADLINE``. Anything else is a ``FetchError``."""
    if urlparse(url).scheme != "https":
        raise FetchError(f"{url} is not an HTTPS address")
    deadline = time.monotonic() + FETCH_DEADLINE
    request = urllib.request.Request(url, headers={"User-Agent": "qsentinel-guidance"})
    if (token := os.environ.get(TOKEN_ENV)) and urlparse(url).hostname == "api.github.com":
        request.add_unredirected_header("Authorization", f"Bearer {token}")  # never forwarded on a redirect
    body = bytearray()
    try:
        with _OPENER.open(request, timeout=TIMEOUT) as response:
            while chunk := response.read(CHUNK):
                body += chunk
                if len(body) > limit:
                    raise FetchError(f"{url} is larger than {limit:,} bytes")
                if time.monotonic() > deadline:
                    raise FetchError(f"{url} took longer than {FETCH_DEADLINE:.0f} s")
    except FetchError:
        raise
    except urllib.error.HTTPError as exc:  # "HTTP Error 404: Not Found": the status code says the cause
        raise FetchError(f"{url}: {exc}") from None
    except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as exc:
        raise FetchError(f"{url}: {getattr(exc, 'reason', None) or exc!r}") from None
    return bytes(body)


def _newest_tag(listing: bytes) -> tuple[str, dict[str, str]] | None:
    """The newest ``kb-…`` release in a GitHub release listing: its tag and asset download addresses."""
    try:
        releases = json.loads(listing)
    except ValueError:
        raise FetchError("the release listing is not JSON") from None
    if not isinstance(releases, list):
        raise FetchError("the release listing is not a list of releases")
    found = []
    for r in releases:
        tag = TAG.match(str(r.get("tag_name", ""))) if isinstance(r, dict) else None
        if tag and not r.get("draft") and not r.get("prerelease"):
            assets = {str(a.get("name")): str(a.get("browser_download_url")) for a in r.get("assets") or []
                      if isinstance(a, dict)}
            found.append((_order(tag.group(1)), r["tag_name"], assets))
    if not found:
        return None
    _, tag_name, assets = max(found, key=lambda f: f[0])
    return tag_name, assets


def _download(mirror: str | None) -> tuple[str, str | None, bytes, bytes] | None:
    """The newest release the source offers, as (where, tag, algorithms.yaml, kb_release.json); None if it offers
    none. A mirror serves the two files at ``<mirror>/algorithms.yaml`` and ``<mirror>/kb_release.json``."""
    if mirror:
        base = mirror.rstrip("/")
        return (base, None, get(f"{base}/algorithms.yaml", LIMITS["algorithms"]),
                get(f"{base}/{RELEASE_NOTES}", LIMITS["notes"]))
    newest = _newest_tag(get(DEFAULT_SOURCE, LIMITS["listing"]))
    if newest is None:
        return None
    tag, assets = newest
    if "algorithms.yaml" not in assets or RELEASE_NOTES not in assets:
        raise RejectedRelease(f"release {tag} lacks algorithms.yaml or {RELEASE_NOTES}")
    return (f"https://github.com/{REPOSITORY}/releases/tag/{tag}", tag,
            get(assets["algorithms.yaml"], LIMITS["algorithms"]), get(assets[RELEASE_NOTES], LIMITS["notes"]))


def as_of_problem(as_of: str, today: date | None = None) -> str | None:
    """Why a knowledge base's ``as_of`` cannot be trusted to say how old it is, or None: it must be a date no later
    than tomorrow (a day's clock skew), or it would pass any freshness limit."""
    today = today or date.today()
    try:
        when = date.fromisoformat(as_of)
    except (TypeError, ValueError):
        return f"its as_of {as_of!r} is not a date"
    if when > today + timedelta(days=1):
        return f"its as_of {as_of} is in the future"
    return None


def verify(directory: Path, tag: str | None = None) -> tuple[dict, KnowledgeBase, bytes]:
    """A release's notes, knowledge base and ``algorithms.yaml`` bytes, if it is trusted: signed (``intel
    verify-release``'s check) by a key pinned in this build, its ``algorithms.yaml`` the version its notes and its tag
    name, with a plain version and an ``as_of`` not in the future. Else ``RejectedRelease``. The file is read once:
    the bytes parsed are the bytes whose digest the signature covers."""
    try:
        algorithms = (directory / "algorithms.yaml").read_bytes()
        notes = read_release(directory)
    except (ValueError, KeyError, TypeError, OSError) as exc:
        raise RejectedRelease(str(exc)) from None
    signed = notes.get("signed")
    if not isinstance(signed, dict):
        raise RejectedRelease("the release is not signed")
    if signed.get("fingerprint") not in trusted_keys():
        raise RejectedRelease(f"it is signed by key {signed.get('fingerprint')}, which this build of qsentinel "
                              f"does not pin ({KEYS_FILE})")
    if hashlib.sha256(algorithms).hexdigest() != signed["line"].get("algorithms_sha256"):
        raise RejectedRelease("algorithms.yaml changed while it was being verified")
    try:
        kb = load_kb(algorithms.decode("utf-8"))
    except (ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        raise RejectedRelease(f"its algorithms.yaml does not load: {exc}") from None
    if kb.version != notes.get("version"):
        raise RejectedRelease(f"its algorithms.yaml is version {kb.version}, its notes say {notes.get('version')}")
    if not _VERSION.fullmatch(str(kb.version)):
        raise RejectedRelease(f"its version {kb.version!r} is not dotted numbers")
    if tag is not None and tag != f"kb-{kb.version}":
        raise RejectedRelease(f"it is tagged {tag} but holds version {kb.version}")
    if problem := as_of_problem(kb.as_of):
        raise RejectedRelease(problem)
    return notes, kb, algorithms


def _store(cache: Path, algorithms: bytes, notes: bytes, tag: str | None) -> str:
    """Verify a downloaded release in a staging directory, then keep it in the cache under its version, which is
    returned. Moved into place with one rename: a run reading the cache meanwhile sees the old copy or the new one,
    never half of either. A copy already there (another run's, at the same moment) is kept if it verifies."""
    root = cache / "kb"
    root.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=root))
    try:
        (staging / "algorithms.yaml").write_bytes(algorithms)
        (staging / RELEASE_NOTES).write_bytes(notes)
        _, kb, _ = verify(staging, tag)
        final = root / kb.version
        try:
            os.replace(staging, final)
        except OSError:
            if not final.is_dir():
                raise
            try:
                verify(final)  # another run cached this version first: theirs stands
            except RejectedRelease:  # a copy that no longer verifies is swapped out, by renames only
                old = Path(tempfile.mkdtemp(prefix=".old-", dir=root))
                os.replace(final, old / "release")
                os.replace(staging, final)
                shutil.rmtree(old, ignore_errors=True)
    finally:
        if staging.exists():
            shutil.rmtree(staging, ignore_errors=True)
    return kb.version


def _cached(cache: Path, warnings: list[str]) -> list[tuple[Path, dict, KnowledgeBase, bytes]]:
    """Every release in the cache that still verifies; one that no longer does, or a cache that cannot be read, is
    named in ``warnings``."""
    root, found = cache / "kb", []
    try:
        entries = sorted(root.iterdir()) if root.is_dir() else []
    except OSError as exc:
        warnings.append(f"WARNING: the knowledge-base cache {root} could not be read ({exc}); it was not used")
        return []
    for d in entries:
        if d.name.startswith(".") or not d.is_dir():
            continue
        try:
            found.append((d, *verify(d)))
        except RejectedRelease as exc:
            warnings.append(f"WARNING: the cached knowledge-base release in {d} was not used: {exc}")
    return found


def _published(text: str) -> date | None:
    """A feed item's publication date, in RSS (RFC 822) or ISO form; None if it gives none we can read."""
    text = text.strip()
    if not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        pass
    try:
        return parsedate_to_datetime(text).date()
    except (TypeError, ValueError, IndexError):
        return None


def _read_feed(src: dict) -> list:
    text = get(src["url"], LIMITS["feed"]).decode("utf-8", errors="replace")
    if src.get("kind", "feed") == "html":
        return parse_links(text, src["name"], src["url"], src["link_pattern"])
    return parse_feed(text, src["name"], src.get("min_score", 2), src.get("drop_administrative", False))


def new_guidance(since: str, sources: list[dict] | None = None) -> tuple[list[dict], dict[str, str]]:
    """Feed items published after ``since`` (the knowledge base's ``as_of``), by the rules alone, best first, and
    each source's status. A source that fails is noted, never raised: it must not fail the run."""
    sources = sources or default_sources()
    try:
        cutoff = date.fromisoformat(since)
    except ValueError:
        cutoff = None
    status: dict[str, str] = {}
    found = []
    pool = ThreadPoolExecutor(max_workers=8)
    results = {s["name"]: pool.submit(_read_feed, s) for s in sources}
    wait_for(results.values(), timeout=FEEDS_DEADLINE)
    pool.shutdown(wait=False, cancel_futures=True)  # a feed still answering is left to its own fetch deadline
    for name, future in results.items():
        if not future.done():
            status[name] = f"error: no answer within {FEEDS_DEADLINE:.0f} s"
            continue
        try:
            items = future.result()
        except Exception as exc:  # a dead feed is noted, not fatal
            status[name] = f"error: {exc}"
            continue
        dated = [(i, _published(i.published)) for i in items]
        new = [i for i, d in dated if d is not None and cutoff is not None and d > cutoff]
        undated = sum(d is None for _, d in dated)
        status[name] = f"ok: {len(new)} new since {since}" + (f", {undated} undated not listed" if undated else "")
        found += new
    found.sort(key=lambda i: -i.relevance)
    return [{"source": i.source, "title": i.title, "url": i.url, "published": i.published,
             "category": i.category} for i in found[:MAX_NEW_ITEMS]], status


def refresh(config: Settings, today: date | None = None, cache: Path | None = None) -> Guidance:
    """Find the knowledge base to assess with, and the guidance published since it. Never raises for the network:
    anything that goes wrong is said in ``info`` and ``warnings``, and the cached or bundled knowledge base is used."""
    today = today or date.today()
    cache = cache or cache_dir()
    bundled = load_kb()
    warnings: list[str] = []
    source = config.mirror or f"https://github.com/{REPOSITORY}/releases"
    checked_at = datetime.now(UTC).isoformat(timespec="seconds")
    status, reason = "up_to_date", ""
    fetched = offered = None  # the version stored in this run; the source's newest tag or version
    if config.offline:
        status, reason = "offline", "offline: nothing was fetched"
    else:
        try:
            got = _download(config.mirror)
            if got is not None:
                where, tag, algorithms, notes_bytes = got
                source, offered = where, tag or "its release"
                try:
                    fetched = _store(cache, algorithms, notes_bytes, tag)
                    offered = tag or f"version {fetched}"
                except RejectedRelease as exc:
                    status = "signature_rejected"
                    reason = f"the newest release at {where} was rejected: {exc}"
                    warnings.append(f"WARNING: knowledge-base release at {where} was NOT used: {exc}")
                except OSError as exc:  # a cache that cannot be written: the release cannot be kept or used
                    status = "fetch_failed"
                    reason = f"the release could not be stored in the cache {cache} ({exc})"
        except RejectedRelease as exc:
            status, reason = "signature_rejected", f"the newest release at {source} was rejected: {exc}"
            warnings.append(f"WARNING: {reason}; it was NOT used")
        except FetchError as exc:
            status, reason = "fetch_failed", f"the release source could not be read ({exc})"
    candidates = [c for c in _cached(cache, warnings) if _order(c[2].version) > _order(bundled.version)]
    best = max(candidates, key=lambda c: _order(c[2].version), default=None)
    if best is not None:
        release, notes, kb, algorithms_used = best
        if status == "up_to_date":
            if fetched == kb.version:
                status = "refreshed"
            else:  # the source was read, but this release did not come from it in this run
                status = "cached_newer"
                reason = (f"{source} offers {offered or 'no release'}, nothing as new as the cached release "
                          f"{kb.version}")
        kb_source, signer = "release", notes["signed"]["fingerprint"]
        sha = hashlib.sha256(algorithms_used).hexdigest()
    else:
        release, kb, kb_source, signer = None, bundled, "bundled", None
        sha = hashlib.sha256(kb_text().encode("utf-8")).hexdigest()
    info = {"status": status, "reason": reason, "source": source, "checked_at": None if config.offline else checked_at,
            "kb_source": kb_source, "kb_version": kb.version, "kb_as_of": kb.as_of, "bundled_version": bundled.version,
            "algorithms_sha256": sha, "signed_by": signer, "warnings": warnings, "source_offered": offered,
            "new_items": [], "feeds": {}, "feeds_checked": False}
    if config.feeds and not config.offline:
        info["new_items"], info["feeds"] = new_guidance(kb.as_of)
        info["feeds_checked"] = True
    return Guidance(info, kb, release, warnings)


def age_days(as_of: str, today: date) -> int | None:
    try:
        return (today - date.fromisoformat(as_of)).days
    except ValueError:
        return None


def freshness_problem(info: dict, config: Settings, today: date) -> str | None:
    """Why ``--require-fresh-guidance`` must fail this run, or None."""
    if not config.require_fresh:
        return None
    if info["status"] not in FRESH:
        return f"guidance could not be refreshed ({info['reason']})"
    age = age_days(info["kb_as_of"], today)
    if age is None or age < 0:
        return f"the knowledge base in use gives no usable date ({info['kb_as_of'] or 'none'}), so its age is unknown"
    if config.max_age_days is not None and age > config.max_age_days:
        return (f"the knowledge base in use ({info['kb_version']}, as of {info['kb_as_of'] or 'an unknown date'}) "
                f"is older than {config.max_age_days} day(s)")
    return None


def keep(guidance: Guidance, out: Path) -> None:
    """Copy the release an assessment used into the engagement, so that re-rendering reads the same files; remove
    a copy left by an earlier run when the bundled knowledge base is used."""
    dest = Path(out) / RELEASE_DIR
    if dest.is_symlink() or dest.is_file():  # never followed: only the link itself is removed
        dest.unlink()
    elif dest.exists():
        shutil.rmtree(dest)
    if guidance.release is not None:
        dest.mkdir()
        for name in ("algorithms.yaml", RELEASE_NOTES):
            shutil.copyfile(guidance.release / name, dest / name)


def replayed(out: Path, info: dict) -> KnowledgeBase:
    """The knowledge base an earlier assessment recorded in ``info``: the release kept in the engagement, verified
    again and matching the recorded digest, or the bundled one, which must also match."""
    if info.get("kb_source") == "release":
        directory = Path(out) / RELEASE_DIR
        if not (directory / "algorithms.yaml").exists():
            raise ValueError(f"{directory} is missing: the release this assessment used cannot be read again")
        try:
            _, kb, text = verify(directory)
        except RejectedRelease as exc:
            raise ValueError(f"{directory}: {exc}") from None
    else:
        kb, text = load_kb(), kb_text().encode("utf-8")
    if hashlib.sha256(text).hexdigest() != info.get("algorithms_sha256"):
        raise ValueError("the knowledge base this assessment used is not the one available now")
    return kb


_SAID = {
    "offline": "offline, so nothing was fetched",
    "fetch_failed": "the release source could not be reached",
    "signature_rejected": "the newest release failed verification and was not used",
    "cached_newer": "the source offers nothing as new as the cached release, so it was not confirmed in this run",
}


def _line(text: object) -> str:
    """Text from outside (a server's error, a feed) on one line, without control characters: no newline can start
    a new block in the report, and no escape sequence reaches a terminal."""
    return " ".join("".join(c if c.isprintable() else " " for c in str(text)).split())


def _md(text: object) -> str:
    """Feed text as plain markdown text: on one line, with link, emphasis and HTML syntax escaped."""
    return re.sub(r"([\\`*_\[\]()<>!|#])", r"\\\1", _line(text))


# A fetch error's cause, in the words the report uses, by the first pattern its text matches. The report says only
# the cause, once per cause: the full error, with its address, stays in run.json and on stderr (#128).
CERT_UNVERIFIED = "TLS certificate could not be verified"
_CAUSES = [
    (re.compile(r"HTTP Error (\d{3})"), "HTTP error {0}"),
    (re.compile(r"CERTIFICATE_VERIFY_FAILED|SSLCertVerificationError|certificate verify failed"),
     CERT_UNVERIFIED),
    (re.compile(r"no answer within|took longer than|timed? ?out", re.IGNORECASE), "timed out"),
    (re.compile(r"getaddrinfo|Name or service not known|nodename nor servname|No address associated|Temporary "
                r"failure in name resolution", re.IGNORECASE), "host name could not be resolved"),
    (re.compile(r"Connection refused|Connection reset|unreachable", re.IGNORECASE), "connection failed"),
    (re.compile(r"\bSSL|\bTLS", re.IGNORECASE), "TLS handshake failed"),
    (re.compile(r"is larger than"), "answer too large"),
    (re.compile(r"not HTTPS"), "not an HTTPS address"),
]


_ADDRESS = re.compile(r"https?://\S+?(?=: |\)|,|\s|$)")


def _without_addresses(error: str) -> str:
    """The error with its addresses taken out: a feed at /tls-news must not read as a TLS failure."""
    return _ADDRESS.sub("", error)


def fetch_cause(error: str) -> str | None:
    """The short cause of a fetch error (``FetchError``'s text, or a feed's status), or None if it is none known."""
    text = _without_addresses(error)
    for pattern, said in _CAUSES:
        if m := pattern.search(text):
            return said.format(*m.groups())
    return None


def _other(status: str) -> str:
    """An unrecognised feed error, named briefly: its text without the ``error:`` prefix and addresses."""
    text = _line(_without_addresses(status.removeprefix("error:"))).lstrip(" :")
    return "other error: " + (text[:80] + "…" if len(text) > 80 else text or "unknown")


def _failed_feeds(feeds: dict[str, str]) -> str:
    """The feeds that could not be read, one entry per cause: "TLS certificate could not be verified (7 sources:
    NCSC, NSA, …)"."""
    by_cause: dict[str, list[str]] = {}
    for name, status in feeds.items():
        if status.startswith("error"):
            by_cause.setdefault(fetch_cause(status) or _md(_other(status)), []).append(_md(name))
    return "; ".join(f"{cause} ({len(names)} source{'s' if len(names) > 1 else ''}: {', '.join(names)})"
                     for cause, names in by_cause.items())


def _link(item: dict) -> str:
    """A feed item as a markdown link, only for an http(s) address; any other is shown as text, not linked."""
    url = _line(item.get("url", ""))
    title = _md(item.get("title", "")) or "untitled"
    if urlparse(url).scheme not in ("http", "https") or " " in url:
        return f"{title} ({_md(url)})"
    return f"[{title}](<{url.replace('<', '%3C').replace('>', '%3E')}>)"


def describe(info: dict | None, run: dict, today: date) -> list[str]:
    """The report header's lines on how current the guidance is: which knowledge base, from where, how old, and
    whatever went wrong. ``info`` is ``run.json``'s ``guidance``; None for an assessment that did not refresh."""
    age = age_days(run.get("kb_as_of") or "", today)
    old = ("of unknown age" if age is None else f"dated {-age} day(s) after the assessment date {today.isoformat()}"
           if age < 0 else f"{age} day(s) old on {today.isoformat()}")
    as_of = f"knowledge base {run['kb_version']}, last checked {run.get('kb_as_of') or 'on an unknown date'} ({old})"
    if info is None:
        return [f"Guidance was not refreshed for this run (no refresh was requested): the assessment rests on {as_of}."]
    checked = (info.get("checked_at") or "")[:10]
    using = (f"the cached signed release {info['kb_version']}, signed by `{info['signed_by']}`"
             if info["kb_source"] == "release" else f"the bundled knowledge base {info['kb_version']}")
    if info["status"] == "refreshed":
        lines = [f"Guidance refreshed {checked} from {info['source']}: signed knowledge-base release, verified with "
                 f"pinned key `{info['signed_by']}`; the assessment rests on {as_of}."]
    elif info["status"] == "up_to_date":
        offered = f"its newest is {info['source_offered']}" if info.get("source_offered") else "it offers none"
        lines = [f"Guidance checked {checked} at {info['source']}: no signed release is newer than the bundled "
                 f"knowledge base ({offered}); the assessment rests on {as_of}."]
    else:
        cause = fetch_cause(info["reason"]) if info["status"] == "fetch_failed" else None
        lines = [f"Guidance was NOT refreshed ({_SAID.get(info['status'], info['status'])}: "
                 f"{cause + '; the full error is in run.json' if cause else _md(info['reason'])}). "
                 f"Fell back to {using}; the assessment rests on {as_of}."]
    lines = [_line(line) for line in lines]
    lines += [f"**{_md(w)}**" for w in info.get("warnings") or []]
    if info.get("feeds_checked"):
        failed = _failed_feeds(info.get("feeds") or {})
        items = info.get("new_items") or []
        lines.append("\n".join([
            f"New guidance, not yet applied: {len(items)} item(s) published since {run.get('kb_as_of')} "
            "(rules-based, unreviewed; they change no score until a signed release includes them)."
            + (f" Feeds not read: {failed}; the full errors are in run.json." if failed else ""),
            *(f"- {_md(i['source'])}: {_link(i)} {_md(i['published'])}" for i in items)]))
    elif info["status"] != "offline":
        lines.append("Guidance feeds were not checked for new items (turned off in the manifest).")
    return lines


PUBLISHER = "kb-publisher"  # the signer id in a release published from the bundled knowledge base
PUBLISH_PACK = "qsentinel-kb-publish"  # bound into the signature in place of an intel pack's id


def publish(dest: Path, key_path: Path, by: str) -> dict:
    """Sign the bundled ``algorithms.yaml`` as a knowledge-base release in ``dest`` (``algorithms.yaml`` and
    ``kb_release.json``), in the format ``intel release`` writes and ``intel verify-release`` checks, to upload as
    the GitHub release ``kb-<version>``. The key's fingerprint must be pinned in ``kb_signing_keys.yaml`` for
    assessments to use it. Refuses to overwrite files already in ``dest``."""
    return sign_release(dest, kb_text(), key_path, by)


def sign_release(dest: Path, text: str, key_path: Path, by: str) -> dict:
    """Sign the knowledge base ``text`` (an ``algorithms.yaml``) as a release in ``dest``; see ``publish``."""
    from .. import reviewers
    from .proposals import _check_dest, _notes_digest, _write

    if not by.strip():
        raise ValueError("a release needs the name of the person or workflow publishing it")
    dest = Path(dest)
    _check_dest(dest, force=False)
    key = reviewers._private(key_path)
    public = reviewers.public_key_of(key_path)
    fp = reviewers.fingerprint(public)
    algorithms = text.encode("utf-8")
    kb = load_kb(text)
    if problem := as_of_problem(kb.as_of):
        raise ValueError(f"the knowledge base cannot be published: {problem}")
    notes: dict = {"version": kb.version, "base_version": kb.version, "released_by": by,
                   "released_at": datetime.now(UTC).isoformat(timespec="seconds"), "changes": [],
                   "pending_not_included": 0, "published_from": "bundled knowledge base"}
    line = {"event": "release", "version": kb.version, "algorithms_sha256": hashlib.sha256(algorithms).hexdigest(),
            "notes_sha256": _notes_digest(notes), "reviewer": PUBLISHER, "role": "knowledge", "by": by,
            "at": notes["released_at"], "pack": PUBLISH_PACK, "root": fp}
    signer = reviewers.Signer(reviewers.Reviewer(id=PUBLISHER, name=by, roles=["knowledge"], public_key=public),
                              key, PUBLISH_PACK)
    line["sig"] = signer.sign(line)
    notes["signed"] = {"pack": PUBLISH_PACK, "root": fp, "reviewer": PUBLISHER, "public_key": public,
                       "fingerprint": fp, "line": line}
    dest.mkdir(parents=True, exist_ok=True)
    _write(dest / "algorithms.yaml", algorithms)
    _write(dest / RELEASE_NOTES, (json.dumps(notes, indent=2) + "\n").encode("utf-8"))
    read_release(dest)  # what assessments will check, checked here before anything is uploaded
    if fp not in trusted_keys():
        notes["warning"] = (f"key {fp} is not pinned in {KEYS_FILE}: assessments will refuse this release until "
                            "a reviewed change pins it")
    return notes
