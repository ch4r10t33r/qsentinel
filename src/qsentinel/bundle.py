"""Pack the evidence into one file, ship it out of the client network, and verify it on arrival.

The collector only ever makes an outbound HTTPS PUT (to a pre-signed object-store URL, for
example), so nothing has to be opened inbound. Every file is hashed, and with a shared key the
index is authenticated, so a bundle altered in transit is refused.

The signature is HMAC-SHA256. With a key of at least 256 bits it stays secure against a quantum
computer (Grover's search only halves the effective key length), so shorter keys are refused when
signing; bundles signed with a shorter key before that rule can still be read, with a warning.
"""

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import ssl
import tarfile
import time
import urllib.error
import urllib.parse
import urllib.request
import warnings
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

from . import __version__, net
from .agents import redact_log, unredacted_lines
from .manifest import load_manifest

REQUIRED = ["manifest.yaml", "observations.jsonl", "coverage.json"]
OPTIONAL = ["agent_log.jsonl"]
AGENT_LOG = "agent_log.jsonl"  # carried redacted unless the manifest sets bundle.include_agent_transcripts
INDEX = "bundle.json"
INDEX_LIMIT = 1024 * 1024  # what may be inflated before the signature is checked
MIN_KEY_BYTES = 32  # 256 bits: HMAC-SHA256 keeps 128-bit security even against Grover's search
MAKE_KEY = 'python -c "import secrets; print(secrets.token_urlsafe(32))"'
PQ_OPENSSL = (3, 5)  # the first OpenSSL that offers the hybrid ML-KEM key exchange


def key_problem(key: str) -> str | None:
    """Why ``key`` is too weak to sign bundles with, or None."""
    size = len(key.encode())
    if size >= MIN_KEY_BYTES:
        return None
    return f"bundle keys must be at least {MIN_KEY_BYTES} bytes (this one is {size}); generate one with: {MAKE_KEY}"


def _mac(index: dict, key: str) -> str:
    return hmac.new(key.encode(), json.dumps(index, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def pack(out: Path, dest: Path, key: str | None = None) -> Path:
    if key is not None and (problem := key_problem(key)):
        raise ValueError(problem)
    out = Path(out)
    names = REQUIRED + [n for n in OPTIONAL if (out / n).exists()]
    data = {n: (out / n).read_bytes() for n in names}
    now = datetime.now(UTC)
    index: dict = {
        "tool_version": __version__,
        "created": now.isoformat(timespec="microseconds"),  # orders deliveries: see intake
    }
    if AGENT_LOG in data:
        # The model's replies quote client source. Only metadata leaves unless the engagement opts in.
        full = load_manifest(out / "manifest.yaml").bundle.include_agent_transcripts
        if not full:
            data[AGENT_LOG] = redact_log(data[AGENT_LOG].decode(errors="replace")).encode()
        index["agent_log"] = "full" if full else "redacted"
    index["files"] = {n: hashlib.sha256(b).hexdigest() for n, b in data.items()}
    envelope = json.dumps({"index": index, "hmac": _mac(index, key) if key else None}).encode()
    with tarfile.open(dest, "w:gz") as tar:
        for name, body in [(INDEX, envelope), *data.items()]:
            info = tarfile.TarInfo(name)
            info.size, info.mtime, info.mode = len(body), int(now.timestamp()), 0o644
            tar.addfile(info, io.BytesIO(body))
    return Path(dest)


class _Capped:
    """The inflated stream, refusing to yield more than ``limit`` bytes: a small gzip can expand without bound."""

    def __init__(self, raw: gzip.GzipFile, limit: int) -> None:
        self.raw, self.limit = raw, limit

    def read(self, n: int = -1) -> bytes:
        want = self.limit + 1 if n < 0 else min(n, self.limit + 1)
        data = self.raw.read(want)
        if len(data) > self.limit:
            raise ValueError("bundle expands beyond its size limit")
        self.limit -= len(data)
        return data


def verify(src: Path | BinaryIO, key: str | None = None, limit: int | None = None) -> tuple[dict, dict[str, bytes]]:
    """Read and verify a bundle without writing anything; return its index and file contents.

    The archive is read as a stream and the index must come first (``pack`` puts it there), so the
    signature is checked before any evidence is inflated. ``limit`` caps the inflated size after that.
    Raises ValueError if anything does not check out.
    """
    envelope, contents = open_bundle(src, key, limit)
    return envelope["index"], contents


def open_bundle(src: Path | BinaryIO, key: str | None = None,
                limit: int | None = None) -> tuple[dict, dict[str, bytes]]:
    """``verify``, returning the signed envelope (index and signature) to keep beside the evidence."""
    with gzip.open(src, "rb") as raw:
        capped = _Capped(raw, INDEX_LIMIT)
        try:
            with tarfile.open(fileobj=capped, mode="r|") as tar:  # type: ignore[call-overload]
                return _read(tar, capped, key, limit)
        except (tarfile.TarError, OSError, EOFError, KeyError, TypeError, UnicodeDecodeError) as exc:
            raise ValueError(f"bundle is not a valid archive: {type(exc).__name__}") from None


def _read(tar: tarfile.TarFile, capped: _Capped, key: str | None, limit: int | None) -> tuple[dict, dict[str, bytes]]:
    def read(member: tarfile.TarInfo | None, name: str) -> bytes:
        # Only regular files with known names are read, so a crafted archive cannot point elsewhere.
        if member is None or member.name != name or not member.isfile():
            raise ValueError(f"bundle is missing {name} or holds something else in its place")
        f = tar.extractfile(member)
        assert f is not None  # a regular file always has data
        return f.read()

    envelope = json.loads(read(tar.next(), INDEX))
    index = envelope["index"]
    if key and not hmac.compare_digest(envelope.get("hmac") or "", _mac(index, key)):
        raise ValueError("bundle signature does not match: wrong key, or the bundle was altered")
    if key and (problem := key_problem(key)):  # still read, so evidence signed before the rule is not lost
        warnings.warn(f"this bundle's signature is weak: {problem}", stacklevel=3)
    unexpected = set(index["files"]) - set(REQUIRED + OPTIONAL)
    missing = set(REQUIRED) - set(index["files"])
    if unexpected or missing:
        raise ValueError(f"bundle index is not valid (unexpected: {sorted(unexpected)}, missing: {sorted(missing)})")
    remaining = limit if limit is not None else 1 << 62
    capped.limit = remaining  # bounds headers too; the stream may already hold a little read-ahead
    contents: dict[str, bytes] = {}
    while (member := tar.next()) is not None:  # not `for`: that would start again at the index
        if member.name not in index["files"] or member.name in contents:
            raise ValueError(f"bundle holds {member.name!r}, which its index does not list once")
        remaining -= member.size
        if remaining < 0:
            raise ValueError("bundle expands beyond its size limit")
        contents[member.name] = read(member, member.name)
    for name in index["files"]:
        data = contents.get(name)
        if data is None:
            raise ValueError(f"bundle is missing {name}")
        if hashlib.sha256(data).hexdigest() != index["files"][name]:
            raise ValueError(f"{name} does not match its recorded hash: the bundle was altered")
    # The index's word for how the agent log was packed is checked, not trusted: whoever holds the key could
    # sign "redacted" over a log that quotes client source.
    form = index.get("agent_log")
    if form not in (None, "full", "redacted"):
        raise ValueError(f"bundle index gives the agent log an unknown form: {form!r}")
    if form == "redacted" and AGENT_LOG in contents and (bad := unredacted_lines(contents[AGENT_LOG].decode("utf-8"))):
        raise ValueError(f"bundle says its agent log is redacted, but {bad} line(s) of it are not")
    return envelope, contents


def unpack(src: Path, out: Path, key: str | None = None) -> list[str]:
    """Verify and extract a bundle, keeping its signed index as ``bundle.json``: the assessment reads from it
    how the agent log travelled. Raises ValueError if anything does not check out."""
    envelope, contents = open_bundle(src, key)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for name, data in contents.items():
        (out / name).write_bytes(data)
    (out / INDEX).write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    return sorted([*contents, INDEX])


def transcripts(out: Path) -> str | None:
    """How the agent log left the client network, "full" or "redacted", or would leave it, "full when packed"
    or "redacted when packed"; None if there is none.

    Read from the signed index kept by ``unpack`` and the intake: a bundle from before the index recorded
    it carried the log whole. In a collect directory, which has no index, from what ``pack`` would do.
    """
    out = Path(out)
    if (out / INDEX).exists():
        index = json.loads((out / INDEX).read_text(encoding="utf-8"))["index"]
        return index.get("agent_log") or ("full" if AGENT_LOG in index["files"] else None)
    if not (out / AGENT_LOG).exists():
        return None
    full = load_manifest(out / "manifest.yaml").bundle.include_agent_transcripts
    return f"{'full' if full else 'redacted'} when packed"


# How long, in total, ``ship`` keeps retrying while the intake is busy with this engagement. An assessment with
# the LLM allowed can take many minutes; past this the collector gives up, and its next scheduled run delivers.
BUSY_WAIT = 900


class StillBusy(urllib.error.HTTPError):
    """The intake stayed busy with this engagement for longer than ``ship`` was allowed to wait."""


def ship(bundle: Path, url: str, attempts: int | None = None, max_wait: float = 120,
         busy_wait: float = BUSY_WAIT) -> None:
    """Upload with an HTTP PUT. HTTPS only, and TLS 1.3 only, except to localhost for testing.

    A 503 (the intake is busy with this engagement) is retried after its Retry-After (at most ``max_wait``
    seconds each time) until ``busy_wait`` seconds of waiting in all, or ``attempts`` uploads if given, then
    raises StillBusy, saying the next scheduled run will deliver. Sending the same bundle again is safe: the
    intake answers 200 for the bundle it last accepted.
    """
    if attempts is not None and attempts < 1:  # 0 would return having sent nothing, which reads as delivered
        raise ValueError(f"attempts must be at least 1, not {attempts}")
    if busy_wait < 0:
        raise ValueError(f"busy_wait must not be negative, not {busy_wait}")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" and parsed.hostname not in ("localhost", "127.0.0.1"):
        raise ValueError("refusing to ship evidence over an unencrypted connection")
    context = None
    if parsed.scheme == "https":
        context = net.client_context(minimum=ssl.TLSVersion.TLSv1_3)  # the OS trust store, as every fetch (#128)
        if ssl.OPENSSL_VERSION_INFO < PQ_OPENSSL:  # the server decides, but it can only pick what is offered
            warnings.warn(f"{ssl.OPENSSL_VERSION} cannot offer post-quantum key exchange (OpenSSL 3.5 or later "
                          "can): this upload's key exchange is classical", stacklevel=2)
    data = Path(bundle).read_bytes()
    waited, sent = 0.0, 0
    while True:
        request = urllib.request.Request(url, data=data, method="PUT", headers={"Content-Type": "application/gzip"})
        sent += 1
        try:
            with urllib.request.urlopen(request, timeout=120, context=context):
                return
        except urllib.error.HTTPError as exc:
            if exc.code != 503:
                raise
            told = exc.headers.get("Retry-After", "")
            wait = min(float(told) if told.isdigit() else 30, max_wait)
            if sent == attempts or waited + wait > busy_wait:
                raise StillBusy(url, 503, f"the intake was still busy with this engagement after {waited:.0f}s of "
                                f"retrying; {Path(bundle).name} was not delivered. The next scheduled run will "
                                "deliver a newer bundle, which supersedes this one", exc.headers, None) from None
            time.sleep(wait)
            waited += wait
