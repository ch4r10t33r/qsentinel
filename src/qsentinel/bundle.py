"""Pack the evidence into one file, ship it out of the client network, and verify it on arrival.

The collector only ever makes an outbound HTTPS PUT (to a pre-signed object-store URL, for
example), so nothing has to be opened inbound. Every file is hashed, and with a shared key the
index is authenticated, so a bundle altered in transit is refused.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import tarfile
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from . import __version__

REQUIRED = ["manifest.yaml", "observations.jsonl", "coverage.json"]
OPTIONAL = ["agent_log.jsonl"]
INDEX = "bundle.json"


def _mac(index: dict, key: str) -> str:
    return hmac.new(key.encode(), json.dumps(index, sort_keys=True).encode(), hashlib.sha256).hexdigest()


def pack(out: Path, dest: Path, key: str | None = None) -> Path:
    out = Path(out)
    names = REQUIRED + [n for n in OPTIONAL if (out / n).exists()]
    index = {
        "tool_version": __version__,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "files": {n: hashlib.sha256((out / n).read_bytes()).hexdigest() for n in names},
    }
    envelope = json.dumps({"index": index, "hmac": _mac(index, key) if key else None}).encode()
    with tarfile.open(dest, "w:gz") as tar:
        info = tarfile.TarInfo(INDEX)
        info.size = len(envelope)
        tar.addfile(info, io.BytesIO(envelope))
        for name in names:
            tar.add(out / name, arcname=name)
    return Path(dest)


def unpack(src: Path, out: Path, key: str | None = None) -> list[str]:
    """Verify and extract a bundle. Raises ValueError if anything does not check out."""
    with tarfile.open(src, "r:gz") as tar:
        def read(name: str) -> bytes:
            try:
                member = tar.extractfile(name)
            except KeyError:
                member = None
            if member is None:
                raise ValueError(f"bundle is missing {name}")
            return member.read()

        envelope = json.loads(read(INDEX))
        index = envelope["index"]
        if key and not hmac.compare_digest(envelope.get("hmac") or "", _mac(index, key)):
            raise ValueError("bundle signature does not match: wrong key, or the bundle was altered")
        # Only known file names are ever written, so a crafted archive cannot place files elsewhere.
        unexpected = set(index["files"]) - set(REQUIRED + OPTIONAL)
        missing = set(REQUIRED) - set(index["files"])
        if unexpected or missing:
            raise ValueError(f"bundle index is not valid (unexpected: {sorted(unexpected)}, missing: {sorted(missing)})")
        contents = {name: read(name) for name in index["files"]}
        for name, data in contents.items():
            if hashlib.sha256(data).hexdigest() != index["files"][name]:
                raise ValueError(f"{name} does not match its recorded hash: the bundle was altered")
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    for name, data in contents.items():
        (out / name).write_bytes(data)
    return sorted(contents)


def ship(bundle: Path, url: str) -> None:
    """Upload with an HTTP PUT. HTTPS only, except to localhost for testing."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" and parsed.hostname not in ("localhost", "127.0.0.1"):
        raise ValueError("refusing to ship evidence over an unencrypted connection")
    request = urllib.request.Request(
        url, data=Path(bundle).read_bytes(), method="PUT", headers={"Content-Type": "application/gzip"}
    )
    with urllib.request.urlopen(request, timeout=120):
        pass
