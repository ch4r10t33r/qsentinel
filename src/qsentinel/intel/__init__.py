"""Guidance intelligence: keeps assessments aware of what NCSC, NSA, NIST, the IETF/IRTF and
researchers have published.

Runs centrally (it needs the internet; client deployments may be air-gapped) and produces a
dated intel pack that ships to assessments alongside the knowledge base.
"""

from __future__ import annotations

import html
import json
import re
import urllib.request
from importlib import resources
from pathlib import Path

import yaml
from defusedxml import ElementTree

from ..models import IntelItem

RELEVANT = re.compile(
    r"post[- ]quantum|quantum[- ](safe|resistant|secure|computing|threat)|\bPQC\b|crypto[- ]?agil"
    r"|ML-KEM|ML-DSA|SLH-DSA|FN-DSA|HQC|Kyber|Dilithium|FIPS 20[3-6]|CNSA|harvest now"
    r"|lattice|isogen|hash-based signature|key encapsulation|cryptanalysis",
    re.IGNORECASE,
)
_TAG = re.compile(r"<[^>]+>")


def default_sources() -> list[dict]:
    return yaml.safe_load(resources.files(__package__).joinpath("sources.yaml").read_text())["sources"]


def _text(node, *names: str) -> str:
    for child in node:
        if child.tag.rsplit("}", 1)[-1] in names and (child.text or child.get("href")):
            return (child.text or child.get("href")).strip()
    return ""


def parse_feed(xml_text: str, source: str) -> list[IntelItem]:
    """Parse RSS or Atom and keep only items relevant to post-quantum migration."""
    items = []
    for node in ElementTree.fromstring(xml_text).iter():
        if node.tag.rsplit("}", 1)[-1] not in ("item", "entry"):
            continue
        title = _text(node, "title")
        summary = html.unescape(_TAG.sub(" ", html.unescape(_text(node, "description", "summary", "content"))))
        summary = " ".join(summary.split())[:500]
        url = _text(node, "link", "id")
        if url and RELEVANT.search(f"{title} {summary}"):
            items.append(IntelItem(
                source=source, title=title, url=url,
                published=_text(node, "pubDate", "updated", "published", "date"), summary=summary,
            ))
    return items


def sync(out: Path, sources: list[dict] | None = None) -> dict[str, str]:
    """Fetch every source, merge new items into ``intel.jsonl``. Returns per-source status."""
    out.mkdir(parents=True, exist_ok=True)
    known = {i.url: i for i in load(out)}
    status = {}
    for src in sources or default_sources():
        try:
            request = urllib.request.Request(src["url"], headers={"User-Agent": "qsentinel-intel/0.1"})
            with urllib.request.urlopen(request, timeout=20) as response:
                found = parse_feed(response.read().decode("utf-8", errors="replace"), src["name"])
        except Exception as exc:  # one dead feed must not block the others, but must be visible
            status[src["name"]] = f"error: {exc}"
            continue
        new = [i for i in found if i.url not in known]
        known.update({i.url: i for i in new})
        status[src["name"]] = f"ok: {len(found)} relevant, {len(new)} new"
    (out / "intel.jsonl").write_text("".join(i.model_dump_json() + "\n" for i in known.values()))
    (out / "sync_status.json").write_text(json.dumps(status, indent=2))
    return status


def load(directory: Path) -> list[IntelItem]:
    path = Path(directory) / "intel.jsonl"
    if not path.exists():
        return []
    return [IntelItem.model_validate_json(line) for line in path.read_text().splitlines() if line]
