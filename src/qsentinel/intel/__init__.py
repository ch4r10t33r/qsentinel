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
from datetime import UTC, datetime
from html.parser import HTMLParser
from importlib import resources
from pathlib import Path
from urllib.parse import urljoin

import yaml
from defusedxml import ElementTree

from ..models import IntelItem

# Terms that mean post-quantum on their own, and terms that only support it (lattices and
# cryptanalysis are also about homomorphic encryption, zero knowledge and classical attacks).
STRONG = re.compile(
    r"\bpost[- ]?quantum\b|\bquantum[- ](?:safe|resistant|secure|proof|threat|attack|computers?)\b|\bPQC\b|\bCRQC\b"
    r"|\bML-KEM|\bML-DSA|\bSLH-DSA|\bFN-DSA|\bHQC\b|\bKyber|\bDilithium|\bSPHINCS|\bFIPS[- ]20[3-6]\b"
    r"|\bCNSA 2\.0|\bharvest[- ]now|\bShor'?s algorithm|\bcrypto(?:graphic)?[- ]?agil",
    re.IGNORECASE,
)
SUPPORTING = re.compile(
    r"\blattice|\bisogen|\bhash-based signature|\bkey encapsulation|\bKEMs?\b|\bcryptanalys"
    r"|\bhybrid key (?:exchange|establishment)|\bquantum computing\b",
    re.IGNORECASE,
)
# Standards-body feeds mix guidance with group housekeeping; these titles are never guidance.
ADMINISTRATIVE = re.compile(
    r"\b(?:interim|agenda|minutes|bluesheets?|proceedings|slides|session requests?|milestones?|chairs?|secretar(?:y|ies)"
    r"|mailing list|charter|BOF|virtual meeting|meeting (?:materials|request|notes))\b|\bIETF \d+\b",
    re.IGNORECASE,
)


def relevance(title: str, summary: str) -> float:
    """Score an item: a post-quantum term in the title counts most, supporting terms only add to it."""
    return (3 * bool(STRONG.search(title)) + 2 * bool(STRONG.search(summary))
            + 1 * bool(SUPPORTING.search(title)) + 0.5 * bool(SUPPORTING.search(summary)))


_TAG = re.compile(r"<[^>]+>")


def default_sources() -> list[dict]:
    return yaml.safe_load(resources.files(__package__).joinpath("sources.yaml").read_text(encoding="utf-8"))["sources"]


def _text(node, *names: str) -> str:
    for child in node:
        if child.tag.rsplit("}", 1)[-1] in names and (child.text or child.get("href")):
            return (child.text or child.get("href")).strip()
    return ""


def parse_feed(xml_text: str, source: str, min_score: float = 2, drop_administrative: bool = False) -> list[IntelItem]:
    """Parse RSS or Atom and keep only items relevant to post-quantum migration.

    The default ``min_score`` keeps an item with a post-quantum term anywhere; supporting terms
    alone never pass. A research feed sets 3: the title must name a post-quantum term, or a
    supporting term that the summary confirms is post-quantum.
    """
    items = []
    for node in ElementTree.fromstring(xml_text).iter():
        if node.tag.rsplit("}", 1)[-1] not in ("item", "entry"):
            continue
        title = _text(node, "title")
        summary = html.unescape(_TAG.sub(" ", html.unescape(_text(node, "description", "summary", "content"))))
        summary = " ".join(summary.split())[:500]
        url = _text(node, "link", "id")
        if drop_administrative and ADMINISTRATIVE.search(title):
            continue
        if url and relevance(title, summary) >= min_score:
            items.append(IntelItem(
                source=source, title=title, url=url,
                published=_text(node, "pubDate", "updated", "published", "date"), summary=summary,
            ))
    return items


class _LinkParser(HTMLParser):
    """Collects (href, text, date) for anchors, taking the first <time datetime> after each one."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[list[str]] = []
        self._open: list[str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "a" and values.get("href"):
            self._open = [values["href"] or "", "", ""]
        elif tag == "time" and self.links and not self.links[-1][2]:
            self.links[-1][2] = values.get("datetime") or ""

    def handle_data(self, data: str) -> None:
        if self._open is not None:
            self._open[1] += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._open is not None:
            self.links.append(self._open)
            self._open = None


def parse_links(html_text: str, source: str, base_url: str, link_pattern: str) -> list[IntelItem]:
    """For publishers without a feed: every link whose address matches ``link_pattern`` is an item.

    Used for sources whose every publication is relevant (such as CIRG statements), so the
    keyword filter is not applied.
    """
    parser = _LinkParser()
    parser.feed(html_text)
    pattern = re.compile(link_pattern)
    items: dict[str, IntelItem] = {}
    for href, text, published in parser.links:
        title = " ".join(html.unescape(text).split())
        if pattern.search(href) and title:
            url = urljoin(base_url, href)
            items.setdefault(url, IntelItem(source=source, title=title[:300], url=url, published=published))
    return list(items.values())


def _fetch(src: dict) -> list[IntelItem]:
    request = urllib.request.Request(src["url"], headers={"User-Agent": "qsentinel-intel/0.1"})
    with urllib.request.urlopen(request, timeout=20) as response:
        text = response.read().decode("utf-8", errors="replace")
    if src.get("kind", "feed") == "html":
        return parse_links(text, src["name"], src["url"], src["link_pattern"])
    return parse_feed(text, src["name"], src.get("min_score", 2), src.get("drop_administrative", False))


def sync(out: Path, sources: list[dict] | None = None) -> dict[str, str]:
    """Fetch every source, merge new items into ``intel.jsonl``. Returns per-source status."""
    out.mkdir(parents=True, exist_ok=True)
    known = {i.url: i for i in load(out)}
    status = {}
    for src in sources or default_sources():
        try:
            found = _fetch(src)
        except Exception as exc:  # one dead feed must not block the others, but must be visible
            status[src["name"]] = f"error: {exc}"
            continue
        new = [i for i in found if i.url not in known]
        known.update({i.url: i for i in new})
        status[src["name"]] = f"ok: {len(found)} relevant, {len(new)} new"
    (out / "intel.jsonl").write_text("".join(i.model_dump_json() + "\n" for i in known.values()), encoding="utf-8")
    synced_at = datetime.now(UTC).isoformat(timespec="seconds")
    (out / "sync_status.json").write_text(json.dumps({"synced_at": synced_at, "sources": status}, indent=2), encoding="utf-8")
    return status


def last_synced(directory: Path) -> str | None:
    """When the intel pack was last refreshed, so a report can say how current its context is."""
    path = Path(directory) / "sync_status.json"
    if not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8")).get("synced_at")


def load(directory: Path) -> list[IntelItem]:
    path = Path(directory) / "intel.jsonl"
    if not path.exists():
        return []
    return [IntelItem.model_validate_json(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
