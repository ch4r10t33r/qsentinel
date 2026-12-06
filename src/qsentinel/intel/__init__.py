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
    r"|mailing list|(?:re)?charter(?:ed|ing)?|BOF|virtual meeting|meeting (?:materials|request|notes)|cancell?ed"
    r"|WG action|area directors?|liaison statement)\b|\bIETF \d+\b",
    re.IGNORECASE,
)
# Fields that borrow post-quantum words ("plausibly post-quantum", "from lattices") without being about the
# algorithms a migration replaces or adopts. A title on one of these is another field's paper.
OFF_TOPIC = re.compile(
    r"\bhomomorphic|\bFHE\b|\bzero[- ]knowledge|\bzk-?\w*|\bS[NT]ARKs?\b|\bsuccinct (?:non-interactive )?arguments?"
    r"|\bmulti-?party computation|\bMPC\b|\bblockchains?\b|\bsmart contracts?|\bvoting\b|\bprivate set intersection"
    r"|\boblivious (?:transfer|RAM)|\bgarbled|\bfunctional encryption|\bdifferential privacy|\bring signatures?",
    re.IGNORECASE,
)
# What changes a migration: a standard, a deadline, a deprecation. Counts only for an item already about post-quantum.
GUIDANCE = re.compile(
    r"\b(?:standards?|standardi[sz]ed|FIPS|RFC|draft|guidance|advisory|deadlines?|timelines?|roadmap|migrat\w*"
    r"|transition\w*|deprecat\w*|disallow\w*|withdraw\w*|adopted|approved|final(?:i[sz]ed)?)\b",
    re.IGNORECASE,
)
CATEGORIES = ("guidance", "research", "off_topic", "administrative", "unrelated")


def classify(title: str, summary: str) -> tuple[str, float]:
    """(category, score) for a feed item, from what its title and summary are about, not only which words occur.

    The score ranks items: a post-quantum term in the title counts most, one in the summary less, supporting
    terms (lattice, isogeny) only add to them. An item whose title is on another field that borrows the words
    is ``off_topic``, whatever it scores; group housekeeping is ``administrative`` whatever it scores; an item about
    post-quantum that names a standard, deadline or deprecation is ``guidance``, others ``research``.
    """
    strong_title, strong_summary = bool(STRONG.search(title)), bool(STRONG.search(summary))
    score = 3 * strong_title + 2 * strong_summary + 1 * bool(SUPPORTING.search(title)) + 0.5 * bool(SUPPORTING.search(summary))
    if strong_title or strong_summary:
        score += 1 * bool(GUIDANCE.search(title))
    if ADMINISTRATIVE.search(title):
        return "administrative", score
    if OFF_TOPIC.search(title):
        return "off_topic", score
    if score < 2:
        return "unrelated", score
    return ("guidance" if GUIDANCE.search(title) and (strong_title or strong_summary) else "research"), score


def relevance(title: str, summary: str) -> float:
    """The ranking score alone (see ``classify``)."""
    return classify(title, summary)[1]


_TAG = re.compile(r"<[^>]+>")
MAX_ITEMS = 25  # per feed and sync, the highest ranked


def default_sources() -> list[dict]:
    return yaml.safe_load(resources.files(__package__).joinpath("sources.yaml").read_text(encoding="utf-8"))["sources"]


def _text(node, *names: str) -> str:
    for child in node:
        if child.tag.rsplit("}", 1)[-1] in names and (child.text or child.get("href")):
            return (child.text or child.get("href")).strip()
    return ""


def parse_feed(xml_text: str, source: str, min_score: float = 2, drop_administrative: bool = False,
               max_items: int | None = None) -> list[IntelItem]:
    """Parse RSS or Atom, classify each item and keep the relevant ones, best first.

    The default ``min_score`` keeps an item with a post-quantum term anywhere; supporting terms
    alone never pass. A research feed sets 3: the title must name a post-quantum term, or a
    supporting term that the summary confirms is post-quantum. Items on other fields that borrow
    the words (``off_topic``) are never kept, nor housekeeping when ``drop_administrative`` is set.
    ``max_items`` keeps only the highest ranked, so one noisy feed cannot flood the analyst.
    """
    items = []
    for node in ElementTree.fromstring(xml_text).iter():
        if node.tag.rsplit("}", 1)[-1] not in ("item", "entry"):
            continue
        title = _text(node, "title")
        summary = html.unescape(_TAG.sub(" ", html.unescape(_text(node, "description", "summary", "content"))))
        summary = " ".join(summary.split())[:500]
        url = _text(node, "link", "id")
        category, score = classify(title, summary)
        if category == "off_topic" or (drop_administrative and category == "administrative"):
            continue
        if url and score >= min_score:
            items.append(IntelItem(
                source=source, title=title, url=url,
                published=_text(node, "pubDate", "updated", "published", "date"), summary=summary,
                category=category, relevance=score,
            ))
    items.sort(key=lambda i: -i.relevance)  # stable: equal scores keep the feed's order
    return items[:max_items] if max_items is not None else items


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


def _admit(new: list[IntelItem], cap: int) -> list[IntelItem]:
    """The new items a sync keeps: every guidance item, then the best ranked others up to ``cap`` in all.

    The cap counts only items not already in the pack, so items it holds back are not recorded as seen and
    are offered again at the next sync while the feed still lists them; a feed's best items, already kept,
    never crowd them out for good. Guidance is never held back.
    """
    guidance = [i for i in new if i.category == "guidance"]
    rest = sorted((i for i in new if i.category != "guidance"), key=lambda i: -i.relevance)
    return guidance + rest[:max(cap - len(guidance), 0)]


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
        new = _admit([i for i in found if i.url not in known], src.get("max_items", MAX_ITEMS))
        known.update({i.url: i for i in new})
        held = sum(i.url not in known for i in found)
        status[src["name"]] = f"ok: {len(found)} relevant, {len(new)} new" + (f", {held} held back by max_items" if held else "")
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
