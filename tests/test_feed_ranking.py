"""Guidance feeds are classified and ranked, not keyword-matched (#18)."""

import io
import json

from qsentinel import intel
from qsentinel.intel import classify, parse_feed


def rss(*items: tuple[str, str]) -> str:
    body = "".join(f"<item><title>{t}</title><link>https://example.org/{n}</link><description>{d}</description></item>"
                   for n, (t, d) in enumerate(items))
    return f"<rss><channel>{body}</channel></rss>"


def test_eprint_papers_on_other_fields_are_dropped_even_when_their_abstract_says_post_quantum():
    """ePrint abstracts on zero knowledge, FHE and MPC routinely call their schemes "plausibly post-quantum".
    A keyword filter keeps them; they say nothing about the algorithms a client migrates from or to."""
    feed = rss(
        ("Lattice-based zero-knowledge arguments for circuit satisfiability", "Our scheme is plausibly post-quantum secure."),
        ("Faster lattice bootstrapping for FHE", "Post-quantum homomorphic encryption at scale."),
        ("Post-quantum secure blockchain consensus", "We replace ECDSA with ML-DSA in a ledger."),
        ("Efficient MPC from lattices", "Multi-party computation with post-quantum security."),
        ("Side-channel analysis of ML-KEM decapsulation", "We recover keys from power traces."),
        ("A note on isogeny walks", "Consequences for post-quantum key exchange."),
    )
    kept = [i.title for i in parse_feed(feed, "IACR ePrint", min_score=3)]
    assert kept == ["Side-channel analysis of ML-KEM decapsulation", "A note on isogeny walks"]


def test_ietf_group_housekeeping_is_dropped_and_document_progress_is_kept():
    """Datatracker feeds for PQUIP and CFRG mostly announce meetings, charters and liaison statements. Only a
    document's progress (adoption, last call, publication) changes what clients should do."""
    feed = rss(
        ("Meeting cancelled: pquip", "Post-Quantum Use In Protocols."),
        ("Rechartered: Post-Quantum Use In Protocols (pquip)", "Post-quantum work items."),
        ("Session request for IETF 126: cfrg", "Post-quantum cryptography research group."),
        ("Liaison statement from ETSI on quantum-safe cryptography", "Post-quantum liaison."),
        ("Area directors changed for pquip", "Post-Quantum Use In Protocols."),
        ("Adopted draft-ietf-pquip-pqc-engineers", "Post-quantum cryptography for engineers."),
        ("WG Last Call: draft-irtf-cfrg-hybrid-kems", "Hybrid key encapsulation with ML-KEM."),
    )
    kept = {i.title for i in parse_feed(feed, "IETF PQUIP", drop_administrative=True)}
    assert kept == {"Adopted draft-ietf-pquip-pqc-engineers", "WG Last Call: draft-irtf-cfrg-hybrid-kems"}


def test_each_item_is_classified_so_a_reader_sees_why_it_is_there():
    """The category travels with the item: guidance changes the knowledge base, research is context."""
    assert classify("NIST finalises FIPS 206", "FN-DSA standard published.")[0] == "guidance"
    assert classify("Side-channel attack on ML-KEM", "Power analysis of decapsulation.")[0] == "research"
    assert classify("Minutes for IETF 125: pquip", "Post-quantum session minutes.")[0] == "administrative"
    assert classify("Lattice zero-knowledge proofs", "Post-quantum secure.")[0] == "off_topic"
    assert classify("New lattice standard for chip metrology", "Materials science.")[0] == "unrelated"


def test_items_are_ranked_and_a_noisy_feed_keeps_only_its_best():
    """A standard announced on a busy day must not be crowded out by fifty passing mentions."""
    noise = [(f"Talk {n} on post-quantum cryptography", "A post-quantum talk.") for n in range(30)]
    feed = rss(*noise, ("NIST approves FIPS 204 revision", "ML-DSA standard updated with a new parameter set."))
    items = parse_feed(feed, "NIST", max_items=5)
    assert len(items) == 5
    assert items[0].title == "NIST approves FIPS 204 revision" and items[0].category == "guidance"
    assert [i.relevance for i in items] == sorted((i.relevance for i in items), reverse=True)


def test_sync_applies_a_sources_item_cap_and_records_the_category(tmp_path, monkeypatch):
    """The cap is configured per source in sources.yaml and the pack keeps each item's category and score."""
    feed = rss(("Post-quantum migration timeline set", "PQC deadline for agencies."),
               ("Quantum-safe update one", "x"), ("Quantum-safe update two", "y"))
    monkeypatch.setattr(intel.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(feed.encode()))
    status = intel.sync(tmp_path, [{"name": "Gov", "url": "https://example.org/rss", "max_items": 2}])
    assert status["Gov"] == "ok: 2 relevant, 2 new"
    stored = [json.loads(line) for line in (tmp_path / "intel.jsonl").read_text(encoding="utf-8").splitlines()]
    assert stored[0]["title"] == "Post-quantum migration timeline set" and stored[0]["category"] == "guidance"
    assert len(stored) == 2 and all(s["relevance"] > 0 for s in stored)
