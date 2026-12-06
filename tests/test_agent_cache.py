"""Agent answers are reused between runs only while every input to them is unchanged (#15)."""

import json
import sys
import tarfile

from helpers import TODAY, system, write_manifest
from qsentinel import bundle, cli, pipeline
from qsentinel.agents import NO_CACHE_ENV
from qsentinel.knowledge import KnowledgeBase, load_kb

SUMMARY = "Unique narrative sentence that must stay inside the engagement."


class Analyst:
    """A stand-in model that answers the code analyst, triage and narrative, and counts what it is asked."""

    model = "fake"

    def __init__(self, reply: str | None = None):
        self.asked: list[str] = []  # the first line of each prompt: "File: <path>" for the code analyst
        self.reply = reply

    def complete(self, system_prompt, prompt):
        self.asked.append(prompt.splitlines()[0] if "source code" in system_prompt else system_prompt[:20])
        if "source code" in system_prompt:
            if self.reply is not None:
                return self.reply
            if prompt.startswith("File: auth.py"):
                return json.dumps([{"line": 5, "quote": "algorithm=TOKEN_SCHEME", "algorithm": "RSA", "usage": "signature"}])
            return "[]"
        if "triage" in system_prompt:
            return json.dumps([{"id": f["id"], "verdict": "needs_human", "note": "n"} for f in json.loads(prompt)["findings"]])
        return SUMMARY


def repo(tmp_path):
    root = tmp_path / "repo"
    root.mkdir(parents=True)
    (root / "settings.py").write_text('TOKEN_SCHEME = "RS256"\n')
    (root / "auth.py").write_text("import jwt\nfrom settings import TOKEN_SCHEME\n\n"
                                  "def issue(key, payload):\n    return jwt.encode(payload, key, algorithm=TOKEN_SCHEME)\n")
    (root / "crypto_notes.py").write_text("# hashing is done elsewhere\nVALUE = 1\n")
    return root


def collect(tmp_path, llm):
    root = tmp_path / "repo"
    manifest = write_manifest(tmp_path, [system(targets=[{"collector": "code_analyst", "target": str(root)}])],
                              scope_paths=[root])
    out = tmp_path / "out"
    pipeline.collect(manifest, out, llm=llm)
    return out


def log_entries(out):
    return [json.loads(line) for line in (out / "agent_log.jsonl").read_text(encoding="utf-8").splitlines()]


def test_recollecting_reuses_the_code_analysts_answers_until_the_file_or_its_context_changes(tmp_path, monkeypatch):
    """The code analyst is the costliest agent: each file is a model call. A nightly collection of an unchanged
    repository must not pay again, but a change anywhere in what the model saw, including a constant in an
    imported file that is sent as context, must be read afresh or the inventory would describe old code."""
    monkeypatch.delenv(NO_CACHE_ENV, raising=False)
    repo(tmp_path)
    first = Analyst()
    out = collect(tmp_path, first)
    assert sorted(first.asked) == ["File: auth.py", "File: crypto_notes.py"]

    again = Analyst()
    collect(tmp_path, again)
    assert again.asked == []
    observations = (out / "observations.jsonl").read_text(encoding="utf-8")
    assert '"location":"auth.py:5"' in observations.replace(" ", "")  # the reused answer still yields the finding
    assert [e.get("cached", False) for e in log_entries(out)] == [False, False, True, True]

    (tmp_path / "repo" / "settings.py").write_text('TOKEN_SCHEME = "ES256"\n')  # only the context changes
    changed = Analyst()
    collect(tmp_path, changed)
    assert changed.asked == ["File: auth.py"]

    monkeypatch.setenv(NO_CACHE_ENV, "1")
    bypass = Analyst()
    collect(tmp_path, bypass)
    assert sorted(bypass.asked) == ["File: auth.py", "File: crypto_notes.py"]


def test_a_reply_that_is_not_a_json_list_is_asked_again(tmp_path, monkeypatch):
    """A malformed reply yields no findings; caching it would hide that file from every later collection."""
    monkeypatch.delenv(NO_CACHE_ENV, raising=False)
    repo(tmp_path)
    collect(tmp_path, Analyst(reply="Sorry, I cannot help with that."))
    retry = Analyst()
    collect(tmp_path, retry)
    assert sorted(retry.asked) == ["File: auth.py", "File: crypto_notes.py"]


def test_an_unreadable_cache_entry_is_a_miss_not_a_failure(tmp_path, monkeypatch):
    """A crash mid-write or a hand edit leaves a broken entry. The run must ask again and repair it, not fail
    the target or replay something malformed."""
    monkeypatch.delenv(NO_CACHE_ENV, raising=False)
    repo(tmp_path)
    out = collect(tmp_path, Analyst())
    entries = sorted((out / "agent_cache").iterdir())
    assert len(entries) == 2
    entries[0].write_text("{not json", encoding="utf-8")
    entries[1].write_text(json.dumps({"output": ["not", "text"]}), encoding="utf-8")
    retry = Analyst()
    collect(tmp_path, retry)
    assert len(retry.asked) == 2
    assert all(isinstance(json.loads(e.read_text(encoding="utf-8"))["output"], str) for e in entries)
    assert json.loads((out / "coverage.json").read_text())[0]["ok"]


def test_a_new_knowledge_base_version_asks_triage_and_narrative_afresh(tmp_path, monkeypatch):
    """Triage picks from the knowledge base's algorithms and the summary describes scores it produced: an answer
    given under one release must not be credited to a report built on another."""
    monkeypatch.delenv(NO_CACHE_ENV, raising=False)
    out = tmp_path / "out"
    pipeline.collect(write_manifest(tmp_path, [system()]), out)
    llm = Analyst()
    pipeline.assess(out, llm=llm, today=TODAY)
    pipeline.assess(out, llm=llm, today=TODAY)
    assert len(llm.asked) == 2  # triage and narrative, once

    kb = load_kb()
    monkeypatch.setattr(pipeline, "load_kb", lambda: KnowledgeBase(kb.version + ".1", kb.algorithms, kb.as_of,
                                                                 kb.nsa_basis, kb.containment))
    pipeline.assess(out, llm=llm, today=TODAY)
    assert len(llm.asked) == 4


def test_cached_answers_never_travel_in_a_bundle(tmp_path, monkeypatch):
    """The cache holds the model's replies whole, which can quote client source. The bundle carries only the
    redacted agent log, where a reused answer is marked as such and its words are reduced to a hash."""
    monkeypatch.delenv(NO_CACHE_ENV, raising=False)
    out = tmp_path / "out"
    pipeline.collect(write_manifest(tmp_path, [system()]), out)
    for _ in range(2):
        pipeline.assess(out, llm=Analyst(), today=TODAY)
    assert any(SUMMARY in p.read_text(encoding="utf-8") for p in (out / "agent_cache").iterdir())

    packed = bundle.pack(out, tmp_path / "b.tar.gz")
    with tarfile.open(packed) as tar:
        names = tar.getnames()
        bodies = {n: tar.extractfile(n).read().decode("utf-8") for n in names}  # type: ignore[union-attr]
    assert not any("agent_cache" in n for n in names)
    assert not any(SUMMARY in body for body in bodies.values())
    redacted = [json.loads(line) for line in bodies["agent_log.jsonl"].splitlines()]
    assert [e.get("cached", False) for e in redacted] == [False, False, True, True]


def test_run_no_cache_bypasses_the_cache_for_collection_too(tmp_path, monkeypatch):
    """`run --no-cache` must reach the code analyst, which runs in collect, not only the assess-time agents."""
    monkeypatch.setenv(NO_CACHE_ENV, "")
    seen = {}
    monkeypatch.setattr(pipeline, "collect", lambda *a, **k: (seen.update(collect=bool(cli.os.environ.get(NO_CACHE_ENV))), [])[1])
    monkeypatch.setattr(pipeline, "assess", lambda *a, **k: "report.md")
    monkeypatch.setattr(sys, "argv", ["qsentinel", "run", "m.yaml", "-o", str(tmp_path), "--no-cache"])
    cli.main()
    assert seen == {"collect": True}
