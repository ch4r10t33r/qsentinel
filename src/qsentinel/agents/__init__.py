"""Agent plumbing: the LLM port and the audit log.

An agent here is a bounded judgment step inside a deterministic pipeline. It gets typed
input, returns typed output that is validated before use, and every call is logged.
With no LLM configured each agent degrades to "a human must decide", never to a guess.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol


class LLM(Protocol):
    model: str

    def complete(self, system: str, prompt: str) -> str: ...


class AnthropicLLM:
    """Claude adapter. Requires the ``llm`` extra and credentials in the environment."""

    def __init__(self, model: str, provider: str = "anthropic", region: str | None = None,
                 project_id: str | None = None):
        import anthropic

        self.model = model
        self._first_party = provider == "anthropic"
        if provider == "bedrock":
            self._client = anthropic.AnthropicBedrockMantle(aws_region=region)
        elif provider == "vertex":
            self._client = anthropic.AnthropicVertex(project_id=project_id, region=region)
        else:
            self._client = anthropic.Anthropic()

    def complete(self, system: str, prompt: str) -> str:
        request = dict(
            model=self.model, max_tokens=16000, system=system,
            messages=[{"role": "user", "content": prompt}],
        )
        if self._first_party:
            # If the model declines on policy grounds, the API retries on a fallback model.
            # Server-side fallback is not offered on Bedrock or Vertex.
            response = self._client.beta.messages.create(
                **request, betas=["server-side-fallback-2026-07-01"], fallbacks="default"
            )
        else:
            response = self._client.messages.create(**request)
        if response.stop_reason == "refusal":
            raise RuntimeError("model declined the request")
        return "".join(block.text for block in response.content if block.type == "text")


SUBJECT = re.compile(r"File: (.+)")  # the first line of a code_analyst prompt: the file it is about


class AgentLog:
    """Append-only record of every agent call, kept with the run for audit.

    The model's reply is kept whole here. It can quote client source (code_analyst cites lines), so an
    evidence bundle carries ``redact_log`` of this file instead, unless the engagement opts in.
    """

    def __init__(self, path: Path):
        self.path = path

    def record(self, agent: str, model: str, prompt: str, output: str, cached: bool = False) -> None:
        entry: dict[str, str | bool | int] = {
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "agent": agent,
            "model": model,
            "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
            "prompt_chars": len(prompt),
            "output": output,
        }
        if m := SUBJECT.match(prompt):
            entry["subject"] = m.group(1)
        if cached:
            entry["cached"] = True  # reused from an earlier run, not a new model call
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")


# What a redacted entry keeps: who was asked, when, by hashes what was said, and nothing in free text.
_KEPT = ("at", "agent", "model", "prompt_sha256", "prompt_chars", "subject", "cached",
         "output_sha256", "output_chars", "claims", "unparsed")
# From each object in a JSON reply, only fields whose values cannot hold a quotation: integers, a closed
# set of words, and algorithm names written as a single token (no spaces, quotes or brackets).
_NUMBERS = ("line", "key_bits")
_WORDS = {"usage": {"key_exchange", "signature", "encryption", "hash", "unknown"},
          "verdict": {"confirmed", "false_positive", "needs_human"}}
_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/+-]{0,31}")
_ID = re.compile(r"[0-9a-f]{8,64}")


def _claim(item: dict) -> dict:
    kept: dict = {k: item[k] for k in _NUMBERS if type(item.get(k)) is int}
    kept |= {k: item[k] for k, allowed in _WORDS.items() if item.get(k) in allowed}
    if isinstance(alg := item.get("algorithm"), str) and _TOKEN.fullmatch(alg):
        kept["algorithm"] = alg
    if isinstance(ref := item.get("id"), str) and _ID.fullmatch(ref):
        kept["id"] = ref
    return kept


def redact_entry(entry: dict) -> dict:
    """An agent log entry with the model's words replaced by their hash, keeping what an audit needs.

    Allow-list based, so a field added to the log later stays out of a bundle until it is listed here.
    Idempotent: a redacted entry comes back unchanged.
    """
    if isinstance(output := entry.get("output"), str):
        entry = entry | {"output_sha256": hashlib.sha256(output.encode()).hexdigest(), "output_chars": len(output)}
        claims = parse_json_list(output)
        if claims:
            entry["claims"] = [_claim(c) for c in claims]
        elif output.strip() not in ("", "[]"):
            entry["unparsed"] = True  # a narrative or a reply that was not the JSON asked for
    if isinstance(entry.get("subject"), str) and not _path_like(entry["subject"]):
        entry = {k: v for k, v in entry.items() if k != "subject"}
    return {k: entry[k] for k in _KEPT if k in entry} | {"redacted": True}


def _path_like(value: str) -> bool:
    return len(value) <= 512 and not any(c in value for c in "\n\"'`;=(){}<>")


def redact_log(text: str) -> str:
    """``agent_log.jsonl`` as it may leave the client network: every entry through ``redact_entry``."""
    out = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            entry = None
        out.append(json.dumps(redact_entry(entry) if isinstance(entry, dict) else {"redacted": True, "unparsed": True}))
    return "".join(f"{line}\n" for line in out)


class Logged:
    """Wraps an LLM so calls made outside an agent function still reach the audit log."""

    def __init__(self, llm: LLM, log: AgentLog, agent: str):
        self.model, self._llm, self._log, self._agent = llm.model, llm, log, agent

    def complete(self, system: str, prompt: str) -> str:
        output = self._llm.complete(system, prompt)
        self._log.record(self._agent, self.model, prompt, output)
        return output


NO_CACHE_ENV = "QSENTINEL_NO_AGENT_CACHE"  # set to bypass the cache and ask the model afresh


def cached_complete(llm: LLM, log: AgentLog, agent: str, system: str, prompt: str, kb_version: str = "",
                    usable: Callable[[str], bool] = bool) -> str:
    """Ask the model, or reuse its earlier answer to exactly the same question.

    Keyed by agent, model, knowledge-base version, system prompt and input, so any change asks
    afresh. Kept beside the agent log in the engagement directory, never shared between clients.
    A failed call raises and an unusable answer is not stored, so errors are never replayed.
    """
    key = hashlib.sha256(json.dumps([agent, llm.model, kb_version, system, prompt]).encode()).hexdigest()
    path = log.path.parent / "agent_cache" / f"{key}.json"
    if not os.environ.get(NO_CACHE_ENV) and path.exists():
        output = json.loads(path.read_text())["output"]
        log.record(agent, llm.model, prompt, output, cached=True)
        return output
    output = llm.complete(system, prompt)
    log.record(agent, llm.model, prompt, output)
    if usable(output):
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({"agent": agent, "model": llm.model, "kb_version": kb_version, "output": output}))
    return output


def parse_json_list(raw: str) -> list[dict]:
    """Parse an agent reply that should be a JSON list of objects. Anything else is rejected."""
    start, end = raw.find("["), raw.rfind("]")
    try:
        data = json.loads(raw[start : end + 1])
    except ValueError:
        return []
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []
