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

from ..knowledge import known_name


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

    def record(self, agent: str, model: str, prompt: str, output: str, cached: bool = False,
               refs: list[str] | None = None) -> None:
        entry: dict[str, str | bool | int | list[str]] = {
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "agent": agent,
            "model": model,
            "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
            "prompt_chars": len(prompt),
            "output": output,
        }
        if m := SUBJECT.match(prompt):
            entry["subject"] = m.group(1)
        if refs is not None:
            entry["refs"] = refs  # the findings the call was about, by id
        if cached:
            entry["cached"] = True  # reused from an earlier run, not a new model call
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")


# A redacted entry: who was asked, when, by hash what was said, and nothing in free text. Each field it may
# keep, with the test its value must pass. ``ctx`` is the entry itself, for checks that depend on the agent.
Check = Callable[[object, dict], bool]
_ID = re.compile(r"[0-9a-f]{12}")  # a finding id (engine.inventory): only triage is sent them
_SHA = re.compile(r"[0-9a-f]{64}")
_AT = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:[+-]\d\d:\d\d|Z)?")
_AGENT = re.compile(r"[a-z_]{1,32}")
_MODEL = re.compile(r"[\w.:/@-]{1,200}")  # model ids, Bedrock ARNs and Vertex names


def _matches(pattern: re.Pattern[str]) -> Check:
    return lambda v, ctx: isinstance(v, str) and pattern.fullmatch(v) is not None


def _count(v: object, ctx: dict) -> bool:
    return type(v) is int  # not a bool, which is an int to Python


def _path_like(value: object) -> bool:
    return isinstance(value, str) and len(value) <= 512 and not any(c in value for c in "\n\"'`;=(){}<>")


_FIELDS: dict[str, Check] = {
    "at": _matches(_AT), "agent": _matches(_AGENT), "model": _matches(_MODEL),
    "prompt_sha256": _matches(_SHA), "prompt_chars": _count,
    "output_sha256": _matches(_SHA), "output_chars": _count,
    "cached": lambda v, ctx: v is True, "unparsed": lambda v, ctx: v is True,
    # The file a code_analyst call was about: already in the findings' locations.
    "subject": lambda v, ctx: ctx.get("agent") == "code_analyst" and _path_like(v),
    # The findings triage was asked about, by id.
    "refs": lambda v, ctx: ctx.get("agent") == "triage" and isinstance(v, list)
    and all(isinstance(r, str) and _ID.fullmatch(r) for r in v),
}
# From each object in a JSON reply, only fields whose values cannot hold a quotation: integers, a closed set
# of words, an algorithm the knowledge base knows (by its name there), and a finding id triage was sent.
_CLAIM: dict[str, Check] = {
    "line": _count, "key_bits": _count,
    "usage": lambda v, ctx: v in {"key_exchange", "signature", "encryption", "hash", "unknown"},
    "verdict": lambda v, ctx: v in {"confirmed", "false_positive", "needs_human"},
    "algorithm": lambda v, ctx: isinstance(v, str) and known_name(v) == v,
    "id": lambda v, ctx: v in ctx.get("refs", []),  # refs are kept only for triage, so only triage keeps ids
}


def _claim(item: dict, ctx: dict) -> dict:
    item = item | {"algorithm": known_name(item.get("algorithm"))}
    return {k: item[k] for k, ok in _CLAIM.items() if k in item and ok(item[k], ctx)}


def redact_entry(entry: dict) -> dict:
    """An agent log entry with the model's words replaced by their hash, keeping what an audit needs.

    Allow-list based, so a field added to the log later stays out of a bundle until it is listed here.
    Idempotent: a redacted entry comes back unchanged.
    """
    if isinstance(output := entry.get("output"), str):
        entry = entry | {"output_sha256": hashlib.sha256(output.encode()).hexdigest(), "output_chars": len(output)}
        if parsed := parse_json_list(output):
            entry["claims"] = parsed
        elif output.strip() not in ("", "[]"):
            entry["unparsed"] = True  # a narrative or a reply that was not the JSON asked for
    kept = {k: entry[k] for k, ok in _FIELDS.items() if k in entry and ok(entry[k], entry)}
    if isinstance(claims := entry.get("claims"), list):
        kept["claims"] = [_claim(c, kept) for c in claims if isinstance(c, dict)]
    return kept | {"redacted": True}


def is_redacted(entry: object) -> bool:
    """Whether ``entry`` holds only what ``redact_entry`` keeps: how the intake checks a bundle's word for it."""
    if not isinstance(entry, dict) or entry.get("redacted") is not True:
        return False
    fields = {k: v for k, v in entry.items() if k not in ("redacted", "claims")}
    claims = entry.get("claims", [])
    return (all(k in _FIELDS and _FIELDS[k](v, entry) for k, v in fields.items())
            and isinstance(claims, list) and all(isinstance(c, dict) for c in claims)
            and all(k in _CLAIM and _CLAIM[k](v, entry) for c in claims for k, v in c.items()))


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
        out.append(json.dumps(redact_entry(entry) if isinstance(entry, dict) else {"unparsed": True, "redacted": True}))
    return "".join(f"{line}\n" for line in out)


def unredacted_lines(text: str) -> int:
    """How many lines of an agent log are not redacted entries."""
    count = 0
    for line in text.splitlines():
        try:
            count += not is_redacted(json.loads(line))
        except ValueError:
            count += 1
    return count


NO_CACHE_ENV = "QSENTINEL_NO_AGENT_CACHE"  # set to bypass the cache and ask the model afresh


def cached_complete(llm: LLM, log: AgentLog, agent: str, system: str, prompt: str, kb_version: str = "",
                    usable: Callable[[str], bool] = bool, refs: list[str] | None = None) -> str:
    """Ask the model, or reuse its earlier answer to exactly the same question.

    Keyed by agent, model, knowledge-base version, system prompt and input, so any change asks
    afresh. Kept beside the agent log in the engagement directory, never shared between clients.
    A failed call raises and an unusable answer is not stored, so errors are never replayed.
    """
    key = hashlib.sha256(json.dumps([agent, llm.model, kb_version, system, prompt]).encode()).hexdigest()
    path = log.path.parent / "agent_cache" / f"{key}.json"
    if not os.environ.get(NO_CACHE_ENV) and (output := _cached(path)) is not None:
        log.record(agent, llm.model, prompt, output, cached=True, refs=refs)
        return output
    output = llm.complete(system, prompt)
    log.record(agent, llm.model, prompt, output, refs=refs)
    if usable(output):
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({"agent": agent, "model": llm.model, "kb_version": kb_version, "output": output}), encoding="utf-8")
    return output


def _cached(path: Path) -> str | None:
    """A stored answer, or None. An entry that cannot be read (truncated by a crash, edited) is a miss,
    so the model is asked again rather than the run failing or replaying something malformed."""
    try:
        output = json.loads(path.read_text(encoding="utf-8"))["output"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return output if isinstance(output, str) else None


class Cached:
    """Wraps an LLM so a collector's calls go through ``cached_complete``: logged, and reused while the
    question is unchanged. The prompt is the whole input (for the code analyst, the file and the context
    from other files), so editing either asks afresh."""

    def __init__(self, llm: LLM, log: AgentLog, agent: str, usable: Callable[[str], bool] = bool):
        self.model, self._llm, self._log, self._agent, self._usable = llm.model, llm, log, agent, usable

    def complete(self, system: str, prompt: str) -> str:
        return cached_complete(self._llm, self._log, self._agent, system, prompt, usable=self._usable)


def parse_json_list(raw: str) -> list[dict]:
    """Parse an agent reply that should be a JSON list of objects. Anything else is rejected."""
    start, end = raw.find("["), raw.rfind("]")
    try:
        data = json.loads(raw[start : end + 1])
    except ValueError:
        return []
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []
