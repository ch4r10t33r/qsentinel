"""Agent plumbing: the LLM port and the audit log.

An agent here is a bounded judgment step inside a deterministic pipeline. It gets typed
input, returns typed output that is validated before use, and every call is logged.
With no LLM configured each agent degrades to "a human must decide", never to a guess.
"""

from __future__ import annotations

import hashlib
import json
import os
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


class AgentLog:
    """Append-only record of every agent call, kept with the run for audit."""

    def __init__(self, path: Path):
        self.path = path

    def record(self, agent: str, model: str, prompt: str, output: str, cached: bool = False) -> None:
        entry: dict[str, str | bool] = {
            "at": datetime.now(UTC).isoformat(timespec="seconds"),
            "agent": agent,
            "model": model,
            "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
            "output": output,
        }
        if cached:
            entry["cached"] = True  # reused from an earlier run, not a new model call
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")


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
