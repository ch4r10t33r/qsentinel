"""Agent plumbing: the LLM port and the audit log.

An agent here is a bounded judgment step inside a deterministic pipeline. It gets typed
input, returns typed output that is validated before use, and every call is logged.
With no LLM configured each agent degrades to "a human must decide", never to a guess.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Protocol


class LLM(Protocol):
    model: str

    def complete(self, system: str, prompt: str) -> str: ...


class AnthropicLLM:
    """Claude adapter. Requires the ``llm`` extra and credentials in the environment."""

    def __init__(self, model: str):
        import anthropic

        self.model = model
        self._client = anthropic.Anthropic()

    def complete(self, system: str, prompt: str) -> str:
        response = self._client.beta.messages.create(
            model=self.model,
            max_tokens=16000,
            system=system,
            messages=[{"role": "user", "content": prompt}],
            # If the model declines on policy grounds, the API retries on a fallback model.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
        if response.stop_reason == "refusal":
            raise RuntimeError("model declined the request")
        return "".join(block.text for block in response.content if block.type == "text")


class AgentLog:
    """Append-only record of every agent call, kept with the run for audit."""

    def __init__(self, path: Path):
        self.path = path

    def record(self, agent: str, model: str, prompt: str, output: str) -> None:
        entry = {
            "at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "agent": agent,
            "model": model,
            "prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
            "output": output,
        }
        with self.path.open("a") as f:
            f.write(json.dumps(entry) + "\n")


def parse_json_list(raw: str) -> list[dict]:
    """Parse an agent reply that should be a JSON list of objects. Anything else is rejected."""
    start, end = raw.find("["), raw.rfind("]")
    try:
        data = json.loads(raw[start : end + 1])
    except ValueError:
        return []
    return [d for d in data if isinstance(d, dict)] if isinstance(data, list) else []
