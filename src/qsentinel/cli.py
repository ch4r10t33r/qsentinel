from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import intel, pipeline
from .agents import AgentLog, AnthropicLLM
from .agents.intel_analyst import propose_updates
from .knowledge import load_kb


def main() -> None:
    parser = argparse.ArgumentParser(prog="qsentinel", description="Post-quantum readiness assessment")
    sub = parser.add_subparsers(dest="command", required=True)

    for name, help_text in [
        ("collect", "scan the targets in a manifest and write an evidence bundle"),
        ("run", "collect, then assess"),
    ]:
        p = sub.add_parser(name, help=help_text)
        p.add_argument("manifest", type=Path)
        p.add_argument("-o", "--out", type=Path, required=True)
    p = sub.add_parser("assess", help="classify, score and report on an evidence bundle")
    p.add_argument("out", type=Path, help="directory written by `collect`")
    for name in ("run", "assess"):
        sub.choices[name].add_argument("--intel", type=Path, help="intel pack directory from `intel sync`")

    p = sub.add_parser("intel", help="guidance intelligence").add_subparsers(dest="intel_command", required=True)
    p = p.add_parser("sync", help="fetch new guidance and research items")
    p.add_argument("-o", "--out", type=Path, required=True)
    p.add_argument("--propose", action="store_true", help="have the analyst agent propose knowledge-base changes")
    p.add_argument("--model", default="claude-opus-5-5")

    args = parser.parse_args()
    if args.command == "intel":
        for source, status in intel.sync(args.out).items():
            print(f"{source}: {status}")
        if args.propose:
            proposals = propose_updates(
                intel.load(args.out), load_kb(), AnthropicLLM(args.model), AgentLog(args.out / "agent_log.jsonl")
            )
            (args.out / "kb_proposals.json").write_text(json.dumps(proposals, indent=2))
            print(f"{len(proposals)} proposed knowledge-base change(s) written for review")
        return

    if args.command in ("collect", "run"):
        for c in pipeline.collect(args.manifest, args.out):
            print(f"{c.system} / {c.collector} / {c.target}: "
                  + (f"{c.observations} observation(s)" if c.ok else f"NOT SCANNED ({c.error})"))
    if args.command in ("assess", "run"):
        print(f"report: {pipeline.assess(args.out, args.intel)}")


if __name__ == "__main__":
    main()
