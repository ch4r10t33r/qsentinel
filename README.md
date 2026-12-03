# qsentinel

Scans an organisation's cryptography and produces a post-quantum (PQ) readiness assessment:
a cryptographic inventory (CycloneDX CBOM), a prioritised list of quantum-vulnerable findings
with harvest-now-decrypt-later exposure, and a report that states its own coverage and blind spots.

This is a working skeleton. The pipeline runs end to end with two reference collectors;
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains every design decision and what to build next.

## Quick start

```bash
uv sync
uv run qsentinel run examples/engagement.yaml -o runs/example
```

The run directory then holds `report.md`, `inventory.json`, `cbom.json`, the raw evidence
(`observations.jsonl`, `coverage.json`) and `run.json` (versions and hashes for audit).

## Commands

| Command | Where it runs | What it does |
|---|---|---|
| `qsentinel collect <manifest> -o <dir>` | Inside the client network | Read-only scan of the authorised targets; writes an evidence bundle |
| `qsentinel assess <dir> [--intel <dir>]` | Anywhere | Classifies, triages, scores and reports on a bundle |
| `qsentinel run <manifest> -o <dir>` | Either | Both steps |
| `qsentinel intel sync -o <dir> [--propose]` | Centrally, with internet | Pulls new guidance and research; optionally drafts knowledge-base change proposals |

## Onboarding a new client

1. Copy [examples/engagement.yaml](examples/engagement.yaml). Fill in the authorised scope, the
   systems, and each system's criticality and data lifetime.
2. Pick a profile (`default`, `financial_services`, `telecom`) or point `profile:` at your own YAML.
3. Run `collect` in each network zone, then `assess`.

No code changes per client. Client output directories (`runs/`, `engagements/`, `intel/`) are git-ignored.

## LLM use

Off by default, and the tool is fully functional without it. Set `llm.enabled: true` in the manifest
and install the extra (`uv sync --extra llm`) to have Claude triage ambiguous findings and draft the
executive summary. Finding metadata (algorithm names, file paths, hostnames) is then sent to the
model provider, so get the client's agreement first. Calls use Claude Opus 5.5 with server-side
refusal fallback enabled.

## Tests

```bash
uv run pytest
```
