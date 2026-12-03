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
| `qsentinel plan <manifest> -o <dir> --docs <files>` | Anywhere | Planner agent reads client documents and proposes extra targets |
| `qsentinel collect <manifest> -o <dir>` | Inside the client network | Read-only scan of the manifest's targets plus approved proposals |
| `qsentinel assess <dir> [--intel <dir>]` | Anywhere | Classifies, triages, scores and writes a draft report |
| `qsentinel run <manifest> -o <dir>` | Either | Collect, then assess |
| `qsentinel review <dir>` | Anywhere | Lists proposed targets and findings waiting for a person |
| `qsentinel decide <dir> <id> approve\|reject --by <name>` | Anywhere | Records a reviewer's ruling |
| `qsentinel rate <dir> <activity> <0-4> --by <name> --reason <evidence>` | Anywhere | Records a reviewer's level for a rubric activity the scan cannot measure |
| `qsentinel signoff <dir> --by <name>` | Anywhere | Issues the report once nothing awaits review |
| `qsentinel intel sync -o <dir> [--propose]` | Centrally, with internet | Pulls new guidance and research; optionally drafts knowledge-base change proposals |

## Collectors

| Collector | Target | What it finds | Deployed in client network? |
|---|---|---|---|
| `tls_endpoint` | `host:port` | Certificate and negotiated suite from one live handshake | Yes: needs network reach |
| `zeek_logs` | Directory of Zeek `ssl`, `ssh`, `x509` logs | What was negotiated on the wire, including the key-exchange group, weighted by connections | No: reads the client's existing sensor logs |
| `alb_logs` | Directory of AWS load balancer access logs | Protocol versions and suites real clients used, weighted by connections | No |
| `tls_access_logs` | Directory of nginx, HAProxy, Envoy or CDN access logs | Same, plus the key-exchange group where it is logged | No |
| `cloudtrail_kms` | Directory of AWS CloudTrail log files | Which KMS keys sign, encrypt or agree keys, with which algorithms, weighted by calls | No |
| `source_code` | Directory | Cryptographic API calls, by pattern | No |
| `code_analyst` | Directory | Cryptography that patterns miss, by LLM; held for review | No |

Log collectors read plain and gzipped files. They never copy client addresses, caller identities,
URLs or user agents into the evidence.

`tls_access_logs` reads JSON lines using common field names (nginx-style `ssl_protocol`,
`ssl_cipher`, `ssl_curve`, `host`; Envoy-style `downstream_tls_version`, `downstream_tls_cipher`;
Cloudflare Logpush `ClientSSLProtocol`, `ClientSSLCipher`, `ClientRequestHost`). Rename fields with
`options.fields`, or give `options.pattern` (a regular expression with named groups `protocol`,
`cipher`, and optionally `host` and `group`) for text formats:

```yaml
targets:
  - collector: tls_access_logs
    target: /logs/haproxy
    options: {pattern: '(?P<protocol>TLSv[\d.]+) (?P<cipher>\S+) (?P<host>\S+)$'}
```

Log formats that produce these fields: nginx `$ssl_protocol $ssl_cipher $ssl_curve $host`;
HAProxy `%sslv %sslc`; Envoy `%DOWNSTREAM_TLS_VERSION% %DOWNSTREAM_TLS_CIPHER%`. Only nginx's
`$ssl_curve` records the key-exchange group.

## Deployment

One container image runs every command.

```bash
docker build -t qsentinel:0.1.0 .
docker run --rm -v "$PWD/engagement:/work/engagement:ro" -v "$PWD/out:/work/out" \
  qsentinel:0.1.0 run engagement/engagement.yaml -o out
```

On Kubernetes, the Helm chart in [deploy/helm/qsentinel](deploy/helm/qsentinel) runs the collector
as a one-off Job, or as a CronJob when `schedule` is set. The engagement directory lives on a
persistent volume so decisions survive between runs.

```bash
helm install acme deploy/helm/qsentinel --set-file manifest=engagement.yaml --set schedule="0 2 * * 0"
```

The pod runs unprivileged with a read-only root filesystem and no Kubernetes API access. Mount log
volumes with `extraVolumes` / `extraVolumeMounts`, and list the mounted paths under `scope.paths`.

### Getting evidence out of the client network

The collector makes one outbound HTTPS upload; nothing is opened inbound.

```bash
export QSENTINEL_BUNDLE_KEY=...   # shared secret; authenticates the bundle
export QSENTINEL_SHIP_URL=...     # e.g. a pre-signed object-store PUT URL
qsentinel collect engagement.yaml -o out --ship

# where the assessment runs:
qsentinel unpack bundle.tar.gz -o engagements/acme && qsentinel assess engagements/acme
```

`unpack` refuses a bundle whose signature or file hashes do not match. `qsentinel bundle` packs
without uploading, for carrying a bundle out of an air-gapped network by hand.

### Passive sensor

For clients with no network monitoring, [deploy/sensor](deploy/sensor) runs Zeek on a host that
receives mirrored traffic and keeps handshake metadata only: TLS, SSH and certificate logs, with
no payload and no client addresses. The `zeek_logs` collector reads its output.

```bash
cd deploy/sensor && CAPTURE_INTERFACE=eth1 docker compose up -d sensor
```

## Onboarding a new client

1. Copy [examples/engagement.yaml](examples/engagement.yaml). Fill in the authorised scope, the
   systems, and each system's criticality and data lifetime.
2. Pick a profile (`default`, `financial_services`, `telecom`) or point `profile:` at your own YAML.
3. Run `collect` in each network zone, then `assess`.

No code changes per client. Client output directories (`runs/`, `engagements/`, `intel/`) are git-ignored.

## Human review

Every report starts as a draft. `<dir>` is the engagement directory and is reused across runs, so
rulings in its `decisions.jsonl` carry over to every later scan.

```bash
qsentinel review runs/example
qsentinel decide runs/example <id> reject --by "A. Reviewer" --reason "test fixture"
qsentinel assess runs/example
qsentinel signoff runs/example --by "A. Reviewer"
```

- A proposed target is scanned only after approval, and never if it is outside the manifest scope.
- A finding made only by an LLM is held until a person confirms or rejects it.
- Only a person's rejection removes a finding from the score; an agent's opinion never does.
- Sign-off is refused while anything awaits review, and re-running `assess` returns the report to draft.

## Readiness rubric

Every report scores seven activities from the NCSC migration timeline from 0 to 4 and gives a
status for each NCSC date (2028, 2031, 2035). The rubric is data: `src/qsentinel/knowledge/rubric.yaml`.

| Activity | For | Scored by |
|---|---|---|
| Discovery and assessment | 2028 | Evidence: share of manifest systems scanned with no failed target |
| Initial migration plan | 2028 | Reviewer |
| Supplier and infrastructure dependencies | 2028 | Reviewer |
| Highest-priority migrations | 2031 | Evidence: share of critical systems with no harvest-exposed cryptography |
| Infrastructure ready for post-quantum cryptography | 2031 | Reviewer |
| Route to full migration | 2031 | Reviewer |
| Migration of all systems | 2035 | Evidence: share of public-key findings that are post-quantum |

```bash
qsentinel rate runs/example plan 2 --by "A. Reviewer" --reason "Draft plan v0.3, dated 2026-11-20"
qsentinel assess runs/example
```

- A milestone's status is its weakest activity. An activity nobody has rated shows as "not
  evidenced" and is never credited.
- A rating needs a reason, and evidence-scored activities cannot be set by hand.
- Unrated activities do not block sign-off; the issued report says they were not rated.
- The report also prints the scoring method: the formula, the profile's weights and the priority bands.

## LLM use

Off by default, and the tool is fully functional without it. Set `llm.enabled: true` in the manifest
and install the extra (`uv sync --extra llm`). The LLM then:

- proposes targets from client documents (`plan`);
- reads source code for cryptography that patterns miss, when a system lists a `code_analyst` target;
- triages ambiguous findings and drafts the executive summary.

`code_analyst` sends source code to the model; the other agents send finding metadata (algorithm
names, file paths, hostnames). Get the client's agreement first. Set `llm.provider` to `bedrock` or
`vertex` (with `region`, and `project_id` for Vertex) to keep everything inside the client's own
cloud tenant. On the Anthropic API, calls use Claude Opus 5.5 with server-side refusal fallback.

## Tests

```bash
uv run pytest
```
