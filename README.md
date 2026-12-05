# qsentinel

Scans an organisation's cryptography and produces a post-quantum (PQ) readiness assessment:
a cryptographic inventory (CycloneDX CBOM), a prioritised list of quantum-vulnerable findings
with harvest-now-decrypt-later exposure, and a report that states its own coverage and blind spots.

This is a working skeleton. The pipeline runs end to end with eight collectors;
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
| `qsentinel cover <dir> <area> --by <name> --reason <how>` | Anywhere | Records a manual review of a coverage area no collector reaches |
| `qsentinel signoff <dir> --by <name>` | Anywhere | Issues the report once nothing awaits review |
| `qsentinel intel sync -o <dir> [--propose]` | Centrally, with internet | Pulls new guidance and research; optionally drafts knowledge-base change proposals |

## Collectors

| Collector | Target | What it finds | Deployed in client network? |
|---|---|---|---|
| `tls_endpoint` | `host:port` | Certificate and suite from one live handshake; for TLS 1.3, which key-exchange group the server picks for clients with and without post-quantum support | Yes: needs network reach |
| `ssh_endpoint` | `host:port` | Key-exchange, host-key and cipher algorithms the SSH server offers, and its software version; never authenticates | Yes: needs network reach |
| `zeek_logs` | Directory of Zeek `ssl`, `ssh`, `x509` logs | What was negotiated on the wire, including the key-exchange group, weighted by connections | No: reads the client's existing sensor logs |
| `alb_logs` | Directory of AWS load balancer access logs | Protocol versions and suites real clients used, weighted by connections | No |
| `tls_access_logs` | Directory of nginx, HAProxy, Envoy or CDN access logs | Same, plus the key-exchange group where it is logged | No |
| `cloudtrail_kms` | Directory of AWS CloudTrail log files | Which KMS keys sign, encrypt or agree keys, with which algorithms, weighted by calls | No |
| `source_code` | Directory | Cryptographic API calls (Python, JavaScript/TypeScript, Go, Java, C#, PHP, Rust, libsodium, WebCrypto), hashes, HMACs and ciphers, JWT algorithms, KMS key specs, sshd/nginx/Apache/OpenSSL/Caddy/Envoy settings, legacy TLS versions, certificates and public keys in PEM form wherever they appear (parsed), and private keys (header only), by pattern | No |
| `code_analyst` | Directory | Cryptography that patterns miss, by LLM; held for review | No |
| `dependencies` | Directory | Every package and runtime declared in lockfiles (npm, pnpm, Yarn, uv, Poetry, Pipenv, Go, Cargo, Bundler, Composer, NuGet), manifests (`package.json`, `pyproject.toml`, `requirements*.txt`, `pom.xml`, Gradle, `.csproj`), runtime pins (`engines`, `.nvmrc`, `.python-version`, `.tool-versions`, `go.mod`, Dockerfile `FROM`) and CycloneDX or SPDX SBOMs, each with the line that declares it | No |
| `socket_report` | A Socket full-scan export (`socket scan view <id> --json --stream`, or the full-scan API) | The same packages, with Socket's supply-chain alerts (vulnerabilities with CVE/GHSA ids, malware, deprecation) | No: reads a file the client exports |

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

## How findings are rated

- **Defects** are wrong today, quantum or not: SHA-1, MD5, 3DES, RSA or DH under 2048 bits, TLS 1.0/1.1.
  They are rated like any security finding and can be critical.
- **Quantum exposure** is correct use of an algorithm a quantum computer breaks. It is a migration
  priority, so it is capped at high while no public break exists.
- A **recorded public break** in the knowledge base (`broken:` on an algorithm) lifts the cap and puts a
  containment section at the top of the report. Add one only for a published, verified result.
- **NSA status** (flagged, interim, approved, post-quantum) follows NSA advisory PP-26-4956 and CNSA 2.0,
  by curve and key size: P-256, X25519 and RSA-2048 are flagged; P-384, P-521 and RSA-3072 are interim.
- **AES-128 and SHA-256** score 0 unless the profile sets `cnsa_alignment: true`.
- **Origin and owner.** Findings in a `vendor_managed` system are inherited: reported once per supplier
  (`vendor:` in the manifest) rather than per finding. Others name the system's `owner`.
- **Fix route**: configuration, certificate reissue, key replacement, code change or vendor. The report
  groups findings by route, cheapest first.
- Every critical or high finding carries one sentence on what an attacker gains if it fails.
- **Signatures kept as evidence.** Signatures cannot be harvested, but signed records that must stand as
  evidence (receipts, audit logs, signed documents) can be forged and backdated once the scheme falls.
  Set `evidence_years` on such a system: its signature findings then count that lifetime, as confidential
  data does, and are marked `evidence` in the report.
- **Tests, examples and scripts** (recognised by directories such as `tests/`, `examples/`, `scripts/`,
  `fixtures/` and names such as `*.test.ts` or `test_*.py`) are reported in their own section, ranked low
  and left out of the readiness score. A `source_code` target's `options.exclude` lists directories,
  relative to the target, not to read at all.

Source files in languages `source_code` does not read (Groovy, F#, Haskell, Solidity, Vue single-file
components and others) are counted by extension and listed in the report's coverage table as
`NOT READ`, so a repository mostly in such a language is never mistaken for one with little cryptography.

### Dependencies and runtimes

Most cryptography reaches an application through its libraries and runtime. `dependencies` records
every declared package; the assessment matches them against
[libraries.yaml](src/qsentinel/knowledge/libraries.yaml), a knowledge base of cryptographic libraries
and runtimes that says what each brings and from which version it offers ML-KEM or ML-DSA, with a
cited source for every version. The report's *Cryptographic dependencies* section gives, for each:
the version in use, direct or transitive, the file and line declaring it, what it brings, whether a
post-quantum version exists, and the action (upgrade to a stated version, require one where a
floating tag or range also allows older releases, or replace). Libraries not yet researched are
reported as *not yet established*, never as lacking support.

A library being present does not show its vulnerable algorithms are used. A dependency finding is
ranked no higher than medium unless the dependency is direct and the system's own code uses the
same algorithm. Development dependencies count as non-production.

Point `dependencies` at the repository root for workspaces, so the root lockfile is read; without a
lockfile only declared ranges are seen, and transitive dependencies are not. Operating-system
packages in a base image (its OpenSSL, for example) are not read from a Dockerfile; supply an SBOM
of the image (from Syft or Trivy) as a `dependencies` target to include them.

Socket alerts appear in *Supply-chain alerts*, high and critical first, cryptographic libraries
first; the rest are in `dependencies.json`. qsentinel reads an exported file and never calls
Socket's API.

### Where each finding was seen

Every finding in the report has a reference (F1, F2, ...) used in the tables and principal risks. The
report ends with an appendix that lists, for each finding, every location it was seen at (file and line
for code, host or key for the other collectors), in line order, with the rule and text that matched and
the finding id `qsentinel decide` takes. `inventory.json` holds the same list as `occurrences`, and the
CBOM carries file and line for each occurrence.

## Coverage areas

The report lists thirteen areas where cryptography usually lives (TLS, PKI, SSH, application code, key
management, long-lived data, VPN, code signing, identity, DNSSEC, messaging, hardware keys, suppliers;
`src/qsentinel/knowledge/coverage_areas.yaml`) and whether each was examined. An area is examined when a
collector that reaches it ran, or when a person records a manual review:

```bash
qsentinel cover runs/example vpn --by "A. Reviewer" --reason "IKEv2 groups read from the gateway config"
```

Areas the client does not have go in the manifest, with the reason:

```yaml
not_applicable:
  dnssec: No signed zones
```

The share of areas settled is the rubric's "Breadth of discovery" activity, so unexamined areas hold
back the 2028 milestone.

## Readiness rubric

Every report scores eight activities from the NCSC migration timeline from 0 to 4 and gives a
status for each NCSC date (2028, 2031, 2035). The rubric is data: `src/qsentinel/knowledge/rubric.yaml`.

| Activity | For | Scored by |
|---|---|---|
| Discovery and assessment | 2028 | Evidence: share of manifest systems scanned with no failed target |
| Breadth of discovery | 2028 | Evidence: share of coverage areas examined or agreed not to apply |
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

## Development

```bash
uv sync
uv run ruff check src tests
uv run mypy
uv run pytest -q
```

CI (`.github/workflows/ci.yml`) runs the same on Python 3.11 to 3.13, lints and renders the Helm chart,
and builds the container image.

## Tests

```bash
uv run pytest
```
