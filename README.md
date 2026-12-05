# qsentinel

qsentinel scans an organisation's cryptography and produces a post-quantum (PQ) readiness assessment:

- a cryptographic inventory, exported as a CycloneDX CBOM;
- a prioritised list of quantum-vulnerable findings, with harvest-now-decrypt-later exposure and the
  file and line, host or key where each was seen;
- an assessment of dependencies and runtimes: which libraries bring vulnerable algorithms and which
  version adds post-quantum ones;
- a report that states its own coverage and blind spots, scored against the NCSC migration milestones.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains every design decision and the known gaps.

**Contents:** [Getting started](#getting-started) · [Command reference](#command-reference) ·
[Engagement manifest](#engagement-manifest) · [Collectors](#collectors) · [Examples](#examples) ·
[Reading the report](#reading-the-report) · [How findings are rated](#how-findings-are-rated) ·
[Deployment](#deployment) · [LLM use](#llm-use) · [Development and releases](#development-and-releases)

---

## Getting started

### 1. Install

Pick one. Every option gives the same `qsentinel` command.

**Standalone executable** (no Python needed). Each [release](https://github.com/ch4r10t33r/qsentinel/releases)
has builds for Linux (x86_64, arm64), macOS (Apple silicon) and Windows (x86_64). The repository is
private, so download with the GitHub CLI:

```bash
gh release download --repo ch4r10t33r/qsentinel --pattern 'qsentinel-*-linux-x86_64.tar.gz'
```

```bash
tar xzf qsentinel-*-linux-x86_64.tar.gz && sudo mv qsentinel-*/qsentinel /usr/local/bin/
```

Check the download against `SHA256SUMS` in the same release. On macOS, the first run may need
`xattr -d com.apple.quarantine qsentinel`, because the executable is not notarised.

**Python package** (Python 3.11 or later), from the wheel in a release:

```bash
gh release download --repo ch4r10t33r/qsentinel --pattern 'qsentinel-*.whl'
```

```bash
pipx install ./qsentinel-*.whl
```

Use `pipx install './qsentinel-*.whl[llm]'` for the optional LLM features ([LLM use](#llm-use)).

**Container image:**

```bash
docker pull ghcr.io/ch4r10t33r/qsentinel:latest
```

**From source:**

```bash
git clone https://github.com/ch4r10t33r/qsentinel && cd qsentinel && uv sync
```

Then prefix commands with `uv run`, for example `uv run qsentinel --version`.

### 2. Run the example

From a clone of the repository:

```bash
qsentinel run examples/engagement.yaml -o runs/example
```

Open `runs/example/report.md`. The example scans a small sample repository and its dependencies,
and makes one TLS handshake with `example.com`.

### 3. Scan your own code

Write a manifest, `engagement.yaml`, naming what you are authorised to scan:

```yaml
client_id: acme
authorized_by: "A. Owner, Head of Security"
scope:
  paths: [/src/acme-api]
systems:
  - name: acme-api
    criticality: 4                  # 1 (low) to 5 (business-critical)
    data_classification: confidential
    targets:
      - {collector: source_code, target: /src/acme-api}
      - {collector: dependencies, target: /src/acme-api}
```

```bash
qsentinel run engagement.yaml -o runs/acme
```

The report starts as a draft. Work through [human review](#review-and-sign-off), then sign it off.

### What a run writes

| File | Contents |
|---|---|
| `report.md` | The readiness report |
| `inventory.json` | Every finding, with score, priority, recommendation and every place it was seen |
| `cbom.json` | The inventory as a CycloneDX 1.6 CBOM |
| `dependencies.json` | Cryptographic dependencies with their post-quantum status, and every supply-chain alert |
| `observations.jsonl`, `coverage.json` | The raw evidence, and what each collector did and could not see |
| `run.json` | Tool, knowledge-base and rubric versions, and hashes of the evidence and manifest, for audit |
| `decisions.jsonl` | Reviewer rulings; kept across runs in the same directory |
| `history/<run>/` | A copy of each assessment's `inventory.json`, `run.json` and `coverage.json`; an assessment identical to the last is not kept twice. `run.json` names the snapshot the report's change section compares against |

---

## Command reference

`<dir>` is an engagement directory. Reuse it across runs: reviewer decisions in it carry over.

### Global options

| Option | Effect |
|---|---|
| `--version` | Print the version and exit |
| `-h`, `--help` | Help for qsentinel or for any command (`qsentinel run --help`) |

### Scanning and assessing

| Command | Where it runs | What it does |
|---|---|---|
| `run <manifest> -o <dir> [--intel <pack>] [--no-cache]` | Anywhere with access to the targets | `collect`, then `assess` |
| `collect <manifest> -o <dir> [--ship]` | Inside the client network | Read-only scan of the manifest's targets plus approved proposals; writes the evidence |
| `assess <dir> [--intel <pack>] [--no-cache]` | Anywhere | Classifies, scores and writes the report from the evidence |
| `plan <manifest> -o <dir> --docs <file>...` | Anywhere | The planner agent reads client documents and proposes more targets (needs the LLM) |

| Option | Commands | Meaning |
|---|---|---|
| `-o`, `--out <dir>` | `run`, `collect`, `plan` | Engagement directory to write (created if missing) |
| `--intel <pack>` | `run`, `assess` | An intel pack from `intel sync`; the report then lists new guidance and how fresh it is |
| `--ship` | `collect` | After collecting, sign the evidence and `PUT` it to `QSENTINEL_SHIP_URL` |
| `--docs <file>...` | `plan` | Architecture notes, asset lists or runbooks for the planner to read |

### Review and sign-off

| Command | What it does |
|---|---|
| `review <dir>` | Lists proposed targets and findings waiting for a person, unrated rubric activities and unexamined coverage areas |
| `decide <dir> <id> approve\|reject --by <name> [--reason <why>]` | Records a ruling on a proposed target or a finding |
| `decide <dir> <id> accept --by <name> --reason <why>` | Accepts a real finding's risk, for the files it is seen in now. It is listed under "Accepted risks" (who, when, why, every location) and in the CBOM, and left out of readiness, principal risks, the backlog and the dashboard's open counts. If the finding later appears in another file, the acceptance lapses until someone rules again |
| `rate <dir> <activity> <0-4> --by <name> --reason <evidence>` | Records a reviewer's level for a rubric activity the scan cannot measure |
| `cover <dir> <area> --by <name> --reason <how>` | Records a manual review of a coverage area no collector reaches |
| `signoff <dir> --by <name>` | Issues the report; refused while anything awaits review or a reviewer-rated rubric activity is unrated |
| `backlog <dir> -o <file> [--format csv\|ado\|json] [--force]` | Exports the findings as migration work items: one per system, fix route and owner, most urgent first, then cheapest route first, then highest risk. Titles stay within 255 characters and descriptions within 30,000; past that an item points to `inventory.json` for the rest. Dismissed and test-code findings are left out; unconfirmed ones are labelled `awaiting-review`. `csv` (the default) imports into Jira, `ado` into Azure DevOps (work item type `Task`, priority 1-4). Refuses to run while a ruling awaits `assess`, to write into the engagement's own files, or to overwrite a file without `--force` |
| `dashboard <dir> -o <file>` | Writes one self-contained HTML page (no scripts, no network) from every recorded assessment: whether the report is issued (signed off for exactly this report and the latest assessment) or a draft, readiness and findings that need work by priority over time, change in those findings since the previous assessment, milestone levels and areas not examined. Findings whose target was not scanned stay counted, apart and at their last known priority, until a scan settles them; a coverage gap never shows as an improvement |
| `diff <dir> [--from <run>] [--to <run>] [--json]` | Findings new, resolved (fixed, dismissed by a reviewer, or moved to test or example code), not re-examined (gone, but a target they were seen on or a collector that found them did not re-run cleanly, so not counted as resolved) or re-rated between two assessments; by default the previous and the latest. The report shows the same change since the last assessment that differed |

### Moving evidence

| Command | What it does |
|---|---|
| `bundle <dir> -o <file>` | Packs the evidence into one signed file, for carrying out of an air-gapped network |
| `unpack <file> -o <dir>` | Verifies a bundle's signature and hashes, then extracts it; refuses a bundle that does not match |
| `intake --root <dir> --keys <file> [--host] [--port] [--cert <pem> --key <pem>] [--assess [--allow-llm]] [--allow-classical-tls]` | A permanent endpoint for scheduled collectors: accepts `PUT /<client_id>/<name>.tar.gz` only when the bundle is signed with that client's key (the keys file maps each `client_id` to its key), its manifest names the same client, and it is newer than the last bundle accepted for that client (and not dated in the future); resending the bundle last accepted gets 200. While that client's engagement is being written or assessed it answers 503 with Retry-After, and `collect --ship` retries. Keeps it under `<root>/<client_id>/inbox/` and replaces the evidence files in `<root>/<client_id>/`; the engagement's decisions and `agent_log.jsonl` are never touched, and the collector's agent log is kept as `collect_agent_log.jsonl`. `--assess` assesses after replying, without an LLM unless `--allow-llm` lets the delivered manifest's `llm` settings apply. Ship to it with `QSENTINEL_SHIP_URL=https://<intake>/<client_id>/nightly.tar.gz`. Its TLS is post-quantum: TLS 1.3 and hybrid ML-KEM key exchange only, on OpenSSL 3.5 or later; `--allow-classical-tls` accepts classical key exchange and older OpenSSL, with a warning on every start (see [qsentinel's own cryptography](#qsentinels-own-cryptography)). Every key in the keys file must be at least 32 bytes. Plain HTTP only on localhost, behind a TLS proxy. Connections are capped and time out, but there is no per-address rate limit: run it behind a proxy that has one |

### Guidance intelligence

| Command | What it does |
|---|---|
| `intel sync -o <pack> [--propose] [--model <id>]` | Fetches new guidance and research (NCSC, NIST, NSA, CIRG and others). `--propose` has the analyst agent draft knowledge-base changes for review (needs an Anthropic API key) |
| `intel proposals <pack>` | Lists the analyst's knowledge-base proposals and whether each is accepted, rejected or open |
| `intel show <pack> <id>` | Prints one proposal in full, with the change it would make |
| `intel decide <pack> <id> accept\|reject --by <name> [--reason <why>]` | Records the decision, once. Accepting writes the change to the pack's `kb_overlay.yaml`, which `assess --intel <pack>` applies under a marked knowledge-base version; the packaged knowledge base is not edited |

### Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `QSENTINEL_BUNDLE_KEY` | `collect --ship`, `bundle`, `unpack` | Shared secret that signs and verifies bundles: at least 32 bytes, e.g. from `python -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `QSENTINEL_SHIP_URL` | `collect --ship` | Where to `PUT` the bundle, for example a pre-signed object-store URL |
| `ANTHROPIC_API_KEY` | LLM features on the Anthropic API | API key; Bedrock and Vertex use the cloud's own credentials |
| `QSENTINEL_NO_AGENT_CACHE` | `assess`, `run` | Set to `1` to ask the triage and narrative agents afresh, like `--no-cache` |

---

## Engagement manifest

One YAML file per engagement. [examples/engagement.yaml](examples/engagement.yaml) is a complete example.

| Field | Required | Meaning |
|---|---|---|
| `client_id` | yes | Name used in the report and CBOM |
| `authorized_by` | yes | Who authorised the scan; printed in the report |
| `profile` | no | `default`, `financial_services`, `telecom`, or a path to your own profile YAML (planning horizon, migration years, data lifetimes, weights). `financial_services` and `telecom` are calibrated with a cited source for every value ([CALIBRATION.md](docs/CALIBRATION.md)); `default` is uncalibrated |
| `scope.hosts`, `scope.paths` | no | Allow-list. A target outside it is reported as not scanned and never touched |
| `systems` | yes | The systems to assess (below) |
| `not_applicable` | no | Coverage areas the estate does not have, each with the reason, e.g. `dnssec: No signed zones` |
| `llm` | no | `enabled` (default `false`), `provider` (`anthropic`, `bedrock`, `vertex`), `model`, `region`, `project_id` |

Each system:

| Field | Default | Meaning |
|---|---|---|
| `name` | | Name used throughout the report |
| `criticality` | 3 | 1 (low) to 5 (business-critical) |
| `data_classification` | `internal` | Looks up how long its data must stay confidential in the profile |
| `confidentiality_years` | from profile | Overrides that lifetime |
| `evidence_years` | 0 | Years records it signs must stay verifiable as evidence (receipts, audit logs) |
| `owner` | `<name> team` | Who fixes its findings |
| `vendor_managed`, `vendor` | `false`, `""` | Findings belong to a supplier and are reported once per supplier |
| `exposure` (system or target) | none | `external` or `internal`: which hop a TLS, certificate or SSH scan counts for in coverage. A target given as an IP address is inferred; a hostname with neither declared counts for no hop |
| `targets` | | `{collector, target, options}` entries; see [Collectors](#collectors) |

---

## Collectors

| Collector | Target | What it finds | Runs in the client network? |
|---|---|---|---|
| `source_code` | Directory | Cryptographic API calls (Python, JavaScript/TypeScript, Go, Java, C#, PHP, Rust, libsodium, WebCrypto), hashes, HMACs and ciphers, JWT algorithms, KMS key specs, sshd/nginx/Apache/OpenSSL/Caddy/Envoy settings, legacy TLS versions, TLS set up with Python's `ssl` or a server's certificate settings (uvicorn, Flask, and gunicorn in a `*gunicorn*.py` configuration file), with its role and any curve named with `set_ecdh_curve` (or groups left to an `OPENSSL_CONF` file the code sets before its first TLS context, at low confidence), listed to confirm at run time because the linked TLS library decides what it negotiates, certificates and public keys in PEM form wherever they appear (parsed), and private keys (header only) | No |
| `dependencies` | Directory | Every package and runtime declared in lockfiles (npm, pnpm, Yarn, Bun `bun.lock` and, with `bun` installed, `bun.lockb`, uv, Poetry, Pipenv, Go, Cargo, Bundler, Composer, NuGet), manifests (`package.json`, `pyproject.toml`, `requirements*.txt`, `pom.xml`, Gradle, `.csproj`), runtime pins (`engines`, `.nvmrc`, `.python-version`, `.tool-versions`, `go.mod`, Dockerfile `FROM`) and CycloneDX or SPDX SBOMs, each with the line declaring it | No |
| `socket_report` | A Socket full-scan export file | The same packages, with Socket's supply-chain alerts (vulnerabilities with CVE/GHSA ids, malware, deprecation) | No: reads a file the client exports |
| `semgrep` | Directory | Cryptographic calls in Python, Java, Go and JavaScript/TypeScript, parsed rather than pattern-matched, and TLS set up in code: Python `ssl` contexts and server settings, Go `tls.Config` (`MinVersion`, `CurvePreferences`), `tls.Listen`, `tls.Dial` and an HTTP transport's `TLSClientConfig`, Node `tls.createServer`, `https.createServer`, `tls.connect` and `minVersion`, and Java `SSLContext.getInstance`, each with a TLS 1.0/1.1 floor reported as a defect and named curves as that key exchange: comments do not match, and key sizes held in variables or constants are read; a size the code does not state as a number or curve name is reported as unknown. Needs Semgrep installed (`pipx install semgrep`, or `options.semgrep: <path>`; tested with 1.188.0, which CI pins); without it the target is reported as not scanned. Files over 1 MB, and files Semgrep does not read (it skips `.mts` and `.cts`), are counted in the limitations as not scanned. Run beside `source_code`, which reads configuration, certificates and JWT settings; a call both report at the same place counts once | No |
| `code_analyst` | Directory | Cryptography that patterns miss, found by the LLM and held for review | No |
| `tls_endpoint` | `host:port` | Certificate and suite from one handshake; for TLS 1.3, which key-exchange group the server picks for clients with and without post-quantum support | Yes: needs network reach |
| `ssh_endpoint` | `host:port` | Key-exchange, host-key and cipher algorithms the SSH server offers, and its version; never authenticates | Yes |
| `zeek_logs` | Directory of Zeek `ssl`, `ssh`, `x509` logs | What was negotiated on the wire, weighted by connections | No: reads existing sensor logs |
| `alb_logs` | Directory of AWS load balancer access logs | Protocol versions and suites real clients used | No |
| `tls_access_logs` | Directory of nginx, HAProxy, Envoy or CDN access logs | The same, plus the key-exchange group where it is logged | No |
| `cloudtrail_kms` | Directory of AWS CloudTrail logs | Which KMS keys sign, encrypt or agree keys, with which algorithms | No |
| `azure_activity_logs` | Directory of Azure Key Vault `AuditEvent` resource logs | The same for Key Vault keys: key type, size and curve, and how often each key signs or encrypts | No |
| `gcp_audit_logs` | Directory of Google Cloud Audit Logs for Cloud KMS | The same for Cloud KMS keys, including post-quantum ones (ML-DSA, SLH-DSA, ML-KEM) | No |

### Collector options

Set under a target's `options`.

| Collector | Option | Meaning |
|---|---|---|
| `source_code`, `dependencies` | `exclude: [dir, ...]` | Directories, relative to the target, not to read |
| `tls_endpoint` | `probe_groups: false` | Skip the TLS 1.3 key-exchange probes (default: on) |
| `tls_endpoint` | `timeout: <seconds>` | Connection timeout (default 5) |
| `tls_access_logs` | `fields: {protocol: ..., cipher: ..., host: ..., group: ...}` | Rename JSON fields |
| `tls_access_logs` | `pattern: <regex>` | For text logs: a regular expression with named groups `protocol`, `cipher`, and optionally `host` and `group` |

Log collectors read plain and gzipped files and never copy client addresses, caller identities, URLs
or user agents into the evidence. `tls_access_logs` understands nginx-style `ssl_protocol`,
`ssl_cipher`, `ssl_curve`, `host`; Envoy-style `downstream_tls_version`, `downstream_tls_cipher`; and
Cloudflare Logpush `ClientSSLProtocol`, `ClientSSLCipher`, `ClientRequestHost`. Of the common
formats, only nginx's `$ssl_curve` records the key-exchange group.

### Code that describes cryptography

`source_code` and `semgrep` report cryptography the code can use, not every place it is named.

- **Comments and docstrings are not use, but they are listed.** `source_code` separates comments
  (`#`, `//`, `/* */`, `--`, `%`, `;`, `<!-- -->`, by file type) and Python docstrings from code, and
  keeps reading code on the same line. A match in a comment is not a finding: the coverage section
  lists each one, with file, line and algorithm, as mentioned in a comment, so a line read wrongly as
  a comment is still in front of a reviewer. Semgrep matches code only. The splitter fails safe: a
  comment over several lines is recognised only when it opens at the start of a line; a `/*` later in
  a line counts only if its `*/` follows on the same line; a comment to the end of a line needs a space
  before it (so `\//` in a regular expression is code); and strings over several lines are tracked
  (triple-quoted, backtick, raw strings in C++ and Rust, C# verbatim, Lua long strings, heredocs, YAML
  block scalars, XML CDATA, and PHP and Rust quotes that span lines). Where it cannot tell, the text is
  code. As a backstop, a line inside a comment carried from an earlier line that looks like code (a
  call, `=`, `::`, `->`, a trailing `;`, `new`, `import`, `require`) is reported as a low-confidence
  finding, not a mention; prose stays a mention.
- **Markers.** A comment that starts with a marker says the matches it covers describe cryptography
  rather than use it, as in a lookup table of algorithm names, a detection rule or a knowledge file:

  ```python
  _CURVE_BITS = {"P-256": 256, "P-384": 384}  # qsentinel: describes-crypto curve names the logs use

  # qsentinel: describes-crypto-begin maps logged algorithm names to knowledge-base names
  def _algorithm(name): ...
  # qsentinel: describes-crypto-end
  ```

  `describes-crypto` covers its own line; `describes-crypto-begin` and `describes-crypto-end` cover the
  lines from one to the other; `describes-crypto-file`, in the first 10 lines, covers the whole file.
  A reason is required. A marker without one, a `-begin` that no `-end` closes (an `-end` closes the
  nearest `-begin` before it), an `-end` without a `-begin` or a `-file` marker further down is not
  honoured, and the collector's limitations name it. The marker must start the comment: marker text
  inside a string or a sentence does nothing.
- **A marker covers exactly its scope.** Whatever is on the lines it covers, real call or not, is
  treated as a description: the marker is its author's assertion, and qsentinel does not second-guess
  it. Matches outside its scope, even on the next line, are reported as usual.
- **Nothing a marker covers is hidden.** Covered matches are not findings and do not count towards
  the score or towards a library being "used in code", and they are not in the CBOM, which lists
  assets. The coverage section counts them per target and lists every file, line, algorithm and
  reason, so a reviewer can check each reason holds; the dashboard shows how many there are. A finding
  that disappears because a marker now covers it is reported in the changes (report, `qsentinel diff`,
  dashboard) as marked as describing cryptography, with the reason, never as resolved, even when the
  marker added a line above the code (it is matched by file and algorithm, not by line). The reason is
  the one piece of source text qsentinel copies into the evidence, cut at 160 characters, and the
  report shows it as plain text: markdown and HTML in it are escaped.

A real use that is not a security risk, such as SHA-1 for a non-security identifier, is not a
description: leave it reported and let a reviewer dismiss it with `qsentinel decide`, which records
who decided and why. The exception is a call that declares this itself. Python's `hashlib.md5(...)`
and `hashlib.sha1(...)` with `usedforsecurity=False` (the same for `hashlib.new("md5"|"sha1", ...)`
under Semgrep) state that the digest protects nothing, and FIPS builds require that keyword. Such calls
are treated like a marker, with the reason `usedforsecurity=False`: they are not findings, they are
listed in the coverage section, and they are counted in the collector's limitations. The keyword must be
an argument of that call, on any of its lines, and its value the literal `False`: an expression such as
`False if flag else True`, or a variable, is not followed, so the call is still reported, as is a call
without it. Counts and the change history show these as "declared not used for security", apart from
what markers cover.

---

## Examples

### A repository, its dependencies and Socket alerts

```yaml
systems:
  - name: receipts
    criticality: 5
    data_classification: confidential
    evidence_years: 10              # signed receipts must stay verifiable for 10 years
    targets:
      - {collector: source_code, target: /src/repo/packages/receipts, options: {exclude: [vendor]}}
      - {collector: dependencies, target: /src/repo}   # the root, so the workspace lockfile is read
      - {collector: socket_report, target: /exports/socket-scan.ndjson}
```

Export the Socket file with `socket scan view <scan-id> --json --stream > socket-scan.ndjson`, or
from the full-scan API. qsentinel never calls Socket itself.

### Live TLS and SSH endpoints

```yaml
scope:
  hosts: [api.acme.example, bastion.acme.example]
systems:
  - name: public-api
    targets:
      - {collector: tls_endpoint, target: "api.acme.example:443"}
      - {collector: ssh_endpoint, target: "bastion.acme.example:22"}
```

Only hosts in `scope.hosts` are contacted. The TLS probe sends no key material.

### Logs the client already has

```yaml
scope:
  paths: [/logs]
systems:
  - name: edge
    targets:
      - {collector: zeek_logs, target: /logs/zeek}
      - {collector: alb_logs, target: /logs/alb}
      - collector: tls_access_logs
        target: /logs/haproxy
        options: {pattern: '(?P<protocol>TLSv[\d.]+) (?P<cipher>\S+) (?P<host>\S+)$'}
      - {collector: cloudtrail_kms, target: /logs/cloudtrail}
```

### Collect inside a client network, assess elsewhere

```bash
export QSENTINEL_BUNDLE_KEY=...    # shared secret, at least 32 bytes: python -c "import secrets; print(secrets.token_urlsafe(32))"
export QSENTINEL_SHIP_URL=...      # e.g. a pre-signed object-store PUT URL
qsentinel collect engagement.yaml -o out --ship
```

Where the assessment runs:

```bash
qsentinel unpack bundle.tar.gz -o engagements/acme && qsentinel assess engagements/acme
```

The collector makes one outbound HTTPS upload and opens nothing inbound. In an air-gapped network,
`qsentinel bundle out -o bundle.tar.gz` packs without uploading.

### Review and sign-off

```bash
qsentinel review runs/acme
qsentinel decide runs/acme 3f9a2c1b7e40 reject --by "A. Reviewer" --reason "test fixture"
qsentinel decide runs/acme 9b1e5d07c2f4 accept --by "A. Reviewer" --reason "one-off probe keys, protect no data"
qsentinel rate runs/acme plan 2 --by "A. Reviewer" --reason "Draft plan v0.3, dated 2026-11-20"
qsentinel cover runs/acme vpn --by "A. Reviewer" --reason "IKEv2 groups read from the gateway config"
qsentinel assess runs/acme
qsentinel signoff runs/acme --by "A. Reviewer"
```

- A proposed target is scanned only after approval, and never if it is outside the scope.
- A finding made only by the LLM is held until a person confirms or rejects it.
- Only a person's rejection removes a finding from the score; an agent's opinion never does.
- `accept` is for a finding that is real but deliberately tolerated. It needs a reason, only a person can
  record it, and it never disappears: the report lists it under "Accepted risks" and `diff` shows it as
  accepted, not resolved. It covers only the files the finding was seen in when it was accepted; if the
  finding shows up in another file, the acceptance lapses and the finding waits for a new ruling.
- The readiness figure says how many accepted risks it excludes, and the executive summary's figures
  leave them out. The exposure overview and the rubric's public-key migration and priority-system
  measures still count them, because the algorithm is still in use, and an accepted algorithm with a
  public break stays in the confirmed-break list.
- A run directory assessed with an accepted finding cannot be read by a qsentinel version older than
  `accept`; the decision store can.
- Sign-off is refused while anything awaits review; re-running `assess` returns the report to draft.

### With the container image

```bash
docker run --rm -v "$PWD/engagement:/work/engagement:ro" -v "$PWD/out:/work/out" \
  ghcr.io/ch4r10t33r/qsentinel:latest run engagement/engagement.yaml -o out
```

---

## Reading the report

In order: a containment section if any algorithm in use has a recorded public break; executive
summary and readiness score; status against the NCSC milestones (2028, 2031, 2035); principal risks,
each saying what an attacker gains; defects; quantum exposure in the system's own code; cryptographic
dependencies; supply-chain alerts; supplier-owned exposure; tests, examples and scripts; remediation
routes; findings awaiting review; coverage and blind spots; assumptions and scoring method; new
guidance; and an appendix listing every location of every finding.

- **References.** Each finding has a reference (F1, F2, ...) used in the tables and principal risks.
  The appendix lists, for each, every file and line (or host or key) it was seen at, in line order,
  with the rule and text that matched, and the id `qsentinel decide` takes.
- **Coverage.** Fourteen areas where cryptography usually lives (TLS, PKI, SSH, application code,
  dependencies, key management, long-lived data, VPN, code signing, identity, DNSSEC, messaging,
  hardware keys, suppliers) are each marked examined, examined manually, not applicable, or
  NOT EXAMINED. Source files in languages `source_code` does not read are listed as NOT READ.
- **Rubric.** Eight activities from the NCSC migration timeline are scored 0 to 4. Four are computed
  from the scan; the others are rated by a named reviewer with `rate`. A milestone's status is its
  weakest activity, and an unrated activity is never credited. The rubric is data:
  [rubric.yaml](src/qsentinel/knowledge/rubric.yaml).

---

## How findings are rated

- **Defects** are wrong today, quantum or not: SHA-1, MD5, 3DES, RSA or DH under 2048 bits, TLS 1.0/1.1.
  They are rated like any security finding and can be critical.
- **Quantum exposure** is correct use of an algorithm a quantum computer breaks. It is a migration
  priority, so it is capped at high while no public break exists.
- **TLS set up in code** is not scored: the groups it negotiates and its certificate key are decided by
  the TLS library linked at run time and the certificate deployed, not by the code. Each context is listed
  under "TLS set up in code: confirm at run time" with its role and an action: scan a server with
  `tls_endpoint`, confirm a client's library version with an SBOM, and record what it showed with
  `qsentinel decide <dir> <id> approve`. Until a reviewer records that, a TLS server in code is reported as
  not examined, even when the system has a `tls_endpoint` scan: qsentinel cannot tell which server a scanned
  host reaches. Contexts whose role the code does not show are reported as not examined on their own line.
  These items are not counted in the summary's assets or in `qsentinel diff`. Groups the code names, and TLS 1.0/1.1
  floors, are rated as findings of their own.
- A **recorded public break** in the knowledge base (`broken:` on an algorithm) lifts the cap and puts a
  containment section at the top of the report. Add one only for a published, verified result.
- **NSA status** (flagged, interim, approved, post-quantum) follows NSA advisory PP-26-4956 and CNSA 2.0,
  by curve and key size: P-256, X25519 and RSA-2048 are flagged; P-384, P-521 and RSA-3072 are interim.
- **AES-128 and SHA-256** score 0 unless the profile sets `cnsa_alignment: true`. HMAC-SHA1 is inventoried
  but is not a defect.
- **Harvest now, decrypt later.** Key exchange and encryption are exposed when the data's
  confidentiality lifetime plus migration time exceeds the time to the profile's planning horizon.
- **Signatures kept as evidence.** Signed records that must stand as evidence can be forged and
  backdated once the scheme falls. A system's `evidence_years` counts for its signatures the way
  confidentiality lifetime counts for encryption; such findings are marked `evidence`.
- **Dependencies.** Packages are matched against [libraries.yaml](src/qsentinel/knowledge/libraries.yaml),
  which records what each library or runtime brings and from which version it offers ML-KEM or
  ML-DSA, with a source for every version. Each library's algorithms become findings, ranked no
  higher than medium unless the dependency is direct and the system's own code uses the same
  algorithm. The action is to upgrade to a stated version, to require it where a range or floating
  tag also allows older releases, or to replace the library. Unresearched libraries are reported as
  *not yet established*, never as lacking support. Runtimes contribute their default TLS key exchange.
- **Tests, examples, scripts and development dependencies** are reported apart, ranked low, and left
  out of the readiness score.
- **Origin and owner.** Findings in a `vendor_managed` system are reported once per supplier. Others
  name the system's `owner`.
- **Fix route**: configuration, certificate reissue, key replacement, dependency upgrade, code change
  or vendor. The report groups findings by route, cheapest first.

The report prints its scoring formula, the profile's weights and the priority bands.

**Calibrated profiles (2026.12.1).** `financial_services` and `telecom` plan for a cryptographically relevant
quantum computer by **2033**. Their migration years and data lifetimes come from regulator, standards-body
and survey sources, recorded per value in the profile's `sources` and set out in
[docs/CALIBRATION.md](docs/CALIBRATION.md). Their score weights and the rubric thresholds remain practice
judgment: no external source sets them. `tests/test_calibration.py` fails if a value changes while its
source stays the same.

| Profile | Horizon | Migration years (in-house / vendor-managed) | Data lifetime in years (internal / confidential / restricted) |
|---|---|---|---|
| `financial_services` | 2033 | 5 / 8 | 7 / 10 / 25 |
| `telecom` | 2033 | 5 / 10 | 3 / 10 / 20 |
| `default` (uncalibrated) | 2035 | 3 / 5 | 3 / 7 / 15 |

---

## Deployment

**Container.** One image runs every command, unprivileged. See
[With the container image](#with-the-container-image).

**Kubernetes.** The Helm chart in [deploy/helm/qsentinel](deploy/helm/qsentinel) runs the collector as
a one-off Job, or as a CronJob when `schedule` is set. The engagement directory lives on a persistent
volume so decisions survive between runs. The pod runs unprivileged with a read-only root filesystem
and no Kubernetes API access. Mount log volumes with `extraVolumes` and `extraVolumeMounts`, and list
the mounted paths under `scope.paths`.

```bash
helm install acme deploy/helm/qsentinel --set-file manifest=engagement.yaml --set schedule="0 2 * * 0"
```

**Passive sensor.** For clients with no network monitoring, [deploy/sensor](deploy/sensor) runs Zeek on
a host receiving mirrored traffic and keeps handshake metadata only: no payload and no client
addresses. The `zeek_logs` collector reads its output.

```bash
cd deploy/sensor && CAPTURE_INTERFACE=eth1 docker compose up -d
```

Zeek closes its logs every hour, and an `expire` service deletes closed logs older than
`RETENTION_DAYS` (default 30), so the sensor can run permanently. Collect at least once per retention period.

---

## qsentinel's own cryptography

Evidence describes a client's weakest cryptography, so qsentinel protects it with algorithms a quantum
computer does not break, wherever qsentinel decides.

**The intake.** `qsentinel intake --cert --key` serves TLS 1.3 only, and only the hybrid ML-KEM
key-exchange groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. A delivery recorded today
cannot be decrypted later, and a client that offers only classical groups is refused. This needs
OpenSSL 3.5 or later in the intake's Python; the container image has it, and its build fails without it.
Python cannot restrict a server's groups, so the intake restarts itself with `OPENSSL_CONF` pointing at
the bundled [openssl-pq.cnf](src/qsentinel/knowledge/openssl-pq.cnf). At startup it checks that a
classical-only handshake is refused and a hybrid one is answered. It refuses to start if either check
fails or the result is unclear, and logs the result with the certificate's key algorithm:

```
intake TLS: TLS 1.3 only; OpenSSL 3.5.9 29 Sep 2026; certificate key ML-DSA-65
intake TLS: hybrid post-quantum key exchange only (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024); a classical-only handshake was refused
```

- Use an ML-DSA certificate, so that the intake's identity cannot be forged with a quantum computer
  either. The intake warns when the key is anything else. Make one with OpenSSL 3.5 or later:
  `openssl req -x509 -newkey mldsa65 -days 365 -nodes -subj /CN=intake.example.com -addext subjectAltName=DNS:intake.example.com -keyout key.pem -out cert.pem`.
  Collectors trust it through `SSL_CERT_FILE` or the system store, and they need OpenSSL 3.5 too.
- If you set `OPENSSL_CONF` yourself, the intake uses yours only if it is hybrid-only too. It runs the
  same check, and refuses to start if a classical handshake is accepted or the file cannot be read. An
  empty `OPENSSL_CONF` counts as unset.
- **Outbound connections from the intake need ML-KEM too.** The hybrid-only configuration applies to every
  TLS connection the intake process makes, not only to the ones it accepts. Model calls under
  `--assess --allow-llm` therefore need a server that offers a hybrid ML-KEM group. The supported providers
  do today: the Anthropic API, Bedrock and STS, and Vertex with its OAuth endpoint. Other hosts may not,
  for example `login.microsoftonline.com`, and nor may a TLS-inspecting egress proxy. Those connections
  fail. Run `assess` in a separate process if you need them.
- `--allow-classical-tls` is the only escape hatch, for clients or hosts without ML-KEM. It accepts
  classical key exchange and an OpenSSL older than 3.5, and it logs a warning on every start. TLS 1.3 is
  still required.

**Shipping.** `collect --ship` requires TLS 1.3, verifies the intake's certificate and name, and warns
when its OpenSSL is older than 3.5, because it can then only offer classical key exchange. It checks the
bundle key before collecting.

**Bundles.** The index of every bundle is signed with HMAC-SHA256. With a 256-bit random key that stays
secure against a quantum computer, since Grover's search only halves the effective key length. Keys
shorter than 32 bytes are refused for signing and in the intake's keys file. That is a check of length,
not of entropy: a 32-character passphrase passes but is far weaker. Generate every key with
`python -c "import secrets; print(secrets.token_urlsafe(32))"`. Bundles signed with a shorter key before
this rule still verify with `qsentinel unpack`, with a warning, so earlier evidence stays readable.

> **Upgrading:** an intake whose keys file holds any key shorter than 32 bytes refuses to start. Rotate
> those keys before upgrading: generate a new key for each client, put it in the keys file, and give it to
> that client's collectors as `QSENTINEL_BUNDLE_KEY`. Collectors with a short key cannot ship until then.

**Hashing.** Evidence files, bundles, the signed-off report, cache keys and prompts are hashed with SHA-256. SHA-1 is used only
to derive short identifiers for findings and proposals, marked `usedforsecurity=False`, which qsentinel's own
collectors list rather than report (see Markers). Reviewer rulings
are recorded against those identifiers, so their values never change.

**What qsentinel does not decide.**
- Outbound TLS from any process other than the intake: `collect`, `assess`, `intel sync`, and their model
  and feed calls. On OpenSSL 3.5 or later, Python offers X25519MLKEM768 first, but the server picks the
  group, and it may pick a classical one. (Inside the intake, see above: only hybrid groups are offered.)
- Releases and the image: these are not signed today. Downloads are checked against `SHA256SUMS`, and
  images are pulled from GHCR over TLS. Signing with cosign or Sigstore would use ECDSA, which is
  classical, until those tools support ML-DSA. The PyPI upload, when enabled, carries Sigstore
  attestations, which are ECDSA.
- Client certificates and a TLS-terminating proxy in front of the intake are yours. If they use RSA or
  ECDSA, that part is classical.

---

## LLM use

Off by default; every feature above works without it. Set `llm.enabled: true` in the manifest and
install the extra (`pipx install './qsentinel-*.whl[llm]'`, or `uv sync --extra llm` from source).
The standalone executables do not include the LLM client. The LLM then:

- proposes targets from client documents (`plan`);
- reads source code for cryptography that patterns miss, when a system lists a `code_analyst` target;
- triages ambiguous findings and drafts the executive summary.

`code_analyst` sends source code to the model; the other agents send finding metadata (algorithm
names, file paths, hostnames). Get the client's agreement first. Set `llm.provider` to `bedrock` or
`vertex` (with `region`, and `project_id` for Vertex) to keep everything inside the client's own
cloud tenant. On the Anthropic API, calls use Claude Opus 5.5.

---

## Development and releases

```bash
uv sync
uv run ruff check src tests
uv run mypy
uv run pytest -q
```

CI ([ci.yml](.github/workflows/ci.yml)) runs these on Python 3.11 to 3.13, lints and renders the Helm
chart, and builds the container image.

**Releasing.** Set `__version__` in [src/qsentinel/\_\_init\_\_.py](src/qsentinel/__init__.py), commit,
then tag and push:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

The release workflow ([release.yml](.github/workflows/release.yml)) checks that the tag matches the
version, runs the tests, and builds the wheel and sdist, the standalone executables (each one runs
the example engagement before it is published) and the container image. It then publishes a GitHub
release with `SHA256SUMS` and pushes the image to `ghcr.io/ch4r10t33r/qsentinel`. Publishing to PyPI
runs only when the repository variable `PUBLISH_PYPI` is `true` and PyPI trusted publishing is set up
for this workflow.

To build locally:

```bash
uv build
```

```bash
uv sync --group build && uv run pyinstaller --onefile --name qsentinel --collect-data qsentinel --copy-metadata qsentinel packaging/entry.py
```

Client output directories (`runs/`, `engagements/`, `intel/`) are git-ignored.
