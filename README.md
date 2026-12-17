# qsentinel

qsentinel scans an organisation's cryptography and produces a post-quantum (PQ) readiness assessment:

- a cryptographic inventory, exported as a CycloneDX CBOM;
- a prioritised list of quantum-vulnerable findings, with harvest-now-decrypt-later exposure and the
  file and line, host or key where each was seen;
- an assessment of dependencies and runtimes: which libraries bring vulnerable algorithms and which
  version adds post-quantum ones;
- a report that states its own coverage and blind spots, scored against the NCSC migration milestones.

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) explains every design decision and the known gaps.

**Contents:** [Getting started](#getting-started) · [How-to guides](#how-to-guides) ·
[Command reference](#command-reference) ·
[Engagement manifest](#engagement-manifest) · [Collectors](#collectors) ·
[Reading the report](#reading-the-report) · [How findings are rated](#how-findings-are-rated) ·
[Deployment](#deployment) · [LLM use](#llm-use) · [Development and releases](#development-and-releases)

---

## Getting started

**In short**, on macOS or Linux with only bash, git and curl:

```bash
git clone https://github.com/ch4r10t33r/qsentinel && cd qsentinel && scripts/deploy-local.sh
```

```bash
qsentinel init
```

```bash
qsentinel run engagement.yaml -o runs/my-repo
```

Then open `runs/my-repo/report.md`. Each step is explained below.

### 1. Install

**From source, in one command (recommended).** From a clone of this repository:

```bash
scripts/deploy-local.sh
```

The script installs whatever is missing ([uv](https://docs.astral.sh/uv), a Python 3.11 or later through uv, and
Semgrep at the version qsentinel is tested with). Then it does four things:

1. Runs the checks CI runs (lint, type check, tests).
2. Installs the `qsentinel` command into `~/.local/bin`, with every optional feature.
3. Builds the `qsentinel:local` container image, if Docker is running.
4. Runs the example engagement with the command and the image, to prove both work.

Re-run it after `git pull` to update. Open a new terminal afterwards if `qsentinel` is not found: the script
prints the folder to add to `PATH`.

| Option | What it does |
|---|---|
| `--quick` | Skip the checks: a few seconds instead of a few minutes |
| `--no-image` | Skip the container image. Without Docker the image is skipped anyway, with a note on getting it |
| `QSENTINEL_EXTRAS=llm,aws` | Install only these optional features (default `llm,aws,azure,gcp`; empty installs none and makes the image smaller) |
| `--help` | Show these options |

The script does not install Docker or git.

**Standalone executable** (no Python needed). Each [release](https://github.com/ch4r10t33r/qsentinel/releases)
has builds for Linux (x86_64, arm64), macOS (Apple silicon) and Windows (x86_64). Download one from the
releases page, or with the GitHub CLI:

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

**Container image** (public; no login needed). From 0.6.0 it is built for x86_64 and arm64, and Docker pulls
the one that matches the host. Earlier versions are x86_64 only: on Apple silicon or other arm64 hosts,
run them with `--platform linux/amd64`.

```bash
docker pull ghcr.io/ch4r10t33r/qsentinel:latest
```

Check the install:

```bash
qsentinel --version
```

### 2. Describe what to scan: `qsentinel init`

qsentinel scans only what an engagement manifest (a YAML file) lists. `qsentinel init` writes one for a code
repository by asking a few questions. Press Enter to take the default shown in brackets.

```bash
qsentinel init
```

| Question | Default | What to answer |
|---|---|---|
| Repository to scan | none | A local folder, or a GitHub or GitLab link (`https://…`, `ssh://…` or `git@host:owner/repo`). A link is cloned |
| Clone it into | `repos/<name>` | Only asked for a link. A folder already holding a checkout can be reused as it is |
| Client or project ID | the repository's name | A short name for the engagement; it names the report |
| Use criticality 3 and classification 'internal' for all of them? | yes | Answer `n` to set each detected system's criticality (1 low to 5 business-critical) and data classification (`public`, `internal`, `confidential`, `restricted`) |
| Profile | `default` | How findings are scored for a sector: `default`, `financial_services` or `telecom`, or the path to your own profile YAML |
| Authorized by | none (required) | Who approved this scan, for example `Jane Doe, CISO`. It is recorded in the report |
| Enable the LLM? | no | With it on, finding metadata and source files are sent to the model provider. If yes: the provider (`anthropic`, `bedrock` or `vertex`), and the region and project they need |
| Write the manifest to | `engagement.yaml` | Any path. An existing file is only overwritten if you say so. `-o <file>` sets the default |

**Systems come from the repository, not from questions.** `init` reads the repository and makes one system for
each folder that holds its own project file: `package.json`, `pyproject.toml`, `setup.py`, `go.mod`,
`Cargo.toml`, `pom.xml`, Gradle, `.csproj`, `Gemfile`, `composer.json`, `mix.exs` or `Package.swift`.
- **Skipped:** tests, examples, fixtures, docs, vendored and build folders.
- **Names:** each system takes the name its project file gives, else the folder's name.
- **No double counting:** an outer system leaves out the projects inside it.
- **The root:** the repository root is a system only if it is a project itself or holds files no project does.

`init` lists what it found before asking about criticality. For a monorepo, the result looks like this:

```yaml
client_id: shop
profile: default
authorized_by: Jane Doe, CISO
scope:
  paths:
  - /home/jane/repos/shop
systems:
- name: shop                       # the root: everything the projects below do not hold
  criticality: 3
  data_classification: internal
  targets:
  - collector: source_code
    target: /home/jane/repos/shop
    options:
      exclude: [packages/api, services/billing]
  - collector: dependencies
    target: /home/jane/repos/shop
    options:
      exclude: [packages/api, services/billing]
- name: '@shop/api'                # packages/api/package.json
  criticality: 3
  data_classification: internal
  targets:
  - {collector: source_code, target: /home/jane/repos/shop/packages/api}
  - {collector: dependencies, target: /home/jane/repos/shop/packages/api}
# ... one entry per detected system
llm:
  enabled: false
```

The manifest is checked before it is written, so `run` accepts it as it stands. Edit it afterwards for anything
`init` does not ask:
- systems that face the internet (`exposure: external`) or keep signed records for years (`evidence_years`);
- TLS and SSH endpoints, logs or cloud accounts to scan.

[Engagement manifest](#engagement-manifest) lists every field, and [Collectors](#collectors) every collector.

### 3. Run the scan

```bash
qsentinel run engagement.yaml -o runs/my-repo
```

This collects the evidence and writes the report to `runs/my-repo/report.md`. Re-running into the same folder
keeps earlier reviewer decisions and adds the run to the history. Useful options:

| Option | Use it to |
|---|---|
| `--fail-on high` | Fail a build (exit status 3) when an open finding is high or critical ([Gate a build](#gate-a-build-and-show-findings-in-code-scanning)) |
| `--sarif findings.sarif` | Also write the findings for GitHub code scanning |
| `--intel <pack>` | Use guidance from `qsentinel intel sync` |
| `--no-cache` | Ask the LLM agents afresh, rather than reusing their earlier answers |

### 4. Review and sign off

The report says DRAFT until a person has reviewed it.

```bash
qsentinel review runs/my-repo
```

This lists what is waiting. Each item has its own command:
- `qsentinel decide runs/my-repo <id> approve|reject|accept --by "<name>" --reason "<why>"`: rule on a finding.
- `qsentinel rate runs/my-repo <activity> <0-4> --by "<name>" --reason "<evidence>"`: rate a rubric activity
  the scan cannot measure.
- `qsentinel cover runs/my-repo <area> --by "<name>" --reason "<how>"`: record a coverage area you checked by
  hand.

When nothing is left, issue the report:

```bash
qsentinel signoff runs/my-repo --by "<name>"
```

[Assess a code repository](#assess-a-code-repository) walks through review in detail. With reviewers enrolled,
`--as <id> --key <file>` replaces `--by` ([Authenticate reviewers](#authenticate-reviewers-and-use-the-review-queue)).

### Try the example first

To see a finished report without writing a manifest, from a clone of the repository:

```bash
qsentinel run examples/engagement.yaml -o runs/example
```

The example scans a small sample repository and its dependencies, and makes one TLS handshake with `example.com`.

### What a run writes

| File | Contents |
|---|---|
| `report.md` | The readiness report: summary, what to fix first, the findings, libraries, milestones and coverage |
| `report-details.md` | The supporting detail: every place each finding was seen and what an attacker gains, remediation recipes, each system's libraries, test code, full coverage and the scoring method. `report.md` records its SHA-256 |
| `inventory.json` | Every finding, with score, priority, recommendation and every place it was seen |
| `cbom.json` | The inventory as a CycloneDX 1.6 CBOM. Each occurrence is a file and line, a network endpoint as host and port with its protocol (`tls://api.example.com:443`, never a line), or a name such as a cloud key, as each collector records it |
| `dependencies.json` | Cryptographic dependencies with their post-quantum status, and every supply-chain alert |
| `observations.jsonl`, `coverage.json` | The raw evidence, and what each collector did and could not see |
| `run.json` | Tool, knowledge-base and rubric versions, and hashes of the evidence and manifest, for audit |
| `decisions.jsonl` | Reviewer rulings; kept across runs in the same directory |
| `agent_log.jsonl` | Only with the LLM enabled: every model call, with a hash of its input and its raw output. An evidence bundle carries it redacted (see [LLM use](#llm-use)) |
| `history/<run>/` | A copy of each assessment's `inventory.json`, `run.json` and `coverage.json`; an assessment identical to the last is not kept twice. `run.json` names the snapshot the report's change section compares against |

---

## How-to guides

Step-by-step guides for a first-time user. Reference material is further down:
[commands](#command-reference), [manifest fields](#engagement-manifest), [collectors](#collectors) and
[their options](#collector-options). For the design, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

> **Before you start: authorisation and scope**
>
> - Get written authorisation from the client. Put the name and reference in `authorized_by`; it is
>   printed at the top of every report.
> - List everything you may touch under `scope`. `scope.hosts` holds host names or IP addresses,
>   matched exactly, so `api.acme.example` does not allow `www.acme.example`. `scope.paths` holds
>   directories, and everything beneath them is allowed.
> - Every target is checked against `scope` before any collector runs. A target outside it is never
>   contacted or read, and the report lists it as `NOT SCANNED: outside the authorised scope`.
> - Collectors are read-only. Code and log collectors read files. TLS and SSH collectors make
>   handshakes and disconnect.

### Assess a code repository

Finds quantum-vulnerable and weak cryptography in a repository and its dependencies, then takes the
report through review to the exports.

**You need:**
- qsentinel, installed as described under [Install](#1-install).
- A checkout of the repository.
- Optionally, Semgrep 1.188.0 (the version CI tests with) for the `semgrep` collector:
  `pipx install semgrep==1.188.0`. Without it, that target is reported as not scanned. The container
  image includes it (`--build-arg SEMGREP_VERSION=""` leaves it out).

**Steps**

1. Write `engagement.yaml`:

   ```yaml
   client_id: acme
   profile: financial_services        # or default, telecom, or a path to your own profile
   authorized_by: "A. Owner, Head of Security (statement of work SOW-042)"
   scope:
     paths: [/src/acme-api]
   systems:
     - name: acme-api
       criticality: 4                 # 1 (low) to 5 (business-critical)
       data_classification: confidential
       owner: API platform team       # who fixes its findings
       targets:
         - {collector: source_code, target: /src/acme-api, options: {exclude: [vendor]}}
         - {collector: semgrep, target: /src/acme-api}
         - {collector: dependencies, target: /src/acme-api}
   ```

   `source_code` reads code and configuration. `semgrep` parses calls in Python, Java, Go,
   JavaScript/TypeScript, C#, PHP and Rust, and libsodium calls in C. `dependencies` reads lockfiles, manifests and SBOMs. A call that both code
   collectors report counts once. To add Socket's supply-chain alerts, export a full scan with
   `socket scan view <scan-id> --json --stream > socket-scan.ndjson`, put the file under `scope.paths`,
   and add `{collector: socket_report, target: <file>}`. qsentinel never calls Socket itself.

2. Run it:

   ```bash
   qsentinel run engagement.yaml -o runs/acme
   ```

   Each target prints a line such as `acme-api / semgrep / /src/acme-api: 4 observation(s)`, or
   `NOT SCANNED (...)` with the reason.

   **With the container image instead:** the image is public, so no login is needed. It runs as uid 10001, which must be able to write the output
   directory. Mount the repository read-only at the path the manifest names, and put the manifest in a
   directory of its own:

   ```bash
   mkdir -p config runs/acme && cp engagement.yaml config/ && sudo chown 10001 runs/acme
   docker run --rm -v /src/acme-api:/src/acme-api:ro -v "$PWD/config:/work/config:ro" \
     -v "$PWD/runs/acme:/work/out" ghcr.io/ch4r10t33r/qsentinel:0.5.1 run config/engagement.yaml -o out
   ```

3. Open `runs/acme/report.md`. It starts with `> **DRAFT** Not signed off.` The key sections:
   - **What to fix first** lists changes, not findings: each row is one fix (for example "Move key
     exchange to hybrid ML-KEM (Python)") with the findings it closes and the systems they are in.
     *HNDL* marks data recorded today that must stay secret past the migration.
   - **Findings in the systems' own code** has one row per finding. *Weak today* findings (MD5, SHA-1,
     short RSA keys, TLS 1.0) are wrong whatever happens with quantum computers; fix them on the normal
     security timetable. *Quantum* findings are correct use of an algorithm a quantum computer breaks.
   - **Cryptographic libraries** lists each library once, with the systems that ship it, whether any
     version adds post-quantum algorithms, and the action. A library finding stays at medium or below
     unless your own code uses the same algorithm.
   - **TLS set up in code: confirm at run time** lists where the code sets up TLS, as server or client.
     These items are not scored, because the TLS library and the deployed certificate decide what is
     negotiated. Confirm a server with a [`tls_endpoint` scan](#check-tls-and-ssh-endpoints), then record
     the result with `decide ... approve`.
   - **Coverage** says which areas were and were not examined.

   `report-details.md` holds the rest: every place each finding was seen (under its reference, F1, F2,
   ...), the remediation recipes, each system's libraries, findings in tests, examples and scripts (ranked
   low and kept out of the readiness score), every target scanned, matches that are not findings (comment-only
   mentions, code marked with [`describes-crypto`](#code-that-describes-cryptography), MD5 or SHA-1 called
   with `usedforsecurity=False`), and the scoring method.

   [Reading the report](#reading-the-report) and [How findings are rated](#how-findings-are-rated) cover
   every section.

4. See what needs a person:

   ```bash
   qsentinel review runs/acme
   ```

   ```
   Proposed targets awaiting approval: 0
   Findings awaiting review: 1
     48cecaa06804  acme-api / Ed25519 (signature) at webhooks.js:5
         found by source_code. No LLM configured; manual triage required.
   Rubric dimensions not yet rated: plan, suppliers, infrastructure, roadmap
   Coverage areas not examined: tls.external, tls.internal, pki.external, pki.internal, ssh.external, ssh.internal, key_management, data_at_rest, vpn, code_signing, identity, dnssec, messaging, hardware, third_party
   ```

5. Record a ruling for each item. Every ruling needs a name, and is kept in `decisions.jsonl`:

   ```bash
   # A finding: approve if real, reject if not, accept if real but deliberately tolerated.
   qsentinel decide runs/acme 48cecaa06804 approve --by "A. Reviewer" --reason "Ed25519 webhook signature check"
   # A rubric activity the scan cannot measure, 0 to 4, with the evidence.
   qsentinel rate runs/acme plan 1 --by "A. Reviewer" --reason "No written plan; owner interview 2026-12-01"
   qsentinel rate runs/acme suppliers 0 --by "A. Reviewer" --reason "No supplier inventory exists"
   qsentinel rate runs/acme infrastructure 1 --by "A. Reviewer" --reason "HSM vendor letter, 2026-11"
   qsentinel rate runs/acme roadmap 0 --by "A. Reviewer" --reason "No roadmap"
   # An area no collector reaches, examined by hand. tls.internal covers one hop; tls covers both.
   qsentinel cover runs/acme code_signing --by "A. Reviewer" --reason "Release signing reviewed with the build team"
   ```

   What `accept` does, and what it covers, is in the [command reference](#review-and-sign-off).

6. Apply the rulings, then issue the report:

   ```bash
   qsentinel assess runs/acme
   qsentinel signoff runs/acme --by "A. Reviewer"
   ```

   `signoff` is refused while a finding awaits review or a reviewer-rated activity is unrated.
   Unexamined coverage areas stay listed but do not block it. It is also refused if `report.md` is not the
   report the engagement's inputs produce: `signoff` renders the report again from the manifest, the
   observations, the verified decision log and the intel pack the assessment used, at the time and date it
   was made, with the model's answers reused from `agent_cache/` (nothing is asked again), and compares.
   Replacing `report.md` and the digest `run.json` keeps of it is therefore not enough; changing an input
   changes the report too. `report.md` records the SHA-256 of `report-details.md`, and `signoff` is refused if
   the details file is missing or differs from it. It is also refused, where reviewers are enrolled, if `run.json` names another root
   of trust than the decision log. The report then starts with `> **ISSUED** Signed off by A. Reviewer`.

   A signed sign-off also appends a `Sign-off signature` section: the signed line from `decisions.jsonl`, the
   signer's public key and fingerprint, the registry's root and id, the decision log's head, and the decision
   log up to the sign-off (`log`, compressed). The line's `subject_id` is the SHA-256 of the report above that
   section, less its first line. A report travels beyond the client, to auditors and regulators, so by default
   the log is redacted (`log_form: redacted`): the enrolments, revocations and the sign-off line in full, and
   every other line by its SHA-256 only. It carries no ruling, no finding id and no reason. `reviewers:
   {embed_log: full}` in `manifest.yaml` embeds the whole log instead (`log_form: full`), which discloses every
   ruling: what was accepted, confirmed, rejected or rated, by whom, when, on which findings and files, and
   the free-text reason given. The section says which form it carries. A client checks the report with only
   the report and the root fingerprint agreed with the assessor:

   ```bash
   qsentinel verify-report report.md --root ed25519:… [--engagement <id>] [--previous earlier-report.md]
   ```

   It replays the embedded log's full lines as the engagement does: the signer must have been enrolled with
   `signoff` under that root, by enrolments each signed in turn back to the root's own, and not revoked before
   signing; the sign-off line must be the log's last and its signature must hold; and the report must be the
   text it signs. A line given by its hash is never replayed, so whatever it was, it enrols and revokes no
   one. That cannot be used to hide a revocation: the sign-off line, signed, names the log it follows (its
   length, a hash over its line hashes, and which lines are enrolments and revocations), each of those must
   be given in full, and a changed, added or removed line is refused. `--previous` takes a report issued
   earlier for the same engagement: the new report's log must start with all of that one's lines, compared by
   their hashes, so lines removed since (a rolled-back log) are caught, and so is a line the earlier report
   shows as an enrolment or revocation that the new one gives by its hash. It exits 0 when everything holds
   and 1, saying what does not, otherwise (a report with no signature section included).

   What the signature cannot rule out is the signer's own lie. A key kept after its revocation can sign a
   sign-off that names its revocation as a ruling, and a redacted report of it verifies on its own, as a
   report whose whole log was cut off above the revocation would. Checked with `--previous` against a report
   issued after the revocation, both are refused. Likewise, the redacted lines between two full lines are
   held to the log by the signer's word: a dishonest signer can name hashes of a log other than the one their
   sign-off follows, and only the whole log (or `reviewers: {head: <path>}`, below) shows that.

7. Export:

   ```bash
   qsentinel backlog runs/acme -o acme-backlog.csv              # Jira CSV import
   qsentinel backlog runs/acme -o acme-ado.csv --format ado     # Azure DevOps import
   qsentinel dashboard runs/acme -o acme-dashboard.html         # one HTML page, no scripts
   ```

   The CycloneDX 1.6 CBOM is already in `runs/acme/cbom.json`. The backlog has one item per system,
   fix route and owner, and refuses to run while a ruling has not yet been applied by `assess`.

8. After the client fixes something, run again into the **same** directory, so rulings carry over,
   and compare:

   ```bash
   qsentinel run engagement.yaml -o runs/acme
   qsentinel diff runs/acme
   ```

   ```
   20261206T085703Z -> 20261206T085712Z: 1 new, 1 resolved, 0 accepted as a risk (not resolved), 0 re-opened (accepted or rejected before), 0 marked as describing cryptography (not resolved), 0 not re-examined (not re-scanned cleanly; not resolved), 0 re-rated
     new        low      acme-api / SHA-256 (hash) at payments.py:21
     resolved   medium   acme-api / MD5 (hash) at payments.py:21  [moved to test or example code]
   ```

   Here the MD5 call was replaced and a test that uses MD5 was added. A finding is *resolved* only when
   the place it was seen was scanned again cleanly. Otherwise it is *not re-examined*. A newly marked
   finding is *marked*, an accepted one *accepted*, and one whose acceptance or rejection lapsed *re-opened*; none of these
   counts as resolved. Any new assessment returns the report to draft, so sign off again.

Code that only names algorithms, such as detection tables or lookups, should be marked rather than
dismissed one by one; see [Code that describes cryptography](#code-that-describes-cryptography).

### Gate a build and show findings in code scanning

Fails a CI build on new quantum-vulnerable cryptography, and shows each finding on its line in GitHub code
scanning.

**You need:** a manifest in the repository that scans the checkout, for example `.github/qsentinel.yaml`:

```yaml
client_id: acme
authorized_by: "acme engineering, CI on its own repository"
scope:
  paths: ["."]
systems:
  - name: acme-api
    criticality: 4
    confidentiality_years: 10
    targets:
      - {collector: source_code, target: "."}
      - {collector: dependencies, target: "."}
```

**The workflow** (`.github/workflows/qsentinel.yml`):

```yaml
name: qsentinel
on: [push, pull_request]
permissions:
  contents: read
  security-events: write  # for upload-sarif
jobs:
  pq-readiness:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Install qsentinel
        env:
          GH_TOKEN: ${{ secrets.QSENTINEL_RELEASES_TOKEN }}  # read access to ch4r10t33r/qsentinel
        run: |
          gh release download --repo ch4r10t33r/qsentinel --pattern 'qsentinel-*-linux-x86_64.tar.gz'
          tar xzf qsentinel-*-linux-x86_64.tar.gz && sudo mv qsentinel-*/qsentinel /usr/local/bin/
      - name: Assess
        run: qsentinel run .github/qsentinel.yaml -o "$RUNNER_TEMP/qsentinel" --fail-on high --sarif qsentinel.sarif
      - name: Upload to code scanning
        # Also when the gate failed, so the alerts show what failed it; not when the run itself failed.
        if: ${{ !cancelled() && hashFiles('qsentinel.sarif') != '' }}
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: qsentinel.sarif
          category: qsentinel
```

**What fails the build.** `--fail-on high` exits with status 3 when any finding of high or critical priority
is open. A finding is not open when a person accepted its risk or dismissed it as a false positive (an
agent's false-positive verdict is advice and does not count), and a match a
[`describes-crypto` marker](#code-that-describes-cryptography) covers is not a finding at all. Findings
that carry no risk, such as a post-quantum algorithm, never fail it. The threshold is read in any case
(`HIGH` works too). With no open finding at the threshold, a target that was not scanned (unreadable,
unreachable, or outside the manifest's `scope`), or no target scanned at all, exits with status 4: the gate
cannot pass what nobody looked at. Any error (an unreadable manifest, a file that cannot be written) exits
with status 1, and a mistyped option with status 2, so a pipeline can tell a failed gate from a failed run.
The failing findings, with the places they are open, and the targets not scanned are listed on standard
error.

**Accepted risks in CI.** Rulings live in the engagement directory's `decisions.jsonl`, and a CI run starts
with an empty one. To carry acceptances into CI, commit the file (for example as
`.github/qsentinel-decisions.jsonl`) and copy it into the output directory before `run`:
`mkdir -p "$RUNNER_TEMP/qsentinel" && cp .github/qsentinel-decisions.jsonl "$RUNNER_TEMP/qsentinel/decisions.jsonl"`.
Code that only names algorithms is better marked than accepted.

**What the SARIF file holds.** One result per finding and file, at the line it was seen, with rule id
`qsentinel/<kind>/<algorithm>` (for example `qsentinel/exposure/RSA`) and level `error` for critical and
high, `warning` for medium and `note` for low. Only files under the current directory are written, as
paths relative to it, so run qsentinel from the repository root. A place with no file and line (a network
endpoint, a cloud key) or a file outside the current directory is left out, so no local path of the
scanning machine is published; the command prints how many places were left out, and the report lists
them. An accepted risk is kept, marked as a suppression with who accepted it and why. A finding a person
dismissed as a false positive is left out, as the gate ignores it; an agent's verdict alone changes
nothing.

**Check only what a pull request introduces.** A full scan reports every finding the project already has, so
a PR check gated on it fails until all of them are fixed. Two options narrow it to what the PR adds:

- `--diff <base>` (on `run` and `collect`) scans only the files changed since the merge base of `<base>` and
  HEAD: committed, uncommitted and untracked. Deleted files are skipped; a renamed file is scanned under its
  new name and remembers its old one. Only code targets (`source_code`, `semgrep`, `code_analyst`) can be
  narrowed; any other target (`dependencies`, a host, a log) is scanned in full, and the output says so. A
  changed file is still scanned whole, so it reports a finding the file already had.
- `--baseline <file>` (on `run` and `assess`) gates, prints and writes to SARIF only the places findings are
  seen that the baseline does not hold. A place is matched on the finding id, the file (relative to the
  target) and what matched there, never on the line, so code added above a finding does not make it new, and
  places are counted, so a second RSA key generation in a file that had one is new. Write a baseline from a
  full scan with `--write-baseline <file>`. It holds finding ids and digests only: no absolute path, line, file
  or host name, or matched text. So it can be committed, and a scan does not read it as cryptography. It also
  records the qsentinel and knowledge-base versions; when they differ from the run's, the output says so,
  since finding ids follow the knowledge base's algorithm names and a renamed one reads as new.
  `report.md`, `inventory.json` and the CBOM still list every finding.

**A PR cannot whitelist its own findings.** A baseline in the checkout is part of the change under review.
With `--diff` (and `assess` of evidence collected with it), a baseline that git tracks is read as it was at
the merge base, never from the PR's copy, and the output says "as of the merge base". A baseline the PR itself
adds is refused (status 1). A baseline outside the checkout, or one git ignores, is read from disk: the PR
cannot have edited it.

Together they fail a PR that adds classical cryptography and pass one that only edits code around what was
already there. Write the baseline once from the default branch and commit it (refresh it as findings are
fixed or accepted):

```bash
qsentinel run .github/qsentinel.yaml -o /tmp/qsentinel --write-baseline .github/qsentinel-baseline.json
```

Then run on pull requests:

```yaml
name: qsentinel-pr
on: pull_request
permissions:
  contents: read
  security-events: write
jobs:
  pq-new-findings:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0  # --diff needs the base branch; the default clone holds one commit
      # ... install qsentinel as above ...
      - name: Gate what this PR introduces
        run: >
          qsentinel run .github/qsentinel.yaml -o "$RUNNER_TEMP/qsentinel"
          --diff "origin/${{ github.base_ref }}" --baseline .github/qsentinel-baseline.json
          --fail-on high --sarif qsentinel.sarif
      - name: Upload to code scanning
        # A PR from a fork gets a read-only token: security-events: write is not granted and the upload fails.
        if: ${{ !cancelled() && hashFiles('qsentinel.sarif') != '' && github.event.pull_request.head.repo.full_name == github.repository }}
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: qsentinel.sarif
          category: qsentinel-pr
      - name: Keep the SARIF file for a PR from a fork
        if: ${{ !cancelled() && hashFiles('qsentinel.sarif') != '' && github.event.pull_request.head.repo.full_name != github.repository }}
        uses: actions/upload-artifact@v4
        with:
          name: qsentinel-sarif
          path: qsentinel.sarif
```

The gate itself works the same for forks: the findings are listed on standard error either way.

`--diff` never passes by scanning nothing. A base the clone does not hold (a shallow checkout), a target outside
a git work tree, or git not installed stops the run with status 1 before anything is scanned. A change that
leaves no changed file to scan under any code target (none touched, or only deleted ones) exits with status
4, like a target that was not scanned: most often the base is HEAD or the job checked out the base, and a
green build would vouch for code nobody read. A submodule whose commit the PR moves, or a nested repository,
is not scanned (git shows a commit id, not files): it is named as NOT SCANNED and the gate exits 4; scan it
on its own. A changed file the scan fails to reach for any other reason stops that target as not scanned. A PR that
only changes files outside the code targets therefore exits 4; limit the workflow with `paths:` if that is
expected. A `--diff` assessment is not recorded in the engagement's history, where every finding outside the
changed files would read as resolved, and a baseline cannot be written from one.

### Authenticate reviewers and use the review queue

By default `--by` is free text, so nothing shows that the named person made the decision. To make
decisions attributable, enrol each reviewer in the engagement with a key and the roles they hold:

| Role | Allows |
|---|---|
| `scope` | approving or rejecting proposed targets |
| `review` | ruling on findings (`approve`, `reject`, `accept`), `rate` and `cover` |
| `signoff` | issuing the report |

Everything works offline. No identity provider is involved.

1. Each reviewer creates a key on their own machine and sends the engagement lead the public key it prints:

   ```bash
   qsentinel reviewer keygen -o ~/.qsentinel/arao.key   # encrypted if QSENTINEL_REVIEWER_PASSPHRASE is set
   ```

2. The lead enrols themselves first, with their own key. That enrolment is the engagement's *root of
   trust*: its line in `decisions.jsonl` is signed by the key it enrols, and the command prints the key's
   fingerprint (`Root of trust: ed25519:…`) and the registry's id. Agree the fingerprint with the client.
   The enrolment also signs which engagement it was made for (the manifest's `client_id`; for an intel
   pack, the `name` in its `pack.yaml`), so a log copied into another client's engagement is refused there.

   ```bash
   qsentinel reviewer add runs/acme --id lead --name "The Lead" --role signoff --key ~/.qsentinel/lead.key
   ```

   Every later enrolment and revocation is a line in `decisions.jsonl` signed by a reviewer holding
   `signoff` (in an intel pack, `knowledge`):

   ```bash
   qsentinel reviewer add runs/acme --id arao --name "Asha Rao" --role review --public-key <key> \
     --as lead --key ~/.qsentinel/lead.key
   ```

   `reviewers.yaml` is a copy of what the log says, rewritten by each `reviewer` command. A copy edited by
   hand is refused; a missing one changes nothing.

3. From then on, record every decision as an enrolled reviewer. `--by` is refused:

   ```bash
   qsentinel decide runs/acme 48cecaa06804 approve --as arao --key ~/.qsentinel/arao.key --reason "..."
   qsentinel signoff runs/acme --as arao --key ~/.qsentinel/arao.key
   ```

   Each decision line records the reviewer id and the role, and carries an Ed25519 signature over the
   decision and the engagement. A decision needs the role for its gate.

4. Or work through the queue in a browser. It lists pending targets and findings, each with its evidence
   beside it: every location, what matched, and the collector that found it.

   ```bash
   qsentinel queue runs/acme --as arao --key ~/.qsentinel/arao.key
   ```

   The queue prints a sign-in link that works once. It serves only `127.0.0.1` unless you pass `--host`
   with `--allow-remote`, and then it is plain HTTP, so put it behind TLS. It answers only requests for the
   name it is reached by: the address given, or, listening on every address (`--host 0.0.0.0`), this
   machine's name, or the name given with `--public-host`, which the printed link uses. Decisions made in the queue
   are signed with your key, exactly as with `decide`. Your roles are checked on the server for every
   action. Forms carry a per-session token, cross-site posts are refused, and no script runs on the page. A decision posted from a page shown before `assess` was re-run is refused, so a ruling never covers files the page did not show.
   Rubric ratings and coverage reviews are recorded with `rate` and `cover`. Stop the queue with Ctrl-C.

**What happens to existing decisions.** An engagement that never enrolled reviewers works as before. When the
first reviewer is enrolled, the decisions already in `decisions.jsonl` are pinned by count and hash as
*legacy*:

- They stay in force under their free-text names.
- None can be changed or inserted among them afterwards.

Every later line must be signed by an enrolled reviewer, made under a role they hold, and unchanged since
it was signed. `assess`, `backlog` and the dashboard refuse the log otherwise, and name the line, as they
do for a malformed line.

Each signed line also carries its line number (`seq`) and the hash of the line above it (`prev`), inside
the signature, so an old signed line appended again, lines reordered, or a line spliced in from a copy of
the log is refused. Cutting lines off the end leaves the chain whole, so every decision also pins the log's
length and hash in `reviewers_anchor.json`, and `assess` keeps a copy in `run.json`: a log that no longer
starts with the pinned lines is refused. Lines are written in ASCII (a Unicode line separator pasted into
a reason is escaped) and split on newlines only. Writers take turns: each holds `.qsentinel.lock` in the
directory while it checks the log, appends its line and re-pins the head, so the queue and `decide` can run
side by side.

**Revoking a reviewer.** `qsentinel reviewer revoke runs/acme arao --as lead --key ~/.qsentinel/lead.key`
stops accepting their decisions from that point in the log: the revocation is a signed line, and any line of
theirs below it is refused whatever time it claims. Signed lines must also be dated no earlier than the signed line above. Past decisions are checked against the roles held now, so to take a role away, revoke the
identity and enrol a new id.

**Knowledge-base decisions.** An intel pack enrols reviewers of its own, with the same commands pointed
at the pack, recorded in the pack's `kb_decisions.jsonl` and copied to its `reviewers.yaml`. Its reviewers hold the `knowledge` role (and a pack enrols
no other role; an engagement never enrols `knowledge`):

```bash
qsentinel reviewer add intel/ --id arao --name "Asha Rao" --role knowledge --key ~/.qsentinel/arao.key
qsentinel intel decide intel/ 3f2a9c01b7de accept --as arao --key ~/.qsentinel/arao.key --reason "CIRG verified"
qsentinel intel release intel/ --version 2026.12.7 --as arao --key ~/.qsentinel/arao.key -o release/
```

Once the pack enrols reviewers, `intel decide`, `decide … --intel` and `intel release` refuse `--by`. Each
line of `kb_decisions.jsonl` is signed as an engagement decision is: over the decision, the change it
accepts, the role and the pack's own random id, so a line signed in an engagement or another pack is
refused. Decisions recorded before the first enrolment are pinned as legacy, stay in force and cannot be
edited; the first enrolment also signs the digest of each change a legacy decision accepted, so that change
cannot be swapped afterwards in `kb_proposals.json` and `kb_overlay.yaml`. `intel release` includes a proposal only if its acceptance is legacy or signed by a reviewer holding
`knowledge` (and not revoked when it was made), for exactly the change in `kb_overlay.yaml`; otherwise it
names the proposal or log line and writes nothing. `kb_release.json` names each verified approver
(`accepted_by`, `accepted_by_reviewer`, `approval`: `signed` or `legacy`) and the releasing reviewer.
The release itself is signed: `intel release` appends a `release` line to `kb_decisions.jsonl` binding the
version, the pack's id and root, and the SHA-256 of `algorithms.yaml` and of the notes, and copies it, with the key and the pack's root
of trust, into `kb_release.json` under `signed`. Check a release before installing it with
`qsentinel intel verify-release release/ --pack intel/`.
A pack that never enrolled reviewers works as before.

**Limits.**

- **Without a pinned root, someone who can rewrite the whole directory can start over.** They can delete the
  log, `reviewers_anchor.json`, `run.json` and `history/`, enrol themselves as a new first reviewer and sign
  whatever they like; every check passes, because the new registry is consistent with itself. What changes is
  the root of trust. The issued report, its sign-off line and the dashboard print the root's fingerprint, and
  `run.json` records it (`reviewers_root`): **clients check the printed fingerprint against the one agreed
  with the assessor.**
- To have qsentinel refuse any other registry, pin it: `reviewers: {root: ed25519:…, engagement: <id>}` in
  the engagement's `manifest.yaml`, or in an intel pack's `pack.yaml`, as `reviewer add` prints it after the
  first enrolment. Both are needed: one lead key can root several engagements, so another engagement's log,
  rooted in the same key and enrolling someone else, would pass a pin of the root alone; a root pinned without
  the registry id is refused once reviewers are enrolled. Once pinned, a log with another root or registry is
  refused, and so is a log whose enrolments were cut out. Keep the pin where the people who can write the
  directory cannot change it (for example, under review in version control).
- You can pin before anyone is enrolled, so that nobody else can become the root first: then only a first
  enrolment with the pinned key is accepted (under the pinned registry id, if one is given; generate one with
  `python3 -c "import secrets; print(secrets.token_hex(16))"`), and decisions under free-text names are refused.
- Short of rewriting everything, removing lines is noticed: a log that no longer starts with the lines pinned
  in `reviewers_anchor.json`, `run.json` or any `history/*/run.json` is refused. Those are files in the same
  directory, though, so the newest lines can be cut off and all of them rewritten to match. Two things catch
  that from outside it:
  - Every issued report carries its log, redacted or whole (see `verify-report --previous` above): a client
    holding an earlier report detects a later one issued on a log that lost lines. Lines cut after the last issued report and
    before the next are noticed only when the next one is checked against it.
  - `reviewers: {head: <path>}` in `manifest.yaml` (or a pack's `pack.yaml`) names a file somewhere only the
    operator can write. Every write keeps the log's head there and every read checks it, so a log cut short is
    refused even when everything in the directory was rewritten. It protects only as well as that location;
    the setting itself sits in the manifest, like the pin. Nothing is sent over a network.
- Sign-off proves the report follows from the inputs in the directory, not that those inputs are genuine:
  observations arrive as signed bundles (see below), but someone who can write the directory can change them
  before `assess` and sign-off. A model's answers are taken from `agent_cache/` as stored.

### Move evidence out of the client network

Collection runs inside the client network and assessment runs elsewhere. The evidence travels as a
signed bundle.

1. Generate one key per client, at least 32 bytes, and keep it with the client's records:

   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```

2. Either **carry a file out**, for example from an air-gapped network:

   ```bash
   export QSENTINEL_BUNDLE_KEY=<the key>
   qsentinel bundle out -o acme-bundle.tar.gz           # inside, after collect -o out
   qsentinel unpack acme-bundle.tar.gz -o engagements/acme && qsentinel assess engagements/acme   # outside
   ```

   `unpack` refuses a bundle whose signature or file hashes do not match.

3. Or **send it** after collecting, with one outbound HTTPS `PUT`. Nothing is opened inbound:

   ```bash
   export QSENTINEL_BUNDLE_KEY=<the key>
   export QSENTINEL_SHIP_URL=https://intake.example.com:8443/acme/nightly.tar.gz
   qsentinel collect engagement.yaml -o out --ship
   ```

   The URL is a [qsentinel intake](#run-scheduled-collection-with-the-intake) (its first path segment
   is the `client_id`) or a pre-signed object-store URL. It must serve TLS 1.3. The intake accepts only
   hybrid ML-KEM key exchange, so the collector's Python needs OpenSSL 3.5 or later; the image has it.
   Only a busy intake (HTTP 503, while it assesses this engagement) is retried, after its Retry-After,
   for up to 15 minutes in all; `--busy-wait <seconds>` changes that. If it is still busy then, the run
   ends with exit status 1 and says the next scheduled run will deliver: that run's newer bundle
   supersedes this one. Any other failure, such as a refused connection, a timeout, a TLS error or another HTTP error, ends the run with exit status 1, leaving the
   evidence and `bundle.tar.gz` in the output directory. Under cron or a CronJob, watch for failed runs;
   the next scheduled run collects and sends again.

### Analyse logs inside a client network

Logs the client already keeps show the cryptography real connections negotiated over weeks, with no
new equipment. Only aggregated metadata leaves: no client addresses, caller identities, URLs or user
agents.

**You need:** log files in a directory, plain or gzipped (each collector reads every file under its
target), and a Kubernetes cluster or jump host that can read them.

| Collector | Target directory holds | Reports |
|---|---|---|
| `alb_logs` | AWS Application Load Balancer access logs | TLS versions and suites clients used |
| `tls_access_logs` | nginx, HAProxy, Envoy or CDN access logs: JSON lines with known field names, or text with a `pattern` option | The same, plus the group where logged (nginx `$ssl_curve`) |
| `zeek_logs` | Zeek `ssl`, `ssh` and `x509` logs, TSV or JSON, including rotated `ssl.<time>.log` | Negotiated groups, suites, SSH algorithms, certificates, by connection count |
| `cloudtrail_kms` | CloudTrail log files (`{"Records": [...]}`) | Which KMS keys sign, encrypt or agree keys, with which algorithms |
| `azure_activity_logs` | Key Vault `AuditEvent` logs: `{"records": [...]}` or one record per line (`PT1H.json`) | The same for Key Vault keys |
| `gcp_audit_logs` | Cloud Audit Logs for `cloudkms.googleapis.com`: a JSON array (`gcloud logging read --format=json`) or one entry per line | The same for Cloud KMS keys, including ML-DSA and ML-KEM |

**Steps**

1. Write `engagement.yaml`. Every log path must be under `scope.paths`:

   ```yaml
   client_id: acme
   profile: financial_services
   authorized_by: "A. Owner, Head of Security (statement of work SOW-042)"
   scope:
     paths: [/logs]
   systems:
     - name: edge
       criticality: 4
       data_classification: confidential
       exposure: external              # internet-facing: counts for the external TLS hop
       targets:
         - {collector: alb_logs, target: /logs/alb}
         - collector: tls_access_logs
           target: /logs/haproxy
           options: {pattern: '(?P<protocol>TLSv[\d.]+) (?P<cipher>\S+) (?P<host>\S+)$'}
         - {collector: zeek_logs, target: /logs/zeek}
     - name: key-management
       criticality: 5
       data_classification: restricted
       targets:
         - {collector: cloudtrail_kms, target: /logs/cloudtrail}
         - {collector: azure_activity_logs, target: /logs/azure-keyvault}
         - {collector: gcp_audit_logs, target: /logs/gcp-kms}
   ```

2. **On Kubernetes**, use the chart in [deploy/helm/qsentinel](deploy/helm/qsentinel). The image is public, so no
   pull secret is needed. Write `values-acme.yaml`:

   ```yaml
   schedule: ""                       # empty: one Job. "0 2 * * 0": a weekly CronJob
   args: ["collect", "/config/engagement.yaml", "-o", "/work/out"]
   extraVolumes:
     - name: logs
       persistentVolumeClaim: {claimName: edge-logs}   # an existing volume holding the logs
   extraVolumeMounts:
     - {name: logs, mountPath: /logs, readOnly: true}
   ```

   ```bash
   helm install acme deploy/helm/qsentinel -f values-acme.yaml --set-file manifest=engagement.yaml
   kubectl logs job/acme-qsentinel
   ```

   The chart creates a ConfigMap with the manifest (mounted at `/config`), a PersistentVolumeClaim
   `acme-qsentinel` for the engagement directory (`/work/out`, so decisions survive between runs), and
   the Job, or a CronJob when `schedule` is set. The pod runs as uid 10001 with a read-only root
   filesystem, no capabilities and no service-account token. Set `args` to `["run", ...]` to assess in
   the cluster too. To ship each run, append `"--ship"` to `args` and set `envFromSecret` to a Secret
   holding `QSENTINEL_SHIP_URL` and `QSENTINEL_BUNDLE_KEY`.

   Temporary files and Semgrep's settings and log go to an `emptyDir` at `/tmp` (`tmp.sizeLimit`,
   256Mi by default; a run uses a few kilobytes). The chart points `TMPDIR`, `XDG_CONFIG_HOME` and
   `XDG_CACHE_HOME` at it and leaves `HOME` as `/home/qsentinel`, so credentials mounted there
   (`~/.aws`, `~/.azure`, `~/.config/gcloud`) still resolve. These variables take precedence over
   `envFromSecret`; to change them, set `extraEnv`.

   > **Upgrading from 0.5.1 or earlier:** if you worked around the missing `/tmp` by mounting your own
   > volume there through `extraVolumes` and `extraVolumeMounts`, either remove it or set
   > `tmp.enabled: false`. Otherwise the Job has two mounts at `/tmp` and the API server rejects it.

3. **On a jump host instead**, run `qsentinel collect engagement.yaml -o out`.

4. Get the evidence out as described in
   [Move evidence out of the client network](#move-evidence-out-of-the-client-network). Without
   `--ship` on Kubernetes, the evidence is on the PVC: copy it off with any pod that mounts the claim.

5. In the report, log findings carry an *Observed* count of connections, and the coverage section notes
   that logs cover only the period the files span.

### Check TLS and SSH endpoints

`tls_endpoint` and `ssh_endpoint` connect to live services and record what they offer.

**You need:** network reach to the endpoints, and each host listed in `scope.hosts` exactly as it
appears in the target.

1. Write `engagement.yaml` and run it with `qsentinel run engagement.yaml -o runs/acme-endpoints`:

   ```yaml
   client_id: acme
   authorized_by: "A. Owner, Head of Security (statement of work SOW-042)"
   scope:
     hosts: [api.acme.example, 10.20.0.15, bastion.acme.example]
   systems:
     - name: public-api
       criticality: 4
       data_classification: confidential
       exposure: external            # internet-facing
       targets:
         - {collector: tls_endpoint, target: "api.acme.example:443"}
     - name: internal-services
       criticality: 3
       exposure: internal
       targets:
         - {collector: tls_endpoint, target: "10.20.0.15:8443", options: {timeout: 10}}
         - {collector: ssh_endpoint, target: "bastion.acme.example:22"}
   ```

   `exposure` decides which hop, external or internal, a scan counts for in the coverage section. An
   IP address target is classified from the address. A hostname with no `exposure` counts for neither.

2. **What the probes send.** `tls_endpoint` makes one normal handshake to read the certificate and the
   negotiated suite. It accepts any certificate, because the goal is an inventory, not a trust decision.
   On TLS 1.3 it then sends its own ClientHellos, with no key shares, to learn which groups the server
   picks and accepts. It also enumerates, with hand-built ClientHellos, every suite the server accepts at
   TLS 1.0, 1.1, 1.2 and 1.3, the TLS 1.2 ECDHE groups, and the certificate chain the server sends (one
   handshake per accepted suite or group). A server that refuses TLS 1.2 and 1.3, which Python's own
   handshake cannot reach, is enumerated with the hand-built ClientHellos alone, its chain read from their
   Certificate message, and reported with a Legacy TLS finding (a defect) rather than a collector error;
   with `enumerate: false` the target fails with a message saying it offers only legacy TLS. `ssh_endpoint` reads the server's algorithm list. For each
   host-key type, one more connection sends a throwaway key to read the host key before authentication.
   It never logs in. `options: {probe_groups: false}` skips the TLS 1.3 group probes, and
   `options: {enumerate: false}` the suite enumeration.

3. **Read the key-exchange results**, shown as locations in the report's appendix:

   | Location | Means |
   |---|---|
   | `key exchange, server's first choice` | The group chosen when post-quantum and classical groups are both offered. `X25519MLKEM768` means modern clients get hybrid post-quantum key exchange |
   | `key exchange, clients without post-quantum support` | The group chosen when only classical groups are offered. Absent when the server refuses them |
   | `key exchange, supported but not first choice` | Every other group the server accepted when offered alone |
   | `key exchange`, algorithm `unknown` | TLS 1.3 without the probe (`probe_groups: false`, or it failed); waits for review |

   Against a local server on OpenSSL 3.5:

   ```
   X25519MLKEM768     127.0.0.1:18443 (key exchange, server's first choice)
   X25519             127.0.0.1:18443 (key exchange, clients without post-quantum support)
   SecP256r1MLKEM768  127.0.0.1:18443 (key exchange, supported but not first choice)
   secp256r1          127.0.0.1:18443 (key exchange, supported but not first choice)
   ```

4. **Certificates.** Each endpoint gives a `certificate key` finding (for example `ECDSA`, `RSA-2048` or
   `ML-DSA-65`) and an `issuer signature` finding, with the fix route `certificate_reissue`. Only the leaf
   certificate is read.

### Observe traffic passively with the Zeek sensor

For clients with no network monitoring, [deploy/sensor](deploy/sensor) runs Zeek on a host that
receives a copy of the traffic, and keeps handshake logs only.

**What is kept**, for the data protection review:
- `ssl.log`: one row per TLS connection, with a timestamp and connection id, the server's address and port, the SNI host
  name, the version, suite and group, and certificate fingerprints. The client's address and port are
  removed.
- `ssh.log`: one row per SSH connection, with the same timestamp and server fields, the algorithms, and
  the client and server software versions. The client's address and port are removed.
- `x509.log`: every certificate seen, **including client certificates under mutual TLS**, which can
  name people or carry e-mail addresses.
- Nothing else: [qsentinel.zeek](deploy/sensor/qsentinel.zeek) switches off every other log, so there
  are no payloads, HTTP, DNS or connection logs. (`packet_filter.log` holds only the capture filter.)

The `zeek_logs` collector reduces these to counts per algorithm and server, and reads no client
addresses.

**You need:**
- **Written approval** from the client's network owner to mirror traffic, and from their data
  protection officer for the data above, including the retention period. Record it in `authorized_by`.
- A Linux host with Docker Compose and an interface that receives mirrored traffic: a switch SPAN or
  mirror port, a network TAP, or cloud traffic mirroring. Use an interface that carries nothing else.
- Images. The compose file pins `zeek/zeek` by digest; review that digest before an engagement and
  re-pin deliberately, because this container runs with host networking and `NET_ADMIN`. It also pulls
  `busybox` from Docker Hub. The qsentinel image is public and is used under a local name:

  ```bash
  docker pull ghcr.io/ch4r10t33r/qsentinel:0.2.0 && docker tag ghcr.io/ch4r10t33r/qsentinel:0.2.0 qsentinel:0.2.0
  ```

**Steps**

1. In `deploy/sensor`, write a `.env` file so every later `docker compose` command sees the settings,
   create the output directory for the collector (uid 10001), and start the sensor:

   ```bash
   cd deploy/sensor
   printf 'CAPTURE_INTERFACE=eth1\nRETENTION_DAYS=30\n' > .env      # find the interface with: ip link
   mkdir -p out && sudo chown 10001 out
   docker compose up -d
   ```

   Without `CAPTURE_INTERFACE`, every compose command stops with an error rather than starting the
   sensor on the wrong interface. A `CAPTURE_INTERFACE` set in your shell overrides `.env`, so check the
   first line of `docker compose logs sensor`: `qsentinel sensor: capturing on eth1`. The `sensor` service runs Zeek with host networking and the `NET_RAW`
   and `NET_ADMIN` capabilities. Zeek closes and renames its logs every hour. The `expire` service has
   no network and deletes closed logs older than `RETENTION_DAYS` (default 30), using
   [expire-logs.sh](deploy/sensor/expire-logs.sh).

2. Write `engagement.yaml` next to `docker-compose.yml`. The collector mounts the logs read-only at
   `/logs/zeek`:

   ```yaml
   client_id: acme
   authorized_by: "A. Owner, Head of Security; mirroring approved by J. Smith, Network (CHG-1234)"
   scope:
     paths: [/logs/zeek]
   systems:
     - name: datacentre-core
       criticality: 4
       data_classification: confidential
       exposure: internal
       targets:
         - {collector: zeek_logs, target: /logs/zeek}
   ```

3. After days or weeks of traffic, and at least once per retention period, collect into `out/`:

   ```bash
   docker compose run --rm collector
   ```

4. Get the evidence out ([how](#move-evidence-out-of-the-client-network)), with the key in
   `QSENTINEL_BUNDLE_KEY` (and the URL in `QSENTINEL_SHIP_URL` to send it):

   ```bash
   docker compose run --rm -e QSENTINEL_BUNDLE_KEY collector bundle out -o out/acme-bundle.tar.gz   # carry out
   docker compose run --rm -e QSENTINEL_BUNDLE_KEY -e QSENTINEL_SHIP_URL collector \
     collect engagement.yaml -o out --ship                                                          # or send
   ```

5. When the engagement ends, remove the sensor and its logs, and ask the network team to remove the
   mirror:

   ```bash
   docker compose down -v
   ```

### Run scheduled collection with the intake

For continuous assurance, a collector runs on a schedule inside the client network and ships each
bundle to an intake you operate. The intake verifies every bundle, can assess it on arrival, and keeps
the history, so the dashboard and `diff` show change over time.

**You need:** a host the client network can reach over HTTPS, and OpenSSL 3.5 or later on the intake
and the collectors (the image has it).

1. Generate a key per client ([how](#move-evidence-out-of-the-client-network)) and write
   `intake-keys.yaml`, readable by the intake only (`chmod 600`):

   ```yaml
   acme: <acme's key>
   globex: <globex's key>
   ```

2. Get a certificate for the intake, preferably ML-DSA. The intake accepts only TLS 1.3 with hybrid
   ML-KEM key exchange and checks this at start-up.
   [qsentinel's own cryptography](#qsentinels-own-cryptography) gives the `openssl` command, the start-up
   log to expect, and the `--allow-classical-tls` escape hatch for collectors without ML-KEM.

3. Start the intake. An internet-facing intake must run behind a rate-limiting proxy, one that limits
   connections and request rates per address. The intake itself only lets each source address hold 3
   of its 16 connections at once (`--max-per-address`), so one sender reconnecting as fast as it is cut
   cannot take every slot; a sender with many addresses still can. Behind a proxy every connection
   comes from the proxy's address, so give `--max-per-address 16` there and let the proxy limit each
   client:

   ```bash
   qsentinel intake --root /srv/qsentinel --keys intake-keys.yaml \
     --host 0.0.0.0 --port 8443 --cert cert.pem --key key.pem --assess
   ```

   `--assess` assesses each delivery after replying, without an LLM unless `--allow-llm` is also given.

4. Schedule `collect --ship` in the client network with that client's key and
   `QSENTINEL_SHIP_URL=https://<intake>:8443/<client_id>/nightly.tar.gz`: a CronJob on Kubernetes
   ([step 2 of the logs guide](#analyse-logs-inside-a-client-network)), or cron on a host. The intake
   refuses bundles that are unsigned, signed with another client's key, or not newer than the last
   one it accepted.

5. Each client's engagement directory is `/srv/qsentinel/<client_id>`. Review, sign off and export
   there as in [Assess a code repository](#assess-a-code-repository), steps 4 to 7. To see change over
   time:

   ```bash
   qsentinel diff /srv/qsentinel/acme
   qsentinel dashboard /srv/qsentinel/acme -o acme-dashboard.html
   ```

   The dashboard charts readiness and findings by priority for every assessment. A finding whose target
   was not re-scanned stays counted, so a coverage gap never looks like an improvement.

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
| `init [-o <file>]` | Anywhere | Asks a few questions and writes an engagement manifest for a repository, with its systems detected from the code; clones a GitHub or GitLab link first |
| `run <manifest> -o <dir> [--intel <pack>] [--offline] [--kb-mirror <url>] [--require-fresh-guidance [<days>]] [--no-cache] [--fail-on <priority>] [--sarif <file>] [--diff <base>] [--baseline <file>] [--write-baseline <file>]` | Anywhere with access to the targets | `collect`, then `assess` |
| `collect <manifest> -o <dir> [--ship] [--no-cache] [--diff <base>]` | Inside the client network | Read-only scan of the manifest's targets plus approved proposals; writes the evidence |
| `assess <dir> [--intel <pack>] [--offline] [--kb-mirror <url>] [--require-fresh-guidance [<days>]] [--no-cache] [--fail-on <priority>] [--sarif <file>] [--baseline <file>] [--write-baseline <file>]` | Anywhere | Classifies, scores and writes the report from the evidence |
| `plan <manifest> -o <dir> --docs <file>...` | Anywhere | The planner agent reads client documents and proposes more targets (needs the LLM) |

| Option | Commands | Meaning |
|---|---|---|
| `-o`, `--out <dir>` | `run`, `collect`, `plan` | Engagement directory to write (created if missing) |
| `--intel <pack>` | `run`, `assess` | An intel pack from `intel sync`; the report then lists new guidance and how fresh it is |
| `--offline` | `run`, `assess` | Fetch no guidance: assess with the cached or bundled knowledge base, as the report header then says. See [Automatic guidance refresh](#automatic-guidance-refresh) |
| `--kb-mirror <url>` | `run`, `assess` | Fetch signed knowledge-base releases from this HTTPS address instead of the qsentinel GitHub releases |
| `--require-fresh-guidance [<days>]` | `run`, `assess` | Exit with status 1, before collecting or assessing, unless the newest signed release was checked for this run; with `<days>`, also when the knowledge base in use is older than that |
| `--fail-on <priority>` | `run`, `assess` | Exit with status 3 when a finding of this priority (`critical`, `high`, `medium`, `low`, any case) or above is neither accepted as a risk nor dismissed by a person; otherwise with status 4 when a target was not scanned, or none was. Errors exit with status 1. See [Gate a build](#gate-a-build-and-show-findings-in-code-scanning) |
| `--sarif <file>` | `run`, `assess` | Also write the findings as SARIF 2.1.0 for code scanning; only files under the current directory are written, relative to it |
| `--diff <base>` | `collect`, `run` | Scan only the files changed since the merge base of this git ref and HEAD; code targets only, others are scanned in full. Fails if the clone lacks the base. See [Check only what a pull request introduces](#gate-a-build-and-show-findings-in-code-scanning) |
| `--baseline <file>` | `run`, `assess` | Gate, print and write to SARIF only the places findings are seen that this baseline does not hold (matched by finding id, file and match, not line); with `--diff`, a tracked baseline is read as of the merge base |
| `--write-baseline <file>` | `run`, `assess` | Write every place a finding is seen as a baseline for `--baseline`; not from a `--diff` scan |
| `--ship` | `collect` | After collecting, sign the evidence and `PUT` it to `QSENTINEL_SHIP_URL` |
| `--busy-wait <seconds>` | `collect --ship` | How long in all to keep retrying while the intake is busy with this engagement (default 900) |
| `--docs <file>...` | `plan` | Architecture notes, asset lists or runbooks for the planner to read |
| `--no-cache` | `run`, `collect`, `assess` | Ask the code analyst, triage and narrative agents afresh. Otherwise an answer is reused while every input to it is unchanged: agent, model, instructions, the whole prompt (for the code analyst the file and the context sent from other files) and, for triage and narrative, the knowledge-base version. Answers are kept in `<dir>/agent_cache/`, which never goes into a bundle; a failed call or an unusable reply is not kept |

### Review and sign-off

| Command | What it does |
|---|---|
| `review <dir> [--intel <pack>]` | Lists proposed targets and findings waiting for a person, unrated rubric activities and unexamined coverage areas; with `--intel`, also the intel pack's open knowledge-base proposals, each marked as applied on acceptance or to apply by hand |
| `decide <dir> <id> approve\|reject --by <name> [--reason <why>]` | Records a ruling on a proposed target or a finding. A finding rejected as a false positive is rejected for the files it is seen in now: if it later appears in another file, the rejection lapses and the finding waits for a new ruling, so a new real use is never dismissed unseen; `diff` shows it as re-opened. The reason is optional for approve and reject. A rejection recorded before this, a `decisions.jsonl` line with no `files` field, still covers every place, and its note says so; reject again to scope it. Removing `files` from a line by hand has the same effect, so `decisions.jsonl` needs the same protection as before |
| `decide <dir> <id> accept --by <name> --reason <why>` | Accepts a real finding's risk, for the files it is seen in now. The reason is required, and only a person can record it. It is listed under "Accepted risks" (who, when, why, every location) and in the CBOM, and left out of the readiness score, the findings table, what to fix first, the backlog and the dashboard's open counts. If the finding later appears in another file, the acceptance lapses and the finding waits for a new ruling; the note names the file and its target. `diff` shows it as accepted, or re-opened when it lapses. TLS set up in code cannot be accepted. Files are recorded under the target as the manifest names it, so moving or renaming a target lapses every acceptance and rejection on it, and a collector that scans a different temporary checkout path on each run lapses them on every run: give any target with rulings a stable name (a fixed checkout path) |
| `rate <dir> <activity> <0-4> --by <name> --reason <evidence>` | Records a reviewer's level for a rubric activity the scan cannot measure |
| `cover <dir> <area> --by <name> --reason <how>` | Records a manual review of a coverage area no collector reaches |
| `signoff <dir> --by <name>` | Issues the report; refused while anything awaits review or a reviewer-rated rubric activity is unrated, or if `report.md` is not what the inputs re-render to |
| `verify-report <report.md> --root <fingerprint> [--engagement <id>] [--previous <earlier report.md>]` | Checks an issued report on its own: its sign-off signature, that the signer was enrolled with `signoff` under the root and not revoked, that the text is what was signed, and with `--previous` that its decision log extends the earlier report's. Exits 1 if anything does not hold |
| `decide`, `rate`, `cover`, `signoff` with `--as <id> --key <file>` | Where reviewers are enrolled: records the decision as that reviewer, signed, if they hold the role (`scope` for targets, `review` for findings, ratings and coverage, `signoff` for the report). `--by` is refused there, and `--as` where nobody is enrolled. See [Authenticate reviewers](#authenticate-reviewers-and-use-the-review-queue) |
| `reviewer keygen -o <file>` | Creates a reviewer's Ed25519 private key (encrypted with `QSENTINEL_REVIEWER_PASSPHRASE` if set) and prints the public key to enrol. Never overwrites a file |
| `reviewer add <dir> --id <id> --name <name> --role scope\|review\|signoff\|knowledge ... (--key <own key> \| --public-key <key> --as <id> --key <file>)` | Enrols a reviewer in an engagement, or, given an intel pack, in the pack (role `knowledge` only). The first enrolment is signed with the new reviewer's own key, becomes the root of trust (its fingerprint is printed) and pins the decisions recorded so far as legacy; later ones are signed by a reviewer holding `signoff` (in a pack, `knowledge`) |
| `reviewer revoke <dir> <id> --as <id> --key <file>` / `reviewer list <dir>` | Stops accepting a reviewer's decisions from now on / lists the reviewers |
| `queue <dir> --as <id> --key <file> [--port 8765] [--host 127.0.0.1 [--allow-remote [--public-host <name>]]]` | Serves the review queue to one enrolled reviewer in a local browser, through a sign-in link that works once |
| `backlog <dir> -o <file> [--format csv\|ado\|json] [--force]` | Exports the findings as migration work items: one per system, fix route and owner, most urgent first, then cheapest route first, then highest risk. Titles stay within 255 characters and descriptions within 30,000; past that an item points to `inventory.json` for the rest. Dismissed and test-code findings are left out; unconfirmed ones are labelled `awaiting-review`. `csv` (the default) imports into Jira, `ado` into Azure DevOps (work item type `Task`, priority 1-4). Refuses to run while a ruling awaits `assess`, to write into the engagement's own files, or to overwrite a file without `--force` |
| `dashboard <dir> -o <file>` | Writes one self-contained HTML page (no scripts, no network) from every recorded assessment: whether the report is issued (signed off for exactly this report and the latest assessment) or a draft, readiness and findings that need work by priority over time, change in those findings since the previous assessment, milestone levels and areas not examined. Findings whose target was not scanned stay counted, apart and at their last known priority, until a scan settles them; a coverage gap never shows as an improvement |
| `diff <dir> [--from <run>] [--to <run>] [--json]` | Findings new, resolved (fixed, dismissed by a reviewer, or moved to test or example code), not re-examined (gone, but a target they were seen on or a collector that found them did not re-run cleanly, so not counted as resolved) or re-rated between two assessments; by default the previous and the latest. The report shows the same change since the last assessment that differed |

### Moving evidence

| Command | What it does |
|---|---|
| `bundle <dir> -o <file>` | Packs the evidence into one signed file, for carrying out of an air-gapped network |
| `unpack <file> -o <dir>` | Verifies a bundle's signature and hashes, then extracts it with its signed index as `bundle.json`, which the report reads to say whether the agent log travelled whole; refuses a bundle that does not match, or whose index calls a log redacted that is not |
| `intake --root <dir> --keys <file> [--host] [--port] [--cert <pem> --key <pem>] [--assess [--allow-llm]] [--allow-classical-tls] [--max-per-address <n>]` | A permanent endpoint for scheduled collectors: accepts `PUT /<client_id>/<name>.tar.gz` only when the bundle is signed with that client's key (the keys file maps each `client_id` to its key), its manifest names the same client, and it is newer than the last bundle accepted for that client (and not dated in the future); resending the bundle last accepted gets 200. While that client's engagement is being written or assessed it answers 503 with Retry-After, and `collect --ship` retries (for `--busy-wait` seconds in all). A request with a missing or malformed Content-Length gets 411, after the body that arrives within a couple of seconds is discarded, as for 404 and 413, so the sender sees the reply rather than a reset. Keeps it under `<root>/<client_id>/inbox/` and replaces the evidence files in `<root>/<client_id>/`; the engagement's decisions and `agent_log.jsonl` are never touched, and the collector's agent log is kept as `collect_agent_log.jsonl`, with the bundle's signed index as `bundle.json`. A bundle whose index says its agent log is redacted is refused if it is not. `--assess` assesses after replying, without an LLM unless `--allow-llm` lets the delivered manifest's `llm` settings apply. Ship to it with `QSENTINEL_SHIP_URL=https://<intake>/<client_id>/nightly.tar.gz`. Its TLS is post-quantum: TLS 1.3 and hybrid ML-KEM key exchange only, on OpenSSL 3.5 or later; `--allow-classical-tls` accepts classical key exchange and older OpenSSL, with a warning on every start (see [qsentinel's own cryptography](#qsentinels-own-cryptography)). Every key in the keys file must be at least 32 bytes. Plain HTTP only on localhost, behind a TLS proxy. Connections are capped (16 in all, `--max-per-address` from one source address, default 3) and time out, but there is no rate limit: an internet-facing intake must run behind a rate-limiting proxy, with `--max-per-address 16` since every connection then comes from the proxy |

### Guidance intelligence

| Command | What it does |
|---|---|
| `intel sync -o <pack> [--llm] [--propose] [--model <id>] [--provider anthropic\|bedrock\|vertex] [--region <r>] [--project-id <p>] [--no-cache]` | Fetches new guidance and research (NCSC, NIST, NSA, CIRG and others). Each new feed item is classified as guidance (about post-quantum and naming a standard, deadline or deprecation), research, administrative (meetings, charters, liaison statements: dropped for the IETF and IRTF feeds), off-topic (another field's paper that borrows the words, such as zero knowledge or homomorphic encryption: always dropped) or unrelated (dropped), and ranked. With `--llm` (or `--propose`) the feed triage agent decides: it is sent each new item's source, title and summary, in batches of 10, and may set only its category and a relevance from 0 to 10; an item whose text addresses the model is not sent, and any item its reply does not settle (an item it was not sent, an unknown category, a relevance out of range, an item answered twice, a failed call) is classified by the rules, as every item is without a model. The model is configured like a manifest's `llm` block (`--model`, `--provider`, `--region`, `--project-id`); its calls are logged in `<pack>/agent_log.jsonl` and its verdicts kept per item in `<pack>/agent_cache/`, so a re-sync does not ask again about an item it has judged (`--no-cache` asks afresh). The command says which decided. Each sync adds every new guidance item and, beyond those, the best ranked new items up to the source's `max_items` (default 25, set in `sources.yaml`); the cap counts only items not yet in the pack, and items it holds back are offered again at the next sync while the feed still lists them. The pack records each item's category, score and whether the model or the rules set them (`classified_by`). `--propose` has the analyst agent draft knowledge-base changes for review |
| `intel proposals <pack>` | Lists the analyst's knowledge-base proposals and whether each is accepted, rejected or open |
| `intel show <pack> <id>` | Prints one proposal in full, with the change it would make |
| `intel decide <pack> <id> accept\|reject --by <name> [--reason <why>]` | Records the decision, once. Accepting writes the change to the pack's `kb_overlay.yaml`, which `assess --intel <pack>` applies under a marked knowledge-base version; the packaged knowledge base is not edited. Where the pack enrols reviewers, `--as <id> --key <file>` (role `knowledge`) replaces `--by` |
| `decide <dir> <id> approve\|reject --by <name> --intel <pack>` | The same decision as `intel decide`, taken in the review flow: when the id is a knowledge-base proposal in the pack, approve (or accept) takes the change into the pack's overlay and reject declines it; any other id is decided as an engagement's target or finding. Where the pack enrols reviewers, give `--as <id> --key <file>` of a pack reviewer |
| `intel release <pack> --version <v> --by <name> -o <dir> [--force]` | Folds the pack's accepted changes into a new knowledge-base release: writes `<dir>/algorithms.yaml` (the packaged file with each changed algorithm rewritten and new ones appended, comments kept, under the new version, which must come after the packaged one, and listing the proposals it includes in `released_proposals`) and `<dir>/kb_release.json` (each change, its source item, who accepted it and when, and how many proposals are still pending). The file is read back and must equal the packaged knowledge base plus the overlay, or nothing is written. Every overlay entry must be one of the pack's proposals, accepted and applied, for exactly the change the overlay holds: an entry for a rejected, pending or unknown proposal, or a change edited after acceptance, is refused here and by `assess --intel`. A version is dotted numbers in ASCII digits without leading zeros; one equal to the packaged one with trailing zeros (`2026.12.6.0`) does not count as newer. An earlier release's files in `<dir>` are not overwritten without `--force`, a symbolic link there is never written through, and `<dir>` may not be the installed package's knowledge directory. Install it by replacing `src/qsentinel/knowledge/algorithms.yaml` in a reviewed change; an overlay then skips the proposals the release includes. Where the pack enrols reviewers, `--as <id> --key <file>` (role `knowledge`) replaces `--by`, and only verified acceptances are released (see [Authenticate reviewers](#authenticate-reviewers-and-use-the-review-queue)); the release is then signed |
| `intel publish -o <dir> --key <file> --by <name>` | Signs the bundled `algorithms.yaml` as a knowledge-base release (`algorithms.yaml` and `kb_release.json`, in the format `intel release` writes and `intel verify-release` checks), to publish as the GitHub release `kb-<version>`; warns when the key is not pinned in `kb_signing_keys.yaml`. The [Knowledge-base release](.github/workflows/kb-release.yml) workflow runs it. See [Automatic guidance refresh](#automatic-guidance-refresh) |
| `intel verify-release <dir> [--pack <pack>]` | Checks a signed release: the signature in `kb_release.json` must cover this version, this `algorithms.yaml` and these notes. The signed line names the pack and its root. With `--pack`, the line must also be in the pack's log, under a key enrolled there, for that pack and its root, and the root printed is the pack's; without it, the root is printed as the release states it, unchecked. A pack that enrols reviewers accepts no unsigned release |

### Automatic guidance refresh

Before `assess` or `run`, qsentinel looks for newer reviewed guidance, so an assessment starts from the latest
knowledge base anyone has signed off. Only a signed, human-reviewed knowledge-base release can change a score.
Newer items in the guidance feeds are listed, never applied, and unreviewed model output never is either.

1. **The newest signed knowledge-base release.** By default qsentinel reads the
   [qsentinel GitHub releases](https://github.com/ch4r10t33r/qsentinel/releases) tagged `kb-YYYY.MM.DD`. Each has
   `algorithms.yaml` and `kb_release.json` as assets. A deployment can point at a mirror instead
   (`guidance.mirror`, `--kb-mirror` or `QSENTINEL_KB_MIRROR`): an HTTPS address serving the same two files as
   `<mirror>/algorithms.yaml` and `<mirror>/kb_release.json`. A release is used only when all of these hold:
   - its signature holds (the check `intel verify-release` makes);
   - its key's fingerprint is pinned in this build of qsentinel, in
     [`kb_signing_keys.yaml`](src/qsentinel/knowledge/kb_signing_keys.yaml);
   - its `algorithms.yaml` is the version its notes and tag name;
   - it is newer than the bundled knowledge base. It never downgrades.

   Verified releases are cached per user, in `$QSENTINEL_CACHE_DIR` or else the platform's cache directory
   (`%LOCALAPPDATA%\qsentinel\Cache`, `~/Library/Caches/qsentinel`, or `$XDG_CACHE_HOME/qsentinel` (by default
   `~/.cache/qsentinel`)). They are checked again each time they are read, so repeat runs and offline runs can
   reuse them. The release an assessment used is copied into `<dir>/kb_release/`, so re-rendering and `signoff`
   read the same files.

   Signed releases cover `algorithms.yaml` only. The library knowledge base
   ([`libraries.yaml`](src/qsentinel/knowledge/libraries.yaml)), which decides the dependency table's advice, ships
   with qsentinel and changes only with a qsentinel release. The report header and the dashboard name it apart as
   "library advice" (versions `lib-YYYY.MM.DD`), next to the knowledge base's version.
2. **New guidance, not yet applied.** The feeds in [`sources.yaml`](src/qsentinel/intel/sources.yaml) are read
   and classified by the rules alone. Items published after the knowledge base's `as_of` date are listed under
   the report header (up to 20, best ranked) and in `run.json`. They change no score. A feed that cannot be read
   is named, and never fails the run. Set `guidance.feeds: false` to skip the feeds.
3. **Fail loud.** When the deployment is offline (`--offline`, `QSENTINEL_OFFLINE` set to `1`, `true`, `yes`, `y`
   or `on`, or `guidance.offline`),
   nothing at all is fetched. When the fetch fails, or a release fails verification, the cached or bundled
   knowledge base is used. The report header, `run.json` (`guidance`), the dashboard and stderr say which of
   these happened, which knowledge base was used and how many days old it is. A release that fails verification
   is a bold WARNING and is never used. When the source was read but offers nothing as new as a release already
   in the cache (a release withdrawn, or a mirror behind), the cached release is still used, never downgraded,
   but the header says it was not confirmed in this run, and names the source's newest release.

   `--require-fresh-guidance [<days>]` (or `guidance.require_fresh` / `guidance.max_age_days`) stops the run,
   before anything is collected or assessed, in any of these cases:
   - the source could not be read for this run (offline, a fetch failure or a rejected release);
   - the knowledge base in use is a cached release the source no longer offers;
   - its `as_of` date is missing or in the future;
   - it is older than `<days>`.

   Without `<days>`, a reachable source with no release newer than the bundled knowledge base passes, however
   old the bundled knowledge base is. Give `<days>` to limit its age too.

The network surface is small:
- HTTPS only; a redirect to anything else is refused.
- Each connection or read may stall for at most 10 seconds. A whole fetch may take at most 30 seconds, and all
  the feeds together at most 45.
- Size limits: 1 MiB for the release listing, 2 MiB for `algorithms.yaml`, 256 KiB for the notes and 5 MiB for
  a feed.
- Feed titles, addresses and dates are escaped in the report. Only `http` and `https` addresses become links.

Unauthenticated GitHub API calls are limited to 60 an hour per address. When `GITHUB_TOKEN` is set, as in GitHub
Actions, it is sent to `api.github.com` only, never on a redirect. A runner that still hits the limit falls back
as above, and says so. The source lists the 50 most recent releases, so a `kb-` release older than that is not
seen.

**Publishing a release.** After a reviewed change to `src/qsentinel/knowledge/algorithms.yaml` (with a new
`version`) reaches `main`, run the [Knowledge-base release](.github/workflows/kb-release.yml) workflow by hand.
It runs `qsentinel intel publish`, which signs the bundled knowledge base, checks the result with
`intel verify-release`, and publishes it as `kb-<version>`. It refuses to publish a version that already has a
release, or one signed by a key the tool does not pin. To publish by hand:

```bash
qsentinel intel publish -o kb --key kb-signing.pem --by "Your Name"
```

```bash
gh release create "kb-$(python3 -c "import json; print(json.load(open('kb/kb_release.json'))['version'])")" --latest=false kb/algorithms.yaml kb/kb_release.json
```

**The signing key.** It is an Ed25519 key, created with
`QSENTINEL_REVIEWER_PASSPHRASE=<passphrase> qsentinel reviewer keygen kb-signing.pem`. That command prints the
public key; `intel publish` prints its fingerprint.
- The private key never enters the repository. It lives in the repository secret `QSENTINEL_KB_SIGNING_KEY`,
  with its passphrase in `QSENTINEL_KB_SIGNING_PASSPHRASE`. Keep an offline backup with the maintainers.
- Before the first run, create the `kb-release` environment (Settings > Environments). Limit its deployment
  branches to `main`, and add required reviewers. Then no branch, and no single person, can sign a release
  alone. The workflow also refuses to run from any branch but `main`, and it removes the key file however the
  run ends.
- Only the fingerprint is committed, in `kb_signing_keys.yaml`. That file starts empty: until a key is pinned,
  every fetched release is refused, and assessments fall back to the bundled knowledge base and say so.

**Rotating the key.**
1. Create a new key, and add its fingerprint to `kb_signing_keys.yaml` beside the old one in a reviewed change.
2. Release qsentinel.
3. Replace the secrets, so new knowledge-base releases are signed with the new key.
4. Once the versions in use carry the new fingerprint, remove the old one in a reviewed change.

If a key may have leaked, remove its fingerprint at once and release. Builds that still pin it will accept
releases signed with it until they are upgraded.

After a key is removed, re-rendering an assessment that used a release signed with it fails: the release kept
in `<dir>/kb_release/` no longer verifies. That includes the comparison `signoff` makes. Sign off such
assessments before upgrading, or assess them again.

### Environment variables

| Variable | Used by | Meaning |
|---|---|---|
| `QSENTINEL_BUNDLE_KEY` | `collect --ship`, `bundle`, `unpack` | Shared secret that signs and verifies bundles: at least 32 bytes, e.g. from `python -c "import secrets; print(secrets.token_urlsafe(32))"` |
| `QSENTINEL_SHIP_URL` | `collect --ship` | Where to `PUT` the bundle, for example a pre-signed object-store URL |
| `ANTHROPIC_API_KEY` | LLM features on the Anthropic API | API key; Bedrock and Vertex use the cloud's own credentials |
| `QSENTINEL_NO_AGENT_CACHE` | `collect`, `assess`, `run` | Set to `1` to ask the agents afresh, like `--no-cache` |
| `QSENTINEL_REVIEWER_PASSPHRASE` | `reviewer keygen`, `--key`, `queue`, `intel publish` | Passphrase that encrypts a new reviewer key and decrypts it when used |
| `QSENTINEL_OFFLINE` | `run`, `assess` | Set to `1` to fetch no guidance, like `--offline` |
| `QSENTINEL_KB_MIRROR` | `run`, `assess` | HTTPS address to fetch signed knowledge-base releases from, like `--kb-mirror` |
| `QSENTINEL_CACHE_DIR` | `run`, `assess` | Where verified knowledge-base releases are cached (default: the platform's user cache directory) |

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
| `guidance` | no | How guidance is refreshed before an assessment: `offline` (default `false`), `mirror` (an HTTPS address), `feeds` (default `true`: list new feed items), `require_fresh` (default `false`) and `max_age_days`. See [Automatic guidance refresh](#automatic-guidance-refresh) |
| `bundle.include_agent_transcripts` | no | Default `false`: the evidence bundle carries the agent log redacted. `true` ships the model's full replies, which quote client source; the bundle's signed index records it and the report's coverage section says so |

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
| `source_code` | Directory | Cryptographic API calls (Python, JavaScript/TypeScript, Go, Java, C#, PHP, Rust, libsodium, WebCrypto), hashes, HMACs and ciphers, JWT algorithms, KMS key specs, sshd/nginx/Apache/OpenSSL/Caddy/Envoy settings, legacy TLS versions, TLS set up with Python's `ssl` or a server's certificate settings (uvicorn, Flask, and gunicorn in a `*gunicorn*.py` configuration file), with its role and any curve named with `set_ecdh_curve` (or groups left to an `OPENSSL_CONF` file the code sets before its first TLS context, at low confidence), listed to confirm at run time because the linked TLS library decides what it negotiates, certificates and public keys in PEM form wherever they appear (parsed), and private keys (header only). Reads the `<script>` blocks of `.vue` and `.svelte` components as JavaScript or TypeScript, at the file's own line numbers (template, markup and style are not read); the code cells of Jupyter notebooks as Python (not markdown, raw cells or outputs; a notebook whose kernel is another language, or that is not valid notebook JSON, is listed as NOT READ), located as `analysis.ipynb:57 (cell 3, line 2)`: line 57 of the `.ipynb` file, where that source line is stored, so an editor and the CBOM point at it, then the cell (counting every cell) and the line within it; Cython (`.pyx`, `.pxd`, `.pxi`) as Python; and Groovy (`.groovy`, `.gvy`) in the Java family's syntax. Suffixes are matched in any case (`App.PY`) | No |
| `dependencies` | Directory | Every package and runtime declared in lockfiles (npm, pnpm, Yarn, Bun `bun.lock` and, with `bun` installed, `bun.lockb`, uv, Poetry, Pipenv, Go, Cargo, Bundler, Composer, NuGet), manifests (`package.json`, `pyproject.toml`, `requirements*.txt`, `pom.xml`, Gradle, `.csproj`), runtime pins (`engines`, `.nvmrc`, `.python-version`, `.tool-versions`, `go.mod`, Dockerfile `FROM`) and CycloneDX or SPDX SBOMs, each with the line declaring it | No |
| `socket_report` | A Socket full-scan export file | The same packages, with Socket's supply-chain alerts (vulnerabilities with CVE/GHSA ids, malware, deprecation). The file may have any name: the CBOM places the lockfiles it names beside it, since whether a target is a file is recorded when it is collected (a run from before that guesses by a `.json`, `.jsonl` or `.ndjson` suffix) | No: reads a file the client exports |
| `semgrep` | Directory | Cryptographic calls in Python, Java, Go, JavaScript/TypeScript, C# (.NET), PHP (OpenSSL, hash, sodium) and Rust (rsa, ring, RustCrypto, dalek), and libsodium in C, PHP, PyNaCl and libsodium-wrappers, parsed rather than pattern-matched, and TLS set up in code: Python `ssl` contexts and server settings, Go `tls.Config` (`MinVersion`, `CurvePreferences`), `tls.Listen`, `tls.Dial` and an HTTP transport's `TLSClientConfig`, Node `tls.createServer`, `https.createServer`, `tls.connect` and `minVersion`, and Java `SSLContext.getInstance`, each with a TLS 1.0/1.1 floor reported as a defect and named curves as that key exchange: comments do not match, and key sizes held in variables or constants are read; a size the code does not state as a number or curve name is reported as unknown. Needs Semgrep installed (`pipx install semgrep`, or `options.semgrep: <path>`; tested with 1.188.0, which CI pins); without it the target is reported as not scanned. Files over 1 MB, and files Semgrep does not read (it skips `.mts` and `.cts`, and a suffix in upper case such as `App.PY`), are counted in the limitations as not scanned. Run beside `source_code`, which reads configuration, certificates and JWT settings, and alone reads `.vue` and `.svelte` components, notebooks, Cython and Groovy; a call both report at the same place counts once | No |
| `code_analyst` | Directory | Cryptography that patterns miss, found by the LLM and held for review | No |
| `tls_endpoint` | `host:port` | Every suite accepted at TLS 1.0 to 1.3, the TLS 1.2 ECDHE groups, and the certificate chain as sent; for TLS 1.3, which key-exchange group the server picks for clients with and without post-quantum support | Yes: needs network reach |
| `ssh_endpoint` | `host:port` | Key-exchange, host-key and cipher algorithms the SSH server offers, and its version; never authenticates | Yes |
| `zeek_logs` | Directory of Zeek `ssl`, `ssh`, `x509` logs | What was negotiated on the wire, weighted by connections | No: reads existing sensor logs |
| `alb_logs` | Directory of AWS load balancer access logs | Protocol versions and suites real clients used | No |
| `tls_access_logs` | Directory of nginx, HAProxy, Envoy or CDN access logs | The same, plus the key-exchange group where it is logged | No |
| `cloudtrail_kms` | Directory of AWS CloudTrail logs | Which KMS keys sign, encrypt or agree keys, with which algorithms | No |
| `azure_activity_logs` | Directory of Azure Key Vault `AuditEvent` resource logs | The same for Key Vault keys: key type, size and curve, and how often each key signs or encrypts | No |
| `gcp_audit_logs` | Directory of Google Cloud Audit Logs for Cloud KMS | The same for Cloud KMS keys, including post-quantum ones (ML-DSA, SLH-DSA, ML-KEM) | No |
| `aws_inventory` | `aws:<account id>/<region>`, listed under `scope.cloud` | Every KMS key (spec, size), ACM certificate, and ELBv2 HTTPS/TLS listener policy; read-only, refused unless the credentials are for that account (sts:GetCallerIdentity), boto3's default credentials (`pip install 'qsentinel[aws]'`) | Yes: AWS API calls |
| `azure_inventory` | `azure:<subscription id>`, under `scope.cloud` | Key Vault keys and certificates, Application Gateway SSL policies; DefaultAzureCredential (`[azure]`) | Yes: Azure API calls |
| `gcp_inventory` | `gcp:<project id>`, under `scope.cloud` | Cloud KMS key versions, Certificate Manager and Compute certificates, SSL policies and proxies left on the default policy; application default credentials (`[gcp]`) | Yes: Google API calls |
| `splunk_search` | Splunk management endpoint, `host[:port]` (8089 by default) | TLS and SSH connections from a search or saved search, read like `tls_access_logs` and Zeek `ssh` records; see [Searching a SIEM](#searching-a-siem) | Yes: reaches the SIEM's API, read-only |
| `sentinel_query` | Log Analytics query API host, `api.loganalytics.azure.com` | The same from a KQL query against a Microsoft Sentinel workspace | Yes |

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

### Searching a SIEM

`splunk_search` and `sentinel_query` run one search and read each result row as a TLS connection (the
`tls_access_logs` field names, plus Zeek's `version`, `cipher`, `curve`) or an SSH connection (Zeek's `kex_alg`,
`host_key_alg`, `cipher_alg`), placed by `host` or `id.resp_h` and, if present, `port` or `id.resp_p`. A `count`
(SPL `stats count`) or `count_` (KQL `summarize count()`) column says how many connections a row stands for, so
aggregate in the SIEM rather than return every event. Rename columns in the search, or map them with `fields`;
where several columns map to one field (a union of tables), the first holding a value is used. A row with several
values in one field (a Splunk multivalue field) is not counted, since which value goes with which cannot be told;
`mvexpand` it in the search. A run counts for the TLS or SSH coverage area only if it returned rows of that
protocol: a search of web logs examines no SSH, and a search that returned nothing examines nothing.

```yaml
scope:
  hosts: [splunk.acme.internal, api.loganalytics.azure.com]
systems:
  - name: edge
    exposure: external                 # say which hop the logged connections were on: the SIEM's address does not
    targets:
      - collector: splunk_search
        target: splunk.acme.internal:8089
        options:
          query: index=web sourcetype=nginx:json | stats count by ssl_protocol ssl_cipher ssl_curve host
          token_env: ACME_SPLUNK_TOKEN   # the variable holding the token, never the token itself
          ca_file: /etc/qsentinel/acme-splunk-ca.pem
      - collector: sentinel_query
        target: api.loganalytics.azure.com
        options:
          workspace: 11111111-2222-3333-4444-555555555555
          query: TlsHandshakes_CL | summarize count() by ssl_protocol=version, ssl_cipher=cipher, ssl_curve=curve, host=server_name
          timespan: P30D
```

| Collector | Option | Meaning |
|---|---|---|
| `splunk_search` | `query: <SPL>` or `saved_search: <name>` | The search. A saved search's text is fetched and run as checked, over its own time range unless overridden; `owner` and `app` set its namespace (default `-`, `search`) |
| `splunk_search` | `earliest_time`, `latest_time` | Time range (default `-7d`, `now`) |
| `splunk_search` | `token_env` | Variable holding a Splunk authentication token (default `SPLUNK_TOKEN`) |
| `sentinel_query` | `workspace`, `query` | Log Analytics workspace ID and the KQL query; call a saved function by name |
| `sentinel_query` | `timespan` | ISO 8601 duration (default `P7D`) |
| `sentinel_query` | `token_env` | Variable holding a bearer token for `https://api.loganalytics.io` (default `SENTINEL_TOKEN`). Unset, a token is requested for the service principal in `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` from `authority`: `login.microsoftonline.com` (default), `login.microsoftonline.us`, `login.chinacloudapi.cn` or `login.partner.microsoftonline.cn`, and no other host, since it is sent the client secret |
| both | `fields: {protocol, cipher, host, group, port, kex_alg, host_key_alg, cipher_alg, count}` | Rename columns |
| both | `ca_file`, `timeout` | Trust only this CA (for a SIEM with a private certificate; it replaces the system store), and the request timeout in seconds (default 300) |

Credentials come only from environment variables. A manifest with an option whose name suggests a credential
(`token`, `access_token`, `password`, `secret`, `api_key`, `bearer`, ...) is refused when it is loaded, before
anything is collected or copied into the evidence bundle, and so is a `*_env` option that does not look like a
variable name. Requests are HTTPS only with the certificate verified, and no redirect is followed (it would carry
the token to another host).

Searches only read. Every command in a Splunk search, subsearches and `append`, `appendpipe` and `join` bodies
included, must be on a read-only list (`search`, `stats`, `tstats`, `eval`, `rex`, `lookup`, `inputlookup`,
`table` and similar); anything else is refused before it runs, including commands that write (`collect`,
`summaryindex`, `outputlookup`, `delete`), send (`sendemail`, `sendalert`), run code or SQL (`script`,
`runshellscript`, `dbxquery`), run unchecked text (`savedsearch`, `from`, `union`, `map`), call `rest`, or come
from an app, and macros, whose text the server expands. This check is defence in depth, not the guarantee: give
the token a Splunk role that can only search the indexes it needs, without capabilities such as `delete_by_keyword`,
`run_collect`, `run_mcollect`, `output_file` or `edit_*`, and with no access to scripted or DB Connect
commands. A KQL query through the Log Analytics query API cannot write; give the service principal Log Analytics Reader on the
workspace. Declare `exposure` on these targets: the SIEM's own address says nothing about which hop it logged.

### Collector plugins

A third-party collector subclasses `qsentinel.collectors.Collector`, implements
`collect(target, options)` returning `(observations, limitations)`, and registers through the
`qsentinel.collectors` entry-point group. Set `reads_code = True` on a collector that scans source
files and reports each call at its `file:line`. When two or more collectors report a finding at the
same target and location and all of them set it, the inventory treats them as seeing the same call:
it keeps the larger of their counts and joins their evidence, so running a plugin beside
`source_code` or `semgrep` does not double a call. Leave it `False` (the default) for collectors
whose counts are connections, log lines or keys: their counts at one place add up, as do the counts
of a code reader and a collector that does not set it.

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
  In a `.vue` or `.svelte` file a marker goes in a `<script>` block's comments, and a `-file` marker counts
  only in the file's first 10 lines, so put the script block first or use `-begin`/`-end`; in a notebook it
  goes in a code cell, and the first 10 lines are those of the code cells, so a `-file` marker belongs at the
  top of the first code cell. Markers in markup, markdown cells or outputs are not read.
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
  marker added a line above the code (it is matched by file and algorithm, not by line). The one exception:
  if the marked matches in that file are exactly as in the earlier assessment (same reasons, as many of
  each) and none is where the finding was, the marker played no part, so deleting the real call beside
  an example that was already marked is resolved. Any other change to the marked matches reads as
  marked, which may understate a fix but never hides a marked call. Against a snapshot from before
  coverage was kept, any covering marker counts, so such a fix shows as marked. The reason is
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

## Reading the report

The report comes in two files. `report.md` is what a reader acts on, and what `signoff` issues. In order:
a containment section if any algorithm in use has a recorded public break; executive summary, readiness score
and finding counts; changes since the previous assessment, if any; what to fix first, one row per change;
findings in the systems' own code; cryptographic libraries, each listed once; supply-chain alerts;
supplier-owned exposure; TLS set up in code; status against the NCSC milestones (2028, 2031, 2035); findings
awaiting review and accepted risks, if any; and coverage. Sections with nothing in them are left out. It ends
with the SHA-256 of `report-details.md`.

`report-details.md` holds the supporting detail: how current the knowledge base was, remediation recipes and
routes, migration order, every system's library declarations, tests, examples and scripts, coverage and
blind spots in full, assumptions and scoring method, new guidance, and an appendix listing every location
of every finding with what an attacker gains through it.

The readiness score is 100 minus half the risk of the worst risk-bearing use of cryptography (a system,
algorithm and usage), a quarter of the next worst, an eighth of the one after and so on, multiplied by
2,000 / (2,000 + the total risk of all of them). The worst uses dominate, every use counts a little, and
fixing, dismissing or lowering any finding never lowers it. Inventory with no quantum risk, test code and
accepted risks are left out, and traffic counts by volume, not by share. See [docs/CALIBRATION.md](docs/CALIBRATION.md)
(scoring version 3) for why it is not an average, and how it scores typical estates.

- **References.** Each finding has a reference (F1, F2, ...) used in the findings table, and each change a
  reference (A1, A2, ...) in what to fix first. The details' appendix lists, for each, every file and line (or host or key) it was seen at, in line order,
  with the rule and text that matched, and the id `qsentinel decide` takes.
- **Coverage.** Fourteen areas where cryptography usually lives (TLS, PKI, SSH, application code,
  dependencies, key management, long-lived data, VPN, code signing, identity, DNSSEC, messaging,
  hardware keys, suppliers) are each marked examined, examined manually, not applicable, or
  NOT EXAMINED. Source files in languages `source_code` does not read are listed as NOT READ.
- **Migration order.** Systems are listed in waves. A system comes after every system it waits on, and
  each lists what blocks it. A blocker is a library, protocol, HSM or key service, or vendor with no
  post-quantum path (*blocked*) or with none established (*unknown*). A blocker held by another system
  it depends on is named too, with the system it comes through. Edges are taken from the evidence:
  dependencies, protocols and key services in findings, and vendor-managed systems. Add what the scan
  cannot see in the manifest:

  ```yaml
  systems:
    - name: payments
      depends_on: ["system:ledger", "hsm:Luna 7"]   # kind:name; kind is system, library, protocol, hsm or vendor
  components:                                      # a status overrides what the evidence suggested
    - {id: "hsm:Luna 7", ready: false, note: "vendor letter 2026-11-02: no ML-DSA firmware planned"}
    - {id: "vendor:Example Hosting", ready: true, note: "hybrid TLS from Q2 2027 (contract schedule 4)"}
  ```

  Protocols are grouped by family: TLSv1.2, TLSv1.3 and SSLv3 findings, and a declaration of any of them,
  are all `protocol:TLS`, and SSH-2 is `protocol:SSH`. Systems that depend on each other are reported as a
  cycle and planned in one wave. The order is also
  written to `run.json` under `migration`.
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
  floors, are rated as findings of their own. Limitations: an `OPENSSL_CONF` set "before the first context" is
  judged by source order, not run time, so a function defined above a module-level context but called after it
  is still credited (at low confidence), and one defined below but called before it is not; and a gunicorn
  configuration is recognised only by a `*gunicorn*.py` file name, so one loaded under another name (say
  `gunicorn -c conf/web.py`) produces no TLS item at all, not even a role-unknown one. See
  [ARCHITECTURE 13k](docs/ARCHITECTURE.md).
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
  algorithm. Source code counts only in a language that can call the dependency: Python for PyPI,
  JavaScript and TypeScript for npm, Go for Go modules, Java, Kotlin and Scala for Maven, Rust for Cargo,
  Ruby for gems, PHP for Composer, C# for NuGet, and a runtime's own language. Source code in a language
  none of a system's dependencies can be called from is listed as not attributed. A match in configuration
  (such as a JWT algorithm in `application.yml`) or in any other file that is not source code counts for
  every dependency of the system, since libraries are often configured rather than called. The action is to upgrade to a stated version, to require it where a range or floating
  tag also allows older releases, or to replace the library. Unresearched libraries are reported as
  *not yet established*, never as lacking support. Runtimes contribute their default TLS key exchange.
- **Tests, examples, scripts and development dependencies** are reported apart, ranked low, and left
  out of the readiness score.
- **Origin and owner.** Findings in a `vendor_managed` system are reported once per supplier. Others
  name the system's `owner`.
- **Fix route**: configuration, certificate reissue, key replacement, dependency upgrade, code change
  or vendor. The report groups findings by route, cheapest first.
- **Remediation recipe**: how to carry out the fix, from the `recipes` section of `algorithms.yaml`, so it is
  versioned and released (and signed) with the rest of the knowledge base. Each recipe gives the target
  (hybrid `X25519MLKEM768` first for key exchange, ML-DSA or SLH-DSA for signatures), then for each stack
  (Go, Python, Node.js, Java, .NET, Rust, OpenSSL and web servers, OpenSSH) the minimum library or runtime
  version, the overrides that block the default (a pinned curve list, `GODEBUG=tlsmlkem=0`, a pinned
  `KexAlgorithms`), and transition notes (verifiers before signers, readers before writers, JWT `kid` and token
  size). Publicly trusted TLS certificates get an explicit "no post-quantum path yet" recipe. A finding carries
  the steps for the stacks its files, package or protocol point to, or every stack where they do not say. The
  report links each finding to its recipe and spells each recipe out once; each backlog item and the dashboard
  include the recipes too. `tests/test_remediation.py` fails if an algorithm that needs a fix has no recipe.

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

One container image runs every command, unprivileged. The how-to guides cover each way to run it:
the [image on its own](#assess-a-code-repository), the [Helm chart](#analyse-logs-inside-a-client-network)
in [deploy/helm/qsentinel](deploy/helm/qsentinel), the [passive sensor](#observe-traffic-passively-with-the-zeek-sensor)
in [deploy/sensor](deploy/sensor), and the [intake](#run-scheduled-collection-with-the-intake).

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

Off by default; everything above works without it. Get the client's written agreement to what is
sent, then set `llm.enabled: true` in the manifest and install the extra
(`pipx install './qsentinel-*.whl[llm]'`, or `uv sync --extra llm` from source). The standalone
executables do not include the LLM client.

| Agent | When | Sends to the model |
|---|---|---|
| `code_analyst` | `collect`, for a `code_analyst` target | **Source and configuration files**, plus definitions they import from the same repository: constants and settings they use, and the functions they call whose bodies touch cryptography (wrappers, up to 15 body lines each), all within 8,000 characters per file. Key and certificate files (`.pem`, `.key`, `.crt`, `.cer`, `.pub`) and secrets files (`secrets.*`, `credentials.*`, `.env`, `*.tfvars`) are never sent. Everything sent, the file itself and its context alike, passes an allow-list: identifiers, operators and code structure stay, and every value is withheld unless it names an algorithm or a key size. A scanner reads each language's comments (dropped) and literals, including raw, byte, f-, triple-quoted, template, C# verbatim and raw, Rust raw, C++ raw, Swift extended, Ruby `%q()` and symbols, Perl `q{}`, Elixir sigils, Lua long strings, Groovy slashy, PowerShell here-strings and regular expression literals, with interpolation followed by nesting depth; anything it cannot classify withholds the rest of its line. Heredoc bodies are withheld, and in configuration files and shell scripts every value after `=`, `:` or a space, XML element text, attribute values and CDATA, YAML block-scalar bodies and backslash-continued lines. A literal or value is kept only if it is made, case aside, entirely of words from closed vocabularies: knowledge-base names and aliases (`SHA256`, `P-256`), JOSE names (`RS256`), and the modes, paddings, joiners, KDF names, sizes and TLS and SSH protocol words that identifiers are spelled with (`AES/GCM/NoPadding`, `SHA256withRSA`, `ECDHE-RSA-AES128-GCM-SHA256`, `aes256-gcm@openssh.com`, `TLSv1.2`), abutting or joined by single separators; or a closed word (`true`, `off`). A configuration key, or the key of an inline object, stays if it reads as a name (letters, each part ending in at most three digits). A number is kept only as a key size: a multiple of 8 up to 16,384 given to a name containing `size`, `bits` or `length` (`key_size=2048`); a standard key or curve size (128 to 15,360) on a line that names cryptography (`kpg.initialize(2048)`, `openssl genrsa 2048`); or 3 or 65,537 given to a name containing `exponent`. In shell scripts and Dockerfiles, key-making commands (`openssl`, `ssh-keygen`, `keytool` and their subcommands), their options and key file names stay. Lines that were only comments are left out, and line numbers still match the file, so the lines the model cites are the file's own. A file with no cryptographic word of its own is sent only when such context has one. Its replies quote source lines. They are kept whole in the collect directory's `agent_log.jsonl`; the evidence bundle carries that log redacted to hashes, file and line references, known algorithm names and verdicts, unless the manifest sets `bundle.include_agent_transcripts: true`. Findings it reports carry only the knowledge base's name for the algorithm, never the model's words |
| Planner | `plan --docs` | The client documents you pass |
| Triage, narrative | `assess` | Finding metadata: algorithm names, file paths, hostnames, counts |
| Feed triage | `intel sync --llm` or `--propose` | Public feed items: source, title and summary |
| Intel analyst | `intel sync --propose` | Public guidance items and the knowledge base |

To keep data in the client's own cloud tenant, set `llm.provider` to `bedrock` or `vertex`, with
`region` (and `project_id` for Vertex). On the Anthropic API, calls use Claude Opus 5.5. Every call is logged to `agent_log.jsonl`, and only a redacted copy of it leaves in an evidence bundle. LLM-only
findings wait for a person, and no agent changes a score.

---

## Development and releases

```bash
uv sync
uv run ruff check src tests
uv run mypy
uv run pytest -q
```

CI ([ci.yml](.github/workflows/ci.yml)) runs these on Python 3.11 to 3.13, runs the tests on Windows too, lints and renders the Helm
chart, and builds the container image. To save Actions minutes, a pull request tests only Python 3.11 and 3.13 and skips
Windows unless it has the `windows` label (add it to changes that touch file I/O, paths or locking). Every push to
`main` runs the full set, and changes to Markdown or `docs/` alone run nothing.

**Agents against a live model.** The test suite runs every agent on a stand-in model. Two opt-in checks run them
on Claude itself, and cost model calls:

- `tests/test_live_agents.py` runs the planner, code analyst, triage, narrative and intel analyst on each provider
  whose credentials are set, and skips the others with the reason (`uv run --extra llm pytest -rs
  tests/test_live_agents.py`). Anthropic API: `ANTHROPIC_API_KEY`, or `QSENTINEL_LIVE_ANTHROPIC=1` after `ant auth
  login`. Bedrock: `QSENTINEL_LIVE_BEDROCK_REGION` with AWS credentials (model `anthropic.claude-opus-5-5` unless
  `QSENTINEL_LIVE_BEDROCK_MODEL` says otherwise). Vertex AI: `QSENTINEL_LIVE_VERTEX_PROJECT` and
  `QSENTINEL_LIVE_VERTEX_REGION` (default `global`) with application-default credentials. `QSENTINEL_LIVE_MODEL`
  and `QSENTINEL_LIVE_VERTEX_MODEL` override the default `claude-opus-5-5`.
- [evals/](evals) is an evaluation set for the code analyst (source fixtures with the places, algorithms and usages
  a reviewer expects, including a file with no cryptography) and triage (findings with the verdicts a reviewer
  would accept). `uv run --extra llm python evals/score.py --provider anthropic -o eval.json` scores precision,
  recall and algorithm accuracy for the code analyst, and accuracy and real findings dismissed for triage, and exits
  1 below its thresholds. The scorer and fixtures are tested with stand-in models, so a perfect model scores full
  marks and each kind of error costs what it should.

**Releasing.** Change `__version__` in [src/qsentinel/\_\_init\_\_.py](src/qsentinel/__init__.py)
in a pull request. When it merges, the release workflow sees a version with no tag yet and releases
it, creating the tag `vX.Y.Z`. Merges that leave the version alone release nothing. Pushing a tag
that matches `__version__` by hand still releases that version.

The release workflow ([release.yml](.github/workflows/release.yml)) runs the tests, and builds the wheel and sdist, the standalone executables (each one runs
the example engagement before it is published) and the container image for x86_64 and arm64, each built and checked on its own architecture. It then publishes a GitHub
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
