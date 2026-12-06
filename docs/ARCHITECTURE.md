# Architecture

How qsentinel is built and why. For installing, commands, the manifest, collectors and how findings are
rated, see the [README](../README.md). For where the profile numbers come from, see
[CALIBRATION.md](CALIBRATION.md).

## Context

![System context](images/c4-context.svg)

A consultant writes one manifest per engagement and runs qsentinel against the client's systems. A reviewer
rules on what needs a person and signs off the report. The LLM provider is optional and off by default.
Guidance feeds keep the knowledge base current.

## Containers

![Containers](images/c4-container.svg)

**What leaves the client network** is the evidence bundle:

| File | Holds |
|---|---|
| `manifest.yaml` | Scope, systems, owners, criticality |
| `observations.jsonl` | Per finding: algorithm, key size, file and line or host and port, the rule that matched and the API or algorithm name it matched, never a call's arguments (for `ssh-keygen`, only `-t` and `-b`). An algorithm name read from client text (a configuration list, a Semgrep match, the model's reply) is recorded only if the knowledge base knows it, otherwise as `unrecognised`. Declared package names and versions, and Socket alerts. Never key material. The only source text is the reason on a `describes-crypto` marker, up to 160 characters, which the code's own authors write for a reviewer to read |
| `coverage.json` | What each collector ran on, its limitations, and the marked and comment-only matches |
| `agent_log.jsonl` | Only when an agent ran in the collect directory, redacted: per model call the agent, model, time, hashes and lengths of the prompt and reply, the file a `code_analyst` call was about, the finding ids sent to triage, and per claim the line, key size, usage and verdict (from their fixed sets), the algorithm if the knowledge base knows it, and a finding id if triage was sent it. The model's words stay in the full log in the collect directory. `bundle.include_agent_transcripts: true` in the manifest ships the full log instead |

The bundle's signed index (`bundle.json`) records whether the agent log is `redacted` or `full`. `unpack` and the intake keep it beside the evidence, and the report reads it: a full log is stated in the coverage section, as is a bundle from before the index recorded it (those carried the log whole). The intake and `unpack` refuse a bundle whose index says `redacted` over a log that is not.

With the LLM enabled, data also goes to the model provider; see [LLM use](../README.md#llm-use).

## Pipeline

![Collect and assess pipeline](images/pipeline.svg)

Everything that sets a risk level is a deterministic rule. LLM steps only suggest. A person decides scope
additions, contested findings, accepted risks and sign-off. Scores follow from the bundle, manifest,
profile, knowledge base and intel overlay, the recorded rulings, and the assessment date, which sets the
years left to the planning horizon.

## Deployment

![Deployment](images/deployment.svg)

How to run each of these is in the README's [how-to guides](../README.md#how-to-guides).

## Decisions

Numbers are stable, because code and tests cite them.

1. **Collect and assess are separate stages, joined by a file bundle.** The part inside the client stays small
   and reviewable, air-gapped estates can carry the bundle out, and old evidence can be re-assessed later.
2. **One manifest per engagement is all that varies between clients.** It holds what no scanner can find out:
   who authorised the work, the scope, each system's criticality and how long its data must stay secret.
3. **Scope is an allow-list, enforced by the pipeline before any collector runs.** Collectors cannot bypass it.
   Out-of-scope targets are reported as not scanned.
4. **Collectors are plugins behind a one-method contract.** `collect(target, options)` returns observations
   and limitations. Third parties register through the `qsentinel.collectors` entry-point group.
   A collector that scans source files sets `reads_code = True`: when every collector reporting a
   finding at one target and location reads code, the inventory counts it once, as the larger of their
   counts with their evidence joined, because two readers at one `file:line` saw the same call. Without
   the flag (the default, for collectors whose counts are connections, log lines or keys), counts at one
   place are summed. A plugin that reports calls in source should set it, or running it beside
   `source_code` or `semgrep` doubles every call both find.
5. **Only metadata leaves the client network.** No key material, and no source text beyond marker reasons,
   which the code's authors write for this purpose. Rule evidence names the API matched, not its arguments;
   names read from client text are kept only if the knowledge base knows them. The model's replies quote
   source, so the bundle carries the agent log redacted to hashes and references, and the full log stays
   where it was written. Shipping it whole takes an explicit manifest setting, which the signed index records
   and the report states. A test plants secrets (a key literal, a passphrase, hex and AKIA-style keys, a short
   password), identifiers and an unknown curve name in a repository, has a fake model repeat them in every
   field, and searches every file of the bundle for each, raw and JSON-escaped, and for every source line of
   12 or more characters.
6. **Every collector reports its limitations, and the report prints them.** A score without a coverage
   statement invites false assurance. Failed, skipped and unread targets are listed, never hidden.
7. **Classification and scoring are deterministic; an LLM never sets a risk level.** A board or a regulator
   must be able to reproduce the result.
8. **Knowledge and profiles are versioned data, not code.** Guidance changes faster than code should. Every
   report names the knowledge-base, library and rubric versions that produced it.
9. **LLM agents propose; rules or people dispose.** The planner proposes targets, `code_analyst` finds
   cryptography that patterns miss (each claim must quote its line), triage suggests what an unclear finding
   is, and the narrative agent drafts the summary from computed facts. Every call is logged to
   `agent_log.jsonl`. With no model, triage leaves findings for a person, the narrative uses a template,
   a `code_analyst` target is reported as not scanned, and `plan` stops with an error.
10. **The LLM sits behind a small port and is off by default.** The product must work fully without a model,
    and changing provider must be a one-class change.
    - **10a. Human review is enforced by the pipeline.** Every ruling (`decide`, `rate`, `cover`) goes into an
      append-only `decisions.jsonl` with who, when and why. Proposed targets are scanned only once approved,
      and never outside scope. Only a person can dismiss or accept a finding. Sign-off is refused while a
      finding awaits review or a reviewer-rated rubric activity is unrated. It is tied to a hash of the
      report and reset by any re-assessment. It does not wait for pending target proposals.
    - **10b. The model can run in the client's cloud tenant.** `llm.provider` can be `anthropic`, `bedrock` or
      `vertex`, because some clients will not let source code leave their estate.
11. **Guidance intelligence is central and reaches the knowledge base only through review.** Feed text is
    untrusted and the knowledge base moves every client's scores. So `intel sync` builds a pack, the analyst
    agent drafts proposals, and only accepted changes apply, as a marked overlay. Proposals are decided in the
    same review flow as findings (`review --intel`, `decide --intel`), and `intel release` folds accepted ones
    into a new versioned knowledge base that records which proposals it includes.
12. **Output is a CycloneDX 1.6 CBOM.** A standard format removes lock-in and feeds CMDB and GRC tools.
    A file:line location is made absolute against its target: a folder, or a file target's folder (a Socket
    export names lockfiles beside it). Whether a path target is a file is recorded in coverage when it is
    collected, since the assessment may run where the target does not exist; a run from before that was
    recorded falls back to guessing by a `.json`, `.jsonl` or `.ndjson` suffix.
    Whether a location is a file position, a network endpoint or another name (a cloud key, a certificate
    subject) is recorded with each observation, from its collector's `location_kind`, never read from the
    text: `app.py:443` and `api.example.com:443` look alike. A network location is written as host and port
    with the protocol as its scheme (`tls://api.example.com:443`, `ssh://10.0.0.9:22`) and no line; one that
    is not a host (a load balancer's name) and any other name are written as they are. A run from before the
    kind was recorded takes it from the collector that found it, and, for a collector no longer installed,
    reads a path target's `file:line` as a file position and anything else as it is, never with a line.
13. **Files now, a database later.** JSON on disk is auditable and needs no infrastructure in the client.
    - **13a. Prefer the client's existing telemetry to new sensors.** Zeek, load balancer and KMS logs cover
      weeks, not one probe. Log collectors aggregate, and drop client addresses, URLs and user agents.
    - **13b. One container image runs everywhere.** One thing to build, scan and ship, run as Docker, a Job or a
      CronJob, unprivileged and with no Kubernetes API access.
    - **13c. The readiness rubric is data tied to the NCSC 2028, 2031 and 2035 milestones.** What a scan can
      measure is computed. A named reviewer rates the rest, with evidence. A milestone takes its weakest
      activity's level, and an unrated activity is never credited.
    - **13d. Findings are rated by kind, origin and fix route.** Defects that are wrong today are rated like any
      security finding. Quantum exposure is a migration priority, capped at high until the knowledge base
      records a public break. Supplier cryptography is reported once per supplier.
    - **13e. A fixed checklist of coverage areas.** Each area is examined, reviewed by hand, agreed absent or not
      examined, so silence is never read as safety.
    - **13f. Probe protocols directly.** The TLS and SSH collectors send their own hello and read the server's
      reply. They need no key material and do not depend on the local OpenSSL knowing post-quantum groups.
    - **13g. Rate what ships, and list what does not.** Tests, examples and scripts (by path) and development
      dependencies (by the lockfile's flag) are capped at low and reported apart, so fixtures cannot move the
      readiness score.
    - **13h. Signatures kept as evidence have a shelf life.** Once a scheme can be forged, a signed record can be
      backdated. A system's `evidence_years` counts like a confidentiality lifetime.
    - **13i. Dependencies are facts at collection and findings at assessment.** Packages are matched against
      the library knowledge base when assessed, so a knowledge-base update re-rates an old bundle. A library's
      presence is capped at medium unless the system's own code or configuration uses the same algorithm.
      Source code counts only in a language that can call the library (PyPI from Python, npm from JavaScript
      or TypeScript, and so on; a `.vue` or `.svelte` component's script counts as JavaScript, a notebook and
      Cython as Python, Groovy as JVM code, and suffixes are compared in lower case); source code in a language no declared dependency is called from is listed as
      not attributed, never credited to one. Configuration (`application.yml` choosing a JWT algorithm, say)
      and anything else that is not source code still count for every dependency of the system: the
      cautious direction, as a library is often configured rather than called.
    - **13j. Naming an algorithm is not using it, and saying so is a recorded claim.** Matches in comments
      and docstrings are listed as mentions, not findings. A comment line that looks like code stays a
      low-confidence finding, so a misread never hides a call. Other code that only describes cryptography
      carries a `qsentinel: describes-crypto <reason>` marker (line, `-begin`/`-end` block, or `-file`). MD5 or
      SHA-1 called with `usedforsecurity=False` is treated the same way. Like a ruling (10a), each claim
      needs a reason, covers only its scope, and moves the match into the coverage record, where the report
      lists it and the change history shows it as marked, not resolved. A covering marker is set aside only
      when the marked matches with that evidence in the file are exactly as before (same reasons, as many of
      each) and none is where the finding was, so deleting a real call beside an example that was already
      marked shows as resolved. Any other change reads as marked: that may understate a fix, never hide one.
      A comment line counts as looking like code when it has a call, an assignment, `::`, `->`, a trailing
      `;`, `new`, `import`, `require`, or a single `key: value,` field of an object or struct literal (a quoted last field needs no comma; a JSDoc
      ` * ` prefix is allowed).
    - **13k. TLS set up in code is listed to confirm at run time, not scored.** The linked TLS library and the
      deployed certificate decide what is negotiated, not the code. Scored as unknown, such contexts pulled
      every readiness score towards the middle. So they are their own kind, `runtime`: in the inventory and
      CBOM, never scored, and listed with an action by role (server or client). A server leaves NOT EXAMINED
      only when a reviewer records what a `tls_endpoint` scan or SBOM showed. Groups or a TLS 1.0/1.1 floor
      that the code itself sets are rated as themselves. Two limits of the detection:
      - *OPENSSL_CONF goes by source order, not run time.* Setting it counts only "before the first context",
        and both code collectors read that as earlier in the file's text. An assignment inside a function
        defined above a module-level context but called after it is still credited as "set in code" (at low
        confidence, so it is listed, not trusted). In the reverse case, a function defined below the context
        but called before it, the file is not credited: the cautious direction, as the context then stays a
        plain item to confirm at run time. Telling them apart needs a call graph, which neither collector has.
      - *gunicorn is recognised by its configuration file's name.* `certfile = "..."` counts only in a
        `*gunicorn*.py` file, because elsewhere such a name is anyone's variable. A configuration under any
        other name, for example `conf/web.py` loaded with `gunicorn -c conf/web.py`, produces no TLS item at
        all, not even one with an unknown role. Name gunicorn configurations `*gunicorn*.py`, or record the
        server's TLS with a `tls_endpoint` scan.
    - **13l. qsentinel's own channel is post-quantum where qsentinel decides.** Evidence in transit is exactly
      the harvest-now risk the tool reports, so the intake accepts only hybrid ML-KEM key exchange and checks
      that at start-up. Python cannot set a server's groups, so the intake re-executes itself
      (`python -P -m qsentinel`, keeping the working directory off `sys.path`) with `OPENSSL_CONF` pointing at
      a bundled config. Bundle keys must be at least 32 bytes. The operator-facing detail is in the README,
      [qsentinel's own cryptography](../README.md#qsentinels-own-cryptography).
    - **13m. An accepted risk is a third ruling, neither a fix nor a false positive.** `decide ... accept`
      needs a person and a reason; no agent may propose it. A tolerated risk must stay visible without
      dragging the readiness score, so it is reported apart, and it covers only the files it was seen in,
      so new uses are ruled on afresh. A rejection (false positive) is scoped to its files the same way, so a
      new genuine use is never dismissed with an old one; one recorded before that has no files and keeps
      covering every place, with a note (only a line without `files` does; an empty list covers nothing
      new). A lapsed rejection, like a lapsed acceptance, shows in the change history as re-opened. Files
      are recorded under the target as the manifest names it, so moving or renaming a target lapses every ruling scoped to it (the lapse note names file and target), and
      a target scanned from a fresh temporary checkout path on each run would lapse them on every run; a target
      with rulings needs a stable name. Runtime items (13k) cannot be accepted. A qsentinel older than
      `accept` cannot read a run directory that holds an accepted finding. What it does in the report is in
      the [command reference](../README.md#review-and-sign-off).
14. **Python.** The scanning tools, cloud SDKs and LLM SDKs are there, and consultants can read it. If a
    client needs a small static binary, only the collector needs rewriting, because the bundle is the contract.

## Known gaps

**Discovery**
- `source_code` is regex-based and reads TLS contexts in Python only. Semgrep rules cover Python, Java, Go and
  JavaScript/TypeScript, not C#, PHP, Rust, libsodium or configuration, nor `.vue`/`.svelte` components,
  notebooks, Cython or Groovy, which only `source_code` reads. Semgrep is not in the image.
- A notebook's code cells are read as Python whatever its magics (`%%bash` cells included); a component's
  script is read whatever its `lang` (CoffeeScript too). A `-file` marker in a component counts only in the
  file's first 10 lines, wherever its script block is.
- Neither code collector reads Node's `tls.DEFAULT_MIN_VERSION`, `secureProtocol`, `https.request` or
  `https.Agent`, or Java's `SSLContext.getDefault()` or `setEnabledProtocols`. Comment splitting cannot track
  every string form (JSX text, for one).
- Non-production code is recognised by path and dev-dependency flags only. `code_analyst` sees only
  same-repository definitions: constants it uses and wrapper functions it calls (Python, JavaScript/TypeScript,
  Go, Rust; Java and C# methods are not recognised), one import away, within a budget. What it is sent passes
  an allow-list (identifiers, algorithm names from closed vocabularies, key sizes), so an algorithm chosen only
  through a value outside it (a name the knowledge base does not know, a size not given by name or beside a
  cryptographic call, most shell words, a construct the scanner cannot classify) reaches the model as
  `<withheld>`. Bare identifiers stay: in code a value is a literal, so `PW = Hunter2` is a name, not a secret.
- Dependencies are matched by name and version, with no call graph. Of 52 libraries in the knowledge base,
  27 were researched and have no post-quantum version, and 4 are not yet researched. npm, pnpm and Yarn monorepos are not split per workspace.
- The TLS probe tries only the groups it knows. The SSH collector lists what the server offers, not what each
  client negotiates, and reads host keys only from servers that offer elliptic-curve key exchange.
- A hostname target with no declared `exposure` counts for neither hop, and a target cannot see both.
- Log collectors are tested on documented sample formats. Only `zeek_logs` has run on real output.
  `splunk_search` and `sentinel_query` are tested against a local server answering in the documented API
  shapes, not a real Splunk or Sentinel. The sensor has run beside live traffic, not on a mirror port.

**Intake and transport**
- Bundles are signed with a shared secret per client, kept in a YAML file rather than a secrets manager.
  The 32-byte minimum checks length, not entropy.
- The hybrid-only groups apply to every TLS connection the intake makes, including model calls under
  `--assess --allow-llm`, so a provider without ML-KEM or a TLS-inspecting proxy is unreachable from it.
  The intake warns about a non-ML-DSA certificate whether or not `--allow-classical-tls` is set; the flag adds
  its own warning, and the group of each delivery is then not logged.
- The intake has no per-address rate limit, and `inbox/` is never pruned.
- The redacted agent log has no token counts: the model port returns text only. The intake checks a redacted
  log's shape and values, including algorithm names against its own knowledge base, so a collector with a newer
  knowledge base could have a bundle refused until the intake is upgraded.
- An algorithm name the packaged knowledge base does not know, from a configuration list, Semgrep or the model,
  is recorded as `unrecognised`: it reaches a reviewer by its location only. A few patterns end in a library
  prefix (`crypto_box…`, `crypto_sign_…`), so their evidence can run on into a name that starts with it.
- Replay protection trusts the collector's clock, within 10 minutes. A crash between the final renames could
  mix two deliveries.
- Outbound TLS from `collect --ship`, the feeds and model APIs uses OpenSSL's default groups (X25519MLKEM768
  first on OpenSSL 3.5 and later); qsentinel sets none, and the server picks.
- The image is not signed; releases carry only `SHA256SUMS`.

**Scoring and review**
- Rubric thresholds, connection-count weighting and profile weights are practice judgment, not measured
  ([CALIBRATION.md](CALIBRATION.md)). Discovery measures the systems the manifest lists, not the whole estate.
- The Claude adapter is tested with a stand-in model only. The Helm chart has run only on kind.
- Review is a CLI over files. `--by` is whatever the operator types, and there are no roles. A `reject`
  covers every location of a finding, including later ones (#51).
- Accepted intel proposals that change milestones must be applied by hand.
