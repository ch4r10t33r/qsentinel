# Architecture

## Shape

```
                 engagement manifest (per client)          intel pack (central)
                          |                                       |
  client network          v                                       v
  +---------------------------+     evidence bundle     +-----------------------------------+
  | collect                   | ----------------------> | assess                            |
  |  scope guard              |  observations.jsonl     |  normalise + classify  (rules)    |
  |  collectors (plugins)     |  coverage.json          |  triage agent          (LLM)      |
  |   tls_endpoint            |  manifest.yaml          |  human rulings applied            |
  |   source_code             |                         |  score                 (rules)    |
  |   code_analyst   (LLM)    |                         |  narrative agent       (LLM)      |
  |   ... yours               |                         |  DRAFT report, CBOM, inventory    |
  +---------------------------+                         +-----------------------------------+
        ^                                                     ^                  |
        | approved targets              knowledge base + vertical profile        v
  +---------------------------+                         +-----------------------------------+
  | plan: planner agent (LLM) | --- proposals --------> | review / decide / signoff (human) |
  +---------------------------+                         +-----------------------------------+
```

| Module | Responsibility |
|---|---|
| `manifest.py` | Per-engagement config: authorised scope, systems, business context |
| `models.py` | The data contract every module shares |
| `collectors/` | Plugins that turn a target into observations plus their own limitations |
| `knowledge/` | Algorithm classifications and vertical scoring profiles, as versioned YAML |
| `engine/` | Deterministic normalisation, classification and scoring |
| `agents/` | Bounded LLM steps: planner, triage, narrative, intel analyst; LLM port and audit log |
| `decisions.py`, `review.py` | Human-in-the-loop: append-only decision store and the approval gates |
| `intel/` | Ingests guidance and research feeds into a dated intel pack |
| `report/` | Markdown report and CycloneDX CBOM |
| `pipeline.py` | The two stages, `collect` and `assess` |

## Decisions and why

**1. Collection and assessment are separate stages joined by a file bundle.**
Client estates are often segmented or air-gapped, and the analysis does not need to be where the
scan is. A file contract means several collectors in different network zones can feed one
assessment, the bundle can be carried out by hand, and an old bundle can be re-assessed against a
newer knowledge base without rescanning. It also keeps the component that runs inside a client's
network small and easy for their security team to review.

**2. One manifest per engagement is the only thing that varies between clients.**
Repeatability means a new client costs a YAML file, not a code branch. The manifest carries what
no scanner can discover: who authorised the work, what is in scope, how critical each system is
and how long its data must stay secret. Those inputs drive the risk score, so they are explicit
and are copied into the run directory for audit.

**3. Scope is an allow-list enforced in one place, before any collector runs.**
Scanning something the client did not authorise is the fastest way to lose a client. Collectors
cannot bypass the check because the pipeline, not the collector, decides whether a target is
attempted. Out-of-scope targets appear in the report as not scanned rather than disappearing.

**4. Collectors are plugins behind a two-method contract.**
Discovery techniques will multiply (cloud KMS, PKI, SBOM, binaries, runtime, HSMs) and the best
tool for each already exists (testssl.sh, Semgrep, CodeQL, Syft). A collector is an adapter that
emits `Observation`s; adding one touches nothing else. Third parties register through the
`qsentinel.collectors` entry-point group, so client-specific collectors can live outside this
repository.

**5. Collectors emit metadata only.**
An observation records the algorithm, location and rule that matched, never key material or
source lines. This is a hard requirement for selling into banks and it is tested.

**6. Every collector reports its limitations, and the report prints them.**
No technique finds all cryptography. A readiness score without a coverage statement invites false
assurance, so coverage and blind spots are first-class output and failed or skipped targets are
listed, not hidden.

**7. Classification and scoring are deterministic rules; the LLM never sets a risk level.**
An assessment that goes to a board or a regulator must be reproducible and explainable. The same
bundle, manifest, profile and knowledge-base version always produce the same scores.

**8. The knowledge base and vertical profiles are versioned data, not code.**
Guidance changes faster than code should. Algorithm status, replacement advice, the planning
horizon, data lifetimes and score weights live in YAML, and every report records the knowledge
version that produced it. A new vertical is a new profile file. A client with unusual needs gets
its own profile by path.

**9. LLM agents do discovery and judgment, inside gates they cannot open themselves.**
Rules only find cryptography that looks like a known pattern. The hard part of discovery is the
rest: algorithm names in config strings, in-house wrappers, and knowing where to look at all. So
agents now work on both sides of the pipeline. What stays fixed is that an agent proposes and
never disposes: scope, scoring and anything that reaches the client pass through rules or a person.

| Agent | Judgment it makes | What it cannot do |
|---|---|---|
| Planner | Which hosts and repositories named in client documents should be scanned? | Scan anything: needs human approval and must be in scope; targets not named in the documents are discarded |
| Code analyst | Where does this source file use cryptography, and for what? | Assert a finding unchecked: each claim must quote its line or it is dropped, and what survives is held for a person |
| Triage | Is this weak or unrecognised finding real? Which known algorithm is it? | Set exposure, change a score, delete a finding |
| Narrative | Draft the executive summary from computed facts | Introduce figures; output is marked AI-drafted |
| Intel analyst | Does new guidance warrant a knowledge-base change? | Change the knowledge base; it writes proposals that must cite an ingested item |

Each agent takes typed input, its output is validated before use, every call is logged to
`agent_log.jsonl`, and with no LLM configured it degrades to "needs human review".

**10. The LLM sits behind a small port and is off by default.**
Some clients will forbid any data leaving their environment; others will require a specific
provider or a private deployment. The product must work fully without a model, and swapping the
provider must be a one-class change.

**10a. Human-in-the-loop is enforced by the pipeline, not left to process.**
A flag in a report that nobody has to act on is not a control. There are three gates, each backed
by an append-only `decisions.jsonl` recording who decided, when and why:

| Gate | Rule |
|---|---|
| Target approval | An agent-proposed target is scanned only after a person approves it. Approval is refused if the target is outside the manifest scope, because scope is a contractual matter. |
| Finding review | LLM-only findings and weak or unrecognised findings wait for a ruling. Only a person's rejection removes a finding from the score; an LLM cannot vouch for an LLM. A person may instead accept a real finding's risk (13m). |
| Sign-off | Every report is a draft. Sign-off is refused while anything awaits review, is recorded against a hash of the report, and any re-assessment returns the report to draft. |

Rulings are keyed on stable finding ids, so they survive re-scans and the same question is not
asked twice.

**10b. The model can run inside the client's cloud tenant.**
LLM discovery sends source code to a model, which regulated clients will not allow to leave their
estate. The provider is a manifest setting (`anthropic`, `bedrock`, `vertex`).

**11. Guidance intelligence runs centrally and reaches the knowledge base only through review.**
The scanner should know what NCSC, NSA, NIST, the IETF/IRTF and researchers published last week.
But feed content is untrusted internet text, and the knowledge base moves every client's scores.
So `intel sync` ingests feeds into a dated intel pack, the analyst agent drafts proposals, a person
approves them as a knowledge-base release, and the pack ships to assessments (including
air-gapped ones) as a file. Reports list the latest guidance per source so the reader can see
how current the assessment's context was.

**12. Standard output format: CycloneDX CBOM.**
Clients will feed the inventory into CMDB and GRC tools and may switch vendors. A standard format
removes lock-in objections and lets other tools' CBOMs be ingested later.

**13. Files now, databases later.**
JSONL and JSON on disk are enough for time-boxed engagements, trivially auditable and need no
infrastructure in the client's network. The continuous-monitoring product needs a store
(Postgres for inventory history, a graph store for dependencies); the bundle format is the seam
where that goes in.

**13a. Prefer the client's existing telemetry to new sensors.**
Sniffing traffic gives the truest picture of what is negotiated, but a new tap is the hardest thing
to get approved. Many large clients already run Zeek or keep load balancer logs, so log collectors
read those: nothing extra runs in the network, the data covers weeks rather than one probe, and
findings carry connection counts. Log collectors aggregate before emitting and drop client
addresses, URLs and user agents, because logs are full of personal data.

**13b. One container image, run as Docker, a Kubernetes Job or a CronJob.**
The same image serves a consultant's jump host and a client's cluster, so there is one thing to
build, scan and sign. The pod is unprivileged, has a read-only root filesystem and no Kubernetes
API access, which is what a client's platform team will ask about first.

**13c. The readiness rubric is data, tied to the NCSC timeline, and scored without a model.**
A risk score per finding says what is wrong with the cryptography, not how far the organisation
is through its migration. The rubric takes the activities NCSC names for 2028, 2031 and 2035 and
scores each 0-4. What a scan can measure (discovery coverage, harvest exposure of critical
systems, share of public-key cryptography migrated) is computed, so two consultants get the same
level. What it cannot (plan, suppliers, infrastructure, roadmap) is rated by a named reviewer who
must state the evidence, through the same decision log as every other human ruling. A milestone
takes the level of its weakest activity and an unrated activity is never credited, because the
failure to avoid is a report that reads as progress nobody evidenced. The report does not say
"on track": that depends on the client's pace, which one scan cannot show. The rubric file is
versioned like the algorithm table and the report names the version and prints the scoring method.

**13d. Findings are rated by kind, origin and route, not by one number alone.**
A single score mixed two different things: uses that are wrong today (SHA-1, RSA-1024, TLS 1.0) and
correct uses of algorithms a quantum computer will break. They are now separate kinds. Defects are
rated like any security finding; quantum exposure is a migration priority and is capped at high while
no break is public, so a report never shouts "critical" about something no one can yet exploit. The
cap lifts, and the report leads with containment, only when the knowledge base records a public break.
Each finding also records its NSA status (by curve and key size, after advisory PP-26-4956), whether it
is the client's own or inherited from a supplier (reported once per supplier, with the supplier named),
the route to fix it, and one templated sentence on what an attacker would gain. All of it is computed
from the knowledge base and the manifest, so it stays reproducible. These ideas were informed by
Certora's open post-quantum exposure methodology (MIT licence); no text or patterns were copied.

**13e. A fixed checklist of areas, so silence is never read as safety.**
A scan reports what its targets showed. The coverage-areas list names the thirteen places cryptography
usually lives and the report marks each examined, examined manually by a named person, agreed absent,
or not examined. The share settled feeds the rubric, which closes the gap where a manifest listing only
some systems could score full discovery.

**13f. Probe protocols directly rather than depend on the local TLS library.**
Python's TLS stack does not report the TLS 1.3 key-exchange group on every version. The TLS collector
therefore sends its own ClientHello with no key shares; the server must answer with the group it wants.
This needs no new dependency, sends no key material, and works for post-quantum groups whatever the
local OpenSSL supports. The SSH collector does the same with the server's first key-exchange message.

**13g. Rate what ships, list what does not.**
A run on a real repository found five times as many observations in tests, examples and scripts as in
the code that ships. Counting them buries the real findings and lets a fixture key move the readiness
score. Non-production code is recognised by path, kept apart in the inventory (production finding ids
are unchanged), capped at low and reported separately rather than dropped, so a pattern in a test is
still seen before it is copied into production. For the same reason a bare `TLSv1` is a finding only in
configuration: in code it is as often a lookup table or a log label.

**13h. Signatures that serve as evidence have a shelf life.**
The usual rule, that signatures cannot be harvested, holds for authentication. It fails for signed
records kept as evidence: once a scheme can be forged, a record can be backdated and will verify. A
system's `evidence_years` therefore plays the part confidentiality lifetime plays for encryption.

**13i. Dependencies are facts at collection, findings at assessment.**
The `dependencies` and `socket_report` collectors record every declared package as it is, without
deciding what is cryptographic. The assessment matches packages against the library knowledge base,
so updating that knowledge base re-rates an old bundle without collecting again. Each library turns
into ordinary algorithm findings (a JWT library's RSA is scored as RSA), one per library and version,
so each has its own fix. A library's presence is not proof of use: such findings are capped at medium
unless the dependency is direct and the system's own code uses the same algorithm. The knowledge base
records a post-quantum version only when it was read in a primary source; everything else is reported
as not yet established, because a wrong version becomes a wrong upgrade instruction.

**13j. Naming an algorithm is not using it, and saying so is a recorded claim.**
Run on its own repository, qsentinel reported 15 of its 20 high findings from detection tables, name
matching, key classification, comments and rule and knowledge files, and those matches made the
`cryptography` library look used in code. Client security tools, SDKs and protocol parsers have the
same shape. Two rules follow, and both fail safe.

Comments and docstrings are not use. `source_code` separates each line into code and comment by the
file's comment syntax and matches both, but only matches in code are findings; matches in comments are
listed in the report as mentioned in a comment. The splitter must never turn code into comment, since
a hidden call is worse than a noisy one: a comment over several lines is recognised only when it opens
at the start of a line, a mid-line `/*` without its `*/` leaves the line as code and carries nothing
over, a comment to the end of a line needs whitespace before it, and strings over several lines
(triple-quoted, backtick, raw, verbatim, heredoc, YAML block scalar, CDATA, and the PHP and Rust
quotes that may span lines) are code. Tracking strings cannot be complete (JSX text, for one, is not
tracked), so a second rule backs it: inside a comment carried from an earlier line, a line that looks
like code (a call, an assignment, `::`, `->`, a trailing `;`, `new`, `import`, `require`) is kept as
suspect, and its matches are reported as low-confidence findings rather than mentions. Prose stays a
mention. A misread that still happens shows in the list of comment mentions.

Everything else that only describes cryptography is marked in the code by its owner, with
`qsentinel: describes-crypto <reason>` (one line), `-begin`/`-end` (a block) or `-file` (the whole
file, from the first 10 lines), parsed in `collectors/markers.py` and honoured by every code collector.
A marker is a claim, so it is treated like a reviewer's ruling (10a) and the coverage statement (6): it
needs a reason; it covers exactly its scope, as its author asserts, and nothing outside it (a `-begin`
no `-end` closes, a stray end or a late file marker is reported and covers nothing, and marker text
inside a string is ignored); and what it covers moves from the findings into the target's coverage
record, where the report lists every file, line, algorithm and reason and the dashboard counts them.
Marking a finding is not fixing it: the change history reports it as marked, with the reason, not as
resolved. It is matched to the earlier finding by system, target, file and evidence (algorithm and
usage), not by line, because a `-begin` or `-file` marker adds a line above the code it covers. Marked
matches are not assets, so they are not in the CBOM. The reason is the one piece of
source text copied into the evidence (5), because its author wrote it to be read there; it is cut at
160 characters and escaped wherever it is rendered. A real use that is not a risk, such as SHA-1 for an
identifier, is not a description and is left to a reviewer's ruling, unless the call itself says so: MD5 or
SHA-1 with `usedforsecurity=False`, Python's declaration that a digest protects nothing (FIPS builds
require it), is handled like a marker with that keyword as its reason. It is a claim in code like a
marker, so it gets the same treatment: listed, not scored, and visible in the change history. The keyword
must be an argument of that call (followed across lines, outside strings) with the literal value `False`,
ending at a comma or the call's closing parenthesis; an expression, a variable or no keyword is a finding.
Counts and the change history keep "declared not used for security" apart from "marked as describing
cryptography": the claims differ.

**13k. TLS set up in code is listed to confirm at run time, not scored.**
Code that sets up TLS (Python's `ssl` and server settings, Go's `crypto/tls`, Node's `tls` and `https`,
Java's `SSLContext`) shows that the system terminates or originates TLS, and often in which role, but not
what it negotiates: the key-exchange groups come from the TLS library linked at run time (OpenSSL 3.5 and
later offer X25519MLKEM768 first) and the certificate key from the certificate deployed. Scored as an
unknown, such a context pulled every readiness score towards the middle: it raised a system with RSA-2048
by 20 points and lowered a Go service pinning X25519MLKEM768 by 20. So it is a finding of its own kind,
`runtime`, set by `runtime: true` on its knowledge-base entry: in the inventory and the CBOM, never
scored, left out of readiness, principal risks, triage, the change counts (`qsentinel diff`) and the
summary's asset counts, and listed in its own report section with an action by role. A kind, not an
exposure, because nothing about the algorithm is unknown: what is missing is a run-time observation.

A server is scanned with `tls_endpoint`; a client's groups come from its library, confirmed by an SBOM,
and the server it connects to picks one. qsentinel cannot tell which server in the code a `tls_endpoint`
host and port reach, so a scan in the same system is shown as "not confirmed", never as examined: a
reviewer records what the scan or SBOM showed with `qsentinel decide ... approve`, the ruling is shown
beside the item, and only then does a server leave the coverage section's NOT EXAMINED line. Contexts
whose role the code does not show have a NOT EXAMINED line of their own, not counted as servers.

When code that runs (not a comment, not inside a `describes-crypto` marker, 13j) sets the groups
(`set_ecdh_curve`, Go `CurvePreferences` as a field or an assignment), the file's item is `TLS key
exchange set in code` and says so, and each group the code names is rated as itself. So is a file that
points OpenSSL at a configuration file, by assigning `OPENSSL_CONF` a value other than `""`, before its
first TLS context: OpenSSL reads the variable when the first context is made, ignores it afterwards, and
`""` applies nothing. That item is low confidence, because the configuration file is not read. Setting
it for a child process (an `env=` mapping), or in another file, does not count. gunicorn's `certfile`
setting is a server only in a gunicorn configuration file (`*gunicorn*.py`): elsewhere a `certfile`
variable is as likely a client's certificate for mutual TLS. A TLS 1.0 or 1.1 floor that is set, not merely
compared against, is the Legacy TLS defect; `MINIMUM_SUPPORTED` is one at low confidence.

The role comes from the rule id (a Go `tls.Config` given to an HTTP transport's `TLSClientConfig` is a
client's). Where the collectors disagree at one place, server wins: Semgrep resolves an aliased
`Purpose.CLIENT_AUTH` that the line reader takes for a client. Where one could not tell it (a purpose on
the next line), the role told at the same place fills in, else server if the file has a server context (a
`load_cert_chain` beside it). A role is never filled in as client from elsewhere in the file: a server
that also makes one outbound call would read as a client needing no scan. Role is part of the item's id,
so this also keeps an added outbound call from changing a server's id. Both code collectors report the
same line for the same thing, a multi-line setting on its value's line, so a context both see counts once.

**13l. qsentinel's own channel is post-quantum where qsentinel decides.**
The intake serves TLS 1.3 only with the hybrid ML-KEM groups only (X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024), because evidence recorded in transit today is exactly the harvest-now risk the
tool reports on. Python's ssl module cannot set a server's groups before 3.15
(`set_ecdh_curve("X25519MLKEM768")` is refused), and OpenSSL reads its configuration once, when `_ssl`
loads. So `qsentinel intake` re-executes itself (`os.execve`, `python -P -m qsentinel`, or the
PyInstaller binary itself) with `OPENSSL_CONF` set to the bundled `knowledge/openssl-pq.cnf`. The `-P`
keeps the working directory off `sys.path`: `-m` alone would put it there, and a module planted in a
writable `/work` would run as the intake. A ctypes call into
libssl would avoid the restart but depend on how each Python build links OpenSSL. Python cannot report
the groups in effect either, so at startup the intake tests its own context with the TLS probe,
differentially. A ClientHello offering only classical groups must be refused, and one offering hybrid
groups must be answered. A server also refuses a probe whose signature schemes its certificate cannot
use, whatever its groups, so a classical refusal counts only when the hybrid probe succeeds. Anything
else, a probe error included, is inconclusive, and the intake refuses to start. An operator's own `OPENSSL_CONF` is used only if the same check passes and the file can be
read. An environment variable that a base image or a typo can set must not become a second, silent
escape hatch; an empty one counts as unset. TLS 1.3 is also set in code, so a replaced
configuration cannot bring back TLS 1.2. OpenSSL older than 3.5 is refused. `--allow-classical-tls` allows
classical groups and older OpenSSL, with a warning on every start, for estates whose collectors cannot
negotiate ML-KEM yet. The certificate key is the operator's choice; the intake names it and warns
unless it is ML-DSA. The probe offers the ML-DSA, rsa_pss_pss and brainpool signature schemes besides
the common ones. A server holding only such a certificate refuses a ClientHello without them, so the
`tls_endpoint` collector would otherwise read it as a server that refuses every group. With
`--allow-classical-tls`, the group of each delivery is not logged: Python's `SSLSocket` does not expose
the negotiated group before 3.15. Bundle keys
must be 256 bits, so that HMAC-SHA256 keeps 128-bit security against Grover's search. Older bundles
with shorter keys still verify, with a warning, so that earlier evidence stays readable.

**13m. An accepted risk is a third ruling, neither a fix nor a false positive.**
Some findings are real and deliberately tolerated, such as the SSH probe's own one-off key exchange.
Approving keeps them counting against readiness; rejecting misreports them as false positives. `decide
... accept` records a third ruling, under the rules of 10a: only a person can make it (the triage agent
may not even propose it), and it needs a person and a reason. These are checked where rulings are
applied, not only where they are written: a stored acceptance with no person, no reason, `approved`
false or no files is not applied, and the finding waits for a new ruling.

A finding id stands for every place in a system with the same algorithm and usage, so an acceptance
records the target and file of each place the person saw (lines are left out, since they move). It
holds only while the finding is seen in no other file. If it appears anywhere new, the acceptance
lapses: the finding counts again, waits for review with a note naming the new files, and `diff`
shows it as re-opened. A place nobody looked at never inherits an acceptance. (`reject` still covers the
whole id; issue #51.) A TLS context set up in code (#42's runtime kind) has no score and cannot be
accepted; confirm it with approve.

An accepted finding keeps its score and stays in the inventory and CBOM with its review state. The
report lists it under "Accepted risks" with every location and who, when and why. `diff` shows it as
accepted, never as resolved; a withdrawn acceptance shows as re-opened, not new; and a finding fixed
while accepted shows as resolved. It is left out of readiness, principal risks, the findings tables, the
backlog and the dashboard's open counts, because accepting a risk is a decision about it, not progress.
The report and the dashboard say how many accepted risks the readiness figure excludes, and the
executive summary's figures (vulnerable, HNDL, priorities, top findings) all leave them out and say
how many there are. The algorithm is still in use, so they still count in the exposure overview and
in the rubric's public-key migration and priority-system protection measures, and an accepted finding
with a public break stays in the confirmed-break list, marked as accepted.

The decision store stays as it was: `approved` is kept, and optional `verdict` and `files` fields are
written only for an acceptance, with `approved` true, so older stores load unchanged and a version that
predates `accept` reads it as a confirmed finding, which still counts, rather than as a cleared one.
That holds for the store only. A version that predates `accept` cannot read a run directory whose
inventory or history snapshots hold an accepted finding: `assess`, `diff` and `dashboard` stop on the
unknown review state there.

**14. Python.**
The scanning tools, cloud SDKs, cryptography parsers and LLM SDKs are all there, and consultants
can read and extend it. If a client needs a tiny static collector binary, only the collector has
to be rewritten, because the bundle is the contract.

## Risk model

- Exposure comes from the knowledge base: `vulnerable` (Shor), `reduced_margin` (Grover),
  `classically_weak`, `resistant`, `post_quantum`, `unknown`. Unknown is scored, not ignored.
- Harvest-now-decrypt-later uses Mosca's inequality: a key-exchange or encryption finding is
  exposed when confidentiality lifetime + migration time exceeds the time to the planning horizon.
  Signatures are vulnerable but cannot be harvested, so only migration lead time drives them, except on
  systems that keep signed records as evidence, where the years those records must stay verifiable count.
- Score = exposure weight x (base + criticality + urgency), with weights from the profile.
- Readiness ladder: vulnerable, PQC-capable (seen in code), PQC-enabled (seen in a live
  handshake), then interoperable and validated, which need testing the skeleton does not do.

`financial_services` and `telecom` are calibrated (2026.12.1). Every value carries a cited source, labelled
fact or judgment, in the profile's `sources` (see CALIBRATION.md). Their weights remain practice
judgment, to refit against signed-off engagements. `default` holds uncalibrated planning assumptions.

## Known gaps in the skeleton

- The TLS probe offers each known group alone to list every group a server accepts, and records the
  server's preference separately. Groups the probe does not know are not tried; sensor logs show what
  real clients negotiate.
- The SSH collector lists what the server offers, not what each client negotiates. It reads host keys
  and RSA sizes from the key-exchange reply without authenticating, but only from servers that offer
  elliptic-curve key exchange; host-key certificates are listed by name only.
- TLS, certificate and SSH coverage is recorded per hop, from the `exposure` the manifest declares for
  each target or system, or from an IP-address target itself. A hostname with no declared exposure
  counts for neither hop, and a target cannot yet be declared as seeing both (e.g. a span-port sensor).
- Log collectors are tested on hand-written samples in the documented formats, except `zeek_logs`,
  which has also been run on real Zeek output. The Azure Key Vault and Cloud KMS collectors have not
  been run on real tenant exports; where sign or decrypt calls do not log the algorithm they rely on
  finding the key's details in another record of the same export.
- No collector queries a SIEM directly; exported search results can be read by `tls_access_logs`.
- The passive sensor rotates its logs hourly and deletes them after `RETENTION_DAYS` (default 30), so
  it can run permanently. It was tested as a container beside live traffic, not on a mirror port.
- Bundle shipping uses a shared-secret signature and a single HTTPS PUT. A scheduled collector ships
  to `qsentinel intake`, which holds one key per client; keys are a YAML file the operator protects,
  not a secrets manager, and each must be at least 32 bytes. The hybrid-only groups apply to every TLS
  connection the intake process makes, including model calls under `--assess --allow-llm`; a provider
  without ML-KEM, or a TLS-inspecting egress proxy, is unreachable from it (the supported providers offer
  ML-KEM today; login.microsoftonline.com, for one, does not). The 32-byte minimum is length, not
  entropy: the docs recommend `secrets.token_urlsafe(32)`. Outbound TLS elsewhere (`collect --ship`, intel feeds,
  model APIs) offers X25519MLKEM768 first on OpenSSL 3.5 or later, but the server chooses. Releases and
  the image are not signed, only checksummed; cosign or Sigstore signing would be ECDSA today. The intake caps connections (16), times each out after 60s idle and cuts any
  request still running after 300s, bounds a bundle to 64 MiB as sent and 256 MiB inflated, and
  inflates nothing beyond the index before the signature checks. It has no per-address or per-client
  rate limit, so 16 connections from one address can still keep everyone else waiting for up to the
  deadline: in production put it behind a proxy that limits connections and request rates per address.
  A client holding its key can still fill the disk slowly, since `inbox/` keeps every delivery and is
  never pruned. An unknown client gets the same 400 as a bad signature, so client ids cannot be probed.
- The intake refuses a bundle whose signed `created` time is not later than the last one it accepted
  for that client (kept in `intake_state.json`), so replaying an old bundle cannot roll evidence back.
  The time is the collector's clock: a bundle dated more than 10 minutes ahead of the intake's clock is
  refused (accepted, it would lock out every later bundle), a collector whose clock jumps backwards is
  refused until it catches up, and the record is reset only by deleting that file. Sending the bundle
  last accepted again is answered 200, so a collector retrying after a lost reply does not see a failure.
- A delivery replaces only the collect-side evidence (`manifest.yaml`, `observations.jsonl`,
  `coverage.json`). The collector's agent log is kept as `collect_agent_log.jsonl` for that delivery
  alone; the engagement's own `agent_log.jsonl`, decisions and history are never written by a bundle.
  Files are written to a staging directory and renamed into place, so a full disk leaves the previous
  delivery whole; a crash between the renames themselves could still mix two deliveries.
- `intake --assess` ignores the delivered manifest's `llm` settings, because they arrived from the
  client network and would otherwise decide how the operator's credentials are spent; `--allow-llm`
  restores them. Assessment runs after the reply, one at a time per client; a delivery for a client
  whose engagement is being assessed or written gets 503 with Retry-After at once rather than waiting,
  and `collect --ship` retries it (up to five attempts).
- The rubric's discovery level measures the systems listed in the manifest; it cannot tell whether
  the manifest lists the whole estate. Its thresholds and level wording are practice judgment: no
  published PQC maturity model sets percentage thresholds (CALIBRATION.md). Profiles can override them
  per dimension; the calibrated profiles keep the shared rubric.
- Sign-off is refused while any reviewer-rated rubric activity is unrated; evidence-scored activities
  with nothing to measure do not block it. Readiness is weighted by system criticality.
- Connection counts raise the risk of findings observed in use by at most 15% (log-scaled, saturating
  at a million), a first-draft calibration; they never lift a finding past its priority cap.
- The Helm chart is linted, rendered and installed on a kind cluster in CI, where its Job runs to
  completion; it has not been run on a production cluster or with the log-volume mounts.
- The `source_code` collector is regex-based; it reads TLS contexts in Python only, and in Go, Node and Java
  only their legacy version settings, which the `semgrep` rules also cover with the contexts themselves.
  Neither reads Node's `tls.DEFAULT_MIN_VERSION` or `secureProtocol`, `https.request` or `https.Agent`, or
  Java's `SSLContext.getDefault()` or `setEnabledProtocols`, and the Node rules match the receivers `tls`,
  `https` and `http2` by name.
  The `semgrep` collector parses code calls in Python, Java, Go and
  JavaScript/TypeScript and reads key sizes through constants; its rules do not yet cover C#, PHP, Rust or
  libsodium, nor configuration, which `source_code` still reads. It is tested with Semgrep 1.188.0 (pinned in CI),
  reports files over 1 MB and files Semgrep does not read (such as `.mts` and `.cts`) as not scanned, and
  reports a key size only when the code states it as a number or a curve name. A call that two code-reading
  collectors report at the same place counts as one occurrence; connection counts from log collectors still
  add up. The container image does not include Semgrep. Node's
  `sign(null, ...)` is assumed to be Ed25519 (low confidence unless the file names an Edwards curve),
  and non-production code is recognised by path only. Languages without rules (for example
  Kotlin-specific libraries, Elixir, Swift CryptoKit) are scanned only for names common to all, such as
  JWT algorithms and curve names. Languages it does not read at all are counted and reported as not
  read, never skipped silently.
- Dependencies are matched by name and version only: there is no call graph, so whether a transitive
  library's algorithms are reached is not known. About 35 libraries in the knowledge base still have no
  researched post-quantum version, and whether Node's TLS offers hybrid key exchange by default is not
  confirmed. Operating-system packages are read only from an SBOM. Bun monorepos are split per
  workspace; npm, pnpm and Yarn monorepos are not, so a workspace scanned alone sees only its declared
  ranges. `bun.lockb` needs `bun` installed, and its indirect dev-only packages are not told apart.
- Socket exports are parsed from the documented full-scan schema; alert types are shown as Socket names them.
- Feed relevance is a weighted, word-boundary term score with IETF housekeeping excluded per source;
  the terms and thresholds are tuned on hand-made items, not measured on real feed history.
- The CBOM is validated against the CycloneDX 1.6 JSON schema in tests; meaning beyond the schema
  (such as how key size is expressed) is not checked.
- The Claude adapter is written to the documented SDK but has not been exercised against the API
  on any of the three providers; agent behaviour is tested with a stand-in model only.
- The code analyst sends each file with up to 8,000 characters of definitions from the same-repository
  files it imports or names, withholding values that look like secrets; helper function bodies, Go
  package imports and choices further away are not followed.
- Review is a CLI over files. A team needs a web queue with evidence beside each item, roles
  (who may approve scope vs. findings vs. sign-off) and authenticated identities; today `--by` is
  whatever the operator types.
- Triage and narrative answers are cached per engagement (`--no-cache` to bypass); the code analyst
  and planner are not cached.
- Knowledge-base proposals are reviewed with `qsentinel intel proposals|show|decide`. Accepted changes
  go into an overlay in the intel pack, which `assess --intel` applies under a marked KB version; the
  packaged knowledge base still changes only by a reviewed edit, and milestone changes are applied by hand.

## How to proceed

1. **Make discovery credible (weeks 1-4).** testssl.sh/sslscan collector for full TLS and SSH
   enumeration, Semgrep collector, certificate-store and SBOM (Syft) collectors. Validate CBOM.
2. **Pilot on one friendly estate.** Calibrate profile weights and lifetimes against a
   consultant's manual assessment. Start an evaluation set of triage decisions.
3. **Dependency graph.** Model system -> library -> protocol -> HSM/vendor edges so the report
   can order migrations and name blockers. This is the main differentiator.
4. **Enterprise collectors.** Cloud KMS and certificate managers (read-only roles), PKI, HSM
   inventory, vendor attestation intake.
5. **Supplier assessment mode.** The same manifest and report, pointed at a client's suppliers.
6. **Continuous mode.** Scheduled collection, a persistent store, diffs between runs, progress
   tracking against the 2028 / 2031 / 2035 milestones, CMDB and GRC integrations.
7. **Packaging.** Signed container image for the collector, signed evidence bundles, PDF/DOCX
   report templates per vertical.
