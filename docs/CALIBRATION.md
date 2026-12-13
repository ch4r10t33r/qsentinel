# Profile calibration

Status: **2026.12.1, approved 2026-12-05** (issue #20, PR #38). `default.yaml` is not calibrated: its numbers
remain planning assumptions.

Each value in `profiles/financial_services.yaml` and `profiles/telecom.yaml` has a `sources` entry, labelled:

- **Fact**: the number is taken from the cited document.
- **Judgment**: the number is a practice decision informed by the cited documents.

`tests/test_calibration.py` fails if a value has no source, or if a value changes while its source text stays
the same.

Every citation below was checked on 2026-12-05 against the publisher's own page or PDF, unless the
"Checked" column says otherwise.

## What changed from the first draft

| Value | financial_services | telecom |
|---|---|---|
| `crqc_horizon_year` | 2035 → **2033** | 2035 → **2033** |
| `migration_years.default` | 4 → **5** | 5 (kept) |
| `migration_years.vendor_managed` | 6 → **8** | 8 → **10** |
| `confidentiality_years.internal` | 5 → **7** | 3 (kept) |
| `confidentiality_years.confidential` | 10 (kept) | 7 → **10** |
| `confidentiality_years.restricted` | 25 (kept) | 15 → **20** |
| `weights` | kept, still unsourced judgment | kept, still unsourced judgment |
| milestones, rubric | kept (NCSC) | kept (NCSC) |

`default.yaml` is unchanged.

### Effect on scores

All effects are computed for an assessment run in 2026. The time left before a quantum computer falls from 9
years to 7, so:

- **More data becomes harvest-exposed (Mosca's inequality).** `internal` data on systems that are not
  vendor-managed was not exposed before. It is now exposed in both profiles: financial services 7 + 5 > 7,
  telecom 3 + 5 > 7.
- **Signatures score higher.** Signature urgency is migration time ÷ time left:
  - financial services: 0.44 → 0.71 in-house, 0.67 → 1.0 vendor-managed;
  - telecom: 0.56 → 0.71 in-house, 0.89 → 1.0 vendor-managed.
- **The urgency term no longer separates data findings.** With 7 years left, urgency is already at its cap of
  1.0 for every confidentiality class above `public`. Those findings are then told apart only by the base
  and criticality terms. The weights were kept knowing this.

## Evidence

### Quantum computer horizon (both profiles)

| Source | Date | Figure |
|---|---|---|
| GRI / evolutionQ, Quantum Threat Timeline Report 2025 | 9 Mar 2026 | 28–49% chance of a CRQC within 10 years (2024 edition: 14–34%); 51–70% within 15 years |
| UK NCSC, Timelines for migration to PQC | 20 Mar 2025 | 2028 discovery and plan; 2031 priority migrations; 2035 complete |
| NIST IR 8547 (final) | Oct 2026 | RSA and ECC at 112 bits of security or more: deprecated after 2030, disallowed after 2035 |
| US Executive Order 14412 | 22 Jun 2026 | High-value assets and high-impact systems: PQC key establishment by 31 Dec 2030, signatures by 31 Dec 2031. National security systems are excluded; contractors must comply by 2030 through the FAR. |
| NSA, CNSA 2.0 and Quantum Computing FAQ, v2.2 | Oct 2026 | Required in new national security system acquisitions from 1 Jan 2027; equipment that cannot support it phased out by 31 Dec 2030; mandated by 31 Dec 2031; NSM-10 goal of 2035. This replaces the 2022 per-category table, including its 2033 "exclusive use" dates. |
| EU NIS Cooperation Group, Coordinated Implementation Roadmap (v1.1) | 11 Jun 2025, published 23 Jun 2025 | First steps by end 2026; high-risk use cases by end 2030; medium-risk by 2035. High risk is defined by criteria, such as confidentiality needed for 10+ years. No sector, including finance, is named. |
| Gidney, arXiv 2505.15917 | May 2025 | RSA-2048 with under 1M noisy qubits in under a week |
| Webster et al., "Pinnacle", arXiv 2602.11457 | Feb 2026 | RSA-2048 with under 100,000 physical qubits (QLDPC codes, 10⁻³ error) |
| Babbush et al. (Google), arXiv 2603.28846 | Mar 2026 | ECC-256 with under 500,000 physical qubits |

**Decision: 2033.** Reasons:

- 2035 is now close to even odds in the expert survey.
- Every binding deadline for these sectors falls between 2030 and 2035.
- Resource estimates fell roughly tenfold in 2025–26.

Use 2030 as a stress case for long-lived data.

### financial_services

| Source | Figure | Used for |
|---|---|---|
| FCA Handbook SYSC 9.1.2R | MiFID business records kept for at least 5 years | internal |
| FCA Handbook SYSC 10A.1.14R(2) | Call and electronic-communication recordings: 5 years, up to 7 where the FCA requests | internal |
| Europol, PQC prioritisation in financial services (2026) | Customer data retained 7 years in some jurisdictions | internal |
| Money Laundering Regulations 2017, reg 40(3)–(4) | 5 years after the relationship ends; transaction records need not be kept more than 10 years | confidential |
| Limitation Act 1980 s14B | 15-year longstop for latent damage | confidential (upper bound) |
| FCA Handbook COBS 9.5.2R | Pension transfer, conversion and opt-out records kept indefinitely; life and pension records 5 years | restricted |
| G7 Cyber Expert Group, PQC roadmap for the financial sector (13 Jan 2026) | Critical systems migrated 2030–32; 2035 overall | migration |
| BoE / PRA / FCA, Effective practices: quantum computing (19 Nov 2026) | Para 3.1: a "multi-year programme of work across the firm and its third parties"; not a formal expectation | vendor_managed |
| FS-ISAC, The Timeline for PQC Migration (25 Sep 2025) | Investment cycles can be several years long; influence vendors' roadmaps; exit by 2035. No migration duration given. | vendor_managed |
| DORA RTS (EU) 2024/1774, Art 6(4) and Art 7 | Update cryptography on the basis of developments in cryptanalysis; key and certificate register | regulatory context |

Notes:

- **`internal` = 7 is a judgment, not a fact.** The FCA's 7-year period applies only to communication
  recordings; the general MiFID rule is 5 years. 7 was chosen to cover recordings, the longest routine case.
  If recordings are classed as `confidential` at the client, 5 is the sourced value.
- **Not taken from the publisher's page:** the BoE quote was read through a fetch tool's summary of the page,
  not directly.
- **Insurers and pension providers** may justify `restricted` = 40, based on lifetime annuities and the
  repealed 40-year employers' liability rule. That belongs in a client profile.

### telecom

| Source | Figure | Used for |
|---|---|---|
| Investigatory Powers Act 2016 s.87(3) | Retention notices may not require data to be kept more than 12 months. This is the original 2016 text; the 2024 amendments, in force 14 Oct 2024, added review and lapse rules. | internal |
| GSMA PQ.03 v2.0 (4 Oct 2024), s5.7.9 | Firmware update use case time scale could be up to 15–20 years | restricted |
| GSMA PQ.03 v2.0, s5.13.1 | Customer personal data must be protected with quantum-safe encryption given its lifetime (no number of years given) | confidential |
| Telecommunications Security Code of Practice v1.1 (Jul 2026), para 3.13 | A compromised SIM key (K/Ki) lets user traffic be decrypted. Para 3.27 is the only mention of quantum. No PQC deadline anywhere. | restricted |
| GSMA PQTN Crypto Migration Roadmap (MWC26 Doha roundtable deck, Nov 2026) | Five steps; priority systems 2030, complete 2035. The dates are summarised from the NSA, NCSC and EU roadmaps. This is a slide deck, not a GSMA publication. | horizon (corroboration only) |
| 3GPP TR 33.703 v20.1.0 (Sep 2026), "Study on transitioning to PQC in 3GPP" | SUCI calculation is a key issue, with candidate solutions using PQC, hybrid or both; not yet standardised | vendor_managed |
| NCSC, Timelines for migration to PQC | Phases of 2–3 years each; users of commodity platforms get PQC through their suppliers | migration |

Notes:

- **`restricted` = 20** rests on GSMA PQ.03 §5.7.9 plus judgment. No primary source was found for SIM keys
  staying in use for over 10 years, so keeping 15 is also defensible.
- **Not taken from the publisher's page:** the Code of Practice issue date (14 Jul 2026) comes from a
  search-result summary of the gov.uk page. The PDF cover itself reads "July 2026".

### Rubric thresholds and weights

No published model was found that gives a percentage threshold for a readiness level. That includes:

- NCSC;
- the Dutch PQC Migration Handbook (2nd edition, Dec 2024);
- the MITRE PQC Coalition roadmap (May 2025);
- NIST SP 1800-38 (still draft);
- ETSI TR 103 619;
- the PKI Consortium maturity model (draft, Oct 2025);
- the ASD, Canadian and EU roadmaps.

The thresholds `[0.25, 0.5, 0.75, 1.0]` and the scoring weights therefore stay a practice judgment. They
should be recorded with who signed them off, and fitted against completed engagements once there are enough.
Do not present them as externally sourced.

## Sign-off

Approved 2026-12-05 in review of PR #38, with these decisions:

- **Horizon:** 2033 for both profiles.
- **Financial services `internal`:** 7, to cover communication recordings.
- **Telecom `restricted`:** 20.
- **Weights and rubric thresholds:** kept unchanged, as practice judgment.

Recalibrate when any of the following happens:
- a cited source is revised (for example the GRI survey, NSA CNSA 2.0 or the NCSC timelines);
- enough engagements are signed off to fit the weights.

Bump the version, update each affected `sources` entry, then update the pins in `tests/test_calibration.py`.

## Readiness score: worst first, not an average (issue #123, scoring version 3)

Readiness is 100 minus half the risk of the worst risk-bearing use of cryptography, a quarter of the next worst,
an eighth of the one after and so on, multiplied by 2,000 / (2,000 + the total risk of all of them):

    readiness = round((100 - (r1/2 + r2/4 + r3/8 + ...)) x 2000 / (2000 + r1 + r2 + r3 + ...)),  r1 >= r2 >= ...

The first factor, the **head**, makes the worst uses dominate. The second, the **tail**, runs over every use, so
each one counts a little: a total risk of 2,000 halves the head (`READINESS_TAIL` in `engine/scoring.py`). 2,000
was chosen on the estates below, not fitted to engagement data.

Which uses count, and what a use is, are unchanged from version 2 (next section). Two inputs changed:

- **Criticality** is already part of each finding's risk score (`weights.criticality`), so it is not weighted a
  second time.
- **Traffic counts by volume alone.** A finding with connection counts is weighted by its share of its system's
  connections for its usage (Traffic weighting, below). That share depends on the other findings: removing one,
  such as a false positive a collector stops reporting, raises the others' shares and so their risk. Readiness
  therefore counts each finding at `readiness_risk`: its risk with its traffic counted as if it carried all of
  those connections. It equals `risk_score` for a finding without connection counts. The share still ranks
  findings and orders the backlog.

**Why.** Versions 1 and 2 took a criticality-weighted average. An average is not monotonic: removing a use
whose risk is below the average lowers it, and adding one raises it. On apache/kafka, removing three false
positives scored 78, 68 and 62 (PR #120) took readiness from 23 to 19, because the uses left averaged higher.
Fixing or dismissing a medium could lower the score, and a pile of low findings propped it up.

**Properties.** These hold for any estate (`tests/test_readiness_monotonic.py`, a seeded random search: risks
given directly, and end to end through `score()` with connection counts):

1. Removing or resolving any risk-bearing finding never lowers readiness.
2. Adding one never raises it.
3. Lowering a finding's risk never lowers it.

Why they hold:
- **Head.** Its weights fall with rank. Write `S(k)` for the total risk of the `k` worst uses (of all of them,
  once `k` passes their number). Then

      r1/2 + r2/4 + r3/8 + ... = S(1)/4 + S(2)/8 + S(3)/16 + ...

  Removing a use or lowering a risk can only lower or keep each `S(k)`; adding one can only raise or keep it. So
  the head never falls on a removal or a lowered risk and never rises on an addition. It is at least 0, since
  the weights add up to less than 1.
- **Tail.** It moves the same way, through the total.
- **Product and rounding.** The product of two factors that are at least 0 and move the same way moves that way
  too. Rounding keeps the order.
- **Traffic.** Each finding's `readiness_risk` depends only on that finding, the manifest and the profile, so no
  other finding coming or going changes it.

**Estates.** v2 is the average, with every use at the same criticality. The real runs are re-assessed.

| Estate (risk-bearing uses, risk) | v2 (average) | v3 | v3, two decimals |
|---|---|---|---|
| 1 critical (90) | 10 | 53 | 52.63 |
| 1 critical (100) | 0 | 48 | 47.62 |
| 3 highs (70) | 30 | 35 | 35.07 |
| 6 highs (75) | 25 | 21 | 21.36 |
| 7 highs (75) | 25 | 20 | 20.27 |
| 30 mediums (45) | 55 | 33 | 32.84 |
| 10 mediums (45): 20 of the 30 fixed | 55 | 45 | 44.93 |
| 200 lows (20) | 80 | 27 | 26.67 |
| 199 lows (20): one fixed | 80 | 27 | 26.76 |
| 1 critical (90) + 200 lows (20) | 80 | 15 | 14.78 |
| 1 critical (90) + 30 mediums (45) | 54 | 19 | 18.90 |
| 3 criticals (90) | 10 | 19 | 18.72 |
| 10 criticals (90) | 10 | 7 | 6.96 |
| apache/kafka before PR #120: 84, 80, 80, 78, 68, 62 | 23 | 16 | 16.34 |
| apache/kafka after PR #120: 84, 80, 80 | 19 | 25 | 24.96 |
| agent-custody: 100 x 3, 94 x 6, 74 x 2, 44.4 | 11 | 1 | 0.53 |

What the table shows:
- Removing apache/kafka's false positives now raises readiness, from 16 to 25.
- Thirty mediums score well below one critical, and fixing twenty of them shows 12 points of progress.
- One low fixed among 200 moves the unrounded score by 0.09.
- A handful of highs stays clear of 0.
- agent-custody's three worst uses score 100, so its head is near 0. Version 2's 11 came from averaging in its
  74s and its 44, which is the dilution this version removes.

**Alternatives considered.**

- Head alone (100 - (r1/2 + r2/4 + ...)), the first draft of this version. It is monotonic, but past about six
  uses the rest are invisible: 6 and 7 highs both scored 26, fixing 20 of 30 mediums showed no progress, and
  30 mediums scored the same as one critical.
- A product, 100 x the product of (1 - r/100), or a capped sum. Both fall to about 0 for any real repository
  (apache/kafka gives 1), so they no longer tell estates apart.
- Worst systems, combined by criticality. Averaging systems is non-monotonic again when a system's last use
  goes, unless clean systems count as 100, which lets the manifest's length raise the score.
- Keeping the average beside a monotonic headline: two numbers for one question.

**Accepting a risk** still raises readiness, as fixing it would; the report and dashboard say how many accepted
risks the score excludes.

**Re-assessing an older run.** It is scored again under version 3, and the report's methodology names the
version. `signoff` refuses a run scored under an earlier version, so an issued report is never one whose score
was computed another way.

## Which findings count: risk-bearing uses of cryptography (issue #86, scoring version 2)

Version 2 took 100 minus the criticality-weighted average risk of the **risk-bearing uses of cryptography**.
Version 3 keeps which uses count and how a use is scored, and replaces the average (previous section):

- A **use** is a system, algorithm and usage, such as RSA for key exchange in `payments`. It is scored at its
  worst finding. However many places it is seen (call sites, files, repositories, lockfiles, hosts), and
  however the findings are split or merged, it is one entry, and it stops counting only when its last finding
  goes.
- A use is **risk-bearing** when the active profile gives its exposure a weight above 0: vulnerable,
  classically weak, unknown, and reduced margin where the profile sets `cnsa_alignment`. Findings with no
  quantum risk (resistant, post-quantum, and reduced margin otherwise) are inventory. They are counted by
  exposure beside the score, in `run.json` (`inventory_no_quantum_risk`), the report and the dashboard, and
  left out of it.

**Why.** Up to v0.5.1 (scoring version 1) the average ran over every rated finding. That had two effects:

- **Inventory raised it.** Inventory always scores 0, so every AES call site, SHA-256 lockfile or modern TLS
  cipher a wider scan found pulled readiness up with no migration done. The example engagement read 23
  offline and 35 once the live probe of `example.com` added 12 findings with no quantum risk. Adding 200 AES
  findings took it to 87.
- **The finding count moved it.** Under CNSA, 200 AES-128 findings (weight 0.2) took a test case from 28 to
  79. One RSA finding reported as 10 took another from 7 to 1.

**Why one entry per use, and not a ratio or risk weights.** Two alternatives were considered:

- **Remaining risk over baseline risk.** This needs a baseline, which a first assessment does not have, and a
  rule for which assessment the baseline is.
- **Weighting each finding by its own risk.** This bounds low-risk dilution but not splitting: one
  high-risk finding reported as 10 then weighs ten times as much.

One entry per use removes both effects of the finding count. It also keeps the formula, the weights and the
0-100 meaning the reports already explain.

**What could still move it under version 2.** Readiness was still an average. A use not seen before, of criticality `c` and risk
`r`, added to uses of total criticality `W` and average risk `R`, moves readiness by `c (R - r) / (W + c)`
points before rounding. It raises the score only when `r < R`. So a scan can raise readiness only by finding
cryptography used in a way it had not seen before, at most once for each system, algorithm and usage. More
places, files, repositories or hosts cannot raise it. Example: under CNSA, the first AES-128 encryption use in a
criticality-5 system took a test case from 28 to 44, and two hundred such findings also gave 44. Version 3
removes this: the same use lowers that case (`tests/test_readiness_inventory.py`). Inventory itself never moves readiness: it has weight 0 and is left out.

Two other effects to keep in mind:

- **Fixing part of a use shows no progress.** Fixing 9 of a use's 10 places does not move readiness until the
  last one goes, though the backlog and the change list show each fix.
- **Accepting a risk raises readiness.** An accepted risk is left out, as fixing it would leave it out. The
  report and dashboard say how many accepted risks the score excludes.

**Edge cases.**

| Findings readiness is judged on | Readiness |
|---|---|
| some risk-bearing | (100 - (r1/2 + r2/4 + ...)) x 2000 / (2000 + r1 + r2 + ...), worst first (version 3) |
| some, none risk-bearing | 100: nothing found carries quantum risk; with unscanned targets or areas not examined, the report and dashboard say it is not proof |
| none at all | n/a (`null`): nothing was found to judge |

As before, test code, TLS set up in code, dismissed findings and accepted risks are left out first.

**Comparing assessments.** `run.json` records `scoring_version` (3). A run without one was scored under
version 1. Scores under different versions are not comparable, and history says so:

- The report's change section and `qsentinel diff` print a note naming what changed between the two versions
  (`readiness_note` in `diff --json`).
- The dashboard notes each change of version and breaks the readiness line there.
- `signoff` refuses an assessment scored under another version and asks for it to be re-assessed.

To compare an engagement's trend across the change, re-assess the earlier evidence with this version.

`tests/test_readiness_inventory.py` checks each property.

## Traffic weighting (issue #13): not calibrated

Status: **judgment, not calibrated.** No real engagement's connection counts were available. The numbers
below are bounded so that a wrong choice cannot do much harm; they still need fitting.

A finding with connection counts has its score multiplied by `1 + max_uplift x volume x share` (see
`engine/scoring.py`). Connection counts come only from the log and sensor collectors (`TRAFFIC_COLLECTORS`:
`zeek_logs`, `tls_access_logs`, `alb_logs`, the three cloud key-service logs and the SIEM collector).
Probes, endpoint scans and code report places, not connections. A high-confidence finding seen more than once
only by those keeps the weighting it had before share was introduced:
`1 + max_uplift x log10(times seen) / log10(saturation)`.

The readiness score leaves `share` out (it uses `1 + max_uplift x volume`, recorded per finding as
`readiness_risk`). A share depends on the other findings, so with it, removing one finding could lower readiness
(issue #123).

| Term | Default | Meaning |
|---|---|---|
| `max_uplift` | 0.15 | Largest increase traffic can add. A profile may set at most 0.25 (`PREVALENCE_CEILING`). |
| `volume` | `log10(connections) / log10(saturation)`, at most 1 | Whether there is enough traffic to mean anything. |
| `saturation` | 1,000,000 connections | Where the volume term reaches 1. |
| `share` | connections / all connections for the same system and usage | How much of what the system does this way is exposed. |

The share counts every finding with connection counts in the same system, for the same usage (key exchange,
signature, encryption), production and test code apart. Post-quantum and resistant traffic counts too, and so
does the traffic of findings a person accepted or dismissed. A
share rather than a raw count is used because a count grows with the length of the log window, and a share
does not.

These properties hold whatever values a calibration chooses, and `tests/test_traffic_weighting.py` checks
each one:

- **No counts, no change.** An engagement with no connection counts scores exactly as it did at
  `4951f9f`, before share was introduced. That covers code, dependencies, and probes that saw a finding
  several times. `tests/data/no_counts` pins scores and readiness away from the 90/100 clamps, computed with
  that code.
- **Traffic only scales.** It is a multiplier, so a finding that scores 0 (resistant, post-quantum,
  dismissed, TLS set up in code) stays 0.
- **A ruling moves only its own finding.** Accepted and dismissed findings keep their traffic in the share
  of the findings beside them. So accepting or dismissing one finding never changes another's score. An
  accepted finding gets no uplift itself, and readiness leaves it out, as before.
- **Caps still apply.** Priority caps are applied after the multiplier. Traffic alone never makes quantum
  exposure critical.

**Calibration hook.** A profile can override the defaults:

```yaml
traffic: {max_uplift: 0.1, saturation: 100000}
sources:
  traffic: "Fitted on <engagements>, signed off by <who> on <date>"
```

In a calibrated profile the `traffic` block needs a `sources` entry, and it is pinned like every other value
(`tests/test_calibration.py`). Each finding's `connections` and `traffic_share` are written to `inventory.json`
so that the weighting can be checked against what reviewers ranked.

**Still to do (why #13 stays open):**

1. Collect connection counts from at least one signed-off engagement that ran log or sensor collectors.
2. Compare the findings ranked with and without the weighting against the order the reviewers would have
   migrated them in.
3. Choose `max_uplift` and `saturation` from that comparison, then record them with sources.

Also decide whether `share` should include connections a collector saw but recorded no algorithm for. Today
only connections recorded as findings count.
