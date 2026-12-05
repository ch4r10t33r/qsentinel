# Profile calibration

Status: **draft 2026.12-draft1**, researched 2026-12-05. These values are not signed off. Calibration is a
judgment for the practice (issue #20); this page records the evidence each value rests on so that the
person signing off can check it.

Each value in `profiles/financial_services.yaml` and `profiles/telecom.yaml` has a `sources` entry, labelled:

- **Fact**: the number is taken from the cited document.
- **Judgment**: the number is a practice decision informed by the cited documents.

`tests/test_calibration.py` fails if a value has no source, or if a value changes while its source text stays
the same.

Confidence in each citation:

- **primary**: read in the publisher's own document.
- **snippet**: a primary source, but seen only as a search snippet or excerpt.
- **secondary**: reported by someone else.

Re-check anything below primary before sign-off.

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
  and criticality terms. This is a consequence of choosing 2033, and the weights should be reviewed with it
  in mind.

## Evidence

### Quantum computer horizon (both profiles)

| Source | Date | Figure | Confidence |
|---|---|---|---|
| GRI / evolutionQ, Quantum Threat Timeline Report 2025 | 9 Mar 2026 | 28–49% chance of a CRQC within 10 years (2024 edition: 14–34%); 51–70% within 15 years | primary |
| UK NCSC, Timelines for migration to PQC | 20 Mar 2025 | 2028 discovery and plan; 2031 priority migrations; 2035 complete | primary |
| NIST IR 8547 (final) | 27 Oct 2026 | RSA and ECC at all strengths: deprecated after 2030, disallowed after 2035 | primary |
| US Executive Order 14412 | 22 Jun 2026 | High-value systems: PQC key establishment by 2030, signatures by 2031 | primary |
| EU Coordinated Implementation Roadmap (NIS Cooperation Group) | Jun 2025 | High-risk use cases, including finance, by end 2030; as many systems as feasible by 2035 | snippet |
| NSA CNSA 2.0 | 2022, updated | Exclusive use: signing and networking 2030; web, cloud and OS 2033 | secondary |
| Gidney; Iceberg Quantum; Google Quantum AI | 2025–2026 | RSA-2048 under 1M, then under 100k physical qubits; ECC-256 under 500k | secondary |

**Judgment.** 2035 is now close to even odds in the expert survey. Every binding deadline for these sectors
falls in 2030–2035. 2033 matches CNSA 2.0's exclusive-use date while staying inside the UK, EU and NIST 2035
end dates. Use 2030 as a stress case for long-lived data.

### financial_services

| Source | Date | Figure | Used for | Confidence |
|---|---|---|---|---|
| FCA Handbook, MiFID record keeping restated (PS25/13) | Oct 2025 | 5 years, up to 7 where the FCA requires | internal | secondary (FCA pages need JavaScript) |
| Europol, PQC prioritisation in financial services | 2026 | Customer data retained 7 years in some jurisdictions | internal | primary |
| Money Laundering Regulations 2017, reg 40 | as amended to 2023; unchanged by SI 2026/621 | 5 years after the relationship ends; transaction records capped at 10 | confidential | primary |
| Limitation Act 1980 s14B | — | 15-year longstop for latent damage | confidential (upper bound) | primary |
| FCA COBS 9.5 | — | Pension transfer records kept indefinitely | restricted | secondary |
| G7 Cyber Expert Group, PQC roadmap for the financial sector | 13 Jan 2026 | Critical systems migrated 2030–32; 2035 overall | migration | primary |
| BoE / PRA / FCA, Effective practices: quantum computing | 19 Nov 2026 | "Multi-year programme" across the firm and third parties; not a formal expectation | vendor_managed | primary |
| FS-ISAC, Timeline for PQC migration | Sep 2025 | Vendor dependence and multi-year investment cycles | vendor_managed | secondary |
| DORA RTS (EU) 2024/1774, Art 6(4) and Art 7 | 2024 | Update cryptography "on the basis of developments in cryptanalysis"; key and certificate register | regulatory context | primary |

Open points:

- Insurers and pension providers may justify `restricted` = 40, based on lifetime annuities and the repealed
  40-year employers' liability rule. That belongs in a client profile, not this one.
- No UK bank survey of migration duration was found.

### telecom

| Source | Date | Figure | Used for | Confidence |
|---|---|---|---|---|
| Investigatory Powers Act 2016 s.87, amended 2024 | Oct 2024 | Retention notices: at most 12 months | internal | snippet |
| GSMA PQ.03 v2.0, PQC guidelines for telecom use cases | 4 Oct 2024 | Signed firmware updates: protection for up to 15–20 years | restricted | primary |
| Telecommunications Security Code of Practice v1.1 | 14 Jul 2026 | Paras 3.12–3.13: a compromised SIM key decrypts traffic; no PQC deadline | restricted | primary (annex not read) |
| GSMA Post-Quantum Telco Network Taskforce roadmap | Nov 2026 | Priority systems by 2030; complete by 2035 | horizon, vendor_managed | secondary |
| 3GPP TR 33.703 (Rel-20) | 2026 | PQC for subscriber identity (SUCI) not before Rel-20 | vendor_managed | snippet |
| NCSC, Timelines for migration to PQC | 20 Mar 2025 | Phases 2–3 years each; commodity platform users get PQC through suppliers | migration | primary |

Open point: SIM key lifetimes of over 10 years and network equipment lives of 10–15 years are commonly
cited, but no primary source was found. `restricted` = 20 therefore rests on GSMA PQ.03 plus judgment. Keeping
15 is also defensible.

### Rubric thresholds and weights

No published model was found that gives a percentage threshold for a readiness level. That includes:

- NCSC;
- the Dutch PQC Migration Handbook (2nd edition, Dec 2024);
- the MITRE PQC Coalition roadmap (May 2025);
- NIST SP 1800-38 (still draft);
- ETSI TR 103 619;
- the PKI Consortium maturity model (draft, Oct 2025);
- the ASD, Canadian and EU roadmaps.

The only percentage scheme found is a commercial vendor's. The thresholds `[0.25, 0.5, 0.75, 1.0]` and the
scoring weights therefore stay a practice judgment. They should be:

- recorded with who signed them off;
- fitted against completed engagements once there are enough.

Do not present them as externally sourced.

## Before sign-off

1. Decide the horizon: 2033 (proposed), or keep 2035 and treat 2033 as a stress case.
2. Review the weights, given that urgency is now at its cap for most data findings.
3. Re-check every citation marked secondary or snippet against its primary source, in particular CNSA 2.0, the
   FCA Handbook rules, the GSMA taskforce roadmap and the IPA amendment.
4. Record the signer and date here, and change the profiles' status line from DRAFT.
