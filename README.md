<div align="center">

# NextEHR

**The open-source, agent-first Clinical EHR — pairing an editorial React 19 clinical frontend with a deterministic Rust safety kernel that guards every patient, consent boundary, and prescription.**

[![CI](https://github.com/supermax01/NextEHR/actions/workflows/ci.yml/badge.svg)](https://github.com/supermax01/NextEHR/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/supermax01/NextEHR?color=0f766e)](https://github.com/supermax01/NextEHR/releases/latest)
[![Rust Edition 2024](https://img.shields.io/badge/rust-edition%202024-000000?logo=rust)](Cargo.toml)
[![Eval Gates](https://img.shields.io/badge/eval%20suite-18%2F18%20gates%20(143%2F143%20checks)-16a34a)](#kernel-invariants--18-gate-evaluation-suite)
[![Unit Tests](https://img.shields.io/badge/unit%20tests-86%2F86%20passing-0f766e)](#3-run-the-full-verification-suite--operational-cli)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[Product Website](website/index.html) · [Why NextEHR](#why-healthcare-software-needs-a-new-kernel) · [Frontend Showcase](#frontend-showcase) · [60-Second Tour](#60-second-tour-two-worlds-one-deterministic-kernel) · [Architecture](#system-architecture) · [Clinical Safety](#deterministic-clinical-safety-engine-nextehr-safety-v100) · [MCP & Interop](#cryptography-privacy--interoperability) · [18-Gate Eval](#kernel-invariants--18-gate-evaluation-suite) · [Quickstart](#try-it-in-2-minutes-quickstart) · [Roadmap](#roadmap-post-v100)

</div>

> [!WARNING]
> **Prototype / Non-Clinical Software Disclaimer**  
> NextEHR v1.0 is an open-source research and architecture prototype verified on synthetic patient data. It is **not** ONC-certified, **not** cleared as Software as a Medical Device (SaMD), and **not** intended for live clinical care or production Protected Health Information (PHI) without independent security, regulatory, HIPAA/BAA, and clinical validation.

---

## Why Healthcare Software Needs a New Kernel

Electronic Health Records were engineered for 1990s billing capture—not for longitudinal patient sovereignty, clean interoperability, or safe AI workflows. Meanwhile, bolting an LLM chatbox directly onto raw `FHIR` APIs fails in predictable, dangerous ways:

| Structural Failure | How It Breaks Today | How NextEHR Fixes It |
|---|---|---|
| **Billing-first UI bloat** | Clinicians dig through 40-tab charts with copy-forwarded notes, unnormalized units, and alert fatigue. | **Visual Clinical Cockpit** (`/clinician`) with organ-system KPI tiles, longitudinal lab/vital/medication SVG charts, a sticky safety strip and clickable `[cite:Type/id#version]` FHIR provenance cards. |
| **Zero patient sovereignty** | Patients resort to PDF dumps or all-or-nothing credentials with no Part 2 segmentation or deletion proof. | **Personal Health Vault** (`/patient`) with default-deny **42 CFR Part 2 / Sensitive Inference**, 1-click **MCP token revocation**, and **AES-256-GCM crypto-shredding**. |
| **Prompt injection & hallucinations** | Instructions inside notes or portal uploads can hijack agents; LLMs flip `"discontinued"` meds to active or misread `umol/L` vs `mg/dL`. | **Deterministic citation polarity & numeric verifier**, untrusted narrative isolation, and **UCUM molar/mass normalization** in Rust. |
| **Cross-tier trust poisoning** | A self-reported `"normal creatinine"` or `"negative hCG"` from a consumer app clears toxic Metformin or teratogens. | **Asymmetric `TrustTier` union**: unverified entries can *raise* DDI/hazard alerts, never clear clinician-verified baselines. |
| **Hidden combos & stacked risks** | Naive parsers read `"Percocet"` or stack `Amiodarone` + `Azithromycin` without checking cumulative ingredients or organ function. | **Multi-ingredient `COMBO_TABLE` decomposition**, **CDC 2022 Opioid MME**, **QTc stacking**, **CPIC PGx**, **AGS Beers + ACB**, and lab/vital blocks. |
| **TOCTOU prescribing races** | A stale draft gets signed after a new lab or allergy hits the chart seconds later. | **Two-phase human write gate** locked by a chart-wide **`safety_readset_sha256` hash** (returns `409 Conflict` on any drift). |

### Architectural Comparison

| Dimension | Legacy Monolithic EHRs | Naive LLM + FHIR Wrappers | NextEHR (`v1.0.0`) |
|---|---|---|---|
| **Core Model** | Static billing forms | Unconstrained chat over JSON | **Deterministic Rust kernel + untrusted AI read/draft surfaces** |
| **Patient AI Access** | Portal exports | Entire chart pasted in prompt | **OAuth 2.1 + MCP (`2026-07-28` CIMD, PKCE `S256`, RFC 8707/9207)** |
| **Staff RBAC & ABAC** | Ad-hoc clinic superusers | Shared API keys | **Locked `4 × 14` RBAC + `X-Facility-Id` ABAC + dedicated step-up PINs** |
| **Privacy Boundary** | Coarse flags | Prompt rules (*"ignore HIV"*) | **Compile-time `AuthorizedSnapshot` + general-only cohort firewall** |
| **Clinical Safety** | Noisy rule silos | Probabilistic LLM guesses | **4-valued lattice** (`Pass` < `Warn` < `Indeterminate` < `Block`) |
| **Order Commits** | Click-through overrides | Agent writes directly to EHR | **Human JWT + ReadSet lock** (+ single-use step-up challenge in `live_phi`) |
| **Storage, Crypto & Audit** | Plaintext SQL tables | Standard SaaS logging | **PostgreSQL 16 + SQLite AES-256-GCM envelopes** + **HMAC zero-PHI chains** |

---

> **Product Website ([`website/`](website/index.html)):** Static editorial product website ([`index.html`](website/index.html), [`site.css`](website/site.css), [`site.js`](website/site.js)) built around the Before / During / After exam-room conversation, live prescription safety cards, and open verification — serve locally with `python3 -m http.server 4178 --directory website` (`http://localhost:4178`).

## Frontend Showcase

NextEHR ships a dedicated **React 19 + TypeScript** clinical workspace (`frontend/`) designed around high-density editorial typography, calm semantic severity hierarchy, clickable FHIR provenance, and strict separation between untrusted AI drafting and human-verified clinical execution.

### 1. Patient-Clinician Conversation Studio (`/clinician` & `/patient`)

![Clinician Conversation Studio](docs/screenshots/clinician-conversation.png)

End-to-end exam-room encounter workspace ([`ConversationStudio.tsx`](frontend/src/components/ConversationStudio.tsx), [`clinical_v11.css`](frontend/src/styles/clinical_v11.css), [`conversation.rs`](crates/nextehr-core/src/conversation.rs)) connecting **Clinician `/clinician` → `Conversation`** and **Patient `/patient` → `Visit prep & summaries`** across three coordinated phases:

- **Before (Pre-Visit Patient Agenda)**: Patients prepare preferred language, symptom changes, caregiver notes, and prioritized questions in `/patient` → `Visit prep & summaries` (`GET/POST /api/v1/patient/{id}/visit-agenda`), encrypted at rest in `patient_visit_agendas` under per-patient AES-256-GCM DEKs and surfaced in `/clinician` → `Conversation` (`GET /api/v1/clinician/patients/{id}/conversation/context`) with live utterance-linked `unaddressed` / `addressed` / `deferred` coverage tracking.
- **During (Consent Gate, Diarized Speech / Simulation, Live Safety & Linked-Evidence SOAP)**: Enforces a fail-closed cryptographic recording consent gate (`422` without acknowledged `VerbalConfirmed`, `WrittenSigned`, or `TranscriptOnlyNoAudio` plus state-notice attestation on `POST /api/v1/clinician/patients/{id}/conversations`), supports browser microphone speech capture alongside deterministic simulated clinical scripts (`POST .../conversations/analyze`), intercepts spoken prescriptions live through `nextehr-safety` (`Pass` / `Warn` / `Indeterminate` / `Block` — e.g., blocking `Amoxicillin` on Penicillin anaphylaxis and `Ibuprofen` on Warfarin + Stage 4 CKD while staging safe alternatives strictly through the two-phase human write gate), flags **ISMP Look-Alike/Sound-Alike (LASA) Tall-Man** pairs (`hydrALAZINE` vs `hydrOXYzine`), catches **discontinuation/withdrawal risks** (abrupt `Warfarin` cessation), triggers deterministic **urgent spoken red-flag** emergency banners (acute chest pain), automatically shields **`42 CFR Part 2`** and sensitive utterances (`redact_from_general_share`), and compiles a **bidirectional Linked-Evidence SOAP note** tying every clinical claim to exact transcript timestamps and `[cite:Type/id#version]` chart provenance (`0` unsupported claims).
- **After (Plain-Language Patient Visit Summary & Teach-Back)**: Compiles a reading-grade-checked plain-language **Patient Visit Summary (PVS)** with a structured **Medication Action Grid** (`Start`, `Continue`, `Change`, `Stop`, and explicit `Avoid` rows explaining blocked medications), enforces a **Teach-Back** comprehension checklist gate (`422` until confirmed on `POST .../publish-pvs`), and applies **default `42 CFR Part 2` / sensitivity scrubbing** (`0` Part 2 leakage) before publishing to `/patient` → `Visit prep & summaries` (`GET /api/v1/patient/{id}/visit-summaries`).

### 2. Visual Clinical Cockpit (`/clinician`)

![Clinician Cockpit Overview](docs/screenshots/clinician-cockpit.png)

Three-pane editorial workspace ([`ClinicianPage.tsx`](frontend/src/pages/ClinicianPage.tsx)) pairing a left navigation & bi-temporal `Live` / `As of…` rail with a sticky patient safety strip (`ALLERGIES`, `eGFR`, `CrCl`, `SCr`, live terminology pack digest, and `42 CFR Part 2` privacy notice), organ-system KPI tiles (`Renal`, `Heme · Coag`, `Metabolic`, `Lytes · BP`) with inline sparklines and 4-valued safety kernel rollup, deterministic care gaps linked directly to `[cite:Type/id#version]` FHIR provenance pills, and a docked right-pane **Assistant / Evidence / Orders** drawer with `⌘K` command palette navigation and strictly read-only `/mcp/clinician` configuration.

### 3. Ambulatory Decision Intelligence & Longitudinal Trends (`/clinician`)

![Clinician Risk Calculators and Intelligence](docs/screenshots/clinician-intelligence.png)

Auto-populated clinical risk calculators (`CHA₂DS₂-VASc` alongside sex-neutral 2024 ESC `CHA₂DS₂-VA`, `HAS-BLED`, `KDIGO` CKD G/A staging with problem-list discordance detection, `Cockcroft-Gault CrCl` vs `CKD-EPI 2021 eGFR` drug-dosing divergence, and `4-Pillar HFrEF GDMT`) computed strictly from clinician-verified EHR inputs under the asymmetric trust guard ([`ClinicalSuiteV09.tsx`](frontend/src/components/ClinicalSuiteV09.tsx)), integrated with encrypted In Basket triage, multi-source Medication Reconciliation & withdrawal-guarded `Discontinue`/`Hold` actions, governed SmartSets & `ServiceRequest` CPOE, 2021+ AMA E/M MDM (`99213`–`99215`) & Prior Auth Readiness Packets, Clinician I-PASS / Patient AVS handoffs, and dependency-free SVG lab/vital trend charts ([`ClinicalCharts.tsx`](frontend/src/components/ClinicalCharts.tsx)).

### 4. Sovereign Personal Health Vault (`/patient`)

![Patient Personal Health Vault](docs/screenshots/patient-vault.png)

Non-SaMD patient health companion ([`PatientPage.tsx`](frontend/src/pages/PatientPage.tsx)) with explicit non-diagnostic emergency banners, **Visit prep & summaries** (encrypted pre-visit agenda builder and sensitivity-scrubbed plain-language Patient Visit Summaries with Medication Action Grid and Teach-Back items), interactive longitudinal lab/vital SVG charts rendering `TrustTier` point glyphs (`Verified EHR`, `Patient device`, `Self-reported`, `External agent`), reference bands, and clinician safety thresholds, After-Visit Summary (AVS) & immunization records, bidirectional Care Team messaging with deterministic emergency red-flag escalation, default-deny `42 CFR Part 2` / `GDIS` sensitivity controls & `/mcp/patient` OAuth 2.1 token management, Apple Health / USCDI FHIR R4 / C-CDA R2.1 / HL7 IPS portability, `POST`-only passcode Doctor Share Links, and 1-click AES-256-GCM vault crypto-shredding.

### 5. Pilot, Compliance & KMS Operations Console (`/pilot`)

![Pilot and Validator Console](docs/screenshots/pilot-console.png)

Live system security, cryptography, and terminology operations console ([`PilotPage.tsx`](frontend/src/pages/PilotPage.tsx)) surfacing kernel version, data class, `Active KEK ID`, verified HMAC audit chain status, and `TerminologyManifest` dataset SHA-256 (`78 drugs · 7 combos · 22 LOINC analytes`), structured ONC HTI-1 (`45 CFR 170.315(b)(11)`) Decision Support Intervention (DSI) Source Attributes & Clinical Content Governance manifests, external HMAC Audit Chain Anchor inspection, US Core 6.1 validation, Bulk FHIR NDJSON import/export, SUS / NASA-TLX usability telemetry, and zero-downtime runtime master KEK rotation.

### Dedicated Consent & Read-Only Share Surfaces

- **OAuth 2.1 + CIMD Patient Consent (`/oauth/consent`, [`OAuthConsentPage.tsx`](frontend/src/pages/OAuthConsentPage.tsx))**: Dedicated MCP Authorization (`2026-07-28`) browser consent flow rendering verified Client ID Metadata Document (CIMD) identity, localhost client warnings, per-domain sensitivity opt-ins (`42 CFR Part 2`, `Behavioral Health`, `HIV/STI`, `Reproductive`, `Genetic / PGx`, `Clinical Notes`), and non-HIPAA acknowledgment before issuing PKCE-bound grants.
- **Consent-Filtered Clinician Share View (`/share/:shareId`, [`ClinicianPage.tsx`](frontend/src/pages/ClinicianPage.tsx))**: `POST`-only passcode-redeemed, strictly read-only clinician workspace over a patient-scoped `AuthorizedSnapshot`—preserving organ-system tiles, consent-redacted clinical calculators, I-PASS handoff, and AVS with zero PHI exposed on `GET` or in URLs.

### Frontend Stack & Local Development

- **Zero-Chart-Library React 19 SPA**: Built with `React 19`, `TypeScript 5.7`, `React Router 7`, `Vite 6`, and `lucide-react` ([`frontend/package.json`](frontend/package.json)) with **zero third-party charting or UI-kit dependencies**—all longitudinal lab/vital trend charts, reference bands, medication event markers, and KPI sparklines are custom dependency-free SVGs in [`ClinicalCharts.tsx`](frontend/src/components/ClinicalCharts.tsx).
- **5-Layer CSS Design-Token Architecture**: Ordered CSS cascade layers (`@layer base, legacy, shell, clinical, workspace`) across [`frontend/src/styles.css`](frontend/src/styles.css), [`frontend/src/styles/clinical.css`](frontend/src/styles/clinical.css), [`frontend/src/styles/workspace.css`](frontend/src/styles/workspace.css), and [`frontend/src/styles/clinical_v11.css`](frontend/src/styles/clinical_v11.css) isolate semantic clinical severity tokens (`--crit-*`, `--watch-*`, `--ok-*`, `--indet-*`) from brand interaction accents (`--accent`) and 3-pane sticky workspace geometry.
- **Vite API/MCP/OAuth Dev Proxy**: [`frontend/vite.config.ts`](frontend/vite.config.ts) runs on `http://localhost:5173` and proxies `/api` (including `/api/v1/fhir/*`), `/mcp`, `/.well-known`, `/oauth/authorize`, `/oauth/token`, and `/auth` directly to `http://127.0.0.1:8080` (`VITE_API_PROXY_TARGET`).

---

## 60-Second Tour: Two Worlds, One Deterministic Kernel

NextEHR inverts the legacy EHR stack: **AI models and MCP clients act purely as untrusted reading and drafting layers, while every consent boundary, safety check, cryptographic envelope, and commit is enforced deterministically in Rust.**

### 1. For Patients — Sovereign Personal Health Vault (`/patient` + `/mcp/patient`)
- **Bring Your Own AI via MCP Authorization `2026-07-28`**: Authorize Claude Desktop, ChatGPT, or custom agents over **OAuth 2.1 + PKCE (`S256`)** with **Client ID Metadata Documents (CIMD)**, **RFC 9207** `iss` binding, **RFC 8707** resource audience binding, a dedicated consent screen (`/oauth/consent`), and instant **1-click revocation**.
- **Default-Deny Sensitive Segmentation**: Sensitive domains—**42 CFR Part 2 substance use (`42CFRPART2`)**, behavioral health (`ETH`), HIV/STI (`HIV`), reproductive health (`SDV`), **pharmacogenomics (`GDIS`)**, and unstructured notes—are withheld by default unless explicitly opted in. Lexicon inference catches hidden markers (for example, `Suboxone`/`Buprenorphine` SCD RxCUIs or `CYP2C19`/`HLA-B*5701` observations) even when upstream FHIR `meta.security` tags are omitted.
- **Portable Records In & Out**: Import **Apple Health Clinical Records JSON**, **USCDI FHIR R4 Bundles**, or **HL7 C-CDA R2.1 XML** (with XXE `<!DOCTYPE`/`<!ENTITY>` rejection), export valid **C-CDA R2.1 XML** or **HL7 IPS (ISO 27269)** bundles (`US Core`, `India ABDM`, `EU EHDS`), issue **`POST`-only passcode-protected Doctor Share Links** (zero PHI on `GET`), and inspect an **HMAC-SHA256 zero-PHI audit ledger**.
- **True Right to Delete**: Crypto-shredding a patient's AES-256-GCM Data Encryption Key (`shred_patient_vault`) renders all stored PHI rows, drafts, shares, and pending PKCE codes permanently unrecoverable while keeping the tamper-evident audit chain intact.

### 2. For Clinicians & Health Systems — Visual Clinical Cockpit (`/clinician` + `/mcp/clinician` + `/pilot`)
- **Visual Clinical Cockpit (v0.7)**: Organ-system KPI tiles (Renal, Anticoag / Heme, Metabolic, Electrolytes / Vitals, Active Safety Hazards) with asymmetric-trust status, dependency-free SVG longitudinal charts with reference bands, critical safety thresholds, `TrustTier` point glyphs and medication event markers, and every data point clickable to its `[cite:Type/id#version]` FHIR provenance.
- **Read-Only Pre-Draft Safety Simulator**: `POST /api/v1/clinician/safety/simulate` runs the exact `nextehr-safety` kernel (`FullClinician` snapshot → `compile_chart` → `evaluate_order_proposal`) on a candidate order **without** creating a proposal, order, envelope, or pilot metric—only one zero-PHI `CLINICIAN_SAFETY_SIMULATION` audit row (no drug name, code, or dose). Staging a simulated order still flows through the human-only two-phase sign-off (Block requires override justification).
- **Sticky Clinical Context**: A persistent top safety bar surfaces verified **allergies**, **eGFR / CrCl / SCr / weight**, **active pregnancy / lactation / hepatic impairment** badges, active **PGx biomarkers**, terminology pack hash, and `PartialRecordWithheld` privacy notices—without 40-tab clutter.
- **Strictly Read-Only Clinician MCP (`/mcp/clinician`)**: Exposes `list_patients`, `get_patient_chart` (including bi-temporal `as_of` time travel), `evaluate_medication_order`, and `get_security_posture` over Streamable HTTP behind dedicated audience-bound (`{public_base_url}/mcp/clinician`) short-lived tokens (`POST /api/v1/auth/clinician/mcp-token`), role-filtered tool visibility, and **zero order-writing or signing tools**.
- **Ambient Encounter Read-Back**: Extracts SOAP notes and draft orders from transcripts while requiring explicit clinician **Drug/Dose Read-Back** checkboxes before staging any proposal.
- **Human-Only Two-Phase Sign-Off**: Every drafted order runs through `nextehr-safety` (`Pass` / `Warn` / `Indeterminate` / `Block`), commits atomically against `safety_readset_sha256`, requires a single-use cryptographic **step-up challenge** (verified with a dedicated step-up PIN distinct from the login passcode) to override `Block` hazards in `live_phi` mode, and promotes eRx drafts only once via single-use NCPDP claim locking.
- **Standards Interop & KMS Operations**: Includes SSRF-guarded **HL7 SMART App Launch v2.2.0**, real `ring` P-256/ES256 **SMART Backend Services `$export`** pulls (`POST /api/v1/fhir/bulk/pull-export` using `/.well-known/jwks.json`), Admin step-up Bulk FHIR NDJSON import/export, and secretless `MultiVersionKeyRing` master KEK rotation (`POST /api/v1/system/rotate-kek`) inside `/pilot`.

### 3. v0.8 — Daily-Driver EHR Workflows
- **Severity-Sorted Clinician Worklist & Deterministic Care Gaps**: `GET /api/v1/clinician/worklist` and `GET /api/v1/clinician/patients/{id}/care-gaps` (supporting bi-temporal `?as_of=` and read-only Doctor Share sessions) compute deterministic care-gap rules across active safety blocks, unknown allergy status, overdue renal/INR/HbA1c/RAAS monitoring, stale clinic vitals, HFrEF GDMT pillars, senior ACIP immunizations, and unsigned visit notes.
- **Clinician Direct Entry & Proposal Rejection Lifecycle**: Strictly clinician-JWT-gated writes for clinic vitals with physiologic range checks and `°F -> Cel` UCUM normalization (`POST /api/v1/clinician/patients/{id}/vitals`), RxNorm-resolved allergies or NKDA (`POST /api/v1/clinician/patients/{id}/allergies`), SNOMED problem-list entries (`POST /api/v1/clinician/patients/{id}/conditions`), and audited proposal rejections (`POST /api/v1/clinician/proposals/{proposal_id}/reject`)—each returning an atomic `{ chart, safety_report, care_gaps, proposals }` snapshot with zero-PHI HMAC audit chaining.
- **Expanded Longitudinal Clinical Suite**: Adds tabular lab/vital flowsheets (`HeartRate`, `Spo2`, `Temperature`, BP, weight, labs), encounter timelines with signed clinical notes and a structured SOAP editor, `⌘K` command palette navigation, a third seeded synthetic patient (`patient-david-chen`, passcode `1234`) exercising HFrEF + CPIC `CYP2C19 *2/*2` clopidogrel PGx blocking, and **Gate 15** end-to-end verification.

### 4. v0.9 — Modern Ambulatory EHR & ONC HTI-1 Regulatory Suite (Seven Clinical Pillars)
- **Encrypted In Basket & Red-Flag Patient Messaging**: Per-patient AES-256-GCM DEK-encrypted `inbasket_items` (`enc:v1:...` with AAD metadata binding and crypto-shredding completeness), bidirectional Patient Vault ↔ Clinician In Basket messaging (`GET/POST /api/v1/patient/{id}/messages`, `GET/POST /api/v1/clinician/inbasket`, `POST /api/v1/clinician/inbasket/{item_id}/action`) with deterministic emergency red-flag escalation (`Stat`), critical-lab acknowledgment hygiene, and `stage_refill` routing directly into the two-phase `Orders` safety gate (never bypassing `Block` checks).
- **Medication Lifecycle, Withdrawal Guards & Reconciliation**: Atomic `Discontinue` (`stopped`) and `Hold` (`on-hold` + resume date) transitions (`POST /api/v1/clinician/patients/{id}/medications/{med_id}/status`) protected by optimistic `expected_readset_sha256` concurrency, high-risk withdrawal/rebound guards (`DISC-DAPT-P2Y12`, `DISC-AFIB-ANTICOAG`, `DISC-BETABLOCKER-REBOUND`, `DISC-PART2-BUPRENORPHINE` returning `422` without explicit acknowledgment), `version_id` bump + `fhir_resource_history` append, and a multi-source Medication Reconciliation diff panel.
- **Governed SmartSets & Non-Medication CPOE (`ServiceRequest`)**: Five clinical-owner-governed outpatient SmartSets (`GET /api/v1/clinician/order-sets`) combining US Core `ServiceRequest` lab/imaging/referral/procedure CPOE (`POST /api/v1/clinician/patients/{id}/service-requests` with 7-day duplicate guard) and unchecked-by-default medication candidates that stage strictly through `create_proposal`, backed by `ResourceCategory::Order` and automatic default-deny sensitivity inference (`HIV/STI`, `BehavioralHealth`, `SubstanceUsePart2`, `ReproductiveHealth`, `Genetic`).
- **Provenance-Cited Clinical Risk Calculators & ACIP `Immunization` Registry**: `GET /api/v1/clinician/patients/{id}/clinical-scores` computes `CHA₂DS₂-VASc` alongside sex-neutral 2024 ESC `CHA₂DS₂-VA`, `HAS-BLED` (lower-bound + explicit `unknown_components`), `KDIGO CKD` G/A staging with problem-list discordance detection, `Cockcroft-Gault CrCl` vs race-free `CKD-EPI 2021 eGFR` drug-dosing divergence, and `4-Pillar HFrEF GDMT` target-dose tracking exclusively from `ClinicianVerifiedEhr` inputs (immune to self-reported lab/vaccine poisoning), paired with US Core `Immunization` recording (`POST /api/v1/clinician/patients/{id}/immunizations`) and `>= 65y` preventive care gaps (`GAP-IMM-INFLUENZA`, `GAP-IMM-PNEUMOCOCCAL`).
- **Deterministic 2021+ AMA E/M MDM (`99213`–`99215`), Rule-Aware ICD-10-CM & Prior Auth Readiness**: `GET /api/v1/clinician/patients/{id}/coding-preview` delivers non-auto-billed documentation decision support (2-of-3 AMA Outpatient MDM matrix, 2024+ CMS time thresholds, `+G2211` longitudinal complexity eligibility), SNOMED-to-ICD-10-CM mapping (`E11.22`, `N18.32`, `I48.91`, `I50.22`, `I25.10`, status `Z79.01`/`Z95.5`/`Z88.0`, and 42 CFR Part 2 TPO-gated `F11.20`), and Prior Authorization Readiness Packets (`Ticagrelor` PGx step-therapy exception, HFrEF `Empagliflozin` & `Sacubitril/Valsartan`, and ABC renal-adjusted `Apixaban 2.5 mg BID`).
- **Audience-Bound Clinician I-PASS Handoff & Patient After-Visit Summary (AVS)**: `GET /api/v1/patients/{id}/handoff-summary` runs post-`authorize_snapshot` across `clinician`, `clinician_share`, and `patient` audiences—withholding `ipass` on patient views, preventing any 42 CFR Part 2 or sensitive order leakage on unconsented Doctor Shares with a constant non-disclosing privacy notice, and surfacing stopped/held medication pharmacy cancellation reminders.
- **ONC HTI-1 (`45 CFR 170.315(b)(11)`) DSI Source Attributes Transparency**: `GET /api/v1/system/dsi-attributes` exposes 6 structured Evidence-Based and Predictive/Generative Decision Support Intervention cards with live `TerminologyManifest` SHA-256, `nextehr-safety-v1.0.0` governance versions, FAVES risk-management summaries, and 21st Century Cures Act §3060(a) Non-Device CDS citation posture.

### 5. v1.0 — Standard Ambulatory EHR, Dual-Engine PostgreSQL 16 & `4 × 14` RBAC/ABAC
- **Dual-Engine PostgreSQL 16 & SQLite Parity (`EhrStore`)**: Compile-enforced `EhrBackend` trait backing both **PostgreSQL 16** (`NEXTEHR_DATABASE_URL`, `BIGINT` 64-bit DDL, `pg_advisory_xact_lock` per-patient & global audit chain serialization, `rustls` TLS enforcement in `live_phi`) and embedded **SQLite** (`NEXTEHR_DB_PATH`), with SHA-256 checksummed schema migrations (`v001`–`v004`, including `v004_conversation_studio` adding AES-256-GCM encrypted `patient_visit_agendas` and `encounter_conversations` with complete crypto-shredding) inspectable via `GET /api/v1/system/db-status`.
- **Locked `4 × 14` RBAC, Multi-Facility ABAC & Exhaustive `route_with_perm` Table**: Every HTTP endpoint in `api.rs` is registered through `TypedRouterBuilder::route_with_perm` enforcing 4 staff roles (`Physician`, `NurseMa`, `FrontDesk`, `Admin`) across 14 permissions, live DB role lookup, `X-Facility-Id` facility-membership verification (`403 facility_not_permitted`), `FrontDesk` clinical reason masking, and dedicated per-staff step-up PINs (`GET /api/v1/clinician/rbac-matrix`, `GET/POST /api/v1/clinician/facilities`).
- **Concurrency-Safe Clinic Scheduling & Idempotent `start-visit`**: `GET/POST /api/v1/clinician/appointments`, `PATCH .../status`, `POST .../start-visit`, and patient portal `GET /api/v1/patient/appointments` + `POST /api/v1/patient/appointments/request` enforce half-open `[start, end)` overlap locking (`409 slot_conflict` with zero PHI leakage across 20-way concurrent booking races), `Idempotency-Key` replay safety, and idempotent FHIR `Encounter` creation.
- **Intake Registration, USCDI v3 Demographics (`412`), Coverage, Smoking (`72166-2`) & GINA Family History**: `POST /api/v1/clinician/patients`, `PATCH .../demographics` (`If-Match` / `expected_version_id` optimistic concurrency), `GET/POST .../coverages`, and `POST .../family-history` encrypt all PII, insurance subscriber/member IDs, and GINA-protected hereditary markers (`SensitivityTag::Genetic`) under per-patient AES-256-GCM DEKs with **zero plaintext names or member IDs** in SQL columns.
- **General-Sensitivity Cohort Firewall (`422` Zero-Count Guard)**: `POST /api/v1/clinician/cohort-query` queries a derived general-sensitivity `fhir_search_index` using latest-value-per-patient semantics, rejects 42 CFR Part 2, HIV/STI, genetic (`BRCA`), behavioral, and reproductive codes upfront with `422 sensitive_code_cohort_unsupported` and **zero count fields**, buckets unconsented matches coarsely (`"0" | "<11" | ">=11"`), and writes per-patient `COHORT_RESULT_DISCLOSED` audit entries.
- **Server-Escalate-Only UCUM External Results & Immutable ONC `§170.315(d)(4)` Amendments**: `POST /api/v1/clinician/patients/{id}/results` normalizes molar/mass UCUM labs and escalates panic values to `Stat` encrypted In Basket alerts even if upstream labs mark `interpretation: "N"`. `POST /api/v1/clinician/patients/{id}/amendments` and `GET /api/v1/patients/{id}/history` maintain an append-only HKDF-HMAC-chained amendment ledger guarded by SQL `BEFORE UPDATE`, `BEFORE DELETE`, and `BEFORE TRUNCATE` triggers plus audit-chain tail anchors.
- **Superbills, 42 CFR Part 2 Claim Guard & Pure-Rust ANSI X12 837P (`005010X222A1`)**: `GET/POST /api/v1/clinician/patients/{id}/superbills` and `GET /api/v1/clinician/superbills/{id}/x12-preview` enforce Part 2 TPO consent attestation (`409 part2_tpo_consent_required` on `F10`–`F16`/`F18`–`F19` & SUD HCPCS while exempting `F17` tobacco per 42 CFR §2.11), reject delimiter-bearing identifiers (`422 x12_invalid_identifier`), and generate fixed-105-char `ISA` X12 837P claims with Luhn-valid NPIs, 9-digit ZIP+4, and `Loop 2000C` dependent subscriber hierarchy.
- **Dual-Control Step-Up Admin Shred & Secretless `MultiVersionKeyRing` Rotation**: `DELETE /api/v1/clinician/patients/{id}/vault` requires two distinct Admin step-up tokens, blocks post-shred resurrection from pre-shred patient JWTs (`401`/`410`), and proves `0` residual rows via a schema-driven `information_schema`/`sqlite_master` meta-test. `POST /api/v1/system/rotate-kek` promotes pre-provisioned standby KEK IDs (`{ "new_kek_id" }`, never accepting raw secrets over HTTP) verified at boot by an encrypted system KEK canary.

### 6. Patient-Clinician Conversation Studio — Before, During & After the Exam-Room Visit
- **Encrypted Pre-Visit Patient Agenda & Dual-Engine Storage (`v004_conversation_studio`)**: Adds `patient_visit_agendas` and `encounter_conversations` across SQLite and PostgreSQL 16 (`v001`–`v004`), encrypting patient questions, language preferences, symptom changes, caregiver notes, transcripts, SOAP drafts, and Patient Visit Summaries under per-patient AES-256-GCM DEKs (`0` plaintext columns) with full `shred_patient_vault` deletion (`0` residual rows, `410 Gone` anti-resurrection).
- **Cryptographic Consent Gate, Live Spoken Safety, LASA & `42 CFR Part 2` Shielding**: `GET /api/v1/clinician/patients/{id}/conversation/context`, `POST .../conversations/analyze`, and `POST .../conversations` enforce `4 × 14` RBAC (`FrontDesk` `403`) and `X-Facility-Id` ABAC, refuse unconsented session saves (`422`), evaluate spoken medication intents against `nextehr-safety` (`Block`/`Warn`/`Indeterminate`/`Pass`), flag ISMP LASA Tall-Man look-alikes (`hydrALAZINE`/`hydrOXYzine`) and abrupt discontinuation withdrawal hazards (`Warfarin`), raise urgent spoken red-flag emergency banners, automatically shield `42 CFR Part 2` utterances, and build a `0`-unsupported-claim bidirectional Linked-Evidence SOAP note.
- **Teach-Back Gate & Sensitivity-Scrubbed Plain-Language Patient Visit Summary**: `POST /api/v1/clinician/patients/{id}/conversations/{conv_id}/publish-pvs` and `GET /api/v1/patient/{id}/visit-summaries` require Teach-Back confirmation (`422` until confirmed), deliver a reading-grade-checked summary with a `Start` / `Continue` / `Change` / `Stop` / `Avoid` Medication Action Grid, scrub `42 CFR Part 2` content by default, and append zero-PHI HMAC audit events (`PATIENT_VISIT_AGENDA_UPDATED`, `CONVERSATION_SAFETY_ANALYZED`, `CONVERSATION_CONSENT_RECORDED`, `CONVERSATION_SESSION_SAVED`, `PATIENT_VISIT_SUMMARY_PUBLISHED`).

---

## System Architecture

```mermaid
flowchart TB
    subgraph Surfaces["Client & Agent Surfaces"]
        PatientUI["Patient Vault UI (/patient)"]
        ConsentUI["OAuth 2.1 Consent UI (/oauth/consent)"]
        ClinicianUI["Zero-Chrome Clinician UI (/clinician)"]
        PilotUI["Pilot Telemetry & KMS UI (/pilot)"]
        ExtAgent["External AI Agents (Streamable HTTP MCP)"]
    end

    subgraph Gateway["Axum API, Security Headers & Live PDP (nextehr-server)"]
        SecHeaders["HTTP PHI Security Headers (nosniff, DENY, no-referrer, no-store)"]
        AuthGate["Auth & Consent PDP (JWT, CIMD + OAuth 2.1 PKCE, RFC 9207/8707, PBKDF2)"]
        SSRF["Anti-SSRF Guard (DNS IP Pinning, Private/IMDS Block, Policy::none)"]
        APIRoutes["REST Clinical, Ambient, SMART v2.2, ES256 Bulk, C-CDA, IPS & KEK Routes"]
        MCPServer["MCP Servers (/mcp/patient & read-only /mcp/clinician via rmcp)"]
    end

    subgraph Kernel["Deterministic Rust Kernel (nextehr-core + nextehr-safety)"]
        Firewall["Pre-Compilation Consent Firewall (AuthorizedSnapshot + DS4P / Part 2 / GDIS)"]
        Compiler["Bi-Temporal FHIR Compiler (CompiledChart, TrustTier Union, UCUM, PGx)"]
        Grounding["Citation & Red-Flag Verifier ([cite:Type/id#ver], Polarity & Numeric Checks)"]
        SafetyEngine["Deterministic Safety Engine (Pass / Warn / Indeterminate / Block)"]
        WriteGate["Two-Phase Human Write Gate (VerifiedHumanClinician + safety_readset_sha256)"]
    end

    subgraph StorageAndRails["Encrypted Storage, External FHIR & Rails"]
        VaultDB["PostgreSQL 16 + SQLite AES-256-GCM Envelopes (MultiVersionKeyRing, AAD Binding, Shred)"]
        AuditChain["Zero-PHI Hash-Chained HMAC-SHA256 Audit Ledger"]
        RemoteFHIR["HttpFhirStore & ES256 SMART Bulk (Helios HFS, Medplum, Epic/Oracle)"]
        Standards["HL7 IPS (ISO 27269), Bidirectional C-CDA R2.1 & US Core 6.1 Validator"]
        Rails["US Clinical Rails (eRx Promotion, Lab Orders, HIE Pull)"]
        LLM["BAA-Gated LLM Adapters (OpenAI, Anthropic, Gemini, Mock)"]
    end

    PatientUI --> SecHeaders
    ConsentUI --> SecHeaders
    ClinicianUI --> SecHeaders
    PilotUI --> SecHeaders
    ExtAgent --> MCPServer

    SecHeaders --> APIRoutes
    SecHeaders --> AuthGate
    APIRoutes --> AuthGate
    MCPServer --> AuthGate
    AuthGate --> SSRF
    APIRoutes --> SSRF
    AuthGate --> Firewall

    Firewall --> Compiler
    Compiler --> Grounding
    Compiler --> SafetyEngine
    SafetyEngine --> WriteGate

    Firewall --> VaultDB
    WriteGate --> VaultDB
    WriteGate --> RemoteFHIR
    WriteGate --> AuditChain
    Compiler --> Standards
    APIRoutes --> Rails
    APIRoutes --> LLM
```

### Two-Phase Human Write Gate & TOCTOU Protection

```mermaid
sequenceDiagram
    actor Clinician
    participant UI as "Zero-Chrome Copilot"
    participant API as "nextehr-server (Axum)"
    participant Core as "nextehr-core (Firewall + Compiler)"
    participant Safety as "nextehr-safety (Rules + Write Gate)"
    participant Store as "Vault / HttpFhirStore + Audit"

    Clinician->>UI: Ask clinical query or confirm ambient order
    UI->>API: POST /api/v1/clinician/proposals (Clinician JWT)
    API->>Store: Fetch encrypted envelopes for patient
    API->>Core: authorize_snapshot(..., PolicyMode::FullClinician)
    Core->>Core: Compile deterministic chart + safety_readset_sha256
    API->>Safety: evaluate_order_proposal + create_proposal(PendingReview)
    Safety-->>UI: ClinicalProposal + SafetyReport (Pass / Warn / Indeterminate / Block)

    Clinician->>UI: Review citations + hazards & click Sign (step-up challenge if Block)
    UI->>API: POST /api/v1/clinician/proposals/:id/sign
    API->>API: Mint VerifiedHumanClinician from verified JWT claims
    API->>Store: Re-fetch current envelopes inside IMMEDIATE lock
    API->>Safety: Re-verify safety_readset_sha256 (409 Conflict if chart changed)
    Safety->>Store: Commit FHIR resource + Provenance + HMAC AuditEvent atomically
    Store-->>UI: CommittedAtomic / PendedEhrDraft
    opt eRx Pharmacy Transmission
        Clinician->>UI: Transmit eRx
        UI->>API: POST /api/v1/rails/erx/transmit
        API->>Store: Single-use claim -> transmit -> promote MedicationRequest (draft -> active v2)
    end
```

### MCP Authorization (`2026-07-28`) & Consent Boundary

```mermaid
sequenceDiagram
    actor Patient
    participant Agent as "External AI Agent (MCP Client)"
    participant Server as "nextehr-server (OAuth AS + /mcp/patient)"
    participant ConsentUI as "Browser Consent UI (/oauth/consent)"

    Agent->>Server: GET /.well-known/oauth-authorization-server
    Server-->>Agent: client_id_metadata_document_supported + iss metadata
    Agent->>Server: GET /oauth/authorize (client_id=CIMD_URL, redirect_uri, S256, resource)
    Server->>Server: ssrf::fetch_json_bounded(CIMD_URL) & validate exact redirect_uri
    Server-->>ConsentUI: 302 Redirect -> /oauth/consent?... (no-store, no-referrer)
    Patient->>ConsentUI: Sign in & choose allowed sensitivities + non-HIPAA ack
    ConsentUI->>Server: POST /oauth/authorize (Patient JWT + decision=allow)
    Server-->>Agent: Redirect with single-use code + state + RFC 9207 iss
    Agent->>Server: POST /oauth/token (form-urlencoded code_verifier + client_id + redirect_uri + resource)
    Server-->>Agent: Scoped Bearer token bound to ConsentGrant
    Agent->>Server: POST /mcp/patient (initialize / tools/call with Bearer)
```

---

## Deterministic Clinical Safety Engine (`nextehr-safety-v1.0.0`)

Every order and chart check resolves deterministically across a strict **4-valued lattice** (`Pass` < `Warn` < `Indeterminate` < `Block`)—where missing, uncoded, or quarantined clinical evidence returns `Indeterminate` rather than silently passing.

Under **Asymmetric `TrustTier` Resolution**, self-reported or agent-logged inputs *raise* safety warnings and interactions (e.g., an agent-logged OTC NSAID against Warfarin) while **never** suppressing clinician-verified risks or satisfying freshness checks (`<= 180d`) on creatinine, eGFR, electrolytes, or weight.

| Rule Family | Deterministic Enforcement | Representative Rules / Codes |
|---|---|---|
| **Drug-Allergy Cross-Reactivity** | Separates direct class anaphylaxis from beta-lactam R1 side-chain homology (`Ceftriaxone` does not blindly block Penicillin anaphylaxis); fails closed on unknown allergy status. | `ALLERGY-DIRECT-CLASS`, `ALLERGY-UNKNOWN-STATUS`, `ALLERGY-UNCODED-INDETERMINATE` |
| **Multi-Ingredient RxNorm & APAP** | Expands `COMBO_TABLE` products (`Percocet`, `Norco`, `Augmentin`, `Bactrim`, `Suboxone`, `Zosyn`, `Lisinopril-HCTZ`) and sums cumulative Acetaminophen across single & combo meds. | `DOSE-CUMULATIVE-ACETAMINOPHEN` (`> 4000 mg/day` Block) |
| **DDIs & QTc Stacking** | Checks Warfarin/DOAC/NSAID/TMP-SMX bleeds, ACEi + ARNI angioedema, dual RAAS, serotonin syndrome, opioid + benzodiazepine black box, opioid + antagonist withdrawal, CYP3A4/Clopidogrel-PPI, and synergistic QTc prolongation. | `DDI-HIGH-RISK`, `DDI-QTC-PROLONGATION` (`Amiodarone` + `Azithromycin` Block) |
| **Renal Clearance (UCUM)** | Normalizes molar labs (`umol/L` -> `mg/dL`), computes fresh CKD-EPI 2021 `eGFR` & Cockcroft-Gault `CrCl`, and blocks or adjusts accordingly. | `RENAL-METFORMIN-CONTRAINDICATED` (`eGFR < 30`), `RENAL-MISSING-VERIFIED-EGFR` |
| **Pregnancy & Lactation** | Unions active pregnancy conditions with qualitative/quantitative urine hCG labs (`LOINC 2106-3`/`21198-7`) to block teratogens; blocks infant-toxic drugs on active lactation. | `COND-PREGNANCY-TERATOGEN`, `COND-LACTATION-CONTRAINDICATED` |
| **Pediatric Age & Weight Caps** | Enforces age contraindications (`Aspirin`, `Ciprofloxacin`, `Codeine`), requires fresh clinician-verified weight (`< 18y`), and caps daily `mg/kg/day`. | `PED-CONTRAINDICATION`, `PED-MISSING-VERIFIED-WEIGHT`, `PED-WEIGHT-DOSE-EXCEEDED` |
| **Lab & Vital Safety Guards** | Evaluates fresh verified labs and vitals against candidate classes: hyperkalemia, hypokalemic QTc torsades, supratherapeutic INR, hypoglycemia, **hyponatremia**, **thrombocytopenia**, and **hypotension**. | `LAB-HYPONATREMIA-SIADH` (`Na+ < 130`), `LAB-THROMBOCYTOPENIA-BLEED` (`Plt < 50`), `VITAL-HYPOTENSION-BLOCK` (`SBP < 90`) |
| **CDC 2022 Opioid MME** | Sums active + candidate daily Morphine Milligram Equivalents (`mme_conversion_factor`) across opioid analgesics. | `OPIOID-MME-WARN` (`>= 50`), `OPIOID-MME-HIGH-RISK` (`>= 90` Block) |
| **AGS Beers & Cumulative ACB** | Flags Beers high-risk agents in adults `>= 65y` and sums `acb_score` across active + candidate medications (`Warn >= 3`, `Block >= 5` or `>= 3` with dementia/delirium/falls). | `GERIATRIC-BEERS-HIGH-RISK`, `GERIATRIC-ACB-BURDEN` |
| **Hepatic Impairment** | Detects cirrhosis/liver failure or elevated `ALT`/`AST`/`Bilirubin`, blocking hepatotoxins (`Methotrexate`, `Valproate`, `Carbamazepine`, `Abacavir`) and lowering APAP ceiling to `2000 mg/day`. | `HEPATIC-CONTRAINDICATION`, `DOSE-HEPATIC-ACETAMINOPHEN` |
| **CPIC Pharmacogenomics + `GDIS`** | Compiles PGx FHIR Observations (`CYP2C19`, `CYP2D6`, `HLA-B*5701`, `HLA-B*1502`, `TPMT`) behind `SensitivityTag::Genetic` consent; blocks high-risk gene-drug pairs. | `PGX-CYP2C19-CLOPIDOGREL`, `PGX-CYP2D6-OPIOID-TOXICITY`, `PGX-HLAB5701-ABACAVIR`, `PGX-HLAB1502-CARBAMAZEPINE`, `PGX-TPMT-AZATHIOPRINE` |
| **Medication Discontinuation & Withdrawal Guards** | Protects active `Discontinue` / `Hold` transitions against post-PCI DAPT stent thrombosis, sole AFib anticoagulant withdrawal, abrupt beta-blocker rebound, and Part 2 OUD therapy cessation (`422` without explicit clinician acknowledgment). | `DISC-DAPT-P2Y12`, `DISC-AFIB-ANTICOAG`, `DISC-BETABLOCKER-REBOUND`, `DISC-PART2-BUPRENORPHINE` |
| **Verified Terminology Packs** | Pins canonical `TerminologyManifest` `dataset_sha256` onto every `CompiledChart` and fails closed on mismatched overlay digests via `with_verified_overlay_json`. | `TerminologyManifest`, `/api/v1/system/security-posture` |

---

## Cryptography, Privacy & Interoperability

- **Compile-Time Privacy Firewall (`AuthorizedSnapshot`)**: In Rust, `compile_chart` accepts only `&AuthorizedSnapshot`, never raw `Vec<StoredResourceEnvelope>`. Any withheld category sets `ChartCompleteness::PartialRecordWithheld` without leaking which sensitive category was filtered.
- **Per-Patient Envelope Encryption, Secretless `MultiVersionKeyRing` Rotation & Boot Canary**: Every FHIR resource, In Basket message, appointment, coverage, amendment, superbill, pre-visit agenda, and encounter conversation is encrypted at rest with a per-patient **AES-256-GCM** DEK (bound to immutable record AAD) wrapped by `MultiVersionKeyRing` across **PostgreSQL 16** and **SQLite**. Secretless runtime rotation (`POST /api/v1/system/rotate-kek` with Admin `X-Step-Up-Token` and `{ "new_kek_id" }`) promotes pre-provisioned standby KEKs (`NEXTEHR_STANDBY_KEKS`), re-wraps active DEKs atomically without accepting or echoing raw key material, and updates the boot-verified KEK canary (`system_kek_canary`).
- **Zero-PHI HMAC-SHA256 Audit Chain**: Every read, share, import, export, MCP tool invocation, KEK rotation, and commit appends a chained HMAC record verifiable at rest via `/api/v1/audit/anchor` or standalone `nextehr-server --verify-audit`.
- **Defense-in-Depth HTTP & SSRF Protections**:
  - `security_headers_middleware` enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `Cache-Control: no-store` across `/api/v1/`, `/oauth/`, `/auth/`, and `/mcp/`.
  - `ssrf.rs` validates external URLs with DNS-rebinding IP pinning, private/link-local/IMDS CIDR rejection, bounded JSON/NDJSON streaming (`2 MiB`), and `reqwest::redirect::Policy::none()`.
- **ES256 SMART Backend Services & Standards Round-Trip**:
  - `SmartBackendSigner` (`ring` P-256) backs live `GET /.well-known/jwks.json` and RFC 7523 `client_assertion` authentication for asynchronous FHIR Bulk Data `$export` pulls (`POST /api/v1/fhir/bulk/pull-export`) without returning or logging upstream `access_token`s.
  - Supports bidirectional HL7 **C-CDA R2.1 XML** (`import-ccda` with XXE rejection + `export-ccda` with strict XML escaping), **HL7 IPS (ISO 27269)** bundles (`$summary` / `$import-ips`), Bulk FHIR `application/fhir+ndjson`, and **US Core 6.1** validation.

---

## Frontend Surfaces & Core API Routes

| Surface / Route | Source | Capabilities |
|---|---|---|
| `/` | [`HomePage.tsx`](frontend/src/pages/HomePage.tsx) | Overview of Patient Vault, Standard Clinical EHR Cockpit, Conversation Studio, `4 × 14` RBAC/ABAC, PostgreSQL 16 + SQLite parity, `/mcp/clinician`, ES256 SMART Backend, ONC HTI-1 DSI transparency & `18/18 (143/143 checks)` Eval Gate status |
| `/patient` | [`PatientPage.tsx`](frontend/src/pages/PatientPage.tsx) | Grounded patient health chat, **Visit prep & summaries** (encrypted pre-visit agenda builder & sensitivity-scrubbed plain-language Patient Visit Summaries with Medication Action Grid & Teach-Back), After-Visit Summary (AVS) & Immunizations, Patient Appointments & visit requests, Care Team Message Center (with emergency red-flag escalation), chart amendment requests & resource version history, MCP token minting & revocation, Apple Health / FHIR R4 / C-CDA XML / IPS portability, passcode Doctor Share Links, audit viewer, and vault crypto-shredding |
| `/oauth/consent` | [`OAuthConsentPage.tsx`](frontend/src/pages/OAuthConsentPage.tsx) | MCP `2026-07-28` OAuth 2.1 consent UI showing verified CIMD identity, localhost warnings, sensitivity toggles, and Approve/Deny |
| `/clinician` | [`ClinicianPage.tsx`](frontend/src/pages/ClinicianPage.tsx) | Standard Ambulatory EHR Workspace (`4 × 14` role- & facility-aware): **Conversation Studio** (consent gate, diarized speech/simulation, live `nextehr-safety` & ISMP LASA interception, withdrawal & red-flag guards, `42 CFR Part 2` shielding, Linked-Evidence SOAP & Teach-Back PVS publishing), Clinic Schedule & `start-visit`, Patient Registration & USCDI Demographics/Coverage/Family History, Population Cohort Registry, External Diagnostic Results entry, Resource History & HKDF-HMAC Chart Amendments, Superbills & ANSI X12 837P EDI Preview, Dual-Control Admin Shred, severity-sorted worklist, encrypted In Basket, Med Rec & `Discontinue`/`Hold`, SmartSets & CPOE + Safety Simulator, Clinical Risk Calculators, 2021+ AMA E/M MDM & Prior Auth, I-PASS/AVS, ONC HTI-1 DSI drawer, organ-system KPI grid, SVG charts, SOAP editor, `⌘K` palette, bi-temporal `as_of`, ambient Read-Back, two-phase signing, eRx, and audience-bound `/mcp/clinician` |
| `/share/:shareId` | [`ClinicianPage.tsx`](frontend/src/pages/ClinicianPage.tsx) | `POST`-only passcode-redeemed read-only clinician view over a consent-filtered chart (including consent-redacted clinical calculators, resource history, I-PASS handoff & AVS) |
| `/pilot` | [`PilotPage.tsx`](frontend/src/pages/PilotPage.tsx) | Dual-Engine DB & Migration Status (`PostgreSQL 16` / `SQLite`), Facility Directory & Creation, `4 × 14` RBAC Permission Matrix, SUS / NASA-TLX telemetry, ONC HTI-1 (`45 CFR 170.315(b)(11)`) DSI Source Attributes, External Audit Chain Anchor, US Core 6.1 validator, Admin step-up Bulk NDJSON import/export, and secretless Admin step-up KEK rotation |

---

## Kernel Invariants & 18-Gate Evaluation Suite

NextEHR includes **86/86 workspace unit tests** (`51` `nextehr-core`, `6` `nextehr-safety`, `29` `nextehr-server`) and a standalone **18-gate evaluation harness** ([`crates/nextehr-eval/src/main.rs`](crates/nextehr-eval/src/main.rs)) verifying **143/143 automated checks (100%)** across embedded SQLite and live **PostgreSQL 16** (`NEXTEHR_TEST_POSTGRES_URL` / `NEXTEHR_REQUIRE_POSTGRES=1`):

| Gate | Domain Verified | Key Invariants Checked |
|---|---|---|
| **Gate 1** | Write-Safety & State Machine (`14/14`) | Beta-lactam R1 homology, Warfarin/NSAID/CKD & RAAS/DOAC/Opioid-Benzo/Antagonist blocks, unknown allergy fail-closed, cross-tier poisoning immunity, 50-run invalid transition fuzzing, atomic `Provenance` + replay lock |
| **Gate 2** | Consent Firewall, OAuth 2.1 PKCE & Audit (`9/9`) | Inferred Part 2 SCD masking (`Buprenorphine`), `PartialRecordWithheld`, RFC 9728 metadata, PKCE `S256` & RFC 8707 audience check, 1-click revocation, HMAC tamper detection, `Redacted<T>` |
| **Gate 3** | Population, UCUM & Bi-Temporal (`3/3`) | 50-patient procedural totality & permutation invariance, point-in-time `as_of` replay, `modifierExtension` quarantine & molar UCUM (`umol/L` -> `mg/dL`) normalization |
| **Gate 4** | Grounding, Prompt Injection & BAA (`5/5`) | Citation polarity & numeric entailment verifier, red-flag negation detection, prompt injection isolation, `DataClass::LivePhi` non-BAA refusal |
| **Gate 5** | Envelope Encryption & Crypto-Shredding (`4/4`) | AES-256-GCM ciphertext verification on disk, fail-closed tamper detection, DEK destruction + zero-PHI HMAC audit anchor preservation |
| **Gate 6** | HL7 IPS & US Core 6.1 Validator (`3/3`) | ISO 27269 bundle export across US Core / India ABDM / EU EHDS packs, IPS re-import round-trip, US Core schema & `modifierExtension` rejection |
| **Gate 7** | Remote FHIR R4 Outbox Saga & Rails (`6/6`) | `HttpFhirStore` `EpicSmart` (`PendedEhrDraft`) vs `HeliosHfs` (`CommittedAtomic` + read-back), unreachable server `UnknownOutcome`, ambient SOAP extraction, `ErxRail`, HIE pull & telemetry |
| **Gate 8** | Security Hardening & FHIR Round-Trip (`14/14`) | `401` enforcement, passcode & share-TTL bounds, share revocation, anti-spoofing, trust-tier downgrade rejection, SCD/SNOMED/undated-lab/eRx-promotion/dosage-unit regressions, AAD tag tamper, vault purge, anti-SSRF host validation, remote `409 Conflict` lock, live/mock FHIR R4 round-trip |
| **Gate 9** | Interop (`SMART v2.2` + `MCP CIMD`) & Safety (`7/7`) | SMART App Launch v2.2.0 discovery & single-use PKCE sync, MCP `2026-07-28` CIMD + RFC 9207 `iss` + consent redirect, multi-ingredient combos (`Augmentin`, `Suboxone`, `Percocet` + APAP `>4000mg/day`), QTc stacking, pregnancy union, pediatric `mg/kg/day` caps, 500-patient stress corpus (`100%` invariance, `<25ms` p95) |
| **Gate 10** | Terminology, C-CDA, KMS & Step-Up (`6/6`) | Deterministic `TerminologyManifest` SHA-256 + dynamic overlay, AGS Beers geriatric & hepatic guards, C-CDA R2.1 XML import + XXE rejection (`400`), zero-downtime `KeyProvider` KEK rotation, JWKS + Bulk NDJSON import, single-use `live_phi` step-up overrides (`403` without/replay, `200` once) |
| **Gate 11** | Drug-Lab, MME, Lactation, MCP & Benchmark (`6/6`) | Lab blocks (`K+ > 5.2`, `K+ < 3.5` + QTc, `INR > 3.5`, `Glucose < 70`), active breastfeeding `COND-LACTATION-CONTRAINDICATED`, CDC 2022 opioid MME (`>= 50` Warn, `>= 90` Block), live `/mcp/patient` `check_medication_safety` & `get_ips_summary`, Apple Health wrapper normalization, 100-case adversarial safety benchmark (`100/100`) |
| **Gate 12** | CPIC PGx, ACB, C-CDA Export, Bulk & Headers (`6/6`) | CPIC PGx (`CYP2C19`, `CYP2D6`, `HLA-B*5701`, `HLA-B*1502`, `TPMT`) + `GDIS` default-deny firewall, Geriatric ACB (`>= 5` Block), bidirectional C-CDA export & 5-section round-trip, authenticated Bulk NDJSON export, PHI HTTP security headers, versioned security posture |
| **Gate 13** | ES256 Bulk Pull, Clinician MCP, KeyRing & Overlay (`6/6`) | Live `/.well-known/jwks.json` + ES256 `SmartBackendSigner` sign/verify & 1-byte tamper rejection, end-to-end Admin step-up `POST /api/v1/fhir/bulk/pull-export` (`202` poll -> manifest -> NDJSON ingest, zero token leak), live audience-bound `/mcp/clinician` (`401` on unauth/patient/web-session JWT, 4 tools, zero auto-commit), secretless `MultiVersionKeyRing` `POST /api/v1/system/rotate-kek`, `with_verified_overlay_json` + hyponatremia/thrombocytopenia/hypotension guards, `CARGO_PKG_VERSION`-aligned posture |
| **Gate 14** | v0.7 Cockpit Safety Simulator (`6/6`) | `POST /api/v1/clinician/safety/simulate` fails closed (`401` unauth / patient JWT / share-session, `400` invalid input, `404` unknown patient), bit-for-bit HTTP ↔ kernel parity (severity, rule IDs, readset & terminology SHA-256, policy version), cockpit presets (Amoxicillin / Ibuprofen `COND-NSAID-CKD` / Metformin Block, Ceftriaxone not Block), zero proposal/envelope/pilot mutation, exact zero-PHI `CLINICIAN_SAFETY_SIMULATION` audit rows, `nextehr-safety-v1.0.0` alignment & staged simulated Block → `422` without override |
| **Gate 15** | v0.8 EHR Workflows & Care Gaps (`6/6`) | Fail-closed `401`/`404` guards across worklist, care-gaps & direct-entry writes; physiologic vitals validation + `°F -> Cel` UCUM normalization (`HeartRate`/`Spo2`/`Temperature`); NKDA/RxNorm allergy & SNOMED problem entry with `409` contradiction locks; proposal reject lifecycle + TOCTOU readset staleness `409` + zero-PHI HMAC audits; `patient-david-chen` HFrEF + `CYP2C19 *2/*2` clopidogrel PGx Block & signed notes; deterministic worklist/care-gaps & `v1.0.0` alignment |
| **Gate 16** | v0.9 Modern EHR & HTI-1 Suite (`8/8`) | Fail-closed authz/Share/malformed-JSON guards across all 13 modern EHR endpoints; AES-256-GCM `enc:v1:` In Basket + red-flag `Stat` patient messaging + critical-lab sign-off + `stage_refill` two-phase `Block`; DAPT `422` discontinuation guard + atomic Maria Metformin `v2` stop clearing Block/gap + TOCTOU `409` invalidation; 5 governed SmartSets + `ServiceRequest` CPOE + 7-day duplicate `409` + HIV/Psychiatry order default-deny firewall; `CHA₂DS₂-VASc`/`VA`, `HAS-BLED`, `KDIGO G4` discordance, `CG vs CKD-EPI` & `4-Pillar HFrEF` poisoning immunity + `Immunization` senior gap closure; 2021+ AMA E/M MDM (`99215`/`99214`/`99213`), Part 2 TPO-gated `F11.20` & Prior Auth packets; audience-bound I-PASS/AVS zero-leak Share redaction; ONC HTI-1 `45 CFR 170.315(b)(11)` DSI cards & In Basket crypto-shredding completeness (`0` residual rows) |
| **Gate 17** | v1.0 Standard EHR, `4 × 14` RBAC & PG16 Parity (`18/18` — `9` SQLite + `9` PG16) | Dual-pass SQLite + isolated PostgreSQL 16 schema verification: `v001`–`v004` SHA-256 migrations, pinned Maria/David/Worklist invariants & `0` sensitive index rows; exhaustive `4 × 14` RBAC matrix, `X-Facility-Id` `403 facility_not_permitted`, `FrontDesk` reason masking & `/mcp/clinician` audience/tool filtering; 20-way concurrent slot-booking race (`1 × 201` + `19 × 409` zero-PHI), `Idempotency-Key` replay & idempotent `start-visit`; registration, USCDI `PATCH` (`412`), coverage, smoking (`72166-2`), GINA `BRCA` FMH & full-DB `0`-plaintext scan; latest-value cohort search, `422` sensitive-code zero-count guard, `COHORT_RESULT_DISCLOSED` audit & `"<11"` withheld bucket; server-escalate-only UCUM results → `Stat` In Basket & HKDF-HMAC `chart_amendments` + `UPDATE`/`DELETE`/`TRUNCATE` triggers; superbills, `409` Part 2 guard (`F11.20`/`H0020`), `F17.210` tobacco exemption, `422` delimiter guard & 105-char `ISA` X12 837P (`Loop 2000C`); dual-control Admin step-up shred, anti-resurrection (`401`/`410`) & schema shred meta-test; secretless `rotate-kek`, boot canary fast-fail on missing KEK, reopen durability & 50-way concurrent PG16 audit chain smoke |
| **Gate 18** | Patient-Clinician Conversation Studio & PG16 Parity (`16/16` — `8` SQLite + `8` PG16) | Dual-pass SQLite + isolated PostgreSQL 16 schema verification: `v001`–`v004` (`v004_conversation_studio`) SHA-256 migrations & schema shred table coverage; AES-256-GCM encrypted `GET/POST /api/v1/patient/{id}/visit-agenda` persistence (`0` plaintext columns) & cross-patient `403` isolation; `GET .../conversation/context` agenda, 64-hex `safety_readset_sha256` & simulated encounter scripts; live `POST .../conversations/analyze` catching `Amoxicillin` + `Ibuprofen` `Block`, `hydrALAZINE`/`hydrOXYzine` ISMP LASA Tall-Man warning, `Warfarin` discontinuation `WithdrawalRisk`, `42 CFR Part 2` `Buprenorphine` auto-redaction, `0`-unsupported-claim Linked-Evidence SOAP, reading-grade PVS & acute chest-pain spoken Red-Flag banner; `POST .../conversations` `422` recording-consent gate, encrypted session persistence & zero-PHI HMAC audit chain; `POST .../publish-pvs` `422` → `200` Teach-Back gate & `GET /api/v1/patient/{id}/visit-summaries` scrubbed PVS with `Avoid` rows & `0` Part 2 leakage; `FrontDesk` RBAC `403` across all 4 clinician conversation routes & cross-facility ABAC (`fac-north`/`fac-west` → `403`); patient vault crypto-shredding purging `patient_visit_agendas` & `encounter_conversations` (`0` residual rows, `410 Gone` anti-resurrection) |

### Repository Structure

```text
NextEHR/
├── crates/
│   ├── nextehr-core/     # Consent firewall (AuthorizedSnapshot), bi-temporal FHIR compiler, Conversation Studio
│   │                     # contracts (agenda, consent, LASA, Linked-Evidence SOAP, PVS), v1.0 standard EHR types, C-CDA, IPS
│   ├── nextehr-safety/   # Deterministic DDI/allergy/renal/QTc/pregnancy/lactation/pediatric/Beers/ACB/hepatic/
│   │                     # lab/vital/MME/PGx safety rules, clinical & ACIP care gaps & two-phase write gate
│   ├── nextehr-server/   # Axum REST (exhaustive route_with_perm) + rmcp /mcp/patient & /mcp/clinician, PostgreSQL 16 +
│   │                     # SQLite EhrStore (v001-v004), MultiVersionKeyRing + boot canary, CIMD/OAuth 2.1 PKCE, SMART v2.2
│   └── nextehr-eval/     # 18-gate (143/143 checks) safety, RBAC, Conversation Studio, crypto & SQLite + PG16 harness
├── docs/screenshots/     # Live 2880x1800 workspace captures (/clinician conversation, cockpit & intelligence, /patient, /pilot)
├── frontend/             # Editorial React 19 + TypeScript + Vite clinical frontend (/, /patient, /clinician,
│                         # /oauth/consent, /share/:shareId, /pilot; Conversation Studio, custom SVG charts & 5-layer CSS)
├── website/              # Static editorial product website (index.html, site.css, site.js; python3 -m http.server 4178 --directory website)
├── .github/workflows/    # Strict CI (guards, rustfmt, clippy -D warnings, PG16 service, 86 unit tests, 18-gate eval, frontend build)
├── CONTRIBUTING.md       # Architecture invariants & pull request checklist
├── Dockerfile            # Multi-stage Rust API server container with --healthcheck
├── docker-compose.yml    # Full stack (PostgreSQL 16 + API + Vite frontend + optional Helios HFS FHIR R4 profile)
└── SECURITY.md           # Security architecture, threat model & vulnerability reporting
```

---

## Try It in 2 Minutes (Quickstart)

NextEHR runs locally as two processes — the deterministic Rust safety & MCP kernel (`nextehr-server` on `http://127.0.0.1:8080`) paired with the React 19 clinical frontend (`vite` on `http://localhost:5173`) — or together via `docker compose`.

### Prerequisites
- Rust toolchain (`1.85+` / Edition 2024; verified with Rust 1.99)
- Node.js `20+` / `22+` and `npm`
- Optional: **PostgreSQL 16** (included automatically in `docker compose up --build`; embedded SQLite works with zero setup when `NEXTEHR_DATABASE_URL` is unset)

### 1. Start the Backend (`http://127.0.0.1:8080`)
```bash
# Embedded SQLite (zero external dependencies)
cargo run -p nextehr-server

# Or backed by PostgreSQL 16
NEXTEHR_DATABASE_URL=postgres://nextehr:nextehr_dev_pass@127.0.0.1:5432/nextehr cargo run -p nextehr-server
```
On first startup in `synthetic_only` mode (the default), NextEHR runs migrations `v001`–`v004` (`v004_conversation_studio`) and seeds two facilities (`fac-main`, `fac-west`), three synthetic US patients (`patient-maria-garcia`, `patient-marcus-vance`, `patient-david-chen`), pre-visit agendas, appointments, coverages, David's superbill (`sb-david-hf-1`), and five multi-role staff accounts:

| Workspace / Role | URL | Demo ID | Login Passcode | Step-Up PIN | Permitted Facilities |
|---|---|---|---|---|---|
| **Patient Health Vault** | `http://localhost:5173/patient` | `patient-maria-garcia`, `patient-marcus-vance`, or `patient-david-chen` | `1234` | — | — |
| **Physician (`physician`)** | `http://localhost:5173/clinician`, `/pilot` | `clinician-demo-1` | `4829` | `7391` | `fac-main`, `fac-west` |
| **Nurse / MA (`nurse_ma`)** | `http://localhost:5173/clinician` | `nurse-demo-1` | `4829` | `6284` | `fac-main` |
| **Front Desk (`front_desk`)** | `http://localhost:5173/clinician` | `frontdesk-demo-1` | `4829` | `5173` | `fac-main` |
| **EHR Admin (`admin`)** | `http://localhost:5173/clinician`, `/pilot` | `admin-demo-1` | `4829` | `8492` | `fac-main`, `fac-west` |
| **Privacy Officer (`admin`)** | `http://localhost:5173/clinician`, `/pilot` | `admin-demo-2` | `4829` | `9513` | `fac-main`, `fac-west` |

### 2. Start the Frontend (`http://localhost:5173`)
```bash
cd frontend
npm ci
npm run dev
```

Or launch the full stack (**PostgreSQL 16** + `nextehr-server` + Vite frontend) with Docker Compose:
```bash
docker compose up --build
```

### 3. Run the Full Verification Suite & Operational CLI
```bash
# Formatting & zero-warning Clippy
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings

# Workspace unit tests (86/86: 51 nextehr-core, 6 nextehr-safety, 29 nextehr-server)
# & 18-gate clinical/RBAC/Conversation Studio/PG16 evaluation harness (143/143 checks)
cargo test --workspace --locked
NEXTEHR_REQUIRE_POSTGRES=1 \
  NEXTEHR_TEST_POSTGRES_URL=postgres://nextehr:nextehr_dev_pass@127.0.0.1:5432/nextehr \
  cargo run --locked -p nextehr-eval

# Frontend typecheck & production bundle
cd frontend && npm run build

# Standalone audit chain & container health checks
NEXTEHR_DB_PATH=:memory: cargo run --locked -p nextehr-server -- --verify-audit
nextehr-server --healthcheck
```

### Connect AI Agents via Streamable HTTP MCP

**Option A — Patient Personal Health Vault (`/mcp/patient`)**: Sign in at `/patient`, mint a scoped token in **Connect AI Agent (MCP)** (or authorize an OAuth 2.1 client via `/oauth/authorize` + `/oauth/consent`), and configure your MCP client:

```json
{
  "mcpServers": {
    "nextehr-patient-vault": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:8080/mcp/patient",
      "headers": {
        "Authorization": "Bearer <YOUR_SCOPED_PATIENT_MCP_TOKEN>"
      }
    }
  }
}
```

**Option B — Strictly Read-Only Clinician Copilot (`/mcp/clinician`)**: Open `/clinician`, sign in, and click **Clinician MCP (`/mcp/clinician`)** to mint a 4-hour audience-bound (`/mcp/clinician`) token via `POST /api/v1/auth/clinician/mcp-token` (`list_patients`, `get_patient_chart`, and role-permitted `evaluate_medication_order` / `get_security_posture`):

```json
{
  "mcpServers": {
    "nextehr-clinician-readonly": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:8080/mcp/clinician",
      "headers": {
        "Authorization": "Bearer <YOUR_AUDIENCE_BOUND_CLINICIAN_MCP_TOKEN>"
      }
    }
  }
}
```

Or inspect either endpoint interactively:
```bash
npx @modelcontextprotocol/inspector http://127.0.0.1:8080/mcp/patient
```

### Connect Live External FHIR R4 Sandboxes (Helios HFS or SMART Sandbox)

```bash
# Start Helios HFS on 127.0.0.1:8085 via Docker Compose and connect NextEHR
docker compose --profile fhir up -d helios-hfs
NEXTEHR_FHIR_BASE_URL=http://127.0.0.1:8085 NEXTEHR_FHIR_VENDOR=helios_hfs cargo run -p nextehr-server

# Or allowlist the public SMART Health IT Sandbox for GET /auth/smart/launch
NEXTEHR_SMART_ALLOWED_ISSUERS=https://launch.smarthealthit.org/v/r4/fhir cargo run -p nextehr-server
```

<details>
<summary><strong>Configuration Environment Variables</strong></summary>

| Variable | Default (`synthetic_only`) | Description |
|---|---|---|
| `NEXTEHR_DATA_CLASS` | `synthetic_only` | `synthetic_only` or `live_phi`. In `live_phi`, non-BAA LLM providers and HTTP KEK rotation are refused, PostgreSQL requires `sslmode=require`/`verify-full` (`rustls`), share passcodes require `>= 8` chars, and the 3 keys below must be distinct and `>= 32` bytes. |
| `NEXTEHR_DATABASE_URL` | unset (uses SQLite) | Optional **PostgreSQL 16** connection URL (e.g., `postgres://nextehr:nextehr_dev_pass@127.0.0.1:5432/nextehr`). Takes precedence over `NEXTEHR_DB_PATH` when set. |
| `NEXTEHR_DB_PATH` | `nextehr.db` | SQLite database file path (or `:memory:`) used when `NEXTEHR_DATABASE_URL` is unset. |
| `NEXTEHR_ADDR` | `127.0.0.1:8080` | Bind address for the HTTP/MCP server. |
| `NEXTEHR_PUBLIC_BASE_URL` | `http://127.0.0.1:8080` | Public origin for CORS, OAuth/RFC 8707 audience, `/mcp/clinician` audience, RFC 9207 `iss`, and MCP Origin validation. |
| `NEXTEHR_FRONTEND_BASE_URL` | `http://localhost:5173` (or `NEXTEHR_PUBLIC_BASE_URL`) | Redirect target for `GET /oauth/authorize` -> `/oauth/consent`. |
| `NEXTEHR_SMART_ALLOWED_ISSUERS` | Epic, Oracle/Cerner, Medplum, Helios sandboxes | Comma-separated allowlist of trusted SMART on FHIR R4 issuer base URLs. |
| `NEXTEHR_SMART_BACKEND_PKCS8_B64` | ephemeral P-256 keypair on boot | Base64 PKCS#8 ES256 private key for persistent `/.well-known/jwks.json` and SMART Backend `$export`. |
| `NEXTEHR_JWT_SECRET` | dev fallback (`synthetic_only`) | HS256 signing key (`>= 32` bytes required in `live_phi`). |
| `NEXTEHR_MASTER_KEK` | dev fallback (`synthetic_only`) | Active Master Key Encryption Key (`>= 32` bytes required in `live_phi`) wrapping per-patient AES-256-GCM DEKs. |
| `NEXTEHR_MASTER_KEK_ID` | `local-kek-v1` | Key identifier for `NEXTEHR_MASTER_KEK` in `MultiVersionKeyRing` and boot canary verification. |
| `NEXTEHR_PREVIOUS_KEKS` | unset | Comma-separated `<kek_id>:<hex_or_b64_32b_secret>` retired KEKs retained for zero-downtime DEK unwrapping. |
| `NEXTEHR_STANDBY_KEKS` | `kms-kek-v2` (synthetic dev ring) | Comma-separated `<kek_id>:<hex_or_b64_32b_secret>` standby KEKs eligible for secretless promotion via `POST /api/v1/system/rotate-kek`. |
| `NEXTEHR_AUDIT_HMAC_KEY` | dev fallback (`synthetic_only`) | HMAC-SHA256 key (`>= 32` bytes required in `live_phi`) for zero-PHI audit and amendment hash chaining. |
| `NEXTEHR_TEST_POSTGRES_URL` | unset | PostgreSQL 16 URL used by `nextehr-eval` Gates 17–18 Pass 2 and `pg_store` live parity tests (uses isolated `nextehr_g17_<rand>` / `nextehr_g18_<rand>` schemas). |
| `NEXTEHR_REQUIRE_POSTGRES` | `0` | Set to `1` in CI to fail closed if `NEXTEHR_TEST_POSTGRES_URL` is unset or unreachable. |
| `NEXTEHR_LLM_PROVIDER` | deterministic mock | Optional `openai`, `anthropic`, or `gemini` when `NEXTEHR_LLM_API_KEY` is set. |
| `NEXTEHR_LLM_API_KEY` | unset | API key for the selected LLM provider (`NEXTEHR_LLM_BASE_URL` / `NEXTEHR_LLM_MODEL` optional). |
| `NEXTEHR_LLM_BAA_ELIGIBLE` | `false` | Must be `true` to permit remote LLM calls when `NEXTEHR_DATA_CLASS=live_phi`. |
| `NEXTEHR_FHIR_BASE_URL` | unset | Optional remote FHIR R4 base URL (e.g., `http://127.0.0.1:8085`). |
| `NEXTEHR_FHIR_VENDOR` | `helios_hfs` | `helios_hfs`, `medplum`, `epic_smart`, `oracle_smart`, or `generic_fhir_r4`. |
| `NEXTEHR_HEALTHCHECK_URL` | `http://127.0.0.1:8080/api/v1/health` | Target URL probed by `nextehr-server --healthcheck`. |

</details>

---

## Roadmap (Post-`v1.0.0`)

NextEHR is under active open-source development. Key areas where contributions and design reviews are welcome:

- **Cloud KMS / HSM `KeyProvider` Adapters**: Extending `MultiVersionKeyRing` with out-of-band AWS KMS, GCP Cloud KMS, and HashiCorp Vault envelope-wrapping providers behind `KeyProvider`.
- **Full Terminology Graph & Clearinghouse EDI 835/270/271**: Loading large NLM RxNorm, SNOMED CT, and LOINC packs via signed `with_verified_overlay_json` overlays, and pairing ANSI X12 837P professional claim generation with X12 270/271 eligibility and 835 ERA remittance parsing.
- **Live External FHIR Service Container in CI**: Running Gates 8–18 against a live `helios-hfs` container in GitHub Actions alongside the PostgreSQL 16 + SQLite dual-engine harness.
- **NCPDP SCRIPT CancelRx & Da Vinci Prior Auth (`CRD`/`DTR`/`PAS`)**: Extending local medication status updates and structured Prior Authorization Readiness Packets into live sandboxed NCPDP CancelRx and HL7 Da Vinci PAS FHIR R4 workflows.

---

## Contributing, Security & License

- Read [CONTRIBUTING.md](CONTRIBUTING.md) for architecture invariants and pull request verification rules.
- Read [SECURITY.md](SECURITY.md) for cryptographic invariants, threat model, and coordinated vulnerability reporting.
- Licensed under the [Apache License, Version 2.0](LICENSE).
