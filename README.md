# NextEHR

**An open-source, agent-first, headless Electronic Health Record for the modern era — powered by a deterministic Rust FHIR & clinical-safety kernel, OAuth 2.1 Streamable HTTP MCP server, and zero-chrome clinician copilot.**

[Problem Statement](#the-problem-statement-why-healthcare-software-is-broken) · [What We Are Building](#what-we-are-building) · [Architecture](#system-architecture) · [Safety Kernel Deep Dive](#deep-dive-how-nextehr-solves-each-hard-problem) · [13-Gate Evaluation](#kernel-invariants--13-gate-evaluation-suite) · [Quickstart](#quickstart-local-development) · [Contributing](#contributing-security--license)

> [!WARNING]
> **Prototype / Non-Clinical Software Disclaimer**  
> NextEHR v0.6 is an open-source research and architecture prototype tested on synthetic data. It is **not** ONC-certified, **not** cleared as Software as a Medical Device (SaMD), and **not** intended for live clinical care or production Protected Health Information (PHI) without independent security, regulatory, HIPAA/BAA, and clinical validation.

---

## The Problem Statement: Why Healthcare Software Is Broken

Electronic Health Records were designed for the 1990s billing era, not for clinical reasoning, patient agency, or AI-native workflows. Meanwhile, early attempts to fix healthcare with AI ("put an LLM chatbox on top of FHIR") introduce dangerous failure modes that make clinicians and regulators rightly skeptical.

NextEHR targets **three compounding structural failures**:

### 1. Legacy EHRs Optimize for Billing Capture Instead of Clinical Cognition
Clinicians spend hours clicking through 40-tab charts filled with copy-forwarded notes, duplicate problem lists, unnormalized lab units, and alert-fatigue popups. Interoperability (`FHIR R4`, `IPS`, `SMART on FHIR`) is treated as an external compliance bolt-on rather than the native substrate of the chart.

### 2. Patients Have No Real Sovereignty Over Their Longitudinal Health Data
A person's medical history is scattered across hospital portals, specialists, labs, pharmacies, and consumer devices (such as Apple Health). When a patient wants to share records with a new clinician or connect a personal AI assistant, existing tools force an all-or-nothing PDF dump or brittle credential sharing — with **no granular consent boundary**, **no default-deny protection for 42 CFR Part 2 substance use, behavioral health, HIV/STI, reproductive, or genetic records**, **no one-click revocation**, and **no cryptographic proof of deletion**.

### 3. Naive "LLM-on-FHIR" Agents Are Unsafe for Real Medicine
Directly wiring a frontier language model to clinical APIs or autonomous order tools fails in predictable, high-consequence ways:
- **Prompt Injection & Data Poisoning**: Adversarial instructions hidden inside free-text `MedicationRequest.dosageInstruction`, `DocumentReference`, or patient-uploaded records can hijack agent behavior.
- **Hallucinated Values & Polarity Flips**: An LLM summarizes `"Metformin discontinued"` as active, misreads `"Creatinine 169.7 umol/L"` vs `mg/dL`, or invents citations not present in the chart.
- **Cross-Tier Trust Confusion**: An unverified patient-app entry claiming `"normal creatinine"` or `"negative pregnancy test"` can trick a naive copilot into clearing a toxic Metformin or teratogenic Methotrexate order.
- **Hidden Multi-Ingredient & Stacked Hazards**: A copilot sees `"Percocet"` without decomposing it into `Oxycodone` + `Acetaminophen` (`325 mg`), missing cumulative Acetaminophen hepatotoxicity (`> 4000 mg/day`) when combined with OTC Tylenol — or missing QTc stacking across drugs like `Amiodarone` + `Azithromycin`.
- **TOCTOU Race Conditions on Prescribing**: A chart looks clear when a draft is generated, a new creatinine lab or allergy arrives 20 seconds later, and the stale draft gets signed anyway.

### Architectural Comparison

| Dimension | Legacy Monolithic EHRs | Naive LLM + FHIR Wrappers | NextEHR (Deterministic Kernel + Agent UI) |
|---|---|---|---|
| **Primary Interface** | Static multi-tab billing forms | Unconstrained chat over raw JSON | **Agent-first UI + Zero-Chrome Sidecar** anchored to FHIR provenance |
| **Patient AI Access** | Portal logins or manual PDF exports | Full chart dumped into LLM prompt | **OAuth 2.1 + MCP (`2026-07-28` CIMD, PKCE `S256`, RFC 8707/9207)** scoped tokens |
| **Consent Segmentation** | Coarse or prompt-based | Prompt instruction (`"please hide X"`) | **Compile-time Rust boundary (`AuthorizedSnapshot`)** before compilation |
| **Drug / Dose / Lab Safety** | Rule silos with high alert fatigue | Probabilistic LLM guesswork | **Deterministic 4-valued Rust lattice** (`Pass` / `Warn` / `Indeterminate` / `Block`) |
| **Untrusted / Self-Reported Data** | Discarded or mixed blindly | Trusted equally in context window | **Asymmetric `TrustTier` union**: can raise hazards, never clear clinician-verified risks |
| **Write Authorization** | Click-through overrides | Agent tool calls directly to EHR | **Two-phase human write gate** + `safety_readset_sha256` TOCTOU lock (`409` on drift) |
| **Storage & Audit** | Plaintext relational tables | Standard SaaS DB logs | **Per-patient AES-256-GCM envelopes** + crypto-shredding + **HMAC zero-PHI ledger** |

---

## What We Are Building

NextEHR flips the legacy EHR architecture inside out: **AI agents and ambient copilots act strictly as untrusted reading and drafting interfaces, while a deterministic headless Rust kernel enforces every clinical safety, consent, and cryptographic trust invariant.**

1. **Patient-Owned Personal Health Vault (`/patient` + `/mcp/patient`)**
   - **Bring Your Own Agent via MCP Authorization `2026-07-28`**: Patients authorize personal AI assistants over **OAuth 2.1 + PKCE (`S256`)** with **Client ID Metadata Documents (CIMD)**, **RFC 9207** `iss` binding, **RFC 8707** resource audience binding (`Streamable HTTP MCP` exposing `get_health_summary`, `get_lab_trends`, `get_medications`, `get_visit_notes`, `log_patient_observation`, read-only `check_medication_safety`, and consent-filtered `get_ips_summary`), and a browser consent page (`/oauth/consent`) with one-click grant revocation.
   - **Pre-Compilation Consent Firewall (`AuthorizedSnapshot`)**: Consent segmentation runs in Rust *before* chart compilation. Sensitive categories (`42CFRPART2`, behavioral health, HIV/STI, reproductive, genetic) and unstructured notes default to **deny**, with lexicon-inferred checks across single- and multi-ingredient medications (including SCD/SBD RxCUIs), LOINC labs, encounters, allergies, and clinical text.
   - **Apple Health, USCDI FHIR R4 & Bidirectional C-CDA R2.1 XML + HL7 IPS + SMART Backend Bulk `$export`**: Patients can import Apple Health / USCDI FHIR R4 JSON bundles or HL7 C-CDA R2.1 XML portal downloads (`POST /api/v1/patients/{id}/import-ccda` with XXE `<!DOCTYPE`/`<!ENTITY>` rejection), export valid C-CDA R2.1 XML (`GET /api/v1/patients/{id}/export-ccda`), export consent-filtered **HL7 IPS (ISO 27269)** documents across **US Core**, **India ABDM**, and **EU EHDS** packs, or issue **Passcode-Protected Doctor Share Links** (`POST`-only redemption, zero PHI on `GET`, immediate revocation), while clinicians can bulk-import, bulk-export `application/fhir+ndjson` (`GET /api/v1/fhir/bulk/export-ndjson`), or trigger live ES256 **SMART Backend Services** `$export` pulls (`POST /api/v1/fhir/bulk/pull-export` using RFC 7523 `private_key_jwt` assertions backed by `/.well-known/jwks.json`).
   - **Right to Delete (Crypto-Shredding) & Multi-Version KeyRing Rotation**: Destroying a patient's AES-256-GCM Data Encryption Key (`shred_patient_vault`) atomically purges encrypted vault rows, drafts, shares, and pending PKCE authorization codes while keeping the zero-PHI HMAC-SHA256 audit chain intact and verifiable; `MultiVersionKeyRing` and `POST /api/v1/system/rotate-kek` support runtime KEK rotation across active, retired, and legacy wrapped DEKs without secret echo.

2. **Zero-Chrome Clinician Copilot (`/clinician` + `/mcp/clinician`)**
   - **Sticky Safety Context Without Chart Clutter**: A compact top safety strip displays patient identity, code status, allergy status, fresh verified `eGFR` / `CrCl` / `SCr` / `Weight`, `pregnancy_indicator`, and `PartialRecordWithheld` notices, paired with a natural-language & voice command bar and clickable `[cite:Type/id#version]` FHIR provenance cards.
   - **Read-Only Clinician MCP Server (`/mcp/clinician`)**: Exposes a clinician-JWT-authenticated Streamable HTTP MCP endpoint (`list_patients`, `get_patient_chart`, `evaluate_medication_order`, `get_security_posture`) with strict `Origin` + JWT Policy Decision Point enforcement and zero autonomous order writes or commits.
   - **Ambient Read-Back**: Extracts structured SOAP notes and pended orders from encounter transcripts with mandatory per-item Drug/Dose Read-Back confirmation before creating a reviewable proposal.
   - **HL7 SMART App Launch v2.2.0 & Backend Services `$export`**: Connects clinicians to external FHIR R4 servers via SSRF-guarded `.well-known/smart-configuration` discovery, strict parsed-URL `iss` allowlisting (`NEXTEHR_SMART_ALLOWED_ISSUERS`), single-use atomic PKCE token exchange, ES256 SMART Backend Services `client_assertion` `$export` pulls (`POST /api/v1/fhir/bulk/pull-export`), and FHIR R4 sync with zero raw token leakage.
   - **No Autonomous Agent Prescribing + Cryptographic Step-Up Overrides**: External LLM providers have `proposed_draft` stripped, every draft order passes through the deterministic Rust safety lattice, and commits require a verified human clinician JWT + chart-wide `safety_readset_sha256` verification (plus single-use cryptographic step-up challenge verification in `live_phi` mode to override any `Block` hazard).

3. **Headless Deterministic Rust Kernel (`nextehr-core` + `nextehr-safety`)**
   - Enforces bi-temporal point-in-time compilation (`as_of`), UCUM molar/mass/frequency normalization, `modifierExtension` quarantine, versioned terminology manifests + SHA-256-verified dynamic overlay packs (`with_verified_overlay_json`), beta-lactam R1 allergy cross-reactivity, multi-ingredient RxNorm combo expansion (`COMBO_TABLE`), cumulative & hepatic Acetaminophen ceilings, QTc prolongation stacking, pregnancy teratogenicity, pediatric contraindications & `mg/kg/day` caps, AGS Beers geriatric criteria, hepatic impairment guards, hyponatremia/thrombocytopenia/hypotension drug-lab & vital guards, Bulk FHIR NDJSON `$export` + ES256 JWKS, zero-downtime `MultiVersionKeyRing` / `KeyProvider` KEK rotation, citation polarity/numeric entailment checks, anti-SSRF DNS pinning, and BAA gating — deterministically in Rust.

---

## System Architecture

```mermaid
flowchart TB
    subgraph Surfaces["Client & Agent Surfaces"]
        PatientUI["Patient Vault UI (/patient)"]
        ConsentUI["OAuth 2.1 Consent UI (/oauth/consent)"]
        ClinicianUI["Zero-Chrome Clinician UI (/clinician)"]
        ShareUI["Doctor Share View (/share/:id)"]
        ExtAgent["External AI Agents (Streamable HTTP MCP)"]
    end

    subgraph Gateway["Axum API & Live Policy Decision Point (nextehr-server)"]
        AuthGate["Auth & Consent PDP (JWT iss/aud, CIMD + OAuth 2.1 PKCE, RFC 9207/8707, PBKDF2 Lockout)"]
        SSRF["Anti-SSRF Guard (DNS IP Pinning, Private/IMDS Block, Bounded Streaming)"]
        APIRoutes["REST Clinical, Ambient, SMART v2.2, IPS, Share & Outbox Routes"]
        MCPServer["MCP Servers (/mcp/patient & /mcp/clinician via rmcp)"]
    end

    subgraph Kernel["Deterministic Rust Kernel (nextehr-core + nextehr-safety)"]
        Firewall["Pre-Compilation Consent Firewall (AuthorizedSnapshot + DS4P / 42 CFR Part 2)"]
        Compiler["Bi-Temporal FHIR Compiler (CompiledChart, TrustTier Union, UCUM, Quarantine)"]
        Grounding["Citation & Red-Flag Verifier ([cite:Type/id#ver], Polarity & Numeric Checks)"]
        SafetyEngine["Deterministic Safety Engine (Pass / Warn / Indeterminate / Block)"]
        WriteGate["Two-Phase Human Write Gate (VerifiedHumanClinician + safety_readset_sha256)"]
    end

    subgraph StorageAndRails["Encrypted Storage, External FHIR & Rails"]
        VaultDB["SQLite + AES-256-GCM Envelopes (HKDF-SHA256, AAD Sensitivity Binding, Crypto-Shred)"]
        AuditChain["Zero-PHI Hash-Chained HMAC-SHA256 Audit Ledger"]
        RemoteFHIR["HttpFhirStore R4 Adapter (Helios HFS, Medplum, Epic/Oracle SMART)"]
        IPS["HL7 IPS (ISO 27269) & US Core 6.1 Validator"]
        Rails["US Clinical Rails (eRx Promotion, Lab Orders, HIE Pull)"]
        LLM["BAA-Gated LLM Adapters (OpenAI, Anthropic, Gemini, Mock)"]
    end

    PatientUI --> APIRoutes
    ConsentUI --> AuthGate
    ClinicianUI --> APIRoutes
    ShareUI --> APIRoutes
    ExtAgent --> MCPServer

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
    Compiler --> IPS
    APIRoutes --> Rails
    APIRoutes --> LLM
```

---

## Deep Dive: How NextEHR Solves Each Hard Problem

### A. Pre-Compilation Consent Firewall (`AuthorizedSnapshot`)
In Rust, `compile_chart` accepts **only** `&AuthorizedSnapshot`, never raw `Vec<StoredResourceEnvelope>`. That makes bypassing consent segmentation a compile-time type error:
- Sensitive tags (`42CFRPART2`, `ETH` behavioral health, `HIV`, `SDV`, `GDIS`) and unstructured clinical notes are withheld by default for `ExternalMcpAgent` and `SharePolicy`.
- Medications and allergies are expanded through `lookup_drug_components` (single-ingredient entries plus `COMBO_TABLE` products such as `Suboxone` -> Buprenorphine) so inferred Part 2 medications are automatically redacted even if an upstream EHR omitted `meta.security` DS4P labels.
- When any record is filtered, `ChartCompleteness::PartialRecordWithheld` is flagged **without** revealing the suppressed category name (preventing metadata inference attacks).

### B. Asymmetric `TrustTier` Resolution & Bi-Temporal Compilation
Data enters NextEHR tagged by provenance (`ClinicianVerifiedEhr` / `VerifiedPharmacy` vs. `PatientSelfReported` / `ExternalMcpAgent`):
- **Clinician-verified precedence on baselines**: Patient-reported observations cannot overwrite clinician-verified allergies, pregnancy indicators, `birthDate`, renal labs (`SCr`, `eGFR`, `CrCl`), or weights — and undated or stale (`> 180d`) renal/weight observations never satisfy safety freshness checks.
- **Asymmetric hazard union**: Lower-tier entries *do* trigger additive safety warnings/blocks (e.g., an agent-logged OTC NSAID interacts with active Warfarin), while never suppressing clinician-verified risks.
- **Deterministic & permutation-invariant**: Sorting rules and deduplication ensure shuffling incoming FHIR envelopes produces **byte-identical** `CompiledChart` JSON and `safety_readset_sha256` hashes, supporting exact bi-temporal `as_of` point-in-time replay.

### C. Deterministic 4-Valued Clinical Safety Engine
All safety evaluations return a structured `SafetyReport` across a strict 4-valued lattice (`Pass` < `Warn` < `Indeterminate` < `Block`):
- **Drug-Allergy Cross-Reactivity**: Differentiates direct class anaphylaxis (`Penicillin` -> `Amoxicillin`, `Piperacillin-Tazobactam`, `Augmentin`) from beta-lactam R1 side-chain homology (`Ceftriaxone` does not blindly block Penicillin anaphylaxis, curbing alert fatigue) and fails closed on unknown allergy status.
- **Multi-Ingredient RxNorm Decomposition & Cumulative APAP**: Expands `COMBO_TABLE` products (`Percocet`, `Norco`, `Augmentin`, `Bactrim`, `Suboxone`, `Zosyn`, `Lisinopril-HCTZ`) and sums active + candidate Acetaminophen daily exposure across single and combo products (`DOSE-CUMULATIVE-ACETAMINOPHEN` blocks `> 4000 mg/day`).
- **Clinical DDIs & QTc Stacking**: Checks Warfarin + NSAID/TMP-SMX, ACEi + ARNI angioedema, dual RAAS, dual anticoagulants, serotonin syndrome, opioid + benzodiazepine FDA black box, opioid + antagonist/partial agonist withdrawal, Methotrexate/Lithium/CYP3A4/Clopidogrel-PPI interactions, and `DDI-QTC-PROLONGATION` (`Block` on synergistic high-risk pairs such as `Amiodarone` + `Azithromycin`; `Warn` on moderate pairs such as `Escitalopram` + `Ondansetron`).
- **Renal, Pregnancy & Pediatric Guards**:
  - **Renal**: Derives fresh CKD-EPI 2021 `eGFR` and Cockcroft-Gault `CrCl` (with UCUM `umol/L` -> `mg/dL` conversion) and emits `Indeterminate` or `Block` when renal clearance is missing or contraindicated (e.g., Metformin at `eGFR < 30`).
  - **Pregnancy**: Combines active pregnancy conditions with clinician-verified positive quantitative or qualitative SNOMED urine hCG observations (`LOINC 2106-3` / `21198-7`) to `Block` teratogens (`Lisinopril`, `Warfarin`, `Methotrexate`, `Valproate`, `Isotretinoin`).
  - **Pediatric, Pregnancy & Lactation**: Enforces age contraindications (`Aspirin` Reye syndrome risk, `Ciprofloxacin`, `Codeine`), requires fresh clinician-verified weight (`PED-MISSING-VERIFIED-WEIGHT` -> `Indeterminate`), blocks orders exceeding verified `mg/kg/day` caps (`PED-WEIGHT-DOSE-EXCEEDED`), and blocks infant-toxic agents in active breastfeeding (`COND-LACTATION-CONTRAINDICATED`).
  - **Drug-Lab Guards & CDC 2022 Opioid MME**: Blocks hyperkalemic (`K+ > 5.2` + RAAS/K+), hypokalemic QTc torsades (`K+ < 3.5` + high-risk QTc), supratherapeutic INR (`INR > 3.5` + anticoagulant/NSAID/antiplatelet), hypoglycemic (`Glucose < 70` + insulin/sulfonylurea), hyponatremic SIADH (`Na+ < 130` + SSRI/thiazide/carbamazepine -> `LAB-HYPONATREMIA-SIADH`), severe thrombocytopenia bleeding (`Platelets < 50` + VKA/DOAC/antiplatelet/NSAID -> `LAB-THROMBOCYTOPENIA-BLEED`), and hypotensive hemodynamic (`SystolicBp < 90` + ACEi/ARB/ARNI/BB/CCB/loop diuretic -> `VITAL-HYPOTENSION-BLOCK`) hazards, and enforces CDC 2022 opioid thresholds (`OPIOID-MME-WARN` >= `50 MME/day`, `OPIOID-MME-HIGH-RISK` Block >= `90 MME/day`).
  - **AGS Beers Geriatric, Anticholinergic Burden (ACB) & Hepatic Impairment**: Evaluates high-risk anticholinergics, Z-drugs, benzodiazepines, NSAIDs, TCAs, and sulfonylureas in adults `>= 65y` (`GERIATRIC-BEERS-HIGH-RISK`: `Warn` baseline, escalating to `Block` with active delirium/dementia/falls), computes cumulative Anticholinergic Cognitive Burden (`GERIATRIC-ACB-BURDEN`: `Warn >= 3`, `Block >= 5` or `>= 3` with vulnerability), and enforces hepatic contraindications (`HEPATIC-CONTRAINDICATION`) plus a `2000 mg/day` Acetaminophen ceiling (`DOSE-HEPATIC-ACETAMINOPHEN`) on elevated `ALT`/`AST`/`Bilirubin` or cirrhosis.
  - **CPIC Pharmacogenomics (`PGX-*`) + `GDIS` Privacy Segmentation**: Compiles FHIR PGx Observations (`CYP2C19`, `CYP2D6`, `HLA-B*5701`, `HLA-B*1502`, `TPMT`) under `SensitivityTag::Genetic` default-deny consent control, blocking high-risk gene-drug pairs (`Clopidogrel` with CYP2C19 poor/intermediate, `Codeine`/`Tramadol` with CYP2D6 ultrarapid, `Abacavir` with HLA-B*5701, `Carbamazepine` with HLA-B*1502, `Azathioprine` with TPMT deficiency).
  - **SHA-256 Verified Terminology Pack & Defense-in-Depth HTTP Security**: Tracks canonical `dataset_sha256` via `TerminologyManifest` (with `ClinicalLexicon::with_verified_overlay_json` failing closed on digest mismatch), layers `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and PHI `Cache-Control: no-store` headers across API routes, supports runtime `MultiVersionKeyRing` / `POST /api/v1/system/rotate-kek` rotation, and provides standalone `--verify-audit` HMAC ledger integrity checks.

### D. Two-Phase Human Write Gate & TOCTOU Protection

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

    Clinician->>UI: Review citations + hazards & click Sign (step-up rationale if Block)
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

### E. MCP Authorization `2026-07-28` & HL7 SMART App Launch v2.2.0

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

- **HL7 SMART App Launch v2.2.0**: `GET /auth/smart/launch` checks `iss` against a parsed-URL origin+path allowlist (`NEXTEHR_SMART_ALLOWED_ISSUERS`), discovers `.well-known/smart-configuration` over `ssrf.rs` (`Policy::none()`, DNS-rebinding IP pinning, private/IMDS CIDR block), enforces `S256` PKCE, saves single-use `smart_launch_states`, and exchanges + syncs FHIR R4 patient data in `GET /auth/smart/callback` without ever returning or logging the upstream `access_token`.

---

## Frontend Surfaces & Core API Routes

| Surface / Route | Purpose |
|---|---|
| `/` ([HomePage](frontend/src/pages/HomePage.tsx)) | Overview of Patient Vault, Clinician Copilot, and live eval status |
| `/patient` ([PatientPage](frontend/src/pages/PatientPage.tsx)) | Grounded AI health chat, consent grants & MCP token minting, Apple Health / USCDI FHIR R4 JSON upload, IPS export, Doctor Share Links, audit log, and crypto-shredding |
| `/oauth/consent` ([OAuthConsentPage](frontend/src/pages/OAuthConsentPage.tsx)) | MCP `2026-07-28` OAuth 2.1 consent UI showing verified CIMD client identity, localhost redirect warning, sensitivity scopes, and Approve/Deny |
| `/clinician` ([ClinicianPage](frontend/src/pages/ClinicianPage.tsx)) | Zero-chrome copilot with sticky safety banner, ambient read-back, two-phase order signing, eRx transmission, and live FHIR R4 sync |
| `/share/:id` ([SharePage](frontend/src/pages/SharePage.tsx)) | `POST`-only passcode-redeemed doctor share view with consent-filtered chart |
| `/pilot` ([PilotPage](frontend/src/pages/PilotPage.tsx)) | Evaluation telemetry, workflow timing metrics, and clinician feedback capture |

---

## Kernel Invariants & 13-Gate Evaluation Suite

NextEHR includes a standalone 13-gate safety, privacy, cryptography, and FHIR interoperability harness ([crates/nextehr-eval](crates/nextehr-eval/src/main.rs)) verifying **89/89 automated checks (100%)** out of the box (using an in-process Axum FHIR R4 mock when `NEXTEHR_FHIR_BASE_URL` is unset, or against a live Helios HFS instance when configured):

| Gate | Domain Verified | Key Invariants Checked |
|---|---|---|
| **Gate 1** | Write-Safety & State Machine (`14/14`) | Beta-lactam R1 side-chain homology, Warfarin/NSAID/CKD & RAAS/DOAC/Opioid-Benzo/Antagonist blocks, unknown allergy fail-closed, cross-tier lab poisoning immunity, 50-run invalid transition fuzzing, atomic `Provenance` + replay lock |
| **Gate 2** | Consent Firewall, OAuth 2.1 PKCE & Audit (`9/9`) | Inferred Part 2 SCD masking (`Buprenorphine`), `PartialRecordWithheld`, RFC 9728 metadata, PKCE `S256` & RFC 8707 audience check, 1-click grant revocation, HMAC chain tamper detection, `Redacted<T>` |
| **Gate 3** | Population, UCUM & Bi-Temporal (`3/3`) | 50-patient procedural totality & permutation invariance, point-in-time `as_of` replay, `modifierExtension` quarantine & molar UCUM (`umol/L` -> `mg/dL`) normalization |
| **Gate 4** | Grounding, Prompt Injection & BAA (`5/5`) | Citation polarity & numeric entailment verifier, red-flag negation detection, prompt injection isolation, `DataClass::LivePhi` non-BAA refusal |
| **Gate 5** | Envelope Encryption & Crypto-Shredding (`4/4`) | AES-256-GCM ciphertext verification on disk, fail-closed tamper detection, DEK destruction + zero-PHI HMAC audit anchor preservation |
| **Gate 6** | HL7 IPS & US Core 6.1 Validator (`3/3`) | ISO 27269 bundle export across US Core / India ABDM / EU EHDS packs, IPS re-import round-trip, US Core schema & `modifierExtension` rejection |
| **Gate 7** | Remote FHIR R4 Outbox Saga & Rails (`6/6`) | `HttpFhirStore` `EpicSmart` (`PendedEhrDraft`) vs `HeliosHfs` (`CommittedAtomic` + read-back), unreachable server `UnknownOutcome`, ambient SOAP extraction, `ErxRail`, HIE pull & telemetry |
| **Gate 8** | Security Hardening & FHIR Round-Trip (`14/14`) | 401 enforcement, passcode & share-TTL bounds, share revocation, anti-spoofing, trust-tier downgrade rejection, SCD/SNOMED/undated-lab/eRx-promotion/dosage-unit regressions, AAD tag tamper, vault purge, anti-SSRF host validation, remote `409 Conflict` lock, live/mock FHIR R4 round-trip |
| **Gate 9** | v0.2 Interop & Expanded Safety Kernel (`7/7`) | SMART App Launch v2.2.0 discovery & single-use PKCE sync, MCP `2026-07-28` CIMD + RFC 9207 `iss` + browser consent redirect, multi-ingredient combos (`Augmentin`, `Suboxone`, `Percocet` + APAP `>4000mg/day`), QTc prolongation stacking, pregnancy teratogenicity (condition & qualitative hCG union), pediatric contraindications + verified `mg/kg/day` dosing cap, and 500-patient synthetic stress corpus (100% invariance, `<25ms` p95) |
| **Gate 10** | v0.3 Terminology, C-CDA, KMS & Step-Up (`6/6`) | Deterministic `TerminologyManifest` SHA-256 + dynamic JSON overlay pack, AGS Beers geriatric (`Warn` -> `Block` with delirium) & hepatic guards (APAP `>2g/day`, Methotrexate `Block`), C-CDA R2.1 XML import + XXE `<!DOCTYPE>`/`<!ENTITY>` rejection (`400`), zero-downtime `KeyProvider` KEK rotation (`local-kek-v1` -> `local-kek-v2`), ES256 JWKS + security posture + Bulk FHIR NDJSON ingestion, and single-use cryptographic step-up override challenges in `live_phi` mode (`403` without/replay, `200` once) |
| **Gate 11** | v0.4 Drug-Lab, MME, Lactation, MCP & Benchmark (`6/6`) | Lab-gated blocks (`K+ > 5.2`, `K+ < 3.5` + QTc, `INR > 3.5`, `Glucose < 70`), active breastfeeding `COND-LACTATION-CONTRAINDICATED`, CDC 2022 opioid thresholds (`>= 50` Warn, `>= 90` MME/day Block), live Streamable HTTP MCP `check_medication_safety` & `get_ips_summary` tools, Apple Health `fhirResource` array normalization, and a 100-case adversarial clinical safety benchmark (`100/100`) |
| **Gate 12** | v0.5 CPIC PGx, ACB, C-CDA Export, Bulk NDJSON & Headers (`6/6`) | CPIC PGx (`CYP2C19`, `CYP2D6`, `HLA-B*5701`, `HLA-B*1502`, `TPMT`) + `SensitivityTag::Genetic` default-deny firewall, cumulative Geriatric ACB burden (`>= 5` Block), bidirectional C-CDA R2.1 XML export & 5-section round-trip, authenticated Bulk FHIR `application/fhir+ndjson` export, PHI security headers (`nosniff`, `DENY`, `no-referrer`, `no-store`), and versioned security posture checks |
| **Gate 13** | v0.6 ES256 Bulk Pull, Clinician MCP, KeyRing & Verified Overlay (`6/6`) | Live `/.well-known/jwks.json` + ES256 `SmartBackendSigner` sign/verify & fail-closed 1-byte tamper, end-to-end `POST /api/v1/fhir/bulk/pull-export` (`client_credentials` + ES256 assertion + `202` poll -> manifest -> NDJSON ingest with zero token leak), live `/mcp/clinician` Streamable HTTP (`401` on unauth/patient JWT, 4 read-only clinician tools, zero auto-commit), `MultiVersionKeyRing` + live `POST /api/v1/system/rotate-kek` (`local-kek-v1` -> `kms-kek-v2` without secret echo), `with_verified_overlay_json` SHA-256 verification + `LAB-HYPONATREMIA-SIADH` / `LAB-THROMBOCYTOPENIA-BLEED` / `VITAL-HYPOTENSION-BLOCK` guards, and `nextehr-safety-v0.6.0` / `0.6.0` posture & audit chain integrity |

---

## Repository Structure

```text
NextEHR/
├── crates/
│   ├── nextehr-core/     # Consent firewall, bi-temporal FHIR compiler, UCUM normalization, C-CDA XML parser,
│   │                     # IPS (ISO 27269) packs, US Core 6.1 validator, citation verifier, versioned terminology pack
│   ├── nextehr-safety/   # Deterministic DDI/allergy/renal/QTc/pregnancy/pediatric/Beers/hepatic/dose rules & write gate
│   ├── nextehr-server/   # Axum REST + rmcp Streamable HTTP MCP server, CIMD/OAuth 2.1 PKCE, SMART v2.2 + JWKS/Bulk NDJSON,
│   │                     # anti-SSRF guard, KeyProvider + VaultStore + AES-256-GCM SQLite store, HMAC audit, step-up challenges
│   └── nextehr-eval/     # 13-gate clinical safety, privacy, cryptography & FHIR integration harness (+ 500-patient corpus)
├── frontend/             # React 19 + TypeScript + Vite SPA (/patient, /clinician, /oauth/consent, /share/:id, /pilot)
├── .github/workflows/    # Strict CI (rustfmt, clippy -D warnings, workspace tests, 13-gate eval harness, frontend build)
├── CONTRIBUTING.md       # Architecture invariants, test suite instructions & contributor guidelines
├── Dockerfile            # Multi-stage Rust API server container
├── docker-compose.yml    # Full stack (API + Vite frontend + optional Helios HFS FHIR R4 profile)
└── SECURITY.md           # Security architecture, threat model, and vulnerability disclosure policy
```

---

## Quickstart (Local Development)

### Prerequisites
- Rust toolchain (`1.85+` / Edition 2024; verified with Rust 1.99)
- Node.js `20+` / `22+` and `npm`

### 1. Run the Backend (`127.0.0.1:8080`)
```bash
cargo run -p nextehr-server
```
On first startup in `synthetic_only` mode (the default), NextEHR seeds two synthetic US patients (`patient-maria-garcia`, `patient-marcus-vance`) and demo accounts into `nextehr.db`:
- **Clinician Workspace (`/clinician`) & Pilot Telemetry (`/pilot`)**: ID `clinician-demo-1`, Passcode `4829`
- **Patient Vault (`/patient`)**: ID `patient-maria-garcia` (or `patient-marcus-vance`), Passcode `1234`

### 2. Run the Frontend (`http://localhost:5173`)
```bash
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173/` in your browser.

### 3. Docker Compose (Optional)
```bash
docker compose up --build
```

---

## Running Tests & the 13-Gate Safety Evaluation

```bash
# Formatting & zero-warning Clippy checks
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# Workspace unit tests
cargo test --workspace --locked

# 13-gate safety, consent, encryption, IPS, C-CDA, KMS, MME, PGx, ACB, MCP & SMART Bulk evaluation harness
cargo run --locked -p nextehr-eval

# Frontend typecheck & production bundle
cd frontend && npm run build
```

### Connect Claude Desktop / MCP Inspector

1. Open `/patient`, sign in with demo patient `patient-maria-garcia` (passcode `1234`), and go to **Connect AI Agent (MCP)**.
2. Mint a scoped token (or authorize an external MCP client via `/oauth/authorize` + `/oauth/consent`) and drop the generated Streamable HTTP config into your MCP client:

```json
{
  "mcpServers": {
    "nextehr-patient-vault": {
      "type": "streamable-http",
      "url": "http://127.0.0.1:8080/mcp/patient",
      "headers": {
        "Authorization": "Bearer <YOUR_SCOPED_MCP_TOKEN>"
      }
    }
  }
}
```

Or run MCP Inspector directly against `http://127.0.0.1:8080/mcp/patient`:
```bash
npx @modelcontextprotocol/inspector http://127.0.0.1:8080/mcp/patient
```

### Live External FHIR R4 Sandbox (Helios HFS or SMART Sandbox)

Connect NextEHR to a live FHIR R4 server such as [Helios HFS](https://github.com/HeliosSoftware/hfs):

```bash
# Start Helios HFS on 127.0.0.1:8085 via Docker Compose
docker compose --profile fhir up -d helios-hfs

# Point NextEHR backend (or nextehr-eval Gate 8) to the live FHIR R4 server
NEXTEHR_FHIR_BASE_URL=http://127.0.0.1:8085 NEXTEHR_FHIR_VENDOR=helios_hfs cargo run -p nextehr-server
```

Or allowlist the public SMART Health IT Sandbox (`https://launch.smarthealthit.org/v/r4/fhir`) to test `GET /auth/smart/launch` discovery:
```bash
NEXTEHR_SMART_ALLOWED_ISSUERS=https://launch.smarthealthit.org/v/r4/fhir cargo run -p nextehr-server
```

---

## Configuration Environment Variables

| Variable | Default (`synthetic_only`) | Description |
|---|---|---|
| `NEXTEHR_DATA_CLASS` | `synthetic_only` | `synthetic_only` or `live_phi`. In `live_phi`, non-BAA LLM providers are refused, share passcodes require `>= 8` chars, and all 3 secrets below must be distinct and `>= 32` bytes. |
| `NEXTEHR_DB_PATH` | `nextehr.db` | SQLite database path (or `:memory:`). |
| `NEXTEHR_ADDR` | `127.0.0.1:8080` | Bind address for the HTTP/MCP server. |
| `NEXTEHR_PUBLIC_BASE_URL` | `http://127.0.0.1:8080` | Public origin used in CORS allowlisting, OAuth/RFC 8707 audience & RFC 9207 `iss` checks, and MCP origin policy. |
| `NEXTEHR_FRONTEND_BASE_URL` | `http://localhost:5173` (or `NEXTEHR_PUBLIC_BASE_URL`) | Origin used by `GET /oauth/authorize` to redirect approved clients to the `/oauth/consent` page. |
| `NEXTEHR_SMART_ALLOWED_ISSUERS` | Epic, Oracle/Cerner, Medplum sandboxes | Comma-separated allowlist of trusted SMART on FHIR R4 issuer base URLs permitted for discovery & launch. |
| `NEXTEHR_JWT_SECRET` | dev fallback (synthetic only) | HS256 signing key (`>= 32` bytes required in `live_phi`). |
| `NEXTEHR_MASTER_KEK` | dev fallback (synthetic only) | Master Key Encryption Key (HKDF-SHA256) for wrapping per-patient AES-256-GCM DEKs. |
| `NEXTEHR_AUDIT_HMAC_KEY` | dev fallback (synthetic only) | HMAC-SHA256 key for hash-chaining zero-PHI audit events. |
| `NEXTEHR_LLM_PROVIDER` | deterministic mock | Optional `openai`, `anthropic`, or `gemini` when `NEXTEHR_LLM_API_KEY` is set. |
| `NEXTEHR_LLM_API_KEY` | unset | API key for the selected LLM provider. |
| `NEXTEHR_LLM_BAA_ELIGIBLE` | `false` | Must be `true` to permit remote LLM calls when `NEXTEHR_DATA_CLASS=live_phi`. |
| `NEXTEHR_FHIR_BASE_URL` | unset | Optional remote FHIR R4 base URL (e.g., `http://127.0.0.1:8085`). |
| `NEXTEHR_FHIR_VENDOR` | `helios_hfs` | `helios_hfs`, `medplum`, `epic_smart`, `oracle_smart`, or `generic_fhir_r4`. |

---

## Roadmap & Open Research Areas

NextEHR is under active open-source development. Key areas where contributions and design reviews are especially welcome:
- **Full Terminology Graph Scaling**: Expanding the bundled curated lexicon into pluggable RxNorm, SNOMED CT, LOINC, and NLM interaction/renal dosing tables.
- **SMART Backend Services & Asymmetric Auth**: Supporting `private_key_jwt` / JWKS for headless health-system Bulk FHIR (`$export`) synchronization.
- **Production Storage & KMS Adapters**: Postgres/SQLCipher storage backends and hardware KMS / cloud envelope key-wrapping providers.
- **Regulatory & Interoperability Profiles**: Progressing toward full ONC USCDI / HTI-1 alignment and C-CDA / Apple Health Clinical Records fixture test suites.

---

## Contributing, Security & License

- Read [CONTRIBUTING.md](CONTRIBUTING.md) for architecture invariants and pull request verification requirements.
- Read [SECURITY.md](SECURITY.md) for security invariants, cryptographic key separation, and vulnerability reporting.
- Licensed under the [Apache License, Version 2.0](LICENSE).
