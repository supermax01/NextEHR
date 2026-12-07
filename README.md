# NextEHR

**An open-source, agent-first, headless EHR for the modern era — built with a deterministic Rust FHIR & clinical-safety kernel, OAuth 2.1 Streamable HTTP MCP server, and zero-chrome clinician copilot.**

> [!WARNING]
> **Prototype / Non-Clinical Software Disclaimer**  
> NextEHR v0.2 is an open-source research and architecture prototype tested on synthetic data. It is **not** ONC-certified, **not** cleared as Software as a Medical Device (SaMD), and **not** intended for live clinical care or production Protected Health Information (PHI) without independent security, regulatory, HIPAA/BAA, and clinical validation.

---

## What We Are Building: An Open-Source, Agent-First Headless EHR

Legacy EHRs were architected for a pre-agent era: monolithic proprietary databases wrapped in 40-tab click mazes optimized for billing capture rather than clinical reasoning, patient agency, or interoperability.

NextEHR flips that architecture inside out. Instead of bolting an LLM chatbot onto a legacy screen, NextEHR treats **AI agents as first-class interfaces** and builds the **headless Rust kernel as the clinical safety, consent, and cryptographic trust boundary**:

1. **Patient-Owned Personal Health Vault (Web App + `/mcp/patient`)**
   - **Bring Your Own Agent via MCP Authorization `2026-07-28`**: Patients authorize personal AI assistants (mobile agents, Claude, ChatGPT, or local agents) over **OAuth 2.1 + PKCE (`S256`)** with **Client ID Metadata Documents (CIMD)**, **RFC 9207** `iss` binding, **RFC 8707** resource audience binding (`Streamable HTTP MCP`), and a dedicated browser consent page (`/oauth/consent`) — revocable with one click.
   - **Pre-Compilation Consent Firewall (`AuthorizedSnapshot`)**: Consent segmentation runs *before* chart compilation — never as prompt instructions. Sensitive categories (42 CFR Part 2 substance use, behavioral health, HIV/STI, reproductive, genetic) and unstructured notes default to **deny**, with inferred sensitivity checks across single- and multi-ingredient medications (including SCD/SBD RxCUIs), LOINC labs, encounters, allergies, and clinical narratives.
   - **Apple Health & USCDI FHIR R4 Import + IPS Portability**: Upload Apple Health / USCDI FHIR R4 JSON directly in the Patient Vault (`/patient`), export consent-filtered **HL7 IPS (ISO 27269)** bundles across US Core, India ABDM, and EU EHDS packs, or generate **Passcode-Protected Doctor Share Links** (`POST`-only redemption, zero PHI on `GET`, immediate revocation).
   - **HL7 SMART App Launch v2.2.0 Discovery & Sync**: Clinicians connect via SSRF-guarded `.well-known/smart-configuration` discovery, strict parsed-URL `iss` allowlisting, atomic single-use PKCE token exchange, and automatic FHIR R4 chart sync without leaking raw OAuth tokens.
   - **Right to Delete (Crypto-Shredding)**: Destroying a patient's AES-256-GCM Data Encryption Key (`shred_patient_vault`) atomically purges vault records, drafts, shares, and pending PKCE codes while keeping the HMAC-SHA256 audit chain intact and verifiable.

2. **Zero-Chrome Clinician Copilot (Sidecar & Standalone Workspace)**
   - **Zero UI Clutter**: Replace static multi-tab charts with a natural-language & voice command bar, persistent sticky safety strip (identity, code status, allergies, verified eGFR/CrCl/SCr, `PartialRecordWithheld`), and ephemeral clinical cards tied to clickable `[cite:Type/id#version]` FHIR provenance.
   - **Ambient Read-Back**: Extracts structured SOAP notes and draft orders from encounter transcripts with mandatory per-item Drug/Dose Read-Back confirmation before creating a reviewable proposal.
   - **No Autonomous Agent Prescribing**: LLMs are strictly untrusted read/drafting assistants — external providers have `proposed_draft` stripped, clinical orders pass through a deterministic 4-valued safety lattice (`Pass`, `Warn`, `Indeterminate`, `Block`), and commits require a fresh verified clinician JWT + `safety_readset_sha256` TOCTOU lock.

3. **Deterministic Rust Kernel as the MOAT**
   - Every safety rule (beta-lactam R1 side-chain homology, multi-ingredient RxNorm combo expansion across `COMBO_TABLE`, DDIs, QTc prolongation stacking, pregnancy teratogenicity from conditions or qualitative/quantitative hCG, pediatric contraindications and verified `mg/kg/day` caps, cumulative Acetaminophen `> 4000 mg/day` stacking, renal CrCl/eGFR dosing, and unit normalization across `mg`/`g`/`mcg` and period units), UCUM conversion, asymmetric `TrustTier` resolution, citation grounding verification, anti-SSRF DNS pinning, and envelope encryption is enforced deterministically in Rust — never delegated to probabilistic LLM outputs.

---

## System Architecture

```mermaid
flowchart TB
    subgraph Surfaces["Client & Agent Surfaces"]
        PatientUI["Patient Vault UI (/patient)"]
        ClinicianUI["Zero-Chrome Clinician UI (/clinician)"]
        ShareUI["Doctor Share View (/share/:id)"]
        ExtAgent["External AI Agents (Streamable HTTP MCP)"]
    end

    subgraph Gateway["Axum API & Live Policy Decision Point (nextehr-server)"]
        AuthGate["Auth & Consent PDP (JWT iss/aud, OAuth 2.1 PKCE + RFC 8707, PBKDF2 Lockout)"]
        APIRoutes["REST Clinical, Ambient, IPS, Share & Outbox Routes"]
        MCPServer["Patient MCP Server (/mcp/patient via rmcp)"]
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
        RemoteFHIR["HttpFhirStore R4 Adapter (Helios HFS, Medplum, SMART, Anti-SSRF)"]
        IPS["HL7 IPS (ISO 27269) & US Core 6.1 Validator"]
        Rails["US Clinical Rails (eRx Promotion, Lab Orders, HIE Pull)"]
        LLM["BAA-Gated LLM Adapters (OpenAI, Anthropic, Gemini, Mock)"]
    end

    PatientUI --> APIRoutes
    ClinicianUI --> APIRoutes
    ShareUI --> APIRoutes
    ExtAgent --> MCPServer

    APIRoutes --> AuthGate
    MCPServer --> AuthGate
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

## Two-Phase Human Write Gate & Clinical Safety Flow

AI agents and ambient extractors can propose structured drafts, **never** commit clinical state silently. Every write traverses this deterministic safety pipeline:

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
        API->>Store: Single-use claim → transmit → promote MedicationRequest (draft → active v2)
    end
```

---

## Kernel Invariants & 9-Gate Evaluation Suite

NextEHR includes a standalone 9-gate safety, privacy, cryptography, and FHIR interoperability harness ([crates/nextehr-eval](crates/nextehr-eval/src/main.rs)) verifying **65/65 automated checks (100%)** out of the box (using an in-process Axum FHIR R4 mock when `NEXTEHR_FHIR_BASE_URL` is unset, or against a live Helios HFS instance when configured):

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

---

## Repository Structure

```text
NextEHR/
├── crates/
│   ├── nextehr-core/     # Consent firewall, bi-temporal FHIR compiler, UCUM normalization,
│   │                     # IPS (ISO 27269) packs, US Core 6.1 validator, citation verifier, multi-ingredient lexicon
│   ├── nextehr-safety/   # Deterministic DDI/allergy/renal/QTc/pregnancy/pediatric/dose rules & two-phase write gate
│   ├── nextehr-server/   # Axum REST + rmcp Streamable HTTP MCP server, CIMD/OAuth 2.1 PKCE, SMART v2.2, JWT auth,
│   │                     # anti-SSRF guard, SQLite + AES-256-GCM envelope store, HMAC audit chain, HttpFhirStore (R4)
│   └── nextehr-eval/     # 9-gate clinical safety, privacy, cryptography & FHIR integration harness (+ 500-patient corpus)
├── frontend/             # React 19 + TypeScript + Vite SPA (/patient, /clinician, /oauth/consent, /share/:id, /pilot)
├── .github/workflows/    # CI running workspace tests, 9-gate eval harness, and frontend build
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

---

## Running Tests & the 9-Gate Safety Evaluation

```bash
# Workspace unit tests
cargo test --workspace --locked

# 9-gate safety, consent, encryption, IPS, and FHIR round-trip evaluation harness
cargo run --locked -p nextehr-eval

# Frontend typecheck & production bundle
cd frontend && npm run build
```

### Live External FHIR R4 Sandbox (Helios HFS)

Connect NextEHR to a live FHIR R4 server such as [Helios HFS](https://github.com/HeliosSoftware/hfs):

```bash
# Start Helios HFS on 127.0.0.1:8085 via Docker Compose
docker compose --profile fhir up -d helios-hfs

# Point NextEHR backend (or nextehr-eval Gate 8) to the live FHIR R4 server
NEXTEHR_FHIR_BASE_URL=http://127.0.0.1:8085 NEXTEHR_FHIR_VENDOR=helios_hfs cargo run -p nextehr-server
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

## Contributing, Security & License

- Read [CONTRIBUTING.md](CONTRIBUTING.md) for architecture invariants and pull request verification requirements.
- Read [SECURITY.md](SECURITY.md) for security invariants, cryptographic key separation, and vulnerability reporting.
- Licensed under the [Apache License, Version 2.0](LICENSE).
