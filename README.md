<div align="center">

# NextEHR

**The conversation is the chart.**

An open-source clinical EHR built around the patient-clinician conversation,<br>
deterministic prescription safety, and a patient-owned Health Vault.

[![CI](https://github.com/supermax01/NextEHR/actions/workflows/ci.yml/badge.svg)](https://github.com/supermax01/NextEHR/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/supermax01/NextEHR?color=0f766e)](https://github.com/supermax01/NextEHR/releases/latest)
[![Rust Edition 2024](https://img.shields.io/badge/rust-edition%202024-000000?logo=rust)](Cargo.toml)
[![Eval Gates](https://img.shields.io/badge/eval%20suite-20%2F20%20gates%20(155%2F155%20checks)-16a34a)](#verification--deep-reference)
[![Unit Tests](https://img.shields.io/badge/unit%20tests-87%2F87%20passing-0f766e)](#verification--deep-reference)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

[Why NextEHR](#why-nextehr) · [Inside NextEHR](#inside-nextehr) · [Quickstart](#quickstart) · [Architecture & Safety](#architecture--clinical-safety) · [MCP & Interop](#ai-agents-mcp--standards-interop) · [Verification](#verification--deep-reference) · [Roadmap](#roadmap) · [Product Website](website/index.html)

</div>

> [!WARNING]
> **Prototype / Non-Clinical Software Disclaimer**  
> NextEHR `v1.0.0` is an open-source research and architecture prototype verified on synthetic patient data. It is **not** ONC-certified, **not** cleared as Software as a Medical Device (SaMD), and **not** intended for live clinical care or production Protected Health Information (PHI) without independent security, regulatory, HIPAA/BAA, and clinical validation.

## Why NextEHR

A clinician listens for a median of 11 seconds before interrupting a patient (Singh Ospina et al., *J Gen Intern Med* 2019). Patients forget 40–80% of medical information almost immediately (Kessels, *J R Soc Med* 2003). The most important event in medicine is a conversation, and today's software gets in its way twice.

**1990s billing-first EHRs** give clinicians 40-tab charts, copy-forwarded notes, and alert fatigue. Clinicians type instead of listening, and patients have zero sovereignty over their own record.

**Naive LLM wrappers over raw FHIR APIs** trade those problems for worse ones:

- Prompt-injected notes and ungrounded clinical assertions.
- Polarity and unit hallucinations (`umol/L` vs `mg/dL`).
- Self-reported consumer data poisoning renal and pregnancy safety baselines.
- TOCTOU prescribing races.

NextEHR inverts the stack: **AI listens, reads, and drafts as an untrusted layer; deterministic Rust enforces every consent boundary, safety check, cryptographic envelope, and human-signed commit.**

| | Billing-first EHR | LLM wrapper over FHIR | NextEHR |
|---|---|---|---|
| **The note** | Typed during the visit, copy-forwarded | Generated, ungrounded | Drafted from the conversation; every sentence links to transcript timestamps and `[cite:Type/id#version]` provenance |
| **Prescription safety** | Alert fatigue | Unit and polarity hallucinations | Deterministic 4-valued engine; missing evidence is `Indeterminate`, never a silent pass |
| **Patient-supplied data** | Not part of the chart | Trusted like a lab result | `TrustTier`: can raise alerts, never clear clinician-verified baselines |
| **Sensitive records** | Buried in tabs | Whatever the prompt retrieves | Default-deny `42 CFR Part 2` firewall, enforced at compile time |
| **Writes** | Click-through | TOCTOU races | Two-phase human gate; `409 Conflict` on any chart drift |
| **Patient ownership** | Zero sovereignty | None | Health Vault with export, 1-click revocation, and crypto-shredding |

## Inside NextEHR

Five workspaces, shown at 2× Retina (`2880×1800`).

### 1. Conversation Studio (`/clinician` & `/patient`)

![Clinician Conversation Studio](docs/screenshots/clinician-conversation.png)

- **Before the visit**
  - Patients prepare language preferences, symptom changes, caregiver notes, and prioritized questions in `/patient` → `Visit prep & summaries` (`patient_visit_agendas`, encrypted per-patient with AES-256-GCM).
  - The agenda appears in `/clinician` with live, utterance-linked `unaddressed` / `addressed` / `deferred` coverage tracking.
- **During the visit**
  - Fail-closed recording consent gate: `422` without `VerbalConfirmed`, `WrittenSigned`, or `TranscriptOnlyNoAudio` plus a state-notice attestation.
  - **Live voice & OpenAI-compatible ASR:** browser Web Speech dictation (`Dictate`), `MediaRecorder` live mic recording (`Record Audio`, optional `Stream 6s chunks` rolling merge + Web Audio live mic meter) + audio file upload (`Upload Audio`) via `POST /api/v1/clinician/patients/{id}/conversations/transcribe`, backed by any OpenAI Whisper-compatible `/v1/audio/transcriptions` endpoint (`OpenAI`, local `Faster-Whisper` / `whisper.cpp` / `Speaches`, or keyless local transcript fallback), plus deterministic clinical encounter scripts.
  - Live `nextehr-safety` interception, e.g. blocking `Amoxicillin` on Penicillin anaphylaxis and `Ibuprofen` on `Warfarin` + `eGFR 28` Stage 4 CKD.
  - **ISMP LASA Tall-Man** alerts (`hydrALAZINE` vs `hydrOXYzine`), abrupt discontinuation/withdrawal guards (`Warfarin`), and urgent emergency banners for spoken red flags.
  - Automatic **`42 CFR Part 2`** utterance shielding (`redact_from_general_share`).
  - A bidirectional **Linked-Evidence SOAP note**: every sentence ties to transcript timestamps and `[cite:Type/id#version]` FHIR provenance (`0` unsupported claims).
- **After the visit**
  - A plain-language **Patient Visit Summary (PVS)** (`en` / Spanish `es` localization matching the patient's pre-visit language preference) with a `Start` / `Continue` / `Change` / `Stop` / `Avoid` **Medication Action Grid**.
  - A mandatory **Teach-Back** comprehension gate (`422` until confirmed).
  - Default `42 CFR Part 2` / sensitivity scrubbing (`0` Part 2 leakage) before anything publishes to the patient's Health Vault.

### 2. Clinical Cockpit (`/clinician`)

![Clinician Cockpit Overview](docs/screenshots/clinician-cockpit.png)

- Three-pane editorial React 19 workspace.
- Sticky safety bar: `ALLERGIES`, `eGFR`, `CrCl`, `SCr`, the live `TerminologyManifest` digest, and a `42 CFR Part 2` privacy notice.
- Organ-system KPI tiles: `Renal`, `Heme · Coag`, `Metabolic`, `Lytes · BP`.
- Deterministic care gaps linked to `[cite:Type/id#version]` provenance.
- Bi-temporal `Live` / `As of…` time travel and a `⌘K` command palette.
- Read-only `/mcp/clinician` configuration.
- Custom SVG trend charts with zero chart libraries ([`frontend/src/components/ClinicalCharts.tsx`](frontend/src/components/ClinicalCharts.tsx)).

### 3. Clinical Intelligence (`/clinician`)

![Clinician Risk Calculators and Intelligence](docs/screenshots/clinician-intelligence.png)

- Auto-populated calculators, computed strictly from `ClinicianVerifiedEhr` inputs:
  - `CHA₂DS₂-VASc`, the 2024 ESC sex-neutral `CHA₂DS₂-VA`, and `HAS-BLED`.
  - `KDIGO` CKD G/A staging with discordance detection.
  - `Cockcroft-Gault CrCl` vs race-free `CKD-EPI 2021 eGFR`.
  - `4-Pillar HFrEF GDMT`.
- Encrypted In Basket triage.
- Multi-source Medication Reconciliation with withdrawal-guarded `Discontinue` / `Hold`.
- 5 governed SmartSets and `ServiceRequest` CPOE.
- 2021+ AMA E/M MDM (`99213`–`99215`) and Prior Auth Readiness Packets.
- Audience-bound Clinician I-PASS and Patient AVS handoffs.

### 4. Personal Health Vault (`/patient`)

![Patient Personal Health Vault](docs/screenshots/patient-vault.png)

- A non-SaMD patient companion with **Visit prep & summaries**.
- Longitudinal SVG charts labeled by `TrustTier`: `Verified EHR`, `Patient device`, `Self-reported`, `External agent`.
- Bidirectional Care Team messaging with deterministic `Stat` red-flag escalation.
- Default-deny `42 CFR Part 2` / `GDIS` sensitivity controls.
- `/mcp/patient` OAuth 2.1 token minting and 1-click revocation.
- Portability: Apple Health, USCDI FHIR R4, C-CDA R2.1, and HL7 IPS.
- `POST`-only passcode Doctor Share Links (`/share/:shareId`, zero PHI on `GET`).
- 1-click AES-256-GCM vault crypto-shredding.

### 5. Pilot, Compliance & KMS Console (`/pilot`)

![Pilot and Validator Console](docs/screenshots/pilot-console.png)

- Kernel version, data class, `Active KEK ID`, and verified HMAC audit chain status.
- `TerminologyManifest` SHA-256 (`78 drugs · 7 combos · 22 LOINC analytes`).
- ONC HTI-1 (`45 CFR 170.315(b)(11)`) DSI Source Attributes.
- Dual-Engine PostgreSQL 16 / SQLite migration status (`v001`–`v004`).
- `4 × 14` RBAC matrix and facility directory.
- US Core 6.1 validator and Bulk FHIR NDJSON import/export.
- SUS / NASA-TLX telemetry.
- Secretless runtime master KEK rotation (`POST /api/v1/system/rotate-kek`).

**Also in the box:**

- A dedicated `/oauth/consent` CIMD browser consent UI.
- A read-only, consent-filtered clinician share route at `/share/:shareId`.
- A static product website in [`website/index.html`](website/index.html). Serve it locally and open `http://localhost:4178`:

```bash
python3 -m http.server 4178 --directory website
```

## Quickstart

Two minutes, no external services.

**Prerequisites**

- Rust toolchain (`1.85+` / Edition 2024)
- Node.js `20+` / `22+` and `npm`
- Optional: **PostgreSQL 16**. Embedded SQLite works out of the box when `NEXTEHR_DATABASE_URL` is unset.

**Run the backend** (`http://127.0.0.1:8080`)

```bash
# Embedded SQLite (zero external dependencies)
cargo run -p nextehr-server

# Or backed by PostgreSQL 16
NEXTEHR_DATABASE_URL=postgres://nextehr:nextehr_dev_pass@127.0.0.1:5432/nextehr cargo run -p nextehr-server
```

**Run the frontend** (`http://localhost:5173`)

```bash
cd frontend
npm ci
npm run dev
```

**Or run the full stack with Docker Compose** (PostgreSQL 16 + API + Vite frontend together)

```bash
docker compose up --build
```

**Sign in with the synthetic demo credentials.** The default `synthetic_only` mode seeds them automatically, alongside facilities `fac-main` and `fac-west`, pre-visit agendas, appointments, coverages, and David's superbill `sb-david-hf-1`.

| Workspace / Role | URL | Demo ID | Login Passcode | Step-Up PIN | Permitted Facilities |
|---|---|---|---|---|---|
| **Patient Health Vault** | `http://localhost:5173/patient` | `patient-maria-garcia`, `patient-marcus-vance`, `patient-david-chen` | `1234` | — | — |
| **Physician (`physician`)** | `http://localhost:5173/clinician`, `/pilot` | `clinician-demo-1` | `4829` | `7391` | `fac-main`, `fac-west` |
| **Nurse / MA (`nurse_ma`)** | `http://localhost:5173/clinician` | `nurse-demo-1` | `4829` | `6284` | `fac-main` |
| **Front Desk (`front_desk`)** | `http://localhost:5173/clinician` | `frontdesk-demo-1` | `4829` | `5173` | `fac-main` |
| **EHR Admin (`admin`)** | `http://localhost:5173/clinician`, `/pilot` | `admin-demo-1` | `4829` | `8492` | `fac-main`, `fac-west` |
| **Privacy Officer (`admin`)** | `http://localhost:5173/clinician`, `/pilot` | `admin-demo-2` | `4829` | `9513` | `fac-main`, `fac-west` |

## Architecture & Clinical Safety

Four layers. Requests flow down; nothing reaches storage without passing the deterministic kernel.

```mermaid
flowchart TB
    subgraph Surfaces["1 · Client and Agent Surfaces"]
        PatientUI["Patient Vault UI (/patient)"]
        ConsentUI["OAuth Consent UI (/oauth/consent)"]
        ClinicianUI["Clinician Workspace (/clinician)"]
        PilotUI["Pilot Console (/pilot)"]
        Agents["External AI Agents (MCP & OpenAI /v1)"]
    end

    subgraph Gateway["2 · Axum Gateway and Live PDP (nextehr-server)"]
        Headers["PHI Security Headers"]
        PDP["Auth and Consent PDP"]
        SSRF["Anti-SSRF Guard"]
        Routes["REST, OpenAI /v1 & Standards Routes"]
        MCP["rmcp: /mcp/patient and read-only /mcp/clinician"]
        ASR["Live Voice & OpenAI Whisper ASR"]
    end

    subgraph Kernel["3 · Deterministic Rust Kernel (nextehr-core + nextehr-safety)"]
        Snapshot["AuthorizedSnapshot Firewall"]
        Compiler["Bi-temporal FHIR Compiler"]
        Verifier["Citation and Red-Flag Verifier"]
        Safety["4-Valued Safety Engine"]
        WriteGate["Two-Phase Human Write Gate"]
    end

    subgraph Storage["4 · Encrypted Storage, External FHIR and Rails"]
        DB["PostgreSQL 16 + SQLite (AES-256-GCM)"]
        Audit["Zero-PHI HMAC-SHA256 Audit Ledger"]
        Fhir["HttpFhirStore and ES256 SMART Bulk"]
        Standards["HL7 IPS / C-CDA R2.1 / US Core 6.1"]
        Rails["US Clinical Rails"]
        LLM["BAA-Gated LLM Adapters"]
    end

    Surfaces --> Gateway
    Gateway --> Kernel
    Kernel --> Storage
```

### The five invariants

**1. 4-valued safety lattice and asymmetric `TrustTier` union**

Every order evaluates to `Pass` < `Warn` < `Indeterminate` < `Block`.

- Missing, uncoded, or quarantined evidence fails as `Indeterminate`.
- Self-reported and agent inputs can *raise* alerts but never clear clinician-verified baselines or freshness checks (`<= 180d`).
- The terminology behind every rule is pinned by a SHA-256 `TerminologyManifest`.

| Domain | Checks |
|---|---|
| Allergy | Beta-lactam R1 homology |
| Combination products | `COMBO_TABLE` expansion + cumulative APAP (`> 4000 mg/day`) |
| Interactions | DDIs and QTc stacking |
| Renal | UCUM molar/mass renal clearance (`CKD-EPI 2021` + `Cockcroft-Gault`) |
| Hepatic | Hepatic impairment (`APAP <= 2000 mg/day`) |
| Populations | Pregnancy/lactation, pediatric `mg/kg/day`, AGS Beers + ACB |
| Labs and vitals | `Na+ < 130`, `Plt < 50`, `SBP < 90` |
| Opioids | CDC 2022 Opioid MME (`>= 50` / `>= 90`) |
| Pharmacogenomics | CPIC PGx (`CYP2C19`, `CYP2D6`, `HLA-B*5701`, `HLA-B*1502`, `TPMT`) |
| Discontinuation | Withdrawal guards |

**2. Two-phase human write gate (`safety_readset_sha256` TOCTOU lock)**

- Proposals stage as `PendingReview`.
- Signing mints `VerifiedHumanClinician` from verified JWT claims.
- The kernel re-verifies `safety_readset_sha256` inside an exclusive lock and returns `409 Conflict` on any chart drift.
- `Block` overrides in `live_phi` require a single-use step-up PIN challenge.
- FHIR resources, `Provenance`, and zero-PHI HMAC audit rows are written atomically.

**3. `42 CFR Part 2` & `GDIS` compile-time firewall (`AuthorizedSnapshot`)**

- `compile_chart` accepts only `&AuthorizedSnapshot`, never a raw `Vec<StoredResourceEnvelope>`.
- Sensitive categories (`42CFRPART2`, `ETH`, `HIV`, `SDV`, `GDIS`) and notes are default-deny.
- Lexicon inference catches unlabeled sensitive data (e.g., `Buprenorphine`, `CYP2C19`); withheld data surfaces only as a non-disclosing `PartialRecordWithheld`.
- Cohort queries (`POST /api/v1/clinician/cohort-query`) enforce a general-only firewall: `422 sensitive_code_cohort_unsupported` with zero count fields, and coarse `"0" | "<11" | ">=11"` bucketing.

**4. Dual-engine envelope encryption and crypto-shredding**

- A compile-enforced `EhrBackend` trait spans SQLite and PostgreSQL 16 (`BIGINT` DDL, `pg_advisory_xact_lock`, `rustls` TLS in `live_phi`), with SHA-256 migrations `v001`–`v004`.
- Per-patient AES-256-GCM DEKs with immutable AAD binding.
- Secretless `MultiVersionKeyRing` rotation with a boot canary.
- Append-only HKDF-HMAC chart amendments, protected by SQL `UPDATE` / `DELETE` / `TRUNCATE` triggers.
- Crypto-shredding (`shred_patient_vault`) leaves `0` residual PHI rows while the zero-PHI HMAC audit chain stays verifiable.

**5. `4 × 14` RBAC and multi-facility ABAC**

- Every route registers through `TypedRouterBuilder::route_with_perm`.
- Four roles (`Physician`, `NurseMa`, `FrontDesk`, `Admin`) across 14 permissions.
- `X-Facility-Id` facility membership is enforced (`403 facility_not_permitted`).
- `FrontDesk` sees clinical reasons masked.
- Each staff member has a dedicated step-up PIN.

## AI Agents (MCP) & Standards Interop

### MCP Authorization `2026-07-28` over Streamable HTTP

| Endpoint | Access | Authorization |
|---|---|---|
| `/mcp/patient` | The patient's own vault, with consent via the `/oauth/consent` UI | OAuth 2.1 + PKCE (`S256`) + Client ID Metadata Documents (CIMD), RFC 9207 `iss`, RFC 8707 `resource` audience binding, 1-click revocation |
| `/mcp/clinician` | Strictly read-only: `list_patients`, `get_patient_chart` (bi-temporal `as_of`), `evaluate_medication_order`, `get_security_posture` | 4-hour audience-bound tokens from `POST /api/v1/auth/clinician/mcp-token` |

The clinician endpoint exposes zero write or signing tools. An agent can read and evaluate; only a human can commit.

**Patient Personal Health Vault (`/mcp/patient`)** — sign in at `/patient`, mint a scoped token in **Connect AI Agent (MCP)** (or authorize an OAuth 2.1 client via `/oauth/authorize` + `/oauth/consent`), and configure your MCP client:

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

**Strictly Read-Only Clinician Copilot (`/mcp/clinician`)** — sign in at `/clinician` and mint a 4-hour audience-bound token via `POST /api/v1/auth/clinician/mcp-token`:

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

Inspect either endpoint interactively:

```bash
npx @modelcontextprotocol/inspector http://127.0.0.1:8080/mcp/patient
```

### OpenAI-Compatible `/v1`, Live ASR & Bring Your Own Agents

NextEHR exposes OpenAI-compatible `/v1` APIs over the **same** deterministic consent firewall, `42 CFR Part 2` default-deny boundary, facility ABAC, and zero-auto-commit human sign-off rules — so you can bring **Claude Desktop, Cursor, OpenAI Agents SDK, ChatGPT MCP (`type: "mcp"`), or any OpenAI SDK client** (Python/JS) without weakening safety:

| Surface / Endpoint | Caller & Policy Boundary | Capabilities |
|---|---|---|
| `GET /v1/models` | Staff JWT (`ViewClinicalChart`), Clinician MCP JWT, or Patient MCP Grant | Lists role/consent-scoped models (`nextehr-clinician-copilot`, `nextehr-whisper-asr`, or `nextehr-patient-companion`) |
| `POST /v1/chat/completions` | Same caller PDP (`FrontDesk` -> `403`, unauth -> `401`, revoked Patient grant -> `401`) | Read-only grounded JSON & SSE (`stream: true`) completions with `[cite:...]` verification and `safety_readset_sha256`; `auto_commit: false` |
| `POST /v1/audio/transcriptions` | Staff JWT (`ViewClinicalChart`) + **422 Recording Consent Gate** + facility ABAC | Transcribes multipart or raw encounter audio (`json`, `verbose_json`, `text`) through configured `AsrProvider` + zero-PHI audit |
| `GET /api/v1/agents/openai-tools` | Staff/Clinician MCP JWT or Patient MCP Grant | Role/consent-filtered OpenAI Function-Calling tool schemas (1:1 parity with MCP tools) + copy-ready OpenAI Responses `type: "mcp"` & `/v1` SDK configs |
| `POST /api/v1/agents/openai-tools/call` | Staff/Clinician MCP JWT or Patient MCP Grant | Executes OpenAI function tool calls (`{name, arguments}` or `{id, function}`) through the same RBAC/ABAC/Part 2 PDP with `auto_commit: false` and zero-PHI `OPENAI_TOOL_*` audit |

The Clinician Cockpit and Patient Vault **AI & MCP control** tabs generate one-click configs across **MCP (Claude / Cursor)**, **OpenAI Responses / Agents SDK**, and **OpenAI SDK (`/v1`)**:

```python
from openai import OpenAI

# Read-only grounded clinician copilot + Whisper audio transcription
client = OpenAI(
    base_url="http://127.0.0.1:8080/v1",
    api_key="<YOUR_CLINICIAN_MCP_OR_STAFF_JWT>",
    default_headers={"X-Facility-Id": "fac-main", "X-Patient-Id": "patient-maria-garcia"},
)
resp = client.chat.completions.create(
    model="nextehr-clinician-copilot",
    messages=[{"role": "user", "content": "Review renal labs and active medications"}],
)
```

Or run the zero-dependency runnable demos against a live local server:

```bash
python3 examples/openai_agent_demo.py
bash examples/mcp_and_openai_smoke.sh
```

Outbound LLM & ASR adapters also accept any OpenAI-compatible server — including keyless local servers (`Ollama`, `vLLM`, `Faster-Whisper`, `whisper.cpp`) via `NEXTEHR_LLM_BASE_URL` / `NEXTEHR_ASR_BASE_URL` or standard `OPENAI_BASE_URL` — while refusing `NEXTEHR_DATA_CLASS=live_phi` unless explicitly marked BAA-eligible (`NEXTEHR_LLM_BAA_ELIGIBLE=true` / `NEXTEHR_ASR_BAA_ELIGIBLE=true`).

### Healthcare standards

| Standard | What NextEHR implements |
|---|---|
| **FHIR R4** | US Core 6.1 validator + `modifierExtension` quarantine |
| **HL7 C-CDA R2.1** | Bidirectional XML: `import-ccda` with XXE rejection + `export-ccda` |
| **HL7 IPS (ISO 27269)** | Bundles across `US Core`, `India ABDM`, and `EU EHDS` |
| **SMART** | App Launch v2.2.0; `ring` P-256/ES256 Backend Services Bulk `$export` (`/.well-known/jwks.json`, `POST /api/v1/fhir/bulk/pull-export`) |
| **ANSI X12 837P** | Pure-Rust `005010X222A1` with a `42 CFR Part 2` claim guard (`409 part2_tpo_consent_required`, `F17` tobacco exemption) |
| **Apple Health** | Clinical Records JSON import |

### Live sandboxes

```bash
# External FHIR server: Helios HFS
docker compose --profile fhir up -d helios-hfs
NEXTEHR_FHIR_BASE_URL=http://127.0.0.1:8085 NEXTEHR_FHIR_VENDOR=helios_hfs cargo run -p nextehr-server

# SMART App Launch against the SMART Health IT sandbox
NEXTEHR_SMART_ALLOWED_ISSUERS=https://launch.smarthealthit.org/v/r4/fhir cargo run -p nextehr-server
```

## Verification & Deep Reference

Every claim above is backed by a test you can run.

- **87/87 workspace unit tests**: `51` in `nextehr-core`, `6` in `nextehr-safety`, `30` in `nextehr-server`.
- **20/20 evaluation gates (`138/138` SQLite checks, or `155/155` checks with PostgreSQL 16 parity)** across embedded SQLite and PostgreSQL 16.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
NEXTEHR_REQUIRE_POSTGRES=1 \
  NEXTEHR_TEST_POSTGRES_URL=postgres://nextehr:nextehr_dev_pass@127.0.0.1:5432/nextehr \
  cargo run --locked -p nextehr-eval
cd frontend && npm run build
NEXTEHR_DB_PATH=:memory: cargo run --locked -p nextehr-server -- --verify-audit
cargo run --locked -p nextehr-server -- --healthcheck   # or `nextehr-server --healthcheck` inside Docker
```

<details>
<summary><strong>20-Gate Evaluation Suite (155/155 Checks on SQLite + PostgreSQL 16)</strong></summary>

<br>

Gate definitions and assertions live in [`crates/nextehr-eval/src/main.rs`](crates/nextehr-eval/src/main.rs).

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
| **Gate 14** | Cockpit Safety Simulator (`6/6`) | `POST /api/v1/clinician/safety/simulate` fails closed (`401` unauth / patient JWT / share-session, `400` invalid input, `404` unknown patient), bit-for-bit HTTP ↔ kernel parity (severity, rule IDs, readset & terminology SHA-256, policy version), cockpit presets (Amoxicillin / Ibuprofen `COND-NSAID-CKD` / Metformin Block, Ceftriaxone not Block), zero proposal/envelope/pilot mutation, exact zero-PHI `CLINICIAN_SAFETY_SIMULATION` audit rows, `nextehr-safety-v1.0.0` alignment & staged simulated Block → `422` without override |
| **Gate 15** | EHR Workflows & Care Gaps (`6/6`) | Fail-closed `401`/`404` guards across worklist, care-gaps & direct-entry writes; physiologic vitals validation + `°F -> Cel` UCUM normalization (`HeartRate`/`Spo2`/`Temperature`); NKDA/RxNorm allergy & SNOMED problem entry with `409` contradiction locks; proposal reject lifecycle + TOCTOU readset staleness `409` + zero-PHI HMAC audits; `patient-david-chen` HFrEF + `CYP2C19 *2/*2` clopidogrel PGx Block & signed notes; deterministic worklist/care-gaps & `v1.0.0` alignment |
| **Gate 16** | Modern EHR & HTI-1 Suite (`8/8`) | Fail-closed authz/Share/malformed-JSON guards across all 13 modern EHR endpoints; AES-256-GCM `enc:v1:` In Basket + red-flag `Stat` patient messaging + critical-lab sign-off + `stage_refill` two-phase `Block`; DAPT `422` discontinuation guard + atomic Maria Metformin `v2` stop clearing Block/gap + TOCTOU `409` invalidation; 5 governed SmartSets + `ServiceRequest` CPOE + 7-day duplicate `409` + HIV/Psychiatry order default-deny firewall; `CHA₂DS₂-VASc`/`VA`, `HAS-BLED`, `KDIGO G4` discordance, `CG vs CKD-EPI` & `4-Pillar HFrEF` poisoning immunity + `Immunization` senior gap closure; 2021+ AMA E/M MDM (`99215`/`99214`/`99213`), Part 2 TPO-gated `F11.20` & Prior Auth packets; audience-bound I-PASS/AVS zero-leak Share redaction; ONC HTI-1 `45 CFR 170.315(b)(11)` DSI cards & In Basket crypto-shredding completeness (`0` residual rows) |
| **Gate 17** | Standard EHR, `4 × 14` RBAC & PG16 Parity (`18/18` — `9` SQLite + `9` PG16) | Dual-pass SQLite + isolated PostgreSQL 16 schema verification: `v001`–`v004` SHA-256 migrations, pinned Maria/David/Worklist invariants & `0` sensitive index rows; exhaustive `4 × 14` RBAC matrix, `X-Facility-Id` `403 facility_not_permitted`, `FrontDesk` reason masking & `/mcp/clinician` audience/tool filtering; 20-way concurrent slot-booking race (`1 × 201` + `19 × 409` zero-PHI), `Idempotency-Key` replay & idempotent `start-visit`; registration, USCDI `PATCH` (`412`), coverage, smoking (`72166-2`), GINA `BRCA` FMH & full-DB `0`-plaintext scan; latest-value cohort search, `422` sensitive-code zero-count guard, `COHORT_RESULT_DISCLOSED` audit & `"<11"` withheld bucket; server-escalate-only UCUM results → `Stat` In Basket & HKDF-HMAC `chart_amendments` + `UPDATE`/`DELETE`/`TRUNCATE` triggers; superbills, `409` Part 2 guard (`F11.20`/`H0020`), `F17.210` tobacco exemption, `422` delimiter guard & 105-char `ISA` X12 837P (`Loop 2000C`); dual-control Admin step-up shred, anti-resurrection (`401`/`410`) & schema shred meta-test; secretless `rotate-kek`, boot canary fast-fail on missing KEK, reopen durability & 50-way concurrent PG16 audit chain smoke |
| **Gate 18** | Patient-Clinician Conversation Studio & PG16 Parity (`16/16` — `8` SQLite + `8` PG16) | Dual-pass SQLite + isolated PostgreSQL 16 schema verification: `v001`–`v004` (`v004_conversation_studio`) SHA-256 migrations & schema shred table coverage; AES-256-GCM encrypted `GET/POST /api/v1/patient/{id}/visit-agenda` persistence (`0` plaintext columns) & cross-patient `403` isolation; `GET .../conversation/context` agenda, 64-hex `safety_readset_sha256` & simulated encounter scripts; live `POST .../conversations/analyze` catching `Amoxicillin` + `Ibuprofen` `Block`, `hydrALAZINE`/`hydrOXYzine` ISMP LASA Tall-Man warning, `Warfarin` discontinuation `WithdrawalRisk`, `42 CFR Part 2` `Buprenorphine` auto-redaction, `0`-unsupported-claim Linked-Evidence SOAP, reading-grade PVS & acute chest-pain spoken Red-Flag banner; `POST .../conversations` `422` recording-consent gate, encrypted session persistence & zero-PHI HMAC audit chain; `POST .../publish-pvs` `422` → `200` Teach-Back gate & `GET /api/v1/patient/{id}/visit-summaries` scrubbed PVS with `Avoid` rows & `0` Part 2 leakage; `FrontDesk` RBAC `403` across all 4 clinician conversation routes & cross-facility ABAC (`fac-north`/`fac-west` → `403`); patient vault crypto-shredding purging `patient_visit_agendas` & `encounter_conversations` (`0` residual rows, `410 Gone` anti-resurrection) |
| **Gate 19** | Live Voice ASR & Bidirectional OpenAI `/v1` Compatibility (`6/6`) | `OpenAiWhisperAsr` real RFC 7578 multipart upload (keyless local + `verbose_json` segments), `LivePhi` non-BAA refusal (`BaaRequiredForLivePhi`) & SSRF private-IP block; `POST /api/v1/clinician/patients/{id}/conversations/transcribe` `422` recording-consent gate, `403` `FrontDesk`/facility ABAC, spoken `Amoxicillin` + `Ibuprofen` `Block` alerts & zero-PHI `CONVERSATION_AUDIO_TRANSCRIBED` audit row; OpenAI `POST /v1/audio/transcriptions` (`401`/`422`/`200`); `GET /v1/models` & `POST /v1/chat/completions` (JSON + SSE `stream: true`, grounded `[cite:...]` narrative, `0` proposals); Patient MCP token on `/v1/chat/completions` enforcing `42 CFR Part 2` withhold, red-flag escalation & 1-click revocation (`401`); role-filtered `GET /api/v1/agents/openai-tools` (`Physician:4`, `NurseMa:2`, `FrontDesk:403`) + OpenAI Responses `type: "mcp"` & keyless `OpenAiCompatibleProvider` |
| **Gate 20** | OpenAI Tool Exec, Bilingual PVS & Streaming (`6/6`) | `POST /api/v1/agents/openai-tools/call` enforcing Clinician RBAC (`Physician:200`, `NurseMa` read-only/`403` order, `FrontDesk:403`, facility `403`, `0` proposals); Patient MCP grant on `/openai-tools/call` enforcing `42 CFR Part 2` withhold, `Ibuprofen` `Block`, IPS `Bundle`, `get_visit_notes` `403`, observation write & revocation (`401`); Spanish (`es`) `PatientVisitSummary` localization with `"Resumen de su visita"`, `"Evitar"`, `"911"`, & zero Part 2 leak; rolling chunked audio streaming merging `existing_utterances_json` into monotonic `utt-1..utt-N` with cumulative `Amoxicillin` + `Ibuprofen` `Block`; public-repo `examples/`, screenshots & docs integrity; zero-PHI HMAC-SHA256 audit chain across all operations |

</details>

<details>
<summary><strong>Environment Variables Reference (35 Server + 1 Frontend Variables)</strong></summary>

<br>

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
| `NEXTEHR_LLM_PROVIDER` | deterministic mock | Optional `openai`, `anthropic`, or `gemini` when a key or custom base URL (`NEXTEHR_LLM_BASE_URL` / `OPENAI_BASE_URL`) is set. |
| `NEXTEHR_LLM_API_KEY` | unset | API key for the selected LLM provider (falls back to `OPENAI_API_KEY` for OpenAI-compatible mode; optional for keyless local Ollama/vLLM). |
| `NEXTEHR_LLM_BASE_URL` | provider default | Optional custom base URL (falls back to `OPENAI_BASE_URL`; enables keyless local OpenAI-compatible LLMs such as `http://127.0.0.1:11434/v1`). |
| `NEXTEHR_LLM_MODEL` | provider default | Optional model identifier override (`gpt-4o-mini`, `llama3.1`, `claude-sonnet-4-5`, `gemini-2.5-flash`). |
| `NEXTEHR_LLM_BAA_ELIGIBLE` | `false` | Must be `true` to permit remote LLM calls when `NEXTEHR_DATA_CLASS=live_phi`. |
| `NEXTEHR_ASR_PROVIDER` | `deterministic` (auto `openai` when key/URL set) | Speech-to-text adapter: `deterministic` (transcript/browser dictation fallback) or OpenAI-compatible Whisper (`openai`). |
| `NEXTEHR_ASR_API_KEY` | unset | Optional API key for the ASR provider (falls back to `OPENAI_API_KEY`; optional for keyless local Whisper servers). |
| `NEXTEHR_ASR_BASE_URL` | `https://api.openai.com/v1` (when key set) | Optional OpenAI-compatible ASR base URL (falls back to `OPENAI_BASE_URL`, e.g. `http://127.0.0.1:8000/v1` for Faster-Whisper or whisper.cpp). |
| `NEXTEHR_ASR_MODEL` | `whisper-1` | ASR model passed to `/v1/audio/transcriptions` (e.g., `whisper-1`, `Systran/faster-whisper-small`). |
| `NEXTEHR_ASR_LANGUAGE` | unset | Optional ISO-639-1 default spoken language hint (e.g., `en`, `es`). |
| `NEXTEHR_ASR_BAA_ELIGIBLE` | `false` | Must be `true` to permit audio transcription calls when `NEXTEHR_DATA_CLASS=live_phi`. |
| `OPENAI_API_KEY` | unset | Standard OpenAI-compatible API key fallback shared by LLM and Whisper ASR providers when provider-specific keys are unset. |
| `OPENAI_BASE_URL` | unset | Standard OpenAI-compatible base URL fallback shared by LLM and Whisper ASR providers. |
| `NEXTEHR_PHOTON_URL` | unset | Optional Photon Health eRx GraphQL endpoint (pairs with `NEXTEHR_PHOTON_TOKEN`; uses `SandboxErxRail` when unset). |
| `NEXTEHR_PHOTON_TOKEN` | unset | Bearer token for `NEXTEHR_PHOTON_URL`. |
| `NEXTEHR_FHIR_BASE_URL` | unset | Optional remote FHIR R4 base URL (e.g., `http://127.0.0.1:8085`). |
| `NEXTEHR_FHIR_VENDOR` | `helios_hfs` | `helios_hfs`, `medplum`, `epic_smart`, `oracle_smart`, or `generic_fhir_r4`. |
| `NEXTEHR_FHIR_TOKEN` | unset | Optional Bearer token for authenticated remote FHIR R4 sync (`NEXTEHR_FHIR_BASE_URL`). |
| `NEXTEHR_HEALTHCHECK_URL` | `http://127.0.0.1:8080/api/v1/health` | Target URL probed by `nextehr-server --healthcheck`. |
| `VITE_API_PROXY_TARGET` | `http://127.0.0.1:8080` | Frontend Vite dev-proxy target for `/api`, `/mcp`, `/.well-known`, `/oauth`, and `/auth`. |

</details>

## Repository Structure

```text
NextEHR/
├── crates/
│   ├── nextehr-core/      # AuthorizedSnapshot firewall, bi-temporal FHIR compiler, citation verifier
│   ├── nextehr-safety/    # 4-valued deterministic safety engine
│   ├── nextehr-server/    # Axum gateway, PDP, REST, OpenAI /v1 & ASR, rmcp MCP endpoints
│   └── nextehr-eval/      # 20-gate evaluation suite (155/155 checks)
├── examples/              # Runnable zero-dependency OpenAI SDK & MCP demos
├── docs/screenshots/      # Product screenshots (2880×1800)
├── frontend/              # React 19 + Vite workspaces
├── website/               # Static product website
├── .github/workflows/     # CI
├── Cargo.toml
├── Dockerfile
├── docker-compose.yml
├── CONTRIBUTING.md
├── SECURITY.md
└── LICENSE
```

## Roadmap

**Today · Open Clinical OS**

- Conversation Studio with live voice capture, audio upload, OpenAI Whisper-compatible ASR, and linked-evidence notes.
- OpenAI-compatible `/v1` APIs (`models`, `chat/completions`, `audio/transcriptions`) alongside Streamable HTTP MCP (`/mcp/patient`, `/mcp/clinician`).
- Clinical Cockpit with verified risk calculators.
- Personal Health Vault with FHIR / C-CDA / IPS import and export.
- Deterministic safety rules.
- Apache-2.0, on synthetic data. Not yet ONC-certified or cleared as SaMD.

**Next · Clinical Pilots & Real-Time Diarization**

- Low-latency streaming WebSocket ASR with multi-speaker acoustic diarization.
- Specialty encounter templates.
- Visit summaries in the patient's own language.
- Live hospital FHIR exchange.
- Cloud KMS/HSM `KeyProvider` adapters, X12 270/271 & 835, and Da Vinci `CRD` / `DTR` / `PAS`.

**Horizon · Certified Care Infrastructure**

- Independent HIPAA hardening and BAA readiness.
- ONC certification pathway.
- Clinician-governed safety rules.
- Open, lifelong, patient-owned records.

## Contributing, Security & License

- **Contributing:** read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request.
- **Security:** report vulnerabilities through the process in [`SECURITY.md`](SECURITY.md), not public issues.
- **License:** [Apache-2.0](LICENSE).

<div align="center">

**The conversation is the chart.**

</div>
