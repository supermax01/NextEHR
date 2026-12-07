# NextEHR

**A headless, AI-native clinical operating system and patient-owned Personal Health Vault — built with a deterministic Rust FHIR/safety kernel, Streamable HTTP MCP server, and a zero-chrome clinician sidecar.**

> [!WARNING]
> **Prototype / Non-Clinical Software Disclaimer**  
> NextEHR v0.1 is an open-source research and architecture prototype tested on synthetic data. It is **not** ONC-certified, **not** cleared as Software as a Medical Device (SaMD), and **not** intended for live clinical care or production Protected Health Information (PHI) without independent security, regulatory, HIPAA/BAA, and clinical validation.

---

## Why NextEHR?

Traditional EHRs trap longitudinal patient data in monolithic databases behind 40-tab clinical UIs designed for billing clicks instead of clinical reasoning or patient agency. NextEHR splits the stack into two decoupled surfaces over one deterministic Rust kernel:

1. **Patient Personal Health Vault (Web App + `/mcp/patient`)**:
   - **OAuth 2.1 + PKCE (`S256`) & RFC 8707 audience binding** so patients can connect personal AI assistants (Claude, ChatGPT, or custom agents) over **Streamable HTTP MCP**.
   - **Consent Firewall (`AuthorizedSnapshot`)**: Consent filtering executes *before* clinical compilation; sensitive categories (42 CFR Part 2, behavioral, HIV/STI, reproductive, genetic) and unstructured notes default to **deny**.
   - **Passcode-Protected Doctor Share Links**: Zero-PHI metadata on `GET`, `POST`-only passcode redemption, read-only clinician access, and immediate revocation.
   - **Non-SaMD Record Companion**: Provenance-grounded explanations (`[cite:Type/id#version]`) with automated red-flag escalation.
   - **Right to Delete (Crypto-Shredding)**: Destroying a patient's AES-256-GCM Data Encryption Key permanently renders vault records unreadable while keeping the zero-PHI HMAC-SHA256 audit ledger verifiable.

2. **Zero-Chrome Clinician Sidecar**:
   - **Persistent Safety Strip**: Sticky top bar surfacing patient identity, code status, allergy status, verified renal function (`eGFR` / `CrCl` / `SCr`), and `PartialRecordWithheld` warnings.
   - **Ephemeral Clinical Cards**: Natural-language command bar and ambient encounter extractor (with explicit Drug/Dose Read-Back confirmation) materialize only the cards and citations needed for the current question.
   - **Two-Phase Human Write Gate**: AI or client payloads can never auto-commit orders. Signing verifies a fresh `ClinicianClaims` JWT, binds to a chart-wide `safety_readset_sha256` TOCTOU lock, and enforces step-up justification on `Block` hazards across a 4-valued safety lattice (`Pass`, `Warn`, `Indeterminate`, `Block`).

---

## Architecture

```text
NextEHR/
├── crates/
│   ├── nextehr-core/     # Consent firewall, bi-temporal FHIR compiler, UCUM normalization,
│   │                     # IPS (ISO 27269) packs, US Core 6.1 validator, citation verifier, micro-lexicon
│   ├── nextehr-safety/   # Deterministic DDI/allergy/renal/dose rules & two-phase write gate
│   ├── nextehr-server/   # Axum REST + rmcp Streamable HTTP MCP server, OAuth 2.1 PKCE, JWT auth,
│   │                     # SQLite + AES-256-GCM envelope store, HMAC audit chain, HttpFhirStore (R4), LLM providers
│   └── nextehr-eval/     # 8-gate clinical safety, privacy, cryptography & live FHIR integration harness
└── frontend/             # React 19 + TypeScript + Vite SPA (/patient, /clinician, /share/:id, /pilot)
```

---

## Quickstart (Local Development)

### Prerequisites
- Rust toolchain (`1.85+` / Edition 2024; project built with Rust 1.99)
- Node.js `20+` / `22+` and `npm`

### 1. Run the Backend (`127.0.0.1:8080`)
```bash
cargo run -p nextehr-server
```
On first startup in `synthetic_only` mode (the default), NextEHR seeds two synthetic US patients (`patient-maria-garcia`, `patient-marcus-vance`) and demo login accounts into `nextehr.db`:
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

## Running Tests & the 8-Gate Safety Evaluation

```bash
# Workspace unit tests
cargo test --workspace

# 8-gate safety, consent, encryption, IPS, and FHIR round-trip evaluation harness
cargo run -p nextehr-eval

# Frontend typecheck & production bundle
cd frontend && npm run build
```

### Live External FHIR R4 Sandbox (Helios HFS)

You can connect NextEHR to a real external FHIR R4 server such as [Helios HFS](https://github.com/HeliosSoftware/hfs):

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
| `NEXTEHR_DATA_CLASS` | `synthetic_only` | `synthetic_only` or `live_phi`. In `live_phi`, non-BAA LLM providers are refused and all 3 secrets below are required to be distinct and `>= 32` bytes. |
| `NEXTEHR_DB_PATH` | `nextehr.db` | SQLite database path (or `:memory:`). |
| `NEXTEHR_ADDR` | `127.0.0.1:8080` | Bind address for the HTTP/MCP server. |
| `NEXTEHR_PUBLIC_BASE_URL` | `http://127.0.0.1:8080` | Public origin used in CORS allowlisting & OAuth metadata. |
| `NEXTEHR_JWT_SECRET` | dev fallback (synthetic only) | HS256 signing key (`>= 32` bytes required in `live_phi`). |
| `NEXTEHR_MASTER_KEK` | dev fallback (synthetic only) | Master Key Encryption Key for wrapping per-patient AES-256-GCM DEKs. |
| `NEXTEHR_AUDIT_HMAC_KEY` | dev fallback (synthetic only) | HMAC-SHA256 key for hash-chaining zero-PHI audit events. |
| `NEXTEHR_LLM_PROVIDER` | deterministic mock | Optional `openai`, `anthropic`, or `gemini` when `NEXTEHR_LLM_API_KEY` is set. |
| `NEXTEHR_LLM_API_KEY` | unset | API key for the selected LLM provider. |
| `NEXTEHR_LLM_BAA_ELIGIBLE` | `false` | Must be `true` to permit remote LLM calls when `NEXTEHR_DATA_CLASS=live_phi`. |
| `NEXTEHR_FHIR_BASE_URL` | unset | Optional remote FHIR R4 base URL (e.g., `http://127.0.0.1:8085`). |
| `NEXTEHR_FHIR_VENDOR` | `helios_hfs` | `helios_hfs`, `medplum`, `epic_smart`, `oracle_smart`, or `generic_fhir_r4`. |

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
