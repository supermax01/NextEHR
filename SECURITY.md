# Security Policy

## Scope & Clinical Disclaimer

NextEHR `v1.0.0` is an **experimental, synthetic-data reference architecture** for a clinician-in-the-loop Electronic Health Record, patient-clinician Conversation Studio, and patient-owned Personal Health Vault. It is **not** a certified EHR (ONC HTI-1/g(10)), **not** cleared as Software as a Medical Device (SaMD), and **must not** be used for live patient care or real Protected Health Information (PHI) without independent legal, security, HIPAA/BAA, and clinical validation.

## Built-In Security & Safety Controls

- **Fail-Closed Encryption at Rest**: Per-patient AES-256-GCM Data Encryption Keys (DEKs) wrapped with a Master KEK (`EnvelopeCipher`), with strict AAD binding across resource identity, version, and `TrustTier`. Proposals are encrypted under the patient DEK.
- **Crypto-Shredding & Immutable Audit Ledger**: Destroying a patient's DEK permanently renders encrypted clinical envelopes and proposals unreadable while preserving an HMAC-SHA256 hash-chained, zero-PHI audit ledger.
- **Deny-by-Default Authentication**: Clinician, Patient Owner, Read-Only Share Session (`POST`-only passcode redemption), and OAuth 2.1 PKCE S256 + RFC 8707 MCP grants are strictly scoped and verified server-side.
- **Two-Phase Human Write Gate**: No LLM output or untrusted client payload can auto-commit clinical orders; commits bind to a chart-wide `safety_readset_sha256`, require signed clinician JWT claims, and enforce `Block` override justification.
- **`live_phi` Production Guardrails**: Setting `NEXTEHR_DATA_CLASS=live_phi` refuses non-BAA LLM and ASR providers (`NEXTEHR_LLM_BAA_ELIGIBLE=true` / `NEXTEHR_ASR_BAA_ELIGIBLE=true`), requires SSL/TLS (`rustls`) PostgreSQL connections when configured, and refuses startup unless distinct `>= 32`-byte values are supplied for `NEXTEHR_AUDIT_HMAC_KEY`, `NEXTEHR_MASTER_KEK`, and `NEXTEHR_JWT_SECRET`.
- **Fail-Closed Recording Consent & OpenAI `/v1` Parity**: Voice audio transcription (`/api/v1/clinician/patients/{id}/conversations/transcribe` and `/v1/audio/transcriptions`) enforces explicit `consent_acknowledged` + `state_notice_ack` (`422` otherwise) and SSRF DNS pinning; `/v1/chat/completions` and `/api/v1/agents/openai-tools` enforce identical `AuthorizedSnapshot` / `42 CFR Part 2` / RBAC / facility ABAC / zero-auto-commit policies as `/mcp/patient` and `/mcp/clinician`.

## Reporting a Vulnerability

If you discover a security or patient-safety vulnerability, please **do not** open a public issue with exploit details. Instead, use GitHub's **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability") or contact the maintainers privately with reproduction steps and impact details.
