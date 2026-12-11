# Contributing to NextEHR

Thank you for contributing to NextEHR — an open-source, clinician-in-the-loop Electronic Health Record and Patient Health Vault built around the patient-clinician conversation, a deterministic Rust clinical safety kernel, React 19 workspaces, Streamable HTTP MCP servers, and OpenAI-compatible `/v1` & ASR adapters.

## Architecture Principles (Required for All PRs)

Before opening a pull request, please ensure your changes preserve NextEHR's core safety and privacy invariants:

1. **Deterministic Safety Over Probabilistic Output**: Never delegate clinical safety decisions (drug-allergy checks, DDIs, QTc stacking, pregnancy/pediatric rules, renal adjustments, dose caps, citation grounding, or write-gate commits) to an LLM. All safety enforcement belongs deterministically in `nextehr-core` and `nextehr-safety`.
2. **Pre-Compilation Consent Firewall**: External MCP agents and Doctor Share links must always pass through `authorize_snapshot` (`AuthorizedSnapshot`) before `compile_chart` runs. Sensitive categories (`42CFRPART2`, behavioral health, HIV/STI, reproductive, genetic) and unstructured notes remain default-deny.
3. **Asymmetric Trust Tiers**: Patient self-reported or unverified inputs must never overwrite or suppress clinician-verified allergies, pregnancy markers, weights, renal labs, or active conditions in clinical safety decisions.
4. **No SSRF, Open Redirects, or Raw PHI Leakage**: External HTTP requests (`CIMD`, SMART discovery/token exchange, remote FHIR, OpenAI/Whisper ASR) must route through `ssrf.rs` (`validate_and_resolve_url`, bounded JSON reads, `Policy::none()`), and audit events must stay zero-PHI.
5. **No New Unaudited Dependencies**: Keep `Cargo.lock` consistent so `cargo test --workspace --locked` and `cargo run --locked -p nextehr-eval` pass cleanly in CI.

## Local Development Setup

### Prerequisites

- Rust toolchain (`1.85+`, Edition 2024)
- Node.js `20+` / `22+` and `npm`

### Running the Full Test & Evaluation Suite

```bash
# 1. Verify formatting & zero Clippy warnings
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. Run workspace unit tests (87/87)
cargo test --workspace --locked

# 3. Run the 20-gate clinical safety, privacy, cryptography, voice/ASR & OpenAI/MCP eval harness
cargo run --locked -p nextehr-eval

#    Include PostgreSQL 16 parity for Gates 17-18 (155/155 checks total)
NEXTEHR_REQUIRE_POSTGRES=1 \
  NEXTEHR_TEST_POSTGRES_URL=postgres://nextehr:nextehr_dev_pass@127.0.0.1:5432/nextehr \
  cargo run --locked -p nextehr-eval

# 4. Verify frontend TypeScript & Vite production build
cd frontend && npm ci && npm run build
```

All 20 evaluation gates (`138/138` SQLite checks, or `155/155` checks with PostgreSQL 16 parity), formatting/Clippy checks, and `87/87` workspace unit tests must pass without regressions before merging.

## Reporting Security Issues

Do **not** open public GitHub issues for security vulnerabilities. Please follow the coordinated disclosure instructions in [SECURITY.md](SECURITY.md).

## License

By contributing to NextEHR, you agree that your contributions will be licensed under the [Apache License, Version 2.0](LICENSE).
