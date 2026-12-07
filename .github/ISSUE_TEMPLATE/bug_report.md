---
name: Bug report
about: Report a bug in NextEHR (clinical safety kernel, consent firewall, OAuth/MCP, SMART launch, or UI)
title: "[Bug]: "
labels: bug
---

## Summary
A clear and concise description of what happened vs. what you expected.

## Component
- [ ] `nextehr-core` (FHIR compiler, UCUM, consent firewall, lexicon, IPS/US Core)
- [ ] `nextehr-safety` (DDI/allergy/renal/QTc/pregnancy/pediatric rules, two-phase write gate)
- [ ] `nextehr-server` (Axum API, OAuth 2.1 CIMD/PKCE, SMART on FHIR, SQLite envelope store, MCP)
- [ ] `nextehr-eval` (Eval gates & synthetic stress corpus)
- [ ] `frontend` (React Patient Vault / Clinician Copilot / OAuth Consent UI)

## Steps to Reproduce
1. Environment / configuration (`NEXTEHR_DATA_CLASS`, remote FHIR vendor, browser/OS)
2. Request or action taken
3. Observed error, status code, or unexpected behavior

## Synthetic Data Only
> [!CAUTION]
> **Never paste real Protected Health Information (PHI), patient names, DOBs, MRNs, or API credentials into GitHub issues.** Use synthetic FHIR R4 payloads only.
