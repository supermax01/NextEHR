#!/usr/bin/env bash
set -euo pipefail

BASE="${NEXTEHR_URL:-http://127.0.0.1:8080}"

echo "=== NextEHR MCP + OpenAI /v1 + ASR Live Smoke Test ($BASE) ==="
curl --noproxy '*' -sf "$BASE/api/v1/health" | python3 -m json.tool

CJWT=$(curl --noproxy '*' -sf -X POST "$BASE/api/v1/auth/clinician/login" \
  -H 'Content-Type: application/json' \
  -d '{"clinician_id":"clinician-demo-1","passcode":"4829"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
MCP_TOK=$(curl --noproxy '*' -sf -X POST "$BASE/api/v1/auth/clinician/mcp-token" \
  -H "Authorization: Bearer $CJWT" | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')

echo "[1/6] /mcp/clinician initialize + tools/list"
curl --noproxy '*' -sf -X POST "$BASE/mcp/clinician" \
  -H "Authorization: Bearer $MCP_TOK" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | python3 -c 'import sys,json; print("  MCP tools:", [t["name"] for t in json.load(sys.stdin)["result"]["tools"]])'

echo "[2/6] /v1/models & /api/v1/agents/openai-tools"
curl --noproxy '*' -sf "$BASE/v1/models" -H "Authorization: Bearer $MCP_TOK" | python3 -c 'import sys,json; print("  Models:", [m["id"] for m in json.load(sys.stdin)["data"]])'
curl --noproxy '*' -sf "$BASE/api/v1/agents/openai-tools" -H "Authorization: Bearer $MCP_TOK" | python3 -c 'import sys,json; d=json.load(sys.stdin); print("  Tools:", [t["function"]["name"] for t in d["tools"]])'

echo "[3/6] POST /api/v1/agents/openai-tools/call (Amoxicillin -> block)"
curl --noproxy '*' -sf -X POST "$BASE/api/v1/agents/openai-tools/call" \
  -H "Authorization: Bearer $MCP_TOK" -H 'Content-Type: application/json' \
  -d '{"name":"evaluate_medication_order","arguments":{"patient_id":"patient-maria-garcia","medication_name":"Amoxicillin 500 MG","rxnorm_code":"723","dose_mg":500,"daily_frequency":3}}' \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print("  Verdict:", d["result"]["safety_report"]["overall_severity"], "auto_commit=", d["auto_commit"])'

echo "[4/6] POST /v1/chat/completions (JSON + SSE)"
curl --noproxy '*' -sf -X POST "$BASE/v1/chat/completions" \
  -H "Authorization: Bearer $MCP_TOK" -H 'X-Patient-Id: patient-maria-garcia' -H 'Content-Type: application/json' \
  -d '{"model":"nextehr-clinician-copilot","messages":[{"role":"user","content":"Check creatinine"}]}' \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); print("  Reply:", d["choices"][0]["message"]["content"][:100])'
curl --noproxy '*' -sf -X POST "$BASE/v1/chat/completions" \
  -H "Authorization: Bearer $MCP_TOK" -H 'X-Patient-Id: patient-maria-garcia' -H 'Content-Type: application/json' \
  -d '{"model":"nextehr-clinician-copilot","stream":true,"messages":[{"role":"user","content":"Check creatinine"}]}' | grep -q 'data: \[DONE\]' && echo "  SSE stream [DONE] confirmed"

echo "[5/6] Conversation ASR 422 consent gate + 200 live analysis & /v1/audio/transcriptions"
CODE_422=$(curl --noproxy '*' -sS -o /dev/null -w "%{http_code}" -X POST "$BASE/api/v1/clinician/patients/patient-maria-garcia/conversations/transcribe" \
  -H "Authorization: Bearer $CJWT" -H 'Content-Type: text/plain' -d "Clinician: Prescribe Amoxicillin 500 mg TID.")
[ "$CODE_422" = "422" ] || { echo "Expected 422 without consent, got $CODE_422"; exit 1; }
curl --noproxy '*' -sf -X POST "$BASE/v1/audio/transcriptions" \
  -H "Authorization: Bearer $CJWT" -H 'Content-Type: text/plain' -H 'X-Recording-Consent-Ack: true' -H 'X-State-Notice-Ack: true' \
  -d "Clinician: Start Lisinopril." | python3 -c 'import sys,json; print("  ASR text:", json.load(sys.stdin)["text"])'

echo "[6/6] /mcp/patient mint -> tools/list -> revoke -> 401"
PJWT=$(curl --noproxy '*' -sf -X POST "$BASE/api/v1/auth/patient/login" -H 'Content-Type: application/json' \
  -d '{"patient_id":"patient-maria-garcia","passcode":"1234"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
GRANT=$(curl --noproxy '*' -sf -X POST "$BASE/api/v1/patient/patient-maria-garcia/grants" -H "Authorization: Bearer $PJWT" -H 'Content-Type: application/json' \
  -d '{"client_name":"smoke-script","allowed_sensitivities":[],"allow_unstructured_notes":false,"allow_patient_observation_write":false,"non_hipaa_disclosure_ack":true}')
GTOK=$(echo "$GRANT" | python3 -c 'import sys,json; print(json.load(sys.stdin)["raw_bearer_token"])')
GRANT_ID=$(echo "$GRANT" | python3 -c 'import sys,json; print(json.load(sys.stdin)["grant"]["grant_id"])')
curl --noproxy '*' -sf -X POST "$BASE/mcp/patient" -H "Authorization: Bearer $GTOK" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' >/dev/null
curl --noproxy '*' -sf -X POST "$BASE/api/v1/patient/patient-maria-garcia/grants/$GRANT_ID/revoke" -H "Authorization: Bearer $PJWT" >/dev/null
CODE_401=$(curl --noproxy '*' -sS -o /dev/null -w "%{http_code}" -X POST "$BASE/mcp/patient" -H "Authorization: Bearer $GTOK" -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}')
[ "$CODE_401" = "401" ] || { echo "Expected 401 after revoke, got $CODE_401"; exit 1; }
echo "  Patient grant revoked cleanly -> 401"
echo "ALL SMOKE CHECKS PASSED."
