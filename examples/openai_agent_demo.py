#!/usr/bin/env python3
"""
Zero-dependency demo showing how an OpenAI-compatible AI agent talks to NextEHR:
  1. Logs in as synthetic clinician `clinician-demo-1` and mints an audience-bound MCP token
  2. Lists role-scoped models (`GET /v1/models`) and OpenAI Function-Calling tools (`GET /api/v1/agents/openai-tools`)
  3. Executes deterministic `evaluate_medication_order` via `POST /api/v1/agents/openai-tools/call` (Amoxicillin -> Block)
  4. Runs a read-only grounded chat completion (`POST /v1/chat/completions`) with `auto_commit = false`

Usage:
  NEXTEHR_URL=http://127.0.0.1:8080 python3 examples/openai_agent_demo.py
"""

import json
import os
import urllib.request

BASE = os.environ.get("NEXTEHR_URL", "http://127.0.0.1:8080").rstrip("/")
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api_json(path: str, method: str = "GET", token: str | None = None, payload: dict | None = None, headers: dict | None = None) -> dict:
    hdrs = {"Content-Type": "application/json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    if headers:
        hdrs.update(headers)
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(f"{BASE}{path}", data=data, headers=hdrs, method=method)
    with OPENER.open(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> None:
    print(f"Target NextEHR server: {BASE}")
    health = api_json("/api/v1/health")
    print(f"Health: v{health['version']} db={health['db_engine']} llm={health['llm_provider']} asr={health.get('asr_provider')}")

    login = api_json("/api/v1/auth/clinician/login", "POST", payload={"clinician_id": "clinician-demo-1", "passcode": "4829"})
    staff_jwt = login["access_token"]
    mcp_tok = api_json("/api/v1/auth/clinician/mcp-token", "POST", token=staff_jwt)["access_token"]

    models = api_json("/v1/models", "GET", token=mcp_tok)
    print("OpenAI /v1/models:", [m["id"] for m in models["data"]])

    tools_meta = api_json("/api/v1/agents/openai-tools", "GET", token=mcp_tok)
    print("OpenAI role-filtered tools:", [t["function"]["name"] for t in tools_meta["tools"]])

    safety = api_json(
        "/api/v1/agents/openai-tools/call",
        "POST",
        token=mcp_tok,
        payload={
            "id": "call_amox_demo",
            "function": {
                "name": "evaluate_medication_order",
                "arguments": json.dumps({
                    "patient_id": "patient-maria-garcia",
                    "medication_name": "Amoxicillin 500 MG",
                    "rxnorm_code": "723",
                    "dose_mg": 500,
                    "daily_frequency": 3,
                }),
            },
        },
    )
    report = safety["result"]["safety_report"]
    print(f"Deterministic safety check for Amoxicillin on Maria: verdict={report['overall_severity']}, auto_commit={safety['auto_commit']}")

    chat = api_json(
        "/v1/chat/completions",
        "POST",
        token=mcp_tok,
        headers={"X-Patient-Id": "patient-maria-garcia"},
        payload={
            "model": "nextehr-clinician-copilot",
            "messages": [{"role": "user", "content": "Summarize creatinine, potassium, and warfarin safety for patient-maria-garcia."}],
        },
    )
    print("Grounded completion:", chat["choices"][0]["message"]["content"])
    print("Safety readset SHA-256:", chat["nextehr_metadata"]["safety_readset_sha256"])


if __name__ == "__main__":
    main()
