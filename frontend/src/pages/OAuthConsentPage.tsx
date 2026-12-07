import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { DemoAccountsInfo, VerifiedOAuthClient } from "../types";
import { AlertTriangle, CheckCircle2, KeyRound, Lock, ShieldAlert, ShieldCheck } from "lucide-react";

const SENSITIVITY_OPTIONS = [
  { id: "substance_use_part2", label: "Substance Use / 42 CFR Part 2 (Buprenorphine, SUD)" },
  { id: "behavioral_health", label: "Behavioral / Mental Health" },
  { id: "reproductive_health", label: "Reproductive Health" },
  { id: "hiv_sti", label: "HIV / STI" },
  { id: "genetic", label: "Genetic Data" },
];

export function OAuthConsentPage() {
  const [params] = useSearchParams();
  const clientId = params.get("client_id") ?? "";
  const redirectUri = params.get("redirect_uri") ?? "";
  const codeChallenge = params.get("code_challenge") ?? "";
  const codeChallengeMethod = params.get("code_challenge_method") ?? "S256";
  const resource = params.get("resource") ?? "";
  const stateParam = params.get("state") ?? undefined;
  const scopeParam = params.get("scope") ?? undefined;

  const [patientId, setPatientId] = useState(
    () => sessionStorage.getItem("nextehr_patient_id") ?? "patient-maria-garcia"
  );
  const [patientJwt, setPatientJwt] = useState<string | undefined>(
    () => sessionStorage.getItem("nextehr_patient_jwt") ?? undefined
  );
  const [passcode, setPasscode] = useState("");
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [demoInfo, setDemoInfo] = useState<DemoAccountsInfo | null>(null);

  const [clientInfo, setClientInfo] = useState<VerifiedOAuthClient | null>(null);
  const [clientErr, setClientErr] = useState<string | null>(null);
  const [selectedSens, setSelectedSens] = useState<string[]>([]);
  const [allowNotes, setAllowNotes] = useState(false);
  const [ackNonHipaa, setAckNonHipaa] = useState(false);
  const [busy, setBusy] = useState(false);
  const [submitErr, setSubmitErr] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    api.demoAccounts(controller.signal).then(setDemoInfo).catch(() => null);
    if (!clientId || !redirectUri) {
      setClientErr("Missing required client_id or redirect_uri query parameters.");
      return () => controller.abort();
    }
    api
      .oauthClientInfo(clientId, redirectUri, controller.signal)
      .then((info) => {
        setClientInfo(info);
        setClientErr(null);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        setClientErr(err instanceof Error ? err.message : String(err));
      });
    return () => controller.abort();
  }, [clientId, redirectUri]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginErr(null);
    setBusy(true);
    try {
      const res = await api.patientLogin(patientId, passcode);
      sessionStorage.setItem("nextehr_patient_jwt", res.access_token);
      sessionStorage.setItem("nextehr_patient_id", res.patient_id);
      setPatientJwt(res.access_token);
      setPatientId(res.patient_id);
      setPasscode("");
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitDecision(decision: "approve" | "deny") {
    if (!patientJwt || !clientInfo) return;
    setSubmitErr(null);
    setBusy(true);
    try {
      const res = await api.oauthAuthorizeDecision(
        {
          patient_id: patientId,
          client_name: clientInfo.client_name,
          client_id: clientInfo.client_id,
          redirect_uri: clientInfo.redirect_uri,
          code_challenge: codeChallenge,
          code_challenge_method: codeChallengeMethod,
          resource,
          state: stateParam,
          scope: scopeParam,
          allowed_sensitivities: decision === "approve" ? selectedSens : [],
          allow_unstructured_notes: decision === "approve" ? allowNotes : false,
          non_hipaa_disclosure_ack: decision === "approve" ? ackNonHipaa : false,
          decision,
        },
        patientJwt
      );
      window.location.assign(res.redirect_to);
    } catch (err) {
      setSubmitErr(err instanceof Error ? err.message : String(err));
      setBusy(false);
    }
  }

  return (
    <div className="container" style={{ maxWidth: 680 }}>
      <div className="card" style={{ marginTop: 28 }}>
        <div className="card-header">
          <h2 className="card-title" style={{ fontSize: 18 }}>
            <KeyRound size={18} style={{ verticalAlign: "text-bottom", marginRight: 8 }} />
            Authorize External MCP Agent (OAuth 2.1 + PKCE)
          </h2>
          {clientInfo?.is_cimd && <span className="badge badge-pass">CIMD Verified</span>}
        </div>

        {clientErr && (
          <div className="badge badge-block" style={{ display: "flex", gap: 8, padding: 10 }}>
            <ShieldAlert size={16} /> Client Verification Failed: {clientErr}
          </div>
        )}

        {clientInfo && (
          <div style={{ display: "grid", gap: 12 }}>
            <div style={{ padding: 12, background: "#f8fafc", borderRadius: 10, border: "1px solid var(--border)" }}>
              <div style={{ fontWeight: 700, fontSize: 15 }}>{clientInfo.client_name}</div>
              <div className="mono muted" style={{ fontSize: 12, marginTop: 4 }}>
                client_id: {clientInfo.client_id}
              </div>
              <div className="mono muted" style={{ fontSize: 12 }}>
                redirect_uri: {clientInfo.redirect_uri}
              </div>
              <div className="mono muted" style={{ fontSize: 12 }}>
                resource (RFC 8707): {resource}
              </div>
            </div>

            {clientInfo.is_localhost_redirect && (
              <div
                style={{
                  padding: "10px 12px",
                  background: "#fffbeb",
                  border: "1px solid #fcd34d",
                  borderRadius: 10,
                  display: "flex",
                  gap: 10,
                  alignItems: "flex-start",
                  fontSize: 13,
                }}
              >
                <AlertTriangle size={18} color="#b45309" style={{ flexShrink: 0, marginTop: 2 }} />
                <div>
                  <strong>Localhost Redirect Notice:</strong> This agent redirects to a loopback callback on your device (
                  <code>{clientInfo.redirect_uri}</code>). Only approve if you launched this local MCP client yourself.
                </div>
              </div>
            )}

            {!patientJwt ? (
              <form onSubmit={handleLogin} style={{ display: "grid", gap: 10 }}>
                <div className="muted" style={{ fontWeight: 600 }}>
                  <Lock size={14} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                  Sign in to your Patient Vault to review consent scopes
                </div>
                <select className="input" value={patientId} onChange={(e) => setPatientId(e.target.value)}>
                  {(demoInfo?.patients ?? []).length > 0 ? (
                    demoInfo!.patients.map((p) => (
                      <option key={p.patient_id} value={p.patient_id}>
                        {p.display_name} ({p.patient_id})
                      </option>
                    ))
                  ) : (
                    <>
                      <option value="patient-maria-garcia">Maria Elena Garcia</option>
                      <option value="patient-marcus-vance">Marcus Vance</option>
                    </>
                  )}
                </select>
                <input
                  className="input"
                  type="password"
                  value={passcode}
                  onChange={(e) => setPasscode(e.target.value)}
                  placeholder="Patient Passcode"
                />
                {demoInfo?.enabled && (
                  <div className="mono muted" style={{ fontSize: 12 }}>
                    Demo Patient Passcode: <code>1234</code>
                  </div>
                )}
                {loginErr && <div className="badge badge-block">{loginErr}</div>}
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  Unlock Vault & Continue
                </button>
              </form>
            ) : (
              <div style={{ display: "grid", gap: 12 }}>
                <div className="muted" style={{ fontSize: 13 }}>
                  <ShieldCheck size={14} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                  Signed in as <strong>{patientId}</strong>
                </div>
                <div className="muted" style={{ fontWeight: 600 }}>
                  Sensitive Category Opt-Ins (default-deny):
                </div>
                {SENSITIVITY_OPTIONS.map((opt) => (
                  <label key={opt.id} style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13 }}>
                    <input
                      type="checkbox"
                      checked={selectedSens.includes(opt.id)}
                      onChange={(e) =>
                        setSelectedSens((prev) =>
                          e.target.checked ? [...prev, opt.id] : prev.filter((x) => x !== opt.id)
                        )
                      }
                    />
                    {opt.label}
                  </label>
                ))}
                <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13 }}>
                  <input
                    type="checkbox"
                    checked={allowNotes}
                    onChange={(e) => setAllowNotes(e.target.checked)}
                  />
                  Allow unstructured clinical notes (DocumentReference)
                </label>
                <label
                  style={{
                    display: "flex",
                    gap: 8,
                    alignItems: "flex-start",
                    fontSize: 13,
                    background: "#fffbeb",
                    padding: 10,
                    borderRadius: 8,
                    border: "1px solid #fcd34d",
                  }}
                >
                  <input
                    type="checkbox"
                    checked={ackNonHipaa}
                    onChange={(e) => setAckNonHipaa(e.target.checked)}
                  />
                  <span>
                    <strong>HIPAA Right of Access Notice:</strong> External AI agents may not be HIPAA-covered
                    entities once records leave my encrypted NextEHR vault.
                  </span>
                </label>

                {submitErr && <div className="badge badge-block">{submitErr}</div>}

                <div style={{ display: "flex", gap: 10 }}>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy || !ackNonHipaa}
                    onClick={() => submitDecision("approve")}
                  >
                    <CheckCircle2 size={14} /> Approve & Return to Agent
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={busy}
                    onClick={() => submitDecision("deny")}
                  >
                    Deny Access
                  </button>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
