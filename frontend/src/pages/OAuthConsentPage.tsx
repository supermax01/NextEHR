import React, { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { api } from "../api";
import { DemoAccountsInfo, VerifiedOAuthClient } from "../types";
import { AlertTriangle, CheckCircle2, ShieldAlert } from "lucide-react";

const SENSITIVITY_OPTIONS = [
  { id: "substance_use_part2", label: "Substance Use / 42 CFR Part 2 (Buprenorphine, SUD)" },
  { id: "behavioral_health", label: "Behavioral / Mental Health" },
  { id: "reproductive_health", label: "Reproductive Health" },
  { id: "hiv_sti", label: "HIV / STI" },
  { id: "genetic", label: "Genetic Data" },
];

/** Returns a stored JWT only if it is well-formed and not (nearly) expired; otherwise clears it. */
function readStoredJwt(key: string, relatedKeys: string[] = []): string | undefined {
  const tok = sessionStorage.getItem(key);
  if (!tok) return undefined;
  try {
    const part = tok.split(".")[1];
    if (!part) throw new Error("malformed");
    const payload = JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as { exp?: number };
    if (typeof payload.exp === "number" && payload.exp * 1000 <= Date.now() + 30_000) throw new Error("expired");
    return tok;
  } catch {
    for (const k of [key, ...relatedKeys]) sessionStorage.removeItem(k);
    return undefined;
  }
}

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
  const [patientJwt, setPatientJwt] = useState<string | undefined>(() =>
    readStoredJwt("nextehr_patient_jwt", ["nextehr_patient_id"])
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

  const clientErrNotice = clientErr && (
    <div className="notice notice-critical" role="alert">
      <ShieldAlert aria-hidden="true" />
      <div>
        <strong>Client verification failed:</strong> {clientErr}
      </div>
    </div>
  );

  const clientDetails = clientInfo && (
    <>
      <div className="sh-client">
        <h2 className="sh-client-name">{clientInfo.client_name}</h2>
        <div className="sh-actions" style={{ marginBottom: 10 }}>
          {clientInfo.is_cimd ? (
            <span className="status status-ok">CIMD verified</span>
          ) : (
            <span className="tag">Unverified metadata</span>
          )}
          <span className="tag tag-mono">OAuth 2.1 + PKCE {codeChallengeMethod}</span>
        </div>
        <dl className="sh-kv">
          <dt>client_id</dt>
          <dd className="mono">{clientInfo.client_id}</dd>
          <dt>redirect_uri</dt>
          <dd className="mono">{clientInfo.redirect_uri}</dd>
          <dt>resource (RFC 8707)</dt>
          <dd className="mono">{resource || "—"}</dd>
        </dl>
      </div>

      {clientInfo.is_localhost_redirect && (
        <div className="notice notice-watch" style={{ marginTop: 12 }}>
          <AlertTriangle aria-hidden="true" />
          <div>
            <strong>Localhost redirect notice:</strong> This agent redirects to a loopback callback on
            your device (<code>{clientInfo.redirect_uri}</code>). Only approve if you launched this
            local MCP client yourself.
          </div>
        </div>
      )}
    </>
  );

  if (!patientJwt) {
    return (
      <div className="container container-narrow">
        <div className="card auth-card">
          <span className="eyebrow">External MCP agent · OAuth 2.1</span>
          <h1 className="auth-title">Authorize agent access</h1>
          <p className="auth-lede">
            Sign in to your Patient Vault to review the consent scopes this agent is requesting.
            Sensitive categories stay default-deny.
          </p>

          {clientErrNotice}

          {clientInfo && (
            <>
              <div style={{ marginBottom: 20 }}>{clientDetails}</div>

              {demoInfo?.enabled && (
                <div className="auth-hint">
                  Synthetic sandbox · demo patient passcode <span className="mono">1234</span>
                </div>
              )}

              <form className="auth-form" onSubmit={handleLogin}>
                <label>
                  Patient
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
                </label>
                <label>
                  Passcode
                  <input
                    className="input"
                    type="password"
                    value={passcode}
                    onChange={(e) => setPasscode(e.target.value)}
                    placeholder="Patient passcode"
                  />
                </label>
                {loginErr && (
                  <div className="notice notice-critical" role="alert" style={{ marginBottom: 0 }}>
                    {loginErr}
                  </div>
                )}
                <button type="submit" className="btn btn-primary" disabled={busy}>
                  Unlock vault &amp; continue
                </button>
              </form>
            </>
          )}
        </div>
      </div>
    );
  }

  return (
    <div className="container" style={{ maxWidth: 720 }}>
      <div className="page-head">
        <div>
          <span className="eyebrow">External MCP agent · OAuth 2.1 + PKCE</span>
          <h1 className="page-title">Authorize agent access</h1>
          <p className="page-lede">
            Choose exactly what this agent may read from your encrypted vault. Everything sensitive is
            off unless you opt in.
          </p>
        </div>
        <span className="muted">
          Signed in as <span className="mono">{patientId}</span>
        </span>
      </div>

      {clientErrNotice}

      {clientInfo && (
        <div className="card">
          {clientDetails}

          <div className="sh-stack" style={{ marginTop: 20 }}>
            <div>
              <span className="eyebrow">Sensitive category opt-ins · default-deny</span>
            </div>
            <div className="sh-checks">
              {SENSITIVITY_OPTIONS.map((opt) => (
                <label key={opt.id} className="sh-check">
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
              <label className="sh-check">
                <input
                  type="checkbox"
                  checked={allowNotes}
                  onChange={(e) => setAllowNotes(e.target.checked)}
                />
                Allow unstructured clinical notes (DocumentReference)
              </label>
            </div>

            <label className="notice notice-watch sh-check" style={{ marginBottom: 0 }}>
              <input
                type="checkbox"
                checked={ackNonHipaa}
                onChange={(e) => setAckNonHipaa(e.target.checked)}
              />
              <span>
                <strong>HIPAA Right of Access notice:</strong> External AI agents may not be
                HIPAA-covered entities once records leave my encrypted NextEHR vault.
              </span>
            </label>

            {submitErr && (
              <div className="notice notice-critical" role="alert" style={{ marginBottom: 0 }}>
                {submitErr}
              </div>
            )}

            <div className="sh-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || !ackNonHipaa}
                onClick={() => submitDecision("approve")}
              >
                <CheckCircle2 size={14} /> Approve &amp; return to agent
              </button>
              <button
                type="button"
                className="btn btn-danger"
                disabled={busy}
                onClick={() => submitDecision("deny")}
              >
                Deny access
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
