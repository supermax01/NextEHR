import React, { useEffect, useRef, useState } from "react";
import { ApiError, api } from "../api";
import { CitedText, MedicationTimelineCard } from "../components/ClinicalCards";
import { LongitudinalClinicalChart } from "../components/ClinicalCharts";
import { ConsentMatrix } from "../components/ConsentMatrix";
import { AuditEventRecord, CompiledChart, ConsentGrant, DemoAccountsInfo } from "../types";
import {
  DownloadCloud,
  Globe,
  KeyRound,
  Lock,
  LogOut,
  RefreshCw,
  Share2,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from "lucide-react";

const SENSITIVITY_OPTIONS = [
  { id: "substance_use_part2", label: "Substance Use / 42 CFR Part 2 (Buprenorphine, SUD)" },
  { id: "behavioral_health", label: "Behavioral / Mental Health" },
  { id: "reproductive_health", label: "Reproductive Health" },
  { id: "hiv_sti", label: "HIV / STI" },
  { id: "genetic", label: "Genetic Data" },
];

function generateRandomSixDigitPasscode(): string {
  const buf = new Uint32Array(1);
  window.crypto.getRandomValues(buf);
  return String(100000 + (buf[0] % 900000));
}

export function PatientPage() {
  const [patientId, setPatientId] = useState(
    () => sessionStorage.getItem("nextehr_patient_id") ?? "patient-maria-garcia"
  );
  const [patientJwt, setPatientJwt] = useState<string | undefined>(
    () => sessionStorage.getItem("nextehr_patient_jwt") ?? undefined
  );
  const [loginPasscode, setLoginPasscode] = useState("");
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [demoInfo, setDemoInfo] = useState<DemoAccountsInfo | null>(null);

  const [tab, setTab] = useState<"companion" | "vault" | "mcp">("companion");
  const [chart, setChart] = useState<CompiledChart | null>(null);
  const [grants, setGrants] = useState<ConsentGrant[]>([]);
  const [audit, setAudit] = useState<{
    chain_valid: boolean;
    chain_length: number;
    events: AuditEventRecord[];
  } | null>(null);

  const [question, setQuestion] = useState("");
  const [asking, setAsking] = useState(false);
  const [chatReply, setChatReply] = useState<{
    narrative: string;
    flaggedUnverifiedCount: number;
    redFlagUrgent: boolean;
    banner: string;
    questions: string[];
  } | null>(null);

  const [sharePasscode, setSharePasscode] = useState(() => generateRandomSixDigitPasscode());
  const [shareSens, setShareSens] = useState(false);
  const [shareNotes, setShareNotes] = useState(false);
  const [createdShareId, setCreatedShareId] = useState<string | null>(null);
  const [createdSharePasscode, setCreatedSharePasscode] = useState<string | null>(null);
  const [hieStatus, setHieStatus] = useState<string | null>(null);
  const [ipsPack, setIpsPack] = useState<"us_core" | "india_abdm" | "eu_ehds">("us_core");
  const [ipsPreview, setIpsPreview] = useState<string | null>(null);
  const [ccdaPreview, setCcdaPreview] = useState<string | null>(null);
  const [shredStatus, setShredStatus] = useState<string | null>(null);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [clientName, setClientName] = useState("Claude Desktop / Personal Agent");
  const [selectedSens, setSelectedSens] = useState<string[]>([]);
  const [allowNotes, setAllowNotes] = useState(false);
  const [ackNonHipaa, setAckNonHipaa] = useState(false);
  const [newRawToken, setNewRawToken] = useState<string | null>(null);
  const [provenanceJson, setProvenanceJson] = useState<string | null>(null);
  const [uploadText, setUploadText] = useState("");
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);

  const chatAbortRef = useRef<AbortController | null>(null);
  const askGenRef = useRef(0);

  function clearSensitiveState() {
    askGenRef.current += 1;
    chatAbortRef.current?.abort();
    setChart(null);
    setGrants([]);
    setAudit(null);
    setChatReply(null);
    setCreatedShareId(null);
    setCreatedSharePasscode(null);
    setHieStatus(null);
    setIpsPreview(null);
    setCcdaPreview(null);
    setNewRawToken(null);
    setProvenanceJson(null);
    setUploadStatus(null);
    setUploadText("");
    setShredStatus(null);
    setActionErr(null);
    setTab("companion");
  }

  useEffect(() => {
    const controller = new AbortController();
    api.demoAccounts(controller.signal).then(setDemoInfo).catch(() => null);
    return () => controller.abort();
  }, []);

  async function refreshAll(pid: string, jwt: string, signal?: AbortSignal) {
    const [c, g, a] = await Promise.all([
      api.getChart(pid, undefined, undefined, jwt, signal).catch((err) => {
        if (err instanceof ApiError && err.status === 401) throw err;
        return null;
      }),
      api.listGrants(pid, jwt, signal),
      api.listAudit(pid, jwt, signal),
    ]);
    if (signal?.aborted) return;
    if (c) setChart(c.chart);
    setGrants(g);
    setAudit(a);
  }

  useEffect(() => {
    if (!patientJwt) return;
    const controller = new AbortController();
    clearSensitiveState();
    refreshAll(patientId, patientJwt, controller.signal).catch((err) => {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError && err.status === 401) {
        handlePatientLogout();
        return;
      }
      setActionErr(err instanceof Error ? err.message : String(err));
    });
    return () => controller.abort();
  }, [patientId, patientJwt]);

  async function handlePatientLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginErr(null);
    try {
      const res = await api.patientLogin(patientId.trim(), loginPasscode);
      sessionStorage.setItem("nextehr_patient_jwt", res.access_token);
      sessionStorage.setItem("nextehr_patient_id", res.patient_id);
      setPatientId(res.patient_id);
      setPatientJwt(res.access_token);
      setLoginPasscode("");
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : String(err));
    }
  }

  function handlePatientLogout() {
    clearSensitiveState();
    sessionStorage.removeItem("nextehr_patient_jwt");
    sessionStorage.removeItem("nextehr_patient_id");
    setPatientJwt(undefined);
    setPatientId("patient-maria-garcia");
  }

  function handleMutationError(err: unknown) {
    if (err instanceof ApiError && err.status === 401) {
      handlePatientLogout();
      return;
    }
    setActionErr(err instanceof Error ? err.message : String(err));
  }

  async function handleAsk(qOverride?: string) {
    if (!patientJwt) return;
    const msg = (qOverride ?? question).trim();
    if (!msg) return;
    chatAbortRef.current?.abort();
    const controller = new AbortController();
    chatAbortRef.current = controller;
    const targetPid = patientId;
    const gen = ++askGenRef.current;

    setAsking(true);
    setActionErr(null);
    try {
      const res = await api.patientChat(targetPid, msg, patientJwt, controller.signal);
      if (controller.signal.aborted || gen !== askGenRef.current || targetPid !== patientId) {
        return;
      }
      setChatReply({
        narrative: res.reply.narrative,
        flaggedUnverifiedCount: res.reply.flagged_unverified_count,
        redFlagUrgent: res.red_flag.triggered,
        banner: res.red_flag.emergency_banner,
        questions: res.suggested_doctor_questions,
      });
      if (!qOverride) setQuestion("");
      refreshAll(targetPid, patientJwt).catch(() => null);
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      handleMutationError(err);
    } finally {
      if (gen === askGenRef.current) {
        setAsking(false);
      }
    }
  }

  async function handleFhirUploadFile(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const content = await file.text();
      setUploadText(content);
      setUploadStatus(null);
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleFhirUploadImport() {
    if (!patientJwt || !uploadText.trim()) return;
    setActionErr(null);
    setUploadStatus(null);
    setBusy(true);
    try {
      const trimmed = uploadText.trim();
      if (trimmed.startsWith("<")) {
        const res = await api.importCcda(patientId, trimmed, patientJwt);
        const warnText = res.warnings.length > 0 ? ` (${res.warnings.join("; ")})` : "";
        setUploadStatus(
          `Imported ${res.imported_count} C-CDA resource(s) as PatientSelfReported${warnText}.`
        );
      } else {
        const parsed = JSON.parse(trimmed) as unknown;
        const res = await api.importBundle(patientId, parsed, patientJwt);
        setUploadStatus(`Imported ${res.imported_count} FHIR resource(s) as PatientSelfReported.`);
      }
      await refreshAll(patientId, patientJwt);
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateShare() {
    if (!patientJwt || busy) return;
    setBusy(true);
    setActionErr(null);
    const snapshotPasscode = sharePasscode;
    try {
      const res = await api.createShareLink(
        patientId,
        {
          passcode: snapshotPasscode,
          include_sensitive: shareSens,
          include_unstructured_notes: shareNotes,
        },
        patientJwt
      );
      setCreatedShareId(res.share_id);
      setCreatedSharePasscode(snapshotPasscode);
      refreshAll(patientId, patientJwt).catch(() => null);
    } catch (err) {
      handleMutationError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handlePullHie() {
    if (!patientJwt || busy) return;
    setBusy(true);
    setActionErr(null);
    try {
      const res = await api.pullExternalRecords(patientId, patientJwt);
      setHieStatus(`Pulled ${res.pulled_count} external HIE resources (${res.resource_refs.join(", ")})`);
      refreshAll(patientId, patientJwt).catch(() => null);
    } catch (err) {
      handleMutationError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleExportIps() {
    if (!patientJwt || busy) return;
    setBusy(true);
    setActionErr(null);
    try {
      const bundle = await api.exportIpsSummary(patientId, ipsPack, patientJwt);
      setIpsPreview(JSON.stringify(bundle, null, 2));
    } catch (err) {
      handleMutationError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleExportCcda() {
    if (!patientJwt || busy) return;
    setBusy(true);
    setActionErr(null);
    try {
      const xml = await api.exportCcda(patientId, patientJwt);
      setCcdaPreview(xml);
    } catch (err) {
      handleMutationError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleShredVault() {
    if (!patientJwt || busy) return;
    if (!confirm("Crypto-shredding destroys this patient's DEK permanently. Continue?")) return;
    setBusy(true);
    setActionErr(null);
    try {
      const res = await api.shredPatientVault(patientId, patientJwt);
      clearSensitiveState();
      setShredStatus(
        `Vault crypto-shredded (${res.shredded}). Zero-PHI audit chain preserved: ${res.audit_chain_preserved}.`
      );
      refreshAll(patientId, patientJwt).catch(() => null);
    } catch (err) {
      handleMutationError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleMintGrant() {
    if (!patientJwt || busy) return;
    setBusy(true);
    setActionErr(null);
    try {
      const res = await api.createGrant(
        patientId,
        {
          client_name: clientName,
          allowed_sensitivities: selectedSens,
          allow_unstructured_notes: allowNotes,
          allow_patient_observation_write: true,
          non_hipaa_disclosure_ack: ackNonHipaa,
        },
        patientJwt
      );
      setNewRawToken(res.raw_bearer_token);
      refreshAll(patientId, patientJwt).catch(() => null);
    } catch (err) {
      handleMutationError(err);
    } finally {
      setBusy(false);
    }
  }

  async function handleRevoke(grantId: string) {
    if (!patientJwt || busy) return;
    setBusy(true);
    setActionErr(null);
    try {
      await api.revokeGrant(patientId, grantId, patientJwt);
      refreshAll(patientId, patientJwt).catch(() => null);
    } catch (err) {
      handleMutationError(err);
    } finally {
      setBusy(false);
    }
  }

  async function inspectCite(citeRef: string) {
    if (!patientJwt) return;
    const [rtype, rid] = citeRef.split("#")[0].split("/");
    if (!rtype || !rid) return;
    setActionErr(null);
    try {
      const raw = await api.getRawResource(patientId, rtype, rid, undefined, patientJwt);
      setProvenanceJson(JSON.stringify(raw, null, 2));
    } catch (err) {
      handleMutationError(err);
    }
  }

  if (!patientJwt) {
    return (
      <div className="container" style={{ maxWidth: 480, paddingTop: 56 }}>
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Lock size={16} style={{ verticalAlign: "text-bottom", marginRight: 8 }} />
              Patient Vault Sign-In
            </h2>
          </div>
          <p className="muted">
            Your Personal Health Vault requires a patient-bound Bearer token so other actors cannot
            authorize AI grants or crypto-shred your vault.
          </p>
          {demoInfo?.enabled && (
            <div className="badge badge-info" style={{ marginBottom: 12 }}>
              Synthetic Sandbox • Demo patient: patient-maria-garcia • Demo passcode: 1234
            </div>
          )}
          <form onSubmit={handlePatientLogin} style={{ display: "grid", gap: 10 }}>
            {demoInfo?.patients && demoInfo.patients.length > 0 ? (
              <select
                className="input"
                value={patientId}
                onChange={(e) => setPatientId(e.target.value)}
              >
                {demoInfo.patients.map((p) => (
                  <option key={p.patient_id} value={p.patient_id}>
                    {p.display_name} ({p.patient_id})
                  </option>
                ))}
              </select>
            ) : (
              <input
                className="input"
                placeholder="Patient ID"
                value={patientId}
                onChange={(e) => setPatientId(e.target.value)}
                required
              />
            )}
            <input
              className="input"
              type="password"
              placeholder="Patient Passcode"
              value={loginPasscode}
              onChange={(e) => setLoginPasscode(e.target.value)}
              required
            />
            {loginErr && <div className="badge badge-block">{loginErr}</div>}
            <button type="submit" className="btn btn-primary">
              Unlock Personal Health Vault
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div>
      <div className={chatReply?.redFlagUrgent ? "emergency-banner urgent" : "emergency-banner"}>
        {chatReply?.redFlagUrgent
          ? chatReply.banner
          : "Not for medical emergencies — NextEHR explains your existing records only (non-diagnostic). For emergencies call 911 or 988."}
      </div>

      <div className="container">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            flexWrap: "wrap",
            gap: 12,
            marginBottom: 18,
          }}
        >
          <div>
            <h1 style={{ margin: 0, fontSize: 24 }}>
              {chart?.safety_banner.patient_name ?? patientId} — Personal Health Vault
            </h1>
            <div className="muted">
              Encrypted per-patient AES-256-GCM vault • Patient JWT Active ({patientId})
            </div>
          </div>
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <div className="nav-pills">
              <button
                type="button"
                className={`pill ${tab === "companion" ? "active" : ""}`}
                onClick={() => setTab("companion")}
              >
                Health Companion
              </button>
              <button
                type="button"
                className={`pill ${tab === "vault" ? "active" : ""}`}
                onClick={() => setTab("vault")}
              >
                My Vault, IPS & Share
              </button>
              <button
                type="button"
                className={`pill ${tab === "mcp" ? "active" : ""}`}
                onClick={() => setTab("mcp")}
              >
                AI / MCP Control Plane
              </button>
            </div>
            <button type="button" className="btn" onClick={handlePatientLogout}>
              <LogOut size={14} /> Sign Out
            </button>
          </div>
        </div>

        {actionErr && (
          <div className="badge badge-block" style={{ display: "flex", marginBottom: 12 }}>
            {actionErr}
          </div>
        )}

        {shredStatus && (
          <div className="badge badge-block" style={{ display: "flex", marginBottom: 12 }}>
            {shredStatus}
          </div>
        )}

        {tab === "companion" && (
          <div>
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Ask About Your Records (Non-SaMD Grounded Companion)</h3>
                <span className="badge badge-info">Explains Records Only</span>
              </div>
              <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginBottom: 12 }}>
                <button
                  type="button"
                  className="pill"
                  disabled={asking}
                  onClick={() => handleAsk("Explain my latest kidney creatinine and A1c labs")}
                >
                  Explain my kidney & A1c labs
                </button>
                <button
                  type="button"
                  className="pill"
                  disabled={asking}
                  onClick={() => handleAsk("List the medications I am currently taking")}
                >
                  Review my active medications
                </button>
                <button
                  type="button"
                  className="pill"
                  disabled={asking}
                  onClick={() => handleAsk("It feels like an elephant sitting on my chest")}
                >
                  Test Red-Flag Escalation
                </button>
              </div>
              <form
                className="command-row"
                onSubmit={(e) => {
                  e.preventDefault();
                  handleAsk();
                }}
              >
                <input
                  className="input"
                  placeholder="Ask about a lab result, medication instruction, or visit prep..."
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                />
                <button type="submit" className="btn btn-primary" disabled={asking}>
                  {asking ? "Checking..." : "Ask"}
                </button>
              </form>
            </div>

            {chatReply && (
              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">Record Explanation</h3>
                  {chatReply.flaggedUnverifiedCount === 0 ? (
                    <span className="badge badge-pass">Cited to FHIR Vault</span>
                  ) : (
                    <span className="badge badge-warn">
                      {chatReply.flaggedUnverifiedCount} Unverified Segment(s)
                    </span>
                  )}
                </div>
                <p style={{ lineHeight: 1.6, marginTop: 0 }}>
                  <CitedText text={chatReply.narrative} onCiteClick={inspectCite} />
                </p>
                <div style={{ marginTop: 12, paddingTop: 10, borderTop: "1px solid var(--border)" }}>
                  <strong style={{ fontSize: 13 }}>Questions to bring to your doctor:</strong>
                  <ul className="muted" style={{ marginBottom: 0 }}>
                    {chatReply.questions.map((q, i) => (
                      <li key={i}>{q}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}

            {chart && (
              <LongitudinalClinicalChart
                chart={chart}
                compact
                audience="patient"
                title="Your Labs & Vitals Over Time"
                onCiteClick={inspectCite}
              />
            )}
          </div>
        )}

        {tab === "vault" && (
          <div>
            <div className="grid-2">
              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">
                    <DownloadCloud size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                    External HIE / TEFCA Record Pull
                  </h3>
                </div>
                <p className="muted">
                  Pull external Cardiology, Quest, and hospital records from configured external
                  FHIR / TEFCA endpoints into your vault.
                </p>
                <button type="button" className="btn btn-primary" disabled={busy} onClick={handlePullHie}>
                  Pull External EHR Records
                </button>
                {hieStatus && (
                  <div className="badge badge-pass" style={{ marginTop: 10, display: "flex" }}>
                    {hieStatus}
                  </div>
                )}
              </div>

              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">
                    <Globe size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                    HL7 IPS Export (ISO 27269)
                  </h3>
                </div>
                <div style={{ display: "flex", gap: 8 }}>
                  <select
                    className="input"
                    value={ipsPack}
                    onChange={(e) =>
                      setIpsPack(e.target.value as "us_core" | "india_abdm" | "eu_ehds")
                    }
                  >
                    <option value="us_core">US Core + IPS</option>
                    <option value="india_abdm">India ABDM IN-PS v7</option>
                    <option value="eu_ehds">EU EHDS Patient Summary</option>
                  </select>
                  <button type="button" className="btn btn-primary" disabled={busy} onClick={handleExportIps}>
                    Export $summary
                  </button>
                  <button type="button" className="btn" disabled={busy} onClick={handleExportCcda}>
                    Export C-CDA R2.1 XML
                  </button>
                </div>
                {ipsPreview && (
                  <pre className="code-box" style={{ maxHeight: 200, marginTop: 10 }}>
                    {ipsPreview}
                  </pre>
                )}
                {ccdaPreview && (
                  <pre className="code-box" style={{ maxHeight: 200, marginTop: 10 }}>
                    {ccdaPreview}
                  </pre>
                )}
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <h3 className="card-title">
                  <Upload size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                  Upload Apple Health / USCDI FHIR R4 JSON or C-CDA XML
                </h3>
                <span className="badge badge-info">Monotonic Trust Protected</span>
              </div>
              <p className="muted" style={{ marginTop: 0 }}>
                Import a FHIR R4 Bundle, Apple Health Clinical Record JSON, or HL7 C-CDA R2.1 XML
                portal export into your encrypted vault (stored at <code>PatientSelfReported</code>{" "}
                tier; never overwrites verified EHR records).
              </p>
              <div style={{ display: "grid", gap: 8 }}>
                <input
                  type="file"
                  accept=".json,.xml,application/json,application/fhir+json,application/xml,text/xml"
                  onChange={handleFhirUploadFile}
                />
                <textarea
                  className="input"
                  rows={4}
                  value={uploadText}
                  onChange={(e) => setUploadText(e.target.value)}
                  placeholder='Paste FHIR R4 JSON (Bundle, Resource, or Apple Health array) OR HL7 C-CDA XML (<ClinicalDocument ...>)'
                />
                <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy || !uploadText.trim()}
                    onClick={handleFhirUploadImport}
                  >
                    <Upload size={14} /> Import JSON / C-CDA into Vault
                  </button>
                  {uploadStatus && <span className="badge badge-pass">{uploadStatus}</span>}
                </div>
              </div>
            </div>

            <div className="card">
              <div className="card-header">
                <h3 className="card-title">
                  <Share2 size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                  1-Click Passcode-Protected Doctor Share Link
                </h3>
                <span className="badge badge-info">Zero-GET Leak</span>
              </div>
              <div style={{ display: "grid", gap: 10, maxWidth: 520 }}>
                <label className="muted">
                  Share Passcode (randomly generated via CSPRNG, min 4 chars):
                  <div style={{ display: "flex", gap: 8, marginTop: 4 }}>
                    <input
                      className="input"
                      value={sharePasscode}
                      onChange={(e) => setSharePasscode(e.target.value)}
                    />
                    <button
                      type="button"
                      className="btn"
                      onClick={() => setSharePasscode(generateRandomSixDigitPasscode())}
                    >
                      <RefreshCw size={14} /> Regenerate
                    </button>
                  </div>
                </label>
                <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13 }}>
                  <input
                    type="checkbox"
                    checked={shareSens}
                    onChange={(e) => setShareSens(e.target.checked)}
                  />
                  Include sensitive records (Substance Use / Part 2, Behavioral, HIV, Reproductive)
                </label>
                <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13 }}>
                  <input
                    type="checkbox"
                    checked={shareNotes}
                    onChange={(e) => setShareNotes(e.target.checked)}
                  />
                  Include unstructured clinical documents/notes
                </label>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={busy || sharePasscode.trim().length < 4}
                  onClick={handleCreateShare}
                >
                  Create Share Link
                </button>
              </div>
              {createdShareId && (
                <div style={{ marginTop: 12 }}>
                  <div className="badge badge-pass">Share Link Ready</div>
                  <div className="mono" style={{ marginTop: 6 }}>
                    <a
                      href={`/share/${createdShareId}`}
                      style={{ color: "var(--accent)", textDecoration: "underline" }}
                    >
                      {window.location.origin}/share/{createdShareId}
                    </a>{" "}
                    (Passcode: {createdSharePasscode})
                  </div>
                </div>
              )}
            </div>

            {chart && (
              <>
                <LongitudinalClinicalChart
                  chart={chart}
                  audience="patient"
                  title="My Labs, Vitals & Medication Timeline"
                  onCiteClick={inspectCite}
                />
                <MedicationTimelineCard chart={chart} onCiteClick={inspectCite} />
              </>
            )}

            <div className="card" style={{ borderColor: "#fecaca" }}>
              <div className="card-header">
                <h3 className="card-title">Right to Delete (Crypto-Shred Vault)</h3>
                <button type="button" className="btn btn-danger" disabled={busy} onClick={handleShredVault}>
                  <Trash2 size={14} /> Crypto-Shred My DEK
                </button>
              </div>
              <div className="muted">
                Destroys the per-patient AES-256-GCM Data Encryption Key while preserving the
                zero-PHI HMAC audit chain.
              </div>
            </div>
          </div>
        )}

        {tab === "mcp" && (
          <div>
            <div className="card">
              <div className="card-header">
                <h3 className="card-title">
                  <KeyRound size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                  Connect External AI Agent via Patient MCP (<code>/mcp/patient</code>)
                </h3>
                <span className="badge badge-warn">OAuth 2.1 + PKCE Ready</span>
              </div>
              <div className="mono muted" style={{ marginBottom: 10 }}>
                Discovery: {window.location.origin}/.well-known/oauth-protected-resource
              </div>
              <div style={{ display: "grid", gap: 10 }}>
                <input
                  className="input"
                  value={clientName}
                  onChange={(e) => setClientName(e.target.value)}
                  placeholder="External AI Client Name"
                />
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
                    background: "var(--warn-bg)",
                    padding: 10,
                    borderRadius: 10,
                  }}
                >
                  <input
                    type="checkbox"
                    checked={ackNonHipaa}
                    onChange={(e) => setAckNonHipaa(e.target.checked)}
                  />
                  <span>
                    I understand this export is authorized under HIPAA Right of Access, and once my
                    data is sent to an external consumer AI app, HIPAA protections do not apply to
                    that third-party app. Revoking stops future reads but cannot recall already
                    read data.
                  </span>
                </label>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!ackNonHipaa || busy}
                  onClick={handleMintGrant}
                >
                  Mint Scoped Patient MCP Token
                </button>
              </div>

              {newRawToken && (
                <div style={{ marginTop: 14 }}>
                  <div className="badge badge-pass">Copy Streamable HTTP MCP Config</div>
                  <pre className="code-box">
                    {JSON.stringify(
                      {
                        mcpServers: {
                          "nextehr-patient-vault": {
                            type: "streamable-http",
                            url: `${window.location.origin}/mcp/patient`,
                            headers: {
                              Authorization: `Bearer ${newRawToken}`,
                            },
                          },
                        },
                      },
                      null,
                      2
                    )}
                  </pre>
                </div>
              )}
            </div>

            <ConsentMatrix
              grants={grants}
              chart={chart}
              onCiteClick={inspectCite}
              onRevoke={handleRevoke}
              busy={busy}
            />

            <div className="card">
              <div className="card-header">
                <h3 className="card-title">Active & Revoked MCP Grants</h3>
              </div>
              {grants.map((g) => (
                <div
                  key={g.grant_id}
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    alignItems: "center",
                    padding: "10px 0",
                    borderBottom: "1px solid var(--border)",
                  }}
                >
                  <div>
                    <strong>{g.client_name}</strong>{" "}
                    <span className="mono muted">({g.grant_id})</span>
                    <div className="muted">
                      Sensitivities:{" "}
                      {g.allowed_sensitivities.length > 0
                        ? g.allowed_sensitivities.join(", ")
                        : "NONE (All gated OFF)"}{" "}
                      • Notes: {g.allow_unstructured_notes ? "Allowed" : "Blocked"}
                    </div>
                  </div>
                  {g.revoked_at ? (
                    <span className="badge badge-block">REVOKED</span>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-danger"
                      disabled={busy}
                      onClick={() => handleRevoke(g.grant_id)}
                    >
                      <Trash2 size={14} /> 1-Click Revoke
                    </button>
                  )}
                </div>
              ))}
            </div>

            {audit && (
              <div className="card">
                <div className="card-header">
                  <h3 className="card-title">
                    {audit.chain_valid ? (
                      <ShieldCheck size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                    ) : (
                      <ShieldAlert size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                    )}
                    HMAC-Signed Zero-PHI Audit Ledger ({audit.chain_length} events)
                  </h3>
                  <span className={audit.chain_valid ? "badge badge-pass" : "badge badge-block"}>
                    {audit.chain_valid ? "CHAIN INTEGRITY VERIFIED" : "TAMPER DETECTED"}
                  </span>
                </div>
                {audit.events.slice(0, 12).map((ev) => (
                  <div
                    key={ev.audit_id}
                    className="mono"
                    style={{
                      padding: "6px 0",
                      borderBottom: "1px solid var(--border)",
                      display: "flex",
                      justifyContent: "space-between",
                      gap: 10,
                    }}
                  >
                    <span>
                      [{ev.actor_kind}:{ev.actor_id}] <strong>{ev.action}</strong>
                    </span>
                    <span className="muted">hmac:{ev.entry_hmac.slice(0, 12)}…</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {provenanceJson && (
          <div className="drawer-backdrop" onClick={() => setProvenanceJson(null)}>
            <div className="drawer" onClick={(e) => e.stopPropagation()}>
              <div className="card-header">
                <h3 className="card-title">FHIR Source Envelope</h3>
                <button type="button" className="btn" onClick={() => setProvenanceJson(null)}>
                  Close
                </button>
              </div>
              <pre className="code-box">{provenanceJson}</pre>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
