import React, { useEffect, useRef, useState } from "react";
import { ApiError, api } from "../api";
import { CitedText, MedicationTimelineCard } from "../components/ClinicalCards";
import { LongitudinalClinicalChart } from "../components/ClinicalCharts";
import { ClinicalFlowsheet, EncountersNotesPanel } from "../components/ClinicalWorkflows";
import {
  PatientAvsAndVaccinesPanel,
  PatientCareTeamMessagesPanel,
} from "../components/ClinicalSuiteV09";
import {
  ChartHistoryAndAmendmentsPanel,
  PatientAppointmentsPanel,
} from "../components/ClinicalSuiteV10";
import { ConsentMatrix } from "../components/ConsentMatrix";
import { PatientConversationHub } from "../components/ConversationStudio";
import {
  AuditEventRecord,
  CompiledChart,
  ConsentGrant,
  DemoAccountsInfo,
  HandoffSummaryResponse,
  PatientMessagesResponse,
  SendPatientMessageResponse,
} from "../types";
import { LogOut, RefreshCw, Trash2, Upload, X } from "lucide-react";
import "../styles/workspace.css";

type VaultTab =
  | "companion"
  | "visits_prep"
  | "appointments"
  | "avs"
  | "messages"
  | "notes"
  | "vault"
  | "mcp";

const VAULT_TABS: { id: VaultTab; label: string }[] = [
  { id: "companion", label: "Health companion" },
  { id: "visits_prep", label: "Visit prep & summaries" },
  { id: "appointments", label: "Appointments" },
  { id: "avs", label: "After-visit & vaccines" },
  { id: "messages", label: "Message care team" },
  { id: "notes", label: "Visits & notes" },
  { id: "vault", label: "Vault, IPS & share" },
  { id: "mcp", label: "AI & MCP control" },
];

const COMPANION_PROMPTS: { label: string; prompt: string }[] = [
  { label: "Explain my kidney & A1c labs", prompt: "Explain my latest kidney creatinine and A1c labs" },
  { label: "Review my active medications", prompt: "List the medications I am currently taking" },
  { label: "Test red-flag escalation", prompt: "It feels like an elephant sitting on my chest" },
];

/** Read a stored JWT, discarding (and clearing) malformed or expired tokens so no authed call fires with them. */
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
  const [patientJwt, setPatientJwt] = useState<string | undefined>(() =>
    readStoredJwt("nextehr_patient_jwt", ["nextehr_patient_id"])
  );
  const [loginPasscode, setLoginPasscode] = useState("");
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [demoInfo, setDemoInfo] = useState<DemoAccountsInfo | null>(null);

  const [tab, setTab] = useState<VaultTab>("companion");
  const [chart, setChart] = useState<CompiledChart | null>(null);
  const [grants, setGrants] = useState<ConsentGrant[]>([]);
  const [audit, setAudit] = useState<{
    chain_valid: boolean;
    chain_length: number;
    events: AuditEventRecord[];
  } | null>(null);
  const [handoffSummary, setHandoffSummary] = useState<HandoffSummaryResponse | null>(null);
  const [handoffLoading, setHandoffLoading] = useState(false);
  const [patientMessages, setPatientMessages] = useState<PatientMessagesResponse | null>(null);
  const [messagesLoading, setMessagesLoading] = useState(false);
  const [sendingMessage, setSendingMessage] = useState(false);
  const [messagesErr, setMessagesErr] = useState<string | null>(null);
  const [msgRedFlagBanner, setMsgRedFlagBanner] = useState<string | null>(null);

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
  const [patientAgentTab, setPatientAgentTab] = useState<"mcp" | "openai_responses" | "openai_sdk">(
    "mcp"
  );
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
    setHandoffSummary(null);
    setHandoffLoading(false);
    setPatientMessages(null);
    setMessagesLoading(false);
    setSendingMessage(false);
    setMessagesErr(null);
    setMsgRedFlagBanner(null);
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

  // Public endpoint, only needed for the login hint.
  useEffect(() => {
    if (patientJwt) return;
    const controller = new AbortController();
    api.demoAccounts(controller.signal).then(setDemoInfo).catch(() => null);
    return () => controller.abort();
  }, [patientJwt]);

  async function refreshAll(pid: string, jwt: string, signal?: AbortSignal) {
    // getChart is the single auth probe: a stale token yields one 401 (then logout) instead of parallel 401s.
    setHandoffLoading(true);
    setMessagesLoading(true);
    const c = await api.getChart(pid, undefined, undefined, jwt, signal).catch((err) => {
      if (err instanceof ApiError && err.status === 401) throw err;
      if (err instanceof DOMException && err.name === "AbortError") throw err;
      return null;
    });
    if (signal?.aborted) return;
    const [g, a, hs, pm] = await Promise.all([
      api.listGrants(pid, jwt, signal),
      api.listAudit(pid, jwt, signal),
      c
        ? api.getHandoffSummary(pid, undefined, jwt, signal).catch((err) => {
            if (err instanceof ApiError && err.status === 401) throw err;
            if (err instanceof DOMException && err.name === "AbortError") throw err;
            return null;
          })
        : Promise.resolve(null),
      c
        ? api.listPatientMessages(pid, jwt, signal).catch((err) => {
            if (err instanceof ApiError && err.status === 401) throw err;
            if (err instanceof DOMException && err.name === "AbortError") throw err;
            setMessagesErr(err instanceof Error ? err.message : String(err));
            return null;
          })
        : Promise.resolve(null),
    ]);
    if (signal?.aborted) return;
    if (c) setChart(c.chart);
    setGrants(g);
    setAudit(a);
    setHandoffSummary(hs);
    setHandoffLoading(false);
    if (pm) {
      setPatientMessages(pm);
      setMessagesErr(null);
    }
    setMessagesLoading(false);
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

  async function handleRefreshMessages() {
    if (!patientJwt) return;
    setMessagesLoading(true);
    setMessagesErr(null);
    try {
      const pm = await api.listPatientMessages(patientId, patientJwt);
      setPatientMessages(pm);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handlePatientLogout();
        return;
      }
      setMessagesErr(err instanceof Error ? err.message : String(err));
    } finally {
      setMessagesLoading(false);
    }
  }

  async function handleSendCareTeamMessage(
    subject: string,
    body: string
  ): Promise<SendPatientMessageResponse | void> {
    if (!patientJwt || sendingMessage) return;
    setSendingMessage(true);
    setMessagesErr(null);
    setActionErr(null);
    try {
      const res = await api.sendPatientMessage(
        patientId,
        { subject: subject.trim(), body: body.trim() },
        patientJwt
      );
      if (res.red_flag.triggered) {
        setMsgRedFlagBanner(res.red_flag.emergency_banner);
      }
      setPatientMessages((prev) =>
        prev
          ? {
              ...prev,
              emergency_disclaimer: res.emergency_disclaimer,
              messages: [res.item, ...prev.messages.filter((m) => m.item_id !== res.item.item_id)],
            }
          : {
              patient_id: patientId,
              emergency_disclaimer: res.emergency_disclaimer,
              messages: [res.item],
            }
      );
      refreshAll(patientId, patientJwt).catch(() => null);
      return res;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handlePatientLogout();
        return;
      }
      const msg = err instanceof Error ? err.message : String(err);
      setMessagesErr(msg);
      throw err;
    } finally {
      setSendingMessage(false);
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

  // Escape closes the provenance drawer
  useEffect(() => {
    if (!provenanceJson) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") setProvenanceJson(null);
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [provenanceJson]);

  if (!patientJwt) {
    return (
      <div className="ws-auth">
        <div className="card auth-card">
          <span className="eyebrow">Personal health vault</span>
          <h1 className="auth-title">Sign in</h1>
          <p className="auth-lede">
            Your vault requires a patient-bound bearer token, so no other actor can authorize AI
            grants or crypto-shred your records.
          </p>
          {demoInfo?.enabled && (
            <div className="auth-hint">
              Synthetic sandbox · patients{" "}
              {(demoInfo.patients.length > 0
                ? demoInfo.patients.map((p) => p.patient_id)
                : ["patient-maria-garcia", "patient-marcus-vance", "patient-david-chen"]
              ).map((pid, idx) => (
                <React.Fragment key={pid}>
                  {idx > 0 ? " · " : null}
                  <span className="mono" style={{ whiteSpace: "nowrap" }}>
                    {pid}
                  </span>
                </React.Fragment>
              ))}{" "}
              · passcode <span className="mono">1234</span>
            </div>
          )}
          <form className="auth-form" onSubmit={handlePatientLogin}>
            <label>
              Patient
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
                  autoComplete="username"
                  placeholder="Patient ID"
                  value={patientId}
                  onChange={(e) => setPatientId(e.target.value)}
                  required
                />
              )}
            </label>
            <label>
              Passcode
              <input
                className="input"
                type="password"
                autoComplete="current-password"
                value={loginPasscode}
                onChange={(e) => setLoginPasscode(e.target.value)}
                required
              />
            </label>
            {loginErr && <div className="notice notice-critical">{loginErr}</div>}
            <button type="submit" className="btn btn-primary">
              Unlock vault
            </button>
          </form>
        </div>
      </div>
    );
  }

  const urgentBannerText = chatReply?.redFlagUrgent ? chatReply.banner : msgRedFlagBanner;

  return (
    <div>
      <div
        className={urgentBannerText ? "emergency-banner urgent" : "emergency-banner"}
        role={urgentBannerText ? "alert" : undefined}
      >
        {urgentBannerText ??
          "Not for medical emergencies — NextEHR explains your existing records only (non-diagnostic). For emergencies call 911 or 988."}
      </div>

      <div className="container">
        <header className="page-head">
          <div>
            <span className="eyebrow">Personal health vault</span>
            <h1 className="page-title">{chart?.safety_banner.patient_name ?? patientId}</h1>
            <p className="page-lede">
              Encrypted per-patient AES-256-GCM vault · signed in as{" "}
              <span className="mono">{patientId}</span>
            </p>
          </div>
          <div className="pv-row">
            <div className="seg pv-tabs" role="tablist" aria-label="Vault sections">
              {VAULT_TABS.map((t) => (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={tab === t.id}
                  className={`seg-btn${tab === t.id ? " is-active" : ""}`}
                  onClick={() => setTab(t.id)}
                >
                  {t.label}
                </button>
              ))}
            </div>
            <button type="button" className="btn btn-sm" onClick={handlePatientLogout}>
              <LogOut size={14} /> Sign out
            </button>
          </div>
        </header>

        {actionErr && <div className="notice notice-critical">{actionErr}</div>}
        {shredStatus && <div className="notice notice-critical">{shredStatus}</div>}

        {tab === "companion" && (
          <div>
            <section className="card">
              <header className="card-header">
                <div>
                  <span className="eyebrow">Health companion · non-SaMD</span>
                  <h3 className="section-title">Ask about your records</h3>
                </div>
                <span className="tag">Explains records only</span>
              </header>
              <div className="pv-suggest">
                {COMPANION_PROMPTS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    className="pill"
                    disabled={asking}
                    onClick={() => handleAsk(p.prompt)}
                  >
                    {p.label}
                  </button>
                ))}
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
                  aria-label="Ask about your records"
                  placeholder="Ask about a lab result, medication instruction, or visit prep…"
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                />
                <button type="submit" className="btn btn-primary" disabled={asking || !question.trim()}>
                  {asking ? "Checking…" : "Ask"}
                </button>
              </form>
            </section>

            {chatReply && (
              <section className="card" aria-live="polite">
                <header className="card-header">
                  <div>
                    <span className="eyebrow">Record explanation</span>
                    <h3 className="section-title">What your records say</h3>
                  </div>
                  {chatReply.flaggedUnverifiedCount === 0 ? (
                    <span className="status status-ok">Cited to your vault</span>
                  ) : (
                    <span className="status status-watch">
                      {chatReply.flaggedUnverifiedCount} unverified segment
                      {chatReply.flaggedUnverifiedCount === 1 ? "" : "s"}
                    </span>
                  )}
                </header>
                <p className="pv-answer">
                  <CitedText text={chatReply.narrative} onCiteClick={inspectCite} />
                </p>
                {chatReply.questions.length > 0 && (
                  <div className="pv-questions">
                    <span className="eyebrow">Questions to bring to your doctor</span>
                    <ul>
                      {chatReply.questions.map((q, i) => (
                        <li key={i}>{q}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </section>
            )}

            {chart && (
              <LongitudinalClinicalChart
                chart={chart}
                compact
                audience="patient"
                title="Your labs & vitals over time"
                onCiteClick={inspectCite}
              />
            )}
          </div>
        )}

        {tab === "visits_prep" && (
          <div>
            <PatientConversationHub
              patientId={patientId}
              patientJwt={patientJwt}
              onAskCompanion={(p) => {
                setQuestion(p);
                setTab("companion");
              }}
              onMessageCareTeam={() => setTab("messages")}
            />
          </div>
        )}

        {tab === "appointments" && (
          <div>
            <PatientAppointmentsPanel patientId={patientId} patientJwt={patientJwt} />
          </div>
        )}

        {tab === "avs" && (
          <div>
            {chart ? (
              <PatientAvsAndVaccinesPanel
                chart={chart}
                summary={handoffSummary}
                loading={handoffLoading && !handoffSummary}
                onCiteClick={inspectCite}
              />
            ) : (
              <section className="card">
                <p className="muted">Loading after-visit summary and immunizations…</p>
              </section>
            )}
          </div>
        )}

        {tab === "messages" && (
          <div>
            <PatientCareTeamMessagesPanel
              data={patientMessages}
              loading={messagesLoading && !patientMessages}
              sending={sendingMessage}
              error={messagesErr}
              onSend={handleSendCareTeamMessage}
              onRefresh={handleRefreshMessages}
            />
          </div>
        )}

        {tab === "notes" && (
          <div className="pv-notes">
            {chart ? (
              <>
                <EncountersNotesPanel
                  key={patientId}
                  chart={chart}
                  patientId={patientId}
                  readOnly
                  audience="patient"
                  onCiteClick={inspectCite}
                />
                <ChartHistoryAndAmendmentsPanel
                  patientJwt={patientJwt}
                  patientId={patientId}
                  chart={chart}
                  readOnly={false}
                />
                <ClinicalFlowsheet
                  chart={chart}
                  audience="patient"
                  onCiteClick={inspectCite}
                />
              </>
            ) : (
              <section className="card">
                <p className="muted">Loading visits and notes…</p>
              </section>
            )}
          </div>
        )}

        {tab === "vault" && (
          <div>
            <div className="grid-2">
              <section className="card">
                <header className="card-header">
                  <div>
                    <span className="eyebrow">HIE · TEFCA</span>
                    <h3 className="section-title">Pull external records</h3>
                  </div>
                </header>
                <div className="pv-stack">
                  <p className="muted">
                    Pull external cardiology, Quest, and hospital records from configured external
                    FHIR / TEFCA endpoints into your vault.
                  </p>
                  <div>
                    <button type="button" className="btn btn-primary" disabled={busy} onClick={handlePullHie}>
                      Pull external EHR records
                    </button>
                  </div>
                  {hieStatus && <div className="notice notice-ok">{hieStatus}</div>}
                </div>
              </section>

              <section className="card">
                <header className="card-header">
                  <div>
                    <span className="eyebrow">HL7 IPS · ISO 27269</span>
                    <h3 className="section-title">Export your summary</h3>
                  </div>
                </header>
                <div className="pv-stack">
                  <select
                    className="input"
                    aria-label="IPS profile pack"
                    value={ipsPack}
                    onChange={(e) =>
                      setIpsPack(e.target.value as "us_core" | "india_abdm" | "eu_ehds")
                    }
                  >
                    <option value="us_core">US Core + IPS</option>
                    <option value="india_abdm">India ABDM IN-PS v7</option>
                    <option value="eu_ehds">EU EHDS Patient Summary</option>
                  </select>
                  <div className="pv-row">
                    <button type="button" className="btn btn-primary" disabled={busy} onClick={handleExportIps}>
                      Export $summary
                    </button>
                    <button type="button" className="btn" disabled={busy} onClick={handleExportCcda}>
                      Export C-CDA R2.1 XML
                    </button>
                  </div>
                </div>
                {ipsPreview && <pre className="code-box pv-preview">{ipsPreview}</pre>}
                {ccdaPreview && <pre className="code-box pv-preview">{ccdaPreview}</pre>}
              </section>
            </div>

            <section className="card">
              <header className="card-header">
                <div>
                  <span className="eyebrow">Apple Health · USCDI FHIR R4 · C-CDA</span>
                  <h3 className="section-title">Upload records</h3>
                </div>
                <span className="tag">Monotonic trust protected</span>
              </header>
              <div className="pv-stack">
                <p className="muted">
                  Import a FHIR R4 Bundle, Apple Health Clinical Record JSON, or HL7 C-CDA R2.1 XML
                  portal export into your encrypted vault (stored at <code>PatientSelfReported</code>{" "}
                  tier; never overwrites verified EHR records).
                </p>
                <input
                  type="file"
                  aria-label="Choose FHIR JSON or C-CDA XML file"
                  accept=".json,.xml,application/json,application/fhir+json,application/xml,text/xml"
                  onChange={handleFhirUploadFile}
                />
                <textarea
                  className="input"
                  rows={4}
                  aria-label="FHIR JSON or C-CDA XML"
                  value={uploadText}
                  onChange={(e) => setUploadText(e.target.value)}
                  placeholder="Paste FHIR R4 JSON (Bundle, Resource, or Apple Health array) OR HL7 C-CDA XML (<ClinicalDocument …>)"
                />
                <div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy || !uploadText.trim()}
                    onClick={handleFhirUploadImport}
                  >
                    <Upload size={14} /> Import into vault
                  </button>
                </div>
                {uploadStatus && <div className="notice notice-ok">{uploadStatus}</div>}
              </div>
            </section>

            <section className="card">
              <header className="card-header">
                <div>
                  <span className="eyebrow">Doctor share link · zero-GET leak</span>
                  <h3 className="section-title">Share with a clinician</h3>
                </div>
              </header>
              <div className="pv-stack">
                <label className="pv-stack">
                  <span className="muted">Share passcode (CSPRNG-generated, min 4 characters)</span>
                  <span className="command-row">
                    <input
                      className="input mono"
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
                  </span>
                </label>
                <label className="pv-check">
                  <input
                    type="checkbox"
                    checked={shareSens}
                    onChange={(e) => setShareSens(e.target.checked)}
                  />
                  <span>Include sensitive records (Substance use / Part 2, behavioral, HIV, reproductive)</span>
                </label>
                <label className="pv-check">
                  <input
                    type="checkbox"
                    checked={shareNotes}
                    onChange={(e) => setShareNotes(e.target.checked)}
                  />
                  <span>Include unstructured clinical documents / notes</span>
                </label>
                <div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={busy || sharePasscode.trim().length < 4}
                    onClick={handleCreateShare}
                  >
                    Create share link
                  </button>
                </div>
                {createdShareId && (
                  <div className="notice notice-ok">
                    <span>
                      Share link ready:{" "}
                      <a className="pv-link mono" href={`/share/${createdShareId}`}>
                        {window.location.origin}/share/{createdShareId}
                      </a>{" "}
                      · passcode <span className="mono">{createdSharePasscode}</span>
                    </span>
                  </div>
                )}
              </div>
            </section>

            {chart && (
              <>
                <LongitudinalClinicalChart
                  chart={chart}
                  audience="patient"
                  title="My labs, vitals & medication timeline"
                  onCiteClick={inspectCite}
                />
                <MedicationTimelineCard chart={chart} readOnly onCiteClick={inspectCite} />
              </>
            )}

            <section className="card">
              <header className="card-header">
                <div>
                  <span className="eyebrow">Right to delete</span>
                  <h3 className="section-title">Crypto-shred vault</h3>
                </div>
                <button type="button" className="btn btn-danger" disabled={busy} onClick={handleShredVault}>
                  <Trash2 size={14} /> Crypto-shred my DEK
                </button>
              </header>
              <div className="notice notice-critical">
                Irreversible. Destroys the per-patient AES-256-GCM data encryption key while
                preserving the zero-PHI HMAC audit chain.
              </div>
            </section>
          </div>
        )}

        {tab === "mcp" && (
          <div>
            <section className="card">
              <header className="card-header">
                <div>
                  <span className="eyebrow">Patient MCP · /mcp/patient</span>
                  <h3 className="section-title">Connect an external AI agent</h3>
                </div>
                <span className="tag">OAuth 2.1 + PKCE ready</span>
              </header>
              <div className="pv-stack">
                <div className="mono muted">
                  Discovery: {window.location.origin}/.well-known/oauth-protected-resource
                </div>
                <label className="pv-stack">
                  <span className="muted">External AI client name</span>
                  <input
                    className="input"
                    value={clientName}
                    onChange={(e) => setClientName(e.target.value)}
                    placeholder="External AI client name"
                  />
                </label>
                <span className="eyebrow">Sensitive category opt-ins · default-deny</span>
                {SENSITIVITY_OPTIONS.map((opt) => (
                  <label key={opt.id} className="pv-check">
                    <input
                      type="checkbox"
                      checked={selectedSens.includes(opt.id)}
                      onChange={(e) =>
                        setSelectedSens((prev) =>
                          e.target.checked ? [...prev, opt.id] : prev.filter((x) => x !== opt.id)
                        )
                      }
                    />
                    <span>{opt.label}</span>
                  </label>
                ))}
                <label className="pv-check">
                  <input
                    type="checkbox"
                    checked={allowNotes}
                    onChange={(e) => setAllowNotes(e.target.checked)}
                  />
                  <span>Allow unstructured clinical notes (DocumentReference)</span>
                </label>
                <label className="pv-check pv-ack">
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
                <div>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!ackNonHipaa || busy}
                    onClick={handleMintGrant}
                  >
                    Mint scoped patient MCP token
                  </button>
                </div>

                {newRawToken && (
                  <>
                    <div className="notice notice-ok">
                      Token minted — copy this agent config now; the raw secret is shown once.
                    </div>
                    <div className="pill-row" role="tablist" aria-label="Patient agent format">
                      <button
                        type="button"
                        role="tab"
                        aria-selected={patientAgentTab === "mcp"}
                        className={`pill${patientAgentTab === "mcp" ? " active" : ""}`}
                        onClick={() => setPatientAgentTab("mcp")}
                      >
                        MCP (Claude / Cursor)
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={patientAgentTab === "openai_responses"}
                        className={`pill${patientAgentTab === "openai_responses" ? " active" : ""}`}
                        onClick={() => setPatientAgentTab("openai_responses")}
                      >
                        OpenAI Responses / Agents SDK
                      </button>
                      <button
                        type="button"
                        role="tab"
                        aria-selected={patientAgentTab === "openai_sdk"}
                        className={`pill${patientAgentTab === "openai_sdk" ? " active" : ""}`}
                        onClick={() => setPatientAgentTab("openai_sdk")}
                      >
                        OpenAI SDK (/v1)
                      </button>
                    </div>
                    <pre className="code-box">
                      {patientAgentTab === "openai_sdk"
                        ? [
                            "from openai import OpenAI",
                            "",
                            "client = OpenAI(",
                            `    base_url="${window.location.origin}/v1",`,
                            `    api_key="${newRawToken}",`,
                            ")",
                            "resp = client.chat.completions.create(",
                            '    model="nextehr-patient-companion",',
                            '    messages=[{"role": "user", "content": "Explain my latest kidney labs"}],',
                            ")",
                          ].join("\n")
                        : JSON.stringify(
                            patientAgentTab === "openai_responses"
                              ? {
                                  model: "gpt-4.1",
                                  tools: [
                                    {
                                      type: "mcp",
                                      server_label: "nextehr_patient_vault",
                                      server_url: `${window.location.origin}/mcp/patient`,
                                      require_approval: "never",
                                      headers: {
                                        Authorization: `Bearer ${newRawToken}`,
                                      },
                                    },
                                  ],
                                }
                              : {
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
                  </>
                )}
              </div>
            </section>

            <ConsentMatrix
              grants={grants}
              chart={chart}
              onCiteClick={inspectCite}
              onRevoke={handleRevoke}
              busy={busy}
            />

            <section className="card">
              <header className="card-header">
                <div>
                  <span className="eyebrow">Grants</span>
                  <h3 className="section-title">Active &amp; revoked MCP grants</h3>
                </div>
                <span className="muted">{grants.length} total</span>
              </header>
              {grants.length === 0 && <p className="muted">No grants minted yet.</p>}
              {grants.map((g) => (
                <div key={g.grant_id} className="pv-list-row">
                  <div>
                    <strong>{g.client_name}</strong> <span className="mono muted">({g.grant_id})</span>
                    <div className="muted">
                      Sensitivities:{" "}
                      {g.allowed_sensitivities.length > 0
                        ? g.allowed_sensitivities.join(", ")
                        : "none (all gated off)"}{" "}
                      · Notes: {g.allow_unstructured_notes ? "allowed" : "blocked"}
                    </div>
                  </div>
                  {g.revoked_at ? (
                    <span className="status status-critical">Revoked</span>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      disabled={busy}
                      onClick={() => handleRevoke(g.grant_id)}
                    >
                      <Trash2 size={14} /> Revoke
                    </button>
                  )}
                </div>
              ))}
            </section>

            {audit && (
              <section className="card">
                <header className="card-header">
                  <div>
                    <span className="eyebrow">HMAC-signed · zero-PHI</span>
                    <h3 className="section-title">Audit ledger ({audit.chain_length} events)</h3>
                  </div>
                  <span className={audit.chain_valid ? "status status-ok" : "status status-critical"}>
                    {audit.chain_valid ? "Chain integrity verified" : "Tamper detected"}
                  </span>
                </header>
                {audit.events.slice(0, 12).map((ev) => (
                  <div key={ev.audit_id} className="mono pv-audit-row">
                    <span>
                      [{ev.actor_kind}:{ev.actor_id}] <strong>{ev.action}</strong>
                    </span>
                    <span className="muted">hmac:{ev.entry_hmac.slice(0, 12)}…</span>
                  </div>
                ))}
              </section>
            )}
          </div>
        )}

        {provenanceJson && (
          <div className="drawer-backdrop" onClick={() => setProvenanceJson(null)}>
            <div
              className="drawer"
              role="dialog"
              aria-modal="true"
              aria-label="FHIR source"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="card-header">
                <div>
                  <span className="eyebrow">FHIR source</span>
                  <h3 className="section-title">Source envelope</h3>
                </div>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm btn-icon"
                  aria-label="Close"
                  onClick={() => setProvenanceJson(null)}
                >
                  <X size={14} />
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
