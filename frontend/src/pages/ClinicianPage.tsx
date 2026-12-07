import React, { useEffect, useRef, useState } from "react";
import { useParams } from "react-router-dom";
import { ApiError, api } from "../api";
import {
  CitedText,
  LabTrendCard,
  MedicationTimelineCard,
  ProblemSummaryCard,
  ProposalSignCard,
  SafetyFindingsCard,
  SafetyStrip,
} from "../components/ClinicalCards";
import {
  LongitudinalClinicalChart,
  MedicationTimelineStrip,
  OrganSystemKpiGrid,
} from "../components/ClinicalCharts";
import { SafetySimulator } from "../components/SafetySimulator";
import {
  AmbientExtraction,
  CardRef,
  ClinicalProposal,
  CompiledChart,
  DemoAccountsInfo,
  OrganLens,
  PatientListEntry,
  PendedDraftOrderKind,
  RemoteFhirStatus,
  SafetyReport,
  WorkspaceResponse,
} from "../types";
import {
  Activity,
  AudioLines,
  ChartLine,
  Check,
  Clock,
  Copy,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Mic,
  Pill,
  RefreshCw,
  Send,
  ShieldCheck,
  Sparkles,
  X,
} from "lucide-react";

type CockpitTab = "overview" | "charts" | "simulator" | "meds" | "copilot";

const COCKPIT_TABS: { id: CockpitTab; label: string }[] = [
  { id: "overview", label: "Cockpit Overview" },
  { id: "charts", label: "Lab & Med Charts" },
  { id: "simulator", label: "Safety Simulator" },
  { id: "meds", label: "Medications & Problems" },
  { id: "copilot", label: "AI Copilot" },
];

function cockpitTabIcon(tab: CockpitTab) {
  switch (tab) {
    case "overview":
      return <LayoutDashboard size={14} />;
    case "charts":
      return <ChartLine size={14} />;
    case "simulator":
      return <Activity size={14} />;
    case "meds":
      return <Pill size={14} />;
    case "copilot":
      return <Sparkles size={14} />;
  }
}

const QUICK_COMMANDS = [
  "Show renal function, creatinine, and eGFR",
  "Review active medications and safety interactions",
  "Draft order for Amoxicillin 500mg TID",
  "Draft order for Ceftriaxone 1000mg daily",
  "Draft order for Ibuprofen 600mg TID",
  "Draft outpatient follow-up SOAP note",
];

function mergeProposals(
  created: ClinicalProposal[],
  prev: ClinicalProposal[]
): ClinicalProposal[] {
  const seen = new Set(created.map((p) => p.proposal_id));
  return [...created, ...prev.filter((p) => !seen.has(p.proposal_id))];
}

export function ClinicianPage() {
  const { shareId } = useParams<{ shareId?: string }>();
  const [shareSession, setShareSession] = useState<string | undefined>(undefined);
  const [passcode, setPasscode] = useState("");
  const [clinicianName, setClinicianName] = useState(
    () => sessionStorage.getItem("nextehr_clinician_name") ?? "Dr. Elena Rostova, MD"
  );
  const [redeemErr, setRedeemErr] = useState<string | null>(null);

  const [clinicianJwt, setClinicianJwt] = useState<string | undefined>(
    () => sessionStorage.getItem("nextehr_clinician_jwt") ?? undefined
  );
  const [loginId, setLoginId] = useState(
    () => sessionStorage.getItem("nextehr_clinician_id") ?? "clinician-demo-1"
  );
  const [loginName, setLoginName] = useState("Dr. Elena Rostova, MD");
  const [loginPasscode, setLoginPasscode] = useState("");
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [demoInfo, setDemoInfo] = useState<DemoAccountsInfo | null>(null);

  const [patients, setPatients] = useState<PatientListEntry[]>([]);
  const [patientId, setPatientId] = useState("patient-maria-garcia");
  const [chart, setChart] = useState<CompiledChart | null>(null);
  const [safetyReport, setSafetyReport] = useState<SafetyReport | null>(null);
  const [proposals, setProposals] = useState<ClinicalProposal[]>([]);
  const [chartErr, setChartErr] = useState<string | null>(null);

  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
  const [workspace, setWorkspace] = useState<WorkspaceResponse | null>(null);
  const [provenanceJson, setProvenanceJson] = useState<string | null>(null);
  const [provenanceTitle, setProvenanceTitle] = useState<string>("");
  const [listening, setListening] = useState(false);

  // Bi-temporal point-in-time state
  const [asOfInput, setAsOfInput] = useState("");
  const [activeAsOf, setActiveAsOf] = useState<string | undefined>(undefined);

  // Live Remote FHIR R4 sync state
  const [remoteStatus, setRemoteStatus] = useState<RemoteFhirStatus | null>(null);
  const [remotePatientInput, setRemotePatientInput] = useState("helios-patient-1");
  const [syncBanner, setSyncBanner] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);

  // Ambient Encounter & Drug/Dose Read-Back drawer
  const [showAmbient, setShowAmbient] = useState(false);
  const [transcript, setTranscript] = useState(
    "Patient reports mild dysuria and improving blood sugars. Start Ceftriaxone 1000 mg once daily and review kidney function."
  );
  const [ambientResult, setAmbientResult] = useState<{
    sourcePatientId: string;
    extraction: AmbientExtraction;
  } | null>(null);
  const [ambientBusy, setAmbientBusy] = useState(false);
  const [confirmedReadBacks, setConfirmedReadBacks] = useState<Record<number, boolean>>({});
  const [labBanner, setLabBanner] = useState<string | null>(null);
  const [showClinicianMcp, setShowClinicianMcp] = useState(false);
  const [mcpCopied, setMcpCopied] = useState(false);
  const [cockpitTab, setCockpitTab] = useState<CockpitTab>("overview");
  const [organLens, setOrganLens] = useState<OrganLens>("all");

  const queryAbortRef = useRef<AbortController | null>(null);
  const ambientAbortRef = useRef<AbortController | null>(null);
  const requestGenRef = useRef(0);
  const patientIdRef = useRef(patientId);
  patientIdRef.current = patientId;

  const activeShareSession = shareId ? shareSession : undefined;

  useEffect(() => {
    const controller = new AbortController();
    api.demoAccounts(controller.signal).then(setDemoInfo).catch(() => null);
    return () => controller.abort();
  }, []);

  useEffect(() => {
    if (shareId || !clinicianJwt) {
      setRemoteStatus(null);
      return;
    }
    const controller = new AbortController();
    api
      .remoteFhirStatus(clinicianJwt, controller.signal)
      .then(setRemoteStatus)
      .catch(() => null);
    return () => controller.abort();
  }, [shareId, clinicianJwt]);

  // Reset transient share / query / drawer state when switching between /clinician and /share/:shareId
  useEffect(() => {
    requestGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    setShareSession(undefined);
    setPasscode("");
    setRedeemErr(null);
    setWorkspace(null);
    setAmbientResult(null);
    setShowAmbient(false);
    setShowClinicianMcp(false);
    setMcpCopied(false);
    setProvenanceJson(null);
    setProvenanceTitle("");
    setChartErr(null);
    setSyncBanner(null);
    setLabBanner(null);
    setActiveAsOf(undefined);
    setAsOfInput("");
    setCockpitTab("overview");
    setOrganLens("all");
  }, [shareId]);

  useEffect(() => {
    if (shareId || !clinicianJwt) return;
    const controller = new AbortController();
    api
      .listPatients(clinicianJwt, controller.signal)
      .then((list) => {
        if (controller.signal.aborted) return;
        setPatients(list);
        if (list.length > 0 && !list.some((p) => p.patient_id === patientId)) {
          setPatientId(list[0].patient_id);
        }
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          handleLogout();
        }
      });
    return () => controller.abort();
  }, [shareId, clinicianJwt]);

  async function loadChart(
    pid: string,
    sessionTok?: string,
    asOf?: string,
    jwt?: string,
    signal?: AbortSignal
  ) {
    setChartErr(null);
    const data = await api.getChart(pid, sessionTok, asOf, jwt, signal);
    if (signal?.aborted) return;
    setChart(data.chart);
    setSafetyReport(data.safety_findings);
    setProposals(data.proposals);
  }

  useEffect(() => {
    if (shareId) {
      if (!activeShareSession) return;
    } else if (!clinicianJwt) {
      return;
    }

    const controller = new AbortController();
    requestGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    setLoading(false);
    setAmbientBusy(false);
    setChart(null);
    setSafetyReport(null);
    setProposals([]);
    setChartErr(null);

    loadChart(
      patientId,
      activeShareSession,
      activeAsOf,
      shareId ? undefined : clinicianJwt,
      controller.signal
    ).catch((err) => {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError && err.status === 401) {
        if (shareId) {
          setShareSession(undefined);
        } else {
          handleLogout();
        }
        return;
      }
      setChartErr(err instanceof Error ? err.message : String(err));
    });

    return () => controller.abort();
  }, [patientId, shareId, activeShareSession, activeAsOf, clinicianJwt]);

  async function handleClinicianSignIn(e: React.FormEvent) {
    e.preventDefault();
    setLoginErr(null);
    try {
      const res = await api.clinicianLogin(loginId.trim(), loginName.trim(), loginPasscode);
      sessionStorage.setItem("nextehr_clinician_jwt", res.access_token);
      sessionStorage.setItem("nextehr_clinician_id", res.clinician_id);
      sessionStorage.setItem("nextehr_clinician_name", res.display_name);
      setClinicianJwt(res.access_token);
      setLoginId(res.clinician_id);
      setClinicianName(res.display_name);
      setLoginPasscode("");
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : String(err));
    }
  }

  function handleLogout() {
    requestGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    sessionStorage.removeItem("nextehr_clinician_jwt");
    sessionStorage.removeItem("nextehr_clinician_id");
    sessionStorage.removeItem("nextehr_clinician_name");
    setClinicianJwt(undefined);
    setChart(null);
    setSafetyReport(null);
    setWorkspace(null);
    setProposals([]);
    setPatients([]);
    setAmbientResult(null);
    setShowAmbient(false);
    setShowClinicianMcp(false);
    setMcpCopied(false);
    setProvenanceJson(null);
    setProvenanceTitle("");
    setSyncBanner(null);
    setLabBanner(null);
    setChartErr(null);
    setActiveAsOf(undefined);
    setAsOfInput("");
    setCockpitTab("overview");
    setOrganLens("all");
  }

  async function handleRedeem(e: React.FormEvent) {
    e.preventDefault();
    if (!shareId) return;
    setRedeemErr(null);
    try {
      const res = await api.redeemShareLink(shareId, passcode, clinicianName);
      setShareSession(res.session_token);
      setPatientId(res.patient_id);
      setWorkspace(null);
      setPasscode("");
    } catch (err) {
      setRedeemErr(err instanceof Error ? err.message : String(err));
    }
  }

  async function runCommand(cmdText?: string) {
    if (shareId || !clinicianJwt || activeAsOf) return;
    const text = (cmdText ?? query).trim();
    if (!text) return;

    queryAbortRef.current?.abort();
    const controller = new AbortController();
    queryAbortRef.current = controller;
    const targetPid = patientId;
    const gen = ++requestGenRef.current;

    setLoading(true);
    setChartErr(null);
    try {
      const res = await api.clinicianQuery(targetPid, text, clinicianJwt, controller.signal);
      if (controller.signal.aborted || gen !== requestGenRef.current || targetPid !== patientId) {
        return;
      }
      setWorkspace(res.workspace);
      setChart(res.chart);
      setSafetyReport(res.safety_findings);
      if (res.created_proposals.length > 0) {
        setProposals((prev) => mergeProposals(res.created_proposals, prev));
      }
      setCockpitTab("copilot");
      if (!cmdText) setQuery("");
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setChartErr(err instanceof Error ? err.message : String(err));
    } finally {
      if (gen === requestGenRef.current) {
        setLoading(false);
      }
    }
  }

  async function handleAmbientExtract() {
    if (!clinicianJwt || activeAsOf || ambientBusy) return;
    ambientAbortRef.current?.abort();
    const controller = new AbortController();
    ambientAbortRef.current = controller;
    const targetPid = patientId;
    setAmbientBusy(true);
    setChartErr(null);
    try {
      const res = await api.ambientExtract(targetPid, transcript, clinicianJwt, controller.signal);
      if (controller.signal.aborted || targetPid !== patientId) return;
      setAmbientResult({ sourcePatientId: targetPid, extraction: res });
      setConfirmedReadBacks({});
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setChartErr(err instanceof Error ? err.message : String(err));
    } finally {
      setAmbientBusy(false);
    }
  }

  async function promoteAmbientOrder(idx: number) {
    if (!ambientResult || !clinicianJwt || activeAsOf || ambientBusy) return;
    if (ambientResult.sourcePatientId !== patientId) {
      setChartErr("Patient changed since ambient extraction — re-run extraction on active chart.");
      setAmbientResult(null);
      return;
    }
    const ord = ambientResult.extraction.extracted_orders[idx];
    setAmbientBusy(true);
    setChartErr(null);
    try {
      const prop = await api.createProposal(
        patientId,
        {
          kind: "pended_draft_order",
          medication_name: ord.medication_name,
          rxnorm_code: ord.rxnorm_code,
          dose_mg: ord.dose_mg,
          daily_frequency: ord.daily_frequency,
          sig: ord.sig,
          fhir_status: "draft",
          transmitted_to_pharmacy: false,
        },
        clinicianJwt
      );
      setProposals((prev) => mergeProposals([prop], prev));
      setShowAmbient(false);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setChartErr(err instanceof Error ? err.message : String(err));
    } finally {
      setAmbientBusy(false);
    }
  }

  async function handleOrderRenalLabs() {
    if (!clinicianJwt || activeAsOf) return;
    setChartErr(null);
    try {
      const res = await api.submitLabOrder(
        patientId,
        ["2160-0 (BMP/SCr)", "4548-4 (HbA1c)"],
        clinicianJwt
      );
      setLabBanner(`${res.rail_name}: ${res.order_id} (${res.status})`);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setChartErr(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleSyncHelios() {
    if (!clinicianJwt || syncing) return;
    const pid = remotePatientInput.trim();
    if (!pid) return;
    setSyncing(true);
    setChartErr(null);
    try {
      const res = await api.remoteFhirSync(pid, clinicianJwt);
      setSyncBanner(
        `Synced ${res.synced_count} resources from ${res.vendor} for Patient/${res.patient_id}`
      );
      const list = await api.listPatients(clinicianJwt);
      setPatients(list);
      setWorkspace(null);
      setAmbientResult(null);
      setLabBanner(null);
      setProvenanceJson(null);
      setOrganLens("all");
      setPatientId(res.patient_id);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setChartErr(err instanceof Error ? err.message : String(err));
    } finally {
      setSyncing(false);
    }
  }

  function startVoiceDictation() {
    const SpeechRec =
      (window as unknown as Record<string, unknown>).SpeechRecognition ||
      (window as unknown as Record<string, unknown>).webkitSpeechRecognition;
    if (!SpeechRec) {
      setChartErr("Browser speech recognition unavailable here — use OS dictation or type directly.");
      return;
    }
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const rec = new (SpeechRec as any)();
    rec.lang = "en-US";
    rec.interimResults = false;
    setListening(true);
    rec.onresult = (ev: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => {
      const t = ev.results[0][0].transcript;
      setQuery(t);
      setListening(false);
    };
    rec.onerror = () => setListening(false);
    rec.onend = () => setListening(false);
    rec.start();
  }

  async function inspectProvenance(citeRef: string) {
    const clean = citeRef.split("#")[0];
    const [rtype, rid] = clean.split("/");
    if (!rtype || !rid) return;
    setChartErr(null);
    try {
      const raw = await api.getRawResource(
        patientId,
        rtype,
        rid,
        activeShareSession,
        shareId ? undefined : clinicianJwt
      );
      setProvenanceTitle(citeRef);
      setProvenanceJson(JSON.stringify(raw, null, 2));
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        if (shareId) setShareSession(undefined);
        else handleLogout();
        return;
      }
      setChartErr(err instanceof Error ? err.message : String(err));
    }
  }

  function handlePatientSelect(newPid: string) {
    requestGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    setLoading(false);
    setAmbientBusy(false);
    setPatientId(newPid);
    setWorkspace(null);
    setAmbientResult(null);
    setShowAmbient(false);
    setLabBanner(null);
    setSyncBanner(null);
    setProvenanceJson(null);
    setProvenanceTitle("");
    setChartErr(null);
    setActiveAsOf(undefined);
    setAsOfInput("");
    setOrganLens("all");
  }

  async function stageSimulatedOrder(kind: PendedDraftOrderKind): Promise<ClinicalProposal> {
    if (shareId || !clinicianJwt || activeAsOf) {
      throw new Error("Live clinician session required to stage simulated orders.");
    }
    const targetPid = patientId;
    setChartErr(null);
    try {
      const prop = await api.createProposal(targetPid, kind, clinicianJwt);
      if (targetPid === patientIdRef.current) {
        setProposals((prev) => mergeProposals([prop], prev));
      }
      return prop;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  if (shareId && !activeShareSession) {
    return (
      <div className="container" style={{ maxWidth: 480, paddingTop: 56 }}>
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Lock size={16} style={{ verticalAlign: "text-bottom", marginRight: 8 }} />
              Redeem Patient Doctor Share Link
            </h2>
          </div>
          <p className="muted">
            Zero-leakage capability link: PHI is never exposed on GET. Enter the patient&apos;s
            passcode to mint a time-boxed read-only clinician session.
          </p>
          <form onSubmit={handleRedeem} style={{ display: "grid", gap: 10 }}>
            <input
              className="input"
              placeholder="Clinician Name & Credentials"
              value={clinicianName}
              onChange={(e) => setClinicianName(e.target.value)}
              required
            />
            <input
              className="input"
              type="password"
              placeholder="Share Passcode"
              value={passcode}
              onChange={(e) => setPasscode(e.target.value)}
              required
            />
            {redeemErr && <div className="badge badge-block">{redeemErr}</div>}
            <button type="submit" className="btn btn-primary">
              Unlock Shared Chart
            </button>
          </form>
        </div>
      </div>
    );
  }

  if (!shareId && !clinicianJwt) {
    return (
      <div className="container" style={{ maxWidth: 480, paddingTop: 56 }}>
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Lock size={16} style={{ verticalAlign: "text-bottom", marginRight: 8 }} />
              Clinician Authentication Required
            </h2>
          </div>
          <p className="muted">
            NextEHR enforces deny-by-default JWT authentication for all clinical workspace routes.
          </p>
          {demoInfo?.enabled && (
            <div className="badge badge-info" style={{ marginBottom: 12 }}>
              Synthetic Sandbox • Demo clinician ID: clinician-demo-1 • Demo passcode: 4829
            </div>
          )}
          <form onSubmit={handleClinicianSignIn} style={{ display: "grid", gap: 10 }}>
            <input
              className="input"
              placeholder="Clinician ID (e.g. clinician-demo-1)"
              value={loginId}
              onChange={(e) => setLoginId(e.target.value)}
              required
            />
            <input
              className="input"
              placeholder="Clinician Display Name"
              value={loginName}
              onChange={(e) => setLoginName(e.target.value)}
              required
            />
            <input
              className="input"
              type="password"
              placeholder="Clinician Passcode"
              value={loginPasscode}
              onChange={(e) => setLoginPasscode(e.target.value)}
              required
            />
            {loginErr && <div className="badge badge-block">{loginErr}</div>}
            <button type="submit" className="btn btn-primary">
              Sign In & Launch Clinician Workspace
            </button>
          </form>
        </div>
      </div>
    );
  }

  const visibleCards: CardRef[] = workspace?.cards ?? [];
  const replayMode = Boolean(activeAsOf);
  const visibleTabs = shareId
    ? COCKPIT_TABS.filter((t) => t.id === "overview" || t.id === "charts" || t.id === "meds")
    : COCKPIT_TABS;
  const activeTab: CockpitTab =
    shareId && (cockpitTab === "simulator" || cockpitTab === "copilot") ? "overview" : cockpitTab;
  const clinicianMcpConfigJson = clinicianJwt
    ? JSON.stringify(
        {
          mcpServers: {
            "nextehr-clinician": {
              type: "streamable-http",
              url: `${window.location.origin}/mcp/clinician`,
              headers: {
                Authorization: `Bearer ${clinicianJwt}`,
              },
            },
          },
        },
        null,
        2
      )
    : "";

  async function handleCopyMcpConfig() {
    if (!clinicianMcpConfigJson) return;
    try {
      await navigator.clipboard.writeText(clinicianMcpConfigJson);
      setMcpCopied(true);
    } catch {
      setMcpCopied(false);
    }
  }

  return (
    <div>
      {chart && <SafetyStrip chart={chart} />}

      <div className="container container-wide">
        {shareId ? (
          <div
            className="badge badge-info"
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              marginBottom: 12,
            }}
          >
            <span>
              <Lock size={13} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
              Read-Only Doctor Share Session ({clinicianName}) — Consent Filters Enforced
            </span>
            <button
              type="button"
              className="btn"
              style={{ padding: "4px 10px", fontSize: 12 }}
              onClick={() => {
                setShareSession(undefined);
                setChart(null);
                setSafetyReport(null);
                setProvenanceJson(null);
              }}
            >
              Lock / Re-enter Passcode
            </button>
          </div>
        ) : (
          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 10,
              marginBottom: 14,
            }}
          >
            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <span className="badge badge-pass">
                <ShieldCheck size={13} /> Clinician JWT Active ({loginId})
              </span>
              <button
                type="button"
                className="btn"
                disabled={replayMode}
                onClick={() => setShowAmbient(true)}
              >
                <AudioLines size={14} /> Ambient SOAP & Read-Back
              </button>
              <button
                type="button"
                className="btn"
                disabled={replayMode}
                onClick={handleOrderRenalLabs}
              >
                <FlaskConical size={14} /> Order BMP+A1c (Health Gorilla)
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setMcpCopied(false);
                  setShowClinicianMcp(true);
                }}
              >
                <KeyRound size={14} /> Clinician MCP (<code>/mcp/clinician</code>)
              </button>
              <button type="button" className="btn" onClick={handleLogout}>
                <LogOut size={14} /> Sign Out
              </button>
            </div>

            <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
              <Clock size={14} className="muted" />
              <input
                className="input"
                style={{ width: 205, padding: "6px 10px", fontSize: 12 }}
                placeholder="Bi-temporal as_of RFC3339..."
                value={asOfInput}
                onChange={(e) => setAsOfInput(e.target.value)}
              />
              <button
                type="button"
                className="pill"
                onClick={() => setActiveAsOf(asOfInput.trim() || undefined)}
              >
                {activeAsOf ? "Replay" : "As Of"}
              </button>
              {activeAsOf && (
                <button
                  type="button"
                  className="pill"
                  onClick={() => {
                    setAsOfInput("");
                    setActiveAsOf(undefined);
                  }}
                >
                  Live
                </button>
              )}
              {patients.length > 0 && (
                <select
                  className="input"
                  style={{ width: 230, padding: "6px 10px" }}
                  value={patientId}
                  onChange={(e) => handlePatientSelect(e.target.value)}
                >
                  {patients.map((p) => (
                    <option key={p.patient_id} value={p.patient_id}>
                      {p.display_name} ({p.resource_count})
                    </option>
                  ))}
                </select>
              )}
            </div>
          </div>
        )}

        {!shareId && remoteStatus?.configured && (
          <div
            className="card"
            style={{
              padding: "10px 14px",
              marginBottom: 12,
              display: "flex",
              justifyContent: "space-between",
              alignItems: "center",
              flexWrap: "wrap",
              gap: 10,
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
              <span className="badge badge-pass">Live FHIR R4 Connected ({remoteStatus.vendor})</span>
              <span className="mono muted">{remoteStatus.base_url}</span>
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
              <input
                className="input"
                style={{ width: 175, padding: "6px 10px", fontSize: 12 }}
                placeholder="Remote Patient ID"
                value={remotePatientInput}
                onChange={(e) => setRemotePatientInput(e.target.value)}
              />
              <button type="button" className="btn" disabled={syncing} onClick={handleSyncHelios}>
                <RefreshCw size={14} /> {syncing ? "Syncing..." : `Sync from ${remoteStatus.vendor ?? "FHIR R4"}`}
              </button>
            </div>
          </div>
        )}

        {activeAsOf && (
          <div className="badge badge-warn" style={{ display: "flex", marginBottom: 12 }}>
            HISTORICAL REPLAY MODE — Viewing frozen snapshot as of {activeAsOf}. Live copilot
            narrative, drafting, and signing are disabled until returning to Live mode.
          </div>
        )}

        {syncBanner && (
          <div className="badge badge-pass" style={{ display: "flex", marginBottom: 10 }}>
            {syncBanner}
          </div>
        )}

        {labBanner && (
          <div className="badge badge-info" style={{ display: "flex", marginBottom: 10 }}>
            {labBanner}
          </div>
        )}

        {chartErr && (
          <div className="badge badge-block" style={{ display: "flex", marginBottom: 10 }}>
            {chartErr}
          </div>
        )}

        {chart?.notices.map((n, i) => (
          <div key={i} className="badge badge-indeterminate" style={{ display: "flex", marginBottom: 10 }}>
            {n.text}
          </div>
        ))}

        <div className="cockpit-tabs" role="tablist" aria-label="Visual Clinical Cockpit Views">
          {visibleTabs.map((t) => {
            const active = activeTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                role="tab"
                aria-selected={active}
                className={`cockpit-tab ${active ? "active" : ""}`}
                onClick={() => setCockpitTab(t.id)}
              >
                {cockpitTabIcon(t.id)}
                <span>{t.label}</span>
              </button>
            );
          })}
        </div>

        <div className="cockpit-panel" role="tabpanel">
          {!chart ? (
            !chartErr && (
              <div className="card muted" style={{ padding: "24px" }}>
                Loading compiled chart…
              </div>
            )
          ) : (
            <>
              {activeTab === "overview" && (
                <>
                  <OrganSystemKpiGrid
                    chart={chart}
                    safetyReport={safetyReport}
                    activeLens={organLens}
                    onFocusLens={(l) => {
                      setOrganLens(l);
                      setCockpitTab("charts");
                    }}
                    onFocusHazards={() =>
                      document
                        .getElementById("cockpit-hazards")
                        ?.scrollIntoView({ behavior: "smooth" })
                    }
                  />
                  <LongitudinalClinicalChart
                    chart={chart}
                    compact
                    lens={organLens}
                    onLensChange={setOrganLens}
                    onCiteClick={inspectProvenance}
                  />
                  {safetyReport && (
                    <div id="cockpit-hazards">
                      <SafetyFindingsCard report={safetyReport} />
                    </div>
                  )}
                </>
              )}

              {activeTab === "charts" && (
                <>
                  <LongitudinalClinicalChart
                    chart={chart}
                    lens={organLens}
                    onLensChange={setOrganLens}
                    onCiteClick={inspectProvenance}
                  />
                  <LabTrendCard chart={chart} focusCodes={[]} onCiteClick={inspectProvenance} />
                </>
              )}

              {activeTab === "simulator" && !shareId && clinicianJwt && (
                <SafetySimulator
                  key={patientId}
                  patientId={patientId}
                  clinicianJwt={clinicianJwt}
                  disabled={replayMode}
                  disabledReason="Historical replay is read-only — return to Live to simulate."
                  onStageProposal={stageSimulatedOrder}
                  onCiteClick={inspectProvenance}
                  onUnauthorized={handleLogout}
                />
              )}

              {activeTab === "meds" && (
                <>
                  <div className="card">
                    <div className="card-header">
                      <h3 className="card-title">Medication Timeline</h3>
                    </div>
                    <MedicationTimelineStrip chart={chart} onCiteClick={inspectProvenance} />
                  </div>
                  <MedicationTimelineCard chart={chart} onCiteClick={inspectProvenance} />
                  <ProblemSummaryCard chart={chart} />
                </>
              )}

              {activeTab === "copilot" &&
                !shareId &&
                (replayMode ? (
                  <div className="badge badge-warn" style={{ display: "flex" }}>
                    AI Copilot is disabled during historical replay.
                  </div>
                ) : (
                  <>
                    {!workspace && (
                      <div className="card" style={{ textAlign: "center", padding: "36px 24px" }}>
                        <h2 style={{ margin: "0 0 8px", fontSize: 20 }}>AI Copilot Ready</h2>
                        <p className="muted" style={{ maxWidth: 520, margin: "0 auto 18px" }}>
                          No cluttered tabs. Ask anything below or click a prompt chip to
                          materialize only the clinical cards and safety checks needed right now.
                        </p>
                        <div
                          style={{
                            display: "flex",
                            flexWrap: "wrap",
                            gap: 8,
                            justifyContent: "center",
                          }}
                        >
                          {QUICK_COMMANDS.map((cmd) => (
                            <button
                              key={cmd}
                              type="button"
                              className="pill"
                              disabled={replayMode}
                              onClick={() => runCommand(cmd)}
                            >
                              {cmd}
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                    {workspace && (
                      <div className="card" style={{ borderColor: "#cbd5e1" }}>
                        <div className="card-header">
                          <h3 className="card-title">Grounded Clinical Synthesis</h3>
                          {workspace.direct_answer.flagged_unverified_count === 0 ? (
                            <span className="badge badge-pass">100% Provenance Verified</span>
                          ) : (
                            <span className="badge badge-warn">
                              {workspace.direct_answer.flagged_unverified_count} Unverified
                              Segment(s)
                            </span>
                          )}
                        </div>
                        <div style={{ fontSize: 15, lineHeight: 1.6 }}>
                          <CitedText
                            text={workspace.direct_answer.narrative}
                            onCiteClick={inspectProvenance}
                          />
                        </div>
                      </div>
                    )}

                    {visibleCards.map((card, idx) => {
                      if (card.card_type === "lab_trend_card") {
                        return (
                          <LabTrendCard
                            key={idx}
                            chart={chart}
                            focusCodes={card.focus_codes}
                            onCiteClick={inspectProvenance}
                          />
                        );
                      }
                      if (card.card_type === "medication_timeline_card") {
                        return (
                          <MedicationTimelineCard
                            key={idx}
                            chart={chart}
                            onCiteClick={inspectProvenance}
                          />
                        );
                      }
                      if (card.card_type === "problem_summary_card") {
                        return <ProblemSummaryCard key={idx} chart={chart} />;
                      }
                      if (card.card_type === "safety_findings_card" && safetyReport) {
                        return <SafetyFindingsCard key={idx} report={safetyReport} />;
                      }
                      return null;
                    })}
                  </>
                ))}
            </>
          )}
        </div>

        {!shareId && proposals.length > 0 && (
          <div style={{ marginTop: 18 }}>
            <div className="muted" style={{ fontWeight: 650, marginBottom: 8 }}>
              Two-Phase Clinical Proposals (Human Sign-Off Gate)
            </div>
            {proposals.slice(0, 5).map((p) => (
              <ProposalSignCard
                key={p.proposal_id}
                proposal={p}
                clinicianJwt={clinicianJwt}
                replayMode={replayMode}
                remoteFhirConfigured={remoteStatus?.configured}
                remoteVendor={remoteStatus?.vendor}
                onSigned={() => loadChart(patientId, activeShareSession, activeAsOf, clinicianJwt)}
              />
            ))}
          </div>
        )}
      </div>

      {!shareId && (cockpitTab === "overview" || cockpitTab === "copilot") && (
        <div className="command-dock">
          <div className="command-inner">
            <div style={{ display: "flex", gap: 6, overflowX: "auto" }}>
              {QUICK_COMMANDS.slice(0, 4).map((cmd) => (
                <button
                  key={cmd}
                  type="button"
                  className="pill"
                  disabled={replayMode}
                  onClick={() => runCommand(cmd)}
                >
                  {cmd}
                </button>
              ))}
            </div>
            <form
              className="command-row"
              onSubmit={(e) => {
                e.preventDefault();
                runCommand();
              }}
            >
              <input
                className="input"
                disabled={replayMode}
                placeholder={
                  replayMode
                    ? "Return to Live mode to run clinical queries..."
                    : "Ask chart or draft note/order (e.g., 'Draft order for Amoxicillin 500mg TID')..."
                }
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
              <button type="button" className="btn" disabled={replayMode} onClick={startVoiceDictation}>
                <Mic size={16} color={listening ? "#b91c1c" : undefined} />
                {listening ? "Listening" : "Voice"}
              </button>
              <button type="submit" className="btn btn-primary" disabled={loading || replayMode}>
                <Send size={15} /> {loading ? "..." : "Run"}
              </button>
            </form>
          </div>
        </div>
      )}

      {showAmbient && !shareId && (
        <div className="drawer-backdrop" onClick={() => setShowAmbient(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h3 className="card-title">Ambient Encounter & Drug/Dose Read-Back</h3>
              <button type="button" className="btn" onClick={() => setShowAmbient(false)}>
                <X size={15} />
              </button>
            </div>
            <div className="badge badge-warn" style={{ marginBottom: 10, display: "flex" }}>
              All-party recording consent required in applicable US states before live capture.
            </div>
            <textarea
              className="input"
              rows={4}
              value={transcript}
              onChange={(e) => setTranscript(e.target.value)}
            />
            <button
              type="button"
              className="btn btn-primary"
              style={{ marginTop: 10 }}
              disabled={ambientBusy}
              onClick={handleAmbientExtract}
            >
              {ambientBusy ? "Extracting..." : "Extract SOAP + Drug/Dose Read-Back"}
            </button>

            {ambientResult && (
              <div style={{ marginTop: 16 }}>
                <div className="card">
                  <h4 className="card-title">{ambientResult.extraction.soap_draft.title}</h4>
                  <p className="muted" style={{ whiteSpace: "pre-wrap" }}>
                    {ambientResult.extraction.soap_draft.note_text}
                  </p>
                </div>
                {ambientResult.extraction.extracted_orders.map((ord, idx) => (
                  <div key={idx} className="card" style={{ borderColor: "#99f6e4" }}>
                    <strong>{ord.read_back_summary}</strong>
                    <label style={{ display: "flex", gap: 8, marginTop: 8, fontSize: 13 }}>
                      <input
                        type="checkbox"
                        checked={!!confirmedReadBacks[idx]}
                        onChange={(e) =>
                          setConfirmedReadBacks((prev) => ({ ...prev, [idx]: e.target.checked }))
                        }
                      />
                      I explicitly confirm spoken drug name, dose ({ord.dose_mg ?? "?"} {ord.unit}),
                      and frequency.
                    </label>
                    <button
                      type="button"
                      className="btn btn-primary"
                      style={{ marginTop: 8 }}
                      disabled={!confirmedReadBacks[idx] || ambientBusy}
                      onClick={() => promoteAmbientOrder(idx)}
                    >
                      Promote to Safety-Gated Draft Order
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {showClinicianMcp && !shareId && clinicianJwt && (
        <div className="drawer-backdrop" onClick={() => setShowClinicianMcp(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h3 className="card-title">
                <KeyRound size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                Clinician MCP (<code>/mcp/clinician</code>)
              </h3>
              <button type="button" className="btn" onClick={() => setShowClinicianMcp(false)}>
                <X size={15} />
              </button>
            </div>

            <div className="badge badge-info" style={{ display: "flex", marginBottom: 12 }}>
              Read-Only + Deterministic Safety Check — No Autonomous Prescribing
            </div>

            <p className="muted" style={{ marginTop: 0, lineHeight: 1.55 }}>
              Connect Claude Desktop, Cursor, or an internal clinical copilot over Streamable HTTP
              using your active Clinician JWT. Patient tokens are rejected (<code>401</code>), and
              no write or order-signing tools are exposed.
            </p>

            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                marginBottom: 6,
              }}
            >
              <span style={{ fontWeight: 600, fontSize: 13 }}>Streamable HTTP MCP Config</span>
              <button type="button" className="btn" onClick={handleCopyMcpConfig}>
                {mcpCopied ? <Check size={14} /> : <Copy size={14} />}
                {mcpCopied ? "Copied" : "Copy JSON"}
              </button>
            </div>
            <pre className="code-box">{clinicianMcpConfigJson}</pre>

            <div className="card" style={{ marginTop: 14, marginBottom: 0 }}>
              <div className="card-header" style={{ marginBottom: 8 }}>
                <h4 className="card-title">Exposed Read-Only Clinician Tools (4)</h4>
              </div>
              <div style={{ display: "grid", gap: 8, fontSize: 13 }}>
                <div>
                  <code className="mono">list_patients</code> — List accessible patient vaults and
                  resource counts.
                </div>
                <div>
                  <code className="mono">get_patient_chart</code> — Compile consent-filtered chart (
                  <code className="mono">patient_id</code>, optional <code className="mono">as_of</code>{" "}
                  RFC3339).
                </div>
                <div>
                  <code className="mono">evaluate_medication_order</code> — Run deterministic
                  safety check returning <code className="mono">SafetyReport</code> +{" "}
                  <code className="mono">safety_readset_sha256</code> (never prescribes or writes).
                </div>
                <div>
                  <code className="mono">get_security_posture</code> — Inspect active KEK ID,
                  terminology manifest, and HMAC audit chain verification status.
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {provenanceJson && (
        <div className="drawer-backdrop" onClick={() => setProvenanceJson(null)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="card-header">
              <h3 className="card-title">FHIR Provenance: {provenanceTitle}</h3>
              <button type="button" className="btn" onClick={() => setProvenanceJson(null)}>
                <X size={15} />
              </button>
            </div>
            <pre className="code-box">{provenanceJson}</pre>
          </div>
        </div>
      )}
    </div>
  );
}
