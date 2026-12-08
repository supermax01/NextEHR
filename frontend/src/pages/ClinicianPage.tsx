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
  extractCiteRefs,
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
  ArrowUp,
  AudioLines,
  ChartLine,
  Check,
  Copy,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  Lock,
  LogOut,
  Mic,
  Pill,
  RefreshCw,
  SlidersHorizontal,
  Sparkles,
  X,
} from "lucide-react";
import "../styles/workspace.css";

type CanvasView = "overview" | "trends" | "medications" | "simulator" | "assistant";
type PaneTab = "assistant" | "evidence" | "orders";

const VIEW_META: Record<
  CanvasView,
  { label: string; eyebrow: string; title: string; Icon: typeof LayoutDashboard }
> = {
  overview: { label: "Overview", eyebrow: "Clinical overview", title: "At a glance", Icon: LayoutDashboard },
  trends: { label: "Labs & trends", eyebrow: "Labs & trends", title: "Longitudinal labs & vitals", Icon: ChartLine },
  medications: {
    label: "Medications & problems",
    eyebrow: "Medications & problems",
    title: "Medication history & problem list",
    Icon: Pill,
  },
  simulator: {
    label: "Safety simulator",
    eyebrow: "Safety simulator",
    title: "Simulate an order before drafting",
    Icon: Activity,
  },
  assistant: {
    label: "Assistant cards",
    eyebrow: "Assistant cards",
    title: "Cards materialized by the assistant",
    Icon: Sparkles,
  },
};

const QUICK_COMMANDS = [
  "Show renal function, creatinine, and eGFR",
  "Review active medications and safety interactions",
  "Draft order for Amoxicillin 500mg TID",
  "Draft order for Ceftriaxone 1000mg daily",
  "Draft order for Ibuprofen 600mg TID",
  "Draft outpatient follow-up SOAP note",
];

const COMPOSER_MAX_PX = 168;

function mergeProposals(
  created: ClinicalProposal[],
  prev: ClinicalProposal[]
): ClinicalProposal[] {
  const seen = new Set(created.map((p) => p.proposal_id));
  return [...created, ...prev.filter((p) => !seen.has(p.proposal_id))];
}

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

function splitCiteRef(ref: string): { resourceType: string; id: string } {
  const [resourceType = ref, id = ""] = ref.split("#")[0].split("/");
  return { resourceType, id };
}

export function ClinicianPage() {
  const { shareId } = useParams<{ shareId?: string }>();
  const [shareSession, setShareSession] = useState<string | undefined>(undefined);
  const [passcode, setPasscode] = useState("");
  const [clinicianName, setClinicianName] = useState(
    () => sessionStorage.getItem("nextehr_clinician_name") ?? "Dr. Elena Rostova, MD"
  );
  const [redeemErr, setRedeemErr] = useState<string | null>(null);

  const [clinicianJwt, setClinicianJwt] = useState<string | undefined>(() =>
    readStoredJwt("nextehr_clinician_jwt", ["nextehr_clinician_id", "nextehr_clinician_name"])
  );
  // True once the stored/issued JWT has been accepted by the single auth probe (listPatients) or a fresh login.
  const [sessionVerified, setSessionVerified] = useState(false);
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
  const [lastQuery, setLastQuery] = useState("");
  const [pendingQuery, setPendingQuery] = useState("");
  const [queryErr, setQueryErr] = useState<string | null>(null);
  const [provenanceJson, setProvenanceJson] = useState<string | null>(null);
  const [provenanceTitle, setProvenanceTitle] = useState<string>("");
  const [activeCiteRef, setActiveCiteRef] = useState<string | null>(null);
  const [listening, setListening] = useState(false);

  // Bi-temporal point-in-time state
  const [asOfInput, setAsOfInput] = useState("");
  const [activeAsOf, setActiveAsOf] = useState<string | undefined>(undefined);
  const [asOfOpen, setAsOfOpen] = useState(false);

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
  const [showDevDrawer, setShowDevDrawer] = useState(false);
  const [mcpCopied, setMcpCopied] = useState(false);

  // Workspace layout state
  const [view, setView] = useState<CanvasView>("overview");
  const [paneTab, setPaneTab] = useState<PaneTab>("assistant");
  const [organLens, setOrganLens] = useState<OrganLens>("all");

  const queryAbortRef = useRef<AbortController | null>(null);
  const ambientAbortRef = useRef<AbortController | null>(null);
  const requestGenRef = useRef(0);
  const provenanceGenRef = useRef(0);
  const composerRef = useRef<HTMLTextAreaElement | null>(null);
  const patientIdRef = useRef(patientId);
  patientIdRef.current = patientId;

  const activeShareSession = shareId ? shareSession : undefined;

  // Public endpoint, only needed for the login hint.
  useEffect(() => {
    if (clinicianJwt) return;
    const controller = new AbortController();
    api.demoAccounts(controller.signal).then(setDemoInfo).catch(() => null);
    return () => controller.abort();
  }, [clinicianJwt]);

  useEffect(() => {
    if (shareId || !clinicianJwt || !sessionVerified) {
      setRemoteStatus(null);
      return;
    }
    const controller = new AbortController();
    api
      .remoteFhirStatus(clinicianJwt, controller.signal)
      .then(setRemoteStatus)
      .catch(() => null);
    return () => controller.abort();
  }, [shareId, clinicianJwt, sessionVerified]);

  // Composer auto-grow
  useEffect(() => {
    const el = composerRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, COMPOSER_MAX_PX)}px`;
  }, [query, paneTab]);

  // Reset transient share / query / drawer state when switching between /clinician and /share/:shareId
  useEffect(() => {
    requestGenRef.current += 1;
    provenanceGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    setShareSession(undefined);
    setPasscode("");
    setRedeemErr(null);
    setWorkspace(null);
    setLastQuery("");
    setPendingQuery("");
    setQueryErr(null);
    setAmbientResult(null);
    setShowAmbient(false);
    setShowDevDrawer(false);
    setMcpCopied(false);
    setProvenanceJson(null);
    setProvenanceTitle("");
    setActiveCiteRef(null);
    setChartErr(null);
    setSyncBanner(null);
    setLabBanner(null);
    setActiveAsOf(undefined);
    setAsOfInput("");
    setAsOfOpen(false);
    setView("overview");
    setPaneTab(shareId ? "evidence" : "assistant");
    setOrganLens("all");
  }, [shareId]);

  // Single auth probe for a stored JWT: everything else waits for sessionVerified.
  useEffect(() => {
    if (shareId || !clinicianJwt) return;
    const controller = new AbortController();
    api
      .listPatients(clinicianJwt, controller.signal)
      .then((list) => {
        if (controller.signal.aborted) return;
        setPatients(list);
        if (list.length > 0 && !list.some((p) => p.patient_id === patientIdRef.current)) {
          setPatientId(list[0].patient_id);
        }
        setSessionVerified(true);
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
    } else if (!clinicianJwt || !sessionVerified) {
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
  }, [patientId, shareId, activeShareSession, activeAsOf, clinicianJwt, sessionVerified]);

  // Escape closes any open drawer
  useEffect(() => {
    if (!showAmbient && !showDevDrawer) return;
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setShowAmbient(false);
        setShowDevDrawer(false);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [showAmbient, showDevDrawer]);

  async function handleClinicianSignIn(e: React.FormEvent) {
    e.preventDefault();
    setLoginErr(null);
    try {
      const res = await api.clinicianLogin(loginId.trim(), loginName.trim(), loginPasscode);
      sessionStorage.setItem("nextehr_clinician_jwt", res.access_token);
      sessionStorage.setItem("nextehr_clinician_id", res.clinician_id);
      sessionStorage.setItem("nextehr_clinician_name", res.display_name);
      setClinicianJwt(res.access_token);
      setSessionVerified(true);
      setLoginId(res.clinician_id);
      setClinicianName(res.display_name);
      setLoginPasscode("");
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : String(err));
    }
  }

  function handleLogout() {
    requestGenRef.current += 1;
    provenanceGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    sessionStorage.removeItem("nextehr_clinician_jwt");
    sessionStorage.removeItem("nextehr_clinician_id");
    sessionStorage.removeItem("nextehr_clinician_name");
    setClinicianJwt(undefined);
    setSessionVerified(false);
    setChart(null);
    setSafetyReport(null);
    setWorkspace(null);
    setLastQuery("");
    setPendingQuery("");
    setQueryErr(null);
    setProposals([]);
    setPatients([]);
    setAmbientResult(null);
    setShowAmbient(false);
    setShowDevDrawer(false);
    setMcpCopied(false);
    setProvenanceJson(null);
    setProvenanceTitle("");
    setActiveCiteRef(null);
    setSyncBanner(null);
    setLabBanner(null);
    setChartErr(null);
    setActiveAsOf(undefined);
    setAsOfInput("");
    setAsOfOpen(false);
    setView("overview");
    setPaneTab("assistant");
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

  function lockShare() {
    provenanceGenRef.current += 1;
    setShareSession(undefined);
    setChart(null);
    setSafetyReport(null);
    setProvenanceJson(null);
    setProvenanceTitle("");
    setActiveCiteRef(null);
    setView("overview");
    setPaneTab("evidence");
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

    setPaneTab("assistant");
    setPendingQuery(text);
    setLoading(true);
    setQueryErr(null);
    setChartErr(null);
    try {
      const res = await api.clinicianQuery(targetPid, text, clinicianJwt, controller.signal);
      if (controller.signal.aborted || gen !== requestGenRef.current || targetPid !== patientIdRef.current) {
        return;
      }
      setWorkspace(res.workspace);
      setLastQuery(text);
      setChart(res.chart);
      setSafetyReport(res.safety_findings);
      if (res.created_proposals.length > 0) {
        setProposals((prev) => mergeProposals(res.created_proposals, prev));
        setPaneTab("orders");
      }
      if (!cmdText) setQuery("");
    } catch (err) {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setQueryErr(err instanceof Error ? err.message : String(err));
    } finally {
      if (gen === requestGenRef.current) {
        setLoading(false);
        setPendingQuery("");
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
      if (controller.signal.aborted || targetPid !== patientIdRef.current) return;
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
      setPaneTab("orders");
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
      provenanceGenRef.current += 1;
      setWorkspace(null);
      setLastQuery("");
      setQueryErr(null);
      setAmbientResult(null);
      setLabBanner(null);
      setProvenanceJson(null);
      setProvenanceTitle("");
      setActiveCiteRef(null);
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
      setQueryErr("Browser speech recognition unavailable here — use OS dictation or type directly.");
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
    const gen = ++provenanceGenRef.current;
    setChartErr(null);
    setActiveCiteRef(citeRef);
    setProvenanceTitle(citeRef);
    setProvenanceJson(null);
    setPaneTab("evidence");
    try {
      const raw = await api.getRawResource(
        patientId,
        rtype,
        rid,
        activeShareSession,
        shareId ? undefined : clinicianJwt
      );
      if (gen !== provenanceGenRef.current) return;
      setProvenanceTitle(citeRef);
      setProvenanceJson(JSON.stringify(raw, null, 2));
    } catch (err) {
      if (gen !== provenanceGenRef.current) return;
      if (err instanceof ApiError && err.status === 401) {
        if (shareId) setShareSession(undefined);
        else handleLogout();
        return;
      }
      setActiveCiteRef(null);
      setProvenanceTitle("");
      setChartErr(err instanceof Error ? err.message : String(err));
    }
  }

  function clearProvenance() {
    provenanceGenRef.current += 1;
    setActiveCiteRef(null);
    setProvenanceJson(null);
    setProvenanceTitle("");
  }

  function handlePatientSelect(newPid: string) {
    requestGenRef.current += 1;
    provenanceGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    setLoading(false);
    setAmbientBusy(false);
    setPatientId(newPid);
    setWorkspace(null);
    setLastQuery("");
    setPendingQuery("");
    setQueryErr(null);
    setAmbientResult(null);
    setShowAmbient(false);
    setLabBanner(null);
    setSyncBanner(null);
    setProvenanceJson(null);
    setProvenanceTitle("");
    setActiveCiteRef(null);
    setChartErr(null);
    setActiveAsOf(undefined);
    setAsOfInput("");
    setAsOfOpen(false);
    setView("overview");
    setPaneTab("assistant");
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
        setPaneTab("orders");
      }
      return prop;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  function goLive() {
    setAsOfInput("");
    setActiveAsOf(undefined);
    setAsOfOpen(false);
  }

  function submitAsOf(e: React.FormEvent) {
    e.preventDefault();
    const v = asOfInput.trim();
    setActiveAsOf(v || undefined);
    if (!v) setAsOfOpen(false);
  }

  function reloadChartAfterSign() {
    loadChart(patientId, activeShareSession, activeAsOf, clinicianJwt).catch((err) => {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setChartErr(err instanceof Error ? err.message : String(err));
    });
  }

  function scrollToHazards() {
    window.requestAnimationFrame(() =>
      document
        .getElementById("cockpit-hazards")
        ?.scrollIntoView({ behavior: "smooth", block: "start" })
    );
  }

  /* ───────────── pre-auth screens ───────────── */

  if (shareId && !activeShareSession) {
    return (
      <div className="ws-auth">
        <div className="card auth-card">
          <span className="eyebrow">Doctor share link</span>
          <h1 className="auth-title">Unlock shared chart</h1>
          <p className="auth-lede">
            Zero-leakage capability link: no PHI is exposed until the patient&apos;s passcode
            mints a time-boxed, read-only clinician session.
          </p>
          <form className="auth-form" onSubmit={handleRedeem}>
            <label>
              Clinician name &amp; credentials
              <input
                className="input"
                autoComplete="name"
                value={clinicianName}
                onChange={(e) => setClinicianName(e.target.value)}
                required
              />
            </label>
            <label>
              Share passcode
              <input
                className="input"
                type="password"
                autoComplete="one-time-code"
                value={passcode}
                onChange={(e) => setPasscode(e.target.value)}
                required
              />
            </label>
            {redeemErr && <div className="notice notice-critical">{redeemErr}</div>}
            <button type="submit" className="btn btn-primary">
              Unlock shared chart
            </button>
          </form>
        </div>
      </div>
    );
  }

  if (!shareId && !clinicianJwt) {
    return (
      <div className="ws-auth">
        <div className="card auth-card">
          <span className="eyebrow">Clinician workspace</span>
          <h1 className="auth-title">Sign in</h1>
          <p className="auth-lede">Deny-by-default JWT authentication protects every clinical route.</p>
          {demoInfo?.enabled && (
            <div className="auth-hint">
              Synthetic sandbox · ID <span className="mono">clinician-demo-1</span> · passcode{" "}
              <span className="mono">4829</span>
            </div>
          )}
          <form className="auth-form" onSubmit={handleClinicianSignIn}>
            <label>
              Clinician ID
              <input
                className="input"
                autoComplete="username"
                placeholder="clinician-demo-1"
                value={loginId}
                onChange={(e) => setLoginId(e.target.value)}
                required
              />
            </label>
            <label>
              Display name
              <input
                className="input"
                autoComplete="name"
                value={loginName}
                onChange={(e) => setLoginName(e.target.value)}
                required
              />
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
              Sign in
            </button>
          </form>
        </div>
      </div>
    );
  }

  /* ───────────── signed-in / share-session workspace ───────────── */

  const visibleCards: CardRef[] = workspace?.cards ?? [];
  const replayMode = Boolean(activeAsOf);
  const isShare = Boolean(shareId);

  const viewIds: CanvasView[] = isShare
    ? ["overview", "trends", "medications"]
    : [
        "overview",
        "trends",
        "medications",
        "simulator",
        ...(visibleCards.length > 0 ? (["assistant"] as CanvasView[]) : []),
      ];
  const activeView: CanvasView = viewIds.includes(view) ? view : "overview";
  const activePane: PaneTab = isShare ? "evidence" : paneTab;
  const viewMeta = VIEW_META[activeView];

  const citeRefs = workspace ? extractCiteRefs(workspace.direct_answer.narrative) : [];
  const pendingProposals = proposals.filter((p) => p.status === "pending_review");
  const pendingCount = pendingProposals.length;
  const hasBlock = pendingProposals.some((p) => p.safety_report.overall_severity === "block");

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

  function openDeveloperDrawer() {
    setMcpCopied(false);
    setShowDevDrawer(true);
  }

  const patientSelect =
    patients.length > 0 ? (
      <select
        className="input input-sm"
        aria-label="Active patient"
        value={patientId}
        onChange={(e) => handlePatientSelect(e.target.value)}
      >
        {patients.map((p) => (
          <option key={p.patient_id} value={p.patient_id}>
            {p.display_name} ({p.resource_count})
          </option>
        ))}
      </select>
    ) : (
      <span className="muted">{chart?.safety_banner.patient_name ?? patientId}</span>
    );

  const timeControls = (
    <>
      <div className="seg seg-sm seg-fill" role="group" aria-label="Chart time">
        <button
          type="button"
          className={`seg-btn${!activeAsOf ? " is-active" : ""}`}
          aria-pressed={!activeAsOf}
          onClick={goLive}
        >
          Live
        </button>
        <button
          type="button"
          className={`seg-btn${activeAsOf ? " is-active" : ""}`}
          aria-pressed={Boolean(activeAsOf)}
          aria-expanded={asOfOpen || Boolean(activeAsOf)}
          onClick={() => setAsOfOpen((o) => !o || Boolean(activeAsOf))}
        >
          As of…
        </button>
      </div>
      {(asOfOpen || activeAsOf) && (
        <form className="ws-asof" onSubmit={submitAsOf}>
          <input
            className="input input-sm mono"
            aria-label="Replay chart as of (RFC3339)"
            placeholder="RFC3339, e.g. 2026-11-01T00:00:00Z"
            value={asOfInput}
            onChange={(e) => setAsOfInput(e.target.value)}
          />
          <button type="submit" className="btn btn-sm">
            Replay
          </button>
        </form>
      )}
    </>
  );

  /* pane bodies */

  const assistantBody = (
    <>
      {replayMode && (
        <div className="notice notice-watch">The assistant is disabled during historical replay.</div>
      )}
      {queryErr && <div className="notice notice-critical">{queryErr}</div>}
      {!workspace && !loading ? (
        <div className="pane-empty">
          <span className="eyebrow">Assistant</span>
          <h3 className="pane-empty-title">Ask the chart.</h3>
          <p>
            Answers are grounded in this patient&apos;s FHIR record and cited to source. Drafts go
            to Orders for your signature.
          </p>
          <ul className="pane-suggest">
            {QUICK_COMMANDS.map((c) => (
              <li key={c}>
                <button
                  type="button"
                  className="pane-suggest-item"
                  onClick={() => runCommand(c)}
                  disabled={replayMode || loading}
                >
                  {c}
                </button>
              </li>
            ))}
          </ul>
        </div>
      ) : (
        <div className="pane-thread" aria-live="polite">
          {workspace && (
            <>
              {lastQuery && <div className="pane-q">{lastQuery}</div>}
              <div className="pane-a">
                <div className="pane-a-meta">
                  {workspace.direct_answer.flagged_unverified_count === 0 ? (
                    <span className="status status-ok">Provenance verified</span>
                  ) : (
                    <span className="status status-watch">
                      {workspace.direct_answer.flagged_unverified_count} unverified segment
                      {workspace.direct_answer.flagged_unverified_count === 1 ? "" : "s"}
                    </span>
                  )}
                </div>
                <div className="pane-answer">
                  <CitedText
                    text={workspace.direct_answer.narrative}
                    onCiteClick={inspectProvenance}
                    activeCiteRef={activeCiteRef}
                  />
                </div>
                {visibleCards.length > 0 && (
                  <button type="button" className="link" onClick={() => setView("assistant")}>
                    Open {visibleCards.length} card{visibleCards.length === 1 ? "" : "s"} in canvas →
                  </button>
                )}
              </div>
            </>
          )}
          {loading && (
            <>
              {pendingQuery && <div className="pane-q">{pendingQuery}</div>}
              <div className="pane-thinking">Reading the chart…</div>
            </>
          )}
        </div>
      )}
    </>
  );

  const evidenceBody = (
    <>
      {isShare && (
        <div className="notice notice-info">
          Read-only share session — consent filters enforced. Assistant and Orders are unavailable.
        </div>
      )}
      {citeRefs.length === 0 && !activeCiteRef ? (
        <div className="pane-empty">
          <span className="eyebrow">Evidence</span>
          <p>No sources yet. Click any chart point, medication, or citation to inspect its FHIR source.</p>
        </div>
      ) : (
        <>
          {citeRefs.length > 0 && (
            <>
              <div className="eyebrow ev-group">This patient</div>
              <ol className="ev-list">
                {citeRefs.map((ref, i) => {
                  const { resourceType, id } = splitCiteRef(ref);
                  return (
                    <li key={ref} className={`ev-item${ref === activeCiteRef ? " is-active" : ""}`}>
                      <span className="ev-num">{i + 1}</span>
                      <div className="ev-body">
                        <div className="ev-title">
                          {resourceType} · {id}
                        </div>
                        <button
                          type="button"
                          className={`cite-chip${ref === activeCiteRef ? " is-active" : ""}`}
                          onClick={() => inspectProvenance(ref)}
                        >
                          {ref}
                        </button>
                      </div>
                    </li>
                  );
                })}
              </ol>
            </>
          )}
          {activeCiteRef && (
            <section className="ev-detail" aria-label="FHIR source">
              <div className="ev-detail-head">
                <span className="eyebrow">FHIR source</span>
                <span className="mono" title={provenanceTitle}>
                  {provenanceTitle}
                </span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm btn-icon"
                  aria-label="Close source"
                  onClick={clearProvenance}
                >
                  <X size={14} />
                </button>
              </div>
              {provenanceJson ? (
                <pre className="code-box ev-json">{provenanceJson}</pre>
              ) : (
                <div className="pane-thinking">Loading source…</div>
              )}
            </section>
          )}
        </>
      )}
    </>
  );

  const ordersBody =
    !isShare && proposals.length > 0 ? (
      <div className="ord-list">
        {proposals.slice(0, 5).map((p) => (
          <ProposalSignCard
            key={p.proposal_id}
            proposal={p}
            clinicianJwt={clinicianJwt}
            replayMode={replayMode}
            remoteFhirConfigured={remoteStatus?.configured}
            remoteVendor={remoteStatus?.vendor}
            onSigned={reloadChartAfterSign}
            compact
            onCiteClick={inspectProvenance}
          />
        ))}
      </div>
    ) : (
      <div className="pane-empty">
        <span className="eyebrow">Orders</span>
        <p>No pending drafts. Draft from the Assistant or stage one from the Safety simulator.</p>
      </div>
    );

  return (
    <div className={`ws-root${chart ? " has-strip" : ""}${replayMode ? " is-replay" : ""}`}>
      {chart && (
        <SafetyStrip
          chart={chart}
          safetyReport={safetyReport}
          asOf={activeAsOf ?? null}
          onOpenHazards={() => {
            if (isShare) {
              setView("overview");
              scrollToHazards();
            } else {
              setPaneTab("orders");
            }
          }}
        />
      )}

      <div className="ws-grid">
        <aside className="ws-rail" aria-label="Chart navigation">
          {!isShare && (
            <>
              <div className="ws-rail-section ws-rail-patient">
                <span className="eyebrow">Patient</span>
                {patientSelect}
              </div>
              <div className="ws-rail-section ws-rail-time">
                <span className="eyebrow">Time</span>
                {timeControls}
              </div>
            </>
          )}

          <nav className="ws-nav" aria-label="Canvas views">
            {viewIds.map((id) => {
              const meta = VIEW_META[id];
              const Icon = meta.Icon;
              const isActive = activeView === id;
              const count = id === "assistant" ? visibleCards.length : undefined;
              return (
                <button
                  key={id}
                  type="button"
                  className={`ws-nav-item${isActive ? " is-active" : ""}`}
                  aria-current={isActive ? "page" : undefined}
                  title={meta.label}
                  aria-label={meta.label}
                  onClick={() => setView(id)}
                >
                  <Icon size={16} aria-hidden="true" />
                  <span className="ws-nav-label">{meta.label}</span>
                  {count != null && <span className="ws-nav-count">{count}</span>}
                </button>
              );
            })}
          </nav>

          {!isShare && (
            <div className="ws-rail-section ws-rail-actions">
              <span className="eyebrow">Actions</span>
              <button
                type="button"
                className="ws-action"
                disabled={replayMode}
                title="Ambient note & read-back"
                aria-label="Ambient note & read-back"
                onClick={() => setShowAmbient(true)}
              >
                <AudioLines size={15} aria-hidden="true" />
                <span className="ws-nav-label">Ambient note &amp; read-back</span>
              </button>
              <button
                type="button"
                className="ws-action"
                disabled={replayMode}
                title="Order BMP + A1c (Health Gorilla)"
                aria-label="Order BMP + A1c"
                onClick={handleOrderRenalLabs}
              >
                <FlaskConical size={15} aria-hidden="true" />
                <span className="ws-nav-label">Order BMP + A1c</span>
              </button>
            </div>
          )}

          <div className="ws-rail-footer">
            {isShare ? (
              <>
                <span className="status status-info ws-share-label">Read-only share session</span>
                <span className="ws-user">{clinicianName}</span>
                <div className="ws-rail-footer-actions">
                  <button
                    type="button"
                    className="link"
                    title="Lock & re-enter passcode"
                    aria-label="Lock & re-enter passcode"
                    onClick={lockShare}
                  >
                    <Lock size={14} aria-hidden="true" />
                    <span className="ws-nav-label">Lock &amp; re-enter passcode</span>
                  </button>
                </div>
              </>
            ) : (
              <>
                <span className="ws-user">{clinicianName}</span>
                <span className="ws-user-id mono">{loginId}</span>
                <div className="ws-rail-footer-actions">
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    title="Developer & integrations"
                    aria-label="Developer & integrations"
                    onClick={openDeveloperDrawer}
                  >
                    <KeyRound size={14} aria-hidden="true" />
                    <span className="ws-nav-label">Developer &amp; integrations</span>
                  </button>
                  <button
                    type="button"
                    className="link"
                    title="Sign out"
                    aria-label="Sign out"
                    onClick={handleLogout}
                  >
                    <LogOut size={14} aria-hidden="true" />
                    <span className="ws-nav-label">Sign out</span>
                  </button>
                </div>
              </>
            )}
          </div>

          {isShare ? (
            <button type="button" className="btn btn-ghost btn-sm ws-rail-mobile-only" onClick={lockShare}>
              <Lock size={14} aria-hidden="true" /> Lock
            </button>
          ) : (
            <button
              type="button"
              className="btn btn-ghost btn-sm ws-rail-mobile-only"
              onClick={openDeveloperDrawer}
            >
              <SlidersHorizontal size={14} aria-hidden="true" /> Chart settings
            </button>
          )}
        </aside>

        <main className="ws-canvas" id="ws-canvas">
          <div className="ws-canvas-inner">
            {chart && chart.notices.length > 0 && (
              <details className="ws-notices">
                <summary className="notice notice-info">
                  {chart.notices[0].text.length > 96
                    ? `${chart.notices[0].text.slice(0, 96)}…`
                    : chart.notices[0].text}
                  {" · "}
                  {chart.notices.length} notice{chart.notices.length === 1 ? "" : "s"}
                </summary>
                {chart.notices.map((n, i) => (
                  <div key={`${n.code}-${i}`} className="notice notice-info">
                    {n.text}
                  </div>
                ))}
              </details>
            )}
            {replayMode && (
              <div className="notice notice-watch">
                <span>
                  Historical replay as of <span className="mono">{activeAsOf}</span> — copilot,
                  drafting and signing are disabled.{" "}
                  <button type="button" className="link" onClick={goLive}>
                    Return to Live
                  </button>
                </span>
              </div>
            )}
            {syncBanner && <div className="notice notice-ok">{syncBanner}</div>}
            {labBanner && <div className="notice notice-info">{labBanner}</div>}
            {chartErr && <div className="notice notice-critical">{chartErr}</div>}

            <header className="ws-view-head">
              <span className="eyebrow">{viewMeta.eyebrow}</span>
              <h2 className="ws-view-title">
                {activeView === "assistant" && lastQuery ? lastQuery : viewMeta.title}
              </h2>
            </header>

            {!chart ? (
              !chartErr && <div className="ws-loading">Loading compiled chart…</div>
            ) : (
              <>
                {activeView === "overview" && (
                  <>
                    <OrganSystemKpiGrid
                      chart={chart}
                      safetyReport={safetyReport}
                      activeLens={organLens}
                      onFocusLens={(l) => {
                        setOrganLens(l);
                        setView("trends");
                      }}
                      onFocusHazards={scrollToHazards}
                    />
                    <LongitudinalClinicalChart
                      chart={chart}
                      compact
                      lens={organLens}
                      onLensChange={setOrganLens}
                      onCiteClick={inspectProvenance}
                      activeCiteRef={activeCiteRef}
                    />
                    {safetyReport && (
                      <SafetyFindingsCard
                        id="cockpit-hazards"
                        report={safetyReport}
                        onCiteClick={inspectProvenance}
                      />
                    )}
                  </>
                )}

                {activeView === "trends" && (
                  <>
                    <LongitudinalClinicalChart
                      chart={chart}
                      lens={organLens}
                      onLensChange={setOrganLens}
                      onCiteClick={inspectProvenance}
                      activeCiteRef={activeCiteRef}
                    />
                    <LabTrendCard
                      chart={chart}
                      onCiteClick={inspectProvenance}
                      activeCiteRef={activeCiteRef}
                    />
                  </>
                )}

                {activeView === "medications" && (
                  <>
                    <section className="card">
                      <header className="card-header">
                        <h3 className="section-title">Medication timeline</h3>
                      </header>
                      <MedicationTimelineStrip
                        chart={chart}
                        onCiteClick={inspectProvenance}
                        activeCiteRef={activeCiteRef}
                      />
                    </section>
                    <MedicationTimelineCard
                      chart={chart}
                      onCiteClick={inspectProvenance}
                      activeCiteRef={activeCiteRef}
                    />
                    <ProblemSummaryCard chart={chart} onCiteClick={inspectProvenance} />
                  </>
                )}

                {activeView === "simulator" && !isShare && clinicianJwt && (
                  <SafetySimulator
                    key={patientId}
                    patientId={patientId}
                    clinicianJwt={clinicianJwt}
                    disabled={replayMode}
                    disabledReason="Historical replay is read-only — return to Live to simulate."
                    onStageProposal={stageSimulatedOrder}
                    onCiteClick={inspectProvenance}
                    onUnauthorized={handleLogout}
                    onOpenOrders={() => setPaneTab("orders")}
                  />
                )}

                {activeView === "assistant" &&
                  !isShare &&
                  visibleCards.map((card, idx) => {
                    if (card.card_type === "lab_trend_card") {
                      return (
                        <LabTrendCard
                          key={idx}
                          chart={chart}
                          focusCodes={card.focus_codes}
                          onCiteClick={inspectProvenance}
                          activeCiteRef={activeCiteRef}
                        />
                      );
                    }
                    if (card.card_type === "medication_timeline_card") {
                      return (
                        <MedicationTimelineCard
                          key={idx}
                          chart={chart}
                          onCiteClick={inspectProvenance}
                          activeCiteRef={activeCiteRef}
                        />
                      );
                    }
                    if (card.card_type === "problem_summary_card") {
                      return (
                        <ProblemSummaryCard key={idx} chart={chart} onCiteClick={inspectProvenance} />
                      );
                    }
                    if (card.card_type === "safety_findings_card" && safetyReport) {
                      return (
                        <SafetyFindingsCard
                          key={idx}
                          report={safetyReport}
                          onCiteClick={inspectProvenance}
                        />
                      );
                    }
                    return null;
                  })}
              </>
            )}
          </div>
        </main>

        <aside className="ws-pane" aria-label="Assistant, evidence and orders">
          <div className="ws-pane-head">
            <div className="seg seg-fill" role="tablist" aria-label="Pane">
              {!isShare && (
                <button
                  type="button"
                  role="tab"
                  id="ws-tab-assistant"
                  aria-selected={activePane === "assistant"}
                  aria-controls="ws-pane-body"
                  className={`seg-btn${activePane === "assistant" ? " is-active" : ""}`}
                  onClick={() => setPaneTab("assistant")}
                >
                  Assistant
                </button>
              )}
              <button
                type="button"
                role="tab"
                id="ws-tab-evidence"
                aria-selected={activePane === "evidence"}
                aria-controls="ws-pane-body"
                className={`seg-btn${activePane === "evidence" ? " is-active" : ""}`}
                onClick={() => setPaneTab("evidence")}
              >
                Evidence
                {citeRefs.length > 0 && <span className="seg-count">{citeRefs.length}</span>}
              </button>
              {!isShare && (
                <button
                  type="button"
                  role="tab"
                  id="ws-tab-orders"
                  aria-selected={activePane === "orders"}
                  aria-controls="ws-pane-body"
                  className={`seg-btn${activePane === "orders" ? " is-active" : ""}`}
                  onClick={() => setPaneTab("orders")}
                >
                  Orders
                  {pendingCount > 0 && (
                    <span className={`seg-count${hasBlock ? " is-critical" : ""}`}>{pendingCount}</span>
                  )}
                </button>
              )}
            </div>
          </div>
          <div
            className="ws-pane-body"
            id="ws-pane-body"
            role="tabpanel"
            aria-labelledby={`ws-tab-${activePane}`}
          >
            {activePane === "assistant" && assistantBody}
            {activePane === "evidence" && evidenceBody}
            {activePane === "orders" && ordersBody}
          </div>
          {activePane === "assistant" && !isShare && (
            <form
              className="ws-composer"
              onSubmit={(e) => {
                e.preventDefault();
                runCommand();
              }}
            >
              <textarea
                ref={composerRef}
                className="ws-composer-input"
                rows={1}
                aria-label="Ask the chart or draft an order"
                value={query}
                disabled={replayMode}
                placeholder={replayMode ? "Return to Live to ask or draft…" : "Ask the chart or draft an order…"}
                onKeyDown={(e) => {
                  if (e.key === "Enter" && !e.shiftKey && !e.nativeEvent.isComposing) {
                    e.preventDefault();
                    if (!loading) runCommand();
                  }
                }}
                onChange={(e) => setQuery(e.target.value)}
              />
              <div className="ws-composer-bar">
                <span className="ws-composer-hint">Enter to send · Shift+Enter for newline</span>
                <button
                  type="button"
                  className={`btn btn-ghost btn-sm btn-icon${listening ? " is-listening" : ""}`}
                  aria-label={listening ? "Listening" : "Voice dictation"}
                  title={listening ? "Listening…" : "Voice dictation"}
                  onClick={startVoiceDictation}
                  disabled={replayMode}
                >
                  <Mic size={15} />
                </button>
                <button
                  type="submit"
                  className="btn btn-primary btn-sm btn-icon"
                  aria-label="Send"
                  title="Send"
                  disabled={loading || replayMode || !query.trim()}
                >
                  <ArrowUp size={15} />
                </button>
              </div>
            </form>
          )}
        </aside>
      </div>

      {showAmbient && !isShare && (
        <div className="drawer-backdrop" onClick={() => setShowAmbient(false)}>
          <div
            className="drawer"
            role="dialog"
            aria-modal="true"
            aria-label="Ambient encounter and drug/dose read-back"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="card-header">
              <div>
                <span className="eyebrow">Ambient encounter</span>
                <h3 className="section-title">SOAP note &amp; drug/dose read-back</h3>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label="Close"
                onClick={() => setShowAmbient(false)}
              >
                <X size={14} />
              </button>
            </div>
            <div className="ws-drawer-stack">
              <div className="notice notice-watch">
                All-party recording consent required in applicable US states before live capture.
              </div>
              <textarea
                className="input"
                rows={4}
                aria-label="Encounter transcript"
                value={transcript}
                onChange={(e) => setTranscript(e.target.value)}
              />
              <button
                type="button"
                className="btn btn-primary"
                disabled={ambientBusy || replayMode}
                onClick={handleAmbientExtract}
              >
                {ambientBusy ? "Extracting…" : "Extract SOAP + drug/dose read-back"}
              </button>

              {ambientResult && (
                <>
                  <section className="card">
                    <h4 className="card-title">{ambientResult.extraction.soap_draft.title}</h4>
                    <p className="ws-soap">{ambientResult.extraction.soap_draft.note_text}</p>
                  </section>
                  <div>
                    <span className="eyebrow">Read-back · confirm before drafting</span>
                    {ambientResult.extraction.extracted_orders.map((ord, idx) => (
                      <div key={idx} className="ws-readback">
                        <strong>{ord.read_back_summary}</strong>
                        <label className="ws-readback-ack">
                          <input
                            type="checkbox"
                            checked={!!confirmedReadBacks[idx]}
                            onChange={(e) =>
                              setConfirmedReadBacks((prev) => ({ ...prev, [idx]: e.target.checked }))
                            }
                          />
                          <span>
                            I explicitly confirm spoken drug name, dose ({ord.dose_mg ?? "?"} {ord.unit}),
                            and frequency.
                          </span>
                        </label>
                        <div>
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={!confirmedReadBacks[idx] || ambientBusy || replayMode}
                            onClick={() => promoteAmbientOrder(idx)}
                          >
                            Promote to safety-gated draft order
                          </button>
                        </div>
                      </div>
                    ))}
                  </div>
                </>
              )}
            </div>
          </div>
        </div>
      )}

      {showDevDrawer && !isShare && clinicianJwt && (
        <div className="drawer-backdrop" onClick={() => setShowDevDrawer(false)}>
          <div
            className="drawer"
            role="dialog"
            aria-modal="true"
            aria-label="Developer and integrations"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="card-header">
              <div>
                <span className="eyebrow">Settings</span>
                <h3 className="section-title">Developer &amp; integrations</h3>
              </div>
              <button
                type="button"
                className="btn btn-ghost btn-sm btn-icon"
                aria-label="Close"
                onClick={() => setShowDevDrawer(false)}
              >
                <X size={14} />
              </button>
            </div>

            {/* Patient + time controls: visible here when the rail collapses (<1180px) */}
            <section className="ws-dev-section ws-dev-chart">
              <span className="eyebrow">Chart</span>
              <label className="ws-dev-field">
                Patient
                {patientSelect}
              </label>
              <div className="ws-dev-field">
                <span>Time</span>
                {timeControls}
              </div>
              <div className="ws-dev-row">
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={replayMode}
                  onClick={() => {
                    setShowDevDrawer(false);
                    setShowAmbient(true);
                  }}
                >
                  <AudioLines size={14} /> Ambient note &amp; read-back
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={replayMode}
                  onClick={handleOrderRenalLabs}
                >
                  <FlaskConical size={14} /> Order BMP + A1c
                </button>
              </div>
            </section>

            <section className="ws-dev-section">
              <span className="eyebrow">Session</span>
              <div className="ws-dev-row">
                <span className="status status-ok">Clinician JWT active</span>
                <span className="mono muted">{loginId}</span>
              </div>
              <div className="ws-dev-row">
                <span className="muted">{clinicianName}</span>
                <button type="button" className="btn btn-sm" onClick={handleLogout}>
                  <LogOut size={14} /> Sign out
                </button>
              </div>
            </section>

            <section className="ws-dev-section">
              <span className="eyebrow">Remote FHIR R4</span>
              {remoteStatus?.configured ? (
                <>
                  <div className="ws-dev-row">
                    <span className="status status-ok">Connected · {remoteStatus.vendor}</span>
                    <span className="mono muted">{remoteStatus.base_url}</span>
                  </div>
                  <form
                    className="command-row"
                    onSubmit={(e) => {
                      e.preventDefault();
                      handleSyncHelios();
                    }}
                  >
                    <input
                      className="input input-sm"
                      aria-label="Remote patient ID"
                      placeholder="Remote patient ID"
                      value={remotePatientInput}
                      onChange={(e) => setRemotePatientInput(e.target.value)}
                    />
                    <button type="submit" className="btn btn-sm" disabled={syncing}>
                      <RefreshCw size={14} />{" "}
                      {syncing ? "Syncing…" : `Sync from ${remoteStatus.vendor ?? "FHIR R4"}`}
                    </button>
                  </form>
                </>
              ) : (
                <p className="muted">No remote FHIR R4 endpoint is configured on this server.</p>
              )}
              {syncBanner && <div className="notice notice-ok">{syncBanner}</div>}
            </section>

            <section className="ws-dev-section">
              <span className="eyebrow">Clinician MCP</span>
              <div className="notice notice-info">
                Read-only + deterministic safety check — no autonomous prescribing.
              </div>
              <p className="muted">
                Connect Claude Desktop, Cursor, or an internal clinical copilot over Streamable HTTP
                using your active clinician JWT. Patient tokens are rejected (<code>401</code>), and
                no write or order-signing tools are exposed.
              </p>
              <div className="ws-dev-row">
                <span className="ws-dev-label">
                  Streamable HTTP config · <code>/mcp/clinician</code>
                </span>
                <button type="button" className="btn btn-sm" onClick={handleCopyMcpConfig}>
                  {mcpCopied ? <Check size={14} /> : <Copy size={14} />}
                  {mcpCopied ? "Copied" : "Copy JSON"}
                </button>
              </div>
              <pre className="code-box">{clinicianMcpConfigJson}</pre>
              <h4 className="card-title">Exposed read-only clinician tools (4)</h4>
              <div className="ws-dev-tools">
                <div>
                  <code>list_patients</code> — List accessible patient vaults and resource counts.
                </div>
                <div>
                  <code>get_patient_chart</code> — Compile consent-filtered chart (<code>patient_id</code>,
                  optional <code>as_of</code> RFC3339).
                </div>
                <div>
                  <code>evaluate_medication_order</code> — Run deterministic safety check returning{" "}
                  <code>SafetyReport</code> + <code>safety_readset_sha256</code> (never prescribes or
                  writes).
                </div>
                <div>
                  <code>get_security_posture</code> — Inspect active KEK ID, terminology manifest, and
                  HMAC audit chain verification status.
                </div>
              </div>
            </section>
          </div>
        </div>
      )}
    </div>
  );
}
