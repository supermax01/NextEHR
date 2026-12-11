import React, { useEffect, useMemo, useRef, useState } from "react";
import { Link, useParams } from "react-router-dom";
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
  severityLabel,
} from "../components/ClinicalCards";
import {
  LongitudinalClinicalChart,
  MedicationTimelineStrip,
  OrganSystemKpiGrid,
} from "../components/ClinicalCharts";
import {
  CareGapsPanel,
  ClinicalFlowsheet,
  CommandItem,
  CommandPalette,
  EncountersNotesPanel,
  QuickRecordModal,
  QuickRecordMode,
  WorklistView,
  deriveFollowUps,
} from "../components/ClinicalWorkflows";
import {
  ClinicalScoresAndImmunizationsPanel,
  CodingAndPriorAuthPanel,
  HandoffAndAvsDrawer,
  Hti1DsiDrawer,
  InBasketView,
  MedicationReconciliationPanel,
  OrderSetsAndOrdersView,
} from "../components/ClinicalSuiteV09";
import {
  ChartHistoryAndAmendmentsPanel,
  ClinicScheduleView,
  CohortRegistryView,
  DemographicsAndCoveragePanel,
  ExternalResultsEntryPanel,
  PatientRegistrationModal,
  SuperbillAndX12View,
  type V10ActorContext,
} from "../components/ClinicalSuiteV10";
import { SafetySimulator } from "../components/SafetySimulator";
import { ClinicianConversationStudio } from "../components/ConversationStudio";
import {
  AmbientExtraction,
  AssistantTurn,
  CardRef,
  CareGapItem,
  ClinicalProposal,
  ClinicalScoresResponse,
  ClinicalWriteResponse,
  CodingPreviewResponse,
  CompiledChart,
  CompiledMedication,
  CreateServiceRequestsRequest,
  DemoAccountsInfo,
  FacilityRecord,
  HandoffSummaryResponse,
  Hti1DsiAttributesResponse,
  InBasketActionRequest,
  InBasketListResponse,
  OrderSetDefinition,
  OrderSetMedCandidate,
  OrganLens,
  PatientListEntry,
  PendedDraftOrderKind,
  Permission,
  RecordImmunizationRequest,
  RejectProposalResponse,
  RemoteFhirStatus,
  SafetyReport,
  StaffRole,
  UpdateMedicationStatusRequest,
  WorklistResponse,
} from "../types";
import {
  Activity,
  ArrowUp,
  AudioLines,
  Calendar,
  ChartLine,
  Check,
  ClipboardCheck,
  ClipboardList,
  Copy,
  Database,
  FileText,
  Inbox,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  Lock,
  LogOut,
  Mic,
  Pill,
  Plus,
  Receipt,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sparkles,
  UserPlus,
  Users,
  X,
} from "lucide-react";
import "../styles/workspace.css";

type CanvasView =
  | "schedule"
  | "worklist"
  | "inbasket"
  | "cohort"
  | "overview"
  | "conversation"
  | "trends"
  | "medications"
  | "notes"
  | "orders_cpoe"
  | "care_gaps"
  | "billing"
  | "simulator"
  | "assistant";
type PaneTab = "assistant" | "evidence" | "orders";
type OrdersFilter = "pending" | "history";
type OverviewSubTab = "clinical" | "demographics";
type TrendsMode = "charts" | "flowsheet" | "external_result";
type NotesSubTab = "visits" | "history" | "coding";
type OrdersSubTab = "smartsets" | "simulator";
type CareGapsSubTab = "gaps" | "scores";

const VIEW_META: Record<
  CanvasView,
  { label: string; eyebrow: string; title: string; Icon: typeof LayoutDashboard }
> = {
  schedule: {
    label: "Schedule",
    eyebrow: "Multi-facility clinic schedule",
    title: "Appointments & visit check-in",
    Icon: Calendar,
  },
  worklist: {
    label: "Worklist",
    eyebrow: "Clinic worklist",
    title: "Today's patients",
    Icon: Users,
  },
  inbasket: {
    label: "In Basket",
    eyebrow: "Clinic In Basket",
    title: "Results, renewals & patient messages",
    Icon: Inbox,
  },
  cohort: {
    label: "Registry & Cohort",
    eyebrow: "General-sensitivity population registry",
    title: "Cohort search & disclosure audit",
    Icon: Database,
  },
  overview: {
    label: "Overview",
    eyebrow: "Clinical overview & USCDI intake",
    title: "At a glance",
    Icon: LayoutDashboard,
  },
  conversation: {
    label: "Conversation",
    eyebrow: "Patient-clinician conversation studio",
    title: "Conversation, Linked Evidence & Visit Summary",
    Icon: AudioLines,
  },
  trends: {
    label: "Labs & trends",
    eyebrow: "Labs, vitals & external results",
    title: "Longitudinal labs & vitals",
    Icon: ChartLine,
  },
  medications: {
    label: "Medications & problems",
    eyebrow: "Medication lifecycle & reconciliation",
    title: "Medications, reconciliation & problems",
    Icon: Pill,
  },
  notes: {
    label: "Notes & visits",
    eyebrow: "Encounters, amendments & E/M MDM",
    title: "Visits, notes & chart amendments",
    Icon: FileText,
  },
  orders_cpoe: {
    label: "Orders & SmartSets",
    eyebrow: "Governed SmartSets & two-phase CPOE",
    title: "SmartSets, orders & safety simulator",
    Icon: ClipboardList,
  },
  care_gaps: {
    label: "Care gaps & prevention",
    eyebrow: "Care gaps, clinical calculators & vaccines",
    title: "Care gaps, risk calculators & vaccines",
    Icon: ListChecks,
  },
  billing: {
    label: "Billing / X12",
    eyebrow: "Encounter superbill & ANSI X12 837P",
    title: "Fee sheet & 005010X222A1 EDI preview",
    Icon: Receipt,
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

const VIEW_CHORD_HINTS: Partial<Record<CanvasView, string>> = {
  schedule: "G then A",
  worklist: "G then W",
  inbasket: "G then I",
  cohort: "G then R",
  overview: "G then O",
  conversation: "G then V",
  trends: "G then T",
  medications: "G then M",
  notes: "G then N",
  orders_cpoe: "G then S",
  care_gaps: "G then C",
  billing: "G then B",
};

const CHORD_KEY_TO_VIEW: Record<string, CanvasView | undefined> = {
  a: "schedule",
  w: "worklist",
  i: "inbasket",
  r: "cohort",
  o: "overview",
  v: "conversation",
  t: "trends",
  m: "medications",
  n: "notes",
  s: "orders_cpoe",
  c: "care_gaps",
  b: "billing",
};

const ROLE_PERMISSIONS: Record<StaffRole, Permission[]> = {
  physician: [
    "view_demographics",
    "edit_demographics",
    "manage_appointments",
    "view_clinical_chart",
    "sign_encounter_note",
    "place_orders",
    "prescribe_meds",
    "enter_external_results",
    "amend_chart",
    "manage_billing",
    "run_cohort_query",
    "manage_consent",
  ],
  nurse_ma: [
    "view_demographics",
    "edit_demographics",
    "manage_appointments",
    "view_clinical_chart",
    "place_orders",
    "enter_external_results",
  ],
  front_desk: [
    "view_demographics",
    "edit_demographics",
    "manage_appointments",
    "manage_consent",
  ],
  admin: [
    "view_demographics",
    "manage_admin",
    "shred_vault",
    "manage_consent",
  ],
};

const ROLE_LABELS: Record<StaffRole, string> = {
  physician: "Physician",
  nurse_ma: "Nurse / MA",
  front_desk: "Front Desk",
  admin: "Admin",
};

const DEMO_STAFF_PRESETS: {
  id: string;
  pillLabel: string;
  displayName: string;
  role: StaffRole;
  defaultFacility: string;
  facilities: string[];
  loginPin: string;
  stepUpHint: string;
}[] = [
  {
    id: "clinician-demo-1",
    pillLabel: "Dr. Elena Rostova (Physician)",
    displayName: "Dr. Elena Rostova, MD",
    role: "physician",
    defaultFacility: "fac-main",
    facilities: ["fac-main", "fac-west"],
    loginPin: "4829",
    stepUpHint: "Step-up 7391",
  },
  {
    id: "nurse-demo-1",
    pillLabel: "Maya Lin, RN (Nurse/MA)",
    displayName: "Maya Lin, RN",
    role: "nurse_ma",
    defaultFacility: "fac-main",
    facilities: ["fac-main"],
    loginPin: "4829",
    stepUpHint: "Step-up 6284",
  },
  {
    id: "frontdesk-demo-1",
    pillLabel: "Jordan Diaz (Front Desk)",
    displayName: "Jordan Diaz",
    role: "front_desk",
    defaultFacility: "fac-main",
    facilities: ["fac-main"],
    loginPin: "4829",
    stepUpHint: "Step-up 5173",
  },
  {
    id: "admin-demo-1",
    pillLabel: "Sam Patel, MHA (Admin)",
    displayName: "Sam Patel, MHA",
    role: "admin",
    defaultFacility: "fac-main",
    facilities: ["fac-main", "fac-west"],
    loginPin: "4829",
    stepUpHint: "Step-up 8492",
  },
];

const SESSION_STAFF_KEYS = [
  "nextehr_clinician_id",
  "nextehr_clinician_name",
  "nextehr_clinician_role",
  "nextehr_clinician_facility_id",
  "nextehr_clinician_permitted_facilities",
];

function normalizeStaffRole(raw?: string | null): StaffRole {
  switch (raw) {
    case "nurse_ma":
      return "nurse_ma";
    case "front_desk":
      return "front_desk";
    case "admin":
      return "admin";
    case "physician":
    case "attending_physician":
    case "clinician":
    case "nurse_practitioner":
    case "np":
    case "pa":
    default:
      return "physician";
  }
}

function decodeStaffJwtClaims(tok?: string): {
  sub?: string;
  displayName?: string;
  role: StaffRole;
  facilityId: string;
} {
  const storedRole = normalizeStaffRole(sessionStorage.getItem("nextehr_clinician_role"));
  const storedFac = sessionStorage.getItem("nextehr_clinician_facility_id") ?? "fac-main";
  if (!tok) {
    return { role: storedRole, facilityId: storedFac };
  }
  try {
    const part = tok.split(".")[1];
    if (!part) throw new Error("malformed");
    const payload = JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as {
      sub?: string;
      display_name?: string;
      role?: string;
      facility_id?: string;
    };
    return {
      sub: payload.sub,
      displayName: payload.display_name,
      role: normalizeStaffRole(payload.role ?? sessionStorage.getItem("nextehr_clinician_role")),
      facilityId:
        sessionStorage.getItem("nextehr_clinician_facility_id") ??
        payload.facility_id ??
        "fac-main",
    };
  } catch {
    return { role: storedRole, facilityId: storedFac };
  }
}

function readStoredPermittedFacilities(): string[] | null {
  const raw = sessionStorage.getItem("nextehr_clinician_permitted_facilities");
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed) && parsed.every((x) => typeof x === "string")) {
      return parsed;
    }
  } catch {
    // ignore malformed storage
  }
  return null;
}

function defaultViewForRole(role: StaffRole): CanvasView {
  return ROLE_PERMISSIONS[role].includes("view_clinical_chart") ? "overview" : "schedule";
}

function requiredPermissionForView(v: CanvasView): Permission | null {
  switch (v) {
    case "schedule":
      return "view_demographics";
    case "cohort":
      return "run_cohort_query";
    case "billing":
      return "manage_billing";
    case "worklist":
    case "inbasket":
    case "overview":
    case "conversation":
    case "trends":
    case "medications":
    case "notes":
    case "orders_cpoe":
    case "care_gaps":
    case "simulator":
    case "assistant":
      return "view_clinical_chart";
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

const COMPOSER_MAX_PX = 168;

function mergeProposals(
  created: ClinicalProposal[],
  prev: ClinicalProposal[]
): ClinicalProposal[] {
  const seen = new Set(created.map((p) => p.proposal_id));
  return [...created, ...prev.filter((p) => !seen.has(p.proposal_id))];
}

function isLivePendingProposal(p: ClinicalProposal, nowMs: number): boolean {
  if (p.status !== "pending_review") return false;
  const exp = Date.parse(p.expires_at);
  return Number.isNaN(exp) ? true : exp > nowMs;
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  if (target.isContentEditable) return true;
  return Boolean(target.closest("[contenteditable='true']"));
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
    readStoredJwt("nextehr_clinician_jwt", SESSION_STAFF_KEYS)
  );
  const initialClaims = useMemo(() => decodeStaffJwtClaims(clinicianJwt), []);
  // True once the stored/issued JWT has been accepted by the single auth probe (listPatients) or a fresh login.
  const [sessionVerified, setSessionVerified] = useState(false);
  const [loginId, setLoginId] = useState(
    () => initialClaims.sub ?? sessionStorage.getItem("nextehr_clinician_id") ?? "clinician-demo-1"
  );
  const [loginName, setLoginName] = useState(
    () =>
      initialClaims.displayName ??
      sessionStorage.getItem("nextehr_clinician_name") ??
      "Dr. Elena Rostova, MD"
  );
  const [actorRole, setActorRole] = useState<StaffRole>(() => initialClaims.role);
  const [activeFacilityId, setActiveFacilityId] = useState<string>(
    () => initialClaims.facilityId
  );
  const [explicitPermissions, setExplicitPermissions] = useState<Permission[] | null>(null);
  const [permittedFacilityIds, setPermittedFacilityIds] = useState<string[] | null>(() =>
    readStoredPermittedFacilities()
  );
  const [facilities, setFacilities] = useState<FacilityRecord[]>([]);
  const [showRegistrationModal, setShowRegistrationModal] = useState(false);
  const [loginPasscode, setLoginPasscode] = useState("");
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [demoInfo, setDemoInfo] = useState<DemoAccountsInfo | null>(null);

  const [patients, setPatients] = useState<PatientListEntry[]>([]);
  const [patientId, setPatientId] = useState("patient-maria-garcia");
  const [chart, setChart] = useState<CompiledChart | null>(null);
  const [safetyReport, setSafetyReport] = useState<SafetyReport | null>(null);
  const [proposals, setProposals] = useState<ClinicalProposal[]>([]);
  const [chartErr, setChartErr] = useState<string | null>(null);

  // v0.8 worklist, care gaps, workflows, thread & command palette state
  const [worklist, setWorklist] = useState<WorklistResponse | null>(null);
  const [worklistErr, setWorklistErr] = useState<string | null>(null);
  const [worklistLoading, setWorklistLoading] = useState(false);
  const [careGaps, setCareGaps] = useState<CareGapItem[] | null>(null);
  const [careGapsErr, setCareGapsErr] = useState<string | null>(null);
  const [careGapsLoading, setCareGapsLoading] = useState(false);
  const [trendsMode, setTrendsMode] = useState<TrendsMode>("charts");
  const [ordersFilter, setOrdersFilter] = useState<OrdersFilter>("pending");
  const [thread, setThread] = useState<AssistantTurn[]>([]);
  const [quickRecord, setQuickRecord] = useState<QuickRecordMode | null>(null);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [writeBanner, setWriteBanner] = useState<string | null>(null);

  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(false);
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
  const [mcpToken, setMcpToken] = useState<string | null>(null);
  const [mcpIssuing, setMcpIssuing] = useState(false);
  const [mcpErr, setMcpErr] = useState<string | null>(null);
  const [mcpCopied, setMcpCopied] = useState(false);
  const [agentTab, setAgentTab] = useState<"mcp" | "openai_responses" | "openai_sdk">("mcp");

  // Workspace layout state
  const [view, setView] = useState<CanvasView>(() =>
    shareId ? "overview" : defaultViewForRole(initialClaims.role)
  );
  const [paneTab, setPaneTab] = useState<PaneTab>("assistant");
  const [organLens, setOrganLens] = useState<OrganLens>("all");
  const [overviewSubTab, setOverviewSubTab] = useState<OverviewSubTab>("clinical");
  const [notesSubTab, setNotesSubTab] = useState<NotesSubTab>("visits");
  const [ordersSubTab, setOrdersSubTab] = useState<OrdersSubTab>("smartsets");
  const [careGapsSubTab, setCareGapsSubTab] = useState<CareGapsSubTab>("gaps");

  // In Basket, SmartSets, Medication Lifecycle, Clinical Scores, Coding, Handoff/AVS & HTI-1 DSI
  const [inBasket, setInBasket] = useState<InBasketListResponse | null>(null);
  const [inBasketLoading, setInBasketLoading] = useState(false);
  const [inBasketErr, setInBasketErr] = useState<string | null>(null);
  const [orderSets, setOrderSets] = useState<OrderSetDefinition[]>([]);
  const [orderSetsLoading, setOrderSetsLoading] = useState(false);
  const [medLifecycleTarget, setMedLifecycleTarget] = useState<{
    medResourceId: string;
    medicationName: string;
    action: "stopped" | "on-hold";
  } | null>(null);
  const [clinicalScores, setClinicalScores] = useState<ClinicalScoresResponse | null>(null);
  const [scoresLoading, setScoresLoading] = useState(false);
  const [scoresErr, setScoresErr] = useState<string | null>(null);
  const [codingPreview, setCodingPreview] = useState<CodingPreviewResponse | null>(null);
  const [codingLoading, setCodingLoading] = useState(false);
  const [codingErr, setCodingErr] = useState<string | null>(null);
  const [showHandoffDrawer, setShowHandoffDrawer] = useState(false);
  const [handoffSummary, setHandoffSummary] = useState<HandoffSummaryResponse | null>(null);
  const [handoffLoading, setHandoffLoading] = useState(false);
  const [handoffErr, setHandoffErr] = useState<string | null>(null);
  const [showDsiDrawer, setShowDsiDrawer] = useState(false);
  const [dsiAttributes, setDsiAttributes] = useState<Hti1DsiAttributesResponse | null>(null);
  const [dsiLoading, setDsiLoading] = useState(false);
  const [dsiErr, setDsiErr] = useState<string | null>(null);

  const queryAbortRef = useRef<AbortController | null>(null);
  const ambientAbortRef = useRef<AbortController | null>(null);
  const worklistAbortRef = useRef<AbortController | null>(null);
  const inBasketAbortRef = useRef<AbortController | null>(null);
  const writeBannerTimerRef = useRef<number | null>(null);
  const requestGenRef = useRef(0);
  const provenanceGenRef = useRef(0);
  const turnSeqRef = useRef(0);
  const gChordAtRef = useRef(0);
  const composerRef = useRef<HTMLTextAreaElement | null>(null);
  const threadEndRef = useRef<HTMLDivElement | null>(null);
  const patientIdRef = useRef(patientId);
  patientIdRef.current = patientId;

  const activeShareSession = shareId ? shareSession : undefined;
  const isShare = Boolean(shareId);
  const replayMode = Boolean(activeAsOf);
  const readOnlyMode = isShare || replayMode;
  const isAuthedWorkspace = isShare ? Boolean(activeShareSession) : Boolean(clinicianJwt);

  const actorPermissions: Permission[] = useMemo(
    () => explicitPermissions ?? ROLE_PERMISSIONS[actorRole],
    [explicitPermissions, actorRole]
  );

  const hasPerm = (perm: Permission): boolean => actorPermissions.includes(perm);
  const canViewClinicalChart = isShare || actorPermissions.includes("view_clinical_chart");

  const actor: V10ActorContext | undefined = useMemo(() => {
    if (!clinicianJwt) return undefined;
    return {
      clinicianJwt,
      actorId: loginId,
      displayName: clinicianName,
      role: actorRole,
      facilityId: activeFacilityId,
      permissions: actorPermissions,
    };
  }, [clinicianJwt, loginId, clinicianName, actorRole, activeFacilityId, actorPermissions]);

  const effectivePermittedFacilityIds: string[] | null = useMemo(() => {
    if (permittedFacilityIds && permittedFacilityIds.length > 0) {
      return permittedFacilityIds;
    }
    const demoPreset =
      demoInfo?.staff_presets?.find((p) => (p.clinician_id || p.user_id) === loginId) ??
      demoInfo?.clinicians?.find((c) => c.clinician_id === loginId);
    if (demoPreset?.facilities && demoPreset.facilities.length > 0) {
      return demoPreset.facilities;
    }
    const hardcodedPreset = DEMO_STAFF_PRESETS.find((p) => p.id === loginId);
    if (hardcodedPreset && (loginId === "nurse-demo-1" || loginId === "frontdesk-demo-1")) {
      return hardcodedPreset.facilities;
    }
    return null;
  }, [permittedFacilityIds, demoInfo, loginId]);

  const permittedFacilities: FacilityRecord[] = useMemo(() => {
    const filtered = effectivePermittedFacilityIds
      ? facilities.filter((f) => effectivePermittedFacilityIds.includes(f.facility_id))
      : facilities;
    if (filtered.some((f) => f.facility_id === activeFacilityId)) {
      return filtered;
    }
    const fallbackRecord: FacilityRecord =
      facilities.find((f) => f.facility_id === activeFacilityId) ?? {
        facility_id: activeFacilityId,
        name:
          activeFacilityId === "fac-west"
            ? "NextEHR Westside Cardiology & Nephrology"
            : activeFacilityId === "fac-main"
              ? "NextEHR Main Outpatient Clinic"
              : activeFacilityId,
        npi: activeFacilityId === "fac-west" ? "1245319599" : "1992701239",
        pos_code: "11",
        address_line: "",
        city: "Boston",
        state: "MA",
        postal_code: activeFacilityId === "fac-west" ? "02115-5678" : "02215-1234",
        phone: "",
        active: true,
        created_at: "",
      };
    return [fallbackRecord, ...filtered];
  }, [facilities, effectivePermittedFacilityIds, activeFacilityId]);

  // Latest assistant turn drives materialized cards & Evidence citations per §5.2
  const latestTurn = thread.length > 0 ? thread[thread.length - 1] : null;
  const workspace = latestTurn?.workspace ?? null;
  const lastQuery = latestTurn?.query ?? "";
  const visibleCards: CardRef[] = workspace?.cards ?? [];

  const clinicViewIds: CanvasView[] = useMemo(
    () => (isShare ? [] : ["schedule", "worklist", "inbasket", "cohort"]),
    [isShare]
  );

  const chartViewIds: CanvasView[] = useMemo(
    () => [
      "overview",
      ...(!isShare ? (["conversation"] as CanvasView[]) : []),
      "trends",
      "medications",
      "notes",
      "orders_cpoe",
      "care_gaps",
      ...(!isShare ? (["billing"] as CanvasView[]) : []),
      ...(!isShare && visibleCards.length > 0 ? (["assistant"] as CanvasView[]) : []),
    ],
    [isShare, visibleCards.length]
  );

  const railViewIds: CanvasView[] = useMemo(
    () => [...clinicViewIds, ...chartViewIds],
    [clinicViewIds, chartViewIds]
  );

  const viewIds: CanvasView[] = useMemo(
    () => (isShare ? railViewIds : [...railViewIds, "simulator"]),
    [isShare, railViewIds]
  );

  function clearWriteBannerTimer() {
    if (writeBannerTimerRef.current !== null) {
      window.clearTimeout(writeBannerTimerRef.current);
      writeBannerTimerRef.current = null;
    }
  }

  function showWriteBanner(msg: string) {
    clearWriteBannerTimer();
    setWriteBanner(msg);
    writeBannerTimerRef.current = window.setTimeout(() => {
      setWriteBanner(null);
      writeBannerTimerRef.current = null;
    }, 6000);
  }

  useEffect(() => {
    return () => {
      clearWriteBannerTimer();
      queryAbortRef.current?.abort();
      ambientAbortRef.current?.abort();
      worklistAbortRef.current?.abort();
      inBasketAbortRef.current?.abort();
    };
  }, []);

  // Public endpoint, only needed for the login hint.
  useEffect(() => {
    if (clinicianJwt) return;
    const controller = new AbortController();
    api.demoAccounts(controller.signal).then(setDemoInfo).catch(() => null);
    return () => controller.abort();
  }, [clinicianJwt]);

  useEffect(() => {
    if (shareId || !clinicianJwt || !sessionVerified || !actorPermissions.includes("place_orders")) {
      setRemoteStatus(null);
      return;
    }
    const controller = new AbortController();
    api
      .remoteFhirStatus(clinicianJwt, controller.signal, activeFacilityId)
      .then(setRemoteStatus)
      .catch(() => null);
    return () => controller.abort();
  }, [shareId, clinicianJwt, sessionVerified, actorPermissions, activeFacilityId]);

  useEffect(() => {
    if (shareId || !clinicianJwt || !sessionVerified) {
      setFacilities([]);
      return;
    }
    const controller = new AbortController();
    api
      .getFacilities(clinicianJwt, activeFacilityId, controller.signal)
      .then((list) => {
        if (!controller.signal.aborted) setFacilities(list);
      })
      .catch(() => null);
    return () => controller.abort();
  }, [shareId, clinicianJwt, sessionVerified, activeFacilityId]);

  // Composer auto-grow
  useEffect(() => {
    const el = composerRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, COMPOSER_MAX_PX)}px`;
  }, [query, paneTab]);

  // Auto-scroll assistant pane body to newest turn (respecting prefers-reduced-motion)
  useEffect(() => {
    if (isShare || paneTab !== "assistant" || (thread.length === 0 && !loading)) return;
    const prefersReduced =
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    threadEndRef.current?.scrollIntoView({
      behavior: prefersReduced ? "auto" : "smooth",
      block: "end",
    });
  }, [isShare, paneTab, thread.length, loading]);

  // Reset transient share / query / drawer state when switching between /clinician and /share/:shareId
  useEffect(() => {
    requestGenRef.current += 1;
    provenanceGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    worklistAbortRef.current?.abort();
    inBasketAbortRef.current?.abort();
    clearWriteBannerTimer();
    setWriteBanner(null);
    setShareSession(undefined);
    setPasscode("");
    setRedeemErr(null);
    setWorklist(null);
    setWorklistErr(null);
    setWorklistLoading(false);
    setInBasket(null);
    setInBasketErr(null);
    setInBasketLoading(false);
    setOrderSets([]);
    setOrderSetsLoading(false);
    setMedLifecycleTarget(null);
    setClinicalScores(null);
    setScoresErr(null);
    setScoresLoading(false);
    setCodingPreview(null);
    setCodingErr(null);
    setCodingLoading(false);
    setShowHandoffDrawer(false);
    setHandoffSummary(null);
    setHandoffErr(null);
    setHandoffLoading(false);
    setShowDsiDrawer(false);
    setDsiAttributes(null);
    setDsiErr(null);
    setDsiLoading(false);
    setCareGaps(null);
    setCareGapsErr(null);
    setCareGapsLoading(false);
    setThread([]);
    setPendingQuery("");
    setQueryErr(null);
    setOrdersFilter("pending");
    setQuickRecord(null);
    setPaletteOpen(false);
    setAmbientResult(null);
    setShowAmbient(false);
    setShowDevDrawer(false);
    setShowRegistrationModal(false);
    setMcpToken(null);
    setMcpIssuing(false);
    setMcpErr(null);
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
    setView(shareId ? "overview" : defaultViewForRole(actorRole));
    setOverviewSubTab("clinical");
    setNotesSubTab("visits");
    setOrdersSubTab("smartsets");
    setCareGapsSubTab("gaps");
    setPaneTab(shareId ? "evidence" : "assistant");
    setOrganLens("all");
  }, [shareId]);

  // Single auth probe for a stored JWT: everything else waits for sessionVerified.
  useEffect(() => {
    if (shareId || !clinicianJwt) return;
    const claims = decodeStaffJwtClaims(clinicianJwt);
    setActorRole(claims.role);
    if (claims.sub) setLoginId(claims.sub);
    if (claims.displayName) setClinicianName(claims.displayName);
    const controller = new AbortController();
    api
      .listPatients(clinicianJwt, controller.signal, activeFacilityId)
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
  }, [shareId, clinicianJwt, activeFacilityId]);

  function refreshWorklist(jwtOverride?: string, facilityOverride?: string) {
    const tok = jwtOverride ?? clinicianJwt;
    const fac = facilityOverride ?? activeFacilityId;
    if (shareId || !tok || !sessionVerified || !actorPermissions.includes("view_clinical_chart")) {
      return;
    }
    worklistAbortRef.current?.abort();
    const controller = new AbortController();
    worklistAbortRef.current = controller;
    setWorklistLoading(true);
    setWorklistErr(null);
    api
      .getWorklist(tok, controller.signal, fac)
      .then((res) => {
        if (controller.signal.aborted) return;
        setWorklist(res);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          handleLogout();
          return;
        }
        setWorklistErr(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setWorklistLoading(false);
        }
      });
  }

  // Load worklist whenever worklist view is active (clinical staff only)
  useEffect(() => {
    if (
      shareId ||
      !clinicianJwt ||
      !sessionVerified ||
      view !== "worklist" ||
      !actorPermissions.includes("view_clinical_chart")
    ) {
      return;
    }
    refreshWorklist(clinicianJwt, activeFacilityId);
    return () => {
      worklistAbortRef.current?.abort();
    };
  }, [shareId, clinicianJwt, sessionVerified, view, actorPermissions, activeFacilityId]);

  function refreshInBasket(jwtOverride?: string, facilityOverride?: string) {
    const tok = jwtOverride ?? clinicianJwt;
    const fac = facilityOverride ?? activeFacilityId;
    if (shareId || !tok || !sessionVerified || !actorPermissions.includes("view_clinical_chart")) {
      return;
    }
    inBasketAbortRef.current?.abort();
    const controller = new AbortController();
    inBasketAbortRef.current = controller;
    setInBasketLoading(true);
    setInBasketErr(null);
    api
      .listInBasket(tok, { facilityId: fac }, controller.signal, fac)
      .then((res) => {
        if (controller.signal.aborted) return;
        setInBasket(res);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          handleLogout();
          return;
        }
        setInBasketErr(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setInBasketLoading(false);
        }
      });
  }

  // Populate In Basket unread badge on session verification & refresh when opening In Basket view
  useEffect(() => {
    if (
      shareId ||
      !clinicianJwt ||
      !sessionVerified ||
      !actorPermissions.includes("view_clinical_chart")
    ) {
      setInBasket(null);
      return;
    }
    refreshInBasket(clinicianJwt, activeFacilityId);
    return () => {
      inBasketAbortRef.current?.abort();
    };
  }, [shareId, clinicianJwt, sessionVerified, actorPermissions, activeFacilityId]);

  useEffect(() => {
    if (
      shareId ||
      !clinicianJwt ||
      !sessionVerified ||
      view !== "inbasket" ||
      !actorPermissions.includes("view_clinical_chart")
    ) {
      return;
    }
    refreshInBasket(clinicianJwt, activeFacilityId);
  }, [view]);

  // Load governed SmartSets catalog once clinician session is verified (PlaceOrders roles only)
  useEffect(() => {
    if (shareId || !clinicianJwt || !sessionVerified || !actorPermissions.includes("place_orders")) {
      setOrderSets([]);
      setOrderSetsLoading(false);
      return;
    }
    const controller = new AbortController();
    setOrderSetsLoading(true);
    api
      .getOrderSets(clinicianJwt, controller.signal, activeFacilityId)
      .then((sets) => {
        if (controller.signal.aborted) return;
        setOrderSets(sets);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          handleLogout();
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setOrderSetsLoading(false);
        }
      });
    return () => controller.abort();
  }, [shareId, clinicianJwt, sessionVerified, actorPermissions, activeFacilityId]);

  // Load clinical scores & immunization advisories when Calculators & vaccines sub-tab is active
  useEffect(() => {
    if (view !== "care_gaps" || careGapsSubTab !== "scores") return;
    if (shareId) {
      if (!activeShareSession) return;
    } else if (
      !clinicianJwt ||
      !sessionVerified ||
      !actorPermissions.includes("view_clinical_chart")
    ) {
      return;
    }
    const controller = new AbortController();
    setScoresLoading(true);
    setScoresErr(null);
    api
      .getClinicalScores(
        patientId,
        activeShareSession,
        activeAsOf,
        shareId ? undefined : clinicianJwt,
        controller.signal,
        shareId ? undefined : activeFacilityId
      )
      .then((res) => {
        if (controller.signal.aborted) return;
        setClinicalScores(res);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          if (shareId) setShareSession(undefined);
          else handleLogout();
          return;
        }
        setScoresErr(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setScoresLoading(false);
        }
      });
    return () => controller.abort();
  }, [
    view,
    careGapsSubTab,
    patientId,
    shareId,
    activeShareSession,
    activeAsOf,
    clinicianJwt,
    sessionVerified,
    actorPermissions,
    activeFacilityId,
    chart?.safety_readset_sha256,
    chart?.immunizations?.length,
  ]);

  // Load E/M MDM coding & Prior Auth preview when E/M MDM & Prior Auth sub-tab is active (Physician only)
  useEffect(() => {
    if (shareId || !clinicianJwt || !sessionVerified) return;
    if (
      !actorPermissions.includes("manage_billing") &&
      !actorPermissions.includes("sign_encounter_note")
    ) {
      return;
    }
    if (view !== "notes" || notesSubTab !== "coding") return;
    const controller = new AbortController();
    setCodingLoading(true);
    setCodingErr(null);
    api
      .getCodingPreview(patientId, clinicianJwt, controller.signal, activeFacilityId)
      .then((res) => {
        if (controller.signal.aborted) return;
        setCodingPreview(res);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          handleLogout();
          return;
        }
        setCodingErr(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setCodingLoading(false);
        }
      });
    return () => controller.abort();
  }, [
    view,
    notesSubTab,
    patientId,
    shareId,
    clinicianJwt,
    sessionVerified,
    actorPermissions,
    activeFacilityId,
    chart?.safety_readset_sha256,
    proposals.length,
  ]);

  // Load Audience-bound I-PASS Handoff & Patient AVS when HandoffAndAvsDrawer opens (Clinician + Share)
  useEffect(() => {
    if (!showHandoffDrawer) return;
    if (shareId) {
      if (!activeShareSession) return;
    } else if (
      !clinicianJwt ||
      !sessionVerified ||
      !actorPermissions.includes("view_clinical_chart")
    ) {
      return;
    }
    const controller = new AbortController();
    setHandoffLoading(true);
    setHandoffErr(null);
    api
      .getHandoffSummary(
        patientId,
        activeShareSession,
        shareId ? undefined : clinicianJwt,
        controller.signal,
        shareId ? undefined : activeFacilityId
      )
      .then((res) => {
        if (controller.signal.aborted) return;
        setHandoffSummary(res);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          if (shareId) setShareSession(undefined);
          else handleLogout();
          return;
        }
        setHandoffErr(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setHandoffLoading(false);
        }
      });
    return () => controller.abort();
  }, [
    showHandoffDrawer,
    patientId,
    shareId,
    activeShareSession,
    clinicianJwt,
    sessionVerified,
    actorPermissions,
    activeFacilityId,
    chart?.safety_readset_sha256,
  ]);

  // Load ONC HTI-1 §170.315(b)(11) DSI Source Attributes when Hti1DsiDrawer opens
  useEffect(() => {
    if (shareId || !showDsiDrawer || !clinicianJwt || !sessionVerified) return;
    if (
      !actorPermissions.includes("manage_admin") &&
      !actorPermissions.includes("view_clinical_chart")
    ) {
      return;
    }
    const controller = new AbortController();
    setDsiLoading(true);
    setDsiErr(null);
    api
      .getDsiAttributes(clinicianJwt, controller.signal, activeFacilityId)
      .then((res) => {
        if (controller.signal.aborted) return;
        setDsiAttributes(res);
      })
      .catch((err) => {
        if (err instanceof DOMException && err.name === "AbortError") return;
        if (err instanceof ApiError && err.status === 401) {
          handleLogout();
          return;
        }
        setDsiErr(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setDsiLoading(false);
        }
      });
    return () => controller.abort();
  }, [showDsiDrawer, shareId, clinicianJwt, sessionVerified, actorPermissions, activeFacilityId]);

  async function loadChart(
    pid: string,
    sessionTok?: string,
    asOf?: string,
    jwt?: string,
    signal?: AbortSignal,
    facId?: string
  ) {
    setChartErr(null);
    setCareGapsErr(null);
    setCareGapsLoading(true);

    const chartPromise = api.getChart(pid, sessionTok, asOf, jwt, signal, facId);
    const gapsPromise = api
      .getCareGaps(pid, sessionTok, asOf, jwt, signal, facId)
      .then((res) => ({ ok: true as const, res }))
      .catch((err: unknown) => ({ ok: false as const, err }));

    const [data, gapsOutcome] = await Promise.all([chartPromise, gapsPromise]);
    if (signal?.aborted) return;
    setChart(data.chart);
    setSafetyReport(data.safety_findings);
    setProposals(data.proposals);

    if (gapsOutcome.ok) {
      setCareGaps(gapsOutcome.res.care_gaps);
      setCareGapsLoading(false);
    } else {
      setCareGapsLoading(false);
      const err = gapsOutcome.err;
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError && err.status === 401) {
        throw err;
      }
      setCareGaps([]);
      setCareGapsErr(err instanceof Error ? err.message : String(err));
    }
  }

  useEffect(() => {
    if (shareId) {
      if (!activeShareSession) return;
    } else if (
      !clinicianJwt ||
      !sessionVerified ||
      !actorPermissions.includes("view_clinical_chart")
    ) {
      setChart(null);
      setSafetyReport(null);
      setProposals([]);
      setCareGaps(null);
      setCareGapsErr(null);
      setCareGapsLoading(false);
      setChartErr(null);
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
    setCareGaps(null);
    setCareGapsErr(null);
    setChartErr(null);

    loadChart(
      patientId,
      activeShareSession,
      activeAsOf,
      shareId ? undefined : clinicianJwt,
      controller.signal,
      shareId ? undefined : activeFacilityId
    ).catch((err) => {
      if (err instanceof DOMException && err.name === "AbortError") return;
      setCareGapsLoading(false);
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
  }, [
    patientId,
    shareId,
    activeShareSession,
    activeAsOf,
    clinicianJwt,
    sessionVerified,
    actorPermissions,
    activeFacilityId,
  ]);

  // Global keyboard shortcuts (mounted once, cleaned up): ⌘K / Ctrl+K & G chord navigation (§5.6)
  const shortcutStateRef = useRef({
    isAuthedWorkspace,
    viewIds,
    paletteOpen,
    quickRecordOpen: quickRecord !== null || showRegistrationModal,
    drawerOpen: showAmbient || showDevDrawer || showHandoffDrawer || showDsiDrawer,
  });
  shortcutStateRef.current = {
    isAuthedWorkspace,
    viewIds,
    paletteOpen,
    quickRecordOpen: quickRecord !== null || showRegistrationModal,
    drawerOpen: showAmbient || showDevDrawer || showHandoffDrawer || showDsiDrawer,
  };

  useEffect(() => {
    function onGlobalKeyDown(e: KeyboardEvent) {
      const st = shortcutStateRef.current;
      if (!st.isAuthedWorkspace) return;

      if ((e.metaKey || e.ctrlKey) && !e.altKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        gChordAtRef.current = 0;
        setPaletteOpen((open) => !open);
        return;
      }

      if (e.metaKey || e.ctrlKey || e.altKey || e.shiftKey) return;
      if (st.paletteOpen || st.quickRecordOpen || st.drawerOpen) return;
      if (isEditableTarget(e.target)) return;

      const key = e.key.toLowerCase();
      const now = Date.now();
      if (now - gChordAtRef.current <= 800) {
        gChordAtRef.current = 0;
        const targetView = CHORD_KEY_TO_VIEW[key];
        if (targetView && st.viewIds.includes(targetView)) {
          e.preventDefault();
          setView(targetView);
          return;
        }
      }

      if (key === "g") {
        gChordAtRef.current = now;
      }
    }

    window.addEventListener("keydown", onGlobalKeyDown);
    return () => window.removeEventListener("keydown", onGlobalKeyDown);
  }, []);

  // Escape closes any open drawer (only when neither CommandPalette nor modal is open)
  useEffect(() => {
    if (
      (!showAmbient && !showDevDrawer && !showHandoffDrawer && !showDsiDrawer) ||
      paletteOpen ||
      quickRecord !== null ||
      showRegistrationModal
    ) {
      return;
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") {
        setShowAmbient(false);
        setShowDevDrawer(false);
        setShowHandoffDrawer(false);
        setShowDsiDrawer(false);
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [
    showAmbient,
    showDevDrawer,
    showHandoffDrawer,
    showDsiDrawer,
    paletteOpen,
    quickRecord,
    showRegistrationModal,
  ]);

  async function handleClinicianSignIn(e: React.FormEvent) {
    e.preventDefault();
    setLoginErr(null);
    try {
      const res = await api.clinicianLogin(loginId.trim(), loginName.trim(), loginPasscode);
      const claims = decodeStaffJwtClaims(res.access_token);
      const resolvedRole = res.role ? normalizeStaffRole(res.role) : claims.role;
      const resolvedFacility = res.facility_id ?? claims.facilityId ?? "fac-main";
      const resolvedPerms = res.permissions ?? ROLE_PERMISSIONS[resolvedRole];
      const permittedFacs = res.permitted_facilities ?? res.facilities ?? null;

      sessionStorage.setItem("nextehr_clinician_jwt", res.access_token);
      sessionStorage.setItem("nextehr_clinician_id", res.clinician_id);
      sessionStorage.setItem("nextehr_clinician_name", res.display_name);
      sessionStorage.setItem("nextehr_clinician_role", resolvedRole);
      sessionStorage.setItem("nextehr_clinician_facility_id", resolvedFacility);
      if (permittedFacs && permittedFacs.length > 0) {
        sessionStorage.setItem(
          "nextehr_clinician_permitted_facilities",
          JSON.stringify(permittedFacs)
        );
      } else {
        sessionStorage.removeItem("nextehr_clinician_permitted_facilities");
      }

      setActorRole(resolvedRole);
      setActiveFacilityId(resolvedFacility);
      setExplicitPermissions(res.permissions ?? null);
      setPermittedFacilityIds(permittedFacs);
      setClinicianJwt(res.access_token);
      setSessionVerified(true);
      setLoginId(res.clinician_id);
      setClinicianName(res.display_name);
      setLoginPasscode("");
      setMcpToken(null);
      setMcpErr(null);
      setMcpCopied(false);
      setView(
        resolvedPerms.includes("view_clinical_chart")
          ? "overview"
          : "schedule"
      );
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : String(err));
    }
  }

  function handleFacilityChange(newFacilityId: string) {
    setActiveFacilityId(newFacilityId);
    sessionStorage.setItem("nextehr_clinician_facility_id", newFacilityId);
    setMcpToken(null);
    setMcpErr(null);
    setMcpCopied(false);
    showWriteBanner(`Active facility switched to ${newFacilityId}`);
  }

  function handlePatientRegistered(newPatientId: string) {
    setShowRegistrationModal(false);
    if (clinicianJwt) {
      api
        .listPatients(clinicianJwt, activeFacilityId)
        .then((list) => {
          setPatients(list);
        })
        .catch(() => null);
    }
    if (actorPermissions.includes("view_clinical_chart")) {
      setOverviewSubTab("demographics");
      handlePatientSelect(newPatientId, {
        initialView: "overview",
        banner: `Patient registered into encrypted vault · ${newPatientId}`,
      });
    } else {
      setPatientId(newPatientId);
      setView("schedule");
      showWriteBanner(`Patient registered · ${newPatientId} ready for scheduling`);
    }
  }

  function handleLogout() {
    requestGenRef.current += 1;
    provenanceGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    worklistAbortRef.current?.abort();
    inBasketAbortRef.current?.abort();
    clearWriteBannerTimer();
    setWriteBanner(null);
    sessionStorage.removeItem("nextehr_clinician_jwt");
    for (const k of SESSION_STAFF_KEYS) sessionStorage.removeItem(k);
    setClinicianJwt(undefined);
    setSessionVerified(false);
    setExplicitPermissions(null);
    setPermittedFacilityIds(null);
    setFacilities([]);
    setShowRegistrationModal(false);
    setMcpToken(null);
    setMcpIssuing(false);
    setMcpErr(null);
    setChart(null);
    setSafetyReport(null);
    setWorklist(null);
    setWorklistErr(null);
    setWorklistLoading(false);
    setInBasket(null);
    setInBasketErr(null);
    setInBasketLoading(false);
    setOrderSets([]);
    setOrderSetsLoading(false);
    setMedLifecycleTarget(null);
    setClinicalScores(null);
    setScoresErr(null);
    setScoresLoading(false);
    setCodingPreview(null);
    setCodingErr(null);
    setCodingLoading(false);
    setShowHandoffDrawer(false);
    setHandoffSummary(null);
    setHandoffErr(null);
    setHandoffLoading(false);
    setShowDsiDrawer(false);
    setDsiAttributes(null);
    setDsiErr(null);
    setDsiLoading(false);
    setCareGaps(null);
    setCareGapsErr(null);
    setCareGapsLoading(false);
    setThread([]);
    setPendingQuery("");
    setQueryErr(null);
    setOrdersFilter("pending");
    setQuickRecord(null);
    setPaletteOpen(false);
    setProposals([]);
    setPatients([]);
    setRemoteStatus(null);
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
    setOverviewSubTab("clinical");
    setNotesSubTab("visits");
    setOrdersSubTab("smartsets");
    setCareGapsSubTab("gaps");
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
      setThread([]);
      setPasscode("");
    } catch (err) {
      setRedeemErr(err instanceof Error ? err.message : String(err));
    }
  }

  function lockShare() {
    provenanceGenRef.current += 1;
    clearWriteBannerTimer();
    setWriteBanner(null);
    setShareSession(undefined);
    setChart(null);
    setSafetyReport(null);
    setCareGaps(null);
    setCareGapsErr(null);
    setClinicalScores(null);
    setScoresErr(null);
    setScoresLoading(false);
    setShowHandoffDrawer(false);
    setHandoffSummary(null);
    setHandoffErr(null);
    setHandoffLoading(false);
    setMedLifecycleTarget(null);
    setProposals([]);
    setPaletteOpen(false);
    setQuickRecord(null);
    setProvenanceJson(null);
    setProvenanceTitle("");
    setActiveCiteRef(null);
    setView("overview");
    setNotesSubTab("visits");
    setOrdersSubTab("smartsets");
    setCareGapsSubTab("gaps");
    setPaneTab("evidence");
  }

  function refreshCareGapsQuietly(pid: string) {
    if (
      shareId ||
      !clinicianJwt ||
      activeAsOf ||
      !actorPermissions.includes("view_clinical_chart")
    ) {
      return;
    }
    api
      .getCareGaps(pid, undefined, undefined, clinicianJwt, undefined, activeFacilityId)
      .then((res) => {
        if (pid === patientIdRef.current) {
          setCareGaps(res.care_gaps);
          setCareGapsErr(null);
        }
      })
      .catch(() => null);
  }

  function clearAssistantThread() {
    requestGenRef.current += 1;
    queryAbortRef.current?.abort();
    setLoading(false);
    setPendingQuery("");
    setThread([]);
    setQueryErr(null);
  }

  async function runCommand(cmdText?: string) {
    if (
      shareId ||
      !clinicianJwt ||
      activeAsOf ||
      !actorPermissions.includes("view_clinical_chart")
    ) {
      return;
    }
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
      const res = await api.clinicianQuery(
        targetPid,
        text,
        clinicianJwt,
        controller.signal,
        activeFacilityId
      );
      if (controller.signal.aborted || gen !== requestGenRef.current || targetPid !== patientIdRef.current) {
        return;
      }
      const turn: AssistantTurn = {
        id: `${Date.now()}-${++turnSeqRef.current}`,
        patient_id: targetPid,
        query: text,
        workspace: res.workspace,
        asked_at: new Date().toISOString(),
      };
      setThread((prev) => [...prev, turn].slice(-20));
      setChart(res.chart);
      setSafetyReport(res.safety_findings);
      if (res.created_proposals.length > 0) {
        setProposals((prev) => mergeProposals(res.created_proposals, prev));
        setPaneTab("orders");
        setOrdersFilter("pending");
        if (res.created_proposals.some((p) => p.kind.kind === "draft_note")) {
          refreshCareGapsQuietly(targetPid);
        }
        if (worklist !== null || view === "worklist") {
          refreshWorklist();
        }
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
      const res = await api.ambientExtract(
        targetPid,
        transcript,
        clinicianJwt,
        controller.signal,
        activeFacilityId
      );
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
        clinicianJwt,
        undefined,
        activeFacilityId
      );
      setProposals((prev) => mergeProposals([prop], prev));
      setShowAmbient(false);
      setPaneTab("orders");
      setOrdersFilter("pending");
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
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
    if (shareId || !clinicianJwt || activeAsOf) return;
    setChartErr(null);
    try {
      const res = await api.submitLabOrder(
        patientId,
        ["2160-0 (BMP/SCr)", "4548-4 (HbA1c)"],
        clinicianJwt,
        activeFacilityId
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

  function handleCareGapAction(gap: CareGapItem) {
    if (readOnlyMode) return;
    switch (gap.action_kind) {
      case "record_vitals":
        setQuickRecord("vitals");
        break;
      case "document_allergy":
        setQuickRecord("allergy");
        break;
      case "order_labs":
        void handleOrderRenalLabs();
        break;
      case "review_meds":
        setView("medications");
        break;
      case "simulate":
        setOrdersSubTab("simulator");
        setView("orders_cpoe");
        break;
      case "draft_note":
        setNotesSubTab("visits");
        setView("notes");
        break;
      case "immunize":
        setCareGapsSubTab("scores");
        setView("care_gaps");
        break;
    }
  }

  async function handleInBasketAction(itemId: string, req: InBasketActionRequest): Promise<void> {
    if (readOnlyMode || !clinicianJwt) {
      throw new Error("In Basket actions require a live clinician session.");
    }
    setChartErr(null);
    try {
      const res = await api.actOnInBasketItem(itemId, req, clinicianJwt, activeFacilityId);
      setInBasket((prev) =>
        prev
          ? {
              ...prev,
              items: prev.items.map((it) => (it.item_id === res.item.item_id ? res.item : it)),
            }
          : prev
      );
      refreshInBasket(clinicianJwt);

      if (res.staged_proposal) {
        const prop = res.staged_proposal;
        const medLabel =
          prop.kind.kind === "pended_draft_order" ? prop.kind.medication_name : "Renewal order";
        if (res.item.patient_id === patientIdRef.current) {
          setProposals((prev) => mergeProposals([prop], prev));
          setPaneTab("orders");
          setOrdersFilter("pending");
          showWriteBanner(`Renewal staged to Orders safety gate · ${medLabel}`);
        } else {
          handlePatientSelect(res.item.patient_id, {
            initialView: "overview",
            initialPane: "orders",
            banner: `Switched to ${res.item.patient_name} · ${medLabel} staged in Orders for safety review`,
          });
        }
        if (worklist !== null || view === "worklist") {
          refreshWorklist();
        }
      } else if (req.action === "reply") {
        showWriteBanner(`Reply sent to ${res.item.patient_name}`);
      } else if (req.action === "resolve") {
        showWriteBanner(`In Basket item resolved · ${res.item.subject}`);
      } else if (req.action === "acknowledge") {
        showWriteBanner(`Acknowledged · ${res.item.subject}`);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  async function handleUpdateMedicationStatus(
    medResourceId: string,
    req: UpdateMedicationStatusRequest
  ): Promise<void> {
    if (readOnlyMode || !clinicianJwt) {
      throw new Error("Medication lifecycle updates require a live clinician session.");
    }
    try {
      const res = await api.updateMedicationStatus(
        patientId,
        medResourceId,
        {
          ...req,
          expected_readset_sha256:
            req.expected_readset_sha256 ?? chart?.safety_readset_sha256 ?? null,
        },
        clinicianJwt,
        activeFacilityId
      );
      setChart(res.chart);
      setSafetyReport(res.safety_report);
      setCareGaps(res.care_gaps);
      setProposals(res.proposals);
      setCareGapsErr(null);
      setChartErr(null);
      setMedLifecycleTarget(null);
      showWriteBanner(
        `Medication ${req.status === "on-hold" ? "placed on hold" : "discontinued"} · ${res.pharmacy_notice}`
      );
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
      api
        .listPatients(clinicianJwt, activeFacilityId)
        .then(setPatients)
        .catch(() => null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  async function handleStageResumeMedication(med: CompiledMedication): Promise<void> {
    if (readOnlyMode || !clinicianJwt) {
      throw new Error("Staging orders requires a live clinician session.");
    }
    setChartErr(null);
    try {
      const activeEncId = chart?.encounters[0]?.id;
      const prop = await api.createProposal(
        patientId,
        {
          kind: "pended_draft_order",
          medication_name: med.medication_name,
          rxnorm_code: med.rxnorm_code ?? null,
          dose_mg: med.dose_mg ?? null,
          daily_frequency: med.daily_frequency ?? null,
          sig: med.sig_text,
          fhir_status: "draft",
          transmitted_to_pharmacy: false,
        },
        clinicianJwt,
        activeEncId,
        activeFacilityId
      );
      setProposals((prev) => mergeProposals([prop], prev));
      setPaneTab("orders");
      setOrdersFilter("pending");
      showWriteBanner(`Re-order staged to Orders safety gate · ${med.medication_name}`);
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  async function handleSubmitServiceRequests(req: CreateServiceRequestsRequest): Promise<void> {
    if (readOnlyMode || !clinicianJwt) {
      throw new Error("Ordering ServiceRequests requires a live clinician session.");
    }
    try {
      const res = await api.createServiceRequests(patientId, req, clinicianJwt, activeFacilityId);
      setChart(res.chart);
      setSafetyReport(res.safety_report);
      setCareGaps(res.care_gaps);
      setProposals(res.proposals);
      setCareGapsErr(null);
      setChartErr(null);
      const n = res.written_refs.length;
      showWriteBanner(`Ordered ${n} non-medication service request${n === 1 ? "" : "s"}`);
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
      api
        .listPatients(clinicianJwt, activeFacilityId)
        .then(setPatients)
        .catch(() => null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  async function handleStageSmartSetMed(
    cand: OrderSetMedCandidate,
    orderSetTitle: string
  ): Promise<void> {
    if (readOnlyMode || !clinicianJwt) {
      throw new Error("Staging medication candidates requires a live clinician session.");
    }
    setChartErr(null);
    try {
      const activeEncId = chart?.encounters[0]?.id;
      const prop = await api.createProposal(
        patientId,
        {
          kind: "pended_draft_order",
          medication_name: cand.medication_name,
          rxnorm_code: cand.rxnorm_code,
          dose_mg: cand.dose_mg,
          daily_frequency: cand.daily_frequency,
          sig: cand.sig,
          fhir_status: "draft",
          transmitted_to_pharmacy: false,
        },
        clinicianJwt,
        activeEncId,
        activeFacilityId
      );
      setProposals((prev) => mergeProposals([prop], prev));
      setPaneTab("orders");
      setOrdersFilter("pending");
      showWriteBanner(`Staged from ${orderSetTitle} to Orders safety gate · ${cand.medication_name}`);
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  function handleSimulateSmartSetMed(cand: OrderSetMedCandidate) {
    if (isShare) return;
    setOrdersSubTab("simulator");
    setView("orders_cpoe");
    showWriteBanner(
      `Safety Simulator ready — evaluate ${cand.medication_name} (${cand.dose_mg} mg, RxNorm ${cand.rxnorm_code})`
    );
  }

  async function handleRecordImmunization(req: RecordImmunizationRequest): Promise<void> {
    if (readOnlyMode || !clinicianJwt) {
      throw new Error("Recording immunizations requires a live clinician session.");
    }
    try {
      const res = await api.recordImmunization(patientId, req, clinicianJwt, activeFacilityId);
      setChart(res.chart);
      setSafetyReport(res.safety_report);
      setCareGaps(res.care_gaps);
      setProposals(res.proposals);
      setCareGapsErr(null);
      setChartErr(null);
      showWriteBanner(`Immunization recorded · ${req.vaccine_display}`);
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
      api
        .listPatients(clinicianJwt, activeFacilityId)
        .then(setPatients)
        .catch(() => null);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  function applyWriteResponse(res: ClinicalWriteResponse, mode: QuickRecordMode) {
    setChart(res.chart);
    setSafetyReport(res.safety_report);
    setCareGaps(res.care_gaps);
    setProposals(res.proposals);
    setCareGapsErr(null);
    setChartErr(null);
    const n = res.written_refs.length;
    const msg =
      mode === "vitals"
        ? `Vitals recorded · ${n} observation${n === 1 ? "" : "s"}`
        : mode === "allergy"
          ? res.chart.safety_banner.allergy_status === "nkda_documented"
            ? "NKDA documented · verified in chart"
            : "Allergy documented · verified in chart"
          : "Problem added to active problem list";
    showWriteBanner(msg);
    if (worklist !== null || view === "worklist") {
      refreshWorklist();
    }
    if (clinicianJwt) {
      api
        .listPatients(clinicianJwt, activeFacilityId)
        .then(setPatients)
        .catch(() => null);
    }
  }

  function applyRejectResponse(res: RejectProposalResponse) {
    setChart(res.chart);
    setSafetyReport(res.safety_report);
    setCareGaps(res.care_gaps);
    setProposals(res.proposals);
    setCareGapsErr(null);
    setChartErr(null);
    const nowMs = Date.now();
    const remainingPending = res.proposals.filter((p) => isLivePendingProposal(p, nowMs));
    if (remainingPending.length === 0) {
      setOrdersFilter("history");
    }
    const label =
      res.proposal.kind.kind === "pended_draft_order"
        ? res.proposal.kind.medication_name
        : res.proposal.kind.title;
    showWriteBanner(`Draft rejected · ${label}`);
    if (worklist !== null || view === "worklist") {
      refreshWorklist();
    }
  }

  async function handleSyncHelios() {
    if (!clinicianJwt || syncing) return;
    const pid = remotePatientInput.trim();
    if (!pid) return;
    setSyncing(true);
    setChartErr(null);
    try {
      const res = await api.remoteFhirSync(pid, clinicianJwt, activeFacilityId);
      setSyncBanner(
        `Synced ${res.synced_count} resources from ${res.vendor} for Patient/${res.patient_id}`
      );
      const list = await api.listPatients(clinicianJwt, activeFacilityId);
      setPatients(list);
      provenanceGenRef.current += 1;
      setThread([]);
      setQueryErr(null);
      setAmbientResult(null);
      setLabBanner(null);
      setProvenanceJson(null);
      setProvenanceTitle("");
      setActiveCiteRef(null);
      setOrganLens("all");
      setPatientId(res.patient_id);
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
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
        shareId ? undefined : clinicianJwt,
        undefined,
        shareId ? undefined : activeFacilityId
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

  function handlePatientSelect(
    newPid: string,
    opts?: { initialView?: CanvasView; initialPane?: PaneTab; banner?: string }
  ) {
    if (newPid === patientId) {
      setView(opts?.initialView ?? "overview");
      if (opts?.initialPane) setPaneTab(opts.initialPane);
      if (opts?.banner) showWriteBanner(opts.banner);
      return;
    }
    requestGenRef.current += 1;
    provenanceGenRef.current += 1;
    queryAbortRef.current?.abort();
    ambientAbortRef.current?.abort();
    clearWriteBannerTimer();
    setWriteBanner(null);
    setLoading(false);
    setAmbientBusy(false);
    setPatientId(newPid);
    setCareGaps(null);
    setCareGapsErr(null);
    setMedLifecycleTarget(null);
    setClinicalScores(null);
    setScoresErr(null);
    setScoresLoading(false);
    setCodingPreview(null);
    setCodingErr(null);
    setCodingLoading(false);
    setShowHandoffDrawer(false);
    setHandoffSummary(null);
    setHandoffErr(null);
    setHandoffLoading(false);
    setThread([]);
    setPendingQuery("");
    setQueryErr(null);
    setOrdersFilter("pending");
    setQuickRecord(null);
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
    setView(opts?.initialView ?? "overview");
    setPaneTab(opts?.initialPane ?? "assistant");
    setOrganLens("all");
    if (opts?.banner) {
      showWriteBanner(opts.banner);
    }
  }

  async function stageSimulatedOrder(kind: PendedDraftOrderKind): Promise<ClinicalProposal> {
    if (shareId || !clinicianJwt || activeAsOf) {
      throw new Error("Live clinician session required to stage simulated orders.");
    }
    const targetPid = patientId;
    setChartErr(null);
    try {
      const prop = await api.createProposal(
        targetPid,
        kind,
        clinicianJwt,
        undefined,
        activeFacilityId
      );
      if (targetPid === patientIdRef.current) {
        setProposals((prev) => mergeProposals([prop], prev));
        setPaneTab("orders");
        setOrdersFilter("pending");
      }
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
      return prop;
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  async function handleStageConversationOrder(
    order: PendedDraftOrderKind,
    sourceReadsetSha256?: string
  ): Promise<void> {
    if (readOnlyMode || !clinicianJwt) {
      throw new Error("Live clinician session required to stage orders.");
    }
    const targetPid = patientId;
    setChartErr(null);
    try {
      const activeEncId = chart?.encounters[0]?.id;
      const prop = await api.createProposal(
        targetPid,
        {
          ...order,
          kind: "pended_draft_order",
          fhir_status: order.fhir_status || "draft",
          transmitted_to_pharmacy: false,
        },
        clinicianJwt,
        activeEncId,
        activeFacilityId
      );
      if (targetPid === patientIdRef.current) {
        setProposals((prev) => mergeProposals([prop], prev));
        setPaneTab("orders");
        setOrdersFilter("pending");
        const readsetTag = sourceReadsetSha256
          ? ` · readset ${sourceReadsetSha256.slice(0, 8)}`
          : "";
        showWriteBanner(
          `Staged from Conversation Studio to Orders safety gate · ${order.medication_name}${readsetTag}`
        );
        if (
          !chart ||
          prop.base_safety_readset_sha256 !== chart.safety_readset_sha256 ||
          (sourceReadsetSha256 && sourceReadsetSha256 !== prop.base_safety_readset_sha256)
        ) {
          loadChart(
            targetPid,
            activeShareSession,
            activeAsOf,
            clinicianJwt,
            undefined,
            activeFacilityId
          ).catch(() => null);
        }
      }
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
      }
      throw err;
    }
  }

  async function handleStageConversationNote(
    note: { title: string; note_text: string; assessment_summary: string },
    sourceReadsetSha256?: string
  ): Promise<void> {
    if (readOnlyMode || !clinicianJwt) {
      throw new Error("Live clinician session required to stage encounter notes.");
    }
    const targetPid = patientId;
    setChartErr(null);
    try {
      const unnotedEnc = chart?.encounters.find(
        (e) => !chart.documents.some((d) => d.encounter_id === e.id)
      );
      const activeEncId = unnotedEnc?.id ?? chart?.encounters[0]?.id;
      const prop = await api.createProposal(
        targetPid,
        {
          kind: "draft_note",
          title: note.title,
          note_text: note.note_text,
          assessment_summary: note.assessment_summary,
        },
        clinicianJwt,
        activeEncId,
        activeFacilityId
      );
      if (targetPid === patientIdRef.current) {
        setProposals((prev) => mergeProposals([prop], prev));
        setPaneTab("orders");
        setOrdersFilter("pending");
        refreshCareGapsQuietly(targetPid);
        const readsetTag = sourceReadsetSha256
          ? ` · readset ${sourceReadsetSha256.slice(0, 8)}`
          : "";
        showWriteBanner(`Linked-evidence SOAP draft staged in Orders for signature${readsetTag}`);
        if (
          !chart ||
          prop.base_safety_readset_sha256 !== chart.safety_readset_sha256 ||
          (sourceReadsetSha256 && sourceReadsetSha256 !== prop.base_safety_readset_sha256)
        ) {
          loadChart(
            targetPid,
            activeShareSession,
            activeAsOf,
            clinicianJwt,
            undefined,
            activeFacilityId
          ).catch(() => null);
        }
      }
      if (worklist !== null || view === "worklist") {
        refreshWorklist();
      }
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
    if (!canViewClinicalChart) return;
    loadChart(
      patientId,
      activeShareSession,
      activeAsOf,
      clinicianJwt,
      undefined,
      activeFacilityId
    ).catch((err) => {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setChartErr(err instanceof Error ? err.message : String(err));
    });
    if (worklist !== null || view === "worklist") {
      refreshWorklist();
    }
    if (clinicianJwt) {
      api
        .listPatients(clinicianJwt, activeFacilityId)
        .then(setPatients)
        .catch(() => null);
    }
  }

  function scrollToHazards() {
    window.requestAnimationFrame(() =>
      document
        .getElementById("cockpit-hazards")
        ?.scrollIntoView({ behavior: "smooth", block: "start" })
    );
  }

  // CommandPalette items (§5.6 & §5.7: Share mode = Views only)
  const commandItems: CommandItem[] = useMemo(() => {
    const items: CommandItem[] = [];

    if (!isShare) {
      const rowByPid = new Map(worklist?.rows.map((r) => [r.patient_id, r]) ?? []);
      for (const p of patients) {
        const wRow = rowByPid.get(p.patient_id);
        let hint = `${p.resource_count} resources`;
        if (wRow) {
          const sev = severityLabel(wRow.overall_severity);
          const crit = wRow.care_gap_counts.critical;
          const total =
            wRow.care_gap_counts.critical + wRow.care_gap_counts.watch + wRow.care_gap_counts.routine;
          const gapText =
            crit > 0
              ? `${crit} critical gap${crit === 1 ? "" : "s"}`
              : `${total} gap${total === 1 ? "" : "s"}`;
          hint = `${sev} · ${gapText}`;
        }
        items.push({
          id: `patient-${p.patient_id}`,
          group: "Patients",
          label: p.display_name,
          hint,
          keywords: `${p.patient_id} ${wRow?.pgx_flags.join(" ") ?? ""}`,
          run: () => {
            if (canViewClinicalChart) {
              handlePatientSelect(p.patient_id);
            } else {
              setPatientId(p.patient_id);
              setView("schedule");
            }
          },
        });
      }
    }

    for (const id of railViewIds) {
      const meta = VIEW_META[id];
      items.push({
        id: `view-${id}`,
        group: "Views",
        label: id === "inbasket" ? "Go to In Basket" : meta.label,
        hint: VIEW_CHORD_HINTS[id],
        keywords: `${meta.label} ${meta.eyebrow} ${meta.title}`,
        run: () => setView(id),
      });
    }

    items.push(
      {
        id: "act-open-demographics",
        group: "Views",
        label: "Open Demographics, Insurance Coverage & Family History",
        hint: "G then O",
        keywords: "uscdi demographics mrn insurance coverage smoking status family history",
        run: () => {
          setOverviewSubTab("demographics");
          setView("overview");
        },
      },
      {
        id: "act-open-history-amendments",
        group: "Views",
        label: "Open Chart Version History & Amendments",
        hint: "G then N",
        keywords: "history versions amendments addendum 170.315(d)(4) hmac chain",
        run: () => {
          setNotesSubTab("history");
          setView("notes");
        },
      },
      {
        id: "act-open-calculators",
        group: "Views",
        label: "Open Clinical Risk Calculators & Vaccines",
        hint: "G then C",
        keywords: "cha2ds2 vasc has-bled kdigo ckd egfr crcl hfref gdmt immunizations vaccines",
        run: () => {
          setCareGapsSubTab("scores");
          setView("care_gaps");
        },
      }
    );

    if (canViewClinicalChart) {
      items.push({
        id: "act-open-handoff-avs",
        group: "Actions",
        label: "Open I-PASS Handoff & Patient AVS",
        keywords: "handoff ipass after visit summary avs discharge instructions",
        run: () => setShowHandoffDrawer(true),
      });
    }

    if (!isShare) {
      if (!replayMode && actorPermissions.includes("edit_demographics")) {
        items.push({
          id: "act-register-patient",
          group: "Actions",
          label: "Register new patient (+ New patient)",
          keywords: "register intake new patient mrn coverage portal",
          run: () => setShowRegistrationModal(true),
        });
      }

      if (!replayMode && actorPermissions.includes("enter_external_results")) {
        items.push({
          id: "act-enter-external-result",
          group: "Actions",
          label: "Enter external diagnostic result",
          keywords: "external lab result quest labcorp ucum observation",
          run: () => {
            setTrendsMode("external_result");
            setView("trends");
          },
        });
      }
      items.push(
        {
          id: "act-open-smartsets",
          group: "Views",
          label: "Open SmartSets & Non-Med Orders",
          hint: "G then S",
          keywords: "smartsets order sets service request cpoe labs imaging referral",
          run: () => {
            setOrdersSubTab("smartsets");
            setView("orders_cpoe");
          },
        },
        {
          id: "act-open-simulator",
          group: "Views",
          label: "Open Safety Simulator",
          keywords: "simulate medication safety check pre-draft",
          run: () => {
            setOrdersSubTab("simulator");
            setView("orders_cpoe");
          },
        },
        {
          id: "act-open-med-reconcile",
          group: "Views",
          label: "Open Medication Reconciliation",
          hint: "G then M",
          keywords: "reconcile discontinue hold stopped medication lifecycle",
          run: () => {
            setView("medications");
            window.requestAnimationFrame(() =>
              document
                .getElementById("cockpit-med-reconcile")
                ?.scrollIntoView({ behavior: "smooth", block: "start" })
            );
          },
        },
        {
          id: "act-open-coding-preview",
          group: "Views",
          label: "Open E/M Coding & Prior Auth Preview",
          hint: "G then N",
          keywords: "mdm 99213 99214 99215 g2211 icd-10 icd10 prior authorization coding",
          run: () => {
            setNotesSubTab("coding");
            setView("notes");
          },
        },
        {
          id: "act-open-hti1-dsi",
          group: "Actions",
          label: "Inspect ONC HTI-1 DSI Source Attributes",
          keywords: "hti-1 hti1 170.315(b)(11) dsi faves transparency governance",
          run: () => setShowDsiDrawer(true),
        }
      );

      if (!replayMode && canViewClinicalChart) {
        if (actorPermissions.includes("place_orders")) {
          items.push(
            {
              id: "act-record-vitals",
              group: "Actions",
              label: "Record vitals",
              keywords: "bp blood pressure heart rate spo2 temperature weight vitals",
              run: () => setQuickRecord("vitals"),
            },
            {
              id: "act-add-allergy",
              group: "Actions",
              label: "Add allergy / NKDA",
              keywords: "allergy nkda intolerance reaction",
              run: () => setQuickRecord("allergy"),
            },
            {
              id: "act-add-problem",
              group: "Actions",
              label: "Add problem",
              keywords: "condition diagnosis snomed problem list",
              run: () => setQuickRecord("condition"),
            },
            {
              id: "act-order-labs",
              group: "Actions",
              label: "Order BMP + A1c",
              keywords: "labs renal creatinine potassium hba1c health gorilla",
              run: () => {
                void handleOrderRenalLabs();
              },
            }
          );
        }
        items.push(
          {
            id: "act-write-note",
            group: "Actions",
            label: "Write visit note",
            keywords: "soap note encounter progress document",
            run: () => {
              setNotesSubTab("visits");
              setView("notes");
            },
          },
          {
            id: "act-ambient",
            group: "Actions",
            label: "Ambient note & read-back",
            keywords: "transcript ambient voice soap conversation studio visit summary",
            run: () => setView("conversation"),
          }
        );
      } else if (replayMode) {
        items.push({
          id: "act-return-live",
          group: "Actions",
          label: "Return to Live",
          keywords: "exit replay historical as_of live",
          run: () => goLive(),
        });
      }

      if (canViewClinicalChart) {
        items.push({
          id: "act-toggle-trends",
          group: "Actions",
          label: "Toggle Charts / Flowsheet",
          hint: trendsMode === "charts" ? "→ Flowsheet" : "→ Charts",
          keywords: "flowsheet tabular charts trends labs vitals",
          run: () => {
            setTrendsMode((m) => (m === "charts" ? "flowsheet" : "charts"));
            setView("trends");
          },
        });
      }

      if (!replayMode && canViewClinicalChart) {
        QUICK_COMMANDS.forEach((cmd, idx) => {
          items.push({
            id: `assistant-cmd-${idx}`,
            group: "Assistant",
            label: cmd,
            keywords: "copilot ask draft assistant",
            run: () => {
              void runCommand(cmd);
            },
          });
        });
      }
    }

    return items;
  }, [
    isShare,
    replayMode,
    patients,
    worklist,
    railViewIds,
    trendsMode,
    patientId,
    clinicianJwt,
    activeAsOf,
    canViewClinicalChart,
    actorPermissions,
  ]);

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
          <span className="eyebrow">Clinician &amp; staff workspace</span>
          <h1 className="auth-title">Sign in</h1>
          <p className="auth-lede">
            Deny-by-default 4×14 RBAC and multi-facility ABAC protect every clinical, intake,
            scheduling, cohort, and billing route.
          </p>
          {demoInfo?.enabled !== false && (
            <>
              <div className="auth-hint">
                Synthetic sandbox · Login PIN <span className="mono">4829</span> · Distinct step-up
                PINs: Physician <span className="mono">7391</span> · Admin{" "}
                <span className="mono">8492</span>
              </div>
              <div className="ws-role-presets" role="group" aria-label="4-role demo presets">
                {DEMO_STAFF_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    className={`ws-role-preset${loginId === preset.id ? " is-active" : ""}`}
                    onClick={() => {
                      setLoginId(preset.id);
                      setLoginName(preset.displayName);
                      setLoginPasscode(preset.loginPin);
                      setLoginErr(null);
                    }}
                  >
                    <span className="ws-role-preset-title">{preset.pillLabel}</span>
                    <span className="ws-role-preset-sub">
                      {preset.id} · PIN {preset.loginPin} ({preset.stepUpHint})
                    </span>
                  </button>
                ))}
              </div>
            </>
          )}
          <form className="auth-form" onSubmit={handleClinicianSignIn}>
            <label>
              Staff / Clinician ID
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
              Login PIN / Passcode
              <input
                className="input"
                type="password"
                autoComplete="current-password"
                placeholder="Demo login PIN: 4829"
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

  const activeView: CanvasView = viewIds.includes(view) ? view : "overview";
  const activePane: PaneTab = isShare ? "evidence" : paneTab;
  const viewMeta = VIEW_META[activeView];

  const citeRefs = workspace ? extractCiteRefs(workspace.direct_answer.narrative) : [];

  const nowMs = Date.now();
  const sortedProposals = [...proposals].sort(
    (a, b) => Date.parse(b.created_at) - Date.parse(a.created_at)
  );
  const pendingProposals = sortedProposals.filter((p) => isLivePendingProposal(p, nowMs));
  const historyProposals = sortedProposals.filter((p) => !isLivePendingProposal(p, nowMs));
  const pendingCount = pendingProposals.length;
  const historyCount = historyProposals.length;
  const hasBlock = pendingProposals.some((p) => p.safety_report.overall_severity === "block");

  const criticalGapCount = careGaps ? careGaps.filter((g) => g.priority === "critical").length : 0;
  const watchGapCount = careGaps ? careGaps.filter((g) => g.priority === "watch").length : 0;
  const attentionGapCount = criticalGapCount + watchGapCount;
  const documentCount = chart ? chart.documents.length : 0;
  const inBasketUnreadCount = inBasket?.counts.unread ?? 0;
  const inBasketStatUnread = (inBasket?.counts.stat_unread ?? 0) > 0;
  const activeOrdersCount =
    chart?.service_requests?.filter((sr) => sr.status === "active").length ?? 0;
  const effectiveTrendsMode: TrendsMode =
    readOnlyMode || !hasPerm("enter_external_results")
      ? trendsMode === "external_result"
        ? "charts"
        : trendsMode
      : trendsMode;
  const effectiveNotesSubTab: NotesSubTab =
    isShare && notesSubTab === "coding" ? "visits" : notesSubTab;
  const effectiveOrdersSubTab: OrdersSubTab = isShare
    ? "smartsets"
    : activeView === "simulator"
      ? "simulator"
      : ordersSubTab;

  const canMintClinicianMcp = hasPerm("view_clinical_chart") || hasPerm("manage_admin");

  function buildClinicianMcpConfigJson(tok: string): string {
    return JSON.stringify(
      {
        mcpServers: {
          "nextehr-clinician": {
            type: "streamable-http",
            url: `${window.location.origin}/mcp/clinician`,
            headers: {
              Authorization: `Bearer ${tok}`,
              "X-Facility-Id": activeFacilityId,
            },
          },
        },
      },
      null,
      2
    );
  }

  function buildClinicianOpenAiResponsesJson(tok: string): string {
    return JSON.stringify(
      {
        model: "gpt-4.1",
        tools: [
          {
            type: "mcp",
            server_label: "nextehr_clinician_readonly",
            server_url: `${window.location.origin}/mcp/clinician`,
            require_approval: "never",
            headers: {
              Authorization: `Bearer ${tok}`,
              "X-Facility-Id": activeFacilityId,
            },
          },
        ],
      },
      null,
      2
    );
  }

  function buildClinicianOpenAiSdkSnippet(tok: string): string {
    const targetPatient = patientId || "patient-maria-garcia";
    return [
      "from openai import OpenAI",
      "",
      "client = OpenAI(",
      `    base_url="${window.location.origin}/v1",`,
      `    api_key="${tok}",`,
      `    default_headers={"X-Facility-Id": "${activeFacilityId}", "X-Patient-Id": "${targetPatient}"},`,
      ")",
      'resp = client.chat.completions.create(',
      '    model="nextehr-clinician-copilot",',
      '    messages=[{"role": "user", "content": "Review renal labs and active medications"}],',
      ")",
      "# OpenAI-compatible ASR: POST /v1/audio/transcriptions (requires recording consent headers)",
      "# OpenAI Tool execution: POST /api/v1/agents/openai-tools/call",
    ].join("\n");
  }

  const activeAgentTokenPlaceholder =
    mcpToken ?? "<click-mint-and-copy-for-audience-bound-mcp-token>";

  const clinicianMcpConfigJson = clinicianJwt
    ? agentTab === "openai_responses"
      ? buildClinicianOpenAiResponsesJson(activeAgentTokenPlaceholder)
      : agentTab === "openai_sdk"
        ? buildClinicianOpenAiSdkSnippet(activeAgentTokenPlaceholder)
        : buildClinicianMcpConfigJson(activeAgentTokenPlaceholder)
    : "";

  async function handleCopyMcpConfig() {
    if (!clinicianJwt || !canMintClinicianMcp || mcpIssuing) return;
    setMcpIssuing(true);
    setMcpErr(null);
    setMcpCopied(false);
    try {
      const res = await api.issueClinicianMcpToken(clinicianJwt, activeFacilityId);
      const issued = res.access_token || res.mcp_token || "";
      if (!issued) {
        throw new Error("Server returned an empty MCP token.");
      }
      setMcpToken(issued);
      const configText =
        agentTab === "openai_responses"
          ? buildClinicianOpenAiResponsesJson(issued)
          : agentTab === "openai_sdk"
            ? buildClinicianOpenAiSdkSnippet(issued)
            : buildClinicianMcpConfigJson(issued);
      await navigator.clipboard.writeText(configText);
      setMcpCopied(true);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setMcpErr(err instanceof Error ? err.message : String(err));
      setMcpCopied(false);
    } finally {
      setMcpIssuing(false);
    }
  }

  function openDeveloperDrawer() {
    setMcpCopied(false);
    setMcpErr(null);
    setShowDevDrawer(true);
  }

  const facilitySelect = (
    <select
      className="input input-sm"
      aria-label="Active facility"
      value={activeFacilityId}
      onChange={(e) => handleFacilityChange(e.target.value)}
    >
      {permittedFacilities.map((fac) => (
        <option key={fac.facility_id} value={fac.facility_id}>
          {fac.name} ({fac.facility_id})
        </option>
      ))}
    </select>
  );

  const patientSelect =
    patients.length > 0 ? (
      <select
        className="input input-sm"
        aria-label="Active patient"
        value={patientId}
        onChange={(e) => {
          const nextPid = e.target.value;
          if (canViewClinicalChart) {
            handlePatientSelect(nextPid);
          } else {
            setPatientId(nextPid);
          }
        }}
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

  const assistantBody = !canViewClinicalChart ? (
    <div className="pane-empty">
      <span className="eyebrow">Assistant · RBAC gated</span>
      <h3 className="pane-empty-title">Clinical chart access required.</h3>
      <p>
        Signed in as <strong>{ROLE_LABELS[actorRole]}</strong>. Chart copilot queries and clinical
        drafts require <code>view_clinical_chart</code> permission.
      </p>
    </div>
  ) : (
    <>
      {thread.length > 0 && (
        <div className="ws-pane-tools">
          <button type="button" className="btn btn-ghost btn-sm" onClick={clearAssistantThread}>
            Clear
          </button>
        </div>
      )}
      {replayMode && (
        <div className="notice notice-watch">The assistant is disabled during historical replay.</div>
      )}
      {queryErr && <div className="notice notice-critical">{queryErr}</div>}
      {thread.length === 0 && !loading ? (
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
          {thread.map((turn, idx) => {
            const isLatest = idx === thread.length - 1;
            const turnCards = turn.workspace.cards;
            const followUps = isLatest ? deriveFollowUps(turn.workspace, chart, turn.query) : [];
            return (
              <div key={turn.id} className="pane-turn">
                <div className="pane-q">{turn.query}</div>
                <div className="pane-a">
                  <div className="pane-a-meta">
                    {turn.workspace.direct_answer.flagged_unverified_count === 0 ? (
                      <span className="status status-ok">Provenance verified</span>
                    ) : (
                      <span className="status status-watch">
                        {turn.workspace.direct_answer.flagged_unverified_count} unverified segment
                        {turn.workspace.direct_answer.flagged_unverified_count === 1 ? "" : "s"}
                      </span>
                    )}
                  </div>
                  <div className="pane-answer">
                    <CitedText
                      text={turn.workspace.direct_answer.narrative}
                      onCiteClick={inspectProvenance}
                      activeCiteRef={activeCiteRef}
                    />
                  </div>
                  {isLatest && turnCards.length > 0 && (
                    <button type="button" className="link" onClick={() => setView("assistant")}>
                      Open {turnCards.length} card{turnCards.length === 1 ? "" : "s"} in canvas →
                    </button>
                  )}
                  {isLatest && followUps.length > 0 && (
                    <div className="ws-followups" role="group" aria-label="Suggested follow-ups">
                      {followUps.map((chip) => (
                        <button
                          key={chip}
                          type="button"
                          className="ws-chip"
                          disabled={loading || replayMode}
                          onClick={() => runCommand(chip)}
                        >
                          {chip}
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            );
          })}
          {loading && (
            <div className="pane-turn">
              {pendingQuery && <div className="pane-q">{pendingQuery}</div>}
              <div className="pane-thinking">Reading the chart…</div>
            </div>
          )}
          <div ref={threadEndRef} />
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

  const displayedProposals = ordersFilter === "pending" ? pendingProposals : historyProposals;
  const ordersBody = !isShare ? (
    !canViewClinicalChart ? (
      <div className="pane-empty">
        <span className="eyebrow">Orders · RBAC gated</span>
        <p>
          Two-phase clinical order proposals require <code>view_clinical_chart</code> permission.
        </p>
      </div>
    ) : (
      <>
      <div className="seg seg-sm seg-fill ord-subtabs" role="tablist" aria-label="Order filter">
        <button
          type="button"
          role="tab"
          aria-selected={ordersFilter === "pending"}
          className={`seg-btn${ordersFilter === "pending" ? " is-active" : ""}`}
          onClick={() => setOrdersFilter("pending")}
        >
          Pending ({pendingCount})
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={ordersFilter === "history"}
          className={`seg-btn${ordersFilter === "history" ? " is-active" : ""}`}
          onClick={() => setOrdersFilter("history")}
        >
          History ({historyCount})
        </button>
      </div>
      {displayedProposals.length > 0 ? (
        <div className="ord-list">
          {displayedProposals.map((p) => (
            <ProposalSignCard
              key={p.proposal_id}
              proposal={p}
              clinicianJwt={clinicianJwt}
              replayMode={replayMode}
              remoteFhirConfigured={remoteStatus?.configured}
              remoteVendor={remoteStatus?.vendor}
              onSigned={(_proposalId, msg) => {
                showWriteBanner(msg);
                reloadChartAfterSign();
              }}
              onRejected={!isShare && !replayMode ? applyRejectResponse : undefined}
              stale={
                p.status === "pending_review" &&
                Boolean(chart) &&
                p.base_safety_readset_sha256 !== chart?.safety_readset_sha256
              }
              compact
              onCiteClick={inspectProvenance}
            />
          ))}
        </div>
      ) : ordersFilter === "pending" ? (
        <div className="pane-empty">
          <span className="eyebrow">Orders</span>
          <p>
            No pending drafts. Draft from the Assistant, stage a visit note, or simulate an order.
          </p>
        </div>
      ) : (
        <div className="pane-empty">
          <span className="eyebrow">Order history</span>
          <p>No signed, rejected, or expired drafts for this patient yet.</p>
        </div>
      )}
      </>
    )
  ) : (
    <div className="pane-empty">
      <span className="eyebrow">Orders</span>
      <p>Orders are unavailable in read-only share sessions.</p>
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
          onAddAllergy={!isShare && !replayMode ? () => setQuickRecord("allergy") : undefined}
          onCiteClick={inspectProvenance}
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
              {canViewClinicalChart && (
                <div className="ws-rail-section ws-rail-time">
                  <span className="eyebrow">Time</span>
                  {timeControls}
                </div>
              )}
            </>
          )}

          {clinicViewIds.length > 0 && (
            <div className="ws-rail-nav-group">
              <span className="eyebrow">Clinic</span>
              <nav className="ws-nav" aria-label="Clinic views">
                {clinicViewIds.map((id) => {
                  const meta = VIEW_META[id];
                  const Icon = meta.Icon;
                  const isActive = activeView === id;
                  const showBadge = id === "inbasket" && inBasketUnreadCount > 0;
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
                      {showBadge && (
                        <span
                          className={`ws-nav-count is-badge${inBasketStatUnread ? " is-critical" : ""}`}
                          title={
                            inBasketStatUnread
                              ? `${inBasketUnreadCount} unread (stat attention)`
                              : `${inBasketUnreadCount} unread`
                          }
                        >
                          {inBasketUnreadCount}
                        </span>
                      )}
                    </button>
                  );
                })}
              </nav>
            </div>
          )}

          <div className="ws-rail-nav-group">
            <span className="eyebrow">Chart</span>
            <nav className="ws-nav" aria-label="Chart views">
              {chartViewIds.map((id) => {
                const meta = VIEW_META[id];
                const Icon = meta.Icon;
                const isActive =
                  activeView === id || (id === "orders_cpoe" && activeView === "simulator");
                let count: number | undefined;
                let isCritCount = false;
                if (id === "assistant") {
                  count = visibleCards.length;
                } else if (id === "care_gaps" && attentionGapCount > 0) {
                  count = attentionGapCount;
                  isCritCount = criticalGapCount > 0;
                } else if (id === "notes" && documentCount > 0) {
                  count = documentCount;
                } else if (id === "orders_cpoe" && activeOrdersCount > 0) {
                  count = activeOrdersCount;
                }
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
                    {count != null && (
                      <span className={`ws-nav-count${isCritCount ? " is-critical" : ""}`}>
                        {count}
                      </span>
                    )}
                  </button>
                );
              })}
            </nav>
          </div>

          {!isShare && (
            <div className="ws-rail-section ws-rail-actions">
              <span className="eyebrow">Actions</span>
              <button
                type="button"
                className="ws-action"
                disabled={replayMode || !hasPerm("edit_demographics")}
                title={
                  hasPerm("edit_demographics")
                    ? "Register new patient (+ New patient)"
                    : "Requires edit_demographics permission"
                }
                aria-label="New patient"
                onClick={() => setShowRegistrationModal(true)}
              >
                <UserPlus size={15} aria-hidden="true" />
                <span className="ws-nav-label">+ New patient</span>
              </button>
              <button
                type="button"
                className="ws-action"
                disabled={replayMode || !canViewClinicalChart || !hasPerm("place_orders")}
                title="Record vitals, allergy, or problem"
                aria-label="Record vitals"
                onClick={() => setQuickRecord("vitals")}
              >
                <Plus size={15} aria-hidden="true" />
                <span className="ws-nav-label">Record vitals</span>
              </button>
              <button
                type="button"
                className="ws-action"
                disabled={replayMode || !canViewClinicalChart}
                title="Ambient note & read-back (Conversation Studio)"
                aria-label="Ambient note & read-back"
                onClick={() => setView("conversation")}
              >
                <AudioLines size={15} aria-hidden="true" />
                <span className="ws-nav-label">Ambient note &amp; read-back</span>
              </button>
              <button
                type="button"
                className="ws-action"
                disabled={!canViewClinicalChart}
                title="Patient AVS & I-PASS clinician handoff"
                aria-label="AVS & I-PASS handoff"
                onClick={() => setShowHandoffDrawer(true)}
              >
                <ClipboardCheck size={15} aria-hidden="true" />
                <span className="ws-nav-label">AVS &amp; I-PASS handoff</span>
              </button>
            </div>
          )}

          <div className="ws-rail-footer">
            <button
              type="button"
              className="ws-kbd-hint"
              title="Search commands (⌘K)"
              aria-label="Search commands"
              onClick={() => setPaletteOpen(true)}
            >
              <span>
                <span className="kbd">⌘</span>
                <span className="kbd">K</span>
              </span>
              <span className="ws-nav-label">Search</span>
            </button>
            {isShare ? (
              <>
                <span className="status status-info ws-share-label">Read-only share session</span>
                <span className="ws-user">{clinicianName}</span>
                <div className="ws-rail-footer-links">
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    title="Patient AVS & I-PASS handoff"
                    aria-label="AVS & I-PASS handoff"
                    onClick={() => setShowHandoffDrawer(true)}
                  >
                    <ClipboardCheck size={14} aria-hidden="true" />
                    <span className="ws-nav-label">AVS &amp; I-PASS handoff</span>
                  </button>
                </div>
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
                <div className="ws-actor-meta">
                  <div className="ws-actor-badges">
                    <span className="tag">{ROLE_LABELS[actorRole]}</span>
                    <span className="tag tag-mono">{activeFacilityId}</span>
                  </div>
                  <label className="ws-facility-field">
                    <span className="ws-facility-label">Facility (X-Facility-Id)</span>
                    {facilitySelect}
                  </label>
                </div>
                <div className="ws-rail-footer-links">
                  {actorRole === "admin" && (
                    <Link
                      to="/pilot"
                      className="btn btn-ghost btn-sm"
                      title="Pilot, DB Engine & RBAC Admin Console"
                      aria-label="Pilot & DB Admin"
                    >
                      <Database size={14} aria-hidden="true" />
                      <span className="ws-nav-label">Pilot &amp; DB Admin</span>
                    </Link>
                  )}
                  {(hasPerm("manage_admin") || hasPerm("view_clinical_chart")) && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      title="ONC HTI-1 §170.315(b)(11) DSI Source Attributes"
                      aria-label="HTI-1 Transparency"
                      onClick={() => setShowDsiDrawer(true)}
                    >
                      <ShieldCheck size={14} aria-hidden="true" />
                      <span className="ws-nav-label">HTI-1 Transparency</span>
                    </button>
                  )}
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
                </div>
                <div className="ws-rail-footer-actions">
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
          <div
            className={`ws-canvas-inner${
              activeView === "schedule" ||
              activeView === "worklist" ||
              activeView === "inbasket" ||
              activeView === "cohort" ||
              activeView === "conversation" ||
              activeView === "billing" ||
              activeView === "notes" ||
              activeView === "orders_cpoe" ||
              activeView === "care_gaps" ||
              activeView === "medications"
                ? " is-wide"
                : ""
            }`}
          >
            {writeBanner && (
              <div className="notice notice-ok ws-write-banner" role="status">
                <span>{writeBanner}</span>
                <button
                  type="button"
                  className="btn btn-ghost btn-sm btn-icon"
                  aria-label="Dismiss notification"
                  onClick={() => {
                    clearWriteBannerTimer();
                    setWriteBanner(null);
                  }}
                >
                  <X size={14} />
                </button>
              </div>
            )}
            {chart &&
              chart.notices.length > 0 &&
              activeView !== "schedule" &&
              activeView !== "worklist" &&
              activeView !== "inbasket" &&
              activeView !== "cohort" && (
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
              <div className="ws-view-head-row">
                <div>
                  <span className="eyebrow">{viewMeta.eyebrow}</span>
                  <h2 className="ws-view-title">
                    {activeView === "assistant" && lastQuery ? lastQuery : viewMeta.title}
                  </h2>
                </div>
                <div className="ws-view-actions">
                  {!isShare && !replayMode && hasPerm("edit_demographics") && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setShowRegistrationModal(true)}
                    >
                      <UserPlus size={14} aria-hidden="true" /> + New patient
                    </button>
                  )}
                  {!isShare && actorRole === "admin" && (
                    <Link to="/pilot" className="btn btn-sm">
                      <Database size={14} aria-hidden="true" /> Pilot &amp; DB Admin
                    </Link>
                  )}
                  {canViewClinicalChart &&
                    activeView !== "schedule" &&
                    activeView !== "worklist" &&
                    activeView !== "inbasket" &&
                    activeView !== "cohort" && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setShowHandoffDrawer(true)}
                      >
                        <ClipboardCheck size={14} aria-hidden="true" /> Handoff / AVS
                      </button>
                    )}
                  {!isShare && (hasPerm("manage_admin") || hasPerm("view_clinical_chart")) && (
                    <button
                      type="button"
                      className="btn btn-ghost btn-sm"
                      onClick={() => setShowDsiDrawer(true)}
                    >
                      <ShieldCheck size={14} aria-hidden="true" /> HTI-1 DSI
                    </button>
                  )}
                </div>
              </div>
            </header>

            {!isShare &&
            requiredPermissionForView(activeView) !== null &&
            !hasPerm(requiredPermissionForView(activeView)!) ? (
              <section className="card" role="status">
                <header className="card-header">
                  <div>
                    <span className="eyebrow">4×14 RBAC access boundary</span>
                    <h3 className="section-title">
                      {viewMeta.label} requires{" "}
                      <code>{requiredPermissionForView(activeView)}</code>
                    </h3>
                  </div>
                  <span className="tag">{ROLE_LABELS[actorRole]}</span>
                </header>
                <p className="muted" style={{ marginTop: 0 }}>
                  Signed in as <strong>{clinicianName}</strong> (
                  <span className="mono">{loginId}</span>) at facility{" "}
                  <span className="mono">{activeFacilityId}</span>. NextEHR enforces
                  deny-by-default role permissions across all clinical, population cohort, and
                  billing routes so unauthorized chart reads are never issued.
                </p>
                <div className="ws-view-actions" style={{ marginTop: 12 }}>
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => setView("schedule")}
                  >
                    <Calendar size={14} /> Open Clinic Schedule
                  </button>
                  {hasPerm("edit_demographics") && !replayMode && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => setShowRegistrationModal(true)}
                    >
                      <UserPlus size={14} /> + New patient
                    </button>
                  )}
                  {actorRole === "admin" && (
                    <Link to="/pilot" className="btn btn-sm">
                      <Database size={14} /> Open Pilot, DB Engine &amp; RBAC Console
                    </Link>
                  )}
                </div>
              </section>
            ) : activeView === "schedule" && !isShare && actor ? (
              <ClinicScheduleView
                actor={actor}
                facilities={permittedFacilities}
                patients={patients}
                selectedPatientId={patientId}
                onSelectPatient={(pid) => {
                  if (canViewClinicalChart) {
                    handlePatientSelect(pid, { initialView: "overview" });
                  } else {
                    setPatientId(pid);
                  }
                }}
                onVisitStarted={(startedPid, encounterId, updatedChart) => {
                  if (startedPid === patientId) {
                    setChart(updatedChart);
                    if (clinicianJwt && canViewClinicalChart) {
                      loadChart(
                        startedPid,
                        undefined,
                        activeAsOf,
                        clinicianJwt,
                        undefined,
                        activeFacilityId
                      ).catch(() => null);
                    }
                  }
                  handlePatientSelect(startedPid, {
                    initialView: "overview",
                    banner: `Visit started · Encounter ${encounterId} linked`,
                  });
                  if (clinicianJwt) {
                    api
                      .listPatients(clinicianJwt, activeFacilityId)
                      .then(setPatients)
                      .catch(() => null);
                  }
                }}
              />
            ) : activeView === "cohort" && !isShare && actor ? (
              <CohortRegistryView
                actor={actor}
                onOpenPatientChart={(pid) => {
                  handlePatientSelect(pid, { initialView: "overview" });
                }}
              />
            ) : activeView === "worklist" && !isShare ? (
              <WorklistView
                rows={worklist?.rows ?? []}
                loading={worklistLoading && !worklist}
                error={worklistErr}
                generatedAt={worklist?.generated_at ?? null}
                activePatientId={patientId}
                onOpenPatient={(pid) => {
                  handlePatientSelect(pid);
                  setView("overview");
                }}
                onRefresh={() => refreshWorklist()}
              />
            ) : activeView === "inbasket" && !isShare ? (
              <InBasketView
                data={inBasket}
                loading={inBasketLoading && !inBasket}
                error={inBasketErr}
                activePatientId={patientId}
                onRefresh={() => refreshInBasket()}
                onOpenPatient={(pid: string) => {
                  handlePatientSelect(pid);
                  setView("overview");
                }}
                onAction={handleInBasketAction}
                onCiteClick={(ref: string) => {
                  void inspectProvenance(ref);
                }}
              />
            ) : !chart ? (
              !chartErr && <div className="ws-loading">Loading compiled chart…</div>
            ) : (
              <>
                {activeView === "billing" && !isShare && actor && (
                  <SuperbillAndX12View actor={actor} patientId={patientId} chart={chart} />
                )}

                {activeView === "conversation" && (
                  <ClinicianConversationStudio
                    patientId={patientId}
                    patientName={
                      chart.safety_banner.patient_name ||
                      patients.find((p) => p.patient_id === patientId)?.display_name ||
                      patientId
                    }
                    facilityId={activeFacilityId}
                    clinicianJwt={isShare ? undefined : clinicianJwt}
                    clinicianId={
                      loginId || demoInfo?.clinicians[0]?.clinician_id || "clinician-demo-1"
                    }
                    readOnly={isShare}
                    replayMode={replayMode}
                    canSignNote={hasPerm("sign_encounter_note")}
                    canPrescribe={hasPerm("prescribe_meds") || hasPerm("place_orders")}
                    onCiteSelect={(ref) => {
                      void inspectProvenance(ref);
                      setPaneTab("evidence");
                    }}
                    onStageOrder={handleStageConversationOrder}
                    onStageNote={handleStageConversationNote}
                  />
                )}

                {activeView === "overview" && (
                  <>
                    <div className="ws-subtab-bar">
                      <div
                        className="seg seg-sm"
                        role="tablist"
                        aria-label="Overview and USCDI demographics"
                      >
                        <button
                          type="button"
                          role="tab"
                          aria-selected={overviewSubTab === "clinical"}
                          className={`seg-btn${overviewSubTab === "clinical" ? " is-active" : ""}`}
                          onClick={() => setOverviewSubTab("clinical")}
                        >
                          Clinical overview
                        </button>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={overviewSubTab === "demographics"}
                          className={`seg-btn${overviewSubTab === "demographics" ? " is-active" : ""}`}
                          onClick={() => setOverviewSubTab("demographics")}
                        >
                          Demographics &amp; coverage
                        </button>
                      </div>
                    </div>
                    {overviewSubTab === "demographics" ? (
                      <DemographicsAndCoveragePanel
                        actor={isShare ? undefined : actor}
                        patientId={patientId}
                        chart={chart}
                        readOnly={readOnlyMode || (!isShare && !hasPerm("edit_demographics"))}
                        onChartUpdated={(updatedChart) => {
                          if (updatedChart) {
                            setChart(updatedChart);
                          }
                          if (!isShare && clinicianJwt && canViewClinicalChart) {
                            loadChart(
                              patientId,
                              activeShareSession,
                              activeAsOf,
                              clinicianJwt,
                              undefined,
                              activeFacilityId
                            ).catch(() => null);
                            api
                              .listPatients(clinicianJwt, activeFacilityId)
                              .then(setPatients)
                              .catch(() => null);
                          }
                        }}
                        onCiteClick={inspectProvenance}
                      />
                    ) : (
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
                        <CareGapsPanel
                          compact
                          gaps={careGaps ?? []}
                          loading={careGapsLoading && careGaps === null}
                          error={careGapsErr}
                          readOnly={readOnlyMode}
                          onAction={readOnlyMode ? undefined : handleCareGapAction}
                          onViewAll={() => {
                            setCareGapsSubTab("gaps");
                            setView("care_gaps");
                          }}
                          onCiteClick={inspectProvenance}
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
                  </>
                )}

                {activeView === "trends" && (
                  <>
                    <div className="ws-view-toolbar">
                      <div className="seg seg-sm" role="group" aria-label="Trends display">
                        <button
                          type="button"
                          className={`seg-btn${effectiveTrendsMode === "charts" ? " is-active" : ""}`}
                          aria-pressed={effectiveTrendsMode === "charts"}
                          onClick={() => setTrendsMode("charts")}
                        >
                          Charts
                        </button>
                        <button
                          type="button"
                          className={`seg-btn${effectiveTrendsMode === "flowsheet" ? " is-active" : ""}`}
                          aria-pressed={effectiveTrendsMode === "flowsheet"}
                          onClick={() => setTrendsMode("flowsheet")}
                        >
                          Flowsheet
                        </button>
                        {!readOnlyMode && hasPerm("enter_external_results") && (
                          <button
                            type="button"
                            className={`seg-btn${effectiveTrendsMode === "external_result" ? " is-active" : ""}`}
                            aria-pressed={effectiveTrendsMode === "external_result"}
                            onClick={() => setTrendsMode("external_result")}
                          >
                            Enter external result
                          </button>
                        )}
                      </div>
                      {!readOnlyMode && hasPerm("place_orders") && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setQuickRecord("vitals")}
                        >
                          <Plus size={14} /> Record vitals
                        </button>
                      )}
                    </div>
                    {effectiveTrendsMode === "external_result" && !isShare && actor ? (
                      <ExternalResultsEntryPanel
                        actor={actor}
                        patientId={patientId}
                        onResultRecorded={(updatedChart) => {
                          setChart(updatedChart);
                          showWriteBanner(
                            "External diagnostic result recorded & UCUM-normalized into vault"
                          );
                          if (clinicianJwt && canViewClinicalChart) {
                            loadChart(
                              patientId,
                              activeShareSession,
                              activeAsOf,
                              clinicianJwt,
                              undefined,
                              activeFacilityId
                            ).catch(() => null);
                            refreshInBasket(clinicianJwt, activeFacilityId);
                            if (worklist !== null) {
                              refreshWorklist(clinicianJwt, activeFacilityId);
                            }
                            api
                              .listPatients(clinicianJwt, activeFacilityId)
                              .then(setPatients)
                              .catch(() => null);
                          }
                        }}
                      />
                    ) : effectiveTrendsMode === "charts" ? (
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
                    ) : (
                      <ClinicalFlowsheet
                        chart={chart}
                        lens={organLens}
                        onLensChange={setOrganLens}
                        onCiteClick={inspectProvenance}
                        activeCiteRef={activeCiteRef}
                      />
                    )}
                  </>
                )}

                {activeView === "notes" && (
                  <>
                    <div className="ws-subtab-bar">
                      <div
                        className="seg seg-sm"
                        role="tablist"
                        aria-label="Notes, history and coding views"
                      >
                        <button
                          type="button"
                          role="tab"
                          aria-selected={effectiveNotesSubTab === "visits"}
                          className={`seg-btn${effectiveNotesSubTab === "visits" ? " is-active" : ""}`}
                          onClick={() => setNotesSubTab("visits")}
                        >
                          Visits &amp; SOAP
                        </button>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={effectiveNotesSubTab === "history"}
                          className={`seg-btn${effectiveNotesSubTab === "history" ? " is-active" : ""}`}
                          onClick={() => setNotesSubTab("history")}
                        >
                          History &amp; amendments
                        </button>
                        {!isShare && (
                          <button
                            type="button"
                            role="tab"
                            aria-selected={effectiveNotesSubTab === "coding"}
                            className={`seg-btn${effectiveNotesSubTab === "coding" ? " is-active" : ""}`}
                            onClick={() => setNotesSubTab("coding")}
                          >
                            E/M MDM &amp; Prior Auth
                          </button>
                        )}
                      </div>
                    </div>
                    {effectiveNotesSubTab === "visits" ? (
                      <EncountersNotesPanel
                        key={patientId}
                        chart={chart}
                        patientId={patientId}
                        clinicianJwt={isShare ? undefined : clinicianJwt}
                        readOnly={readOnlyMode || (!isShare && !hasPerm("sign_encounter_note"))}
                        onCiteClick={inspectProvenance}
                        activeCiteRef={activeCiteRef}
                        onStaged={(p) => {
                          setProposals((prev) => mergeProposals([p], prev));
                          setPaneTab("orders");
                          setOrdersFilter("pending");
                          refreshCareGapsQuietly(patientId);
                          if (worklist !== null || view === "worklist") {
                            refreshWorklist();
                          }
                        }}
                        onUnauthorized={handleLogout}
                      />
                    ) : effectiveNotesSubTab === "history" ? (
                      <ChartHistoryAndAmendmentsPanel
                        actor={isShare ? undefined : actor}
                        shareSession={activeShareSession}
                        patientId={patientId}
                        chart={chart}
                        readOnly={readOnlyMode || (!isShare && !hasPerm("amend_chart"))}
                      />
                    ) : hasPerm("manage_billing") || hasPerm("sign_encounter_note") ? (
                      <CodingAndPriorAuthPanel
                        preview={codingPreview}
                        loading={codingLoading && !codingPreview}
                        error={codingErr}
                        onCiteClick={inspectProvenance}
                      />
                    ) : (
                      <section className="card">
                        <span className="eyebrow">RBAC restricted</span>
                        <p className="muted" style={{ marginBottom: 0 }}>
                          E/M MDM coding and Prior Authorization readiness require{" "}
                          <code>manage_billing</code> or <code>sign_encounter_note</code>{" "}
                          (Physician role).
                        </p>
                      </section>
                    )}
                  </>
                )}

                {(activeView === "orders_cpoe" || activeView === "simulator") && (
                  <>
                    {!isShare && (
                      <div className="ws-subtab-bar">
                        <div className="seg seg-sm" role="tablist" aria-label="Orders and SmartSets views">
                          <button
                            type="button"
                            role="tab"
                            aria-selected={effectiveOrdersSubTab === "smartsets"}
                            className={`seg-btn${effectiveOrdersSubTab === "smartsets" ? " is-active" : ""}`}
                            onClick={() => {
                              setOrdersSubTab("smartsets");
                              setView("orders_cpoe");
                            }}
                          >
                            SmartSets &amp; CPOE
                          </button>
                          <button
                            type="button"
                            role="tab"
                            aria-selected={effectiveOrdersSubTab === "simulator"}
                            className={`seg-btn${effectiveOrdersSubTab === "simulator" ? " is-active" : ""}`}
                            onClick={() => {
                              setOrdersSubTab("simulator");
                              setView("orders_cpoe");
                            }}
                          >
                            Safety simulator
                          </button>
                        </div>
                      </div>
                    )}
                    {effectiveOrdersSubTab === "smartsets" ? (
                      <OrderSetsAndOrdersView
                        chart={chart}
                        orderSets={isShare ? [] : orderSets}
                        loadingSets={!isShare && orderSetsLoading && orderSets.length === 0}
                        readOnly={readOnlyMode}
                        onSubmitServiceRequests={handleSubmitServiceRequests}
                        onStageMedicationCandidate={handleStageSmartSetMed}
                        onSimulateMedicationCandidate={!isShare ? handleSimulateSmartSetMed : undefined}
                        onCiteClick={inspectProvenance}
                      />
                    ) : (
                      !isShare &&
                      clinicianJwt && (
                        <SafetySimulator
                          key={patientId}
                          patientId={patientId}
                          clinicianJwt={clinicianJwt}
                          disabled={replayMode}
                          disabledReason="Historical replay is read-only — return to Live to simulate."
                          onStageProposal={stageSimulatedOrder}
                          onCiteClick={inspectProvenance}
                          onUnauthorized={handleLogout}
                          onOpenOrders={() => {
                            setPaneTab("orders");
                            setOrdersFilter("pending");
                          }}
                        />
                      )
                    )}
                  </>
                )}

                {activeView === "care_gaps" && (
                  <>
                    <div className="ws-subtab-bar">
                      <div className="seg seg-sm" role="tablist" aria-label="Care gaps and calculators">
                        <button
                          type="button"
                          role="tab"
                          aria-selected={careGapsSubTab === "gaps"}
                          className={`seg-btn${careGapsSubTab === "gaps" ? " is-active" : ""}`}
                          onClick={() => setCareGapsSubTab("gaps")}
                        >
                          Care gaps
                        </button>
                        <button
                          type="button"
                          role="tab"
                          aria-selected={careGapsSubTab === "scores"}
                          className={`seg-btn${careGapsSubTab === "scores" ? " is-active" : ""}`}
                          onClick={() => setCareGapsSubTab("scores")}
                        >
                          Calculators &amp; vaccines
                        </button>
                      </div>
                    </div>
                    {careGapsSubTab === "gaps" ? (
                      <CareGapsPanel
                        gaps={careGaps ?? []}
                        loading={careGapsLoading && careGaps === null}
                        error={careGapsErr}
                        readOnly={readOnlyMode}
                        onAction={readOnlyMode ? undefined : handleCareGapAction}
                        onCiteClick={inspectProvenance}
                      />
                    ) : (
                      <ClinicalScoresAndImmunizationsPanel
                        chart={chart}
                        scores={clinicalScores}
                        loadingScores={scoresLoading && !clinicalScores}
                        scoresError={scoresErr}
                        readOnly={readOnlyMode}
                        onRecordImmunization={handleRecordImmunization}
                        onOpenDsiInfo={!isShare ? () => setShowDsiDrawer(true) : undefined}
                        onCiteClick={inspectProvenance}
                      />
                    )}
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
                      readOnly={readOnlyMode}
                      onRequestMedicationLifecycle={
                        !readOnlyMode
                          ? (medResourceId, medicationName, action) => {
                              setMedLifecycleTarget({ medResourceId, medicationName, action });
                              window.requestAnimationFrame(() =>
                                document
                                  .getElementById("cockpit-med-reconcile")
                                  ?.scrollIntoView({ behavior: "smooth", block: "start" })
                              );
                            }
                          : undefined
                      }
                    />
                    <div id="cockpit-med-reconcile">
                      <MedicationReconciliationPanel
                        chart={chart}
                        readOnly={readOnlyMode}
                        initialTarget={medLifecycleTarget}
                        onClearInitialTarget={() => setMedLifecycleTarget(null)}
                        onUpdateStatus={handleUpdateMedicationStatus}
                        onStageResumeProposal={
                          !readOnlyMode ? handleStageResumeMedication : undefined
                        }
                        onCiteClick={inspectProvenance}
                      />
                    </div>
                    <ProblemSummaryCard
                      chart={chart}
                      onCiteClick={inspectProvenance}
                      onAddCondition={
                        !readOnlyMode ? () => setQuickRecord("condition") : undefined
                      }
                    />
                  </>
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
                          readOnly={readOnlyMode}
                          onUpdateMedStatus={
                            !readOnlyMode ? handleUpdateMedicationStatus : undefined
                          }
                        />
                      );
                    }
                    if (card.card_type === "problem_summary_card") {
                      return (
                        <ProblemSummaryCard
                          key={idx}
                          chart={chart}
                          onCiteClick={inspectProvenance}
                          onAddCondition={
                            !readOnlyMode ? () => setQuickRecord("condition") : undefined
                          }
                        />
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
                disabled={replayMode || !canViewClinicalChart}
                placeholder={
                  !canViewClinicalChart
                    ? "Clinical chart permission required…"
                    : replayMode
                      ? "Return to Live to ask or draft…"
                      : "Ask the chart or draft an order…"
                }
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
                  disabled={replayMode || !canViewClinicalChart}
                >
                  <Mic size={15} />
                </button>
                <button
                  type="submit"
                  className="btn btn-primary btn-sm btn-icon"
                  aria-label="Send"
                  title="Send"
                  disabled={loading || replayMode || !canViewClinicalChart || !query.trim()}
                >
                  <ArrowUp size={15} />
                </button>
              </div>
            </form>
          )}
        </aside>
      </div>

      {!isShare && !replayMode && actor && hasPerm("edit_demographics") && (
        <PatientRegistrationModal
          open={showRegistrationModal}
          actor={actor}
          onClose={() => setShowRegistrationModal(false)}
          onRegistered={handlePatientRegistered}
        />
      )}

      {!isShare && !replayMode && clinicianJwt && canViewClinicalChart && hasPerm("place_orders") && (
        <QuickRecordModal
          open={quickRecord !== null && !paletteOpen}
          mode={quickRecord ?? "vitals"}
          patientId={patientId}
          patientName={
            chart?.safety_banner.patient_name ??
            patients.find((p) => p.patient_id === patientId)?.display_name ??
            patientId
          }
          clinicianJwt={clinicianJwt}
          allergyStatus={chart?.safety_banner.allergy_status}
          onModeChange={(m) => setQuickRecord(m)}
          onClose={() => setQuickRecord(null)}
          onRecorded={applyWriteResponse}
          onUnauthorized={handleLogout}
        />
      )}

      <CommandPalette
        open={paletteOpen}
        items={commandItems}
        onClose={() => setPaletteOpen(false)}
      />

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
                    setQuickRecord("vitals");
                  }}
                >
                  <Plus size={14} /> Record vitals
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={replayMode || !canViewClinicalChart}
                  onClick={() => {
                    setShowDevDrawer(false);
                    setView("conversation");
                  }}
                >
                  <AudioLines size={14} /> Ambient note &amp; read-back
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setShowDevDrawer(false);
                    setShowHandoffDrawer(true);
                  }}
                >
                  <ClipboardCheck size={14} /> AVS &amp; I-PASS handoff
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    setShowDevDrawer(false);
                    setShowDsiDrawer(true);
                  }}
                >
                  <ShieldCheck size={14} /> HTI-1 Transparency
                </button>
              </div>
            </section>

            <section className="ws-dev-section">
              <span className="eyebrow">Session &amp; multi-facility ABAC</span>
              <div className="ws-dev-row">
                <span className="status status-ok">Staff JWT active</span>
                <span className="tag">{ROLE_LABELS[actorRole]}</span>
                <span className="mono muted">{loginId}</span>
              </div>
              <label className="ws-dev-field">
                Active facility (X-Facility-Id)
                {facilitySelect}
              </label>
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
                <span>
                  Audience-bound token (<code>/mcp/clinician</code>) · Read-only + deterministic
                  safety check — no autonomous prescribing.
                </span>
              </div>
              <p className="muted">
                Connect Claude Desktop, Cursor, or an internal clinical copilot over Streamable HTTP
                using a short-lived, audience-bound MCP JWT minted via{" "}
                <code>POST /api/v1/auth/clinician/mcp-token</code>. Raw web session tokens and
                patient tokens are rejected (<code>401</code>), and exposed tools are filtered by
                your staff role.
              </p>
              {!canMintClinicianMcp && (
                <div className="notice notice-watch">
                  <ShieldAlert size={15} />
                  <span>
                    Clinician MCP tokens require <code>view_clinical_chart</code> or{" "}
                    <code>manage_admin</code> permission (unavailable for{" "}
                    {ROLE_LABELS[actorRole]}).
                  </span>
                </div>
              )}
              {mcpErr && <div className="notice notice-critical">{mcpErr}</div>}
              <div className="pill-row" role="tablist" aria-label="Agent protocol format">
                <button
                  type="button"
                  role="tab"
                  aria-selected={agentTab === "mcp"}
                  className={`pill${agentTab === "mcp" ? " active" : ""}`}
                  onClick={() => setAgentTab("mcp")}
                >
                  MCP (Claude / Cursor)
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={agentTab === "openai_responses"}
                  className={`pill${agentTab === "openai_responses" ? " active" : ""}`}
                  onClick={() => setAgentTab("openai_responses")}
                >
                  OpenAI Responses / Agents SDK
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={agentTab === "openai_sdk"}
                  className={`pill${agentTab === "openai_sdk" ? " active" : ""}`}
                  onClick={() => setAgentTab("openai_sdk")}
                >
                  OpenAI SDK (/v1)
                </button>
              </div>
              <div className="ws-dev-row">
                <span className="ws-dev-label">
                  {agentTab === "mcp" ? (
                    <>
                      Streamable HTTP config · <code>/mcp/clinician</code>
                    </>
                  ) : agentTab === "openai_responses" ? (
                    <>
                      OpenAI Responses API / Agents SDK MCP tool · <code>/mcp/clinician</code>
                    </>
                  ) : (
                    <>
                      OpenAI Chat Completions &amp; ASR · <code>/v1</code>
                    </>
                  )}
                </span>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!canMintClinicianMcp || mcpIssuing}
                  onClick={handleCopyMcpConfig}
                >
                  {mcpCopied ? <Check size={14} /> : <Copy size={14} />}
                  {mcpIssuing
                    ? "Minting…"
                    : mcpCopied
                      ? "Minted & Copied"
                      : mcpToken
                        ? "Re-mint & Copy JSON"
                        : "Mint & Copy JSON"}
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

      <HandoffAndAvsDrawer
        open={showHandoffDrawer}
        summary={handoffSummary}
        loading={handoffLoading && !handoffSummary}
        error={handoffErr}
        onClose={() => setShowHandoffDrawer(false)}
        onCiteClick={(ref: string) => {
          setShowHandoffDrawer(false);
          void inspectProvenance(ref);
        }}
      />

      {!isShare && (
        <Hti1DsiDrawer
          open={showDsiDrawer}
          attributes={dsiAttributes}
          loading={dsiLoading && !dsiAttributes}
          error={dsiErr}
          onClose={() => setShowDsiDrawer(false)}
        />
      )}
    </div>
  );
}
