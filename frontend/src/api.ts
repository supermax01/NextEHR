import {
  AdminShredRequest,
  AdminShredResponse,
  AmbientExtraction,
  AmendmentRequestRecord,
  AnalyzeConversationRequest,
  AppointmentListQuery,
  AppointmentRecord,
  AppointmentStatus,
  AuditEventRecord,
  AuditHeadAnchor,
  CareGapsResponse,
  ChartAmendmentRecord,
  ClinicalProposal,
  ClinicalScoresResponse,
  ClinicalWriteResponse,
  ClinicianLoginResponse,
  ClinicianMcpTokenResponse,
  CodingPreviewResponse,
  CohortQueryRequest,
  CohortQueryResponse,
  CommitOutcome,
  CompiledChart,
  ConsentGrant,
  ConversationAnalysisResult,
  ConversationContextResponse,
  ConversationTranscribeResponse,
  CoverageRecord,
  CreateAmendmentRequest,
  CreateAppointmentRequest,
  CreateCoverageRequest,
  CreateFacilityRequest,
  CreateFamilyHistoryRequest,
  CreateServiceRequestsRequest,
  CreateSuperbillRequest,
  DbStatusResponse,
  DemoAccountsInfo,
  DemographicsPatchRequest,
  DemographicsPatchResponse,
  ExternalResultRequest,
  ExternalResultResponse,
  FacilityRecord,
  FamilyHistoryWriteResponse,
  HandoffSummaryResponse,
  HealthResponse,
  Hti1DsiAttributesResponse,
  InBasketActionRequest,
  InBasketActionResponse,
  InBasketCategory,
  InBasketItem,
  InBasketListResponse,
  InBasketPriority,
  InBasketStatus,
  MedicationStatusWriteResponse,
  OrderSetDefinition,
  PatientAppointmentRequest,
  PatientAmendmentRequest,
  PatientHistoryResponse,
  PatientListEntry,
  PatientMessagesResponse,
  PatientRegistrationRequest,
  PatientRegistrationResponse,
  PatientVisitAgendaResponse,
  PatientVisitAgendaUpdateRequest,
  PatientVisitSummariesResponse,
  PilotDashboardSummary,
  PilotRotateKekRequest,
  PilotRotateKekResponse,
  ProposalKind,
  PublishPvsRequest,
  PublishPvsResponse,
  RbacMatrixResponse,
  RecordAllergyRequest,
  RecordConditionRequest,
  RecordImmunizationRequest,
  RecordVitalsRequest,
  RejectProposalResponse,
  RemoteFhirStatus,
  ResultSeverity,
  ReviewAmendmentRequestInput,
  SafetyReport,
  SafetySimulationRequest,
  SafetySimulationResponse,
  SaveConversationRequest,
  SaveConversationResponse,
  SecurityPosture,
  SendPatientMessageRequest,
  SendPatientMessageResponse,
  StartVisitResponse,
  StepUpChallengeRequest,
  StepUpChallengeResponse,
  StepUpVerifyResponse,
  SuperbillRecord,
  UpdateAppointmentStatusRequest,
  UpdateMedicationStatusRequest,
  ValidationResult,
  VerifiedOAuthClient,
  WorklistResponse,
  WorkspaceResponse,
  X12PreviewResponse,
} from "./types";

export class ApiError extends Error {
  public readonly code?: string;
  public readonly parsedBody?: unknown;

  constructor(
    public readonly status: number,
    message: string,
    parsedBody?: unknown
  ) {
    super(message);
    this.name = "ApiError";
    this.parsedBody = parsedBody;
    if (
      parsedBody &&
      typeof parsedBody === "object" &&
      "error" in parsedBody &&
      typeof (parsedBody as { error?: unknown }).error === "string"
    ) {
      this.code = (parsedBody as { error: string }).error;
    }
  }
}

function buildApiError(status: number, text: string): ApiError {
  let parsed: unknown = undefined;
  const trimmed = text.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      parsed = undefined;
    }
  }
  return new ApiError(status, text || `HTTP ${status}`, parsed);
}

async function jsonReq<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const text = await res.text();
    throw buildApiError(res.status, text);
  }
  return res.json() as Promise<T>;
}

async function textReq(url: string, init?: RequestInit): Promise<string> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const text = await res.text();
    throw buildApiError(res.status, text);
  }
  return res.text();
}

/**
 * Generates a RFC 4122 v4 UUID `Idempotency-Key` header value (with optional caller override)
 * for idempotent v1.0 mutation endpoints (`P1-4`).
 */
export function generateIdempotencyKey(override?: string): string {
  const trimmed = override?.trim();
  if (trimmed) return trimmed;
  if (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.randomUUID === "function"
  ) {
    return globalThis.crypto.randomUUID();
  }
  if (
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.getRandomValues === "function"
  ) {
    const bytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
  return `idemp-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`;
}

/**
 * Shared header builder for authenticated staff API requests supporting multi-facility ABAC (`X-Facility-Id`).
 */
export function staffHeaders(
  token?: string,
  facilityId?: string,
  extra?: Record<string, string | undefined>
): Record<string, string> {
  const headers: Record<string, string> = {};
  if (token) headers["Authorization"] = `Bearer ${token}`;
  if (facilityId && facilityId.trim()) headers["X-Facility-Id"] = facilityId.trim();
  if (extra) {
    for (const [key, val] of Object.entries(extra)) {
      if (val !== undefined && val !== "") {
        headers[key] = val;
      }
    }
  }
  return headers;
}

function authHeaders(
  jwt?: string,
  shareSession?: string,
  facilityId?: string,
  extra?: Record<string, string | undefined>
): Record<string, string> {
  return staffHeaders(jwt, facilityId, {
    ...(shareSession ? { "x-share-session": shareSession } : {}),
    ...extra,
  });
}

function resolveFacilityAndSignal(
  arg1?: string | AbortSignal,
  arg2?: AbortSignal | string
): { facilityId?: string; signal?: AbortSignal } {
  let facilityId: string | undefined;
  let signal: AbortSignal | undefined;
  if (typeof arg1 === "string") {
    facilityId = arg1;
  } else if (arg1) {
    signal = arg1;
  }
  if (typeof arg2 === "string") {
    facilityId = arg2;
  } else if (arg2) {
    signal = arg2;
  }
  return { facilityId, signal };
}

function unwrapList<T>(raw: T[] | Record<string, unknown>, key: string): T[] {
  if (Array.isArray(raw)) return raw;
  if (raw && typeof raw === "object" && Array.isArray(raw[key])) {
    return raw[key] as T[];
  }
  return [];
}

function resolveJwtAndStepUp(
  tokenA: string,
  tokenB: string
): { jwt: string; stepUpToken: string } {
  const aLooksJwt = tokenA.split(".").length === 3;
  const bLooksJwt = tokenB.split(".").length === 3;
  if (aLooksJwt && !bLooksJwt) {
    return { jwt: tokenA, stepUpToken: tokenB };
  }
  // Default order matches spec §5.1: (stepUpToken, adminJwt)
  return { stepUpToken: tokenA, jwt: tokenB };
}

function resolveFacilityAndJwt(
  facilityId: string | undefined,
  jwt: string | undefined
): { facilityId?: string; jwt?: string } {
  const facLooksJwt = typeof facilityId === "string" && facilityId.split(".").length === 3;
  const jwtLooksJwt = typeof jwt === "string" && jwt.split(".").length === 3;
  if (facLooksJwt && !jwtLooksJwt) {
    return { facilityId: jwt, jwt: facilityId };
  }
  return { facilityId, jwt };
}

function stepUpChallengeImpl(
  proposalId: string,
  staffJwt: string,
  facilityId?: string
): Promise<StepUpChallengeResponse>;
function stepUpChallengeImpl(
  req: StepUpChallengeRequest,
  staffJwt: string,
  facilityId?: string
): Promise<StepUpChallengeResponse>;
function stepUpChallengeImpl(
  staffJwt: string,
  req: StepUpChallengeRequest,
  facilityId?: string
): Promise<StepUpChallengeResponse>;
function stepUpChallengeImpl(
  arg1: string | StepUpChallengeRequest,
  arg2: string | StepUpChallengeRequest,
  facilityId?: string
): Promise<StepUpChallengeResponse> {
  let body: StepUpChallengeRequest;
  let staffJwt: string;
  if (typeof arg1 === "string" && typeof arg2 === "string") {
    body = { proposal_id: arg1 };
    staffJwt = arg2;
  } else if (typeof arg1 === "object" && arg1 !== null) {
    body = arg1;
    staffJwt = String(arg2);
  } else {
    staffJwt = String(arg1);
    body = arg2 as StepUpChallengeRequest;
  }
  return jsonReq<StepUpChallengeResponse>("/api/v1/auth/step-up/challenge", {
    method: "POST",
    headers: staffHeaders(staffJwt, facilityId, {
      "Content-Type": "application/json",
    }),
    body: JSON.stringify(body),
  });
}

function rotateKekImpl(
  new_kek_id: string,
  stepUpToken: string,
  adminJwt: string,
  facilityId?: string
): Promise<PilotRotateKekResponse>;
function rotateKekImpl(
  body: PilotRotateKekRequest,
  adminJwt: string,
  stepUpToken?: string,
  facilityId?: string
): Promise<PilotRotateKekResponse>;
function rotateKekImpl(
  adminJwt: string,
  body: PilotRotateKekRequest,
  stepUpToken?: string,
  facilityId?: string
): Promise<PilotRotateKekResponse>;
function rotateKekImpl(
  arg1: string | PilotRotateKekRequest,
  arg2: string | PilotRotateKekRequest,
  arg3?: string,
  arg4?: string
): Promise<PilotRotateKekResponse> {
  let newKekId: string;
  let adminJwt: string;
  let stepUpToken: string | undefined;
  let facilityId: string | undefined = arg4;

  if (typeof arg1 === "string" && typeof arg2 === "string") {
    newKekId = arg1;
    const resolved = resolveJwtAndStepUp(arg2, arg3 ?? "");
    adminJwt = resolved.jwt;
    stepUpToken = resolved.stepUpToken || undefined;
  } else if (typeof arg1 === "object" && arg1 !== null) {
    newKekId = arg1.new_kek_id;
    const secondStr = String(arg2);
    if (arg3) {
      const resolved = resolveJwtAndStepUp(secondStr, arg3);
      adminJwt = resolved.jwt;
      stepUpToken = resolved.stepUpToken || undefined;
    } else {
      adminJwt = secondStr;
    }
  } else {
    adminJwt = String(arg1);
    newKekId = (arg2 as PilotRotateKekRequest).new_kek_id;
    stepUpToken = arg3;
  }

  return jsonReq<PilotRotateKekResponse>("/api/v1/system/rotate-kek", {
    method: "POST",
    headers: staffHeaders(adminJwt, facilityId, {
      "Content-Type": "application/json",
      "X-Step-Up-Token": stepUpToken,
    }),
    body: JSON.stringify({ new_kek_id: newKekId }),
  });
}

function listAppointmentsImpl(
  staffJwt: string,
  params?: AppointmentListQuery,
  facilityIdOrSignal?: string | AbortSignal,
  signal?: AbortSignal
): Promise<AppointmentRecord[]>;
function listAppointmentsImpl(
  params: AppointmentListQuery,
  staffJwt: string,
  facilityIdOrSignal?: string | AbortSignal,
  signal?: AbortSignal
): Promise<AppointmentRecord[]>;
async function listAppointmentsImpl(
  arg1: string | AppointmentListQuery,
  arg2?: AppointmentListQuery | string,
  arg3?: string | AbortSignal,
  arg4?: AbortSignal
): Promise<AppointmentRecord[]> {
  let staffJwt: string;
  let params: AppointmentListQuery | undefined;
  if (typeof arg1 === "string") {
    staffJwt = arg1;
    params = arg2 as AppointmentListQuery | undefined;
  } else {
    params = arg1;
    staffJwt = String(arg2 ?? "");
  }
  const { facilityId, signal } = resolveFacilityAndSignal(arg3, arg4);
  const search = new URLSearchParams();
  if (params?.facility_id) search.set("facility_id", params.facility_id);
  if (params?.clinician_id) search.set("clinician_id", params.clinician_id);
  if (params?.patient_id) search.set("patient_id", params.patient_id);
  if (params?.date) search.set("date", params.date);
  const qs = search.toString();
  const effectiveFacility = facilityId ?? params?.facility_id;
  const raw = await jsonReq<AppointmentRecord[] | { appointments: AppointmentRecord[] }>(
    `/api/v1/clinician/appointments${qs ? `?${qs}` : ""}`,
    {
      headers: staffHeaders(staffJwt, effectiveFacility),
      signal,
    }
  );
  return unwrapList(raw, "appointments");
}

function listPatientAppointmentsImpl(
  patientJwt: string,
  signal?: AbortSignal
): Promise<AppointmentRecord[]>;
function listPatientAppointmentsImpl(
  patientId: string,
  patientJwt: string,
  signal?: AbortSignal
): Promise<AppointmentRecord[]>;
async function listPatientAppointmentsImpl(
  arg1: string,
  arg2?: string | AbortSignal,
  arg3?: AbortSignal
): Promise<AppointmentRecord[]> {
  const patientJwt = typeof arg2 === "string" ? arg2 : arg1;
  const signal = typeof arg2 === "string" ? arg3 : arg2;
  const raw = await jsonReq<AppointmentRecord[] | { appointments: AppointmentRecord[] }>(
    "/api/v1/patient/appointments",
    {
      headers: authHeaders(patientJwt),
      signal,
    }
  );
  return unwrapList(raw, "appointments");
}

function requestPatientAppointmentImpl(
  body: PatientAppointmentRequest,
  patientJwt: string
): Promise<AppointmentRecord>;
function requestPatientAppointmentImpl(
  patientId: string,
  body: PatientAppointmentRequest,
  patientJwt: string
): Promise<AppointmentRecord>;
function requestPatientAppointmentImpl(
  arg1: string | PatientAppointmentRequest,
  arg2: PatientAppointmentRequest | string,
  arg3?: string
): Promise<AppointmentRecord> {
  const body = typeof arg1 === "string" ? (arg2 as PatientAppointmentRequest) : arg1;
  const patientJwt = typeof arg1 === "string" ? String(arg3 ?? "") : String(arg2);
  return jsonReq<AppointmentRecord>("/api/v1/patient/appointments/request", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...authHeaders(patientJwt),
    },
    body: JSON.stringify(body),
  });
}

async function normalizeAmendmentResponse(
  raw: ChartAmendmentRecord | { amendment: ChartAmendmentRecord; chain_valid?: boolean; audit_id?: string }
): Promise<ChartAmendmentRecord> {
  if ("amendment" in raw && raw.amendment && typeof raw.amendment === "object") {
    return {
      ...raw.amendment,
      chain_valid: raw.chain_valid ?? raw.amendment.chain_valid,
      audit_id: raw.audit_id ?? raw.amendment.audit_id,
    };
  }
  return raw as ChartAmendmentRecord;
}

function reviewAmendmentRequestImpl(
  patientId: string,
  requestId: string,
  body: ReviewAmendmentRequestInput,
  staffJwt: string,
  facilityId?: string,
  idempotencyKey?: string
): Promise<ChartAmendmentRecord>;
function reviewAmendmentRequestImpl(
  patientId: string,
  body: CreateAmendmentRequest,
  staffJwt: string,
  facilityId?: string,
  idempotencyKey?: string
): Promise<ChartAmendmentRecord>;
async function reviewAmendmentRequestImpl(
  patientId: string,
  arg2: string | CreateAmendmentRequest,
  arg3: ReviewAmendmentRequestInput | string,
  arg4?: string,
  arg5?: string,
  arg6?: string
): Promise<ChartAmendmentRecord> {
  let payload: CreateAmendmentRequest;
  let staffJwt: string;
  let facilityId: string | undefined;
  let idempotencyKey: string | undefined;

  if (typeof arg2 === "string") {
    const review = arg3 as ReviewAmendmentRequestInput;
    payload = {
      target_resource_type: review.target_resource_type,
      target_resource_id: review.target_resource_id,
      addendum_text: review.addendum_text,
      reason: review.reason || `Review of patient amendment request ${arg2}`,
      requested_by: "patient",
      amendment_status: review.decision,
      denial_reason: review.denial_reason ?? null,
    };
    staffJwt = String(arg4 ?? "");
    facilityId = arg5;
    idempotencyKey = arg6;
  } else {
    payload = {
      ...arg2,
      requested_by: arg2.requested_by ?? "patient",
    };
    staffJwt = String(arg3);
    facilityId = arg4;
    idempotencyKey = arg5;
  }

  const raw = await jsonReq<
    ChartAmendmentRecord | { amendment: ChartAmendmentRecord; chain_valid?: boolean; audit_id?: string }
  >(`/api/v1/clinician/patients/${encodeURIComponent(patientId)}/amendments`, {
    method: "POST",
    headers: staffHeaders(staffJwt, facilityId, {
      "Content-Type": "application/json",
      "Idempotency-Key": generateIdempotencyKey(idempotencyKey),
    }),
    body: JSON.stringify(payload),
  });
  return normalizeAmendmentResponse(raw);
}

export const api = {
  health: (signal?: AbortSignal) =>
    jsonReq<HealthResponse>("/api/v1/health", { signal }),

  demoAccounts: (signal?: AbortSignal) =>
    jsonReq<DemoAccountsInfo>("/api/v1/auth/demo-accounts", { signal }),

  clinicianLogin: (
    clinician_id: string,
    display_name: string | undefined,
    passcode: string,
    facility_id?: string
  ) =>
    jsonReq<ClinicianLoginResponse>("/api/v1/auth/clinician/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(
        facility_id
          ? { clinician_id, display_name, passcode, facility_id }
          : { clinician_id, display_name, passcode }
      ),
    }),

  issueClinicianMcpToken: (staffJwt: string, facilityId?: string) =>
    jsonReq<ClinicianMcpTokenResponse>("/api/v1/auth/clinician/mcp-token", {
      method: "POST",
      headers: staffHeaders(staffJwt, facilityId),
    }),

  patientLogin: (patient_id: string, passcode: string) =>
    jsonReq<{ access_token: string; patient_id: string; display_name: string }>(
      "/api/v1/auth/patient/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ patient_id, passcode }),
      }
    ),

  listPatients: (
    jwt?: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<PatientListEntry[]>("/api/v1/patients", {
      headers: staffHeaders(jwt, facilityId),
      signal,
    });
  },

  getChart: (
    patientId: string,
    shareSession?: string,
    asOf?: string,
    jwt?: string,
    signal?: AbortSignal,
    facilityId?: string
  ) => {
    const qs = asOf ? `?as_of=${encodeURIComponent(asOf)}` : "";
    const headers = authHeaders(jwt, shareSession, facilityId);
    return jsonReq<{ chart: CompiledChart; safety_findings: SafetyReport; proposals: ClinicalProposal[] }>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/chart${qs}`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal,
      }
    );
  },

  clinicianQuery: (
    patientId: string,
    query: string,
    clinicianJwt?: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<{
      workspace: WorkspaceResponse;
      chart: CompiledChart;
      safety_findings: SafetyReport;
      created_proposals: ClinicalProposal[];
    }>("/api/v1/clinician/query", {
      method: "POST",
      headers: staffHeaders(clinicianJwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify({ patient_id: patientId, query }),
      signal,
    });
  },

  createProposal: (
    patientId: string,
    kind: ProposalKind,
    clinicianJwt?: string,
    encounterId?: string,
    facilityId?: string
  ) =>
    jsonReq<ClinicalProposal>("/api/v1/clinician/proposals", {
      method: "POST",
      headers: staffHeaders(clinicianJwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify(
        encounterId
          ? { patient_id: patientId, kind, encounter_id: encounterId }
          : { patient_id: patientId, kind }
      ),
    }),

  getWorklist: (
    clinicianJwt: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<WorklistResponse>("/api/v1/clinician/worklist", {
      headers: staffHeaders(clinicianJwt, facilityId),
      signal,
    });
  },

  getCareGaps: (
    patientId: string,
    shareSession?: string,
    asOf?: string,
    jwt?: string,
    signal?: AbortSignal,
    facilityId?: string
  ) => {
    const qs = asOf ? `?as_of=${encodeURIComponent(asOf)}` : "";
    const headers = authHeaders(jwt, shareSession, facilityId);
    return jsonReq<CareGapsResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/care-gaps${qs}`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal,
      }
    );
  },

  recordVitals: (
    patientId: string,
    body: RecordVitalsRequest,
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/vitals`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(body),
      }
    ),

  recordAllergy: (
    patientId: string,
    body: RecordAllergyRequest,
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/allergies`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(body),
      }
    ),

  recordCondition: (
    patientId: string,
    body: RecordConditionRequest,
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/conditions`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(body),
      }
    ),

  rejectProposal: (
    proposalId: string,
    reason: string,
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<RejectProposalResponse>(
      `/api/v1/clinician/proposals/${encodeURIComponent(proposalId)}/reject`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify({ reason }),
      }
    ),

  signProposal: (
    proposalId: string,
    sign_off: {
      confirmed_payload_sha256: string;
      ack_warnings_or_indeterminate: boolean;
      override_rationale: string | null;
      override_comment: string | null;
    },
    clinicianJwt?: string,
    stepUpToken?: string,
    facilityId?: string
  ) =>
    jsonReq<CommitOutcome>(
      `/api/v1/clinician/proposals/${encodeURIComponent(proposalId)}/sign`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
          "X-Step-Up-Token": stepUpToken,
        }),
        body: JSON.stringify(
          stepUpToken ? { step_up_token: stepUpToken, sign_off } : { sign_off }
        ),
      }
    ),

  getRawResource: (
    patientId: string,
    rtype: string,
    rid: string,
    shareSession?: string,
    jwt?: string,
    signal?: AbortSignal,
    facilityId?: string
  ) => {
    const headers = authHeaders(jwt, shareSession, facilityId);
    return jsonReq<unknown>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/raw/${encodeURIComponent(rtype)}/${encodeURIComponent(rid)}`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal,
      }
    );
  },

  patientChat: (patientId: string, message: string, patientJwt?: string, signal?: AbortSignal) =>
    jsonReq<{
      reply: { narrative: string; verified_citations: string[]; flagged_unverified_count: number };
      red_flag: { triggered: boolean; category?: string | null; emergency_banner: string };
      suggested_doctor_questions: string[];
    }>(`/api/v1/patient/${encodeURIComponent(patientId)}/chat`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(patientJwt),
      },
      body: JSON.stringify({ message }),
      signal,
    }),

  listGrants: (patientId: string, patientJwt?: string, signal?: AbortSignal) =>
    jsonReq<ConsentGrant[]>(`/api/v1/patient/${encodeURIComponent(patientId)}/grants`, {
      headers: authHeaders(patientJwt),
      signal,
    }),

  createGrant: (
    patientId: string,
    body: {
      client_name: string;
      allowed_sensitivities: string[];
      allow_unstructured_notes: boolean;
      allow_patient_observation_write: boolean;
      non_hipaa_disclosure_ack: boolean;
    },
    patientJwt?: string
  ) =>
    jsonReq<{ grant: ConsentGrant; raw_bearer_token: string }>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/grants`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(patientJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  revokeGrant: (patientId: string, grantId: string, patientJwt?: string) =>
    jsonReq<{ revoked: boolean }>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/grants/${encodeURIComponent(grantId)}/revoke`,
      {
        method: "POST",
        headers: authHeaders(patientJwt),
      }
    ),

  listAudit: (
    patientId: string,
    jwt?: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<{
      chain_valid: boolean;
      chain_length: number;
      chain_error?: string | null;
      events: AuditEventRecord[];
    }>(`/api/v1/patient/${encodeURIComponent(patientId)}/audit`, {
      headers: staffHeaders(jwt, facilityId),
      signal,
    });
  },

  createShareLink: (
    patientId: string,
    body: {
      passcode: string;
      include_sensitive: boolean;
      include_unstructured_notes: boolean;
    },
    patientJwt?: string
  ) =>
    jsonReq<{ share_id: string; expires_at: string }>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/shares`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(patientJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  redeemShareLink: (shareId: string, passcode: string, clinician_name: string) =>
    jsonReq<{ session_token: string; patient_id: string }>(
      `/api/v1/shares/${encodeURIComponent(shareId)}/redeem`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ passcode, clinician_name }),
      }
    ),

  importBundle: (patientId: string, bundle: unknown, jwt?: string, facilityId?: string) =>
    jsonReq<{ imported_count: number }>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/import`,
      {
        method: "POST",
        headers: staffHeaders(jwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify({ bundle }),
      }
    ),

  importCcda: (patientId: string, xml: string, jwt?: string, facilityId?: string) =>
    jsonReq<{ imported_count: number; resource_counts: Record<string, number>; warnings: string[] }>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/import-ccda`,
      {
        method: "POST",
        headers: staffHeaders(jwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify({ xml }),
      }
    ),

  ambientExtract: (
    patient_id: string,
    transcript: string,
    clinicianJwt?: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<AmbientExtraction>("/api/v1/clinician/ambient/extract", {
      method: "POST",
      headers: staffHeaders(clinicianJwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify({ patient_id, transcript }),
      signal,
    });
  },

  simulateSafety: (
    body: SafetySimulationRequest,
    clinicianJwt: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<SafetySimulationResponse>("/api/v1/clinician/safety/simulate", {
      method: "POST",
      headers: staffHeaders(clinicianJwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify(body),
      signal,
    });
  },

  transmitErx: (
    proposal_id: string,
    pharmacy_ncpdp: string,
    clinicianJwt?: string,
    facilityId?: string
  ) =>
    jsonReq<{ external_rx_id: string; rail_name: string; status: string }>(
      "/api/v1/rails/erx/transmit",
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify({ proposal_id, pharmacy_ncpdp }),
      }
    ),

  submitLabOrder: (
    patient_id: string,
    loinc_panels: string[],
    clinicianJwt?: string,
    facilityId?: string
  ) =>
    jsonReq<{ order_id: string; rail_name: string; status: string }>("/api/v1/rails/labs/order", {
      method: "POST",
      headers: staffHeaders(clinicianJwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify({ patient_id, loinc_panels }),
    }),

  pullExternalRecords: (patientId: string, jwt?: string, facilityId?: string) =>
    jsonReq<{ pulled_count: number; resource_refs: string[] }>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/pull-external-records`,
      { method: "POST", headers: staffHeaders(jwt, facilityId) }
    ),

  exportIpsSummary: (
    patientId: string,
    pack: "us_core" | "india_abdm" | "eu_ehds",
    jwt?: string,
    shareSession?: string,
    signal?: AbortSignal,
    facilityId?: string
  ) =>
    jsonReq<unknown>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/$summary?pack=${encodeURIComponent(pack)}`,
      {
        headers: authHeaders(jwt, shareSession, facilityId),
        signal,
      }
    ),

  shredPatientVault: (patientId: string, patientJwt?: string) =>
    jsonReq<{ shredded: boolean; audit_chain_preserved: boolean }>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/vault`,
      { method: "DELETE", headers: authHeaders(patientJwt) }
    ),

  adminShredPatientVault: (
    patientId: string,
    body: AdminShredRequest,
    stepUpToken: string,
    adminJwt: string,
    facilityId?: string
  ) => {
    const resolved = resolveJwtAndStepUp(stepUpToken, adminJwt);
    return jsonReq<AdminShredResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/vault`,
      {
        method: "DELETE",
        headers: staffHeaders(resolved.jwt, facilityId, {
          "Content-Type": "application/json",
          "X-Step-Up-Token": resolved.stepUpToken,
        }),
        body: JSON.stringify(body),
      }
    );
  },

  auditAnchor: (
    clinicianJwt?: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<AuditHeadAnchor>("/api/v1/audit/anchor", {
      headers: staffHeaders(clinicianJwt, facilityId),
      signal,
    });
  },

  validateFhir: (
    resource: unknown,
    jwt?: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<ValidationResult>("/api/v1/fhir/validate", {
      method: "POST",
      headers: staffHeaders(jwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify(resource),
      signal,
    });
  },

  pilotDashboard: (
    clinicianJwt?: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<PilotDashboardSummary>("/api/v1/pilot/dashboard", {
      headers: staffHeaders(clinicianJwt, facilityId),
      signal,
    });
  },

  pilotFeedback: (
    body: {
      clinician_id: string;
      sus_score: number;
      nasa_tlx_load: number;
      notes: string;
    },
    clinicianJwt?: string,
    facilityId?: string
  ) =>
    jsonReq<{ feedback_id: string }>("/api/v1/pilot/feedback", {
      method: "POST",
      headers: staffHeaders(clinicianJwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify(body),
    }),

  remoteFhirStatus: (
    clinicianJwt?: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<RemoteFhirStatus>("/api/v1/fhir/remote/status", {
      headers: staffHeaders(clinicianJwt, facilityId),
      signal,
    });
  },

  remoteFhirSync: (patientId: string, clinicianJwt?: string, facilityId?: string) =>
    jsonReq<{
      synced_count: number;
      vendor: string;
      patient_id: string;
      resource_refs: string[];
    }>(`/api/v1/fhir/remote/sync/${encodeURIComponent(patientId)}`, {
      method: "POST",
      headers: staffHeaders(clinicianJwt, facilityId),
    }),

  remoteFhirCommit: (
    proposalId: string,
    sign_off: {
      confirmed_payload_sha256: string;
      ack_warnings_or_indeterminate: boolean;
      override_rationale: string | null;
      override_comment: string | null;
    },
    clinicianJwt?: string,
    facilityId?: string
  ) =>
    jsonReq<CommitOutcome>(
      `/api/v1/fhir/remote/commit/${encodeURIComponent(proposalId)}`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify({ sign_off }),
      }
    ),

  oauthClientInfo: (client_id: string, redirect_uri: string, signal?: AbortSignal) =>
    jsonReq<VerifiedOAuthClient>(
      `/api/v1/oauth/client-info?client_id=${encodeURIComponent(client_id)}&redirect_uri=${encodeURIComponent(redirect_uri)}`,
      { signal }
    ),

  oauthAuthorizeDecision: (
    body: {
      patient_id: string;
      client_name: string;
      client_id: string;
      redirect_uri: string;
      code_challenge: string;
      code_challenge_method: string;
      resource: string;
      state?: string;
      scope?: string;
      allowed_sensitivities?: string[];
      allow_unstructured_notes?: boolean;
      non_hipaa_disclosure_ack: boolean;
      decision: "approve" | "deny";
    },
    patientJwt: string
  ) =>
    jsonReq<{
      code?: string;
      iss: string;
      redirect_to: string;
      status?: string;
    }>("/oauth/authorize", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(patientJwt),
      },
      body: JSON.stringify(body),
    }),

  securityPosture: (
    clinicianJwt: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<SecurityPosture>("/api/v1/system/security-posture", {
      headers: staffHeaders(clinicianJwt, facilityId),
      signal,
    });
  },

  exportCcda: (patientId: string, jwt?: string, facilityId?: string) =>
    textReq(`/api/v1/patients/${encodeURIComponent(patientId)}/export-ccda`, {
      headers: staffHeaders(jwt, facilityId),
    }),

  bulkExportNdjson: (
    clinicianJwt?: string,
    patientId?: string,
    stepUpToken?: string,
    facilityId?: string
  ) =>
    textReq(
      patientId
        ? `/api/v1/fhir/bulk/export-ndjson?patient_id=${encodeURIComponent(patientId)}`
        : "/api/v1/fhir/bulk/export-ndjson",
      {
        headers: staffHeaders(clinicianJwt, facilityId, {
          "X-Step-Up-Token": stepUpToken,
        }),
      }
    ),

  stepUpChallenge: stepUpChallengeImpl,

  stepUpVerify: (
    challengeId: string,
    nonce: string,
    passcode: string,
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<StepUpVerifyResponse>("/api/v1/auth/step-up/verify", {
      method: "POST",
      headers: staffHeaders(clinicianJwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify({ challenge_id: challengeId, nonce, passcode }),
    }),

  bulkImportNdjson: (
    ndjson: string,
    clinicianJwt: string,
    stepUpToken?: string,
    facilityId?: string
  ) =>
    jsonReq<{ imported_count: number; patient_count: number; patient_ids: string[] }>(
      "/api/v1/fhir/bulk/import-ndjson",
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
          "X-Step-Up-Token": stepUpToken,
        }),
        body: JSON.stringify({ ndjson }),
      }
    ),

  bulkPullExport: (
    body: {
      client_id: string;
      token_endpoint: string;
      fhir_base_url: string;
      group_id?: string;
    },
    clinicianJwt: string,
    stepUpToken?: string,
    facilityId?: string
  ) =>
    jsonReq<{ imported_count: number; patient_count: number; patient_ids: string[] }>(
      "/api/v1/fhir/bulk/pull-export",
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
          "X-Step-Up-Token": stepUpToken,
        }),
        body: JSON.stringify(body),
      }
    ),

  rotateKek: rotateKekImpl,
  rotateKekById: rotateKekImpl,

  // NextEHR Modern EHR Suite Endpoints (v0.9+)
  listInBasket: (
    clinicianJwt: string,
    params?: { patientId?: string; status?: InBasketStatus; facilityId?: string },
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    const search = new URLSearchParams();
    if (params?.patientId) search.set("patient_id", params.patientId);
    if (params?.status) search.set("status", params.status);
    const qs = search.toString();
    return jsonReq<InBasketListResponse>(
      `/api/v1/clinician/inbasket${qs ? `?${qs}` : ""}`,
      {
        headers: staffHeaders(clinicianJwt, facilityId ?? params?.facilityId),
        signal,
      }
    );
  },

  createInBasketItem: (
    body: {
      patient_id: string;
      category: InBasketCategory;
      priority?: InBasketPriority;
      subject: string;
      body: string;
    },
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<InBasketItem>("/api/v1/clinician/inbasket", {
      method: "POST",
      headers: staffHeaders(clinicianJwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify(body),
    }),

  actOnInBasketItem: (
    itemId: string,
    body: InBasketActionRequest,
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<InBasketActionResponse>(
      `/api/v1/clinician/inbasket/${encodeURIComponent(itemId)}/action`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(body),
      }
    ),

  listPatientMessages: (patientId: string, patientJwt: string, signal?: AbortSignal) =>
    jsonReq<PatientMessagesResponse>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/messages`,
      {
        headers: authHeaders(patientJwt),
        signal,
      }
    ),

  sendPatientMessage: (
    patientId: string,
    body: SendPatientMessageRequest,
    patientJwt: string
  ) =>
    jsonReq<SendPatientMessageResponse>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/messages`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(patientJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  updateMedicationStatus: (
    patientId: string,
    medId: string,
    body: UpdateMedicationStatusRequest,
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<MedicationStatusWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/medications/${encodeURIComponent(medId)}/status`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(body),
      }
    ),

  getOrderSets: (
    clinicianJwt: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<OrderSetDefinition[]>("/api/v1/clinician/order-sets", {
      headers: staffHeaders(clinicianJwt, facilityId),
      signal,
    });
  },

  createServiceRequests: (
    patientId: string,
    body: CreateServiceRequestsRequest,
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/service-requests`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(body),
      }
    ),

  recordImmunization: (
    patientId: string,
    body: RecordImmunizationRequest,
    clinicianJwt: string,
    facilityId?: string
  ) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/immunizations`,
      {
        method: "POST",
        headers: staffHeaders(clinicianJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(body),
      }
    ),

  getClinicalScores: (
    patientId: string,
    shareSession?: string,
    asOf?: string,
    jwt?: string,
    signal?: AbortSignal,
    facilityId?: string
  ) => {
    const qs = asOf ? `?as_of=${encodeURIComponent(asOf)}` : "";
    const headers = authHeaders(jwt, shareSession, facilityId);
    return jsonReq<ClinicalScoresResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/clinical-scores${qs}`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal,
      }
    );
  },

  getCodingPreview: (
    patientId: string,
    clinicianJwt: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<CodingPreviewResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/coding-preview`,
      {
        headers: staffHeaders(clinicianJwt, facilityId),
        signal,
      }
    );
  },

  getHandoffSummary: (
    patientId: string,
    shareSession?: string,
    jwt?: string,
    signal?: AbortSignal,
    facilityId?: string
  ) => {
    const headers = authHeaders(jwt, shareSession, facilityId);
    return jsonReq<HandoffSummaryResponse>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/handoff-summary`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal,
      }
    );
  },

  getDsiAttributes: (
    jwt: string,
    signalOrFacilityId?: AbortSignal | string,
    facilityIdOrSignal?: string | AbortSignal
  ) => {
    const { facilityId, signal } = resolveFacilityAndSignal(
      signalOrFacilityId,
      facilityIdOrSignal
    );
    return jsonReq<Hti1DsiAttributesResponse>("/api/v1/system/dsi-attributes", {
      headers: staffHeaders(jwt, facilityId),
      signal,
    });
  },

  // ===========================================================================
  // NextEHR v1.0.0 Standard EHR, Dual-Engine PostgreSQL 16 & RBAC Endpoints
  // ===========================================================================

  getDbStatus: (
    staffJwt: string,
    facilityIdOrSignal?: string | AbortSignal,
    signal?: AbortSignal
  ) => {
    const resolved = resolveFacilityAndSignal(facilityIdOrSignal, signal);
    return jsonReq<DbStatusResponse>("/api/v1/system/db-status", {
      headers: staffHeaders(staffJwt, resolved.facilityId),
      signal: resolved.signal,
    });
  },

  getFacilities: async (
    staffJwt: string,
    facilityIdOrSignal?: string | AbortSignal,
    signal?: AbortSignal
  ): Promise<FacilityRecord[]> => {
    const resolved = resolveFacilityAndSignal(facilityIdOrSignal, signal);
    const raw = await jsonReq<FacilityRecord[] | { facilities: FacilityRecord[] }>(
      "/api/v1/clinician/facilities",
      {
        headers: staffHeaders(staffJwt, resolved.facilityId),
        signal: resolved.signal,
      }
    );
    return unwrapList(raw, "facilities");
  },

  createFacility: (
    body: CreateFacilityRequest,
    adminJwt: string,
    facilityId?: string
  ) =>
    jsonReq<FacilityRecord>("/api/v1/clinician/facilities", {
      method: "POST",
      headers: staffHeaders(adminJwt, facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify(body),
    }),

  getRbacMatrix: (
    staffJwt: string,
    facilityIdOrSignal?: string | AbortSignal,
    signal?: AbortSignal
  ) => {
    const resolved = resolveFacilityAndSignal(facilityIdOrSignal, signal);
    return jsonReq<RbacMatrixResponse>("/api/v1/clinician/rbac-matrix", {
      headers: staffHeaders(staffJwt, resolved.facilityId),
      signal: resolved.signal,
    });
  },

  listAppointments: listAppointmentsImpl,

  createAppointment: (
    body: CreateAppointmentRequest,
    staffJwt: string,
    facilityId?: string,
    idempotencyKey?: string
  ) => {
    const effectiveFacility = facilityId ?? body.facility_id ?? "fac-main";
    const normalizedPayload = {
      ...body,
      clinician_id: body.clinician_id ?? "clinician-demo-1",
      facility_id: effectiveFacility,
      is_part2_service: body.is_part2_service ?? false,
    };
    return jsonReq<AppointmentRecord>("/api/v1/clinician/appointments", {
      method: "POST",
      headers: staffHeaders(staffJwt, effectiveFacility, {
        "Content-Type": "application/json",
        "Idempotency-Key": generateIdempotencyKey(idempotencyKey),
      }),
      body: JSON.stringify(normalizedPayload),
    });
  },

  updateAppointmentStatus: (
    appointmentId: string,
    statusOrBody: AppointmentStatus | UpdateAppointmentStatusRequest,
    staffJwt: string,
    facilityId?: string
  ) => {
    const payload: UpdateAppointmentStatusRequest =
      typeof statusOrBody === "string" ? { status: statusOrBody } : statusOrBody;
    return jsonReq<AppointmentRecord>(
      `/api/v1/clinician/appointments/${encodeURIComponent(appointmentId)}/status`,
      {
        method: "PATCH",
        headers: staffHeaders(staffJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(payload),
      }
    );
  },

  startVisit: async (
    appointmentId: string,
    staffJwt: string,
    facilityId?: string
  ): Promise<StartVisitResponse> => {
    const raw = await jsonReq<{
      appointment: AppointmentRecord;
      encounter_id: string;
      created?: boolean;
      already_started?: boolean;
      chart?: CompiledChart;
    }>(
      `/api/v1/clinician/appointments/${encodeURIComponent(appointmentId)}/start-visit`,
      {
        method: "POST",
        headers: staffHeaders(staffJwt, facilityId),
      }
    );
    const created = raw.created ?? !(raw.already_started ?? false);
    const alreadyStarted = raw.already_started ?? !created;
    const chart =
      raw.chart ??
      (
        await jsonReq<{ chart: CompiledChart }>(
          `/api/v1/patients/${encodeURIComponent(raw.appointment.patient_id)}/chart`,
          { headers: staffHeaders(staffJwt, facilityId) }
        )
      ).chart;
    return {
      appointment: raw.appointment,
      encounter_id: raw.encounter_id,
      created,
      already_started: alreadyStarted,
      chart,
    };
  },

  listPatientAppointments: listPatientAppointmentsImpl,

  requestPatientAppointment: requestPatientAppointmentImpl,

  registerPatient: (
    body: PatientRegistrationRequest,
    staffJwt: string,
    facilityId?: string,
    idempotencyKey?: string
  ) =>
    jsonReq<PatientRegistrationResponse>("/api/v1/clinician/patients", {
      method: "POST",
      headers: staffHeaders(staffJwt, facilityId, {
        "Content-Type": "application/json",
        "Idempotency-Key": generateIdempotencyKey(idempotencyKey),
      }),
      body: JSON.stringify(body),
    }),

  patchDemographics: (
    patientId: string,
    body: DemographicsPatchRequest,
    staffJwt: string,
    facilityId?: string,
    expectedVersionId?: string
  ) => {
    const versionGuard = expectedVersionId ?? body.expected_version_id ?? undefined;
    const payload: DemographicsPatchRequest = versionGuard
      ? { ...body, expected_version_id: versionGuard }
      : body;
    return jsonReq<DemographicsPatchResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/demographics`,
      {
        method: "PATCH",
        headers: staffHeaders(staffJwt, facilityId, {
          "Content-Type": "application/json",
          "If-Match": versionGuard,
        }),
        body: JSON.stringify(payload),
      }
    );
  },

  listCoverages: async (
    patientId: string,
    jwt: string,
    facilityIdOrSignal?: string | AbortSignal,
    signal?: AbortSignal
  ): Promise<CoverageRecord[]> => {
    const resolved = resolveFacilityAndSignal(facilityIdOrSignal, signal);
    const raw = await jsonReq<CoverageRecord[] | { coverages: CoverageRecord[] }>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/coverages`,
      {
        headers: staffHeaders(jwt, resolved.facilityId),
        signal: resolved.signal,
      }
    );
    return unwrapList(raw, "coverages");
  },

  addCoverage: (
    patientId: string,
    body: CreateCoverageRequest,
    staffJwt: string,
    facilityId?: string
  ) =>
    jsonReq<CoverageRecord>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/coverages`,
      {
        method: "POST",
        headers: staffHeaders(staffJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(body),
      }
    ),

  addFamilyHistory: (
    patientId: string,
    body: CreateFamilyHistoryRequest,
    staffJwt: string,
    facilityId?: string
  ) =>
    jsonReq<FamilyHistoryWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/family-history`,
      {
        method: "POST",
        headers: staffHeaders(staffJwt, facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify({
          ...body,
          deceased: body.deceased ?? false,
        }),
      }
    ),

  runCohortQuery: (
    body: CohortQueryRequest,
    staffJwt: string,
    facilityIdOrSignal?: string | AbortSignal,
    signal?: AbortSignal
  ) => {
    const resolved = resolveFacilityAndSignal(facilityIdOrSignal, signal);
    return jsonReq<CohortQueryResponse>("/api/v1/clinician/cohort-query", {
      method: "POST",
      headers: staffHeaders(staffJwt, resolved.facilityId, {
        "Content-Type": "application/json",
      }),
      body: JSON.stringify(body),
      signal: resolved.signal,
    });
  },

  recordExternalResult: async (
    patientId: string,
    body: ExternalResultRequest,
    staffJwt: string,
    facilityId?: string,
    idempotencyKey?: string
  ): Promise<ExternalResultResponse> => {
    const raw = await jsonReq<{
      patient_id?: string;
      observation_id: string;
      normalized_value?: number | null;
      normalized_unit?: string | null;
      severity?: ResultSeverity;
      is_abnormal?: boolean;
      inbasket_item_id?: string | null;
      routed_inbasket_item?: InBasketItem | null;
      chart?: CompiledChart;
      safety_report?: SafetyReport;
      care_gaps?: CareGapsResponse["care_gaps"];
      audit_id: string;
    }>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/results`,
      {
        method: "POST",
        headers: staffHeaders(staffJwt, facilityId, {
          "Content-Type": "application/json",
          "Idempotency-Key": generateIdempotencyKey(idempotencyKey),
        }),
        body: JSON.stringify(body),
      }
    );
    const severity: ResultSeverity =
      raw.severity ?? (raw.is_abnormal ? "abnormal" : "normal");
    const isAbnormal = raw.is_abnormal ?? severity !== "normal";
    let chart = raw.chart;
    let safetyReport = raw.safety_report;
    if (!chart) {
      const chartRes = await jsonReq<{
        chart: CompiledChart;
        safety_findings: SafetyReport;
      }>(`/api/v1/patients/${encodeURIComponent(patientId)}/chart`, {
        headers: staffHeaders(staffJwt, facilityId),
      });
      chart = chartRes.chart;
      safetyReport = safetyReport ?? chartRes.safety_findings;
    }
    return {
      patient_id: raw.patient_id ?? patientId,
      observation_id: raw.observation_id,
      normalized_value: raw.normalized_value ?? null,
      normalized_unit: raw.normalized_unit ?? null,
      severity,
      is_abnormal: isAbnormal,
      inbasket_item_id:
        raw.inbasket_item_id ?? raw.routed_inbasket_item?.item_id ?? null,
      routed_inbasket_item: raw.routed_inbasket_item ?? null,
      chart,
      safety_report: safetyReport,
      care_gaps: raw.care_gaps,
      audit_id: raw.audit_id,
    };
  },

  getClinicianPatientHistory: (
    patientId: string,
    staffJwt: string,
    facilityIdOrSignal?: string | AbortSignal,
    signal?: AbortSignal
  ) => {
    const resolved = resolveFacilityAndSignal(facilityIdOrSignal, signal);
    return jsonReq<PatientHistoryResponse>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/history`,
      {
        headers: staffHeaders(staffJwt, resolved.facilityId),
        signal: resolved.signal,
      }
    );
  },

  getPatientHistory: (
    patientId: string,
    jwt?: string,
    shareSessionOrSignal?: string | AbortSignal,
    facilityIdOrSignal?: string | AbortSignal,
    signal?: AbortSignal
  ) => {
    let shareSession: string | undefined;
    let resolvedSignal: AbortSignal | undefined = signal;
    let facilityId: string | undefined;

    if (typeof shareSessionOrSignal === "string") {
      shareSession = shareSessionOrSignal;
      const tail = resolveFacilityAndSignal(facilityIdOrSignal, signal);
      facilityId = tail.facilityId;
      resolvedSignal = tail.signal;
    } else {
      if (shareSessionOrSignal) resolvedSignal = shareSessionOrSignal;
      const tail = resolveFacilityAndSignal(facilityIdOrSignal, signal);
      facilityId = tail.facilityId;
      resolvedSignal = tail.signal ?? resolvedSignal;
    }

    const headers = authHeaders(jwt, shareSession, facilityId);
    return jsonReq<PatientHistoryResponse>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/history`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal: resolvedSignal,
      }
    );
  },

  createChartAmendment: async (
    patientId: string,
    body: CreateAmendmentRequest,
    staffJwt: string,
    facilityId?: string,
    idempotencyKey?: string
  ): Promise<ChartAmendmentRecord> => {
    const raw = await jsonReq<
      ChartAmendmentRecord | { amendment: ChartAmendmentRecord; chain_valid?: boolean; audit_id?: string }
    >(`/api/v1/clinician/patients/${encodeURIComponent(patientId)}/amendments`, {
      method: "POST",
      headers: staffHeaders(staffJwt, facilityId, {
        "Content-Type": "application/json",
        "Idempotency-Key": generateIdempotencyKey(idempotencyKey),
      }),
      body: JSON.stringify(body),
    });
    return normalizeAmendmentResponse(raw);
  },

  requestPatientAmendment: async (
    patientId: string,
    body: PatientAmendmentRequest,
    patientJwt: string
  ): Promise<AmendmentRequestRecord> => {
    const requestedText = body.requested_amendment_text ?? body.addendum_text ?? "";
    try {
      return await jsonReq<AmendmentRequestRecord>(
        `/api/v1/patient/${encodeURIComponent(patientId)}/amendments/request`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...authHeaders(patientJwt),
          },
          body: JSON.stringify(body),
        }
      );
    } catch (err) {
      if (err instanceof ApiError && (err.status === 404 || err.status === 405)) {
        const msgRes = await jsonReq<SendPatientMessageResponse>(
          `/api/v1/patient/${encodeURIComponent(patientId)}/messages`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              ...authHeaders(patientJwt),
            },
            body: JSON.stringify({
              subject: `Chart amendment request (${body.target_resource_type}/${body.target_resource_id})`,
              body: `Reason: ${body.reason}\nRequested text: ${requestedText}`,
            }),
          }
        );
        return {
          request_id: msgRes.item.item_id,
          patient_id: patientId,
          target_resource_type: body.target_resource_type,
          target_resource_id: body.target_resource_id,
          reason: body.reason,
          requested_text: requestedText,
          status: "pending",
          created_at: msgRes.item.created_at,
        };
      }
      throw err;
    }
  },

  reviewAmendmentRequest: reviewAmendmentRequestImpl,

  listSuperbills: async (
    patientId: string,
    staffJwt: string,
    facilityIdOrSignal?: string | AbortSignal,
    signal?: AbortSignal
  ): Promise<SuperbillRecord[]> => {
    const resolved = resolveFacilityAndSignal(facilityIdOrSignal, signal);
    const raw = await jsonReq<SuperbillRecord[] | { superbills: SuperbillRecord[] }>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/superbills`,
      {
        headers: staffHeaders(staffJwt, resolved.facilityId),
        signal: resolved.signal,
      }
    );
    return unwrapList(raw, "superbills");
  },

  createSuperbill: (
    patientId: string,
    body: CreateSuperbillRequest,
    staffJwt: string,
    facilityId?: string,
    idempotencyKey?: string
  ) => {
    const effectiveFacility = body.facility_id ?? facilityId ?? "fac-main";
    const normalizedPayload = {
      ...body,
      facility_id: effectiveFacility,
      service_date: body.service_date ?? new Date().toISOString().slice(0, 10),
      place_of_service: body.place_of_service ?? "11",
      part2_tpo_consent_attested: body.part2_tpo_consent_attested ?? false,
      diagnoses: body.diagnoses.map((d, idx) => ({
        pointer: d.pointer ?? idx + 1,
        icd10_code: d.icd10_code,
        description: d.description,
      })),
      line_items: body.line_items.map((line, idx) => ({
        line_num: line.line_num ?? idx + 1,
        cpt_hcpcs_code: line.cpt_hcpcs_code,
        modifiers: line.modifiers ?? [],
        description: line.description,
        units: line.units,
        unit_charge_cents: line.unit_charge_cents,
        diagnosis_pointers: line.diagnosis_pointers,
      })),
    };
    return jsonReq<SuperbillRecord>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/superbills`,
      {
        method: "POST",
        headers: staffHeaders(staffJwt, facilityId ?? effectiveFacility, {
          "Content-Type": "application/json",
          "Idempotency-Key": generateIdempotencyKey(idempotencyKey),
        }),
        body: JSON.stringify(normalizedPayload),
      }
    );
  },

  getSuperbillX12Preview: (
    superbillId: string,
    staffJwt: string,
    facilityIdOrSignal?: string | AbortSignal,
    signal?: AbortSignal
  ) => {
    const resolved = resolveFacilityAndSignal(facilityIdOrSignal, signal);
    return jsonReq<X12PreviewResponse>(
      `/api/v1/clinician/superbills/${encodeURIComponent(superbillId)}/x12-preview`,
      {
        headers: staffHeaders(staffJwt, resolved.facilityId),
        signal: resolved.signal,
      }
    );
  },

  // ===========================================================================
  // NextEHR v1.1.0 Patient-Clinician Conversation Studio Endpoints
  // ===========================================================================

  getPatientVisitAgenda: (
    patientId: string,
    jwt: string,
    signal?: AbortSignal
  ) =>
    jsonReq<PatientVisitAgendaResponse>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/visit-agenda`,
      {
        headers: authHeaders(jwt),
        signal,
      }
    ),

  savePatientVisitAgenda: (
    patientId: string,
    payload: PatientVisitAgendaUpdateRequest,
    jwt: string
  ) => {
    const sanitized: PatientVisitAgendaUpdateRequest = {
      ...payload,
      items: payload.items
        ? payload.items.map((item) => ({
            ...item,
            addressed_by_utterance_ids: item.addressed_by_utterance_ids ?? [],
          }))
        : payload.items,
    };
    return jsonReq<PatientVisitAgendaResponse>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/visit-agenda`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(jwt),
        },
        body: JSON.stringify(sanitized),
      }
    );
  },

  listPatientVisitSummaries: (
    patientId: string,
    includeSensitive: boolean,
    jwt: string,
    signal?: AbortSignal
  ) =>
    jsonReq<PatientVisitSummariesResponse>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/visit-summaries?include_sensitive=${
        includeSensitive ? "true" : "false"
      }`,
      {
        headers: authHeaders(jwt),
        signal,
      }
    ),

  getConversationContext: (
    patientId: string,
    facilityId: string | undefined,
    jwt: string,
    signal?: AbortSignal
  ) => {
    const resolved = resolveFacilityAndJwt(facilityId, jwt);
    return jsonReq<ConversationContextResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/conversation/context`,
      {
        headers: staffHeaders(resolved.jwt, resolved.facilityId),
        signal,
      }
    );
  },

  analyzeConversation: (
    patientId: string,
    payload: AnalyzeConversationRequest,
    facilityId: string | undefined,
    jwt: string,
    signal?: AbortSignal
  ) => {
    const resolved = resolveFacilityAndJwt(facilityId, jwt);
    const sanitized = {
      ...payload,
      utterances: payload.utterances ?? [],
      allow_sensitive_in_pvs: payload.allow_sensitive_in_pvs ?? false,
      explicit_unredact_utterance_ids: payload.explicit_unredact_utterance_ids ?? [],
    };
    return jsonReq<ConversationAnalysisResult>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/conversations/analyze`,
      {
        method: "POST",
        headers: staffHeaders(resolved.jwt, resolved.facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(sanitized),
        signal,
      }
    );
  },

  saveConversation: (
    patientId: string,
    payload: SaveConversationRequest,
    facilityId: string | undefined,
    jwt: string
  ) => {
    const resolved = resolveFacilityAndJwt(facilityId, jwt);
    const sanitized = {
      ...payload,
      consent: {
        ...payload.consent,
        mode: payload.consent.mode ?? "verbal_confirmed",
        patient_or_proxy_name: payload.consent.patient_or_proxy_name ?? "",
      },
      utterances: payload.utterances ?? [],
      explicit_unredact_utterance_ids: payload.explicit_unredact_utterance_ids ?? [],
    };
    return jsonReq<SaveConversationResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/conversations`,
      {
        method: "POST",
        headers: staffHeaders(resolved.jwt, resolved.facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(sanitized),
      }
    );
  },

  transcribeConversationAudio: (
    patientId: string,
    formData: FormData,
    facilityId: string | undefined,
    jwt: string
  ) => {
    const resolved = resolveFacilityAndJwt(facilityId, jwt);
    return jsonReq<ConversationTranscribeResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/conversations/transcribe`,
      {
        method: "POST",
        headers: staffHeaders(resolved.jwt, resolved.facilityId),
        body: formData,
      }
    );
  },

  publishConversationPvs: (
    patientId: string,
    conversationId: string,
    payload: PublishPvsRequest,
    facilityId: string | undefined,
    jwt: string
  ) => {
    const resolved = resolveFacilityAndJwt(facilityId, jwt);
    const sanitized = {
      ...payload,
      confirmed_teach_back_ids: payload.confirmed_teach_back_ids ?? [],
      confirm_all_teach_back: payload.confirm_all_teach_back ?? false,
      require_teach_back_confirm: payload.require_teach_back_confirm ?? false,
      allow_sensitive_disclosure: payload.allow_sensitive_disclosure ?? false,
      confirm_sensitive_share: payload.confirm_sensitive_share ?? false,
    };
    return jsonReq<PublishPvsResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(
        patientId
      )}/conversations/${encodeURIComponent(conversationId)}/publish-pvs`,
      {
        method: "POST",
        headers: staffHeaders(resolved.jwt, resolved.facilityId, {
          "Content-Type": "application/json",
        }),
        body: JSON.stringify(sanitized),
      }
    );
  },
};
