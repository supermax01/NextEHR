import {
  AmbientExtraction,
  AuditEventRecord,
  AuditHeadAnchor,
  CareGapsResponse,
  ClinicalProposal,
  ClinicalScoresResponse,
  ClinicalWriteResponse,
  CodingPreviewResponse,
  CommitOutcome,
  CompiledChart,
  ConsentGrant,
  CreateServiceRequestsRequest,
  DemoAccountsInfo,
  HandoffSummaryResponse,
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
  PatientListEntry,
  PatientMessagesResponse,
  PilotDashboardSummary,
  ProposalKind,
  RecordAllergyRequest,
  RecordConditionRequest,
  RecordImmunizationRequest,
  RecordVitalsRequest,
  RejectProposalResponse,
  RemoteFhirStatus,
  SafetyReport,
  SafetySimulationRequest,
  SafetySimulationResponse,
  SecurityPosture,
  SendPatientMessageRequest,
  SendPatientMessageResponse,
  UpdateMedicationStatusRequest,
  ValidationResult,
  VerifiedOAuthClient,
  WorklistResponse,
  WorkspaceResponse,
} from "./types";

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function jsonReq<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const text = await res.text();
    throw new ApiError(res.status, text || `HTTP ${res.status}`);
  }
  return res.json() as Promise<T>;
}

async function textReq(url: string, init?: RequestInit): Promise<string> {
  const res = await fetch(url, init);
  if (!res.ok) {
    const text = await res.text();
    throw new ApiError(res.status, text || `HTTP ${res.status}`);
  }
  return res.text();
}

function authHeaders(jwt?: string, shareSession?: string): Record<string, string> {
  const headers: Record<string, string> = {};
  if (jwt) headers["Authorization"] = `Bearer ${jwt}`;
  if (shareSession) headers["x-share-session"] = shareSession;
  return headers;
}

export const api = {
  health: (signal?: AbortSignal) =>
    jsonReq<{
      status: string;
      version: string;
      llm_provider: string;
      data_class: string;
      remote_fhir_configured: boolean;
    }>("/api/v1/health", { signal }),

  demoAccounts: (signal?: AbortSignal) =>
    jsonReq<DemoAccountsInfo>("/api/v1/auth/demo-accounts", { signal }),

  clinicianLogin: (clinician_id: string, display_name: string | undefined, passcode: string) =>
    jsonReq<{ access_token: string; clinician_id: string; display_name: string; npi: string }>(
      "/api/v1/auth/clinician/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ clinician_id, display_name, passcode }),
      }
    ),

  patientLogin: (patient_id: string, passcode: string) =>
    jsonReq<{ access_token: string; patient_id: string; display_name: string }>(
      "/api/v1/auth/patient/login",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ patient_id, passcode }),
      }
    ),

  listPatients: (jwt?: string, signal?: AbortSignal) =>
    jsonReq<PatientListEntry[]>("/api/v1/patients", {
      headers: authHeaders(jwt),
      signal,
    }),

  getChart: (
    patientId: string,
    shareSession?: string,
    asOf?: string,
    jwt?: string,
    signal?: AbortSignal
  ) => {
    const qs = asOf ? `?as_of=${encodeURIComponent(asOf)}` : "";
    const headers = authHeaders(jwt, shareSession);
    return jsonReq<{ chart: CompiledChart; safety_findings: SafetyReport; proposals: ClinicalProposal[] }>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/chart${qs}`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal,
      }
    );
  },

  clinicianQuery: (patientId: string, query: string, clinicianJwt?: string, signal?: AbortSignal) =>
    jsonReq<{
      workspace: WorkspaceResponse;
      chart: CompiledChart;
      safety_findings: SafetyReport;
      created_proposals: ClinicalProposal[];
    }>("/api/v1/clinician/query", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify({ patient_id: patientId, query }),
      signal,
    }),

  createProposal: (
    patientId: string,
    kind: ProposalKind,
    clinicianJwt?: string,
    encounterId?: string
  ) =>
    jsonReq<ClinicalProposal>("/api/v1/clinician/proposals", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify(
        encounterId
          ? { patient_id: patientId, kind, encounter_id: encounterId }
          : { patient_id: patientId, kind }
      ),
    }),

  getWorklist: (clinicianJwt: string, signal?: AbortSignal) =>
    jsonReq<WorklistResponse>("/api/v1/clinician/worklist", {
      headers: authHeaders(clinicianJwt),
      signal,
    }),

  getCareGaps: (
    patientId: string,
    shareSession?: string,
    asOf?: string,
    jwt?: string,
    signal?: AbortSignal
  ) => {
    const qs = asOf ? `?as_of=${encodeURIComponent(asOf)}` : "";
    const headers = authHeaders(jwt, shareSession);
    return jsonReq<CareGapsResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/care-gaps${qs}`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal,
      }
    );
  },

  recordVitals: (patientId: string, body: RecordVitalsRequest, clinicianJwt: string) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/vitals`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  recordAllergy: (patientId: string, body: RecordAllergyRequest, clinicianJwt: string) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/allergies`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  recordCondition: (patientId: string, body: RecordConditionRequest, clinicianJwt: string) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/conditions`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  rejectProposal: (proposalId: string, reason: string, clinicianJwt: string) =>
    jsonReq<RejectProposalResponse>(
      `/api/v1/clinician/proposals/${encodeURIComponent(proposalId)}/reject`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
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
    stepUpToken?: string
  ) =>
    jsonReq<CommitOutcome>(
      `/api/v1/clinician/proposals/${encodeURIComponent(proposalId)}/sign`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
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
    signal?: AbortSignal
  ) => {
    const headers = authHeaders(jwt, shareSession);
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

  listAudit: (patientId: string, jwt?: string, signal?: AbortSignal) =>
    jsonReq<{
      chain_valid: boolean;
      chain_length: number;
      chain_error?: string | null;
      events: AuditEventRecord[];
    }>(`/api/v1/patient/${encodeURIComponent(patientId)}/audit`, {
      headers: authHeaders(jwt),
      signal,
    }),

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

  importBundle: (patientId: string, bundle: unknown, jwt?: string) =>
    jsonReq<{ imported_count: number }>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/import`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(jwt),
        },
        body: JSON.stringify({ bundle }),
      }
    ),

  importCcda: (patientId: string, xml: string, jwt?: string) =>
    jsonReq<{ imported_count: number; resource_counts: Record<string, number>; warnings: string[] }>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/import-ccda`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(jwt),
        },
        body: JSON.stringify({ xml }),
      }
    ),

  ambientExtract: (
    patient_id: string,
    transcript: string,
    clinicianJwt?: string,
    signal?: AbortSignal
  ) =>
    jsonReq<AmbientExtraction>("/api/v1/clinician/ambient/extract", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify({ patient_id, transcript }),
      signal,
    }),

  simulateSafety: (body: SafetySimulationRequest, clinicianJwt: string, signal?: AbortSignal) =>
    jsonReq<SafetySimulationResponse>("/api/v1/clinician/safety/simulate", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify(body),
      signal,
    }),

  transmitErx: (proposal_id: string, pharmacy_ncpdp: string, clinicianJwt?: string) =>
    jsonReq<{ external_rx_id: string; rail_name: string; status: string }>(
      "/api/v1/rails/erx/transmit",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
        body: JSON.stringify({ proposal_id, pharmacy_ncpdp }),
      }
    ),

  submitLabOrder: (patient_id: string, loinc_panels: string[], clinicianJwt?: string) =>
    jsonReq<{ order_id: string; rail_name: string; status: string }>("/api/v1/rails/labs/order", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify({ patient_id, loinc_panels }),
    }),

  pullExternalRecords: (patientId: string, jwt?: string) =>
    jsonReq<{ pulled_count: number; resource_refs: string[] }>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/pull-external-records`,
      { method: "POST", headers: authHeaders(jwt) }
    ),

  exportIpsSummary: (
    patientId: string,
    pack: "us_core" | "india_abdm" | "eu_ehds",
    jwt?: string,
    shareSession?: string,
    signal?: AbortSignal
  ) =>
    jsonReq<unknown>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/$summary?pack=${encodeURIComponent(pack)}`,
      {
        headers: authHeaders(jwt, shareSession),
        signal,
      }
    ),

  shredPatientVault: (patientId: string, patientJwt?: string) =>
    jsonReq<{ shredded: boolean; audit_chain_preserved: boolean }>(
      `/api/v1/patient/${encodeURIComponent(patientId)}/vault`,
      { method: "DELETE", headers: authHeaders(patientJwt) }
    ),

  auditAnchor: (clinicianJwt?: string, signal?: AbortSignal) =>
    jsonReq<AuditHeadAnchor>("/api/v1/audit/anchor", {
      headers: authHeaders(clinicianJwt),
      signal,
    }),

  validateFhir: (resource: unknown, jwt?: string, signal?: AbortSignal) =>
    jsonReq<ValidationResult>("/api/v1/fhir/validate", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(jwt),
      },
      body: JSON.stringify(resource),
      signal,
    }),

  pilotDashboard: (clinicianJwt?: string, signal?: AbortSignal) =>
    jsonReq<PilotDashboardSummary>("/api/v1/pilot/dashboard", {
      headers: authHeaders(clinicianJwt),
      signal,
    }),

  pilotFeedback: (
    body: {
      clinician_id: string;
      sus_score: number;
      nasa_tlx_load: number;
      notes: string;
    },
    clinicianJwt?: string
  ) =>
    jsonReq<{ feedback_id: string }>("/api/v1/pilot/feedback", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify(body),
    }),

  remoteFhirStatus: (clinicianJwt?: string, signal?: AbortSignal) =>
    jsonReq<RemoteFhirStatus>("/api/v1/fhir/remote/status", {
      headers: authHeaders(clinicianJwt),
      signal,
    }),

  remoteFhirSync: (patientId: string, clinicianJwt?: string) =>
    jsonReq<{
      synced_count: number;
      vendor: string;
      patient_id: string;
      resource_refs: string[];
    }>(`/api/v1/fhir/remote/sync/${encodeURIComponent(patientId)}`, {
      method: "POST",
      headers: authHeaders(clinicianJwt),
    }),

  remoteFhirCommit: (
    proposalId: string,
    sign_off: {
      confirmed_payload_sha256: string;
      ack_warnings_or_indeterminate: boolean;
      override_rationale: string | null;
      override_comment: string | null;
    },
    clinicianJwt?: string
  ) =>
    jsonReq<CommitOutcome>(
      `/api/v1/fhir/remote/commit/${encodeURIComponent(proposalId)}`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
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

  securityPosture: (clinicianJwt: string, signal?: AbortSignal) =>
    jsonReq<SecurityPosture>("/api/v1/system/security-posture", {
      headers: authHeaders(clinicianJwt),
      signal,
    }),

  exportCcda: (patientId: string, jwt?: string) =>
    textReq(`/api/v1/patients/${encodeURIComponent(patientId)}/export-ccda`, {
      headers: authHeaders(jwt),
    }),

  bulkExportNdjson: (clinicianJwt?: string, patientId?: string) =>
    textReq(
      patientId
        ? `/api/v1/fhir/bulk/export-ndjson?patient_id=${encodeURIComponent(patientId)}`
        : "/api/v1/fhir/bulk/export-ndjson",
      {
        headers: authHeaders(clinicianJwt),
      }
    ),

  stepUpChallenge: (proposalId: string, clinicianJwt: string) =>
    jsonReq<{
      challenge_id: string;
      nonce: string;
      proposal_id: string;
      payload_sha256: string;
      expires_at: string;
    }>("/api/v1/auth/step-up/challenge", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify({ proposal_id: proposalId }),
    }),

  stepUpVerify: (challengeId: string, nonce: string, passcode: string, clinicianJwt: string) =>
    jsonReq<{ step_up_token: string; expires_at: string }>("/api/v1/auth/step-up/verify", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify({ challenge_id: challengeId, nonce, passcode }),
    }),

  bulkImportNdjson: (ndjson: string, clinicianJwt: string) =>
    jsonReq<{ imported_count: number; patient_count: number; patient_ids: string[] }>(
      "/api/v1/fhir/bulk/import-ndjson",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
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
    clinicianJwt: string
  ) =>
    jsonReq<{ imported_count: number; patient_count: number; patient_ids: string[] }>(
      "/api/v1/fhir/bulk/pull-export",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  rotateKek: (new_kek_id: string, new_kek_secret: string, clinicianJwt: string) =>
    jsonReq<{
      previous_kek_id: string;
      active_kek_id: string;
      rotated_patients: number;
      audit_chain_valid: boolean;
    }>("/api/v1/system/rotate-kek", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify({ new_kek_id, new_kek_secret }),
    }),

  // NextEHR v0.9.0 Modern EHR Suite Endpoints
  listInBasket: (
    clinicianJwt: string,
    params?: { patientId?: string; status?: InBasketStatus },
    signal?: AbortSignal
  ) => {
    const search = new URLSearchParams();
    if (params?.patientId) search.set("patient_id", params.patientId);
    if (params?.status) search.set("status", params.status);
    const qs = search.toString();
    return jsonReq<InBasketListResponse>(
      `/api/v1/clinician/inbasket${qs ? `?${qs}` : ""}`,
      {
        headers: authHeaders(clinicianJwt),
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
    clinicianJwt: string
  ) =>
    jsonReq<InBasketItem>("/api/v1/clinician/inbasket", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...authHeaders(clinicianJwt),
      },
      body: JSON.stringify(body),
    }),

  actOnInBasketItem: (itemId: string, body: InBasketActionRequest, clinicianJwt: string) =>
    jsonReq<InBasketActionResponse>(
      `/api/v1/clinician/inbasket/${encodeURIComponent(itemId)}/action`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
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
    clinicianJwt: string
  ) =>
    jsonReq<MedicationStatusWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/medications/${encodeURIComponent(medId)}/status`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  getOrderSets: (clinicianJwt: string, signal?: AbortSignal) =>
    jsonReq<OrderSetDefinition[]>("/api/v1/clinician/order-sets", {
      headers: authHeaders(clinicianJwt),
      signal,
    }),

  createServiceRequests: (
    patientId: string,
    body: CreateServiceRequestsRequest,
    clinicianJwt: string
  ) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/service-requests`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  recordImmunization: (
    patientId: string,
    body: RecordImmunizationRequest,
    clinicianJwt: string
  ) =>
    jsonReq<ClinicalWriteResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/immunizations`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...authHeaders(clinicianJwt),
        },
        body: JSON.stringify(body),
      }
    ),

  getClinicalScores: (
    patientId: string,
    shareSession?: string,
    asOf?: string,
    jwt?: string,
    signal?: AbortSignal
  ) => {
    const qs = asOf ? `?as_of=${encodeURIComponent(asOf)}` : "";
    const headers = authHeaders(jwt, shareSession);
    return jsonReq<ClinicalScoresResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/clinical-scores${qs}`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal,
      }
    );
  },

  getCodingPreview: (patientId: string, clinicianJwt: string, signal?: AbortSignal) =>
    jsonReq<CodingPreviewResponse>(
      `/api/v1/clinician/patients/${encodeURIComponent(patientId)}/coding-preview`,
      {
        headers: authHeaders(clinicianJwt),
        signal,
      }
    ),

  getHandoffSummary: (
    patientId: string,
    shareSession?: string,
    jwt?: string,
    signal?: AbortSignal
  ) => {
    const headers = authHeaders(jwt, shareSession);
    return jsonReq<HandoffSummaryResponse>(
      `/api/v1/patients/${encodeURIComponent(patientId)}/handoff-summary`,
      {
        headers: Object.keys(headers).length > 0 ? headers : undefined,
        signal,
      }
    );
  },

  getDsiAttributes: (jwt: string, signal?: AbortSignal) =>
    jsonReq<Hti1DsiAttributesResponse>("/api/v1/system/dsi-attributes", {
      headers: authHeaders(jwt),
      signal,
    }),
};
