export type TrustTier =
  | "clinician_verified_ehr"
  | "patient_device_structured"
  | "patient_self_reported"
  | "external_agent_logged";

export type SafetySeverity = "pass" | "info" | "warn" | "indeterminate" | "block";

export type AllergyStatus = "known_allergies" | "nkda_documented" | "unknown_no_data";

export interface ProvenanceRef {
  resource_type: string;
  resource_id: string;
  version_id: string;
  content_sha256: string;
  source_system: string;
  fetched_at: string;
  recorded_at: string;
  effective_time?: string | null;
  trust_tier: TrustTier;
}

export interface CompiledAllergy {
  substance: string;
  rxnorm_code?: string | null;
  reaction?: string | null;
  criticality: string;
  verification_status: string;
  is_uncoded: boolean;
  provenance: ProvenanceRef;
}

export interface CompiledMedication {
  medication_name: string;
  rxnorm_code?: string | null;
  dose_mg?: number | null;
  daily_frequency?: number | null;
  sig_text: string;
  status: string;
  is_uncoded: boolean;
  primary_trust_tier: TrustTier;
  provenances: ProvenanceRef[];
}

export interface CompiledCondition {
  display: string;
  code?: string | null;
  clinical_status: string;
  provenances: ProvenanceRef[];
}

export interface LabPoint {
  value: number;
  unit: string;
  raw_value: number;
  raw_unit: string;
  effective_time: string;
  trust_tier: TrustTier;
  provenance: ProvenanceRef;
}

export interface CompiledLabTrend {
  loinc: string;
  display: string;
  kind: string;
  canonical_unit: string;
  latest_verified?: LabPoint | null;
  latest_any?: LabPoint | null;
  delta_from_previous?: number | null;
  is_abnormal: boolean;
  points: LabPoint[];
}

export interface SafetyBanner {
  patient_id: string;
  patient_name: string;
  birth_date?: string | null;
  age_years?: number | null;
  code_status: string;
  allergy_status: AllergyStatus;
  allergies: CompiledAllergy[];
  verified_egfr?: number | null;
  verified_crcl?: number | null;
  verified_weight_kg?: number | null;
  verified_scr_mg_dl?: number | null;
  pregnancy_indicator?: boolean;
  hepatic_impairment_indicator?: boolean;
  lactation_indicator?: boolean;
  completeness: "complete" | "partial_record_withheld";
}

export interface CompiledPgxMarker {
  gene: string;
  phenotype: string;
  loinc?: string | null;
  trust_tier: TrustTier;
  provenance: ProvenanceRef;
}

export interface CompiledChart {
  patient_id: string;
  as_of: string;
  completeness: "complete" | "partial_record_withheld";
  notices: { code: string; text: string }[];
  safety_banner: SafetyBanner;
  active_medications: CompiledMedication[];
  stopped_medications: CompiledMedication[];
  conditions: CompiledCondition[];
  lab_trends: CompiledLabTrend[];
  contradiction_flags: { code: string; summary: string; references: string[] }[];
  unprocessed_quarantine: { resource_type: string; resource_id: string; detail: string }[];
  safety_readset_sha256: string;
  terminology_sha256?: string;
  pgx_markers?: CompiledPgxMarker[];
}

export interface SafetyFinding {
  rule_id: string;
  severity: SafetySeverity;
  title: string;
  rationale: string;
  evidence_refs: string[];
}

export interface SafetyReport {
  policy_engine_version: string;
  overall_severity: SafetySeverity;
  findings: SafetyFinding[];
}

export type ProposalKind =
  | {
      kind: "draft_note";
      title: string;
      note_text: string;
      assessment_summary: string;
    }
  | {
      kind: "pended_draft_order";
      medication_name: string;
      rxnorm_code?: string | null;
      dose_mg?: number | null;
      daily_frequency?: number | null;
      sig: string;
      fhir_status: string;
      transmitted_to_pharmacy: boolean;
    };

export type CommitOutcome =
  | {
      mode: "committed_atomic";
      resource_type: string;
      resource_id: string;
      version_id: string;
      audit_id: string;
    }
  | { mode: "pended_ehr_draft"; external_id: string }
  | { mode: "unknown_outcome"; intent_id: string };

export interface ClinicalProposal {
  proposal_id: string;
  patient_id: string;
  encounter_id: string;
  kind: ProposalKind;
  payload_sha256: string;
  base_safety_readset_sha256: string;
  policy_engine_version: string;
  safety_report: SafetyReport;
  created_at: string;
  expires_at: string;
  status: "pending_review" | "committed" | "rejected" | "expired";
  commit_outcome?: CommitOutcome | null;
  signed_by_clinician_id?: string | null;
  signed_by_name?: string | null;
  override_rationale?: string | null;
  override_comment?: string | null;
}

export interface RemoteFhirStatus {
  configured: boolean;
  vendor?: string;
  base_url?: string;
  capabilities?: {
    supports_atomic_transaction: boolean;
    supports_client_provenance: boolean;
    pended_draft_only_orders: boolean;
  };
}

export interface DemoAccountsInfo {
  enabled: boolean;
  clinicians: { clinician_id: string; display_name: string; npi: string }[];
  patients: { patient_id: string; display_name: string }[];
}

export interface CardRef {
  card_type:
    | "lab_trend_card"
    | "medication_timeline_card"
    | "problem_summary_card"
    | "safety_findings_card"
    | "draft_note_card"
    | "pended_draft_order_card";
  focus_codes: string[];
  title: string;
}

export interface WorkspaceResponse {
  direct_answer: {
    narrative: string;
    verified_citations: string[];
    flagged_unverified_count: number;
  };
  cards: CardRef[];
  created_proposal_ids: string[];
}

export interface PatientListEntry {
  patient_id: string;
  display_name: string;
  resource_count: number;
}

export interface ConsentGrant {
  grant_id: string;
  patient_id: string;
  client_name: string;
  allowed_sensitivities: string[];
  allow_unstructured_notes: boolean;
  allow_patient_observation_write: boolean;
  created_at: string;
  expires_at: string;
  revoked_at?: string | null;
}

export interface AuditEventRecord {
  seq_id: number;
  audit_id: string;
  actor_kind: string;
  actor_id: string;
  action: string;
  resource_refs: string[];
  payload_sha256: string;
  entry_hmac: string;
  created_at: string;
}

export interface ExtractedOrderReadBack {
  medication_name: string;
  rxnorm_code?: string | null;
  dose_mg?: number | null;
  unit: string;
  daily_frequency?: number | null;
  sig: string;
  read_back_summary: string;
  requires_explicit_readback_confirm: boolean;
}

export interface AmbientExtraction {
  transcript: string;
  all_party_consent_notice: string;
  soap_draft: {
    title: string;
    note_text: string;
    assessment_summary: string;
  };
  extracted_orders: ExtractedOrderReadBack[];
}

export interface PilotDashboardSummary {
  total_queries: number;
  avg_latency_ms: number;
  total_proposals: number;
  committed_proposals: number;
  alert_counts: Record<string, number>;
  override_counts: Record<string, number>;
  feedback_count: number;
  avg_sus_score?: number | null;
  avg_nasa_tlx?: number | null;
}

export interface AuditHeadAnchor {
  seq_id: number;
  latest_audit_id: string;
  chain_head_hmac: string;
  chain_length: number;
  anchored_at: string;
  anchor_signature: string;
}

export interface ValidationResult {
  valid: boolean;
  profile: string;
  resource_type: string;
  issues: { path: string; code: string; severity: "error" | "warning"; message: string }[];
}

export interface VerifiedOAuthClient {
  client_id: string;
  client_name: string;
  client_uri?: string | null;
  redirect_uri: string;
  is_cimd: boolean;
  is_localhost_redirect: boolean;
}

export interface SecurityPosture {
  version: string;
  data_class: string;
  active_kek_id: string;
  terminology_manifest: {
    pack_id: string;
    version: string;
    dataset_sha256: string;
    drug_count: number;
    combo_count: number;
    analyte_count: number;
  };
  audit_chain_valid: boolean;
  audit_chain_length: number;
}

export type OrganLens = "all" | "renal" | "anticoag_heme" | "metabolic" | "electrolytes_vitals";

export type PendedDraftOrderKind = Extract<ProposalKind, { kind: "pended_draft_order" }>;

export interface SafetySimulationRequest {
  patient_id: string;
  medication_name: string;
  rxnorm_code?: string | null;
  dose_mg?: number | null;
  daily_frequency?: number | null;
  sig?: string | null;
}

export interface SafetySimulationResponse {
  patient_id: string;
  simulation_only: boolean;
  evaluated_at: string;
  safety_report: SafetyReport;
  safety_readset_sha256: string;
  terminology_sha256: string;
  completeness: "complete" | "partial_record_withheld";
  notices: { code: string; text: string }[];
}
