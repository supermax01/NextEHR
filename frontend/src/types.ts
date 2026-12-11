export type TrustTier =
  | "clinician_verified_ehr"
  | "patient_device_structured"
  | "patient_self_reported"
  | "external_agent_logged";

export type SafetySeverity = "pass" | "info" | "warn" | "indeterminate" | "block";

export type AllergyStatus = "known_allergies" | "nkda_documented" | "unknown_no_data";

export type AnalyteKind =
  | "creatinine"
  | "egfr"
  | "hba1c"
  | "potassium"
  | "sodium"
  | "platelets"
  | "inr"
  | "glucose"
  | "weight"
  | "systolic_bp"
  | "diastolic_bp"
  | "hiv_viral_load"
  | "beta_hcg"
  | "alt"
  | "ast"
  | "bilirubin"
  | "heart_rate"
  | "spo2"
  | "temperature";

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
  status_reason?: string | null;
  hold_resume_date?: string | null;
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
  biological_sex?: "female" | "male" | null;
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

export interface CompiledEncounter {
  id: string;
  class_display: string;
  reason: string;
  period_start?: string | null;
  status: string;
  provenance: ProvenanceRef;
  period_end?: string | null;
  type_display?: string | null;
  practitioner?: string | null;
}

export interface CompiledDocument {
  id: string;
  title: string;
  text_preview: string;
  created_at: string;
  provenance: ProvenanceRef;
  body_text?: string | null;
  author?: string | null;
  encounter_id?: string | null;
  doc_type?: string | null;
}

export interface CompiledImmunization {
  id: string;
  vaccine_display: string;
  cvx_code?: string | null;
  status: string;
  occurrence_time?: string | null;
  lot_number?: string | null;
  performer?: string | null;
  trust_tier: TrustTier;
  provenance: ProvenanceRef;
}

export interface CompiledServiceRequest {
  id: string;
  category: string;
  code?: string | null;
  code_system?: string | null;
  display: string;
  status: string;
  intent: string;
  priority: string;
  authored_on?: string | null;
  reason_text?: string | null;
  requester?: string | null;
  order_set_id?: string | null;
  trust_tier: TrustTier;
  provenance: ProvenanceRef;
}

export type ChartCompleteness = "complete" | "partial_record_withheld";

export interface CompiledChart {
  patient_id: string;
  as_of: string;
  completeness: ChartCompleteness;
  notices: { code: string; text: string }[];
  safety_banner: SafetyBanner;
  active_medications: CompiledMedication[];
  stopped_medications: CompiledMedication[];
  conditions: CompiledCondition[];
  lab_trends: CompiledLabTrend[];
  encounters: CompiledEncounter[];
  documents: CompiledDocument[];
  contradiction_flags: { code: string; summary: string; references: string[] }[];
  unprocessed_quarantine: { resource_type: string; resource_id: string; detail: string }[];
  safety_readset_sha256: string;
  terminology_sha256?: string;
  pgx_markers?: CompiledPgxMarker[];
  immunizations?: CompiledImmunization[];
  service_requests?: CompiledServiceRequest[];
  demographics?: CompiledDemographicsExt | null;
  smoking_status?: CompiledSmokingStatus | null;
  family_history?: CompiledFamilyMemberHistory[];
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
  rejected_by_clinician_id?: string | null;
  rejected_by_name?: string | null;
  rejected_at?: string | null;
  rejection_reason?: string | null;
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

export interface DemoStaffPreset {
  clinician_id: string;
  user_id?: string;
  display_name: string;
  role: StaffRole;
  npi?: string | null;
  facility_id: string;
  facilities?: string[];
  login_pin?: string;
  step_up_pin?: string;
  permissions?: Permission[];
}

export interface DemoAccountsInfo {
  enabled: boolean;
  clinicians: {
    clinician_id: string;
    display_name: string;
    npi: string;
    role?: StaffRole;
    facility_id?: string;
    facilities?: string[];
    login_pin?: string;
    step_up_pin?: string;
  }[];
  patients: { patient_id: string; display_name: string }[];
  staff_presets?: DemoStaffPreset[];
  facilities?: FacilityRecord[];
}

export type DemoAccountsResponse = DemoAccountsInfo;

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
  db_engine?: DbEngineKind | (string & {});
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

export type CareGapPriority = "critical" | "watch" | "routine";

export type CareGapAction =
  | "simulate"
  | "order_labs"
  | "record_vitals"
  | "document_allergy"
  | "review_meds"
  | "draft_note"
  | "immunize";

export interface CareGapItem {
  gap_id: string;
  priority: CareGapPriority;
  title: string;
  rationale: string;
  action_kind: CareGapAction;
  action_label: string;
  evidence_refs: string[];
  last_observed_at?: string | null;
}

export interface CareGapCounts {
  critical: number;
  watch: number;
  routine: number;
}

export interface CareGapsResponse {
  patient_id: string;
  as_of: string;
  care_gaps: CareGapItem[];
  counts: CareGapCounts;
  overall_severity: SafetySeverity;
  safety_readset_sha256: string;
  completeness: "complete" | "partial_record_withheld";
  read_only: boolean;
}

export interface VitalReading {
  value: number;
  unit: string;
  effective_time: string;
  verified: boolean;
  citation: string;
}

export interface LatestVitals {
  systolic_bp?: VitalReading | null;
  diastolic_bp?: VitalReading | null;
  heart_rate?: VitalReading | null;
  spo2?: VitalReading | null;
  temperature?: VitalReading | null;
  weight?: VitalReading | null;
}

export interface WorklistRow {
  patient_id: string;
  display_name: string;
  age_years?: number | null;
  biological_sex?: "female" | "male" | null;
  code_status: string;
  allergy_status: AllergyStatus;
  allergy_count: number;
  overall_severity: SafetySeverity;
  block_count: number;
  pending_proposals: number;
  pending_block_proposals: number;
  care_gap_counts: CareGapCounts;
  top_care_gaps: CareGapItem[];
  verified_egfr?: number | null;
  latest_vitals: LatestVitals;
  last_encounter?: CompiledEncounter | null;
  active_problem_count: number;
  active_medication_count: number;
  pgx_flags: string[];
  completeness: "complete" | "partial_record_withheld";
  safety_readset_sha256: string;
}

export interface WorklistResponse {
  generated_at: string;
  rows: WorklistRow[];
}

export interface RecordVitalsRequest {
  systolic_bp?: number | null;
  diastolic_bp?: number | null;
  heart_rate?: number | null;
  spo2?: number | null;
  temperature?: number | null;
  temperature_unit?: "C" | "F";
  weight_kg?: number | null;
  effective_time?: string | null;
}

export type RecordAllergyRequest =
  | { nkda: true }
  | {
      nkda?: false;
      substance: string;
      rxnorm_code?: string | null;
      reaction?: string | null;
      criticality?: "low" | "high" | "unable-to-assess";
    };

export interface RecordConditionRequest {
  display: string;
  snomed_code?: string | null;
  clinical_status?: "active" | "resolved" | "inactive";
  onset_date?: string | null;
}

export interface ClinicalWriteResponse {
  patient_id: string;
  written_refs: string[];
  audit_id: string;
  chart: CompiledChart;
  safety_report: SafetyReport;
  care_gaps: CareGapItem[];
  proposals: ClinicalProposal[];
}

export interface RejectProposalResponse {
  proposal: ClinicalProposal;
  chart: CompiledChart;
  safety_report: SafetyReport;
  care_gaps: CareGapItem[];
  proposals: ClinicalProposal[];
}

export interface AssistantTurn {
  id: string;
  patient_id: string;
  query: string;
  workspace: WorkspaceResponse;
  asked_at: string;
}

// ===========================================================================
// NextEHR Modern EHR Clinical & Regulatory Contracts (v0.9+)
// ===========================================================================

export type DataClass = "synthetic_only" | "live_phi";

export interface RedFlagAssessment {
  triggered: boolean;
  category?: string | null;
  emergency_banner: string;
}

export interface TerminologyManifest {
  pack_id: string;
  version: string;
  dataset_sha256: string;
  drug_count: number;
  combo_count: number;
  analyte_count: number;
}

// 1. In Basket & Patient Messaging
export type InBasketCategory = "lab_result" | "rx_refill" | "patient_message";

export type InBasketPriority = "routine" | "urgent" | "stat";

export type InBasketStatus = "unread" | "acknowledged" | "resolved";

export interface InBasketRefillCandidate {
  medication_name: string;
  rxnorm_code?: string | null;
  dose_mg?: number | null;
  daily_frequency?: number | null;
  sig: string;
}

export interface InBasketReply {
  reply_id: string;
  author_kind: string;
  author_display: string;
  body: string;
  created_at: string;
}

export interface InBasketItem {
  item_id: string;
  patient_id: string;
  patient_name: string;
  category: InBasketCategory;
  priority: InBasketPriority;
  status: InBasketStatus;
  subject: string;
  body: string;
  created_at: string;
  updated_at: string;
  lab_citation?: string | null;
  refill_candidate?: InBasketRefillCandidate | null;
  red_flag?: RedFlagAssessment | null;
  replies: InBasketReply[];
  acknowledged_by?: string | null;
  resolved_by?: string | null;
  staged_proposal_id?: string | null;
  lexicon_version: string;
}

export interface InBasketCounts {
  unread: number;
  stat_unread: number;
  total_open: number;
}

export interface InBasketListResponse {
  generated_at: string;
  counts: InBasketCounts;
  items: InBasketItem[];
}

export type InBasketActionKind = "acknowledge" | "reply" | "resolve" | "stage_refill";

export interface InBasketActionRequest {
  action: InBasketActionKind;
  reply_body?: string | null;
  note?: string | null;
}

export interface InBasketActionResponse {
  item: InBasketItem;
  staged_proposal?: ClinicalProposal | null;
  audit_id?: string | null;
}

export interface PatientMessagesResponse {
  patient_id: string;
  emergency_disclaimer: string;
  messages: InBasketItem[];
}

export interface SendPatientMessageRequest {
  subject: string;
  body: string;
}

export interface SendPatientMessageResponse {
  item: InBasketItem;
  red_flag: RedFlagAssessment;
  emergency_disclaimer: string;
}

// 2. Medication Lifecycle & Reconciliation
export interface DiscontinuationHazard {
  rule_id: string;
  severity: string;
  title: string;
  rationale: string;
  evidence_refs: string[];
}

export interface UpdateMedicationStatusRequest {
  status: "stopped" | "on-hold";
  reason: string;
  status_reason_code?: string | null;
  hold_resume_date?: string | null;
  expected_readset_sha256?: string | null;
  acknowledge_withdrawal_risk?: boolean;
}

export interface MedicationStatusWriteResponse {
  patient_id: string;
  written_refs: string[];
  audit_id: string;
  pharmacy_notice: string;
  discontinuation_hazards: DiscontinuationHazard[];
  chart: CompiledChart;
  safety_report: SafetyReport;
  care_gaps: CareGapItem[];
  proposals: ClinicalProposal[];
}

// 3. SmartSets & Non-Medication CPOE (ServiceRequest)
export interface OrderSetServiceItem {
  item_id: string;
  category: string;
  code: string;
  code_system: string;
  display: string;
  default_priority: string;
  reason_text: string;
  default_selected: boolean;
}

export interface OrderSetMedCandidate {
  item_id: string;
  medication_name: string;
  rxnorm_code: string;
  dose_mg: number;
  daily_frequency: number;
  sig: string;
  clinical_note: string;
  default_selected: boolean;
}

export interface OrderSetDefinition {
  order_set_id: string;
  title: string;
  specialty: string;
  description: string;
  version: string;
  clinical_owner: string;
  last_reviewed: string;
  review_due: string;
  guideline_citation: string;
  service_items: OrderSetServiceItem[];
  medication_candidates: OrderSetMedCandidate[];
}

export interface ServiceRequestOrderItemRequest {
  category: string;
  code?: string | null;
  code_system?: string | null;
  display: string;
  priority?: string | null;
  reason_text?: string | null;
}

export interface CreateServiceRequestsRequest {
  orders: ServiceRequestOrderItemRequest[];
  order_set_id?: string | null;
  allow_duplicate?: boolean;
}

// 4. Clinical Risk Calculators & Immunizations
export interface ScoreComponent {
  label: string;
  points: number;
  status: string;
  detail?: string | null;
  evidence_refs: string[];
}

export interface Cha2ds2VascResult {
  applicable: boolean;
  cha2ds2_vasc_score: number;
  cha2ds2_va_score: number;
  risk_tier: string;
  anticoagulation_recommendation: string;
  components: ScoreComponent[];
  unscored_hints: string[];
}

export interface HasBledResult {
  applicable: boolean;
  known_score: number;
  max_possible_with_unknowns: number;
  high_bleeding_risk: boolean;
  components: ScoreComponent[];
  unknown_components: string[];
}

export interface KdigoCkdResult {
  g_stage?: string | null;
  a_stage: string;
  verified_egfr?: number | null;
  chronicity_confirmed: boolean;
  chronicity_note: string;
  problem_list_discordance?: string | null;
  evidence_refs: string[];
}

export interface RenalDosingDivergenceResult {
  ckd_epi_2021_egfr?: number | null;
  cockcroft_gault_crcl?: number | null;
  weight_basis: string;
  divergence_ml_min?: number | null;
  dosing_divergence_alert: boolean;
  clinical_note: string;
  evidence_refs: string[];
}

export interface GdmtPillarStatus {
  pillar_id: string;
  pillar_label: string;
  active: boolean;
  active_medication?: string | null;
  current_daily_dose_mg?: number | null;
  target_daily_dose_mg?: number | null;
  at_target_dose: boolean;
  eligibility_note: string;
  evidence_refs: string[];
}

export interface HfrefGdmtResult {
  applicable: boolean;
  verified_lvef_percent?: number | null;
  active_pillars: number;
  total_pillars: number;
  pillars: GdmtPillarStatus[];
  summary: string;
}

export interface ImmunizationAdvisory {
  advisory_id: string;
  vaccine_group: string;
  status: string;
  headline: string;
  guideline_source: string;
  recommended_cvx?: string | null;
  recommended_display?: string | null;
  evidence_refs: string[];
}

export interface ClinicalScoresResponse {
  patient_id: string;
  as_of: string;
  completeness: ChartCompleteness;
  restricted_records_notice?: string | null;
  verified_inputs_only: boolean;
  unverified_exclusions_note?: string | null;
  cha2ds2_vasc: Cha2ds2VascResult;
  has_bled: HasBledResult;
  kdigo_ckd: KdigoCkdResult;
  renal_divergence: RenalDosingDivergenceResult;
  hfref_gdmt: HfrefGdmtResult;
  immunization_advisories: ImmunizationAdvisory[];
}

export interface RecordImmunizationRequest {
  vaccine_display: string;
  cvx_code?: string | null;
  occurrence_date?: string | null;
  lot_number?: string | null;
}

// 5. E/M MDM Coding, ICD-10-CM Mapping & Prior Auth Readiness
export interface MdmElementAssessment {
  element: string;
  level: string;
  rationale: string;
  evidence_refs: string[];
}

export interface MdmLevelPreview {
  suggested_cpt: string;
  mdm_complexity: string;
  time_alternative_threshold: string;
  g2211_complexity_eligible: boolean;
  g2211_rationale: string;
  compliance_disclaimer: string;
  elements: MdmElementAssessment[];
}

export interface MappedIcd10Diagnosis {
  condition_display: string;
  snomed_code?: string | null;
  icd10_code: string;
  icd10_description: string;
  mapping_rule: string;
  part2_tpo_consent_required: boolean;
  coding_warning?: string | null;
  evidence_refs: string[];
}

export interface PriorAuthCriterion {
  label: string;
  satisfied: boolean;
  detail: string;
  evidence_refs: string[];
}

export interface PriorAuthPacket {
  packet_id: string;
  medication_or_service: string;
  rxnorm_or_code: string;
  indication_icd10: string[];
  readiness_status: string;
  clinical_justification: string;
  criteria: PriorAuthCriterion[];
  missing_actions: string[];
}

export interface CodingPreviewResponse {
  patient_id: string;
  generated_at: string;
  completeness: ChartCompleteness;
  non_billing_attestation_notice: string;
  mdm: MdmLevelPreview;
  diagnoses: MappedIcd10Diagnosis[];
  status_z_codes: MappedIcd10Diagnosis[];
  prior_auth_packets: PriorAuthPacket[];
}

// 6. Clinician I-PASS Handoff & Patient After-Visit Summary (AVS)
export type HandoffAudience = "clinician" | "clinician_share" | "patient";

export type IpassSeverity = "stable" | "watcher" | "unstable";

export interface IpassHandoff {
  illness_severity: IpassSeverity;
  severity_rationale: string;
  patient_summary: string;
  action_list: string[];
  situation_awareness_and_contingencies: string[];
  synthesis_citations: string[];
}

export interface AvsMedicationItem {
  medication_name: string;
  instructions: string;
  status: string;
  change_note?: string | null;
  citation?: string | null;
}

export interface AvsOrderItem {
  category: string;
  display: string;
  priority: string;
  status: string;
  citation: string;
}

export interface AvsImmunizationItem {
  vaccine_display: string;
  date_display: string;
  status: string;
  citation: string;
}

export interface PatientAvs {
  plain_language_overview: string;
  active_medications: AvsMedicationItem[];
  changed_or_stopped_medications: AvsMedicationItem[];
  pharmacy_cancellation_notice?: string | null;
  pending_tests_and_referrals: AvsOrderItem[];
  immunizations: AvsImmunizationItem[];
  patient_action_items: string[];
  return_precautions: string[];
}

export interface HandoffSummaryResponse {
  patient_id: string;
  audience: HandoffAudience;
  generated_at: string;
  completeness: ChartCompleteness;
  privacy_notice?: string | null;
  ipass?: IpassHandoff | null;
  patient_avs: PatientAvs;
}

// 7. ONC HTI-1 (45 CFR 170.315(b)(11)) DSI Source Attributes
export type DsiKind = "evidence_based" | "predictive_generative";

export interface DsiRiskManagementSummary {
  validity_and_testing: string;
  fairness_and_equity: string;
  safety_and_human_gate: string;
  security_and_privacy: string;
  governance_and_review_cadence: string;
}

export interface DsiInterventionCard {
  dsi_id: string;
  title: string;
  kind: DsiKind;
  version: string;
  developer_and_funding: string;
  intended_use: string;
  target_population: string;
  out_of_scope_and_cautions: string[];
  bibliographic_citations: string[];
  input_data_and_trust_boundary: string;
  output_and_fda_cds_posture: string;
  risk_management: DsiRiskManagementSummary;
}

export interface ContentGovernanceVersion {
  artifact_id: string;
  title: string;
  version: string;
  clinical_owner: string;
  source_effective_date: string;
}

export interface Hti1DsiAttributesResponse {
  schema_statement: string;
  regulatory_note: string;
  runtime_version: string;
  policy_engine_version: string;
  terminology_manifest: TerminologyManifest;
  active_llm_provider: string;
  llm_baa_eligible: boolean;
  data_class: DataClass;
  content_governance: ContentGovernanceVersion[];
  interventions: DsiInterventionCard[];
}

// ===========================================================================
// NextEHR v1.0.0 — Standard EHR, Dual-Engine PostgreSQL 16 & RBAC Contracts
// ===========================================================================

export type DbEngineKind = "sqlite" | "postgres";

export interface AsrStatusInfo {
  provider: string;
  mode: string;
  model: string;
  base_url?: string | null;
  baa_eligible: boolean;
  live_audio_configured: boolean;
  max_upload_bytes: number;
}

export interface HealthResponse {
  status: string;
  version: string;
  db_engine?: DbEngineKind | (string & {});
  llm_provider: string;
  asr_provider?: string;
  asr_live_audio_configured?: boolean;
  data_class: DataClass | (string & {});
  remote_fhir_configured: boolean;
}

// 1. Deterministic RBAC, Multi-Facility ABAC, Auth & Step-Up
export type StaffRole = "physician" | "nurse_ma" | "front_desk" | "admin";

export type Permission =
  | "view_demographics"
  | "edit_demographics"
  | "manage_appointments"
  | "view_clinical_chart"
  | "sign_encounter_note"
  | "place_orders"
  | "prescribe_meds"
  | "enter_external_results"
  | "amend_chart"
  | "manage_billing"
  | "run_cohort_query"
  | "manage_admin"
  | "shred_vault"
  | "manage_consent";

export type V10ApiErrorCode =
  | "insufficient_role_permission"
  | "facility_not_permitted"
  | "slot_conflict"
  | "sensitive_code_cohort_unsupported"
  | "part2_tpo_consent_required"
  | "kek_not_provisioned"
  | "patient_vault_shredded"
  | "x12_invalid_identifier";

export interface ClinicianLoginResponse {
  access_token: string;
  token_type?: string;
  clinician_id: string;
  actor_id?: string;
  display_name: string;
  npi: string;
  role?: StaffRole;
  facility_id?: string;
  permitted_facilities?: string[];
  facilities?: string[];
  permissions?: Permission[];
}

export interface ClinicianMcpTokenResponse {
  access_token: string;
  mcp_token?: string;
  token_type?: string;
  audience?: string;
  aud?: string;
  role?: StaffRole;
  clinician_id?: string;
  facility_id?: string;
  expires_in?: number;
  expires_at?: string;
}

export type StepUpActionScope =
  | "proposal_override"
  | "rotate_kek"
  | "admin_shred"
  | "bulk_fhir";

export interface StepUpChallengeRequest {
  proposal_id?: string | null;
  action?: StepUpActionScope | (string & {}) | null;
  target_id?: string | null;
}

export interface StepUpChallengeResponse {
  challenge_id: string;
  nonce: string;
  proposal_id: string;
  action?: string | null;
  action_scope?: string | null;
  target_id?: string | null;
  payload_sha256: string;
  expires_at: string;
}

export interface StepUpVerifyResponse {
  step_up_token: string;
  expires_at: string;
}

export interface PilotRotateKekRequest {
  new_kek_id: string;
}

export interface PilotRotateKekResponse {
  previous_kek_id: string;
  active_kek_id: string;
  rotated_patients: number;
  audit_chain_valid: boolean;
}

export type AdminShredReasonCode =
  | "duplicate_registration"
  | "test_record"
  | "verified_patient_request";

export interface AdminShredRequest {
  confirm_patient_id: string;
  reason_code: AdminShredReasonCode | (string & {});
  second_approver_step_up: string;
}

export interface AdminShredResponse {
  shredded: boolean;
  patient_id: string;
  shredded_by?: string;
  second_approver?: string;
  reason_code?: string;
  legal_hold_tombstones_retained?: number;
  audit_chain_preserved: boolean;
  audit_id?: string;
}

export interface SchemaMigrationRecord {
  version: string;
  description: string;
  applied_at: string;
  checksum_sha256: string;
}

export interface DbEngineStatus {
  engine: DbEngineKind | (string & {});
  engine_version: string;
  migrations: SchemaMigrationRecord[];
  search_index_row_count: number;
  facility_count: number;
  active_kek_id: string;
}

export type DbStatusResponse = DbEngineStatus;
export type DbEngineStatusResponse = DbEngineStatus;

export interface FacilityRecord {
  facility_id: string;
  name: string;
  npi: string;
  pos_code: string;
  address_line: string;
  city: string;
  state: string;
  postal_code: string;
  phone: string;
  active: boolean;
  created_at: string;
}

export interface CreateFacilityRequest {
  facility_id?: string | null;
  name: string;
  npi: string;
  pos_code?: string;
  address_line: string;
  city: string;
  state: string;
  postal_code: string;
  phone: string;
}

export interface RbacRoleMatrixEntry {
  role: StaffRole;
  label: string;
  permissions: Permission[];
}

export interface RbacMatrixResponse {
  roles: RbacRoleMatrixEntry[];
  all_permissions: Permission[];
}

export interface RbacDeniedBody {
  error: V10ApiErrorCode | (string & {});
  required_permission?: Permission | string;
  facility_id?: string;
  actor_role: StaffRole | string;
  message?: string;
}

// 2. Clinic Scheduling & Visit Start
export type AppointmentStatus =
  | "requested"
  | "scheduled"
  | "checked_in"
  | "roomed"
  | "in_progress"
  | "completed"
  | "cancelled"
  | "no_show";

export interface AppointmentRecord {
  appointment_id: string;
  patient_id: string;
  patient_name: string;
  clinician_id: string;
  clinician_name: string;
  facility_id: string;
  start_at: string;
  end_at: string;
  duration_minutes: number;
  status: AppointmentStatus;
  appointment_type: string;
  /** Masked to `null` for callers without `view_clinical_chart` (`front_desk`, `admin`). */
  reason?: string | null;
  notes?: string | null;
  is_part2_service?: boolean;
  encounter_id?: string | null;
  created_at: string;
  updated_at: string;
}

export interface AppointmentListQuery {
  facility_id?: string;
  clinician_id?: string;
  patient_id?: string;
  date?: string;
}

export interface CreateAppointmentRequest {
  patient_id: string;
  clinician_id?: string | null;
  facility_id?: string | null;
  start_at: string;
  duration_minutes: number;
  appointment_type: string;
  reason?: string | null;
  notes?: string | null;
  is_part2_service?: boolean;
  status?: AppointmentStatus;
}

export interface UpdateAppointmentStatusRequest {
  status: AppointmentStatus;
  notes?: string | null;
}

export interface PatientAppointmentRequest {
  facility_id?: string | null;
  preferred_clinician_id?: string | null;
  clinician_id?: string | null;
  preferred_start_at: string;
  duration_minutes?: number | null;
  appointment_type?: string | null;
  reason?: string;
}

export interface StartVisitResponse {
  appointment: AppointmentRecord;
  encounter_id: string;
  created: boolean;
  already_started: boolean;
  chart: CompiledChart;
}

// 3. Patient Registration, USCDI Demographics, Insurance Coverage, Smoking & Family History
export interface CompiledDemographicsExt {
  mrn?: string | null;
  preferred_language?: string | null;
  race_text?: string | null;
  ethnicity_text?: string | null;
  phone?: string | null;
  email?: string | null;
  address_line?: string | null;
  city?: string | null;
  state?: string | null;
  postal_code?: string | null;
  patient_version_id: string;
}

export type SmokingSnomedCode =
  | "266919005"
  | "8517006"
  | "449868002"
  | "428041000124106"
  | "77176002"
  | "266927001";

export interface SmokingStatusInput {
  snomed_code: SmokingSnomedCode | (string & {});
  display?: string | null;
  effective_time?: string | null;
}

export interface CompiledSmokingStatus {
  snomed_code: string;
  display: string;
  recorded_at: string;
  provenance: ProvenanceRef;
}

export interface CompiledFamilyMemberHistory {
  id: string;
  relationship_code: string;
  relationship_display: string;
  condition_display: string;
  snomed_code?: string | null;
  onset_age_years?: number | null;
  deceased: boolean;
  provenance: ProvenanceRef;
}

export type FamilyHistoryRecord = CompiledFamilyMemberHistory;

export interface CreateFamilyHistoryRequest {
  relationship_code: string;
  relationship_display: string;
  condition_display: string;
  snomed_code?: string | null;
  onset_age_years?: number | null;
  deceased?: boolean;
}

export type RecordFamilyHistoryRequest = CreateFamilyHistoryRequest;

export interface FamilyHistoryWriteResponse {
  patient_id: string;
  family_history_id: string;
  chart: CompiledChart;
  audit_id: string;
}

export type SubscriberRelationship = "self" | "spouse" | "child" | "other";

export interface CoverageRecord {
  coverage_id: string;
  patient_id: string;
  priority_order: number;
  status: "active" | "cancelled" | (string & {});
  payer_id: string;
  payer_name: string;
  plan_name: string;
  member_id: string;
  group_number?: string | null;
  subscriber_name: string;
  subscriber_relationship: SubscriberRelationship | (string & {});
  copay_cents?: number | null;
  created_at: string;
  updated_at: string;
}

export interface CreateCoverageRequest {
  priority_order: number;
  payer_id: string;
  payer_name: string;
  plan_name: string;
  member_id: string;
  group_number?: string | null;
  subscriber_name: string;
  subscriber_relationship: SubscriberRelationship | (string & {});
  copay_cents?: number | null;
}

export type CreateCoverageInput = CreateCoverageRequest;

export interface PatientRegistrationRequest {
  given_name: string;
  family_name: string;
  birth_date: string;
  gender: "female" | "male" | "other" | "unknown" | (string & {});
  code_status?: string | null;
  mrn?: string | null;
  preferred_language?: string | null;
  race_text?: string | null;
  ethnicity_text?: string | null;
  phone?: string | null;
  email?: string | null;
  address_line?: string | null;
  city?: string | null;
  state?: string | null;
  postal_code?: string | null;
  smoking_snomed_code?: SmokingSnomedCode | (string & {}) | null;
  initial_coverage?: CreateCoverageRequest | null;
  portal_passcode?: string | null;
}

export type RegisterPatientRequest = PatientRegistrationRequest;

export interface PatientRegistrationResponse {
  patient_id: string;
  display_name?: string;
  mrn: string;
  patient_version_id?: string;
  active_kek_id?: string;
  default_consent_posture?: string;
  coverage?: CoverageRecord | null;
  coverage_id?: string | null;
  smoking_observation_id?: string | null;
  portal_login_created?: boolean;
  audit_id: string;
}

export type RegisterPatientResponse = PatientRegistrationResponse;

export interface DemographicsPatchRequest {
  expected_version_id?: string | null;
  given_name?: string | null;
  family_name?: string | null;
  birth_date?: string | null;
  gender?: string | null;
  preferred_language?: string | null;
  race_text?: string | null;
  ethnicity_text?: string | null;
  phone?: string | null;
  email?: string | null;
  address_line?: string | null;
  city?: string | null;
  state?: string | null;
  postal_code?: string | null;
  mrn?: string | null;
  code_status?: string | null;
  smoking_snomed_code?: SmokingSnomedCode | (string & {}) | null;
}

export type UpdateDemographicsRequest = DemographicsPatchRequest;

export interface DemographicsPatchResponse {
  patient_id: string;
  version_id: string;
  demographics: CompiledDemographicsExt;
  smoking_status?: CompiledSmokingStatus | null;
  chart?: CompiledChart | null;
  audit_id: string;
}

// 4. General-Sensitivity Population Cohort Query (P0-3: zero count leakage)
export type CohortPurposeOfUse = "treatment" | "operations";

export type CohortComparator = "eq" | "gt" | "gte" | "lt" | "lte";

export type CohortWithheldBucket = "0" | "<11" | ">=11";

export interface CohortQueryRequest {
  resource_type?: string | null;
  code_system?: string | null;
  code_value: string;
  comparator?: CohortComparator | null;
  threshold_value?: number | null;
  status?: string | null;
  purpose_of_use: CohortPurposeOfUse;
  require_active_grant?: boolean;
  lookback_days?: number | null;
}

export interface CohortMatchItem {
  patient_id: string;
  display_name: string;
  age_years?: number | null;
  biological_sex?: string | null;
  matched_resource_type: string;
  matched_resource_id: string;
  code_system: string;
  code_value: string;
  latest_numeric_val?: number | null;
  unit?: string | null;
  recorded_at: string;
}

export type CohortPatientMatch = CohortMatchItem;

export interface CohortQueryResponse {
  executed_at: string;
  db_engine: DbEngineKind | (string & {});
  purpose_of_use: CohortPurposeOfUse;
  facility_id: string;
  total_matched: number;
  withheld_bucket?: CohortWithheldBucket | (string & {}) | null;
  matches: CohortMatchItem[];
  audit_id: string;
}

// 5. Atomic UCUM-Normalized External Diagnostic Results
export type ResultSeverity = "normal" | "abnormal" | "critical";

export type ResultInterpretationCode =
  | "N"
  | "H"
  | "L"
  | "HH"
  | "LL"
  | "critical"
  | "abnormal";

export interface ExternalResultRequest {
  loinc_code: string;
  display: string;
  value?: number | null;
  unit?: string | null;
  value_text?: string | null;
  source_lab: string;
  interpretation?: ResultInterpretationCode | (string & {}) | null;
  effective_time?: string | null;
  notes?: string | null;
}

export type RecordExternalResultRequest = ExternalResultRequest;

export interface ExternalResultResponse {
  patient_id: string;
  observation_id: string;
  normalized_value?: number | null;
  normalized_unit?: string | null;
  severity: ResultSeverity;
  is_abnormal: boolean;
  inbasket_item_id?: string | null;
  routed_inbasket_item?: InBasketItem | null;
  chart: CompiledChart;
  safety_report?: SafetyReport;
  care_gaps?: CareGapItem[];
  audit_id: string;
}

export type ExternalResultWriteResponse = ExternalResultResponse;

// 6. Resource Version History & Immutable ONC §170.315(d)(4) Chart Amendments
export type AmendmentStatus = "accepted" | "appended" | "denied";

export interface ResourceVersionEntry {
  resource_type: string;
  resource_id: string;
  version_id: string;
  content_sha256: string;
  source_system: string;
  trust_tier: TrustTier;
  recorded_at: string;
  summary: string;
}

export type ResourceVersionHistoryItem = ResourceVersionEntry;

export interface ChartAmendmentRecord {
  amendment_id: string;
  patient_id: string;
  target_resource_type: string;
  target_resource_id: string;
  version_num: number;
  amendment_status: AmendmentStatus | (string & {});
  author_id: string;
  author_display: string;
  requested_by: string;
  reason: string;
  addendum_text: string;
  denial_reason?: string | null;
  prev_hash: string;
  entry_hash: string;
  created_at: string;
  chain_valid?: boolean;
  audit_id?: string;
}

export type ChartAmendmentView = ChartAmendmentRecord;

export interface CreateAmendmentRequest {
  target_resource_type: string;
  target_resource_id: string;
  addendum_text: string;
  reason: string;
  requested_by?: "clinician" | "patient" | (string & {}) | null;
  amendment_status?: AmendmentStatus | (string & {}) | null;
  denial_reason?: string | null;
}

export type CreateChartAmendmentRequest = CreateAmendmentRequest;

export interface PatientAmendmentRequest {
  target_resource_type: string;
  target_resource_id: string;
  reason: string;
  addendum_text?: string | null;
  requested_amendment_text?: string | null;
}

export interface AmendmentRequestRecord {
  request_id: string;
  patient_id: string;
  target_resource_type: string;
  target_resource_id: string;
  reason: string;
  requested_text: string;
  status: "pending" | "accepted" | "denied" | "appended" | (string & {});
  created_at: string;
  reviewed_by?: string | null;
  reviewed_at?: string | null;
  denial_reason?: string | null;
  amendment_id?: string | null;
}

export interface ReviewAmendmentRequestInput {
  target_resource_type: string;
  target_resource_id: string;
  decision: AmendmentStatus;
  addendum_text: string;
  reason: string;
  denial_reason?: string | null;
}

export interface PatientHistoryResponse {
  patient_id: string;
  amendment_chain_valid: boolean;
  amendment_count: number;
  resource_versions: ResourceVersionEntry[];
  amendments: ChartAmendmentRecord[];
  amendment_requests?: AmendmentRequestRecord[];
}

// 7. Superbill / Fee Sheet & ANSI X12 837P (005010X222A1) EDI Preview
export interface SuperbillDiagnosis {
  pointer: number;
  icd10_code: string;
  description: string;
}

export interface SuperbillDiagnosisInput {
  pointer?: number;
  icd10_code: string;
  description: string;
}

export interface SuperbillLineItem {
  line_num: number;
  cpt_hcpcs_code: string;
  modifiers: string[];
  description: string;
  units: number;
  unit_charge_cents: number;
  diagnosis_pointers: number[];
}

export interface SuperbillLineItemInput {
  line_num?: number;
  cpt_hcpcs_code: string;
  modifiers?: string[];
  description: string;
  units: number;
  unit_charge_cents: number;
  diagnosis_pointers: number[];
}

export interface SuperbillRecord {
  superbill_id: string;
  claim_control_id: string;
  patient_id: string;
  encounter_id?: string | null;
  facility_id: string;
  rendering_clinician_id: string;
  rendering_clinician_name: string;
  rendering_npi: string;
  coverage_id?: string | null;
  service_date: string;
  place_of_service: string;
  status: "draft" | "ready_for_claim" | "submitted" | (string & {});
  diagnoses: SuperbillDiagnosis[];
  line_items: SuperbillLineItem[];
  total_charge_cents: number;
  part2_tpo_consent_attested: boolean;
  created_at: string;
  updated_at: string;
}

export interface CreateSuperbillRequest {
  encounter_id?: string | null;
  facility_id?: string | null;
  coverage_id?: string | null;
  service_date?: string;
  place_of_service?: string;
  status?: "draft" | "ready_for_claim" | "submitted" | (string & {});
  diagnoses: SuperbillDiagnosisInput[];
  line_items: SuperbillLineItemInput[];
  part2_tpo_consent_attested?: boolean;
}

export interface X12PreviewResponse {
  superbill_id: string;
  claim_control_id: string;
  implementation_guide: string;
  usage_indicator: string;
  segment_count: number;
  total_charge_cents: number;
  formatted_total: string;
  edi_837p: string;
  segments: string[];
}

// ===========================================================================
// NextEHR v1.1.0 — Patient-Clinician Conversation Studio Contracts
// ===========================================================================

export type AgendaItemStatus = "unaddressed" | "addressed" | "deferred";

export interface VisitAgendaItem {
  item_id: string;
  prompt: string;
  category: string;
  addressed_by_utterance_ids: string[];
  status: AgendaItemStatus;
}

export interface PatientVisitAgenda {
  agenda_id: string;
  patient_id: string;
  preferred_language: string;
  symptom_changes: string;
  caregiver_note?: string | null;
  items: VisitAgendaItem[];
  updated_at: string;
}

export type ConsentMode =
  | "verbal_confirmed"
  | "written_signed"
  | "transcript_only_no_audio";

export interface RecordingConsentRecord {
  acknowledged: boolean;
  mode: ConsentMode;
  state_notice_ack: boolean;
  patient_or_proxy_name: string;
  recorded_by_clinician_id: string;
  attested_at: string;
}

export type SpeakerRole = "clinician" | "patient" | "caregiver";

export type SensitivityTag =
  | "substance_use_part2"
  | "behavioral_health"
  | "reproductive_health"
  | "hiv_sti"
  | "genetic"
  | "unstructured_narrative";

export interface SensitivityHit {
  tag: SensitivityTag;
  matched_cue: string;
}

export interface ConversationUtterance {
  utterance_id: string;
  speaker: SpeakerRole;
  start_ms: number;
  end_ms: number;
  text: string;
  redact_from_general_share: boolean;
  sensitivity_hits: SensitivityHit[];
  red_flag_category?: string | null;
}

export interface ConversationRedFlagAlert {
  utterance_id: string;
  speaker: SpeakerRole;
  category: string;
  emergency_banner: string;
  excerpt: string;
}

export interface LasaWarning {
  spoken_drug: string;
  confused_with: string;
  tall_man_label: string;
  clinical_distinction: string;
}

export type ConversationSafetyVerdict =
  | "pass"
  | "warn"
  | "indeterminate"
  | "withdrawal_risk"
  | "block";

export type SpokenMedicationIntentKind =
  | "start_or_adjust"
  | "discontinue_or_hold";

export interface SpokenMedicationAlert {
  alert_id: string;
  source_utterance_id: string;
  intent_kind: SpokenMedicationIntentKind;
  medication_name: string;
  rxnorm_code?: string | null;
  dose_mg?: number | null;
  unit: string;
  daily_frequency?: number | null;
  sig: string;
  read_back_summary: string;
  verdict: ConversationSafetyVerdict;
  headline: string;
  detail: string;
  rule_ids: string[];
  citations: string[];
  lasa_warnings: LasaWarning[];
  requires_readback_confirm: boolean;
}

export type ClaimVerificationStatus =
  | "direct_transcript"
  | "chart_verified"
  | "clinical_inference"
  | "unsupported_flag";

export interface LinkedSoapClaim {
  claim_id: string;
  section: string;
  text: string;
  evidence_utterance_ids: string[];
  evidence_chart_cites: string[];
  verification_status: ClaimVerificationStatus;
}

export interface LinkedSoapNote {
  title: string;
  claims: LinkedSoapClaim[];
  verified_count: number;
  inference_count: number;
  unsupported_count: number;
  safety_banner_summary: string;
}

export interface ConversationCareGapPrompt {
  gap_id: string;
  priority: CareGapPriority | (string & {});
  title: string;
  rationale: string;
  action_label: string;
  evidence_refs: string[];
  addressed_in_conversation: boolean;
}

export type MedicationActionType =
  | "start"
  | "adjust"
  | "continue"
  | "hold"
  | "stop"
  | "avoid";

export interface PatientMedicationAction {
  medication_name: string;
  plain_purpose: string;
  instructions: string;
  action: MedicationActionType;
  source_utterance_ids: string[];
}

export interface TeachBackItem {
  item_id: string;
  topic: string;
  question_prompt: string;
  expected_teachback_point: string;
  confirmed: boolean;
}

export interface PatientVisitSummary {
  summary_id: string;
  conversation_id: string;
  patient_id: string;
  language?: string;
  title: string;
  visit_date: string;
  plain_language_grade: number;
  discussed_points: string[];
  questions_answered: VisitAgendaItem[];
  medication_actions: PatientMedicationAction[];
  next_steps: string[];
  urgent_care_signs: string[];
  redacted_sensitive_count: number;
  teach_back_items: TeachBackItem[];
  published_at?: string | null;
  published_by_name?: string | null;
  source_readset_sha256: string;
}

export interface ConversationAnalyzeInput {
  conversation_id?: string | null;
  patient_id?: string | null;
  utterances?: ConversationUtterance[];
  raw_transcript?: string | null;
  agenda?: PatientVisitAgenda | null;
  consent?: RecordingConsentRecord | null;
  allow_sensitive_in_pvs?: boolean;
  explicit_unredact_utterance_ids?: string[];
}

export type AnalyzeConversationRequest = ConversationAnalyzeInput;

export interface ConversationAnalysisResult {
  conversation_id: string;
  patient_id: string;
  analyzed_at: string;
  safety_readset_sha256: string;
  overall_verdict: ConversationSafetyVerdict;
  consent_verified: boolean;
  utterances: ConversationUtterance[];
  red_flag_alerts: ConversationRedFlagAlert[];
  emergency_red_flag_triggered: boolean;
  emergency_banner?: string | null;
  sensitive_utterance_count: number;
  medication_alerts: SpokenMedicationAlert[];
  lasa_warnings: LasaWarning[];
  agenda_coverage: VisitAgendaItem[];
  unaddressed_care_gaps: ConversationCareGapPrompt[];
  linked_soap_note: LinkedSoapNote;
  patient_visit_summary: PatientVisitSummary;
}

export interface EncounterConversationRecord {
  conversation_id: string;
  patient_id: string;
  facility_id: string;
  clinician_id: string;
  clinician_name: string;
  consent: RecordingConsentRecord;
  agenda_id?: string | null;
  utterances: ConversationUtterance[];
  analysis?: ConversationAnalysisResult | null;
  pvs?: PatientVisitSummary | null;
  pvs_published: boolean;
  created_at: string;
  updated_at: string;
}

export interface SimulatedEncounterScript {
  script_id: string;
  patient_id: string;
  title: string;
  summary: string;
  consent_mode: ConsentMode;
  utterances: ConversationUtterance[];
}

export interface AsrSegment {
  start_ms: number;
  end_ms: number;
  text: string;
}

export interface AsrTranscription {
  text: string;
  segments: AsrSegment[];
  language?: string | null;
  duration_ms?: number | null;
  provider: string;
  model: string;
}

export interface ConversationTranscribeResponse {
  transcription: AsrTranscription;
  transcribed_utterances: ConversationUtterance[];
  merged_utterances: ConversationUtterance[];
  analysis: ConversationAnalysisResult;
}

export interface ConversationContextResponse {
  patient_id: string;
  patient_name: string;
  facility_id: string;
  safety_readset_sha256: string;
  asr_status?: AsrStatusInfo;
  agenda: PatientVisitAgenda;
  conversations: EncounterConversationRecord[];
  published_summaries: PatientVisitSummary[];
  sample_scripts: SimulatedEncounterScript[];
}

export interface SaveConsentInput {
  acknowledged: boolean;
  mode?: ConsentMode;
  state_notice_ack: boolean;
  patient_or_proxy_name?: string;
  recorded_by_clinician_id?: string | null;
  attested_at?: string | null;
}

export interface SaveConversationRequest {
  conversation_id?: string | null;
  consent: SaveConsentInput | RecordingConsentRecord;
  agenda_id?: string | null;
  agenda?: PatientVisitAgenda | null;
  utterances?: ConversationUtterance[];
  raw_transcript?: string | null;
  explicit_unredact_utterance_ids?: string[];
}

export interface SaveConversationResponse {
  conversation: EncounterConversationRecord;
}

export interface PublishPvsRequest {
  confirmed_teach_back_ids?: string[];
  confirm_all_teach_back?: boolean;
  teach_back_items?: TeachBackItem[] | null;
  require_teach_back_confirm?: boolean;
  allow_sensitive_disclosure?: boolean;
  confirm_sensitive_share?: boolean;
  custom_next_steps?: string[] | null;
}

export interface PublishPvsResponse {
  conversation: EncounterConversationRecord;
  summary: PatientVisitSummary;
}

export interface VisitAgendaItemInput {
  item_id?: string | null;
  prompt: string;
  category?: string | null;
  addressed_by_utterance_ids?: string[];
  status?: AgendaItemStatus | null;
}

export interface PatientVisitAgendaUpdateRequest {
  agenda?: PatientVisitAgenda | null;
  agenda_id?: string | null;
  patient_id?: string;
  preferred_language?: string | null;
  symptom_changes?: string | null;
  caregiver_note?: string | null;
  items?: VisitAgendaItemInput[] | null;
  updated_at?: string;
}

export interface PatientVisitAgendaResponse {
  agenda: PatientVisitAgenda;
}

export interface PatientVisitSummariesResponse {
  patient_id: string;
  summaries: PatientVisitSummary[];
}

export type ConversationApiErrorCode =
  | "empty_conversation_input"
  | "recording_consent_required"
  | "conversation_not_found"
  | "missing_patient_visit_summary"
  | "teach_back_confirmation_required";

