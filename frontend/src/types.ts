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
// NextEHR v0.9.0 — Modern EHR Clinical & Regulatory Contracts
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
