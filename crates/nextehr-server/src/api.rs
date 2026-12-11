use crate::ambient::{
    AmbientExtraction, AsrProvider, AsrStatusInfo, DeterministicTranscriptAsr,
    analyze_encounter_conversation, extract_ambient_encounter,
};
use crate::auth::{
    AuthorizePkceRequest, CLINICIAN_MCP_TOKEN_TTL_HOURS, ExchangePkceTokenRequest, PatientClaims,
    SmartConfiguration, StaffClaims, VerifiedOAuthClient, append_query_params,
    build_smart_launch_url, clinician_mcp_audience, compute_pkce_s256, exchange_pkce_token,
    is_smart_issuer_allowed, issue_clinician_mcp_token, issue_patient_token, issue_pkce_auth_code,
    issue_staff_token, oauth_authorization_server_metadata, oauth_protected_resource_metadata,
    resolve_oauth_client, verify_patient_token, verify_staff_token,
};
use crate::fhir_http::HttpFhirStore;
use crate::llm::{LlmProvider, PatientCompanionResponse, build_patient_companion_response};
use crate::mcp::{
    ClinicianMcpServer, ClinicianMcpState, PatientMcpServer, PatientMcpState,
    clinician_mcp_pdp_middleware, mcp_pdp_middleware,
};
use crate::openai_compat::{
    execute_openai_agent_tool_handler, get_openai_agent_tools_handler, list_openai_models_handler,
    openai_audio_transcriptions_handler, openai_chat_completions_handler,
    transcribe_clinician_conversation_handler,
};
use crate::pilot::{self, SubmitPilotFeedbackReq};
use crate::rails::{
    ErxRail, HiePullRail, LabOrderRail, RailError, SandboxErxRail, SandboxHiePullRail,
    SandboxLabRail,
};
use crate::smart_backend::{self, SmartBackendSigner};
use crate::ssrf::{self, SsrfPolicy};
use crate::store::{
    AuditEventRecord, InBasketCategory, InBasketItem, InBasketPriority, InBasketRefillCandidate,
    InBasketReply, InBasketStatus, MedicationLifecycleError, PatientListEntry, ShareLinkRecord,
    SmartLaunchStateRecord, SqliteFhirStore,
};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, Query, State, rejection::JsonRejection};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{MethodRouter, delete, get, patch, post};
use axum::{Json, Router};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use nextehr_core::clinical_intel::{
    ClinicalScoresResponse, CodingPreviewResponse, DiscontinuationHazard, HandoffAudience,
    Hti1DsiAttributesResponse, OrderSetDefinition, build_handoff_summary, compute_clinical_scores,
    compute_coding_preview, evaluate_discontinuation_hazards, hti1_dsi_attributes,
    order_sets_catalog,
};
use nextehr_core::compiler::{AllergyStatus, CompiledChart, CompiledEncounter, compile_chart};
use nextehr_core::consent::{
    ActorRole, ChartCompleteness, ConsentGrant, DisclosureNotice, PolicyMode, authorize_snapshot,
};
use nextehr_core::conversation::{
    AgendaItemStatus, ConsentMode, ConversationAnalysisResult, ConversationAnalyzeInput,
    ConversationUtterance, EncounterConversationRecord, PatientVisitAgenda, PatientVisitSummary,
    RecordingConsentRecord, SimulatedEncounterScript, SpeakerRole, TeachBackItem, VisitAgendaItem,
    build_patient_visit_summary, default_visit_agenda_for_patient, encounter_scripts_for_patient,
    estimate_flesch_kincaid_grade, localize_patient_visit_summary, scrub_sensitive_from_summary,
};
use nextehr_core::ehr_v10::{
    ADMIN_SHRED_REASON_CODES, AdminShredRequest, AppointmentRecord, CohortQueryRequest,
    CohortQueryResponse, CompiledSmokingStatus, CoverageRecord, CreateAppointmentRequest,
    CreateChartAmendmentRequest, CreateCoverageInput, CreateFacilityRequest,
    CreateFamilyHistoryRequest, CreateSuperbillRequest, DbEngineStatusResponse,
    DemographicsPatchRequest, FacilityRecord, PatientAppointmentRequest, Permission,
    RbacDeniedBody, RbacMatrixResponse, RecordExternalResultRequest, RegisterPatientRequest,
    ResultSeverity, StaffRole, SuperbillRecord, UpdateAppointmentStatusRequest, X12PreviewResponse,
    fmt_utc_micros, smoking_observation_json, smoking_status_display,
};
use nextehr_core::fhir::{
    ClinicalReadStore, ResourceCategory, SensitivityTag, StoreError, StoredResourceEnvelope,
    sha256_hex,
};
use nextehr_core::grounding::{
    RedFlagAssessment, WorkspaceResponse, detect_patient_red_flags, verify_grounding,
};
use nextehr_core::ips::{CountryPack, extract_ips_entries, generate_ips_bundle};
use nextehr_core::lexicon::{AnalyteKind, BiologicalSex, ClinicalLexicon};
use nextehr_core::redacted::DataClass;
use nextehr_core::trust::TrustTier;
use nextehr_core::validator::validate_us_core_resource;
use nextehr_safety::gate::{
    ClinicalProposal, CommitOutcome, GateError, PendedDraftOrderPayload, ProposalKind,
    ProposalStatus, SignOffRequest, auth_mint_human_clinician_capability, create_proposal,
    normalize_rejection_reason, sign_and_commit_proposal,
};
use nextehr_safety::rules::{
    CareGapContext, CareGapCounts, CareGapItem, DraftOrderCandidate, POLICY_ENGINE_VERSION,
    SafetyReport, SafetySeverity, care_gap_counts, compute_care_gaps_with_context,
    evaluate_chart_read_side, evaluate_order_proposal,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use tower_http::cors::CorsLayer;
use uuid::Uuid;

#[derive(Clone)]
pub struct AppState {
    pub store: SqliteFhirStore,
    pub lexicon: Arc<ClinicalLexicon>,
    pub llm: Arc<dyn LlmProvider>,
    pub asr: Arc<dyn AsrProvider>,
    pub data_class: DataClass,
    pub jwt_secret: Vec<u8>,
    pub public_base_url: String,
    pub frontend_base_url: String,
    pub allow_loopback_ssrf_for_tests: bool,
    pub smart_issuer_allowlist: Vec<String>,
    pub erx_rail: Arc<dyn ErxRail>,
    pub lab_rail: Arc<dyn LabOrderRail>,
    pub hie_rail: Arc<dyn HiePullRail>,
    pub remote_fhir: Option<HttpFhirStore>,
    pub smart_signer: Arc<SmartBackendSigner>,
}

impl AppState {
    pub fn with_defaults(
        store: SqliteFhirStore,
        lexicon: Arc<ClinicalLexicon>,
        llm: Arc<dyn LlmProvider>,
        data_class: DataClass,
    ) -> Self {
        Self {
            store,
            lexicon,
            llm,
            asr: Arc::new(DeterministicTranscriptAsr),
            data_class,
            jwt_secret: b"nextehr-dev-jwt-secret-rotate-in-prod".to_vec(),
            public_base_url: "http://127.0.0.1:8080".to_string(),
            frontend_base_url: "http://127.0.0.1:8080".to_string(),
            allow_loopback_ssrf_for_tests: data_class == DataClass::SyntheticOnly,
            smart_issuer_allowlist: default_smart_issuer_allowlist(),
            erx_rail: Arc::new(SandboxErxRail),
            lab_rail: Arc::new(SandboxLabRail),
            hie_rail: Arc::new(SandboxHiePullRail),
            remote_fhir: None,
            smart_signer: Arc::new(
                SmartBackendSigner::generate_ephemeral("nextehr-sig-v1")
                    .expect("ephemeral P-256 SMART signer"),
            ),
        }
    }

    pub fn ssrf_policy(&self) -> SsrfPolicy {
        SsrfPolicy {
            allow_loopback_http: self.data_class == DataClass::SyntheticOnly
                && self.allow_loopback_ssrf_for_tests,
        }
    }
}

pub fn default_smart_issuer_allowlist() -> Vec<String> {
    vec![
        "https://fhir.epic.com/interconnect-fhir-oauth/api/FHIR/R4".to_string(),
        "https://fhir-myrecord.cerner.com/r4".to_string(),
        "https://api.medplum.com/fhir/R4".to_string(),
        "https://hfs.heliossoftware.com".to_string(),
    ]
}

/// Explicit authorization contract declared for every HTTP route in `build_router` (`P0-2`, `R2-P1-4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteAccess {
    /// Public / OAuth metadata / login / single-use callback or passcode redemption endpoints.
    Public,
    /// Authenticated Patient Portal JWT (`aud == "nextehr-patient"`, non-shredded).
    PatientJwt,
    /// Any authenticated Staff (`ViewDemographics`) OR non-shredded Patient JWT.
    AnyAuthenticated,
    /// Staff member holding a single required [`Permission`] + verified facility membership.
    StaffPerm(Permission),
    /// Staff member holding **all** listed [`Permission`]s + verified facility membership.
    StaffAllPerms(&'static [Permission]),
    /// Staff member holding **at least one** of the listed [`Permission`]s + verified facility membership.
    StaffAnyPerm(&'static [Permission]),
    /// Staff holding [`Permission::ManageAdmin`] OR [`StaffRole::Physician`].
    AdminOrPhysician,
    /// Staff holding [`Permission::ManageAdmin`] (`Admin` only) + single-use `X-Step-Up-Token` for `action_scope`.
    AdminStepUp(&'static str),
    /// Dual-control Admin crypto-shredding (`ShredVault` + primary `X-Step-Up-Token` + distinct second Admin step-up).
    DualControlAdminShred,
    /// Staff holding at least one of the listed [`Permission`]s, OR Patient Owner JWT (`sub == id`).
    StaffPermOrPatient(&'static [Permission]),
    /// Staff with [`Permission::ViewClinicalChart`], OR Patient Owner JWT (`sub == id`), OR active Share Session.
    ChartReaderOrOwnerOrShare,
    /// Staff with [`Permission::ViewClinicalChart`], OR active Share Session (no Patient JWT).
    ChartReaderOrShare,
    /// OpenAI-compatible caller resolver: Clinician MCP JWT, Staff JWT (`ViewClinicalChart`), or Patient MCP ConsentGrant.
    OpenAiCompatAuth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredRouteSpec {
    pub method: Method,
    pub path: &'static str,
    pub access: RouteAccess,
}

struct TypedRouterBuilder {
    specs: Vec<RegisteredRouteSpec>,
    routes: Vec<(&'static str, MethodRouter<AppState>)>,
}

impl TypedRouterBuilder {
    fn new() -> Self {
        Self {
            specs: Vec::new(),
            routes: Vec::new(),
        }
    }

    fn route_with_perm(
        &mut self,
        method: Method,
        path: &'static str,
        access: RouteAccess,
        method_router: MethodRouter<AppState>,
    ) {
        self.specs.push(RegisteredRouteSpec {
            method,
            path,
            access,
        });
        if let Some((_, existing)) = self.routes.iter_mut().find(|(p, _)| *p == path) {
            let prev = std::mem::take(existing);
            *existing = prev.merge(method_router);
        } else {
            self.routes.push((path, method_router));
        }
    }

    fn finish(self) -> (Router<AppState>, Vec<RegisteredRouteSpec>) {
        let mut router = Router::new();
        for (path, mr) in self.routes {
            router = router.route(path, mr);
        }
        (router, self.specs)
    }
}

fn build_typed_api_routes() -> (Router<AppState>, Vec<RegisteredRouteSpec>) {
    let mut b = TypedRouterBuilder::new();

    // ---- Public, OAuth 2.1, Share Redemption & Login Endpoints ----
    b.route_with_perm(
        Method::GET,
        "/api/v1/health",
        RouteAccess::Public,
        get(health_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/.well-known/jwks.json",
        RouteAccess::Public,
        get(well_known_jwks_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/.well-known/oauth-protected-resource",
        RouteAccess::Public,
        get(well_known_protected_resource_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/.well-known/oauth-authorization-server",
        RouteAccess::Public,
        get(well_known_auth_server_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/auth/demo-accounts",
        RouteAccess::Public,
        get(demo_accounts_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/oauth/client-info",
        RouteAccess::Public,
        get(oauth_client_info_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/oauth/authorize",
        RouteAccess::Public,
        get(oauth_authorize_get_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/oauth/authorize",
        RouteAccess::PatientJwt,
        post(oauth_authorize_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/oauth/token",
        RouteAccess::Public,
        post(oauth_token_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/auth/smart/callback",
        RouteAccess::Public,
        get(smart_callback_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/auth/clinician/login",
        RouteAccess::Public,
        post(clinician_login_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/auth/patient/login",
        RouteAccess::Public,
        post(patient_login_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/shares/{share_id}/meta",
        RouteAccess::Public,
        get(get_share_meta_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/shares/{share_id}/redeem",
        RouteAccess::Public,
        post(redeem_share_handler),
    );

    // ---- Step-Up MFA, Audience-Bound Clinician MCP Token & SMART Launch ----
    b.route_with_perm(
        Method::POST,
        "/api/v1/auth/step-up/challenge",
        RouteAccess::StaffPerm(Permission::ViewDemographics),
        post(step_up_challenge_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/auth/step-up/verify",
        RouteAccess::StaffPerm(Permission::ViewDemographics),
        post(step_up_verify_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/auth/clinician/mcp-token",
        RouteAccess::StaffAnyPerm(&[Permission::ViewClinicalChart, Permission::ManageAdmin]),
        post(issue_clinician_mcp_token_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/auth/clinician-mcp-token",
        RouteAccess::StaffAnyPerm(&[Permission::ViewClinicalChart, Permission::ManageAdmin]),
        post(issue_clinician_mcp_token_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/auth/smart/launch",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        get(smart_launch_handler),
    );

    // ---- System Posture, DB Status, Secretless KEK Rotation, Audit Anchor & Pilot ----
    b.route_with_perm(
        Method::POST,
        "/api/v1/fhir/validate",
        RouteAccess::AnyAuthenticated,
        post(validate_fhir_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/system/rotate-kek",
        RouteAccess::AdminStepUp("rotate_kek"),
        post(rotate_kek_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/system/security-posture",
        RouteAccess::AdminOrPhysician,
        get(security_posture_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/system/db-status",
        RouteAccess::AdminOrPhysician,
        get(db_status_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/audit/anchor",
        RouteAccess::AdminOrPhysician,
        get(audit_anchor_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/pilot/dashboard",
        RouteAccess::AdminOrPhysician,
        get(pilot_dashboard_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/pilot/feedback",
        RouteAccess::AdminOrPhysician,
        post(pilot_feedback_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/system/dsi-attributes",
        RouteAccess::StaffPermOrPatient(&[Permission::ManageAdmin, Permission::ViewClinicalChart]),
        get(dsi_attributes_handler),
    );

    // ---- Admin Step-Up Bulk FHIR & Remote FHIR R4 ----
    b.route_with_perm(
        Method::POST,
        "/api/v1/fhir/bulk/import-ndjson",
        RouteAccess::AdminStepUp("bulk_fhir"),
        post(bulk_import_ndjson_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/fhir/bulk/export-ndjson",
        RouteAccess::AdminStepUp("bulk_fhir"),
        get(bulk_export_ndjson_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/fhir/bulk/pull-export",
        RouteAccess::AdminStepUp("bulk_fhir"),
        post(bulk_pull_export_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/fhir/remote/status",
        RouteAccess::StaffPerm(Permission::PlaceOrders),
        get(remote_fhir_status_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/fhir/remote/sync/{id}",
        RouteAccess::StaffPerm(Permission::PlaceOrders),
        post(remote_fhir_sync_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/fhir/remote/commit/{proposal_id}",
        RouteAccess::StaffAnyPerm(&[Permission::PrescribeMeds, Permission::SignEncounterNote]),
        post(remote_fhir_commit_handler),
    );

    // ---- Patients, Charts, Portability & History ----
    b.route_with_perm(
        Method::GET,
        "/api/v1/patients",
        RouteAccess::AnyAuthenticated,
        get(list_patients_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patients/{id}/chart",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(get_chart_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patients/{id}/export",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(export_bundle_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patients/{id}/export-ccda",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(export_ccda_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patients/{id}/$summary",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(ips_summary_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patients/{id}/handoff-summary",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(handoff_summary_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patients/{id}/history",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(get_patient_history_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/patients/{id}/history",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(get_patient_history_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patient/{id}/history",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(get_patient_history_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patients/{id}/raw/{rtype}/{rid}",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(get_raw_resource_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/patients/{id}/care-gaps",
        RouteAccess::ChartReaderOrOwnerOrShare,
        get(care_gaps_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/patients/{id}/clinical-scores",
        RouteAccess::ChartReaderOrShare,
        get(clinical_scores_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patients/{id}/import",
        RouteAccess::StaffPermOrPatient(&[Permission::EnterExternalResults]),
        post(import_bundle_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patients/{id}/import-ccda",
        RouteAccess::StaffPermOrPatient(&[Permission::EnterExternalResults]),
        post(import_ccda_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patients/{id}/$import-ips",
        RouteAccess::StaffPermOrPatient(&[Permission::EnterExternalResults]),
        post(import_ips_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/{id}/pull-external-records",
        RouteAccess::StaffPermOrPatient(&[Permission::EnterExternalResults]),
        post(pull_external_records_handler),
    );

    // ---- Clinician Copilot, Worklist, In Basket, CPOE, Safety & Rails ----
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/worklist",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        get(clinician_worklist_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/inbasket",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        get(list_inbasket_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/inbasket",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        post(create_inbasket_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/inbasket/{item_id}/action",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        post(act_inbasket_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/query",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        post(clinician_query_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/ambient/extract",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        post(ambient_extract_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/patients/{id}/conversation/context",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        get(get_clinician_conversation_context_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/conversations/analyze",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        post(analyze_clinician_conversation_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/conversations",
        RouteAccess::StaffAnyPerm(&[Permission::SignEncounterNote, Permission::PlaceOrders]),
        post(save_clinician_conversation_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/conversations/{conv_id}/publish-pvs",
        RouteAccess::StaffAnyPerm(&[Permission::SignEncounterNote, Permission::PrescribeMeds]),
        post(publish_clinician_conversation_pvs_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/conversations/transcribe",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        post(transcribe_clinician_conversation_handler)
            .layer(DefaultBodyLimit::max(26 * 1024 * 1024)),
    );
    b.route_with_perm(
        Method::GET,
        "/v1/models",
        RouteAccess::OpenAiCompatAuth,
        get(list_openai_models_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/v1/chat/completions",
        RouteAccess::OpenAiCompatAuth,
        post(openai_chat_completions_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/v1/audio/transcriptions",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        post(openai_audio_transcriptions_handler).layer(DefaultBodyLimit::max(26 * 1024 * 1024)),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/agents/openai-tools",
        RouteAccess::OpenAiCompatAuth,
        get(get_openai_agent_tools_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/agents/openai-tools/call",
        RouteAccess::OpenAiCompatAuth,
        post(execute_openai_agent_tool_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/proposals/{patient_id}",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        get(list_proposals_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/proposals",
        RouteAccess::StaffAnyPerm(&[Permission::PrescribeMeds, Permission::SignEncounterNote]),
        post(create_proposal_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/proposals/{proposal_id}/sign",
        RouteAccess::StaffAnyPerm(&[Permission::PrescribeMeds, Permission::SignEncounterNote]),
        post(sign_proposal_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/proposals/{proposal_id}/reject",
        RouteAccess::StaffAnyPerm(&[Permission::PrescribeMeds, Permission::SignEncounterNote]),
        post(reject_proposal_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/order-sets",
        RouteAccess::StaffPerm(Permission::PlaceOrders),
        get(get_order_sets_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/vitals",
        RouteAccess::StaffPerm(Permission::PlaceOrders),
        post(record_vitals_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/allergies",
        RouteAccess::StaffPerm(Permission::PlaceOrders),
        post(record_allergy_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/conditions",
        RouteAccess::StaffPerm(Permission::PlaceOrders),
        post(record_condition_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/immunizations",
        RouteAccess::StaffPerm(Permission::PlaceOrders),
        post(record_immunization_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/service-requests",
        RouteAccess::StaffPerm(Permission::PlaceOrders),
        post(create_service_requests_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/rails/labs/order",
        RouteAccess::StaffPerm(Permission::PlaceOrders),
        post(submit_lab_order_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/safety/simulate",
        RouteAccess::StaffPerm(Permission::PrescribeMeds),
        post(clinician_safety_simulate_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/medications/{med_id}/status",
        RouteAccess::StaffPerm(Permission::PrescribeMeds),
        post(update_medication_status_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/rails/erx/transmit",
        RouteAccess::StaffPerm(Permission::PrescribeMeds),
        post(transmit_erx_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/patients/{id}/coding-preview",
        RouteAccess::StaffAnyPerm(&[Permission::ManageBilling, Permission::SignEncounterNote]),
        get(coding_preview_handler),
    );

    // ---- NextEHR v1.0.0 Standard EHR: Facilities, RBAC, Scheduling, Intake, Cohort, Results, Amendments & X12 837P ----
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/facilities",
        RouteAccess::StaffPerm(Permission::ViewDemographics),
        get(list_facilities_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/facilities",
        RouteAccess::StaffPerm(Permission::ManageAdmin),
        post(create_facility_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/rbac-matrix",
        RouteAccess::StaffPerm(Permission::ViewDemographics),
        get(get_rbac_matrix_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/appointments",
        RouteAccess::StaffPerm(Permission::ViewDemographics),
        get(list_appointments_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/appointments",
        RouteAccess::StaffPerm(Permission::ManageAppointments),
        post(create_appointment_handler),
    );
    b.route_with_perm(
        Method::PATCH,
        "/api/v1/clinician/appointments/{id}/status",
        RouteAccess::StaffPerm(Permission::ManageAppointments),
        patch(update_appointment_status_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/appointments/{id}/start-visit",
        RouteAccess::StaffAllPerms(&[
            Permission::ViewClinicalChart,
            Permission::ManageAppointments,
        ]),
        post(start_appointment_visit_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients",
        RouteAccess::StaffPerm(Permission::EditDemographics),
        post(register_patient_handler),
    );
    b.route_with_perm(
        Method::PATCH,
        "/api/v1/clinician/patients/{id}/demographics",
        RouteAccess::StaffPerm(Permission::EditDemographics),
        patch(patch_demographics_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/patients/{id}/coverages",
        RouteAccess::StaffPermOrPatient(&[Permission::ViewDemographics]),
        get(list_coverages_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/coverages",
        RouteAccess::StaffAnyPerm(&[Permission::EditDemographics, Permission::ManageBilling]),
        post(add_coverage_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/family-history",
        RouteAccess::StaffPerm(Permission::ViewClinicalChart),
        post(add_family_history_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/cohort-query",
        RouteAccess::StaffPerm(Permission::RunCohortQuery),
        post(run_cohort_query_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/results",
        RouteAccess::StaffPerm(Permission::EnterExternalResults),
        post(record_external_result_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/amendments",
        RouteAccess::StaffPerm(Permission::AmendChart),
        post(create_chart_amendment_handler),
    );
    b.route_with_perm(
        Method::PATCH,
        "/api/v1/clinician/amendment-requests/{request_id}",
        RouteAccess::StaffPerm(Permission::AmendChart),
        patch(review_amendment_request_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/patients/{id}/superbills",
        RouteAccess::StaffPerm(Permission::ManageBilling),
        get(list_superbills_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/clinician/patients/{id}/superbills",
        RouteAccess::StaffPerm(Permission::ManageBilling),
        post(create_superbill_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/clinician/superbills/{id}/x12-preview",
        RouteAccess::StaffPerm(Permission::ManageBilling),
        get(preview_superbill_x12_handler),
    );

    // ---- Patient Portal, Consent Control Plane, Audit & Crypto-Shredding ----
    b.route_with_perm(
        Method::GET,
        "/api/v1/patient/appointments",
        RouteAccess::PatientJwt,
        get(list_patient_appointments_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/appointments/request",
        RouteAccess::PatientJwt,
        post(request_patient_appointment_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/{id}/amendments/request",
        RouteAccess::PatientJwt,
        post(request_patient_amendment_for_id_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/amendment-requests",
        RouteAccess::PatientJwt,
        post(request_patient_amendment_self_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/{id}/chat",
        RouteAccess::PatientJwt,
        post(patient_chat_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patient/{id}/messages",
        RouteAccess::PatientJwt,
        get(list_patient_messages_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/{id}/messages",
        RouteAccess::PatientJwt,
        post(send_patient_message_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patient/{id}/visit-agenda",
        RouteAccess::PatientJwt,
        get(get_patient_visit_agenda_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/{id}/visit-agenda",
        RouteAccess::PatientJwt,
        post(upsert_patient_visit_agenda_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patient/{id}/visit-summaries",
        RouteAccess::PatientJwt,
        get(list_patient_visit_summaries_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patient/{id}/grants",
        RouteAccess::PatientJwt,
        get(list_grants_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/{id}/grants",
        RouteAccess::PatientJwt,
        post(create_grant_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/{id}/grants/{grant_id}/revoke",
        RouteAccess::PatientJwt,
        post(revoke_grant_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/{id}/shares",
        RouteAccess::PatientJwt,
        post(create_share_handler),
    );
    b.route_with_perm(
        Method::POST,
        "/api/v1/patient/{id}/shares/{share_id}/revoke",
        RouteAccess::PatientJwt,
        post(revoke_share_handler),
    );
    b.route_with_perm(
        Method::GET,
        "/api/v1/patient/{id}/audit",
        RouteAccess::StaffPermOrPatient(&[Permission::ManageAdmin, Permission::ViewClinicalChart]),
        get(list_audit_handler),
    );
    b.route_with_perm(
        Method::DELETE,
        "/api/v1/patient/{id}/vault",
        RouteAccess::PatientJwt,
        delete(shred_patient_vault_handler),
    );
    b.route_with_perm(
        Method::DELETE,
        "/api/v1/clinician/patients/{id}/vault",
        RouteAccess::DualControlAdminShred,
        delete(admin_shred_patient_vault_handler),
    );
    b.route_with_perm(
        Method::DELETE,
        "/api/v1/admin/patients/{id}/vault",
        RouteAccess::DualControlAdminShred,
        delete(admin_shred_patient_vault_handler),
    );

    b.finish()
}

/// Returns the exhaustive table of every `(Method, path, RouteAccess)` registered in `build_router`.
pub fn registered_route_specs() -> Vec<RegisteredRouteSpec> {
    build_typed_api_routes().1
}

pub fn build_router(state: AppState) -> Router {
    let mcp_state = PatientMcpState {
        store: state.store.clone(),
        lexicon: state.lexicon.clone(),
        public_base_url: state.public_base_url.clone(),
    };
    let mcp_service_state = mcp_state.clone();
    let mcp_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    let mcp_service: StreamableHttpService<PatientMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(PatientMcpServer::new(mcp_service_state.clone())),
            LocalSessionManager::default().into(),
            mcp_config,
        );

    let protected_mcp = Router::new()
        .route_service("/mcp/patient", mcp_service)
        .layer(middleware::from_fn_with_state(
            mcp_state,
            mcp_pdp_middleware,
        ));

    let clinician_mcp_state = ClinicianMcpState {
        store: state.store.clone(),
        lexicon: state.lexicon.clone(),
        jwt_secret: state.jwt_secret.clone(),
        public_base_url: state.public_base_url.clone(),
        data_class: state.data_class,
    };
    let clinician_mcp_service_state = clinician_mcp_state.clone();
    let clinician_mcp_config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true);
    let clinician_mcp_service: StreamableHttpService<ClinicianMcpServer, LocalSessionManager> =
        StreamableHttpService::new(
            move || Ok(ClinicianMcpServer::new(clinician_mcp_service_state.clone())),
            LocalSessionManager::default().into(),
            clinician_mcp_config,
        );
    let protected_clinician_mcp = Router::new()
        .route_service("/mcp/clinician", clinician_mcp_service)
        .layer(middleware::from_fn_with_state(
            clinician_mcp_state,
            clinician_mcp_pdp_middleware,
        ));

    let mut allowed_origins = vec![
        HeaderValue::from_static("http://localhost:5173"),
        HeaderValue::from_static("http://127.0.0.1:5173"),
        HeaderValue::from_static("http://localhost:8080"),
        HeaderValue::from_static("http://127.0.0.1:8080"),
    ];
    if let Ok(pub_origin) = HeaderValue::from_str(state.public_base_url.trim_end_matches('/'))
        && !allowed_origins.contains(&pub_origin)
    {
        allowed_origins.push(pub_origin);
    }
    if let Ok(fe_origin) = HeaderValue::from_str(state.frontend_base_url.trim_end_matches('/'))
        && !allowed_origins.contains(&fe_origin)
    {
        allowed_origins.push(fe_origin);
    }

    let cors = CorsLayer::new()
        .allow_origin(allowed_origins)
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PATCH,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            HeaderName::from_static("x-share-session"),
            HeaderName::from_static("x-facility-id"),
            HeaderName::from_static("if-match"),
            HeaderName::from_static("idempotency-key"),
            HeaderName::from_static("x-step-up-token"),
            HeaderName::from_static("x-patient-id"),
            HeaderName::from_static("x-recording-consent-ack"),
            HeaderName::from_static("x-state-notice-ack"),
            HeaderName::from_static("x-speaker-role"),
            HeaderName::from_static("x-consent-mode"),
        ]);

    let (api, _specs) = build_typed_api_routes();

    Router::new()
        .merge(api)
        .merge(protected_mcp)
        .merge(protected_clinician_mcp)
        .layer(middleware::from_fn(security_headers_middleware))
        .layer(cors)
        .with_state(state)
}

async fn security_headers_middleware(
    request: axum::http::Request<axum::body::Body>,
    next: middleware::Next,
) -> Response {
    let path = request.uri().path().to_string();
    let mut resp = next.run(request).await;
    let hdrs = resp.headers_mut();
    hdrs.insert(
        HeaderName::from_static("x-content-type-options"),
        HeaderValue::from_static("nosniff"),
    );
    hdrs.insert(
        HeaderName::from_static("x-frame-options"),
        HeaderValue::from_static("DENY"),
    );
    hdrs.insert(
        HeaderName::from_static("referrer-policy"),
        HeaderValue::from_static("no-referrer"),
    );
    hdrs.insert(
        HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(self), geolocation=()"),
    );
    if (path.starts_with("/api/v1/")
        || path.starts_with("/oauth/")
        || path.starts_with("/auth/")
        || path.starts_with("/mcp/")
        || path.starts_with("/v1/"))
        && !hdrs.contains_key(axum::http::header::CACHE_CONTROL)
    {
        hdrs.insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    resp
}

pub(crate) struct BoxedApiError(Box<Response>);

impl IntoResponse for BoxedApiError {
    fn into_response(self) -> Response {
        *self.0
    }
}

pub(crate) type ApiResult<T> = Result<T, BoxedApiError>;

pub(crate) fn err_text(status: StatusCode, msg: impl Into<String>) -> BoxedApiError {
    BoxedApiError(Box::new((status, msg.into()).into_response()))
}

pub(crate) fn err_json(status: StatusCode, body: Value) -> BoxedApiError {
    BoxedApiError(Box::new((status, Json(body)).into_response()))
}

pub(crate) fn err_rbac(body: RbacDeniedBody) -> BoxedApiError {
    BoxedApiError(Box::new(
        (StatusCode::FORBIDDEN, Json(body)).into_response(),
    ))
}

/// Deterministic `StoreError` -> HTTP status & structured JSON error mapping (`Spec Rev 3`).
pub fn map_store_error_response(err: StoreError) -> Response {
    map_store_error(err).into_response()
}

pub(crate) fn map_store_error(err: StoreError) -> BoxedApiError {
    match err {
        StoreError::InvalidInput(msg) => err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": msg }),
        ),
        StoreError::PatientNotFound(msg) => err_json(
            StatusCode::NOT_FOUND,
            json!({ "error": "patient_not_found", "message": msg }),
        ),
        StoreError::SlotConflict(_) => err_json(
            StatusCode::CONFLICT,
            json!({
                "error": "slot_conflict",
                "message": "Requested appointment slot conflicts with an existing active booking"
            }),
        ),
        StoreError::Part2ConsentRequired(msg) => err_json(
            StatusCode::CONFLICT,
            json!({ "error": "part2_tpo_consent_required", "message": msg }),
        ),
        StoreError::VaultShredded(_) => err_json(
            StatusCode::GONE,
            json!({
                "error": "patient_vault_shredded",
                "message": "Patient vault has been crypto-shredded"
            }),
        ),
        StoreError::PreconditionFailed(msg) => err_json(
            StatusCode::PRECONDITION_FAILED,
            json!({ "error": "precondition_failed", "message": msg }),
        ),
        StoreError::SensitiveCohortCode(msg) => err_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({ "error": "sensitive_code_cohort_unsupported", "message": msg }),
        ),
        StoreError::KekNotProvisioned(msg) => err_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({ "error": "kek_not_provisioned", "message": msg }),
        ),
        StoreError::X12InvalidIdentifier(msg) => err_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({ "error": "x12_invalid_identifier", "message": msg }),
        ),
        StoreError::UnknownOutcome(msg) => {
            let mut resp = (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({ "error": "unknown_outcome", "message": msg })),
            )
                .into_response();
            resp.headers_mut().insert(
                axum::http::header::RETRY_AFTER,
                HeaderValue::from_static("2"),
            );
            BoxedApiError(Box::new(resp))
        }
        StoreError::Backend(msg) => err_json(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "storage_backend_error", "message": msg }),
        ),
    }
}

fn extract_client_ip(headers: &HeaderMap) -> String {
    if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(first) = xff
            .split(',')
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        return first.to_string();
    }
    if let Some(xri) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return xri.to_string();
    }
    "local".to_string()
}

fn extract_optional_idempotency_key(headers: &HeaderMap) -> ApiResult<Option<String>> {
    let Some(raw_val) = headers.get("idempotency-key") else {
        return Ok(None);
    };
    let s = raw_val.to_str().map_err(|_| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_idempotency_key",
                "message": "Idempotency-Key must be valid visible ASCII"
            }),
        )
    })?;
    let trimmed = s.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed.chars().all(|c| c.is_ascii_graphic() || c == ' ')
    {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_idempotency_key",
                "message": "Idempotency-Key must be 1..=128 printable ASCII characters"
            }),
        ));
    }
    Ok(Some(trimmed.to_string()))
}

fn require_idempotency_key(headers: &HeaderMap) -> ApiResult<String> {
    extract_optional_idempotency_key(headers)?.ok_or_else(|| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "missing_idempotency_key",
                "message": "Idempotency-Key header is required on clinical/billing state-creating POST endpoints"
            }),
        )
    })
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedStaffContext {
    pub claims: StaffClaims,
    pub role: StaffRole,
    pub active_facility_id: String,
}

pub(crate) fn authenticate_staff(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<VerifiedStaffContext> {
    let bearer = extract_bearer(headers).ok_or_else(|| {
        err_text(
            StatusCode::UNAUTHORIZED,
            "Signed staff Bearer token required",
        )
    })?;
    let (claims, _token_role) = verify_staff_token(bearer, &state.jwt_secret, Utc::now())
        .map_err(|e| err_text(StatusCode::UNAUTHORIZED, e))?;

    let db_role_raw = state
        .store
        .get_account_role(&claims.sub)
        .map_err(map_store_error)?
        .ok_or_else(|| err_text(StatusCode::UNAUTHORIZED, "Staff account not found"))?;
    let role = StaffRole::from_role_str(&db_role_raw).ok_or_else(|| {
        err_text(
            StatusCode::UNAUTHORIZED,
            "Account does not hold a staff role",
        )
    })?;

    let default_fac = if claims.facility_id.trim().is_empty() {
        "fac-main".to_string()
    } else {
        claims.facility_id.trim().to_string()
    };
    let active_facility_id = if let Some(hdr_val) = headers.get("x-facility-id") {
        let s = hdr_val
            .to_str()
            .map_err(|_| err_text(StatusCode::BAD_REQUEST, "Invalid X-Facility-Id header"))?;
        if s.contains('\0') {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "Invalid NUL byte in X-Facility-Id",
            ));
        }
        let trimmed = s.trim();
        if trimmed.is_empty() {
            default_fac
        } else {
            trimmed.to_string()
        }
    } else {
        default_fac
    };

    let member = state
        .store
        .is_staff_member_of_facility(&claims.sub, &active_facility_id)
        .map_err(map_store_error)?;
    if !member {
        return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
            &active_facility_id,
            role,
        )));
    }

    Ok(VerifiedStaffContext {
        claims,
        role,
        active_facility_id,
    })
}

pub(crate) fn require_staff(
    state: &AppState,
    headers: &HeaderMap,
    perm: Permission,
) -> ApiResult<VerifiedStaffContext> {
    let ctx = authenticate_staff(state, headers)?;
    if !ctx.role.has_permission(perm) {
        return Err(err_rbac(RbacDeniedBody::insufficient(perm, ctx.role)));
    }
    Ok(ctx)
}

fn require_staff_all(
    state: &AppState,
    headers: &HeaderMap,
    perms: &[Permission],
) -> ApiResult<VerifiedStaffContext> {
    let ctx = authenticate_staff(state, headers)?;
    for perm in perms {
        if !ctx.role.has_permission(*perm) {
            return Err(err_rbac(RbacDeniedBody::insufficient(*perm, ctx.role)));
        }
    }
    Ok(ctx)
}

fn require_staff_any(
    state: &AppState,
    headers: &HeaderMap,
    perms: &[Permission],
) -> ApiResult<VerifiedStaffContext> {
    let ctx = authenticate_staff(state, headers)?;
    if !perms.iter().any(|p| ctx.role.has_permission(*p)) {
        let primary = perms.first().copied().unwrap_or(Permission::ManageAdmin);
        return Err(err_rbac(RbacDeniedBody::insufficient(primary, ctx.role)));
    }
    Ok(ctx)
}

fn require_admin_or_physician(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<VerifiedStaffContext> {
    let ctx = authenticate_staff(state, headers)?;
    if ctx.role.has_permission(Permission::ManageAdmin) || ctx.role == StaffRole::Physician {
        Ok(ctx)
    } else {
        Err(err_rbac(RbacDeniedBody::insufficient(
            Permission::ManageAdmin,
            ctx.role,
        )))
    }
}

fn require_admin_step_up(
    state: &AppState,
    headers: &HeaderMap,
    action_scope: &str,
    target_id: Option<&str>,
) -> ApiResult<VerifiedStaffContext> {
    let ctx = require_staff(state, headers, Permission::ManageAdmin)?;
    let raw_tok = headers
        .get("x-step-up-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            err_json(
                StatusCode::FORBIDDEN,
                json!({
                    "error": "step_up_required",
                    "action_scope": action_scope,
                    "message": "Single-use X-Step-Up-Token header is required"
                }),
            )
        })?;
    let consumed = state
        .store
        .consume_scoped_step_up_token(
            raw_tok,
            Some(&ctx.claims.sub),
            action_scope,
            target_id,
            Utc::now(),
        )
        .map_err(map_store_error)?;
    if consumed.is_none() {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            json!({
                "error": "invalid_step_up_token",
                "action_scope": action_scope,
                "message": "Invalid, expired, scope-mismatched, or already-used X-Step-Up-Token"
            }),
        ));
    }
    Ok(ctx)
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    db_engine: &'static str,
    llm_provider: &'static str,
    asr_provider: &'static str,
    asr_live_audio_configured: bool,
    data_class: DataClass,
    remote_fhir_configured: bool,
}

async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        db_engine: state.store.db_engine_name(),
        llm_provider: state.llm.name(),
        asr_provider: state.asr.name(),
        asr_live_audio_configured: state.asr.is_live_audio_configured(),
        data_class: state.data_class,
        remote_fhir_configured: state.remote_fhir.is_some(),
    })
}

async fn well_known_jwks_handler(State(state): State<AppState>) -> Json<Value> {
    Json(state.smart_signer.public_jwks_document())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RotateKekReq {
    new_kek_id: String,
}

async fn rotate_kek_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RotateKekReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let admin = require_admin_step_up(&state, &headers, "rotate_kek", None)?;
    if state.data_class == DataClass::LivePhi {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            json!({
                "error": "kek_rotation_disabled_in_live_phi",
                "message": "HTTP KEK rotation is disabled in live_phi mode; rotate via out-of-band KMS/CLI workflow"
            }),
        ));
    }
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_rotate_kek_payload",
                "message": format!("Secretless KEK rotation accepts only {{ \"new_kek_id\" }}: {}", e)
            }),
        )
    })?;
    let new_kid = req.new_kek_id.trim();
    if new_kid.is_empty() {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": "new_kek_id must not be empty" }),
        ));
    }
    let previous_kek_id = state.store.active_kek_id();
    let rotated_patients = state
        .store
        .rotate_master_kek_to_provisioned_id(new_kid, &admin.claims.sub, Utc::now())
        .map_err(map_store_error)?;
    let audit_chain_valid = state.store.verify_audit_chain().is_ok();
    Ok(Json(json!({
        "previous_kek_id": previous_kek_id,
        "active_kek_id": state.store.active_kek_id(),
        "rotated_patients": rotated_patients,
        "audit_chain_valid": audit_chain_valid,
    })))
}

async fn db_status_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<DbEngineStatusResponse>> {
    let _staff = require_admin_or_physician(&state, &headers)?;
    let status = state
        .store
        .get_db_engine_status()
        .map_err(map_store_error)?;
    Ok(Json(status))
}

async fn security_posture_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let _staff = require_admin_or_physician(&state, &headers)?;
    let (chain_valid, chain_len) = match state.store.verify_audit_chain() {
        Ok(len) => (true, len),
        Err(_) => (false, 0),
    };
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "db_engine": state.store.db_engine_name(),
        "data_class": state.data_class,
        "active_kek_id": state.store.active_kek_id(),
        "terminology_manifest": state.lexicon.manifest(),
        "asr_status": state.asr.status_info(),
        "audit_chain_valid": chain_valid,
        "audit_chain_length": chain_len,
    })))
}

async fn issue_clinician_mcp_token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let staff = require_staff_any(
        &state,
        &headers,
        &[Permission::ViewClinicalChart, Permission::ManageAdmin],
    )?;
    let now = Utc::now();
    let aud = clinician_mcp_audience(&state.public_base_url);
    let mut mcp_src = staff.claims.clone();
    mcp_src.role = staff.role.as_str().to_string();
    mcp_src.facility_id = staff.active_facility_id.clone();
    let token = issue_clinician_mcp_token(&mcp_src, &aud, &state.jwt_secret, now);
    let expires_at = now + Duration::hours(CLINICIAN_MCP_TOKEN_TTL_HOURS);
    Ok(Json(json!({
        "access_token": token,
        "mcp_token": token,
        "token_type": "Bearer",
        "audience": aud,
        "aud": aud,
        "role": staff.role,
        "clinician_id": staff.claims.sub,
        "facility_id": staff.active_facility_id,
        "expires_in": CLINICIAN_MCP_TOKEN_TTL_HOURS * 3600,
        "expires_at": fmt_utc_micros(expires_at),
    })))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct StepUpChallengeReq {
    proposal_id: Option<String>,
    action: Option<String>,
    target_id: Option<String>,
}

async fn step_up_challenge_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<StepUpChallengeReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let staff = require_staff(&state, &headers, Permission::ViewDemographics)?;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let proposal_id_opt = req
        .proposal_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let requested_action = req
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let target_id_opt = req
        .target_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let action_scope = match (requested_action, proposal_id_opt) {
        (Some(a), _) => a,
        (None, Some(_)) => "proposal_override",
        (None, None) => {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "action or proposal_id is required for step-up challenge",
            ));
        }
    };

    let now = Utc::now();
    let rec = match action_scope {
        "proposal_override" => {
            let pid = proposal_id_opt.ok_or_else(|| {
                err_text(
                    StatusCode::BAD_REQUEST,
                    "proposal_id is required when action is 'proposal_override'",
                )
            })?;
            let prop = state
                .store
                .get_proposal(pid)
                .map_err(map_store_error)?
                .ok_or_else(|| {
                    err_text(StatusCode::NOT_FOUND, format!("Proposal {} not found", pid))
                })?;
            state
                .store
                .create_step_up_challenge(
                    &staff.claims.sub,
                    &prop.proposal_id,
                    &prop.payload_sha256,
                    now,
                )
                .map_err(map_store_error)?
        }
        "rotate_kek" | "bulk_fhir" => {
            if !staff.role.has_permission(Permission::ManageAdmin) {
                return Err(err_rbac(RbacDeniedBody::insufficient(
                    Permission::ManageAdmin,
                    staff.role,
                )));
            }
            let payload_hash = sha256_hex(
                format!(
                    "step-up|{}|{}|{}",
                    action_scope,
                    staff.claims.sub,
                    target_id_opt.unwrap_or("*")
                )
                .as_bytes(),
            );
            state
                .store
                .create_scoped_step_up_challenge(
                    &staff.claims.sub,
                    action_scope,
                    target_id_opt,
                    action_scope,
                    &payload_hash,
                    now,
                )
                .map_err(map_store_error)?
        }
        "admin_shred" | "shred_vault" | "shred_vault_approver" => {
            if !staff.role.has_permission(Permission::ShredVault) {
                return Err(err_rbac(RbacDeniedBody::insufficient(
                    Permission::ShredVault,
                    staff.role,
                )));
            }
            let tid = target_id_opt.ok_or_else(|| {
                err_text(
                    StatusCode::BAD_REQUEST,
                    "target_id (patient_id) is required for vault shred step-up challenge",
                )
            })?;
            let payload_hash = sha256_hex(
                format!("step-up|{}|{}|{}", action_scope, staff.claims.sub, tid).as_bytes(),
            );
            state
                .store
                .create_scoped_step_up_challenge(
                    &staff.claims.sub,
                    action_scope,
                    Some(tid),
                    action_scope,
                    &payload_hash,
                    now,
                )
                .map_err(map_store_error)?
        }
        other => {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                format!("Unsupported step-up action scope '{}'", other),
            ));
        }
    };

    Ok(Json(json!({
        "challenge_id": rec.challenge_id,
        "nonce": rec.nonce,
        "proposal_id": rec.proposal_id,
        "action": rec.action_scope,
        "action_scope": rec.action_scope,
        "target_id": rec.target_id,
        "payload_sha256": rec.payload_sha256,
        "expires_at": rec.expires_at,
    })))
}

#[derive(Deserialize)]
struct StepUpVerifyReq {
    challenge_id: String,
    nonce: String,
    #[serde(alias = "step_up_pin", alias = "pin")]
    passcode: String,
}

async fn step_up_verify_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<StepUpVerifyReq>,
) -> ApiResult<Json<Value>> {
    let staff = require_staff(&state, &headers, Permission::ViewDemographics)?;
    let now = Utc::now();
    let client_ip = extract_client_ip(&headers);
    let pin_ok = state
        .store
        .verify_staff_step_up_pin(&staff.claims.sub, req.passcode.trim(), &client_ip, now)
        .map_err(map_store_error)?;
    if !pin_ok {
        return Err(err_text(
            StatusCode::UNAUTHORIZED,
            "Invalid dedicated step-up PIN during step-up verification",
        ));
    }
    let Some((step_up_token, expires_at)) = state
        .store
        .verify_step_up_challenge(&req.challenge_id, &staff.claims.sub, &req.nonce, now)
        .map_err(map_store_error)?
    else {
        return Err(err_text(
            StatusCode::FORBIDDEN,
            "Invalid, expired, or already-used step-up challenge",
        ));
    };
    Ok(Json(json!({
        "step_up_token": step_up_token,
        "expires_at": expires_at,
    })))
}

#[derive(Deserialize)]
struct BulkImportNdjsonReq {
    ndjson: String,
    source_system: Option<String>,
}

fn store_bulk_rows(
    store: &SqliteFhirStore,
    rows: &[(String, Value)],
    source_system: &str,
    active_facility_id: &str,
    now: DateTime<Utc>,
) -> ApiResult<std::collections::BTreeSet<String>> {
    let mut patient_ids = std::collections::BTreeSet::new();
    for (pid, res) in rows {
        let env = StoredResourceEnvelope::new(
            pid,
            source_system,
            TrustTier::ExternalAgentLogged,
            "v1",
            now,
            nextehr_core::fhir::extract_fhir_effective_time(res),
            res.clone(),
        )
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
        store
            .upsert_envelope(&env)
            .map_err(|e| err_text(StatusCode::BAD_REQUEST, e.to_string()))?;
        let _ = store.link_patient_to_facility(pid, active_facility_id);
        patient_ids.insert(pid.clone());
    }
    Ok(patient_ids)
}

async fn bulk_import_ndjson_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BulkImportNdjsonReq>,
) -> ApiResult<Json<Value>> {
    let admin = require_admin_step_up(&state, &headers, "bulk_fhir", None)?;
    let rows = smart_backend::parse_bulk_ndjson_lines(&req.ndjson, 1000)
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
    let now = Utc::now();
    let src = req.source_system.as_deref().unwrap_or("smart-bulk-ndjson");
    let patient_ids = store_bulk_rows(&state.store, &rows, src, &admin.active_facility_id, now)?;
    state
        .store
        .append_audit_event(
            "SYSTEM",
            "admin",
            &admin.claims.sub,
            "BULK_FHIR_NDJSON_IMPORT",
            patient_ids
                .iter()
                .map(|p| format!("Patient/{}", p))
                .collect(),
            &sha256_hex(req.ndjson.as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(json!({
        "imported_count": rows.len(),
        "patient_count": patient_ids.len(),
        "patient_ids": patient_ids,
        "trust_tier": TrustTier::ExternalAgentLogged,
    })))
}

#[derive(Deserialize)]
struct BulkPullExportReq {
    client_id: String,
    token_endpoint: String,
    fhir_base_url: String,
    group_id: Option<String>,
    source_system: Option<String>,
}

async fn bulk_pull_export_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BulkPullExportReq>,
) -> ApiResult<Json<Value>> {
    let admin = require_admin_step_up(&state, &headers, "bulk_fhir", None)?;
    let rows = smart_backend::execute_smart_backend_bulk_export(
        &state.smart_signer,
        &req.client_id,
        &req.token_endpoint,
        &req.fhir_base_url,
        req.group_id.as_deref(),
        state.ssrf_policy(),
    )
    .await
    .map_err(|e| err_text(StatusCode::BAD_GATEWAY, e))?;

    let now = Utc::now();
    let src = req
        .source_system
        .as_deref()
        .unwrap_or("smart-backend-bulk-export");
    let patient_ids = store_bulk_rows(&state.store, &rows, src, &admin.active_facility_id, now)?;
    let refs: Vec<String> = patient_ids
        .iter()
        .map(|p| format!("Patient/{}", p))
        .collect();
    state
        .store
        .append_audit_event(
            "SYSTEM",
            "admin",
            &admin.claims.sub,
            "SMART_BULK_EXPORT_PULL",
            refs.clone(),
            &sha256_hex(
                format!("{}|{}|{}", req.fhir_base_url, rows.len(), refs.join(",")).as_bytes(),
            ),
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(json!({
        "imported_count": rows.len(),
        "patient_count": patient_ids.len(),
        "patient_ids": patient_ids,
        "trust_tier": TrustTier::ExternalAgentLogged,
    })))
}

#[derive(Deserialize)]
struct BulkExportQuery {
    patient_id: Option<String>,
}

async fn bulk_export_ndjson_handler(
    State(state): State<AppState>,
    Query(q): Query<BulkExportQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let admin = require_admin_step_up(&state, &headers, "bulk_fhir", None)?;
    let now = Utc::now();
    let target_patients: Vec<String> = if let Some(pid) = q
        .patient_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !HttpFhirStore::is_valid_fhir_id(pid) {
            return Err(err_text(StatusCode::BAD_REQUEST, "Invalid patient_id"));
        }
        vec![pid.to_string()]
    } else {
        state
            .store
            .list_patients()
            .map_err(map_store_error)?
            .into_iter()
            .map(|p| p.patient_id)
            .collect()
    };

    let mut lines = Vec::new();
    let mut exported_patients = Vec::new();
    'outer: for pid in &target_patients {
        let envs = match state.store.fetch_patient_envelopes(pid).await {
            Ok(e) => e,
            Err(_) => continue,
        };
        if !envs.is_empty() {
            exported_patients.push(format!("Patient/{}", pid));
        }
        for env in envs {
            if lines.len() >= 1000 {
                break 'outer;
            }
            let mut val = env.raw_json.clone();
            if val.get("resourceType").and_then(|v| v.as_str()) == Some("Patient") {
                if val
                    .get("id")
                    .and_then(|v| v.as_str())
                    .is_none_or(|s| s.is_empty())
                {
                    val["id"] = json!(pid);
                }
            } else if val.pointer("/subject/reference").is_none()
                && val.pointer("/patient/reference").is_none()
            {
                val["subject"] = json!({ "reference": format!("Patient/{}", pid) });
            }
            let line = serde_json::to_string(&val)
                .map_err(|e| err_text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            lines.push(line);
        }
    }

    let body = lines.join("\n");
    state
        .store
        .append_audit_event(
            "SYSTEM",
            "admin",
            &admin.claims.sub,
            "BULK_FHIR_NDJSON_EXPORT",
            exported_patients,
            &sha256_hex(body.as_bytes()),
            now,
        )
        .map_err(map_store_error)?;

    Ok((
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "application/fhir+ndjson; charset=utf-8",
        )],
        body,
    )
        .into_response())
}

async fn list_patients_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<PatientListEntry>>> {
    match require_any_authenticated(&state, &headers)? {
        VerifiedCaller::Staff(staff) => {
            let patients = state
                .store
                .list_patients_for_facility(&staff.active_facility_id)
                .map_err(map_store_error)?;
            Ok(Json(patients))
        }
        VerifiedCaller::Patient(pclaims) => {
            let patients = state.store.list_patients().map_err(map_store_error)?;
            Ok(Json(
                patients
                    .into_iter()
                    .filter(|p| p.patient_id == pclaims.sub)
                    .collect(),
            ))
        }
    }
}

#[derive(Serialize)]
pub struct ChartViewResponse {
    pub chart: CompiledChart,
    pub safety_findings: SafetyReport,
    pub proposals: Vec<ClinicalProposal>,
}

#[derive(Clone)]
enum VerifiedCaller {
    Staff(VerifiedStaffContext),
    Patient(PatientClaims),
}

pub(crate) fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
}

fn require_patient_jwt_any(state: &AppState, headers: &HeaderMap) -> ApiResult<PatientClaims> {
    let bearer = extract_bearer(headers).ok_or_else(|| {
        err_text(
            StatusCode::UNAUTHORIZED,
            "Signed patient Bearer token required",
        )
    })?;
    let claims = verify_patient_token(bearer, &state.jwt_secret, Utc::now())
        .map_err(|e| err_text(StatusCode::UNAUTHORIZED, e))?;
    if state
        .store
        .is_patient_shredded(&claims.sub)
        .map_err(map_store_error)?
    {
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            json!({
                "error": "patient_vault_shredded",
                "message": "Patient vault has been crypto-shredded; patient session is terminated"
            }),
        ));
    }
    Ok(claims)
}

fn require_patient_jwt(
    state: &AppState,
    headers: &HeaderMap,
    expected_patient_id: &str,
) -> ApiResult<PatientClaims> {
    let claims = require_patient_jwt_any(state, headers)?;
    if claims.sub != expected_patient_id {
        return Err(err_text(
            StatusCode::FORBIDDEN,
            "Patient token subject does not match target patient",
        ));
    }
    Ok(claims)
}

fn require_any_authenticated(state: &AppState, headers: &HeaderMap) -> ApiResult<VerifiedCaller> {
    let bearer = extract_bearer(headers).ok_or_else(|| {
        err_text(
            StatusCode::UNAUTHORIZED,
            "Signed staff or patient Bearer token required",
        )
    })?;
    if verify_staff_token(bearer, &state.jwt_secret, Utc::now()).is_ok() {
        return authenticate_staff(state, headers).map(VerifiedCaller::Staff);
    }
    if verify_patient_token(bearer, &state.jwt_secret, Utc::now()).is_ok() {
        return require_patient_jwt_any(state, headers).map(VerifiedCaller::Patient);
    }
    Err(err_text(
        StatusCode::UNAUTHORIZED,
        "Invalid or expired token",
    ))
}

fn require_staff_perms_or_patient_owner(
    state: &AppState,
    headers: &HeaderMap,
    patient_id: &str,
    perms: &[Permission],
) -> ApiResult<VerifiedCaller> {
    match require_any_authenticated(state, headers)? {
        VerifiedCaller::Staff(ctx) => {
            if !perms.iter().any(|p| ctx.role.has_permission(*p)) {
                let primary = perms
                    .first()
                    .copied()
                    .unwrap_or(Permission::ViewClinicalChart);
                return Err(err_rbac(RbacDeniedBody::insufficient(primary, ctx.role)));
            }
            Ok(VerifiedCaller::Staff(ctx))
        }
        VerifiedCaller::Patient(p) => {
            if p.sub != patient_id {
                return Err(err_text(
                    StatusCode::FORBIDDEN,
                    "Patient token subject mismatch",
                ));
            }
            Ok(VerifiedCaller::Patient(p))
        }
    }
}

fn resolve_chart_access(
    state: &AppState,
    patient_id: &str,
    headers: &HeaderMap,
    allow_patient_owner: bool,
    wrong_patient_status: StatusCode,
) -> ApiResult<(ActorRole, PolicyMode, bool)> {
    if let Some(share_tok) = headers.get("x-share-session").and_then(|v| v.to_str().ok()) {
        let sess = state
            .store
            .lookup_share_session(share_tok, Utc::now())
            .map_err(map_store_error)?
            .ok_or_else(|| {
                err_text(StatusCode::UNAUTHORIZED, "Share session expired or invalid")
            })?;
        if sess.patient_id != patient_id {
            return Err(err_text(
                StatusCode::FORBIDDEN,
                "Share token patient mismatch",
            ));
        }
        return Ok((
            ActorRole::DoctorShareClinician {
                share_id: sess.share_id.clone(),
                clinician_name: sess.clinician_name,
            },
            PolicyMode::SharePolicy {
                share_id: sess.share_id,
                clinician_name: "Shared Viewer".to_string(),
                include_sensitive: sess.include_sensitive,
                include_unstructured_notes: sess.include_unstructured_notes,
            },
            true,
        ));
    }

    if let Some(bearer) = extract_bearer(headers)
        && verify_staff_token(bearer, &state.jwt_secret, Utc::now()).is_ok()
    {
        let staff = require_staff(state, headers, Permission::ViewClinicalChart)?;
        return Ok((
            ActorRole::Clinician {
                clinician_id: staff.claims.sub,
                display_name: staff.claims.display_name,
            },
            PolicyMode::FullClinician,
            false,
        ));
    }

    if allow_patient_owner {
        let pclaims = require_patient_jwt_any(state, headers)?;
        if pclaims.sub != patient_id {
            return Err(err_text(
                wrong_patient_status,
                "Patient token subject does not match target patient",
            ));
        }
        return Ok((
            ActorRole::PatientOwner {
                patient_id: pclaims.sub,
            },
            PolicyMode::FullPatientOwner,
            true,
        ));
    }

    Err(err_text(
        StatusCode::UNAUTHORIZED,
        "Signed staff Bearer token or active share session required",
    ))
}

#[derive(Deserialize)]
struct ChartQueryParams {
    as_of: Option<String>,
}

async fn get_chart_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<ChartQueryParams>,
    headers: HeaderMap,
) -> ApiResult<Json<ChartViewResponse>> {
    let now = Utc::now();
    let (actor, policy, is_share) =
        resolve_chart_access(&state, &id, &headers, true, StatusCode::UNAUTHORIZED)?;
    let (raw, compile_time) = if let Some(as_of_s) = q.as_of {
        let dt = DateTime::parse_from_rfc3339(&as_of_s)
            .map_err(|e| {
                err_text(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid as_of timestamp: {}", e),
                )
            })?
            .with_timezone(&Utc);
        let envs = state
            .store
            .fetch_envelopes_as_of(&id, dt)
            .map_err(map_store_error)?;
        (envs, dt)
    } else {
        let envs = state
            .store
            .fetch_patient_envelopes(&id)
            .await
            .map_err(map_store_error)?;
        (envs, now)
    };
    let snap = authorize_snapshot(
        &id,
        actor.clone(),
        &policy,
        raw,
        &state.lexicon,
        compile_time,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, compile_time);
    let safety_findings = evaluate_chart_read_side(&chart, &state.lexicon, compile_time);
    let proposals = if is_share {
        Vec::new()
    } else {
        state
            .store
            .list_proposals_for_patient(&id)
            .map_err(map_store_error)?
    };

    let (audit_actor_kind, audit_actor_id) = audit_actor_from_role(&actor);
    state
        .store
        .append_audit_event(
            &id,
            audit_actor_kind,
            &audit_actor_id,
            if is_share {
                "SHARE_CHART_READ"
            } else {
                "CLINICIAN_CHART_READ"
            },
            vec![format!("Patient/{}", id)],
            &chart.safety_readset_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(ChartViewResponse {
        chart,
        safety_findings,
        proposals,
    }))
}

fn audit_actor_from_role(actor: &ActorRole) -> (&'static str, String) {
    match actor {
        ActorRole::Clinician { clinician_id, .. } => ("clinician", clinician_id.clone()),
        ActorRole::DoctorShareClinician { share_id, .. } => ("clinician_share", share_id.clone()),
        ActorRole::PatientOwner { patient_id } => ("patient_owner", patient_id.clone()),
        ActorRole::ExternalMcpAgent { grant_id, .. } => ("mcp_agent", grant_id.clone()),
    }
}

#[derive(Deserialize)]
struct ImportBundleReq {
    bundle: Value,
    source_system: Option<String>,
    #[serde(rename = "trust_tier")]
    _untrusted_trust_tier: Option<TrustTier>,
}

fn normalize_apple_health_or_bundle(raw: &Value) -> Value {
    if raw.get("resourceType").and_then(|v| v.as_str()) == Some("Bundle")
        && raw.get("entry").and_then(|v| v.as_array()).is_some()
    {
        return raw.clone();
    }
    if let Some(arr) = raw.as_array() {
        let entries: Vec<Value> = arr
            .iter()
            .filter_map(|item| {
                let res = item.get("fhirResource").unwrap_or(item);
                res.get("resourceType").map(|_| json!({ "resource": res }))
            })
            .collect();
        return json!({ "resourceType": "Bundle", "type": "collection", "entry": entries });
    }
    let single = raw.get("fhirResource").unwrap_or(raw);
    json!({ "resourceType": "Bundle", "type": "collection", "entry": [{ "resource": single }] })
}

async fn import_bundle_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ImportBundleReq>,
) -> ApiResult<Json<Value>> {
    let user = require_staff_perms_or_patient_owner(
        &state,
        &headers,
        &id,
        &[Permission::EnterExternalResults],
    )?;
    let (derived_tier, actor_kind, actor_id, default_src) = match &user {
        VerifiedCaller::Staff(c) => (
            TrustTier::ClinicianVerifiedEhr,
            "clinician",
            c.claims.sub.as_str(),
            "clinician-import",
        ),
        VerifiedCaller::Patient(p) => (
            TrustTier::PatientSelfReported,
            "patient_owner",
            p.sub.as_str(),
            "patient-import",
        ),
    };
    let now = Utc::now();
    let normalized_bundle = normalize_apple_health_or_bundle(&req.bundle);
    let count = state
        .store
        .import_fhir_bundle(
            &id,
            &normalized_bundle,
            req.source_system.as_deref().unwrap_or(default_src),
            derived_tier,
            now,
        )
        .map_err(|e| match e {
            StoreError::VaultShredded(_) => map_store_error(e),
            other => err_text(StatusCode::BAD_REQUEST, other.to_string()),
        })?;

    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            actor_id,
            "FHIR_BUNDLE_IMPORT",
            vec![format!("Patient/{}", id)],
            &sha256_hex(req.bundle.to_string().as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(
        json!({ "imported_count": count, "trust_tier": derived_tier }),
    ))
}

#[derive(Deserialize)]
struct ImportCcdaReq {
    xml: String,
    source_system: Option<String>,
}

async fn import_ccda_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ImportCcdaReq>,
) -> ApiResult<Json<Value>> {
    let user = require_staff_perms_or_patient_owner(
        &state,
        &headers,
        &id,
        &[Permission::EnterExternalResults],
    )?;
    let (derived_tier, actor_kind, actor_id, default_src) = match &user {
        VerifiedCaller::Staff(c) => (
            TrustTier::ClinicianVerifiedEhr,
            "clinician",
            c.claims.sub.as_str(),
            "clinician-ccda-import",
        ),
        VerifiedCaller::Patient(p) => (
            TrustTier::PatientSelfReported,
            "patient_owner",
            p.sub.as_str(),
            "patient-ccda-import",
        ),
    };
    let parsed = nextehr_core::ccda::parse_ccda_to_fhir_bundle(&req.xml, &id)
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
    let now = Utc::now();
    let count = state
        .store
        .import_fhir_bundle(
            &id,
            &parsed.bundle,
            req.source_system.as_deref().unwrap_or(default_src),
            derived_tier,
            now,
        )
        .map_err(|e| match e {
            StoreError::VaultShredded(_) => map_store_error(e),
            other => err_text(StatusCode::BAD_REQUEST, other.to_string()),
        })?;
    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            actor_id,
            "CCDA_XML_IMPORT",
            vec![format!("Patient/{}", id)],
            &sha256_hex(req.xml.as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(json!({
        "imported_count": count,
        "resource_counts": parsed.resource_counts,
        "warnings": parsed.warnings,
        "trust_tier": derived_tier
    })))
}

async fn export_bundle_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let (actor, policy, _) =
        resolve_chart_access(&state, &id, &headers, true, StatusCode::FORBIDDEN)?;
    let now = Utc::now();
    let envs = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let exported_envs = if matches!(policy, PolicyMode::SharePolicy { .. }) {
        authorize_snapshot(&id, actor.clone(), &policy, envs, &state.lexicon, now)
            .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?
            .envelopes()
            .to_vec()
    } else {
        envs
    };
    let refs: Vec<String> = exported_envs
        .iter()
        .map(|e| format!("{}/{}", e.resource_type, e.resource_id))
        .collect();
    let entries: Vec<Value> = exported_envs
        .into_iter()
        .map(|e| json!({ "resource": e.raw_json }))
        .collect();
    let bundle = json!({
        "resourceType": "Bundle",
        "type": "collection",
        "entry": entries
    });
    let (actor_kind, actor_id) = audit_actor_from_role(&actor);
    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            &actor_id,
            "FHIR_BUNDLE_EXPORT",
            refs,
            &sha256_hex(bundle.to_string().as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(bundle))
}

async fn export_ccda_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let (actor, policy, _) =
        resolve_chart_access(&state, &id, &headers, true, StatusCode::FORBIDDEN)?;
    let now = Utc::now();
    let (actor_kind, actor_id) = audit_actor_from_role(&actor);
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(&id, actor, &policy, raw, &state.lexicon, now)
        .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let xml = nextehr_core::ccda::export_chart_to_ccda_xml(&chart);

    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            &actor_id,
            "CCDA_XML_EXPORT",
            vec![format!("Patient/{}", id)],
            &sha256_hex(xml.as_bytes()),
            now,
        )
        .map_err(map_store_error)?;

    let safe_id: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let disp = format!("attachment; filename=\"nextehr-{}-ccda.xml\"", safe_id);
    Ok((
        StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/xml; charset=utf-8".to_string(),
            ),
            (axum::http::header::CONTENT_DISPOSITION, disp),
        ],
        xml,
    )
        .into_response())
}

async fn get_raw_resource_handler(
    State(state): State<AppState>,
    Path((id, rtype, rid)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> ApiResult<Json<StoredResourceEnvelope>> {
    let now = Utc::now();
    let (actor, policy, _) =
        resolve_chart_access(&state, &id, &headers, true, StatusCode::UNAUTHORIZED)?;
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(&id, actor.clone(), &policy, raw, &state.lexicon, now)
        .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let env = snap
        .envelopes()
        .iter()
        .find(|e| e.resource_type == rtype && e.resource_id == rid)
        .cloned()
        .ok_or_else(|| {
            err_text(
                StatusCode::NOT_FOUND,
                "Resource not found or withheld by consent",
            )
        })?;
    let (actor_kind, actor_id) = audit_actor_from_role(&actor);
    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            &actor_id,
            "RAW_FHIR_RESOURCE_READ",
            vec![format!("{}/{}", env.resource_type, env.resource_id)],
            &env.content_sha256,
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(env))
}

#[derive(Deserialize)]
struct ClinicianQueryReq {
    patient_id: String,
    encounter_id: Option<String>,
    query: String,
}

#[derive(Serialize)]
struct ClinicianQueryResp {
    workspace: WorkspaceResponse,
    chart: CompiledChart,
    safety_findings: SafetyReport,
    created_proposals: Vec<ClinicalProposal>,
}

async fn clinician_query_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ClinicianQueryReq>,
) -> ApiResult<Json<ClinicianQueryResp>> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    let claims = &staff.claims;
    let t0 = std::time::Instant::now();
    let now = Utc::now();
    let actor = ActorRole::Clinician {
        clinician_id: claims.sub.clone(),
        display_name: claims.display_name.clone(),
    };
    let raw = state
        .store
        .fetch_patient_envelopes(&req.patient_id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(
        &req.patient_id,
        actor,
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let safety_findings = evaluate_chart_read_side(&chart, &state.lexicon, now);

    let plan = state
        .llm
        .plan_clinician_response(&req.query, &chart, state.data_class)
        .await
        .map_err(|e| err_text(StatusCode::BAD_GATEWAY, e.to_string()))?;

    let direct_answer = verify_grounding(&plan.raw_narrative, &chart);

    let mut created_proposals = Vec::new();
    let mut created_ids = Vec::new();
    if let Some(kind) = plan.proposed_draft {
        let can_stage = match &kind {
            ProposalKind::DraftNote(_) => staff.role.has_permission(Permission::SignEncounterNote),
            ProposalKind::PendedDraftOrder(_) => {
                staff.role.has_permission(Permission::PrescribeMeds)
            }
        };
        if can_stage {
            let enc_id = req
                .encounter_id
                .unwrap_or_else(|| "enc-current".to_string());
            let prop = create_proposal(&req.patient_id, &enc_id, kind, &chart, &state.lexicon, now);
            state.store.save_proposal(&prop).map_err(map_store_error)?;
            created_ids.push(prop.proposal_id.clone());
            created_proposals.push(prop);
        }
    }

    let sev_label = created_proposals
        .first()
        .map(|p| format!("{:?}", p.safety_report.overall_severity).to_lowercase())
        .unwrap_or_else(|| format!("{:?}", safety_findings.overall_severity).to_lowercase());
    let _ = state.store.record_pilot_metric(
        t0.elapsed().as_secs_f64() * 1000.0,
        &sev_label,
        None,
        0,
        now,
    );

    state
        .store
        .append_audit_event(
            &req.patient_id,
            "clinician",
            &claims.sub,
            "CLINICIAN_COPILOT_QUERY",
            created_ids.clone(),
            &chart.safety_readset_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(ClinicianQueryResp {
        workspace: WorkspaceResponse {
            direct_answer,
            cards: plan.cards,
            created_proposal_ids: created_ids,
        },
        chart,
        safety_findings,
        created_proposals,
    }))
}

#[derive(Deserialize)]
struct CreateProposalReq {
    patient_id: String,
    encounter_id: Option<String>,
    kind: ProposalKind,
}

fn required_permission_for_proposal_kind(kind: &ProposalKind) -> Permission {
    match kind {
        ProposalKind::DraftNote(_) => Permission::SignEncounterNote,
        ProposalKind::PendedDraftOrder(_) => Permission::PrescribeMeds,
    }
}

async fn create_proposal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateProposalReq>,
) -> ApiResult<Json<ClinicalProposal>> {
    let staff = require_staff_any(
        &state,
        &headers,
        &[Permission::PrescribeMeds, Permission::SignEncounterNote],
    )?;
    let kind_perm = required_permission_for_proposal_kind(&req.kind);
    if !staff.role.has_permission(kind_perm) {
        return Err(err_rbac(RbacDeniedBody::insufficient(
            kind_perm, staff.role,
        )));
    }
    let claims = staff.claims;
    let now = Utc::now();
    let clinician_id = claims.sub.clone();
    let actor = ActorRole::Clinician {
        clinician_id: claims.sub,
        display_name: claims.display_name,
    };
    let raw = state
        .store
        .fetch_patient_envelopes(&req.patient_id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(
        &req.patient_id,
        actor,
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let prop = create_proposal(
        &req.patient_id,
        req.encounter_id.as_deref().unwrap_or("enc-current"),
        req.kind,
        &chart,
        &state.lexicon,
        now,
    );
    state.store.save_proposal(&prop).map_err(map_store_error)?;
    state
        .store
        .append_audit_event(
            &req.patient_id,
            "clinician",
            &clinician_id,
            "CLINICAL_PROPOSAL_CREATED",
            vec![format!("Proposal/{}", prop.proposal_id)],
            &prop.payload_sha256,
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(prop))
}

#[derive(Deserialize)]
struct SafetySimulateReq {
    patient_id: String,
    medication_name: String,
    rxnorm_code: Option<String>,
    dose_mg: Option<f64>,
    daily_frequency: Option<f64>,
    sig: Option<String>,
}

#[derive(Serialize)]
struct SafetySimulateResp {
    patient_id: String,
    simulation_only: bool,
    evaluated_at: DateTime<Utc>,
    safety_report: SafetyReport,
    safety_readset_sha256: String,
    terminology_sha256: String,
    completeness: ChartCompleteness,
    notices: Vec<DisclosureNotice>,
}

/// Read-only pre-draft safety simulation. Writes NOTHING except one zero-PHI audit row:
/// no proposal, no order, no envelope, no pilot metric.
async fn clinician_safety_simulate_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SafetySimulateReq>,
) -> ApiResult<Json<SafetySimulateResp>> {
    let staff = require_staff(&state, &headers, Permission::PrescribeMeds)?;
    let claims = staff.claims;

    let medication_name = req.medication_name.trim().to_string();
    if medication_name.is_empty() || medication_name.chars().count() > 200 {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "medication_name must be 1-200 characters",
        ));
    }
    let rxnorm_code = req
        .rxnorm_code
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if rxnorm_code
        .as_ref()
        .is_some_and(|c| c.len() > 12 || !c.chars().all(|ch| ch.is_ascii_digit()))
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "rxnorm_code must be a numeric RxCUI (max 12 digits)",
        ));
    }
    if req.dose_mg.is_some_and(|d| !d.is_finite())
        || req.daily_frequency.is_some_and(|f| !f.is_finite())
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "dose_mg and daily_frequency must be finite numbers",
        ));
    }
    let sig = req
        .sig
        .map(|s| s.trim().chars().take(500).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Pre-draft safety simulation (not an order)".to_string());

    let now = Utc::now();
    let actor = ActorRole::Clinician {
        clinician_id: claims.sub.clone(),
        display_name: claims.display_name.clone(),
    };
    let raw = state
        .store
        .fetch_patient_envelopes(&req.patient_id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(
        &req.patient_id,
        actor,
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let candidate = DraftOrderCandidate {
        medication_name,
        rxnorm_code,
        dose_mg: req.dose_mg,
        daily_frequency: req.daily_frequency,
        sig,
    };
    let safety_report = evaluate_order_proposal(&candidate, &chart, &state.lexicon, now);

    // Zero-PHI audit binding: readset + terminology + verdict shape only (no drug name/code/dose).
    let payload_sha256 = sha256_hex(
        format!(
            "safety-simulate|{}|{}|{:?}|{}",
            chart.safety_readset_sha256,
            chart.terminology_sha256,
            safety_report.overall_severity,
            safety_report.findings.len()
        )
        .as_bytes(),
    );
    state
        .store
        .append_audit_event(
            &req.patient_id,
            "clinician",
            &claims.sub,
            "CLINICIAN_SAFETY_SIMULATION",
            vec![format!("Patient/{}", req.patient_id)],
            &payload_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(SafetySimulateResp {
        patient_id: req.patient_id,
        simulation_only: true,
        evaluated_at: now,
        safety_report,
        safety_readset_sha256: chart.safety_readset_sha256,
        terminology_sha256: chart.terminology_sha256,
        completeness: chart.completeness,
        notices: chart.notices,
    }))
}

async fn list_proposals_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(patient_id): Path<String>,
) -> ApiResult<Json<Vec<ClinicalProposal>>> {
    let _staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    state
        .store
        .list_proposals_for_patient(&patient_id)
        .map(Json)
        .map_err(map_store_error)
}

#[derive(Deserialize)]
struct SignProposalApiReq {
    #[serde(default, rename = "clinician_id")]
    _untrusted_clinician_id: Option<String>,
    #[serde(default, rename = "clinician_name")]
    _untrusted_clinician_name: Option<String>,
    #[serde(default)]
    step_up_token: Option<String>,
    sign_off: SignOffRequest,
}

async fn sign_proposal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(proposal_id): Path<String>,
    Json(req): Json<SignProposalApiReq>,
) -> ApiResult<Json<CommitOutcome>> {
    let staff = require_staff_any(
        &state,
        &headers,
        &[Permission::PrescribeMeds, Permission::SignEncounterNote],
    )?;
    let claims = &staff.claims;
    let now = Utc::now();
    // Critical invariant: human clinician capability is minted strictly from verified JWT claims
    let clinician = auth_mint_human_clinician_capability(&claims.sub, &claims.display_name, now)
        .map_err(|e| err_text(StatusCode::UNAUTHORIZED, e.to_string()))?;

    let prop = state
        .store
        .get_proposal(&proposal_id)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_text(
                StatusCode::NOT_FOUND,
                format!("Proposal {} not found", proposal_id),
            )
        })?;

    let kind_perm = required_permission_for_proposal_kind(&prop.kind);
    if !staff.role.has_permission(kind_perm) {
        return Err(err_rbac(RbacDeniedBody::insufficient(
            kind_perm, staff.role,
        )));
    }

    let needs_live_step_up = state.data_class == DataClass::LivePhi
        && prop.safety_report.overall_severity == nextehr_safety::rules::SafetySeverity::Block;
    let supplied_step_up = req
        .step_up_token
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            headers
                .get("x-step-up-token")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if let Some(tok) = supplied_step_up {
        let ok = state
            .store
            .consume_step_up_token(
                tok,
                &claims.sub,
                &prop.proposal_id,
                &prop.payload_sha256,
                now,
            )
            .map_err(map_store_error)?;
        if !ok {
            return Err(err_text(
                StatusCode::FORBIDDEN,
                "Invalid, expired, or already-used step_up_token",
            ));
        }
    } else if needs_live_step_up {
        return Err(err_text(
            StatusCode::FORBIDDEN,
            "Cryptographic step-up challenge verification required to override Block hazard in live_phi mode",
        ));
    }

    let raw = state
        .store
        .fetch_patient_envelopes(&prop.patient_id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(
        &prop.patient_id,
        ActorRole::Clinician {
            clinician_id: clinician.clinician_id().to_string(),
            display_name: clinician.display_name().to_string(),
        },
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let live_chart = compile_chart(&snap, &state.lexicon, now);

    let outcome = sign_and_commit_proposal(
        &state.store,
        &prop,
        &live_chart,
        &clinician,
        &req.sign_off,
        &state.lexicon,
        now,
    )
    .await
    .map_err(|e| match e {
        GateError::StaleReadSet => err_text(StatusCode::CONFLICT, e.to_string()),
        GateError::ConfirmationRequired | GateError::BlockOverrideRequired => {
            err_text(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
        }
        GateError::AlreadyFinalized | GateError::ProposalExpired => {
            err_text(StatusCode::CONFLICT, e.to_string())
        }
        other => err_text(StatusCode::BAD_REQUEST, other.to_string()),
    })?;

    Ok(Json(outcome))
}

// ---- Daily-Driver EHR Workflows: Worklist, Care Gaps, Clinician Direct Entry & Proposal Rejection ----

/// pending_review AND not yet expired.
fn is_live_pending(p: &ClinicalProposal, now: DateTime<Utc>) -> bool {
    p.status == ProposalStatus::PendingReview && p.expires_at > now
}

fn care_gap_context(proposals: &[ClinicalProposal], now: DateTime<Utc>) -> CareGapContext {
    CareGapContext {
        pending_draft_notes: proposals
            .iter()
            .filter(|p| is_live_pending(p, now) && matches!(p.kind, ProposalKind::DraftNote(_)))
            .count(),
    }
}

/// Recompile the FullClinician view after a write (fresh Utc::now()).
async fn clinician_post_write_view(
    state: &AppState,
    patient_id: &str,
    claims: &StaffClaims,
) -> ApiResult<(
    CompiledChart,
    SafetyReport,
    Vec<CareGapItem>,
    Vec<ClinicalProposal>,
)> {
    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(patient_id)
        .await
        .map_err(map_store_error)?;
    let actor = ActorRole::Clinician {
        clinician_id: claims.sub.clone(),
        display_name: claims.display_name.clone(),
    };
    let snap = authorize_snapshot(
        patient_id,
        actor,
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let report = evaluate_chart_read_side(&chart, &state.lexicon, now);
    let proposals = state
        .store
        .list_proposals_for_patient(patient_id)
        .map_err(map_store_error)?;
    let ctx = care_gap_context(&proposals, now);
    let gaps = compute_care_gaps_with_context(&chart, &report, &state.lexicon, &ctx);
    Ok((chart, report, gaps, proposals))
}

fn short_id() -> String {
    Uuid::new_v4().simple().to_string()[..12].to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct VitalReading {
    pub value: f64,
    pub unit: String,
    pub effective_time: DateTime<Utc>,
    pub verified: bool,
    pub citation: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LatestVitals {
    pub systolic_bp: Option<VitalReading>,
    pub diastolic_bp: Option<VitalReading>,
    pub heart_rate: Option<VitalReading>,
    pub spo2: Option<VitalReading>,
    pub temperature: Option<VitalReading>,
    pub weight: Option<VitalReading>,
}

fn latest_vital_reading(chart: &CompiledChart, kind: AnalyteKind) -> Option<VitalReading> {
    let pt = chart
        .lab_trends
        .iter()
        .find(|t| t.kind == kind)
        .and_then(|t| t.latest_any.as_ref())?;
    Some(VitalReading {
        value: pt.value,
        unit: pt.unit.clone(),
        effective_time: pt.effective_time,
        verified: pt.trust_tier.is_clinician_verified(),
        citation: pt.provenance.citation_tag(),
    })
}

fn build_latest_vitals(chart: &CompiledChart) -> LatestVitals {
    LatestVitals {
        systolic_bp: latest_vital_reading(chart, AnalyteKind::SystolicBp),
        diastolic_bp: latest_vital_reading(chart, AnalyteKind::DiastolicBp),
        heart_rate: latest_vital_reading(chart, AnalyteKind::HeartRate),
        spo2: latest_vital_reading(chart, AnalyteKind::Spo2),
        temperature: latest_vital_reading(chart, AnalyteKind::Temperature),
        weight: latest_vital_reading(chart, AnalyteKind::Weight),
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct WorklistRow {
    pub patient_id: String,
    pub display_name: String,
    pub age_years: Option<f64>,
    pub biological_sex: Option<BiologicalSex>,
    pub code_status: String,
    pub allergy_status: AllergyStatus,
    pub allergy_count: usize,
    pub overall_severity: SafetySeverity,
    pub block_count: usize,
    pub pending_proposals: usize,
    pub pending_block_proposals: usize,
    pub care_gap_counts: CareGapCounts,
    pub top_care_gaps: Vec<CareGapItem>,
    pub verified_egfr: Option<f64>,
    pub latest_vitals: LatestVitals,
    pub last_encounter: Option<CompiledEncounter>,
    pub active_problem_count: usize,
    pub active_medication_count: usize,
    pub pgx_flags: Vec<String>,
    pub completeness: ChartCompleteness,
    pub safety_readset_sha256: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct WorklistResponse {
    pub generated_at: DateTime<Utc>,
    pub rows: Vec<WorklistRow>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CareGapsResponse {
    pub patient_id: String,
    pub as_of: DateTime<Utc>,
    pub care_gaps: Vec<CareGapItem>,
    pub counts: CareGapCounts,
    pub overall_severity: SafetySeverity,
    pub safety_readset_sha256: String,
    pub completeness: ChartCompleteness,
    pub read_only: bool,
}

#[derive(Debug, Default, Deserialize)]
struct RecordVitalsReq {
    #[serde(default)]
    systolic_bp: Option<f64>,
    #[serde(default)]
    diastolic_bp: Option<f64>,
    #[serde(default)]
    heart_rate: Option<f64>,
    #[serde(default)]
    spo2: Option<f64>,
    #[serde(default)]
    temperature: Option<f64>,
    #[serde(default)]
    temperature_unit: Option<String>,
    #[serde(default)]
    weight_kg: Option<f64>,
    #[serde(default)]
    effective_time: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RecordAllergyReq {
    #[serde(default)]
    nkda: bool,
    #[serde(default)]
    substance: Option<String>,
    #[serde(default)]
    rxnorm_code: Option<String>,
    #[serde(default)]
    reaction: Option<String>,
    #[serde(default)]
    criticality: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RecordConditionReq {
    #[serde(default)]
    display: Option<String>,
    #[serde(default)]
    snomed_code: Option<String>,
    #[serde(default)]
    clinical_status: Option<String>,
    #[serde(default)]
    onset_date: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct RejectProposalReq {
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClinicalWriteResponse {
    pub patient_id: String,
    pub written_refs: Vec<String>,
    pub audit_id: String,
    pub chart: CompiledChart,
    pub safety_report: SafetyReport,
    pub care_gaps: Vec<CareGapItem>,
    pub proposals: Vec<ClinicalProposal>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RejectProposalResponse {
    pub proposal: ClinicalProposal,
    pub chart: CompiledChart,
    pub safety_report: SafetyReport,
    pub care_gaps: Vec<CareGapItem>,
    pub proposals: Vec<ClinicalProposal>,
}

async fn clinician_worklist_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<WorklistResponse>> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    let claims = &staff.claims;
    let now = Utc::now();
    let patients = state
        .store
        .list_patients_for_facility(&staff.active_facility_id)
        .map_err(map_store_error)?;

    let mut rows = Vec::with_capacity(patients.len());
    for entry in patients {
        let Ok(raw) = state.store.fetch_patient_envelopes(&entry.patient_id).await else {
            continue;
        };
        let actor = ActorRole::Clinician {
            clinician_id: claims.sub.clone(),
            display_name: claims.display_name.clone(),
        };
        let Ok(snap) = authorize_snapshot(
            &entry.patient_id,
            actor,
            &PolicyMode::FullClinician,
            raw,
            &state.lexicon,
            now,
        ) else {
            continue;
        };
        let chart = compile_chart(&snap, &state.lexicon, now);
        let report = evaluate_chart_read_side(&chart, &state.lexicon, now);
        let proposals = state
            .store
            .list_proposals_for_patient(&entry.patient_id)
            .unwrap_or_default();
        let ctx = care_gap_context(&proposals, now);
        let gaps = compute_care_gaps_with_context(&chart, &report, &state.lexicon, &ctx);
        let counts = care_gap_counts(&gaps);

        state
            .store
            .append_audit_event(
                &entry.patient_id,
                "clinician",
                &claims.sub,
                "CLINICIAN_WORKLIST_READ",
                vec![format!("Patient/{}", entry.patient_id)],
                &chart.safety_readset_sha256,
                now,
            )
            .map_err(map_store_error)?;

        let display_name = if chart.safety_banner.patient_name.trim().is_empty() {
            entry.display_name
        } else {
            chart.safety_banner.patient_name.clone()
        };
        let block_count = report
            .findings
            .iter()
            .filter(|f| f.severity == SafetySeverity::Block)
            .count();
        let pending_proposals = proposals.iter().filter(|p| is_live_pending(p, now)).count();
        let pending_block_proposals = proposals
            .iter()
            .filter(|p| {
                is_live_pending(p, now) && p.safety_report.overall_severity == SafetySeverity::Block
            })
            .count();
        let top_care_gaps: Vec<CareGapItem> = gaps.iter().take(3).cloned().collect();
        let latest_vitals = build_latest_vitals(&chart);
        let last_encounter = chart.encounters.first().cloned();
        let active_problem_count = chart
            .conditions
            .iter()
            .filter(|c| c.clinical_status == "active")
            .count();
        let active_medication_count = chart.active_medications.len();
        let pgx_flags: Vec<String> = chart
            .pgx_markers
            .iter()
            .map(|m| format!("{} {}", m.gene, m.phenotype))
            .collect();

        rows.push(WorklistRow {
            patient_id: entry.patient_id,
            display_name,
            age_years: chart.safety_banner.age_years,
            biological_sex: chart.safety_banner.biological_sex,
            code_status: chart.safety_banner.code_status.clone(),
            allergy_status: chart.safety_banner.allergy_status.clone(),
            allergy_count: chart.safety_banner.allergies.len(),
            overall_severity: report.overall_severity,
            block_count,
            pending_proposals,
            pending_block_proposals,
            care_gap_counts: counts,
            top_care_gaps,
            verified_egfr: chart.safety_banner.verified_egfr,
            latest_vitals,
            last_encounter,
            active_problem_count,
            active_medication_count,
            pgx_flags,
            completeness: chart.completeness,
            safety_readset_sha256: chart.safety_readset_sha256,
        });
    }

    rows.sort_by(|a, b| {
        b.overall_severity
            .cmp(&a.overall_severity)
            .then_with(|| b.care_gap_counts.critical.cmp(&a.care_gap_counts.critical))
            .then_with(|| b.pending_block_proposals.cmp(&a.pending_block_proposals))
            .then_with(|| a.display_name.cmp(&b.display_name))
            .then_with(|| a.patient_id.cmp(&b.patient_id))
    });

    Ok(Json(WorklistResponse {
        generated_at: now,
        rows,
    }))
}

async fn care_gaps_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<ChartQueryParams>,
    headers: HeaderMap,
) -> ApiResult<Json<CareGapsResponse>> {
    let now = Utc::now();
    let (actor, policy, restricted) =
        resolve_chart_access(&state, &id, &headers, true, StatusCode::UNAUTHORIZED)?;
    let has_as_of = q.as_of.is_some();
    let (raw, compile_time) = if let Some(as_of_s) = q.as_of {
        let dt = DateTime::parse_from_rfc3339(&as_of_s)
            .map_err(|e| {
                err_text(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid as_of timestamp: {}", e),
                )
            })?
            .with_timezone(&Utc);
        let envs = state
            .store
            .fetch_envelopes_as_of(&id, dt)
            .map_err(map_store_error)?;
        (envs, dt)
    } else {
        let envs = state
            .store
            .fetch_patient_envelopes(&id)
            .await
            .map_err(map_store_error)?;
        (envs, now)
    };
    let snap = authorize_snapshot(
        &id,
        actor.clone(),
        &policy,
        raw,
        &state.lexicon,
        compile_time,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, compile_time);
    let safety = evaluate_chart_read_side(&chart, &state.lexicon, compile_time);
    let read_only = restricted || has_as_of;
    let ctx = if !read_only {
        let proposals = state
            .store
            .list_proposals_for_patient(&id)
            .map_err(map_store_error)?;
        care_gap_context(&proposals, now)
    } else {
        CareGapContext::default()
    };
    let care_gaps = compute_care_gaps_with_context(&chart, &safety, &state.lexicon, &ctx);
    let counts = care_gap_counts(&care_gaps);

    let (audit_actor_kind, audit_actor_id) = audit_actor_from_role(&actor);
    state
        .store
        .append_audit_event(
            &id,
            audit_actor_kind,
            &audit_actor_id,
            "CARE_GAPS_READ",
            vec![format!("Patient/{}", id)],
            &chart.safety_readset_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(CareGapsResponse {
        patient_id: id,
        as_of: chart.as_of,
        care_gaps,
        counts,
        overall_severity: safety.overall_severity,
        safety_readset_sha256: chart.safety_readset_sha256,
        completeness: chart.completeness,
        read_only,
    }))
}

async fn record_vitals_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordVitalsReq>, JsonRejection>,
) -> ApiResult<Json<ClinicalWriteResponse>> {
    let staff = require_staff(&state, &headers, Permission::PlaceOrders)?;
    let claims = staff.claims;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let has_any = req.systolic_bp.is_some()
        || req.diastolic_bp.is_some()
        || req.heart_rate.is_some()
        || req.spo2.is_some()
        || req.temperature.is_some()
        || req.weight_kg.is_some();
    if !has_any {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "At least one vital measurement (systolic_bp, diastolic_bp, heart_rate, spo2, temperature, weight_kg) is required",
        ));
    }

    let bp_pair = match (req.systolic_bp, req.diastolic_bp) {
        (Some(sbp), Some(dbp)) => {
            if !sbp.is_finite() || !(40.0..=300.0).contains(&sbp) {
                return Err(err_text(
                    StatusCode::BAD_REQUEST,
                    "systolic_bp must be between 40 and 300 mmHg",
                ));
            }
            if !dbp.is_finite() || !(20.0..=200.0).contains(&dbp) {
                return Err(err_text(
                    StatusCode::BAD_REQUEST,
                    "diastolic_bp must be between 20 and 200 mmHg",
                ));
            }
            if dbp >= sbp || dbp.round() >= sbp.round() {
                return Err(err_text(
                    StatusCode::BAD_REQUEST,
                    "diastolic_bp must be less than systolic_bp",
                ));
            }
            Some((sbp.round(), dbp.round()))
        }
        (Some(_), None) => {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "diastolic_bp is required when systolic_bp is provided",
            ));
        }
        (None, Some(_)) => {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "systolic_bp is required when diastolic_bp is provided",
            ));
        }
        (None, None) => None,
    };

    let hr_val = if let Some(hr) = req.heart_rate {
        if !hr.is_finite() || !(20.0..=250.0).contains(&hr) {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "heart_rate must be between 20 and 250 /min",
            ));
        }
        Some(hr.round())
    } else {
        None
    };

    let spo2_val = if let Some(sp) = req.spo2 {
        if !sp.is_finite() || !(40.0..=100.0).contains(&sp) {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "spo2 must be between 40 and 100 %",
            ));
        }
        Some(sp.round())
    } else {
        None
    };

    let temp_is_f = match req.temperature_unit.as_deref().map(str::trim) {
        None => false,
        Some(u) if u.eq_ignore_ascii_case("c") => false,
        Some(u) if u.eq_ignore_ascii_case("f") => true,
        Some(_) => {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "temperature_unit must be 'C' or 'F'",
            ));
        }
    };

    let temp_val = if let Some(t) = req.temperature {
        if !t.is_finite() {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "temperature must be a finite number",
            ));
        }
        let cel = if temp_is_f { (t - 32.0) * 5.0 / 9.0 } else { t };
        if !(30.0..=45.0).contains(&cel) {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "temperature must be between 30 and 45 °C",
            ));
        }
        Some((cel * 10.0).round() / 10.0)
    } else {
        None
    };

    let wt_val = if let Some(w) = req.weight_kg {
        if !w.is_finite() || !(1.0..=500.0).contains(&w) {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "weight_kg must be between 1 and 500 kg",
            ));
        }
        Some((w * 10.0).round() / 10.0)
    } else {
        None
    };

    let now = Utc::now();
    let eff_time = if let Some(eff_s) = req
        .effective_time
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let parsed = DateTime::parse_from_rfc3339(eff_s)
            .map_err(|e| {
                err_text(
                    StatusCode::BAD_REQUEST,
                    format!("effective_time must be RFC3339: {}", e),
                )
            })?
            .with_timezone(&Utc);
        if parsed < now - Duration::days(30) || parsed > now + Duration::minutes(5) {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "effective_time must be within the last 30 days and at most 5 minutes in the future",
            ));
        }
        parsed
    } else {
        now
    };

    // Ensure patient exists and is not shredded before writing
    state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;

    let make_vital_env = |tag: &str,
                          codings: Value,
                          display: &str,
                          value: f64,
                          unit: &str|
     -> ApiResult<(StoredResourceEnvelope, String)> {
        let rid = format!("obs-{}-{}", tag, short_id());
        let raw = json!({
            "resourceType": "Observation",
            "id": rid,
            "status": "final",
            "category": [{
                "coding": [{
                    "system": "http://terminology.hl7.org/CodeSystem/observation-category",
                    "code": "vital-signs",
                    "display": "Vital Signs"
                }]
            }],
            "code": {
                "coding": codings,
                "text": display
            },
            "subject": { "reference": format!("Patient/{}", id) },
            "effectiveDateTime": eff_time.to_rfc3339(),
            "issued": now.to_rfc3339(),
            "performer": [{ "display": claims.display_name }],
            "valueQuantity": {
                "value": value,
                "unit": unit,
                "system": "http://unitsofmeasure.org",
                "code": unit
            }
        });
        let env = StoredResourceEnvelope::new(
            &id,
            "nextehr-clinician-entry",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(eff_time),
            raw,
        )
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
        let cite = format!("{}/{}#v1", env.resource_type, env.resource_id);
        Ok((env, cite))
    };

    let mut envelopes = Vec::new();
    let mut written_refs = Vec::new();

    if let Some((sbp, dbp)) = bp_pair {
        let (env_sbp, cite_sbp) = make_vital_env(
            "sbp",
            json!([{
                "system": "http://loinc.org",
                "code": "8480-6",
                "display": "Systolic blood pressure"
            }]),
            "Systolic blood pressure",
            sbp,
            "mmHg",
        )?;
        envelopes.push(env_sbp);
        written_refs.push(cite_sbp);

        let (env_dbp, cite_dbp) = make_vital_env(
            "dbp",
            json!([{
                "system": "http://loinc.org",
                "code": "8462-4",
                "display": "Diastolic blood pressure"
            }]),
            "Diastolic blood pressure",
            dbp,
            "mmHg",
        )?;
        envelopes.push(env_dbp);
        written_refs.push(cite_dbp);
    }

    if let Some(hr) = hr_val {
        let (env, cite) = make_vital_env(
            "hr",
            json!([{
                "system": "http://loinc.org",
                "code": "8867-4",
                "display": "Heart rate"
            }]),
            "Heart rate",
            hr,
            "/min",
        )?;
        envelopes.push(env);
        written_refs.push(cite);
    }

    if let Some(sp) = spo2_val {
        let (env, cite) = make_vital_env(
            "spo2",
            json!([
                {
                    "system": "http://loinc.org",
                    "code": "2708-6",
                    "display": "Oxygen saturation in Arterial blood"
                },
                {
                    "system": "http://loinc.org",
                    "code": "59408-5",
                    "display": "Oxygen saturation in Arterial blood by Pulse oximetry"
                }
            ]),
            "Oxygen saturation in Arterial blood by Pulse oximetry",
            sp,
            "%",
        )?;
        envelopes.push(env);
        written_refs.push(cite);
    }

    if let Some(temp) = temp_val {
        let (env, cite) = make_vital_env(
            "temp",
            json!([{
                "system": "http://loinc.org",
                "code": "8310-5",
                "display": "Body temperature"
            }]),
            "Body temperature",
            temp,
            "Cel",
        )?;
        envelopes.push(env);
        written_refs.push(cite);
    }

    if let Some(wt) = wt_val {
        let (env, cite) = make_vital_env(
            "wt",
            json!([{
                "system": "http://loinc.org",
                "code": "29463-7",
                "display": "Body weight"
            }]),
            "Body weight",
            wt,
            "kg",
        )?;
        envelopes.push(env);
        written_refs.push(cite);
    }

    let audit_id = state
        .store
        .record_clinician_entries(
            &id,
            &envelopes,
            &claims.sub,
            "CLINICIAN_VITALS_RECORDED",
            now,
        )
        .map_err(map_store_error)?;

    let (chart, safety_report, care_gaps, proposals) =
        clinician_post_write_view(&state, &id, &claims).await?;

    Ok(Json(ClinicalWriteResponse {
        patient_id: id,
        written_refs,
        audit_id,
        chart,
        safety_report,
        care_gaps,
        proposals,
    }))
}

async fn record_allergy_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordAllergyReq>, JsonRejection>,
) -> ApiResult<Json<ClinicalWriteResponse>> {
    let staff = require_staff(&state, &headers, Permission::PlaceOrders)?;
    let claims = staff.claims;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let substance_trimmed = req
        .substance
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if req.nkda && substance_trimmed.is_some() {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "substance must not be provided when nkda is true",
        ));
    }
    if !req.nkda && substance_trimmed.is_none() {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "substance is required when nkda is false",
        ));
    }
    if let Some(sub) = substance_trimmed {
        let len = sub.chars().count();
        if !(2..=120).contains(&len) {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "substance must be 2-120 characters",
            ));
        }
    }

    let reaction = req
        .reaction
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref rxn) = reaction
        && rxn.chars().count() > 160
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "reaction must be at most 160 characters",
        ));
    }

    let explicit_rxnorm = req
        .rxnorm_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref rx) = explicit_rxnorm
        && (rx.len() > 12 || !rx.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "rxnorm_code must be digits only (max 12)",
        ));
    }

    let criticality = match req
        .criticality
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => "unable-to-assess".to_string(),
        Some(c) => {
            let low = c.to_ascii_lowercase();
            if matches!(low.as_str(), "low" | "high" | "unable-to-assess") {
                low
            } else {
                return Err(err_text(
                    StatusCode::BAD_REQUEST,
                    "criticality must be 'low', 'high', or 'unable-to-assess'",
                ));
            }
        }
    };

    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let pre_snap = authorize_snapshot(
        &id,
        ActorRole::Clinician {
            clinician_id: claims.sub.clone(),
            display_name: claims.display_name.clone(),
        },
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let pre_chart = compile_chart(&pre_snap, &state.lexicon, now);

    let raw_allergy = if req.nkda {
        if pre_chart.safety_banner.allergy_status == AllergyStatus::KnownAllergies {
            return Err(err_text(
                StatusCode::CONFLICT,
                "Patient has documented allergies; NKDA would contradict the record",
            ));
        }
        if pre_chart.safety_banner.allergy_status == AllergyStatus::NkdaDocumented {
            return Err(err_text(StatusCode::CONFLICT, "NKDA already documented"));
        }
        let rid = format!("allergy-nkda-{}", short_id());
        json!({
            "resourceType": "AllergyIntolerance",
            "id": rid,
            "clinicalStatus": {
                "coding": [{
                    "system": "http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical",
                    "code": "active"
                }]
            },
            "verificationStatus": {
                "coding": [{
                    "system": "http://terminology.hl7.org/CodeSystem/allergyintolerance-verification",
                    "code": "confirmed"
                }]
            },
            "code": {
                "coding": [{
                    "system": "http://snomed.info/sct",
                    "code": "716186003",
                    "display": "No known allergy"
                }],
                "text": "No known drug allergies"
            },
            "patient": { "reference": format!("Patient/{}", id) },
            "recordedDate": now.to_rfc3339(),
            "recorder": { "display": claims.display_name }
        })
    } else {
        let sub = substance_trimmed.expect("validated non-empty substance");
        let (resolved_rxnorm, coding_val): (Option<String>, Vec<Value>) =
            if let Some(rx) = explicit_rxnorm {
                let disp = state
                    .lexicon
                    .lookup_drug(Some(&rx), sub)
                    .map(|d| d.generic_name)
                    .unwrap_or(sub);
                (
                    Some(rx.clone()),
                    vec![json!({
                        "system": "http://www.nlm.nih.gov/research/umls/rxnorm",
                        "code": rx,
                        "display": disp
                    })],
                )
            } else if let Some(d) = state.lexicon.lookup_drug(None, sub) {
                (
                    Some(d.rxnorm.to_string()),
                    vec![json!({
                        "system": "http://www.nlm.nih.gov/research/umls/rxnorm",
                        "code": d.rxnorm,
                        "display": d.generic_name
                    })],
                )
            } else {
                (None, Vec::new())
            };

        let sub_lower = sub.to_lowercase();
        let dup = pre_chart.safety_banner.allergies.iter().any(|existing| {
            existing.substance.trim().to_lowercase() == sub_lower
                || (resolved_rxnorm.is_some() && existing.rxnorm_code == resolved_rxnorm)
        });
        if dup {
            return Err(err_text(StatusCode::CONFLICT, "Allergy already documented"));
        }

        let rid = format!("allergy-{}", short_id());
        let mut obj = json!({
            "resourceType": "AllergyIntolerance",
            "id": rid,
            "clinicalStatus": {
                "coding": [{
                    "system": "http://terminology.hl7.org/CodeSystem/allergyintolerance-clinical",
                    "code": "active"
                }]
            },
            "verificationStatus": {
                "coding": [{
                    "system": "http://terminology.hl7.org/CodeSystem/allergyintolerance-verification",
                    "code": "confirmed"
                }]
            },
            "type": "allergy",
            "category": ["medication"],
            "criticality": criticality,
            "code": {
                "coding": coding_val,
                "text": sub
            },
            "patient": { "reference": format!("Patient/{}", id) },
            "recordedDate": now.to_rfc3339(),
            "recorder": { "display": claims.display_name }
        });
        if let Some(rxn) = reaction {
            obj["reaction"] = json!([{
                "manifestation": [{ "text": rxn }]
            }]);
        }
        obj
    };

    let env = StoredResourceEnvelope::new(
        &id,
        "nextehr-clinician-entry",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        now,
        None,
        raw_allergy,
    )
    .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
    let cite = format!("{}/{}#v1", env.resource_type, env.resource_id);

    let audit_id = state
        .store
        .record_clinician_entries(&id, &[env], &claims.sub, "CLINICIAN_ALLERGY_RECORDED", now)
        .map_err(map_store_error)?;

    let (chart, safety_report, care_gaps, proposals) =
        clinician_post_write_view(&state, &id, &claims).await?;

    Ok(Json(ClinicalWriteResponse {
        patient_id: id,
        written_refs: vec![cite],
        audit_id,
        chart,
        safety_report,
        care_gaps,
        proposals,
    }))
}

async fn record_condition_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordConditionReq>, JsonRejection>,
) -> ApiResult<Json<ClinicalWriteResponse>> {
    let staff = require_staff(&state, &headers, Permission::PlaceOrders)?;
    let claims = staff.claims;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let display = req
        .display
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err_text(StatusCode::BAD_REQUEST, "display must be 2-160 characters"))?;
    let disp_len = display.chars().count();
    if !(2..=160).contains(&disp_len) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "display must be 2-160 characters",
        ));
    }

    let snomed = req
        .snomed_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref sn) = snomed
        && (!(6..=18).contains(&sn.len()) || !sn.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "snomed_code must be 6-18 digits",
        ));
    }

    let clinical_status = match req
        .clinical_status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => "active".to_string(),
        Some(s) => {
            let low = s.to_ascii_lowercase();
            if matches!(low.as_str(), "active" | "resolved" | "inactive") {
                low
            } else {
                return Err(err_text(
                    StatusCode::BAD_REQUEST,
                    "clinical_status must be 'active', 'resolved', or 'inactive'",
                ));
            }
        }
    };

    let now = Utc::now();
    let onset_date = if let Some(od) = req
        .onset_date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if od.len() != 10 {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "onset_date must be YYYY-MM-DD",
            ));
        }
        let parsed = NaiveDate::parse_from_str(od, "%Y-%m-%d")
            .map_err(|_| err_text(StatusCode::BAD_REQUEST, "onset_date must be YYYY-MM-DD"))?;
        if parsed > now.date_naive() {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "onset_date cannot be in the future",
            ));
        }
        Some(parsed.format("%Y-%m-%d").to_string())
    } else {
        None
    };

    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let pre_snap = authorize_snapshot(
        &id,
        ActorRole::Clinician {
            clinician_id: claims.sub.clone(),
            display_name: claims.display_name.clone(),
        },
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let pre_chart = compile_chart(&pre_snap, &state.lexicon, now);

    let disp_lower = display.to_lowercase();
    if pre_chart
        .conditions
        .iter()
        .any(|c| c.clinical_status == "active" && c.display.trim().to_lowercase() == disp_lower)
    {
        return Err(err_text(
            StatusCode::CONFLICT,
            "Condition already on the problem list",
        ));
    }

    let rid = format!("cond-{}", short_id());
    let coding = if let Some(sn) = snomed {
        vec![json!({
            "system": "http://snomed.info/sct",
            "code": sn,
            "display": display
        })]
    } else {
        Vec::new()
    };
    let mut raw_cond = json!({
        "resourceType": "Condition",
        "id": rid,
        "clinicalStatus": {
            "coding": [{
                "system": "http://terminology.hl7.org/CodeSystem/condition-clinical",
                "code": clinical_status
            }]
        },
        "verificationStatus": {
            "coding": [{
                "system": "http://terminology.hl7.org/CodeSystem/condition-ver-status",
                "code": "confirmed"
            }]
        },
        "category": [{
            "coding": [{
                "system": "http://terminology.hl7.org/CodeSystem/condition-category",
                "code": "problem-list-item"
            }]
        }],
        "code": {
            "coding": coding,
            "text": display
        },
        "subject": { "reference": format!("Patient/{}", id) },
        "recordedDate": now.to_rfc3339(),
        "recorder": { "display": claims.display_name }
    });
    if let Some(od) = onset_date {
        raw_cond["onsetDateTime"] = json!(format!("{}T00:00:00Z", od));
    }

    let env = StoredResourceEnvelope::new(
        &id,
        "nextehr-clinician-entry",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        now,
        None,
        raw_cond,
    )
    .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
    let cite = format!("{}/{}#v1", env.resource_type, env.resource_id);

    let audit_id = state
        .store
        .record_clinician_entries(
            &id,
            &[env],
            &claims.sub,
            "CLINICIAN_CONDITION_RECORDED",
            now,
        )
        .map_err(map_store_error)?;

    let (chart, safety_report, care_gaps, proposals) =
        clinician_post_write_view(&state, &id, &claims).await?;

    Ok(Json(ClinicalWriteResponse {
        patient_id: id,
        written_refs: vec![cite],
        audit_id,
        chart,
        safety_report,
        care_gaps,
        proposals,
    }))
}

async fn reject_proposal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(proposal_id): Path<String>,
    payload: Result<Json<RejectProposalReq>, JsonRejection>,
) -> ApiResult<Json<RejectProposalResponse>> {
    let staff = require_staff_any(
        &state,
        &headers,
        &[Permission::PrescribeMeds, Permission::SignEncounterNote],
    )?;
    let claims = staff.claims;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;
    let raw_reason = req.reason.unwrap_or_default();
    let Some(reason) = normalize_rejection_reason(&raw_reason) else {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "reason must be 8-500 characters",
        ));
    };

    let existing = state
        .store
        .get_proposal(&proposal_id)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_text(
                StatusCode::NOT_FOUND,
                format!("Proposal {} not found", proposal_id),
            )
        })?;
    let kind_perm = required_permission_for_proposal_kind(&existing.kind);
    if !staff.role.has_permission(kind_perm) {
        return Err(err_rbac(RbacDeniedBody::insufficient(
            kind_perm, staff.role,
        )));
    }

    let now = Utc::now();
    let proposal = state
        .store
        .reject_proposal(
            &proposal_id,
            &claims.sub,
            &claims.display_name,
            &reason,
            now,
        )
        .map_err(|e| match e {
            GateError::ProposalNotFound(_) => err_text(StatusCode::NOT_FOUND, e.to_string()),
            GateError::AlreadyFinalized | GateError::ProposalExpired => {
                err_text(StatusCode::CONFLICT, e.to_string())
            }
            GateError::Storage(_) => err_text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            other => err_text(StatusCode::BAD_REQUEST, other.to_string()),
        })?;

    let (chart, safety_report, care_gaps, proposals) =
        clinician_post_write_view(&state, &existing.patient_id, &claims).await?;

    Ok(Json(RejectProposalResponse {
        proposal,
        chart,
        safety_report,
        care_gaps,
        proposals,
    }))
}

#[derive(Deserialize)]
struct PatientChatReq {
    message: String,
}

async fn patient_chat_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<PatientChatReq>,
) -> ApiResult<Json<PatientCompanionResponse>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(
        &id,
        ActorRole::PatientOwner {
            patient_id: id.clone(),
        },
        &PolicyMode::FullPatientOwner,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let raw_reply = state
        .llm
        .answer_patient_question(&req.message, &chart, state.data_class)
        .await
        .map_err(|e| err_text(StatusCode::BAD_GATEWAY, e.to_string()))?;

    state
        .store
        .append_audit_event(
            &id,
            "patient_owner",
            &id,
            "PATIENT_COMPANION_QUERY",
            vec![format!("Patient/{}", id)],
            &chart.safety_readset_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(build_patient_companion_response(
        &req.message,
        &raw_reply,
        &chart,
    )))
}

async fn list_grants_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Vec<ConsentGrant>>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    state
        .store
        .list_grants_for_patient(&id)
        .map(Json)
        .map_err(map_store_error)
}

#[derive(Deserialize)]
struct CreateGrantReq {
    client_name: String,
    allowed_sensitivities: Option<Vec<SensitivityTag>>,
    allow_unstructured_notes: Option<bool>,
    allow_patient_observation_write: Option<bool>,
    non_hipaa_disclosure_ack: bool,
    ttl_hours: Option<i64>,
}

#[derive(Serialize)]
struct CreateGrantResp {
    grant: ConsentGrant,
    raw_bearer_token: String,
}

async fn create_grant_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<CreateGrantReq>,
) -> ApiResult<Json<CreateGrantResp>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    if !req.non_hipaa_disclosure_ack {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "Patient must acknowledge external non-HIPAA disclosure notice before minting MCP token.",
        ));
    }
    let ttl_hours = req.ttl_hours.unwrap_or(24);
    if !(1..=720).contains(&ttl_hours) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "ttl_hours must be between 1 and 720",
        ));
    }
    let now = Utc::now();
    let raw_token = format!("nx_pat_{}", Uuid::new_v4().simple());
    let grant = ConsentGrant {
        grant_id: format!("grant-{}", Uuid::new_v4()),
        patient_id: id.clone(),
        client_name: req.client_name,
        token_sha256: sha256_hex(raw_token.as_bytes()),
        allowed_categories: vec![
            ResourceCategory::Demographics,
            ResourceCategory::Allergy,
            ResourceCategory::Medication,
            ResourceCategory::Condition,
            ResourceCategory::Observation,
            ResourceCategory::Encounter,
            ResourceCategory::Document,
            ResourceCategory::Immunization,
            ResourceCategory::Order,
        ],
        allowed_sensitivities: req.allowed_sensitivities.unwrap_or_default(),
        allow_unstructured_notes: req.allow_unstructured_notes.unwrap_or(false),
        allow_patient_observation_write: req.allow_patient_observation_write.unwrap_or(true),
        non_hipaa_disclosure_ack_at: Some(now),
        created_at: now,
        expires_at: now + chrono::Duration::hours(ttl_hours),
        revoked_at: None,
    };

    state
        .store
        .save_consent_grant(&grant)
        .map_err(map_store_error)?;

    state
        .store
        .append_audit_event(
            &id,
            "patient_owner",
            &id,
            "CONSENT_GRANT_CREATED",
            vec![format!("Grant/{}", grant.grant_id)],
            &grant.token_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(CreateGrantResp {
        grant,
        raw_bearer_token: raw_token,
    }))
}

async fn revoke_grant_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, grant_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    let revoked = state
        .store
        .revoke_grant(&id, &grant_id, now)
        .map_err(map_store_error)?;
    if !revoked {
        return Err(err_text(StatusCode::NOT_FOUND, "Grant not found"));
    }
    state
        .store
        .append_audit_event(
            &id,
            "patient_owner",
            &id,
            "CONSENT_GRANT_REVOKED",
            vec![format!("Grant/{}", grant_id)],
            &sha256_hex(grant_id.as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(json!({ "revoked": true, "grant_id": grant_id })))
}

#[derive(Serialize)]
struct AuditResp {
    chain_valid: bool,
    chain_length: usize,
    chain_error: Option<String>,
    events: Vec<AuditEventRecord>,
}

async fn list_audit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<AuditResp>> {
    let _user = require_staff_perms_or_patient_owner(
        &state,
        &headers,
        &id,
        &[Permission::ManageAdmin, Permission::ViewClinicalChart],
    )?;
    let events = state
        .store
        .list_audit_events(&id)
        .map_err(map_store_error)?;
    let (chain_valid, chain_length, chain_error) = match state.store.verify_audit_chain() {
        Ok(n) => (true, n, None),
        Err(err) => (false, events.len(), Some(err)),
    };
    Ok(Json(AuditResp {
        chain_valid,
        chain_length,
        chain_error,
        events,
    }))
}

#[derive(Deserialize)]
struct CreateShareReq {
    passcode: String,
    include_sensitive: Option<bool>,
    include_unstructured_notes: Option<bool>,
    ttl_hours: Option<i64>,
}

async fn create_share_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<CreateShareReq>,
) -> ApiResult<Json<ShareLinkRecord>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let min_pass_len = if state.data_class == DataClass::LivePhi {
        8
    } else {
        4
    };
    if req.passcode.trim().len() < min_pass_len {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            format!("Passcode must be at least {} characters", min_pass_len),
        ));
    }
    let ttl_hours = req.ttl_hours.unwrap_or(12);
    if !(1..=720).contains(&ttl_hours) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "ttl_hours must be between 1 and 720",
        ));
    }
    let now = Utc::now();
    let rec = state
        .store
        .create_share_link(
            &id,
            req.passcode.trim(),
            req.include_sensitive.unwrap_or(false),
            req.include_unstructured_notes.unwrap_or(false),
            now,
            ttl_hours,
        )
        .map_err(map_store_error)?;

    state
        .store
        .append_audit_event(
            &id,
            "patient_owner",
            &id,
            "DOCTOR_SHARE_CREATED",
            vec![format!("ShareLink/{}", rec.share_id)],
            &sha256_hex(rec.share_id.as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(rec))
}

async fn revoke_share_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, share_id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    let revoked = state
        .store
        .revoke_share_link(&id, &share_id, now)
        .map_err(map_store_error)?;
    if !revoked {
        return Err(err_text(StatusCode::NOT_FOUND, "Share link not found"));
    }
    state
        .store
        .append_audit_event(
            &id,
            "patient_owner",
            &id,
            "DOCTOR_SHARE_REVOKED",
            vec![format!("ShareLink/{}", share_id)],
            &sha256_hex(share_id.as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(json!({ "revoked": true, "share_id": share_id })))
}

/// Inert metadata endpoint for Doctor Share Links — never leaks PHI on GET, sets no-referrer & no-store.
async fn get_share_meta_handler(
    State(state): State<AppState>,
    Path(share_id): Path<String>,
) -> Response {
    let exists = state
        .store
        .get_share_link_meta(&share_id)
        .ok()
        .flatten()
        .is_some_and(|r| r.revoked_at.is_none() && Utc::now() < r.expires_at);

    let mut resp = Json(json!({
        "share_id": share_id,
        "active": exists,
        "requires_passcode_post": true
    }))
    .into_response();
    resp.headers_mut()
        .insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    resp.headers_mut()
        .insert("Cache-Control", HeaderValue::from_static("no-store"));
    resp
}

#[derive(Deserialize)]
struct RedeemShareReq {
    passcode: String,
    clinician_name: String,
}

async fn redeem_share_handler(
    State(state): State<AppState>,
    Path(share_id): Path<String>,
    Json(req): Json<RedeemShareReq>,
) -> ApiResult<Json<Value>> {
    let now = Utc::now();
    let sess = state
        .store
        .redeem_share_link(&share_id, req.passcode.trim(), &req.clinician_name, now)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_text(
                StatusCode::UNAUTHORIZED,
                "Invalid passcode or expired share link",
            )
        })?;

    state
        .store
        .append_audit_event(
            &sess.patient_id,
            "clinician_share",
            &sess.clinician_name,
            "DOCTOR_SHARE_REDEEMED",
            vec![format!("ShareLink/{}", sess.share_id)],
            &sha256_hex(sess.share_id.as_bytes()),
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(json!(sess)))
}

// ---- Staff & Patient JWT, OAuth 2.1 PKCE, SMART, IPS, Validator, Ambient, Rails, Crypto-Shred, Pilot ----

#[derive(Deserialize)]
struct ClinicianLoginReq {
    clinician_id: String,
    passcode: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    facility_id: Option<String>,
}

async fn clinician_login_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<ClinicianLoginReq>,
) -> ApiResult<Json<Value>> {
    let cid = req.clinician_id.trim();
    if cid.is_empty() || req.passcode.trim().is_empty() {
        return Err(err_text(
            StatusCode::UNAUTHORIZED,
            "Invalid clinician credentials",
        ));
    }
    let client_ip = extract_client_ip(&headers);
    let acct = state
        .store
        .verify_staff_account(cid, req.passcode.trim(), &client_ip)
        .map_err(map_store_error)?
        .ok_or_else(|| err_text(StatusCode::UNAUTHORIZED, "Invalid clinician credentials"))?;
    let staff_role = StaffRole::from_role_str(&acct.role)
        .ok_or_else(|| err_text(StatusCode::UNAUTHORIZED, "Account is not a staff role"))?;

    let requested_facility = req
        .facility_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let active_facility = if let Some(req_fac) = requested_facility {
        let member = state
            .store
            .is_staff_member_of_facility(&acct.user_id, req_fac)
            .map_err(map_store_error)?;
        if !member {
            return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
                req_fac, staff_role,
            )));
        }
        req_fac.to_string()
    } else {
        let default_fac = acct
            .facility_id
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "fac-main".to_string());
        if acct.permitted_facilities.is_empty() || acct.permitted_facilities.contains(&default_fac)
        {
            default_fac
        } else {
            acct.permitted_facilities[0].clone()
        }
    };

    let now = Utc::now();
    let npi = acct.npi.unwrap_or_default();
    let _ = &req.display_name;
    let display_name = acct.display_name;
    let token = issue_staff_token(
        &acct.user_id,
        &display_name,
        &npi,
        staff_role,
        &active_facility,
        &state.jwt_secret,
        now,
        12,
    );
    let permitted = if acct.permitted_facilities.is_empty() {
        vec![active_facility.clone()]
    } else {
        acct.permitted_facilities
    };
    Ok(Json(json!({
        "access_token": token,
        "token_type": "Bearer",
        "clinician_id": acct.user_id,
        "actor_id": acct.user_id,
        "display_name": display_name,
        "npi": npi,
        "role": staff_role,
        "facility_id": active_facility,
        "permitted_facilities": permitted,
        "facilities": permitted,
        "permissions": staff_role.permissions(),
    })))
}

#[derive(Deserialize)]
struct PatientLoginReq {
    patient_id: String,
    passcode: String,
}

async fn patient_login_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<PatientLoginReq>,
) -> ApiResult<Json<Value>> {
    let pid = req.patient_id.trim();
    if pid.is_empty() || req.passcode.trim().is_empty() {
        return Err(err_text(
            StatusCode::UNAUTHORIZED,
            "Invalid patient credentials",
        ));
    }
    let client_ip = extract_client_ip(&headers);
    let acct = state
        .store
        .verify_user_account_with_ip(pid, "patient", req.passcode.trim(), &client_ip)
        .map_err(map_store_error)?
        .ok_or_else(|| err_text(StatusCode::UNAUTHORIZED, "Invalid patient credentials"))?;
    let now = Utc::now();
    let token = issue_patient_token(
        &acct.user_id,
        &acct.display_name,
        &state.jwt_secret,
        now,
        12,
    );
    Ok(Json(json!({
        "access_token": token,
        "token_type": "Bearer",
        "patient_id": acct.user_id,
        "display_name": acct.display_name
    })))
}

async fn demo_accounts_handler(State(state): State<AppState>) -> Json<Value> {
    if state.data_class == DataClass::LivePhi {
        return Json(json!({
            "enabled": false,
            "clinicians": [],
            "facilities": [],
            "patients": []
        }));
    }
    let patients = state.store.list_patients().unwrap_or_default();
    let facilities = state.store.list_facilities().unwrap_or_default();
    Json(json!({
        "enabled": true,
        "clinicians": [
            {
                "clinician_id": "clinician-demo-1",
                "display_name": "Dr. Elena Rostova, MD",
                "npi": "1234567890",
                "role": "physician",
                "default_facility_id": "fac-main",
                "facilities": ["fac-main", "fac-west"]
            },
            {
                "clinician_id": "nurse-demo-1",
                "display_name": "Maya Lin, RN",
                "npi": "",
                "role": "nurse_ma",
                "default_facility_id": "fac-main",
                "facilities": ["fac-main"]
            },
            {
                "clinician_id": "frontdesk-demo-1",
                "display_name": "Jordan Patel (Front Desk)",
                "npi": "",
                "role": "front_desk",
                "default_facility_id": "fac-main",
                "facilities": ["fac-main"]
            },
            {
                "clinician_id": "admin-demo-1",
                "display_name": "Alex Rivera (EHR Admin)",
                "npi": "",
                "role": "admin",
                "default_facility_id": "fac-main",
                "facilities": ["fac-main", "fac-west"]
            },
            {
                "clinician_id": "admin-demo-2",
                "display_name": "Samira Khan (Privacy Officer)",
                "npi": "",
                "role": "admin",
                "default_facility_id": "fac-main",
                "facilities": ["fac-main", "fac-west"]
            }
        ],
        "facilities": facilities,
        "patients": patients.into_iter().map(|p| json!({
            "patient_id": p.patient_id,
            "display_name": p.display_name
        })).collect::<Vec<_>>()
    }))
}

async fn well_known_protected_resource_handler(State(state): State<AppState>) -> Json<Value> {
    Json(oauth_protected_resource_metadata(&state.public_base_url))
}

async fn well_known_auth_server_handler(State(state): State<AppState>) -> Json<Value> {
    Json(oauth_authorization_server_metadata(&state.public_base_url))
}

#[derive(Deserialize)]
struct OAuthAuthorizeGetQuery {
    response_type: Option<String>,
    client_id: String,
    redirect_uri: String,
    code_challenge: String,
    code_challenge_method: Option<String>,
    resource: String,
    state: Option<String>,
    scope: Option<String>,
}

async fn oauth_authorize_get_handler(
    State(state): State<AppState>,
    Query(q): Query<OAuthAuthorizeGetQuery>,
) -> ApiResult<Response> {
    if q.response_type.as_deref() != Some("code") {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "Unsupported response_type; expected 'code'",
        ));
    }
    if q.code_challenge_method.as_deref() != Some("S256") {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "OAuth 2.1 requires code_challenge_method=S256",
        ));
    }
    if q.code_challenge.trim().len() < 43 {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "Invalid PKCE code_challenge",
        ));
    }
    let expected_aud = format!(
        "{}/mcp/patient",
        state.public_base_url.trim_end_matches('/')
    );
    if q.resource.trim_end_matches('/') != expected_aud {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            format!("Invalid resource audience; expected {}", expected_aud),
        ));
    }

    // Verify client_id & redirect_uri BEFORE performing any redirect (prevents open redirect).
    let verified = resolve_oauth_client(&q.client_id, &q.redirect_uri, &state.ssrf_policy())
        .await
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;

    let consent_base = format!(
        "{}/oauth/consent",
        state.frontend_base_url.trim_end_matches('/')
    );
    let mut params: Vec<(&str, &str)> = vec![
        ("client_id", &verified.client_id),
        ("redirect_uri", &verified.redirect_uri),
        ("code_challenge", q.code_challenge.trim()),
        ("code_challenge_method", "S256"),
        ("resource", expected_aud.as_str()),
    ];
    if let Some(st) = q.state.as_deref().filter(|s| !s.is_empty()) {
        params.push(("state", st));
    }
    if let Some(sc) = q.scope.as_deref().filter(|s| !s.is_empty()) {
        params.push(("scope", sc));
    }
    let target = append_query_params(&consent_base, &params)
        .map_err(|e| err_text(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    resp.headers_mut().insert(
        axum::http::header::LOCATION,
        HeaderValue::from_str(&target)
            .map_err(|e| err_text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
    );
    resp.headers_mut()
        .insert("Cache-Control", HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    Ok(resp)
}

#[derive(Deserialize)]
struct OAuthClientInfoQuery {
    client_id: String,
    redirect_uri: String,
}

async fn oauth_client_info_handler(
    State(state): State<AppState>,
    Query(q): Query<OAuthClientInfoQuery>,
) -> ApiResult<Response> {
    let verified: VerifiedOAuthClient =
        resolve_oauth_client(&q.client_id, &q.redirect_uri, &state.ssrf_policy())
            .await
            .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
    let mut resp = Json(verified).into_response();
    resp.headers_mut()
        .insert("Cache-Control", HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    Ok(resp)
}

async fn oauth_authorize_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<AuthorizePkceRequest>,
) -> ApiResult<Json<Value>> {
    let claims = require_patient_jwt_any(&state, &headers)?;
    if !req.patient_id.trim().is_empty() && req.patient_id != claims.sub {
        return Err(err_text(
            StatusCode::FORBIDDEN,
            "Cannot authorize OAuth grant for another patient",
        ));
    }
    req.patient_id = claims.sub;

    let issuer = state.public_base_url.trim_end_matches('/').to_string();
    let expected_aud = format!("{}/mcp/patient", issuer);

    let browser_client = if req.client_id.is_some() || req.redirect_uri.is_some() {
        let cid = req.client_id.as_deref().unwrap_or("");
        let ruri = req.redirect_uri.as_deref().unwrap_or("");
        let verified = resolve_oauth_client(cid, ruri, &state.ssrf_policy())
            .await
            .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
        req.client_name = verified.client_name.clone();
        Some(verified)
    } else {
        None
    };

    if req.decision.as_deref() == Some("deny") {
        let Some(verified) = browser_client else {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "Consent denial requires verified client_id and redirect_uri",
            ));
        };
        let mut params: Vec<(&str, &str)> = vec![("error", "access_denied"), ("iss", &issuer)];
        if let Some(st) = req.state.as_deref().filter(|s| !s.is_empty()) {
            params.push(("state", st));
        }
        let redirect_to = append_query_params(&verified.redirect_uri, &params)
            .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
        return Ok(Json(json!({
            "status": "denied",
            "iss": issuer,
            "redirect_to": redirect_to
        })));
    }

    let state_param = req.state.clone();
    let rec = issue_pkce_auth_code(&state.store, req, &expected_aud, Utc::now())
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
    if let Some(verified) = browser_client {
        let mut params: Vec<(&str, &str)> = vec![("code", &rec.code), ("iss", &issuer)];
        if let Some(st) = state_param.as_deref().filter(|s| !s.is_empty()) {
            params.push(("state", st));
        }
        let redirect_to = append_query_params(&verified.redirect_uri, &params)
            .map_err(|e| err_text(StatusCode::INTERNAL_SERVER_ERROR, e))?;
        Ok(Json(json!({
            "code": rec.code,
            "expires_at": rec.expires_at,
            "resource": rec.resource_audience,
            "iss": issuer,
            "state": state_param,
            "redirect_to": redirect_to
        })))
    } else {
        Ok(Json(json!({
            "code": rec.code,
            "expires_at": rec.expires_at,
            "resource": rec.resource_audience
        })))
    }
}

fn parse_oauth_token_request(
    headers: &HeaderMap,
    body: &[u8],
) -> Result<ExchangePkceTokenRequest, String> {
    let ct = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ct.starts_with("application/x-www-form-urlencoded") {
        let body_s =
            std::str::from_utf8(body).map_err(|_| "Invalid UTF-8 form body".to_string())?;
        let dummy = reqwest::Url::parse(&format!("http://form.local/?{}", body_s))
            .map_err(|e| format!("Invalid form payload: {}", e))?;
        let mut grant_type = None;
        let mut code = None;
        let mut code_verifier = None;
        let mut resource = None;
        let mut client_id = None;
        let mut redirect_uri = None;
        for (k, v) in dummy.query_pairs() {
            match k.as_ref() {
                "grant_type" => grant_type = Some(v.into_owned()),
                "code" => code = Some(v.into_owned()),
                "code_verifier" => code_verifier = Some(v.into_owned()),
                "resource" => resource = Some(v.into_owned()),
                "client_id" => client_id = Some(v.into_owned()),
                "redirect_uri" => redirect_uri = Some(v.into_owned()),
                _ => {}
            }
        }
        return Ok(ExchangePkceTokenRequest {
            grant_type: grant_type.ok_or("Missing grant_type")?,
            code: code.ok_or("Missing code")?,
            code_verifier: code_verifier.ok_or("Missing code_verifier")?,
            resource: resource.ok_or("Missing resource (RFC 8707)")?,
            client_id,
            redirect_uri,
        });
    }
    serde_json::from_slice::<ExchangePkceTokenRequest>(body)
        .map_err(|e| format!("Invalid OAuth token request payload: {}", e))
}

async fn oauth_token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let req = match parse_oauth_token_request(&headers, &body) {
        Ok(r) => r,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({ "error": "invalid_request", "error_description": msg })),
            )
                .into_response();
        }
    };
    match exchange_pkce_token(&state.store, req, Utc::now()) {
        Ok(tok) => {
            let mut resp = Json(json!(tok)).into_response();
            resp.headers_mut()
                .insert("Cache-Control", HeaderValue::from_static("no-store"));
            resp
        }
        Err(msg) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "invalid_grant", "error_description": msg })),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct SmartLaunchQuery {
    iss: Option<String>,
    launch: Option<String>,
    client_id: Option<String>,
}

async fn smart_launch_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<SmartLaunchQuery>,
) -> ApiResult<Json<Value>> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    let claims = staff.claims;
    let iss = q
        .iss
        .as_deref()
        .unwrap_or("https://fhir.epic.com/interconnect-fhir-oauth/api/FHIR/R4")
        .trim_end_matches('/');

    let remote_base = state.remote_fhir.as_ref().map(|rf| rf.base_url.as_str());
    is_smart_issuer_allowed(
        iss,
        &state.smart_issuer_allowlist,
        remote_base,
        state.data_class,
    )
    .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;

    let policy = state.ssrf_policy();
    let well_known_url = format!("{}/.well-known/smart-configuration", iss);
    let smart_val = ssrf::fetch_json_bounded(&well_known_url, &policy, 32 * 1024)
        .await
        .map_err(|e| {
            err_text(
                StatusCode::BAD_GATEWAY,
                format!("SMART discovery failed: {}", e),
            )
        })?;
    let smart_cfg: SmartConfiguration = serde_json::from_value(smart_val).map_err(|e| {
        err_text(
            StatusCode::BAD_GATEWAY,
            format!("Invalid smart-configuration JSON: {}", e),
        )
    })?;

    if !smart_cfg
        .code_challenge_methods_supported
        .iter()
        .any(|m| m == "S256")
    {
        return Err(err_text(
            StatusCode::BAD_GATEWAY,
            "SMART server does not advertise S256 PKCE support",
        ));
    }
    if let Some(cfg_iss) = &smart_cfg.issuer
        && cfg_iss.trim_end_matches('/') != iss
    {
        return Err(err_text(
            StatusCode::BAD_GATEWAY,
            "SMART smart-configuration issuer mismatch",
        ));
    }
    ssrf::validate_and_resolve_url(&smart_cfg.authorization_endpoint, &policy)
        .await
        .map_err(|e| {
            err_text(
                StatusCode::BAD_GATEWAY,
                format!("Invalid SMART authorization_endpoint: {}", e),
            )
        })?;
    ssrf::validate_and_resolve_url(&smart_cfg.token_endpoint, &policy)
        .await
        .map_err(|e| {
            err_text(
                StatusCode::BAD_GATEWAY,
                format!("Invalid SMART token_endpoint: {}", e),
            )
        })?;

    let client_id = q.client_id.as_deref().unwrap_or("nextehr-sidecar-client");
    let redirect_uri = format!(
        "{}/auth/smart/callback",
        state.public_base_url.trim_end_matches('/')
    );
    let random_verifier = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let challenge = compute_pkce_s256(&random_verifier);
    let random_state = Uuid::new_v4().to_string();
    let now = Utc::now();
    state
        .store
        .save_smart_launch_state(&SmartLaunchStateRecord {
            state: random_state.clone(),
            iss: iss.to_string(),
            token_endpoint: smart_cfg.token_endpoint.clone(),
            client_id: client_id.to_string(),
            redirect_uri: redirect_uri.clone(),
            code_verifier: random_verifier,
            clinician_id: claims.sub,
            created_at: now,
            expires_at: now + chrono::Duration::minutes(10),
        })
        .map_err(map_store_error)?;

    let auth_url = build_smart_launch_url(
        &smart_cfg.authorization_endpoint,
        iss,
        client_id,
        &redirect_uri,
        q.launch.as_deref(),
        &challenge,
        &random_state,
    );
    Ok(Json(json!({
        "smart_launch_url": auth_url,
        "iss": iss,
        "authorization_endpoint": smart_cfg.authorization_endpoint,
        "token_endpoint": smart_cfg.token_endpoint,
        "client_id": client_id,
        "state": random_state
    })))
}

#[derive(Deserialize)]
struct SmartCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    auto_sync: Option<bool>,
}

async fn smart_callback_handler(
    State(state): State<AppState>,
    Query(q): Query<SmartCallbackQuery>,
) -> ApiResult<Response> {
    let Some(code) = q.code.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "Missing authorization code",
        ));
    };
    let Some(st) = q.state.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err(err_text(StatusCode::BAD_REQUEST, "Missing state parameter"));
    };
    let now = Utc::now();
    let Some(rec) = state
        .store
        .consume_smart_launch_state(st, now)
        .map_err(map_store_error)?
    else {
        return Err(err_text(
            StatusCode::UNAUTHORIZED,
            "Invalid, expired, or already-used SMART state",
        ));
    };

    let policy = state.ssrf_policy();
    let token_val = ssrf::post_form_json_bounded(
        &rec.token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &rec.redirect_uri),
            ("client_id", &rec.client_id),
            ("code_verifier", &rec.code_verifier),
        ],
        &policy,
        32 * 1024,
    )
    .await
    .map_err(|e| {
        err_text(
            StatusCode::BAD_GATEWAY,
            format!("SMART token exchange failed: {}", e),
        )
    })?;

    let access_token = token_val
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            err_text(
                StatusCode::BAD_GATEWAY,
                "SMART token response missing access_token",
            )
        })?
        .to_string();
    let patient_ctx = token_val
        .get("patient")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| HttpFhirStore::is_valid_fhir_id(s))
        .map(str::to_string);

    let mut synced_count = 0usize;
    if let Some(ref pid) = patient_ctx
        && q.auto_sync != Some(false)
    {
        let fhir_client = HttpFhirStore::new(
            &rec.iss,
            Some(access_token),
            crate::fhir_http::VendorProfile::GenericFhirR4,
            Some(state.store.clone()),
        );
        let envs = fhir_client
            .fetch_patient_envelopes(pid)
            .await
            .map_err(|e| {
                err_text(
                    StatusCode::BAD_GATEWAY,
                    format!("SMART FHIR sync failed: {}", e),
                )
            })?;
        let mut refs = Vec::new();
        for env in &envs {
            state.store.upsert_envelope(env).map_err(map_store_error)?;
            refs.push(format!("{}/{}", env.resource_type, env.resource_id));
        }
        synced_count = envs.len();
        state
            .store
            .append_audit_event(
                pid,
                "clinician",
                &rec.clinician_id,
                "SMART_LAUNCH_SYNC",
                refs.clone(),
                &sha256_hex(refs.join(",").as_bytes()),
                now,
            )
            .map_err(map_store_error)?;
    }

    let mut resp = Json(json!({
        "status": "smart_callback_exchanged",
        "iss": rec.iss,
        "clinician_id": rec.clinician_id,
        "patient_id": patient_ctx,
        "synced_count": synced_count,
        "state": st
    }))
    .into_response();
    resp.headers_mut()
        .insert("Cache-Control", HeaderValue::from_static("no-store"));
    resp.headers_mut()
        .insert("Referrer-Policy", HeaderValue::from_static("no-referrer"));
    Ok(resp)
}

#[derive(Deserialize)]
struct IpsSummaryQuery {
    pack: Option<String>,
}

async fn ips_summary_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<IpsSummaryQuery>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let now = Utc::now();
    let (actor, policy, _) =
        resolve_chart_access(&state, &id, &headers, true, StatusCode::UNAUTHORIZED)?;
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(&id, actor.clone(), &policy, raw, &state.lexicon, now)
        .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let pack = CountryPack::from_str_param(q.pack.as_deref().unwrap_or("us_core"));
    let bundle = generate_ips_bundle(&snap, &chart, pack);
    let (actor_kind, actor_id) = audit_actor_from_role(&actor);
    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            &actor_id,
            "IPS_SUMMARY_EXPORT",
            vec![format!("Patient/{}", id)],
            &sha256_hex(bundle.to_string().as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(bundle))
}

#[derive(Deserialize)]
struct ImportIpsReq {
    bundle: Value,
    source_system: Option<String>,
}

async fn import_ips_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(req): Json<ImportIpsReq>,
) -> ApiResult<Json<Value>> {
    let user = require_staff_perms_or_patient_owner(
        &state,
        &headers,
        &id,
        &[Permission::EnterExternalResults],
    )?;
    let (derived_tier, actor_kind, actor_id, default_src) = match &user {
        VerifiedCaller::Staff(c) => (
            TrustTier::ClinicianVerifiedEhr,
            "clinician",
            c.claims.sub.as_str(),
            "clinician-ips-import",
        ),
        VerifiedCaller::Patient(p) => (
            TrustTier::PatientSelfReported,
            "patient_owner",
            p.sub.as_str(),
            "ips-import",
        ),
    };
    let resources =
        extract_ips_entries(&req.bundle).map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
    let now = Utc::now();
    let src = req.source_system.as_deref().unwrap_or(default_src);
    let wrapped_bundle = json!({
        "resourceType": "Bundle",
        "entry": resources
            .into_iter()
            .map(|r| json!({ "resource": r }))
            .collect::<Vec<_>>()
    });
    let imported = state
        .store
        .import_fhir_bundle(&id, &wrapped_bundle, src, derived_tier, now)
        .map_err(|e| match e {
            StoreError::VaultShredded(_) => map_store_error(e),
            other => err_text(StatusCode::BAD_REQUEST, other.to_string()),
        })?;
    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            actor_id,
            "IPS_BUNDLE_IMPORT",
            vec![format!("Patient/{}", id)],
            &sha256_hex(req.bundle.to_string().as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(
        json!({ "imported_ips_resources": imported, "trust_tier": derived_tier }),
    ))
}

async fn validate_fhir_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(raw): Json<Value>,
) -> ApiResult<Json<Value>> {
    let _user = require_any_authenticated(&state, &headers)?;
    Ok(Json(json!(validate_us_core_resource(&raw))))
}

async fn remote_fhir_status_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let _staff = require_staff(&state, &headers, Permission::PlaceOrders)?;
    if let Some(rf) = &state.remote_fhir {
        Ok(Json(json!({
            "configured": true,
            "vendor": rf.vendor.as_str(),
            "base_url": rf.base_url,
            "capabilities": rf.vendor.capabilities()
        })))
    } else {
        Ok(Json(json!({
            "configured": false
        })))
    }
}

async fn remote_fhir_sync_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let staff = require_staff(&state, &headers, Permission::PlaceOrders)?;
    let claims = staff.claims;
    let Some(rf) = &state.remote_fhir else {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "NEXTEHR_FHIR_BASE_URL not configured",
        ));
    };
    let now = Utc::now();
    let envs = rf
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| err_text(StatusCode::BAD_GATEWAY, e.to_string()))?;
    let mut refs = Vec::new();
    for env in &envs {
        state.store.upsert_envelope(env).map_err(map_store_error)?;
        refs.push(format!("{}/{}", env.resource_type, env.resource_id));
    }
    state
        .store
        .append_audit_event(
            &id,
            "clinician",
            &claims.sub,
            "REMOTE_FHIR_SYNC",
            refs.clone(),
            &sha256_hex(refs.join(",").as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(json!({
        "synced_count": envs.len(),
        "vendor": rf.vendor.as_str(),
        "patient_id": id,
        "resource_refs": refs
    })))
}

async fn remote_fhir_commit_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(proposal_id): Path<String>,
    Json(req): Json<SignProposalApiReq>,
) -> ApiResult<Json<CommitOutcome>> {
    let staff = require_staff_any(
        &state,
        &headers,
        &[Permission::PrescribeMeds, Permission::SignEncounterNote],
    )?;
    let claims = &staff.claims;
    let Some(rf) = &state.remote_fhir else {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "NEXTEHR_FHIR_BASE_URL not configured",
        ));
    };
    let now = Utc::now();
    let clinician = auth_mint_human_clinician_capability(&claims.sub, &claims.display_name, now)
        .map_err(|e| err_text(StatusCode::UNAUTHORIZED, e.to_string()))?;
    let mut prop = state
        .store
        .get_proposal(&proposal_id)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_text(
                StatusCode::NOT_FOUND,
                format!("Proposal {} not found", proposal_id),
            )
        })?;
    let kind_perm = required_permission_for_proposal_kind(&prop.kind);
    if !staff.role.has_permission(kind_perm) {
        return Err(err_rbac(RbacDeniedBody::insufficient(
            kind_perm, staff.role,
        )));
    }

    let claim_intent_id = format!("claim-{}", Uuid::new_v4());
    let claimed = state
        .store
        .claim_proposal_for_remote_commit(&proposal_id, &claim_intent_id, now)
        .map_err(map_store_error)?;
    if !claimed {
        return Err(err_text(
            StatusCode::CONFLICT,
            "Proposal is already claimed, in-flight, or finalized",
        ));
    }

    let live_raw = match rf.fetch_patient_envelopes(&prop.patient_id).await {
        Ok(r) => r,
        Err(e) => {
            let _ = state.store.release_remote_commit_claim(&proposal_id);
            return Err(err_text(StatusCode::BAD_GATEWAY, e.to_string()));
        }
    };
    let snap = match authorize_snapshot(
        &prop.patient_id,
        ActorRole::Clinician {
            clinician_id: clinician.clinician_id().to_string(),
            display_name: clinician.display_name().to_string(),
        },
        &PolicyMode::FullClinician,
        live_raw,
        &state.lexicon,
        now,
    ) {
        Ok(s) => s,
        Err(e) => {
            let _ = state.store.release_remote_commit_claim(&proposal_id);
            return Err(err_text(StatusCode::FORBIDDEN, e.to_string()));
        }
    };
    let live_chart = compile_chart(&snap, &state.lexicon, now);

    let outcome = match sign_and_commit_proposal(
        rf,
        &prop,
        &live_chart,
        &clinician,
        &req.sign_off,
        &state.lexicon,
        now,
    )
    .await
    {
        Ok(o) => o,
        Err(e) => {
            let _ = state.store.release_remote_commit_claim(&proposal_id);
            return Err(match e {
                GateError::StaleReadSet => err_text(StatusCode::CONFLICT, e.to_string()),
                GateError::ConfirmationRequired | GateError::BlockOverrideRequired => {
                    err_text(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
                }
                GateError::AlreadyFinalized | GateError::ProposalExpired => {
                    err_text(StatusCode::CONFLICT, e.to_string())
                }
                other => err_text(StatusCode::BAD_REQUEST, other.to_string()),
            });
        }
    };

    if matches!(
        outcome,
        CommitOutcome::CommittedAtomic { .. } | CommitOutcome::PendedEhrDraft { .. }
    ) {
        let _ = state
            .store
            .finalize_remote_commit_claim(&proposal_id, "COMMITTED");
        prop.status = ProposalStatus::Committed;
        prop.commit_outcome = Some(outcome.clone());
        prop.signed_by_clinician_id = Some(claims.sub.clone());
        prop.signed_by_name = Some(claims.display_name.clone());
        prop.override_rationale = req.sign_off.override_rationale;
        prop.override_comment = req.sign_off.override_comment.clone();
        state.store.save_proposal(&prop).map_err(map_store_error)?;
    } else {
        let _ = state
            .store
            .finalize_remote_commit_claim(&proposal_id, "UNKNOWN_OUTCOME");
    }

    state
        .store
        .append_audit_event(
            &prop.patient_id,
            "clinician",
            &claims.sub,
            "REMOTE_FHIR_PROPOSAL_COMMIT",
            vec![format!("Proposal/{}", prop.proposal_id)],
            &prop.payload_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(outcome))
}

#[derive(Deserialize)]
struct AmbientExtractReq {
    patient_id: String,
    transcript: String,
}

async fn ambient_extract_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<AmbientExtractReq>,
) -> ApiResult<Json<AmbientExtraction>> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    let claims = staff.claims;
    let now = Utc::now();
    let clinician_id = claims.sub.clone();
    let actor = ActorRole::Clinician {
        clinician_id: claims.sub,
        display_name: claims.display_name,
    };
    let raw = state
        .store
        .fetch_patient_envelopes(&req.patient_id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(
        &req.patient_id,
        actor,
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    state
        .store
        .append_audit_event(
            &req.patient_id,
            "clinician",
            &clinician_id,
            "AMBIENT_EXTRACTION_RUN",
            vec![format!("Patient/{}", req.patient_id)],
            &sha256_hex(req.transcript.as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(extract_ambient_encounter(
        &req.transcript,
        &chart.safety_banner.patient_name,
        &state.lexicon,
    )))
}

#[derive(Deserialize)]
struct TransmitErxReq {
    proposal_id: String,
    pharmacy_ncpdp: String,
}

async fn transmit_erx_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<TransmitErxReq>,
) -> ApiResult<Json<Value>> {
    let staff = require_staff(&state, &headers, Permission::PrescribeMeds)?;
    let claims = staff.claims;
    if req.pharmacy_ncpdp.trim().len() < 7
        || !req
            .pharmacy_ncpdp
            .trim()
            .chars()
            .all(|c| c.is_ascii_digit())
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "Invalid pharmacy NCPDP identifier (expected 7+ numeric digits)",
        ));
    }
    let prop = state
        .store
        .get_proposal(&req.proposal_id)
        .map_err(map_store_error)?
        .ok_or_else(|| err_text(StatusCode::NOT_FOUND, "Proposal not found"))?;
    let now = Utc::now();

    let claimed = state
        .store
        .claim_erx_transmission(&req.proposal_id, req.pharmacy_ncpdp.trim(), now)
        .map_err(map_store_error)?;
    if !claimed {
        return Err(err_text(
            StatusCode::CONFLICT,
            "eRx order already transmitted or in flight (replay rejected)",
        ));
    }

    let res = match state
        .erx_rail
        .transmit_signed_order(&prop, req.pharmacy_ncpdp.trim(), now)
        .await
    {
        Ok(r) => {
            state
                .store
                .finalize_erx_transmission(&req.proposal_id, &r.external_rx_id, &r.status, now)
                .map_err(map_store_error)?;
            r
        }
        Err(e) => {
            let _ = state.store.release_erx_transmission(&req.proposal_id);
            return Err(match e {
                RailError::UnsignedProposalRejected(_) => {
                    err_text(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
                }
                other => err_text(StatusCode::BAD_REQUEST, other.to_string()),
            });
        }
    };

    state
        .store
        .append_audit_event(
            &prop.patient_id,
            "clinician",
            &claims.sub,
            "ERX_ORDER_TRANSMITTED",
            vec![format!("Proposal/{}", prop.proposal_id)],
            &prop.payload_sha256,
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(json!(res)))
}

#[derive(Deserialize)]
struct SubmitLabOrderReq {
    patient_id: String,
    loinc_panels: Vec<String>,
    ordering_clinician: Option<String>,
}

async fn submit_lab_order_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<SubmitLabOrderReq>,
) -> ApiResult<Json<Value>> {
    let staff = require_staff(&state, &headers, Permission::PlaceOrders)?;
    let claims = staff.claims;
    let now = Utc::now();
    let res = state
        .lab_rail
        .submit_lab_order(
            &req.patient_id,
            req.loinc_panels.clone(),
            req.ordering_clinician
                .as_deref()
                .unwrap_or(&claims.display_name),
            now,
        )
        .await
        .map_err(|e| err_text(StatusCode::BAD_GATEWAY, e.to_string()))?;
    state
        .store
        .append_audit_event(
            &req.patient_id,
            "clinician",
            &claims.sub,
            "LAB_ORDER_SUBMITTED",
            vec![format!("LabOrder/{}", res.order_id)],
            &sha256_hex(req.loinc_panels.join(",").as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(json!(res)))
}

async fn pull_external_records_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let user = require_staff_perms_or_patient_owner(
        &state,
        &headers,
        &id,
        &[Permission::EnterExternalResults],
    )?;
    let (actor_kind, actor_id) = match &user {
        VerifiedCaller::Staff(c) => ("clinician", c.claims.sub.as_str()),
        VerifiedCaller::Patient(p) => ("patient_owner", p.sub.as_str()),
    };
    let now = Utc::now();
    let pulled = if let Some(rf) = &state.remote_fhir {
        rf.fetch_patient_envelopes(&id)
            .await
            .map_err(|e| err_text(StatusCode::BAD_GATEWAY, e.to_string()))?
    } else if state.data_class == DataClass::LivePhi {
        return Err(err_text(
            StatusCode::SERVICE_UNAVAILABLE,
            "Live HIE/FHIR pull adapter not configured in live_phi mode",
        ));
    } else {
        state
            .hie_rail
            .pull_external_records(&id, now)
            .await
            .map_err(|e| err_text(StatusCode::BAD_GATEWAY, e.to_string()))?
    };
    let mut refs = Vec::new();
    for env in &pulled {
        state.store.upsert_envelope(env).map_err(map_store_error)?;
        refs.push(format!("{}/{}", env.resource_type, env.resource_id));
    }
    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            actor_id,
            "HIE_EXTERNAL_RECORDS_PULLED",
            refs.clone(),
            &sha256_hex(refs.join(",").as_bytes()),
            now,
        )
        .map_err(map_store_error)?;
    Ok(Json(json!({
        "pulled_count": pulled.len(),
        "resource_refs": refs
    })))
}

async fn shred_patient_vault_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    state
        .store
        .shred_patient_vault(&id, now)
        .map_err(map_store_error)?;
    Ok(Json(json!({
        "shredded": true,
        "patient_id": id,
        "audit_chain_preserved": state.store.verify_audit_chain().is_ok()
    })))
}

async fn audit_anchor_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let _staff = require_admin_or_physician(&state, &headers)?;
    state
        .store
        .export_audit_anchor(Utc::now())
        .map(|a| Json(json!(a)))
        .map_err(map_store_error)
}

async fn pilot_dashboard_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let _staff = require_admin_or_physician(&state, &headers)?;
    pilot::dashboard(&state.store)
        .map(|d| Json(json!(d)))
        .map_err(map_store_error)
}

async fn pilot_feedback_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<SubmitPilotFeedbackReq>,
) -> ApiResult<Json<Value>> {
    let staff = require_admin_or_physician(&state, &headers)?;
    req.clinician_id = staff.claims.sub;
    pilot::save_feedback(&state.store, req)
        .map(|r| Json(json!(r)))
        .map_err(map_store_error)
}

// ============================================================================
// NextEHR v1.0.0 — Modern EHR Clinical, RBAC & Regulatory HTTP Handlers
// ============================================================================

const PATIENT_MSG_EMERGENCY_DISCLAIMER: &str = "In Basket messages are for non-urgent outpatient care only and are not monitored 24/7. If you are experiencing a medical emergency (such as chest pain, severe shortness of breath, stroke symptoms, or crisis), call 911 or 988 immediately.";
const REDFLAG_LEXICON_VERSION: &str =
    concat!("nextehr-redflag-lexicon-v", env!("CARGO_PKG_VERSION"));
const AMENDMENT_REQ_SUBJECT_PREFIX: &str = "[AMENDMENT_REQ] ";

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ListInBasketQuery {
    patient_id: Option<String>,
    status: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InBasketCounts {
    pub unread: usize,
    pub stat_unread: usize,
    pub total_open: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct InBasketListResponse {
    pub generated_at: DateTime<Utc>,
    pub counts: InBasketCounts,
    pub items: Vec<InBasketItem>,
}

async fn list_inbasket_handler(
    State(state): State<AppState>,
    Query(q): Query<ListInBasketQuery>,
    headers: HeaderMap,
) -> ApiResult<Json<InBasketListResponse>> {
    let _staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    let patient_filter = q
        .patient_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let status_filter = match q.status.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => None,
        Some(s) => match s.to_ascii_lowercase().as_str() {
            "unread" => Some(InBasketStatus::Unread),
            "acknowledged" => Some(InBasketStatus::Acknowledged),
            "resolved" => Some(InBasketStatus::Resolved),
            _ => {
                return Err(err_text(
                    StatusCode::BAD_REQUEST,
                    "status must be 'unread', 'acknowledged', or 'resolved'",
                ));
            }
        },
    };

    let all_items = state
        .store
        .list_inbasket_items(patient_filter, None)
        .map_err(map_store_error)?;
    let counts = InBasketCounts {
        unread: all_items
            .iter()
            .filter(|i| i.status == InBasketStatus::Unread)
            .count(),
        stat_unread: all_items
            .iter()
            .filter(|i| i.status == InBasketStatus::Unread && i.priority == InBasketPriority::Stat)
            .count(),
        total_open: all_items
            .iter()
            .filter(|i| i.status != InBasketStatus::Resolved)
            .count(),
    };
    let items = if let Some(st) = status_filter {
        all_items.into_iter().filter(|i| i.status == st).collect()
    } else {
        all_items
    };

    Ok(Json(InBasketListResponse {
        generated_at: Utc::now(),
        counts,
        items,
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CreateInBasketReq {
    patient_id: Option<String>,
    category: Option<InBasketCategory>,
    priority: Option<InBasketPriority>,
    subject: Option<String>,
    body: Option<String>,
    lab_citation: Option<String>,
    refill_candidate: Option<InBasketRefillCandidate>,
}

async fn create_inbasket_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateInBasketReq>, JsonRejection>,
) -> ApiResult<Json<InBasketItem>> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    let claims = staff.claims;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let patient_id = req
        .patient_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err_text(StatusCode::BAD_REQUEST, "patient_id is required"))?;
    let category = req
        .category
        .ok_or_else(|| err_text(StatusCode::BAD_REQUEST, "category is required"))?;
    let subject = req
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err_text(StatusCode::BAD_REQUEST, "subject must be 2-140 characters"))?;
    if !(2..=140).contains(&subject.chars().count()) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "subject must be 2-140 characters",
        ));
    }
    let body = req
        .body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err_text(StatusCode::BAD_REQUEST, "body must be 2-2000 characters"))?;
    if !(2..=2000).contains(&body.chars().count()) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "body must be 2-2000 characters",
        ));
    }

    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(patient_id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(
        patient_id,
        ActorRole::Clinician {
            clinician_id: claims.sub.clone(),
            display_name: claims.display_name.clone(),
        },
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let patient_name = if chart.safety_banner.patient_name.trim().is_empty() {
        patient_id.to_string()
    } else {
        chart.safety_banner.patient_name
    };

    let red_flag = if category == InBasketCategory::PatientMessage {
        Some(detect_patient_red_flags(&format!("{} {}", subject, body)))
    } else {
        None
    };
    let base_priority = req.priority.unwrap_or(InBasketPriority::Routine);
    let priority = if red_flag.as_ref().is_some_and(|rf| rf.triggered) {
        InBasketPriority::Stat
    } else {
        base_priority
    };

    let item = InBasketItem {
        item_id: format!("ib-{}", short_id()),
        patient_id: patient_id.to_string(),
        patient_name,
        category,
        priority,
        status: InBasketStatus::Unread,
        subject: subject.to_string(),
        body: body.to_string(),
        created_at: now,
        updated_at: now,
        lab_citation: req
            .lab_citation
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        refill_candidate: req.refill_candidate,
        red_flag,
        replies: Vec::new(),
        acknowledged_by: None,
        resolved_by: None,
        staged_proposal_id: None,
        lexicon_version: REDFLAG_LEXICON_VERSION.to_string(),
    };

    state
        .store
        .save_inbasket_item(
            &item,
            Some(("clinician", &claims.sub, "CLINICIAN_INBASKET_CREATED")),
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(item))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct InBasketActionReq {
    action: Option<String>,
    reply_body: Option<String>,
    note: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct InBasketActionResponse {
    pub item: InBasketItem,
    pub staged_proposal: Option<ClinicalProposal>,
    pub audit_id: Option<String>,
}

async fn act_inbasket_handler(
    State(state): State<AppState>,
    Path(item_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<InBasketActionReq>, JsonRejection>,
) -> ApiResult<Json<InBasketActionResponse>> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    let claims = &staff.claims;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let action = req
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            err_text(
                StatusCode::BAD_REQUEST,
                "action must be 'acknowledge', 'reply', 'resolve', or 'stage_refill'",
            )
        })?
        .to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "acknowledge" | "reply" | "resolve" | "stage_refill"
    ) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "action must be 'acknowledge', 'reply', 'resolve', or 'stage_refill'",
        ));
    }
    if action == "stage_refill" && !staff.role.has_permission(Permission::PrescribeMeds) {
        return Err(err_rbac(RbacDeniedBody::insufficient(
            Permission::PrescribeMeds,
            staff.role,
        )));
    }

    let note_trimmed = req.note.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(n) = note_trimmed
        && n.chars().count() > 500
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "note must be at most 500 characters",
        ));
    }

    let mut item = state
        .store
        .get_inbasket_item(&item_id)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_text(
                StatusCode::NOT_FOUND,
                format!("In Basket item '{}' not found", item_id),
            )
        })?;

    let now = Utc::now();
    let mut staged_proposal: Option<ClinicalProposal> = None;

    let audit_action = match action.as_str() {
        "acknowledge" => {
            if item.status == InBasketStatus::Unread {
                item.status = InBasketStatus::Acknowledged;
            }
            if item.acknowledged_by.is_none() {
                item.acknowledged_by = Some(claims.display_name.clone());
            }
            item.updated_at = now;
            "CLINICIAN_INBASKET_ACKNOWLEDGED"
        }
        "reply" => {
            let reply_body = req
                .reply_body
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    err_text(
                        StatusCode::BAD_REQUEST,
                        "reply_body must be 2-2000 characters when action is 'reply'",
                    )
                })?;
            if !(2..=2000).contains(&reply_body.chars().count()) {
                return Err(err_text(
                    StatusCode::BAD_REQUEST,
                    "reply_body must be 2-2000 characters",
                ));
            }
            item.replies.push(InBasketReply {
                reply_id: format!("rep-{}", short_id()),
                author_kind: "clinician".to_string(),
                author_display: claims.display_name.clone(),
                body: reply_body.to_string(),
                created_at: now,
            });
            if item.status == InBasketStatus::Unread {
                item.status = InBasketStatus::Acknowledged;
            }
            if item.acknowledged_by.is_none() {
                item.acknowledged_by = Some(claims.display_name.clone());
            }
            item.updated_at = now;
            "CLINICIAN_INBASKET_REPLIED"
        }
        "resolve" => {
            if item.category == InBasketCategory::LabResult
                && item.priority == InBasketPriority::Stat
                && item.status == InBasketStatus::Unread
                && note_trimmed.is_none_or(|n| n.chars().count() < 4)
            {
                return Err(err_text(
                    StatusCode::BAD_REQUEST,
                    "Critical stat lab result requires acknowledgment or clinical sign-off note before resolving",
                ));
            }
            if let Some(n) = note_trimmed {
                item.replies.push(InBasketReply {
                    reply_id: format!("rep-{}", short_id()),
                    author_kind: "clinician".to_string(),
                    author_display: claims.display_name.clone(),
                    body: format!("Clinical sign-off note: {}", n),
                    created_at: now,
                });
            }
            if item.acknowledged_by.is_none() {
                item.acknowledged_by = Some(claims.display_name.clone());
            }
            item.resolved_by = Some(claims.display_name.clone());
            item.status = InBasketStatus::Resolved;
            item.updated_at = now;
            "CLINICIAN_INBASKET_RESOLVED"
        }
        "stage_refill" => {
            if item.category != InBasketCategory::RxRefill {
                return Err(err_text(
                    StatusCode::BAD_REQUEST,
                    "stage_refill is only valid on rx_refill In Basket items",
                ));
            }
            let cand = item.refill_candidate.clone().ok_or_else(|| {
                err_text(
                    StatusCode::BAD_REQUEST,
                    "rx_refill item is missing refill_candidate payload",
                )
            })?;
            let live_raw = state
                .store
                .fetch_patient_envelopes(&item.patient_id)
                .await
                .map_err(map_store_error)?;
            let live_snap = authorize_snapshot(
                &item.patient_id,
                ActorRole::Clinician {
                    clinician_id: claims.sub.clone(),
                    display_name: claims.display_name.clone(),
                },
                &PolicyMode::FullClinician,
                live_raw,
                &state.lexicon,
                now,
            )
            .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
            let live_chart = compile_chart(&live_snap, &state.lexicon, now);
            let kind = ProposalKind::PendedDraftOrder(PendedDraftOrderPayload {
                medication_name: cand.medication_name,
                rxnorm_code: cand.rxnorm_code,
                dose_mg: cand.dose_mg,
                daily_frequency: cand.daily_frequency,
                sig: cand.sig,
                fhir_status: "draft".to_string(),
                transmitted_to_pharmacy: false,
            });
            let prop = create_proposal(
                &item.patient_id,
                "enc-inbasket-refill",
                kind,
                &live_chart,
                &state.lexicon,
                now,
            );
            state.store.save_proposal(&prop).map_err(map_store_error)?;

            item.staged_proposal_id = Some(prop.proposal_id.clone());
            if item.status == InBasketStatus::Unread {
                item.status = InBasketStatus::Acknowledged;
            }
            if item.acknowledged_by.is_none() {
                item.acknowledged_by = Some(claims.display_name.clone());
            }
            item.updated_at = now;
            staged_proposal = Some(prop);
            "CLINICIAN_INBASKET_REFILL_STAGED"
        }
        _ => unreachable!(),
    };

    let audit_id = state
        .store
        .save_inbasket_item(&item, Some(("clinician", &claims.sub, audit_action)), now)
        .map_err(map_store_error)?;

    Ok(Json(InBasketActionResponse {
        item,
        staged_proposal,
        audit_id,
    }))
}

#[derive(Debug, Clone, Serialize)]
pub struct PatientMessagesResponse {
    pub patient_id: String,
    pub emergency_disclaimer: String,
    pub messages: Vec<InBasketItem>,
}

async fn list_patient_messages_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<PatientMessagesResponse>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let messages = state
        .store
        .list_patient_messages(&id)
        .map_err(map_store_error)?;
    Ok(Json(PatientMessagesResponse {
        patient_id: id,
        emergency_disclaimer: PATIENT_MSG_EMERGENCY_DISCLAIMER.to_string(),
        messages,
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct SendPatientMessageReq {
    subject: Option<String>,
    body: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SendPatientMessageResponse {
    pub item: InBasketItem,
    pub red_flag: RedFlagAssessment,
    pub emergency_disclaimer: String,
}

async fn send_patient_message_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SendPatientMessageReq>, JsonRejection>,
) -> ApiResult<Json<SendPatientMessageResponse>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let subject = req
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err_text(StatusCode::BAD_REQUEST, "subject must be 2-140 characters"))?;
    if !(2..=140).contains(&subject.chars().count()) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "subject must be 2-140 characters",
        ));
    }
    let body = req
        .body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err_text(StatusCode::BAD_REQUEST, "body must be 2-2000 characters"))?;
    if !(2..=2000).contains(&body.chars().count()) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "body must be 2-2000 characters",
        ));
    }

    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(
        &id,
        ActorRole::PatientOwner {
            patient_id: id.clone(),
        },
        &PolicyMode::FullPatientOwner,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let patient_name = if chart.safety_banner.patient_name.trim().is_empty() {
        id.clone()
    } else {
        chart.safety_banner.patient_name
    };

    let red_flag = detect_patient_red_flags(&format!("{} {}", subject, body));
    let priority = if red_flag.triggered {
        InBasketPriority::Stat
    } else {
        InBasketPriority::Routine
    };

    let item = InBasketItem {
        item_id: format!("ib-msg-{}", short_id()),
        patient_id: id.clone(),
        patient_name,
        category: InBasketCategory::PatientMessage,
        priority,
        status: InBasketStatus::Unread,
        subject: subject.to_string(),
        body: body.to_string(),
        created_at: now,
        updated_at: now,
        lab_citation: None,
        refill_candidate: None,
        red_flag: Some(red_flag.clone()),
        replies: Vec::new(),
        acknowledged_by: None,
        resolved_by: None,
        staged_proposal_id: None,
        lexicon_version: REDFLAG_LEXICON_VERSION.to_string(),
    };

    state
        .store
        .save_inbasket_item(
            &item,
            Some(("patient_owner", &id, "PATIENT_INBASKET_MESSAGE_SENT")),
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(SendPatientMessageResponse {
        item,
        red_flag,
        emergency_disclaimer: PATIENT_MSG_EMERGENCY_DISCLAIMER.to_string(),
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct UpdateMedicationStatusReq {
    status: Option<String>,
    reason: Option<String>,
    status_reason_code: Option<String>,
    hold_resume_date: Option<String>,
    expected_readset_sha256: Option<String>,
    acknowledge_withdrawal_risk: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MedicationStatusWriteResponse {
    pub patient_id: String,
    pub written_refs: Vec<String>,
    pub audit_id: String,
    pub pharmacy_notice: String,
    pub discontinuation_hazards: Vec<DiscontinuationHazard>,
    pub chart: CompiledChart,
    pub safety_report: SafetyReport,
    pub care_gaps: Vec<CareGapItem>,
    pub proposals: Vec<ClinicalProposal>,
}

async fn update_medication_status_handler(
    State(state): State<AppState>,
    Path((id, med_id)): Path<(String, String)>,
    headers: HeaderMap,
    payload: Result<Json<UpdateMedicationStatusReq>, JsonRejection>,
) -> ApiResult<Json<MedicationStatusWriteResponse>> {
    let staff = require_staff(&state, &headers, Permission::PrescribeMeds)?;
    let claims = staff.claims;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let target_status = req
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            err_text(
                StatusCode::BAD_REQUEST,
                "status ('stopped' or 'on-hold') is required",
            )
        })?
        .to_ascii_lowercase();
    if target_status == "active" {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "Resuming a stopped or held medication must be staged as a new order proposal through the safety write gate",
        ));
    }
    if !matches!(target_status.as_str(), "stopped" | "on-hold") {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "status must be 'stopped' or 'on-hold'",
        ));
    }

    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| err_text(StatusCode::BAD_REQUEST, "reason must be 4-300 characters"))?;
    if !(4..=300).contains(&reason.chars().count()) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "reason must be 4-300 characters",
        ));
    }

    let status_reason_code = req
        .status_reason_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref code) = status_reason_code
        && (!(6..=18).contains(&code.len()) || !code.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "status_reason_code must be 6-18 ASCII digits",
        ));
    }

    let now = Utc::now();
    let hold_resume_date = if let Some(hrd) = req
        .hold_resume_date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if hrd.len() != 10 {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "hold_resume_date must be YYYY-MM-DD",
            ));
        }
        let parsed = NaiveDate::parse_from_str(hrd, "%Y-%m-%d").map_err(|_| {
            err_text(
                StatusCode::BAD_REQUEST,
                "hold_resume_date must be YYYY-MM-DD",
            )
        })?;
        if parsed < now.date_naive() {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "hold_resume_date cannot be in the past",
            ));
        }
        if target_status == "on-hold" {
            Some(parsed.format("%Y-%m-%d").to_string())
        } else {
            None
        }
    } else {
        None
    };

    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let pre_snap = authorize_snapshot(
        &id,
        ActorRole::Clinician {
            clinician_id: claims.sub.clone(),
            display_name: claims.display_name.clone(),
        },
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let pre_chart = compile_chart(&pre_snap, &state.lexicon, now);

    let hazards = evaluate_discontinuation_hazards(&pre_chart, &med_id, &state.lexicon);
    if !hazards.is_empty() && !req.acknowledge_withdrawal_risk {
        let err_body = serde_json::to_string(&json!({
            "error": "High-risk medication discontinuation hazard requires explicit acknowledgment",
            "discontinuation_hazards": hazards,
        }))
        .unwrap_or_else(|_| {
            "High-risk medication discontinuation hazard requires explicit acknowledgment"
                .to_string()
        });
        return Err(err_text(StatusCode::UNPROCESSABLE_ENTITY, err_body));
    }

    let outcome = state
        .store
        .update_medication_status(
            &id,
            &med_id,
            &target_status,
            status_reason_code.as_deref(),
            reason,
            hold_resume_date.as_deref(),
            req.expected_readset_sha256.as_deref(),
            &claims.sub,
            &claims.display_name,
            now,
        )
        .map_err(|e| match e {
            MedicationLifecycleError::PatientNotFound(_)
            | MedicationLifecycleError::MedicationNotFound(_) => {
                err_text(StatusCode::NOT_FOUND, e.to_string())
            }
            MedicationLifecycleError::StaleReadSet(_) => {
                err_text(StatusCode::CONFLICT, e.to_string())
            }
            MedicationLifecycleError::InvalidTransition(_) => {
                err_text(StatusCode::BAD_REQUEST, e.to_string())
            }
            MedicationLifecycleError::Backend(_) => {
                err_text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            }
        })?;

    let (chart, safety_report, care_gaps, proposals) =
        clinician_post_write_view(&state, &id, &claims).await?;

    Ok(Json(MedicationStatusWriteResponse {
        patient_id: id,
        written_refs: vec![outcome.written_ref],
        audit_id: outcome.audit_id,
        pharmacy_notice: outcome.pharmacy_notice,
        discontinuation_hazards: hazards,
        chart,
        safety_report,
        care_gaps,
        proposals,
    }))
}

async fn get_order_sets_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<OrderSetDefinition>>> {
    let _staff = require_staff(&state, &headers, Permission::PlaceOrders)?;
    Ok(Json(order_sets_catalog()))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ServiceRequestOrderItemReq {
    category: Option<String>,
    code: Option<String>,
    code_system: Option<String>,
    display: Option<String>,
    priority: Option<String>,
    reason_text: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct CreateServiceRequestsReq {
    orders: Vec<ServiceRequestOrderItemReq>,
    order_set_id: Option<String>,
    allow_duplicate: bool,
}

async fn create_service_requests_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateServiceRequestsReq>, JsonRejection>,
) -> ApiResult<Json<ClinicalWriteResponse>> {
    let staff = require_staff(&state, &headers, Permission::PlaceOrders)?;
    let claims = staff.claims;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    if req.orders.is_empty() || req.orders.len() > 20 {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "orders must contain 1 to 20 ServiceRequest items",
        ));
    }

    let order_set_id = req
        .order_set_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref os_id) = order_set_id
        && os_id.chars().count() > 64
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "order_set_id must be at most 64 characters",
        ));
    }

    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let pre_snap = authorize_snapshot(
        &id,
        ActorRole::Clinician {
            clinician_id: claims.sub.clone(),
            display_name: claims.display_name.clone(),
        },
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let pre_chart = compile_chart(&pre_snap, &state.lexicon, now);

    let mut envelopes = Vec::with_capacity(req.orders.len());
    let mut written_refs = Vec::with_capacity(req.orders.len());
    let mut batch_seen: Vec<(Option<String>, String)> = Vec::with_capacity(req.orders.len());

    for item in &req.orders {
        let category = item
            .category
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                err_text(
                    StatusCode::BAD_REQUEST,
                    "category ('laboratory', 'imaging', 'referral', or 'procedure') is required",
                )
            })?
            .to_ascii_lowercase();
        if !matches!(
            category.as_str(),
            "laboratory" | "imaging" | "referral" | "procedure"
        ) {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "category must be 'laboratory', 'imaging', 'referral', or 'procedure'",
            ));
        }

        let display = item
            .display
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| err_text(StatusCode::BAD_REQUEST, "display must be 2-160 characters"))?;
        if !(2..=160).contains(&display.chars().count()) {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "display must be 2-160 characters",
            ));
        }

        let priority = match item
            .priority
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            None => "routine".to_string(),
            Some(p) => {
                let low = p.to_ascii_lowercase();
                if matches!(low.as_str(), "routine" | "urgent" | "stat") {
                    low
                } else {
                    return Err(err_text(
                        StatusCode::BAD_REQUEST,
                        "priority must be 'routine', 'urgent', or 'stat'",
                    ));
                }
            }
        };

        let code = item
            .code
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref c) = code
            && c.chars().count() > 40
        {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "code must be at most 40 characters",
            ));
        }
        let code_system = item
            .code_system
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let reason_text = item
            .reason_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref rt) = reason_text
            && rt.chars().count() > 300
        {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "reason_text must be at most 300 characters",
            ));
        }

        if !req.allow_duplicate {
            let dup_existing = pre_chart.service_requests.iter().any(|sr| {
                sr.status == "active"
                    && sr.authored_on.is_some_and(|dt| (now - dt).num_days() <= 7)
                    && ((code.is_some() && sr.code.as_deref() == code.as_deref())
                        || sr.display.trim().eq_ignore_ascii_case(display))
            });
            let dup_batch = batch_seen.iter().any(|(b_code, b_disp)| {
                (code.is_some() && b_code == &code) || b_disp.eq_ignore_ascii_case(display)
            });
            if dup_existing || dup_batch {
                return Err(err_text(
                    StatusCode::CONFLICT,
                    format!(
                        "Duplicate active order '{}' placed within the last 7 days; pass allow_duplicate=true to override",
                        display
                    ),
                ));
            }
        }
        batch_seen.push((code.clone(), display.to_string()));

        let rid = format!("sr-{}", short_id());
        let category_display = match category.as_str() {
            "laboratory" => "Laboratory procedure",
            "imaging" => "Imaging",
            "referral" => "Patient referral",
            _ => "Clinical procedure",
        };
        let code_val = if let Some(ref c) = code {
            let sys = code_system
                .as_deref()
                .unwrap_or(if category == "laboratory" {
                    "http://loinc.org"
                } else {
                    "http://snomed.info/sct"
                });
            json!({
                "coding": [{
                    "system": sys,
                    "code": c,
                    "display": display
                }],
                "text": display
            })
        } else {
            json!({ "text": display })
        };

        let mut raw_sr = json!({
            "resourceType": "ServiceRequest",
            "id": rid,
            "status": "active",
            "intent": "order",
            "priority": priority,
            "category": [{
                "coding": [{
                    "system": "http://snomed.info/sct",
                    "code": category,
                    "display": category_display
                }],
                "text": category
            }],
            "code": code_val,
            "subject": { "reference": format!("Patient/{}", id) },
            "authoredOn": now.to_rfc3339(),
            "requester": { "display": claims.display_name }
        });
        if let Some(ref rt) = reason_text {
            raw_sr["reasonCode"] = json!([{ "text": rt }]);
        }
        if let Some(ref os_id) = order_set_id {
            raw_sr["extension"] = json!([{
                "url": "https://nextehr.org/fhir/StructureDefinition/order-set-id",
                "valueString": os_id
            }]);
        }

        let vr = validate_us_core_resource(&raw_sr);
        if !vr.valid {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                format!("US Core ServiceRequest validation failed: {:?}", vr.issues),
            ));
        }

        let env = StoredResourceEnvelope::new(
            &id,
            "nextehr-clinician-entry",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            raw_sr,
        )
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
        written_refs.push(format!("{}/{}#v1", env.resource_type, env.resource_id));
        envelopes.push(env);
    }

    let audit_id = state
        .store
        .record_clinician_entries(
            &id,
            &envelopes,
            &claims.sub,
            "CLINICIAN_SERVICE_REQUEST_ORDERED",
            now,
        )
        .map_err(map_store_error)?;

    let (chart, safety_report, care_gaps, proposals) =
        clinician_post_write_view(&state, &id, &claims).await?;

    Ok(Json(ClinicalWriteResponse {
        patient_id: id,
        written_refs,
        audit_id,
        chart,
        safety_report,
        care_gaps,
        proposals,
    }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct RecordImmunizationReq {
    vaccine_display: Option<String>,
    cvx_code: Option<String>,
    occurrence_date: Option<String>,
    lot_number: Option<String>,
}

async fn record_immunization_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordImmunizationReq>, JsonRejection>,
) -> ApiResult<Json<ClinicalWriteResponse>> {
    let staff = require_staff(&state, &headers, Permission::PlaceOrders)?;
    let claims = staff.claims;
    let Json(req) = payload
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let vaccine_display = req
        .vaccine_display
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            err_text(
                StatusCode::BAD_REQUEST,
                "vaccine_display must be 2-160 characters",
            )
        })?;
    if !(2..=160).contains(&vaccine_display.chars().count()) {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "vaccine_display must be 2-160 characters",
        ));
    }

    let cvx_code = req
        .cvx_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref cvx) = cvx_code
        && (!(1..=5).contains(&cvx.len()) || !cvx.chars().all(|c| c.is_ascii_digit()))
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "cvx_code must be 1-5 ASCII digits",
        ));
    }

    let now = Utc::now();
    let occ_dt = if let Some(od) = req
        .occurrence_date
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if od.len() != 10 {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "occurrence_date must be YYYY-MM-DD",
            ));
        }
        let parsed = NaiveDate::parse_from_str(od, "%Y-%m-%d").map_err(|_| {
            err_text(
                StatusCode::BAD_REQUEST,
                "occurrence_date must be YYYY-MM-DD",
            )
        })?;
        if parsed > now.date_naive() {
            return Err(err_text(
                StatusCode::BAD_REQUEST,
                "occurrence_date cannot be in the future",
            ));
        }
        if parsed == now.date_naive() {
            now
        } else {
            parsed
                .and_hms_opt(12, 0, 0)
                .expect("valid noon UTC")
                .and_utc()
        }
    } else {
        now
    };

    let lot_number = req
        .lot_number
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if let Some(ref lot) = lot_number
        && lot.chars().count() > 40
    {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            "lot_number must be at most 40 characters",
        ));
    }

    state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;

    let rid = format!("imm-{}", short_id());
    let vaccine_code = if let Some(ref cvx) = cvx_code {
        json!({
            "coding": [{
                "system": "http://hl7.org/fhir/sid/cvx",
                "code": cvx,
                "display": vaccine_display
            }],
            "text": vaccine_display
        })
    } else {
        json!({ "text": vaccine_display })
    };

    let mut raw_imm = json!({
        "resourceType": "Immunization",
        "id": rid,
        "status": "completed",
        "primarySource": true,
        "vaccineCode": vaccine_code,
        "patient": { "reference": format!("Patient/{}", id) },
        "occurrenceDateTime": occ_dt.to_rfc3339(),
        "performer": [{
            "actor": { "display": claims.display_name }
        }]
    });
    if let Some(ref lot) = lot_number {
        raw_imm["lotNumber"] = json!(lot);
    }

    let vr = validate_us_core_resource(&raw_imm);
    if !vr.valid {
        return Err(err_text(
            StatusCode::BAD_REQUEST,
            format!("US Core Immunization validation failed: {:?}", vr.issues),
        ));
    }

    let env = StoredResourceEnvelope::new(
        &id,
        "nextehr-clinician-entry",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        now,
        Some(occ_dt),
        raw_imm,
    )
    .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
    let cite = format!("{}/{}#v1", env.resource_type, env.resource_id);

    let audit_id = state
        .store
        .record_clinician_entries(
            &id,
            &[env],
            &claims.sub,
            "CLINICIAN_IMMUNIZATION_RECORDED",
            now,
        )
        .map_err(map_store_error)?;

    let (chart, safety_report, care_gaps, proposals) =
        clinician_post_write_view(&state, &id, &claims).await?;

    Ok(Json(ClinicalWriteResponse {
        patient_id: id,
        written_refs: vec![cite],
        audit_id,
        chart,
        safety_report,
        care_gaps,
        proposals,
    }))
}

async fn clinical_scores_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<ChartQueryParams>,
    headers: HeaderMap,
) -> ApiResult<Json<ClinicalScoresResponse>> {
    let now = Utc::now();
    let (actor, policy, _) =
        resolve_chart_access(&state, &id, &headers, false, StatusCode::UNAUTHORIZED)?;
    let (raw, compile_time) = if let Some(as_of_s) = q.as_of {
        let dt = DateTime::parse_from_rfc3339(&as_of_s)
            .map_err(|e| {
                err_text(
                    StatusCode::BAD_REQUEST,
                    format!("Invalid as_of timestamp: {}", e),
                )
            })?
            .with_timezone(&Utc);
        let envs = state
            .store
            .fetch_envelopes_as_of(&id, dt)
            .map_err(map_store_error)?;
        (envs, dt)
    } else {
        let envs = state
            .store
            .fetch_patient_envelopes(&id)
            .await
            .map_err(map_store_error)?;
        (envs, now)
    };

    let snap = authorize_snapshot(
        &id,
        actor.clone(),
        &policy,
        raw,
        &state.lexicon,
        compile_time,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, compile_time);
    let scores = compute_clinical_scores(&chart, &state.lexicon);

    let (audit_actor_kind, audit_actor_id) = audit_actor_from_role(&actor);
    state
        .store
        .append_audit_event(
            &id,
            audit_actor_kind,
            &audit_actor_id,
            "CLINICAL_SCORES_READ",
            vec![format!("Patient/{}", id)],
            &chart.safety_readset_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(scores))
}

async fn coding_preview_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<CodingPreviewResponse>> {
    let staff = require_staff_any(
        &state,
        &headers,
        &[Permission::ManageBilling, Permission::SignEncounterNote],
    )?;
    let claims = staff.claims;
    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(
        &id,
        ActorRole::Clinician {
            clinician_id: claims.sub.clone(),
            display_name: claims.display_name.clone(),
        },
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let safety = evaluate_chart_read_side(&chart, &state.lexicon, now);
    let proposals = state
        .store
        .list_proposals_for_patient(&id)
        .map_err(map_store_error)?;

    let active_proposals_count = proposals
        .iter()
        .filter(|p| is_live_pending(p, now) || p.status == ProposalStatus::Committed)
        .count();
    let high_risk_safety_findings = safety
        .findings
        .iter()
        .filter(|f| f.severity == SafetySeverity::Block)
        .count();

    let preview = compute_coding_preview(&chart, active_proposals_count, high_risk_safety_findings);

    state
        .store
        .append_audit_event(
            &id,
            "clinician",
            &claims.sub,
            "CLINICIAN_CODING_PREVIEW_READ",
            vec![format!("Patient/{}", id)],
            &chart.safety_readset_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(preview))
}

async fn handoff_summary_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let now = Utc::now();
    let (actor, policy, restricted) =
        resolve_chart_access(&state, &id, &headers, true, StatusCode::UNAUTHORIZED)?;
    let audience = match &actor {
        ActorRole::Clinician { .. } => HandoffAudience::Clinician,
        ActorRole::DoctorShareClinician { .. } => HandoffAudience::ClinicianShare,
        ActorRole::PatientOwner { .. } => HandoffAudience::Patient,
        ActorRole::ExternalMcpAgent { .. } => {
            return Err(err_text(
                StatusCode::FORBIDDEN,
                "External MCP token not permitted on handoff-summary endpoint",
            ));
        }
    };

    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    let snap = authorize_snapshot(&id, actor.clone(), &policy, raw, &state.lexicon, now)
        .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let safety = evaluate_chart_read_side(&chart, &state.lexicon, now);
    let ctx = if !restricted {
        let props = state
            .store
            .list_proposals_for_patient(&id)
            .unwrap_or_default();
        care_gap_context(&props, now)
    } else {
        CareGapContext::default()
    };
    let care_gaps = compute_care_gaps_with_context(&chart, &safety, &state.lexicon, &ctx);

    let block_titles: Vec<String> = safety
        .findings
        .iter()
        .filter(|f| f.severity == SafetySeverity::Block)
        .map(|f| f.title.clone())
        .collect();
    let warn_titles: Vec<String> = safety
        .findings
        .iter()
        .filter(|f| f.severity == SafetySeverity::Warn)
        .map(|f| f.title.clone())
        .collect();
    let gap_titles: Vec<String> = care_gaps.iter().map(|g| g.title.clone()).collect();

    let summary = build_handoff_summary(&chart, audience, &block_titles, &warn_titles, &gap_titles);

    let (audit_actor_kind, audit_actor_id) = audit_actor_from_role(&actor);
    state
        .store
        .append_audit_event(
            &id,
            audit_actor_kind,
            &audit_actor_id,
            "HANDOFF_AVS_SUMMARY_READ",
            vec![format!("Patient/{}", id)],
            &chart.safety_readset_sha256,
            now,
        )
        .map_err(map_store_error)?;

    let mut resp = Json(summary).into_response();
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, private"),
    );
    resp.headers_mut().insert(
        axum::http::header::VARY,
        HeaderValue::from_static("Authorization, x-share-session"),
    );
    Ok(resp)
}

async fn dsi_attributes_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Hti1DsiAttributesResponse>> {
    match require_any_authenticated(&state, &headers)? {
        VerifiedCaller::Staff(staff) => {
            if !staff.role.has_permission(Permission::ManageAdmin)
                && !staff.role.has_permission(Permission::ViewClinicalChart)
            {
                return Err(err_rbac(RbacDeniedBody::insufficient(
                    Permission::ViewClinicalChart,
                    staff.role,
                )));
            }
        }
        VerifiedCaller::Patient(_) => {}
    }
    let attrs = hti1_dsi_attributes(
        &state.lexicon.manifest(),
        POLICY_ENGINE_VERSION,
        state.llm.name(),
        state.llm.is_baa_eligible(),
        state.data_class,
    );
    Ok(Json(attrs))
}

// ============================================================================
// NextEHR v1.0.0 Standard EHR Handlers:
// Facilities, RBAC Matrix, Scheduling, Registration/Demographics/Coverage/FMH,
// Cohort Search, External Results, Chart Amendments, Superbills/837P & Dual-Admin Shred
// ============================================================================

async fn list_facilities_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<FacilityRecord>>> {
    let _staff = require_staff(&state, &headers, Permission::ViewDemographics)?;
    let facilities = state.store.list_facilities().map_err(map_store_error)?;
    Ok(Json(facilities))
}

async fn create_facility_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateFacilityRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<FacilityRecord>)> {
    let admin = require_staff(&state, &headers, Permission::ManageAdmin)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;
    let created = state
        .store
        .create_facility(&req, &admin.claims.sub, Utc::now())
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(created)))
}

async fn get_rbac_matrix_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<RbacMatrixResponse>> {
    let _staff = require_staff(&state, &headers, Permission::ViewDemographics)?;
    Ok(Json(RbacMatrixResponse::locked()))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct AppointmentListQueryParams {
    facility_id: Option<String>,
    clinician_id: Option<String>,
    patient_id: Option<String>,
    date: Option<String>,
}

async fn list_appointments_handler(
    State(state): State<AppState>,
    Query(q): Query<AppointmentListQueryParams>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<AppointmentRecord>>> {
    let staff = require_staff(&state, &headers, Permission::ViewDemographics)?;
    let effective_facility = if let Some(req_fac) = q
        .facility_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let member = state
            .store
            .is_staff_member_of_facility(&staff.claims.sub, req_fac)
            .map_err(map_store_error)?;
        if !member {
            return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
                req_fac, staff.role,
            )));
        }
        req_fac.to_string()
    } else {
        staff.active_facility_id.clone()
    };

    let clinician_filter = q
        .clinician_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let patient_filter = q
        .patient_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let date_filter = q.date.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let include_reason = staff.role.has_permission(Permission::ViewClinicalChart);

    let mut appts = state
        .store
        .list_appointments(
            Some(&effective_facility),
            clinician_filter,
            patient_filter,
            date_filter,
            include_reason,
        )
        .map_err(map_store_error)?;
    for a in &mut appts {
        a.mask_for_role(staff.role);
    }
    Ok(Json(appts))
}

#[derive(Debug, Deserialize)]
struct CreateAppointmentHttpReq {
    patient_id: String,
    #[serde(default)]
    clinician_id: Option<String>,
    #[serde(default)]
    facility_id: Option<String>,
    start_at: DateTime<Utc>,
    duration_minutes: i64,
    appointment_type: String,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    is_part2_service: bool,
    #[serde(default)]
    status: Option<nextehr_core::ehr_v10::AppointmentStatus>,
}

async fn create_appointment_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CreateAppointmentHttpReq>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<AppointmentRecord>)> {
    let staff = require_staff(&state, &headers, Permission::ManageAppointments)?;
    let idem_key = require_idempotency_key(&headers)?;
    let Json(raw) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    let effective_facility = match raw
        .facility_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(fac) => {
            let member = state
                .store
                .is_staff_member_of_facility(&staff.claims.sub, fac)
                .map_err(map_store_error)?;
            if !member {
                return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
                    fac, staff.role,
                )));
            }
            fac.to_string()
        }
        None => staff.active_facility_id.clone(),
    };

    let effective_clinician = raw
        .clinician_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| {
            if staff.role == StaffRole::Physician {
                staff.claims.sub.clone()
            } else {
                "clinician-demo-1".to_string()
            }
        });

    let req = CreateAppointmentRequest {
        patient_id: raw.patient_id,
        clinician_id: effective_clinician,
        facility_id: effective_facility,
        start_at: raw.start_at,
        duration_minutes: raw.duration_minutes,
        appointment_type: raw.appointment_type,
        reason: raw.reason,
        notes: raw.notes,
        is_part2_service: raw.is_part2_service,
        status: raw.status,
    };

    let (mut appt, created) = state
        .store
        .create_appointment(&req, &staff.claims.sub, &idem_key, Utc::now())
        .map_err(map_store_error)?;
    appt.mask_for_role(staff.role);
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(appt)))
}

async fn update_appointment_status_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpdateAppointmentStatusRequest>, JsonRejection>,
) -> ApiResult<Json<AppointmentRecord>> {
    let staff = require_staff(&state, &headers, Permission::ManageAppointments)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    let existing = state
        .store
        .get_appointment(&id, false)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_json(
                StatusCode::NOT_FOUND,
                json!({ "error": "appointment_not_found", "message": format!("Appointment '{}' not found", id) }),
            )
        })?;
    let member = state
        .store
        .is_staff_member_of_facility(&staff.claims.sub, &existing.facility_id)
        .map_err(map_store_error)?;
    if !member {
        return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
            &existing.facility_id,
            staff.role,
        )));
    }

    let mut appt = state
        .store
        .update_appointment_status(&id, req.status, &staff.claims.sub, Utc::now())
        .map_err(map_store_error)?;
    appt.mask_for_role(staff.role);
    Ok(Json(appt))
}

async fn start_appointment_visit_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let staff = require_staff_all(
        &state,
        &headers,
        &[
            Permission::ViewClinicalChart,
            Permission::ManageAppointments,
        ],
    )?;
    let existing = state
        .store
        .get_appointment(&id, true)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_json(
                StatusCode::NOT_FOUND,
                json!({ "error": "appointment_not_found", "message": format!("Appointment '{}' not found", id) }),
            )
        })?;
    let member = state
        .store
        .is_staff_member_of_facility(&staff.claims.sub, &existing.facility_id)
        .map_err(map_store_error)?;
    if !member {
        return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
            &existing.facility_id,
            staff.role,
        )));
    }

    let res = state
        .store
        .start_appointment_visit(&id, &staff.claims.sub, &state.lexicon, Utc::now())
        .map_err(map_store_error)?;
    let (chart, _, _, _) =
        clinician_post_write_view(&state, &res.appointment.patient_id, &staff.claims).await?;
    Ok(Json(json!({
        "appointment": res.appointment,
        "encounter_id": res.encounter_id,
        "created": res.created,
        "already_started": !res.created,
        "chart": chart,
    })))
}

async fn list_patient_appointments_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<AppointmentRecord>>> {
    let pclaims = require_patient_jwt_any(&state, &headers)?;
    let appts = state
        .store
        .list_appointments(None, None, Some(&pclaims.sub), None, true)
        .map_err(map_store_error)?;
    Ok(Json(appts))
}

async fn request_patient_appointment_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PatientAppointmentRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<AppointmentRecord>)> {
    let pclaims = require_patient_jwt_any(&state, &headers)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;
    let appt = state
        .store
        .request_patient_appointment(&pclaims.sub, &req, Utc::now())
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(appt)))
}

async fn register_patient_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<RegisterPatientRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let staff = require_staff(&state, &headers, Permission::EditDemographics)?;
    let idem_key = require_idempotency_key(&headers)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;
    let display_name = format!("{} {}", req.given_name.trim(), req.family_name.trim())
        .trim()
        .to_string();
    let (res, created) = state
        .store
        .register_patient(
            &req,
            &staff.active_facility_id,
            &staff.claims.sub,
            &idem_key,
            &state.lexicon,
            Utc::now(),
        )
        .map_err(map_store_error)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let coverage = res.coverage_id.as_ref().and_then(|cid| {
        state
            .store
            .list_coverages(&res.patient_id)
            .ok()
            .and_then(|v| v.into_iter().find(|c| &c.coverage_id == cid))
    });
    Ok((
        status,
        Json(json!({
            "patient_id": res.patient_id,
            "display_name": display_name,
            "mrn": res.mrn,
            "patient_version_id": res.patient_version_id,
            "active_kek_id": state.store.active_kek_id(),
            "default_consent_posture": "deny_all_external",
            "coverage": coverage,
            "coverage_id": res.coverage_id,
            "smoking_observation_id": res.smoking_observation_id,
            "portal_login_created": res.portal_login_created,
            "audit_id": res.audit_id,
        })),
    ))
}

#[derive(Debug, Default, Deserialize)]
struct PatchDemographicsHttpReq {
    #[serde(flatten)]
    base: DemographicsPatchRequest,
    #[serde(default)]
    smoking_snomed_code: Option<String>,
    #[serde(default)]
    code_status: Option<String>,
}

async fn patch_demographics_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PatchDemographicsHttpReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let staff = require_staff(&state, &headers, Permission::EditDemographics)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    let smoking_code_opt = req
        .smoking_snomed_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(code) = smoking_code_opt
        && smoking_status_display(code).is_none()
    {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_input",
                "message": "smoking_snomed_code is not in the US Core smoking status value set"
            }),
        ));
    }
    let _ = &req.code_status;

    let if_match = headers
        .get("if-match")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().trim_start_matches("W/").trim_matches('"').trim())
        .filter(|s| !s.is_empty());

    let now = Utc::now();
    let demo_ext = state
        .store
        .patch_patient_demographics(
            &id,
            &req.base,
            if_match,
            &staff.claims.sub,
            &state.lexicon,
            now,
        )
        .map_err(map_store_error)?;

    let mut audit_id = format!("demo-patch-{}", short_id());
    if let Some(code) = smoking_code_opt
        && let Some(obs_json) =
            smoking_observation_json(&format!("obs-smoking-{}", short_id()), &id, code, now)
    {
        let env = StoredResourceEnvelope::new(
            &id,
            "nextehr-clinician-entry",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            obs_json,
        )
        .map_err(|e| err_text(StatusCode::BAD_REQUEST, e))?;
        audit_id = state
            .store
            .record_clinician_entries(
                &id,
                &[env],
                &staff.claims.sub,
                "CLINICIAN_SMOKING_STATUS_RECORDED",
                now,
            )
            .map_err(map_store_error)?;
    }

    let (chart_opt, smoking_opt): (Option<CompiledChart>, Option<CompiledSmokingStatus>) =
        if staff.role.has_permission(Permission::ViewClinicalChart) {
            let (chart, _, _, _) = clinician_post_write_view(&state, &id, &staff.claims).await?;
            let smoking = chart.smoking_status.clone();
            (Some(chart), smoking)
        } else {
            (None, None)
        };

    Ok(Json(json!({
        "patient_id": id,
        "version_id": demo_ext.patient_version_id,
        "demographics": demo_ext,
        "smoking_status": smoking_opt,
        "chart": chart_opt,
        "audit_id": audit_id,
    })))
}

async fn list_coverages_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<CoverageRecord>>> {
    let _caller = require_staff_perms_or_patient_owner(
        &state,
        &headers,
        &id,
        &[Permission::ViewDemographics],
    )?;
    let coverages = state.store.list_coverages(&id).map_err(map_store_error)?;
    Ok(Json(coverages))
}

async fn add_coverage_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateCoverageInput>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<CoverageRecord>)> {
    let staff = require_staff_any(
        &state,
        &headers,
        &[Permission::EditDemographics, Permission::ManageBilling],
    )?;
    let idem_opt = extract_optional_idempotency_key(&headers)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;
    let cov = state
        .store
        .add_coverage(
            &id,
            &req,
            &staff.claims.sub,
            idem_opt.as_deref(),
            Utc::now(),
        )
        .map_err(map_store_error)?;
    Ok((StatusCode::CREATED, Json(cov)))
}

async fn add_family_history_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateFamilyHistoryRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    let idem_opt = extract_optional_idempotency_key(&headers)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;
    let env = state
        .store
        .add_family_history(
            &id,
            &req,
            &staff.claims.sub,
            idem_opt.as_deref(),
            &state.lexicon,
            Utc::now(),
        )
        .map_err(map_store_error)?;
    let (chart, _, _, _) = clinician_post_write_view(&state, &id, &staff.claims).await?;
    let latest_audit = state
        .store
        .list_audit_events(&id)
        .ok()
        .and_then(|v| v.last().map(|e| e.audit_id.clone()))
        .unwrap_or_else(|| format!("fmh-{}", short_id()));
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "patient_id": id,
            "family_history_id": env.resource_id,
            "resource": env,
            "chart": chart,
            "audit_id": latest_audit,
        })),
    ))
}

async fn run_cohort_query_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<CohortQueryRequest>, JsonRejection>,
) -> ApiResult<Json<CohortQueryResponse>> {
    let staff = require_staff(&state, &headers, Permission::RunCohortQuery)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;
    let resp = state
        .store
        .run_cohort_query(
            &req,
            &staff.active_facility_id,
            &staff.claims.sub,
            &state.lexicon,
            Utc::now(),
        )
        .map_err(map_store_error)?;
    Ok(Json(resp))
}

async fn record_external_result_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<RecordExternalResultRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let staff = require_staff(&state, &headers, Permission::EnterExternalResults)?;
    let idem_key = require_idempotency_key(&headers)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    let (res, created) = state
        .store
        .record_external_result_with_routing(
            &id,
            &req,
            &staff.claims.sub,
            &idem_key,
            &state.lexicon,
            Utc::now(),
        )
        .map_err(map_store_error)?;
    let routed_item = if let Some(ref ib_id) = res.inbasket_item_id {
        state
            .store
            .get_inbasket_item(ib_id)
            .map_err(map_store_error)?
    } else {
        None
    };
    let (chart, safety_report, care_gaps, _) =
        clinician_post_write_view(&state, &id, &staff.claims).await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(json!({
            "patient_id": id,
            "observation_id": res.observation_id,
            "normalized_value": res.normalized_value,
            "normalized_unit": res.normalized_unit,
            "severity": res.severity,
            "is_abnormal": res.severity != ResultSeverity::Normal,
            "inbasket_item_id": res.inbasket_item_id,
            "routed_inbasket_item": routed_item,
            "chart": chart,
            "safety_report": safety_report,
            "care_gaps": care_gaps,
            "audit_id": res.audit_id,
        })),
    ))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredAmendmentRequestPayload {
    target_resource_type: String,
    target_resource_id: String,
    reason: String,
    requested_text: String,
    #[serde(default)]
    decision: Option<String>,
    #[serde(default)]
    denial_reason: Option<String>,
    #[serde(default)]
    amendment_id: Option<String>,
}

fn inbasket_item_to_amendment_request_json(item: &InBasketItem) -> Option<Value> {
    if !item.subject.starts_with(AMENDMENT_REQ_SUBJECT_PREFIX) {
        return None;
    }
    let parsed: StoredAmendmentRequestPayload = serde_json::from_str(&item.body).ok()?;
    let status = parsed.decision.clone().unwrap_or_else(|| {
        if item.status == InBasketStatus::Resolved {
            "accepted".to_string()
        } else {
            "pending".to_string()
        }
    });
    Some(json!({
        "request_id": item.item_id,
        "patient_id": item.patient_id,
        "target_resource_type": parsed.target_resource_type,
        "target_resource_id": parsed.target_resource_id,
        "reason": parsed.reason,
        "requested_text": parsed.requested_text,
        "status": status,
        "created_at": fmt_utc_micros(item.created_at),
        "reviewed_by": item.resolved_by,
        "reviewed_at": if item.status == InBasketStatus::Resolved {
            Some(fmt_utc_micros(item.updated_at))
        } else {
            None
        },
        "denial_reason": parsed.denial_reason,
        "amendment_id": parsed.amendment_id,
    }))
}

async fn get_patient_history_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let (actor, policy, _) =
        resolve_chart_access(&state, &id, &headers, true, StatusCode::FORBIDDEN)?;
    let include_sensitive = match &policy {
        PolicyMode::FullClinician | PolicyMode::FullPatientOwner => true,
        PolicyMode::SharePolicy {
            include_sensitive, ..
        } => *include_sensitive,
        _ => false,
    };

    let history = state
        .store
        .get_patient_history(&id, include_sensitive, &state.lexicon)
        .map_err(map_store_error)?;
    let amendment_requests: Vec<Value> = state
        .store
        .list_inbasket_items(Some(&id), None)
        .unwrap_or_default()
        .iter()
        .filter_map(inbasket_item_to_amendment_request_json)
        .collect();

    let (actor_kind, actor_id) = audit_actor_from_role(&actor);
    let payload_hash = sha256_hex(
        format!(
            "history|{}|{}|{}",
            id,
            history.resource_versions.len(),
            history.amendments.len()
        )
        .as_bytes(),
    );
    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            &actor_id,
            "PATIENT_HISTORY_READ",
            vec![format!("Patient/{}", id)],
            &payload_hash,
            Utc::now(),
        )
        .map_err(map_store_error)?;

    Ok(Json(json!({
        "patient_id": history.patient_id,
        "amendment_chain_valid": history.amendment_chain_valid,
        "amendment_count": history.amendment_count,
        "resource_versions": history.resource_versions,
        "amendments": history.amendments,
        "amendment_requests": amendment_requests,
    })))
}

async fn create_chart_amendment_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateChartAmendmentRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let staff = require_staff(&state, &headers, Permission::AmendChart)?;
    let idem_key = require_idempotency_key(&headers)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;
    let (view, created) = state
        .store
        .create_chart_amendment(
            &id,
            &req,
            &staff.claims.sub,
            &staff.claims.display_name,
            &idem_key,
            Utc::now(),
        )
        .map_err(map_store_error)?;
    let chain_valid = state.store.verify_patient_amendment_chain(&id).is_ok();
    let mut obj = serde_json::to_value(&view)
        .map_err(|e| err_text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(map) = obj.as_object_mut() {
        map.insert("chain_valid".to_string(), Value::Bool(chain_valid));
    }
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(obj)))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PatientAmendmentRequestPayload {
    target_resource_type: String,
    target_resource_id: String,
    reason: String,
    addendum_text: Option<String>,
    requested_amendment_text: Option<String>,
}

async fn submit_patient_amendment_request_inner(
    state: &AppState,
    patient_id: &str,
    patient_display_name: &str,
    req: PatientAmendmentRequestPayload,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let target_type = req.target_resource_type.trim();
    let target_id = req.target_resource_id.trim();
    let reason = req.reason.trim();
    let requested_text = req
        .requested_amendment_text
        .as_deref()
        .or(req.addendum_text.as_deref())
        .map(str::trim)
        .unwrap_or("");
    if target_type.is_empty()
        || target_id.is_empty()
        || reason.is_empty()
        || requested_text.is_empty()
    {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_input",
                "message": "target_resource_type, target_resource_id, reason, and requested amendment text are required"
            }),
        ));
    }
    if !state
        .store
        .has_resource(patient_id, target_type, target_id)
        .map_err(map_store_error)?
    {
        return Err(err_json(
            StatusCode::NOT_FOUND,
            json!({
                "error": "target_resource_not_found",
                "message": format!("Target resource {}/{} not found for patient", target_type, target_id)
            }),
        ));
    }

    let now = Utc::now();
    let request_id = format!("amreq-{}", short_id());
    let payload_body = serde_json::to_string(&StoredAmendmentRequestPayload {
        target_resource_type: target_type.to_string(),
        target_resource_id: target_id.to_string(),
        reason: reason.to_string(),
        requested_text: requested_text.to_string(),
        decision: None,
        denial_reason: None,
        amendment_id: None,
    })
    .map_err(|e| err_text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let item = InBasketItem {
        item_id: request_id.clone(),
        patient_id: patient_id.to_string(),
        patient_name: if patient_display_name.trim().is_empty() {
            patient_id.to_string()
        } else {
            patient_display_name.to_string()
        },
        category: InBasketCategory::PatientMessage,
        priority: InBasketPriority::Routine,
        status: InBasketStatus::Unread,
        subject: format!(
            "{}{}/{}",
            AMENDMENT_REQ_SUBJECT_PREFIX, target_type, target_id
        ),
        body: payload_body,
        created_at: now,
        updated_at: now,
        lab_citation: None,
        refill_candidate: None,
        red_flag: None,
        replies: Vec::new(),
        acknowledged_by: None,
        resolved_by: None,
        staged_proposal_id: None,
        lexicon_version: REDFLAG_LEXICON_VERSION.to_string(),
    };
    state
        .store
        .save_inbasket_item(
            &item,
            Some(("patient_owner", patient_id, "PATIENT_AMENDMENT_REQUESTED")),
            now,
        )
        .map_err(map_store_error)?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "request_id": request_id,
            "patient_id": patient_id,
            "target_resource_type": target_type,
            "target_resource_id": target_id,
            "reason": reason,
            "requested_text": requested_text,
            "status": "pending",
            "created_at": fmt_utc_micros(now),
        })),
    ))
}

async fn request_patient_amendment_for_id_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<PatientAmendmentRequestPayload>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let pclaims = require_patient_jwt(&state, &headers, &id)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;
    submit_patient_amendment_request_inner(&state, &id, &pclaims.display_name, req).await
}

async fn request_patient_amendment_self_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<PatientAmendmentRequestPayload>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let pclaims = require_patient_jwt_any(&state, &headers)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;
    submit_patient_amendment_request_inner(&state, &pclaims.sub, &pclaims.display_name, req).await
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct ReviewAmendmentRequestHttpReq {
    decision: Option<String>,
    amendment_status: Option<String>,
    addendum_text: Option<String>,
    reason: Option<String>,
    denial_reason: Option<String>,
    target_resource_type: Option<String>,
    target_resource_id: Option<String>,
}

async fn review_amendment_request_handler(
    State(state): State<AppState>,
    Path(request_id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ReviewAmendmentRequestHttpReq>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let staff = require_staff(&state, &headers, Permission::AmendChart)?;
    let idem_key = extract_optional_idempotency_key(&headers)?
        .unwrap_or_else(|| format!("review-amend-{}", request_id));
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    let mut item = state
        .store
        .get_inbasket_item(&request_id)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_json(
                StatusCode::NOT_FOUND,
                json!({ "error": "amendment_request_not_found", "message": "Amendment request not found" }),
            )
        })?;
    let mut stored: StoredAmendmentRequestPayload =
        serde_json::from_str(&item.body).unwrap_or(StoredAmendmentRequestPayload {
            target_resource_type: req.target_resource_type.clone().unwrap_or_default(),
            target_resource_id: req.target_resource_id.clone().unwrap_or_default(),
            reason: req.reason.clone().unwrap_or_default(),
            requested_text: req.addendum_text.clone().unwrap_or_default(),
            decision: None,
            denial_reason: None,
            amendment_id: None,
        });

    let decision = req
        .decision
        .or(req.amendment_status)
        .unwrap_or_else(|| "accepted".to_string());
    let addendum_text = req
        .addendum_text
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| stored.requested_text.clone());
    let reason = req
        .reason
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| stored.reason.clone());
    let now = Utc::now();

    let create_req = CreateChartAmendmentRequest {
        target_resource_type: req
            .target_resource_type
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| stored.target_resource_type.clone()),
        target_resource_id: req
            .target_resource_id
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| stored.target_resource_id.clone()),
        addendum_text,
        reason,
        requested_by: Some("patient".to_string()),
        amendment_status: Some(decision.clone()),
        denial_reason: req.denial_reason.clone(),
    };
    let (view, _) = state
        .store
        .create_chart_amendment(
            &item.patient_id,
            &create_req,
            &staff.claims.sub,
            &staff.claims.display_name,
            &idem_key,
            now,
        )
        .map_err(map_store_error)?;

    stored.decision = Some(view.amendment_status.clone());
    stored.denial_reason = view.denial_reason.clone();
    stored.amendment_id = Some(view.amendment_id.clone());
    if let Ok(updated_body) = serde_json::to_string(&stored) {
        item.body = updated_body;
    }
    item.status = InBasketStatus::Resolved;
    item.acknowledged_by = Some(staff.claims.display_name.clone());
    item.resolved_by = Some(staff.claims.display_name.clone());
    item.updated_at = now;
    state
        .store
        .save_inbasket_item(
            &item,
            Some((
                "clinician",
                &staff.claims.sub,
                "PATIENT_AMENDMENT_REQUEST_REVIEWED",
            )),
            now,
        )
        .map_err(map_store_error)?;

    let chain_valid = state
        .store
        .verify_patient_amendment_chain(&item.patient_id)
        .is_ok();
    let mut obj = serde_json::to_value(&view)
        .map_err(|e| err_text(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(map) = obj.as_object_mut() {
        map.insert("chain_valid".to_string(), Value::Bool(chain_valid));
    }
    Ok(Json(obj))
}

async fn list_superbills_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<Vec<SuperbillRecord>>> {
    let _staff = require_staff(&state, &headers, Permission::ManageBilling)?;
    let bills = state.store.list_superbills(&id).map_err(map_store_error)?;
    Ok(Json(bills))
}

async fn create_superbill_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<CreateSuperbillRequest>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<SuperbillRecord>)> {
    let staff = require_staff(&state, &headers, Permission::ManageBilling)?;
    let idem_key = require_idempotency_key(&headers)?;
    let Json(mut req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    let effective_facility = if !req.facility_id.trim().is_empty() {
        let fac = req.facility_id.trim();
        let member = state
            .store
            .is_staff_member_of_facility(&staff.claims.sub, fac)
            .map_err(map_store_error)?;
        if !member {
            return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
                fac, staff.role,
            )));
        }
        fac.to_string()
    } else {
        staff.active_facility_id.clone()
    };
    req.facility_id = effective_facility;

    let (rendering_id, rendering_name, rendering_npi): (&str, &str, &str) =
        if staff.role == StaffRole::Physician && !staff.claims.npi.trim().is_empty() {
            (
                staff.claims.sub.as_str(),
                staff.claims.display_name.as_str(),
                staff.claims.npi.as_str(),
            )
        } else {
            ("clinician-demo-1", "Dr. Elena Rostova, MD", "1234567890")
        };

    let (sb, created) = state
        .store
        .create_superbill(
            &id,
            &req,
            rendering_id,
            rendering_name,
            rendering_npi,
            &idem_key,
            &state.lexicon,
            Utc::now(),
        )
        .map_err(map_store_error)?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(sb)))
}

async fn preview_superbill_x12_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<X12PreviewResponse>> {
    let staff = require_staff(&state, &headers, Permission::ManageBilling)?;
    let sb = state
        .store
        .get_superbill(&id)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_json(
                StatusCode::NOT_FOUND,
                json!({ "error": "superbill_not_found", "message": format!("Superbill '{}' not found", id) }),
            )
        })?;
    let member = state
        .store
        .is_staff_member_of_facility(&staff.claims.sub, &sb.facility_id)
        .map_err(map_store_error)?;
    if !member {
        return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
            &sb.facility_id,
            staff.role,
        )));
    }

    let preview = state
        .store
        .preview_superbill_x12(&id, Utc::now())
        .map_err(map_store_error)?;
    Ok(Json(preview))
}

fn consume_shred_step_up_token(
    store: &SqliteFhirStore,
    raw_token: &str,
    expected_actor_id: Option<&str>,
    patient_id: &str,
    scopes: &[&str],
    now: DateTime<Utc>,
) -> ApiResult<Option<String>> {
    for scope in scopes {
        if let Some(actor_id) = store
            .consume_scoped_step_up_token(
                raw_token,
                expected_actor_id,
                scope,
                Some(patient_id),
                now,
            )
            .map_err(map_store_error)?
        {
            return Ok(Some(actor_id));
        }
    }
    Ok(None)
}

async fn admin_shred_patient_vault_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<AdminShredRequest>, JsonRejection>,
) -> ApiResult<Json<Value>> {
    let admin1 = require_staff(&state, &headers, Permission::ShredVault)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    if req.confirm_patient_id.trim() != id {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "confirm_patient_id_mismatch",
                "message": "confirm_patient_id must match the target patient_id exactly"
            }),
        ));
    }
    if !req.reason_code_valid() {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_reason_code",
                "allowed_reason_codes": ADMIN_SHRED_REASON_CODES,
                "message": "reason_code must be duplicate_registration, test_record, or verified_patient_request"
            }),
        ));
    }

    let primary_tok = headers
        .get("x-step-up-token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            err_json(
                StatusCode::FORBIDDEN,
                json!({
                    "error": "step_up_required",
                    "message": "Primary Admin X-Step-Up-Token header is required for vault crypto-shredding"
                }),
            )
        })?;
    let second_tok = req.second_approver_step_up.trim();
    if second_tok.is_empty() || second_tok == primary_tok {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            json!({
                "error": "dual_control_step_up_required",
                "message": "A distinct second Admin second_approver_step_up token is required"
            }),
        ));
    }

    if state
        .store
        .is_patient_shredded(&id)
        .map_err(map_store_error)?
    {
        return Err(map_store_error(StoreError::VaultShredded(id)));
    }
    let linked_to_active = state
        .store
        .is_patient_linked_to_facility(&id, &admin1.active_facility_id)
        .map_err(map_store_error)?;
    if !linked_to_active {
        let exists_anywhere = state
            .store
            .list_patients()
            .map_err(map_store_error)?
            .iter()
            .any(|p| p.patient_id == id);
        if !exists_anywhere {
            return Err(map_store_error(StoreError::PatientNotFound(id)));
        }
        return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
            &admin1.active_facility_id,
            admin1.role,
        )));
    }

    let now = Utc::now();
    let Some(_) = consume_shred_step_up_token(
        &state.store,
        primary_tok,
        Some(&admin1.claims.sub),
        &id,
        &["admin_shred", "shred_vault"],
        now,
    )?
    else {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            json!({
                "error": "invalid_primary_step_up_token",
                "message": "Primary X-Step-Up-Token is invalid, expired, target-mismatched, or already consumed"
            }),
        ));
    };

    let Some(approver2_id) = consume_shred_step_up_token(
        &state.store,
        second_tok,
        None,
        &id,
        &["admin_shred", "shred_vault_approver", "shred_vault"],
        now,
    )?
    else {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            json!({
                "error": "invalid_second_approver_step_up_token",
                "message": "second_approver_step_up is invalid, expired, target-mismatched, or already consumed"
            }),
        ));
    };

    if approver2_id == admin1.claims.sub {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            json!({
                "error": "dual_control_distinct_admin_required",
                "message": "Dual-control crypto-shredding requires two distinct Admin accounts"
            }),
        ));
    }

    let approver2_role_ok = state
        .store
        .get_account_role(&approver2_id)
        .map_err(map_store_error)?
        .and_then(|r| StaffRole::from_role_str(&r))
        .is_some_and(|sr| sr.has_permission(Permission::ShredVault));
    let approver2_fac_ok = state
        .store
        .is_staff_member_of_facility(&approver2_id, &admin1.active_facility_id)
        .map_err(map_store_error)?;
    if !approver2_role_ok || !approver2_fac_ok {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            json!({
                "error": "second_approver_not_authorized",
                "message": "Second approver does not hold Admin ShredVault permission for the active facility"
            }),
        ));
    }

    let combined_actor = format!("{}+{}", admin1.claims.sub, approver2_id);
    state
        .store
        .shred_patient_vault_with_policy(
            &id,
            "admin_dual_control",
            &combined_actor,
            &req.reason_code,
            state.data_class == DataClass::LivePhi,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(json!({
        "shredded": true,
        "patient_id": id,
        "shredded_by": admin1.claims.sub,
        "second_approver": approver2_id,
        "reason_code": req.reason_code,
        "legal_hold_tombstones_retained": 0,
        "audit_chain_preserved": state.store.verify_audit_chain().is_ok(),
    })))
}

// ============================================================================
// Patient-Clinician Conversation Studio (`v004_conversation_studio`)
// ============================================================================

pub(crate) fn ensure_staff_patient_facility_access(
    state: &AppState,
    staff: &VerifiedStaffContext,
    patient_id: &str,
) -> ApiResult<()> {
    if state
        .store
        .is_patient_shredded(patient_id)
        .map_err(map_store_error)?
    {
        return Err(map_store_error(StoreError::VaultShredded(
            patient_id.to_string(),
        )));
    }
    let linked_to_active = state
        .store
        .is_patient_linked_to_facility(patient_id, &staff.active_facility_id)
        .map_err(map_store_error)?;
    if !linked_to_active {
        let exists_anywhere = state
            .store
            .list_patients()
            .map_err(map_store_error)?
            .iter()
            .any(|p| p.patient_id == patient_id);
        if !exists_anywhere {
            return Err(map_store_error(StoreError::PatientNotFound(
                patient_id.to_string(),
            )));
        }
        return Err(err_rbac(RbacDeniedBody::facility_not_permitted(
            &staff.active_facility_id,
            staff.role,
        )));
    }
    Ok(())
}

fn empty_visit_agenda_template(patient_id: &str, now: DateTime<Utc>) -> PatientVisitAgenda {
    PatientVisitAgenda {
        agenda_id: format!("agenda-{}", patient_id),
        patient_id: patient_id.to_string(),
        preferred_language: "English".to_string(),
        symptom_changes: String::new(),
        caregiver_note: None,
        items: Vec::new(),
        updated_at: now,
    }
}

fn fallback_encounter_scripts(
    patient_id: &str,
    patient_name: &str,
) -> Vec<SimulatedEncounterScript> {
    let builtin = encounter_scripts_for_patient(patient_id);
    if !builtin.is_empty() {
        return builtin;
    }
    let display = if patient_name.trim().is_empty() {
        "Patient"
    } else {
        patient_name.trim()
    };
    vec![SimulatedEncounterScript {
        script_id: format!("general-outpatient-review-{}", patient_id),
        patient_id: patient_id.to_string(),
        title: format!("{} — Outpatient Medication & Symptom Review", display),
        summary: "General outpatient visit reviewing pre-visit agenda questions, active chart medications, and plain-language Teach-Back.".to_string(),
        consent_mode: ConsentMode::VerbalConfirmed,
        utterances: vec![
            ConversationUtterance {
                utterance_id: "utt-1".to_string(),
                speaker: SpeakerRole::Patient,
                start_ms: 0,
                end_ms: 5_400,
                text: "Thank you doctor, I added my main questions to my visit list today so we do not miss anything.".to_string(),
                redact_from_general_share: false,
                sensitivity_hits: Vec::new(),
                red_flag_category: None,
            },
            ConversationUtterance {
                utterance_id: "utt-2".to_string(),
                speaker: SpeakerRole::Clinician,
                start_ms: 6_000,
                end_ms: 11_400,
                text: "Let's walk through each of your visit questions and verify your latest chart vitals, labs, and active medications together.".to_string(),
                redact_from_general_share: false,
                sensitivity_hits: Vec::new(),
                red_flag_category: None,
            },
            ConversationUtterance {
                utterance_id: "utt-3".to_string(),
                speaker: SpeakerRole::Patient,
                start_ms: 12_000,
                end_ms: 17_400,
                text: "To repeat back and make sure I understand: I will follow my updated visit summary instructions and call right away for any urgent warning symptoms.".to_string(),
                redact_from_general_share: false,
                sensitivity_hits: Vec::new(),
                red_flag_category: None,
            },
        ],
    }]
}

async fn compile_clinician_chart_for_conversation(
    state: &AppState,
    staff: &VerifiedStaffContext,
    patient_id: &str,
    now: DateTime<Utc>,
) -> ApiResult<CompiledChart> {
    let raw = state
        .store
        .fetch_patient_envelopes(patient_id)
        .await
        .map_err(map_store_error)?;
    if raw.is_empty() {
        return Err(map_store_error(StoreError::PatientNotFound(
            patient_id.to_string(),
        )));
    }
    let snap = authorize_snapshot(
        patient_id,
        ActorRole::Clinician {
            clinician_id: staff.claims.sub.clone(),
            display_name: staff.claims.display_name.clone(),
        },
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    Ok(compile_chart(&snap, &state.lexicon, now))
}

#[derive(Debug, Clone, Serialize)]
pub struct PatientVisitAgendaResponse {
    pub agenda: PatientVisitAgenda,
}

async fn get_patient_visit_agenda_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<PatientVisitAgendaResponse>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    if !state
        .store
        .has_resource(&id, "Patient", &id)
        .map_err(map_store_error)?
    {
        return Err(map_store_error(StoreError::PatientNotFound(id)));
    }
    let now = Utc::now();
    let agenda = state
        .store
        .get_patient_visit_agenda(&id)
        .map_err(map_store_error)?
        .or_else(|| default_visit_agenda_for_patient(&id, now))
        .unwrap_or_else(|| empty_visit_agenda_template(&id, now));
    Ok(Json(PatientVisitAgendaResponse { agenda }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UpsertVisitAgendaItemInput {
    pub item_id: Option<String>,
    pub prompt: String,
    pub category: Option<String>,
    pub addressed_by_utterance_ids: Vec<String>,
    pub status: Option<AgendaItemStatus>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct UpsertPatientVisitAgendaReq {
    pub agenda: Option<PatientVisitAgenda>,
    pub agenda_id: Option<String>,
    pub preferred_language: Option<String>,
    pub symptom_changes: Option<String>,
    pub caregiver_note: Option<String>,
    pub items: Option<Vec<UpsertVisitAgendaItemInput>>,
}

async fn upsert_patient_visit_agenda_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<UpsertPatientVisitAgendaReq>, JsonRejection>,
) -> ApiResult<Json<PatientVisitAgendaResponse>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    let now = Utc::now();
    let existing = state
        .store
        .get_patient_visit_agenda(&id)
        .map_err(map_store_error)?;

    let agenda = if let Some(mut ag) = req.agenda {
        ag.patient_id = id.clone();
        if ag.agenda_id.trim().is_empty() {
            ag.agenda_id = existing
                .as_ref()
                .map(|e| e.agenda_id.clone())
                .unwrap_or_else(|| format!("agenda-{}", id));
        }
        ag.updated_at = now;
        ag
    } else {
        let agenda_id = req
            .agenda_id
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| existing.as_ref().map(|e| e.agenda_id.clone()))
            .unwrap_or_else(|| format!("agenda-{}", id));
        let preferred_language = req
            .preferred_language
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| existing.as_ref().map(|e| e.preferred_language.clone()))
            .unwrap_or_else(|| "English".to_string());
        let symptom_changes = req
            .symptom_changes
            .map(|s| s.trim().to_string())
            .or_else(|| existing.as_ref().map(|e| e.symptom_changes.clone()))
            .unwrap_or_default();
        let caregiver_note = match req.caregiver_note {
            Some(note) => {
                let t = note.trim().to_string();
                if t.is_empty() { None } else { Some(t) }
            }
            None => existing.as_ref().and_then(|e| e.caregiver_note.clone()),
        };
        let items: Vec<VisitAgendaItem> = match req.items {
            Some(raw_items) => raw_items
                .into_iter()
                .enumerate()
                .map(|(idx, item)| VisitAgendaItem {
                    item_id: item
                        .item_id
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| format!("ag-item-{}", idx + 1)),
                    prompt: item.prompt.trim().to_string(),
                    category: item
                        .category
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "general".to_string()),
                    addressed_by_utterance_ids: item.addressed_by_utterance_ids,
                    status: item.status.unwrap_or(AgendaItemStatus::Unaddressed),
                })
                .collect(),
            None => existing
                .as_ref()
                .map(|e| e.items.clone())
                .unwrap_or_default(),
        };

        PatientVisitAgenda {
            agenda_id,
            patient_id: id.clone(),
            preferred_language,
            symptom_changes,
            caregiver_note,
            items,
            updated_at: now,
        }
    };

    if agenda.preferred_language.chars().count() > 80 {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_input",
                "message": "preferred_language must not exceed 80 characters"
            }),
        ));
    }
    if agenda.symptom_changes.chars().count() > 2000 {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_input",
                "message": "symptom_changes must not exceed 2000 characters"
            }),
        ));
    }
    if agenda
        .caregiver_note
        .as_ref()
        .is_some_and(|n| n.chars().count() > 1000)
    {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_input",
                "message": "caregiver_note must not exceed 1000 characters"
            }),
        ));
    }
    if agenda.items.len() > 12 {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "invalid_input",
                "message": "Pre-visit agenda supports up to 12 priority questions"
            }),
        ));
    }
    for (idx, item) in agenda.items.iter().enumerate() {
        let len = item.prompt.trim().chars().count();
        if !(1..=500).contains(&len) {
            return Err(err_json(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "invalid_input",
                    "message": format!("Agenda item #{} prompt must be 1-500 characters", idx + 1)
                }),
            ));
        }
    }

    let saved = state
        .store
        .upsert_patient_visit_agenda(&agenda, "", now)
        .map_err(map_store_error)?;

    let payload_sha256 = sha256_hex(
        format!(
            "visit-agenda-v1|{}|items:{}|{}",
            saved.agenda_id,
            saved.items.len(),
            fmt_utc_micros(now)
        )
        .as_bytes(),
    );
    state
        .store
        .append_audit_event(
            &id,
            "patient_owner",
            &id,
            "PATIENT_VISIT_AGENDA_UPDATED",
            vec![format!("PatientVisitAgenda/{}", saved.agenda_id)],
            &payload_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(PatientVisitAgendaResponse { agenda: saved }))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct PatientVisitSummariesQuery {
    include_sensitive: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct PatientVisitSummariesResponse {
    pub patient_id: String,
    pub summaries: Vec<PatientVisitSummary>,
}

async fn list_patient_visit_summaries_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<PatientVisitSummariesQuery>,
    headers: HeaderMap,
) -> ApiResult<Json<PatientVisitSummariesResponse>> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    if !state
        .store
        .has_resource(&id, "Patient", &id)
        .map_err(map_store_error)?
    {
        return Err(map_store_error(StoreError::PatientNotFound(id)));
    }

    let records = state
        .store
        .list_encounter_conversations(&id)
        .map_err(map_store_error)?;
    let mut summaries: Vec<PatientVisitSummary> = records
        .into_iter()
        .filter(|r| r.pvs_published)
        .filter_map(|r| {
            r.pvs
                .as_ref()
                .map(|pvs| scrub_sensitive_from_summary(pvs, &r.utterances, q.include_sensitive))
        })
        .collect();
    summaries.sort_by(|a, b| {
        b.published_at
            .cmp(&a.published_at)
            .then_with(|| b.summary_id.cmp(&a.summary_id))
    });

    Ok(Json(PatientVisitSummariesResponse {
        patient_id: id,
        summaries,
    }))
}

#[derive(Debug, Clone, Serialize)]
pub struct ClinicianConversationContextResponse {
    pub patient_id: String,
    pub patient_name: String,
    pub facility_id: String,
    pub safety_readset_sha256: String,
    pub asr_status: AsrStatusInfo,
    pub agenda: PatientVisitAgenda,
    pub conversations: Vec<EncounterConversationRecord>,
    pub published_summaries: Vec<PatientVisitSummary>,
    pub sample_scripts: Vec<SimulatedEncounterScript>,
}

async fn get_clinician_conversation_context_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> ApiResult<Json<ClinicianConversationContextResponse>> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    ensure_staff_patient_facility_access(&state, &staff, &id)?;

    let now = Utc::now();
    let chart = compile_clinician_chart_for_conversation(&state, &staff, &id, now).await?;
    let agenda = state
        .store
        .get_patient_visit_agenda(&id)
        .map_err(map_store_error)?
        .or_else(|| default_visit_agenda_for_patient(&id, now))
        .unwrap_or_else(|| empty_visit_agenda_template(&id, now));
    let conversations = state
        .store
        .list_encounter_conversations(&id)
        .map_err(map_store_error)?;
    let mut published_summaries: Vec<PatientVisitSummary> = conversations
        .iter()
        .filter(|r| r.pvs_published)
        .filter_map(|r| {
            r.pvs
                .as_ref()
                .map(|pvs| scrub_sensitive_from_summary(pvs, &r.utterances, false))
        })
        .collect();
    published_summaries.sort_by(|a, b| {
        b.published_at
            .cmp(&a.published_at)
            .then_with(|| b.summary_id.cmp(&a.summary_id))
    });
    let sample_scripts = fallback_encounter_scripts(&id, &chart.safety_banner.patient_name);

    Ok(Json(ClinicianConversationContextResponse {
        patient_id: id,
        patient_name: chart.safety_banner.patient_name,
        facility_id: staff.active_facility_id,
        safety_readset_sha256: chart.safety_readset_sha256,
        asr_status: state.asr.status_info(),
        agenda,
        conversations,
        published_summaries,
        sample_scripts,
    }))
}

async fn analyze_clinician_conversation_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<ConversationAnalyzeInput>, JsonRejection>,
) -> ApiResult<Json<ConversationAnalysisResult>> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    ensure_staff_patient_facility_access(&state, &staff, &id)?;
    let Json(mut req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    let has_utterances = !req.utterances.is_empty();
    let has_raw = req
        .raw_transcript
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_utterances && !has_raw {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "empty_conversation_input",
                "message": "Provide non-empty utterances or raw_transcript to analyze"
            }),
        ));
    }

    let now = Utc::now();
    let chart = compile_clinician_chart_for_conversation(&state, &staff, &id, now).await?;
    req.patient_id = Some(id.clone());
    if req.agenda.is_none() {
        req.agenda = state
            .store
            .get_patient_visit_agenda(&id)
            .map_err(map_store_error)?;
    }

    let result = analyze_encounter_conversation(
        &req,
        &chart,
        &state.lexicon,
        &chart.safety_readset_sha256,
        now,
    );

    // Zero-PHI audit row: SHA-256 of readset, resource IDs, counts & verdict ONLY (no transcript or drug names!)
    let payload_sha256 = sha256_hex(
        format!(
            "conv-analyze-v1|{}|{}|{:?}|utts:{}|alerts:{}|rf:{}|sens:{}",
            chart.safety_readset_sha256,
            result.conversation_id,
            result.overall_verdict,
            result.utterances.len(),
            result.medication_alerts.len(),
            result.red_flag_alerts.len(),
            result.sensitive_utterance_count,
        )
        .as_bytes(),
    );
    state
        .store
        .append_audit_event(
            &id,
            "clinician",
            &staff.claims.sub,
            "CONVERSATION_SAFETY_ANALYZED",
            vec![
                format!("Patient/{}", id),
                format!("Conversation/{}", result.conversation_id),
            ],
            &payload_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(result))
}

fn default_consent_mode() -> ConsentMode {
    ConsentMode::VerbalConfirmed
}

#[derive(Debug, Clone, Deserialize)]
pub struct SaveConsentInput {
    #[serde(default)]
    pub acknowledged: bool,
    #[serde(default = "default_consent_mode")]
    pub mode: ConsentMode,
    #[serde(default)]
    pub state_notice_ack: bool,
    #[serde(default)]
    pub patient_or_proxy_name: String,
    #[serde(default)]
    pub recorded_by_clinician_id: Option<String>,
    #[serde(default)]
    pub attested_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct SaveEncounterConversationReq {
    pub conversation_id: Option<String>,
    pub consent: Option<SaveConsentInput>,
    pub agenda_id: Option<String>,
    pub agenda: Option<PatientVisitAgenda>,
    pub utterances: Vec<ConversationUtterance>,
    pub raw_transcript: Option<String>,
    pub explicit_unredact_utterance_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SaveEncounterConversationResponse {
    pub conversation: EncounterConversationRecord,
}

async fn save_clinician_conversation_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    payload: Result<Json<SaveEncounterConversationReq>, JsonRejection>,
) -> ApiResult<(StatusCode, Json<SaveEncounterConversationResponse>)> {
    let staff = require_staff_any(
        &state,
        &headers,
        &[Permission::SignEncounterNote, Permission::PlaceOrders],
    )?;
    ensure_staff_patient_facility_access(&state, &staff, &id)?;
    let Json(req) = payload.map_err(|e| {
        err_json(
            StatusCode::BAD_REQUEST,
            json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
        )
    })?;

    // Mandatory Recording Consent Gate (`422 Unprocessable Entity` if `!acknowledged || !state_notice_ack`)
    let Some(raw_consent) = req.consent else {
        return Err(err_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": "recording_consent_required",
                "message": "Cryptographic recording consent attestation (acknowledged + state_notice_ack) is required before saving an encounter conversation"
            }),
        ));
    };
    if !raw_consent.acknowledged || !raw_consent.state_notice_ack {
        return Err(err_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": "recording_consent_required",
                "acknowledged": raw_consent.acknowledged,
                "state_notice_ack": raw_consent.state_notice_ack,
                "message": "Both consent.acknowledged and consent.state_notice_ack must be true before saving an encounter conversation"
            }),
        ));
    }

    let has_utterances = !req.utterances.is_empty();
    let has_raw = req
        .raw_transcript
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    if !has_utterances && !has_raw {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "empty_conversation_input",
                "message": "Provide non-empty utterances or raw_transcript to save an encounter conversation"
            }),
        ));
    }

    let now = Utc::now();
    let chart = compile_clinician_chart_for_conversation(&state, &staff, &id, now).await?;

    let conversation_id = req
        .conversation_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("conv-{}", &Uuid::new_v4().simple().to_string()[..16]));
    let existing = state
        .store
        .get_encounter_conversation(&id, &conversation_id)
        .map_err(map_store_error)?;

    let patient_or_proxy_name = if raw_consent.patient_or_proxy_name.trim().is_empty() {
        if chart.safety_banner.patient_name.trim().is_empty() {
            id.clone()
        } else {
            chart.safety_banner.patient_name.clone()
        }
    } else {
        raw_consent.patient_or_proxy_name.trim().to_string()
    };
    let recorded_by_clinician_id = raw_consent
        .recorded_by_clinician_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| staff.claims.sub.clone());
    let consent = RecordingConsentRecord {
        acknowledged: raw_consent.acknowledged,
        mode: raw_consent.mode,
        state_notice_ack: raw_consent.state_notice_ack,
        patient_or_proxy_name,
        recorded_by_clinician_id,
        attested_at: raw_consent.attested_at.unwrap_or(now),
    };

    let stored_agenda = match req.agenda {
        Some(ag) => Some(ag),
        None => state
            .store
            .get_patient_visit_agenda(&id)
            .map_err(map_store_error)?,
    };
    let agenda_id = req
        .agenda_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| stored_agenda.as_ref().map(|a| a.agenda_id.clone()));

    let analyze_req = ConversationAnalyzeInput {
        conversation_id: Some(conversation_id.clone()),
        patient_id: Some(id.clone()),
        utterances: req.utterances,
        raw_transcript: req.raw_transcript,
        agenda: stored_agenda,
        consent: Some(consent.clone()),
        allow_sensitive_in_pvs: false,
        explicit_unredact_utterance_ids: req.explicit_unredact_utterance_ids,
    };
    let analysis = analyze_encounter_conversation(
        &analyze_req,
        &chart,
        &state.lexicon,
        &chart.safety_readset_sha256,
        now,
    );

    let created_at = existing.as_ref().map(|e| e.created_at).unwrap_or(now);
    let is_new = existing.is_none();
    let record = EncounterConversationRecord {
        conversation_id: conversation_id.clone(),
        patient_id: id.clone(),
        facility_id: staff.active_facility_id.clone(),
        clinician_id: staff.claims.sub.clone(),
        clinician_name: staff.claims.display_name.clone(),
        consent: consent.clone(),
        agenda_id,
        utterances: analysis.utterances.clone(),
        pvs: Some(analysis.patient_visit_summary.clone()),
        analysis: Some(analysis),
        pvs_published: false,
        created_at,
        updated_at: now,
    };

    let saved = state
        .store
        .save_encounter_conversation(&record, now)
        .map_err(map_store_error)?;

    // Zero-PHI audit events (`CONVERSATION_CONSENT_RECORDED` + `CONVERSATION_SESSION_SAVED`)
    let consent_sha = sha256_hex(
        format!(
            "conv-consent-v1|{}|{:?}|{}",
            saved.conversation_id,
            saved.consent.mode,
            fmt_utc_micros(saved.consent.attested_at)
        )
        .as_bytes(),
    );
    state
        .store
        .append_audit_event(
            &id,
            "clinician",
            &staff.claims.sub,
            "CONVERSATION_CONSENT_RECORDED",
            vec![format!("Conversation/{}", saved.conversation_id)],
            &consent_sha,
            now,
        )
        .map_err(map_store_error)?;

    let session_sha = sha256_hex(
        format!(
            "conv-session-v1|{}|{}|utts:{}|{}",
            saved.conversation_id,
            chart.safety_readset_sha256,
            saved.utterances.len(),
            fmt_utc_micros(now)
        )
        .as_bytes(),
    );
    state
        .store
        .append_audit_event(
            &id,
            "clinician",
            &staff.claims.sub,
            "CONVERSATION_SESSION_SAVED",
            vec![
                format!("Patient/{}", id),
                format!("Conversation/{}", saved.conversation_id),
            ],
            &session_sha,
            now,
        )
        .map_err(map_store_error)?;

    let status = if is_new {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((
        status,
        Json(SaveEncounterConversationResponse {
            conversation: saved,
        }),
    ))
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct PublishPvsReq {
    pub confirmed_teach_back_ids: Vec<String>,
    pub confirm_all_teach_back: bool,
    pub teach_back_items: Option<Vec<TeachBackItem>>,
    pub require_teach_back_confirm: bool,
    pub allow_sensitive_disclosure: bool,
    pub confirm_sensitive_share: bool,
    pub custom_next_steps: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PublishPvsResponse {
    pub conversation: EncounterConversationRecord,
    pub summary: PatientVisitSummary,
}

async fn publish_clinician_conversation_pvs_handler(
    State(state): State<AppState>,
    Path((id, conv_id)): Path<(String, String)>,
    headers: HeaderMap,
    raw_body: Bytes,
) -> ApiResult<Json<PublishPvsResponse>> {
    let staff = require_staff_any(
        &state,
        &headers,
        &[Permission::SignEncounterNote, Permission::PrescribeMeds],
    )?;
    ensure_staff_patient_facility_access(&state, &staff, &id)?;

    let req: PublishPvsReq =
        if raw_body.is_empty() || raw_body.iter().all(|b| b.is_ascii_whitespace()) {
            PublishPvsReq::default()
        } else {
            serde_json::from_slice(&raw_body).map_err(|e| {
            err_json(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_input", "message": format!("Invalid JSON body: {}", e) }),
            )
        })?
        };

    let mut record = state
        .store
        .get_encounter_conversation(&id, &conv_id)
        .map_err(map_store_error)?
        .ok_or_else(|| {
            err_json(
                StatusCode::NOT_FOUND,
                json!({
                    "error": "conversation_not_found",
                    "message": format!("Conversation '{}' not found for patient", conv_id)
                }),
            )
        })?;

    let now = Utc::now();
    let allow_sensitive = req.allow_sensitive_disclosure && req.confirm_sensitive_share;
    let preferred_lang = state
        .store
        .get_patient_visit_agenda(&id)
        .map_err(map_store_error)?
        .map(|a| a.preferred_language)
        .unwrap_or_else(|| "en".to_string());

    let mut base_summary = localize_patient_visit_summary(
        if allow_sensitive {
            if let Some(ref analysis) = record.analysis {
                let chart =
                    compile_clinician_chart_for_conversation(&state, &staff, &id, now).await?;
                build_patient_visit_summary(
                    &record.conversation_id,
                    &chart,
                    &state.lexicon,
                    &record.utterances,
                    &analysis.agenda_coverage,
                    &analysis.medication_alerts,
                    &analysis.red_flag_alerts,
                    &analysis.safety_readset_sha256,
                    true,
                    now,
                )
            } else if let Some(ref pvs) = record.pvs {
                pvs.clone()
            } else {
                return Err(err_json(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    json!({
                        "error": "missing_patient_visit_summary",
                        "message": "Encounter conversation has no Patient Visit Summary draft to publish"
                    }),
                ));
            }
        } else {
            record
                .pvs
                .clone()
                .or_else(|| {
                    record
                        .analysis
                        .as_ref()
                        .map(|a| a.patient_visit_summary.clone())
                })
                .ok_or_else(|| {
                    err_json(
                        StatusCode::UNPROCESSABLE_ENTITY,
                        json!({
                            "error": "missing_patient_visit_summary",
                            "message": "Encounter conversation has no Patient Visit Summary draft to publish"
                        }),
                    )
                })?
        },
        &preferred_lang,
    );

    if let Some(submitted_tb) = req.teach_back_items {
        base_summary.teach_back_items = submitted_tb;
    }
    if req.confirm_all_teach_back {
        for tb in &mut base_summary.teach_back_items {
            tb.confirmed = true;
        }
    }
    for tb in &mut base_summary.teach_back_items {
        if req
            .confirmed_teach_back_ids
            .iter()
            .any(|cid| cid == &tb.item_id)
        {
            tb.confirmed = true;
        }
    }

    if req.require_teach_back_confirm {
        let unconfirmed: Vec<String> = base_summary
            .teach_back_items
            .iter()
            .filter(|tb| !tb.confirmed)
            .map(|tb| tb.item_id.clone())
            .collect();
        if !unconfirmed.is_empty() {
            return Err(err_json(
                StatusCode::UNPROCESSABLE_ENTITY,
                json!({
                    "error": "teach_back_confirmation_required",
                    "unconfirmed_item_ids": unconfirmed,
                    "message": "All Teach-Back checklist items must be confirmed before publishing Patient Visit Summary"
                }),
            ));
        }
    }

    if let Some(next_steps) = req.custom_next_steps {
        let cleaned: Vec<String> = next_steps
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if !cleaned.is_empty() {
            base_summary.next_steps = cleaned;
        }
    }

    let mut summary =
        scrub_sensitive_from_summary(&base_summary, &record.utterances, allow_sensitive);
    summary.plain_language_grade = estimate_flesch_kincaid_grade(&summary.combined_plain_text());
    summary.published_at = Some(now);
    summary.published_by_name = Some(staff.claims.display_name.clone());

    record.pvs = Some(summary.clone());
    record.pvs_published = true;
    record.updated_at = now;
    if let Some(ref mut analysis) = record.analysis {
        analysis.patient_visit_summary = summary.clone();
    }

    let saved = state
        .store
        .save_encounter_conversation(&record, now)
        .map_err(map_store_error)?;

    // Zero-PHI audit event (`PATIENT_VISIT_SUMMARY_PUBLISHED`)
    let pvs_sha = sha256_hex(
        format!(
            "pvs-publish-v1|{}|{}|grade:{:.1}|redacted:{}|{}",
            conv_id,
            summary.summary_id,
            summary.plain_language_grade,
            summary.redacted_sensitive_count,
            fmt_utc_micros(now)
        )
        .as_bytes(),
    );
    state
        .store
        .append_audit_event(
            &id,
            "clinician",
            &staff.claims.sub,
            "PATIENT_VISIT_SUMMARY_PUBLISHED",
            vec![
                format!("Patient/{}", id),
                format!("Conversation/{}", conv_id),
                format!("PatientVisitSummary/{}", summary.summary_id),
            ],
            &pvs_sha,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(PublishPvsResponse {
        conversation: saved,
        summary,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use std::collections::BTreeSet;

    #[test]
    fn exhaustive_route_with_perm_table_and_source_hygiene() {
        let specs = registered_route_specs();
        assert!(
            specs.len() >= 65,
            "expected >= 65 registered HTTP route specs, found {}",
            specs.len()
        );

        let mut unique = BTreeSet::new();
        for spec in &specs {
            assert!(
                spec.path.starts_with('/'),
                "route path must start with '/': {}",
                spec.path
            );
            assert!(
                unique.insert((spec.method.to_string(), spec.path)),
                "duplicate route registration: {} {}",
                spec.method,
                spec.path
            );
        }

        let find_access = |method: Method, path: &str| -> RouteAccess {
            specs
                .iter()
                .find(|s| s.method == method && s.path == path)
                .unwrap_or_else(|| panic!("missing registered route {} {}", method, path))
                .access
                .clone()
        };

        assert_eq!(
            find_access(Method::POST, "/api/v1/system/rotate-kek"),
            RouteAccess::AdminStepUp("rotate_kek")
        );
        assert_eq!(
            find_access(Method::POST, "/api/v1/fhir/bulk/import-ndjson"),
            RouteAccess::AdminStepUp("bulk_fhir")
        );
        assert_eq!(
            find_access(Method::GET, "/api/v1/fhir/bulk/export-ndjson"),
            RouteAccess::AdminStepUp("bulk_fhir")
        );
        assert_eq!(
            find_access(Method::POST, "/api/v1/fhir/bulk/pull-export"),
            RouteAccess::AdminStepUp("bulk_fhir")
        );
        assert_eq!(
            find_access(Method::DELETE, "/api/v1/clinician/patients/{id}/vault"),
            RouteAccess::DualControlAdminShred
        );
        assert_eq!(
            find_access(Method::DELETE, "/api/v1/patient/{id}/vault"),
            RouteAccess::PatientJwt
        );
        assert_eq!(
            find_access(Method::POST, "/api/v1/clinician/patients/{id}/amendments"),
            RouteAccess::StaffPerm(Permission::AmendChart)
        );
        assert_eq!(
            find_access(Method::POST, "/api/v1/clinician/cohort-query"),
            RouteAccess::StaffPerm(Permission::RunCohortQuery)
        );
        assert_eq!(
            find_access(Method::POST, "/api/v1/clinician/patients/{id}/superbills"),
            RouteAccess::StaffPerm(Permission::ManageBilling)
        );
        assert_eq!(
            find_access(Method::POST, "/api/v1/auth/clinician/mcp-token"),
            RouteAccess::StaffAnyPerm(&[Permission::ViewClinicalChart, Permission::ManageAdmin])
        );
        assert_eq!(
            find_access(Method::GET, "/api/v1/patient/{id}/visit-agenda"),
            RouteAccess::PatientJwt
        );
        assert_eq!(
            find_access(Method::POST, "/api/v1/patient/{id}/visit-agenda"),
            RouteAccess::PatientJwt
        );
        assert_eq!(
            find_access(Method::GET, "/api/v1/patient/{id}/visit-summaries"),
            RouteAccess::PatientJwt
        );
        assert_eq!(
            find_access(
                Method::GET,
                "/api/v1/clinician/patients/{id}/conversation/context"
            ),
            RouteAccess::StaffPerm(Permission::ViewClinicalChart)
        );
        assert_eq!(
            find_access(
                Method::POST,
                "/api/v1/clinician/patients/{id}/conversations/analyze"
            ),
            RouteAccess::StaffPerm(Permission::ViewClinicalChart)
        );
        assert_eq!(
            find_access(
                Method::POST,
                "/api/v1/clinician/patients/{id}/conversations"
            ),
            RouteAccess::StaffAnyPerm(&[Permission::SignEncounterNote, Permission::PlaceOrders])
        );
        assert_eq!(
            find_access(
                Method::POST,
                "/api/v1/clinician/patients/{id}/conversations/{conv_id}/publish-pvs"
            ),
            RouteAccess::StaffAnyPerm(&[Permission::SignEncounterNote, Permission::PrescribeMeds])
        );
        assert_eq!(
            find_access(
                Method::POST,
                "/api/v1/clinician/patients/{id}/conversations/transcribe"
            ),
            RouteAccess::StaffPerm(Permission::ViewClinicalChart)
        );
        assert_eq!(
            find_access(Method::GET, "/v1/models"),
            RouteAccess::OpenAiCompatAuth
        );
        assert_eq!(
            find_access(Method::POST, "/v1/chat/completions"),
            RouteAccess::OpenAiCompatAuth
        );
        assert_eq!(
            find_access(Method::POST, "/v1/audio/transcriptions"),
            RouteAccess::StaffPerm(Permission::ViewClinicalChart)
        );
        assert_eq!(
            find_access(Method::GET, "/api/v1/agents/openai-tools"),
            RouteAccess::OpenAiCompatAuth
        );
        assert_eq!(
            find_access(Method::POST, "/api/v1/agents/openai-tools/call"),
            RouteAccess::OpenAiCompatAuth
        );

        let src = include_str!("api.rs");
        let dot_route_needle = format!(".{}(", "route");
        assert_eq!(
            src.matches(&dot_route_needle).count(),
            1,
            "every HTTP route in api.rs must be registered via TypedRouterBuilder::route_with_perm (only TypedRouterBuilder::finish may call Router::route)"
        );

        let hardcoded_role = format!("{}_{}", "attending", "physician");
        assert!(
            !src.contains(&hardcoded_role),
            "api.rs must contain zero hardcoded legacy attending role literals"
        );

        let old_ver = format!("{}.{}.{}", 0, 9, 0);
        assert!(
            !src.contains(&old_ver),
            "api.rs must contain zero stale pre-1.0 version strings"
        );
    }

    #[tokio::test]
    async fn store_error_http_status_mapping_is_exact_and_phi_safe() {
        let check = |err: StoreError| async move {
            let resp = map_store_error_response(err);
            let status = resp.status();
            let headers = resp.headers().clone();
            let bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
            let val: Value = serde_json::from_slice(&bytes).unwrap();
            (status, headers, val)
        };

        let (s, _, v) = check(StoreError::InvalidInput("bad field".into())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(v["error"], "invalid_input");

        let (s, _, v) = check(StoreError::PatientNotFound("p1".into())).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(v["error"], "patient_not_found");

        let (s, _, v) = check(StoreError::SlotConflict(
            "Maria Garcia HIV follow-up".into(),
        ))
        .await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert_eq!(v["error"], "slot_conflict");
        assert!(
            !v.to_string().contains("Maria") && !v.to_string().contains("HIV"),
            "409 slot_conflict must never leak conflicting patient PHI"
        );

        let (s, _, v) = check(StoreError::Part2ConsentRequired("F11.20".into())).await;
        assert_eq!(s, StatusCode::CONFLICT);
        assert_eq!(v["error"], "part2_tpo_consent_required");

        let (s, _, v) = check(StoreError::VaultShredded("p-shred".into())).await;
        assert_eq!(s, StatusCode::GONE);
        assert_eq!(v["error"], "patient_vault_shredded");

        let (s, _, v) = check(StoreError::PreconditionFailed("v1 != v2".into())).await;
        assert_eq!(s, StatusCode::PRECONDITION_FAILED);
        assert_eq!(v["error"], "precondition_failed");

        let (s, _, v) = check(StoreError::SensitiveCohortCode("1819".into())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(v["error"], "sensitive_code_cohort_unsupported");
        assert!(v.get("total_matched").is_none() && v.get("withheld_bucket").is_none());

        let (s, _, v) = check(StoreError::KekNotProvisioned("kms-kek-v99".into())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(v["error"], "kek_not_provisioned");

        let (s, _, v) = check(StoreError::X12InvalidIdentifier("AET*123".into())).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(v["error"], "x12_invalid_identifier");

        let (s, h, v) = check(StoreError::UnknownOutcome("commit ambiguous".into())).await;
        assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            h.get(axum::http::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok()),
            Some("2")
        );
        assert_eq!(v["error"], "unknown_outcome");
    }
}
