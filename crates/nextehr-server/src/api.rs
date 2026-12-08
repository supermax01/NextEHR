use crate::ambient::{AmbientExtraction, extract_ambient_encounter};
use crate::auth::{
    AuthorizePkceRequest, ClinicianClaims, ExchangePkceTokenRequest, PatientClaims,
    SmartConfiguration, VerifiedOAuthClient, append_query_params, build_smart_launch_url,
    compute_pkce_s256, exchange_pkce_token, is_smart_issuer_allowed, issue_clinician_token,
    issue_patient_token, issue_pkce_auth_code, oauth_authorization_server_metadata,
    oauth_protected_resource_metadata, resolve_oauth_client, verify_clinician_token,
    verify_patient_token,
};
use crate::crypto::VersionedLocalKeyProvider;
use crate::fhir_http::HttpFhirStore;
use crate::llm::{LlmProvider, PatientCompanionResponse, build_patient_companion_response};
use crate::mcp::{
    ClinicianMcpServer, ClinicianMcpState, PatientMcpServer, PatientMcpState,
    clinician_mcp_pdp_middleware, mcp_pdp_middleware,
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
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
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
        .allow_methods([Method::GET, Method::POST, Method::DELETE, Method::OPTIONS])
        .allow_headers([
            axum::http::header::AUTHORIZATION,
            axum::http::header::CONTENT_TYPE,
            HeaderName::from_static("x-share-session"),
        ]);

    let api = Router::new()
        .route("/api/v1/health", get(health_handler))
        .route(
            "/api/v1/system/security-posture",
            get(security_posture_handler),
        )
        .route("/api/v1/system/dsi-attributes", get(dsi_attributes_handler))
        .route("/api/v1/system/rotate-kek", post(rotate_kek_handler))
        .route("/.well-known/jwks.json", get(well_known_jwks_handler))
        // Auth & OAuth 2.1 PKCE / SMART on FHIR / Step-Up Override
        .route(
            "/api/v1/auth/clinician/login",
            post(clinician_login_handler),
        )
        .route(
            "/api/v1/auth/step-up/challenge",
            post(step_up_challenge_handler),
        )
        .route("/api/v1/auth/step-up/verify", post(step_up_verify_handler))
        .route("/api/v1/auth/patient/login", post(patient_login_handler))
        .route("/api/v1/auth/demo-accounts", get(demo_accounts_handler))
        .route(
            "/.well-known/oauth-protected-resource",
            get(well_known_protected_resource_handler),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(well_known_auth_server_handler),
        )
        .route(
            "/oauth/authorize",
            get(oauth_authorize_get_handler).post(oauth_authorize_handler),
        )
        .route("/api/v1/oauth/client-info", get(oauth_client_info_handler))
        .route("/oauth/token", post(oauth_token_handler))
        .route("/auth/smart/launch", get(smart_launch_handler))
        .route("/auth/smart/callback", get(smart_callback_handler))
        // Patients & Charts (bi-temporal + IPS + US Core validation + Live Remote FHIR R4)
        .route("/api/v1/patients", get(list_patients_handler))
        .route("/api/v1/patients/{id}/chart", get(get_chart_handler))
        .route("/api/v1/patients/{id}/import", post(import_bundle_handler))
        .route(
            "/api/v1/patients/{id}/import-ccda",
            post(import_ccda_handler),
        )
        .route("/api/v1/patients/{id}/export", get(export_bundle_handler))
        .route(
            "/api/v1/patients/{id}/export-ccda",
            get(export_ccda_handler),
        )
        .route("/api/v1/patients/{id}/$summary", get(ips_summary_handler))
        .route(
            "/api/v1/patients/{id}/$import-ips",
            post(import_ips_handler),
        )
        .route("/api/v1/fhir/validate", post(validate_fhir_handler))
        .route(
            "/api/v1/fhir/bulk/import-ndjson",
            post(bulk_import_ndjson_handler),
        )
        .route(
            "/api/v1/fhir/bulk/export-ndjson",
            get(bulk_export_ndjson_handler),
        )
        .route(
            "/api/v1/fhir/bulk/pull-export",
            post(bulk_pull_export_handler),
        )
        .route(
            "/api/v1/fhir/remote/status",
            get(remote_fhir_status_handler),
        )
        .route(
            "/api/v1/fhir/remote/sync/{id}",
            post(remote_fhir_sync_handler),
        )
        .route(
            "/api/v1/fhir/remote/commit/{proposal_id}",
            post(remote_fhir_commit_handler),
        )
        .route(
            "/api/v1/patients/{id}/raw/{rtype}/{rid}",
            get(get_raw_resource_handler),
        )
        .route(
            "/api/v1/patients/{id}/handoff-summary",
            get(handoff_summary_handler),
        )
        // Clinician Copilot, Ambient Read-Back & Two-Phase Write Gate
        .route("/api/v1/clinician/query", post(clinician_query_handler))
        .route(
            "/api/v1/clinician/ambient/extract",
            post(ambient_extract_handler),
        )
        .route(
            "/api/v1/clinician/safety/simulate",
            post(clinician_safety_simulate_handler),
        )
        .route("/api/v1/clinician/proposals", post(create_proposal_handler))
        .route(
            "/api/v1/clinician/proposals/{patient_id}",
            get(list_proposals_handler),
        )
        .route(
            "/api/v1/clinician/proposals/{proposal_id}/sign",
            post(sign_proposal_handler),
        )
        .route(
            "/api/v1/clinician/proposals/{proposal_id}/reject",
            post(reject_proposal_handler),
        )
        .route(
            "/api/v1/clinician/worklist",
            get(clinician_worklist_handler),
        )
        .route(
            "/api/v1/clinician/patients/{id}/care-gaps",
            get(care_gaps_handler),
        )
        .route(
            "/api/v1/clinician/patients/{id}/vitals",
            post(record_vitals_handler),
        )
        .route(
            "/api/v1/clinician/patients/{id}/allergies",
            post(record_allergy_handler),
        )
        .route(
            "/api/v1/clinician/patients/{id}/conditions",
            post(record_condition_handler),
        )
        // NextEHR v0.9.0 Modern EHR Clinical & Regulatory Endpoints
        .route(
            "/api/v1/clinician/inbasket",
            get(list_inbasket_handler).post(create_inbasket_handler),
        )
        .route(
            "/api/v1/clinician/inbasket/{item_id}/action",
            post(act_inbasket_handler),
        )
        .route(
            "/api/v1/clinician/patients/{id}/medications/{med_id}/status",
            post(update_medication_status_handler),
        )
        .route("/api/v1/clinician/order-sets", get(get_order_sets_handler))
        .route(
            "/api/v1/clinician/patients/{id}/service-requests",
            post(create_service_requests_handler),
        )
        .route(
            "/api/v1/clinician/patients/{id}/immunizations",
            post(record_immunization_handler),
        )
        .route(
            "/api/v1/clinician/patients/{id}/clinical-scores",
            get(clinical_scores_handler),
        )
        .route(
            "/api/v1/clinician/patients/{id}/coding-preview",
            get(coding_preview_handler),
        )
        // US Clinical Rails (eRx, Lab Ordering, HIE Record Pull)
        .route("/api/v1/rails/erx/transmit", post(transmit_erx_handler))
        .route("/api/v1/rails/labs/order", post(submit_lab_order_handler))
        .route(
            "/api/v1/patient/{id}/pull-external-records",
            post(pull_external_records_handler),
        )
        // Patient Companion, Consent Control Plane, Crypto-Shred & Audit Anchor
        .route("/api/v1/patient/{id}/chat", post(patient_chat_handler))
        .route(
            "/api/v1/patient/{id}/messages",
            get(list_patient_messages_handler).post(send_patient_message_handler),
        )
        .route(
            "/api/v1/patient/{id}/vault",
            delete(shred_patient_vault_handler),
        )
        .route(
            "/api/v1/patient/{id}/grants",
            get(list_grants_handler).post(create_grant_handler),
        )
        .route(
            "/api/v1/patient/{id}/grants/{grant_id}/revoke",
            post(revoke_grant_handler),
        )
        .route("/api/v1/patient/{id}/audit", get(list_audit_handler))
        .route("/api/v1/audit/anchor", get(audit_anchor_handler))
        .route("/api/v1/patient/{id}/shares", post(create_share_handler))
        .route(
            "/api/v1/patient/{id}/shares/{share_id}/revoke",
            post(revoke_share_handler),
        )
        .route(
            "/api/v1/shares/{share_id}/meta",
            get(get_share_meta_handler),
        )
        .route(
            "/api/v1/shares/{share_id}/redeem",
            post(redeem_share_handler),
        )
        // Pilot Telemetry & Feedback
        .route("/api/v1/pilot/dashboard", get(pilot_dashboard_handler))
        .route("/api/v1/pilot/feedback", post(pilot_feedback_handler));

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
        || path.starts_with("/mcp/"))
        && !hdrs.contains_key(axum::http::header::CACHE_CONTROL)
    {
        hdrs.insert(
            axum::http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    resp
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    llm_provider: &'static str,
    data_class: DataClass,
    remote_fhir_configured: bool,
}

async fn health_handler(State(state): State<AppState>) -> Json<HealthResponse> {
    Json(HealthResponse {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
        llm_provider: state.llm.name(),
        data_class: state.data_class,
        remote_fhir_configured: state.remote_fhir.is_some(),
    })
}

async fn well_known_jwks_handler(State(state): State<AppState>) -> Json<Value> {
    Json(state.smart_signer.public_jwks_document())
}

#[derive(Deserialize)]
struct RotateKekReq {
    new_kek_id: String,
    new_kek_secret: String,
}

async fn rotate_kek_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<RotateKekReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _claims = require_clinician_jwt(&state, &headers)?;
    let new_kid = req.new_kek_id.trim();
    if new_kid.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "new_kek_id must not be empty".to_string(),
        ));
    }
    if req.new_kek_secret.len() < 32 {
        return Err((
            StatusCode::BAD_REQUEST,
            "new_kek_secret must be at least 32 bytes".to_string(),
        ));
    }
    let previous_kek_id = state.store.active_kek_id();
    let new_provider = Arc::new(VersionedLocalKeyProvider::new(
        new_kid,
        req.new_kek_secret.as_bytes(),
    ));
    let rotated_patients = state
        .store
        .rotate_master_kek(new_provider, Utc::now())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let audit_chain_valid = state.store.verify_audit_chain().is_ok();
    Ok(Json(json!({
        "previous_kek_id": previous_kek_id,
        "active_kek_id": state.store.active_kek_id(),
        "rotated_patients": rotated_patients,
        "audit_chain_valid": audit_chain_valid,
    })))
}

async fn security_posture_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _claims = require_clinician_jwt(&state, &headers)?;
    let (chain_valid, chain_len) = match state.store.verify_audit_chain() {
        Ok(len) => (true, len),
        Err(_) => (false, 0),
    };
    Ok(Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "data_class": state.data_class,
        "active_kek_id": state.store.active_kek_id(),
        "terminology_manifest": state.lexicon.manifest(),
        "audit_chain_valid": chain_valid,
        "audit_chain_length": chain_len,
    })))
}

#[derive(Deserialize)]
struct StepUpChallengeReq {
    proposal_id: String,
}

async fn step_up_challenge_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<StepUpChallengeReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let prop = state
        .store
        .get_proposal(&req.proposal_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((
            StatusCode::NOT_FOUND,
            format!("Proposal {} not found", req.proposal_id),
        ))?;
    let now = Utc::now();
    let rec = state
        .store
        .create_step_up_challenge(&claims.sub, &prop.proposal_id, &prop.payload_sha256, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "challenge_id": rec.challenge_id,
        "nonce": rec.nonce,
        "proposal_id": rec.proposal_id,
        "payload_sha256": rec.payload_sha256,
        "expires_at": rec.expires_at,
    })))
}

#[derive(Deserialize)]
struct StepUpVerifyReq {
    challenge_id: String,
    nonce: String,
    passcode: String,
}

async fn step_up_verify_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<StepUpVerifyReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let verified_acct = state
        .store
        .verify_user_account(&claims.sub, "clinician", req.passcode.trim())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if verified_acct.is_none() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid clinician passcode during step-up verification".to_string(),
        ));
    }
    let now = Utc::now();
    let Some((step_up_token, expires_at)) = state
        .store
        .verify_step_up_challenge(&req.challenge_id, &claims.sub, &req.nonce, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    else {
        return Err((
            StatusCode::FORBIDDEN,
            "Invalid, expired, or already-used step-up challenge".to_string(),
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
    now: DateTime<Utc>,
) -> Result<std::collections::BTreeSet<String>, (StatusCode, String)> {
    let mut patient_ids = std::collections::BTreeSet::new();
    for (pid, res) in rows {
        let env = StoredResourceEnvelope::new(
            pid,
            source_system,
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            nextehr_core::fhir::extract_fhir_effective_time(res),
            res.clone(),
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        store
            .upsert_envelope(&env)
            .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
        patient_ids.insert(pid.clone());
    }
    Ok(patient_ids)
}

async fn bulk_import_ndjson_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<BulkImportNdjsonReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let rows = smart_backend::parse_bulk_ndjson_lines(&req.ndjson, 1000)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let now = Utc::now();
    let src = req.source_system.as_deref().unwrap_or("smart-bulk-ndjson");
    let patient_ids = store_bulk_rows(&state.store, &rows, src, now)?;
    state
        .store
        .append_audit_event(
            "SYSTEM",
            "clinician",
            &claims.sub,
            "BULK_FHIR_NDJSON_IMPORT",
            patient_ids
                .iter()
                .map(|p| format!("Patient/{}", p))
                .collect(),
            &sha256_hex(req.ndjson.as_bytes()),
            now,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "imported_count": rows.len(),
        "patient_count": patient_ids.len(),
        "patient_ids": patient_ids,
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let rows = smart_backend::execute_smart_backend_bulk_export(
        &state.smart_signer,
        &req.client_id,
        &req.token_endpoint,
        &req.fhir_base_url,
        req.group_id.as_deref(),
        state.ssrf_policy(),
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, e))?;

    let now = Utc::now();
    let src = req
        .source_system
        .as_deref()
        .unwrap_or("smart-backend-bulk-export");
    let patient_ids = store_bulk_rows(&state.store, &rows, src, now)?;
    let refs: Vec<String> = patient_ids
        .iter()
        .map(|p| format!("Patient/{}", p))
        .collect();
    state
        .store
        .append_audit_event(
            "SYSTEM",
            "clinician",
            &claims.sub,
            "SMART_BULK_EXPORT_PULL",
            refs.clone(),
            &sha256_hex(
                format!("{}|{}|{}", req.fhir_base_url, rows.len(), refs.join(",")).as_bytes(),
            ),
            now,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(json!({
        "imported_count": rows.len(),
        "patient_count": patient_ids.len(),
        "patient_ids": patient_ids,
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
) -> Result<Response, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let now = Utc::now();
    let target_patients: Vec<String> = if let Some(pid) = q
        .patient_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !HttpFhirStore::is_valid_fhir_id(pid) {
            return Err((StatusCode::BAD_REQUEST, "Invalid patient_id".to_string()));
        }
        vec![pid.to_string()]
    } else {
        state
            .store
            .list_patients()
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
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
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            lines.push(line);
        }
    }

    let body = lines.join("\n");
    state
        .store
        .append_audit_event(
            "SYSTEM",
            "clinician",
            &claims.sub,
            "BULK_FHIR_NDJSON_EXPORT",
            exported_patients,
            &sha256_hex(body.as_bytes()),
            now,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Json<Vec<PatientListEntry>>, (StatusCode, String)> {
    let subj = require_authenticated_user(&state, &headers)?;
    let patients = state
        .store
        .list_patients()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match subj {
        AuthenticatedUser::Clinician(_) => Ok(Json(patients)),
        AuthenticatedUser::Patient(pclaims) => Ok(Json(
            patients
                .into_iter()
                .filter(|p| p.patient_id == pclaims.sub)
                .collect(),
        )),
    }
}

#[derive(Serialize)]
pub struct ChartViewResponse {
    pub chart: CompiledChart,
    pub safety_findings: SafetyReport,
    pub proposals: Vec<ClinicalProposal>,
}

#[derive(Clone)]
enum AuthenticatedUser {
    Clinician(ClinicianClaims),
    Patient(PatientClaims),
}

fn extract_bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
}

fn require_clinician_jwt(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<ClinicianClaims, (StatusCode, String)> {
    let bearer = extract_bearer(headers).ok_or((
        StatusCode::UNAUTHORIZED,
        "Signed clinician Bearer token required".to_string(),
    ))?;
    verify_clinician_token(bearer, &state.jwt_secret, Utc::now())
        .map_err(|e| (StatusCode::UNAUTHORIZED, e))
}

fn require_patient_jwt(
    state: &AppState,
    headers: &HeaderMap,
    expected_patient_id: &str,
) -> Result<PatientClaims, (StatusCode, String)> {
    let bearer = extract_bearer(headers).ok_or((
        StatusCode::UNAUTHORIZED,
        "Signed patient Bearer token required".to_string(),
    ))?;
    let claims = verify_patient_token(bearer, &state.jwt_secret, Utc::now())
        .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
    if claims.sub != expected_patient_id {
        return Err((
            StatusCode::FORBIDDEN,
            "Patient token subject does not match target patient".to_string(),
        ));
    }
    Ok(claims)
}

fn require_authenticated_user(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<AuthenticatedUser, (StatusCode, String)> {
    let bearer = extract_bearer(headers).ok_or((
        StatusCode::UNAUTHORIZED,
        "Signed clinician or patient Bearer token required".to_string(),
    ))?;
    if let Ok(c) = verify_clinician_token(bearer, &state.jwt_secret, Utc::now()) {
        return Ok(AuthenticatedUser::Clinician(c));
    }
    if let Ok(p) = verify_patient_token(bearer, &state.jwt_secret, Utc::now()) {
        return Ok(AuthenticatedUser::Patient(p));
    }
    Err((
        StatusCode::UNAUTHORIZED,
        "Invalid or expired token".to_string(),
    ))
}

fn require_patient_or_clinician_jwt(
    state: &AppState,
    headers: &HeaderMap,
    patient_id: &str,
) -> Result<AuthenticatedUser, (StatusCode, String)> {
    let user = require_authenticated_user(state, headers)?;
    if let AuthenticatedUser::Patient(ref p) = user
        && p.sub != patient_id
    {
        return Err((
            StatusCode::FORBIDDEN,
            "Patient token subject mismatch".to_string(),
        ));
    }
    Ok(user)
}

async fn resolve_clinician_or_share_policy(
    state: &AppState,
    patient_id: &str,
    headers: &HeaderMap,
) -> Result<(ActorRole, PolicyMode, bool), (StatusCode, String)> {
    if let Some(share_tok) = headers.get("x-share-session").and_then(|v| v.to_str().ok()) {
        let sess = state
            .store
            .lookup_share_session(share_tok, Utc::now())
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
            .ok_or((
                StatusCode::UNAUTHORIZED,
                "Share session expired or invalid".to_string(),
            ))?;
        if sess.patient_id != patient_id {
            return Err((
                StatusCode::FORBIDDEN,
                "Share token patient mismatch".to_string(),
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

    if let Ok(claims) = require_clinician_jwt(state, headers) {
        return Ok((
            ActorRole::Clinician {
                clinician_id: claims.sub,
                display_name: claims.display_name,
            },
            PolicyMode::FullClinician,
            false,
        ));
    }

    let pclaims = require_patient_jwt(state, headers, patient_id).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Signed clinician/patient Bearer token or active share session required".to_string(),
        )
    })?;
    Ok((
        ActorRole::PatientOwner {
            patient_id: pclaims.sub,
        },
        PolicyMode::FullPatientOwner,
        true,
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
) -> Result<Json<ChartViewResponse>, (StatusCode, String)> {
    let now = Utc::now();
    let (actor, policy, is_share) =
        resolve_clinician_or_share_policy(&state, &id, &headers).await?;
    let (raw, compile_time) = if let Some(as_of_s) = q.as_of {
        let dt = DateTime::parse_from_rfc3339(&as_of_s)
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid as_of timestamp: {}", e),
                )
            })?
            .with_timezone(&Utc);
        let envs = state
            .store
            .fetch_envelopes_as_of(&id, dt)
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
        (envs, dt)
    } else {
        let envs = state
            .store
            .fetch_patient_envelopes(&id)
            .await
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, compile_time);
    let safety_findings = evaluate_chart_read_side(&chart, &state.lexicon, compile_time);
    let proposals = if is_share {
        Vec::new()
    } else {
        state
            .store
            .list_proposals_for_patient(&id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Json<Value>, (StatusCode, String)> {
    let user = require_patient_or_clinician_jwt(&state, &headers, &id)?;
    let (derived_tier, actor_kind, actor_id, default_src) = match &user {
        AuthenticatedUser::Clinician(c) => (
            TrustTier::ClinicianVerifiedEhr,
            "clinician",
            c.sub.as_str(),
            "clinician-import",
        ),
        AuthenticatedUser::Patient(p) => (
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
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;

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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let user = require_patient_or_clinician_jwt(&state, &headers, &id)?;
    let (derived_tier, actor_kind, actor_id, default_src) = match &user {
        AuthenticatedUser::Clinician(c) => (
            TrustTier::ClinicianVerifiedEhr,
            "clinician",
            c.sub.as_str(),
            "clinician-ccda-import",
        ),
        AuthenticatedUser::Patient(p) => (
            TrustTier::PatientSelfReported,
            "patient_owner",
            p.sub.as_str(),
            "patient-ccda-import",
        ),
    };
    let parsed = nextehr_core::ccda::parse_ccda_to_fhir_bundle(&req.xml, &id)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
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
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let user = require_patient_or_clinician_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    let envs = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let refs: Vec<String> = envs
        .iter()
        .map(|e| format!("{}/{}", e.resource_type, e.resource_id))
        .collect();
    let entries: Vec<Value> = envs
        .into_iter()
        .map(|e| json!({ "resource": e.raw_json }))
        .collect();
    let bundle = json!({
        "resourceType": "Bundle",
        "type": "collection",
        "entry": entries
    });
    let (actor_kind, actor_id) = match &user {
        AuthenticatedUser::Clinician(c) => ("clinician", c.sub.as_str()),
        AuthenticatedUser::Patient(p) => ("patient_owner", p.sub.as_str()),
    };
    state
        .store
        .append_audit_event(
            &id,
            actor_kind,
            actor_id,
            "FHIR_BUNDLE_EXPORT",
            refs,
            &sha256_hex(bundle.to_string().as_bytes()),
            now,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(bundle))
}

async fn export_ccda_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    let user = require_patient_or_clinician_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    let (actor, policy, actor_kind, actor_id) = match &user {
        AuthenticatedUser::Clinician(c) => (
            ActorRole::Clinician {
                clinician_id: c.sub.clone(),
                display_name: c.display_name.clone(),
            },
            PolicyMode::FullClinician,
            "clinician",
            c.sub.clone(),
        ),
        AuthenticatedUser::Patient(p) => (
            ActorRole::PatientOwner {
                patient_id: p.sub.clone(),
            },
            PolicyMode::FullPatientOwner,
            "patient_owner",
            p.sub.clone(),
        ),
    };
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let snap = authorize_snapshot(&id, actor, &policy, raw, &state.lexicon, now)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Json<StoredResourceEnvelope>, (StatusCode, String)> {
    let now = Utc::now();
    let (actor, policy, _) = resolve_clinician_or_share_policy(&state, &id, &headers).await?;
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let snap = authorize_snapshot(&id, actor.clone(), &policy, raw, &state.lexicon, now)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let env = snap
        .envelopes()
        .iter()
        .find(|e| e.resource_type == rtype && e.resource_id == rid)
        .cloned()
        .ok_or((
            StatusCode::NOT_FOUND,
            "Resource not found or withheld by consent".to_string(),
        ))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<ClinicianQueryResp>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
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
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let snap = authorize_snapshot(
        &req.patient_id,
        actor,
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let safety_findings = evaluate_chart_read_side(&chart, &state.lexicon, now);

    let plan = state
        .llm
        .plan_clinician_response(&req.query, &chart, state.data_class)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;

    let direct_answer = verify_grounding(&plan.raw_narrative, &chart);

    let mut created_proposals = Vec::new();
    let mut created_ids = Vec::new();
    if let Some(kind) = plan.proposed_draft {
        let enc_id = req
            .encounter_id
            .unwrap_or_else(|| "enc-current".to_string());
        let prop = create_proposal(&req.patient_id, &enc_id, kind, &chart, &state.lexicon, now);
        state
            .store
            .save_proposal(&prop)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        created_ids.push(prop.proposal_id.clone());
        created_proposals.push(prop);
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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

async fn create_proposal_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateProposalReq>,
) -> Result<Json<ClinicalProposal>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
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
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let snap = authorize_snapshot(
        &req.patient_id,
        actor,
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let prop = create_proposal(
        &req.patient_id,
        req.encounter_id.as_deref().unwrap_or("enc-current"),
        req.kind,
        &chart,
        &state.lexicon,
        now,
    );
    state
        .store
        .save_proposal(&prop)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<SafetySimulateResp>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;

    let medication_name = req.medication_name.trim().to_string();
    if medication_name.is_empty() || medication_name.chars().count() > 200 {
        return Err((
            StatusCode::BAD_REQUEST,
            "medication_name must be 1-200 characters".to_string(),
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
        return Err((
            StatusCode::BAD_REQUEST,
            "rxnorm_code must be a numeric RxCUI (max 12 digits)".to_string(),
        ));
    }
    if req.dose_mg.is_some_and(|d| !d.is_finite())
        || req.daily_frequency.is_some_and(|f| !f.is_finite())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "dose_mg and daily_frequency must be finite numbers".to_string(),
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
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let snap = authorize_snapshot(
        &req.patient_id,
        actor,
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Json<Vec<ClinicalProposal>>, (StatusCode, String)> {
    let _claims = require_clinician_jwt(&state, &headers)?;
    state
        .store
        .list_proposals_for_patient(&patient_id)
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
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
) -> Result<Json<CommitOutcome>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let now = Utc::now();
    // Critical invariant: human clinician capability is minted strictly from verified JWT claims
    let clinician = auth_mint_human_clinician_capability(&claims.sub, &claims.display_name, now)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;

    let prop = state
        .store
        .get_proposal(&proposal_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((
            StatusCode::NOT_FOUND,
            format!("Proposal {} not found", proposal_id),
        ))?;

    let needs_live_step_up = state.data_class == DataClass::LivePhi
        && prop.safety_report.overall_severity == nextehr_safety::rules::SafetySeverity::Block;
    if let Some(ref tok) = req.step_up_token {
        let ok = state
            .store
            .consume_step_up_token(
                tok,
                &claims.sub,
                &prop.proposal_id,
                &prop.payload_sha256,
                now,
            )
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        if !ok {
            return Err((
                StatusCode::FORBIDDEN,
                "Invalid, expired, or already-used step_up_token".to_string(),
            ));
        }
    } else if needs_live_step_up {
        return Err((
            StatusCode::FORBIDDEN,
            "Cryptographic step-up challenge verification required to override Block hazard in live_phi mode".to_string(),
        ));
    }

    let raw = state
        .store
        .fetch_patient_envelopes(&prop.patient_id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        GateError::StaleReadSet => (StatusCode::CONFLICT, e.to_string()),
        GateError::ConfirmationRequired | GateError::BlockOverrideRequired => {
            (StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
        }
        GateError::AlreadyFinalized | GateError::ProposalExpired => {
            (StatusCode::CONFLICT, e.to_string())
        }
        other => (StatusCode::BAD_REQUEST, other.to_string()),
    })?;

    Ok(Json(outcome))
}

// ---- v0.8 Daily-Driver EHR Workflows: Worklist, Care Gaps, Clinician Direct Entry & Proposal Rejection ----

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
    claims: &ClinicianClaims,
) -> Result<
    (
        CompiledChart,
        SafetyReport,
        Vec<CareGapItem>,
        Vec<ClinicalProposal>,
    ),
    (StatusCode, String),
> {
    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(patient_id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let report = evaluate_chart_read_side(&chart, &state.lexicon, now);
    let proposals = state
        .store
        .list_proposals_for_patient(patient_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<WorklistResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let now = Utc::now();
    let patients = state
        .store
        .list_patients()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Json<CareGapsResponse>, (StatusCode, String)> {
    let now = Utc::now();
    let (actor, policy, restricted) =
        resolve_clinician_or_share_policy(&state, &id, &headers).await?;
    let has_as_of = q.as_of.is_some();
    let (raw, compile_time) = if let Some(as_of_s) = q.as_of {
        let dt = DateTime::parse_from_rfc3339(&as_of_s)
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid as_of timestamp: {}", e),
                )
            })?
            .with_timezone(&Utc);
        let envs = state
            .store
            .fetch_envelopes_as_of(&id, dt)
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
        (envs, dt)
    } else {
        let envs = state
            .store
            .fetch_patient_envelopes(&id)
            .await
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, compile_time);
    let safety = evaluate_chart_read_side(&chart, &state.lexicon, compile_time);
    let read_only = restricted || has_as_of;
    let ctx = if !read_only {
        let proposals = state
            .store
            .list_proposals_for_patient(&id)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
    payload: Result<Json<RecordVitalsReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<ClinicalWriteResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let has_any = req.systolic_bp.is_some()
        || req.diastolic_bp.is_some()
        || req.heart_rate.is_some()
        || req.spo2.is_some()
        || req.temperature.is_some()
        || req.weight_kg.is_some();
    if !has_any {
        return Err((
            StatusCode::BAD_REQUEST,
            "At least one vital measurement (systolic_bp, diastolic_bp, heart_rate, spo2, temperature, weight_kg) is required".to_string(),
        ));
    }

    let bp_pair = match (req.systolic_bp, req.diastolic_bp) {
        (Some(sbp), Some(dbp)) => {
            if !sbp.is_finite() || !(40.0..=300.0).contains(&sbp) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "systolic_bp must be between 40 and 300 mmHg".to_string(),
                ));
            }
            if !dbp.is_finite() || !(20.0..=200.0).contains(&dbp) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "diastolic_bp must be between 20 and 200 mmHg".to_string(),
                ));
            }
            if dbp >= sbp || dbp.round() >= sbp.round() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "diastolic_bp must be less than systolic_bp".to_string(),
                ));
            }
            Some((sbp.round(), dbp.round()))
        }
        (Some(_), None) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "diastolic_bp is required when systolic_bp is provided".to_string(),
            ));
        }
        (None, Some(_)) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "systolic_bp is required when diastolic_bp is provided".to_string(),
            ));
        }
        (None, None) => None,
    };

    let hr_val = if let Some(hr) = req.heart_rate {
        if !hr.is_finite() || !(20.0..=250.0).contains(&hr) {
            return Err((
                StatusCode::BAD_REQUEST,
                "heart_rate must be between 20 and 250 /min".to_string(),
            ));
        }
        Some(hr.round())
    } else {
        None
    };

    let spo2_val = if let Some(sp) = req.spo2 {
        if !sp.is_finite() || !(40.0..=100.0).contains(&sp) {
            return Err((
                StatusCode::BAD_REQUEST,
                "spo2 must be between 40 and 100 %".to_string(),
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
            return Err((
                StatusCode::BAD_REQUEST,
                "temperature_unit must be 'C' or 'F'".to_string(),
            ));
        }
    };

    let temp_val = if let Some(t) = req.temperature {
        if !t.is_finite() {
            return Err((
                StatusCode::BAD_REQUEST,
                "temperature must be a finite number".to_string(),
            ));
        }
        let cel = if temp_is_f { (t - 32.0) * 5.0 / 9.0 } else { t };
        if !(30.0..=45.0).contains(&cel) {
            return Err((
                StatusCode::BAD_REQUEST,
                "temperature must be between 30 and 45 °C".to_string(),
            ));
        }
        Some((cel * 10.0).round() / 10.0)
    } else {
        None
    };

    let wt_val = if let Some(w) = req.weight_kg {
        if !w.is_finite() || !(1.0..=500.0).contains(&w) {
            return Err((
                StatusCode::BAD_REQUEST,
                "weight_kg must be between 1 and 500 kg".to_string(),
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
                (
                    StatusCode::BAD_REQUEST,
                    format!("effective_time must be RFC3339: {}", e),
                )
            })?
            .with_timezone(&Utc);
        if parsed < now - Duration::days(30) || parsed > now + Duration::minutes(5) {
            return Err((
                StatusCode::BAD_REQUEST,
                "effective_time must be within the last 30 days and at most 5 minutes in the future".to_string(),
            ));
        }
        parsed
    } else {
        now
    };

    // Ensure patient exists before writing (404 PatientNotFound)
    state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;

    let make_vital_env = |tag: &str,
                          codings: Value,
                          display: &str,
                          value: f64,
                          unit: &str|
     -> Result<(StoredResourceEnvelope, String), (StatusCode, String)> {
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
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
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
        .map_err(|e| match e {
            StoreError::PatientNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;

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
    payload: Result<Json<RecordAllergyReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<ClinicalWriteResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let substance_trimmed = req
        .substance
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if req.nkda && substance_trimmed.is_some() {
        return Err((
            StatusCode::BAD_REQUEST,
            "substance must not be provided when nkda is true".to_string(),
        ));
    }
    if !req.nkda && substance_trimmed.is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            "substance is required when nkda is false".to_string(),
        ));
    }
    if let Some(sub) = substance_trimmed {
        let len = sub.chars().count();
        if !(2..=120).contains(&len) {
            return Err((
                StatusCode::BAD_REQUEST,
                "substance must be 2-120 characters".to_string(),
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
        return Err((
            StatusCode::BAD_REQUEST,
            "reaction must be at most 160 characters".to_string(),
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
        return Err((
            StatusCode::BAD_REQUEST,
            "rxnorm_code must be digits only (max 12)".to_string(),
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
                return Err((
                    StatusCode::BAD_REQUEST,
                    "criticality must be 'low', 'high', or 'unable-to-assess'".to_string(),
                ));
            }
        }
    };

    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let pre_chart = compile_chart(&pre_snap, &state.lexicon, now);

    let raw_allergy = if req.nkda {
        if pre_chart.safety_banner.allergy_status == AllergyStatus::KnownAllergies {
            return Err((
                StatusCode::CONFLICT,
                "Patient has documented allergies; NKDA would contradict the record".to_string(),
            ));
        }
        if pre_chart.safety_banner.allergy_status == AllergyStatus::NkdaDocumented {
            return Err((StatusCode::CONFLICT, "NKDA already documented".to_string()));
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
            return Err((
                StatusCode::CONFLICT,
                "Allergy already documented".to_string(),
            ));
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
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let cite = format!("{}/{}#v1", env.resource_type, env.resource_id);

    let audit_id = state
        .store
        .record_clinician_entries(&id, &[env], &claims.sub, "CLINICIAN_ALLERGY_RECORDED", now)
        .map_err(|e| match e {
            StoreError::PatientNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;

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
    payload: Result<Json<RecordConditionReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<ClinicalWriteResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let display = req
        .display
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "display must be 2-160 characters".to_string(),
            )
        })?;
    let disp_len = display.chars().count();
    if !(2..=160).contains(&disp_len) {
        return Err((
            StatusCode::BAD_REQUEST,
            "display must be 2-160 characters".to_string(),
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
        return Err((
            StatusCode::BAD_REQUEST,
            "snomed_code must be 6-18 digits".to_string(),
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
                return Err((
                    StatusCode::BAD_REQUEST,
                    "clinical_status must be 'active', 'resolved', or 'inactive'".to_string(),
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
            return Err((
                StatusCode::BAD_REQUEST,
                "onset_date must be YYYY-MM-DD".to_string(),
            ));
        }
        let parsed = NaiveDate::parse_from_str(od, "%Y-%m-%d").map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "onset_date must be YYYY-MM-DD".to_string(),
            )
        })?;
        if parsed > now.date_naive() {
            return Err((
                StatusCode::BAD_REQUEST,
                "onset_date cannot be in the future".to_string(),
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
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let pre_chart = compile_chart(&pre_snap, &state.lexicon, now);

    let disp_lower = display.to_lowercase();
    if pre_chart
        .conditions
        .iter()
        .any(|c| c.clinical_status == "active" && c.display.trim().to_lowercase() == disp_lower)
    {
        return Err((
            StatusCode::CONFLICT,
            "Condition already on the problem list".to_string(),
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
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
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
        .map_err(|e| match e {
            StoreError::PatientNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;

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
    payload: Result<Json<RejectProposalReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<RejectProposalResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;
    let raw_reason = req.reason.unwrap_or_default();
    let Some(reason) = normalize_rejection_reason(&raw_reason) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "reason must be 8-500 characters".to_string(),
        ));
    };

    let existing = state
        .store
        .get_proposal(&proposal_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                format!("Proposal {} not found", proposal_id),
            )
        })?;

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
            GateError::ProposalNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
            GateError::AlreadyFinalized | GateError::ProposalExpired => {
                (StatusCode::CONFLICT, e.to_string())
            }
            GateError::Storage(_) => (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
            other => (StatusCode::BAD_REQUEST, other.to_string()),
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
) -> Result<Json<PatientCompanionResponse>, (StatusCode, String)> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let raw_reply = state
        .llm
        .answer_patient_question(&req.message, &chart, state.data_class)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;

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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Json<Vec<ConsentGrant>>, (StatusCode, String)> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    state
        .store
        .list_grants_for_patient(&id)
        .map(Json)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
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
) -> Result<Json<CreateGrantResp>, (StatusCode, String)> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    if !req.non_hipaa_disclosure_ack {
        return Err((
            StatusCode::BAD_REQUEST,
            "Patient must acknowledge external non-HIPAA disclosure notice before minting MCP token.".to_string(),
        ));
    }
    let ttl_hours = req.ttl_hours.unwrap_or(24);
    if !(1..=720).contains(&ttl_hours) {
        return Err((
            StatusCode::BAD_REQUEST,
            "ttl_hours must be between 1 and 720".to_string(),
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(CreateGrantResp {
        grant,
        raw_bearer_token: raw_token,
    }))
}

async fn revoke_grant_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, grant_id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    let revoked = state
        .store
        .revoke_grant(&id, &grant_id, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !revoked {
        return Err((StatusCode::NOT_FOUND, "Grant not found".to_string()));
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<AuditResp>, (StatusCode, String)> {
    let _user = require_patient_or_clinician_jwt(&state, &headers, &id)?;
    let events = state
        .store
        .list_audit_events(&id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<ShareLinkRecord>, (StatusCode, String)> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let min_pass_len = if state.data_class == DataClass::LivePhi {
        8
    } else {
        4
    };
    if req.passcode.trim().len() < min_pass_len {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Passcode must be at least {} characters", min_pass_len),
        ));
    }
    let ttl_hours = req.ttl_hours.unwrap_or(12);
    if !(1..=720).contains(&ttl_hours) {
        return Err((
            StatusCode::BAD_REQUEST,
            "ttl_hours must be between 1 and 720".to_string(),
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(rec))
}

async fn revoke_share_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((id, share_id)): Path<(String, String)>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    let revoked = state
        .store
        .revoke_share_link(&id, &share_id, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !revoked {
        return Err((StatusCode::NOT_FOUND, "Share link not found".to_string()));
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let now = Utc::now();
    let sess = state
        .store
        .redeem_share_link(&share_id, req.passcode.trim(), &req.clinician_name, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "Invalid passcode or expired share link".to_string(),
        ))?;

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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(json!(sess)))
}

// ---- Phase 2-4 Endpoints: Clinician & Patient JWT, OAuth 2.1 PKCE, SMART, IPS, Validator, Ambient, Rails, Crypto-Shred, Pilot ----

#[derive(Deserialize)]
struct ClinicianLoginReq {
    clinician_id: String,
    passcode: String,
}

async fn clinician_login_handler(
    State(state): State<AppState>,
    Json(req): Json<ClinicianLoginReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let cid = req.clinician_id.trim();
    if cid.is_empty() || req.passcode.trim().is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid clinician credentials".to_string(),
        ));
    }
    let acct = state
        .store
        .verify_user_account(cid, "clinician", req.passcode.trim())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "Invalid clinician credentials".to_string(),
        ))?;
    let now = Utc::now();
    let npi = acct.npi.unwrap_or_default();
    let display_name = acct.display_name;
    let token = issue_clinician_token(
        &acct.user_id,
        &display_name,
        &npi,
        "attending_physician",
        &state.jwt_secret,
        now,
        12,
    );
    Ok(Json(json!({
        "access_token": token,
        "token_type": "Bearer",
        "clinician_id": acct.user_id,
        "display_name": display_name,
        "npi": npi
    })))
}

#[derive(Deserialize)]
struct PatientLoginReq {
    patient_id: String,
    passcode: String,
}

async fn patient_login_handler(
    State(state): State<AppState>,
    Json(req): Json<PatientLoginReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let pid = req.patient_id.trim();
    if pid.is_empty() || req.passcode.trim().is_empty() {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid patient credentials".to_string(),
        ));
    }
    let acct = state
        .store
        .verify_user_account(pid, "patient", req.passcode.trim())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "Invalid patient credentials".to_string(),
        ))?;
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
        return Json(json!({ "enabled": false, "clinicians": [], "patients": [] }));
    }
    let patients = state.store.list_patients().unwrap_or_default();
    Json(json!({
        "enabled": true,
        "clinicians": [
            { "clinician_id": "clinician-demo-1", "display_name": "Dr. Elena Rostova, MD", "npi": "1234567890" }
        ],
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
) -> Result<Response, (StatusCode, String)> {
    if q.response_type.as_deref() != Some("code") {
        return Err((
            StatusCode::BAD_REQUEST,
            "Unsupported response_type; expected 'code'".to_string(),
        ));
    }
    if q.code_challenge_method.as_deref() != Some("S256") {
        return Err((
            StatusCode::BAD_REQUEST,
            "OAuth 2.1 requires code_challenge_method=S256".to_string(),
        ));
    }
    if q.code_challenge.trim().len() < 43 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid PKCE code_challenge".to_string(),
        ));
    }
    let expected_aud = format!(
        "{}/mcp/patient",
        state.public_base_url.trim_end_matches('/')
    );
    if q.resource.trim_end_matches('/') != expected_aud {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Invalid resource audience; expected {}", expected_aud),
        ));
    }

    // Verify client_id & redirect_uri BEFORE performing any redirect (prevents open redirect).
    let verified = resolve_oauth_client(&q.client_id, &q.redirect_uri, &state.ssrf_policy())
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
    let mut resp = Response::new(axum::body::Body::empty());
    *resp.status_mut() = StatusCode::FOUND;
    resp.headers_mut().insert(
        axum::http::header::LOCATION,
        HeaderValue::from_str(&target)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?,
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
) -> Result<Response, (StatusCode, String)> {
    let verified: VerifiedOAuthClient =
        resolve_oauth_client(&q.client_id, &q.redirect_uri, &state.ssrf_policy())
            .await
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let bearer = extract_bearer(&headers).ok_or((
        StatusCode::UNAUTHORIZED,
        "Authenticated patient Bearer token required for /oauth/authorize".to_string(),
    ))?;
    let claims = verify_patient_token(bearer, &state.jwt_secret, Utc::now())
        .map_err(|e| (StatusCode::UNAUTHORIZED, e))?;
    if !req.patient_id.trim().is_empty() && req.patient_id != claims.sub {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot authorize OAuth grant for another patient".to_string(),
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
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        req.client_name = verified.client_name.clone();
        Some(verified)
    } else {
        None
    };

    if req.decision.as_deref() == Some("deny") {
        let Some(verified) = browser_client else {
            return Err((
                StatusCode::BAD_REQUEST,
                "Consent denial requires verified client_id and redirect_uri".to_string(),
            ));
        };
        let mut params: Vec<(&str, &str)> = vec![("error", "access_denied"), ("iss", &issuer)];
        if let Some(st) = req.state.as_deref().filter(|s| !s.is_empty()) {
            params.push(("state", st));
        }
        let redirect_to = append_query_params(&verified.redirect_uri, &params)
            .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        return Ok(Json(json!({
            "status": "denied",
            "iss": issuer,
            "redirect_to": redirect_to
        })));
    }

    let state_param = req.state.clone();
    let rec = issue_pkce_auth_code(&state.store, req, &expected_aud, Utc::now())
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    if let Some(verified) = browser_client {
        let mut params: Vec<(&str, &str)> = vec![("code", &rec.code), ("iss", &issuer)];
        if let Some(st) = state_param.as_deref().filter(|s| !s.is_empty()) {
            params.push(("state", st));
        }
        let redirect_to = append_query_params(&verified.redirect_uri, &params)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e))?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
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
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let policy = state.ssrf_policy();
    let well_known_url = format!("{}/.well-known/smart-configuration", iss);
    let smart_val = ssrf::fetch_json_bounded(&well_known_url, &policy, 32 * 1024)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("SMART discovery failed: {}", e),
            )
        })?;
    let smart_cfg: SmartConfiguration = serde_json::from_value(smart_val).map_err(|e| {
        (
            StatusCode::BAD_GATEWAY,
            format!("Invalid smart-configuration JSON: {}", e),
        )
    })?;

    if !smart_cfg
        .code_challenge_methods_supported
        .iter()
        .any(|m| m == "S256")
    {
        return Err((
            StatusCode::BAD_GATEWAY,
            "SMART server does not advertise S256 PKCE support".to_string(),
        ));
    }
    if let Some(cfg_iss) = &smart_cfg.issuer
        && cfg_iss.trim_end_matches('/') != iss
    {
        return Err((
            StatusCode::BAD_GATEWAY,
            "SMART smart-configuration issuer mismatch".to_string(),
        ));
    }
    ssrf::validate_and_resolve_url(&smart_cfg.authorization_endpoint, &policy)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("Invalid SMART authorization_endpoint: {}", e),
            )
        })?;
    ssrf::validate_and_resolve_url(&smart_cfg.token_endpoint, &policy)
        .await
        .map_err(|e| {
            (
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Response, (StatusCode, String)> {
    let Some(code) = q.code.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Missing authorization code".to_string(),
        ));
    };
    let Some(st) = q.state.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Err((
            StatusCode::BAD_REQUEST,
            "Missing state parameter".to_string(),
        ));
    };
    let now = Utc::now();
    let Some(rec) = state
        .store
        .consume_smart_launch_state(st, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
    else {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid, expired, or already-used SMART state".to_string(),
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
        (
            StatusCode::BAD_GATEWAY,
            format!("SMART token exchange failed: {}", e),
        )
    })?;

    let access_token = token_val
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or((
            StatusCode::BAD_GATEWAY,
            "SMART token response missing access_token".to_string(),
        ))?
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
                (
                    StatusCode::BAD_GATEWAY,
                    format!("SMART FHIR sync failed: {}", e),
                )
            })?;
        let mut refs = Vec::new();
        for env in &envs {
            state
                .store
                .upsert_envelope(env)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let now = Utc::now();
    let (actor, policy, _) = resolve_clinician_or_share_policy(&state, &id, &headers).await?;
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let snap = authorize_snapshot(&id, actor.clone(), &policy, raw, &state.lexicon, now)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let user = require_patient_or_clinician_jwt(&state, &headers, &id)?;
    let (derived_tier, actor_kind, actor_id, default_src) = match &user {
        AuthenticatedUser::Clinician(c) => (
            TrustTier::ClinicianVerifiedEhr,
            "clinician",
            c.sub.as_str(),
            "clinician-ips-import",
        ),
        AuthenticatedUser::Patient(p) => (
            TrustTier::PatientSelfReported,
            "patient_owner",
            p.sub.as_str(),
            "ips-import",
        ),
    };
    let resources = extract_ips_entries(&req.bundle).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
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
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(
        json!({ "imported_ips_resources": imported, "trust_tier": derived_tier }),
    ))
}

async fn validate_fhir_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(raw): Json<Value>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _user = require_authenticated_user(&state, &headers)?;
    Ok(Json(json!(validate_us_core_resource(&raw))))
}

async fn remote_fhir_status_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _claims = require_clinician_jwt(&state, &headers)?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Some(rf) = &state.remote_fhir else {
        return Err((
            StatusCode::BAD_REQUEST,
            "NEXTEHR_FHIR_BASE_URL not configured".to_string(),
        ));
    };
    let now = Utc::now();
    let envs = rf
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
    let mut refs = Vec::new();
    for env in &envs {
        state
            .store
            .upsert_envelope(env)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<CommitOutcome>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Some(rf) = &state.remote_fhir else {
        return Err((
            StatusCode::BAD_REQUEST,
            "NEXTEHR_FHIR_BASE_URL not configured".to_string(),
        ));
    };
    let now = Utc::now();
    let clinician = auth_mint_human_clinician_capability(&claims.sub, &claims.display_name, now)
        .map_err(|e| (StatusCode::UNAUTHORIZED, e.to_string()))?;
    let mut prop = state
        .store
        .get_proposal(&proposal_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((
            StatusCode::NOT_FOUND,
            format!("Proposal {} not found", proposal_id),
        ))?;

    let claim_intent_id = format!("claim-{}", Uuid::new_v4());
    let claimed = state
        .store
        .claim_proposal_for_remote_commit(&proposal_id, &claim_intent_id, now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !claimed {
        return Err((
            StatusCode::CONFLICT,
            "Proposal is already claimed, in-flight, or finalized".to_string(),
        ));
    }

    let live_raw = match rf.fetch_patient_envelopes(&prop.patient_id).await {
        Ok(r) => r,
        Err(e) => {
            let _ = state.store.release_remote_commit_claim(&proposal_id);
            return Err((StatusCode::BAD_GATEWAY, e.to_string()));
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
            return Err((StatusCode::FORBIDDEN, e.to_string()));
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
                GateError::StaleReadSet => (StatusCode::CONFLICT, e.to_string()),
                GateError::ConfirmationRequired | GateError::BlockOverrideRequired => {
                    (StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
                }
                GateError::AlreadyFinalized | GateError::ProposalExpired => {
                    (StatusCode::CONFLICT, e.to_string())
                }
                other => (StatusCode::BAD_REQUEST, other.to_string()),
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
        state
            .store
            .save_proposal(&prop)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Json<AmbientExtraction>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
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
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let snap = authorize_snapshot(
        &req.patient_id,
        actor,
        &PolicyMode::FullClinician,
        raw,
        &state.lexicon,
        now,
    )
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    if req.pharmacy_ncpdp.trim().len() < 7
        || !req
            .pharmacy_ncpdp
            .trim()
            .chars()
            .all(|c| c.is_ascii_digit())
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid pharmacy NCPDP identifier (expected 7+ numeric digits)".to_string(),
        ));
    }
    let prop = state
        .store
        .get_proposal(&req.proposal_id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "Proposal not found".to_string()))?;
    let now = Utc::now();

    let claimed = state
        .store
        .claim_erx_transmission(&req.proposal_id, req.pharmacy_ncpdp.trim(), now)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if !claimed {
        return Err((
            StatusCode::CONFLICT,
            "eRx order already transmitted or in flight (replay rejected)".to_string(),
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
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            r
        }
        Err(e) => {
            let _ = state.store.release_erx_transmission(&req.proposal_id);
            return Err(match e {
                RailError::UnsignedProposalRejected(_) => {
                    (StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
                }
                other => (StatusCode::BAD_REQUEST, other.to_string()),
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
) -> Result<Json<Value>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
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
        .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!(res)))
}

async fn pull_external_records_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let user = require_patient_or_clinician_jwt(&state, &headers, &id)?;
    let (actor_kind, actor_id) = match &user {
        AuthenticatedUser::Clinician(c) => ("clinician", c.sub.as_str()),
        AuthenticatedUser::Patient(p) => ("patient_owner", p.sub.as_str()),
    };
    let now = Utc::now();
    let pulled = if let Some(rf) = &state.remote_fhir {
        rf.fetch_patient_envelopes(&id)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?
    } else if state.data_class == DataClass::LivePhi {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "Live HIE/FHIR pull adapter not configured in live_phi mode".to_string(),
        ));
    } else {
        state
            .hie_rail
            .pull_external_records(&id, now)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, e.to_string()))?
    };
    let mut refs = Vec::new();
    for env in &pulled {
        state
            .store
            .upsert_envelope(env)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({
        "pulled_count": pulled.len(),
        "resource_refs": refs
    })))
}

async fn shred_patient_vault_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let now = Utc::now();
    state
        .store
        .shred_patient_vault(&id, now)
        .map_err(|e| match e {
            StoreError::PatientNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;
    Ok(Json(json!({
        "shredded": true,
        "patient_id": id,
        "audit_chain_preserved": state.store.verify_audit_chain().is_ok()
    })))
}

async fn audit_anchor_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _claims = require_clinician_jwt(&state, &headers)?;
    state
        .store
        .export_audit_anchor(Utc::now())
        .map(|a| Json(json!(a)))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn pilot_dashboard_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, String)> {
    let _claims = require_clinician_jwt(&state, &headers)?;
    pilot::dashboard(&state.store)
        .map(|d| Json(json!(d)))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn pilot_feedback_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(mut req): Json<SubmitPilotFeedbackReq>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    req.clinician_id = claims.sub;
    pilot::save_feedback(&state.store, req)
        .map(|r| Json(json!(r)))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

// ============================================================================
// NextEHR v0.9.0 — Modern EHR Clinical & Regulatory HTTP Handlers
// ============================================================================

const PATIENT_MSG_EMERGENCY_DISCLAIMER: &str = "In Basket messages are for non-urgent outpatient care only and are not monitored 24/7. If you are experiencing a medical emergency (such as chest pain, severe shortness of breath, stroke symptoms, or crisis), call 911 or 988 immediately.";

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
) -> Result<Json<InBasketListResponse>, (StatusCode, String)> {
    let _claims = require_clinician_jwt(&state, &headers)?;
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
                return Err((
                    StatusCode::BAD_REQUEST,
                    "status must be 'unread', 'acknowledged', or 'resolved'".to_string(),
                ));
            }
        },
    };

    let all_items = state
        .store
        .list_inbasket_items(patient_filter, None)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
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
    payload: Result<Json<CreateInBasketReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<InBasketItem>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let patient_id = req
        .patient_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "patient_id is required".to_string(),
            )
        })?;
    let category = req
        .category
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "category is required".to_string()))?;
    let subject = req
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "subject must be 2-140 characters".to_string(),
            )
        })?;
    if !(2..=140).contains(&subject.chars().count()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "subject must be 2-140 characters".to_string(),
        ));
    }
    let body = req
        .body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "body must be 2-2000 characters".to_string(),
            )
        })?;
    if !(2..=2000).contains(&body.chars().count()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "body must be 2-2000 characters".to_string(),
        ));
    }

    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(patient_id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        lexicon_version: "nextehr-redflag-lexicon-v0.9.0".to_string(),
    };

    state
        .store
        .save_inbasket_item(
            &item,
            Some(("clinician", &claims.sub, "CLINICIAN_INBASKET_CREATED")),
            now,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
    payload: Result<Json<InBasketActionReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<InBasketActionResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let action = req
        .action
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "action must be 'acknowledge', 'reply', 'resolve', or 'stage_refill'".to_string(),
            )
        })?
        .to_ascii_lowercase();
    if !matches!(
        action.as_str(),
        "acknowledge" | "reply" | "resolve" | "stage_refill"
    ) {
        return Err((
            StatusCode::BAD_REQUEST,
            "action must be 'acknowledge', 'reply', 'resolve', or 'stage_refill'".to_string(),
        ));
    }

    let note_trimmed = req.note.as_deref().map(str::trim).filter(|s| !s.is_empty());
    if let Some(n) = note_trimmed
        && n.chars().count() > 500
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "note must be at most 500 characters".to_string(),
        ));
    }

    let mut item = state
        .store
        .get_inbasket_item(&item_id)
        .map_err(|e| match e {
            StoreError::PatientNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?
        .ok_or_else(|| {
            (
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
                    (
                        StatusCode::BAD_REQUEST,
                        "reply_body must be 2-2000 characters when action is 'reply'".to_string(),
                    )
                })?;
            if !(2..=2000).contains(&reply_body.chars().count()) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "reply_body must be 2-2000 characters".to_string(),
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
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Critical stat lab result requires acknowledgment or clinical sign-off note before resolving".to_string(),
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
                return Err((
                    StatusCode::BAD_REQUEST,
                    "stage_refill is only valid on rx_refill In Basket items".to_string(),
                ));
            }
            let cand = item.refill_candidate.clone().ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "rx_refill item is missing refill_candidate payload".to_string(),
                )
            })?;
            let live_raw = state
                .store
                .fetch_patient_envelopes(&item.patient_id)
                .await
                .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
            .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
            state
                .store
                .save_proposal(&prop)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Json<PatientMessagesResponse>, (StatusCode, String)> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let messages = state
        .store
        .list_patient_messages(&id)
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    payload: Result<Json<SendPatientMessageReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<SendPatientMessageResponse>, (StatusCode, String)> {
    let _claims = require_patient_jwt(&state, &headers, &id)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let subject = req
        .subject
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "subject must be 2-140 characters".to_string(),
            )
        })?;
    if !(2..=140).contains(&subject.chars().count()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "subject must be 2-140 characters".to_string(),
        ));
    }
    let body = req
        .body
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "body must be 2-2000 characters".to_string(),
            )
        })?;
    if !(2..=2000).contains(&body.chars().count()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "body must be 2-2000 characters".to_string(),
        ));
    }

    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        lexicon_version: "nextehr-redflag-lexicon-v0.9.0".to_string(),
    };

    state
        .store
        .save_inbasket_item(
            &item,
            Some(("patient_owner", &id, "PATIENT_INBASKET_MESSAGE_SENT")),
            now,
        )
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
    payload: Result<Json<UpdateMedicationStatusReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<MedicationStatusWriteResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let target_status = req
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "status ('stopped' or 'on-hold') is required".to_string(),
            )
        })?
        .to_ascii_lowercase();
    if target_status == "active" {
        return Err((
            StatusCode::BAD_REQUEST,
            "Resuming a stopped or held medication must be staged as a new order proposal through the safety write gate".to_string(),
        ));
    }
    if !matches!(target_status.as_str(), "stopped" | "on-hold") {
        return Err((
            StatusCode::BAD_REQUEST,
            "status must be 'stopped' or 'on-hold'".to_string(),
        ));
    }

    let reason = req
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "reason must be 4-300 characters".to_string(),
            )
        })?;
    if !(4..=300).contains(&reason.chars().count()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "reason must be 4-300 characters".to_string(),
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
        return Err((
            StatusCode::BAD_REQUEST,
            "status_reason_code must be 6-18 ASCII digits".to_string(),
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
            return Err((
                StatusCode::BAD_REQUEST,
                "hold_resume_date must be YYYY-MM-DD".to_string(),
            ));
        }
        let parsed = NaiveDate::parse_from_str(hrd, "%Y-%m-%d").map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "hold_resume_date must be YYYY-MM-DD".to_string(),
            )
        })?;
        if parsed < now.date_naive() {
            return Err((
                StatusCode::BAD_REQUEST,
                "hold_resume_date cannot be in the past".to_string(),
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
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        return Err((StatusCode::UNPROCESSABLE_ENTITY, err_body));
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
                (StatusCode::NOT_FOUND, e.to_string())
            }
            MedicationLifecycleError::StaleReadSet(_) => (StatusCode::CONFLICT, e.to_string()),
            MedicationLifecycleError::InvalidTransition(_) => {
                (StatusCode::BAD_REQUEST, e.to_string())
            }
            MedicationLifecycleError::Backend(_) => {
                (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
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
) -> Result<Json<Vec<OrderSetDefinition>>, (StatusCode, String)> {
    let _claims = require_clinician_jwt(&state, &headers)?;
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
    payload: Result<Json<CreateServiceRequestsReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<ClinicalWriteResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    if req.orders.is_empty() || req.orders.len() > 20 {
        return Err((
            StatusCode::BAD_REQUEST,
            "orders must contain 1 to 20 ServiceRequest items".to_string(),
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
        return Err((
            StatusCode::BAD_REQUEST,
            "order_set_id must be at most 64 characters".to_string(),
        ));
    }

    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
                (
                    StatusCode::BAD_REQUEST,
                    "category ('laboratory', 'imaging', 'referral', or 'procedure') is required"
                        .to_string(),
                )
            })?
            .to_ascii_lowercase();
        if !matches!(
            category.as_str(),
            "laboratory" | "imaging" | "referral" | "procedure"
        ) {
            return Err((
                StatusCode::BAD_REQUEST,
                "category must be 'laboratory', 'imaging', 'referral', or 'procedure'".to_string(),
            ));
        }

        let display = item
            .display
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                (
                    StatusCode::BAD_REQUEST,
                    "display must be 2-160 characters".to_string(),
                )
            })?;
        if !(2..=160).contains(&display.chars().count()) {
            return Err((
                StatusCode::BAD_REQUEST,
                "display must be 2-160 characters".to_string(),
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
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "priority must be 'routine', 'urgent', or 'stat'".to_string(),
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
            return Err((
                StatusCode::BAD_REQUEST,
                "code must be at most 40 characters".to_string(),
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
            return Err((
                StatusCode::BAD_REQUEST,
                "reason_text must be at most 300 characters".to_string(),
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
                return Err((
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
            return Err((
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
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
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
        .map_err(|e| match e {
            StoreError::PatientNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;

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
    payload: Result<Json<RecordImmunizationReq>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<ClinicalWriteResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let Json(req) =
        payload.map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid JSON body: {}", e)))?;

    let vaccine_display = req
        .vaccine_display
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                "vaccine_display must be 2-160 characters".to_string(),
            )
        })?;
    if !(2..=160).contains(&vaccine_display.chars().count()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "vaccine_display must be 2-160 characters".to_string(),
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
        return Err((
            StatusCode::BAD_REQUEST,
            "cvx_code must be 1-5 ASCII digits".to_string(),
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
            return Err((
                StatusCode::BAD_REQUEST,
                "occurrence_date must be YYYY-MM-DD".to_string(),
            ));
        }
        let parsed = NaiveDate::parse_from_str(od, "%Y-%m-%d").map_err(|_| {
            (
                StatusCode::BAD_REQUEST,
                "occurrence_date must be YYYY-MM-DD".to_string(),
            )
        })?;
        if parsed > now.date_naive() {
            return Err((
                StatusCode::BAD_REQUEST,
                "occurrence_date cannot be in the future".to_string(),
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
        return Err((
            StatusCode::BAD_REQUEST,
            "lot_number must be at most 40 characters".to_string(),
        ));
    }

    state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;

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
        return Err((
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
    .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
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
        .map_err(|e| match e {
            StoreError::PatientNotFound(_) => (StatusCode::NOT_FOUND, e.to_string()),
            other => (StatusCode::INTERNAL_SERVER_ERROR, other.to_string()),
        })?;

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
) -> Result<Json<ClinicalScoresResponse>, (StatusCode, String)> {
    let now = Utc::now();
    let (actor, policy, _) = resolve_clinician_or_share_policy(&state, &id, &headers).await?;
    let (raw, compile_time) = if let Some(as_of_s) = q.as_of {
        let dt = DateTime::parse_from_rfc3339(&as_of_s)
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid as_of timestamp: {}", e),
                )
            })?
            .with_timezone(&Utc);
        let envs = state
            .store
            .fetch_envelopes_as_of(&id, dt)
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
        (envs, dt)
    } else {
        let envs = state
            .store
            .fetch_patient_envelopes(&id)
            .await
            .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(scores))
}

async fn coding_preview_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<CodingPreviewResponse>, (StatusCode, String)> {
    let claims = require_clinician_jwt(&state, &headers)?;
    let now = Utc::now();
    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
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
    .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);
    let safety = evaluate_chart_read_side(&chart, &state.lexicon, now);
    let proposals = state
        .store
        .list_proposals_for_patient(&id)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Json(preview))
}

async fn handoff_summary_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response, (StatusCode, String)> {
    let now = Utc::now();
    let (actor, policy, restricted) =
        resolve_clinician_or_share_policy(&state, &id, &headers).await?;
    let audience = match &actor {
        ActorRole::Clinician { .. } => HandoffAudience::Clinician,
        ActorRole::DoctorShareClinician { .. } => HandoffAudience::ClinicianShare,
        ActorRole::PatientOwner { .. } => HandoffAudience::Patient,
        ActorRole::ExternalMcpAgent { .. } => {
            return Err((
                StatusCode::FORBIDDEN,
                "External MCP token not permitted on handoff-summary endpoint".to_string(),
            ));
        }
    };

    let raw = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(|e| (StatusCode::NOT_FOUND, e.to_string()))?;
    let snap = authorize_snapshot(&id, actor.clone(), &policy, raw, &state.lexicon, now)
        .map_err(|e| (StatusCode::FORBIDDEN, e.to_string()))?;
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
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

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
) -> Result<Json<Hti1DsiAttributesResponse>, (StatusCode, String)> {
    let _user = require_authenticated_user(&state, &headers)?;
    let attrs = hti1_dsi_attributes(
        &state.lexicon.manifest(),
        POLICY_ENGINE_VERSION,
        state.llm.name(),
        state.llm.is_baa_eligible(),
        state.data_class,
    );
    Ok(Json(attrs))
}
