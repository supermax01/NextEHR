use crate::auth::{ClinicianClaims, verify_clinician_token};
use crate::fhir_http::HttpFhirStore;
use crate::store::SqliteFhirStore;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use chrono::{DateTime, Utc};
use nextehr_core::compiler::{CompiledChart, compile_chart};
use nextehr_core::consent::{
    ActorRole, AuthorizedSnapshot, ConsentGrant, PolicyMode, authorize_snapshot,
};
use nextehr_core::fhir::{ClinicalReadStore, StoredResourceEnvelope, sha256_hex};
use nextehr_core::ips::{CountryPack, generate_ips_bundle};
use nextehr_core::lexicon::ClinicalLexicon;
use nextehr_core::redacted::DataClass;
use nextehr_core::trust::TrustTier;
use nextehr_safety::rules::{
    DraftOrderCandidate, evaluate_chart_read_side, evaluate_order_proposal,
};
use rmcp::handler::server::common::Extension;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{Implementation, ServerCapabilities, ServerConfig};
use rmcp::{ErrorData as McpError, ServerHandler, tool, tool_handler, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;
use uuid::Uuid;

#[derive(Clone)]
pub struct VerifiedMcpGrant(pub ConsentGrant);

#[derive(Clone)]
pub struct PatientMcpState {
    pub store: SqliteFhirStore,
    pub lexicon: Arc<ClinicalLexicon>,
    pub public_base_url: String,
}

/// Live Policy Decision Point (PDP) middleware executed on EVERY request to `/mcp/patient`.
/// Enforces:
/// 1. Strict `Origin` validation (blocks untrusted cross-origin browser requests).
/// 2. Live Bearer token lookup against `consent_grants` (instant 1-click revocation).
fn unauthorized_mcp_response() -> Response {
    let mut resp = Response::new(axum::body::Body::from("Unauthorized"));
    *resp.status_mut() = StatusCode::UNAUTHORIZED;
    resp.headers_mut().insert(
        "WWW-Authenticate",
        http::HeaderValue::from_static(
            r#"Bearer realm="nextehr-mcp", resource_metadata="/.well-known/oauth-protected-resource""#,
        ),
    );
    resp
}

fn validate_mcp_origin(headers: &HeaderMap, public_base_url: &str) -> Result<(), StatusCode> {
    if let Some(origin) = headers.get("origin").and_then(|v| v.to_str().ok()) {
        let configured_origin = reqwest::Url::parse(public_base_url)
            .ok()
            .map(|u| u.origin().ascii_serialization());
        let allowed = matches!(
            origin,
            "http://localhost:5173"
                | "http://127.0.0.1:5173"
                | "http://localhost:8080"
                | "http://127.0.0.1:8080"
                | "https://localhost:5173"
                | "https://127.0.0.1:5173"
                | "https://localhost:8080"
                | "https://127.0.0.1:8080"
        ) || configured_origin.as_deref() == Some(origin);
        if !allowed {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    Ok(())
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
}

pub async fn mcp_pdp_middleware(
    State(state): State<PatientMcpState>,
    headers: HeaderMap,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    validate_mcp_origin(&headers, &state.public_base_url)?;

    let Some(token) = extract_bearer_token(&headers) else {
        return Ok(unauthorized_mcp_response());
    };

    let Some(grant) = state
        .store
        .lookup_active_grant_by_token(token, Utc::now())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    else {
        return Ok(unauthorized_mcp_response());
    };

    request.extensions_mut().insert(VerifiedMcpGrant(grant));
    Ok(next.run(request).await)
}

#[derive(Clone)]
pub struct PatientMcpServer {
    pub state: PatientMcpState,
    pub tool_router: ToolRouter<Self>,
}

impl PatientMcpServer {
    pub fn new(state: PatientMcpState) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }

    async fn compile_authorized(
        &self,
        parts: &http::request::Parts,
        action: &str,
    ) -> Result<(ConsentGrant, CompiledChart), McpError> {
        let (grant, _snap, compiled) = self.compile_authorized_with_snapshot(parts, action).await?;
        Ok((grant, compiled))
    }

    async fn compile_authorized_with_snapshot(
        &self,
        parts: &http::request::Parts,
        action: &str,
    ) -> Result<(ConsentGrant, AuthorizedSnapshot, CompiledChart), McpError> {
        let grant = parts
            .extensions
            .get::<VerifiedMcpGrant>()
            .ok_or_else(|| McpError::invalid_request("Missing verified consent grant", None))?
            .0
            .clone();

        // Double-check live revocation right before reading envelopes
        let now = Utc::now();
        let active_grants = self
            .state
            .store
            .list_grants_for_patient(&grant.patient_id)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        let live_grant = active_grants
            .into_iter()
            .find(|g| g.grant_id == grant.grant_id && g.is_active(now))
            .ok_or_else(|| McpError::invalid_request("Consent grant revoked or expired", None))?;

        let raw_envs = self
            .state
            .store
            .fetch_patient_envelopes(&live_grant.patient_id)
            .await
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        let actor = ActorRole::ExternalMcpAgent {
            grant_id: live_grant.grant_id.clone(),
            client_name: live_grant.client_name.clone(),
        };
        let policy = PolicyMode::ConsentFilteredGrant(live_grant.clone());
        let snapshot = authorize_snapshot(
            &live_grant.patient_id,
            actor,
            &policy,
            raw_envs,
            &self.state.lexicon,
            now,
        )
        .map_err(|e| McpError::invalid_request(e.to_string(), None))?;

        let compiled = compile_chart(&snapshot, &self.state.lexicon, now);

        self.state
            .store
            .append_audit_event(
                &live_grant.patient_id,
                "external_mcp_agent",
                &live_grant.client_name,
                action,
                vec![format!("Grant/{}", live_grant.grant_id)],
                &compiled.safety_readset_sha256,
                now,
            )
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        Ok((live_grant, snapshot, compiled))
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct CheckMedicationSafetyInput {
    /// Medication name (e.g. "Amoxicillin 500 MG", "Percocet 5/325 MG")
    pub medication_name: String,
    /// Optional RxNorm concept code
    pub rxnorm_code: Option<String>,
    /// Optional single-dose amount in mg
    pub dose_mg: Option<f64>,
    /// Optional daily frequency (e.g. 2.0 for BID)
    pub daily_frequency: Option<f64>,
}

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct IpsSummaryInput {
    /// Target country profile pack: "us_core" (default), "india_abdm", or "eu_ehds"
    pub pack: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema, Default)]
pub struct LabFilterInput {
    /// Optional analyte name or LOINC code filter (e.g. "creatinine", "4548-4")
    pub query: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct LogPatientObservationInput {
    /// LOINC code (e.g. "8480-6" for Systolic BP, "29463-7" for Body Weight, "2160-0" for Creatinine)
    pub loinc_code: String,
    /// Display name of the measurement
    pub display: String,
    /// Numeric value
    pub value: f64,
    /// UCUM unit (e.g. "mmHg", "kg", "mg/dL")
    pub unit: String,
    /// Optional patient-supplied note
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
struct McpSummaryOut {
    patient_name: String,
    completeness: nextehr_core::consent::ChartCompleteness,
    notices: Vec<nextehr_core::consent::DisclosureNotice>,
    allergies: Vec<nextehr_core::compiler::CompiledAllergy>,
    conditions: Vec<nextehr_core::compiler::CompiledCondition>,
    active_medications: Vec<nextehr_core::compiler::CompiledMedication>,
    latest_labs: Vec<nextehr_core::compiler::CompiledLabTrend>,
}

#[tool_router]
impl PatientMcpServer {
    #[tool(
        name = "get_health_summary",
        description = "Read the patient's consent-filtered health summary (conditions, allergies, permitted medications, and normalized lab trends with provenance)."
    )]
    async fn get_health_summary(
        &self,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Result<String, McpError> {
        let (_grant, chart) = self
            .compile_authorized(&parts, "MCP_READ_HEALTH_SUMMARY")
            .await?;
        let out = McpSummaryOut {
            patient_name: chart.safety_banner.patient_name,
            completeness: chart.completeness,
            notices: chart.notices,
            allergies: chart.safety_banner.allergies,
            conditions: chart.conditions,
            active_medications: chart.active_medications,
            latest_labs: chart.lab_trends,
        };
        Ok(serde_json::to_string_pretty(&out).unwrap_or_default())
    }

    #[tool(
        name = "get_lab_trends",
        description = "Read UCUM-normalized laboratory and vital sign trends filtered by patient consent."
    )]
    async fn get_lab_trends(
        &self,
        Extension(parts): Extension<http::request::Parts>,
        Parameters(filter): Parameters<LabFilterInput>,
    ) -> Result<String, McpError> {
        let (_grant, chart) = self
            .compile_authorized(&parts, "MCP_READ_LAB_TRENDS")
            .await?;
        let q = filter.query.unwrap_or_default().to_lowercase();
        let trends: Vec<_> = chart
            .lab_trends
            .into_iter()
            .filter(|t| {
                q.is_empty()
                    || t.display.to_lowercase().contains(&q)
                    || t.loinc.to_lowercase().contains(&q)
            })
            .collect();
        Ok(serde_json::to_string_pretty(&json!({
            "completeness": chart.completeness,
            "notices": chart.notices,
            "trends": trends
        }))
        .unwrap_or_default())
    }

    #[tool(
        name = "get_medications",
        description = "Read active and stopped medications permitted by the patient's consent grant."
    )]
    async fn get_medications(
        &self,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Result<String, McpError> {
        let (_grant, chart) = self
            .compile_authorized(&parts, "MCP_READ_MEDICATIONS")
            .await?;
        Ok(serde_json::to_string_pretty(&json!({
            "completeness": chart.completeness,
            "notices": chart.notices,
            "active_medications": chart.active_medications,
            "stopped_medications": chart.stopped_medications
        }))
        .unwrap_or_default())
    }

    #[tool(
        name = "get_visit_notes",
        description = "Read unstructured clinical documents/notes ONLY if explicitly permitted by the patient's consent grant."
    )]
    async fn get_visit_notes(
        &self,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Result<String, McpError> {
        let (grant, chart) = self
            .compile_authorized(&parts, "MCP_READ_VISIT_NOTES")
            .await?;
        if !grant.allow_unstructured_notes {
            return Err(McpError::invalid_request(
                "Unstructured clinical notes are disabled by the patient's ConsentGrant",
                None,
            ));
        }
        Ok(serde_json::to_string_pretty(&json!({
            "completeness": chart.completeness,
            "notices": chart.notices,
            "documents": chart.documents
        }))
        .unwrap_or_default())
    }

    #[tool(
        name = "log_patient_observation",
        description = "Log a patient-reported or external-agent observation. Tagged strictly as TrustTier::ExternalAgentLogged (never overwrites clinician EHR records or clears clinical safety denominators)."
    )]
    async fn log_patient_observation(
        &self,
        Extension(parts): Extension<http::request::Parts>,
        Parameters(input): Parameters<LogPatientObservationInput>,
    ) -> Result<String, McpError> {
        let grant = parts
            .extensions
            .get::<VerifiedMcpGrant>()
            .ok_or_else(|| McpError::invalid_request("Missing verified consent grant", None))?
            .0
            .clone();

        let now = Utc::now();
        let active_grants = self
            .state
            .store
            .list_grants_for_patient(&grant.patient_id)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        let live_grant = active_grants
            .into_iter()
            .find(|g| g.grant_id == grant.grant_id && g.is_active(now))
            .ok_or_else(|| McpError::invalid_request("Consent grant revoked or expired", None))?;

        if !live_grant.allow_patient_observation_write {
            return Err(McpError::invalid_request(
                "Patient observation write disabled on this ConsentGrant",
                None,
            ));
        }
        let obs_id = format!("obs-agent-{}", Uuid::new_v4());
        let mut raw = json!({
            "resourceType": "Observation",
            "id": obs_id,
            "status": "final",
            "code": {
                "coding": [{ "system": "http://loinc.org", "code": input.loinc_code, "display": input.display }],
                "text": input.display
            },
            "valueQuantity": {
                "value": input.value,
                "unit": input.unit
            },
            "effectiveDateTime": now.to_rfc3339()
        });
        if let Some(note_text) = input.note {
            raw.as_object_mut()
                .unwrap()
                .insert("note".to_string(), json!([{ "text": note_text }]));
        }

        let env = StoredResourceEnvelope::new(
            &live_grant.patient_id,
            format!("mcp-agent:{}", live_grant.client_name),
            TrustTier::ExternalAgentLogged,
            "v1",
            now,
            Some(now),
            raw,
        )
        .map_err(|e| McpError::invalid_request(e, None))?;

        self.state
            .store
            .upsert_envelope(&env)
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        self.state
            .store
            .append_audit_event(
                &live_grant.patient_id,
                "external_mcp_agent",
                &live_grant.client_name,
                "MCP_LOG_OBSERVATION",
                vec![format!("Observation/{}", obs_id)],
                &sha256_hex(env.content_sha256.as_bytes()),
                now,
            )
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        Ok(serde_json::to_string_pretty(&json!({
            "status": "logged",
            "resource_id": obs_id,
            "trust_tier": "external_agent_logged"
        }))
        .unwrap_or_default())
    }

    #[tool(
        name = "check_medication_safety",
        description = "Read-only deterministic safety evaluation for a candidate medication against the patient's consent-filtered chart (does not create orders or prescribe). Returns SafetyReport + PartialRecordWithheld notices."
    )]
    async fn check_medication_safety(
        &self,
        Extension(parts): Extension<http::request::Parts>,
        Parameters(input): Parameters<CheckMedicationSafetyInput>,
    ) -> Result<String, McpError> {
        let (_grant, chart) = self
            .compile_authorized(&parts, "MCP_CHECK_MEDICATION_SAFETY")
            .await?;
        let candidate = DraftOrderCandidate {
            medication_name: input.medication_name,
            rxnorm_code: input.rxnorm_code,
            dose_mg: input.dose_mg,
            daily_frequency: input.daily_frequency,
            sig: "Read-only MCP safety check".to_string(),
        };
        let report = evaluate_order_proposal(&candidate, &chart, &self.state.lexicon, Utc::now());
        Ok(serde_json::to_string_pretty(&json!({
            "disclaimer": "Informational safety check only (non-SaMD). Prescribing requires a verified clinician in NextEHR.",
            "completeness": chart.completeness,
            "notices": chart.notices,
            "safety_report": report
        }))
        .unwrap_or_default())
    }

    #[tool(
        name = "get_ips_summary",
        description = "Generate a consent-filtered HL7 International Patient Summary (ISO 27269) FHIR Document Bundle for portable care transitions."
    )]
    async fn get_ips_summary(
        &self,
        Extension(parts): Extension<http::request::Parts>,
        Parameters(input): Parameters<IpsSummaryInput>,
    ) -> Result<String, McpError> {
        let (_grant, snapshot, chart) = self
            .compile_authorized_with_snapshot(&parts, "MCP_EXPORT_IPS_SUMMARY")
            .await?;
        let pack = CountryPack::from_str_param(input.pack.as_deref().unwrap_or("us_core"));
        let bundle = generate_ips_bundle(&snapshot, &chart, pack);
        Ok(serde_json::to_string_pretty(&bundle).unwrap_or_default())
    }
}

#[tool_handler]
impl ServerHandler for PatientMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            Implementation::new("nextehr-patient-mcp", env!("CARGO_PKG_VERSION")),
        )
    }
}

#[derive(Clone)]
pub struct VerifiedClinicianMcp(pub ClinicianClaims);

#[derive(Clone)]
pub struct ClinicianMcpState {
    pub store: SqliteFhirStore,
    pub lexicon: Arc<ClinicalLexicon>,
    pub jwt_secret: Vec<u8>,
    pub public_base_url: String,
    pub data_class: DataClass,
}

/// Live Policy Decision Point (PDP) middleware executed on EVERY request to `/mcp/clinician`.
/// Enforces strict `Origin` checks and verifies a signed clinician JWT (rejecting missing,
/// invalid, expired, or patient-scoped JWTs with 401).
pub async fn clinician_mcp_pdp_middleware(
    State(state): State<ClinicianMcpState>,
    headers: HeaderMap,
    mut request: Request<axum::body::Body>,
    next: Next,
) -> Result<Response, StatusCode> {
    validate_mcp_origin(&headers, &state.public_base_url)?;

    let Some(token) = extract_bearer_token(&headers) else {
        return Ok(unauthorized_mcp_response());
    };

    let Ok(claims) = verify_clinician_token(token, &state.jwt_secret, Utc::now()) else {
        return Ok(unauthorized_mcp_response());
    };

    request
        .extensions_mut()
        .insert(VerifiedClinicianMcp(claims));
    Ok(next.run(request).await)
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct GetPatientChartInput {
    /// Target FHIR Patient resource ID
    pub patient_id: String,
    /// Optional bi-temporal RFC3339 timestamp for point-in-time chart reconstruction
    pub as_of: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EvaluateMedicationOrderInput {
    /// Target FHIR Patient resource ID
    pub patient_id: String,
    /// Medication name (e.g. "Amoxicillin 500 MG", "Warfarin 5 MG")
    pub medication_name: String,
    /// Optional RxNorm concept code
    pub rxnorm_code: Option<String>,
    /// Optional single-dose amount in mg
    pub dose_mg: Option<f64>,
    /// Optional daily frequency (e.g. 2.0 for BID)
    pub daily_frequency: Option<f64>,
}

/// Strictly read-only Clinician MCP Server (`/mcp/clinician`).
/// Exposes zero write or sign-off tools; prescribing and signing remain exclusively human-gated in NextEHR.
#[derive(Clone)]
pub struct ClinicianMcpServer {
    pub state: ClinicianMcpState,
    pub tool_router: ToolRouter<Self>,
}

impl ClinicianMcpServer {
    pub fn new(state: ClinicianMcpState) -> Self {
        Self {
            state,
            tool_router: Self::tool_router(),
        }
    }

    fn require_claims(parts: &http::request::Parts) -> Result<&ClinicianClaims, McpError> {
        parts
            .extensions
            .get::<VerifiedClinicianMcp>()
            .map(|v| &v.0)
            .ok_or_else(|| McpError::invalid_request("Missing verified clinician JWT", None))
    }

    async fn compile_clinician_chart(
        &self,
        claims: &ClinicianClaims,
        patient_id: &str,
        as_of: Option<&str>,
        action: &str,
    ) -> Result<CompiledChart, McpError> {
        let pid = patient_id.trim();
        if !HttpFhirStore::is_valid_fhir_id(pid) {
            return Err(McpError::invalid_request("Invalid patient_id", None));
        }

        let now = Utc::now();
        let (raw_envs, compile_time) = if let Some(as_of_s) = as_of {
            let dt = DateTime::parse_from_rfc3339(as_of_s)
                .map_err(|e| {
                    McpError::invalid_request(format!("Invalid as_of timestamp: {}", e), None)
                })?
                .with_timezone(&Utc);
            let envs = self
                .state
                .store
                .fetch_envelopes_as_of(pid, dt)
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            (envs, dt)
        } else {
            let envs = self
                .state
                .store
                .fetch_patient_envelopes(pid)
                .await
                .map_err(|e| McpError::internal_error(e.to_string(), None))?;
            (envs, now)
        };

        let actor = ActorRole::Clinician {
            clinician_id: claims.sub.clone(),
            display_name: claims.display_name.clone(),
        };
        let snapshot = authorize_snapshot(
            pid,
            actor,
            &PolicyMode::FullClinician,
            raw_envs,
            &self.state.lexicon,
            compile_time,
        )
        .map_err(|e| McpError::invalid_request(e.to_string(), None))?;

        let compiled = compile_chart(&snapshot, &self.state.lexicon, compile_time);
        self.state
            .store
            .append_audit_event(
                pid,
                "clinician",
                &claims.sub,
                action,
                vec![format!("Patient/{}", pid)],
                &compiled.safety_readset_sha256,
                now,
            )
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;

        Ok(compiled)
    }
}

#[tool_router]
impl ClinicianMcpServer {
    #[tool(
        name = "list_patients",
        description = "Read-only: list patients accessible in the NextEHR encrypted clinical store."
    )]
    async fn list_patients(
        &self,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Result<String, McpError> {
        let claims = Self::require_claims(&parts)?;
        let patients = self
            .state
            .store
            .list_patients()
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        let refs: Vec<String> = patients
            .iter()
            .map(|p| format!("Patient/{}", p.patient_id))
            .collect();
        self.state
            .store
            .append_audit_event(
                "SYSTEM",
                "clinician",
                &claims.sub,
                "CLINICIAN_MCP_LIST_PATIENTS",
                refs,
                &sha256_hex(format!("list_patients:{}", patients.len()).as_bytes()),
                Utc::now(),
            )
            .map_err(|e| McpError::internal_error(e.to_string(), None))?;
        Ok(serde_json::to_string_pretty(&json!({ "patients": patients })).unwrap_or_default())
    }

    #[tool(
        name = "get_patient_chart",
        description = "Read-only: compile and return a patient's deterministic clinical chart (with optional bi-temporal RFC3339 as_of snapshot) and read-side safety findings."
    )]
    async fn get_patient_chart(
        &self,
        Extension(parts): Extension<http::request::Parts>,
        Parameters(input): Parameters<GetPatientChartInput>,
    ) -> Result<String, McpError> {
        let claims = Self::require_claims(&parts)?;
        let chart = self
            .compile_clinician_chart(
                claims,
                &input.patient_id,
                input.as_of.as_deref(),
                "CLINICIAN_MCP_READ_CHART",
            )
            .await?;
        let safety_findings = evaluate_chart_read_side(&chart, &self.state.lexicon, chart.as_of);
        Ok(serde_json::to_string_pretty(&json!({
            "chart": chart,
            "safety_findings": safety_findings
        }))
        .unwrap_or_default())
    }

    #[tool(
        name = "evaluate_medication_order",
        description = "Read-only: evaluate a candidate medication order against the patient's compiled chart using deterministic safety rules. Does NOT propose, write, or prescribe orders."
    )]
    async fn evaluate_medication_order(
        &self,
        Extension(parts): Extension<http::request::Parts>,
        Parameters(input): Parameters<EvaluateMedicationOrderInput>,
    ) -> Result<String, McpError> {
        let claims = Self::require_claims(&parts)?;
        let chart = self
            .compile_clinician_chart(
                claims,
                &input.patient_id,
                None,
                "CLINICIAN_MCP_EVALUATE_ORDER",
            )
            .await?;
        let candidate = DraftOrderCandidate {
            medication_name: input.medication_name,
            rxnorm_code: input.rxnorm_code,
            dose_mg: input.dose_mg,
            daily_frequency: input.daily_frequency,
            sig: "Read-only Clinician MCP order evaluation".to_string(),
        };
        let report = evaluate_order_proposal(&candidate, &chart, &self.state.lexicon, Utc::now());
        Ok(serde_json::to_string_pretty(&json!({
            "disclaimer": "Informational deterministic safety check only (non-SaMD). No autonomous prescribing — creating, signing, and transmitting orders require verified human clinician sign-off in NextEHR.",
            "patient_id": input.patient_id,
            "safety_readset_sha256": chart.safety_readset_sha256,
            "safety_report": report
        }))
        .unwrap_or_default())
    }

    #[tool(
        name = "get_security_posture",
        description = "Read-only: inspect NextEHR security posture (version, data_class, active KEK ID, terminology manifest, and HMAC audit chain verification)."
    )]
    async fn get_security_posture(
        &self,
        Extension(parts): Extension<http::request::Parts>,
    ) -> Result<String, McpError> {
        let _claims = Self::require_claims(&parts)?;
        let (chain_valid, chain_len) = match self.state.store.verify_audit_chain() {
            Ok(len) => (true, len),
            Err(_) => (false, 0),
        };
        Ok(serde_json::to_string_pretty(&json!({
            "version": env!("CARGO_PKG_VERSION"),
            "data_class": self.state.data_class,
            "active_kek_id": self.state.store.active_kek_id(),
            "terminology_manifest": self.state.lexicon.manifest(),
            "audit_chain_valid": chain_valid,
            "audit_chain_length": chain_len,
        }))
        .unwrap_or_default())
    }
}

#[tool_handler]
impl ServerHandler for ClinicianMcpServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_server_info(
            Implementation::new("nextehr-clinician-mcp", env!("CARGO_PKG_VERSION")),
        )
    }
}
