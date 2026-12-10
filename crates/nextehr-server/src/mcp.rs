use crate::auth::{StaffClaims, clinician_mcp_audience, verify_clinician_mcp_token};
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
use nextehr_core::ehr_v10::{Permission, RbacDeniedBody, StaffRole};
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

#[derive(Debug, Clone)]
pub struct VerifiedClinicianMcp {
    pub claims: StaffClaims,
    pub role: StaffRole,
}

#[derive(Clone)]
pub struct ClinicianMcpState {
    pub store: SqliteFhirStore,
    pub lexicon: Arc<ClinicalLexicon>,
    pub jwt_secret: Vec<u8>,
    pub public_base_url: String,
    pub data_class: DataClass,
}

/// Canonical ordered list of `/mcp/clinician` read-only tools.
pub const ALL_CLINICIAN_MCP_TOOLS: [&str; 4] = [
    "list_patients",
    "get_patient_chart",
    "evaluate_medication_order",
    "get_security_posture",
];

/// Evaluates whether `role` is permitted to invoke `tool_name` on `/mcp/clinician` (`P1-13`):
/// - `list_patients` & `get_patient_chart`: require [`Permission::ViewClinicalChart`]
/// - `evaluate_medication_order`: require [`Permission::PrescribeMeds`]
/// - `get_security_posture`: require [`Permission::ManageAdmin`] OR [`StaffRole::Physician`]
pub fn clinician_mcp_tool_allowed(role: StaffRole, tool_name: &str) -> Result<(), Permission> {
    match tool_name {
        "list_patients" | "get_patient_chart" => {
            if role.has_permission(Permission::ViewClinicalChart) {
                Ok(())
            } else {
                Err(Permission::ViewClinicalChart)
            }
        }
        "evaluate_medication_order" => {
            if role.has_permission(Permission::PrescribeMeds) {
                Ok(())
            } else {
                Err(Permission::PrescribeMeds)
            }
        }
        "get_security_posture" => {
            if role.has_permission(Permission::ManageAdmin) || role == StaffRole::Physician {
                Ok(())
            } else {
                Err(Permission::ManageAdmin)
            }
        }
        _ => Err(Permission::ManageAdmin),
    }
}

/// Pure helper returning the `/mcp/clinician` tool names advertised and permitted for `role`.
pub fn clinician_mcp_tools_for_role(role: StaffRole) -> Vec<&'static str> {
    ALL_CLINICIAN_MCP_TOOLS
        .into_iter()
        .filter(|name| clinician_mcp_tool_allowed(role, name).is_ok())
        .collect()
}

/// Live Policy Decision Point (PDP) middleware executed on EVERY request to `/mcp/clinician`.
/// Enforces strict `Origin` checks and verifies a dedicated `/mcp/clinician` audience-bound JWT
/// (`aud == clinician_mcp_audience(&state.public_base_url)`), rejecting web session tokens
/// (`aud == "nextehr-clinician"`), patient JWTs, expired tokens, and missing/invalid tokens with 401.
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

    let expected_aud = clinician_mcp_audience(&state.public_base_url);
    let Ok((claims, role)) =
        verify_clinician_mcp_token(token, &state.jwt_secret, &expected_aud, Utc::now())
    else {
        return Ok(unauthorized_mcp_response());
    };

    request
        .extensions_mut()
        .insert(VerifiedClinicianMcp { claims, role });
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

    fn require_tool_access<'a>(
        parts: &'a http::request::Parts,
        tool_name: &str,
    ) -> Result<&'a VerifiedClinicianMcp, McpError> {
        let verified = parts
            .extensions
            .get::<VerifiedClinicianMcp>()
            .ok_or_else(|| {
                McpError::invalid_request("Missing verified clinician MCP token", None)
            })?;
        if let Err(required_perm) = clinician_mcp_tool_allowed(verified.role, tool_name) {
            let body = RbacDeniedBody::insufficient(required_perm, verified.role);
            return Err(McpError::invalid_request(
                format!(
                    "{}: tool '{}' requires '{}' (actor_role='{}')",
                    body.error,
                    tool_name,
                    required_perm.as_str(),
                    verified.role.as_str()
                ),
                serde_json::to_value(body).ok(),
            ));
        }
        Ok(verified)
    }

    async fn compile_clinician_chart(
        &self,
        verified: &VerifiedClinicianMcp,
        patient_id: &str,
        as_of: Option<&str>,
        action: &str,
    ) -> Result<CompiledChart, McpError> {
        let claims = &verified.claims;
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
                verified.role.as_str(),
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
        let verified = Self::require_tool_access(&parts, "list_patients")?;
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
                verified.role.as_str(),
                &verified.claims.sub,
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
        let verified = Self::require_tool_access(&parts, "get_patient_chart")?;
        let chart = self
            .compile_clinician_chart(
                verified,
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
        let verified = Self::require_tool_access(&parts, "evaluate_medication_order")?;
        let chart = self
            .compile_clinician_chart(
                verified,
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
        let _verified = Self::require_tool_access(&parts, "get_security_posture")?;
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

    async fn list_tools(
        &self,
        _request: Option<rmcp::model::PaginatedRequestParams>,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, McpError> {
        let verified = context
            .extensions
            .get::<http::request::Parts>()
            .and_then(|parts| parts.extensions.get::<VerifiedClinicianMcp>())
            .ok_or_else(|| {
                McpError::invalid_request("Missing verified clinician MCP token", None)
            })?;
        let allowed = clinician_mcp_tools_for_role(verified.role);
        let tools = allowed
            .into_iter()
            .filter_map(|name| self.tool_router.get(name).cloned())
            .collect();
        let supports_cache_hints = context
            .protocol_version()
            .is_some_and(|version| version >= rmcp::model::ProtocolVersion::V_2026_07_28);
        Ok(rmcp::model::ListToolsResult {
            result_type: Some(rmcp::model::ResultType::COMPLETE),
            tools,
            meta: None,
            next_cursor: None,
            ttl_ms: supports_cache_hints.then_some(0),
            cache_scope: supports_cache_hints.then_some(rmcp::model::CacheScope::Private),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{
        issue_clinician_mcp_token, issue_clinician_token, issue_patient_token, issue_staff_token,
        verify_staff_token,
    };
    use crate::fixtures::{MARIA_ID, seed_synthetic_patients};
    use axum::Router;
    use axum::body::Body;
    use axum::middleware::from_fn_with_state;
    use rmcp::transport::streamable_http_server::{
        StreamableHttpServerConfig, StreamableHttpService, session::local::LocalSessionManager,
    };
    use serde_json::Value;
    use tower::ServiceExt;

    #[test]
    fn clinician_mcp_tools_for_role_matches_locked_rbac_rules() {
        assert_eq!(
            clinician_mcp_tools_for_role(StaffRole::Physician),
            vec![
                "list_patients",
                "get_patient_chart",
                "evaluate_medication_order",
                "get_security_posture",
            ]
        );
        assert_eq!(
            clinician_mcp_tools_for_role(StaffRole::NurseMa),
            vec!["list_patients", "get_patient_chart"]
        );
        assert_eq!(
            clinician_mcp_tools_for_role(StaffRole::Admin),
            vec!["get_security_posture"]
        );
        assert!(clinician_mcp_tools_for_role(StaffRole::FrontDesk).is_empty());
    }

    fn build_test_clinician_mcp_router() -> (Router, Vec<u8>, String) {
        let store = SqliteFhirStore::open_in_memory(b"mcp-test-audit-hmac-key".to_vec()).unwrap();
        seed_synthetic_patients(&store, Utc::now()).unwrap();
        let lexicon = Arc::new(ClinicalLexicon::default());
        let jwt_secret = b"mcp-unit-test-secret-key-0000001".to_vec();
        let public_base_url = "http://127.0.0.1:8080".to_string();
        let state = ClinicianMcpState {
            store,
            lexicon,
            jwt_secret: jwt_secret.clone(),
            public_base_url: public_base_url.clone(),
            data_class: DataClass::SyntheticOnly,
        };
        let svc_state = state.clone();
        let svc: StreamableHttpService<ClinicianMcpServer, LocalSessionManager> =
            StreamableHttpService::new(
                move || Ok(ClinicianMcpServer::new(svc_state.clone())),
                Arc::new(LocalSessionManager::default()),
                StreamableHttpServerConfig::default(),
            );
        let router = Router::new()
            .route_service("/mcp/clinician", svc)
            .route_layer(from_fn_with_state(state, clinician_mcp_pdp_middleware));
        (router, jwt_secret, public_base_url)
    }

    fn mint_mcp_token_for_role(
        role: StaffRole,
        jwt_secret: &[u8],
        public_base_url: &str,
    ) -> String {
        let now = Utc::now();
        let web = issue_staff_token(
            &format!("{}-demo", role.as_str()),
            "Test Staff",
            "1234567893",
            role,
            "fac-main",
            jwt_secret,
            now,
            12,
        );
        let (claims, _) = verify_staff_token(&web, jwt_secret, now).unwrap();
        let aud = clinician_mcp_audience(public_base_url);
        issue_clinician_mcp_token(&claims, &aud, jwt_secret, now)
    }

    async fn post_mcp(
        app: &Router,
        bearer: Option<&str>,
        session_id: Option<&str>,
        payload: Value,
    ) -> (StatusCode, Option<String>, String) {
        let mut builder = Request::builder()
            .method("POST")
            .uri("/mcp/clinician")
            .header("host", "127.0.0.1:8080")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(tok) = bearer {
            builder = builder.header("authorization", format!("Bearer {}", tok));
        }
        if let Some(sid) = session_id {
            builder = builder.header("mcp-session-id", sid);
        }
        let resp = app
            .clone()
            .oneshot(builder.body(Body::from(payload.to_string())).unwrap())
            .await
            .unwrap();
        let status = resp.status();
        let sid = resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let body = String::from_utf8_lossy(
            &axum::body::to_bytes(resp.into_body(), 262_144)
                .await
                .unwrap(),
        )
        .to_string();
        (status, sid, body)
    }

    fn extract_jsonrpc_body(raw: &str) -> Value {
        if let Ok(v) = serde_json::from_str::<Value>(raw) {
            return v;
        }
        for line in raw.lines() {
            if let Some(data) = line.strip_prefix("data:")
                && let Ok(v) = serde_json::from_str::<Value>(data.trim())
            {
                return v;
            }
        }
        panic!("could not parse JSON-RPC response from: {raw}");
    }

    #[tokio::test]
    async fn pdp_middleware_rejects_web_session_patient_and_wrong_audience_tokens() {
        let (app, secret, base_url) = build_test_clinician_mcp_router();
        let now = Utc::now();
        let init = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "1.0.0" }
            }
        });

        // Missing token -> 401
        let (st, _, _) = post_mcp(&app, None, None, init.clone()).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // Web session staff token (aud == "nextehr-clinician") -> 401
        let web_phys = issue_staff_token(
            "clinician-demo-1",
            "Dr. Rostova",
            "1234567893",
            StaffRole::Physician,
            "fac-main",
            &secret,
            now,
            12,
        );
        let (st, _, _) = post_mcp(&app, Some(&web_phys), None, init.clone()).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // Legacy clinician token (aud == "nextehr-clinician") -> 401
        let legacy_clin = issue_clinician_token(
            "clinician-demo-1",
            "Dr. Rostova",
            "1234567890",
            "attending_physician",
            &secret,
            now,
            12,
        );
        let (st, _, _) = post_mcp(&app, Some(&legacy_clin), None, init.clone()).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // Patient token -> 401
        let pat = issue_patient_token(MARIA_ID, "Maria Garcia", &secret, now, 12);
        let (st, _, _) = post_mcp(&app, Some(&pat), None, init.clone()).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // Wrong-audience MCP token -> 401
        let (claims, _) = verify_staff_token(&web_phys, &secret, now).unwrap();
        let wrong_aud_mcp = issue_clinician_mcp_token(
            &claims,
            "https://evil.example.org/mcp/clinician",
            &secret,
            now,
        );
        let (st, _, _) = post_mcp(&app, Some(&wrong_aud_mcp), None, init.clone()).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);

        // Valid audience-bound MCP token -> 200
        let valid_mcp = mint_mcp_token_for_role(StaffRole::Physician, &secret, &base_url);
        let (st, _, _) = post_mcp(&app, Some(&valid_mcp), None, init).await;
        assert_eq!(st, StatusCode::OK);
    }

    #[tokio::test]
    async fn tools_list_and_per_tool_guards_enforce_role_permissions() {
        let (app, secret, base_url) = build_test_clinician_mcp_router();

        for role in StaffRole::ALL {
            let tok = mint_mcp_token_for_role(role, &secret, &base_url);
            let (st, sid, _) = post_mcp(
                &app,
                Some(&tok),
                None,
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "capabilities": {},
                        "clientInfo": { "name": "rbac-test", "version": "1.0.0" }
                    }
                }),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let _ = post_mcp(
                &app,
                Some(&tok),
                sid.as_deref(),
                json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            )
            .await;

            // tools/list must match clinician_mcp_tools_for_role(role) 1:1
            let (st, _, list_raw) = post_mcp(
                &app,
                Some(&tok),
                sid.as_deref(),
                json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
            let list_json = extract_jsonrpc_body(&list_raw);
            let advertised: Vec<String> = list_json["result"]["tools"]
                .as_array()
                .expect("tools array")
                .iter()
                .map(|t| t["name"].as_str().unwrap().to_string())
                .collect();
            let expected: Vec<String> = clinician_mcp_tools_for_role(role)
                .into_iter()
                .map(str::to_string)
                .collect();
            assert_eq!(advertised, expected, "tools/list mismatch for {:?}", role);

            // Direct tools/call probes (including unadvertised tools!) must enforce guards.
            let probes = [
                ("list_patients", json!({})),
                ("get_patient_chart", json!({ "patient_id": MARIA_ID })),
                (
                    "evaluate_medication_order",
                    json!({
                        "patient_id": MARIA_ID,
                        "medication_name": "Amoxicillin 500 MG",
                        "rxnorm_code": "723",
                        "dose_mg": 500.0,
                        "daily_frequency": 3.0
                    }),
                ),
                ("get_security_posture", json!({})),
            ];

            for (idx, (tool_name, args)) in probes.into_iter().enumerate() {
                let (call_st, _, call_raw) = post_mcp(
                    &app,
                    Some(&tok),
                    sid.as_deref(),
                    json!({
                        "jsonrpc": "2.0",
                        "id": 10 + idx,
                        "method": "tools/call",
                        "params": { "name": tool_name, "arguments": args }
                    }),
                )
                .await;
                assert_eq!(call_st, StatusCode::OK);
                let call_json = extract_jsonrpc_body(&call_raw);
                if expected.iter().any(|t| t == tool_name) {
                    assert!(
                        call_json.get("result").is_some() && call_json.get("error").is_none(),
                        "expected {:?} to succeed on {}, got: {}",
                        role,
                        tool_name,
                        call_json
                    );
                } else {
                    assert!(
                        call_json.get("error").is_some() && call_json.get("result").is_none(),
                        "expected {:?} to be DENIED on {}, got: {}",
                        role,
                        tool_name,
                        call_json
                    );
                    assert!(
                        call_raw.contains("insufficient_role_permission"),
                        "denial must report insufficient_role_permission: {}",
                        call_raw
                    );
                }
            }
        }
    }
}
