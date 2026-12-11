use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use nextehr_core::compiler::compile_chart;
use nextehr_core::consent::{ActorRole, ConsentGrant, PolicyMode, authorize_snapshot};
use nextehr_core::conversation::{
    ConsentMode, ConversationAnalysisResult, ConversationAnalyzeInput, ConversationUtterance,
    RecordingConsentRecord, SpeakerRole,
};
use nextehr_core::ehr_v10::{Permission, RbacDeniedBody, StaffRole};
use nextehr_core::fhir::{ClinicalReadStore, StoreError, StoredResourceEnvelope, sha256_hex};
use nextehr_core::grounding::verify_grounding;
use nextehr_core::ips::{CountryPack, generate_ips_bundle};
use nextehr_core::trust::TrustTier;
use nextehr_safety::rules::{
    DraftOrderCandidate, evaluate_chart_read_side, evaluate_order_proposal,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::ambient::{
    AsrError, AsrTranscription, MAX_ASR_AUDIO_BYTES, analyze_encounter_conversation,
    parse_multipart_form_data, transcription_to_utterances,
};
use crate::api::{
    ApiResult, AppState, BoxedApiError, VerifiedStaffContext, authenticate_staff,
    ensure_staff_patient_facility_access, err_json, err_rbac, extract_bearer, map_store_error,
    require_staff,
};
use crate::auth::{clinician_mcp_audience, verify_clinician_mcp_token, verify_staff_token};
use crate::fhir_http::HttpFhirStore;
use crate::llm::build_patient_companion_response;
use crate::mcp::{clinician_mcp_tool_allowed, clinician_mcp_tools_for_role};

#[derive(Debug, Clone)]
pub(crate) enum OpenAiCompatCaller {
    Staff(VerifiedStaffContext),
    PatientGrant(ConsentGrant),
}

fn openai_error_response(
    status: StatusCode,
    message: impl Into<String>,
    err_type: &str,
    code: &str,
) -> BoxedApiError {
    err_json(
        status,
        json!({
            "error": {
                "message": message.into(),
                "type": err_type,
                "param": Value::Null,
                "code": code,
            }
        }),
    )
}

fn header_truthy(headers: &HeaderMap, name: &str) -> bool {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            let low = s.trim().to_ascii_lowercase();
            matches!(low.as_str(), "true" | "1" | "yes")
        })
        .unwrap_or(false)
}

fn str_truthy(s: Option<&str>) -> bool {
    s.map(|raw| {
        let low = raw.trim().to_ascii_lowercase();
        matches!(low.as_str(), "true" | "1" | "yes")
    })
    .unwrap_or(false)
}

fn parse_speaker_role(raw: Option<&str>) -> SpeakerRole {
    match raw
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
        .unwrap_or("clinician")
    {
        "patient" => SpeakerRole::Patient,
        "caregiver" | "spouse" | "family" => SpeakerRole::Caregiver,
        _ => SpeakerRole::Clinician,
    }
}

fn parse_consent_mode(raw: Option<&str>) -> ConsentMode {
    match raw
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
        .unwrap_or("verbal_confirmed")
    {
        "written_signed" => ConsentMode::WrittenSigned,
        "transcript_only_no_audio" => ConsentMode::TranscriptOnlyNoAudio,
        _ => ConsentMode::VerbalConfirmed,
    }
}

fn map_asr_error_response(err: AsrError) -> BoxedApiError {
    match err {
        AsrError::BaaRequiredForLivePhi => err_json(
            StatusCode::BAD_GATEWAY,
            json!({
                "error": "asr_baa_required",
                "message": err.to_string(),
            }),
        ),
        AsrError::EmptyAudio => err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "empty_audio_payload",
                "message": err.to_string(),
            }),
        ),
        AsrError::AudioTooLarge { .. } => err_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({
                "error": "audio_too_large",
                "message": err.to_string(),
            }),
        ),
        AsrError::UnsupportedMediaType(_) => err_json(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({
                "error": "unsupported_audio_type",
                "message": err.to_string(),
            }),
        ),
        AsrError::SsrfBlocked(_) => err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "asr_ssrf_blocked",
                "message": err.to_string(),
            }),
        ),
        AsrError::NotConfigured(_) => err_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": "asr_not_configured",
                "message": err.to_string(),
            }),
        ),
        AsrError::Transport(_) => err_json(
            StatusCode::BAD_GATEWAY,
            json!({
                "error": "asr_upstream_error",
                "message": err.to_string(),
            }),
        ),
    }
}

/// Resolves an incoming Bearer token on OpenAI-compatible agent endpoints (`/v1/models`,
/// `/v1/chat/completions`, `/api/v1/agents/openai-tools`):
/// 1. Audience-bound Clinician MCP JWT (`/mcp/clinician`) + facility membership + `ViewClinicalChart`
/// 2. Signed Staff JWT (`nextehr-clinician`) + facility membership + `ViewClinicalChart`
/// 3. Live Patient MCP `ConsentGrant` token (`authorize_snapshot` enforces `42 CFR Part 2`)
///
/// Rejects `FrontDesk` with `403 insufficient_role_permission` and unauthenticated callers with `401`.
pub(crate) fn resolve_openai_compat_caller(
    state: &AppState,
    headers: &HeaderMap,
) -> ApiResult<OpenAiCompatCaller> {
    let Some(token) = extract_bearer(headers) else {
        return Err(openai_error_response(
            StatusCode::UNAUTHORIZED,
            "Bearer token required (Staff/Clinician MCP JWT or scoped Patient MCP grant token).",
            "authentication_error",
            "unauthorized",
        ));
    };

    let now = Utc::now();
    let mcp_aud = clinician_mcp_audience(&state.public_base_url);
    if let Ok((claims, _)) = verify_clinician_mcp_token(token, &state.jwt_secret, &mcp_aud, now) {
        let db_role_raw = state
            .store
            .get_account_role(&claims.sub)
            .map_err(map_store_error)?
            .ok_or_else(|| {
                openai_error_response(
                    StatusCode::UNAUTHORIZED,
                    "Clinician MCP account not found",
                    "authentication_error",
                    "unauthorized",
                )
            })?;
        let role = StaffRole::from_role_str(&db_role_raw).ok_or_else(|| {
            openai_error_response(
                StatusCode::UNAUTHORIZED,
                "Invalid staff role",
                "authentication_error",
                "unauthorized",
            )
        })?;
        let default_fac = if claims.facility_id.trim().is_empty() {
            "fac-main".to_string()
        } else {
            claims.facility_id.trim().to_string()
        };
        let active_facility_id = headers
            .get("x-facility-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or(default_fac);
        if !state
            .store
            .is_staff_member_of_facility(&claims.sub, &active_facility_id)
            .map_err(map_store_error)?
        {
            return Err(crate::api::err_rbac(
                RbacDeniedBody::facility_not_permitted(&active_facility_id, role),
            ));
        }
        if !role.has_permission(Permission::ViewClinicalChart) {
            return Err(crate::api::err_rbac(RbacDeniedBody::insufficient(
                Permission::ViewClinicalChart,
                role,
            )));
        }
        return Ok(OpenAiCompatCaller::Staff(VerifiedStaffContext {
            claims,
            role,
            active_facility_id,
        }));
    }

    if verify_staff_token(token, &state.jwt_secret, now).is_ok() {
        let ctx = authenticate_staff(state, headers)?;
        if !ctx.role.has_permission(Permission::ViewClinicalChart) {
            return Err(crate::api::err_rbac(RbacDeniedBody::insufficient(
                Permission::ViewClinicalChart,
                ctx.role,
            )));
        }
        return Ok(OpenAiCompatCaller::Staff(ctx));
    }

    if let Some(grant) = state
        .store
        .lookup_active_grant_by_token(token, now)
        .map_err(map_store_error)?
    {
        if state
            .store
            .is_patient_shredded(&grant.patient_id)
            .map_err(map_store_error)?
        {
            return Err(map_store_error(StoreError::VaultShredded(grant.patient_id)));
        }
        return Ok(OpenAiCompatCaller::PatientGrant(grant));
    }

    Err(openai_error_response(
        StatusCode::UNAUTHORIZED,
        "Invalid, expired, revoked, or wrong-audience Bearer token.",
        "authentication_error",
        "unauthorized",
    ))
}

/// `GET /v1/models` — OpenAI-compatible model listing scoped to caller authorization.
pub(crate) async fn list_openai_models_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let caller = resolve_openai_compat_caller(&state, &headers)?;
    let created = Utc::now().timestamp();
    let mut data = Vec::new();
    match caller {
        OpenAiCompatCaller::Staff(_) => {
            data.push(json!({
                "id": "nextehr-clinician-copilot",
                "object": "model",
                "created": created,
                "owned_by": "nextehr",
                "mode": "read_only_grounded",
                "underlying_llm": state.llm.name(),
            }));
            data.push(json!({
                "id": state.asr.model(),
                "object": "model",
                "created": created,
                "owned_by": "nextehr-asr",
                "provider": state.asr.name(),
                "live_audio_configured": state.asr.is_live_audio_configured(),
            }));
            data.push(json!({
                "id": "nextehr-whisper-asr",
                "object": "model",
                "created": created,
                "owned_by": "nextehr-asr",
                "provider": state.asr.name(),
                "live_audio_configured": state.asr.is_live_audio_configured(),
            }));
        }
        OpenAiCompatCaller::PatientGrant(_) => {
            data.push(json!({
                "id": "nextehr-patient-companion",
                "object": "model",
                "created": created,
                "owned_by": "nextehr",
                "mode": "consent_filtered_non_samd",
                "underlying_llm": state.llm.name(),
            }));
        }
    }

    Ok(Json(json!({
        "object": "list",
        "data": data,
    })))
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct OpenAiChatMessage {
    pub role: String,
    #[serde(default)]
    pub content: Value,
}

#[derive(Debug, Clone, Deserialize)]
pub(crate) struct OpenAiChatCompletionReq {
    #[serde(default = "default_openai_chat_model")]
    pub model: String,
    #[serde(default)]
    pub messages: Vec<OpenAiChatMessage>,
    #[serde(default)]
    pub stream: bool,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

fn default_openai_chat_model() -> String {
    "nextehr-clinician-copilot".to_string()
}

fn extract_message_text(content: &Value) -> String {
    if let Some(s) = content.as_str() {
        return s.to_string();
    }
    if let Some(arr) = content.as_array() {
        let mut parts = Vec::new();
        for item in arr {
            if let Some(txt) = item.get("text").and_then(|v| v.as_str()) {
                parts.push(txt.to_string());
            } else if let Some(s) = item.as_str() {
                parts.push(s.to_string());
            }
        }
        return parts.join("\n");
    }
    String::new()
}

fn resolve_patient_id_from_chat_request(
    headers: &HeaderMap,
    req: &OpenAiChatCompletionReq,
    prompt_text: &str,
) -> Option<String> {
    if let Some(pid) = headers
        .get("x-patient-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(pid.to_string());
    }
    if let Some(pid) = req
        .metadata
        .as_ref()
        .and_then(|m| m.get("patient_id"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(pid.to_string());
    }
    if let Some(user) = req
        .user
        .as_deref()
        .map(str::trim)
        .filter(|s| s.starts_with("patient-"))
    {
        return Some(user.to_string());
    }
    let re = Regex::new(r"\b(patient-[a-z0-9-]+)\b").ok()?;
    re.captures(prompt_text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

fn format_sse_chat_completion(
    completion_id: &str,
    created: i64,
    model: &str,
    content: &str,
) -> Response {
    let mut out = String::new();
    let role_chunk = json!({
        "id": completion_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": { "role": "assistant", "content": "" },
            "finish_reason": Value::Null
        }]
    });
    out.push_str(&format!("data: {}\n\n", role_chunk));

    for chunk in content.as_bytes().chunks(64) {
        let piece = String::from_utf8_lossy(chunk).to_string();
        let data = json!({
            "id": completion_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{
                "index": 0,
                "delta": { "content": piece },
                "finish_reason": Value::Null
            }]
        });
        out.push_str(&format!("data: {}\n\n", data));
    }

    let end_chunk = json!({
        "id": completion_id,
        "object": "chat.completion.chunk",
        "created": created,
        "model": model,
        "choices": [{
            "index": 0,
            "delta": {},
            "finish_reason": "stop"
        }]
    });
    out.push_str(&format!("data: {}\n\n", end_chunk));
    out.push_str("data: [DONE]\n\n");

    let mut resp = (StatusCode::OK, out).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    resp.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache"),
    );
    resp
}

/// `POST /v1/chat/completions` — OpenAI Chat Completions API backed by NextEHR's consent firewall,
/// deterministic grounding verifier, and zero-auto-commit clinician policy.
pub(crate) async fn openai_chat_completions_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<OpenAiChatCompletionReq>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Response> {
    let caller = resolve_openai_compat_caller(&state, &headers)?;
    let Json(req) = payload.map_err(|e| {
        openai_error_response(
            StatusCode::BAD_REQUEST,
            format!("Invalid JSON payload: {}", e),
            "invalid_request_error",
            "invalid_json",
        )
    })?;

    let user_prompt = req
        .messages
        .iter()
        .rev()
        .find(|m| m.role == "user")
        .map(|m| extract_message_text(&m.content))
        .unwrap_or_default()
        .trim()
        .to_string();
    if user_prompt.is_empty() {
        return Err(openai_error_response(
            StatusCode::BAD_REQUEST,
            "At least one non-empty user message is required.",
            "invalid_request_error",
            "missing_messages",
        ));
    }

    let now = Utc::now();
    let completion_id = format!("chatcmpl-{}", &Uuid::new_v4().simple().to_string()[..18]);
    let created = now.timestamp();

    match caller {
        OpenAiCompatCaller::PatientGrant(grant) => {
            let pid = grant.patient_id.clone();
            let raw = state
                .store
                .fetch_patient_envelopes(&pid)
                .await
                .map_err(map_store_error)?;
            if raw.is_empty() {
                return Err(map_store_error(StoreError::PatientNotFound(pid)));
            }
            let actor = ActorRole::ExternalMcpAgent {
                grant_id: grant.grant_id.clone(),
                client_name: grant.client_name.clone(),
            };
            let snap = authorize_snapshot(
                &pid,
                actor,
                &PolicyMode::ConsentFilteredGrant(grant.clone()),
                raw,
                &state.lexicon,
                now,
            )
            .map_err(|e| {
                openai_error_response(
                    StatusCode::FORBIDDEN,
                    e.to_string(),
                    "permission_error",
                    "forbidden",
                )
            })?;
            let chart = compile_chart(&snap, &state.lexicon, now);
            let raw_reply = state
                .llm
                .answer_patient_question(&user_prompt, &chart, state.data_class)
                .await
                .map_err(|e| {
                    openai_error_response(
                        StatusCode::BAD_GATEWAY,
                        e.to_string(),
                        "server_error",
                        "llm_upstream_error",
                    )
                })?;
            let companion = build_patient_companion_response(&user_prompt, &raw_reply, &chart);
            let content = if companion.red_flag.triggered {
                format!(
                    "{}\n\n{}",
                    companion.red_flag.emergency_banner, companion.reply.narrative
                )
            } else {
                companion.reply.narrative.clone()
            };

            state
                .store
                .append_audit_event(
                    &pid,
                    "external_mcp_agent",
                    &grant.client_name,
                    "OPENAI_COMPAT_PATIENT_CHAT",
                    vec![format!("Grant/{}", grant.grant_id)],
                    &chart.safety_readset_sha256,
                    now,
                )
                .map_err(map_store_error)?;

            let model_name = if req.model.trim().is_empty() {
                "nextehr-patient-companion".to_string()
            } else {
                req.model
            };
            if req.stream {
                return Ok(format_sse_chat_completion(
                    &completion_id,
                    created,
                    &model_name,
                    &content,
                ));
            }
            let prompt_tokens = user_prompt.split_whitespace().count();
            let completion_tokens = content.split_whitespace().count();
            Ok(Json(json!({
                "id": completion_id,
                "object": "chat.completion",
                "created": created,
                "model": model_name,
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": content,
                    },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": prompt_tokens + completion_tokens,
                },
                "nextehr_metadata": {
                    "patient_id": pid,
                    "safety_readset_sha256": chart.safety_readset_sha256,
                    "completeness": chart.completeness,
                    "notices": chart.notices,
                    "verified_citations": companion.reply.verified_citations,
                    "flagged_unverified_count": companion.reply.flagged_unverified_count,
                    "red_flag": companion.red_flag,
                    "auto_commit": false,
                }
            }))
            .into_response())
        }
        OpenAiCompatCaller::Staff(staff) => {
            let pid = resolve_patient_id_from_chat_request(&headers, &req, &user_prompt)
                .ok_or_else(|| {
                    openai_error_response(
                        StatusCode::BAD_REQUEST,
                        "Provide patient_id via X-Patient-Id header, metadata.patient_id, user, or prompt text (e.g. patient-maria-garcia).",
                        "invalid_request_error",
                        "missing_patient_id",
                    )
                })?;
            ensure_staff_patient_facility_access(&state, &staff, &pid)?;

            let raw = state
                .store
                .fetch_patient_envelopes(&pid)
                .await
                .map_err(map_store_error)?;
            if raw.is_empty() {
                return Err(map_store_error(StoreError::PatientNotFound(pid)));
            }
            let actor = ActorRole::Clinician {
                clinician_id: staff.claims.sub.clone(),
                display_name: staff.claims.display_name.clone(),
            };
            let snap = authorize_snapshot(
                &pid,
                actor,
                &PolicyMode::FullClinician,
                raw,
                &state.lexicon,
                now,
            )
            .map_err(|e| {
                openai_error_response(
                    StatusCode::FORBIDDEN,
                    e.to_string(),
                    "permission_error",
                    "forbidden",
                )
            })?;
            let chart = compile_chart(&snap, &state.lexicon, now);
            let safety_findings = evaluate_chart_read_side(&chart, &state.lexicon, now);
            let plan = state
                .llm
                .plan_clinician_response(&user_prompt, &chart, state.data_class)
                .await
                .map_err(|e| {
                    openai_error_response(
                        StatusCode::BAD_GATEWAY,
                        e.to_string(),
                        "server_error",
                        "llm_upstream_error",
                    )
                })?;
            let grounded = verify_grounding(&plan.raw_narrative, &chart);
            let content = grounded.narrative.clone();

            state
                .store
                .append_audit_event(
                    &pid,
                    staff.role.as_str(),
                    &staff.claims.sub,
                    "OPENAI_COMPAT_CLINICIAN_CHAT",
                    vec![format!("Patient/{}", pid)],
                    &chart.safety_readset_sha256,
                    now,
                )
                .map_err(map_store_error)?;

            let model_name = if req.model.trim().is_empty() {
                "nextehr-clinician-copilot".to_string()
            } else {
                req.model
            };
            if req.stream {
                return Ok(format_sse_chat_completion(
                    &completion_id,
                    created,
                    &model_name,
                    &content,
                ));
            }
            let prompt_tokens = user_prompt.split_whitespace().count();
            let completion_tokens = content.split_whitespace().count();
            Ok(Json(json!({
                "id": completion_id,
                "object": "chat.completion",
                "created": created,
                "model": model_name,
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": content,
                    },
                    "finish_reason": "stop"
                }],
                "usage": {
                    "prompt_tokens": prompt_tokens,
                    "completion_tokens": completion_tokens,
                    "total_tokens": prompt_tokens + completion_tokens,
                },
                "nextehr_metadata": {
                    "patient_id": pid,
                    "safety_readset_sha256": chart.safety_readset_sha256,
                    "safety_overall_severity": safety_findings.overall_severity,
                    "verified_citations": grounded.verified_citations,
                    "flagged_unverified_count": grounded.flagged_unverified_count,
                    "cards": plan.cards,
                    "auto_commit": false,
                    "created_proposal_ids": Vec::<String>::new(),
                }
            }))
            .into_response())
        }
    }
}

struct ExtractedAudioUpload {
    audio_bytes: Vec<u8>,
    mime_type: String,
    filename: Option<String>,
    language: Option<String>,
    prompt_hint: Option<String>,
    response_format: String,
    patient_id: Option<String>,
    speaker_role: SpeakerRole,
    consent_mode: ConsentMode,
    consent_acknowledged: bool,
    state_notice_ack: bool,
    patient_or_proxy_name: Option<String>,
    existing_utterances_json: Option<String>,
    agenda_json: Option<String>,
    explicit_unredact_json: Option<String>,
}

fn extract_audio_upload_from_request(
    headers: &HeaderMap,
    body: &[u8],
) -> ApiResult<ExtractedAudioUpload> {
    if body.len() > MAX_ASR_AUDIO_BYTES + 256 * 1024 {
        return Err(err_json(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({
                "error": "audio_too_large",
                "message": format!("Audio upload exceeds {} byte limit", MAX_ASR_AUDIO_BYTES),
            }),
        ));
    }

    let ct = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream");
    let low_ct = ct.to_ascii_lowercase();

    if low_ct.contains("multipart/form-data") {
        let parsed = parse_multipart_form_data(ct, body).map_err(|msg| {
            err_json(
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_multipart_payload", "message": msg }),
            )
        })?;
        let audio_bytes = parsed.file_bytes.ok_or_else(|| {
            err_json(
                StatusCode::BAD_REQUEST,
                json!({
                    "error": "missing_audio_file",
                    "message": "Multipart upload requires a non-empty 'file' audio field.",
                }),
            )
        })?;
        let mime_type = parsed
            .file_content_type
            .unwrap_or_else(|| "audio/webm".to_string());
        let consent_ack = str_truthy(
            parsed
                .fields
                .get("consent_acknowledged")
                .map(String::as_str),
        ) || header_truthy(headers, "x-recording-consent-ack");
        let notice_ack = str_truthy(parsed.fields.get("state_notice_ack").map(String::as_str))
            || header_truthy(headers, "x-state-notice-ack");
        return Ok(ExtractedAudioUpload {
            audio_bytes,
            mime_type,
            filename: parsed.file_name,
            language: parsed
                .fields
                .get("language")
                .cloned()
                .filter(|s| !s.trim().is_empty()),
            prompt_hint: parsed
                .fields
                .get("prompt")
                .cloned()
                .filter(|s| !s.trim().is_empty()),
            response_format: parsed
                .fields
                .get("response_format")
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "json".to_string()),
            patient_id: parsed
                .fields
                .get("patient_id")
                .cloned()
                .filter(|s| !s.trim().is_empty())
                .or_else(|| {
                    headers
                        .get("x-patient-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                }),
            speaker_role: parse_speaker_role(parsed.fields.get("speaker_role").map(String::as_str)),
            consent_mode: parse_consent_mode(parsed.fields.get("consent_mode").map(String::as_str)),
            consent_acknowledged: consent_ack,
            state_notice_ack: notice_ack,
            patient_or_proxy_name: parsed
                .fields
                .get("patient_or_proxy_name")
                .cloned()
                .filter(|s| !s.trim().is_empty()),
            existing_utterances_json: parsed.fields.get("existing_utterances_json").cloned(),
            agenda_json: parsed.fields.get("agenda_json").cloned(),
            explicit_unredact_json: parsed
                .fields
                .get("explicit_unredact_utterance_ids")
                .cloned(),
        });
    }

    Ok(ExtractedAudioUpload {
        audio_bytes: body.to_vec(),
        mime_type: ct.to_string(),
        filename: None,
        language: headers
            .get("x-asr-language")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string),
        prompt_hint: None,
        response_format: "json".to_string(),
        patient_id: headers
            .get("x-patient-id")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        speaker_role: parse_speaker_role(
            headers.get("x-speaker-role").and_then(|v| v.to_str().ok()),
        ),
        consent_mode: parse_consent_mode(
            headers.get("x-consent-mode").and_then(|v| v.to_str().ok()),
        ),
        consent_acknowledged: header_truthy(headers, "x-recording-consent-ack"),
        state_notice_ack: header_truthy(headers, "x-state-notice-ack"),
        patient_or_proxy_name: None,
        existing_utterances_json: None,
        agenda_json: None,
        explicit_unredact_json: None,
    })
}

fn require_recording_consent(consent_ack: bool, notice_ack: bool) -> ApiResult<()> {
    if !consent_ack || !notice_ack {
        return Err(err_json(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({
                "error": "recording_consent_required",
                "acknowledged": consent_ack,
                "state_notice_ack": notice_ack,
                "message": "Both consent_acknowledged and state_notice_ack must be true before transcribing encounter audio.",
            }),
        ));
    }
    Ok(())
}

/// `POST /v1/audio/transcriptions` — OpenAI Whisper-compatible audio transcription endpoint
/// gated by staff auth (`Permission::ViewClinicalChart`), facility ABAC, and explicit recording consent.
pub(crate) async fn openai_audio_transcriptions_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Response> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    let upload = extract_audio_upload_from_request(&headers, &body)?;
    require_recording_consent(upload.consent_acknowledged, upload.state_notice_ack)?;

    let audit_patient_id = if let Some(ref pid) = upload.patient_id {
        ensure_staff_patient_facility_access(&state, &staff, pid)?;
        pid.clone()
    } else {
        "SYSTEM".to_string()
    };

    let ssrf_policy = state.ssrf_policy();
    let transcription = state
        .asr
        .transcribe_audio(
            &upload.audio_bytes,
            &upload.mime_type,
            upload.filename.as_deref(),
            upload.language.as_deref(),
            upload.prompt_hint.as_deref(),
            state.data_class,
            &ssrf_policy,
        )
        .await
        .map_err(map_asr_error_response)?;

    let now = Utc::now();
    let payload_sha = sha256_hex(
        format!(
            "openai-asr-v1|{}|{}|segs:{}|{}",
            transcription.provider,
            transcription.model,
            transcription.segments.len(),
            upload.audio_bytes.len(),
        )
        .as_bytes(),
    );
    state
        .store
        .append_audit_event(
            &audit_patient_id,
            staff.role.as_str(),
            &staff.claims.sub,
            "OPENAI_COMPAT_AUDIO_TRANSCRIBED",
            if audit_patient_id == "SYSTEM" {
                Vec::new()
            } else {
                vec![format!("Patient/{}", audit_patient_id)]
            },
            &payload_sha,
            now,
        )
        .map_err(map_store_error)?;

    match upload.response_format.as_str() {
        "text" => Ok((StatusCode::OK, transcription.text).into_response()),
        "verbose_json" => Ok(Json(json!({
            "task": "transcribe",
            "language": transcription.language.clone().unwrap_or_else(|| "en".to_string()),
            "duration": transcription.duration_ms.map(|ms| ms as f64 / 1000.0).unwrap_or(0.0),
            "text": transcription.text,
            "segments": transcription.segments.iter().enumerate().map(|(idx, s)| {
                json!({
                    "id": idx,
                    "start": s.start_ms as f64 / 1000.0,
                    "end": s.end_ms as f64 / 1000.0,
                    "text": s.text,
                })
            }).collect::<Vec<_>>(),
            "provider": transcription.provider,
            "model": transcription.model,
        }))
        .into_response()),
        _ => Ok(Json(json!({
            "text": transcription.text,
            "language": transcription.language,
            "duration_ms": transcription.duration_ms,
            "segments": transcription.segments,
            "provider": transcription.provider,
            "model": transcription.model,
        }))
        .into_response()),
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ConversationTranscribeResponse {
    pub transcription: AsrTranscription,
    pub transcribed_utterances: Vec<ConversationUtterance>,
    pub merged_utterances: Vec<ConversationUtterance>,
    pub analysis: ConversationAnalysisResult,
}

/// `POST /api/v1/clinician/patients/{id}/conversations/transcribe` — Transcribes multipart or raw
/// microphone audio for a patient encounter, converts it into speaker-labeled utterances, and
/// runs deterministic clinical safety, LASA, 42 CFR Part 2, and SOAP provenance analysis in one round-trip.
pub(crate) async fn transcribe_clinician_conversation_handler(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<ConversationTranscribeResponse>> {
    let staff = require_staff(&state, &headers, Permission::ViewClinicalChart)?;
    ensure_staff_patient_facility_access(&state, &staff, &id)?;

    let upload = extract_audio_upload_from_request(&headers, &body)?;
    require_recording_consent(upload.consent_acknowledged, upload.state_notice_ack)?;

    let existing_utterances: Vec<ConversationUtterance> = match upload.existing_utterances_json {
        Some(ref raw_json) if !raw_json.trim().is_empty() => serde_json::from_str(raw_json)
            .map_err(|e| {
                err_json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_input",
                        "message": format!("Invalid existing_utterances_json: {}", e),
                    }),
                )
            })?,
        _ => Vec::new(),
    };
    let explicit_unredact_utterance_ids: Vec<String> = match upload.explicit_unredact_json {
        Some(ref raw_json) if !raw_json.trim().is_empty() => serde_json::from_str(raw_json)
            .map_err(|e| {
                err_json(
                    StatusCode::BAD_REQUEST,
                    json!({
                        "error": "invalid_input",
                        "message": format!("Invalid explicit_unredact_utterance_ids: {}", e),
                    }),
                )
            })?,
        _ => Vec::new(),
    };

    let ssrf_policy = state.ssrf_policy();
    let transcription = state
        .asr
        .transcribe_audio(
            &upload.audio_bytes,
            &upload.mime_type,
            upload.filename.as_deref(),
            upload.language.as_deref(),
            upload.prompt_hint.as_deref(),
            state.data_class,
            &ssrf_policy,
        )
        .await
        .map_err(map_asr_error_response)?;

    let transcribed_utterances =
        transcription_to_utterances(&transcription, upload.speaker_role, &existing_utterances);
    if transcribed_utterances.is_empty() {
        return Err(err_json(
            StatusCode::BAD_REQUEST,
            json!({
                "error": "empty_transcription",
                "message": "Audio transcription produced no intelligible speech.",
            }),
        ));
    }

    let mut merged_utterances = existing_utterances;
    merged_utterances.extend(transcribed_utterances.clone());

    let now = Utc::now();
    let raw_envs = state
        .store
        .fetch_patient_envelopes(&id)
        .await
        .map_err(map_store_error)?;
    if raw_envs.is_empty() {
        return Err(map_store_error(StoreError::PatientNotFound(id)));
    }
    let snap = authorize_snapshot(
        &id,
        ActorRole::Clinician {
            clinician_id: staff.claims.sub.clone(),
            display_name: staff.claims.display_name.clone(),
        },
        &PolicyMode::FullClinician,
        raw_envs,
        &state.lexicon,
        now,
    )
    .map_err(|e| crate::api::err_text(StatusCode::FORBIDDEN, e.to_string()))?;
    let chart = compile_chart(&snap, &state.lexicon, now);

    let stored_agenda = match upload.agenda_json {
        Some(ref raw_json) if !raw_json.trim().is_empty() => serde_json::from_str(raw_json).ok(),
        _ => state
            .store
            .get_patient_visit_agenda(&id)
            .map_err(map_store_error)?,
    };

    let consent = RecordingConsentRecord {
        acknowledged: upload.consent_acknowledged,
        mode: upload.consent_mode,
        state_notice_ack: upload.state_notice_ack,
        patient_or_proxy_name: upload
            .patient_or_proxy_name
            .unwrap_or_else(|| chart.safety_banner.patient_name.clone()),
        recorded_by_clinician_id: staff.claims.sub.clone(),
        attested_at: now,
    };

    let analyze_req = ConversationAnalyzeInput {
        conversation_id: None,
        patient_id: Some(id.clone()),
        utterances: merged_utterances.clone(),
        raw_transcript: None,
        agenda: stored_agenda,
        consent: Some(consent),
        allow_sensitive_in_pvs: !explicit_unredact_utterance_ids.is_empty(),
        explicit_unredact_utterance_ids,
    };
    let analysis = analyze_encounter_conversation(
        &analyze_req,
        &chart,
        &state.lexicon,
        &chart.safety_readset_sha256,
        now,
    );

    let payload_sha256 = sha256_hex(
        format!(
            "conv-audio-v1|{}|{}|{}|new_utts:{}|alerts:{}|{:?}",
            chart.safety_readset_sha256,
            transcription.provider,
            transcription.model,
            transcribed_utterances.len(),
            analysis.medication_alerts.len(),
            analysis.overall_verdict,
        )
        .as_bytes(),
    );
    state
        .store
        .append_audit_event(
            &id,
            staff.role.as_str(),
            &staff.claims.sub,
            "CONVERSATION_AUDIO_TRANSCRIBED",
            vec![format!("Patient/{}", id)],
            &payload_sha256,
            now,
        )
        .map_err(map_store_error)?;

    Ok(Json(ConversationTranscribeResponse {
        transcription,
        transcribed_utterances,
        merged_utterances,
        analysis,
    }))
}

fn openai_tool_def(name: &str, description: &str, parameters: Value) -> Value {
    json!({
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": parameters,
        }
    })
}

/// `GET /api/v1/agents/openai-tools` — Returns role/consent-filtered OpenAI Function-Calling tool
/// schemas matching `/mcp/clinician` or `/mcp/patient` 1:1, plus copy-ready OpenAI SDK & Responses API configs.
pub(crate) async fn get_openai_agent_tools_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let caller = resolve_openai_compat_caller(&state, &headers)?;
    let base = state.public_base_url.trim_end_matches('/');

    match caller {
        OpenAiCompatCaller::Staff(staff) => {
            let allowed = clinician_mcp_tools_for_role(staff.role);
            let mut tools = Vec::new();
            for name in &allowed {
                let def = match *name {
                    "list_patients" => openai_tool_def(
                        "list_patients",
                        "Read-only: list patients accessible in the NextEHR encrypted clinical store.",
                        json!({ "type": "object", "properties": {}, "additionalProperties": false }),
                    ),
                    "get_patient_chart" => openai_tool_def(
                        "get_patient_chart",
                        "Read-only: compile and return a patient's deterministic clinical chart with optional RFC3339 as_of snapshot.",
                        json!({
                            "type": "object",
                            "properties": {
                                "patient_id": { "type": "string" },
                                "as_of": { "type": "string", "description": "Optional RFC3339 timestamp" }
                            },
                            "required": ["patient_id"],
                            "additionalProperties": false
                        }),
                    ),
                    "evaluate_medication_order" => openai_tool_def(
                        "evaluate_medication_order",
                        "Read-only deterministic safety check for a candidate medication order. Never prescribes or writes.",
                        json!({
                            "type": "object",
                            "properties": {
                                "patient_id": { "type": "string" },
                                "medication_name": { "type": "string" },
                                "rxnorm_code": { "type": "string" },
                                "dose_mg": { "type": "number" },
                                "daily_frequency": { "type": "number" }
                            },
                            "required": ["patient_id", "medication_name"],
                            "additionalProperties": false
                        }),
                    ),
                    "get_security_posture" => openai_tool_def(
                        "get_security_posture",
                        "Read-only: inspect NextEHR security posture, active KEK ID, terminology manifest, and HMAC audit chain.",
                        json!({ "type": "object", "properties": {}, "additionalProperties": false }),
                    ),
                    _ => continue,
                };
                tools.push(def);
            }

            Ok(Json(json!({
                "surface": "clinician_readonly",
                "role": staff.role,
                "facility_id": staff.active_facility_id,
                "tools": tools,
                "mcp_streamable_http": {
                    "server_label": "nextehr_clinician_readonly",
                    "url": format!("{}/mcp/clinician", base),
                    "transport": "streamable-http"
                },
                "openai_responses_mcp": {
                    "type": "mcp",
                    "server_label": "nextehr_clinician_readonly",
                    "server_url": format!("{}/mcp/clinician", base),
                    "require_approval": "never",
                    "allowed_tools": allowed,
                    "headers": {
                        "Authorization": "Bearer <YOUR_AUDIENCE_BOUND_CLINICIAN_MCP_TOKEN>",
                        "X-Facility-Id": staff.active_facility_id,
                    }
                },
                "openai_sdk": {
                    "base_url": format!("{}/v1", base),
                    "chat_model": "nextehr-clinician-copilot",
                    "asr_model": state.asr.model(),
                    "extra_headers": {
                        "X-Patient-Id": "patient-maria-garcia",
                        "X-Facility-Id": staff.active_facility_id,
                    }
                }
            })))
        }
        OpenAiCompatCaller::PatientGrant(grant) => {
            let mut allowed = vec![
                "get_health_summary",
                "get_lab_trends",
                "get_medications",
                "check_medication_safety",
                "get_ips_summary",
            ];
            if grant.allow_unstructured_notes {
                allowed.push("get_visit_notes");
            }
            if grant.allow_patient_observation_write {
                allowed.push("log_patient_observation");
            }

            let mut tools = vec![
                openai_tool_def(
                    "get_health_summary",
                    "Read the patient's consent-filtered health summary with provenance.",
                    json!({ "type": "object", "properties": {}, "additionalProperties": false }),
                ),
                openai_tool_def(
                    "get_lab_trends",
                    "Read UCUM-normalized laboratory and vital sign trends filtered by patient consent.",
                    json!({
                        "type": "object",
                        "properties": { "query": { "type": "string" } },
                        "additionalProperties": false
                    }),
                ),
                openai_tool_def(
                    "get_medications",
                    "Read active and stopped medications permitted by the patient's consent grant.",
                    json!({ "type": "object", "properties": {}, "additionalProperties": false }),
                ),
                openai_tool_def(
                    "check_medication_safety",
                    "Read-only deterministic safety check for a medication against the consent-filtered chart.",
                    json!({
                        "type": "object",
                        "properties": {
                            "medication_name": { "type": "string" },
                            "rxnorm_code": { "type": "string" },
                            "dose_mg": { "type": "number" },
                            "daily_frequency": { "type": "number" }
                        },
                        "required": ["medication_name"],
                        "additionalProperties": false
                    }),
                ),
                openai_tool_def(
                    "get_ips_summary",
                    "Generate a consent-filtered HL7 International Patient Summary (ISO 27269) bundle.",
                    json!({
                        "type": "object",
                        "properties": { "pack": { "type": "string" } },
                        "additionalProperties": false
                    }),
                ),
            ];
            if grant.allow_unstructured_notes {
                tools.push(openai_tool_def(
                    "get_visit_notes",
                    "Read unstructured clinical notes permitted by this ConsentGrant.",
                    json!({ "type": "object", "properties": {}, "additionalProperties": false }),
                ));
            }
            if grant.allow_patient_observation_write {
                tools.push(openai_tool_def(
                    "log_patient_observation",
                    "Log an observation tagged strictly as TrustTier::ExternalAgentLogged.",
                    json!({
                        "type": "object",
                        "properties": {
                            "loinc_code": { "type": "string" },
                            "display": { "type": "string" },
                            "value": { "type": "number" },
                            "unit": { "type": "string" },
                            "note": { "type": "string" }
                        },
                        "required": ["loinc_code", "display", "value", "unit"],
                        "additionalProperties": false
                    }),
                ));
            }

            Ok(Json(json!({
                "surface": "patient_vault_consent_filtered",
                "patient_id": grant.patient_id,
                "client_name": grant.client_name,
                "tools": tools,
                "mcp_streamable_http": {
                    "server_label": "nextehr_patient_vault",
                    "url": format!("{}/mcp/patient", base),
                    "transport": "streamable-http"
                },
                "openai_responses_mcp": {
                    "type": "mcp",
                    "server_label": "nextehr_patient_vault",
                    "server_url": format!("{}/mcp/patient", base),
                    "require_approval": "never",
                    "allowed_tools": allowed,
                    "headers": {
                        "Authorization": "Bearer <YOUR_SCOPED_PATIENT_MCP_TOKEN>"
                    }
                },
                "openai_sdk": {
                    "base_url": format!("{}/v1", base),
                    "chat_model": "nextehr-patient-companion"
                }
            })))
        }
    }
}

#[derive(Debug, Deserialize)]
struct OpenAiNestedFn {
    name: String,
    #[serde(default)]
    arguments: Value,
}

#[derive(Debug, Deserialize)]
pub(crate) struct ExecuteOpenAiToolReq {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    tool_call_id: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    arguments: Value,
    #[serde(default)]
    function: Option<OpenAiNestedFn>,
}

fn normalize_tool_call_request(
    req: ExecuteOpenAiToolReq,
) -> Result<(Option<String>, String, Value), BoxedApiError> {
    let call_id = req.tool_call_id.or(req.id);
    let (raw_name, raw_args) = if let Some(f) = req.function {
        (f.name, f.arguments)
    } else {
        (req.name.unwrap_or_default(), req.arguments)
    };
    let name = raw_name.trim().to_string();
    if name.is_empty() {
        return Err(openai_error_response(
            StatusCode::BAD_REQUEST,
            "Tool call requires non-empty 'name' or 'function.name'.",
            "invalid_request_error",
            "missing_tool_name",
        ));
    }
    let parsed_args = match raw_args {
        Value::Null => json!({}),
        Value::String(s) if s.trim().is_empty() => json!({}),
        Value::String(s) => serde_json::from_str::<Value>(&s).map_err(|e| {
            openai_error_response(
                StatusCode::BAD_REQUEST,
                format!("Invalid JSON string in tool 'arguments': {}", e),
                "invalid_request_error",
                "invalid_tool_arguments",
            )
        })?,
        Value::Object(_) => raw_args,
        _ => {
            return Err(openai_error_response(
                StatusCode::BAD_REQUEST,
                "Tool 'arguments' must be a JSON object or JSON string.",
                "invalid_request_error",
                "invalid_tool_arguments",
            ));
        }
    };
    Ok((call_id, name, parsed_args))
}

/// `POST /api/v1/agents/openai-tools/call` — Executes an OpenAI Function-Calling tool invocation
/// (`{ name, arguments }` or `{ id, function: { name, arguments } }`) over NextEHR's exact
/// `/mcp/clinician` RBAC/facility boundary or `/mcp/patient` live ConsentGrant firewall.
/// Strictly zero auto-commit (`auto_commit: false`) for clinician prescribing/signing.
pub(crate) async fn execute_openai_agent_tool_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    payload: Result<Json<ExecuteOpenAiToolReq>, axum::extract::rejection::JsonRejection>,
) -> ApiResult<Json<Value>> {
    let caller = resolve_openai_compat_caller(&state, &headers)?;
    let Json(req) = payload.map_err(|e| {
        openai_error_response(
            StatusCode::BAD_REQUEST,
            format!("Invalid JSON payload: {}", e),
            "invalid_request_error",
            "invalid_json",
        )
    })?;
    let (tool_call_id, tool_name, args) = normalize_tool_call_request(req)?;
    let now = Utc::now();

    let result_val = match caller {
        OpenAiCompatCaller::Staff(staff) => {
            if let Err(required_perm) = clinician_mcp_tool_allowed(staff.role, &tool_name) {
                return Err(err_rbac(RbacDeniedBody::insufficient(
                    required_perm,
                    staff.role,
                )));
            }

            match tool_name.as_str() {
                "list_patients" => {
                    let patients = state.store.list_patients().map_err(map_store_error)?;
                    let refs: Vec<String> = patients
                        .iter()
                        .map(|p| format!("Patient/{}", p.patient_id))
                        .collect();
                    state
                        .store
                        .append_audit_event(
                            "SYSTEM",
                            staff.role.as_str(),
                            &staff.claims.sub,
                            "OPENAI_TOOL_LIST_PATIENTS",
                            refs,
                            &sha256_hex(
                                format!("openai_list_patients:{}", patients.len()).as_bytes(),
                            ),
                            now,
                        )
                        .map_err(map_store_error)?;
                    json!({ "patients": patients })
                }
                "get_patient_chart" => {
                    let pid = args
                        .get("patient_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            openai_error_response(
                                StatusCode::BAD_REQUEST,
                                "get_patient_chart requires 'patient_id'.",
                                "invalid_request_error",
                                "missing_patient_id",
                            )
                        })?;
                    if !HttpFhirStore::is_valid_fhir_id(pid) {
                        return Err(openai_error_response(
                            StatusCode::BAD_REQUEST,
                            "Invalid patient_id.",
                            "invalid_request_error",
                            "invalid_patient_id",
                        ));
                    }
                    ensure_staff_patient_facility_access(&state, &staff, pid)?;
                    let as_of = args.get("as_of").and_then(|v| v.as_str()).map(str::trim);
                    let (raw_envs, compile_time) =
                        if let Some(as_of_s) = as_of.filter(|s| !s.is_empty()) {
                            let dt = DateTime::parse_from_rfc3339(as_of_s)
                                .map_err(|e| {
                                    openai_error_response(
                                        StatusCode::BAD_REQUEST,
                                        format!("Invalid as_of RFC3339 timestamp: {}", e),
                                        "invalid_request_error",
                                        "invalid_as_of",
                                    )
                                })?
                                .with_timezone(&Utc);
                            let envs = state
                                .store
                                .fetch_envelopes_as_of(pid, dt)
                                .map_err(map_store_error)?;
                            (envs, dt)
                        } else {
                            let envs = state
                                .store
                                .fetch_patient_envelopes(pid)
                                .await
                                .map_err(map_store_error)?;
                            (envs, now)
                        };
                    if raw_envs.is_empty() {
                        return Err(map_store_error(StoreError::PatientNotFound(
                            pid.to_string(),
                        )));
                    }
                    let actor = ActorRole::Clinician {
                        clinician_id: staff.claims.sub.clone(),
                        display_name: staff.claims.display_name.clone(),
                    };
                    let snap = authorize_snapshot(
                        pid,
                        actor,
                        &PolicyMode::FullClinician,
                        raw_envs,
                        &state.lexicon,
                        compile_time,
                    )
                    .map_err(|e| {
                        openai_error_response(
                            StatusCode::FORBIDDEN,
                            e.to_string(),
                            "permission_error",
                            "forbidden",
                        )
                    })?;
                    let chart = compile_chart(&snap, &state.lexicon, compile_time);
                    let safety_findings =
                        evaluate_chart_read_side(&chart, &state.lexicon, chart.as_of);
                    state
                        .store
                        .append_audit_event(
                            pid,
                            staff.role.as_str(),
                            &staff.claims.sub,
                            "OPENAI_TOOL_READ_CHART",
                            vec![format!("Patient/{}", pid)],
                            &chart.safety_readset_sha256,
                            now,
                        )
                        .map_err(map_store_error)?;
                    json!({
                        "chart": chart,
                        "safety_findings": safety_findings,
                    })
                }
                "evaluate_medication_order" => {
                    let pid = args
                        .get("patient_id")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            openai_error_response(
                                StatusCode::BAD_REQUEST,
                                "evaluate_medication_order requires 'patient_id'.",
                                "invalid_request_error",
                                "missing_patient_id",
                            )
                        })?;
                    let med_name = args
                        .get("medication_name")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            openai_error_response(
                                StatusCode::BAD_REQUEST,
                                "evaluate_medication_order requires 'medication_name'.",
                                "invalid_request_error",
                                "missing_medication_name",
                            )
                        })?;
                    if !HttpFhirStore::is_valid_fhir_id(pid) {
                        return Err(openai_error_response(
                            StatusCode::BAD_REQUEST,
                            "Invalid patient_id.",
                            "invalid_request_error",
                            "invalid_patient_id",
                        ));
                    }
                    ensure_staff_patient_facility_access(&state, &staff, pid)?;
                    let raw_envs = state
                        .store
                        .fetch_patient_envelopes(pid)
                        .await
                        .map_err(map_store_error)?;
                    if raw_envs.is_empty() {
                        return Err(map_store_error(StoreError::PatientNotFound(
                            pid.to_string(),
                        )));
                    }
                    let actor = ActorRole::Clinician {
                        clinician_id: staff.claims.sub.clone(),
                        display_name: staff.claims.display_name.clone(),
                    };
                    let snap = authorize_snapshot(
                        pid,
                        actor,
                        &PolicyMode::FullClinician,
                        raw_envs,
                        &state.lexicon,
                        now,
                    )
                    .map_err(|e| {
                        openai_error_response(
                            StatusCode::FORBIDDEN,
                            e.to_string(),
                            "permission_error",
                            "forbidden",
                        )
                    })?;
                    let chart = compile_chart(&snap, &state.lexicon, now);
                    let candidate = DraftOrderCandidate {
                        medication_name: med_name.to_string(),
                        rxnorm_code: args
                            .get("rxnorm_code")
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                        dose_mg: args.get("dose_mg").and_then(|v| v.as_f64()),
                        daily_frequency: args.get("daily_frequency").and_then(|v| v.as_f64()),
                        sig: "Read-only OpenAI agent safety check".to_string(),
                    };
                    let report = evaluate_order_proposal(&candidate, &chart, &state.lexicon, now);
                    state
                        .store
                        .append_audit_event(
                            pid,
                            staff.role.as_str(),
                            &staff.claims.sub,
                            "OPENAI_TOOL_EVALUATE_ORDER",
                            vec![format!("Patient/{}", pid)],
                            &chart.safety_readset_sha256,
                            now,
                        )
                        .map_err(map_store_error)?;
                    json!({
                        "disclaimer": "Informational deterministic safety check only (non-SaMD). No autonomous prescribing — human clinician sign-off required in NextEHR.",
                        "patient_id": pid,
                        "safety_readset_sha256": chart.safety_readset_sha256,
                        "safety_report": report,
                    })
                }
                "get_security_posture" => {
                    let (chain_valid, chain_len) = match state.store.verify_audit_chain() {
                        Ok(len) => (true, len),
                        Err(_) => (false, 0),
                    };
                    json!({
                        "version": env!("CARGO_PKG_VERSION"),
                        "db_engine": state.store.db_engine_name(),
                        "data_class": state.data_class,
                        "active_kek_id": state.store.active_kek_id(),
                        "terminology_manifest": state.lexicon.manifest(),
                        "asr_status": state.asr.status_info(),
                        "audit_chain_valid": chain_valid,
                        "audit_chain_length": chain_len,
                    })
                }
                other => {
                    return Err(openai_error_response(
                        StatusCode::NOT_FOUND,
                        format!("Unknown clinician tool '{}'", other),
                        "invalid_request_error",
                        "unknown_tool",
                    ));
                }
            }
        }
        OpenAiCompatCaller::PatientGrant(grant) => {
            let pid = grant.patient_id.clone();
            let raw_envs = state
                .store
                .fetch_patient_envelopes(&pid)
                .await
                .map_err(map_store_error)?;
            let actor = ActorRole::ExternalMcpAgent {
                grant_id: grant.grant_id.clone(),
                client_name: grant.client_name.clone(),
            };
            let snap = authorize_snapshot(
                &pid,
                actor,
                &PolicyMode::ConsentFilteredGrant(grant.clone()),
                raw_envs,
                &state.lexicon,
                now,
            )
            .map_err(|e| {
                openai_error_response(
                    StatusCode::FORBIDDEN,
                    e.to_string(),
                    "permission_error",
                    "forbidden",
                )
            })?;
            let chart = compile_chart(&snap, &state.lexicon, now);

            let out = match tool_name.as_str() {
                "get_health_summary" => json!({
                    "patient_name": chart.safety_banner.patient_name,
                    "completeness": chart.completeness,
                    "notices": chart.notices,
                    "allergies": chart.safety_banner.allergies,
                    "conditions": chart.conditions,
                    "active_medications": chart.active_medications,
                    "latest_labs": chart.lab_trends,
                }),
                "get_lab_trends" => {
                    let q = args
                        .get("query")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_lowercase();
                    let trends: Vec<_> = chart
                        .lab_trends
                        .into_iter()
                        .filter(|t| {
                            q.is_empty()
                                || t.display.to_lowercase().contains(&q)
                                || t.loinc.to_lowercase().contains(&q)
                        })
                        .collect();
                    json!({
                        "completeness": chart.completeness,
                        "notices": chart.notices,
                        "trends": trends,
                    })
                }
                "get_medications" => json!({
                    "completeness": chart.completeness,
                    "notices": chart.notices,
                    "active_medications": chart.active_medications,
                    "stopped_medications": chart.stopped_medications,
                }),
                "get_visit_notes" => {
                    if !grant.allow_unstructured_notes {
                        return Err(openai_error_response(
                            StatusCode::FORBIDDEN,
                            "Unstructured clinical notes are disabled by the patient's ConsentGrant.",
                            "permission_error",
                            "notes_not_permitted",
                        ));
                    }
                    json!({
                        "completeness": chart.completeness,
                        "notices": chart.notices,
                        "documents": chart.documents,
                    })
                }
                "log_patient_observation" => {
                    if !grant.allow_patient_observation_write {
                        return Err(openai_error_response(
                            StatusCode::FORBIDDEN,
                            "Patient observation write disabled on this ConsentGrant.",
                            "permission_error",
                            "write_not_permitted",
                        ));
                    }
                    let loinc_code = args
                        .get("loinc_code")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            openai_error_response(
                                StatusCode::BAD_REQUEST,
                                "log_patient_observation requires 'loinc_code'.",
                                "invalid_request_error",
                                "missing_loinc_code",
                            )
                        })?;
                    let display = args
                        .get("display")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            openai_error_response(
                                StatusCode::BAD_REQUEST,
                                "log_patient_observation requires 'display'.",
                                "invalid_request_error",
                                "missing_display",
                            )
                        })?;
                    let value = args.get("value").and_then(|v| v.as_f64()).ok_or_else(|| {
                        openai_error_response(
                            StatusCode::BAD_REQUEST,
                            "log_patient_observation requires numeric 'value'.",
                            "invalid_request_error",
                            "missing_value",
                        )
                    })?;
                    let unit = args
                        .get("unit")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            openai_error_response(
                                StatusCode::BAD_REQUEST,
                                "log_patient_observation requires 'unit'.",
                                "invalid_request_error",
                                "missing_unit",
                            )
                        })?;
                    let obs_id = format!("obs-agent-{}", Uuid::new_v4());
                    let mut raw = json!({
                        "resourceType": "Observation",
                        "id": obs_id,
                        "status": "final",
                        "code": {
                            "coding": [{ "system": "http://loinc.org", "code": loinc_code, "display": display }],
                            "text": display
                        },
                        "valueQuantity": { "value": value, "unit": unit },
                        "effectiveDateTime": now.to_rfc3339(),
                    });
                    if let Some(note) = args.get("note").and_then(|v| v.as_str()) {
                        raw.as_object_mut()
                            .unwrap()
                            .insert("note".to_string(), json!([{ "text": note }]));
                    }
                    let env = StoredResourceEnvelope::new(
                        &pid,
                        format!("openai-agent:{}", grant.client_name),
                        TrustTier::ExternalAgentLogged,
                        "v1",
                        now,
                        Some(now),
                        raw,
                    )
                    .map_err(|e| {
                        openai_error_response(
                            StatusCode::BAD_REQUEST,
                            e,
                            "invalid_request_error",
                            "invalid_observation",
                        )
                    })?;
                    state.store.upsert_envelope(&env).map_err(map_store_error)?;
                    json!({
                        "status": "logged",
                        "resource_id": obs_id,
                        "trust_tier": "external_agent_logged",
                    })
                }
                "check_medication_safety" => {
                    let med_name = args
                        .get("medication_name")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            openai_error_response(
                                StatusCode::BAD_REQUEST,
                                "check_medication_safety requires 'medication_name'.",
                                "invalid_request_error",
                                "missing_medication_name",
                            )
                        })?;
                    let candidate = DraftOrderCandidate {
                        medication_name: med_name.to_string(),
                        rxnorm_code: args
                            .get("rxnorm_code")
                            .and_then(|v| v.as_str())
                            .map(str::to_string),
                        dose_mg: args.get("dose_mg").and_then(|v| v.as_f64()),
                        daily_frequency: args.get("daily_frequency").and_then(|v| v.as_f64()),
                        sig: "Read-only OpenAI patient agent safety check".to_string(),
                    };
                    let report = evaluate_order_proposal(&candidate, &chart, &state.lexicon, now);
                    json!({
                        "disclaimer": "Informational safety check only (non-SaMD). Prescribing requires a verified clinician in NextEHR.",
                        "completeness": chart.completeness,
                        "notices": chart.notices,
                        "safety_report": report,
                    })
                }
                "get_ips_summary" => {
                    let pack = CountryPack::from_str_param(
                        args.get("pack")
                            .and_then(|v| v.as_str())
                            .unwrap_or("us_core"),
                    );
                    let bundle = generate_ips_bundle(&snap, &chart, pack);
                    json!(bundle)
                }
                other => {
                    return Err(openai_error_response(
                        StatusCode::NOT_FOUND,
                        format!("Unknown patient tool '{}'", other),
                        "invalid_request_error",
                        "unknown_tool",
                    ));
                }
            };

            state
                .store
                .append_audit_event(
                    &pid,
                    "external_mcp_agent",
                    &grant.client_name,
                    &format!("OPENAI_TOOL_PATIENT_{}", tool_name.to_ascii_uppercase()),
                    vec![format!("Grant/{}", grant.grant_id)],
                    &chart.safety_readset_sha256,
                    now,
                )
                .map_err(map_store_error)?;
            out
        }
    };

    let content_str = serde_json::to_string_pretty(&result_val).unwrap_or_default();
    Ok(Json(json!({
        "tool_call_id": tool_call_id,
        "name": tool_name,
        "role": "tool",
        "content": content_str,
        "result": result_val,
        "auto_commit": false,
    })))
}
