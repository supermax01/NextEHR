use crate::store::{PkceAuthCodeRecord, SqliteFhirStore};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use nextehr_core::consent::ConsentGrant;
use nextehr_core::fhir::{ResourceCategory, SensitivityTag, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClinicianClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub display_name: String,
    pub npi: String,
    pub role: String,
    pub iat: i64,
    pub exp: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatientClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub display_name: String,
    pub role: String,
    pub iat: i64,
    pub exp: i64,
}

fn sign_jwt_hs256<T: Serialize>(claims: &T, signing_key: &[u8]) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{}.{}", header_b64, payload_b64);
    let mut mac = HmacSha256::new_from_slice(signing_key).expect("HMAC key valid");
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{}.{}", signing_input, sig_b64)
}

fn verify_jwt_hs256<T: for<'de> Deserialize<'de>>(
    token: &str,
    signing_key: &[u8],
) -> Result<T, String> {
    let mut parts = token.split('.');
    let h = parts.next().ok_or("missing JWT header")?;
    let p = parts.next().ok_or("missing JWT payload")?;
    let s = parts.next().ok_or("missing JWT signature")?;
    if parts.next().is_some() {
        return Err("malformed JWT".to_string());
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(h)
        .map_err(|_| "invalid JWT header".to_string())?;
    let hdr_val: Value =
        serde_json::from_slice(&hdr_bytes).map_err(|_| "invalid JWT header JSON".to_string())?;
    if hdr_val.get("alg").and_then(|v| v.as_str()) != Some("HS256") {
        return Err("unsupported JWT alg".to_string());
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| "invalid JWT signature encoding".to_string())?;
    let signing_input = format!("{}.{}", h, p);
    let mut mac = HmacSha256::new_from_slice(signing_key).expect("HMAC key valid");
    mac.update(signing_input.as_bytes());
    mac.verify_slice(&sig_bytes)
        .map_err(|_| "invalid token signature".to_string())?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(p)
        .map_err(|e| format!("invalid base64 payload: {}", e))?;
    serde_json::from_slice(&payload_bytes).map_err(|e| format!("invalid claims: {}", e))
}

/// Issues a signed HS256 JWT-style session token for authenticated clinicians.
pub fn issue_clinician_token(
    clinician_id: &str,
    display_name: &str,
    npi: &str,
    role: &str,
    signing_key: &[u8],
    now: DateTime<Utc>,
    ttl_hours: i64,
) -> String {
    let claims = ClinicianClaims {
        iss: "nextehr".to_string(),
        aud: "nextehr-clinician".to_string(),
        sub: clinician_id.to_string(),
        display_name: display_name.to_string(),
        npi: npi.to_string(),
        role: role.to_string(),
        iat: now.timestamp(),
        exp: (now + Duration::hours(ttl_hours)).timestamp(),
    };
    sign_jwt_hs256(&claims, signing_key)
}

pub fn verify_clinician_token(
    token: &str,
    signing_key: &[u8],
    now: DateTime<Utc>,
) -> Result<ClinicianClaims, String> {
    let claims: ClinicianClaims = verify_jwt_hs256(token, signing_key)?;
    if claims.iss != "nextehr" || claims.aud != "nextehr-clinician" {
        return Err("invalid clinician token issuer or audience".to_string());
    }
    if now.timestamp() >= claims.exp {
        return Err("clinician token expired".to_string());
    }
    if claims.sub.trim().is_empty()
        || !matches!(
            claims.role.as_str(),
            "attending_physician" | "clinician" | "physician" | "nurse_practitioner" | "np" | "pa"
        )
    {
        return Err("invalid clinician role".to_string());
    }
    Ok(claims)
}

/// Issues a signed HS256 JWT session token for an authenticated patient portal user.
pub fn issue_patient_token(
    patient_id: &str,
    display_name: &str,
    signing_key: &[u8],
    now: DateTime<Utc>,
    ttl_hours: i64,
) -> String {
    let claims = PatientClaims {
        iss: "nextehr".to_string(),
        aud: "nextehr-patient".to_string(),
        sub: patient_id.to_string(),
        display_name: display_name.to_string(),
        role: "patient".to_string(),
        iat: now.timestamp(),
        exp: (now + Duration::hours(ttl_hours)).timestamp(),
    };
    sign_jwt_hs256(&claims, signing_key)
}

pub fn verify_patient_token(
    token: &str,
    signing_key: &[u8],
    now: DateTime<Utc>,
) -> Result<PatientClaims, String> {
    let claims: PatientClaims = verify_jwt_hs256(token, signing_key)?;
    if claims.iss != "nextehr" || claims.aud != "nextehr-patient" {
        return Err("invalid patient token issuer or audience".to_string());
    }
    if now.timestamp() >= claims.exp {
        return Err("patient token expired".to_string());
    }
    if claims.role != "patient" || claims.sub.trim().is_empty() {
        return Err("invalid patient role".to_string());
    }
    Ok(claims)
}

/// RFC 9728 Protected Resource Metadata for `/mcp/patient`.
pub fn oauth_protected_resource_metadata(base_url: &str) -> Value {
    let base = base_url.trim_end_matches('/');
    json!({
        "resource": format!("{}/mcp/patient", base),
        "authorization_servers": [base],
        "scopes_supported": [
            "patient/*.read",
            "patient/Observation.write",
            "patient/sensitive.optin"
        ],
        "bearer_methods_supported": ["header"]
    })
}

/// RFC 8414 OAuth 2.1 Authorization Server Metadata.
pub fn oauth_authorization_server_metadata(base_url: &str) -> Value {
    let base = base_url.trim_end_matches('/');
    json!({
        "issuer": base,
        "authorization_endpoint": format!("{}/oauth/authorize", base),
        "token_endpoint": format!("{}/oauth/token", base),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"]
    })
}

pub fn compute_pkce_s256(code_verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

#[derive(Debug, Deserialize)]
pub struct AuthorizePkceRequest {
    pub patient_id: String,
    pub client_name: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub resource: String,
    pub allowed_sensitivities: Option<Vec<SensitivityTag>>,
    pub allow_unstructured_notes: Option<bool>,
    pub non_hipaa_disclosure_ack: bool,
}

pub fn issue_pkce_auth_code(
    store: &SqliteFhirStore,
    req: AuthorizePkceRequest,
    expected_resource_audience: &str,
    now: DateTime<Utc>,
) -> Result<PkceAuthCodeRecord, String> {
    if req.client_name.trim().is_empty() {
        return Err("client_name is required".to_string());
    }
    if req.code_challenge_method != "S256" {
        return Err("OAuth 2.1 requires code_challenge_method=S256".to_string());
    }
    if req.code_challenge.trim().len() < 43 {
        return Err("Invalid PKCE code_challenge".to_string());
    }
    let expected_aud = expected_resource_audience.trim_end_matches('/');
    if req.resource.trim_end_matches('/') != expected_aud {
        return Err(format!("Invalid resource audience; expected {}", expected_aud));
    }
    if !req.non_hipaa_disclosure_ack {
        return Err("Explicit non-HIPAA disclosure acknowledgment required".to_string());
    }
    if store
        .is_patient_shredded(&req.patient_id)
        .map_err(|e| e.to_string())?
    {
        return Err("Patient vault has been crypto-shredded".to_string());
    }
    let rec = PkceAuthCodeRecord {
        code: format!("nxauth_{}", Uuid::new_v4().simple()),
        patient_id: req.patient_id,
        client_name: req.client_name,
        code_challenge: req.code_challenge,
        resource_audience: req.resource.trim_end_matches('/').to_string(),
        allowed_sensitivities: req.allowed_sensitivities.unwrap_or_default(),
        allow_unstructured_notes: req.allow_unstructured_notes.unwrap_or(false),
        non_hipaa_disclosure_ack_at: now,
        expires_at: now + Duration::minutes(5),
        used_at: None,
    };
    store.save_pkce_code(&rec).map_err(|e| e.to_string())?;
    Ok(rec)
}

#[derive(Debug, Deserialize)]
pub struct ExchangePkceTokenRequest {
    pub grant_type: String,
    pub code: String,
    pub code_verifier: String,
    pub resource: String,
}

#[derive(Debug, Serialize)]
pub struct OAuthTokenResponse {
    pub access_token: String,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub resource: String,
    pub grant_id: String,
}

pub fn exchange_pkce_token(
    store: &SqliteFhirStore,
    req: ExchangePkceTokenRequest,
    now: DateTime<Utc>,
) -> Result<OAuthTokenResponse, String> {
    if req.grant_type != "authorization_code" {
        return Err("Unsupported grant_type; expected authorization_code".to_string());
    }
    if req.code_verifier.len() < 43 || req.code_verifier.len() > 128 {
        return Err("Invalid code_verifier length (RFC 7636 requires 43..=128 chars)".to_string());
    }
    let rec = store
        .consume_pkce_code(&req.code, now)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Invalid, expired, or already-used authorization code".to_string())?;

    if rec.resource_audience.trim_end_matches('/') != req.resource.trim_end_matches('/') {
        return Err("RFC 8707 resource audience mismatch".to_string());
    }

    let computed = compute_pkce_s256(&req.code_verifier);
    if computed != rec.code_challenge {
        return Err("PKCE S256 code_verifier mismatch".to_string());
    }

    let raw_token = format!("nx_mcp_{}", Uuid::new_v4().simple());
    let ttl_hours = 24;
    let grant = ConsentGrant {
        grant_id: format!("grant-{}", Uuid::new_v4()),
        patient_id: rec.patient_id.clone(),
        client_name: rec.client_name.clone(),
        token_sha256: sha256_hex(raw_token.as_bytes()),
        allowed_categories: vec![
            ResourceCategory::Demographics,
            ResourceCategory::Allergy,
            ResourceCategory::Medication,
            ResourceCategory::Condition,
            ResourceCategory::Observation,
            ResourceCategory::Encounter,
            ResourceCategory::Document,
        ],
        allowed_sensitivities: rec.allowed_sensitivities,
        allow_unstructured_notes: rec.allow_unstructured_notes,
        allow_patient_observation_write: true,
        non_hipaa_disclosure_ack_at: Some(rec.non_hipaa_disclosure_ack_at),
        created_at: now,
        expires_at: now + Duration::hours(ttl_hours),
        revoked_at: None,
    };

    store.save_consent_grant(&grant).map_err(|e| e.to_string())?;
    store
        .append_audit_event(
            &rec.patient_id,
            "oauth_pkce",
            &rec.client_name,
            "OAUTH_PKCE_GRANT_ISSUED",
            vec![format!("Grant/{}", grant.grant_id)],
            &grant.token_sha256,
            now,
        )
        .map_err(|e| e.to_string())?;

    Ok(OAuthTokenResponse {
        access_token: raw_token,
        token_type: "Bearer",
        expires_in: ttl_hours * 3600,
        resource: req.resource,
        grant_id: grant.grant_id,
    })
}

/// Builds a standard SMART on FHIR EHR Launch authorization URL for Epic, Oracle Cerner,
/// Medplum, or Helios HFS sandboxes.
pub fn build_smart_launch_url(
    auth_endpoint: &str,
    iss: &str,
    client_id: &str,
    redirect_uri: &str,
    launch_token: Option<&str>,
    code_challenge: &str,
    state: &str,
) -> String {
    let mut url = format!(
        "{}?response_type=code&client_id={}&redirect_uri={}&aud={}&scope={}&state={}&code_challenge={}&code_challenge_method=S256",
        auth_endpoint.trim_end_matches('/'),
        url_encode(client_id),
        url_encode(redirect_uri),
        url_encode(iss),
        url_encode("launch openid fhirUser patient/*.read"),
        url_encode(state),
        url_encode(code_challenge),
    );
    if let Some(launch) = launch_token {
        url.push_str("&launch=");
        url.push_str(&url_encode(launch));
    }
    url
}

fn url_encode(input: &str) -> String {
    let mut out = String::new();
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}
