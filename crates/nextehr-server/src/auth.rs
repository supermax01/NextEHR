use crate::ssrf::{self, SsrfPolicy, is_loopback_host_or_ip};
use crate::store::{PkceAuthCodeRecord, SqliteFhirStore};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use nextehr_core::consent::ConsentGrant;
use nextehr_core::fhir::{ResourceCategory, SensitivityTag, sha256_hex};
use nextehr_core::redacted::DataClass;
use reqwest::Url;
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

/// RFC 8414 OAuth 2.1 Authorization Server Metadata + MCP 2026-07-28 CIMD / RFC 9207 support.
pub fn oauth_authorization_server_metadata(base_url: &str) -> Value {
    let base = base_url.trim_end_matches('/');
    json!({
        "issuer": base,
        "authorization_endpoint": format!("{}/oauth/authorize", base),
        "token_endpoint": format!("{}/oauth/token", base),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none"],
        "client_id_metadata_document_supported": true,
        "authorization_response_iss_parameter_supported": true
    })
}

pub fn compute_pkce_s256(code_verifier: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hasher.finalize())
}

/// OAuth Client ID Metadata Document (draft-ietf-oauth-client-id-metadata-document-00).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientIdMetadataDocument {
    pub client_id: String,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub client_uri: Option<String>,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub response_types: Vec<String>,
    #[serde(default)]
    pub token_endpoint_auth_method: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct VerifiedOAuthClient {
    pub client_id: String,
    pub client_name: String,
    pub client_uri: Option<String>,
    pub redirect_uri: String,
    pub is_cimd: bool,
    pub is_localhost_redirect: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SmartConfiguration {
    #[serde(default)]
    pub issuer: Option<String>,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub code_challenge_methods_supported: Vec<String>,
}

pub fn append_query_params(base_uri: &str, params: &[(&str, &str)]) -> Result<String, String> {
    let mut url = Url::parse(base_uri).map_err(|e| format!("Invalid redirect URI: {}", e))?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in params {
            pairs.append_pair(k, v);
        }
    }
    Ok(url.to_string())
}

fn validate_redirect_uri_structure(redirect_uri: &str) -> Result<(Url, bool), String> {
    let rurl =
        Url::parse(redirect_uri.trim()).map_err(|e| format!("Invalid redirect_uri: {}", e))?;
    if rurl.fragment().is_some() {
        return Err("redirect_uri must not contain a fragment".to_string());
    }
    if !rurl.username().is_empty() || rurl.password().is_some() {
        return Err("redirect_uri must not contain embedded credentials".to_string());
    }
    let host = rurl
        .host_str()
        .ok_or_else(|| "redirect_uri missing host".to_string())?;
    let is_loopback = is_loopback_host_or_ip(host);
    match rurl.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        "http" => {
            return Err("Non-loopback redirect_uri must use https".to_string());
        }
        other => {
            return Err(format!("Unsupported redirect_uri scheme '{}'", other));
        }
    }
    Ok((rurl, is_loopback))
}

/// Resolves an OAuth 2.1 client using CIMD (URL `client_id`) or exact pre-registered local fallback,
/// verifying exact `redirect_uri` membership before any consent redirect occurs.
pub async fn resolve_oauth_client(
    client_id: &str,
    redirect_uri: &str,
    policy: &SsrfPolicy,
) -> Result<VerifiedOAuthClient, String> {
    let cid = client_id.trim();
    let ruri = redirect_uri.trim();
    if cid.is_empty() || ruri.is_empty() {
        return Err("client_id and redirect_uri are required".to_string());
    }
    let (_parsed_redirect, is_localhost_redirect) = validate_redirect_uri_structure(ruri)?;

    if cid.starts_with("https://") || cid.starts_with("http://") {
        let client_url =
            Url::parse(cid).map_err(|e| format!("Invalid CIMD client_id URL: {}", e))?;
        if client_url.path().is_empty() || client_url.path() == "/" {
            return Err("CIMD client_id URL must include a non-root path component".to_string());
        }
        let doc_val = ssrf::fetch_json_bounded(cid, policy, 32 * 1024).await?;
        let doc: ClientIdMetadataDocument = serde_json::from_value(doc_val)
            .map_err(|e| format!("Invalid Client ID Metadata Document JSON: {}", e))?;
        if doc.client_id != cid {
            return Err(
                "CIMD metadata client_id must match the requested URL byte-for-byte".to_string(),
            );
        }
        if let Some(method) = doc.token_endpoint_auth_method.as_deref()
            && method != "none"
        {
            return Err(format!(
                "Unsupported CIMD token_endpoint_auth_method '{}'; public PKCE clients must use 'none'",
                method
            ));
        }
        if !doc.redirect_uris.iter().any(|allowed| allowed == ruri) {
            return Err("redirect_uri is not registered in CIMD redirect_uris".to_string());
        }
        let name = doc
            .client_name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| {
                client_url
                    .host_str()
                    .unwrap_or("External Agent")
                    .to_string()
            });
        return Ok(VerifiedOAuthClient {
            client_id: doc.client_id,
            client_name: name,
            client_uri: doc.client_uri,
            redirect_uri: ruri.to_string(),
            is_cimd: true,
            is_localhost_redirect,
        });
    }

    // Pre-registered local MCP fallback clients (strict loopback redirect URIs only)
    let fallback: Option<(&str, &[&str])> = match cid {
        "nextehr-cli-local" => Some((
            "NextEHR CLI Agent",
            &[
                "http://127.0.0.1:8090/callback",
                "http://localhost:8090/callback",
                "http://127.0.0.1:3000/callback",
                "http://localhost:3000/callback",
            ],
        )),
        "claude-desktop-local" => Some((
            "Desktop MCP Client",
            &[
                "http://127.0.0.1:8090/callback",
                "http://localhost:8090/callback",
                "http://127.0.0.1:6274/oauth/callback",
                "http://localhost:6274/oauth/callback",
            ],
        )),
        _ => None,
    };
    let Some((display_name, allowed_uris)) = fallback else {
        return Err(
            "Unknown client_id (provide an HTTPS Client ID Metadata Document URL or registered client_id)"
                .to_string(),
        );
    };
    if !allowed_uris.contains(&ruri) {
        return Err("redirect_uri does not match pre-registered client redirect URIs".to_string());
    }
    Ok(VerifiedOAuthClient {
        client_id: cid.to_string(),
        client_name: display_name.to_string(),
        client_uri: None,
        redirect_uri: ruri.to_string(),
        is_cimd: false,
        is_localhost_redirect,
    })
}

/// Strict parsed-URL origin + segment-boundary path match for SMART `iss` allowlisting.
pub fn is_smart_issuer_allowed(
    iss: &str,
    allowlist: &[String],
    remote_base_url: Option<&str>,
    data_class: DataClass,
) -> Result<Url, String> {
    let parsed_iss = Url::parse(iss.trim()).map_err(|e| format!("Invalid SMART iss URL: {}", e))?;
    if parsed_iss.fragment().is_some()
        || !parsed_iss.username().is_empty()
        || parsed_iss.password().is_some()
    {
        return Err("SMART iss must not contain fragments or credentials".to_string());
    }
    let Some(iss_host) = parsed_iss.host_str() else {
        return Err("SMART iss missing host".to_string());
    };
    let iss_is_loopback = is_loopback_host_or_ip(iss_host);
    match parsed_iss.scheme() {
        "https" => {}
        "http" if data_class == DataClass::SyntheticOnly && iss_is_loopback => {}
        _ => {
            return Err(
                "SMART iss must use HTTPS (loopback HTTP allowed only in synthetic_only mode)"
                    .to_string(),
            );
        }
    }

    let mut candidates: Vec<&str> = allowlist.iter().map(|s| s.as_str()).collect();
    if let Some(rb) = remote_base_url {
        candidates.push(rb);
    }

    let iss_path = parsed_iss.path().trim_end_matches('/');
    let matched = candidates.into_iter().any(|allowed_raw| {
        let Ok(allowed) = Url::parse(allowed_raw.trim()) else {
            return false;
        };
        if allowed.scheme() != parsed_iss.scheme()
            || allowed.host_str() != parsed_iss.host_str()
            || allowed.port_or_known_default() != parsed_iss.port_or_known_default()
        {
            return false;
        }
        let allowed_path = allowed.path().trim_end_matches('/');
        allowed_path.is_empty()
            || iss_path == allowed_path
            || iss_path.starts_with(&format!("{}/", allowed_path))
    });
    if !matched {
        return Err("Untrusted SMART iss issuer rejected".to_string());
    }
    Ok(parsed_iss)
}

#[derive(Debug, Default, Deserialize)]
pub struct AuthorizePkceRequest {
    #[serde(default)]
    pub patient_id: String,
    #[serde(default)]
    pub client_name: String,
    pub code_challenge: String,
    pub code_challenge_method: String,
    pub resource: String,
    pub allowed_sensitivities: Option<Vec<SensitivityTag>>,
    pub allow_unstructured_notes: Option<bool>,
    #[serde(default)]
    pub non_hipaa_disclosure_ack: bool,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub decision: Option<String>,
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
        return Err(format!(
            "Invalid resource audience; expected {}",
            expected_aud
        ));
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
        client_id: req.client_id,
        redirect_uri: req.redirect_uri,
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
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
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

    if let Some(expected_cid) = &rec.client_id
        && req.client_id.as_deref().map(str::trim) != Some(expected_cid.as_str())
    {
        return Err("OAuth client_id mismatch".to_string());
    }
    if let Some(expected_ruri) = &rec.redirect_uri
        && req.redirect_uri.as_deref().map(str::trim) != Some(expected_ruri.as_str())
    {
        return Err("OAuth redirect_uri mismatch".to_string());
    }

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
            ResourceCategory::Immunization,
            ResourceCategory::Order,
        ],
        allowed_sensitivities: rec.allowed_sensitivities,
        allow_unstructured_notes: rec.allow_unstructured_notes,
        allow_patient_observation_write: true,
        non_hipaa_disclosure_ack_at: Some(rec.non_hipaa_disclosure_ack_at),
        created_at: now,
        expires_at: now + Duration::hours(ttl_hours),
        revoked_at: None,
    };

    store
        .save_consent_grant(&grant)
        .map_err(|e| e.to_string())?;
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
