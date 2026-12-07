use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use reqwest::Url;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::time::Duration;
use uuid::Uuid;

use crate::fhir_http::HttpFhirStore;
use crate::ssrf::{self, SsrfPolicy};

const MAX_BULK_NDJSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_BULK_NDJSON_LINES: usize = 1000;
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_STATUS_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_BULK_STATUS_POLLS: usize = 3;

/// ES256 (ECDSA P-256 / SHA-256) SMART Backend Services signer backed by `ring`.
pub struct SmartBackendSigner {
    kid: String,
    key_pair: EcdsaKeyPair,
    rng: SystemRandom,
}

impl SmartBackendSigner {
    /// Generates an ephemeral P-256 keypair in memory for ES256 client assertions and JWKS export.
    pub fn generate_ephemeral(kid: impl Into<String>) -> Result<Self, String> {
        let kid = kid.into();
        if kid.trim().is_empty() {
            return Err("JWKS kid must not be empty".to_string());
        }
        let rng = SystemRandom::new();
        let pkcs8_doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| "Failed to generate ephemeral P-256 keypair".to_string())?;
        Self::from_pkcs8(kid, pkcs8_doc.as_ref())
    }

    /// Loads an ES256 keypair from unencrypted PKCS#8 DER bytes.
    pub fn from_pkcs8(kid: impl Into<String>, pkcs8_der: &[u8]) -> Result<Self, String> {
        let kid = kid.into();
        if kid.trim().is_empty() {
            return Err("JWKS kid must not be empty".to_string());
        }
        let rng = SystemRandom::new();
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8_der, &rng)
            .map_err(|e| format!("Invalid P-256 PKCS#8 key material: {}", e))?;
        Ok(Self { kid, key_pair, rng })
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// Emits an RFC 7517 public JWKS document containing the real P-256 EC coordinates.
    pub fn public_jwks_document(&self) -> Value {
        let pub_bytes = self.key_pair.public_key().as_ref();
        // SEC1 uncompressed point on P-256: 0x04 || X (32 bytes) || Y (32 bytes).
        assert_eq!(
            pub_bytes.len(),
            65,
            "P-256 uncompressed public key must be 65 bytes"
        );
        assert_eq!(
            pub_bytes[0], 0x04,
            "P-256 public key must use uncompressed SEC1 prefix"
        );
        let x_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
        let y_b64 = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);
        json!({
            "keys": [{
                "kty": "EC",
                "crv": "P-256",
                "use": "sig",
                "alg": "ES256",
                "kid": self.kid,
                "x": x_b64,
                "y": y_b64
            }]
        })
    }

    /// Signs a compact ES256 JWS (`b64url(hdr).b64url(claims).b64url(sig)`) for RFC 7523 client authentication.
    pub fn sign_client_assertion(
        &self,
        client_id: &str,
        token_endpoint: &str,
        jti: &str,
        now: DateTime<Utc>,
    ) -> Result<String, String> {
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "kid": self.kid,
        });
        let claims =
            build_smart_backend_client_assertion_payload(client_id, token_endpoint, jti, now);
        let hdr_bytes = serde_json::to_vec(&header)
            .map_err(|e| format!("Failed to serialize JWS header: {}", e))?;
        let claims_bytes = serde_json::to_vec(&claims)
            .map_err(|e| format!("Failed to serialize JWS claims: {}", e))?;
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(hdr_bytes),
            URL_SAFE_NO_PAD.encode(claims_bytes)
        );
        let sig = self
            .key_pair
            .sign(&self.rng, signing_input.as_bytes())
            .map_err(|_| "ES256 signature generation failed".to_string())?;
        Ok(format!(
            "{}.{}",
            signing_input,
            URL_SAFE_NO_PAD.encode(sig.as_ref())
        ))
    }
}

/// Verifies a compact ES256 JWS against an RFC 7517 P-256 JWK and returns the parsed claims JSON.
/// Fails closed on malformed tokens, tampered bytes, unsupported algorithms, or invalid JWKs.
pub fn verify_es256_jws_with_jwk(jws: &str, jwk: &Value) -> Result<Value, String> {
    let mut parts = jws.split('.');
    let hdr_b64 = parts.next().ok_or("Missing JWS header")?;
    let claims_b64 = parts.next().ok_or("Missing JWS payload")?;
    let sig_b64 = parts.next().ok_or("Missing JWS signature")?;
    if parts.next().is_some() {
        return Err("Malformed compact JWS".to_string());
    }

    let hdr_bytes = URL_SAFE_NO_PAD
        .decode(hdr_b64)
        .map_err(|_| "Invalid JWS header base64url".to_string())?;
    let hdr_val: Value =
        serde_json::from_slice(&hdr_bytes).map_err(|_| "Invalid JWS header JSON".to_string())?;
    if hdr_val.get("alg").and_then(|v| v.as_str()) != Some("ES256") {
        return Err("Unsupported JWS alg (expected ES256)".to_string());
    }
    if let (Some(hdr_kid), Some(jwk_kid)) = (
        hdr_val.get("kid").and_then(|v| v.as_str()),
        jwk.get("kid").and_then(|v| v.as_str()),
    ) && hdr_kid != jwk_kid
    {
        return Err("JWS kid does not match JWK kid".to_string());
    }

    if jwk.get("kty").and_then(|v| v.as_str()) != Some("EC")
        || jwk.get("crv").and_then(|v| v.as_str()) != Some("P-256")
    {
        return Err("Invalid JWK kty/crv (expected EC P-256)".to_string());
    }
    if let Some(alg) = jwk.get("alg").and_then(|v| v.as_str())
        && alg != "ES256"
    {
        return Err("Unsupported JWK alg (expected ES256)".to_string());
    }

    let x_b64 = jwk
        .get("x")
        .and_then(|v| v.as_str())
        .ok_or("JWK missing EC x coordinate")?;
    let y_b64 = jwk
        .get("y")
        .and_then(|v| v.as_str())
        .ok_or("JWK missing EC y coordinate")?;
    let x = URL_SAFE_NO_PAD
        .decode(x_b64)
        .map_err(|_| "Invalid JWK x base64url".to_string())?;
    let y = URL_SAFE_NO_PAD
        .decode(y_b64)
        .map_err(|_| "Invalid JWK y base64url".to_string())?;
    if x.len() != 32 || y.len() != 32 {
        return Err("Invalid P-256 coordinate length (expected 32 bytes each)".to_string());
    }

    let mut sec1_pub = Vec::with_capacity(65);
    sec1_pub.push(0x04);
    sec1_pub.extend_from_slice(&x);
    sec1_pub.extend_from_slice(&y);

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| "Invalid JWS signature base64url".to_string())?;
    if sig_bytes.len() != 64 {
        return Err("Invalid ES256 signature length".to_string());
    }

    let signing_input = format!("{}.{}", hdr_b64, claims_b64);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &sec1_pub)
        .verify(signing_input.as_bytes(), &sig_bytes)
        .map_err(|_| "ES256 JWS signature verification failed".to_string())?;

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| "Invalid JWS claims base64url".to_string())?;
    serde_json::from_slice(&claims_bytes).map_err(|e| format!("Invalid JWS claims JSON: {}", e))
}

/// Builds an RFC 7523 / SMART Backend Services client assertion claims payload.
pub fn build_smart_backend_client_assertion_payload(
    client_id: &str,
    token_endpoint: &str,
    jti: &str,
    now: DateTime<Utc>,
) -> Value {
    json!({
        "iss": client_id,
        "sub": client_id,
        "aud": token_endpoint,
        "jti": jti,
        "iat": now.timestamp(),
        "exp": (now + ChronoDuration::minutes(5)).timestamp()
    })
}

/// Parses bounded FHIR Bulk Data NDJSON (`application/fhir+ndjson`) into `(patient_id, resource)` tuples.
pub fn parse_bulk_ndjson_lines(
    ndjson: &str,
    max_lines: usize,
) -> Result<Vec<(String, Value)>, String> {
    if ndjson.len() > MAX_BULK_NDJSON_BYTES {
        return Err("Bulk NDJSON exceeds 2 MiB limit".to_string());
    }
    let cap = max_lines.min(MAX_BULK_NDJSON_LINES);
    let mut out = Vec::new();
    for (idx, raw_line) in ndjson.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if out.len() >= cap {
            return Err(format!("Bulk NDJSON exceeds {} line limit", cap));
        }
        let val: Value = serde_json::from_str(line)
            .map_err(|e| format!("Invalid JSON on NDJSON line {}: {}", idx + 1, e))?;
        let rtype = val
            .get("resourceType")
            .and_then(|v| v.as_str())
            .ok_or_else(|| format!("NDJSON line {} missing resourceType", idx + 1))?;
        let pid = if rtype == "Patient" {
            val.get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("Patient on line {} missing id", idx + 1))?
                .to_string()
        } else {
            let sref = val
                .pointer("/subject/reference")
                .or_else(|| val.pointer("/patient/reference"))
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    format!("{} on line {} missing Patient reference", rtype, idx + 1)
                })?;
            let stripped = sref.strip_prefix("Patient/").unwrap_or(sref);
            stripped.to_string()
        };
        if !HttpFhirStore::is_valid_fhir_id(&pid) {
            return Err(format!("Invalid patient ID '{}' on line {}", pid, idx + 1));
        }
        out.push((pid, val));
    }
    if out.is_empty() {
        return Err("Bulk NDJSON payload contained zero resources".to_string());
    }
    Ok(out)
}

fn build_pinned_no_redirect_client(
    host: &str,
    pinned_addr: SocketAddr,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .resolve(host, pinned_addr)
        .build()
        .map_err(|e| format!("HTTP client build error: {}", e))
}

async fn read_bounded_response_bytes(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length()
        && cl > max_bytes as u64
    {
        return Err(format!(
            "Upstream response exceeds {} byte limit",
            max_bytes
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Failed reading upstream body: {}", e))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "Upstream response exceeds {} byte limit",
                max_bytes
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

async fn resolve_pinned_get(
    raw_url: &str,
    policy: &SsrfPolicy,
    bearer_token: &str,
    accept: &str,
    extra_prefer_async: bool,
) -> Result<(Url, reqwest::Response), String> {
    let (url, host, pinned_addr) = ssrf::validate_and_resolve_url(raw_url, policy).await?;
    let client = build_pinned_no_redirect_client(&host, pinned_addr)?;
    let mut req = client
        .get(url.clone())
        .bearer_auth(bearer_token)
        .header("Accept", accept);
    if extra_prefer_async {
        req = req.header("Prefer", "respond-async");
    }
    let resp = req
        .send()
        .await
        .map_err(|e| format!("Outbound SMART bulk GET failed: {}", e))?;
    Ok((url, resp))
}

fn resolve_content_location(base: &Url, resp: &reqwest::Response) -> Result<String, String> {
    let loc = resp
        .headers()
        .get(reqwest::header::CONTENT_LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Bulk $export 202 response missing Content-Location header".to_string())?;
    base.join(loc)
        .map(|u| u.to_string())
        .map_err(|e| format!("Invalid Content-Location URL: {}", e))
}

/// Executes a full SMART Backend Services Bulk Data `$export` flow (RFC 7523 ES256 client assertion,
/// async kickoff, `Content-Location` polling, and bounded NDJSON download) with strict SSRF pinning.
/// Never logs or returns the upstream `access_token`.
pub async fn execute_smart_backend_bulk_export(
    signer: &SmartBackendSigner,
    client_id: &str,
    token_endpoint: &str,
    fhir_base_url: &str,
    group_id: Option<&str>,
    ssrf_policy: SsrfPolicy,
) -> Result<Vec<(String, Value)>, String> {
    let cid = client_id.trim();
    if cid.is_empty() {
        return Err("client_id is required".to_string());
    }
    let clean_base = fhir_base_url.trim().trim_end_matches('/');
    if clean_base.is_empty() {
        return Err("fhir_base_url is required".to_string());
    }
    let export_url = if let Some(gid) = group_id.map(str::trim).filter(|s| !s.is_empty()) {
        if !HttpFhirStore::is_valid_fhir_id(gid) {
            return Err("Invalid FHIR group_id".to_string());
        }
        format!("{}/Group/{}/$export", clean_base, gid)
    } else {
        format!("{}/Patient/$export", clean_base)
    };

    // 1. Acquire short-lived backend access token via ES256 RFC 7523 client assertion
    let jti = Uuid::new_v4().to_string();
    let assertion = signer.sign_client_assertion(cid, token_endpoint, &jti, Utc::now())?;
    let (tok_url, tok_host, tok_addr) =
        ssrf::validate_and_resolve_url(token_endpoint, &ssrf_policy).await?;
    let tok_client = build_pinned_no_redirect_client(&tok_host, tok_addr)?;
    let tok_resp = tok_client
        .post(tok_url)
        .header("Accept", "application/json")
        .form(&[
            ("grant_type", "client_credentials"),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", assertion.as_str()),
            ("scope", "system/*.read"),
        ])
        .send()
        .await
        .map_err(|e| format!("SMART backend token request failed: {}", e))?;
    if !tok_resp.status().is_success() {
        return Err(format!(
            "SMART backend token endpoint returned HTTP {}",
            tok_resp.status().as_u16()
        ));
    }
    let tok_bytes = read_bounded_response_bytes(tok_resp, MAX_TOKEN_RESPONSE_BYTES).await?;
    let tok_json: Value = serde_json::from_slice(&tok_bytes)
        .map_err(|e| format!("Invalid SMART backend token JSON: {}", e))?;
    let access_token = tok_json
        .get("access_token")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "SMART backend token response missing access_token".to_string())?
        .to_string();

    // 2. Kick off $export
    let (kickoff_url, kickoff_resp) = resolve_pinned_get(
        &export_url,
        &ssrf_policy,
        &access_token,
        "application/fhir+json",
        true,
    )
    .await?;

    let manifest: Value = if kickoff_resp.status() == reqwest::StatusCode::OK {
        let bytes = read_bounded_response_bytes(kickoff_resp, MAX_STATUS_MANIFEST_BYTES).await?;
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("Invalid bulk export manifest JSON: {}", e))?
    } else if kickoff_resp.status() == reqwest::StatusCode::ACCEPTED {
        let mut status_url = resolve_content_location(&kickoff_url, &kickoff_resp)?;
        let mut completed_manifest: Option<Value> = None;
        for _poll in 0..MAX_BULK_STATUS_POLLS {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let (poll_base, poll_resp) = resolve_pinned_get(
                &status_url,
                &ssrf_policy,
                &access_token,
                "application/json",
                false,
            )
            .await?;
            if poll_resp.status() == reqwest::StatusCode::OK {
                let bytes =
                    read_bounded_response_bytes(poll_resp, MAX_STATUS_MANIFEST_BYTES).await?;
                let val: Value = serde_json::from_slice(&bytes)
                    .map_err(|e| format!("Invalid bulk export status manifest JSON: {}", e))?;
                completed_manifest = Some(val);
                break;
            } else if poll_resp.status() == reqwest::StatusCode::ACCEPTED {
                if let Ok(next_loc) = resolve_content_location(&poll_base, &poll_resp) {
                    status_url = next_loc;
                }
            } else {
                return Err(format!(
                    "Bulk export status endpoint returned HTTP {}",
                    poll_resp.status().as_u16()
                ));
            }
        }
        completed_manifest.ok_or_else(|| {
            format!(
                "Bulk export did not complete within {} status polls",
                MAX_BULK_STATUS_POLLS
            )
        })?
    } else {
        return Err(format!(
            "Bulk $export kickoff returned HTTP {}",
            kickoff_resp.status().as_u16()
        ));
    };

    // 3. Download each output[].url NDJSON file within the 2 MiB / 1000-line aggregate budget
    let outputs = manifest
        .get("output")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "Bulk export manifest missing output array".to_string())?;
    if outputs.is_empty() {
        return Err("Bulk export manifest contained zero output files".to_string());
    }

    let mut total_bytes = 0usize;
    let mut parsed_all = Vec::new();
    for item in outputs {
        let file_url = item
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Bulk export output entry missing url".to_string())?;
        let resolved_file_url = kickoff_url
            .join(file_url)
            .map(|u| u.to_string())
            .unwrap_or_else(|_| file_url.to_string());
        let remaining_bytes = MAX_BULK_NDJSON_BYTES.saturating_sub(total_bytes);
        if remaining_bytes == 0 {
            return Err("Bulk NDJSON exceeds 2 MiB limit".to_string());
        }
        let (_furl, file_resp) = resolve_pinned_get(
            &resolved_file_url,
            &ssrf_policy,
            &access_token,
            "application/fhir+ndjson",
            false,
        )
        .await?;
        if !file_resp.status().is_success() {
            return Err(format!(
                "Bulk export file download returned HTTP {}",
                file_resp.status().as_u16()
            ));
        }
        let bytes = read_bounded_response_bytes(file_resp, remaining_bytes).await?;
        total_bytes = total_bytes.saturating_add(bytes.len());
        let ndjson_str = String::from_utf8(bytes)
            .map_err(|e| format!("Bulk export NDJSON is not valid UTF-8: {}", e))?;
        if ndjson_str.trim().is_empty() {
            continue;
        }
        let remaining_lines = MAX_BULK_NDJSON_LINES.saturating_sub(parsed_all.len());
        if remaining_lines == 0 {
            return Err(format!(
                "Bulk NDJSON exceeds {} line limit",
                MAX_BULK_NDJSON_LINES
            ));
        }
        let mut chunk = parse_bulk_ndjson_lines(&ndjson_str, remaining_lines)?;
        parsed_all.append(&mut chunk);
    }

    if parsed_all.is_empty() {
        return Err("Bulk export NDJSON files contained zero resources".to_string());
    }
    Ok(parsed_all)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn es256_sign_verify_and_tamper_rejection() {
        let signer = SmartBackendSigner::generate_ephemeral("nextehr-test-kid").unwrap();
        let jwks = signer.public_jwks_document();
        let jwk = &jwks["keys"][0];
        assert_eq!(jwk["kty"], "EC");
        assert_eq!(jwk["crv"], "P-256");
        assert_eq!(jwk["alg"], "ES256");
        assert_eq!(jwk["use"], "sig");
        assert_eq!(jwk["kid"], "nextehr-test-kid");

        let now = Utc::now();
        let jws = signer
            .sign_client_assertion(
                "nextehr-client",
                "https://ehr.example.org/oauth/token",
                "jti-123",
                now,
            )
            .unwrap();
        let verified_claims = verify_es256_jws_with_jwk(&jws, jwk).unwrap();
        assert_eq!(verified_claims["iss"], "nextehr-client");
        assert_eq!(verified_claims["sub"], "nextehr-client");
        assert_eq!(
            verified_claims["aud"],
            "https://ehr.example.org/oauth/token"
        );
        assert_eq!(verified_claims["jti"], "jti-123");

        // 1-byte tamper in signature must fail closed
        let mut tampered_bytes = jws.as_bytes().to_vec();
        let last = tampered_bytes.len() - 2;
        tampered_bytes[last] = if tampered_bytes[last] == b'A' {
            b'B'
        } else {
            b'A'
        };
        let tampered_jws = String::from_utf8(tampered_bytes).unwrap();
        assert!(verify_es256_jws_with_jwk(&tampered_jws, jwk).is_err());

        // 1-byte tamper in payload must fail closed
        let mut parts: Vec<String> = jws.split('.').map(str::to_string).collect();
        let mut pbytes = parts[1].as_bytes().to_vec();
        pbytes[2] = if pbytes[2] == b'a' { b'b' } else { b'a' };
        parts[1] = String::from_utf8(pbytes).unwrap();
        assert!(verify_es256_jws_with_jwk(&parts.join("."), jwk).is_err());
    }
}
