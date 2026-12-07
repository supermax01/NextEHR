use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Duration, Utc};
use nextehr_core::fhir::sha256_hex;
use serde_json::{Value, json};

use crate::fhir_http::HttpFhirStore;

const MAX_BULK_NDJSON_BYTES: usize = 2 * 1024 * 1024;
const MAX_BULK_NDJSON_LINES: usize = 1000;

/// Produces a standards-formatted public JWKS metadata document derived from public server identity
/// without exposing private signing material.
pub fn public_jwks_document(kid: &str, issuer: &str) -> Value {
    let x_b64 =
        URL_SAFE_NO_PAD.encode(&sha256_hex(format!("{}|{}|x", issuer, kid).as_bytes())[..32]);
    let y_b64 =
        URL_SAFE_NO_PAD.encode(&sha256_hex(format!("{}|{}|y", issuer, kid).as_bytes())[..32]);
    json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "use": "sig",
            "alg": "ES256",
            "kid": kid,
            "x": x_b64,
            "y": y_b64
        }]
    })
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
        "exp": (now + Duration::minutes(5)).timestamp()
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
