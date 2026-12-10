use crate::trust::TrustTier;
use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Coarse clinical category for consent filtering and compilation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceCategory {
    Demographics,
    Allergy,
    Medication,
    Condition,
    Observation,
    Encounter,
    Document,
    Immunization,
    Order,
    Other,
}

impl ResourceCategory {
    pub fn from_fhir_type(resource_type: &str) -> Self {
        match resource_type {
            "Patient" => Self::Demographics,
            "AllergyIntolerance" => Self::Allergy,
            "MedicationRequest" | "MedicationStatement" => Self::Medication,
            "Condition" | "FamilyMemberHistory" => Self::Condition,
            "Observation" => Self::Observation,
            "Encounter" => Self::Encounter,
            "DocumentReference" | "DiagnosticReport" | "ClinicalImpression" => Self::Document,
            "Immunization" => Self::Immunization,
            "ServiceRequest" => Self::Order,
            _ => Self::Other,
        }
    }
}

/// Sensitive health categories gated OFF by default for patient MCP and configurable on doctor shares.
/// Note: Patient-side toggles represent patient-preference segmentation (consumer PHV is governed
/// by FTC HBNR / state privacy laws rather than HIPAA/42 CFR Part 2 unless operated for a covered entity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitivityTag {
    SubstanceUsePart2,
    BehavioralHealth,
    ReproductiveHealth,
    HivSti,
    Genetic,
    UnstructuredNarrative,
}

/// Reason a raw FHIR resource was quarantined instead of entering active clinical compilation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuarantineReason {
    UnrecognizedModifierExtension,
    DoNotPerformFlagged,
    EnteredInError,
    MalformedRequiredField(String),
    UnsupportedResourceType,
}

/// Lossless raw FHIR R4 resource envelope stored by NextEHR.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StoredResourceEnvelope {
    pub patient_id: String,
    pub resource_type: String,
    pub resource_id: String,
    pub version_id: String,
    pub content_sha256: String,
    pub source_system: String,
    pub trust_tier: TrustTier,
    pub fetched_at: DateTime<Utc>,
    pub recorded_at: DateTime<Utc>,
    pub effective_time: Option<DateTime<Utc>>,
    pub sensitivity_tags: Vec<SensitivityTag>,
    /// True if the resource originated from a Part 2 / SUD program or carries Part 2 metadata.
    pub is_part2_protected: bool,
    pub raw_json: Value,
}

impl StoredResourceEnvelope {
    pub fn new(
        patient_id: impl Into<String>,
        source_system: impl Into<String>,
        trust_tier: TrustTier,
        version_id: impl Into<String>,
        recorded_at: DateTime<Utc>,
        effective_time: Option<DateTime<Utc>>,
        raw_json: Value,
    ) -> Result<Self, String> {
        let resource_type = raw_json
            .get("resourceType")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing resourceType".to_string())?
            .to_string();
        let resource_id = raw_json
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "missing id".to_string())?
            .to_string();
        let canonical = canonical_json_string(&raw_json);
        let content_sha256 = sha256_hex(canonical.as_bytes());
        let (sensitivity_tags, is_part2_protected) = detect_explicit_sensitivity(&raw_json);

        Ok(Self {
            patient_id: patient_id.into(),
            resource_type,
            resource_id,
            version_id: version_id.into(),
            content_sha256,
            source_system: source_system.into(),
            trust_tier,
            fetched_at: recorded_at,
            recorded_at,
            effective_time,
            sensitivity_tags,
            is_part2_protected,
            raw_json,
        })
    }

    pub fn category(&self) -> ResourceCategory {
        ResourceCategory::from_fhir_type(&self.resource_type)
    }
}

/// Deterministic canonical JSON stringification (sorted object keys recursively, RFC 8785 style).
pub fn canonical_json_string(value: &Value) -> String {
    let normalized = sort_json_value(value);
    serde_json::to_string(&normalized).unwrap_or_else(|_| "null".to_string())
}

fn sort_json_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = Map::new();
            for k in keys {
                if let Some(v) = map.get(k) {
                    sorted.insert(k.clone(), sort_json_value(v));
                }
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Parses an explicit clinical timestamp from common FHIR R4 temporal fields
/// (`effectiveDateTime`, `effectiveInstant`, `effectivePeriod.start`, `authoredOn`, `recordedDate`),
/// supporting full RFC 3339 timestamps as well as `YYYY-MM-DD` date-only strings.
pub fn extract_fhir_effective_time(res: &Value) -> Option<DateTime<Utc>> {
    let candidates = [
        res.get("effectiveDateTime").and_then(|v| v.as_str()),
        res.get("effectiveInstant").and_then(|v| v.as_str()),
        res.pointer("/effectivePeriod/start")
            .and_then(|v| v.as_str()),
        res.get("occurrenceDateTime").and_then(|v| v.as_str()),
        res.get("authoredOn").and_then(|v| v.as_str()),
        res.get("recordedDate").and_then(|v| v.as_str()),
    ];
    for s in candidates.into_iter().flatten() {
        let trimmed = s.trim();
        if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
            return Some(dt.with_timezone(&Utc));
        }
        if trimmed.len() >= 10
            && let Ok(d) = NaiveDate::parse_from_str(&trimmed[..10], "%Y-%m-%d")
            && let Some(ndt) = d.and_hms_opt(0, 0, 0)
        {
            return Some(DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc));
        }
    }
    None
}

/// Inspects `meta.security` DS4P tags, resource type, and known unstructured narrative fields.
pub fn detect_explicit_sensitivity(raw: &Value) -> (Vec<SensitivityTag>, bool) {
    let mut tags = Vec::new();
    let mut is_part2 = false;

    let rtype = raw
        .get("resourceType")
        .and_then(|v| v.as_str())
        .unwrap_or_default();

    if matches!(
        rtype,
        "DocumentReference" | "DiagnosticReport" | "ClinicalImpression"
    ) {
        tags.push(SensitivityTag::UnstructuredNarrative);
    }

    if let Some(securities) = raw
        .get("meta")
        .and_then(|m| m.get("security"))
        .and_then(|s| s.as_array())
    {
        for sec in securities {
            let code = sec
                .get("code")
                .and_then(|c| c.as_str())
                .unwrap_or_default()
                .to_uppercase();
            let system = sec
                .get("system")
                .and_then(|s| s.as_str())
                .unwrap_or_default()
                .to_lowercase();
            if code.contains("42CFRPART2") || code == "SUD" || system.contains("part2") {
                is_part2 = true;
                if !tags.contains(&SensitivityTag::SubstanceUsePart2) {
                    tags.push(SensitivityTag::SubstanceUsePart2);
                }
            }
            if (code == "PSY" || code == "BH" || code == "PSYTHPN")
                && !tags.contains(&SensitivityTag::BehavioralHealth)
            {
                tags.push(SensitivityTag::BehavioralHealth);
            }
            if (code == "HIV" || code == "STI" || code == "SEX")
                && !tags.contains(&SensitivityTag::HivSti)
            {
                tags.push(SensitivityTag::HivSti);
            }
            if (code == "REPRO" || code == "PREG")
                && !tags.contains(&SensitivityTag::ReproductiveHealth)
            {
                tags.push(SensitivityTag::ReproductiveHealth);
            }
            if (code == "GEN" || code == "GDIS") && !tags.contains(&SensitivityTag::Genetic) {
                tags.push(SensitivityTag::Genetic);
            }
        }
    }

    (tags, is_part2)
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum StoreError {
    #[error("patient not found: {0}")]
    PatientNotFound(String),
    #[error("storage backend error: {0}")]
    Backend(String),
    /// The backend could not confirm whether the operation committed (e.g. a
    /// Postgres round-trip exceeded the 30 s bridge budget). Callers map this
    /// to HTTP `503 Service Unavailable` + `Retry-After: 2` and clients retry
    /// with the same `Idempotency-Key`.
    #[error("storage outcome unknown (timeout): {0}")]
    UnknownOutcome(String),
    /// Patient vault was crypto-shredded (`HTTP 410 Gone` `patient_vault_shredded`).
    #[error("Patient vault was crypto-shredded: {0}")]
    VaultShredded(String),
    /// Overlapping blocking appointment slot (`HTTP 409 Conflict` `slot_conflict`).
    #[error("appointment slot conflict: {0}")]
    SlotConflict(String),
    /// Optimistic version precondition failed (`HTTP 412 Precondition Failed`).
    #[error("version precondition failed: {0}")]
    PreconditionFailed(String),
    /// Client request failed domain validation (`HTTP 400 Bad Request`).
    #[error("invalid request: {0}")]
    InvalidInput(String),
    /// 42 CFR Part 2 TPO consent attestation required (`HTTP 409 Conflict` `part2_tpo_consent_required`).
    #[error("42 CFR Part 2 TPO consent attestation required: {0}")]
    Part2ConsentRequired(String),
    /// Sensitive code rejected from population cohort query (`HTTP 422` `sensitive_code_cohort_unsupported`).
    #[error("sensitive code excluded from population cohort search: {0}")]
    SensitiveCohortCode(String),
    /// Target KEK ID is not pre-provisioned in `MultiVersionKeyRing` (`HTTP 422` `kek_not_provisioned`).
    #[error("KEK ID not pre-provisioned in MultiVersionKeyRing: {0}")]
    KekNotProvisioned(String),
    /// Structured X12 identifier/code contains delimiters or invalid chars (`HTTP 422` `x12_invalid_identifier`).
    #[error("invalid X12 identifier: {0}")]
    X12InvalidIdentifier(String),
}

/// Read boundary trait so Phase 2 HTTP/SMART FHIR adapters can swap cleanly beneath
/// the deterministic Consent -> Compiler -> Safety pipeline.
#[async_trait]
pub trait ClinicalReadStore: Send + Sync {
    async fn fetch_patient_envelopes(
        &self,
        patient_id: &str,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError>;
}
