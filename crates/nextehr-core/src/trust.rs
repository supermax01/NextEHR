use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Origin trust tier for every clinical resource and compiled fact.
///
/// Asymmetric safety invariant:
/// - **Hazards** (allergies, active medications for DDI checking, contraindications)
///   evaluate across the **union** of all tiers.
/// - **Permissive clearances** (renal denominators eGFR/CrCl, body weight, baseline labs,
///   or refuting an allergy) strictly require `ClinicianVerifiedEhr` within freshness TTL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    ClinicianVerifiedEhr,
    PatientDeviceStructured,
    PatientSelfReported,
    ExternalAgentLogged,
}

impl TrustTier {
    pub fn is_clinician_verified(&self) -> bool {
        matches!(self, Self::ClinicianVerifiedEhr)
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::ClinicianVerifiedEhr => "Clinician Verified EHR",
            Self::PatientDeviceStructured => "Patient Device (Structured)",
            Self::PatientSelfReported => "Patient Self-Reported",
            Self::ExternalAgentLogged => "External Agent Logged",
        }
    }
}

/// Full provenance reference attached to every compiled clinical fact and citation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProvenanceRef {
    pub resource_type: String,
    pub resource_id: String,
    pub version_id: String,
    pub content_sha256: String,
    pub source_system: String,
    pub fetched_at: DateTime<Utc>,
    pub recorded_at: DateTime<Utc>,
    pub effective_time: Option<DateTime<Utc>>,
    pub trust_tier: TrustTier,
}

impl ProvenanceRef {
    pub fn citation_tag(&self) -> String {
        format!(
            "{}/{}#{}",
            self.resource_type, self.resource_id, self.version_id
        )
    }
}
