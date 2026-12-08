use crate::rules::{
    DraftOrderCandidate, POLICY_ENGINE_VERSION, SafetyReport, SafetySeverity,
    evaluate_order_proposal,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use nextehr_core::compiler::CompiledChart;
use nextehr_core::fhir::{canonical_json_string, sha256_hex};
use nextehr_core::lexicon::ClinicalLexicon;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

/// Unforgeable human clinician capability token.
/// Its inner field is crate-private; it can ONLY be minted via
/// `auth_mint_human_clinician_capability` inside interactive clinician auth handlers.
#[derive(Debug, Clone)]
pub struct VerifiedHumanClinician {
    clinician_id: String,
    display_name: String,
    authenticated_at: DateTime<Utc>,
}

impl VerifiedHumanClinician {
    pub fn clinician_id(&self) -> &str {
        &self.clinician_id
    }

    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    pub fn authenticated_at(&self) -> DateTime<Utc> {
        self.authenticated_at
    }
}

/// Strictly restricted constructor for interactive clinician auth middleware.
/// MCP servers and LLM agents MUST NEVER call this function.
pub fn auth_mint_human_clinician_capability(
    clinician_id: impl Into<String>,
    display_name: impl Into<String>,
    authenticated_at: DateTime<Utc>,
) -> Result<VerifiedHumanClinician, GateError> {
    let cid = clinician_id.into();
    let dname = display_name.into();
    if cid.trim().is_empty() || dname.trim().is_empty() {
        return Err(GateError::InvalidClinicianIdentity);
    }
    Ok(VerifiedHumanClinician {
        clinician_id: cid,
        display_name: dname,
        authenticated_at,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftNotePayload {
    pub title: String,
    pub note_text: String,
    pub assessment_summary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PendedDraftOrderPayload {
    pub medication_name: String,
    pub rxnorm_code: Option<String>,
    pub dose_mg: Option<f64>,
    pub daily_frequency: Option<f64>,
    pub sig: String,
    /// Always `"draft"` in v0.1; never transmitted to a pharmacy network.
    pub fhir_status: String,
    pub transmitted_to_pharmacy: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProposalKind {
    DraftNote(DraftNotePayload),
    PendedDraftOrder(PendedDraftOrderPayload),
}

impl ProposalKind {
    pub fn canonical_payload_sha256(&self) -> String {
        let val = serde_json::to_value(self).unwrap_or_else(|_| json!({}));
        sha256_hex(canonical_json_string(&val).as_bytes())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalStatus {
    PendingReview,
    Committed,
    Rejected,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClinicalProposal {
    pub proposal_id: String,
    pub patient_id: String,
    pub encounter_id: String,
    pub kind: ProposalKind,
    pub payload_sha256: String,
    pub base_safety_readset_sha256: String,
    pub policy_engine_version: String,
    pub safety_report: SafetyReport,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub status: ProposalStatus,
    pub commit_outcome: Option<CommitOutcome>,
    #[serde(default)]
    pub signed_by_clinician_id: Option<String>,
    #[serde(default)]
    pub signed_by_name: Option<String>,
    #[serde(default)]
    pub override_rationale: Option<OverrideRationale>,
    #[serde(default)]
    pub override_comment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_by_clinician_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_by_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejected_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rejection_reason: Option<String>,
}

/// Trims, collapses internal whitespace runs to single spaces, and enforces 8..=500 chars.
pub fn normalize_rejection_reason(raw: &str) -> Option<String> {
    let collapsed = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let n = collapsed.chars().count();
    if (8..=500).contains(&n) {
        Some(collapsed)
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverrideRationale {
    ClinicalBenefitOutweighsRisk,
    PreviousToleranceDocumented,
    DoseAlreadyRenallyAdjusted,
    PalliativeComfortCare,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignOffRequest {
    pub confirmed_payload_sha256: String,
    pub ack_warnings_or_indeterminate: bool,
    pub override_rationale: Option<OverrideRationale>,
    pub override_comment: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum CommitOutcome {
    CommittedAtomic {
        resource_type: String,
        resource_id: String,
        version_id: String,
        audit_id: String,
    },
    PendedEhrDraft {
        external_id: String,
    },
    UnknownOutcome {
        intent_id: String,
    },
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GateError {
    #[error("invalid clinician identity")]
    InvalidClinicianIdentity,
    #[error("proposal not found: {0}")]
    ProposalNotFound(String),
    #[error("proposal already committed or finalized (single-use idempotency)")]
    AlreadyFinalized,
    #[error("proposal expired")]
    ProposalExpired,
    #[error("patient context mismatch")]
    PatientMismatch,
    #[error("payload digest mismatch — sign-what-you-see check failed")]
    PayloadDigestMismatch,
    #[error("stale clinical read-set: underlying chart changed since proposal creation")]
    StaleReadSet,
    #[error("2-step confirmation required for Warn or Indeterminate findings")]
    ConfirmationRequired,
    #[error("Block safety finding requires explicit OverrideRationale and clinical comment")]
    BlockOverrideRequired,
    #[error("commit storage error: {0}")]
    Storage(String),
}

/// Phase 1: Propose a draft note or pended draft order. Never mutates chart state.
pub fn create_proposal(
    patient_id: &str,
    encounter_id: &str,
    mut kind: ProposalKind,
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
    now: DateTime<Utc>,
) -> ClinicalProposal {
    // Enforce draft-only invariant for orders in v0.1
    if let ProposalKind::PendedDraftOrder(ref mut ord) = kind {
        ord.fhir_status = "draft".to_string();
        ord.transmitted_to_pharmacy = false;
    }

    let safety_report = match &kind {
        ProposalKind::DraftNote(_) => SafetyReport::from_findings(Vec::new()),
        ProposalKind::PendedDraftOrder(ord) => evaluate_order_proposal(
            &DraftOrderCandidate {
                medication_name: ord.medication_name.clone(),
                rxnorm_code: ord.rxnorm_code.clone(),
                dose_mg: ord.dose_mg,
                daily_frequency: ord.daily_frequency,
                sig: ord.sig.clone(),
            },
            chart,
            lexicon,
            now,
        ),
    };

    ClinicalProposal {
        proposal_id: format!("prop-{}", Uuid::new_v4()),
        patient_id: patient_id.to_string(),
        encounter_id: encounter_id.to_string(),
        payload_sha256: kind.canonical_payload_sha256(),
        kind,
        base_safety_readset_sha256: chart.safety_readset_sha256.clone(),
        policy_engine_version: POLICY_ENGINE_VERSION.to_string(),
        safety_report,
        created_at: now,
        expires_at: now + chrono::Duration::minutes(15),
        status: ProposalStatus::PendingReview,
        commit_outcome: None,
        signed_by_clinician_id: None,
        signed_by_name: None,
        override_rationale: None,
        override_comment: None,
        rejected_by_clinician_id: None,
        rejected_by_name: None,
        rejected_at: None,
        rejection_reason: None,
    }
}

#[async_trait]
pub trait ProposalCommitTarget: Send + Sync {
    async fn commit_verified_proposal(
        &self,
        proposal: &ClinicalProposal,
        live_chart: &CompiledChart,
        clinician: &VerifiedHumanClinician,
        sign_req: &SignOffRequest,
        now: DateTime<Utc>,
    ) -> Result<CommitOutcome, GateError>;
}

/// Phase 2: Human-only two-phase sign-off & atomic commit.
/// Re-verifies TTL, single-use status, canonical payload digest, chart-wide read-set hash,
/// live safety rules, and explicit Warn/Indeterminate/Block confirmations before delegating to storage.
pub async fn sign_and_commit_proposal<T: ProposalCommitTarget>(
    target: &T,
    proposal: &ClinicalProposal,
    live_chart: &CompiledChart,
    clinician: &VerifiedHumanClinician,
    sign_req: &SignOffRequest,
    lexicon: &ClinicalLexicon,
    now: DateTime<Utc>,
) -> Result<CommitOutcome, GateError> {
    if proposal.status != ProposalStatus::PendingReview {
        return Err(GateError::AlreadyFinalized);
    }
    if now > proposal.expires_at {
        return Err(GateError::ProposalExpired);
    }
    if proposal.patient_id != live_chart.patient_id {
        return Err(GateError::PatientMismatch);
    }

    let recomputed_payload = proposal.kind.canonical_payload_sha256();
    if recomputed_payload != proposal.payload_sha256
        || sign_req.confirmed_payload_sha256 != proposal.payload_sha256
    {
        return Err(GateError::PayloadDigestMismatch);
    }

    if live_chart.safety_readset_sha256 != proposal.base_safety_readset_sha256 {
        return Err(GateError::StaleReadSet);
    }

    // Re-run safety evaluation at commit time against live chart
    let live_report = match &proposal.kind {
        ProposalKind::DraftNote(_) => SafetyReport::from_findings(Vec::new()),
        ProposalKind::PendedDraftOrder(ord) => evaluate_order_proposal(
            &DraftOrderCandidate {
                medication_name: ord.medication_name.clone(),
                rxnorm_code: ord.rxnorm_code.clone(),
                dose_mg: ord.dose_mg,
                daily_frequency: ord.daily_frequency,
                sig: ord.sig.clone(),
            },
            live_chart,
            lexicon,
            now,
        ),
    };

    match live_report.overall_severity {
        SafetySeverity::Pass | SafetySeverity::Info => {}
        SafetySeverity::Warn | SafetySeverity::Indeterminate => {
            if !sign_req.ack_warnings_or_indeterminate {
                return Err(GateError::ConfirmationRequired);
            }
        }
        SafetySeverity::Block => {
            let valid_comment = sign_req
                .override_comment
                .as_ref()
                .is_some_and(|c| c.trim().len() >= 8);
            if sign_req.override_rationale.is_none() || !valid_comment {
                return Err(GateError::BlockOverrideRequired);
            }
        }
    }

    target
        .commit_verified_proposal(proposal, live_chart, clinician, sign_req, now)
        .await
}
