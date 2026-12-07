use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use nextehr_core::fhir::StoredResourceEnvelope;
use nextehr_core::trust::TrustTier;
use nextehr_safety::gate::{ClinicalProposal, ProposalKind, ProposalStatus};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum RailError {
    #[error("safety gate invariant: cannot transmit unapproved/unsigned proposal ({0})")]
    UnsignedProposalRejected(String),
    #[error("proposal is not a medication order")]
    NotMedicationOrder,
    #[error("external rail error: {0}")]
    Transport(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErxTransmissionResult {
    pub rail_name: String,
    pub external_rx_id: String,
    pub pharmacy_ncpdp: String,
    pub medication_name: String,
    pub status: String,
    pub transmitted_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LabOrderResult {
    pub rail_name: String,
    pub order_id: String,
    pub patient_id: String,
    pub loinc_panels: Vec<String>,
    pub status: String,
    pub submitted_at: DateTime<Utc>,
}

#[async_trait]
pub trait ErxRail: Send + Sync {
    async fn transmit_signed_order(
        &self,
        proposal: &ClinicalProposal,
        pharmacy_ncpdp: &str,
        now: DateTime<Utc>,
    ) -> Result<ErxTransmissionResult, RailError>;
}

#[async_trait]
pub trait LabOrderRail: Send + Sync {
    async fn submit_lab_order(
        &self,
        patient_id: &str,
        loinc_panels: Vec<String>,
        ordering_clinician: &str,
        now: DateTime<Utc>,
    ) -> Result<LabOrderResult, RailError>;
}

#[async_trait]
pub trait HiePullRail: Send + Sync {
    async fn pull_external_records(
        &self,
        patient_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredResourceEnvelope>, RailError>;
}

pub struct SandboxErxRail;

#[async_trait]
impl ErxRail for SandboxErxRail {
    async fn transmit_signed_order(
        &self,
        proposal: &ClinicalProposal,
        pharmacy_ncpdp: &str,
        now: DateTime<Utc>,
    ) -> Result<ErxTransmissionResult, RailError> {
        if proposal.status != ProposalStatus::Committed {
            return Err(RailError::UnsignedProposalRejected(
                proposal.proposal_id.clone(),
            ));
        }
        let ProposalKind::PendedDraftOrder(ord) = &proposal.kind else {
            return Err(RailError::NotMedicationOrder);
        };
        Ok(ErxTransmissionResult {
            rail_name: "Photon/DoseSpot Sandbox Rail".to_string(),
            external_rx_id: format!("erx-{}", Uuid::new_v4()),
            pharmacy_ncpdp: pharmacy_ncpdp.to_string(),
            medication_name: ord.medication_name.clone(),
            status: "QUEUED_FOR_PHARMACY_SANDBOX".to_string(),
            transmitted_at: now,
        })
    }
}

pub struct PhotonHealthAdapter {
    pub api_url: String,
    pub api_token: String,
    pub client: reqwest::Client,
}

#[async_trait]
impl ErxRail for PhotonHealthAdapter {
    async fn transmit_signed_order(
        &self,
        proposal: &ClinicalProposal,
        pharmacy_ncpdp: &str,
        now: DateTime<Utc>,
    ) -> Result<ErxTransmissionResult, RailError> {
        if proposal.status != ProposalStatus::Committed {
            return Err(RailError::UnsignedProposalRejected(
                proposal.proposal_id.clone(),
            ));
        }
        let ProposalKind::PendedDraftOrder(ord) = &proposal.kind else {
            return Err(RailError::NotMedicationOrder);
        };
        let query = json!({
            "query": "mutation CreatePrescription($input: PrescriptionInput!) { createPrescription(input: $input) { id state } }",
            "variables": {
                "input": {
                    "patientId": proposal.patient_id,
                    "medication": ord.medication_name,
                    "rxnorm": ord.rxnorm_code,
                    "sig": ord.sig,
                    "pharmacyNcpdp": pharmacy_ncpdp
                }
            }
        });
        let resp = self
            .client
            .post(&self.api_url)
            .bearer_auth(&self.api_token)
            .json(&query)
            .send()
            .await
            .map_err(|e| RailError::Transport(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(RailError::Transport(format!(
                "Photon HTTP {}",
                resp.status()
            )));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| RailError::Transport(format!("Invalid Photon JSON: {}", e)))?;
        if let Some(errors) = body.get("errors").and_then(|e| e.as_array())
            && !errors.is_empty()
        {
            let msg = errors[0]
                .get("message")
                .and_then(|m| m.as_str())
                .unwrap_or("GraphQL error");
            return Err(RailError::Transport(format!(
                "Photon GraphQL error: {}",
                msg
            )));
        }
        let ext_id = body
            .pointer("/data/createPrescription/id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                RailError::Transport("Photon GraphQL response missing prescription id".to_string())
            })?
            .to_string();
        let status = body
            .pointer("/data/createPrescription/state")
            .and_then(|v| v.as_str())
            .unwrap_or("TRANSMITTED")
            .to_string();
        Ok(ErxTransmissionResult {
            rail_name: "Photon Health GraphQL".to_string(),
            external_rx_id: ext_id,
            pharmacy_ncpdp: pharmacy_ncpdp.to_string(),
            medication_name: ord.medication_name.clone(),
            status,
            transmitted_at: now,
        })
    }
}

pub struct SandboxLabRail;

#[async_trait]
impl LabOrderRail for SandboxLabRail {
    async fn submit_lab_order(
        &self,
        patient_id: &str,
        loinc_panels: Vec<String>,
        _ordering_clinician: &str,
        now: DateTime<Utc>,
    ) -> Result<LabOrderResult, RailError> {
        Ok(LabOrderResult {
            rail_name: "Health Gorilla Sandbox Rail".to_string(),
            order_id: format!("hg-lab-{}", Uuid::new_v4()),
            patient_id: patient_id.to_string(),
            loinc_panels,
            status: "SUBMITTED_SANDBOX".to_string(),
            submitted_at: now,
        })
    }
}

pub struct SandboxHiePullRail;

#[async_trait]
impl HiePullRail for SandboxHiePullRail {
    async fn pull_external_records(
        &self,
        patient_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Vec<StoredResourceEnvelope>, RailError> {
        let pulled = vec![
            StoredResourceEnvelope::new(
                patient_id,
                "metriport-tefca-hie",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now - Duration::days(2)),
                json!({
                    "resourceType": "Observation",
                    "id": "obs-hie-k-repeat",
                    "status": "final",
                    "code": { "coding": [{ "system": "http://loinc.org", "code": "2823-3", "display": "Serum Potassium" }] },
                    "valueQuantity": { "value": 5.4, "unit": "mmol/L" }
                }),
            )
            .map_err(RailError::Transport)?,
            StoredResourceEnvelope::new(
                patient_id,
                "metriport-tefca-hie",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now - Duration::days(3)),
                json!({
                    "resourceType": "MedicationRequest",
                    "id": "med-hie-empagliflozin",
                    "status": "active",
                    "medicationCodeableConcept": {
                        "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "1545653", "display": "Empagliflozin 10 MG" }],
                        "text": "Empagliflozin 10mg daily (Cardiology HIE)"
                    },
                    "dosageInstruction": [{ "text": "Take 10 mg by mouth once daily" }]
                }),
            )
            .map_err(RailError::Transport)?,
            StoredResourceEnvelope::new(
                patient_id,
                "metriport-tefca-hie",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now - Duration::days(3)),
                json!({
                    "resourceType": "DocumentReference",
                    "id": "doc-hie-cardiology-consult",
                    "status": "current",
                    "description": "External Cardiology Consult Note (TEFCA)",
                    "content": [{
                        "attachment": {
                            "contentType": "text/plain",
                            "title": "Cardiology Consult",
                            "dataText": "AFib rate well controlled; initiated Empagliflozin 10mg daily for cardiorenal protection."
                        }
                    }]
                }),
            )
            .map_err(RailError::Transport)?,
        ];
        Ok(pulled)
    }
}
