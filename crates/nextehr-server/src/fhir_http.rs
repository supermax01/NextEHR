use crate::store::SqliteFhirStore;
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use nextehr_core::compiler::CompiledChart;
use nextehr_core::fhir::{
    ClinicalReadStore, StoreError, StoredResourceEnvelope, extract_fhir_effective_time,
};
use nextehr_core::trust::TrustTier;
use nextehr_safety::gate::{
    ClinicalProposal, CommitOutcome, GateError, ProposalCommitTarget, ProposalKind, SignOffRequest,
    VerifiedHumanClinician,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VendorProfile {
    HeliosHfs,
    Medplum,
    EpicSmart,
    OracleSmart,
    GenericFhirR4,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VendorCapabilities {
    pub supports_atomic_transaction: bool,
    pub supports_client_provenance: bool,
    pub pended_draft_only_orders: bool,
}

impl VendorProfile {
    pub fn capabilities(&self) -> VendorCapabilities {
        match self {
            Self::HeliosHfs | Self::Medplum => VendorCapabilities {
                supports_atomic_transaction: true,
                supports_client_provenance: true,
                pended_draft_only_orders: false,
            },
            Self::EpicSmart | Self::OracleSmart => VendorCapabilities {
                supports_atomic_transaction: false,
                supports_client_provenance: false,
                pended_draft_only_orders: true,
            },
            Self::GenericFhirR4 => VendorCapabilities {
                supports_atomic_transaction: false,
                supports_client_provenance: false,
                pended_draft_only_orders: true,
            },
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HeliosHfs => "helios_hfs",
            Self::Medplum => "medplum",
            Self::EpicSmart => "epic_smart",
            Self::OracleSmart => "oracle_smart",
            Self::GenericFhirR4 => "generic_fhir_r4",
        }
    }
}

/// Vendor-profiled FHIR R4 REST adapter with honest Outbox Saga commits (`CommittedAtomic` vs
/// `PendedEhrDraft` vs `UnknownOutcome`).
#[derive(Clone)]
pub struct HttpFhirStore {
    pub base_url: String,
    pub bearer_token: Option<String>,
    pub vendor: VendorProfile,
    pub client: reqwest::Client,
    pub intent_store: Option<SqliteFhirStore>,
}

impl HttpFhirStore {
    pub fn is_valid_fhir_id(id: &str) -> bool {
        !id.is_empty()
            && id.len() <= 64
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
    }

    pub fn new(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        vendor: VendorProfile,
        intent_store: Option<SqliteFhirStore>,
    ) -> Self {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            bearer_token,
            vendor,
            client,
            intent_store,
        }
    }

    fn resolve_same_origin_url(&self, path_or_url: &str) -> Result<Url, StoreError> {
        let base = Url::parse(&self.base_url)
            .map_err(|e| StoreError::Backend(format!("Invalid FHIR base_url: {}", e)))?;
        let candidate = if path_or_url.starts_with("http://") || path_or_url.starts_with("https://")
        {
            Url::parse(path_or_url)
                .map_err(|e| StoreError::Backend(format!("Invalid FHIR URL: {}", e)))?
        } else {
            let rel = path_or_url.trim_start_matches('/');
            if rel.contains("://") || rel.contains('@') {
                return Err(StoreError::Backend(
                    "Refused malformed relative FHIR path".to_string(),
                ));
            }
            Url::parse(&format!("{}/{}", self.base_url, rel))
                .map_err(|e| StoreError::Backend(format!("Invalid FHIR path: {}", e)))?
        };

        if !candidate.username().is_empty() || candidate.password().is_some() {
            return Err(StoreError::Backend(
                "Refused FHIR URL with embedded userinfo".to_string(),
            ));
        }
        if candidate.scheme() != base.scheme()
            || candidate.host_str() != base.host_str()
            || candidate.port_or_known_default() != base.port_or_known_default()
        {
            return Err(StoreError::Backend(
                "Refused cross-origin FHIR URL".to_string(),
            ));
        }
        let base_path = base.path().trim_end_matches('/');
        if !base_path.is_empty()
            && candidate.path() != base_path
            && !candidate.path().starts_with(&format!("{}/", base_path))
        {
            return Err(StoreError::Backend(
                "Refused FHIR URL outside configured base path".to_string(),
            ));
        }
        Ok(candidate)
    }

    async fn get_json(&self, path_or_url: &str) -> Result<Value, StoreError> {
        let url = self.resolve_same_origin_url(path_or_url)?;
        let mut req = self.client.get(url);
        if let Some(tok) = &self.bearer_token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .header("Accept", "application/fhir+json, application/json")
            .send()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(StoreError::Backend(format!("HTTP {}", resp.status())));
        }
        resp.json::<Value>()
            .await
            .map_err(|e| StoreError::Backend(e.to_string()))
    }
}

#[async_trait]
impl ClinicalReadStore for HttpFhirStore {
    async fn fetch_patient_envelopes(
        &self,
        patient_id: &str,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        if !Self::is_valid_fhir_id(patient_id) {
            return Err(StoreError::Backend("Invalid FHIR patient_id".to_string()));
        }
        let now = Utc::now();
        let mut out = Vec::new();

        // Fetch Patient resource directly
        let patient_res = self.get_json(&format!("Patient/{}", patient_id)).await?;
        let vid = patient_res
            .pointer("/meta/versionId")
            .and_then(|v| v.as_str())
            .unwrap_or("v1")
            .to_string();
        let env = StoredResourceEnvelope::new(
            patient_id,
            self.vendor.as_str(),
            TrustTier::ClinicianVerifiedEhr,
            vid,
            now,
            None,
            patient_res,
        )
        .map_err(StoreError::Backend)?;
        out.push(env);

        for rtype in [
            "AllergyIntolerance",
            "MedicationRequest",
            "Condition",
            "Observation",
            "DocumentReference",
        ] {
            let mut next_path = Some(format!("{}?patient={}", rtype, patient_id));
            let mut pages = 0usize;
            while let Some(path) = next_path.take() {
                pages += 1;
                if pages > 10 {
                    break;
                }
                let bundle = self.get_json(&path).await?;
                if let Some(entries) = bundle.get("entry").and_then(|e| e.as_array()) {
                    for entry in entries {
                        if let Some(res) = entry.get("resource") {
                            let vid = res
                                .pointer("/meta/versionId")
                                .and_then(|v| v.as_str())
                                .unwrap_or("v1");
                            let eff = extract_fhir_effective_time(res);
                            let env = StoredResourceEnvelope::new(
                                patient_id,
                                self.vendor.as_str(),
                                TrustTier::ClinicianVerifiedEhr,
                                vid,
                                now,
                                eff,
                                res.clone(),
                            )
                            .map_err(StoreError::Backend)?;
                            out.push(env);
                        }
                    }
                }
                next_path = bundle
                    .get("link")
                    .and_then(|l| l.as_array())
                    .and_then(|links| {
                        links.iter().find(|link| {
                            link.get("relation").and_then(|r| r.as_str()) == Some("next")
                        })
                    })
                    .and_then(|link| link.get("url").and_then(|u| u.as_str()))
                    .map(|s| s.to_string());
            }
        }

        Ok(out)
    }
}

#[async_trait]
impl ProposalCommitTarget for HttpFhirStore {
    async fn commit_verified_proposal(
        &self,
        proposal: &ClinicalProposal,
        _live_chart: &CompiledChart,
        clinician: &VerifiedHumanClinician,
        _sign_req: &SignOffRequest,
        now: DateTime<Utc>,
    ) -> Result<CommitOutcome, GateError> {
        let caps = self.vendor.capabilities();
        if !Self::is_valid_fhir_id(&proposal.patient_id) {
            return Err(GateError::Storage("Invalid FHIR patient_id".to_string()));
        }
        let intent_id = format!("intent-{}", Uuid::new_v4());

        if let Some(store) = &self.intent_store {
            let _ = store.record_commit_intent(
                &intent_id,
                &proposal.proposal_id,
                self.vendor.as_str(),
                "INITIATED",
                None,
                now,
            );
        }

        let ident = json!([{
            "system": "urn:nextehr:proposal-sha256",
            "value": proposal.payload_sha256
        }]);
        let (rtype, body) = match &proposal.kind {
            ProposalKind::DraftNote(note) => {
                let full_note = format!(
                    "{}\n\nAssessment: {}",
                    note.note_text, note.assessment_summary
                );
                (
                    "DocumentReference",
                    json!({
                        "resourceType": "DocumentReference",
                        "identifier": ident,
                        "status": "current",
                        "description": note.title,
                        "subject": { "reference": format!("Patient/{}", proposal.patient_id) },
                        "author": [{ "display": clinician.display_name() }],
                        "date": now.to_rfc3339(),
                        "content": [{
                            "attachment": {
                                "contentType": "text/plain",
                                "title": note.title,
                                "data": BASE64.encode(full_note.as_bytes())
                            }
                        }]
                    }),
                )
            }
            ProposalKind::PendedDraftOrder(ord) => {
                let mut dosage = json!({ "text": ord.sig });
                if let Some(dmg) = ord.dose_mg {
                    dosage["doseAndRate"] = json!([{
                        "doseQuantity": {
                            "value": dmg,
                            "unit": "mg",
                            "system": "http://unitsofmeasure.org",
                            "code": "mg"
                        }
                    }]);
                }
                if let Some(freq) = ord.daily_frequency {
                    dosage["timing"] = json!({
                        "repeat": {
                            "frequency": freq,
                            "period": 1,
                            "periodUnit": "d"
                        }
                    });
                }
                (
                    "MedicationRequest",
                    json!({
                        "resourceType": "MedicationRequest",
                        "identifier": ident,
                        "status": "draft",
                        "intent": "proposal",
                        "subject": { "reference": format!("Patient/{}", proposal.patient_id) },
                        "authoredOn": now.to_rfc3339(),
                        "requester": { "display": clinician.display_name() },
                        "medicationCodeableConcept": {
                            "coding": ord.rxnorm_code.as_ref().map(|rx| vec![json!({
                                "system": "http://www.nlm.nih.gov/research/umls/rxnorm",
                                "code": rx,
                                "display": ord.medication_name
                            })]).unwrap_or_default(),
                            "text": ord.medication_name
                        },
                        "dosageInstruction": [dosage]
                    }),
                )
            }
        };

        let mut req = self.client.post(format!("{}/{}", self.base_url, rtype));
        if let Some(tok) = &self.bearer_token {
            req = req.bearer_auth(tok);
        }
        let resp = req
            .header("Content-Type", "application/fhir+json")
            .header(
                "If-None-Exist",
                format!(
                    "identifier=urn:nextehr:proposal-sha256|{}",
                    proposal.payload_sha256
                ),
            )
            .json(&body)
            .send()
            .await;

        let Ok(resp) = resp else {
            if let Some(store) = &self.intent_store {
                let _ = store.record_commit_intent(
                    &intent_id,
                    &proposal.proposal_id,
                    self.vendor.as_str(),
                    "UNKNOWN_OUTCOME",
                    None,
                    now,
                );
            }
            return Ok(CommitOutcome::UnknownOutcome { intent_id });
        };

        if !resp.status().is_success() {
            if let Some(store) = &self.intent_store {
                let _ = store.record_commit_intent(
                    &intent_id,
                    &proposal.proposal_id,
                    self.vendor.as_str(),
                    "UNKNOWN_OUTCOME",
                    None,
                    now,
                );
            }
            return Ok(CommitOutcome::UnknownOutcome { intent_id });
        }

        let location_hdr = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        let created: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        let body_id = created
            .get("id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|id| Self::is_valid_fhir_id(id));
        let location_id = location_hdr.as_deref().and_then(|loc| {
            let clean = loc.split('?').next().unwrap_or(loc).trim_end_matches('/');
            let segs: Vec<&str> = clean.split('/').collect();
            let candidate = if segs.len() >= 3 && segs[segs.len() - 2] == "_history" {
                segs[segs.len() - 3]
            } else {
                segs.last().copied().unwrap_or("")
            };
            if Self::is_valid_fhir_id(candidate) {
                Some(candidate.to_string())
            } else {
                None
            }
        });
        let Some(created_id) = body_id.or(location_id) else {
            if let Some(store) = &self.intent_store {
                let _ = store.record_commit_intent(
                    &intent_id,
                    &proposal.proposal_id,
                    self.vendor.as_str(),
                    "UNKNOWN_OUTCOME_NO_RESOURCE_ID",
                    None,
                    now,
                );
            }
            return Ok(CommitOutcome::UnknownOutcome { intent_id });
        };

        if caps.pended_draft_only_orders {
            if let Some(store) = &self.intent_store {
                let _ = store.record_commit_intent(
                    &intent_id,
                    &proposal.proposal_id,
                    self.vendor.as_str(),
                    "PENDED_EHR_DRAFT",
                    Some(&created_id),
                    now,
                );
            }
            return Ok(CommitOutcome::PendedEhrDraft {
                external_id: created_id,
            });
        }

        // Read-back verification for Helios HFS / Medplum
        let readback_ok = self
            .get_json(&format!("{}/{}", rtype, created_id))
            .await
            .is_ok();
        if !readback_ok {
            if let Some(store) = &self.intent_store {
                let _ = store.record_commit_intent(
                    &intent_id,
                    &proposal.proposal_id,
                    self.vendor.as_str(),
                    "UNKNOWN_OUTCOME_READBACK_FAILED",
                    Some(&created_id),
                    now,
                );
            }
            return Ok(CommitOutcome::UnknownOutcome { intent_id });
        }

        if let Some(store) = &self.intent_store {
            let _ = store.record_commit_intent(
                &intent_id,
                &proposal.proposal_id,
                self.vendor.as_str(),
                "COMMITTED_ATOMIC",
                Some(&created_id),
                now,
            );
        }

        Ok(CommitOutcome::CommittedAtomic {
            resource_type: rtype.to_string(),
            resource_id: created_id,
            version_id: created
                .pointer("/meta/versionId")
                .and_then(|v| v.as_str())
                .unwrap_or("v1")
                .to_string(),
            audit_id: intent_id,
        })
    }
}
