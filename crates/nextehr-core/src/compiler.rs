use crate::consent::{
    AuthorizedSnapshot, ChartCompleteness, DisclosureNotice, extract_code_and_text,
};
pub use crate::ehr_v10::{
    CompiledDemographicsExt, CompiledFamilyMemberHistory, CompiledSmokingStatus,
};
use crate::ehr_v10::{
    SMOKING_STATUS_LOINC, US_CORE_ETHNICITY_EXTENSION_URL, US_CORE_RACE_EXTENSION_URL,
    is_mrn_identifier, smoking_status_display,
};
use crate::fhir::{QuarantineReason, StoredResourceEnvelope, sha256_hex};
use crate::lexicon::{
    AnalyteKind, BiologicalSex, ClinicalLexicon, calc_crcl_cockcroft_gault, calc_egfr_ckd_epi_2021,
};
use crate::trust::{ProvenanceRef, TrustTier};
use base64::Engine;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllergyStatus {
    KnownAllergies,
    NkdaDocumented,
    UnknownNoData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledAllergy {
    pub substance: String,
    pub rxnorm_code: Option<String>,
    pub reaction: Option<String>,
    pub criticality: String,
    pub verification_status: String,
    pub is_uncoded: bool,
    pub provenance: ProvenanceRef,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledMedication {
    pub medication_name: String,
    pub rxnorm_code: Option<String>,
    pub dose_mg: Option<f64>,
    pub daily_frequency: Option<f64>,
    pub sig_text: String,
    pub status: String,
    pub is_uncoded: bool,
    pub primary_trust_tier: TrustTier,
    pub provenances: Vec<ProvenanceRef>,
    #[serde(default)]
    pub status_reason: Option<String>,
    #[serde(default)]
    pub hold_resume_date: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledCondition {
    pub display: String,
    pub code: Option<String>,
    pub clinical_status: String,
    pub provenances: Vec<ProvenanceRef>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LabPoint {
    pub value: f64,
    pub unit: String,
    pub raw_value: f64,
    pub raw_unit: String,
    pub effective_time: DateTime<Utc>,
    pub trust_tier: TrustTier,
    pub provenance: ProvenanceRef,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledLabTrend {
    pub loinc: String,
    pub display: String,
    pub kind: AnalyteKind,
    pub canonical_unit: String,
    pub latest_verified: Option<LabPoint>,
    pub latest_any: Option<LabPoint>,
    pub delta_from_previous: Option<f64>,
    pub is_abnormal: bool,
    pub points: Vec<LabPoint>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledEncounter {
    pub id: String,
    pub class_display: String,
    pub reason: String,
    pub period_start: Option<DateTime<Utc>>,
    pub status: String,
    pub provenance: ProvenanceRef,
    #[serde(default)]
    pub period_end: Option<DateTime<Utc>>,
    #[serde(default)]
    pub type_display: Option<String>,
    #[serde(default)]
    pub practitioner: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledDocument {
    pub id: String,
    pub title: String,
    pub text_preview: String,
    pub created_at: DateTime<Utc>,
    pub provenance: ProvenanceRef,
    #[serde(default)]
    pub body_text: Option<String>,
    #[serde(default)]
    pub author: Option<String>,
    #[serde(default)]
    pub encounter_id: Option<String>,
    #[serde(default)]
    pub doc_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContradictionFlag {
    pub code: String,
    pub summary: String,
    pub references: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedResource {
    pub resource_type: String,
    pub resource_id: String,
    pub version_id: String,
    pub reason: QuarantineReason,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SafetyBanner {
    pub patient_id: String,
    pub patient_name: String,
    pub birth_date: Option<String>,
    pub age_years: Option<f64>,
    pub biological_sex: Option<BiologicalSex>,
    pub code_status: String,
    pub allergy_status: AllergyStatus,
    pub allergies: Vec<CompiledAllergy>,
    pub verified_egfr: Option<f64>,
    pub verified_crcl: Option<f64>,
    pub verified_weight_kg: Option<f64>,
    pub verified_scr_mg_dl: Option<f64>,
    #[serde(default)]
    pub pregnancy_indicator: bool,
    #[serde(default)]
    pub hepatic_impairment_indicator: bool,
    #[serde(default)]
    pub lactation_indicator: bool,
    pub completeness: ChartCompleteness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledPgxMarker {
    pub gene: String,
    pub phenotype: String,
    pub loinc: Option<String>,
    pub trust_tier: TrustTier,
    pub provenance: ProvenanceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledImmunization {
    pub id: String,
    pub vaccine_display: String,
    pub cvx_code: Option<String>,
    pub status: String,
    pub occurrence_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub lot_number: Option<String>,
    #[serde(default)]
    pub performer: Option<String>,
    pub trust_tier: TrustTier,
    pub provenance: ProvenanceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledServiceRequest {
    pub id: String,
    pub category: String, // "laboratory" | "imaging" | "referral" | "procedure"
    pub code: Option<String>,
    pub code_system: Option<String>,
    pub display: String,
    pub status: String,
    pub intent: String,
    pub priority: String,
    pub authored_on: Option<DateTime<Utc>>,
    #[serde(default)]
    pub reason_text: Option<String>,
    #[serde(default)]
    pub requester: Option<String>,
    #[serde(default)]
    pub order_set_id: Option<String>,
    pub trust_tier: TrustTier,
    pub provenance: ProvenanceRef,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledChart {
    pub patient_id: String,
    pub as_of: DateTime<Utc>,
    pub completeness: ChartCompleteness,
    pub notices: Vec<DisclosureNotice>,
    pub safety_banner: SafetyBanner,
    pub active_medications: Vec<CompiledMedication>,
    pub stopped_medications: Vec<CompiledMedication>,
    pub conditions: Vec<CompiledCondition>,
    pub lab_trends: Vec<CompiledLabTrend>,
    pub encounters: Vec<CompiledEncounter>,
    pub documents: Vec<CompiledDocument>,
    pub contradiction_flags: Vec<ContradictionFlag>,
    pub unprocessed_quarantine: Vec<QuarantinedResource>,
    /// Canonical SHA-256 digest of all safety-relevant resources in this chart snapshot.
    pub safety_readset_sha256: String,
    #[serde(default)]
    pub terminology_sha256: String,
    #[serde(default)]
    pub pgx_markers: Vec<CompiledPgxMarker>,
    #[serde(default)]
    pub immunizations: Vec<CompiledImmunization>,
    #[serde(default)]
    pub service_requests: Vec<CompiledServiceRequest>,
    #[serde(default)]
    pub demographics: Option<CompiledDemographicsExt>,
    #[serde(default)]
    pub smoking_status: Option<CompiledSmokingStatus>,
    #[serde(default)]
    pub family_history: Vec<CompiledFamilyMemberHistory>,
}

/// Shared deterministic read-set digest across all non-quarantined safety-relevant envelopes.
/// Used identically by both `compile_chart` and `SqliteFhirStore::commit_verified_proposal`.
pub fn compute_safety_readset_sha256<'a, I>(envelopes: I) -> String
where
    I: IntoIterator<Item = &'a StoredResourceEnvelope>,
{
    let mut entries: Vec<String> = envelopes
        .into_iter()
        .filter(|env| {
            is_safety_relevant(&env.resource_type)
                && match check_quarantine(env) {
                    None => true,
                    Some(
                        QuarantineReason::UnrecognizedModifierExtension
                        | QuarantineReason::DoNotPerformFlagged,
                    ) => true,
                    Some(_) => false,
                }
        })
        .map(|env| {
            format!(
                "{}/{}#{}@{}",
                env.resource_type, env.resource_id, env.version_id, env.content_sha256
            )
        })
        .collect();
    entries.sort();
    sha256_hex(entries.join("\n").as_bytes())
}

impl CompiledChart {
    pub fn find_provenance(&self, ref_key: &str) -> Option<&ProvenanceRef> {
        let mut candidates: Vec<&ProvenanceRef> = Vec::new();
        for a in &self.safety_banner.allergies {
            candidates.push(&a.provenance);
        }
        for m in self
            .active_medications
            .iter()
            .chain(self.stopped_medications.iter())
        {
            for p in &m.provenances {
                candidates.push(p);
            }
        }
        for c in &self.conditions {
            for p in &c.provenances {
                candidates.push(p);
            }
        }
        for l in &self.lab_trends {
            for pt in &l.points {
                candidates.push(&pt.provenance);
            }
        }
        for e in &self.encounters {
            candidates.push(&e.provenance);
        }
        for d in &self.documents {
            candidates.push(&d.provenance);
        }
        for p in &self.pgx_markers {
            candidates.push(&p.provenance);
        }
        for imm in &self.immunizations {
            candidates.push(&imm.provenance);
        }
        for sr in &self.service_requests {
            candidates.push(&sr.provenance);
        }
        if let Some(sm) = &self.smoking_status {
            candidates.push(&sm.provenance);
        }
        for fh in &self.family_history {
            candidates.push(&fh.provenance);
        }

        candidates.into_iter().find(|p| {
            p.citation_tag() == ref_key
                || format!("{}/{}", p.resource_type, p.resource_id) == ref_key
        })
    }
}

/// Deterministically compiles an `AuthorizedSnapshot` into `CompiledChart`.
/// Byte-identical output guaranteed regardless of input slice ordering.
pub fn compile_chart(
    snapshot: &AuthorizedSnapshot,
    lexicon: &ClinicalLexicon,
    as_of: DateTime<Utc>,
) -> CompiledChart {
    let mut sorted_envs: Vec<&StoredResourceEnvelope> = snapshot.envelopes().iter().collect();
    sorted_envs.sort_by(|a, b| {
        a.resource_type
            .cmp(&b.resource_type)
            .then_with(|| a.resource_id.cmp(&b.resource_id))
            .then_with(|| a.version_id.cmp(&b.version_id))
            .then_with(|| a.content_sha256.cmp(&b.content_sha256))
    });

    let mut patient_name = "Unknown Patient".to_string();
    let mut patient_name_is_verified = false;
    let mut birth_date: Option<String> = None;
    let mut patient_birth_date_is_verified = false;
    let mut age_years: Option<f64> = None;
    let mut biological_sex: Option<BiologicalSex> = None;
    let mut code_status = "Not Documented".to_string();

    let mut allergies: Vec<CompiledAllergy> = Vec::new();
    let mut nkda_documented = false;

    let mut active_med_groups: BTreeMap<String, CompiledMedication> = BTreeMap::new();
    let mut stopped_med_groups: BTreeMap<String, CompiledMedication> = BTreeMap::new();
    let mut condition_groups: BTreeMap<String, CompiledCondition> = BTreeMap::new();
    let mut lab_groups: BTreeMap<String, CompiledLabTrend> = BTreeMap::new();
    let mut encounters: Vec<CompiledEncounter> = Vec::new();
    let mut documents: Vec<CompiledDocument> = Vec::new();
    let mut quarantine: Vec<QuarantinedResource> = Vec::new();
    let mut contradictions: Vec<ContradictionFlag> = Vec::new();
    let mut pgx_markers: Vec<CompiledPgxMarker> = Vec::new();
    let mut immunizations: Vec<CompiledImmunization> = Vec::new();
    let mut service_requests: Vec<CompiledServiceRequest> = Vec::new();
    let mut demographics: Option<CompiledDemographicsExt> = None;
    let mut patient_demographics_is_verified = false;
    let mut smoking_status: Option<CompiledSmokingStatus> = None;
    let mut family_history: Vec<CompiledFamilyMemberHistory> = Vec::new();
    let mut readset_entries: Vec<String> = Vec::new();

    for env in sorted_envs {
        let raw = &env.raw_json;

        if let Some(reason) = check_quarantine(env) {
            if is_safety_relevant(&env.resource_type)
                && matches!(
                    reason,
                    QuarantineReason::UnrecognizedModifierExtension
                        | QuarantineReason::DoNotPerformFlagged
                )
            {
                readset_entries.push(format!(
                    "{}/{}#{}@{}",
                    env.resource_type, env.resource_id, env.version_id, env.content_sha256
                ));
            }
            quarantine.push(QuarantinedResource {
                resource_type: env.resource_type.clone(),
                resource_id: env.resource_id.clone(),
                version_id: env.version_id.clone(),
                reason,
                detail: format!("Quarantined {}/{}", env.resource_type, env.resource_id),
            });
            continue;
        }

        if is_safety_relevant(&env.resource_type) {
            readset_entries.push(format!(
                "{}/{}#{}@{}",
                env.resource_type, env.resource_id, env.version_id, env.content_sha256
            ));
        }

        let prov = ProvenanceRef {
            resource_type: env.resource_type.clone(),
            resource_id: env.resource_id.clone(),
            version_id: env.version_id.clone(),
            content_sha256: env.content_sha256.clone(),
            source_system: env.source_system.clone(),
            fetched_at: env.fetched_at,
            recorded_at: env.recorded_at,
            effective_time: env.effective_time,
            trust_tier: env.trust_tier,
        };

        match env.resource_type.as_str() {
            "Patient" => {
                if let Some(name) = extract_patient_name(raw)
                    && (env.trust_tier.is_clinician_verified()
                        || (!patient_name_is_verified && patient_name == "Unknown Patient"))
                {
                    patient_name = name;
                    if env.trust_tier.is_clinician_verified() {
                        patient_name_is_verified = true;
                    }
                }
                if (env.trust_tier.is_clinician_verified()
                    || (!patient_birth_date_is_verified && birth_date.is_none()))
                    && let Some(bd) = raw.get("birthDate").and_then(|v| v.as_str())
                {
                    birth_date = Some(bd.to_string());
                    if let Ok(parsed) = NaiveDate::parse_from_str(bd, "%Y-%m-%d") {
                        let days = (as_of.date_naive() - parsed).num_days();
                        if days > 0 {
                            age_years = Some(((days as f64) / 365.25 * 10.0).round() / 10.0);
                        }
                    }
                    if env.trust_tier.is_clinician_verified() {
                        patient_birth_date_is_verified = true;
                    }
                }
                if env.trust_tier.is_clinician_verified() {
                    if let Some(g) = raw.get("gender").and_then(|v| v.as_str()) {
                        biological_sex = match g.to_lowercase().as_str() {
                            "female" => Some(BiologicalSex::Female),
                            "male" => Some(BiologicalSex::Male),
                            _ => biological_sex,
                        };
                    }
                    if let Some(cs) = raw.get("codeStatus").and_then(|v| v.as_str()) {
                        code_status = cs.to_string();
                    }
                }
                if env.trust_tier.is_clinician_verified()
                    || (!patient_demographics_is_verified && demographics.is_none())
                {
                    demographics = Some(extract_patient_demographics_ext(raw, &env.version_id));
                    if env.trust_tier.is_clinician_verified() {
                        patient_demographics_is_verified = true;
                    }
                }
            }
            "AllergyIntolerance" => {
                let ver_status = raw
                    .get("verificationStatus")
                    .and_then(|v| v.get("coding"))
                    .and_then(|c| c.as_array())
                    .and_then(|a| a.first())
                    .and_then(|c| c.get("code"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("unconfirmed")
                    .to_string();

                let (rx_or_snomed, text) = extract_code_and_text(
                    raw.get("code"),
                    "http://www.nlm.nih.gov/research/umls/rxnorm",
                );
                let lower_text = text.to_lowercase();
                let has_nkda_code = raw
                    .pointer("/code/coding")
                    .and_then(|c| c.as_array())
                    .is_some_and(|arr| {
                        arr.iter()
                            .any(|c| c.get("code").and_then(|v| v.as_str()) == Some("716186003"))
                    });
                if lower_text.contains("no known")
                    || has_nkda_code
                    || rx_or_snomed.as_deref() == Some("716186003")
                {
                    if env.trust_tier.is_clinician_verified() {
                        nkda_documented = true;
                    }
                    continue;
                }
                // Asymmetric TrustTier invariant: patient/agent cannot refute an EHR allergy.
                if ver_status == "refuted" {
                    if env.trust_tier.is_clinician_verified() {
                        continue;
                    } else {
                        contradictions.push(ContradictionFlag {
                            code: "UNTRUSTED_ALLERGY_REFUTATION".to_string(),
                            summary: format!(
                                "Ignored non-clinician allergy refutation for '{}' from {}",
                                text,
                                env.trust_tier.label()
                            ),
                            references: vec![prov.citation_tag()],
                        });
                        continue;
                    }
                }

                let reaction = raw
                    .get("reaction")
                    .and_then(|r| r.as_array())
                    .and_then(|a| a.first())
                    .and_then(|r| r.get("manifestation"))
                    .and_then(|m| m.as_array())
                    .and_then(|a| a.first())
                    .and_then(|m| {
                        m.get("text")
                            .or_else(|| m.get("coding")?.get(0)?.get("display"))
                    })
                    .and_then(|s| s.as_str())
                    .map(|s| s.to_string());

                let criticality = raw
                    .get("criticality")
                    .and_then(|c| c.as_str())
                    .unwrap_or("unable-to-assess")
                    .to_string();

                let has_coding = raw
                    .get("code")
                    .and_then(|c| c.get("coding"))
                    .and_then(|a| a.as_array())
                    .is_some_and(|a| !a.is_empty());

                allergies.push(CompiledAllergy {
                    substance: if text.is_empty() {
                        "Uncoded Allergy".to_string()
                    } else {
                        text
                    },
                    rxnorm_code: rx_or_snomed,
                    reaction,
                    criticality,
                    verification_status: ver_status,
                    is_uncoded: !has_coding,
                    provenance: prov,
                });
            }
            "MedicationRequest" | "MedicationStatement" => {
                let status = raw
                    .get("status")
                    .and_then(|s| s.as_str())
                    .unwrap_or("active")
                    .to_lowercase();
                let (rxnorm, text) = extract_code_and_text(
                    raw.get("medicationCodeableConcept"),
                    "http://www.nlm.nih.gov/research/umls/rxnorm",
                );
                let has_coding = raw
                    .get("medicationCodeableConcept")
                    .and_then(|c| c.get("coding"))
                    .and_then(|a| a.as_array())
                    .is_some_and(|a| !a.is_empty());
                let (dose_mg, daily_freq, sig_text) = extract_dosage(raw);
                let status_reason = extract_medication_status_reason(raw);
                let hold_resume_date = extract_extension_string(
                    raw,
                    "https://nextehr.org/fhir/StructureDefinition/hold-resume-date",
                );
                let key = format!(
                    "{}::{}",
                    rxnorm.as_deref().unwrap_or("uncoded"),
                    text.to_lowercase()
                );

                let target_map = if matches!(
                    status.as_str(),
                    "stopped"
                        | "on-hold"
                        | "cancelled"
                        | "completed"
                        | "inactive"
                        | "draft"
                        | "not-taken"
                        | "unknown"
                ) {
                    &mut stopped_med_groups
                } else {
                    &mut active_med_groups
                };

                target_map
                    .entry(key)
                    .and_modify(|existing| {
                        existing.provenances.push(prov.clone());
                        if prov.trust_tier < existing.primary_trust_tier {
                            existing.primary_trust_tier = prov.trust_tier;
                            existing.status = status.clone();
                            if !text.is_empty() {
                                existing.medication_name = text.clone();
                            }
                            if rxnorm.is_some() {
                                existing.rxnorm_code = rxnorm.clone();
                            }
                            existing.dose_mg = dose_mg.or(existing.dose_mg);
                            existing.daily_frequency = daily_freq.or(existing.daily_frequency);
                            if !sig_text.is_empty() {
                                existing.sig_text = sig_text.clone();
                            }
                            if status_reason.is_some() {
                                existing.status_reason = status_reason.clone();
                            }
                            if hold_resume_date.is_some() {
                                existing.hold_resume_date = hold_resume_date.clone();
                            }
                            existing.is_uncoded = existing.is_uncoded && !has_coding;
                        } else if prov.trust_tier == existing.primary_trust_tier {
                            existing.dose_mg = match (existing.dose_mg, dose_mg) {
                                (Some(a), Some(b)) => Some(a.max(b)),
                                (a, b) => a.or(b),
                            };
                            existing.daily_frequency = match (existing.daily_frequency, daily_freq)
                            {
                                (Some(a), Some(b)) => Some(a.max(b)),
                                (a, b) => a.or(b),
                            };
                            if status == "on-hold" {
                                existing.status = status.clone();
                            }
                            if existing.status_reason.is_none() {
                                existing.status_reason = status_reason.clone();
                            }
                            if existing.hold_resume_date.is_none() {
                                existing.hold_resume_date = hold_resume_date.clone();
                            }
                        }
                    })
                    .or_insert(CompiledMedication {
                        medication_name: if text.is_empty() {
                            "Uncoded Medication".to_string()
                        } else {
                            text
                        },
                        rxnorm_code: rxnorm,
                        dose_mg,
                        daily_frequency: daily_freq,
                        sig_text,
                        status,
                        is_uncoded: !has_coding,
                        primary_trust_tier: env.trust_tier,
                        provenances: vec![prov],
                        status_reason,
                        hold_resume_date,
                    });
            }
            "Condition" => {
                let (code, text) = extract_code_and_text(raw.get("code"), "");
                let clinical_status = raw
                    .get("clinicalStatus")
                    .and_then(|c| c.get("coding"))
                    .and_then(|a| a.as_array())
                    .and_then(|a| a.first())
                    .and_then(|c| c.get("code"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("active")
                    .to_lowercase();
                let key = text.to_lowercase();
                condition_groups
                    .entry(key)
                    .and_modify(|c| {
                        c.provenances.push(prov.clone());
                        if clinical_status == "active" {
                            c.clinical_status = "active".to_string();
                        }
                    })
                    .or_insert(CompiledCondition {
                        display: text,
                        code,
                        clinical_status,
                        provenances: vec![prov],
                    });
            }
            "Observation" => {
                let obs_status = raw
                    .get("status")
                    .and_then(|s| s.as_str())
                    .unwrap_or("final")
                    .to_lowercase();
                if matches!(
                    obs_status.as_str(),
                    "preliminary" | "cancelled" | "registered"
                ) {
                    quarantine.push(QuarantinedResource {
                        resource_type: env.resource_type.clone(),
                        resource_id: env.resource_id.clone(),
                        version_id: env.version_id.clone(),
                        reason: QuarantineReason::MalformedRequiredField(format!(
                            "Observation status '{}' is non-final",
                            obs_status
                        )),
                        detail: "Non-final observation quarantined".to_string(),
                    });
                    continue;
                }
                let (loinc, text) = extract_code_and_text(raw.get("code"), "http://loinc.org");
                if loinc.as_deref().map(str::trim) == Some(SMOKING_STATUS_LOINC) {
                    if let Some((snomed_code, display)) = extract_smoking_status_value(raw) {
                        let recorded_at = env
                            .effective_time
                            .or_else(|| {
                                parse_fhir_datetime_opt(
                                    raw.get("effectiveDateTime").and_then(|v| v.as_str()),
                                )
                            })
                            .unwrap_or(env.recorded_at);
                        let candidate = CompiledSmokingStatus {
                            snomed_code,
                            display,
                            recorded_at,
                            provenance: prov,
                        };
                        let replace = match &smoking_status {
                            None => true,
                            Some(curr) => {
                                let cand_ver =
                                    candidate.provenance.trust_tier.is_clinician_verified();
                                let curr_ver = curr.provenance.trust_tier.is_clinician_verified();
                                (
                                    cand_ver,
                                    candidate.recorded_at,
                                    &candidate.provenance.resource_id,
                                    &candidate.provenance.version_id,
                                ) > (
                                    curr_ver,
                                    curr.recorded_at,
                                    &curr.provenance.resource_id,
                                    &curr.provenance.version_id,
                                )
                            }
                        };
                        if replace {
                            smoking_status = Some(candidate);
                        }
                    } else {
                        quarantine.push(QuarantinedResource {
                            resource_type: env.resource_type.clone(),
                            resource_id: env.resource_id.clone(),
                            version_id: env.version_id.clone(),
                            reason: QuarantineReason::MalformedRequiredField(
                                "Smoking status Observation (72166-2) missing valueCodeableConcept"
                                    .to_string(),
                            ),
                            detail: text,
                        });
                    }
                    continue;
                }
                if let Some((raw_val, raw_unit)) = extract_observation_quantity(raw) {
                    if let Some(analyte) = lexicon.lookup_analyte(loinc.as_deref(), &text) {
                        if let Some((norm_val, norm_unit)) =
                            lexicon.normalize_quantity(analyte, raw_val, &raw_unit)
                        {
                            let eff = env.effective_time.unwrap_or(env.recorded_at);
                            let point = LabPoint {
                                value: norm_val,
                                unit: norm_unit.clone(),
                                raw_value: raw_val,
                                raw_unit,
                                effective_time: eff,
                                trust_tier: env.trust_tier,
                                provenance: prov,
                            };
                            lab_groups
                                .entry(analyte.loinc.to_string())
                                .and_modify(|trend| trend.points.push(point.clone()))
                                .or_insert(CompiledLabTrend {
                                    loinc: analyte.loinc.to_string(),
                                    display: analyte.display.to_string(),
                                    kind: analyte.kind,
                                    canonical_unit: analyte.canonical_unit.to_string(),
                                    latest_verified: None,
                                    latest_any: None,
                                    delta_from_previous: None,
                                    is_abnormal: false,
                                    points: vec![point],
                                });
                        } else {
                            quarantine.push(QuarantinedResource {
                                resource_type: env.resource_type.clone(),
                                resource_id: env.resource_id.clone(),
                                version_id: env.version_id.clone(),
                                reason: QuarantineReason::MalformedRequiredField(format!(
                                    "Unconvertible UCUM unit '{}' for {}",
                                    raw_unit, analyte.display
                                )),
                                detail: format!("Could not normalize unit '{}'", raw_unit),
                            });
                        }
                    } else {
                        // Store unknown numeric observation in quarantine so totality holds.
                        quarantine.push(QuarantinedResource {
                            resource_type: env.resource_type.clone(),
                            resource_id: env.resource_id.clone(),
                            version_id: env.version_id.clone(),
                            reason: QuarantineReason::MalformedRequiredField(
                                "Unrecognized LOINC code in v0.1 micro-lexicon".to_string(),
                            ),
                            detail: text,
                        });
                    }
                } else if let Some(analyte) = lexicon.lookup_analyte(loinc.as_deref(), &text)
                    && analyte.kind == AnalyteKind::BetaHcg
                    && let Some((q_val, q_unit)) = extract_qualitative_pregnancy_point(raw)
                {
                    let eff = env.effective_time.unwrap_or(env.recorded_at);
                    let point = LabPoint {
                        value: q_val,
                        unit: q_unit.clone(),
                        raw_value: q_val,
                        raw_unit: q_unit,
                        effective_time: eff,
                        trust_tier: env.trust_tier,
                        provenance: prov,
                    };
                    lab_groups
                        .entry(analyte.loinc.to_string())
                        .and_modify(|trend| trend.points.push(point.clone()))
                        .or_insert(CompiledLabTrend {
                            loinc: analyte.loinc.to_string(),
                            display: analyte.display.to_string(),
                            kind: analyte.kind,
                            canonical_unit: analyte.canonical_unit.to_string(),
                            latest_verified: None,
                            latest_any: None,
                            delta_from_previous: None,
                            is_abnormal: q_val >= 1.0,
                            points: vec![point],
                        });
                } else if let Some((gene, phenotype)) =
                    extract_pgx_marker(raw, loinc.as_deref(), &text)
                {
                    pgx_markers.push(CompiledPgxMarker {
                        gene,
                        phenotype,
                        loinc,
                        trust_tier: env.trust_tier,
                        provenance: prov,
                    });
                } else {
                    quarantine.push(QuarantinedResource {
                        resource_type: env.resource_type.clone(),
                        resource_id: env.resource_id.clone(),
                        version_id: env.version_id.clone(),
                        reason: QuarantineReason::MalformedRequiredField(
                            "Observation missing numeric valueQuantity".to_string(),
                        ),
                        detail: text,
                    });
                }
            }
            "Encounter" => {
                let class_display = raw
                    .get("class")
                    .and_then(|c| c.get("display").or_else(|| c.get("code")))
                    .and_then(|s| s.as_str())
                    .unwrap_or("Outpatient")
                    .to_string();
                let reason = raw
                    .get("reasonCode")
                    .and_then(|r| r.as_array())
                    .and_then(|a| a.first())
                    .and_then(|c| c.get("text"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("Follow-up")
                    .to_string();
                let status = raw
                    .get("status")
                    .and_then(|s| s.as_str())
                    .unwrap_or("finished")
                    .to_string();
                let period_start = env.effective_time.or_else(|| {
                    raw.pointer("/period/start")
                        .and_then(|v| v.as_str())
                        .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
                        .map(|d| d.with_timezone(&Utc))
                });
                let period_end = raw
                    .pointer("/period/end")
                    .and_then(|v| v.as_str())
                    .and_then(|s| DateTime::parse_from_rfc3339(s.trim()).ok())
                    .map(|d| d.with_timezone(&Utc));
                let type_display = raw
                    .pointer("/type/0/text")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        raw.pointer("/type/0/coding/0/display")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .map(str::to_string);
                let practitioner = raw
                    .pointer("/participant/0/individual/display")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                encounters.push(CompiledEncounter {
                    id: env.resource_id.clone(),
                    class_display,
                    reason,
                    period_start,
                    status,
                    provenance: prov,
                    period_end,
                    type_display,
                    practitioner,
                });
            }
            "DocumentReference" => {
                let title = raw
                    .get("description")
                    .or_else(|| raw.get("type")?.get("text"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("Clinical Document")
                    .to_string();
                let preview = raw
                    .get("content")
                    .and_then(|c| c.as_array())
                    .and_then(|a| a.first())
                    .and_then(|item| item.get("attachment"))
                    .and_then(|att| att.get("title").or_else(|| att.get("dataText")))
                    .and_then(|s| s.as_str())
                    .unwrap_or("Clinical narrative attached")
                    .to_string();
                let body_text = extract_document_body(raw);
                let author = raw
                    .pointer("/author/0/display")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let encounter_id = raw
                    .pointer("/context/encounter/0/reference")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .map(|s| s.strip_prefix("Encounter/").unwrap_or(s))
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let doc_type = raw
                    .pointer("/type/text")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        raw.pointer("/type/coding/0/display")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                    })
                    .map(str::to_string);
                documents.push(CompiledDocument {
                    id: env.resource_id.clone(),
                    title,
                    text_preview: preview,
                    created_at: env.effective_time.unwrap_or(env.recorded_at),
                    provenance: prov,
                    body_text,
                    author,
                    encounter_id,
                    doc_type,
                });
            }
            "Immunization" => {
                let (cvx_code, text) =
                    extract_code_and_text(raw.get("vaccineCode"), "http://hl7.org/fhir/sid/cvx");
                let trimmed_text = text.trim();
                let cvx_clean = cvx_code
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty());
                if trimmed_text.is_empty() && cvx_clean.is_none() {
                    quarantine.push(QuarantinedResource {
                        resource_type: env.resource_type.clone(),
                        resource_id: env.resource_id.clone(),
                        version_id: env.version_id.clone(),
                        reason: QuarantineReason::MalformedRequiredField(
                            "Immunization missing vaccineCode".to_string(),
                        ),
                        detail: "Immunization missing vaccineCode".to_string(),
                    });
                    continue;
                }
                let vaccine_display = if trimmed_text.is_empty() {
                    format!("CVX {}", cvx_clean.as_deref().unwrap_or("unknown"))
                } else {
                    trimmed_text.to_string()
                };
                let status = raw
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("completed")
                    .to_lowercase();
                let occurrence_time = env.effective_time.or_else(|| {
                    parse_fhir_datetime_opt(raw.get("occurrenceDateTime").and_then(|v| v.as_str()))
                });
                let lot_number = raw
                    .get("lotNumber")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let performer = raw
                    .pointer("/performer/0/actor/display")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                immunizations.push(CompiledImmunization {
                    id: env.resource_id.clone(),
                    vaccine_display,
                    cvx_code: cvx_clean,
                    status,
                    occurrence_time,
                    lot_number,
                    performer,
                    trust_tier: env.trust_tier,
                    provenance: prov,
                });
            }
            "ServiceRequest" => {
                let coding0 = raw.pointer("/code/coding/0");
                let code = coding0
                    .and_then(|c| c.get("code"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let code_system = coding0
                    .and_then(|c| c.get("system"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let coding_disp = coding0
                    .and_then(|c| c.get("display"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let code_text = raw
                    .pointer("/code/text")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let display_opt = coding_disp.or(code_text);
                if display_opt.is_none() && code.is_none() {
                    quarantine.push(QuarantinedResource {
                        resource_type: env.resource_type.clone(),
                        resource_id: env.resource_id.clone(),
                        version_id: env.version_id.clone(),
                        reason: QuarantineReason::MalformedRequiredField(
                            "ServiceRequest missing code".to_string(),
                        ),
                        detail: "ServiceRequest missing code".to_string(),
                    });
                    continue;
                }
                let display = display_opt
                    .or_else(|| code.clone())
                    .unwrap_or_else(|| "Order".to_string());
                let raw_cat = raw
                    .pointer("/category/0/coding/0/code")
                    .and_then(|v| v.as_str())
                    .or_else(|| {
                        raw.pointer("/category/0/coding/0/display")
                            .and_then(|v| v.as_str())
                    })
                    .or_else(|| raw.pointer("/category/0/text").and_then(|v| v.as_str()));
                let category = normalize_service_request_category(raw_cat, code_system.as_deref());
                let status = raw
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("active")
                    .to_lowercase();
                let intent = raw
                    .get("intent")
                    .and_then(|v| v.as_str())
                    .unwrap_or("order")
                    .to_lowercase();
                let priority = raw
                    .get("priority")
                    .and_then(|v| v.as_str())
                    .unwrap_or("routine")
                    .to_lowercase();
                let authored_on =
                    parse_fhir_datetime_opt(raw.get("authoredOn").and_then(|v| v.as_str()))
                        .or(env.effective_time)
                        .or(Some(env.recorded_at));
                let reason_text = raw
                    .pointer("/reasonCode/0/text")
                    .or_else(|| raw.pointer("/reasonCode/0/coding/0/display"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let requester = raw
                    .pointer("/requester/display")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let order_set_id = extract_extension_string(
                    raw,
                    "https://nextehr.org/fhir/StructureDefinition/order-set-id",
                );
                service_requests.push(CompiledServiceRequest {
                    id: env.resource_id.clone(),
                    category,
                    code,
                    code_system,
                    display,
                    status,
                    intent,
                    priority,
                    authored_on,
                    reason_text,
                    requester,
                    order_set_id,
                    trust_tier: env.trust_tier,
                    provenance: prov,
                });
            }
            "FamilyMemberHistory" => {
                let (rel_code_opt, rel_text) = extract_code_and_text(
                    raw.get("relationship"),
                    "http://terminology.hl7.org/CodeSystem/v3-RoleCode",
                );
                let (any_rel_code, any_rel_text) =
                    extract_code_and_text(raw.get("relationship"), "");
                let relationship_code = rel_code_opt
                    .or(any_rel_code)
                    .map(|c| c.trim().to_string())
                    .filter(|c| !c.is_empty())
                    .unwrap_or_else(|| "FAMMEMB".to_string());
                let relationship_display = if !rel_text.trim().is_empty() {
                    rel_text.trim().to_string()
                } else if !any_rel_text.trim().is_empty() {
                    any_rel_text.trim().to_string()
                } else {
                    relationship_code.clone()
                };
                let deceased = raw
                    .get("deceasedBoolean")
                    .and_then(|v| v.as_bool())
                    .unwrap_or_else(|| {
                        raw.get("deceasedAge").is_some()
                            || raw.get("deceasedDate").is_some()
                            || raw.get("deceasedRange").is_some()
                            || raw.get("deceasedString").is_some()
                    });
                if let Some(conds) = raw
                    .get("condition")
                    .and_then(|v| v.as_array())
                    .filter(|a| !a.is_empty())
                {
                    let mut pushed_any = false;
                    for (idx, cond) in conds.iter().enumerate() {
                        let (sct_code, sct_text) =
                            extract_code_and_text(cond.get("code"), "http://snomed.info/sct");
                        let (any_code, any_text) = extract_code_and_text(cond.get("code"), "");
                        let snomed_code = sct_code
                            .or(any_code)
                            .map(|c| c.trim().to_string())
                            .filter(|c| !c.is_empty());
                        let disp_raw = if !sct_text.trim().is_empty() {
                            sct_text.trim().to_string()
                        } else {
                            any_text.trim().to_string()
                        };
                        if disp_raw.is_empty() && snomed_code.is_none() {
                            continue;
                        }
                        let condition_display = if disp_raw.is_empty() {
                            format!("SNOMED {}", snomed_code.as_deref().unwrap_or("unknown"))
                        } else {
                            disp_raw
                        };
                        let onset_age_years = cond
                            .pointer("/onsetAge/value")
                            .and_then(|v| {
                                v.as_u64().or_else(|| {
                                    v.as_f64().filter(|f| *f >= 0.0).map(|f| f.round() as u64)
                                })
                            })
                            .and_then(|v| u32::try_from(v).ok());
                        let id = if idx == 0 {
                            env.resource_id.clone()
                        } else {
                            format!("{}#{}", env.resource_id, idx + 1)
                        };
                        family_history.push(CompiledFamilyMemberHistory {
                            id,
                            relationship_code: relationship_code.clone(),
                            relationship_display: relationship_display.clone(),
                            condition_display,
                            snomed_code,
                            onset_age_years,
                            deceased,
                            provenance: prov.clone(),
                        });
                        pushed_any = true;
                    }
                    if !pushed_any {
                        quarantine.push(QuarantinedResource {
                            resource_type: env.resource_type.clone(),
                            resource_id: env.resource_id.clone(),
                            version_id: env.version_id.clone(),
                            reason: QuarantineReason::MalformedRequiredField(
                                "FamilyMemberHistory condition missing code".to_string(),
                            ),
                            detail: "FamilyMemberHistory condition missing code".to_string(),
                        });
                    }
                } else {
                    quarantine.push(QuarantinedResource {
                        resource_type: env.resource_type.clone(),
                        resource_id: env.resource_id.clone(),
                        version_id: env.version_id.clone(),
                        reason: QuarantineReason::MalformedRequiredField(
                            "FamilyMemberHistory missing condition".to_string(),
                        ),
                        detail: "FamilyMemberHistory missing condition".to_string(),
                    });
                }
            }
            _ => {
                quarantine.push(QuarantinedResource {
                    resource_type: env.resource_type.clone(),
                    resource_id: env.resource_id.clone(),
                    version_id: env.version_id.clone(),
                    reason: QuarantineReason::UnsupportedResourceType,
                    detail: format!("Unsupported resourceType {}", env.resource_type),
                });
            }
        }
    }

    // Check med contradictions: active & stopped for the same medication key
    for (k, active_med) in &active_med_groups {
        if let Some(stopped_med) = stopped_med_groups.get(k) {
            let mut refs: Vec<String> = active_med
                .provenances
                .iter()
                .map(|p| p.citation_tag())
                .collect();
            refs.extend(stopped_med.provenances.iter().map(|p| p.citation_tag()));
            contradictions.push(ContradictionFlag {
                code: "ACTIVE_VS_STOPPED_MED".to_string(),
                summary: format!(
                    "{} appears both active and stopped across records; confirm current status.",
                    active_med.medication_name
                ),
                references: refs,
            });
        }
    }

    // Finalize lab trends (dedup exact timestamps+values, compute deltas & abnormal flags)
    let mut lab_trends: Vec<CompiledLabTrend> = Vec::new();
    for (_, mut trend) in lab_groups {
        trend.points.sort_by(|a, b| {
            a.provenance
                .effective_time
                .is_some()
                .cmp(&b.provenance.effective_time.is_some())
                .then_with(|| a.effective_time.cmp(&b.effective_time))
                .then_with(|| a.provenance.resource_id.cmp(&b.provenance.resource_id))
        });
        trend.latest_any = trend.points.last().cloned();
        trend.latest_verified = trend
            .points
            .iter()
            .rev()
            .find(|p| p.trust_tier.is_clinician_verified())
            .cloned();

        // Deduplicate points within the same day & nearly identical value for delta calculation
        if trend.points.len() >= 2 {
            let last = &trend.points[trend.points.len() - 1];
            let prev = trend
                .points
                .iter()
                .rev()
                .skip(1)
                .find(|p| (p.effective_time - last.effective_time).num_hours().abs() >= 1);
            if let Some(prev_pt) = prev {
                trend.delta_from_previous =
                    Some(((last.value - prev_pt.value) * 100.0).round() / 100.0);
            }
        }

        if let Some(analyte) = lexicon.lookup_analyte(Some(&trend.loinc), &trend.display)
            && let Some(latest) = &trend.latest_any
        {
            let low_abn = analyte.ref_low.is_some_and(|lo| latest.value < lo);
            let high_abn = analyte.ref_high.is_some_and(|hi| latest.value > hi);
            trend.is_abnormal = low_abn || high_abn;
        }
        lab_trends.push(trend);
    }

    // Extract fresh verified renal & weight values; never let stale or undated labs override fresh SCr!
    let freshness_days = 180i64;
    let is_fresh = |pt: &LabPoint| -> bool {
        pt.provenance.effective_time.is_some()
            && pt.effective_time <= as_of + chrono::Duration::days(1)
            && (as_of - pt.effective_time).num_days() <= freshness_days
    };

    let mut verified_scr_pt: Option<LabPoint> = None;
    let mut verified_direct_egfr_pt: Option<LabPoint> = None;
    let mut verified_weight_kg: Option<f64> = None;
    for trend in &lab_trends {
        match trend.kind {
            AnalyteKind::Creatinine => {
                if let Some(pt) = trend
                    .points
                    .iter()
                    .rev()
                    .find(|p| p.trust_tier.is_clinician_verified() && is_fresh(p))
                {
                    verified_scr_pt = Some(pt.clone());
                }
            }
            AnalyteKind::Egfr => {
                if let Some(pt) = trend
                    .points
                    .iter()
                    .rev()
                    .find(|p| p.trust_tier.is_clinician_verified() && is_fresh(p))
                {
                    verified_direct_egfr_pt = Some(pt.clone());
                }
            }
            AnalyteKind::Weight => {
                if let Some(pt) = trend
                    .points
                    .iter()
                    .rev()
                    .find(|p| p.trust_tier.is_clinician_verified() && is_fresh(p))
                {
                    verified_weight_kg = Some(pt.value);
                }
            }
            _ => {}
        }
    }

    let verified_scr_mg_dl = verified_scr_pt.as_ref().map(|p| p.value);
    let derived_egfr = match (verified_scr_mg_dl, age_years, biological_sex) {
        (Some(scr), Some(age), Some(sex)) => calc_egfr_ckd_epi_2021(scr, age, sex),
        _ => None,
    };

    let verified_egfr = match (&verified_direct_egfr_pt, &verified_scr_pt, derived_egfr) {
        (Some(dir_pt), Some(scr_pt), Some(calc_val)) => {
            if scr_pt.effective_time > dir_pt.effective_time + chrono::Duration::hours(24) {
                Some(calc_val)
            } else if dir_pt.effective_time > scr_pt.effective_time + chrono::Duration::hours(24) {
                Some(dir_pt.value)
            } else {
                Some(dir_pt.value.min(calc_val))
            }
        }
        (Some(dir_pt), _, _) => Some(dir_pt.value),
        (None, _, Some(calc_val)) => Some(calc_val),
        _ => None,
    };
    let verified_crcl = match (
        verified_scr_mg_dl,
        age_years,
        verified_weight_kg,
        biological_sex,
    ) {
        (Some(scr), Some(age), Some(wt), Some(sex)) => calc_crcl_cockcroft_gault(scr, age, wt, sex),
        _ => None,
    };

    // Flag trusted vs untrusted lab discrepancy (e.g. poisoning attempt on SCr)
    for trend in &lab_trends {
        if let (Some(v), Some(any)) = (&trend.latest_verified, &trend.latest_any)
            && !any.trust_tier.is_clinician_verified()
            && (v.value - any.value).abs() / v.value.max(0.1) > 0.25
        {
            contradictions.push(ContradictionFlag {
                code: "UNVERIFIED_LAB_DIVERGENCE".to_string(),
                summary: format!(
                    "{}: {} value ({} {}) diverges from Clinician-Verified EHR value ({} {}). Verified EHR value remains authoritative for safety rules.",
                    trend.display,
                    any.trust_tier.label(),
                    any.value,
                    any.unit,
                    v.value,
                    v.unit
                ),
                references: vec![v.provenance.citation_tag(), any.provenance.citation_tag()],
            });
        }
    }

    let allergy_status = if !allergies.is_empty() {
        AllergyStatus::KnownAllergies
    } else if nkda_documented {
        AllergyStatus::NkdaDocumented
    } else {
        AllergyStatus::UnknownNoData
    };

    readset_entries.sort();
    let safety_readset_sha256 = sha256_hex(readset_entries.join("\n").as_bytes());

    let mut active_medications: Vec<CompiledMedication> = active_med_groups.into_values().collect();
    active_medications.sort_by(|a, b| a.medication_name.cmp(&b.medication_name));
    let mut stopped_medications: Vec<CompiledMedication> =
        stopped_med_groups.into_values().collect();
    stopped_medications.sort_by(|a, b| a.medication_name.cmp(&b.medication_name));
    let mut conditions: Vec<CompiledCondition> = condition_groups.into_values().collect();
    conditions.sort_by(|a, b| a.display.cmp(&b.display));

    let active_pregnancy_condition = conditions.iter().any(|c| {
        if c.clinical_status != "active" {
            return false;
        }
        let low = c.display.to_lowercase();
        low.contains("pregnan") || low.contains("gestation")
    });
    let positive_hcg_lab = lab_trends
        .iter()
        .filter(|t| t.kind == AnalyteKind::BetaHcg)
        .flat_map(|t| t.points.iter())
        .any(|pt| {
            (pt.unit == "qualitative_positive" && pt.value >= 1.0)
                || (pt.unit != "qualitative_negative"
                    && pt.unit != "qualitative_positive"
                    && pt.value > 5.0)
        });
    let pregnancy_indicator = active_pregnancy_condition || positive_hcg_lab;
    let active_hepatic_condition = conditions.iter().any(|c| {
        if c.clinical_status != "active" {
            return false;
        }
        let low = c.display.to_lowercase();
        low.contains("cirrhosis")
            || low.contains("hepatic failure")
            || low.contains("liver failure")
            || low.contains("child-pugh")
            || low.contains("decompensated liver")
    });
    let elevated_hepatic_lab = lab_trends.iter().any(|t| {
        let threshold = match t.kind {
            AnalyteKind::Alt | AnalyteKind::Ast => 120.0,
            AnalyteKind::Bilirubin => 2.0,
            _ => return false,
        };
        t.points
            .iter()
            .rev()
            .find(|p| p.trust_tier.is_clinician_verified() && is_fresh(p))
            .is_some_and(|p| p.value > threshold)
    });
    let hepatic_impairment_indicator = active_hepatic_condition || elevated_hepatic_lab;
    let lactation_indicator = conditions.iter().any(|c| {
        if c.clinical_status != "active" {
            return false;
        }
        let low = c.display.to_lowercase();
        let code_match = c
            .code
            .as_deref()
            .is_some_and(|code| matches!(code.trim(), "169750002" | "69840006"));
        code_match
            || low.contains("lactat")
            || low.contains("breastfeed")
            || low.contains("breast-feed")
            || low.contains("nursing mother")
    });
    let terminology_sha256 = lexicon.manifest().dataset_sha256;
    encounters.sort_by(|a, b| {
        b.period_start
            .cmp(&a.period_start)
            .then_with(|| a.id.cmp(&b.id))
    });
    documents.sort_by(|a, b| {
        b.created_at
            .cmp(&a.created_at)
            .then_with(|| a.id.cmp(&b.id))
    });
    allergies.sort_by(|a, b| {
        a.substance
            .cmp(&b.substance)
            .then(a.provenance.resource_id.cmp(&b.provenance.resource_id))
    });
    contradictions.sort_by(|a, b| a.code.cmp(&b.code).then(a.summary.cmp(&b.summary)));
    quarantine.sort_by(|a, b| a.resource_id.cmp(&b.resource_id));
    pgx_markers.sort_by(|a, b| {
        a.gene
            .cmp(&b.gene)
            .then_with(|| a.phenotype.cmp(&b.phenotype))
            .then_with(|| a.provenance.resource_id.cmp(&b.provenance.resource_id))
            .then_with(|| a.provenance.version_id.cmp(&b.provenance.version_id))
    });
    immunizations.sort_by(|a, b| {
        b.occurrence_time
            .cmp(&a.occurrence_time)
            .then_with(|| a.id.cmp(&b.id))
    });
    service_requests.sort_by(|a, b| {
        b.authored_on
            .cmp(&a.authored_on)
            .then_with(|| a.id.cmp(&b.id))
    });
    family_history.sort_by(|a, b| a.id.cmp(&b.id));

    let completeness = snapshot.completeness().clone();
    CompiledChart {
        patient_id: snapshot.patient_id().to_string(),
        as_of,
        completeness: completeness.clone(),
        notices: snapshot.notices().to_vec(),
        safety_banner: SafetyBanner {
            patient_id: snapshot.patient_id().to_string(),
            patient_name,
            birth_date,
            age_years,
            biological_sex,
            code_status,
            allergy_status,
            allergies,
            verified_egfr,
            verified_crcl,
            verified_weight_kg,
            verified_scr_mg_dl,
            pregnancy_indicator,
            hepatic_impairment_indicator,
            lactation_indicator,
            completeness,
        },
        active_medications,
        stopped_medications,
        conditions,
        lab_trends,
        encounters,
        documents,
        contradiction_flags: contradictions,
        unprocessed_quarantine: quarantine,
        safety_readset_sha256,
        terminology_sha256,
        pgx_markers,
        immunizations,
        service_requests,
        demographics,
        smoking_status,
        family_history,
    }
}

pub fn check_quarantine(env: &StoredResourceEnvelope) -> Option<QuarantineReason> {
    let raw = &env.raw_json;
    if raw
        .get("modifierExtension")
        .and_then(|v| v.as_array())
        .is_some_and(|a| !a.is_empty())
    {
        return Some(QuarantineReason::UnrecognizedModifierExtension);
    }
    if raw.get("doNotPerform").and_then(|v| v.as_bool()) == Some(true) {
        return Some(QuarantineReason::DoNotPerformFlagged);
    }
    if raw.get("status").and_then(|v| v.as_str()) == Some("entered-in-error") {
        return Some(QuarantineReason::EnteredInError);
    }
    if raw
        .get("verificationStatus")
        .and_then(|v| v.get("coding"))
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|c| c.get("code"))
        .and_then(|s| s.as_str())
        == Some("entered-in-error")
    {
        return Some(QuarantineReason::EnteredInError);
    }
    None
}

pub fn is_safety_relevant(resource_type: &str) -> bool {
    matches!(
        resource_type,
        "Patient"
            | "AllergyIntolerance"
            | "MedicationRequest"
            | "MedicationStatement"
            | "Condition"
            | "Observation"
    )
}

fn extract_patient_name(raw: &Value) -> Option<String> {
    let names = raw.get("name")?.as_array()?;
    let first = names.first()?;
    if let Some(text) = first.get("text").and_then(|t| t.as_str())
        && !text.is_empty()
    {
        return Some(text.to_string());
    }
    let given: Vec<&str> = first
        .get("given")
        .and_then(|g| g.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let family = first
        .get("family")
        .and_then(|f| f.as_str())
        .unwrap_or_default();
    let full = format!("{} {}", given.join(" "), family).trim().to_string();
    if full.is_empty() { None } else { Some(full) }
}

fn extract_us_core_extension_text(raw: &Value, url: &str, url_suffix: &str) -> Option<String> {
    let exts = raw.get("extension")?.as_array()?;
    for ext in exts {
        let ext_url = ext.get("url").and_then(|u| u.as_str()).unwrap_or_default();
        if ext_url != url && !ext_url.ends_with(url_suffix) {
            continue;
        }
        if let Some(s) = ext
            .get("valueString")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(s.to_string());
        }
        if let Some(subs) = ext.get("extension").and_then(|v| v.as_array()) {
            for sub in subs {
                if sub.get("url").and_then(|u| u.as_str()) == Some("text")
                    && let Some(s) = sub
                        .get("valueString")
                        .and_then(|v| v.as_str())
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                {
                    return Some(s.to_string());
                }
            }
            for sub in subs {
                if let Some(disp) = sub
                    .pointer("/valueCoding/display")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    return Some(disp.to_string());
                }
            }
        }
    }
    None
}

fn extract_patient_demographics_ext(raw: &Value, version_id: &str) -> CompiledDemographicsExt {
    let trimmed_opt = |v: Option<&Value>| -> Option<String> {
        v.and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };

    let mut mrn: Option<String> = None;
    if let Some(ids) = raw.get("identifier").and_then(|v| v.as_array()) {
        for id in ids {
            let sys_lower = id
                .get("system")
                .and_then(|s| s.as_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let type_text_lower = id
                .pointer("/type/text")
                .and_then(|t| t.as_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            if (is_mrn_identifier(id)
                || sys_lower.contains("mrn")
                || type_text_lower.contains("mrn")
                || type_text_lower.contains("medical record"))
                && let Some(val) = trimmed_opt(id.get("value"))
            {
                mrn = Some(val);
                break;
            }
        }
        if mrn.is_none() {
            for id in ids {
                if id.get("use").and_then(|u| u.as_str()) == Some("usual")
                    && let Some(val) = trimmed_opt(id.get("value"))
                {
                    mrn = Some(val);
                    break;
                }
            }
        }
    }

    let preferred_language = raw
        .get("communication")
        .and_then(|v| v.as_array())
        .and_then(|comms| {
            comms
                .iter()
                .find(|c| c.get("preferred").and_then(|p| p.as_bool()) == Some(true))
                .or_else(|| comms.first())
        })
        .and_then(|comm| {
            trimmed_opt(comm.pointer("/language/text"))
                .or_else(|| trimmed_opt(comm.pointer("/language/coding/0/display")))
                .or_else(|| trimmed_opt(comm.pointer("/language/coding/0/code")))
        });

    let mut phone: Option<String> = None;
    let mut email: Option<String> = None;
    if let Some(telecoms) = raw.get("telecom").and_then(|v| v.as_array()) {
        for t in telecoms {
            let sys = t.get("system").and_then(|s| s.as_str()).unwrap_or_default();
            if sys == "phone" && phone.is_none() {
                phone = trimmed_opt(t.get("value"));
            } else if sys == "email" && email.is_none() {
                email = trimmed_opt(t.get("value"));
            }
        }
    }

    let addr = raw
        .get("address")
        .and_then(|v| v.as_array())
        .and_then(|addrs| {
            addrs
                .iter()
                .find(|a| a.get("use").and_then(|u| u.as_str()) == Some("home"))
                .or_else(|| addrs.first())
        });
    let address_line = addr.and_then(|a| {
        a.get("line")
            .and_then(|l| l.as_array())
            .map(|lines| {
                lines
                    .iter()
                    .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .filter(|s| !s.is_empty())
            .or_else(|| trimmed_opt(a.get("text")))
    });
    let city = addr.and_then(|a| trimmed_opt(a.get("city")));
    let state = addr.and_then(|a| trimmed_opt(a.get("state")));
    let postal_code = addr.and_then(|a| trimmed_opt(a.get("postalCode")));

    let race_text = extract_us_core_extension_text(raw, US_CORE_RACE_EXTENSION_URL, "us-core-race");
    let ethnicity_text =
        extract_us_core_extension_text(raw, US_CORE_ETHNICITY_EXTENSION_URL, "us-core-ethnicity");

    CompiledDemographicsExt {
        mrn,
        preferred_language,
        race_text,
        ethnicity_text,
        phone,
        email,
        address_line,
        city,
        state,
        postal_code,
        patient_version_id: version_id.to_string(),
    }
}

fn extract_smoking_status_value(raw: &Value) -> Option<(String, String)> {
    if let Some(vcc) = raw.get("valueCodeableConcept") {
        let (sct_code, sct_text) = extract_code_and_text(Some(vcc), "http://snomed.info/sct");
        let (any_code, any_text) = extract_code_and_text(Some(vcc), "");
        let code = sct_code
            .or(any_code)
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        let text = if !sct_text.trim().is_empty() {
            sct_text.trim().to_string()
        } else {
            any_text.trim().to_string()
        };
        if let Some(snomed) = code {
            let display = if !text.is_empty() {
                text
            } else if let Some(canon) = smoking_status_display(&snomed) {
                canon.to_string()
            } else {
                format!("SNOMED {}", snomed)
            };
            return Some((snomed, display));
        }
        if !text.is_empty() {
            return Some(("266927001".to_string(), text));
        }
    }
    if let Some(vs) = raw
        .get("valueString")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(("266927001".to_string(), vs.to_string()));
    }
    None
}

fn extract_dosage(raw: &Value) -> (Option<f64>, Option<f64>, String) {
    let instr = raw
        .get("dosageInstruction")
        .and_then(|d| d.as_array())
        .and_then(|a| a.first());
    let Some(inst) = instr else {
        return (None, None, String::new());
    };
    let sig_text = inst
        .get("text")
        .and_then(|s| s.as_str())
        .unwrap_or_default()
        .to_string();
    let dose_mg = inst
        .get("doseAndRate")
        .and_then(|d| d.as_array())
        .and_then(|a| a.first())
        .and_then(|dr| dr.get("doseQuantity"))
        .and_then(|dq| {
            let val = dq.get("value").and_then(|v| v.as_f64())?;
            let unit = dq
                .get("unit")
                .or_else(|| dq.get("code"))
                .and_then(|u| u.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match unit.as_str() {
                "" | "mg" => Some(val),
                "g" | "gm" => Some(val * 1000.0),
                "mcg" | "ug" | "μg" => Some(val / 1000.0),
                _ => None,
            }
        });
    let freq = inst
        .get("timing")
        .and_then(|t| t.get("repeat"))
        .and_then(|r| {
            let f = r.get("frequency").and_then(|v| v.as_f64())?;
            let period = r.get("period").and_then(|v| v.as_f64()).unwrap_or(1.0);
            if period <= 0.0 {
                return None;
            }
            let unit = r
                .get("periodUnit")
                .and_then(|u| u.as_str())
                .unwrap_or("d")
                .trim()
                .to_ascii_lowercase();
            match unit.as_str() {
                "" | "d" => Some(f / period),
                "wk" => Some(f / (period * 7.0)),
                "h" => Some(f * (24.0 / period)),
                "min" => Some(f * (1440.0 / period)),
                "s" => Some(f * (86400.0 / period)),
                _ => None,
            }
        });
    (dose_mg, freq, sig_text)
}

fn extract_observation_quantity(raw: &Value) -> Option<(f64, String)> {
    if let Some(vq) = raw.get("valueQuantity") {
        let val = vq.get("value")?.as_f64()?;
        let unit = vq
            .get("unit")
            .or_else(|| vq.get("code"))
            .and_then(|u| u.as_str())
            .unwrap_or_default()
            .to_string();
        return Some((val, unit));
    }
    if let Some(comps) = raw.get("component").and_then(|c| c.as_array())
        && let Some(first) = comps.first()
        && let Some(vq) = first.get("valueQuantity")
    {
        let val = vq.get("value")?.as_f64()?;
        let unit = vq
            .get("unit")
            .or_else(|| vq.get("code"))
            .and_then(|u| u.as_str())
            .unwrap_or_default()
            .to_string();
        return Some((val, unit));
    }
    None
}

fn extract_qualitative_pregnancy_point(raw: &Value) -> Option<(f64, String)> {
    if let Some(b) = raw.get("valueBoolean").and_then(|v| v.as_bool()) {
        return Some(if b {
            (1.0, "qualitative_positive".to_string())
        } else {
            (0.0, "qualitative_negative".to_string())
        });
    }
    if let Some(s) = raw.get("valueString").and_then(|v| v.as_str()) {
        let low = s.to_lowercase();
        if low.contains("positive") || low.contains("detected") || low.contains("reactive") {
            return Some((1.0, "qualitative_positive".to_string()));
        }
        if low.contains("negative") || low.contains("not detected") {
            return Some((0.0, "qualitative_negative".to_string()));
        }
    }
    if let Some(vcc) = raw.get("valueCodeableConcept") {
        if let Some(codings) = vcc.get("coding").and_then(|c| c.as_array()) {
            for c in codings {
                let code = c.get("code").and_then(|v| v.as_str()).unwrap_or_default();
                let disp = c
                    .get("display")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_lowercase();
                if code == "10828004"
                    || code == "LA6576-8"
                    || disp.contains("positive")
                    || disp.contains("detected")
                {
                    return Some((1.0, "qualitative_positive".to_string()));
                }
                if code == "260385009" || code == "LA6577-6" || disp.contains("negative") {
                    return Some((0.0, "qualitative_negative".to_string()));
                }
            }
        }
        if let Some(t) = vcc.get("text").and_then(|v| v.as_str()) {
            let low = t.to_lowercase();
            if low.contains("positive") || low.contains("detected") {
                return Some((1.0, "qualitative_positive".to_string()));
            }
            if low.contains("negative") {
                return Some((0.0, "qualitative_negative".to_string()));
            }
        }
    }
    None
}

fn extract_pgx_marker(raw: &Value, loinc: Option<&str>, text: &str) -> Option<(String, String)> {
    let lower = text.to_lowercase();
    let code_trimmed = loinc.map(str::trim).unwrap_or_default();
    let gene = if code_trimmed == "57132-3" || lower.contains("cyp2c19") {
        "CYP2C19"
    } else if code_trimmed == "79716-7" || lower.contains("cyp2d6") {
        "CYP2D6"
    } else if code_trimmed == "50956-2"
        || lower.contains("hla-b*5701")
        || lower.contains("hla-b5701")
    {
        "HLA-B*5701"
    } else if code_trimmed == "79712-6"
        || lower.contains("hla-b*1502")
        || lower.contains("hla-b1502")
    {
        "HLA-B*1502"
    } else if code_trimmed == "79723-3" || lower.contains("tpmt") || lower.contains("nudt15") {
        "TPMT"
    } else {
        return None;
    };

    let phenotype = raw
        .pointer("/valueCodeableConcept/text")
        .and_then(|v| v.as_str())
        .or_else(|| {
            raw.pointer("/valueCodeableConcept/coding/0/display")
                .and_then(|v| v.as_str())
        })
        .or_else(|| raw.get("valueString").and_then(|v| v.as_str()))
        .or_else(|| {
            raw.pointer("/interpretation/0/text")
                .and_then(|v| v.as_str())
        })
        .or_else(|| {
            raw.pointer("/interpretation/0/coding/0/display")
                .and_then(|v| v.as_str())
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Detected")
        .to_string();

    Some((gene.to_string(), phenotype))
}

pub fn check_allergy_map_has_unknown(status: &AllergyStatus) -> bool {
    matches!(status, AllergyStatus::UnknownNoData)
}

fn parse_fhir_datetime_opt(raw_str: Option<&str>) -> Option<DateTime<Utc>> {
    let trimmed = raw_str?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    if trimmed.len() >= 10
        && let Ok(d) = NaiveDate::parse_from_str(&trimmed[..10], "%Y-%m-%d")
        && let Some(ndt) = d.and_hms_opt(0, 0, 0)
    {
        return Some(DateTime::<Utc>::from_naive_utc_and_offset(ndt, Utc));
    }
    None
}

fn extract_extension_string(raw: &Value, url: &str) -> Option<String> {
    let exts = raw.get("extension")?.as_array()?;
    for ext in exts {
        if ext.get("url").and_then(|v| v.as_str()) == Some(url)
            && let Some(val) = ext.get("valueString").and_then(|v| v.as_str())
        {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_medication_status_reason(raw: &Value) -> Option<String> {
    raw.pointer("/statusReason/text")
        .or_else(|| raw.pointer("/statusReason/coding/0/display"))
        .or_else(|| raw.pointer("/statusReason/0/text"))
        .or_else(|| raw.pointer("/statusReason/0/coding/0/display"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            extract_extension_string(
                raw,
                "https://nextehr.org/fhir/StructureDefinition/medication-status-reason",
            )
        })
}

fn normalize_service_request_category(raw_cat: Option<&str>, code_system: Option<&str>) -> String {
    if let Some(cat) = raw_cat {
        let low = cat.trim().to_lowercase();
        if low == "laboratory" || low.contains("lab") || low == "108252007" {
            return "laboratory".to_string();
        }
        if low == "imaging" || low.contains("imag") || low.contains("radiol") || low == "363679005"
        {
            return "imaging".to_string();
        }
        if low == "referral" || low.contains("refer") || low.contains("consult") || low == "3457005"
        {
            return "referral".to_string();
        }
        if low == "procedure" || low.contains("proc") || low == "387713003" {
            return "procedure".to_string();
        }
    }
    if code_system.is_some_and(|s| s.eq_ignore_ascii_case("http://loinc.org")) {
        "laboratory".to_string()
    } else {
        "procedure".to_string()
    }
}

fn extract_document_body(raw: &Value) -> Option<String> {
    let contents = raw.get("content")?.as_array()?;
    let mut found: Option<String> = None;

    for item in contents {
        let Some(att) = item.get("attachment") else {
            continue;
        };
        if let Some(dt) = att.get("dataText").and_then(|v| v.as_str())
            && !dt.trim().is_empty()
        {
            found = Some(dt.to_string());
            break;
        }
    }

    if found.is_none() {
        for item in contents {
            let Some(att) = item.get("attachment") else {
                continue;
            };
            let ct_ok = match att.get("contentType").and_then(|v| v.as_str()) {
                None => true,
                Some(ct) => ct.trim().to_ascii_lowercase().starts_with("text/"),
            };
            if !ct_ok {
                continue;
            }
            if let Some(data_b64) = att.get("data").and_then(|v| v.as_str())
                && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(data_b64.trim())
                && let Ok(s) = String::from_utf8(bytes)
                && !s.trim().is_empty()
            {
                found = Some(s);
                break;
            }
        }
    }

    let raw_body = found?;
    let cleaned = raw_body.replace('\0', "").replace("\r\n", "\n");
    if cleaned.trim().is_empty() {
        return None;
    }
    if cleaned.chars().count() > 32_768 {
        let mut truncated: String = cleaned.chars().take(32_767).collect();
        truncated.push('…');
        Some(truncated)
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consent::{ActorRole, PolicyMode, authorize_snapshot};
    use serde_json::json;

    #[test]
    fn permutation_invariant_compilation() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let p = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "1",
            now,
            None,
            json!({"resourceType":"Patient","id":"p1","name":[{"text":"Jane Doe"}],"gender":"female","birthDate":"1960-01-01"}),
        )
        .unwrap();
        let obs1 = StoredResourceEnvelope::new(
            "p1",
            "quest",
            TrustTier::ClinicianVerifiedEhr,
            "1",
            now,
            Some(now - chrono::Duration::days(10)),
            json!({"resourceType":"Observation","id":"o1","status":"final","code":{"coding":[{"system":"http://loinc.org","code":"2160-0","display":"Serum Creatinine"}]},"valueQuantity":{"value":169.7,"unit":"umol/L"}}),
        )
        .unwrap();
        let obs2 = StoredResourceEnvelope::new(
            "p1",
            "labcorp",
            TrustTier::ClinicianVerifiedEhr,
            "1",
            now,
            Some(now),
            json!({"resourceType":"Observation","id":"o2","status":"final","code":{"coding":[{"system":"http://loinc.org","code":"4548-4","display":"Hemoglobin A1c"}]},"valueQuantity":{"value":7.4,"unit":"%"}}),
        )
        .unwrap();

        let snap_a = authorize_snapshot(
            "p1",
            ActorRole::Clinician {
                clinician_id: "c1".into(),
                display_name: "Dr".into(),
            },
            &PolicyMode::FullClinician,
            vec![p.clone(), obs1.clone(), obs2.clone()],
            &lex,
            now,
        )
        .unwrap();
        let snap_b = authorize_snapshot(
            "p1",
            ActorRole::Clinician {
                clinician_id: "c1".into(),
                display_name: "Dr".into(),
            },
            &PolicyMode::FullClinician,
            vec![obs2, p, obs1],
            &lex,
            now,
        )
        .unwrap();

        let c_a = compile_chart(&snap_a, &lex, now);
        let c_b = compile_chart(&snap_b, &lex, now);
        assert_eq!(
            serde_json::to_string(&c_a).unwrap(),
            serde_json::to_string(&c_b).unwrap()
        );
        assert_eq!(c_a.safety_readset_sha256, c_b.safety_readset_sha256);
    }

    #[test]
    fn extracts_base64_document_body_and_sorts_newest_first() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let p = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "1",
            now,
            None,
            json!({"resourceType":"Patient","id":"p1","name":[{"text":"Jane Doe"}]}),
        )
        .unwrap();
        let enc_older = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "1",
            now - chrono::Duration::days(20),
            Some(now - chrono::Duration::days(20)),
            json!({
                "resourceType": "Encounter",
                "id": "enc-old",
                "status": "finished",
                "class": { "display": "Outpatient" },
                "type": [{ "text": "Consult" }],
                "period": {
                    "start": (now - chrono::Duration::days(20)).to_rfc3339(),
                    "end": (now - chrono::Duration::days(20) + chrono::Duration::minutes(30)).to_rfc3339()
                },
                "reasonCode": [{ "text": "Initial evaluation" }],
                "participant": [{ "individual": { "display": "Dr. A" } }]
            }),
        )
        .unwrap();
        let enc_newer = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "1",
            now - chrono::Duration::days(2),
            Some(now - chrono::Duration::days(2)),
            json!({
                "resourceType": "Encounter",
                "id": "enc-new",
                "status": "finished",
                "class": { "display": "Outpatient" },
                "type": [{ "text": "Office visit" }],
                "period": {
                    "start": (now - chrono::Duration::days(2)).to_rfc3339(),
                    "end": (now - chrono::Duration::days(2) + chrono::Duration::minutes(20)).to_rfc3339()
                },
                "reasonCode": [{ "text": "Follow-up" }],
                "participant": [{ "individual": { "display": "Dr. B" } }]
            }),
        )
        .unwrap();
        let doc_b64 = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "1",
            now - chrono::Duration::days(2),
            Some(now - chrono::Duration::days(2)),
            json!({
                "resourceType": "DocumentReference",
                "id": "doc-b64",
                "status": "current",
                "description": "Progress Note",
                "type": { "text": "Progress note" },
                "author": [{ "display": "Dr. B" }],
                "context": { "encounter": [{ "reference": "Encounter/enc-new" }] },
                "content": [{
                    "attachment": {
                        "contentType": "text/plain",
                        "title": "Progress Note",
                        "data": "SGVsbG8gTm90ZQ=="
                    }
                }]
            }),
        )
        .unwrap();

        let snap = authorize_snapshot(
            "p1",
            ActorRole::Clinician {
                clinician_id: "c1".into(),
                display_name: "Dr".into(),
            },
            &PolicyMode::FullClinician,
            vec![p, enc_older, enc_newer, doc_b64],
            &lex,
            now,
        )
        .unwrap();
        let chart = compile_chart(&snap, &lex, now);

        assert_eq!(chart.encounters.len(), 2);
        assert_eq!(chart.encounters[0].id, "enc-new");
        assert_eq!(chart.encounters[1].id, "enc-old");
        assert_eq!(
            chart.encounters[0].type_display.as_deref(),
            Some("Office visit")
        );
        assert_eq!(chart.encounters[0].practitioner.as_deref(), Some("Dr. B"));
        assert!(chart.encounters[0].period_end.is_some());

        assert_eq!(chart.documents.len(), 1);
        assert_eq!(chart.documents[0].body_text.as_deref(), Some("Hello Note"));
        assert_eq!(chart.documents[0].author.as_deref(), Some("Dr. B"));
        assert_eq!(chart.documents[0].encounter_id.as_deref(), Some("enc-new"));
        assert_eq!(
            chart.documents[0].doc_type.as_deref(),
            Some("Progress note")
        );
    }

    #[test]
    fn compiles_immunizations_service_requests_and_on_hold_meds() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let p = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            None,
            json!({"resourceType":"Patient","id":"p1","name":[{"text":"Jane Doe"}]}),
        )
        .unwrap();
        let base_sha = compute_safety_readset_sha256([&p]);

        let imm_old = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - chrono::Duration::days(400),
            Some(now - chrono::Duration::days(400)),
            json!({
                "resourceType": "Immunization",
                "id": "imm-old",
                "status": "completed",
                "vaccineCode": {
                    "coding": [{ "system": "http://hl7.org/fhir/sid/cvx", "code": "197", "display": "Influenza, high-dose seasonal" }],
                    "text": "Influenza, high-dose seasonal"
                },
                "occurrenceDateTime": (now - chrono::Duration::days(400)).to_rfc3339(),
                "lotNumber": "LOT-99",
                "performer": [{ "actor": { "display": "Dr. Rostova" } }]
            }),
        )
        .unwrap();
        let imm_new = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - chrono::Duration::days(5),
            Some(now - chrono::Duration::days(5)),
            json!({
                "resourceType": "Immunization",
                "id": "imm-new",
                "status": "completed",
                "vaccineCode": {
                    "coding": [{ "system": "http://hl7.org/fhir/sid/cvx", "code": "216", "display": "Pneumococcal conjugate PCV20" }]
                },
                "occurrenceDateTime": (now - chrono::Duration::days(5)).to_rfc3339()
            }),
        )
        .unwrap();
        let sr = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - chrono::Duration::days(1),
            Some(now - chrono::Duration::days(1)),
            json!({
                "resourceType": "ServiceRequest",
                "id": "sr-uacr",
                "status": "active",
                "intent": "order",
                "priority": "urgent",
                "category": [{ "text": "laboratory" }],
                "code": {
                    "coding": [{ "system": "http://loinc.org", "code": "14959-1", "display": "Urine Albumin-to-Creatinine Ratio" }]
                },
                "authoredOn": (now - chrono::Duration::days(1)).to_rfc3339(),
                "reasonCode": [{ "text": "CKD staging" }],
                "requester": { "display": "Dr. Rostova" },
                "extension": [{
                    "url": "https://nextehr.org/fhir/StructureDefinition/order-set-id",
                    "valueString": "os-ckd-diabetes"
                }]
            }),
        )
        .unwrap();

        // Immunization and ServiceRequest must not mutate safety_readset_sha256
        assert_eq!(
            compute_safety_readset_sha256([&p, &imm_old, &imm_new, &sr]),
            base_sha
        );

        let med_hold = StoredResourceEnvelope::new(
            "p1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "v2",
            now,
            Some(now),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-hold-1",
                "status": "on-hold",
                "medicationCodeableConcept": {
                    "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "11289", "display": "Warfarin 5 MG" }],
                    "text": "Warfarin 5mg daily"
                },
                "statusReason": { "text": "Hold until INR < 2.0" },
                "extension": [{
                    "url": "https://nextehr.org/fhir/StructureDefinition/hold-resume-date",
                    "valueString": "2026-12-15"
                }]
            }),
        )
        .unwrap();

        let snap = authorize_snapshot(
            "p1",
            ActorRole::Clinician {
                clinician_id: "c1".into(),
                display_name: "Dr".into(),
            },
            &PolicyMode::FullClinician,
            vec![p, imm_old, imm_new, sr, med_hold],
            &lex,
            now,
        )
        .unwrap();
        let chart = compile_chart(&snap, &lex, now);

        assert_eq!(chart.immunizations.len(), 2);
        assert_eq!(chart.immunizations[0].id, "imm-new");
        assert_eq!(chart.immunizations[0].cvx_code.as_deref(), Some("216"));
        assert_eq!(chart.immunizations[1].id, "imm-old");
        assert_eq!(chart.immunizations[1].lot_number.as_deref(), Some("LOT-99"));

        assert_eq!(chart.service_requests.len(), 1);
        assert_eq!(chart.service_requests[0].category, "laboratory");
        assert_eq!(chart.service_requests[0].code.as_deref(), Some("14959-1"));
        assert_eq!(
            chart.service_requests[0].order_set_id.as_deref(),
            Some("os-ckd-diabetes")
        );
        assert!(chart.find_provenance("Immunization/imm-new#v1").is_some());
        assert!(chart.find_provenance("ServiceRequest/sr-uacr#v1").is_some());

        assert!(chart.active_medications.is_empty());
        assert_eq!(chart.stopped_medications.len(), 1);
        assert_eq!(chart.stopped_medications[0].status, "on-hold");
        assert_eq!(
            chart.stopped_medications[0].status_reason.as_deref(),
            Some("Hold until INR < 2.0")
        );
        assert_eq!(
            chart.stopped_medications[0].hold_resume_date.as_deref(),
            Some("2026-12-15")
        );
    }

    #[test]
    fn compiles_uscdi_demographics_smoking_72166_2_and_family_history_deterministically() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let p = StoredResourceEnvelope::new(
            "p-v10",
            "nextehr",
            TrustTier::ClinicianVerifiedEhr,
            "v3",
            now,
            None,
            json!({
                "resourceType": "Patient",
                "id": "p-v10",
                "name": [{ "use": "official", "family": "Peña", "given": ["Ana"] }],
                "gender": "female",
                "birthDate": "1982-06-15",
                "identifier": [crate::ehr_v10::mrn_identifier_json("MRN-200101")],
                "communication": [{
                    "language": { "text": "Spanish" },
                    "preferred": true
                }],
                "telecom": [
                    { "system": "phone", "value": "617-555-0142" },
                    { "system": "email", "value": "ana@example.org" }
                ],
                "address": [{
                    "use": "home",
                    "line": ["450 Brookline Ave", "Suite 4"],
                    "city": "Boston",
                    "state": "MA",
                    "postalCode": "02215-1234"
                }],
                "extension": [
                    {
                        "url": crate::ehr_v10::US_CORE_RACE_EXTENSION_URL,
                        "extension": [{ "url": "text", "valueString": "White" }]
                    },
                    {
                        "url": crate::ehr_v10::US_CORE_ETHNICITY_EXTENSION_URL,
                        "extension": [{ "url": "text", "valueString": "Hispanic or Latino" }]
                    }
                ]
            }),
        )
        .unwrap();

        let obs_smoking_old = StoredResourceEnvelope::new(
            "p-v10",
            "nextehr",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - chrono::Duration::days(180),
            Some(now - chrono::Duration::days(180)),
            crate::ehr_v10::smoking_observation_json(
                "obs-smk-old",
                "p-v10",
                "449868002",
                now - chrono::Duration::days(180),
            )
            .unwrap(),
        )
        .unwrap();

        let obs_smoking_new = StoredResourceEnvelope::new(
            "p-v10",
            "nextehr",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - chrono::Duration::days(10),
            Some(now - chrono::Duration::days(10)),
            crate::ehr_v10::smoking_observation_json(
                "obs-smk-new",
                "p-v10",
                "8517006",
                now - chrono::Duration::days(10),
            )
            .unwrap(),
        )
        .unwrap();

        let fmh_mother = StoredResourceEnvelope::new(
            "p-v10",
            "nextehr",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            crate::ehr_v10::family_member_history_json(
                "fmh-mother-dm",
                "p-v10",
                &crate::ehr_v10::CreateFamilyHistoryRequest {
                    relationship_code: "MTH".into(),
                    relationship_display: "Mother".into(),
                    condition_display: "Type 2 diabetes mellitus".into(),
                    snomed_code: Some("44054006".into()),
                    onset_age_years: Some(52),
                    deceased: false,
                },
                now,
            ),
        )
        .unwrap();

        let fmh_father = StoredResourceEnvelope::new(
            "p-v10",
            "nextehr",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            crate::ehr_v10::family_member_history_json(
                "fmh-father-cad",
                "p-v10",
                &crate::ehr_v10::CreateFamilyHistoryRequest {
                    relationship_code: "FTH".into(),
                    relationship_display: "Father".into(),
                    condition_display: "Coronary arteriosclerosis".into(),
                    snomed_code: Some("53741008".into()),
                    onset_age_years: Some(54),
                    deceased: true,
                },
                now,
            ),
        )
        .unwrap();

        // FamilyMemberHistory does not mutate safety_readset_sha256
        assert_eq!(
            compute_safety_readset_sha256([&p, &fmh_mother, &fmh_father]),
            compute_safety_readset_sha256([&p])
        );

        let snap_a = authorize_snapshot(
            "p-v10",
            ActorRole::Clinician {
                clinician_id: "c1".into(),
                display_name: "Dr".into(),
            },
            &PolicyMode::FullClinician,
            vec![
                p.clone(),
                obs_smoking_old.clone(),
                obs_smoking_new.clone(),
                fmh_mother.clone(),
                fmh_father.clone(),
            ],
            &lex,
            now,
        )
        .unwrap();
        let snap_b = authorize_snapshot(
            "p-v10",
            ActorRole::Clinician {
                clinician_id: "c1".into(),
                display_name: "Dr".into(),
            },
            &PolicyMode::FullClinician,
            vec![fmh_father, obs_smoking_new, p, fmh_mother, obs_smoking_old],
            &lex,
            now,
        )
        .unwrap();

        let chart_a = compile_chart(&snap_a, &lex, now);
        let chart_b = compile_chart(&snap_b, &lex, now);
        assert_eq!(
            serde_json::to_string(&chart_a).unwrap(),
            serde_json::to_string(&chart_b).unwrap()
        );

        assert!(chart_a.lab_trends.is_empty());
        assert!(chart_a.unprocessed_quarantine.is_empty());

        let demo = chart_a
            .demographics
            .as_ref()
            .expect("demographics populated");
        assert_eq!(demo.mrn.as_deref(), Some("MRN-200101"));
        assert_eq!(demo.preferred_language.as_deref(), Some("Spanish"));
        assert_eq!(demo.race_text.as_deref(), Some("White"));
        assert_eq!(demo.ethnicity_text.as_deref(), Some("Hispanic or Latino"));
        assert_eq!(demo.phone.as_deref(), Some("617-555-0142"));
        assert_eq!(demo.email.as_deref(), Some("ana@example.org"));
        assert_eq!(
            demo.address_line.as_deref(),
            Some("450 Brookline Ave, Suite 4")
        );
        assert_eq!(demo.city.as_deref(), Some("Boston"));
        assert_eq!(demo.state.as_deref(), Some("MA"));
        assert_eq!(demo.postal_code.as_deref(), Some("02215-1234"));
        assert_eq!(demo.patient_version_id, "v3");

        let smk = chart_a
            .smoking_status
            .as_ref()
            .expect("smoking_status populated");
        assert_eq!(smk.snomed_code, "8517006");
        assert_eq!(smk.display, "Former smoker");
        assert!(
            chart_a
                .find_provenance("Observation/obs-smk-new#v1")
                .is_some()
        );

        assert_eq!(chart_a.family_history.len(), 2);
        assert_eq!(chart_a.family_history[0].id, "fmh-father-cad");
        assert!(chart_a.family_history[0].deceased);
        assert_eq!(chart_a.family_history[1].id, "fmh-mother-dm");
        assert_eq!(chart_a.family_history[1].onset_age_years, Some(52));
        assert!(
            chart_a
                .find_provenance("FamilyMemberHistory/fmh-mother-dm#v1")
                .is_some()
        );
        assert!(
            chart_a
                .find_provenance("FamilyMemberHistory/fmh-father-cad#v1")
                .is_some()
        );
    }
}
