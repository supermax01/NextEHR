use crate::fhir::{ResourceCategory, SensitivityTag, StoredResourceEnvelope};
use crate::lexicon::ClinicalLexicon;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActorRole {
    Clinician {
        clinician_id: String,
        display_name: String,
    },
    PatientOwner {
        patient_id: String,
    },
    ExternalMcpAgent {
        grant_id: String,
        client_name: String,
    },
    DoctorShareClinician {
        share_id: String,
        clinician_name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChartCompleteness {
    Complete,
    /// Set whenever one or more resources were withheld by consent segmentation.
    /// Deliberately does NOT disclose WHICH sensitive category (e.g., Part 2 SUD vs HIV)
    /// triggered the withholding.
    PartialRecordWithheld,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentGrant {
    pub grant_id: String,
    pub patient_id: String,
    pub client_name: String,
    pub token_sha256: String,
    pub allowed_categories: Vec<ResourceCategory>,
    /// Sensitive categories are OFF (empty) by default!
    pub allowed_sensitivities: Vec<SensitivityTag>,
    /// Unstructured clinical notes (DocumentReference / .note / presentedForm) are OFF by default!
    pub allow_unstructured_notes: bool,
    pub allow_patient_observation_write: bool,
    /// Explicit acknowledgment that once data is shared with an external AI agent under
    /// HIPAA Right of Access, that external consumer app is not governed by HIPAA.
    pub non_hipaa_disclosure_ack_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl ConsentGrant {
    pub fn default_patient_mcp(
        grant_id: impl Into<String>,
        patient_id: impl Into<String>,
        client_name: impl Into<String>,
        token_sha256: impl Into<String>,
        now: DateTime<Utc>,
        ttl_hours: i64,
    ) -> Self {
        Self {
            grant_id: grant_id.into(),
            patient_id: patient_id.into(),
            client_name: client_name.into(),
            token_sha256: token_sha256.into(),
            allowed_categories: vec![
                ResourceCategory::Demographics,
                ResourceCategory::Allergy,
                ResourceCategory::Medication,
                ResourceCategory::Condition,
                ResourceCategory::Observation,
                ResourceCategory::Encounter,
                ResourceCategory::Immunization,
                ResourceCategory::Order,
            ],
            allowed_sensitivities: Vec::new(),
            allow_unstructured_notes: false,
            allow_patient_observation_write: true,
            non_hipaa_disclosure_ack_at: Some(now),
            created_at: now,
            expires_at: now + chrono::Duration::hours(ttl_hours),
            revoked_at: None,
        }
    }

    pub fn is_active(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyMode {
    FullClinician,
    FullPatientOwner,
    ConsentFilteredGrant(ConsentGrant),
    SharePolicy {
        share_id: String,
        clinician_name: String,
        include_sensitive: bool,
        include_unstructured_notes: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosureNotice {
    pub code: String,
    pub text: String,
}

/// Compile-time enforcement boundary: `compile_chart` accepts ONLY `AuthorizedSnapshot`,
/// guaranteeing that consent segmentation and Part 2 / sensitive inference filtering ALWAYS
/// precede clinical compilation.
#[derive(Debug, Clone)]
pub struct AuthorizedSnapshot {
    patient_id: String,
    actor: ActorRole,
    completeness: ChartCompleteness,
    notices: Vec<DisclosureNotice>,
    envelopes: Vec<StoredResourceEnvelope>,
}

impl AuthorizedSnapshot {
    pub fn patient_id(&self) -> &str {
        &self.patient_id
    }

    pub fn actor(&self) -> &ActorRole {
        &self.actor
    }

    pub fn completeness(&self) -> &ChartCompleteness {
        &self.completeness
    }

    pub fn notices(&self) -> &[DisclosureNotice] {
        &self.notices
    }

    pub fn envelopes(&self) -> &[StoredResourceEnvelope] {
        &self.envelopes
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConsentError {
    #[error("consent grant expired or revoked")]
    GrantInactive,
    #[error("patient id mismatch on consent grant")]
    PatientMismatch,
    #[error("non-HIPAA third-party disclosure acknowledgment required")]
    MissingDisclosureAck,
}

/// Single Policy Decision Point (PDP) that turns raw stored envelopes into an `AuthorizedSnapshot`.
pub fn authorize_snapshot(
    patient_id: &str,
    actor: ActorRole,
    policy: &PolicyMode,
    raw_envelopes: Vec<StoredResourceEnvelope>,
    lexicon: &ClinicalLexicon,
    now: DateTime<Utc>,
) -> Result<AuthorizedSnapshot, ConsentError> {
    let mut allowed_categories: HashSet<ResourceCategory> = HashSet::new();
    let mut allowed_sensitivities: HashSet<SensitivityTag> = HashSet::new();
    let mut allow_unstructured = false;
    let filter_enabled;

    match policy {
        PolicyMode::FullClinician | PolicyMode::FullPatientOwner => {
            filter_enabled = false;
        }
        PolicyMode::ConsentFilteredGrant(grant) => {
            if grant.patient_id != patient_id {
                return Err(ConsentError::PatientMismatch);
            }
            if !grant.is_active(now) {
                return Err(ConsentError::GrantInactive);
            }
            if grant.non_hipaa_disclosure_ack_at.is_none() {
                return Err(ConsentError::MissingDisclosureAck);
            }
            filter_enabled = true;
            for c in &grant.allowed_categories {
                allowed_categories.insert(*c);
            }
            for s in &grant.allowed_sensitivities {
                allowed_sensitivities.insert(*s);
            }
            allow_unstructured = grant.allow_unstructured_notes;
        }
        PolicyMode::SharePolicy {
            include_sensitive,
            include_unstructured_notes,
            ..
        } => {
            if *include_sensitive && *include_unstructured_notes {
                filter_enabled = false;
            } else {
                filter_enabled = true;
                for c in [
                    ResourceCategory::Demographics,
                    ResourceCategory::Allergy,
                    ResourceCategory::Medication,
                    ResourceCategory::Condition,
                    ResourceCategory::Observation,
                    ResourceCategory::Encounter,
                    ResourceCategory::Document,
                    ResourceCategory::Immunization,
                    ResourceCategory::Order,
                    ResourceCategory::Other,
                ] {
                    allowed_categories.insert(c);
                }
                if *include_sensitive {
                    allowed_sensitivities.insert(SensitivityTag::SubstanceUsePart2);
                    allowed_sensitivities.insert(SensitivityTag::BehavioralHealth);
                    allowed_sensitivities.insert(SensitivityTag::ReproductiveHealth);
                    allowed_sensitivities.insert(SensitivityTag::HivSti);
                    allowed_sensitivities.insert(SensitivityTag::Genetic);
                }
                allow_unstructured = *include_unstructured_notes;
                if allow_unstructured {
                    allowed_sensitivities.insert(SensitivityTag::UnstructuredNarrative);
                }
            }
        }
    }

    let mut kept = Vec::new();
    let mut withheld_any = false;
    let mut disclosed_part2 = false;

    for mut env in raw_envelopes {
        if env.patient_id != patient_id {
            continue;
        }

        let effective_tags = infer_effective_sensitivities(&env, lexicon);

        if filter_enabled {
            let cat = effective_resource_category(&env);
            if cat == ResourceCategory::Other
                || !allowed_categories.contains(&cat)
                || (cat == ResourceCategory::Document && !allow_unstructured)
            {
                withheld_any = true;
                continue;
            }
            if effective_tags.contains(&SensitivityTag::UnstructuredNarrative)
                && !allow_unstructured
            {
                withheld_any = true;
                continue;
            }
            let blocked_by_sensitivity = effective_tags.iter().any(|tag| {
                *tag != SensitivityTag::UnstructuredNarrative
                    && !allowed_sensitivities.contains(tag)
            });
            if blocked_by_sensitivity {
                withheld_any = true;
                continue;
            }
            if !allow_unstructured && let Some(obj) = env.raw_json.as_object_mut() {
                let removed_note = obj.remove("note").is_some();
                let removed_text = obj.remove("text").is_some();
                if removed_note || removed_text {
                    withheld_any = true;
                }
            }
        }

        if env.is_part2_protected || effective_tags.contains(&SensitivityTag::SubstanceUsePart2) {
            disclosed_part2 = true;
        }
        kept.push(env);
    }

    let completeness = if withheld_any {
        ChartCompleteness::PartialRecordWithheld
    } else {
        ChartCompleteness::Complete
    };

    let mut notices = Vec::new();
    if withheld_any {
        notices.push(DisclosureNotice {
            code: "PARTIAL_RECORD".to_string(),
            text: "Partial record view: one or more record segments were withheld under patient privacy settings.".to_string(),
        });
    }
    if disclosed_part2 {
        notices.push(DisclosureNotice {
            code: "42_CFR_PART_2_REDISCLOSURE".to_string(),
            text: "42 CFR Part 2 Notice: Records protected by federal confidentiality rules (42 CFR Part 2) prohibit unauthorized redisclosure without specific written patient consent.".to_string(),
        });
    }

    if matches!(policy, PolicyMode::ConsentFilteredGrant(_)) {
        notices.push(DisclosureNotice {
            code: "PATIENT_PREFERENCE_SEGMENTATION".to_string(),
            text: "Patient-authorized AI export under HIPAA Right of Access / consumer vault privacy settings; external AI clients may not be HIPAA-covered entities.".to_string(),
        });
    }

    Ok(AuthorizedSnapshot {
        patient_id: patient_id.to_string(),
        actor,
        completeness,
        notices,
        envelopes: kept,
    })
}

/// Maps a stored FHIR resource envelope to its consent `ResourceCategory`, treating
/// `FamilyMemberHistory` as `ResourceCategory::Condition` (spec §2.1.B).
pub fn effective_resource_category(env: &StoredResourceEnvelope) -> ResourceCategory {
    match env.resource_type.as_str() {
        "FamilyMemberHistory" => ResourceCategory::Condition,
        _ => env.category(),
    }
}

/// Infers sensitive categories from medications/LOINC/narrative markers so hiding a SUD note
/// cannot silently leak Buprenorphine, PrEP, HIV viral load, or hCG results.
pub fn infer_effective_sensitivities(
    env: &StoredResourceEnvelope,
    lexicon: &ClinicalLexicon,
) -> HashSet<SensitivityTag> {
    let mut tags: HashSet<SensitivityTag> = env.sensitivity_tags.iter().copied().collect();

    let raw = &env.raw_json;
    match env.resource_type.as_str() {
        "MedicationRequest" | "MedicationStatement" => {
            let (rxnorm, text) = extract_code_and_text(
                raw.get("medicationCodeableConcept"),
                "http://www.nlm.nih.gov/research/umls/rxnorm",
            );
            for drug in lexicon.lookup_drug_components(rxnorm.as_deref(), &text) {
                if let Some(tag) = drug.inferred_sensitivity {
                    tags.insert(tag);
                }
            }
        }
        "Observation" => {
            let (loinc, text) = extract_code_and_text(raw.get("code"), "http://loinc.org");
            if let Some(analyte) = lexicon.lookup_analyte(loinc.as_deref(), &text)
                && let Some(tag) = analyte.inferred_sensitivity
            {
                tags.insert(tag);
            }
            if loinc.as_deref().is_some_and(|c| {
                matches!(
                    c.trim(),
                    "57132-3" | "79716-7" | "50956-2" | "79712-6" | "79723-3"
                )
            }) {
                tags.insert(SensitivityTag::Genetic);
            }
            let (_, val_cc_text) = extract_code_and_text(raw.get("valueCodeableConcept"), "");
            let val_str = raw
                .get("valueString")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            let combined = format!("{} {} {}", text, val_cc_text, val_str);
            infer_text_sensitivities(&combined, lexicon, &mut tags);
        }
        "Condition" => {
            let (sct_code, sct_text) =
                extract_code_and_text(raw.get("code"), "http://snomed.info/sct");
            let (any_code, text) = extract_code_and_text(raw.get("code"), "");
            let combined = format!("{} {}", sct_text, text);
            if crate::ehr_v10::is_genetic_marker(
                sct_code.as_deref().or(any_code.as_deref()),
                &combined,
            ) {
                tags.insert(SensitivityTag::Genetic);
            }
            if any_code
                .as_deref()
                .is_some_and(crate::ehr_v10::is_part2_sud_icd10)
            {
                tags.insert(SensitivityTag::SubstanceUsePart2);
            }
            infer_text_sensitivities(&combined, lexicon, &mut tags);
        }
        "DocumentReference" | "DiagnosticReport" | "ClinicalImpression" => {
            tags.insert(SensitivityTag::UnstructuredNarrative);
            let mut fragments = Vec::new();
            if let Some(d) = raw.get("description").and_then(|v| v.as_str()) {
                fragments.push(d.to_string());
            }
            if let Some(c) = raw.get("conclusion").and_then(|v| v.as_str()) {
                fragments.push(c.to_string());
            }
            if let Some(s) = raw.get("summary").and_then(|v| v.as_str()) {
                fragments.push(s.to_string());
            }
            if let Some(div) = raw.pointer("/text/div").and_then(|v| v.as_str()) {
                fragments.push(div.to_string());
            }
            if let Some(contents) = raw.get("content").and_then(|v| v.as_array()) {
                for item in contents {
                    if let Some(t) = item.pointer("/attachment/title").and_then(|v| v.as_str()) {
                        fragments.push(t.to_string());
                    }
                    if let Some(dt) = item
                        .pointer("/attachment/dataText")
                        .and_then(|v| v.as_str())
                    {
                        fragments.push(dt.to_string());
                    }
                }
            }
            if let Some(notes) = raw.get("note").and_then(|v| v.as_array()) {
                for n in notes {
                    if let Some(t) = n.get("text").and_then(|v| v.as_str()) {
                        fragments.push(t.to_string());
                    }
                }
            }
            let joined = fragments.join(" ");
            infer_text_sensitivities(&joined, lexicon, &mut tags);
        }
        "Encounter" => {
            let mut fragments = Vec::new();
            if let Some(reasons) = raw.get("reasonCode").and_then(|v| v.as_array()) {
                for r in reasons {
                    let (_, text) = extract_code_and_text(Some(r), "");
                    if !text.is_empty() {
                        fragments.push(text);
                    }
                }
            }
            if let Some(types) = raw.get("type").and_then(|v| v.as_array()) {
                for t in types {
                    let (_, text) = extract_code_and_text(Some(t), "");
                    if !text.is_empty() {
                        fragments.push(text);
                    }
                }
            }
            let joined = fragments.join(" ");
            infer_text_sensitivities(&joined, lexicon, &mut tags);
        }
        "AllergyIntolerance" => {
            let (rxnorm, text) = extract_code_and_text(
                raw.get("code"),
                "http://www.nlm.nih.gov/research/umls/rxnorm",
            );
            for drug in lexicon.lookup_drug_components(rxnorm.as_deref(), &text) {
                if let Some(tag) = drug.inferred_sensitivity {
                    tags.insert(tag);
                }
            }
            infer_text_sensitivities(&text, lexicon, &mut tags);
        }
        "Immunization" => {
            let (_, text) =
                extract_code_and_text(raw.get("vaccineCode"), "http://hl7.org/fhir/sid/cvx");
            infer_text_sensitivities(&text, lexicon, &mut tags);
            if let Some(notes) = raw.get("note").and_then(|v| v.as_array()) {
                for n in notes {
                    if let Some(t) = n.get("text").and_then(|v| v.as_str()) {
                        infer_text_sensitivities(t, lexicon, &mut tags);
                    }
                }
            }
            if let Some(reasons) = raw.get("reasonCode").and_then(|v| v.as_array()) {
                for r in reasons {
                    let (_, rtext) = extract_code_and_text(Some(r), "");
                    infer_text_sensitivities(&rtext, lexicon, &mut tags);
                }
            }
        }
        "ServiceRequest" => {
            let (loinc, code_text) = extract_code_and_text(raw.get("code"), "http://loinc.org");
            if let Some(analyte) = lexicon.lookup_analyte(loinc.as_deref(), &code_text)
                && let Some(s) = analyte.inferred_sensitivity
            {
                tags.insert(s);
            }
            let code_lower = code_text.to_lowercase();
            let is_pgx_loinc = loinc.as_deref().is_some_and(|c| {
                matches!(
                    c.trim(),
                    "57132-3" | "79716-7" | "50956-2" | "79712-6" | "79723-3"
                )
            });
            let is_pgx_text = [
                "cyp2c19",
                "cyp2d6",
                "pharmacogen",
                "hla-b",
                "genetic",
                "genotype",
            ]
            .iter()
            .any(|kw| code_lower.contains(kw));
            if is_pgx_loinc || is_pgx_text {
                tags.insert(SensitivityTag::Genetic);
            }

            let mut fragments = Vec::new();
            if !code_text.is_empty() {
                fragments.push(code_text);
            }
            if let Some(codings) = raw.pointer("/code/coding").and_then(|v| v.as_array()) {
                for cd in codings {
                    if let Some(d) = cd.get("display").and_then(|v| v.as_str()) {
                        fragments.push(d.to_string());
                    }
                }
            }
            for arr_field in ["category", "reasonCode", "orderDetail"] {
                if let Some(arr) = raw.get(arr_field).and_then(|v| v.as_array()) {
                    for item in arr {
                        let (_, t) = extract_code_and_text(Some(item), "");
                        if !t.is_empty() {
                            fragments.push(t);
                        }
                    }
                }
            }
            for ref_field in ["reasonReference", "performer", "supportingInfo"] {
                if let Some(arr) = raw.get(ref_field).and_then(|v| v.as_array()) {
                    for item in arr {
                        if let Some(r) = item.get("reference").and_then(|v| v.as_str()) {
                            fragments.push(r.to_string());
                        }
                        if let Some(d) = item.get("display").and_then(|v| v.as_str()) {
                            fragments.push(d.to_string());
                        }
                    }
                }
            }
            if let Some(notes) = raw.get("note").and_then(|v| v.as_array()) {
                for n in notes {
                    if let Some(t) = n.get("text").and_then(|v| v.as_str()) {
                        fragments.push(t.to_string());
                    }
                }
            }

            let combined = fragments.join(" ");
            infer_text_sensitivities(&combined, lexicon, &mut tags);
            let lower = combined.to_lowercase();
            if [
                "psychiatr",
                "psycholog",
                "behavioral health",
                "mental health",
                "suicid",
            ]
            .iter()
            .any(|kw| lower.contains(kw))
            {
                tags.insert(SensitivityTag::BehavioralHealth);
            }
            if [
                "addiction",
                "substance use",
                "part 2",
                "part2",
                "buprenorphine",
                "methadone",
                "opioid treatment",
                "toxicology",
            ]
            .iter()
            .any(|kw| lower.contains(kw))
            {
                tags.insert(SensitivityTag::SubstanceUsePart2);
            }
            if [
                "hiv",
                "viral load",
                "chlamydia",
                "gonorrh",
                "syphilis",
                "rpr",
                "sti ",
                "std ",
            ]
            .iter()
            .any(|kw| lower.contains(kw))
            {
                tags.insert(SensitivityTag::HivSti);
            }
            if [
                "pregnancy",
                "beta-hcg",
                "chorionic gonadotropin",
                "prenatal",
                "abortion",
                "fertility",
                "contracept",
            ]
            .iter()
            .any(|kw| lower.contains(kw))
            {
                tags.insert(SensitivityTag::ReproductiveHealth);
            }
            if [
                "cyp2c19",
                "cyp2d6",
                "pharmacogen",
                "hla-b",
                "genetic",
                "genotype",
            ]
            .iter()
            .any(|kw| lower.contains(kw))
            {
                tags.insert(SensitivityTag::Genetic);
            }
        }
        "FamilyMemberHistory" => {
            let mut fragments = Vec::new();
            if let Some(conds) = raw.get("condition").and_then(|v| v.as_array()) {
                for cond in conds {
                    let (sct_code, sct_text) =
                        extract_code_and_text(cond.get("code"), "http://snomed.info/sct");
                    let (any_code, any_text) = extract_code_and_text(cond.get("code"), "");
                    let combined_cond = format!("{} {}", sct_text, any_text);
                    if crate::ehr_v10::is_genetic_marker(
                        sct_code.as_deref().or(any_code.as_deref()),
                        &combined_cond,
                    ) {
                        tags.insert(SensitivityTag::Genetic);
                    }
                    if any_code
                        .as_deref()
                        .is_some_and(crate::ehr_v10::is_part2_sud_icd10)
                    {
                        tags.insert(SensitivityTag::SubstanceUsePart2);
                    }
                    if !combined_cond.trim().is_empty() {
                        fragments.push(combined_cond);
                    }
                    if let Some(notes) = cond.get("note").and_then(|v| v.as_array()) {
                        for n in notes {
                            if let Some(t) = n.get("text").and_then(|v| v.as_str()) {
                                fragments.push(t.to_string());
                            }
                        }
                    }
                }
            }
            if let Some(reasons) = raw.get("reasonCode").and_then(|v| v.as_array()) {
                for r in reasons {
                    let (code, rtext) = extract_code_and_text(Some(r), "");
                    if crate::ehr_v10::is_genetic_marker(code.as_deref(), &rtext) {
                        tags.insert(SensitivityTag::Genetic);
                    }
                    if !rtext.is_empty() {
                        fragments.push(rtext);
                    }
                }
            }
            if let Some(notes) = raw.get("note").and_then(|v| v.as_array()) {
                for n in notes {
                    if let Some(t) = n.get("text").and_then(|v| v.as_str()) {
                        fragments.push(t.to_string());
                    }
                }
            }
            let joined = fragments.join(" ");
            if crate::ehr_v10::text_mentions_genetic_marker(&joined) {
                tags.insert(SensitivityTag::Genetic);
            }
            infer_text_sensitivities(&joined, lexicon, &mut tags);
        }
        _ => {}
    }

    tags
}

fn infer_text_sensitivities(
    text: &str,
    lexicon: &ClinicalLexicon,
    tags: &mut HashSet<SensitivityTag>,
) {
    if text.trim().is_empty() {
        return;
    }
    let lower = text.to_lowercase();
    if lower.contains("opioid use")
        || lower.contains("substance use")
        || lower.contains("alcohol use disorder")
        || lower.contains("42 cfr part 2")
    {
        tags.insert(SensitivityTag::SubstanceUsePart2);
    }
    if lower.contains("depression")
        || lower.contains("bipolar")
        || lower.contains("ptsd")
        || lower.contains("schizophrenia")
        || lower.contains("suicid")
    {
        tags.insert(SensitivityTag::BehavioralHealth);
    }
    if lower.contains("hiv") {
        tags.insert(SensitivityTag::HivSti);
    }
    if lower.contains("pregnancy") || lower.contains("abortion") {
        tags.insert(SensitivityTag::ReproductiveHealth);
    }
    if lower.contains("cyp2c19")
        || lower.contains("cyp2d6")
        || lower.contains("hla-b*5701")
        || lower.contains("hla-b5701")
        || lower.contains("hla-b*1502")
        || lower.contains("hla-b1502")
        || lower.contains("tpmt")
        || lower.contains("nudt15")
        || lower.contains("pharmacogenom")
        || crate::ehr_v10::text_mentions_genetic_marker(&lower)
    {
        tags.insert(SensitivityTag::Genetic);
    }
    for tag in lexicon.inferred_sensitivities_in_text(&lower) {
        tags.insert(tag);
    }
}

pub fn extract_code_and_text(
    cc: Option<&serde_json::Value>,
    preferred_system: &str,
) -> (Option<String>, String) {
    let Some(obj) = cc else {
        return (None, String::new());
    };
    let mut best_code: Option<String> = None;
    let mut text = obj
        .get("text")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_string();

    if let Some(codings) = obj.get("coding").and_then(|c| c.as_array()) {
        for coding in codings {
            let sys = coding
                .get("system")
                .and_then(|s| s.as_str())
                .unwrap_or_default();
            let code = coding
                .get("code")
                .and_then(|c| c.as_str())
                .map(|s| s.to_string());
            let disp = coding
                .get("display")
                .and_then(|d| d.as_str())
                .unwrap_or_default();
            if text.is_empty() && !disp.is_empty() {
                text = disp.to_string();
            }
            if !preferred_system.is_empty() && sys.eq_ignore_ascii_case(preferred_system) {
                best_code = code;
                if !disp.is_empty() {
                    text = disp.to_string();
                }
                break;
            } else if preferred_system.is_empty() && best_code.is_none() {
                best_code = code;
            }
        }
    }

    (best_code, text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust::TrustTier;
    use serde_json::json;

    #[test]
    fn default_patient_mcp_allows_routine_orders_and_vaccines_but_blocks_sensitive_orders() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let grant = ConsentGrant::default_patient_mcp("g-1", "p-1", "MCP", "sha", now, 24);

        let imm_flu = StoredResourceEnvelope::new(
            "p-1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            json!({
                "resourceType": "Immunization",
                "id": "imm-flu",
                "status": "completed",
                "vaccineCode": {
                    "coding": [{ "system": "http://hl7.org/fhir/sid/cvx", "code": "197", "display": "Influenza, high-dose seasonal" }]
                },
                "patient": { "reference": "Patient/p-1" },
                "occurrenceDateTime": now.to_rfc3339()
            }),
        )
        .unwrap();

        let sr_uacr = StoredResourceEnvelope::new(
            "p-1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            json!({
                "resourceType": "ServiceRequest",
                "id": "sr-uacr",
                "status": "active",
                "intent": "order",
                "code": {
                    "coding": [{ "system": "http://loinc.org", "code": "14959-1", "display": "Microalbumin/Creatinine [Mass Ratio] in Urine" }]
                },
                "subject": { "reference": "Patient/p-1" }
            }),
        )
        .unwrap();

        let sr_hiv = StoredResourceEnvelope::new(
            "p-1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            json!({
                "resourceType": "ServiceRequest",
                "id": "sr-hiv",
                "status": "active",
                "intent": "order",
                "code": {
                    "coding": [{ "system": "http://loinc.org", "code": "20447-9", "display": "HIV 1 RNA [#/volume] (viral load)" }]
                },
                "subject": { "reference": "Patient/p-1" }
            }),
        )
        .unwrap();

        let sr_psych = StoredResourceEnvelope::new(
            "p-1",
            "epic",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            json!({
                "resourceType": "ServiceRequest",
                "id": "sr-psych",
                "status": "active",
                "intent": "order",
                "category": [{ "text": "referral" }],
                "code": { "text": "Outpatient consultation" },
                "performer": [{ "display": "Addiction Psychiatry & Behavioral Health Clinic" }],
                "subject": { "reference": "Patient/p-1" }
            }),
        )
        .unwrap();

        let snap = authorize_snapshot(
            "p-1",
            ActorRole::ExternalMcpAgent {
                grant_id: "g-1".into(),
                client_name: "MCP".into(),
            },
            &PolicyMode::ConsentFilteredGrant(grant),
            vec![imm_flu, sr_uacr, sr_hiv, sr_psych],
            &lex,
            now,
        )
        .unwrap();

        let kept_ids: Vec<&str> = snap
            .envelopes()
            .iter()
            .map(|e| e.resource_id.as_str())
            .collect();
        assert!(kept_ids.contains(&"imm-flu"));
        assert!(kept_ids.contains(&"sr-uacr"));
        assert!(!kept_ids.contains(&"sr-hiv"));
        assert!(!kept_ids.contains(&"sr-psych"));
        assert_eq!(
            *snap.completeness(),
            ChartCompleteness::PartialRecordWithheld
        );
    }

    #[test]
    fn family_member_history_maps_to_condition_and_gates_genetic_markers() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();

        let fmh_dm = StoredResourceEnvelope::new(
            "p-1",
            "nextehr",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            crate::ehr_v10::family_member_history_json(
                "fmh-dm",
                "p-1",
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

        let fmh_brca = StoredResourceEnvelope::new(
            "p-1",
            "nextehr",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            crate::ehr_v10::family_member_history_json(
                "fmh-brca",
                "p-1",
                &crate::ehr_v10::CreateFamilyHistoryRequest {
                    relationship_code: "SIS".into(),
                    relationship_display: "Sister".into(),
                    condition_display: "Carrier of BRCA1 mutation".into(),
                    snomed_code: Some("412734009".into()),
                    onset_age_years: Some(38),
                    deceased: false,
                },
                now,
            ),
        )
        .unwrap();

        let fmh_huntington = StoredResourceEnvelope::new(
            "p-1",
            "nextehr",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            crate::ehr_v10::family_member_history_json(
                "fmh-hd",
                "p-1",
                &crate::ehr_v10::CreateFamilyHistoryRequest {
                    relationship_code: "FTH".into(),
                    relationship_display: "Father".into(),
                    condition_display: "Huntington's chorea".into(),
                    snomed_code: None,
                    onset_age_years: Some(49),
                    deceased: true,
                },
                now,
            ),
        )
        .unwrap();

        assert_eq!(
            effective_resource_category(&fmh_dm),
            ResourceCategory::Condition
        );
        assert!(infer_effective_sensitivities(&fmh_dm, &lex).is_empty());
        assert!(infer_effective_sensitivities(&fmh_brca, &lex).contains(&SensitivityTag::Genetic));
        assert!(
            infer_effective_sensitivities(&fmh_huntington, &lex).contains(&SensitivityTag::Genetic)
        );

        let default_grant = ConsentGrant::default_patient_mcp("g-1", "p-1", "MCP", "sha", now, 24);
        let snap = authorize_snapshot(
            "p-1",
            ActorRole::ExternalMcpAgent {
                grant_id: "g-1".into(),
                client_name: "MCP".into(),
            },
            &PolicyMode::ConsentFilteredGrant(default_grant.clone()),
            vec![fmh_dm.clone(), fmh_brca.clone(), fmh_huntington.clone()],
            &lex,
            now,
        )
        .unwrap();
        let kept_ids: Vec<&str> = snap
            .envelopes()
            .iter()
            .map(|e| e.resource_id.as_str())
            .collect();
        assert_eq!(kept_ids, vec!["fmh-dm"]);
        assert_eq!(
            *snap.completeness(),
            ChartCompleteness::PartialRecordWithheld
        );

        let mut genetic_grant = default_grant;
        genetic_grant
            .allowed_sensitivities
            .push(SensitivityTag::Genetic);
        let snap_genetic = authorize_snapshot(
            "p-1",
            ActorRole::ExternalMcpAgent {
                grant_id: "g-1".into(),
                client_name: "MCP".into(),
            },
            &PolicyMode::ConsentFilteredGrant(genetic_grant),
            vec![fmh_dm, fmh_brca, fmh_huntington],
            &lex,
            now,
        )
        .unwrap();
        assert_eq!(snap_genetic.envelopes().len(), 3);
        assert_eq!(*snap_genetic.completeness(), ChartCompleteness::Complete);
    }
}
