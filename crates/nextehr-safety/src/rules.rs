use chrono::{DateTime, Utc};
use nextehr_core::compiler::{
    AllergyStatus, CompiledChart, CompiledMedication, is_safety_relevant,
};
use nextehr_core::consent::ChartCompleteness;
use nextehr_core::fhir::QuarantineReason;
use nextehr_core::lexicon::{
    AnalyteKind, BetaLactamR1Group, ClinicalLexicon, DrugClass, DrugEntry, RenalClearanceRule,
};
use serde::{Deserialize, Serialize};

pub const POLICY_ENGINE_VERSION: &str = "nextehr-safety-v0.1.0";

/// 4-valued (+ Info) clinical safety lattice.
/// Missing or uncoded critical clinical data returns `Indeterminate` (never silently `Pass`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetySeverity {
    Pass,
    Info,
    Warn,
    Indeterminate,
    Block,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyFinding {
    pub rule_id: String,
    pub severity: SafetySeverity,
    pub title: String,
    pub rationale: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyReport {
    pub policy_engine_version: String,
    pub overall_severity: SafetySeverity,
    pub findings: Vec<SafetyFinding>,
}

impl SafetyReport {
    pub fn from_findings(mut findings: Vec<SafetyFinding>) -> Self {
        let overall_severity = findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(SafetySeverity::Pass);
        if findings.is_empty() {
            findings.push(SafetyFinding {
                rule_id: "SAFETY-CLEAR".to_string(),
                severity: SafetySeverity::Pass,
                title: "All deterministic safety checks passed".to_string(),
                rationale: "No allergy, DDI, renal, duplicate-class, or dose-bound conflicts found in verified snapshot.".to_string(),
                evidence_refs: Vec::new(),
            });
        }
        Self {
            policy_engine_version: POLICY_ENGINE_VERSION.to_string(),
            overall_severity,
            findings,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DraftOrderCandidate {
    pub medication_name: String,
    pub rxnorm_code: Option<String>,
    pub dose_mg: Option<f64>,
    pub daily_frequency: Option<f64>,
    pub sig: String,
}

/// Evaluates an existing compiled chart read-side (used for `SafetyFindingsCard` on clinician load).
pub fn evaluate_chart_read_side(
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
    as_of: DateTime<Utc>,
) -> SafetyReport {
    let mut findings = Vec::new();
    for med in &chart.active_medications {
        let candidate = DraftOrderCandidate {
            medication_name: med.medication_name.clone(),
            rxnorm_code: med.rxnorm_code.clone(),
            dose_mg: med.dose_mg,
            daily_frequency: med.daily_frequency,
            sig: med.sig_text.clone(),
        };
        let mut med_findings =
            evaluate_candidate_internal(&candidate, chart, lexicon, as_of, true);
        findings.append(&mut med_findings);
    }

    if chart.completeness == ChartCompleteness::PartialRecordWithheld {
        findings.push(SafetyFinding {
            rule_id: "COMPLETENESS-PARTIAL".to_string(),
            severity: SafetySeverity::Indeterminate,
            title: "Partial Record View".to_string(),
            rationale: "One or more record segments are withheld by patient privacy settings; drug-interaction and history checks may be incomplete.".to_string(),
            evidence_refs: Vec::new(),
        });
    }

    dedup_findings(findings)
}

/// Evaluates a proposed medication order against the compiled chart + embedded lexicon.
pub fn evaluate_order_proposal(
    candidate: &DraftOrderCandidate,
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
    as_of: DateTime<Utc>,
) -> SafetyReport {
    let findings = evaluate_candidate_internal(candidate, chart, lexicon, as_of, false);
    dedup_findings(findings)
}

fn evaluate_candidate_internal(
    candidate: &DraftOrderCandidate,
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
    as_of: DateTime<Utc>,
    is_existing_active: bool,
) -> Vec<SafetyFinding> {
    let mut findings = Vec::new();
    let drug = lexicon.lookup_drug(candidate.rxnorm_code.as_deref(), &candidate.medication_name);

    for q in &chart.unprocessed_quarantine {
        if is_safety_relevant(&q.resource_type)
            && matches!(q.reason, QuarantineReason::UnrecognizedModifierExtension)
        {
            findings.push(SafetyFinding {
                rule_id: "QUARANTINED-SAFETY-RESOURCE".to_string(),
                severity: SafetySeverity::Indeterminate,
                title: format!(
                    "Unprocessed Modifier Extension on {}/{}",
                    q.resource_type, q.resource_id
                ),
                rationale: format!(
                    "Safety-relevant resource {}/{}#{} was quarantined due to an unrecognized modifierExtension; manual verification required.",
                    q.resource_type, q.resource_id, q.version_id
                ),
                evidence_refs: vec![format!(
                    "{}/{}#{}",
                    q.resource_type, q.resource_id, q.version_id
                )],
            });
        }
    }

    // 1. Drug-Allergy Cross-Reactivity (Union across ALL TrustTiers!)
    match chart.safety_banner.allergy_status {
        AllergyStatus::UnknownNoData => {
            findings.push(SafetyFinding {
                rule_id: "ALLERGY-UNKNOWN-STATUS".to_string(),
                severity: SafetySeverity::Block,
                title: format!("Unknown Allergy Status for {}", candidate.medication_name),
                rationale: "Patient has neither documented allergies nor documented NKDA. Confirm allergy status before prescribing.".to_string(),
                evidence_refs: Vec::new(),
            });
        }
        AllergyStatus::NkdaDocumented => {}
        AllergyStatus::KnownAllergies => {
            for allergy in &chart.safety_banner.allergies {
                if allergy.is_uncoded && allergy.rxnorm_code.is_none() {
                    // Check text similarity, and if uncoded allergy mentions any drug/class or looks ambiguous, flag Indeterminate/Block
                    let al_lower = allergy.substance.to_lowercase();
                    let cand_lower = candidate.medication_name.to_lowercase();
                    if al_lower.contains(&cand_lower) || cand_lower.contains(&al_lower) {
                        findings.push(SafetyFinding {
                            rule_id: "ALLERGY-UNCODED-MATCH".to_string(),
                            severity: SafetySeverity::Block,
                            title: format!("Free-Text Allergy Match: {}", allergy.substance),
                            rationale: format!(
                                "Uncoded allergy '{}' matches {} ({}).",
                                allergy.substance,
                                candidate.medication_name,
                                allergy.provenance.trust_tier.label()
                            ),
                            evidence_refs: vec![allergy.provenance.citation_tag()],
                        });
                    } else if let (Some(cand_drug), Some(al_drug)) = (
                        drug,
                        lexicon.lookup_drug(None, &allergy.substance),
                    ) {
                        check_drug_vs_allergy_entry(
                            cand_drug,
                            al_drug,
                            &allergy.substance,
                            &allergy.criticality,
                            &allergy.provenance.citation_tag(),
                            &mut findings,
                        );
                    } else {
                        findings.push(SafetyFinding {
                            rule_id: "ALLERGY-UNCODED-INDETERMINATE".to_string(),
                            severity: SafetySeverity::Indeterminate,
                            title: format!("Uncoded Allergy Present: {}", allergy.substance),
                            rationale: format!(
                                "Patient has an uncoded free-text allergy ('{}'); automated cross-reactivity check cannot guarantee safety.",
                                allergy.substance
                            ),
                            evidence_refs: vec![allergy.provenance.citation_tag()],
                        });
                    }
                    continue;
                }

                if let Some(cand_drug) = drug {
                    if let Some(al_drug) =
                        lexicon.lookup_drug(allergy.rxnorm_code.as_deref(), &allergy.substance)
                    {
                        check_drug_vs_allergy_entry(
                            cand_drug,
                            al_drug,
                            &allergy.substance,
                            &allergy.criticality,
                            &allergy.provenance.citation_tag(),
                            &mut findings,
                        );
                    } else {
                        findings.push(SafetyFinding {
                            rule_id: "ALLERGY-UNKNOWN-CODED-INDETERMINATE".to_string(),
                            severity: SafetySeverity::Indeterminate,
                            title: format!("Unrecognized Coded Allergy: {}", allergy.substance),
                            rationale: format!(
                                "Allergy '{}' (code {:?}) is outside the deterministic micro-lexicon; verify manually before prescribing.",
                                allergy.substance, allergy.rxnorm_code
                            ),
                            evidence_refs: vec![allergy.provenance.citation_tag()],
                        });
                    }
                }
            }
        }
    }

    // Check non-positive dose bounds even if drug is not in the micro-lexicon
    if let Some(dose) = candidate.dose_mg
        && (dose <= 0.0 || candidate.daily_frequency.is_some_and(|f| f <= 0.0))
    {
        findings.push(SafetyFinding {
            rule_id: "DOSE-INVALID-NONPOSITIVE".to_string(),
            severity: SafetySeverity::Block,
            title: "Invalid Non-Positive Dose or Frequency".to_string(),
            rationale: "Proposed medication dose and frequency must be strictly positive.".to_string(),
            evidence_refs: Vec::new(),
        });
    }

    if !is_existing_active && chart.completeness == ChartCompleteness::PartialRecordWithheld {
        findings.push(SafetyFinding {
            rule_id: "COMPLETENESS-PARTIAL-ORDER-INDETERMINATE".to_string(),
            severity: SafetySeverity::Indeterminate,
            title: format!("Partial Record Caution ({})", candidate.medication_name),
            rationale: "Patient privacy settings withheld one or more chart segments; confirm full medication and clinical history before finalizing any order.".to_string(),
            evidence_refs: Vec::new(),
        });
    }

    let Some(cand_drug) = drug else {
        findings.push(SafetyFinding {
            rule_id: "LEXICON-UNCODED-DRUG".to_string(),
            severity: SafetySeverity::Indeterminate,
            title: format!("Unrecognized Medication: {}", candidate.medication_name),
            rationale: "Medication is not in the v0.1 deterministic formulary micro-lexicon; clinician must manually verify DDI and renal dosing.".to_string(),
            evidence_refs: Vec::new(),
        });
        return findings;
    };

    // 2. High-Risk Drug-Drug Interactions (Union across ALL TrustTiers!)
    for active in &chart.active_medications {
        if is_existing_active && active.medication_name == candidate.medication_name {
            continue;
        }
        if let Some(active_drug) =
            lexicon.lookup_drug(active.rxnorm_code.as_deref(), &active.medication_name)
        {
            let refs: Vec<String> = active
                .provenances
                .iter()
                .map(|p| p.citation_tag())
                .collect();
            check_ddi_pair(cand_drug, active_drug, active, &refs, &mut findings);

            // 4. Duplicate Therapeutic Class
            if !is_existing_active {
                let shared_class = cand_drug
                    .classes
                    .iter()
                    .find(|c| active_drug.classes.contains(c));
                if let Some(cls) = shared_class {
                    findings.push(SafetyFinding {
                        rule_id: "DUPLICATE-THERAPY".to_string(),
                        severity: SafetySeverity::Warn,
                        title: format!("Duplicate Class ({:?})", cls),
                        rationale: format!(
                            "{} shares therapeutic class {:?} with active medication {} ({}).",
                            cand_drug.generic_name,
                            cls,
                            active.medication_name,
                            active.primary_trust_tier.label()
                        ),
                        evidence_refs: refs.clone(),
                    });
                }
            }
        } else {
            let refs: Vec<String> = active
                .provenances
                .iter()
                .map(|p| p.citation_tag())
                .collect();
            findings.push(SafetyFinding {
                rule_id: "DDI-UNKNOWN-ACTIVE-MED".to_string(),
                severity: SafetySeverity::Indeterminate,
                title: format!("Unrecognized Active Medication: {}", active.medication_name),
                rationale: format!(
                    "Active medication '{}' is outside the deterministic micro-lexicon; manual interaction check required.",
                    active.medication_name
                ),
                evidence_refs: refs,
            });
        }
    }

    // 3. Renal Dosing (Strictly ClinicianVerifiedEhr SCr/eGFR/weight within 180-day freshness TTL!)
    check_renal_rule(cand_drug, chart, as_of, &mut findings);

    // 4b. Drug-Condition Contraindications
    check_drug_condition_contraindications(cand_drug, chart, &mut findings);

    // 5. Dose Sanity Bounds (non-positive & partial-record checks already added above)
    if let Some(dose) = candidate.dose_mg
        && dose > 0.0
        && !candidate.daily_frequency.is_some_and(|f| f <= 0.0)
        && let Some(max_daily) = cand_drug.max_daily_dose_mg
    {
        let freq = candidate.daily_frequency.unwrap_or(1.0).max(1.0);
        let daily_total = dose * freq;
        if daily_total > max_daily {
            findings.push(SafetyFinding {
                rule_id: "DOSE-EXCEEDS-MAX".to_string(),
                severity: SafetySeverity::Block,
                title: format!(
                    "Daily Dose Exceeds Cap ({} mg/day > {} mg/day)",
                    daily_total, max_daily
                ),
                rationale: format!(
                    "Proposed total daily dose for {} ({} mg/day) exceeds safe adult maximum ({} mg/day).",
                    cand_drug.generic_name, daily_total, max_daily
                ),
                evidence_refs: Vec::new(),
            });
        }
    }

    findings
}

fn check_drug_vs_allergy_entry(
    cand: &DrugEntry,
    allergy_drug: &DrugEntry,
    allergy_label: &str,
    criticality: &str,
    evidence_ref: &str,
    findings: &mut Vec<SafetyFinding>,
) {
    // Exact drug or same class
    if cand.rxnorm == allergy_drug.rxnorm
        || cand
            .classes
            .iter()
            .any(|c| allergy_drug.classes.contains(c) && *c != DrugClass::Cephalosporin)
    {
        findings.push(SafetyFinding {
            rule_id: "ALLERGY-DIRECT-CLASS".to_string(),
            severity: SafetySeverity::Block,
            title: format!("Allergy Contraindication: {} vs {}", cand.generic_name, allergy_label),
            rationale: format!(
                "Patient has documented {} criticality allergy to '{}' (direct match/class conflict with {}).",
                criticality, allergy_label, cand.generic_name
            ),
            evidence_refs: vec![evidence_ref.to_string()],
        });
        return;
    }

    // Beta-lactam R1 side-chain cross-reactivity intelligence (symmetric between Penicillins & Cephalosporins)
    let is_pcn_allergy = allergy_drug.classes.contains(&DrugClass::Penicillin);
    let is_ceph_allergy = allergy_drug.classes.contains(&DrugClass::Cephalosporin);
    let is_pcn_cand = cand.classes.contains(&DrugClass::Penicillin);
    let is_ceph_cand = cand.classes.contains(&DrugClass::Cephalosporin);

    if (is_pcn_allergy && is_ceph_cand) || (is_ceph_allergy && (is_pcn_cand || is_ceph_cand)) {
        match (allergy_drug.beta_lactam_r1, cand.beta_lactam_r1) {
            (Some(a_r1), Some(c_r1)) if a_r1 == c_r1 => {
                findings.push(SafetyFinding {
                    rule_id: "ALLERGY-BETA-LACTAM-R1-CROSS".to_string(),
                    severity: SafetySeverity::Block,
                    title: format!(
                        "Shared Beta-Lactam R1 Side-Chain ({})",
                        cand.generic_name
                    ),
                    rationale: format!(
                        "{} shares an R1 side-chain with '{}'; high cross-reactivity risk.",
                        cand.generic_name, allergy_label
                    ),
                    evidence_refs: vec![evidence_ref.to_string()],
                });
            }
            (_, Some(BetaLactamR1Group::ThirdGenMethoxyiminoR1)) if is_pcn_allergy => {
                let sev = if criticality.eq_ignore_ascii_case("high") {
                    SafetySeverity::Warn
                } else {
                    SafetySeverity::Info
                };
                findings.push(SafetyFinding {
                    rule_id: "ALLERGY-LOW-CROSS-REACTIVITY".to_string(),
                    severity: sev,
                    title: format!(
                        "Low Penicillin Cross-Reactivity ({})",
                        cand.generic_name
                    ),
                    rationale: format!(
                        "{} has a dissimilar 3rd-gen methoxyimino R1 side-chain; review prior {} reaction severity before use.",
                        cand.generic_name, criticality
                    ),
                    evidence_refs: vec![evidence_ref.to_string()],
                });
            }
            _ => {
                findings.push(SafetyFinding {
                    rule_id: "ALLERGY-BETA-LACTAM-WARN".to_string(),
                    severity: SafetySeverity::Warn,
                    title: format!("Beta-Lactam Allergy Caution ({})", cand.generic_name),
                    rationale: format!(
                        "Patient has allergy to '{}'; verify reaction history before using {}.",
                        allergy_label, cand.generic_name
                    ),
                    evidence_refs: vec![evidence_ref.to_string()],
                });
            }
        }
    }
}

fn check_ddi_pair(
    cand: &DrugEntry,
    active: &DrugEntry,
    active_med: &CompiledMedication,
    refs: &[String],
    findings: &mut Vec<SafetyFinding>,
) {
    let has_pair = |a: DrugClass, b: DrugClass| {
        (cand.classes.contains(&a) && active.classes.contains(&b))
            || (cand.classes.contains(&b) && active.classes.contains(&a))
    };

    if has_pair(DrugClass::VitaminKAntagonist, DrugClass::Nsaid)
        || has_pair(DrugClass::Doac, DrugClass::Nsaid)
    {
        findings.push(SafetyFinding {
            rule_id: "DDI-ANTICOAG-NSAID".to_string(),
            severity: SafetySeverity::Block,
            title: "Major Bleeding Risk: Anticoagulant + NSAID".to_string(),
            rationale: format!(
                "{} combined with {} ({}) markedly increases GI and major hemorrhage risk.",
                cand.generic_name,
                active_med.medication_name,
                active_med.primary_trust_tier.label()
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    if has_pair(DrugClass::VitaminKAntagonist, DrugClass::SulfonamideAntibiotic) {
        findings.push(SafetyFinding {
            rule_id: "DDI-WARFARIN-TMPSMX".to_string(),
            severity: SafetySeverity::Block,
            title: "Severe INR Elevation: Warfarin + TMP-SMX".to_string(),
            rationale: format!(
                "{} + {} inhibits CYP2C9 and causes supratherapeutic INR spikes.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    if has_pair(DrugClass::AceInhibitor, DrugClass::Arni) {
        findings.push(SafetyFinding {
            rule_id: "DDI-ACEI-ARNI-ANGIOEDEMA".to_string(),
            severity: SafetySeverity::Block,
            title: "Contraindicated: ACE Inhibitor + ARNI (Angioedema Risk)".to_string(),
            rationale: format!(
                "Co-administration of {} and {} requires a 36-hour washout due to life-threatening angioedema risk.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    if has_pair(DrugClass::AceInhibitor, DrugClass::PotassiumSparingDiuretic)
        || has_pair(DrugClass::Arb, DrugClass::PotassiumSparingDiuretic)
        || has_pair(DrugClass::Arni, DrugClass::PotassiumSparingDiuretic)
        || has_pair(DrugClass::AceInhibitor, DrugClass::PotassiumSupplement)
        || has_pair(DrugClass::Arb, DrugClass::PotassiumSupplement)
        || has_pair(DrugClass::Arni, DrugClass::PotassiumSupplement)
    {
        findings.push(SafetyFinding {
            rule_id: "DDI-RAAS-HYPERKALEMIA".to_string(),
            severity: SafetySeverity::Warn,
            title: "Hyperkalemia Risk: RAAS Blockade + K+-Raising Agent".to_string(),
            rationale: format!(
                "{} with {} increases hyperkalemia risk; verify recent serum potassium and renal function.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    if has_pair(DrugClass::Doac, DrugClass::VitaminKAntagonist) {
        findings.push(SafetyFinding {
            rule_id: "DDI-DUAL-ANTICOAGULANT".to_string(),
            severity: SafetySeverity::Block,
            title: "Contraindicated: Dual Anticoagulation (DOAC + Warfarin)".to_string(),
            rationale: format!(
                "Co-administration of {} and {} causes severe hemorrhage risk.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    if has_pair(DrugClass::AceInhibitor, DrugClass::Arb) {
        findings.push(SafetyFinding {
            rule_id: "DDI-DUAL-RAAS-BLOCKADE".to_string(),
            severity: SafetySeverity::Block,
            title: "Contraindicated: Dual RAAS Blockade (ACEi + ARB)".to_string(),
            rationale: "Combining an ACE inhibitor and ARB increases hypotension, hyperkalemia, and acute kidney injury without benefit.".to_string(),
            evidence_refs: refs.to_vec(),
        });
    }

    if has_pair(DrugClass::Ssri, DrugClass::MaoInhibitor) {
        findings.push(SafetyFinding {
            rule_id: "DDI-SEROTONIN-SYNDROME".to_string(),
            severity: SafetySeverity::Block,
            title: "Contraindicated: SSRI + MAOI (Serotonin Syndrome)".to_string(),
            rationale: format!(
                "{} with {} carries severe serotonin toxicity risk.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    if has_pair(DrugClass::OpioidPartialAgonistSud, DrugClass::OpioidAnalgesic) {
        findings.push(SafetyFinding {
            rule_id: "DDI-OPIOID-PRECIPITATED-WITHDRAWAL".to_string(),
            severity: SafetySeverity::Warn,
            title: "Opioid Receptor Competition / Analgesia Interference".to_string(),
            rationale: format!(
                "{} combined with {} may precipitate withdrawal or reduce analgesic efficacy.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    if has_pair(DrugClass::OpioidAntagonist, DrugClass::OpioidAnalgesic)
        || has_pair(DrugClass::OpioidAntagonist, DrugClass::OpioidPartialAgonistSud)
    {
        findings.push(SafetyFinding {
            rule_id: "DDI-OPIOID-ANTAGONIST".to_string(),
            severity: SafetySeverity::Block,
            title: "Contraindicated: Opioid Antagonist + Opioid Agonist".to_string(),
            rationale: format!(
                "{} blocks opioid receptors against {} — precipitates acute withdrawal in opioid dependence and blocks analgesia.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    // FDA Black Box: Opioid + Benzodiazepine fatal respiratory depression
    if has_pair(DrugClass::OpioidAnalgesic, DrugClass::Benzodiazepine)
        || has_pair(DrugClass::OpioidPartialAgonistSud, DrugClass::Benzodiazepine)
    {
        findings.push(SafetyFinding {
            rule_id: "DDI-OPIOID-BENZO-BLACKBOX".to_string(),
            severity: SafetySeverity::Block,
            title: "FDA Black Box: Opioid + Benzodiazepine".to_string(),
            rationale: format!(
                "Co-prescribing {} with {} carries FDA Black Box risk of profound sedation, respiratory depression, coma, and death.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    // Methotrexate + NSAID / TMP-SMX severe toxicity
    if (cand.rxnorm == "6851" && (active.classes.contains(&DrugClass::Nsaid) || active.classes.contains(&DrugClass::SulfonamideAntibiotic)))
        || (active.rxnorm == "6851" && (cand.classes.contains(&DrugClass::Nsaid) || cand.classes.contains(&DrugClass::SulfonamideAntibiotic)))
    {
        findings.push(SafetyFinding {
            rule_id: "DDI-MTX-TOXICITY".to_string(),
            severity: SafetySeverity::Block,
            title: "Severe Methotrexate Toxicity Risk".to_string(),
            rationale: format!(
                "{} with {} impairs methotrexate clearance and risks life-threatening pancytopenia.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    // Allopurinol + Azathioprine myelosuppression
    if (cand.rxnorm == "519" && active.rxnorm == "1256")
        || (cand.rxnorm == "1256" && active.rxnorm == "519")
    {
        findings.push(SafetyFinding {
            rule_id: "DDI-ALLOPURINOL-AZATHIOPRINE".to_string(),
            severity: SafetySeverity::Block,
            title: "Severe Myelosuppression: Allopurinol + Azathioprine".to_string(),
            rationale: "Xanthine oxidase inhibition blocks azathioprine metabolism, causing severe bone marrow suppression.".to_string(),
            evidence_refs: refs.to_vec(),
        });
    }

    // Lithium toxicity with NSAID / ACEi / ARNI / Thiazide
    if has_pair(DrugClass::MoodStabilizerLithium, DrugClass::Nsaid)
        || has_pair(DrugClass::MoodStabilizerLithium, DrugClass::AceInhibitor)
        || has_pair(DrugClass::MoodStabilizerLithium, DrugClass::Arni)
        || has_pair(DrugClass::MoodStabilizerLithium, DrugClass::ThiazideDiuretic)
    {
        findings.push(SafetyFinding {
            rule_id: "DDI-LITHIUM-TOXICITY".to_string(),
            severity: SafetySeverity::Block,
            title: "Lithium Toxicity Risk".to_string(),
            rationale: format!(
                "{} combined with {} decreases renal lithium clearance and elevates serum lithium levels.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    // Clarithromycin CYP3A4 inhibition with Statin / Warfarin
    if (cand.rxnorm == "21212" && (active.classes.contains(&DrugClass::Statin) || active.classes.contains(&DrugClass::VitaminKAntagonist)))
        || (active.rxnorm == "21212" && (cand.classes.contains(&DrugClass::Statin) || cand.classes.contains(&DrugClass::VitaminKAntagonist)))
    {
        findings.push(SafetyFinding {
            rule_id: "DDI-CYP3A4-INHIBITION".to_string(),
            severity: SafetySeverity::Warn,
            title: "Strong CYP3A4 Inhibition: Clarithromycin Interaction".to_string(),
            rationale: format!(
                "{} + {} risks rhabdomyolysis or elevated anticoagulant exposure.",
                cand.generic_name, active_med.medication_name
            ),
            evidence_refs: refs.to_vec(),
        });
    }

    // Clopidogrel + Omeprazole CYP2C19 attenuation
    if (cand.rxnorm == "32968" && active.rxnorm == "7646")
        || (cand.rxnorm == "7646" && active.rxnorm == "32968")
    {
        findings.push(SafetyFinding {
            rule_id: "DDI-CLOPIDOGREL-PPI".to_string(),
            severity: SafetySeverity::Warn,
            title: "Reduced Antiplatelet Effect: Clopidogrel + Omeprazole".to_string(),
            rationale: "Omeprazole inhibits CYP2C19 activation of clopidogrel; consider pantoprazole.".to_string(),
            evidence_refs: refs.to_vec(),
        });
    }
}

fn check_drug_condition_contraindications(
    cand: &DrugEntry,
    chart: &CompiledChart,
    findings: &mut Vec<SafetyFinding>,
) {
    let has_ckd = chart.conditions.iter().any(|c| {
        let l = c.display.to_lowercase();
        c.clinical_status == "active" && (l.contains("chronic kidney disease") || l.contains("ckd"))
    });
    if has_ckd && cand.classes.contains(&DrugClass::Nsaid) {
        findings.push(SafetyFinding {
            rule_id: "COND-NSAID-CKD".to_string(),
            severity: SafetySeverity::Block,
            title: format!("NSAID Contraindicated in Active CKD ({})", cand.generic_name),
            rationale: "Systemic NSAIDs worsen afferent arteriolar vasoconstriction and accelerate acute-on-chronic kidney injury in CKD.".to_string(),
            evidence_refs: Vec::new(),
        });
    }

    let has_asthma = chart.conditions.iter().any(|c| {
        c.clinical_status == "active" && c.display.to_lowercase().contains("asthma")
    });
    if has_asthma && cand.classes.contains(&DrugClass::NonSelectiveBetaBlocker) {
        findings.push(SafetyFinding {
            rule_id: "COND-BB-ASTHMA".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Non-Selective Beta-Blocker in Asthma ({})",
                cand.generic_name
            ),
            rationale: "Non-selective beta-2 blockade can precipitate severe bronchospasm in asthma patients.".to_string(),
            evidence_refs: Vec::new(),
        });
    }
}

fn check_renal_rule(
    cand: &DrugEntry,
    chart: &CompiledChart,
    as_of: DateTime<Utc>,
    findings: &mut Vec<SafetyFinding>,
) {
    let freshness_days = 180;
    let scr_trend = chart
        .lab_trends
        .iter()
        .find(|t| t.kind == AnalyteKind::Creatinine);
    let egfr_trend = chart.lab_trends.iter().find(|t| t.kind == AnalyteKind::Egfr);

    let is_fresh = |pt: &&nextehr_core::compiler::LabPoint| -> bool {
        pt.provenance.effective_time.is_some()
            && pt.effective_time <= as_of + chrono::Duration::days(1)
            && (as_of - pt.effective_time).num_days() <= freshness_days
    };

    let verified_scr_fresh = scr_trend.and_then(|t| {
        t.points
            .iter()
            .rev()
            .find(|p| p.trust_tier.is_clinician_verified() && is_fresh(p))
    });

    let verified_egfr_fresh = egfr_trend.and_then(|t| {
        t.points
            .iter()
            .rev()
            .find(|p| p.trust_tier.is_clinician_verified() && is_fresh(p))
    });

    let derived_egfr_fresh = verified_scr_fresh.and_then(|scr_pt| {
        let age = chart.safety_banner.age_years?;
        let sex = chart.safety_banner.biological_sex?;
        nextehr_core::lexicon::calc_egfr_ckd_epi_2021(scr_pt.value, age, sex)
    });

    let verified_egfr_val = match (verified_egfr_fresh, verified_scr_fresh, derived_egfr_fresh) {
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

    let renal_refs: Vec<String> = verified_egfr_fresh
        .into_iter()
        .chain(verified_scr_fresh.into_iter())
        .map(|p| p.provenance.citation_tag())
        .collect();

    match cand.renal_rule {
        RenalClearanceRule::None => {}
        RenalClearanceRule::MetforminEgfr {
            block_egfr_lt,
            warn_egfr_lt,
        } => match verified_egfr_val {
            None => {
                findings.push(SafetyFinding {
                    rule_id: "RENAL-MISSING-VERIFIED-EGFR".to_string(),
                    severity: SafetySeverity::Indeterminate,
                    title: format!("Missing/Stale Verified eGFR for {}", cand.generic_name),
                    rationale: "No Clinician-Verified EHR eGFR/SCr within 180 days; unverified patient/agent labs cannot clear Metformin.".to_string(),
                    evidence_refs: Vec::new(),
                });
            }
            Some(egfr) if egfr < (block_egfr_lt as f64) => {
                findings.push(SafetyFinding {
                    rule_id: "RENAL-METFORMIN-CONTRAINDICATED".to_string(),
                    severity: SafetySeverity::Block,
                    title: format!(
                        "Metformin Contraindicated (Verified eGFR {} < {})",
                        egfr, block_egfr_lt
                    ),
                    rationale: format!(
                        "Verified CKD-EPI eGFR is {} mL/min/1.73m² (< {}); lactic acidosis risk.",
                        egfr, block_egfr_lt
                    ),
                    evidence_refs: renal_refs,
                });
            }
            Some(egfr) if egfr < (warn_egfr_lt as f64) => {
                findings.push(SafetyFinding {
                    rule_id: "RENAL-METFORMIN-CAUTION".to_string(),
                    severity: SafetySeverity::Warn,
                    title: format!(
                        "Metformin CKD 3b Caution (Verified eGFR {})",
                        egfr
                    ),
                    rationale: format!(
                        "Verified eGFR is {} mL/min/1.73m² (30–44): do NOT initiate Metformin; if already taking, evaluate dose reduction and benefits vs risks.",
                        egfr
                    ),
                    evidence_refs: renal_refs,
                });
            }
            Some(_) => {}
        },
        RenalClearanceRule::CrClAdjusted {
            warn_crcl_lt,
            block_crcl_lt,
        } => {
            let crcl = if verified_scr_fresh.is_some() {
                chart.safety_banner.verified_crcl
            } else {
                None
            };
            match crcl {
                None => {
                    findings.push(SafetyFinding {
                        rule_id: "RENAL-MISSING-VERIFIED-CRCL".to_string(),
                        severity: SafetySeverity::Indeterminate,
                        title: format!("Cannot Compute Verified CrCl for {}", cand.generic_name),
                        rationale: "Requires fresh Clinician-Verified EHR Serum Creatinine, body weight, age, and sex for Cockcroft-Gault CrCl.".to_string(),
                        evidence_refs: renal_refs,
                    });
                }
                Some(v) if v < (block_crcl_lt as f64) => {
                    findings.push(SafetyFinding {
                        rule_id: "RENAL-CRCL-BLOCK".to_string(),
                        severity: SafetySeverity::Block,
                        title: format!(
                            "Renal Contraindication: {} (CrCl {} < {} mL/min)",
                            cand.generic_name, v, block_crcl_lt
                        ),
                        rationale: format!(
                            "Verified Cockcroft-Gault CrCl is {} mL/min; avoid or use alternative.",
                            v
                        ),
                        evidence_refs: renal_refs,
                    });
                }
                Some(v) if v < (warn_crcl_lt as f64) => {
                    findings.push(SafetyFinding {
                        rule_id: "RENAL-CRCL-ADJUST".to_string(),
                        severity: SafetySeverity::Warn,
                        title: format!(
                            "Renal Dose Adjustment Needed: {} (CrCl {} mL/min)",
                            cand.generic_name, v
                        ),
                        rationale: format!(
                            "Verified Cockcroft-Gault CrCl is {} mL/min (< {} mL/min); verify reduced renal dose.",
                            v, warn_crcl_lt
                        ),
                        evidence_refs: renal_refs,
                    });
                }
                Some(_) => {}
            }
        }
    }
}

fn dedup_findings(findings: Vec<SafetyFinding>) -> SafetyReport {
    let mut out: Vec<SafetyFinding> = Vec::new();
    for f in findings {
        if !out
            .iter()
            .any(|e| e.rule_id == f.rule_id && e.title == f.title)
        {
            out.push(f);
        }
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.rule_id.cmp(&b.rule_id)));
    SafetyReport::from_findings(out)
}
