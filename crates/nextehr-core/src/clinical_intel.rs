use crate::compiler::{CompiledChart, CompiledCondition, CompiledMedication, LabPoint};
use crate::consent::ChartCompleteness;
use crate::lexicon::{AnalyteKind, BiologicalSex, ClinicalLexicon, DrugClass, TerminologyManifest};
use crate::redacted::DataClass;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

pub const REDACTED_PRIVACY_NOTICE: &str =
    "Some information may be restricted based on patient privacy preferences.";
pub const PHARMACY_CANCELLATION_NOTICE: &str = "If a medicine was stopped or put on hold, please contact your pharmacy so automatic refills are turned off.";

// ============================================================================
// §1.4.A Clinical Risk Calculators & Immunization Advisories
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScoreComponent {
    pub label: String,
    pub points: i32,
    pub status: String, // "present" | "absent" | "unknown"
    #[serde(default)]
    pub detail: Option<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cha2ds2VascResult {
    pub applicable: bool,
    pub cha2ds2_vasc_score: i32,
    pub cha2ds2_va_score: i32,
    pub risk_tier: String, // "low" | "moderate" | "high"
    pub anticoagulation_recommendation: String,
    pub components: Vec<ScoreComponent>,
    pub unscored_hints: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HasBledResult {
    pub applicable: bool,
    pub known_score: i32,
    pub max_possible_with_unknowns: i32,
    pub high_bleeding_risk: bool,
    pub components: Vec<ScoreComponent>,
    pub unknown_components: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KdigoCkdResult {
    pub g_stage: Option<String>, // "G1" | "G2" | "G3a" | "G3b" | "G4" | "G5"
    pub a_stage: String,         // "A1" | "A2" | "A3" | "A-unmeasured"
    pub verified_egfr: Option<f64>,
    pub chronicity_confirmed: bool,
    pub chronicity_note: String,
    pub problem_list_discordance: Option<String>,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RenalDosingDivergenceResult {
    pub ckd_epi_2021_egfr: Option<f64>,
    pub cockcroft_gault_crcl: Option<f64>,
    pub weight_basis: String, // "verified_actual_body_weight_kg" | "missing_verified_weight"
    pub divergence_ml_min: Option<f64>,
    pub dosing_divergence_alert: bool,
    pub clinical_note: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GdmtPillarStatus {
    pub pillar_id: String, // "arni_acei_arb" | "evidence_beta_blocker" | "mra" | "sglt2i"
    pub pillar_label: String,
    pub active: bool,
    pub active_medication: Option<String>,
    pub current_daily_dose_mg: Option<f64>,
    pub target_daily_dose_mg: Option<f64>,
    pub at_target_dose: bool,
    pub eligibility_note: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HfrefGdmtResult {
    pub applicable: bool,
    pub verified_lvef_percent: Option<f64>,
    pub active_pillars: usize,
    pub total_pillars: usize,
    pub pillars: Vec<GdmtPillarStatus>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ImmunizationAdvisory {
    pub advisory_id: String,
    pub vaccine_group: String,
    pub status: String, // "up_to_date" | "due" | "series_incomplete"
    pub headline: String,
    pub guideline_source: String,
    pub recommended_cvx: Option<String>,
    pub recommended_display: Option<String>,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ClinicalScoresResponse {
    pub patient_id: String,
    pub as_of: DateTime<Utc>,
    pub completeness: ChartCompleteness,
    pub restricted_records_notice: Option<String>,
    pub verified_inputs_only: bool,
    pub unverified_exclusions_note: Option<String>,
    pub cha2ds2_vasc: Cha2ds2VascResult,
    pub has_bled: HasBledResult,
    pub kdigo_ckd: KdigoCkdResult,
    pub renal_divergence: RenalDosingDivergenceResult,
    pub hfref_gdmt: HfrefGdmtResult,
    pub immunization_advisories: Vec<ImmunizationAdvisory>,
}

fn sorted_dedup(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v
}

fn verified_active_conditions(chart: &CompiledChart) -> Vec<&CompiledCondition> {
    chart
        .conditions
        .iter()
        .filter(|c| {
            c.clinical_status == "active"
                && c.provenances
                    .iter()
                    .any(|p| p.trust_tier.is_clinician_verified())
        })
        .collect()
}

fn verified_cond_citations(cond: &CompiledCondition) -> Vec<String> {
    sorted_dedup(
        cond.provenances
            .iter()
            .filter(|p| p.trust_tier.is_clinician_verified())
            .map(|p| p.citation_tag())
            .collect(),
    )
}

fn latest_verified_lab(chart: &CompiledChart, kind: AnalyteKind) -> Option<&LabPoint> {
    let cutoff = chart.as_of + Duration::days(1);
    chart
        .lab_trends
        .iter()
        .filter(|t| t.kind == kind)
        .flat_map(|t| t.points.iter())
        .filter(|p| {
            p.trust_tier.is_clinician_verified()
                && p.provenance.effective_time.is_some()
                && p.effective_time <= cutoff
        })
        .max_by(|a, b| {
            a.effective_time
                .cmp(&b.effective_time)
                .then_with(|| a.provenance.resource_id.cmp(&b.provenance.resource_id))
        })
}

fn extract_verified_lvef(chart: &CompiledChart) -> (Option<f64>, Vec<String>) {
    // 1. Check LOINC 10230-1 if present in lab_trends
    for trend in &chart.lab_trends {
        if trend.loinc.trim() == "10230-1"
            && let Some(pt) = &trend.latest_verified
        {
            return (Some(pt.value), vec![pt.provenance.citation_tag()]);
        }
    }
    // 2. Check verified active Condition text such as "Heart failure with reduced ejection fraction (LVEF 35%)"
    for cond in verified_active_conditions(chart) {
        let low = cond.display.to_lowercase();
        if let Some(idx) = low.find("lvef") {
            let tail = &low[idx + 4..];
            let digits: String = tail
                .chars()
                .skip_while(|c| !c.is_ascii_digit())
                .take_while(|c| c.is_ascii_digit() || *c == '.')
                .collect();
            if let Ok(val) = digits.parse::<f64>()
                && (5.0..=90.0).contains(&val)
            {
                return (Some(val), verified_cond_citations(cond));
            }
        }
    }
    (None, Vec::new())
}

fn med_daily_dose_mg(m: &CompiledMedication) -> Option<f64> {
    match (m.dose_mg, m.daily_frequency) {
        (Some(d), Some(f)) => Some((d * f * 10.0).round() / 10.0),
        (Some(d), None) => Some((d * 10.0).round() / 10.0),
        _ => None,
    }
}

/// Deterministically computes clinical risk calculators and adult immunization advisories
/// strictly from `ClinicianVerifiedEhr` facts inside an already-authorized `CompiledChart`.
pub fn compute_clinical_scores(
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
) -> ClinicalScoresResponse {
    let restricted_records_notice =
        if chart.completeness == ChartCompleteness::PartialRecordWithheld {
            Some(REDACTED_PRIVACY_NOTICE.to_string())
        } else {
            None
        };

    let has_unverified_lab = chart
        .contradiction_flags
        .iter()
        .any(|f| f.code == "UNVERIFIED_LAB_DIVERGENCE")
        || chart.lab_trends.iter().any(|t| {
            t.points
                .iter()
                .any(|p| !p.trust_tier.is_clinician_verified())
        });
    let has_unverified_cond = chart.conditions.iter().any(|c| {
        !c.provenances
            .iter()
            .any(|p| p.trust_tier.is_clinician_verified())
    });
    let has_unverified_imm = chart
        .immunizations
        .iter()
        .any(|i| !i.trust_tier.is_clinician_verified());
    let unverified_exclusions_note = if has_unverified_lab
        || has_unverified_cond
        || has_unverified_imm
    {
        Some(
                "Patient, device, or external-agent self-reported observations, conditions, and vaccines were excluded from calculator denominators and vaccine clearance; only ClinicianVerifiedEhr data is scored."
                    .to_string(),
            )
    } else {
        None
    };

    let v_conds = verified_active_conditions(chart);
    let find_conds = |pred: &dyn Fn(&str, &str) -> bool| -> Vec<&CompiledCondition> {
        v_conds
            .iter()
            .copied()
            .filter(|c| {
                let low = c.display.to_lowercase();
                let code = c.code.as_deref().unwrap_or("").trim();
                pred(&low, code)
            })
            .collect()
    };
    let conds_refs = |cs: &[&CompiledCondition]| -> Vec<String> {
        sorted_dedup(cs.iter().flat_map(|c| verified_cond_citations(c)).collect())
    };

    let afib_conds = find_conds(&|low, code| {
        low.contains("atrial fibrillation")
            || low.contains("afib")
            || low.contains("atrial flutter")
            || matches!(code, "49436004" | "5370000")
    });
    let hf_conds = find_conds(&|low, code| {
        low.contains("heart failure")
            || low.contains("hfref")
            || low.contains("reduced ejection")
            || low.contains("ischemic cardiomyopathy")
            || matches!(code, "703272007" | "84114007" | "42343007")
    });
    let htn_conds = find_conds(&|low, code| {
        (low.contains("hypertension") && !low.contains("pulmonary"))
            || matches!(code, "38341003" | "59621000")
    });
    let dm_conds = find_conds(&|low, code| {
        (low.contains("diabetes") && !low.contains("insipidus"))
            || matches!(code, "44054006" | "73211009" | "46635009")
    });
    let stroke_conds = find_conds(&|low, code| {
        low.contains("stroke")
            || low.contains("transient ischemic")
            || low.contains("tia")
            || low.contains("thromboembol")
            || low.contains("cerebrovascular accident")
            || matches!(code, "230690007" | "266257000")
    });
    let vasc_conds = find_conds(&|low, code| {
        low.contains("coronary")
            || low.contains("myocardial infarction")
            || low.contains("peripheral arter")
            || low.contains("aortic plaque")
            || low.contains("pci")
            || low.contains("stent")
            || matches!(code, "53741008" | "22298006" | "399211009")
    });

    let (verified_lvef, lvef_refs) = extract_verified_lvef(chart);

    // Inspect active medications & classes
    let mut has_antihypertensive_rx = false;
    let mut has_vka_rx = false;
    let mut has_doac_rx = false;
    let mut antiplatelet_or_nsaid_refs = Vec::new();
    for m in &chart.active_medications {
        let comps = lexicon.lookup_drug_components(m.rxnorm_code.as_deref(), &m.medication_name);
        for d in comps {
            for &cls in d.classes {
                if matches!(
                    cls,
                    DrugClass::AceInhibitor
                        | DrugClass::Arb
                        | DrugClass::CalciumChannelBlocker
                        | DrugClass::ThiazideDiuretic
                        | DrugClass::BetaBlocker
                ) {
                    has_antihypertensive_rx = true;
                }
                if cls == DrugClass::VitaminKAntagonist {
                    has_vka_rx = true;
                }
                if cls == DrugClass::Doac {
                    has_doac_rx = true;
                }
                if matches!(cls, DrugClass::Antiplatelet | DrugClass::Nsaid) {
                    antiplatelet_or_nsaid_refs
                        .extend(m.provenances.iter().map(|p| p.citation_tag()));
                }
            }
        }
    }
    let antiplatelet_or_nsaid_refs = sorted_dedup(antiplatelet_or_nsaid_refs);

    // ---- 1. CHA2DS2-VASc & 2024 ESC CHA2DS2-VA ----
    let c_present = !hf_conds.is_empty() || verified_lvef.is_some_and(|ef| ef <= 40.0);
    let mut c_refs = conds_refs(&hf_conds);
    c_refs.extend(lvef_refs.clone());
    let c_refs = sorted_dedup(c_refs);

    let h_present = !htn_conds.is_empty();
    let mut unscored_hints = Vec::new();
    if !h_present && !c_present && has_antihypertensive_rx {
        unscored_hints.push(
            "Active antihypertensive therapy without verified Hypertension Condition on problem list — confirm HTN history (+1 if documented)."
                .to_string(),
        );
    }

    let age = chart.safety_banner.age_years;
    let a2_pts = if age.is_some_and(|a| a >= 75.0) { 2 } else { 0 };
    let a1_pts = if age.is_some_and(|a| (65.0..75.0).contains(&a)) {
        1
    } else {
        0
    };
    let age_status = if age.is_some() { "present" } else { "unknown" };
    let d_present = !dm_conds.is_empty();
    let s2_present = !stroke_conds.is_empty();
    let v_present = !vasc_conds.is_empty();
    let is_female = chart.safety_banner.biological_sex == Some(BiologicalSex::Female);
    let sc_pts = if is_female { 1 } else { 0 };

    let cha2ds2_va_score = i32::from(c_present)
        + i32::from(h_present)
        + a2_pts
        + i32::from(d_present)
        + (if s2_present { 2 } else { 0 })
        + i32::from(v_present)
        + a1_pts;
    let cha2ds2_vasc_score = cha2ds2_va_score + sc_pts;

    let risk_tier = if cha2ds2_va_score >= 2 {
        "high"
    } else if cha2ds2_va_score == 1 {
        "moderate"
    } else {
        "low"
    }
    .to_string();

    let afib_applicable = !afib_conds.is_empty();
    let anticoagulation_recommendation = if !afib_applicable {
        format!(
            "Informational preview (no active verified AFib/flutter on problem list): CHA₂DS₂-VASc = {}, 2024 ESC CHA₂DS₂-VA = {}.",
            cha2ds2_vasc_score, cha2ds2_va_score
        )
    } else if cha2ds2_va_score >= 2 {
        format!(
            "Oral anticoagulation strongly recommended (2023 ACC/AHA Class 1; 2024 ESC CHA₂DS₂-VA = {} >= 2, CHA₂DS₂-VASc = {}); DOAC preferred over Warfarin unless contraindicated.",
            cha2ds2_va_score, cha2ds2_vasc_score
        )
    } else if cha2ds2_va_score == 1 {
        format!(
            "Oral anticoagulation should be considered (2023 ACC/AHA Class 2a; 2024 ESC CHA₂DS₂-VA = 1, CHA₂DS₂-VASc = {}).",
            cha2ds2_vasc_score
        )
    } else {
        "Low thromboembolic risk (CHA₂DS₂-VA = 0; female sex alone does not warrant oral anticoagulation)."
            .to_string()
    };

    let pat_ref = format!("Patient/{}", chart.patient_id);
    let cha_components = vec![
        ScoreComponent {
            label: "Congestive heart failure / LV dysfunction (C)".to_string(),
            points: i32::from(c_present),
            status: if c_present { "present" } else { "absent" }.to_string(),
            detail: verified_lvef.map(|ef| format!("Verified LVEF {:.0}%", ef)),
            evidence_refs: c_refs,
        },
        ScoreComponent {
            label: "Hypertension — verified Condition only (H)".to_string(),
            points: i32::from(h_present),
            status: if h_present { "present" } else { "absent" }.to_string(),
            detail: if !h_present && has_antihypertensive_rx {
                Some("Not inferred from antihypertensive medication alone".to_string())
            } else {
                None
            },
            evidence_refs: conds_refs(&htn_conds),
        },
        ScoreComponent {
            label: "Age >= 75 years (A₂)".to_string(),
            points: a2_pts,
            status: if a2_pts > 0 {
                "present"
            } else if age.is_some() {
                "absent"
            } else {
                age_status
            }
            .to_string(),
            detail: age.map(|a| format!("Verified age {:.1} years", a)),
            evidence_refs: if a2_pts > 0 {
                vec![pat_ref.clone()]
            } else {
                Vec::new()
            },
        },
        ScoreComponent {
            label: "Diabetes mellitus (D)".to_string(),
            points: i32::from(d_present),
            status: if d_present { "present" } else { "absent" }.to_string(),
            detail: None,
            evidence_refs: conds_refs(&dm_conds),
        },
        ScoreComponent {
            label: "Prior Stroke / TIA / Thromboembolism (S₂)".to_string(),
            points: if s2_present { 2 } else { 0 },
            status: if s2_present { "present" } else { "absent" }.to_string(),
            detail: None,
            evidence_refs: conds_refs(&stroke_conds),
        },
        ScoreComponent {
            label: "Vascular disease — CAD / MI / PAD (V)".to_string(),
            points: i32::from(v_present),
            status: if v_present { "present" } else { "absent" }.to_string(),
            detail: None,
            evidence_refs: conds_refs(&vasc_conds),
        },
        ScoreComponent {
            label: "Age 65–74 years (A)".to_string(),
            points: a1_pts,
            status: if a1_pts > 0 {
                "present"
            } else if age.is_some() {
                "absent"
            } else {
                "unknown"
            }
            .to_string(),
            detail: age.map(|a| format!("Verified age {:.1} years", a)),
            evidence_refs: if a1_pts > 0 {
                vec![pat_ref.clone()]
            } else {
                Vec::new()
            },
        },
        ScoreComponent {
            label: "Sex category — Female risk modifier (Sc; excluded in 2024 ESC CHA₂DS₂-VA)"
                .to_string(),
            points: sc_pts,
            status: if is_female {
                "present"
            } else if chart.safety_banner.biological_sex.is_some() {
                "absent"
            } else {
                "unknown"
            }
            .to_string(),
            detail: Some(
                "Included in 2023 ACC/AHA CHA₂DS₂-VASc; omitted in 2024 ESC sex-neutral CHA₂DS₂-VA"
                    .to_string(),
            ),
            evidence_refs: if is_female {
                vec![pat_ref.clone()]
            } else {
                Vec::new()
            },
        },
    ];

    let cha2ds2_vasc = Cha2ds2VascResult {
        applicable: afib_applicable,
        cha2ds2_vasc_score,
        cha2ds2_va_score,
        risk_tier,
        anticoagulation_recommendation,
        components: cha_components,
        unscored_hints,
    };

    // ---- 2. HAS-BLED (with unknown-component lower-bound reporting) ----
    let mut hb_components = Vec::new();
    let mut hb_unknowns = Vec::new();

    // H: Uncontrolled SBP > 160 mmHg
    if let Some(sbp_pt) = latest_verified_lab(chart, AnalyteKind::SystolicBp) {
        let high = sbp_pt.value > 160.0;
        hb_components.push(ScoreComponent {
            label: "Hypertension — uncontrolled SBP > 160 mmHg".to_string(),
            points: i32::from(high),
            status: if high { "present" } else { "absent" }.to_string(),
            detail: Some(format!("Latest verified SBP {:.0} mmHg", sbp_pt.value)),
            evidence_refs: vec![sbp_pt.provenance.citation_tag()],
        });
    } else {
        hb_unknowns.push("Uncontrolled SBP >160 mmHg (no verified clinic SBP)".to_string());
        hb_components.push(ScoreComponent {
            label: "Hypertension — uncontrolled SBP > 160 mmHg".to_string(),
            points: 0,
            status: "unknown".to_string(),
            detail: Some("No verified clinic SBP available".to_string()),
            evidence_refs: Vec::new(),
        });
    }

    // A (Renal): Dialysis, renal transplant, or SCr >= 2.26 mg/dL (200 umol/L)
    let dialysis_conds = find_conds(&|low, _| {
        low.contains("dialysis")
            || low.contains("end-stage renal")
            || low.contains("esrd")
            || low.contains("kidney transplant")
            || low.contains("renal transplant")
    });
    let scr_pt = latest_verified_lab(chart, AnalyteKind::Creatinine);
    if !dialysis_conds.is_empty() {
        hb_components.push(ScoreComponent {
            label: "Abnormal Renal Function (dialysis, transplant, or SCr >= 2.26 mg/dL)"
                .to_string(),
            points: 1,
            status: "present".to_string(),
            detail: Some("Dialysis / ESRD / renal transplant documented".to_string()),
            evidence_refs: conds_refs(&dialysis_conds),
        });
    } else if let Some(scr) = chart.safety_banner.verified_scr_mg_dl {
        let renal_hit = scr >= 2.26;
        let detail = if !renal_hit && chart.safety_banner.verified_egfr.is_some_and(|e| e < 60.0) {
            format!(
                "Verified SCr {:.2} mg/dL (< 2.26 mg/dL HAS-BLED threshold; scores 0 despite reduced eGFR)",
                scr
            )
        } else {
            format!("Verified SCr {:.2} mg/dL", scr)
        };
        hb_components.push(ScoreComponent {
            label: "Abnormal Renal Function (dialysis, transplant, or SCr >= 2.26 mg/dL)"
                .to_string(),
            points: i32::from(renal_hit),
            status: if renal_hit { "present" } else { "absent" }.to_string(),
            detail: Some(detail),
            evidence_refs: scr_pt
                .map(|p| vec![p.provenance.citation_tag()])
                .unwrap_or_default(),
        });
    } else {
        hb_unknowns.push("Abnormal renal function (no verified Serum Creatinine)".to_string());
        hb_components.push(ScoreComponent {
            label: "Abnormal Renal Function (dialysis, transplant, or SCr >= 2.26 mg/dL)"
                .to_string(),
            points: 0,
            status: "unknown".to_string(),
            detail: Some("Missing verified Serum Creatinine".to_string()),
            evidence_refs: Vec::new(),
        });
    }

    // A (Liver)
    let liver_hit = chart.safety_banner.hepatic_impairment_indicator;
    hb_components.push(ScoreComponent {
        label: "Abnormal Liver Function (cirrhosis or transaminases > 3x ULN / bilirubin > 2x ULN)"
            .to_string(),
        points: i32::from(liver_hit),
        status: if liver_hit { "present" } else { "absent" }.to_string(),
        detail: None,
        evidence_refs: Vec::new(),
    });

    // S: Stroke
    let prior_stroke_only = find_conds(&|low, code| {
        low.contains("stroke")
            || low.contains("cerebrovascular accident")
            || matches!(code, "230690007")
    });
    hb_components.push(ScoreComponent {
        label: "Prior Stroke".to_string(),
        points: i32::from(!prior_stroke_only.is_empty()),
        status: if !prior_stroke_only.is_empty() {
            "present"
        } else {
            "absent"
        }
        .to_string(),
        detail: None,
        evidence_refs: conds_refs(&prior_stroke_only),
    });

    // B: Bleeding history or predisposition
    let bleed_conds = find_conds(&|low, _| {
        low.contains("major bleed")
            || low.contains("gastrointestinal hemorrhage")
            || low.contains("gi bleed")
            || low.contains("intracranial hemorrhage")
            || low.contains("bleeding predisposition")
    });
    hb_components.push(ScoreComponent {
        label: "Prior Major Bleeding or Bleeding Predisposition".to_string(),
        points: i32::from(!bleed_conds.is_empty()),
        status: if !bleed_conds.is_empty() {
            "present"
        } else {
            "absent"
        }
        .to_string(),
        detail: None,
        evidence_refs: conds_refs(&bleed_conds),
    });

    // L: Labile INR (TTR < 60% on VKA)
    if has_vka_rx {
        let verified_inrs: Vec<&LabPoint> = chart
            .lab_trends
            .iter()
            .filter(|t| t.kind == AnalyteKind::Inr)
            .flat_map(|t| t.points.iter())
            .filter(|p| p.trust_tier.is_clinician_verified())
            .collect();
        if verified_inrs.len() < 3 {
            hb_unknowns.push("Labile INR (TTR <60% requires >=3 serial verified INRs)".to_string());
            hb_components.push(ScoreComponent {
                label: "Labile INR (TTR < 60% on Warfarin)".to_string(),
                points: 0,
                status: "unknown".to_string(),
                detail: Some(format!(
                    "Only {} verified INR observation(s) on file; single INR cannot establish TTR < 60%",
                    verified_inrs.len()
                )),
                evidence_refs: verified_inrs
                    .iter()
                    .map(|p| p.provenance.citation_tag())
                    .collect(),
            });
        } else {
            let in_range = verified_inrs
                .iter()
                .filter(|p| (2.0..=3.0).contains(&p.value))
                .count();
            let ttr = (in_range as f64) / (verified_inrs.len() as f64);
            let labile = ttr < 0.60;
            hb_components.push(ScoreComponent {
                label: "Labile INR (TTR < 60% on Warfarin)".to_string(),
                points: i32::from(labile),
                status: if labile { "present" } else { "absent" }.to_string(),
                detail: Some(format!(
                    "Point-in-range {:.0}% across {} verified INRs",
                    ttr * 100.0,
                    verified_inrs.len()
                )),
                evidence_refs: verified_inrs
                    .iter()
                    .map(|p| p.provenance.citation_tag())
                    .collect(),
            });
        }
    } else {
        hb_components.push(ScoreComponent {
            label: "Labile INR (TTR < 60% on Warfarin)".to_string(),
            points: 0,
            status: "absent".to_string(),
            detail: Some("Not on vitamin K antagonist therapy".to_string()),
            evidence_refs: Vec::new(),
        });
    }

    // E: Elderly > 65 years
    match age {
        Some(a) => {
            let elderly = a > 65.0;
            hb_components.push(ScoreComponent {
                label: "Elderly (Age > 65 years)".to_string(),
                points: i32::from(elderly),
                status: if elderly { "present" } else { "absent" }.to_string(),
                detail: Some(format!("Verified age {:.1} years", a)),
                evidence_refs: if elderly {
                    vec![pat_ref.clone()]
                } else {
                    Vec::new()
                },
            });
        }
        None => {
            hb_unknowns.push("Elderly >65 years (missing verified birthDate)".to_string());
            hb_components.push(ScoreComponent {
                label: "Elderly (Age > 65 years)".to_string(),
                points: 0,
                status: "unknown".to_string(),
                detail: None,
                evidence_refs: Vec::new(),
            });
        }
    }

    // D1: Concomitant antiplatelet or NSAID
    let drugs_hit = !antiplatelet_or_nsaid_refs.is_empty();
    hb_components.push(ScoreComponent {
        label: "Drugs — Concomitant Antiplatelet or NSAID".to_string(),
        points: i32::from(drugs_hit),
        status: if drugs_hit { "present" } else { "absent" }.to_string(),
        detail: None,
        evidence_refs: antiplatelet_or_nsaid_refs,
    });

    // D2: Alcohol excess (only if verified condition exists in authorized snapshot)
    let alc_conds = find_conds(&|low, _| {
        low.contains("alcohol use")
            || low.contains("alcohol abuse")
            || low.contains("alcohol dependence")
    });
    hb_components.push(ScoreComponent {
        label: "Alcohol Excess (>= 8 drinks/week or AUD)".to_string(),
        points: i32::from(!alc_conds.is_empty()),
        status: if !alc_conds.is_empty() {
            "present"
        } else {
            "absent"
        }
        .to_string(),
        detail: None,
        evidence_refs: conds_refs(&alc_conds),
    });

    let known_score: i32 = hb_components.iter().map(|c| c.points).sum();
    let max_possible_with_unknowns = known_score + (hb_unknowns.len() as i32);
    let has_bled = HasBledResult {
        applicable: afib_applicable || has_vka_rx || has_doac_rx,
        known_score,
        max_possible_with_unknowns,
        high_bleeding_risk: known_score >= 3,
        components: hb_components,
        unknown_components: hb_unknowns,
    };

    // ---- 3. KDIGO CKD Staging + Problem-List Discordance ----
    let verified_egfr = chart.safety_banner.verified_egfr;
    let g_stage = verified_egfr.map(|e| {
        if e >= 90.0 {
            "G1".to_string()
        } else if e >= 60.0 {
            "G2".to_string()
        } else if e >= 45.0 {
            "G3a".to_string()
        } else if e >= 30.0 {
            "G3b".to_string()
        } else if e >= 15.0 {
            "G4".to_string()
        } else {
            "G5".to_string()
        }
    });

    let verified_egfr_pts: Vec<&LabPoint> = chart
        .lab_trends
        .iter()
        .filter(|t| t.kind == AnalyteKind::Egfr)
        .flat_map(|t| t.points.iter())
        .filter(|p| p.trust_tier.is_clinician_verified())
        .collect();
    let low_egfr_pts: Vec<&LabPoint> = verified_egfr_pts
        .iter()
        .copied()
        .filter(|p| p.value < 60.0)
        .collect();
    let chronicity_confirmed = if low_egfr_pts.len() >= 2 {
        let min_t = low_egfr_pts.iter().map(|p| p.effective_time).min().unwrap();
        let max_t = low_egfr_pts.iter().map(|p| p.effective_time).max().unwrap();
        (max_t - min_t).num_days() >= 90
    } else {
        false
    };
    let chronicity_note = if chronicity_confirmed {
        "KDIGO >=90-day chronicity criterion confirmed across serial verified eGFR < 60 observations."
            .to_string()
    } else if low_egfr_pts.len() >= 2 {
        let min_t = low_egfr_pts.iter().map(|p| p.effective_time).min().unwrap();
        let max_t = low_egfr_pts.iter().map(|p| p.effective_time).max().unwrap();
        format!(
            "Serial verified eGFR < 60 observations span {} days (< 90-day KDIGO chronicity window); confirm persistence >= 3 months before restaging.",
            (max_t - min_t).num_days()
        )
    } else if verified_egfr.is_some_and(|e| e < 60.0) {
        "Single verified eGFR < 60 timepoint; KDIGO CKD staging requires >= 90 days of reduced eGFR or structural kidney damage."
            .to_string()
    } else {
        "No reduced eGFR (< 60 mL/min/1.73m²) chronicity signal.".to_string()
    };

    let uacr_pt = chart
        .lab_trends
        .iter()
        .filter(|t| matches!(t.loinc.trim(), "14959-1" | "9318-7"))
        .filter_map(|t| t.latest_verified.as_ref())
        .next();
    let a_stage = match uacr_pt {
        Some(pt) if pt.value < 30.0 => "A1".to_string(),
        Some(pt) if pt.value <= 300.0 => "A2".to_string(),
        Some(_) => "A3".to_string(),
        None => "A-unmeasured".to_string(),
    };

    let ckd_conds = find_conds(&|low, code| {
        low.contains("chronic kidney disease")
            || low.contains("ckd")
            || matches!(
                code,
                "709044004" | "700379002" | "431856006" | "431857002" | "433144002"
            )
    });
    let mut problem_list_discordance = None;
    if let (Some(g), Some(egfr_val)) = (&g_stage, verified_egfr) {
        for c in &ckd_conds {
            let low = c.display.to_lowercase();
            let code = c.code.as_deref().unwrap_or("").trim();
            if (low.contains("stage 3b")
                || low.contains("ckd 3b")
                || code == "700379002"
                || code == "431856006")
                && g == "G4"
            {
                problem_list_discordance = Some(format!(
                    "Latest verified eGFR is {:.0} mL/min/1.73m² (KDIGO G4, 15–29), whereas active problem list documents CKD Stage 3b — confirm >=3-month chronicity and update staging.",
                    egfr_val
                ));
                break;
            } else if (low.contains("stage 3a") || low.contains("ckd 3a")) && g != "G3a" {
                problem_list_discordance = Some(format!(
                    "Latest verified eGFR is {:.0} mL/min/1.73m² (KDIGO {}), whereas active problem list documents CKD Stage 3a.",
                    egfr_val, g
                ));
                break;
            }
        }
    }

    let mut kdigo_refs = conds_refs(&ckd_conds);
    kdigo_refs.extend(
        verified_egfr_pts
            .iter()
            .map(|p| p.provenance.citation_tag()),
    );
    if let Some(pt) = uacr_pt {
        kdigo_refs.push(pt.provenance.citation_tag());
    }
    let kdigo_ckd = KdigoCkdResult {
        g_stage,
        a_stage,
        verified_egfr,
        chronicity_confirmed,
        chronicity_note,
        problem_list_discordance,
        evidence_refs: sorted_dedup(kdigo_refs),
    };

    // ---- 4. Cockcroft-Gault CrCl vs CKD-EPI 2021 eGFR Divergence ----
    let verified_crcl = chart.safety_banner.verified_crcl;
    let weight_pt = latest_verified_lab(chart, AnalyteKind::Weight);
    let weight_basis = if chart.safety_banner.verified_weight_kg.is_some() {
        "verified_actual_body_weight_kg".to_string()
    } else {
        "missing_verified_weight".to_string()
    };
    let (divergence_ml_min, dosing_divergence_alert, renal_note) = match (verified_egfr, verified_crcl) {
        (Some(egfr), Some(crcl)) => {
            let diff = ((egfr - crcl).abs() * 10.0).round() / 10.0;
            let near_or_straddles = [25.0_f64, 30.0, 50.0].iter().any(|&th| {
                (egfr < th) != (crcl < th) || (egfr - th).abs() <= 3.0 || (crcl - th).abs() <= 3.0
            });
            let alert = diff >= 10.0 || (diff / egfr.max(1.0)) >= 0.15 || near_or_straddles;
            let note = if alert {
                format!(
                    "Race-free CKD-EPI 2021 eGFR ({:.1} mL/min/1.73m²) and actual-body-weight Cockcroft-Gault CrCl ({:.1} mL/min) sit near/straddle critical FDA renal dosing thresholds (25/30/50 mL/min): use CrCl for DOAC/antibiotic package-insert cutoffs and BSA-indexed eGFR for CKD/SGLT2i/Metformin rules.",
                    egfr, crcl
                )
            } else {
                format!(
                    "CKD-EPI 2021 eGFR ({:.1} mL/min/1.73m²) and Cockcroft-Gault CrCl ({:.1} mL/min) are concordant across renal dosing cutoffs.",
                    egfr, crcl
                )
            };
            (Some(diff), alert, note)
        }
        (Some(egfr), None) => (
            None,
            false,
            format!(
                "CKD-EPI 2021 eGFR is {:.1} mL/min/1.73m², but Cockcroft-Gault CrCl requires a fresh clinician-verified body weight.",
                egfr
            ),
        ),
        _ => (
            None,
            false,
            "Missing clinician-verified Serum Creatinine / eGFR; renal drug-dosing calculators unavailable."
                .to_string(),
        ),
    };
    let mut div_refs = Vec::new();
    if let Some(pt) = scr_pt {
        div_refs.push(pt.provenance.citation_tag());
    }
    if let Some(pt) = latest_verified_lab(chart, AnalyteKind::Egfr) {
        div_refs.push(pt.provenance.citation_tag());
    }
    if let Some(pt) = weight_pt {
        div_refs.push(pt.provenance.citation_tag());
    }
    let renal_divergence = RenalDosingDivergenceResult {
        ckd_epi_2021_egfr: verified_egfr,
        cockcroft_gault_crcl: verified_crcl,
        weight_basis,
        divergence_ml_min,
        dosing_divergence_alert,
        clinical_note: renal_note,
        evidence_refs: sorted_dedup(div_refs),
    };

    // ---- 5. 4-Pillar HFrEF GDMT Matrix ----
    let hfref_conds = find_conds(&|low, code| {
        low.contains("hfref") || low.contains("reduced ejection") || code == "703272007"
    });
    let hfref_applicable = !hfref_conds.is_empty() || verified_lvef.is_some_and(|ef| ef <= 40.0);
    let k_pt = latest_verified_lab(chart, AnalyteKind::Potassium);
    let sbp_pt = latest_verified_lab(chart, AnalyteKind::SystolicBp);

    // Pillar 1: ARNI / ACEi / ARB
    let mut p1_med: Option<&CompiledMedication> = None;
    let mut p1_target: Option<f64> = None;
    for m in &chart.active_medications {
        let comps = lexicon.lookup_drug_components(m.rxnorm_code.as_deref(), &m.medication_name);
        for d in comps {
            if d.classes.contains(&DrugClass::Arni) {
                p1_med = Some(m);
                p1_target = Some(400.0); // Sacubitril/Valsartan 97/103 mg (=200 mg) BID -> 400 mg/day
                break;
            }
            if d.classes.contains(&DrugClass::AceInhibitor) || d.classes.contains(&DrugClass::Arb) {
                p1_med = Some(m);
                p1_target = Some(match d.generic_name {
                    "lisinopril" | "enalapril" => 40.0,
                    "losartan" => 150.0,
                    "valsartan" => 320.0,
                    _ => 40.0,
                });
            }
        }
    }
    let p1_daily = p1_med.and_then(med_daily_dose_mg);
    let p1_at_target = match (p1_daily, p1_target) {
        (Some(cur), Some(tgt)) => cur >= tgt * 0.95,
        _ => false,
    };
    let p1_elig = if let Some(pt) = sbp_pt
        && pt.value < 95.0
    {
        format!(
            "Hold uptitration: verified SBP {:.0} mmHg < 95 mmHg",
            pt.value
        )
    } else if p1_med.is_some() && !p1_at_target {
        "Active below target dose; uptitrate toward target as SBP, K+, and renal function allow."
            .to_string()
    } else if p1_at_target {
        "At guideline target maintenance dose.".to_string()
    } else {
        "Eligible for ARNI (preferred) or ACEi/ARB initiation (ensure 36h washout from ACEi before ARNI)."
            .to_string()
    };

    // Pillar 2: Evidence-based Beta-Blocker ONLY (Carvedilol, Bisoprolol, Metoprolol Succinate)
    let mut p2_med: Option<&CompiledMedication> = None;
    let mut p2_target: Option<f64> = None;
    let mut has_non_evid_metoprolol_tartrate = false;
    for m in &chart.active_medications {
        let low = m.medication_name.to_lowercase();
        let rx = m.rxnorm_code.as_deref().unwrap_or("").trim();
        if rx == "20352" || low.contains("carvedilol") {
            p2_med = Some(m);
            p2_target = Some(50.0); // 25 mg BID
            break;
        } else if rx == "19484" || low.contains("bisoprolol") {
            p2_med = Some(m);
            p2_target = Some(10.0);
            break;
        } else if low.contains("metoprolol") {
            if low.contains("tartrate") {
                has_non_evid_metoprolol_tartrate = true;
            } else {
                p2_med = Some(m);
                p2_target = Some(200.0); // Metoprolol succinate XL 200 mg daily
                break;
            }
        }
    }
    let p2_daily = p2_med.and_then(med_daily_dose_mg);
    let p2_at_target = match (p2_daily, p2_target) {
        (Some(cur), Some(tgt)) => cur >= tgt * 0.95,
        _ => false,
    };
    let p2_elig = if has_non_evid_metoprolol_tartrate && p2_med.is_none() {
        "Metoprolol tartrate is NOT an evidence-based HFrEF beta-blocker; convert to Metoprolol Succinate, Carvedilol, or Bisoprolol."
            .to_string()
    } else if p2_med.is_some() && !p2_at_target {
        "Active below target dose; titrate every 2 weeks as HR and BP tolerate.".to_string()
    } else if p2_at_target {
        "At guideline target maintenance dose.".to_string()
    } else {
        "Initiate Carvedilol, Metoprolol Succinate, or Bisoprolol once euvolemic.".to_string()
    };

    // Pillar 3: MRA (Spironolactone / Eplerenone)
    let mut p3_med: Option<&CompiledMedication> = None;
    let mut p3_target: Option<f64> = None;
    for m in &chart.active_medications {
        let low = m.medication_name.to_lowercase();
        let rx = m.rxnorm_code.as_deref().unwrap_or("").trim();
        if rx == "9997" || low.contains("spironolactone") {
            p3_med = Some(m);
            p3_target = Some(25.0);
            break;
        } else if rx == "298869" || low.contains("eplerenone") {
            p3_med = Some(m);
            p3_target = Some(50.0);
            break;
        }
    }
    let p3_daily = p3_med.and_then(med_daily_dose_mg);
    let p3_at_target = match (p3_daily, p3_target) {
        (Some(cur), Some(tgt)) => cur >= tgt,
        _ => false,
    };
    let p3_elig = match (k_pt.map(|p| p.value), verified_egfr) {
        (Some(k), _) if k > 5.0 => format!(
            "Contraindicated for MRA initiation/uptitration: verified K+ {:.1} mmol/L > 5.0 mmol/L.",
            k
        ),
        (_, Some(e)) if e < 30.0 => format!(
            "Contraindicated for MRA initiation: verified eGFR {:.0} < 30 mL/min/1.73m².",
            e
        ),
        (Some(k), Some(e)) => format!(
            "Eligible (verified K+ {:.1} mmol/L <= 5.0, verified eGFR {:.0} >= 30 mL/min/1.73m²).",
            k, e
        ),
        _ => "Verify baseline K+ <= 5.0 mmol/L and eGFR >= 30 mL/min/1.73m² before MRA initiation."
            .to_string(),
    };

    // Pillar 4: SGLT2i (Empagliflozin / Dapagliflozin)
    let mut p4_med: Option<&CompiledMedication> = None;
    for m in &chart.active_medications {
        let comps = lexicon.lookup_drug_components(m.rxnorm_code.as_deref(), &m.medication_name);
        if comps
            .iter()
            .any(|d| d.classes.contains(&DrugClass::Sglt2Inhibitor))
        {
            p4_med = Some(m);
            break;
        }
    }
    let p4_daily = p4_med.and_then(med_daily_dose_mg);
    let p4_target = p4_med.map(|_| 10.0).or(Some(10.0));
    let p4_at_target = p4_daily.is_some_and(|d| d >= 10.0);
    let p4_elig = match verified_egfr {
        Some(e) if e >= 20.0 => format!(
            "Eligible (verified eGFR {:.0} >= 20 mL/min/1.73m² threshold for Empagliflozin/Dapagliflozin).",
            e
        ),
        Some(e) => format!(
            "Below initiation threshold (verified eGFR {:.0} < 20 mL/min/1.73m²).",
            e
        ),
        None => "Verify baseline eGFR >= 20 mL/min/1.73m² prior to initiation.".to_string(),
    };

    let med_refs = |opt: Option<&CompiledMedication>, extra: &[Option<&LabPoint>]| -> Vec<String> {
        let mut r = Vec::new();
        if let Some(m) = opt {
            r.extend(m.provenances.iter().map(|p| p.citation_tag()));
        }
        for pt in extra.iter().flatten() {
            r.push(pt.provenance.citation_tag());
        }
        sorted_dedup(r)
    };
    let egfr_pt_opt = latest_verified_lab(chart, AnalyteKind::Egfr);
    let pillars = vec![
        GdmtPillarStatus {
            pillar_id: "arni_acei_arb".to_string(),
            pillar_label: "ARNI / ACEi / ARB".to_string(),
            active: p1_med.is_some(),
            active_medication: p1_med.map(|m| m.medication_name.clone()),
            current_daily_dose_mg: p1_daily,
            target_daily_dose_mg: p1_target,
            at_target_dose: p1_at_target,
            eligibility_note: p1_elig,
            evidence_refs: med_refs(p1_med, &[sbp_pt]),
        },
        GdmtPillarStatus {
            pillar_id: "evidence_beta_blocker".to_string(),
            pillar_label: "Evidence-Based Beta-Blocker".to_string(),
            active: p2_med.is_some(),
            active_medication: p2_med.map(|m| m.medication_name.clone()),
            current_daily_dose_mg: p2_daily,
            target_daily_dose_mg: p2_target,
            at_target_dose: p2_at_target,
            eligibility_note: p2_elig,
            evidence_refs: med_refs(p2_med, &[]),
        },
        GdmtPillarStatus {
            pillar_id: "mra".to_string(),
            pillar_label: "Mineralocorticoid Receptor Antagonist (MRA)".to_string(),
            active: p3_med.is_some(),
            active_medication: p3_med.map(|m| m.medication_name.clone()),
            current_daily_dose_mg: p3_daily,
            target_daily_dose_mg: p3_target.or(Some(25.0)),
            at_target_dose: p3_at_target,
            eligibility_note: p3_elig,
            evidence_refs: med_refs(p3_med, &[k_pt, egfr_pt_opt]),
        },
        GdmtPillarStatus {
            pillar_id: "sglt2i".to_string(),
            pillar_label: "SGLT2 Inhibitor".to_string(),
            active: p4_med.is_some(),
            active_medication: p4_med.map(|m| m.medication_name.clone()),
            current_daily_dose_mg: p4_daily,
            target_daily_dose_mg: p4_target,
            at_target_dose: p4_at_target,
            eligibility_note: p4_elig,
            evidence_refs: med_refs(p4_med, &[egfr_pt_opt]),
        },
    ];
    let active_pillars = pillars.iter().filter(|p| p.active).count();
    let target_pillars = pillars
        .iter()
        .filter(|p| p.active && p.at_target_dose)
        .count();
    let hfref_summary = if hfref_applicable {
        format!(
            "{}/4 HFrEF GDMT pillars active ({}/4 at target dose){}.",
            active_pillars,
            target_pillars,
            verified_lvef
                .map(|ef| format!("; verified LVEF {:.0}%", ef))
                .unwrap_or_default()
        )
    } else {
        "No active verified HFrEF or LVEF <= 40% documented.".to_string()
    };
    let hfref_gdmt = HfrefGdmtResult {
        applicable: hfref_applicable,
        verified_lvef_percent: verified_lvef,
        active_pillars,
        total_pillars: 4,
        pillars,
        summary: hfref_summary,
    };

    // ---- 6. Adult Immunization Advisories (verified records only) ----
    let verified_imms: Vec<_> = chart
        .immunizations
        .iter()
        .filter(|i| i.trust_tier.is_clinician_verified() && i.status == "completed")
        .collect();
    let mut advisories = Vec::new();
    let is_senior = age.is_some_and(|a| a >= 65.0);

    // Influenza
    let flu_matches: Vec<_> = verified_imms
        .iter()
        .copied()
        .filter(|i| {
            let cvx = i.cvx_code.as_deref().unwrap_or("").trim();
            let low = i.vaccine_display.to_lowercase();
            matches!(cvx, "141" | "197" | "150" | "158" | "161" | "88" | "205")
                || low.contains("influenza")
                || low.contains("flu")
        })
        .collect();
    let fresh_flu = flu_matches.iter().copied().find(|i| {
        i.occurrence_time
            .is_some_and(|occ| (chart.as_of - occ).num_days() <= 365)
    });
    let (pref_flu_cvx, pref_flu_disp) = if is_senior {
        ("197", "Influenza, high-dose seasonal")
    } else {
        ("141", "Influenza, seasonal, injectable")
    };
    if let Some(f) = fresh_flu {
        advisories.push(ImmunizationAdvisory {
            advisory_id: "adv-influenza-seasonal".to_string(),
            vaccine_group: "Seasonal Influenza".to_string(),
            status: "up_to_date".to_string(),
            headline: format!(
                "Seasonal influenza vaccine up to date ({})",
                f.vaccine_display
            ),
            guideline_source: "CDC ACIP 2024–2025 Adult Seasonal Influenza Schedule".to_string(),
            recommended_cvx: None,
            recommended_display: None,
            evidence_refs: vec![f.provenance.citation_tag()],
        });
    } else {
        advisories.push(ImmunizationAdvisory {
            advisory_id: "adv-influenza-seasonal".to_string(),
            vaccine_group: "Seasonal Influenza".to_string(),
            status: "due".to_string(),
            headline: if is_senior {
                "Annual high-dose or adjuvanted influenza vaccine due (no verified dose within 365 days)"
                    .to_string()
            } else {
                "Annual seasonal influenza vaccine due (no verified dose within 365 days)"
                    .to_string()
            },
            guideline_source: "CDC ACIP 2024–2025 Adult Seasonal Influenza Schedule".to_string(),
            recommended_cvx: Some(pref_flu_cvx.to_string()),
            recommended_display: Some(pref_flu_disp.to_string()),
            evidence_refs: flu_matches
                .first()
                .map(|i| vec![i.provenance.citation_tag()])
                .unwrap_or_default(),
        });
    }

    // Pneumococcal & Zoster advisories for adults >= 50
    if age.is_some_and(|a| a >= 50.0) {
        let pcv20_or_21 = verified_imms.iter().copied().find(|i| {
            let cvx = i.cvx_code.as_deref().unwrap_or("").trim();
            let low = i.vaccine_display.to_lowercase();
            matches!(cvx, "216" | "327")
                || low.contains("pcv20")
                || low.contains("pcv21")
                || low.contains("prevnar 20")
                || low.contains("capvaxive")
        });
        let pcv15 = verified_imms.iter().copied().find(|i| {
            i.cvx_code.as_deref().unwrap_or("").trim() == "215"
                || i.vaccine_display.to_lowercase().contains("pcv15")
        });
        let ppsv23 = verified_imms.iter().copied().find(|i| {
            i.cvx_code.as_deref().unwrap_or("").trim() == "33"
                || i.vaccine_display.to_lowercase().contains("ppsv23")
                || i.vaccine_display.to_lowercase().contains("pneumovax")
        });

        if let Some(done) = pcv20_or_21 {
            advisories.push(ImmunizationAdvisory {
                advisory_id: "adv-pneumococcal-acip".to_string(),
                vaccine_group: "Pneumococcal Conjugate (PCV20 / PCV21)".to_string(),
                status: "up_to_date".to_string(),
                headline: format!(
                    "Pneumococcal conjugate series complete ({})",
                    done.vaccine_display
                ),
                guideline_source: "CDC ACIP Oct 2024 Adult Pneumococcal Recommendation (Age >= 50)"
                    .to_string(),
                recommended_cvx: None,
                recommended_display: None,
                evidence_refs: vec![done.provenance.citation_tag()],
            });
        } else if let (Some(p15), Some(p23)) = (pcv15, ppsv23) {
            advisories.push(ImmunizationAdvisory {
                advisory_id: "adv-pneumococcal-acip".to_string(),
                vaccine_group: "Pneumococcal Conjugate (PCV20 / PCV21)".to_string(),
                status: "up_to_date".to_string(),
                headline: "Pneumococcal series complete via PCV15 + PPSV23".to_string(),
                guideline_source: "CDC ACIP Oct 2024 Adult Pneumococcal Recommendation (Age >= 50)"
                    .to_string(),
                recommended_cvx: None,
                recommended_display: None,
                evidence_refs: sorted_dedup(vec![
                    p15.provenance.citation_tag(),
                    p23.provenance.citation_tag(),
                ]),
            });
        } else if let Some(partial) = ppsv23.or(pcv15) {
            advisories.push(ImmunizationAdvisory {
                advisory_id: "adv-pneumococcal-acip".to_string(),
                vaccine_group: "Pneumococcal Conjugate (PCV20 / PCV21)".to_string(),
                status: "series_incomplete".to_string(),
                headline: format!(
                    "Pneumococcal series incomplete ({} alone requires PCV20/PCV21 follow-up >= 1 year later)",
                    partial.vaccine_display
                ),
                guideline_source: "CDC ACIP Oct 2024 Adult Pneumococcal Recommendation (Age >= 50)"
                    .to_string(),
                recommended_cvx: Some("216".to_string()),
                recommended_display: Some("Pneumococcal conjugate PCV20".to_string()),
                evidence_refs: vec![partial.provenance.citation_tag()],
            });
        } else {
            advisories.push(ImmunizationAdvisory {
                advisory_id: "adv-pneumococcal-acip".to_string(),
                vaccine_group: "Pneumococcal Conjugate (PCV20 / PCV21)".to_string(),
                status: "due".to_string(),
                headline: "Single-dose PCV20 or PCV21 recommended for adults >= 50".to_string(),
                guideline_source: "CDC ACIP Oct 2024 Adult Pneumococcal Recommendation (Age >= 50)"
                    .to_string(),
                recommended_cvx: Some("216".to_string()),
                recommended_display: Some("Pneumococcal conjugate PCV20".to_string()),
                evidence_refs: Vec::new(),
            });
        }

        let zoster_doses: Vec<_> = verified_imms
            .iter()
            .copied()
            .filter(|i| {
                let cvx = i.cvx_code.as_deref().unwrap_or("").trim();
                let low = i.vaccine_display.to_lowercase();
                cvx == "187" || low.contains("zoster") || low.contains("shingrix")
            })
            .collect();
        let (z_status, z_headline, z_cvx, z_disp) = if zoster_doses.len() >= 2 {
            (
                "up_to_date",
                "Recombinant zoster (Shingrix) 2-dose series complete".to_string(),
                None,
                None,
            )
        } else if zoster_doses.len() == 1 {
            (
                "series_incomplete",
                "Recombinant zoster (Shingrix) dose 2 of 2 due (2–6 months after dose 1)"
                    .to_string(),
                Some("187".to_string()),
                Some("Recombinant zoster vaccine (RZV / Shingrix)".to_string()),
            )
        } else {
            (
                "due",
                "2-dose Recombinant Zoster (Shingrix) series recommended for adults >= 50"
                    .to_string(),
                Some("187".to_string()),
                Some("Recombinant zoster vaccine (RZV / Shingrix)".to_string()),
            )
        };
        advisories.push(ImmunizationAdvisory {
            advisory_id: "adv-zoster-shingrix".to_string(),
            vaccine_group: "Recombinant Zoster (Shingrix)".to_string(),
            status: z_status.to_string(),
            headline: z_headline,
            guideline_source: "CDC ACIP Adult Zoster Recommendation (Age >= 50)".to_string(),
            recommended_cvx: z_cvx,
            recommended_display: z_disp,
            evidence_refs: zoster_doses
                .iter()
                .map(|i| i.provenance.citation_tag())
                .collect(),
        });
    }

    ClinicalScoresResponse {
        patient_id: chart.patient_id.clone(),
        as_of: chart.as_of,
        completeness: chart.completeness.clone(),
        restricted_records_notice,
        verified_inputs_only: true,
        unverified_exclusions_note,
        cha2ds2_vasc,
        has_bled,
        kdigo_ckd,
        renal_divergence,
        hfref_gdmt,
        immunization_advisories: advisories,
    }
}

// ============================================================================
// §1.4.B Deterministic E/M MDM, ICD-10-CM Mapping & Prior Auth Readiness
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdmElementAssessment {
    pub element: String, // "problems_addressed" | "data_reviewed_and_ordered" | "risk_of_complications"
    pub level: String,   // "minimal_or_low" | "low" | "moderate" | "high"
    pub rationale: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MdmLevelPreview {
    pub suggested_cpt: String,  // "99212" | "99213" | "99214" | "99215"
    pub mdm_complexity: String, // "straightforward" | "low" | "moderate" | "high"
    pub time_alternative_threshold: String,
    pub g2211_complexity_eligible: bool,
    pub g2211_rationale: String,
    pub compliance_disclaimer: String,
    pub elements: Vec<MdmElementAssessment>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappedIcd10Diagnosis {
    pub condition_display: String,
    pub snomed_code: Option<String>,
    pub icd10_code: String,
    pub icd10_description: String,
    pub mapping_rule: String,
    pub part2_tpo_consent_required: bool,
    pub coding_warning: Option<String>,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorAuthCriterion {
    pub label: String,
    pub satisfied: bool,
    pub detail: String,
    pub evidence_refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PriorAuthPacket {
    pub packet_id: String,
    pub medication_or_service: String,
    pub rxnorm_or_code: String,
    pub indication_icd10: Vec<String>,
    pub readiness_status: String, // "ready" | "action_required"
    pub clinical_justification: String,
    pub criteria: Vec<PriorAuthCriterion>,
    pub missing_actions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodingPreviewResponse {
    pub patient_id: String,
    pub generated_at: DateTime<Utc>,
    pub completeness: ChartCompleteness,
    pub non_billing_attestation_notice: String,
    pub mdm: MdmLevelPreview,
    pub diagnoses: Vec<MappedIcd10Diagnosis>,
    pub status_z_codes: Vec<MappedIcd10Diagnosis>,
    pub prior_auth_packets: Vec<PriorAuthPacket>,
}

fn rank_to_level_str(rank: u8) -> &'static str {
    match rank {
        4 => "high",
        3 => "moderate",
        2 => "low",
        _ => "minimal_or_low",
    }
}

/// Computes deterministic 2021+ AMA Outpatient E/M MDM preview, rule-aware SNOMED-to-ICD-10-CM
/// diagnoses (with 42 CFR Part 2 TPO consent protection), and structured Prior Auth packets.
pub fn compute_coding_preview(
    chart: &CompiledChart,
    active_proposals_count: usize,
    high_risk_safety_findings: usize,
) -> CodingPreviewResponse {
    let lex = ClinicalLexicon::default();
    let v_conds = verified_active_conditions(chart);
    let verified_egfr = chart.safety_banner.verified_egfr;
    let k_pt = latest_verified_lab(chart, AnalyteKind::Potassium);
    let inr_pt = latest_verified_lab(chart, AnalyteKind::Inr);
    let scr_pt = latest_verified_lab(chart, AnalyteKind::Creatinine);
    let wt_pt = latest_verified_lab(chart, AnalyteKind::Weight);

    // 1. Element 1: Number and Complexity of Problems Addressed
    let severe_progression = verified_egfr.is_some_and(|e| e < 30.0)
        || k_pt.is_some_and(|p| p.value >= 5.2)
        || high_risk_safety_findings > 0;
    let mut prob_refs: Vec<String> = v_conds
        .iter()
        .flat_map(|c| verified_cond_citations(c))
        .collect();
    if let Some(pt) = latest_verified_lab(chart, AnalyteKind::Egfr)
        && verified_egfr.is_some_and(|e| e < 30.0)
    {
        prob_refs.push(pt.provenance.citation_tag());
    }
    if let Some(pt) = k_pt
        && pt.value >= 5.2
    {
        prob_refs.push(pt.provenance.citation_tag());
    }
    let (prob_rank, prob_rationale) = if v_conds.len() >= 2 && severe_progression {
        (
            4u8,
            format!(
                "{} verified active chronic conditions with severe progression or high-risk drug-safety hazard requiring active intervention.",
                v_conds.len()
            ),
        )
    } else if v_conds.len() >= 2 || (v_conds.len() == 1 && severe_progression) {
        (
            3u8,
            format!(
                "{} verified active chronic conditions addressed during longitudinal outpatient management.",
                v_conds.len()
            ),
        )
    } else if v_conds.len() == 1 {
        (
            2u8,
            "1 stable verified chronic illness addressed.".to_string(),
        )
    } else {
        (
            1u8,
            "Minimal/self-limited problem count in verified problem list.".to_string(),
        )
    };

    // 2. Element 2: Amount and/or Complexity of Data to be Reviewed and Analyzed (deduplicating ordered vs reviewed)
    let mut unique_data_keys = std::collections::BTreeSet::new();
    let mut data_refs = Vec::new();
    for t in &chart.lab_trends {
        if let Some(pt) = &t.latest_verified {
            unique_data_keys.insert(format!("loinc:{}", t.loinc));
            data_refs.push(pt.provenance.citation_tag());
        }
    }
    for p in &chart.pgx_markers {
        if p.trust_tier.is_clinician_verified() {
            unique_data_keys.insert(format!("loinc:{}", p.loinc.as_deref().unwrap_or(&p.gene)));
            data_refs.push(p.provenance.citation_tag());
        }
    }
    for sr in &chart.service_requests {
        if sr.status == "active" {
            let key = sr
                .code
                .as_deref()
                .map(|c| format!("loinc:{}", c))
                .unwrap_or_else(|| format!("order:{}", sr.display.to_lowercase()));
            unique_data_keys.insert(key);
            data_refs.push(sr.provenance.citation_tag());
        }
    }
    let external_or_consult_docs = chart
        .documents
        .iter()
        .filter(|d| {
            let low = d.title.to_lowercase();
            low.contains("consult") || d.provenance.source_system != "nextehr-clinician-entry"
        })
        .count();
    for d in &chart.documents {
        data_refs.push(d.provenance.citation_tag());
    }
    let total_data_units = unique_data_keys.len() + external_or_consult_docs;
    let (data_rank, data_rationale) = if total_data_units >= 6 && external_or_consult_docs >= 1 {
        (
            4u8,
            format!(
                "{} deduplicated unique test/order data points plus {} external/consult document(s) reviewed.",
                unique_data_keys.len(),
                external_or_consult_docs
            ),
        )
    } else if total_data_units >= 4
        || (unique_data_keys.len() >= 3
            && (!chart.service_requests.is_empty() || external_or_consult_docs >= 1))
    {
        (
            3u8,
            format!(
                "{} unique verified tests/orders reviewed or ordered (deduplicated per AMA rule) plus {} clinical document(s).",
                unique_data_keys.len(),
                external_or_consult_docs
            ),
        )
    } else if total_data_units >= 2 {
        (
            2u8,
            format!(
                "{} unique verified test/order items reviewed.",
                total_data_keys_or(total_data_units)
            ),
        )
    } else {
        (
            1u8,
            "Minimal verified lab/order data points in snapshot.".to_string(),
        )
    };

    // 3. Element 3: Risk of Complications and/or Morbidity or Mortality of Patient Management
    let mut has_warfarin = false;
    let mut has_anticoag = false;
    let mut warfarin_refs = Vec::new();
    let mut all_active_med_refs = Vec::new();
    let mut has_part2_buprenorphine = false;
    let mut part2_refs = Vec::new();
    for m in &chart.active_medications {
        all_active_med_refs.extend(m.provenances.iter().map(|p| p.citation_tag()));
        let comps = lex.lookup_drug_components(m.rxnorm_code.as_deref(), &m.medication_name);
        for d in comps {
            if d.classes.contains(&DrugClass::VitaminKAntagonist) {
                has_warfarin = true;
                has_anticoag = true;
                warfarin_refs.extend(m.provenances.iter().map(|p| p.citation_tag()));
            }
            if d.classes.contains(&DrugClass::Doac) {
                has_anticoag = true;
                warfarin_refs.extend(m.provenances.iter().map(|p| p.citation_tag()));
            }
            if d.classes.contains(&DrugClass::OpioidPartialAgonistSud)
                || m.medication_name.to_lowercase().contains("buprenorphine")
            {
                has_part2_buprenorphine = true;
                part2_refs.extend(m.provenances.iter().map(|p| p.citation_tag()));
            }
        }
    }
    for d in &chart.documents {
        let low = d.title.to_lowercase();
        if low.contains("part 2") || low.contains("sud") {
            part2_refs.push(d.provenance.citation_tag());
        }
    }

    let intensive_toxicity_monitoring = (has_warfarin && inr_pt.is_some())
        || (high_risk_safety_findings > 0 && !chart.active_medications.is_empty());
    let (risk_rank, risk_rationale, risk_refs) = if intensive_toxicity_monitoring {
        let mut r = warfarin_refs.clone();
        if let Some(pt) = inr_pt {
            r.push(pt.provenance.citation_tag());
        }
        if r.is_empty() {
            r = all_active_med_refs.clone();
        }
        (
            4u8,
            "Parenteral/high-risk drug therapy requiring intensive monitoring for toxicity or active Block safety intervention verified in chart."
                .to_string(),
            sorted_dedup(r),
        )
    } else if (!chart.active_medications.is_empty() && active_proposals_count > 0)
        || chart.active_medications.len() >= 2
    {
        (
            3u8,
            format!(
                "Prescription drug management across {} active medication regimen(s).",
                chart.active_medications.len()
            ),
            sorted_dedup(all_active_med_refs),
        )
    } else {
        (
            2u8,
            "Low management risk (no active multi-drug prescription adjustment or toxicity monitoring)."
                .to_string(),
            Vec::new(),
        )
    };

    // Deterministic 2-of-3 AMA Outpatient MDM Matrix
    let mut ranks = [prob_rank, data_rank, risk_rank];
    ranks.sort_unstable_by(|a, b| b.cmp(a));
    let winning_rank = ranks[1];
    let (suggested_cpt, mdm_complexity, time_threshold) = match winning_rank {
        4 => (
            "99215",
            "high",
            "40–54 min total clinician time on date of encounter (99215; new patient 99205: 60–74 min)",
        ),
        3 => (
            "99214",
            "moderate",
            "30–39 min total clinician time on date of encounter (99214; new patient 99204: 45–59 min)",
        ),
        2 => (
            "99213",
            "low",
            "20–29 min total clinician time on date of encounter (99213; new patient 99203: 30–44 min)",
        ),
        _ => (
            "99212",
            "straightforward",
            "10–19 min total clinician time on date of encounter (99212; new patient 99202: 15–29 min)",
        ),
    };

    let g2211_eligible = !v_conds.is_empty();
    let g2211_rationale = if g2211_eligible {
        "Potentially eligible for HCPCS +G2211 longitudinal visit complexity add-on when serving as the continuing focal point for serious/chronic condition care."
            .to_string()
    } else {
        "G2211 add-on requires longitudinal focal-point care or a single serious/complex condition."
            .to_string()
    };

    let mdm = MdmLevelPreview {
        suggested_cpt: suggested_cpt.to_string(),
        mdm_complexity: mdm_complexity.to_string(),
        time_alternative_threshold: time_threshold.to_string(),
        g2211_complexity_eligible: g2211_eligible,
        g2211_rationale,
        compliance_disclaimer: "Documentation Decision Support Preview ONLY (2021+ AMA Outpatient E/M MDM 2-of-3 Matrix & 2024+ CMS time thresholds). Never auto-submitted to billing; attending clinician must attest encounter-specific medical necessity."
            .to_string(),
        elements: vec![
            MdmElementAssessment {
                element: "problems_addressed".to_string(),
                level: rank_to_level_str(prob_rank).to_string(),
                rationale: prob_rationale,
                evidence_refs: sorted_dedup(prob_refs),
            },
            MdmElementAssessment {
                element: "data_reviewed_and_ordered".to_string(),
                level: rank_to_level_str(data_rank).to_string(),
                rationale: data_rationale,
                evidence_refs: sorted_dedup(data_refs),
            },
            MdmElementAssessment {
                element: "risk_of_complications".to_string(),
                level: rank_to_level_str(risk_rank).to_string(),
                rationale: risk_rationale,
                evidence_refs: risk_refs,
            },
        ],
    };

    // ---- Rule-Aware SNOMED -> ICD-10-CM Mapping ----
    let has_ckd = v_conds.iter().any(|c| {
        let low = c.display.to_lowercase();
        let code = c.code.as_deref().unwrap_or("").trim();
        low.contains("chronic kidney disease")
            || low.contains("ckd")
            || matches!(
                code,
                "709044004" | "700379002" | "431856006" | "431857002" | "433144002"
            )
    }) || verified_egfr.is_some_and(|e| e < 60.0);

    let mut diagnoses = Vec::new();
    let mut has_oud_condition = false;
    let mut has_cad_pci = false;
    let mut cad_refs = Vec::new();
    let mut hfref_present = false;
    let mut hfref_refs = Vec::new();
    let mut afib_present = false;
    let mut afib_refs = Vec::new();

    for cond in &v_conds {
        let low = cond.display.to_lowercase();
        let code = cond.code.as_deref().map(str::trim);
        let refs = verified_cond_citations(cond);

        if (low.contains("diabetes") && !low.contains("insipidus"))
            || matches!(code, Some("44054006" | "73211009"))
        {
            if has_ckd {
                diagnoses.push(MappedIcd10Diagnosis {
                    condition_display: cond.display.clone(),
                    snomed_code: cond.code.clone(),
                    icd10_code: "E11.22".to_string(),
                    icd10_description:
                        "Type 2 diabetes mellitus with diabetic chronic kidney disease".to_string(),
                    mapping_rule:
                        "ICD-10-CM 'with' convention: T2DM + co-existing verified CKD -> E11.22 (pair with N18.x stage code)"
                            .to_string(),
                    part2_tpo_consent_required: false,
                    coding_warning: None,
                    evidence_refs: refs,
                });
            } else {
                diagnoses.push(MappedIcd10Diagnosis {
                    condition_display: cond.display.clone(),
                    snomed_code: cond.code.clone(),
                    icd10_code: "E11.9".to_string(),
                    icd10_description: "Type 2 diabetes mellitus without complications".to_string(),
                    mapping_rule: "Direct SNOMED 44054006 -> E11.9 (no co-existing CKD)"
                        .to_string(),
                    part2_tpo_consent_required: false,
                    coding_warning: None,
                    evidence_refs: refs,
                });
            }
        } else if low.contains("stage 3b")
            || low.contains("ckd 3b")
            || matches!(code, Some("700379002" | "431856006"))
        {
            let warn = if let Some(e) = verified_egfr
                && e < 30.0
            {
                Some(format!(
                    "Latest verified eGFR is {:.0} mL/min/1.73m² (< 30, KDIGO G4); confirm >=3-month chronicity before updating N18.32 to N18.4 (Stage 4 CKD).",
                    e
                ))
            } else {
                None
            };
            diagnoses.push(MappedIcd10Diagnosis {
                condition_display: cond.display.clone(),
                snomed_code: cond.code.clone(),
                icd10_code: "N18.32".to_string(),
                icd10_description: "Chronic kidney disease, stage 3b".to_string(),
                mapping_rule: "SNOMED CKD Stage 3b -> N18.32".to_string(),
                part2_tpo_consent_required: false,
                coding_warning: warn,
                evidence_refs: refs,
            });
        } else if low.contains("stage 4") || matches!(code, Some("431857002")) {
            diagnoses.push(MappedIcd10Diagnosis {
                condition_display: cond.display.clone(),
                snomed_code: cond.code.clone(),
                icd10_code: "N18.4".to_string(),
                icd10_description: "Chronic kidney disease, stage 4 (severe)".to_string(),
                mapping_rule: "SNOMED 431857002 -> N18.4".to_string(),
                part2_tpo_consent_required: false,
                coding_warning: None,
                evidence_refs: refs,
            });
        } else if low.contains("chronic kidney disease") || matches!(code, Some("709044004")) {
            diagnoses.push(MappedIcd10Diagnosis {
                condition_display: cond.display.clone(),
                snomed_code: cond.code.clone(),
                icd10_code: "N18.9".to_string(),
                icd10_description: "Chronic kidney disease, unspecified".to_string(),
                mapping_rule: "SNOMED 709044004 -> N18.9".to_string(),
                part2_tpo_consent_required: false,
                coding_warning: None,
                evidence_refs: refs,
            });
        } else if low.contains("atrial fibrillation")
            || low.contains("afib")
            || matches!(code, Some("49436004"))
        {
            afib_present = true;
            afib_refs = refs.clone();
            diagnoses.push(MappedIcd10Diagnosis {
                condition_display: cond.display.clone(),
                snomed_code: cond.code.clone(),
                icd10_code: "I48.91".to_string(),
                icd10_description: "Unspecified atrial fibrillation".to_string(),
                mapping_rule: "SNOMED 49436004 -> I48.91".to_string(),
                part2_tpo_consent_required: false,
                coding_warning: None,
                evidence_refs: refs,
            });
        } else if low.contains("hypertension") || matches!(code, Some("59621000" | "38341003")) {
            let (icd, desc, rule) = if has_ckd {
                (
                    "I12.9",
                    "Hypertensive chronic kidney disease with stage 1 through stage 4 chronic kidney disease, or unspecified chronic kidney disease",
                    "ICD-10-CM causal presumption: Essential HTN + verified CKD -> I12.9",
                )
            } else {
                (
                    "I10",
                    "Essential (primary) hypertension",
                    "SNOMED 59621000 / Essential hypertension -> I10",
                )
            };
            diagnoses.push(MappedIcd10Diagnosis {
                condition_display: cond.display.clone(),
                snomed_code: cond.code.clone(),
                icd10_code: icd.to_string(),
                icd10_description: desc.to_string(),
                mapping_rule: rule.to_string(),
                part2_tpo_consent_required: false,
                coding_warning: None,
                evidence_refs: refs,
            });
        } else if low.contains("reduced ejection")
            || low.contains("hfref")
            || matches!(code, Some("703272007"))
        {
            hfref_present = true;
            hfref_refs = refs.clone();
            diagnoses.push(MappedIcd10Diagnosis {
                condition_display: cond.display.clone(),
                snomed_code: cond.code.clone(),
                icd10_code: "I50.22".to_string(),
                icd10_description: "Chronic systolic (congestive) heart failure".to_string(),
                mapping_rule: "SNOMED 703272007 (HFrEF) -> I50.22".to_string(),
                part2_tpo_consent_required: false,
                coding_warning: None,
                evidence_refs: refs,
            });
        } else if low.contains("coronary") || matches!(code, Some("53741008")) {
            if low.contains("pci") || low.contains("stent") || low.contains("angioplasty") {
                has_cad_pci = true;
            }
            cad_refs = refs.clone();
            diagnoses.push(MappedIcd10Diagnosis {
                condition_display: cond.display.clone(),
                snomed_code: cond.code.clone(),
                icd10_code: "I25.10".to_string(),
                icd10_description:
                    "Atherosclerotic heart disease of native coronary artery without angina pectoris"
                        .to_string(),
                mapping_rule: "SNOMED 53741008 -> I25.10".to_string(),
                part2_tpo_consent_required: false,
                coding_warning: None,
                evidence_refs: refs,
            });
        } else if low.contains("gout") || matches!(code, Some("90560007")) {
            diagnoses.push(MappedIcd10Diagnosis {
                condition_display: cond.display.clone(),
                snomed_code: cond.code.clone(),
                icd10_code: "M10.9".to_string(),
                icd10_description: "Idiopathic gout, unspecified site".to_string(),
                mapping_rule: "SNOMED 90560007 -> M10.9".to_string(),
                part2_tpo_consent_required: false,
                coding_warning: None,
                evidence_refs: refs,
            });
        } else if low.contains("opioid") || low.contains("substance use") {
            has_oud_condition = true;
            diagnoses.push(MappedIcd10Diagnosis {
                condition_display: cond.display.clone(),
                snomed_code: cond.code.clone(),
                icd10_code: "F11.20".to_string(),
                icd10_description: "Opioid dependence, uncomplicated".to_string(),
                mapping_rule: "42 CFR Part 2 SUD diagnosis -> F11.20 (TPO consent gated)"
                    .to_string(),
                part2_tpo_consent_required: true,
                coding_warning: Some(
                    "42 CFR Part 2 Protected Record (Feb 16, 2026 Final Rule): Do NOT include F11.20 on outbound payer claims without written Part 2 TPO consent and accompanying redisclosure notice."
                        .to_string(),
                ),
                evidence_refs: refs,
            });
        }
    }

    if !has_oud_condition && has_part2_buprenorphine {
        diagnoses.push(MappedIcd10Diagnosis {
            condition_display:
                "Opioid use disorder maintenance therapy (42 CFR Part 2 segmented record)"
                    .to_string(),
            snomed_code: Some("5602001".to_string()),
            icd10_code: "F11.20".to_string(),
            icd10_description: "Opioid dependence, uncomplicated".to_string(),
            mapping_rule:
                "Active 42 CFR Part 2 Buprenorphine / SUD maintenance record -> F11.20 (TPO consent gated)"
                    .to_string(),
            part2_tpo_consent_required: true,
            coding_warning: Some(
                "42 CFR Part 2 Protected Record (Feb 16, 2026 Final Rule): Do NOT include F11.20 on outbound payer claims without written Part 2 TPO consent and accompanying redisclosure notice."
                    .to_string(),
            ),
            evidence_refs: sorted_dedup(part2_refs),
        });
    }

    // ---- Status Z-Codes (never fabricate an ICD-10 code for CYP2C19) ----
    let mut status_z_codes = Vec::new();
    if has_anticoag {
        status_z_codes.push(MappedIcd10Diagnosis {
            condition_display: "Long-term current use of oral anticoagulant".to_string(),
            snomed_code: None,
            icd10_code: "Z79.01".to_string(),
            icd10_description: "Long term (current) use of anticoagulants".to_string(),
            mapping_rule: "Active Warfarin / DOAC therapy -> Z79.01".to_string(),
            part2_tpo_consent_required: false,
            coding_warning: None,
            evidence_refs: sorted_dedup(warfarin_refs.clone()),
        });
    }
    if has_cad_pci {
        status_z_codes.push(MappedIcd10Diagnosis {
            condition_display: "Presence of coronary artery drug-eluting stent (s/p PCI)"
                .to_string(),
            snomed_code: None,
            icd10_code: "Z95.5".to_string(),
            icd10_description: "Presence of coronary angioplasty implant and graft".to_string(),
            mapping_rule: "Documented PCI / coronary stent -> Z95.5".to_string(),
            part2_tpo_consent_required: false,
            coding_warning: None,
            evidence_refs: cad_refs.clone(),
        });
    }
    for allergy in &chart.safety_banner.allergies {
        if allergy.provenance.trust_tier.is_clinician_verified()
            && (allergy.substance.to_lowercase().contains("penicillin")
                || allergy.rxnorm_code.as_deref() == Some("7980"))
        {
            status_z_codes.push(MappedIcd10Diagnosis {
                condition_display: format!("Verified {} allergy", allergy.substance),
                snomed_code: None,
                icd10_code: "Z88.0".to_string(),
                icd10_description: "Allergy status to penicillin".to_string(),
                mapping_rule: "Verified Penicillin AllergyIntolerance -> Z88.0".to_string(),
                part2_tpo_consent_required: false,
                coding_warning: None,
                evidence_refs: vec![allergy.provenance.citation_tag()],
            });
            break;
        }
    }

    // ---- Prior Auth Readiness Packets ----
    let mut prior_auth_packets = Vec::new();

    // 1. PGx-Guided Ticagrelor (CYP2C19 LOF + CAD/Clopidogrel)
    let cyp2c19_lof = chart.pgx_markers.iter().find(|p| {
        p.trust_tier.is_clinician_verified()
            && p.gene.eq_ignore_ascii_case("CYP2C19")
            && (p.phenotype.to_lowercase().contains("poor")
                || p.phenotype.to_lowercase().contains("intermediate")
                || p.phenotype.contains("*2")
                || p.phenotype.contains("*3"))
    });
    let clopidogrel_med = chart.active_medications.iter().find(|m| {
        m.rxnorm_code.as_deref() == Some("32968")
            || m.medication_name.to_lowercase().contains("clopidogrel")
    });
    if let Some(pgx) = cyp2c19_lof
        && (!cad_refs.is_empty() || clopidogrel_med.is_some())
    {
        let has_ich_or_bleed = v_conds.iter().any(|c| {
            let low = c.display.to_lowercase();
            low.contains("intracranial hemorrhage") || low.contains("active bleed")
        });
        let mut ind = vec!["I25.10".to_string()];
        if has_cad_pci {
            ind.push("Z95.5".to_string());
        }
        prior_auth_packets.push(PriorAuthPacket {
            packet_id: "pa-ticagrelor-pgx".to_string(),
            medication_or_service: "Ticagrelor 90 mg PO BID".to_string(),
            rxnorm_or_code: "1116632".to_string(),
            indication_icd10: ind,
            readiness_status: if has_ich_or_bleed {
                "action_required"
            } else {
                "ready"
            }
            .to_string(),
            clinical_justification: format!(
                "CPIC Level A / FDA Boxed Warning step-therapy exception: Patient with CAD s/p PCI-DES carries verified {} ({}) conferring loss of Clopidogrel prodrug bioactivation and elevated stent thrombosis risk.",
                pgx.gene, pgx.phenotype
            ),
            criteria: vec![
                PriorAuthCriterion {
                    label: "Verified CYP2C19 Loss-of-Function Genotype".to_string(),
                    satisfied: true,
                    detail: format!("{} {}", pgx.gene, pgx.phenotype),
                    evidence_refs: vec![pgx.provenance.citation_tag()],
                },
                PriorAuthCriterion {
                    label: "Qualifying Coronary / PCI Stent Indication".to_string(),
                    satisfied: !cad_refs.is_empty(),
                    detail: "CAD s/p PCI with drug-eluting stent requiring effective P2Y12 inhibition"
                        .to_string(),
                    evidence_refs: cad_refs.clone(),
                },
                PriorAuthCriterion {
                    label: "No History of Intracranial Hemorrhage or Active Pathological Bleed"
                        .to_string(),
                    satisfied: !has_ich_or_bleed,
                    detail: if has_ich_or_bleed {
                        "Contraindication present on problem list".to_string()
                    } else {
                        "No prior ICH or active pathological bleed documented".to_string()
                    },
                    evidence_refs: clopidogrel_med
                        .map(|m| m.provenances.iter().map(|p| p.citation_tag()).collect())
                        .unwrap_or_default(),
                },
            ],
            missing_actions: if has_ich_or_bleed {
                vec!["Resolve bleeding/ICH contraindication before P2Y12 switch".to_string()]
            } else {
                Vec::new()
            },
        });
    }

    // 2. HFrEF SGLT2i & ARNI Packets
    if hfref_present {
        let (lvef_val, lvef_cites) = extract_verified_lvef(chart);
        let egfr_pt = latest_verified_lab(chart, AnalyteKind::Egfr);
        let egfr_ok_sglt2 = verified_egfr.is_some_and(|e| e >= 20.0);
        let mut sglt2_missing = Vec::new();
        if !egfr_ok_sglt2 {
            sglt2_missing.push(
                "Confirm verified eGFR >= 20 mL/min/1.73m² prior to Empagliflozin initiation"
                    .to_string(),
            );
        }
        prior_auth_packets.push(PriorAuthPacket {
            packet_id: "pa-hfref-sglt2i".to_string(),
            medication_or_service: "Empagliflozin 10 mg PO daily".to_string(),
            rxnorm_or_code: "1545653".to_string(),
            indication_icd10: vec!["I50.22".to_string()],
            readiness_status: if sglt2_missing.is_empty() {
                "ready"
            } else {
                "action_required"
            }
            .to_string(),
            clinical_justification:
                "2022 AHA/ACC/HFSA Class 1A 4-pillar HFrEF GDMT: SGLT2 inhibition reduces cardiovascular mortality and HF hospitalization regardless of diabetes status."
                    .to_string(),
            criteria: vec![
                PriorAuthCriterion {
                    label: "Verified HFrEF Diagnosis (LVEF <= 40%)".to_string(),
                    satisfied: true,
                    detail: lvef_val
                        .map(|ef| format!("HFrEF with verified LVEF {:.0}%", ef))
                        .unwrap_or_else(|| "Verified HFrEF on problem list".to_string()),
                    evidence_refs: sorted_dedup(
                        hfref_refs.iter().cloned().chain(lvef_cites.clone()).collect(),
                    ),
                },
                PriorAuthCriterion {
                    label: "Verified Renal Function Threshold (eGFR >= 20 mL/min/1.73m²)"
                        .to_string(),
                    satisfied: egfr_ok_sglt2,
                    detail: verified_egfr
                        .map(|e| format!("Verified eGFR {:.0} mL/min/1.73m²", e))
                        .unwrap_or_else(|| "Missing verified eGFR".to_string()),
                    evidence_refs: egfr_pt
                        .map(|p| vec![p.provenance.citation_tag()])
                        .unwrap_or_default(),
                },
            ],
            missing_actions: sglt2_missing,
        });

        let k_ok = k_pt.is_some_and(|p| p.value <= 5.2);
        let mut arni_missing = Vec::new();
        if !k_ok {
            arni_missing.push("Confirm verified Serum Potassium <= 5.2 mmol/L".to_string());
        }
        prior_auth_packets.push(PriorAuthPacket {
            packet_id: "pa-hfref-arni".to_string(),
            medication_or_service: "Sacubitril/Valsartan 97/103 mg PO BID".to_string(),
            rxnorm_or_code: "1656340".to_string(),
            indication_icd10: vec!["I50.22".to_string()],
            readiness_status: if arni_missing.is_empty() {
                "ready"
            } else {
                "action_required"
            }
            .to_string(),
            clinical_justification:
                "2022 AHA/ACC/HFSA Class 1A ARNI therapy in NYHA II–III HFrEF to reduce morbidity and mortality."
                    .to_string(),
            criteria: vec![
                PriorAuthCriterion {
                    label: "Verified HFrEF (LVEF <= 40%)".to_string(),
                    satisfied: true,
                    detail: lvef_val
                        .map(|ef| format!("LVEF {:.0}%", ef))
                        .unwrap_or_else(|| "Active HFrEF".to_string()),
                    evidence_refs: sorted_dedup(
                        hfref_refs.iter().cloned().chain(lvef_cites).collect(),
                    ),
                },
                PriorAuthCriterion {
                    label: "Verified Potassium & Renal Baseline".to_string(),
                    satisfied: k_ok && egfr_pt.is_some(),
                    detail: format!(
                        "K+ {}, eGFR {}",
                        k_pt.map(|p| format!("{:.1} mmol/L", p.value))
                            .unwrap_or_else(|| "unmeasured".to_string()),
                        verified_egfr
                            .map(|e| format!("{:.0} mL/min/1.73m²", e))
                            .unwrap_or_else(|| "unmeasured".to_string())
                    ),
                    evidence_refs: sorted_dedup(
                        [k_pt, egfr_pt]
                            .into_iter()
                            .flatten()
                            .map(|p| p.provenance.citation_tag())
                            .collect(),
                    ),
                },
            ],
            missing_actions: arni_missing,
        });
    }

    // 3. Renal-Adjusted Apixaban 2.5 mg BID Packet (AFib + Warfarin + Renal impairment)
    if afib_present && (has_warfarin || verified_egfr.is_some_and(|e| e < 60.0)) {
        let age_ge_80 = chart.safety_banner.age_years.is_some_and(|a| a >= 80.0);
        let wt_le_60 = chart
            .safety_banner
            .verified_weight_kg
            .is_some_and(|w| w <= 60.0);
        let scr_ge_15 = chart
            .safety_banner
            .verified_scr_mg_dl
            .is_some_and(|s| s >= 1.5);
        let abc_count = usize::from(age_ge_80) + usize::from(wt_le_60) + usize::from(scr_ge_15);
        let dose_label = if abc_count >= 2 {
            "Apixaban 2.5 mg PO BID"
        } else {
            "Apixaban 5 mg PO BID"
        };
        let mut missing = Vec::new();
        let inr_ready = if has_warfarin {
            match inr_pt {
                Some(pt) if pt.value < 2.0 => true,
                Some(pt) => {
                    missing.push(format!(
                        "Hold Warfarin until repeat INR < 2.0 (current verified INR is {:.1}) before first DOAC dose",
                        pt.value
                    ));
                    false
                }
                None => {
                    missing.push(
                        "Obtain stat INR and confirm INR < 2.0 after holding Warfarin before starting Apixaban"
                            .to_string(),
                    );
                    false
                }
            }
        } else {
            true
        };
        let mut abc_refs = Vec::new();
        if let Some(pt) = wt_pt {
            abc_refs.push(pt.provenance.citation_tag());
        }
        if let Some(pt) = scr_pt {
            abc_refs.push(pt.provenance.citation_tag());
        }
        prior_auth_packets.push(PriorAuthPacket {
            packet_id: "pa-apixaban-renal".to_string(),
            medication_or_service: dose_label.to_string(),
            rxnorm_or_code: "1364430".to_string(),
            indication_icd10: vec!["I48.91".to_string()],
            readiness_status: if missing.is_empty() {
                "ready"
            } else {
                "action_required"
            }
            .to_string(),
            clinical_justification: format!(
                "Non-valvular Atrial Fibrillation stroke prevention with CKD: meets {}/3 FDA ABC dose-reduction criteria (Age >= 80: {}, Weight <= 60 kg: {}, SCr >= 1.5 mg/dL: {}) supporting {}.",
                abc_count, age_ge_80, wt_le_60, scr_ge_15, dose_label
            ),
            criteria: vec![
                PriorAuthCriterion {
                    label: "Verified Non-Valvular Atrial Fibrillation".to_string(),
                    satisfied: true,
                    detail: "Active Atrial Fibrillation on problem list".to_string(),
                    evidence_refs: afib_refs,
                },
                PriorAuthCriterion {
                    label: "FDA ABC Renal/Weight Dose-Adjustment Assessment".to_string(),
                    satisfied: chart.safety_banner.verified_scr_mg_dl.is_some()
                        && chart.safety_banner.verified_weight_kg.is_some(),
                    detail: format!(
                        "{}/3 ABC criteria met (Weight: {}, SCr: {}) -> {}",
                        abc_count,
                        chart
                            .safety_banner
                            .verified_weight_kg
                            .map(|w| format!("{:.1} kg", w))
                            .unwrap_or_else(|| "missing".to_string()),
                        chart
                            .safety_banner
                            .verified_scr_mg_dl
                            .map(|s| format!("{:.2} mg/dL", s))
                            .unwrap_or_else(|| "missing".to_string()),
                        dose_label
                    ),
                    evidence_refs: sorted_dedup(abc_refs),
                },
                PriorAuthCriterion {
                    label: "Warfarin-to-DOAC Transition Gate (INR < 2.0)".to_string(),
                    satisfied: inr_ready,
                    detail: match (has_warfarin, inr_pt) {
                        (true, Some(pt)) => {
                            format!("Active Warfarin with latest verified INR {:.1}", pt.value)
                        }
                        (true, None) => "Active Warfarin without verified INR".to_string(),
                        (false, _) => "Not on active Warfarin".to_string(),
                    },
                    evidence_refs: inr_pt
                        .map(|p| vec![p.provenance.citation_tag()])
                        .unwrap_or_default(),
                },
            ],
            missing_actions: missing,
        });
    }

    CodingPreviewResponse {
        patient_id: chart.patient_id.clone(),
        generated_at: chart.as_of,
        completeness: chart.completeness.clone(),
        non_billing_attestation_notice:
            "Advisory coding & prior-authorization readiness summary generated from ClinicianVerifiedEhr chart artifacts. Does not auto-submit claims; verify Part 2 TPO consent before disclosing SUD codes."
                .to_string(),
        mdm,
        diagnoses,
        status_z_codes,
        prior_auth_packets,
    }
}

fn total_data_keys_or(n: usize) -> usize {
    n
}

// ============================================================================
// §1.4.C Clinician I-PASS Handoff & Patient After-Visit Summary (AVS)
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HandoffAudience {
    Clinician,
    ClinicianShare,
    Patient,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpassSeverity {
    Stable,
    Watcher,
    Unstable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpassHandoff {
    pub illness_severity: IpassSeverity,
    pub severity_rationale: String,
    pub patient_summary: String,
    pub action_list: Vec<String>,
    pub situation_awareness_and_contingencies: Vec<String>,
    pub synthesis_citations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvsMedicationItem {
    pub medication_name: String,
    pub instructions: String,
    pub status: String, // "active" | "on-hold" | "stopped"
    pub change_note: Option<String>,
    pub citation: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvsOrderItem {
    pub category: String,
    pub display: String,
    pub priority: String,
    pub status: String,
    pub citation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvsImmunizationItem {
    pub vaccine_display: String,
    pub date_display: String,
    pub status: String,
    pub citation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatientAvs {
    pub plain_language_overview: String,
    pub active_medications: Vec<AvsMedicationItem>,
    pub changed_or_stopped_medications: Vec<AvsMedicationItem>,
    pub pharmacy_cancellation_notice: Option<String>,
    pub pending_tests_and_referrals: Vec<AvsOrderItem>,
    pub immunizations: Vec<AvsImmunizationItem>,
    pub patient_action_items: Vec<String>,
    pub return_precautions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HandoffSummaryResponse {
    pub patient_id: String,
    pub audience: HandoffAudience,
    pub generated_at: DateTime<Utc>,
    pub completeness: ChartCompleteness,
    pub privacy_notice: Option<String>,
    pub ipass: Option<IpassHandoff>,
    pub patient_avs: PatientAvs,
}

/// Builds audience-bound Clinician I-PASS Handoff and Patient After-Visit Summary strictly
/// from an already-authorized `CompiledChart` (guaranteeing zero 42 CFR Part 2 / sensitive leak).
pub fn build_handoff_summary(
    chart: &CompiledChart,
    audience: HandoffAudience,
    block_finding_titles: &[String],
    warn_finding_titles: &[String],
    care_gap_titles: &[String],
) -> HandoffSummaryResponse {
    let privacy_notice = if chart.completeness == ChartCompleteness::PartialRecordWithheld {
        Some(REDACTED_PRIVACY_NOTICE.to_string())
    } else {
        None
    };

    let sbp_pt = latest_verified_lab(chart, AnalyteKind::SystolicBp);
    let spo2_pt = latest_verified_lab(chart, AnalyteKind::Spo2);
    let k_pt = latest_verified_lab(chart, AnalyteKind::Potassium);
    let inr_pt = latest_verified_lab(chart, AnalyteKind::Inr);
    let egfr_pt = latest_verified_lab(chart, AnalyteKind::Egfr);

    let critical_vital_or_lab = sbp_pt.is_some_and(|p| p.value < 90.0 || p.value >= 180.0)
        || spo2_pt.is_some_and(|p| p.value < 90.0)
        || k_pt.is_some_and(|p| p.value >= 5.5 || p.value < 3.0)
        || inr_pt.is_some_and(|p| p.value >= 4.5);

    let (illness_severity, severity_rationale) = if !block_finding_titles.is_empty()
        || critical_vital_or_lab
    {
        (
            IpassSeverity::Unstable,
            if !block_finding_titles.is_empty() {
                format!(
                    "{} active safety Block finding(s) require immediate medication/order resolution.",
                    block_finding_titles.len()
                )
            } else {
                "Critical verified vital sign or laboratory threshold exceeded.".to_string()
            },
        )
    } else if !warn_finding_titles.is_empty()
        || !care_gap_titles.is_empty()
        || chart.safety_banner.verified_egfr.is_some_and(|e| e < 45.0)
        || k_pt.is_some_and(|p| p.value > 5.0)
    {
        (
            IpassSeverity::Watcher,
            "Active clinical monitoring required for renal/electrolyte trends, safety warnings, or open care gaps."
                .to_string(),
        )
    } else {
        (
            IpassSeverity::Stable,
            "No active safety blocks or unstable vital/laboratory signals in authorized record."
                .to_string(),
        )
    };

    let mut citations = Vec::new();
    let active_cond_names: Vec<String> = chart
        .conditions
        .iter()
        .filter(|c| c.clinical_status == "active")
        .map(|c| {
            for p in &c.provenances {
                citations.push(p.citation_tag());
            }
            c.display.clone()
        })
        .collect();

    let ipass = if audience == HandoffAudience::Patient {
        None
    } else {
        for pt in [sbp_pt, spo2_pt, k_pt, inr_pt, egfr_pt]
            .into_iter()
            .flatten()
        {
            citations.push(pt.provenance.citation_tag());
        }
        for m in &chart.active_medications {
            if let Some(p) = m.provenances.first() {
                citations.push(p.citation_tag());
            }
        }
        let cond_clause = if active_cond_names.is_empty() {
            "no active verified conditions in current view".to_string()
        } else {
            active_cond_names.join(", ")
        };
        let renal_clause = match chart.safety_banner.verified_egfr {
            Some(e) => format!("; verified eGFR {:.0} mL/min/1.73m²", e),
            None => String::new(),
        };
        let patient_summary = format!(
            "{} ({}) with {}{}, currently on {} active medication(s).",
            chart.safety_banner.patient_name,
            chart
                .safety_banner
                .age_years
                .map(|a| format!("{:.0}y", a))
                .unwrap_or_else(|| "age unknown".to_string()),
            cond_clause,
            renal_clause,
            chart.active_medications.len()
        );

        let mut action_list: Vec<String> = block_finding_titles
            .iter()
            .take(3)
            .map(|b| format!("Resolve safety Block: {}", b))
            .collect();
        for g in care_gap_titles.iter().take(4) {
            action_list.push(format!("Follow up care gap: {}", g));
        }
        for sr in chart
            .service_requests
            .iter()
            .filter(|s| s.status == "active")
            .take(3)
        {
            citations.push(sr.provenance.citation_tag());
            action_list.push(format!(
                "Track pending {} order: {} ({})",
                sr.category, sr.display, sr.priority
            ));
        }
        if action_list.is_empty() {
            action_list
                .push("Continue current outpatient regimen and routine monitoring.".to_string());
        }

        let mut contingencies = Vec::new();
        if let Some(pt) = k_pt
            && pt.value > 5.0
        {
            contingencies.push(format!(
                "Potassium is {:.1} mmol/L: recheck BMP; if K+ >= 5.5 mmol/L or ECG changes occur, hold RAAS inhibitor and evaluate urgently.",
                pt.value
            ));
        }
        if let Some(e) = chart.safety_banner.verified_egfr
            && e < 30.0
        {
            contingencies.push(format!(
                "Verified eGFR {:.0} mL/min/1.73m²: avoid nephrotoxins/NSAIDs and verify renal dosing on all new orders.",
                e
            ));
        }
        if inr_pt.is_some() {
            contingencies.push(
                "Monitor for bleeding signs on anticoagulation; confirm INR < 2.0 before any transition from Warfarin to a DOAC."
                    .to_string(),
            );
        }
        if contingencies.is_empty() {
            contingencies.push(
                "Escalate immediately for hemodynamic instability, acute chest pain, dyspnea, or neurologic change."
                    .to_string(),
            );
        }

        Some(IpassHandoff {
            illness_severity,
            severity_rationale,
            patient_summary,
            action_list,
            situation_awareness_and_contingencies: contingencies,
            synthesis_citations: sorted_dedup(citations),
        })
    };

    // ---- Patient After-Visit Summary (6th–8th grade reading level) ----
    let active_medications: Vec<AvsMedicationItem> = chart
        .active_medications
        .iter()
        .map(|m| AvsMedicationItem {
            medication_name: m.medication_name.clone(),
            instructions: if m.sig_text.trim().is_empty() {
                "Take as directed by your clinician.".to_string()
            } else {
                m.sig_text.clone()
            },
            status: "active".to_string(),
            change_note: None,
            citation: m.provenances.first().map(|p| p.citation_tag()),
        })
        .collect();

    let changed_or_stopped_medications: Vec<AvsMedicationItem> = chart
        .stopped_medications
        .iter()
        .map(|m| {
            let norm_status = if m.status == "on-hold" {
                "on-hold"
            } else {
                "stopped"
            };
            let change_note = match (&m.status_reason, &m.hold_resume_date, norm_status) {
                (Some(reason), Some(resume), "on-hold") => Some(format!(
                    "On hold ({}) — planned review/resume {}",
                    reason, resume
                )),
                (Some(reason), None, "on-hold") => Some(format!("Temporarily on hold: {}", reason)),
                (Some(reason), _, _) => Some(format!("Stopped: {}", reason)),
                (None, Some(resume), "on-hold") => {
                    Some(format!("Temporarily on hold until {}", resume))
                }
                (None, None, "on-hold") => Some(
                    "Temporarily on hold — do not take until your care team confirms.".to_string(),
                ),
                _ => Some("Discontinued — do not take.".to_string()),
            };
            AvsMedicationItem {
                medication_name: m.medication_name.clone(),
                instructions: if norm_status == "on-hold" {
                    "Pause taking this medicine until your care team tells you to restart."
                        .to_string()
                } else {
                    "Do not take this medicine.".to_string()
                },
                status: norm_status.to_string(),
                change_note,
                citation: m.provenances.first().map(|p| p.citation_tag()),
            }
        })
        .collect();

    let pharmacy_cancellation_notice = if !changed_or_stopped_medications.is_empty() {
        Some(PHARMACY_CANCELLATION_NOTICE.to_string())
    } else {
        None
    };

    let pending_tests_and_referrals: Vec<AvsOrderItem> = chart
        .service_requests
        .iter()
        .filter(|sr| matches!(sr.status.as_str(), "active" | "draft"))
        .map(|sr| AvsOrderItem {
            category: sr.category.clone(),
            display: sr.display.clone(),
            priority: sr.priority.clone(),
            status: sr.status.clone(),
            citation: sr.provenance.citation_tag(),
        })
        .collect();

    let immunizations: Vec<AvsImmunizationItem> = chart
        .immunizations
        .iter()
        .map(|imm| AvsImmunizationItem {
            vaccine_display: imm.vaccine_display.clone(),
            date_display: imm
                .occurrence_time
                .map(|d| d.format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "Date not recorded".to_string()),
            status: imm.status.clone(),
            citation: imm.provenance.citation_tag(),
        })
        .collect();

    let mut patient_action_items = Vec::new();
    if matches!(
        chart.safety_banner.allergy_status,
        crate::compiler::AllergyStatus::UnknownNoData
    ) {
        patient_action_items.push(
            "Please confirm any medicine allergies (or let your care team know if you have no allergies) at your next visit."
                .to_string(),
        );
    }
    if !changed_or_stopped_medications.is_empty() {
        patient_action_items.push(
            "Call your pharmacy to turn off automatic refills for any medicine that was stopped or put on hold."
                .to_string(),
        );
    }
    if !pending_tests_and_referrals.is_empty() {
        patient_action_items.push(format!(
            "Complete your {} scheduled lab, imaging, or specialist order(s) listed in this summary.",
            pending_tests_and_referrals.len()
        ));
    }
    patient_action_items.push(
        "Bring your current medicine bottles and home blood pressure or symptom log to your next appointment."
            .to_string(),
    );

    let mut return_precautions = Vec::new();
    let cond_blob = active_cond_names.join(" ").to_lowercase();
    let med_blob: String = chart
        .active_medications
        .iter()
        .map(|m| m.medication_name.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    if med_blob.contains("warfarin")
        || med_blob.contains("apixaban")
        || med_blob.contains("clopidogrel")
        || med_blob.contains("ticagrelor")
    {
        return_precautions.push(
            "Blood thinner safety: Seek urgent care for black/tarry stools, blood in urine, nosebleeds lasting over 15 minutes, a head injury, or sudden severe headache."
                .to_string(),
        );
    }
    if cond_blob.contains("heart failure") || cond_blob.contains("hfref") {
        return_precautions.push(
            "Heart failure watch: Contact your care team if your weight goes up by more than 2–3 pounds overnight or 5 pounds in a week, or if ankle swelling or shortness of breath worsens."
                .to_string(),
        );
    }
    if cond_blob.contains("kidney")
        || chart.safety_banner.verified_egfr.is_some_and(|e| e < 60.0)
        || k_pt.is_some_and(|p| p.value > 5.0)
    {
        return_precautions.push(
            "Kidney & potassium safety: Avoid over-the-counter ibuprofen/naproxen (NSAIDs) and seek care right away for new muscle weakness, chest fluttering, or fainting."
                .to_string(),
        );
    }
    return_precautions.push(
        "Emergency warning: For chest pain, trouble breathing, face drooping, arm weakness, slurred speech, or mental health crisis, call 911 (or 988) immediately."
            .to_string(),
    );

    let overview_conds = if active_cond_names.is_empty() {
        "your ongoing health care".to_string()
    } else {
        active_cond_names.join(", ")
    };
    let plain_language_overview = format!(
        "After-Visit Summary for {}: Today's care plan reviews {} and lists {} active medicine(s) to take and {} stopped or paused medicine(s).",
        chart.safety_banner.patient_name,
        overview_conds,
        active_medications.len(),
        changed_or_stopped_medications.len()
    );

    HandoffSummaryResponse {
        patient_id: chart.patient_id.clone(),
        audience,
        generated_at: chart.as_of,
        completeness: chart.completeness.clone(),
        privacy_notice,
        ipass,
        patient_avs: PatientAvs {
            plain_language_overview,
            active_medications,
            changed_or_stopped_medications,
            pharmacy_cancellation_notice,
            pending_tests_and_referrals,
            immunizations,
            patient_action_items,
            return_precautions,
        },
    }
}

// ============================================================================
// §1.4.D SmartSets Catalog, Discontinuation Hazards & ONC HTI-1 DSI Attributes
// ============================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrderSetServiceItem {
    pub item_id: String,
    pub category: String,    // "laboratory" | "imaging" | "referral"
    pub code: String,        // LOINC or SNOMED CT
    pub code_system: String, // "http://loinc.org" | "http://snomed.info/sct"
    pub display: String,
    pub default_priority: String, // "routine" | "urgent" | "stat"
    pub reason_text: String,
    pub default_selected: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrderSetMedCandidate {
    pub item_id: String,
    pub medication_name: String,
    pub rxnorm_code: String,
    pub dose_mg: f64,
    pub daily_frequency: f64,
    pub sig: String,
    pub clinical_note: String,
    pub default_selected: bool, // ALWAYS false
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OrderSetDefinition {
    pub order_set_id: String,
    pub title: String,
    pub specialty: String,
    pub description: String,
    pub version: String,
    pub clinical_owner: String,
    pub last_reviewed: String,
    pub review_due: String,
    pub guideline_citation: String,
    pub service_items: Vec<OrderSetServiceItem>,
    pub medication_candidates: Vec<OrderSetMedCandidate>,
}

/// Returns the 5 clinical-owner-governed outpatient SmartSets.
/// All medication candidates are strictly `default_selected: false` and stage through `create_proposal`.
pub fn order_sets_catalog() -> Vec<OrderSetDefinition> {
    vec![
        OrderSetDefinition {
            order_set_id: "os-ckd-diabetes".to_string(),
            title: "CKD & Diabetic Kidney Disease Monitoring".to_string(),
            specialty: "Nephrology & Primary Care".to_string(),
            description:
                "KDIGO G/A staging labs, electrolyte surveillance, renal imaging, nephrology co-management, and renal-protective SGLT2i candidate."
                    .to_string(),
            version: "2026.1".to_string(),
            clinical_owner: "NextEHR Renal & Cardiometabolic Therapeutics Committee".to_string(),
            last_reviewed: "2026-10-01".to_string(),
            review_due: "2027-10-01".to_string(),
            guideline_citation: "KDIGO 2024 Clinical Practice Guideline for CKD & ADA 2025 Standards of Care"
                .to_string(),
            service_items: vec![
                OrderSetServiceItem {
                    item_id: "os-ckd-scr-k".to_string(),
                    category: "laboratory".to_string(),
                    code: "24321-2".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Basic Metabolic Panel (SCr, eGFR, Potassium)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "CKD renal function and potassium monitoring".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-ckd-uacr".to_string(),
                    category: "laboratory".to_string(),
                    code: "14959-1".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Microalbumin/Creatinine [Mass Ratio] in Urine (UACR)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "KDIGO albuminuria A-stage classification".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-ckd-a1c".to_string(),
                    category: "laboratory".to_string(),
                    code: "4548-4".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Hemoglobin A1c".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Glycemic control assessment in diabetic kidney disease".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-ckd-renal-us".to_string(),
                    category: "imaging".to_string(),
                    code: "241501008".to_string(),
                    code_system: "http://snomed.info/sct".to_string(),
                    display: "Ultrasonography of kidney (Renal Ultrasound)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Evaluate renal cortical thickness and exclude obstruction"
                        .to_string(),
                    default_selected: false,
                },
                OrderSetServiceItem {
                    item_id: "os-ckd-neph-ref".to_string(),
                    category: "referral".to_string(),
                    code: "306206005".to_string(),
                    code_system: "http://snomed.info/sct".to_string(),
                    display: "Referral to nephrology service".to_string(),
                    default_priority: "urgent".to_string(),
                    reason_text: "KDIGO G4 / progressive eGFR decline < 30 mL/min/1.73m²"
                        .to_string(),
                    default_selected: true,
                },
            ],
            medication_candidates: vec![OrderSetMedCandidate {
                item_id: "os-ckd-med-empag".to_string(),
                medication_name: "Empagliflozin 10 MG Oral Tablet".to_string(),
                rxnorm_code: "1545653".to_string(),
                dose_mg: 10.0,
                daily_frequency: 1.0,
                sig: "Take 10 mg by mouth once daily".to_string(),
                clinical_note:
                    "KDIGO Class 1A nephroprotection when verified eGFR >= 20 mL/min/1.73m²; stages through safety write gate."
                        .to_string(),
                default_selected: false,
            }],
        },
        OrderSetDefinition {
            order_set_id: "os-hfref-gdmt".to_string(),
            title: "HFrEF 4-Pillar GDMT & Titration".to_string(),
            specialty: "Heart Failure Cardiology".to_string(),
            description:
                "Electrolyte/renal safety monitoring, natriuretic peptide trend, LVEF reassessment echocardiogram, and unchecked SGLT2i/MRA pillar candidates."
                    .to_string(),
            version: "2026.1".to_string(),
            clinical_owner: "NextEHR Heart Failure Clinical Governance Board".to_string(),
            last_reviewed: "2026-10-15".to_string(),
            review_due: "2027-10-15".to_string(),
            guideline_citation: "2022 AHA/ACC/HFSA Guideline for the Management of Heart Failure"
                .to_string(),
            service_items: vec![
                OrderSetServiceItem {
                    item_id: "os-hf-bmp".to_string(),
                    category: "laboratory".to_string(),
                    code: "24321-2".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Basic Metabolic Panel (Electrolytes, BUN, SCr)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "GDMT titration renal & potassium surveillance".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-hf-ntprobnp".to_string(),
                    category: "laboratory".to_string(),
                    code: "33762-6".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "NT-proBNP [Mass/volume] in Serum or Plasma".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "HFrEF hemodynamic congestion trend".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-hf-tte".to_string(),
                    category: "imaging".to_string(),
                    code: "40701008".to_string(),
                    code_system: "http://snomed.info/sct".to_string(),
                    display: "Transthoracic echocardiography".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Reassess LVEF 3 months post-GDMT optimization".to_string(),
                    default_selected: false,
                },
                OrderSetServiceItem {
                    item_id: "os-hf-card-ref".to_string(),
                    category: "referral".to_string(),
                    code: "183519002".to_string(),
                    code_system: "http://snomed.info/sct".to_string(),
                    display: "Referral to cardiology service (Advanced Heart Failure)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "GDMT optimization and device therapy evaluation".to_string(),
                    default_selected: false,
                },
            ],
            medication_candidates: vec![
                OrderSetMedCandidate {
                    item_id: "os-hf-med-empag".to_string(),
                    medication_name: "Empagliflozin 10 MG Oral Tablet".to_string(),
                    rxnorm_code: "1545653".to_string(),
                    dose_mg: 10.0,
                    daily_frequency: 1.0,
                    sig: "Take 10 mg by mouth once daily".to_string(),
                    clinical_note: "Pillar 4 SGLT2i (requires verified eGFR >= 20 mL/min/1.73m²)."
                        .to_string(),
                    default_selected: false,
                },
                OrderSetMedCandidate {
                    item_id: "os-hf-med-spiro".to_string(),
                    medication_name: "Spironolactone 25 MG Oral Tablet".to_string(),
                    rxnorm_code: "9997".to_string(),
                    dose_mg: 25.0,
                    daily_frequency: 1.0,
                    sig: "Take 25 mg by mouth once daily".to_string(),
                    clinical_note:
                        "Pillar 3 MRA (requires verified K+ <= 5.0 mmol/L and eGFR >= 30 mL/min/1.73m²)."
                            .to_string(),
                    default_selected: false,
                },
            ],
        },
        OrderSetDefinition {
            order_set_id: "os-afib-anticoag".to_string(),
            title: "Atrial Fibrillation & Anticoagulation Safety".to_string(),
            specialty: "Cardiology & Anticoagulation Clinic".to_string(),
            description:
                "Coagulation, CBC, and Cockcroft-Gault renal clearance workup plus renal-adjusted DOAC candidate."
                    .to_string(),
            version: "2026.1".to_string(),
            clinical_owner: "NextEHR Anticoagulation Stewardship Committee".to_string(),
            last_reviewed: "2026-11-01".to_string(),
            review_due: "2027-11-01".to_string(),
            guideline_citation:
                "2023 ACC/AHA/ACCP/HRS Atrial Fibrillation Guideline & 2024 ESC AFib Guideline"
                    .to_string(),
            service_items: vec![
                OrderSetServiceItem {
                    item_id: "os-afib-inr".to_string(),
                    category: "laboratory".to_string(),
                    code: "6301-6".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "INR in Platelet poor plasma by Coagulation assay".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Warfarin therapeutic range / DOAC transition check".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-afib-cbc".to_string(),
                    category: "laboratory".to_string(),
                    code: "58410-2".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Complete Blood Count (Hemoglobin & Platelets)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Baseline occult bleeding and platelet count surveillance"
                        .to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-afib-scr".to_string(),
                    category: "laboratory".to_string(),
                    code: "2160-0".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Serum Creatinine (IDMS-traceable)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Cockcroft-Gault CrCl & ABC DOAC dose-reduction check".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-afib-ecg".to_string(),
                    category: "procedure".to_string(),
                    code: "29303009".to_string(),
                    code_system: "http://snomed.info/sct".to_string(),
                    display: "12-Lead Electrocardiogram (ECG)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Rhythm, ventricular rate, and QTc interval verification"
                        .to_string(),
                    default_selected: true,
                },
            ],
            medication_candidates: vec![OrderSetMedCandidate {
                item_id: "os-afib-med-apixaban".to_string(),
                medication_name: "Apixaban 2.5 MG Oral Tablet".to_string(),
                rxnorm_code: "1364430".to_string(),
                dose_mg: 2.5,
                daily_frequency: 2.0,
                sig: "Take 2.5 mg by mouth twice daily".to_string(),
                clinical_note:
                    "Renal/ABC-adjusted DOAC candidate (2-of-3: Age >= 80, Weight <= 60 kg, SCr >= 1.5 mg/dL); discontinue Warfarin and confirm INR < 2.0 first!"
                        .to_string(),
                default_selected: false,
            }],
        },
        OrderSetDefinition {
            order_set_id: "os-htn-workup".to_string(),
            title: "Uncontrolled Hypertension & Secondary Workup".to_string(),
            specialty: "Internal Medicine".to_string(),
            description:
                "Baseline renal/electrolyte panel, albuminuria, thyroid screen, ambulatory BP monitoring, and first-line CCB candidate."
                    .to_string(),
            version: "2026.1".to_string(),
            clinical_owner: "NextEHR Ambulatory Primary Care Council".to_string(),
            last_reviewed: "2026-09-15".to_string(),
            review_due: "2027-09-15".to_string(),
            guideline_citation: "ACC/AHA High Blood Pressure Clinical Practice Guideline"
                .to_string(),
            service_items: vec![
                OrderSetServiceItem {
                    item_id: "os-htn-bmp".to_string(),
                    category: "laboratory".to_string(),
                    code: "24321-2".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Basic Metabolic Panel (SCr, Potassium, Sodium)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Baseline renal function and hyperaldosteronism K+ screen"
                        .to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-htn-uacr".to_string(),
                    category: "laboratory".to_string(),
                    code: "14959-1".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Urine Albumin-to-Creatinine Ratio (UACR)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Hypertensive target-organ kidney damage screen".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-htn-tsh".to_string(),
                    category: "laboratory".to_string(),
                    code: "3016-3".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Thyrotropin (TSH) in Serum or Plasma".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Secondary endocrine hypertension screen".to_string(),
                    default_selected: false,
                },
                OrderSetServiceItem {
                    item_id: "os-htn-abpm".to_string(),
                    category: "procedure".to_string(),
                    code: "252465000".to_string(),
                    code_system: "http://snomed.info/sct".to_string(),
                    display: "24-Hour Ambulatory Blood Pressure Monitoring (ABPM)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Confirm out-of-office hypertension vs white-coat effect"
                        .to_string(),
                    default_selected: true,
                },
            ],
            medication_candidates: vec![OrderSetMedCandidate {
                item_id: "os-htn-med-amlod".to_string(),
                medication_name: "Amlodipine 5 MG Oral Tablet".to_string(),
                rxnorm_code: "17767".to_string(),
                dose_mg: 5.0,
                daily_frequency: 1.0,
                sig: "Take 5 mg by mouth once daily".to_string(),
                clinical_note:
                    "First-line dihydropyridine CCB candidate; document allergy status before staging."
                        .to_string(),
                default_selected: false,
            }],
        },
        OrderSetDefinition {
            order_set_id: "os-adult-preventive".to_string(),
            title: "Adult Preventive & Senior Health Maintenance".to_string(),
            specialty: "Preventive Medicine & Geriatrics".to_string(),
            description:
                "USPSTF cardiometabolic screening labs, colorectal FIT screening, and diabetic retinal exam referral."
                    .to_string(),
            version: "2026.1".to_string(),
            clinical_owner: "NextEHR Preventive Care & Population Health Committee".to_string(),
            last_reviewed: "2026-10-20".to_string(),
            review_due: "2027-10-20".to_string(),
            guideline_citation: "USPSTF A/B Preventive Services & ADA Retinopathy Screening"
                .to_string(),
            service_items: vec![
                OrderSetServiceItem {
                    item_id: "os-prev-lipid".to_string(),
                    category: "laboratory".to_string(),
                    code: "24331-1".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Lipid Panel (Total Cholesterol, HDL, LDL, Triglycerides)".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "ASCVD preventive risk assessment".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-prev-a1c".to_string(),
                    category: "laboratory".to_string(),
                    code: "4548-4".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Hemoglobin A1c Screening".to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "USPSTF prediabetes / diabetes screening".to_string(),
                    default_selected: true,
                },
                OrderSetServiceItem {
                    item_id: "os-prev-fit".to_string(),
                    category: "laboratory".to_string(),
                    code: "29771-3".to_string(),
                    code_system: "http://loinc.org".to_string(),
                    display: "Fecal Immunochemical Test (FIT) Colorectal Cancer Screen"
                        .to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "USPSTF annual stool-based colorectal cancer screening"
                        .to_string(),
                    default_selected: false,
                },
                OrderSetServiceItem {
                    item_id: "os-prev-eye".to_string(),
                    category: "referral".to_string(),
                    code: "183524004".to_string(),
                    code_system: "http://snomed.info/sct".to_string(),
                    display: "Referral to ophthalmology service (Dilated Retinal Exam)"
                        .to_string(),
                    default_priority: "routine".to_string(),
                    reason_text: "Annual diabetic retinopathy surveillance".to_string(),
                    default_selected: false,
                },
            ],
            medication_candidates: Vec::new(),
        },
    ]
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscontinuationHazard {
    pub rule_id: String,
    pub severity: String, // "warn" | "high_risk"
    pub title: String,
    pub rationale: String,
    pub evidence_refs: Vec<String>,
}

/// Evaluates deterministic withdrawal, rebound, stent-thrombosis, and thromboembolic hazards
/// before discontinuing or holding an active medication.
pub fn evaluate_discontinuation_hazards(
    chart: &CompiledChart,
    target_med_id: &str,
    lexicon: &ClinicalLexicon,
) -> Vec<DiscontinuationHazard> {
    let Some(target) = chart.active_medications.iter().find(|m| {
        m.provenances.iter().any(|p| p.resource_id == target_med_id)
            || m.medication_name.eq_ignore_ascii_case(target_med_id)
    }) else {
        return Vec::new();
    };

    let mut hazards = Vec::new();
    let target_low = target.medication_name.to_lowercase();
    let target_rx = target.rxnorm_code.as_deref().unwrap_or("").trim();
    let target_comps =
        lexicon.lookup_drug_components(target.rxnorm_code.as_deref(), &target.medication_name);
    let target_refs: Vec<String> = target
        .provenances
        .iter()
        .map(|p| p.citation_tag())
        .collect();

    let is_p2y12 = |m: &CompiledMedication| -> bool {
        let low = m.medication_name.to_lowercase();
        let rx = m.rxnorm_code.as_deref().unwrap_or("").trim();
        matches!(rx, "32968" | "1116632" | "613391")
            || low.contains("clopidogrel")
            || low.contains("ticagrelor")
            || low.contains("prasugrel")
    };

    // 1. DISC-DAPT-P2Y12
    if is_p2y12(target) {
        let cad_conds: Vec<&CompiledCondition> = chart
            .conditions
            .iter()
            .filter(|c| {
                if c.clinical_status != "active" {
                    return false;
                }
                let low = c.display.to_lowercase();
                let code = c.code.as_deref().unwrap_or("").trim();
                low.contains("coronary")
                    || low.contains("pci")
                    || low.contains("stent")
                    || low.contains("myocardial infarction")
                    || matches!(code, "53741008" | "22298006")
            })
            .collect();
        let other_active_p2y12 = chart
            .active_medications
            .iter()
            .any(|m| !std::ptr::eq(m, target) && is_p2y12(m));
        if !cad_conds.is_empty() && !other_active_p2y12 {
            let mut refs = target_refs.clone();
            for c in &cad_conds {
                refs.extend(c.provenances.iter().map(|p| p.citation_tag()));
            }
            hazards.push(DiscontinuationHazard {
                rule_id: "DISC-DAPT-P2Y12".to_string(),
                severity: "high_risk".to_string(),
                title: "Stopping sole P2Y12 antiplatelet after coronary stent / CAD".to_string(),
                rationale:
                    "Discontinuing P2Y12 inhibition in CAD s/p PCI with drug-eluting stent without an active replacement (e.g., Ticagrelor or Prasugrel) carries acute stent thrombosis risk. Stage replacement P2Y12 order or explicitly acknowledge withdrawal risk."
                        .to_string(),
                evidence_refs: sorted_dedup(refs),
            });
        }
    }

    // 2. DISC-AFIB-ANTICOAG
    let is_anticoag = |m: &CompiledMedication| -> bool {
        let comps = lexicon.lookup_drug_components(m.rxnorm_code.as_deref(), &m.medication_name);
        comps.iter().any(|d| {
            d.classes.contains(&DrugClass::VitaminKAntagonist)
                || d.classes.contains(&DrugClass::Doac)
        })
    };
    if is_anticoag(target) {
        let afib_conds: Vec<&CompiledCondition> = chart
            .conditions
            .iter()
            .filter(|c| {
                if c.clinical_status != "active" {
                    return false;
                }
                let low = c.display.to_lowercase();
                let code = c.code.as_deref().unwrap_or("").trim();
                low.contains("atrial fibrillation")
                    || low.contains("afib")
                    || low.contains("atrial flutter")
                    || matches!(code, "49436004" | "5370000")
            })
            .collect();
        let other_active_anticoag = chart
            .active_medications
            .iter()
            .any(|m| !std::ptr::eq(m, target) && is_anticoag(m));
        if !afib_conds.is_empty() && !other_active_anticoag {
            let mut refs = target_refs.clone();
            for c in &afib_conds {
                refs.extend(c.provenances.iter().map(|p| p.citation_tag()));
            }
            hazards.push(DiscontinuationHazard {
                rule_id: "DISC-AFIB-ANTICOAG".to_string(),
                severity: "high_risk".to_string(),
                title: "Stopping sole oral anticoagulant in Atrial Fibrillation".to_string(),
                rationale:
                    "Discontinuing or holding sole oral anticoagulation in active Atrial Fibrillation exposes the patient to thromboembolic stroke risk; document peri-procedural/DOAC-transition plan and acknowledge risk."
                        .to_string(),
                evidence_refs: sorted_dedup(refs),
            });
        }
    }

    // 3. DISC-BETABLOCKER-REBOUND
    let is_bb = target_comps.iter().any(|d| {
        d.classes.contains(&DrugClass::BetaBlocker)
            || d.classes.contains(&DrugClass::NonSelectiveBetaBlocker)
    }) || target_low.contains("carvedilol")
        || target_low.contains("metoprolol")
        || target_low.contains("bisoprolol");
    if is_bb {
        hazards.push(DiscontinuationHazard {
            rule_id: "DISC-BETABLOCKER-REBOUND".to_string(),
            severity: "high_risk".to_string(),
            title: "Abrupt beta-blocker withdrawal rebound hazard".to_string(),
            rationale:
                "Abrupt discontinuation of beta-adrenergic blockade can precipitate rebound tachycardia, myocardial ischemia, or HFrEF decompensation; taper over 1–2 weeks or explicitly acknowledge clinical necessity."
                    .to_string(),
            evidence_refs: sorted_dedup(target_refs.clone()),
        });
    }

    // 4. DISC-PART2-BUPRENORPHINE
    let is_bup = target_comps
        .iter()
        .any(|d| d.classes.contains(&DrugClass::OpioidPartialAgonistSud))
        || target_rx == "1819"
        || target_low.contains("buprenorphine");
    if is_bup {
        hazards.push(DiscontinuationHazard {
            rule_id: "DISC-PART2-BUPRENORPHINE".to_string(),
            severity: "high_risk".to_string(),
            title: "Stopping opioid use disorder maintenance therapy (Buprenorphine)".to_string(),
            rationale:
                "Abrupt cessation of Buprenorphine maintenance therapy carries severe acute opioid withdrawal, relapse, and overdose mortality risk; coordinate specialist taper and patient consent."
                    .to_string(),
            evidence_refs: sorted_dedup(target_refs),
        });
    }

    hazards
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DsiKind {
    EvidenceBased,
    PredictiveGenerative,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsiRiskManagementSummary {
    pub validity_and_testing: String,
    pub fairness_and_equity: String,
    pub safety_and_human_gate: String,
    pub security_and_privacy: String,
    pub governance_and_review_cadence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DsiInterventionCard {
    pub dsi_id: String,
    pub title: String,
    pub kind: DsiKind,
    pub version: String,
    pub developer_and_funding: String,
    pub intended_use: String,
    pub target_population: String,
    pub out_of_scope_and_cautions: Vec<String>,
    pub bibliographic_citations: Vec<String>,
    pub input_data_and_trust_boundary: String,
    pub output_and_fda_cds_posture: String,
    pub risk_management: DsiRiskManagementSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentGovernanceVersion {
    pub artifact_id: String,
    pub title: String,
    pub version: String,
    pub clinical_owner: String,
    pub source_effective_date: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hti1DsiAttributesResponse {
    pub schema_statement: String,
    pub regulatory_note: String,
    pub runtime_version: String,
    pub policy_engine_version: String,
    pub terminology_manifest: TerminologyManifest,
    pub active_llm_provider: String,
    pub llm_baa_eligible: bool,
    pub data_class: DataClass,
    pub content_governance: Vec<ContentGovernanceVersion>,
    pub interventions: Vec<DsiInterventionCard>,
}

/// Builds the ONC HTI-1 (`45 CFR 170.315(b)(11)`) DSI Source-Attribute & FAVES Risk-Management manifest.
pub fn hti1_dsi_attributes(
    terminology_manifest: &TerminologyManifest,
    policy_engine_version: &str,
    active_llm_provider: &str,
    llm_baa_eligible: bool,
    data_class: DataClass,
) -> Hti1DsiAttributesResponse {
    let runtime_version = env!("CARGO_PKG_VERSION").to_string();
    let content_governance = vec![
        ContentGovernanceVersion {
            artifact_id: "gov-safety-lattice".to_string(),
            title: "Deterministic 4-Valued Medication & Discontinuation Safety Kernel".to_string(),
            version: policy_engine_version.to_string(),
            clinical_owner: "NextEHR Pharmacy & Therapeutics Safety Committee".to_string(),
            source_effective_date: "2026-12-01".to_string(),
        },
        ContentGovernanceVersion {
            artifact_id: "gov-terminology-lexicon".to_string(),
            title: format!(
                "Terminology & Sensitivity Inference Lexicon ({})",
                terminology_manifest.pack_id
            ),
            version: terminology_manifest.version.clone(),
            clinical_owner: "NextEHR Clinical Informatics & Privacy Architecture".to_string(),
            source_effective_date: "2026-12-01".to_string(),
        },
        ContentGovernanceVersion {
            artifact_id: "gov-redflag-lexicon".to_string(),
            title: "Negation-Aware Patient Emergency Red-Flag Triage Lexicon".to_string(),
            version: concat!("nextehr-redflag-lexicon-v", env!("CARGO_PKG_VERSION")).to_string(),
            clinical_owner: "NextEHR Ambulatory Triage Safety Board".to_string(),
            source_effective_date: "2026-12-01".to_string(),
        },
        ContentGovernanceVersion {
            artifact_id: "gov-smartsets-catalog".to_string(),
            title: "Outpatient SmartSets / Order Sets Catalog (5 Specialty Sets)".to_string(),
            version: "2026.1".to_string(),
            clinical_owner: "NextEHR Multi-Specialty Order Set Governance Council".to_string(),
            source_effective_date: "2026-11-01".to_string(),
        },
        ContentGovernanceVersion {
            artifact_id: "gov-acip-immunizations".to_string(),
            title: "Adult Preventive Immunization Care Gaps & Advisories (Influenza, PCV20/21, RZV)"
                .to_string(),
            version: "acip-adult-2024.10".to_string(),
            clinical_owner: "NextEHR Preventive Medicine & Geriatrics Committee".to_string(),
            source_effective_date: "2024-10-23".to_string(),
        },
        ContentGovernanceVersion {
            artifact_id: "gov-clinical-calculators".to_string(),
            title:
                "CHA₂DS₂-VASc / 2024 ESC CHA₂DS₂-VA, HAS-BLED, CKD-EPI 2021, CG CrCl & 4-Pillar HFrEF Equations"
                    .to_string(),
            version: concat!("calc-pack-v", env!("CARGO_PKG_VERSION")).to_string(),
            clinical_owner: "NextEHR Cardiology & Nephrology Methodologies Group".to_string(),
            source_effective_date: "2026-11-15".to_string(),
        },
    ];

    let interventions = vec![
        DsiInterventionCard {
            dsi_id: "dsi-safety-kernel".to_string(),
            title: "Deterministic 4-Valued Medication & Discontinuation Safety Kernel".to_string(),
            kind: DsiKind::EvidenceBased,
            version: policy_engine_version.to_string(),
            developer_and_funding: "NextEHR Contributors (open-source Apache-2.0; zero pharmaceutical sponsorship)".to_string(),
            intended_use: "Pre-commit and read-side screening for beta-lactam R1 cross-reactivity, renal/hepatic contraindications, DDI, CPIC PGx, geriatric ACB/Beers, MME, pregnancy/lactation, and withdrawal hazards.".to_string(),
            target_population: "Outpatient and transitional-care patients with US Core R4 clinical records.".to_string(),
            out_of_scope_and_cautions: vec![
                "Missing allergies or missing verified SCr/CrCl return Block/Indeterminate rather than silent Pass.".to_string(),
                "Never auto-executes orders or cancels external pharmacy dispenses without human clinician action.".to_string(),
            ],
            bibliographic_citations: vec![
                "CPIC Guideline for CYP2C19 and Clopidogrel Therapy (2022 Update)".to_string(),
                "FDA Metformin eGFR Labeling & Beers Criteria 2023".to_string(),
                "Beta-Lactam R1 Side-Chain Cross-Reactivity Consensus".to_string(),
            ],
            input_data_and_trust_boundary: "Asymmetric TrustTier lattice: hazard checks union all tiers (including patient/agent OTC reports), while permissive clearances (eGFR, CrCl, weight, NKDA) strictly require fresh ClinicianVerifiedEhr data.".to_string(),
            output_and_fda_cds_posture: "4-valued lattice (Pass/Info/Warn/Indeterminate/Block) with clickable [cite:Type/id#vN] provenance supporting independent clinician review under 21st Century Cures Act §3060(a) Non-Device CDS.".to_string(),
            risk_management: DsiRiskManagementSummary {
                validity_and_testing: "Verified continuously against NextEHR deterministic multi-gate evaluation suite and property-based state-machine tests.".to_string(),
                fairness_and_equity: "Uses race-free CKD-EPI 2021 eGFR; never infers pharmacogenomic risk (e.g., CYP2C19 or HLA-B) from patient race, ethnicity, or surname.".to_string(),
                safety_and_human_gate: "Enforces cryptographic two-phase humanVerifiedHumanClinician sign-off with TOCTOU safety_readset_sha256 concurrency checks and step-up challenges on Block overrides.".to_string(),
                security_and_privacy: "Operates on AES-256-GCM per-patient DEK-decrypted snapshots inside memory; zero raw PHI written to HMAC-SHA256 audit logs.".to_string(),
                governance_and_review_cadence: "Reviewed quarterly and upon FDA boxed-warning or CPIC Level A updates.".to_string(),
            },
        },
        DsiInterventionCard {
            dsi_id: "dsi-clinical-calculators".to_string(),
            title: "Provenance-Cited Clinical Risk Calculators (CHA₂DS₂-VASc / VA, HAS-BLED, KDIGO, Renal Divergence, HFrEF GDMT)".to_string(),
            kind: DsiKind::EvidenceBased,
            version: concat!("calc-pack-v", env!("CARGO_PKG_VERSION")).to_string(),
            developer_and_funding: "NextEHR Contributors (Apache-2.0; independent clinical informatics implementation)".to_string(),
            intended_use: "Point-of-care risk stratification, renal dosing equation comparison, and HFrEF 4-pillar target-dose tracking.".to_string(),
            target_population: "Adults >= 18 years in ambulatory cardiology, nephrology, and primary care.".to_string(),
            out_of_scope_and_cautions: vec![
                "Informational calculators never emit autonomous SafetySeverity Block verdicts.".to_string(),
                "HAS-BLED reports a verified lower bound plus explicit unknown_components rather than silently treating missing SBP or serial INRs as zero.".to_string(),
                "Cockcroft-Gault CrCl uses verified actual body weight when height/IBW is unrecorded.".to_string(),
            ],
            bibliographic_citations: vec![
                "2023 ACC/AHA/ACCP/HRS Guideline for Diagnosis and Management of Atrial Fibrillation".to_string(),
                "2024 ESC Guidelines for the Management of Atrial Fibrillation (sex-neutral CHA₂DS₂-VA)".to_string(),
                "Inker LA et al. New Creatinine- and Cystatin C-Based Equations to Estimate GFR without Race (NEJM 2021)".to_string(),
                "KDIGO 2024 Clinical Practice Guideline for the Evaluation and Management of CKD".to_string(),
                "2022 AHA/ACC/HFSA Guideline for the Management of Heart Failure".to_string(),
            ],
            input_data_and_trust_boundary: "Exclusively scores ClinicianVerifiedEhr conditions and fresh verified observations; patient/agent self-reported labs are quarantined from denominators and disclosed via unverified_exclusions_note.".to_string(),
            output_and_fda_cds_posture: "Component-level point breakdown with direct FHIR resource/version citations enabling independent clinician verification.".to_string(),
            risk_management: DsiRiskManagementSummary {
                validity_and_testing: "Unit- and gate-tested against poisoning attempts, unit conversions (umol/L vs mg/dL), and boundary thresholds.".to_string(),
                fairness_and_equity: "Displays race-free CKD-EPI 2021 eGFR alongside sex-parameterized Cockcroft-Gault CrCl (required by legacy FDA drug labels) and presents sex-neutral 2024 ESC CHA₂DS₂-VA alongside CHA₂DS₂-VASc.".to_string(),
                safety_and_human_gate: "Read-only clinical decision support; medication changes still require two-phase Orders gate approval.".to_string(),
                security_and_privacy: "Computed post-authorize_snapshot so withheld 42 CFR Part 2 or sensitive records never taint shared calculator outputs.".to_string(),
                governance_and_review_cadence: "Annual guideline review by Cardiology & Nephrology Methodologies Group.".to_string(),
            },
        },
        DsiInterventionCard {
            dsi_id: "dsi-care-gaps-and-smartsets".to_string(),
            title: "Deterministic Clinical & Preventive Care Gaps + Governed SmartSets".to_string(),
            kind: DsiKind::EvidenceBased,
            version: "2026.1".to_string(),
            developer_and_funding: "NextEHR Contributors (Apache-2.0)".to_string(),
            intended_use: "Surface overdue disease monitoring, senior ACIP preventive immunizations, and specialty-curated order sets.".to_string(),
            target_population: "Ambulatory adult and geriatric primary-care / specialty cohorts.".to_string(),
            out_of_scope_and_cautions: vec![
                "All medication candidates in SmartSets are unchecked by default and stage into PendedDraftOrder proposals.".to_string(),
                "Excludes outpatient ACS troponin order sets to prevent delayed emergency department transfer.".to_string(),
            ],
            bibliographic_citations: vec![
                "CDC ACIP Oct 2024 Adult Immunization Schedule (PCV20/PCV21, High-Dose Influenza, RZV)".to_string(),
                "ADA 2025 Standards of Care in Diabetes".to_string(),
            ],
            input_data_and_trust_boundary: "Vaccine gap closure strictly requires ClinicianVerifiedEhr completed Immunization resources.".to_string(),
            output_and_fda_cds_posture: "Cited care-gap checklist and versioned order sets with named clinical owners.".to_string(),
            risk_management: DsiRiskManagementSummary {
                validity_and_testing: "Deterministic reference-time evaluation (chart.as_of) with 7-day duplicate ServiceRequest order guard.".to_string(),
                fairness_and_equity: "Standardized age- and condition-based preventive prompts independent of payer status.".to_string(),
                safety_and_human_gate: "Clinician explicitly selects non-med ServiceRequests and signs medication proposals separately.".to_string(),
                security_and_privacy: "ServiceRequests undergo automatic sensitive lab/referral inference (HIV/STI, Behavioral Health, Part 2 SUD, Reproductive, Genetic) for default-deny external sharing.".to_string(),
                governance_and_review_cadence: "Annual review per SmartSet review_due schedule and ACIP schedule updates.".to_string(),
            },
        },
        DsiInterventionCard {
            dsi_id: "dsi-patient-red-flag-triage".to_string(),
            title: "Negation-Aware Patient Message Emergency Red-Flag Triage".to_string(),
            kind: DsiKind::EvidenceBased,
            version: concat!("nextehr-redflag-lexicon-v", env!("CARGO_PKG_VERSION")).to_string(),
            developer_and_funding: "NextEHR Contributors (Apache-2.0)".to_string(),
            intended_use: "Screen asynchronous patient portal messages for acute ACS, stroke, airway, or suicidality phrases to surface immediate 911/988 warning banners and escalate In Basket priority to Stat.".to_string(),
            target_population: "Patients submitting asynchronous messages via the Patient Vault.".to_string(),
            out_of_scope_and_cautions: vec![
                "Lexicon matching has false negatives on misspellings, non-English idioms, or atypical symptom descriptions; permanent 911/988 disclaimer is displayed before composition.".to_string(),
                "Escalates routing priority only — never provides an automated clinical diagnosis or autonomous reply.".to_string(),
            ],
            bibliographic_citations: vec![
                "AHA/ACC Acute Chest Pain Triage Guidance & 988 Suicide & Crisis Lifeline Protocol".to_string(),
            ],
            input_data_and_trust_boundary: "Inspects patient-submitted subject and message body prior to AES-256-GCM encryption.".to_string(),
            output_and_fda_cds_posture: "Deterministic emergency redirect banner + Stat In Basket priority flag.".to_string(),
            risk_management: DsiRiskManagementSummary {
                validity_and_testing: "Tested on positive acute symptom phrases and negated non-emergency phrases ('no chest pain').".to_string(),
                fairness_and_equity: "Includes both clinical terms and colloquial symptom expressions.".to_string(),
                safety_and_human_gate: "Always paired with pre-send static 911/988 emergency disclaimer; routed to human clinician In Basket.".to_string(),
                security_and_privacy: "Red-flag category and message text are stored exclusively inside AES-256-GCM encrypted_payload under the patient's DEK.".to_string(),
                governance_and_review_cadence: "Semi-annual Ambulatory Triage Safety Board lexicon audit.".to_string(),
            },
        },
        DsiInterventionCard {
            dsi_id: "dsi-grounded-clinical-copilot".to_string(),
            title: "Citation-Verified Clinical Workspace Copilot Synthesizer".to_string(),
            kind: DsiKind::PredictiveGenerative,
            version: format!("nextehr-copilot-v{} ({})", runtime_version, active_llm_provider),
            developer_and_funding: "NextEHR Contributors integrating configured LLM provider (Apache-2.0)".to_string(),
            intended_use: "Synthesize concise chart summaries and stage draft notes or pended order proposals with sentence-level FHIR provenance citations.".to_string(),
            target_population: "Authenticated clinicians querying an authorized patient chart.".to_string(),
            out_of_scope_and_cautions: vec![
                "Generative LLM outputs can hallucinate or flip medication polarity; post-generation verify_grounding tags any uncited, numerically mismatched, or polarity-flipped sentence as [Unverified].".to_string(),
                "Blocked automatically when data_class == LivePhi unless NEXTEHR_LLM_BAA_ELIGIBLE=true.".to_string(),
            ],
            bibliographic_citations: vec![
                "ONC HTI-1 45 CFR 170.315(b)(11) Predictive DSI Risk Management Framework (FAVES)".to_string(),
            ],
            input_data_and_trust_boundary: "Receives only the consent-filtered AuthorizedSnapshot CompiledChart; untrusted narrative cannot bypass deterministic safety rules.".to_string(),
            output_and_fda_cds_posture: "Grounded narrative + PendingReview proposals that cannot commit to FHIR store without VerifiedHumanClinician sign-off.".to_string(),
            risk_management: DsiRiskManagementSummary {
                validity_and_testing: "Adversarially tested in Gate 4 against prompt injection, numeric fabrication, and stopped-medication polarity flips.".to_string(),
                fairness_and_equity: "Constrained to cite objective chart artifacts rather than demographic heuristics.".to_string(),
                safety_and_human_gate: "Deterministic verify_grounding post-filter + mandatory human two-phase commit gate.".to_string(),
                security_and_privacy: format!(
                    "BAA eligibility guard enforced (active provider '{}', baa_eligible={}, data_class={:?}).",
                    active_llm_provider, llm_baa_eligible, data_class
                ),
                governance_and_review_cadence: "Continuous pilot telemetry monitoring (draft edit distance, override rates, SUS & NASA-TLX).".to_string(),
            },
        },
        DsiInterventionCard {
            dsi_id: "dsi-ambient-encounter-extractor".to_string(),
            title: "Ambient Encounter SOAP & Medication Read-Back Extractor".to_string(),
            kind: DsiKind::PredictiveGenerative,
            version: format!("nextehr-ambient-v{}", runtime_version),
            developer_and_funding: "NextEHR Contributors (Apache-2.0)".to_string(),
            intended_use: "Draft structured SOAP visit notes and extract candidate medication mentions from encounter transcripts.".to_string(),
            target_population: "Outpatient clinician-patient encounters with explicit recording consent.".to_string(),
            out_of_scope_and_cautions: vec![
                "ASR homophones and sound-alike drug names (e.g., hydralazine vs hydroxyzine) require explicit clinician read-back confirmation.".to_string(),
                "Never auto-signs Encounter notes or auto-commits MedicationRequests.".to_string(),
            ],
            bibliographic_citations: vec![
                "ISMP Confused Drug Names List & ONC HTI-1 Predictive DSI Governance".to_string(),
            ],
            input_data_and_trust_boundary: "Encounter transcript segments matched against chart context; outputs enter PendingReview queue.".to_string(),
            output_and_fda_cds_posture: "DraftNote and PendedDraftOrder proposals requiring explicit human read-back verification and signature.".to_string(),
            risk_management: DsiRiskManagementSummary {
                validity_and_testing: "Evaluated in Gate 7 for sound-alike drug read-back flags and two-phase proposal staging.".to_string(),
                fairness_and_equity: "Requires clinician review across accented speech or colloquial patient phrasing before chart commit.".to_string(),
                safety_and_human_gate: "Every extracted medication candidate runs through the deterministic 4-valued safety kernel before signing.".to_string(),
                security_and_privacy: "Subject to LivePhi BAA enforcement and per-patient AES-256-GCM proposal storage.".to_string(),
                governance_and_review_cadence: "Quarterly review of transcript extraction error telemetry and clinician edit distance.".to_string(),
            },
        },
    ];

    Hti1DsiAttributesResponse {
        schema_statement:
            "Structured per ONC HTI-1 45 CFR 170.315(b)(11) Decision Support Intervention (DSI) Source-Attribute Schema"
                .to_string(),
        regulatory_note:
            "NextEHR is an open-source reference architecture structured per the 45 CFR 170.315(b)(11) source-attribute and FAVES risk-management schema (not an ONC-certified Health IT Module)."
                .to_string(),
        runtime_version,
        policy_engine_version: policy_engine_version.to_string(),
        terminology_manifest: terminology_manifest.clone(),
        active_llm_provider: active_llm_provider.to_string(),
        llm_baa_eligible,
        data_class,
        content_governance,
        interventions,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::compile_chart;
    use crate::consent::{ActorRole, PolicyMode, authorize_snapshot};
    use crate::fhir::StoredResourceEnvelope;
    use crate::trust::TrustTier;
    use serde_json::json;

    #[test]
    fn clinical_scores_enforce_verified_inputs_and_guidelines() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let envs = vec![
            StoredResourceEnvelope::new(
                "p-maria",
                "epic",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                None,
                json!({
                    "resourceType": "Patient",
                    "id": "p-maria",
                    "name": [{ "text": "Maria Elena Garcia" }],
                    "gender": "female",
                    "birthDate": "1958-04-12"
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "epic",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                None,
                json!({
                    "resourceType": "Condition",
                    "id": "cond-afib",
                    "clinicalStatus": { "coding": [{ "code": "active" }] },
                    "code": { "coding": [{ "system": "http://snomed.info/sct", "code": "49436004", "display": "Atrial fibrillation" }] }
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "epic",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                None,
                json!({
                    "resourceType": "Condition",
                    "id": "cond-dm",
                    "clinicalStatus": { "coding": [{ "code": "active" }] },
                    "code": { "coding": [{ "system": "http://snomed.info/sct", "code": "44054006", "display": "Type 2 diabetes mellitus" }] }
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "epic",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                None,
                json!({
                    "resourceType": "Condition",
                    "id": "cond-ckd3b",
                    "clinicalStatus": { "coding": [{ "code": "active" }] },
                    "code": { "coding": [{ "system": "http://snomed.info/sct", "code": "700379002", "display": "Chronic kidney disease stage 3B" }] }
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "epic",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now - Duration::days(10)),
                json!({
                    "resourceType": "MedicationRequest",
                    "id": "med-lisinopril",
                    "status": "active",
                    "medicationCodeableConcept": {
                        "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "29046", "display": "Lisinopril 20 MG" }]
                    }
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "epic",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now - Duration::days(10)),
                json!({
                    "resourceType": "MedicationRequest",
                    "id": "med-warfarin",
                    "status": "active",
                    "medicationCodeableConcept": {
                        "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "11289", "display": "Warfarin 5 MG" }]
                    }
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "quest",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now - Duration::days(5)),
                json!({
                    "resourceType": "Observation",
                    "id": "obs-scr",
                    "status": "final",
                    "code": { "coding": [{ "system": "http://loinc.org", "code": "2160-0", "display": "Serum Creatinine" }] },
                    "valueQuantity": { "value": 1.92, "unit": "mg/dL" }
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "quest",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now - Duration::days(5)),
                json!({
                    "resourceType": "Observation",
                    "id": "obs-egfr",
                    "status": "final",
                    "code": { "coding": [{ "system": "http://loinc.org", "code": "98979-8", "display": "eGFR" }] },
                    "valueQuantity": { "value": 28.0, "unit": "mL/min/1.73m2" }
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "epic",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now - Duration::days(10)),
                json!({
                    "resourceType": "Observation",
                    "id": "obs-wt",
                    "status": "final",
                    "code": { "coding": [{ "system": "http://loinc.org", "code": "29463-7", "display": "Body Weight" }] },
                    "valueQuantity": { "value": 58.0, "unit": "kg" }
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "quest",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now - Duration::days(5)),
                json!({
                    "resourceType": "Observation",
                    "id": "obs-inr",
                    "status": "final",
                    "code": { "coding": [{ "system": "http://loinc.org", "code": "6301-6", "display": "INR" }] },
                    "valueQuantity": { "value": 2.4, "unit": "{INR}" }
                }),
            )
            .unwrap(),
            // Unverified self-reported normal eGFR and self-reported PCV20 vaccine MUST NOT poison scores
            StoredResourceEnvelope::new(
                "p-maria",
                "patient-app",
                TrustTier::PatientSelfReported,
                "v1",
                now,
                Some(now - Duration::days(1)),
                json!({
                    "resourceType": "Observation",
                    "id": "obs-poison-egfr",
                    "status": "final",
                    "code": { "coding": [{ "system": "http://loinc.org", "code": "98979-8", "display": "eGFR" }] },
                    "valueQuantity": { "value": 85.0, "unit": "mL/min/1.73m2" }
                }),
            )
            .unwrap(),
            StoredResourceEnvelope::new(
                "p-maria",
                "patient-app",
                TrustTier::PatientSelfReported,
                "v1",
                now,
                Some(now - Duration::days(1)),
                json!({
                    "resourceType": "Immunization",
                    "id": "imm-self-pcv20",
                    "status": "completed",
                    "vaccineCode": {
                        "coding": [{ "system": "http://hl7.org/fhir/sid/cvx", "code": "216", "display": "PCV20" }]
                    },
                    "occurrenceDateTime": (now - Duration::days(1)).to_rfc3339()
                }),
            )
            .unwrap(),
        ];

        let snap = authorize_snapshot(
            "p-maria",
            ActorRole::Clinician {
                clinician_id: "c1".into(),
                display_name: "Dr".into(),
            },
            &PolicyMode::FullClinician,
            envs,
            &lex,
            now,
        )
        .unwrap();
        let chart = compile_chart(&snap, &lex, now);
        let scores = compute_clinical_scores(&chart, &lex);

        assert!(scores.verified_inputs_only);
        assert!(scores.unverified_exclusions_note.is_some());
        assert!(scores.cha2ds2_vasc.applicable);
        assert_eq!(
            scores.cha2ds2_vasc.cha2ds2_vasc_score,
            scores.cha2ds2_vasc.cha2ds2_va_score + 1
        );
        assert!(!scores.cha2ds2_vasc.unscored_hints.is_empty());

        // HAS-BLED: SCr 1.92 < 2.26 must NOT score renal point; Labile INR must be unknown
        let renal_comp = scores
            .has_bled
            .components
            .iter()
            .find(|c| c.label.contains("Abnormal Renal"))
            .unwrap();
        assert_eq!(renal_comp.points, 0);
        assert!(
            scores
                .has_bled
                .unknown_components
                .iter()
                .any(|u| u.contains("Labile INR"))
        );

        // KDIGO G4 despite poisoned self-reported eGFR 85 + Stage 3b discordance
        assert_eq!(scores.kdigo_ckd.g_stage.as_deref(), Some("G4"));
        assert_eq!(scores.kdigo_ckd.a_stage, "A-unmeasured");
        assert!(scores.kdigo_ckd.problem_list_discordance.is_some());
        assert!(scores.renal_divergence.dosing_divergence_alert);

        // Self-reported PCV20 must NOT satisfy pneumococcal advisory
        let pneumo = scores
            .immunization_advisories
            .iter()
            .find(|a| a.advisory_id == "adv-pneumococcal-acip")
            .unwrap();
        assert_eq!(pneumo.status, "due");
    }

    #[test]
    fn order_sets_and_hti1_dsi_attributes_respect_safety_invariants() {
        let sets = order_sets_catalog();
        assert_eq!(sets.len(), 5);
        for s in &sets {
            assert!(!s.title.to_lowercase().contains("troponin"));
            for mc in &s.medication_candidates {
                assert!(!mc.default_selected, "meds must never be pre-checked");
            }
        }

        let lex = ClinicalLexicon::default();
        let dsi = hti1_dsi_attributes(
            &lex.manifest(),
            concat!("nextehr-safety-v", env!("CARGO_PKG_VERSION")),
            "deterministic-mock",
            false,
            DataClass::SyntheticOnly,
        );
        assert_eq!(dsi.runtime_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(dsi.policy_engine_version, "nextehr-safety-v1.0.0");
        assert!(dsi.schema_statement.contains("170.315(b)(11)"));
        assert_eq!(dsi.interventions.len(), 6);
        assert!(
            dsi.interventions
                .iter()
                .any(|i| i.kind == DsiKind::EvidenceBased)
        );
        assert!(
            dsi.interventions
                .iter()
                .any(|i| i.kind == DsiKind::PredictiveGenerative)
        );
    }
}
