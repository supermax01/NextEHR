use chrono::{DateTime, Duration, Utc};
use nextehr_core::compiler::{
    AllergyStatus, CompiledChart, CompiledCondition, CompiledMedication, LabPoint,
    is_safety_relevant,
};
use nextehr_core::consent::ChartCompleteness;
use nextehr_core::fhir::QuarantineReason;
use nextehr_core::lexicon::{
    AnalyteKind, BetaLactamR1Group, ClinicalLexicon, DrugClass, DrugEntry, QtcRisk,
    RenalClearanceRule,
};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const POLICY_ENGINE_VERSION: &str = concat!("nextehr-safety-v", env!("CARGO_PKG_VERSION"));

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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CareGapPriority {
    Critical, // sorts first
    Watch,
    Routine,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CareGapAction {
    Simulate,
    OrderLabs,
    RecordVitals,
    DocumentAllergy,
    ReviewMeds,
    DraftNote,
    Immunize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CareGapItem {
    pub gap_id: String,
    pub priority: CareGapPriority,
    pub title: String,
    pub rationale: String,
    pub action_kind: CareGapAction,
    pub action_label: String,
    pub evidence_refs: Vec<String>,
    pub last_observed_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CareGapCounts {
    pub critical: usize,
    pub watch: usize,
    pub routine: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CareGapContext {
    pub pending_draft_notes: usize,
}

/// Brief-compatible entry point (built-in lexicon, empty context).
pub fn compute_care_gaps(chart: &CompiledChart, safety: &SafetyReport) -> Vec<CareGapItem> {
    compute_care_gaps_with_context(
        chart,
        safety,
        &ClinicalLexicon::default(),
        &CareGapContext::default(),
    )
}

pub fn care_gap_counts(gaps: &[CareGapItem]) -> CareGapCounts {
    let mut counts = CareGapCounts::default();
    for g in gaps {
        match g.priority {
            CareGapPriority::Critical => counts.critical += 1,
            CareGapPriority::Watch => counts.watch += 1,
            CareGapPriority::Routine => counts.routine += 1,
        }
    }
    counts
}

fn looks_like_resource_ref(s: &str) -> bool {
    if let Some((ty, rest)) = s.split_once('/') {
        !ty.is_empty()
            && !rest.is_empty()
            && ty.chars().next().is_some_and(|c| c.is_ascii_uppercase())
            && ty.chars().all(|c| c.is_ascii_alphanumeric())
            && !rest.contains(char::is_whitespace)
    } else {
        false
    }
}

fn sorted_dedup(mut refs: Vec<String>) -> Vec<String> {
    refs.sort();
    refs.dedup();
    refs
}

fn latest_verified_point(chart: &CompiledChart, kind: AnalyteKind) -> Option<&LabPoint> {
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

fn days_since_point(as_of: DateTime<Utc>, pt: &LabPoint) -> i64 {
    (as_of - pt.effective_time).num_days()
}

fn fmt_date(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d").to_string()
}

fn matching_active_conditions<F>(chart: &CompiledChart, pred: F) -> Vec<&CompiledCondition>
where
    F: Fn(&str, &str) -> bool,
{
    chart
        .conditions
        .iter()
        .filter(|c| {
            if c.clinical_status != "active" {
                return false;
            }
            let low = c.display.to_lowercase();
            let code = c.code.as_deref().unwrap_or("").trim();
            pred(&low, code)
        })
        .collect()
}

/// Pure + deterministic. Reference time = `chart.as_of`. Output sorted by (priority, gap_id).
pub fn compute_care_gaps_with_context(
    chart: &CompiledChart,
    safety: &SafetyReport,
    lexicon: &ClinicalLexicon,
    ctx: &CareGapContext,
) -> Vec<CareGapItem> {
    let as_of = chart.as_of;
    let mut gaps: Vec<CareGapItem> = Vec::new();

    let mut active_classes: HashSet<DrugClass> = HashSet::new();
    let mut active_rxnorms: HashSet<String> = HashSet::new();
    let mut biguanide_meds: Vec<&CompiledMedication> = Vec::new();
    let mut raas_meds: Vec<&CompiledMedication> = Vec::new();
    let mut vka_meds: Vec<&CompiledMedication> = Vec::new();
    let mut gdmt_core_meds: Vec<&CompiledMedication> = Vec::new();

    for m in &chart.active_medications {
        let comps = lexicon.lookup_drug_components(m.rxnorm_code.as_deref(), &m.medication_name);
        if let Some(rx) = m.rxnorm_code.as_deref() {
            let trimmed = rx.trim();
            if !trimmed.is_empty() {
                active_rxnorms.insert(trimmed.to_string());
            }
        }
        let mut is_biguanide = false;
        let mut is_raas = false;
        let mut is_vka = false;
        let mut is_gdmt_core = false;
        for d in comps {
            active_rxnorms.insert(d.rxnorm.to_string());
            for &cls in d.classes {
                active_classes.insert(cls);
                if cls == DrugClass::Biguanide {
                    is_biguanide = true;
                }
                if matches!(
                    cls,
                    DrugClass::AceInhibitor
                        | DrugClass::Arb
                        | DrugClass::Arni
                        | DrugClass::PotassiumSparingDiuretic
                ) {
                    is_raas = true;
                }
                if cls == DrugClass::VitaminKAntagonist {
                    is_vka = true;
                }
                if matches!(
                    cls,
                    DrugClass::BetaBlocker
                        | DrugClass::AceInhibitor
                        | DrugClass::Arb
                        | DrugClass::Arni
                ) {
                    is_gdmt_core = true;
                }
            }
        }
        if is_biguanide {
            biguanide_meds.push(m);
        }
        if is_raas {
            raas_meds.push(m);
        }
        if is_vka {
            vka_meds.push(m);
        }
        if is_gdmt_core {
            gdmt_core_meds.push(m);
        }
    }

    let diabetes_conds = matching_active_conditions(chart, |low, code| {
        (low.contains("diabetes") && !low.contains("insipidus"))
            || matches!(code, "44054006" | "73211009" | "46635009")
    });
    let ckd_conds = matching_active_conditions(chart, |low, code| {
        low.contains("chronic kidney disease")
            || low.contains("ckd")
            || matches!(code, "709044004" | "700379002" | "431857002" | "433144002")
    });
    let hfref_conds = matching_active_conditions(chart, |low, code| {
        low.contains("reduced ejection") || low.contains("hfref") || code == "703272007"
    });

    // 1. GAP-SAFETY-BLOCK
    let block_findings: Vec<&SafetyFinding> = safety
        .findings
        .iter()
        .filter(|f| f.severity == SafetySeverity::Block)
        .collect();
    if !block_findings.is_empty() {
        let n = block_findings.len();
        let mut ids: Vec<String> = block_findings.iter().map(|f| f.rule_id.clone()).collect();
        ids.sort();
        ids.dedup();
        let ids_joined = ids.into_iter().take(3).collect::<Vec<_>>().join(", ");
        let ev: Vec<String> = block_findings
            .iter()
            .flat_map(|f| f.evidence_refs.iter())
            .filter(|r| looks_like_resource_ref(r))
            .cloned()
            .collect();
        gaps.push(CareGapItem {
            gap_id: "GAP-SAFETY-BLOCK".to_string(),
            priority: CareGapPriority::Critical,
            title: "Active medication blocked by safety kernel".to_string(),
            rationale: format!(
                "{} Block finding(s) on current medications: {}. Resolve or document an override.",
                n, ids_joined
            ),
            action_kind: CareGapAction::ReviewMeds,
            action_label: "Review medications".to_string(),
            evidence_refs: sorted_dedup(ev),
            last_observed_at: None,
        });
    }

    // 2. GAP-ALLERGY-UNKNOWN
    if chart.safety_banner.allergy_status == AllergyStatus::UnknownNoData {
        gaps.push(CareGapItem {
            gap_id: "GAP-ALLERGY-UNKNOWN".to_string(),
            priority: CareGapPriority::Critical,
            title: "Allergy status not documented".to_string(),
            rationale: "No clinician-verified allergy or NKDA entry. Every new order will Block until allergy status is recorded.".to_string(),
            action_kind: CareGapAction::DocumentAllergy,
            action_label: "Document allergies or NKDA".to_string(),
            evidence_refs: Vec::new(),
            last_observed_at: None,
        });
    }

    // 3. GAP-METFORMIN-EGFR
    if !biguanide_meds.is_empty()
        && let Some(e) = chart.safety_banner.verified_egfr
        && e < 45.0
    {
        let egfr_pt = latest_verified_point(chart, AnalyteKind::Egfr);
        let mut ev: Vec<String> = biguanide_meds
            .iter()
            .flat_map(|m| m.provenances.iter().map(|p| p.citation_tag()))
            .collect();
        if let Some(pt) = egfr_pt {
            ev.push(pt.provenance.citation_tag());
        }
        let (priority, title, rationale) = if e < 30.0 {
            (
                CareGapPriority::Critical,
                "Metformin with eGFR below 30".to_string(),
                format!(
                    "Verified eGFR {:.0} mL/min/1.73m² — metformin is contraindicated; discontinue.",
                    e
                ),
            )
        } else {
            (
                CareGapPriority::Watch,
                "Metformin with eGFR below 45".to_string(),
                format!(
                    "Verified eGFR {:.0} mL/min/1.73m² — do not initiate; cap at 1000 mg/day and reassess.",
                    e
                ),
            )
        };
        gaps.push(CareGapItem {
            gap_id: "GAP-METFORMIN-EGFR".to_string(),
            priority,
            title,
            rationale,
            action_kind: CareGapAction::ReviewMeds,
            action_label: "Review metformin".to_string(),
            evidence_refs: sorted_dedup(ev),
            last_observed_at: egfr_pt.map(|p| p.effective_time),
        });
    }

    // 4 & 5. GAP-K-RAAS and GAP-K-MONITOR
    if !raas_meds.is_empty() {
        let k_pt = latest_verified_point(chart, AnalyteKind::Potassium);
        let med_ev = || -> Vec<String> {
            raas_meds
                .iter()
                .flat_map(|m| m.provenances.iter().map(|p| p.citation_tag()))
                .collect()
        };
        if let Some(pt) = k_pt
            && days_since_point(as_of, pt) <= 180
            && pt.value > 5.0
        {
            let mut ev = med_ev();
            ev.push(pt.provenance.citation_tag());
            let med_names = raas_meds
                .iter()
                .map(|m| m.medication_name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            let priority = if pt.value >= 5.5 {
                CareGapPriority::Critical
            } else {
                CareGapPriority::Watch
            };
            gaps.push(CareGapItem {
                gap_id: "GAP-K-RAAS".to_string(),
                priority,
                title: format!("Potassium {:.1} on RAAS / K⁺-sparing therapy", pt.value),
                rationale: format!(
                    "Verified K⁺ {:.1} mmol/L on {} while on {}. Recheck BMP and review dose.",
                    pt.value,
                    fmt_date(pt.effective_time),
                    med_names
                ),
                action_kind: CareGapAction::ReviewMeds,
                action_label: "Review RAAS / K⁺".to_string(),
                evidence_refs: sorted_dedup(ev),
                last_observed_at: Some(pt.effective_time),
            });
        }

        if k_pt.is_none_or(|pt| days_since_point(as_of, pt) > 365) {
            let mut ev = med_ev();
            if let Some(pt) = k_pt {
                ev.push(pt.provenance.citation_tag());
            }
            let last_s = k_pt
                .map(|pt| fmt_date(pt.effective_time))
                .unwrap_or_else(|| "never".to_string());
            gaps.push(CareGapItem {
                gap_id: "GAP-K-MONITOR".to_string(),
                priority: CareGapPriority::Routine,
                title: "No potassium in 12 months on RAAS therapy".to_string(),
                rationale: format!(
                    "Last verified K⁺: {}. Annual BMP recommended on ACEi/ARB/ARNI/MRA.",
                    last_s
                ),
                action_kind: CareGapAction::OrderLabs,
                action_label: "Order BMP".to_string(),
                evidence_refs: sorted_dedup(ev),
                last_observed_at: k_pt.map(|p| p.effective_time),
            });
        }
    }

    // 6. GAP-WARFARIN-INR
    if !vka_meds.is_empty() {
        let inr_pt = latest_verified_point(chart, AnalyteKind::Inr);
        if inr_pt.is_none_or(|pt| days_since_point(as_of, pt) > 30) {
            let mut ev: Vec<String> = vka_meds
                .iter()
                .flat_map(|m| m.provenances.iter().map(|p| p.citation_tag()))
                .collect();
            if let Some(pt) = inr_pt {
                ev.push(pt.provenance.citation_tag());
            }
            let priority = if inr_pt.is_none_or(|pt| days_since_point(as_of, pt) > 60) {
                CareGapPriority::Critical
            } else {
                CareGapPriority::Watch
            };
            let prefix = match inr_pt {
                Some(pt) => format!(
                    "Last verified INR: {:.1} on {}",
                    pt.value,
                    fmt_date(pt.effective_time)
                ),
                None => "No verified INR on file".to_string(),
            };
            gaps.push(CareGapItem {
                gap_id: "GAP-WARFARIN-INR".to_string(),
                priority,
                title: "INR overdue on warfarin".to_string(),
                rationale: format!("{} — monitor at least every 4 weeks on warfarin.", prefix),
                action_kind: CareGapAction::OrderLabs,
                action_label: "Order INR".to_string(),
                evidence_refs: sorted_dedup(ev),
                last_observed_at: inr_pt.map(|p| p.effective_time),
            });
        }
    }

    // 7. GAP-RENAL-MONITOR
    let has_ckd_or_low_egfr =
        !ckd_conds.is_empty() || chart.safety_banner.verified_egfr.is_some_and(|e| e < 60.0);
    if has_ckd_or_low_egfr {
        let scr_pt = latest_verified_point(chart, AnalyteKind::Creatinine);
        let egfr_pt = latest_verified_point(chart, AnalyteKind::Egfr);
        let has_fresh_renal = scr_pt.is_some_and(|pt| days_since_point(as_of, pt) <= 180)
            || egfr_pt.is_some_and(|pt| days_since_point(as_of, pt) <= 180);
        if !has_fresh_renal {
            let mut ev: Vec<String> = ckd_conds
                .iter()
                .filter_map(|c| c.provenances.first().map(|p| p.citation_tag()))
                .collect();
            if let Some(pt) = scr_pt {
                ev.push(pt.provenance.citation_tag());
            }
            if let Some(pt) = egfr_pt {
                ev.push(pt.provenance.citation_tag());
            }
            let last_dt = match (scr_pt, egfr_pt) {
                (Some(a), Some(b)) => Some(a.effective_time.max(b.effective_time)),
                (Some(a), None) => Some(a.effective_time),
                (None, Some(b)) => Some(b.effective_time),
                (None, None) => None,
            };
            let last_s = last_dt.map(fmt_date).unwrap_or_else(|| "never".to_string());
            gaps.push(CareGapItem {
                gap_id: "GAP-RENAL-MONITOR".to_string(),
                priority: CareGapPriority::Watch,
                title: "Renal function not checked in 6 months".to_string(),
                rationale: format!(
                    "CKD or eGFR < 60 without a verified creatinine/eGFR since {}.",
                    last_s
                ),
                action_kind: CareGapAction::OrderLabs,
                action_label: "Order renal panel".to_string(),
                evidence_refs: sorted_dedup(ev),
                last_observed_at: last_dt,
            });
        }
    }

    // 8. GAP-A1C-OVERDUE
    if !diabetes_conds.is_empty() {
        let a1c_pt = latest_verified_point(chart, AnalyteKind::Hba1c);
        let overdue = match a1c_pt {
            None => true,
            Some(pt) if pt.value >= 7.0 => days_since_point(as_of, pt) > 90,
            Some(pt) => days_since_point(as_of, pt) > 180,
        };
        if overdue {
            let mut ev: Vec<String> = diabetes_conds
                .iter()
                .filter_map(|c| c.provenances.first().map(|p| p.citation_tag()))
                .collect();
            if let Some(pt) = a1c_pt {
                ev.push(pt.provenance.citation_tag());
            }
            let priority = if a1c_pt.is_none_or(|pt| pt.value >= 8.0) {
                CareGapPriority::Watch
            } else {
                CareGapPriority::Routine
            };
            let prefix = match a1c_pt {
                Some(pt) => format!(
                    "Last verified HbA1c: {:.1}% on {}",
                    pt.value,
                    fmt_date(pt.effective_time)
                ),
                None => "No verified HbA1c on file".to_string(),
            };
            gaps.push(CareGapItem {
                gap_id: "GAP-A1C-OVERDUE".to_string(),
                priority,
                title: "HbA1c overdue".to_string(),
                rationale: format!(
                    "{} — ADA: every 3 months above goal, every 6 months at goal.",
                    prefix
                ),
                action_kind: CareGapAction::OrderLabs,
                action_label: "Order HbA1c".to_string(),
                evidence_refs: sorted_dedup(ev),
                last_observed_at: a1c_pt.map(|p| p.effective_time),
            });
        }
    }

    // 9. GAP-VITALS-STALE
    {
        let mut missing: Vec<&str> = Vec::new();
        let mut ev: Vec<String> = Vec::new();
        let mut latest_stale: Option<DateTime<Utc>> = None;
        for (kind, label) in [
            (AnalyteKind::SystolicBp, "blood pressure"),
            (AnalyteKind::HeartRate, "heart rate"),
            (AnalyteKind::Spo2, "SpO₂"),
        ] {
            let pt = latest_verified_point(chart, kind);
            if pt.is_none_or(|p| days_since_point(as_of, p) > 90) {
                missing.push(label);
                if let Some(p) = pt {
                    ev.push(p.provenance.citation_tag());
                    latest_stale = Some(
                        latest_stale.map_or(p.effective_time, |cur| cur.max(p.effective_time)),
                    );
                }
            }
        }
        if !missing.is_empty() {
            gaps.push(CareGapItem {
                gap_id: "GAP-VITALS-STALE".to_string(),
                priority: CareGapPriority::Watch,
                title: "Clinic vitals missing or stale".to_string(),
                rationale: format!(
                    "No clinician-verified {} in the last 90 days.",
                    missing.join(", ")
                ),
                action_kind: CareGapAction::RecordVitals,
                action_label: "Record vitals".to_string(),
                evidence_refs: sorted_dedup(ev),
                last_observed_at: latest_stale,
            });
        }
    }

    // 10 & 11. GAP-HFREF-GDMT and GAP-HFREF-PILLARS
    if !hfref_conds.is_empty() {
        let has_bb = active_classes.contains(&DrugClass::BetaBlocker);
        let has_core_raas = active_classes.contains(&DrugClass::AceInhibitor)
            || active_classes.contains(&DrugClass::Arb)
            || active_classes.contains(&DrugClass::Arni);
        let cond_ev: Vec<String> = hfref_conds
            .iter()
            .filter_map(|c| c.provenances.first().map(|p| p.citation_tag()))
            .collect();
        if !has_bb || !has_core_raas {
            let mut missing_core: Vec<&str> = Vec::new();
            if !has_bb {
                missing_core.push("evidence-based beta-blocker");
            }
            if !has_core_raas {
                missing_core.push("ACEi/ARB/ARNI");
            }
            gaps.push(CareGapItem {
                gap_id: "GAP-HFREF-GDMT".to_string(),
                priority: CareGapPriority::Watch,
                title: "HFrEF without core GDMT".to_string(),
                rationale: format!("Missing: {}.", missing_core.join(", ")),
                action_kind: CareGapAction::ReviewMeds,
                action_label: "Review GDMT".to_string(),
                evidence_refs: sorted_dedup(cond_ev),
                last_observed_at: None,
            });
        } else {
            let has_sglt2 = active_classes.contains(&DrugClass::Sglt2Inhibitor);
            let has_mra = active_rxnorms.contains("9997")
                || active_rxnorms.contains("298869")
                || chart.active_medications.iter().any(|m| {
                    ClinicalLexicon::matches_term(&m.medication_name.to_lowercase(), "eplerenone")
                });
            if !has_sglt2 || !has_mra {
                let mut missing_pillars: Vec<&str> = Vec::new();
                if !has_sglt2 {
                    missing_pillars.push("SGLT2 inhibitor");
                }
                if !has_mra {
                    missing_pillars.push("MRA");
                }
                let mut ev = cond_ev;
                ev.extend(
                    gdmt_core_meds
                        .iter()
                        .flat_map(|m| m.provenances.iter().map(|p| p.citation_tag())),
                );
                gaps.push(CareGapItem {
                    gap_id: "GAP-HFREF-PILLARS".to_string(),
                    priority: CareGapPriority::Routine,
                    title: "Consider remaining HFrEF GDMT pillars".to_string(),
                    rationale: format!(
                        "On beta-blocker + RAAS inhibitor; not on {}. Simulate before drafting.",
                        missing_pillars.join(", ")
                    ),
                    action_kind: CareGapAction::Simulate,
                    action_label: "Simulate addition".to_string(),
                    evidence_refs: sorted_dedup(ev),
                    last_observed_at: None,
                });
            }
        }
    }

    // 12. GAP-NOTE-PENDING
    if ctx.pending_draft_notes > 0 {
        gaps.push(CareGapItem {
            gap_id: "GAP-NOTE-PENDING".to_string(),
            priority: CareGapPriority::Watch,
            title: format!(
                "{} draft note(s) awaiting signature",
                ctx.pending_draft_notes
            ),
            rationale: "Unsigned draft notes expire 15 minutes after staging; sign or re-stage."
                .to_string(),
            action_kind: CareGapAction::DraftNote,
            action_label: "Review draft note".to_string(),
            evidence_refs: Vec::new(),
            last_observed_at: None,
        });
    }

    // 13. GAP-NOTE-MISSING
    if let Some((newest_enc, t)) = chart
        .encounters
        .iter()
        .filter_map(|e| e.period_start.map(|dt| (e, dt)))
        .filter(|(_, dt)| *dt <= as_of + Duration::days(1))
        .max_by(|(ea, ta), (eb, tb)| ta.cmp(tb).then_with(|| eb.id.cmp(&ea.id)))
        && (as_of - t) <= Duration::days(30)
    {
        let has_linked_or_same_day_doc = chart.documents.iter().any(|d| {
            d.encounter_id.as_deref() == Some(newest_enc.id.as_str())
                || (d.created_at - t).abs() <= Duration::days(1)
        });
        if !has_linked_or_same_day_doc {
            gaps.push(CareGapItem {
                gap_id: "GAP-NOTE-MISSING".to_string(),
                priority: CareGapPriority::Routine,
                title: format!("Visit on {} has no signed note", fmt_date(t)),
                rationale: format!(
                    "{} encounter for “{}” has no linked signed note.",
                    newest_enc.class_display, newest_enc.reason
                ),
                action_kind: CareGapAction::DraftNote,
                action_label: "Write visit note".to_string(),
                evidence_refs: vec![newest_enc.provenance.citation_tag()],
                last_observed_at: Some(t),
            });
        }
    }

    // 14 & 15. Senior Preventive Immunization Care Gaps (strictly gated to age >= 65.0)
    if chart.safety_banner.age_years.is_some_and(|age| age >= 65.0) {
        let cutoff = as_of + Duration::days(1);
        let verified_imms: Vec<_> = chart
            .immunizations
            .iter()
            .filter(|i| i.trust_tier.is_clinician_verified() && i.status == "completed")
            .collect();

        // GAP-IMM-INFLUENZA
        let flu_records: Vec<_> = verified_imms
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
        let has_fresh_flu = flu_records.iter().any(|i| {
            i.occurrence_time
                .is_some_and(|occ| occ <= cutoff && (as_of - occ).num_days() <= 365)
        });
        if !has_fresh_flu {
            let latest_prior = flu_records
                .iter()
                .copied()
                .max_by_key(|i| i.occurrence_time);
            let last_dt = latest_prior.and_then(|i| i.occurrence_time);
            let ev = latest_prior
                .map(|i| vec![i.provenance.citation_tag()])
                .unwrap_or_default();
            let rationale = match last_dt {
                Some(dt) => format!(
                    "Last clinician-verified influenza vaccine on {} (> 365 days ago) — high-dose or adjuvanted seasonal influenza vaccine (CVX 197) preferred for adults >= 65.",
                    fmt_date(dt)
                ),
                None => "No clinician-verified seasonal influenza vaccine on file — high-dose or adjuvanted influenza vaccine (CVX 197) preferred for adults >= 65."
                    .to_string(),
            };
            gaps.push(CareGapItem {
                gap_id: "GAP-IMM-INFLUENZA".to_string(),
                priority: CareGapPriority::Routine,
                title: "Annual senior influenza vaccine due".to_string(),
                rationale,
                action_kind: CareGapAction::Immunize,
                action_label: "Record influenza vaccine".to_string(),
                evidence_refs: sorted_dedup(ev),
                last_observed_at: last_dt,
            });
        }

        // GAP-IMM-PNEUMOCOCCAL
        let has_pcv20_or_21 = verified_imms.iter().any(|i| {
            let cvx = i.cvx_code.as_deref().unwrap_or("").trim();
            let low = i.vaccine_display.to_lowercase();
            matches!(cvx, "216" | "327")
                || low.contains("pcv20")
                || low.contains("pcv21")
                || low.contains("prevnar 20")
                || low.contains("capvaxive")
        });
        let pcv15_rec = verified_imms.iter().copied().find(|i| {
            i.cvx_code.as_deref().unwrap_or("").trim() == "215"
                || i.vaccine_display.to_lowercase().contains("pcv15")
        });
        let ppsv23_rec = verified_imms.iter().copied().find(|i| {
            let cvx = i.cvx_code.as_deref().unwrap_or("").trim();
            let low = i.vaccine_display.to_lowercase();
            cvx == "33" || low.contains("ppsv23") || low.contains("pneumovax")
        });
        let pneumo_complete = has_pcv20_or_21 || (pcv15_rec.is_some() && ppsv23_rec.is_some());
        if !pneumo_complete {
            let partial = ppsv23_rec.or(pcv15_rec);
            let last_dt = partial.and_then(|i| i.occurrence_time);
            let ev = partial
                .map(|i| vec![i.provenance.citation_tag()])
                .unwrap_or_default();
            let rationale = if let Some(p) = partial {
                format!(
                    "Incomplete pneumococcal series ({} alone does not complete conjugate coverage) — administer PCV20 (CVX 216) or PCV21 (CVX 327).",
                    p.vaccine_display
                )
            } else {
                "No clinician-verified PCV20 (CVX 216) or PCV21 (CVX 327) pneumococcal conjugate vaccine on file for adult >= 65."
                    .to_string()
            };
            gaps.push(CareGapItem {
                gap_id: "GAP-IMM-PNEUMOCOCCAL".to_string(),
                priority: CareGapPriority::Routine,
                title: "Pneumococcal conjugate vaccine (PCV20/PCV21) due".to_string(),
                rationale,
                action_kind: CareGapAction::Immunize,
                action_label: "Record PCV20/PCV21 vaccine".to_string(),
                evidence_refs: sorted_dedup(ev),
                last_observed_at: last_dt,
            });
        }
    }

    gaps.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.gap_id.cmp(&b.gap_id))
    });
    gaps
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
        let mut med_findings = evaluate_candidate_internal(&candidate, chart, lexicon, as_of, true);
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
    let cand_components = lexicon
        .lookup_drug_components(candidate.rxnorm_code.as_deref(), &candidate.medication_name);
    let primary_drug = cand_components.first().copied();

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
                    } else if let Some(cand_comps) =
                        (!cand_components.is_empty()).then_some(&cand_components)
                        && !lexicon
                            .lookup_drug_components(None, &allergy.substance)
                            .is_empty()
                    {
                        for &cand_comp in cand_comps.iter() {
                            for al_comp in lexicon.lookup_drug_components(None, &allergy.substance)
                            {
                                check_drug_vs_allergy_entry(
                                    cand_comp,
                                    al_comp,
                                    &allergy.substance,
                                    &allergy.criticality,
                                    &allergy.provenance.citation_tag(),
                                    &mut findings,
                                );
                            }
                        }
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

                if !cand_components.is_empty() {
                    let al_components = lexicon
                        .lookup_drug_components(allergy.rxnorm_code.as_deref(), &allergy.substance);
                    if !al_components.is_empty() {
                        for &cand_comp in &cand_components {
                            for &al_comp in &al_components {
                                check_drug_vs_allergy_entry(
                                    cand_comp,
                                    al_comp,
                                    &allergy.substance,
                                    &allergy.criticality,
                                    &allergy.provenance.citation_tag(),
                                    &mut findings,
                                );
                            }
                        }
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
            rationale: "Proposed medication dose and frequency must be strictly positive."
                .to_string(),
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

    let Some(cand_drug) = primary_drug else {
        if let Some(ov) = lexicon
            .lookup_overlay_drug(candidate.rxnorm_code.as_deref(), &candidate.medication_name)
        {
            if chart.safety_banner.pregnancy_indicator && ov.teratogenic_in_pregnancy {
                findings.push(SafetyFinding {
                    rule_id: "COND-PREGNANCY-TERATOGEN".to_string(),
                    severity: SafetySeverity::Block,
                    title: format!("Contraindicated in Pregnancy ({})", ov.generic_name),
                    rationale: format!(
                        "Active pregnancy condition or positive hCG documented; {} carries teratogenic risk.",
                        ov.generic_name
                    ),
                    evidence_refs: Vec::new(),
                });
            }
            if chart.safety_banner.hepatic_impairment_indicator && ov.hepatic_contraindicated {
                findings.push(SafetyFinding {
                    rule_id: "HEPATIC-CONTRAINDICATION".to_string(),
                    severity: SafetySeverity::Block,
                    title: format!("Hepatic Contraindication ({})", ov.generic_name),
                    rationale: format!(
                        "Documented cirrhosis/hepatic impairment or elevated transaminases/bilirubin; {} is contraindicated.",
                        ov.generic_name
                    ),
                    evidence_refs: Vec::new(),
                });
            }
            if let Some(reason) = &ov.beers_geriatric_avoid
                && chart.safety_banner.age_years.is_some_and(|a| a >= 65.0)
            {
                let severity = if has_high_risk_geriatric_vulnerability(chart) {
                    SafetySeverity::Block
                } else {
                    SafetySeverity::Warn
                };
                findings.push(SafetyFinding {
                    rule_id: "GERIATRIC-BEERS-HIGH-RISK".to_string(),
                    severity,
                    title: format!("AGS Beers Criteria Alert ({})", ov.generic_name),
                    rationale: reason.clone(),
                    evidence_refs: Vec::new(),
                });
            }
            if let Some(dose) = candidate.dose_mg
                && dose > 0.0
                && !candidate.daily_frequency.is_some_and(|f| f <= 0.0)
                && let Some(max_daily) = ov.max_daily_dose_mg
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
                            ov.generic_name, daily_total, max_daily
                        ),
                        evidence_refs: Vec::new(),
                    });
                }
            }
            return findings;
        }
        findings.push(SafetyFinding {
            rule_id: "LEXICON-UNCODED-DRUG".to_string(),
            severity: SafetySeverity::Indeterminate,
            title: format!("Unrecognized Medication: {}", candidate.medication_name),
            rationale: "Medication is not in the deterministic formulary terminology pack; clinician must manually verify DDI and organ dosing.".to_string(),
            evidence_refs: Vec::new(),
        });
        return findings;
    };

    // 2. High-Risk Drug-Drug Interactions & QTc Stacking across ALL TrustTiers and Combo Ingredients
    for active in &chart.active_medications {
        if is_existing_active && active.medication_name == candidate.medication_name {
            continue;
        }
        let active_components =
            lexicon.lookup_drug_components(active.rxnorm_code.as_deref(), &active.medication_name);
        if !active_components.is_empty() {
            let refs: Vec<String> = active
                .provenances
                .iter()
                .map(|p| p.citation_tag())
                .collect();
            for &cand_comp in &cand_components {
                for &active_comp in &active_components {
                    check_ddi_pair(cand_comp, active_comp, active, &refs, &mut findings);

                    if !is_existing_active {
                        let shared_class = cand_comp
                            .classes
                            .iter()
                            .find(|c| active_comp.classes.contains(c));
                        if let Some(cls) = shared_class {
                            findings.push(SafetyFinding {
                                rule_id: "DUPLICATE-THERAPY".to_string(),
                                severity: SafetySeverity::Warn,
                                title: format!("Duplicate Class ({:?})", cls),
                                rationale: format!(
                                    "{} shares therapeutic class {:?} with active medication {} ({}).",
                                    cand_comp.generic_name,
                                    cls,
                                    active.medication_name,
                                    active.primary_trust_tier.label()
                                ),
                                evidence_refs: refs.clone(),
                            });
                        }
                    }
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

    // 3. Renal, Hepatic, Drug-Lab, Condition, Pregnancy, Lactation, Pediatric, Beers, PGx, ACB & MME
    for &cand_comp in &cand_components {
        check_renal_rule(cand_comp, chart, as_of, &mut findings);
        check_hepatic_guards(cand_comp, chart, &mut findings);
        check_drug_lab_rules(cand_comp, chart, as_of, &mut findings);
        check_lactation_guard(cand_comp, chart, &mut findings);
        check_geriatric_beers(cand_comp, chart, &mut findings);
        check_drug_condition_contraindications(cand_comp, chart, &mut findings);
        check_pharmacogenomics(cand_comp, chart, &mut findings);
    }
    check_anticholinergic_burden(
        candidate,
        &cand_components,
        chart,
        lexicon,
        is_existing_active,
        &mut findings,
    );
    check_pediatric_guards(cand_drug, candidate, chart, &mut findings);
    check_cumulative_acetaminophen(
        candidate,
        &cand_components,
        chart,
        lexicon,
        is_existing_active,
        &mut findings,
    );
    check_opioid_mme(
        candidate,
        &cand_components,
        chart,
        lexicon,
        is_existing_active,
        &mut findings,
    );

    // 5. Dose Sanity Bounds (primary active component cap)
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
                    title: format!("Shared Beta-Lactam R1 Side-Chain ({})", cand.generic_name),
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

    if has_pair(
        DrugClass::VitaminKAntagonist,
        DrugClass::SulfonamideAntibiotic,
    ) {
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

    if has_pair(
        DrugClass::OpioidPartialAgonistSud,
        DrugClass::OpioidAnalgesic,
    ) {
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
        || has_pair(
            DrugClass::OpioidAntagonist,
            DrugClass::OpioidPartialAgonistSud,
        )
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
        || has_pair(
            DrugClass::OpioidPartialAgonistSud,
            DrugClass::Benzodiazepine,
        )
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
    if (cand.rxnorm == "6851"
        && (active.classes.contains(&DrugClass::Nsaid)
            || active.classes.contains(&DrugClass::SulfonamideAntibiotic)))
        || (active.rxnorm == "6851"
            && (cand.classes.contains(&DrugClass::Nsaid)
                || cand.classes.contains(&DrugClass::SulfonamideAntibiotic)))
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
        || has_pair(
            DrugClass::MoodStabilizerLithium,
            DrugClass::ThiazideDiuretic,
        )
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
    if (cand.rxnorm == "21212"
        && (active.classes.contains(&DrugClass::Statin)
            || active.classes.contains(&DrugClass::VitaminKAntagonist)))
        || (active.rxnorm == "21212"
            && (cand.classes.contains(&DrugClass::Statin)
                || cand.classes.contains(&DrugClass::VitaminKAntagonist)))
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
            rationale:
                "Omeprazole inhibits CYP2C19 activation of clopidogrel; consider pantoprazole."
                    .to_string(),
            evidence_refs: refs.to_vec(),
        });
    }

    // QTc Prolongation / Torsades de Pointes Stacking
    if cand.qtc_risk != QtcRisk::None
        && active.qtc_risk != QtcRisk::None
        && cand.rxnorm != active.rxnorm
    {
        let high_risk_synergy = (cand.rxnorm == "703" && active.qtc_risk == QtcRisk::KnownHighRisk)
            || (active.rxnorm == "703" && cand.qtc_risk == QtcRisk::KnownHighRisk)
            || (cand.rxnorm == "6813"
                && (active.rxnorm == "26225"
                    || active.rxnorm == "51272"
                    || active.rxnorm == "5093"
                    || active.classes.contains(&DrugClass::Macrolide)
                    || active.classes.contains(&DrugClass::Fluoroquinolone)))
            || (active.rxnorm == "6813"
                && (cand.rxnorm == "26225"
                    || cand.rxnorm == "51272"
                    || cand.rxnorm == "5093"
                    || cand.classes.contains(&DrugClass::Macrolide)
                    || cand.classes.contains(&DrugClass::Fluoroquinolone)));
        findings.push(SafetyFinding {
            rule_id: "DDI-QTC-PROLONGATION".to_string(),
            severity: if high_risk_synergy {
                SafetySeverity::Block
            } else {
                SafetySeverity::Warn
            },
            title: format!(
                "QTc Prolongation Stacking: {} + {}",
                cand.generic_name, active_med.medication_name
            ),
            rationale: if high_risk_synergy {
                format!(
                    "Co-administering {} with {} creates high-risk additive QTc prolongation and Torsades de Pointes risk.",
                    cand.generic_name, active_med.medication_name
                )
            } else {
                format!(
                    "{} and {} both prolong the QT interval; verify baseline ECG QTc < 500 ms and electrolytes (K+/Mg2+).",
                    cand.generic_name, active_med.medication_name
                )
            },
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

    let has_asthma = chart
        .conditions
        .iter()
        .any(|c| c.clinical_status == "active" && c.display.to_lowercase().contains("asthma"));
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

    if chart.safety_banner.pregnancy_indicator && cand.teratogenic_in_pregnancy {
        findings.push(SafetyFinding {
            rule_id: "COND-PREGNANCY-TERATOGEN".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Contraindicated in Pregnancy ({})",
                cand.generic_name
            ),
            rationale: format!(
                "Active pregnancy condition or positive hCG documented; {} carries teratogenic or fetal toxicity risk.",
                cand.generic_name
            ),
            evidence_refs: Vec::new(),
        });
    }
}

fn check_lactation_guard(
    cand: &DrugEntry,
    chart: &CompiledChart,
    findings: &mut Vec<SafetyFinding>,
) {
    if chart.safety_banner.lactation_indicator && cand.lactation_contraindicated {
        findings.push(SafetyFinding {
            rule_id: "COND-LACTATION-CONTRAINDICATED".to_string(),
            severity: SafetySeverity::Block,
            title: format!("Contraindicated in Lactation ({})", cand.generic_name),
            rationale: format!(
                "Active breastfeeding/lactation documented; {} poses infant toxicity or respiratory depression risk.",
                cand.generic_name
            ),
            evidence_refs: Vec::new(),
        });
    }
}

fn check_drug_lab_rules(
    cand: &DrugEntry,
    chart: &CompiledChart,
    as_of: DateTime<Utc>,
    findings: &mut Vec<SafetyFinding>,
) {
    let freshness_days = 180;
    let is_fresh = |pt: &&nextehr_core::compiler::LabPoint| -> bool {
        pt.provenance.effective_time.is_some()
            && pt.effective_time <= as_of + chrono::Duration::days(1)
            && (as_of - pt.effective_time).num_days() <= freshness_days
    };

    let fresh_val = |kind: AnalyteKind| -> Option<(f64, String)> {
        chart
            .lab_trends
            .iter()
            .find(|t| t.kind == kind)
            .and_then(|t| {
                t.points
                    .iter()
                    .rev()
                    .find(|p| p.trust_tier.is_clinician_verified() && is_fresh(p))
            })
            .map(|p| (p.value, p.provenance.citation_tag()))
    };

    if let Some((k_val, k_ref)) = fresh_val(AnalyteKind::Potassium) {
        if k_val > 5.2
            && cand.classes.iter().any(|c| {
                matches!(
                    c,
                    DrugClass::PotassiumSupplement
                        | DrugClass::PotassiumSparingDiuretic
                        | DrugClass::AceInhibitor
                        | DrugClass::Arb
                        | DrugClass::Arni
                )
            })
        {
            findings.push(SafetyFinding {
                rule_id: "LAB-HYPERKALEMIA-BLOCK".to_string(),
                severity: SafetySeverity::Block,
                title: format!(
                    "Hyperkalemia Risk: {} (K+ {:.1} mmol/L > 5.2)",
                    cand.generic_name, k_val
                ),
                rationale: format!(
                    "Verified serum potassium is elevated ({:.1} mmol/L); {} worsens life-threatening hyperkalemia.",
                    k_val, cand.generic_name
                ),
                evidence_refs: vec![k_ref],
            });
        } else if k_val < 3.5 && cand.qtc_risk == QtcRisk::KnownHighRisk {
            findings.push(SafetyFinding {
                rule_id: "LAB-HYPOKALEMIA-QTC-TORSADES".to_string(),
                severity: SafetySeverity::Block,
                title: format!(
                    "Hypokalemia + QTc Torsades Risk: {} (K+ {:.1} mmol/L < 3.5)",
                    cand.generic_name, k_val
                ),
                rationale: format!(
                    "Verified serum potassium is low ({:.1} mmol/L); prescribing QTc-prolonging {} risks Torsades de Pointes.",
                    k_val, cand.generic_name
                ),
                evidence_refs: vec![k_ref],
            });
        }
    }

    if let Some((inr_val, inr_ref)) = fresh_val(AnalyteKind::Inr)
        && inr_val > 3.5
        && cand.classes.iter().any(|c| {
            matches!(
                c,
                DrugClass::VitaminKAntagonist
                    | DrugClass::Doac
                    | DrugClass::Nsaid
                    | DrugClass::Antiplatelet
            )
        })
    {
        findings.push(SafetyFinding {
            rule_id: "LAB-HIGH-INR-BLEED-RISK".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Supratherapeutic INR Bleed Risk: {} (INR {:.1} > 3.5)",
                cand.generic_name, inr_val
            ),
            rationale: format!(
                "Verified INR is supratherapeutic ({:.1}); {} increases major hemorrhage risk.",
                inr_val, cand.generic_name
            ),
            evidence_refs: vec![inr_ref],
        });
    }

    if let Some((glu_val, glu_ref)) = fresh_val(AnalyteKind::Glucose)
        && glu_val < 70.0
        && cand
            .classes
            .iter()
            .any(|c| matches!(c, DrugClass::Insulin | DrugClass::Sulfonylurea))
    {
        findings.push(SafetyFinding {
            rule_id: "LAB-HYPOGLYCEMIA-RISK".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Hypoglycemia Risk: {} (Glucose {:.0} mg/dL < 70)",
                cand.generic_name, glu_val
            ),
            rationale: format!(
                "Verified blood glucose is low ({:.0} mg/dL); administering {} risks severe hypoglycemia.",
                glu_val, cand.generic_name
            ),
            evidence_refs: vec![glu_ref],
        });
    }

    if let Some((na_val, na_ref)) = fresh_val(AnalyteKind::Sodium)
        && na_val < 130.0
        && (cand.rxnorm == "2002"
            || cand
                .classes
                .iter()
                .any(|c| matches!(c, DrugClass::Ssri | DrugClass::ThiazideDiuretic)))
    {
        findings.push(SafetyFinding {
            rule_id: "LAB-HYPONATREMIA-SIADH".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Hyponatremia / SIADH Risk: {} (Na {:.1} mmol/L < 130.0)",
                cand.generic_name, na_val
            ),
            rationale: format!(
                "Verified serum sodium is low ({:.1} mmol/L); {} risks worsening severe hyponatremia / SIADH.",
                na_val, cand.generic_name
            ),
            evidence_refs: vec![na_ref],
        });
    }

    if let Some((plt_val, plt_ref)) = fresh_val(AnalyteKind::Platelets)
        && plt_val < 50.0
        && cand.classes.iter().any(|c| {
            matches!(
                c,
                DrugClass::VitaminKAntagonist
                    | DrugClass::Doac
                    | DrugClass::Antiplatelet
                    | DrugClass::Nsaid
            )
        })
    {
        findings.push(SafetyFinding {
            rule_id: "LAB-THROMBOCYTOPENIA-BLEED".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Severe Thrombocytopenia Bleed Risk: {} (Platelets {:.0} 10*3/uL < 50)",
                cand.generic_name, plt_val
            ),
            rationale: format!(
                "Verified platelet count is critically low ({:.0} 10*3/uL); {} carries high risk of major hemorrhage.",
                plt_val, cand.generic_name
            ),
            evidence_refs: vec![plt_ref],
        });
    }

    if let Some((sbp_val, sbp_ref)) = fresh_val(AnalyteKind::SystolicBp)
        && sbp_val < 90.0
        && cand.classes.iter().any(|c| {
            matches!(
                c,
                DrugClass::AceInhibitor
                    | DrugClass::Arb
                    | DrugClass::Arni
                    | DrugClass::BetaBlocker
                    | DrugClass::NonSelectiveBetaBlocker
                    | DrugClass::CalciumChannelBlocker
                    | DrugClass::LoopDiuretic
            )
        })
    {
        findings.push(SafetyFinding {
            rule_id: "VITAL-HYPOTENSION-BLOCK".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Hypotension Risk: {} (SBP {:.0} mmHg < 90)",
                cand.generic_name, sbp_val
            ),
            rationale: format!(
                "Verified systolic blood pressure is hypotensive ({:.0} mmHg); {} risks hemodynamic collapse and end-organ hypoperfusion.",
                sbp_val, cand.generic_name
            ),
            evidence_refs: vec![sbp_ref],
        });
    }
}

fn check_opioid_mme(
    candidate: &DraftOrderCandidate,
    cand_components: &[&'static DrugEntry],
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
    is_existing_active: bool,
    findings: &mut Vec<SafetyFinding>,
) {
    let Some(dose) = candidate.dose_mg else {
        return;
    };
    if dose <= 0.0 || candidate.daily_frequency.is_some_and(|f| f <= 0.0) {
        return;
    }
    let freq = candidate.daily_frequency.unwrap_or(1.0).max(1.0);
    let cand_mme: f64 = cand_components
        .iter()
        .filter_map(|d| d.mme_conversion_factor.map(|factor| dose * freq * factor))
        .sum();
    if cand_mme <= 0.0 {
        return;
    }

    let mut active_mme = 0.0f64;
    let mut refs = Vec::new();
    for active in &chart.active_medications {
        if is_existing_active && active.medication_name == candidate.medication_name {
            continue;
        }
        let comps =
            lexicon.lookup_drug_components(active.rxnorm_code.as_deref(), &active.medication_name);
        if let Some(a_dose) = active.dose_mg
            && a_dose > 0.0
        {
            let a_freq = active.daily_frequency.unwrap_or(1.0).max(1.0);
            let mme: f64 = comps
                .iter()
                .filter_map(|d| d.mme_conversion_factor.map(|f| a_dose * a_freq * f))
                .sum();
            if mme > 0.0 {
                active_mme += mme;
                refs.extend(active.provenances.iter().map(|p| p.citation_tag()));
            }
        }
    }

    let total_mme = ((cand_mme + active_mme) * 100.0).round() / 100.0;
    if total_mme >= 90.0 {
        findings.push(SafetyFinding {
            rule_id: "OPIOID-MME-HIGH-RISK".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "High-Dose Opioid Regimen ({:.1} MME/day >= 90 MME)",
                total_mme
            ),
            rationale: format!(
                "Cumulative morphine milligram equivalents ({:.1} MME/day) reach >= 90 MME/day threshold (CDC 2022 high-risk respiratory depression / overdose ceiling).",
                total_mme
            ),
            evidence_refs: refs,
        });
    } else if total_mme >= 50.0 {
        findings.push(SafetyFinding {
            rule_id: "OPIOID-MME-WARN".to_string(),
            severity: SafetySeverity::Warn,
            title: format!("Elevated Opioid Dose ({:.1} MME/day >= 50 MME)", total_mme),
            rationale: format!(
                "Cumulative morphine milligram equivalents ({:.1} MME/day) reach >= 50 MME/day (CDC 2022 caution; offer naloxone co-prescribing and reassess benefit vs overdose risk).",
                total_mme
            ),
            evidence_refs: refs,
        });
    }
}

fn has_high_risk_geriatric_vulnerability(chart: &CompiledChart) -> bool {
    chart.conditions.iter().any(|c| {
        if c.clinical_status != "active" {
            return false;
        }
        let low = c.display.to_lowercase();
        low.contains("dementia")
            || low.contains("delirium")
            || low.contains("fall")
            || low.contains("syncope")
            || low.contains("hip fracture")
            || low.contains("cognitive impairment")
    })
}

fn check_geriatric_beers(
    cand: &DrugEntry,
    chart: &CompiledChart,
    findings: &mut Vec<SafetyFinding>,
) {
    let Some(age) = chart.safety_banner.age_years else {
        return;
    };
    if age < 65.0 {
        return;
    }
    let Some(reason) = cand.beers_geriatric_avoid else {
        return;
    };
    let severity = if has_high_risk_geriatric_vulnerability(chart) {
        SafetySeverity::Block
    } else {
        SafetySeverity::Warn
    };
    findings.push(SafetyFinding {
        rule_id: "GERIATRIC-BEERS-HIGH-RISK".to_string(),
        severity,
        title: format!(
            "AGS Beers Criteria Alert: {} (Age {}y >= 65y)",
            cand.generic_name, age
        ),
        rationale: reason.to_string(),
        evidence_refs: Vec::new(),
    });
}

fn check_anticholinergic_burden(
    candidate: &DraftOrderCandidate,
    cand_components: &[&'static DrugEntry],
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
    is_existing_active: bool,
    findings: &mut Vec<SafetyFinding>,
) {
    let Some(age) = chart.safety_banner.age_years else {
        return;
    };
    if age < 65.0 {
        return;
    }
    let cand_acb: u32 = cand_components.iter().map(|d| d.acb_score as u32).sum();
    if cand_acb == 0 {
        return;
    }

    let mut active_acb = 0u32;
    let mut refs = Vec::new();
    for active in &chart.active_medications {
        if is_existing_active && active.medication_name == candidate.medication_name {
            continue;
        }
        let comps =
            lexicon.lookup_drug_components(active.rxnorm_code.as_deref(), &active.medication_name);
        let med_acb: u32 = comps.iter().map(|d| d.acb_score as u32).sum();
        if med_acb > 0 {
            active_acb += med_acb;
            refs.extend(active.provenances.iter().map(|p| p.citation_tag()));
        }
    }

    let total_acb = cand_acb + active_acb;
    let has_vuln = has_high_risk_geriatric_vulnerability(chart);
    if total_acb >= 5 || (total_acb >= 3 && has_vuln) {
        findings.push(SafetyFinding {
            rule_id: "GERIATRIC-ACB-BURDEN".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "High Geriatric Anticholinergic Burden (ACB {} in Age {}y >= 65y)",
                total_acb, age
            ),
            rationale: format!(
                "Cumulative Anticholinergic Cognitive Burden score {} ({} + active {}) risks acute delirium, falls, and cognitive decline.",
                total_acb, candidate.medication_name, active_acb
            ),
            evidence_refs: refs,
        });
    } else if total_acb >= 3 {
        findings.push(SafetyFinding {
            rule_id: "GERIATRIC-ACB-BURDEN".to_string(),
            severity: SafetySeverity::Warn,
            title: format!(
                "Elevated Geriatric Anticholinergic Burden (ACB {} in Age {}y >= 65y)",
                total_acb, age
            ),
            rationale: format!(
                "Cumulative Anticholinergic Cognitive Burden score {} >= 3 in adult >= 65y; deprescribe or substitute non-anticholinergic agent.",
                total_acb
            ),
            evidence_refs: refs,
        });
    }
}

fn check_pharmacogenomics(
    cand: &DrugEntry,
    chart: &CompiledChart,
    findings: &mut Vec<SafetyFinding>,
) {
    for marker in &chart.pgx_markers {
        let pheno_low = marker.phenotype.to_lowercase();
        let evidence = vec![marker.provenance.citation_tag()];
        match marker.gene.as_str() {
            "CYP2C19"
                if cand.rxnorm == "32968"
                    && (pheno_low.contains("poor")
                        || pheno_low.contains("intermediate")
                        || pheno_low.contains("no function")) =>
            {
                findings.push(SafetyFinding {
                    rule_id: "PGX-CYP2C19-CLOPIDOGREL".to_string(),
                    severity: SafetySeverity::Block,
                    title: format!("CPIC PGx Block: CYP2C19 ({}) + Clopidogrel", marker.phenotype),
                    rationale: "CYP2C19 poor/intermediate metabolizers have reduced active clopidogrel metabolite and high major adverse cardiovascular / stent thrombosis risk; select prasugrel or ticagrelor.".to_string(),
                    evidence_refs: evidence,
                });
            }
            "CYP2D6" if matches!(cand.rxnorm, "2670" | "10689") => {
                if pheno_low.contains("ultrarapid") || pheno_low.contains("ultra-rapid") {
                    findings.push(SafetyFinding {
                        rule_id: "PGX-CYP2D6-OPIOID-TOXICITY".to_string(),
                        severity: SafetySeverity::Block,
                        title: format!(
                            "CPIC PGx Block: CYP2D6 ({}) + {}",
                            marker.phenotype, cand.generic_name
                        ),
                        rationale: format!(
                            "CYP2D6 ultrarapid metabolizer accelerates conversion of {} to active opioid metabolite, carrying life-threatening respiratory depression risk.",
                            cand.generic_name
                        ),
                        evidence_refs: evidence,
                    });
                } else if pheno_low.contains("poor") {
                    findings.push(SafetyFinding {
                        rule_id: "PGX-CYP2D6-OPIOID-INEFFECTIVE".to_string(),
                        severity: SafetySeverity::Warn,
                        title: format!(
                            "CPIC PGx Caution: CYP2D6 ({}) + {}",
                            marker.phenotype, cand.generic_name
                        ),
                        rationale: format!(
                            "CYP2D6 poor metabolizers fail to activate {}; consider non-CYP2D6-dependent analgesic.",
                            cand.generic_name
                        ),
                        evidence_refs: evidence,
                    });
                }
            }
            "HLA-B*5701"
                if cand.rxnorm == "190521"
                    && (pheno_low.contains("positive")
                        || pheno_low.contains("carrier")
                        || pheno_low.contains("present")) =>
            {
                findings.push(SafetyFinding {
                    rule_id: "PGX-HLAB5701-ABACAVIR".to_string(),
                    severity: SafetySeverity::Block,
                    title: format!("CPIC PGx Block: HLA-B*5701 ({}) + Abacavir", marker.phenotype),
                    rationale: "HLA-B*5701 carrier status confers high risk of fatal abacavir hypersensitivity reaction; abacavir is strictly contraindicated.".to_string(),
                    evidence_refs: evidence,
                });
            }
            "HLA-B*1502"
                if cand.rxnorm == "2002"
                    && (pheno_low.contains("positive")
                        || pheno_low.contains("carrier")
                        || pheno_low.contains("present")) =>
            {
                findings.push(SafetyFinding {
                    rule_id: "PGX-HLAB1502-CARBAMAZEPINE".to_string(),
                    severity: SafetySeverity::Block,
                    title: format!(
                        "CPIC PGx Block: HLA-B*1502 ({}) + Carbamazepine",
                        marker.phenotype
                    ),
                    rationale: "HLA-B*1502 positivity confers high risk of Stevens-Johnson syndrome / toxic epidermal necrolysis (SJS/TEN) with carbamazepine.".to_string(),
                    evidence_refs: evidence,
                });
            }
            "TPMT"
                if cand.rxnorm == "1256"
                    && (pheno_low.contains("poor") || pheno_low.contains("deficient")) =>
            {
                findings.push(SafetyFinding {
                    rule_id: "PGX-TPMT-AZATHIOPRINE".to_string(),
                    severity: SafetySeverity::Block,
                    title: format!("CPIC PGx Block: TPMT ({}) + Azathioprine", marker.phenotype),
                    rationale: "TPMT deficiency causes severe myelosuppression / life-threatening neutropenia with standard azathioprine dosing.".to_string(),
                    evidence_refs: evidence,
                });
            }
            _ => {}
        }
    }
}

fn check_hepatic_guards(
    cand: &DrugEntry,
    chart: &CompiledChart,
    findings: &mut Vec<SafetyFinding>,
) {
    if chart.safety_banner.hepatic_impairment_indicator && cand.hepatic_contraindicated {
        findings.push(SafetyFinding {
            rule_id: "HEPATIC-CONTRAINDICATION".to_string(),
            severity: SafetySeverity::Block,
            title: format!("Contraindicated in Hepatic Impairment ({})", cand.generic_name),
            rationale: format!(
                "Documented cirrhosis/liver failure or elevated transaminases/bilirubin; {} carries severe hepatotoxicity or accumulation risk.",
                cand.generic_name
            ),
            evidence_refs: Vec::new(),
        });
    }
}

fn check_pediatric_guards(
    cand: &DrugEntry,
    candidate: &DraftOrderCandidate,
    chart: &CompiledChart,
    findings: &mut Vec<SafetyFinding>,
) {
    let Some(age) = chart.safety_banner.age_years else {
        return;
    };
    if let Some(min_age) = cand.pediatric_min_age_years
        && age < min_age
    {
        findings.push(SafetyFinding {
            rule_id: "PED-CONTRAINDICATION".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Pediatric Contraindication: {} (Age {}y < {}y)",
                cand.generic_name, age, min_age
            ),
            rationale: format!(
                "{} is contraindicated below age {} years (patient age {}y).",
                cand.generic_name, min_age, age
            ),
            evidence_refs: Vec::new(),
        });
    }
    if age < 18.0
        && let Some(max_mg_per_kg_day) = cand.pediatric_max_mg_per_kg_day
    {
        let Some(weight_kg) = chart.safety_banner.verified_weight_kg else {
            findings.push(SafetyFinding {
                rule_id: "PED-MISSING-VERIFIED-WEIGHT".to_string(),
                severity: SafetySeverity::Indeterminate,
                title: format!("Missing Verified Pediatric Weight ({})", cand.generic_name),
                rationale: format!(
                    "Patient is {}y (< 18y); fresh Clinician-Verified weight (kg) is required to verify <= {} mg/kg/day for {}.",
                    age, max_mg_per_kg_day, cand.generic_name
                ),
                evidence_refs: Vec::new(),
            });
            return;
        };
        if let Some(dose) = candidate.dose_mg
            && dose > 0.0
        {
            let freq = candidate.daily_frequency.unwrap_or(1.0).max(1.0);
            let daily_total = dose * freq;
            let cap = (weight_kg * max_mg_per_kg_day * 100.0).round() / 100.0;
            if daily_total > cap {
                findings.push(SafetyFinding {
                    rule_id: "PED-WEIGHT-DOSE-EXCEEDED".to_string(),
                    severity: SafetySeverity::Block,
                    title: format!(
                        "Pediatric Weight Cap Exceeded ({} mg/day > {} mg/day)",
                        daily_total, cap
                    ),
                    rationale: format!(
                        "Proposed {} ({} mg/day) exceeds pediatric weight-based cap of {} mg/kg/day x {} kg ({} mg/day).",
                        cand.generic_name, daily_total, max_mg_per_kg_day, weight_kg, cap
                    ),
                    evidence_refs: Vec::new(),
                });
            }
        }
    }
}

fn acetaminophen_daily_mg(
    rxnorm: Option<&str>,
    name: &str,
    components: &[&'static DrugEntry],
    dose_mg: Option<f64>,
    daily_frequency: Option<f64>,
    lexicon: &ClinicalLexicon,
) -> Option<f64> {
    let freq = daily_frequency.unwrap_or(1.0).max(1.0);
    if let Some(apap_unit) = lexicon.combo_acetaminophen_mg_per_unit(rxnorm, name) {
        return Some(apap_unit * freq);
    }
    if components.iter().any(|d| d.rxnorm == "161") {
        let d = dose_mg?;
        if d > 0.0 {
            return Some(d * freq);
        }
    }
    None
}

fn check_cumulative_acetaminophen(
    candidate: &DraftOrderCandidate,
    cand_components: &[&'static DrugEntry],
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
    is_existing_active: bool,
    findings: &mut Vec<SafetyFinding>,
) {
    let Some(cand_apap) = acetaminophen_daily_mg(
        candidate.rxnorm_code.as_deref(),
        &candidate.medication_name,
        cand_components,
        candidate.dose_mg,
        candidate.daily_frequency,
        lexicon,
    ) else {
        return;
    };

    let mut active_apap = 0.0f64;
    let mut refs = Vec::new();
    for active in &chart.active_medications {
        if is_existing_active && active.medication_name == candidate.medication_name {
            continue;
        }
        let comps =
            lexicon.lookup_drug_components(active.rxnorm_code.as_deref(), &active.medication_name);
        if let Some(mg) = acetaminophen_daily_mg(
            active.rxnorm_code.as_deref(),
            &active.medication_name,
            &comps,
            active.dose_mg,
            active.daily_frequency,
            lexicon,
        ) {
            active_apap += mg;
            refs.extend(active.provenances.iter().map(|p| p.citation_tag()));
        }
    }

    let total_apap = cand_apap + active_apap;
    if chart.safety_banner.hepatic_impairment_indicator && total_apap > 2000.0 {
        findings.push(SafetyFinding {
            rule_id: "DOSE-HEPATIC-ACETAMINOPHEN".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Hepatic Acetaminophen Cap Exceeded ({} mg/day > 2000 mg/day)",
                total_apap
            ),
            rationale: format!(
                "Patient has documented cirrhosis or hepatic impairment; cumulative acetaminophen ({} mg/day) exceeds the 2000 mg/day hepatic ceiling.",
                total_apap
            ),
            evidence_refs: refs.clone(),
        });
    } else if total_apap > 4000.0 && active_apap > 0.0 {
        findings.push(SafetyFinding {
            rule_id: "DOSE-CUMULATIVE-ACETAMINOPHEN".to_string(),
            severity: SafetySeverity::Block,
            title: format!(
                "Cumulative Acetaminophen Hepatotoxicity Risk ({} mg/day > 4000 mg/day)",
                total_apap
            ),
            rationale: format!(
                "Proposed {} ({} mg/day APAP) stacked with active acetaminophen-containing medications ({} mg/day APAP) exceeds 4000 mg/day.",
                candidate.medication_name, cand_apap, active_apap
            ),
            evidence_refs: refs,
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
    let egfr_trend = chart
        .lab_trends
        .iter()
        .find(|t| t.kind == AnalyteKind::Egfr);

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
        .chain(verified_scr_fresh)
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

#[cfg(test)]
mod tests {
    use super::*;
    use nextehr_core::compiler::{CompiledLabTrend, LabPoint, SafetyBanner};
    use nextehr_core::trust::{ProvenanceRef, TrustTier};

    fn make_test_chart(as_of: DateTime<Utc>, lab_trends: Vec<CompiledLabTrend>) -> CompiledChart {
        CompiledChart {
            patient_id: "pat-test-1".to_string(),
            as_of,
            completeness: ChartCompleteness::Complete,
            notices: Vec::new(),
            safety_banner: SafetyBanner {
                patient_id: "pat-test-1".to_string(),
                patient_name: "Test Patient".to_string(),
                birth_date: Some("1970-01-01".to_string()),
                age_years: Some(55.0),
                biological_sex: Some(nextehr_core::lexicon::BiologicalSex::Female),
                code_status: "full_code".to_string(),
                allergy_status: AllergyStatus::NkdaDocumented,
                allergies: Vec::new(),
                verified_egfr: None,
                verified_crcl: None,
                verified_weight_kg: None,
                verified_scr_mg_dl: None,
                pregnancy_indicator: false,
                hepatic_impairment_indicator: false,
                lactation_indicator: false,
                completeness: ChartCompleteness::Complete,
            },
            active_medications: Vec::new(),
            stopped_medications: Vec::new(),
            conditions: Vec::new(),
            lab_trends,
            encounters: Vec::new(),
            documents: Vec::new(),
            contradiction_flags: Vec::new(),
            unprocessed_quarantine: Vec::new(),
            safety_readset_sha256: "test-readset".to_string(),
            terminology_sha256: "test-term".to_string(),
            pgx_markers: Vec::new(),
            immunizations: Vec::new(),
            service_requests: Vec::new(),
            demographics: None,
            smoking_status: None,
            family_history: Vec::new(),
        }
    }

    fn make_trend(
        loinc: &str,
        display: &str,
        kind: AnalyteKind,
        unit: &str,
        value: f64,
        effective_time: DateTime<Utc>,
        trust_tier: TrustTier,
    ) -> CompiledLabTrend {
        let pt = LabPoint {
            value,
            unit: unit.to_string(),
            raw_value: value,
            raw_unit: unit.to_string(),
            effective_time,
            trust_tier,
            provenance: ProvenanceRef {
                resource_type: "Observation".to_string(),
                resource_id: format!("obs-{}", loinc),
                version_id: "1".to_string(),
                content_sha256: "abc".to_string(),
                source_system: "test-ehr".to_string(),
                fetched_at: effective_time,
                recorded_at: effective_time,
                effective_time: Some(effective_time),
                trust_tier,
            },
        };
        CompiledLabTrend {
            loinc: loinc.to_string(),
            display: display.to_string(),
            kind,
            canonical_unit: unit.to_string(),
            latest_verified: if trust_tier.is_clinician_verified() {
                Some(pt.clone())
            } else {
                None
            },
            latest_any: Some(pt.clone()),
            delta_from_previous: None,
            is_abnormal: true,
            points: vec![pt],
        }
    }

    #[test]
    fn policy_engine_version_is_v0_9_0() {
        assert_eq!(POLICY_ENGINE_VERSION, "nextehr-safety-v1.0.0");
        assert_eq!(
            POLICY_ENGINE_VERSION,
            concat!("nextehr-safety-v", env!("CARGO_PKG_VERSION"))
        );
    }

    #[test]
    fn hyponatremia_blocks_ssri_thiazide_and_carbamazepine() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let low_na = make_trend(
            "2951-2",
            "Serum Sodium",
            AnalyteKind::Sodium,
            "mmol/L",
            124.0,
            now - chrono::Duration::days(2),
            TrustTier::ClinicianVerifiedEhr,
        );
        let chart = make_test_chart(now, vec![low_na]);

        for (name, rxnorm) in [
            ("sertraline", "36437"),
            ("hydrochlorothiazide", "5487"),
            ("carbamazepine", "2002"),
        ] {
            let report = evaluate_order_proposal(
                &DraftOrderCandidate {
                    medication_name: name.to_string(),
                    rxnorm_code: Some(rxnorm.to_string()),
                    dose_mg: Some(50.0),
                    daily_frequency: Some(1.0),
                    sig: "PO daily".to_string(),
                },
                &chart,
                &lex,
                now,
            );
            assert_eq!(report.overall_severity, SafetySeverity::Block);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "LAB-HYPONATREMIA-SIADH"
                        && f.severity == SafetySeverity::Block),
                "expected LAB-HYPONATREMIA-SIADH for {}",
                name
            );
        }

        // Unverified patient-reported low Na must not trigger the verified lab rule
        let unverified_na = make_trend(
            "2951-2",
            "Serum Sodium",
            AnalyteKind::Sodium,
            "mmol/L",
            124.0,
            now - chrono::Duration::days(2),
            TrustTier::PatientSelfReported,
        );
        let unverified_chart = make_test_chart(now, vec![unverified_na]);
        let report_unverified = evaluate_order_proposal(
            &DraftOrderCandidate {
                medication_name: "sertraline".to_string(),
                rxnorm_code: Some("36437".to_string()),
                dose_mg: Some(50.0),
                daily_frequency: Some(1.0),
                sig: "PO daily".to_string(),
            },
            &unverified_chart,
            &lex,
            now,
        );
        assert!(
            !report_unverified
                .findings
                .iter()
                .any(|f| f.rule_id == "LAB-HYPONATREMIA-SIADH")
        );
    }

    #[test]
    fn thrombocytopenia_blocks_anticoagulants_antiplatelets_and_nsaids() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let low_plt = make_trend(
            "777-3",
            "Platelet Count",
            AnalyteKind::Platelets,
            "10*3/uL",
            32.0,
            now - chrono::Duration::days(1),
            TrustTier::ClinicianVerifiedEhr,
        );
        let chart = make_test_chart(now, vec![low_plt]);

        for (name, rxnorm) in [
            ("warfarin", "11289"),
            ("apixaban", "1364430"),
            ("clopidogrel", "32968"),
            ("ibuprofen", "5640"),
        ] {
            let report = evaluate_order_proposal(
                &DraftOrderCandidate {
                    medication_name: name.to_string(),
                    rxnorm_code: Some(rxnorm.to_string()),
                    dose_mg: Some(5.0),
                    daily_frequency: Some(1.0),
                    sig: "PO daily".to_string(),
                },
                &chart,
                &lex,
                now,
            );
            assert_eq!(report.overall_severity, SafetySeverity::Block);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "LAB-THROMBOCYTOPENIA-BLEED"
                        && f.severity == SafetySeverity::Block),
                "expected LAB-THROMBOCYTOPENIA-BLEED for {}",
                name
            );
        }

        // Normal platelets (>= 50) should not trigger
        let ok_plt = make_trend(
            "777-3",
            "Platelet Count",
            AnalyteKind::Platelets,
            "10*3/uL",
            180.0,
            now - chrono::Duration::days(1),
            TrustTier::ClinicianVerifiedEhr,
        );
        let ok_chart = make_test_chart(now, vec![ok_plt]);
        let ok_report = evaluate_order_proposal(
            &DraftOrderCandidate {
                medication_name: "ibuprofen".to_string(),
                rxnorm_code: Some("5640".to_string()),
                dose_mg: Some(400.0),
                daily_frequency: Some(1.0),
                sig: "PO daily".to_string(),
            },
            &ok_chart,
            &lex,
            now,
        );
        assert!(
            !ok_report
                .findings
                .iter()
                .any(|f| f.rule_id == "LAB-THROMBOCYTOPENIA-BLEED")
        );
    }

    #[test]
    fn hypotension_blocks_antihypertensives_and_loop_diuretics() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let low_sbp = make_trend(
            "8480-6",
            "Systolic BP",
            AnalyteKind::SystolicBp,
            "mmHg",
            82.0,
            now - chrono::Duration::hours(6),
            TrustTier::ClinicianVerifiedEhr,
        );
        let chart = make_test_chart(now, vec![low_sbp]);

        for (name, rxnorm) in [
            ("lisinopril", "29046"),
            ("losartan", "52175"),
            ("sacubitril/valsartan", "1656340"),
            ("metoprolol", "6918"),
            ("propranolol", "8787"),
            ("amlodipine", "17767"),
            ("furosemide", "4603"),
        ] {
            let report = evaluate_order_proposal(
                &DraftOrderCandidate {
                    medication_name: name.to_string(),
                    rxnorm_code: Some(rxnorm.to_string()),
                    dose_mg: Some(10.0),
                    daily_frequency: Some(1.0),
                    sig: "PO daily".to_string(),
                },
                &chart,
                &lex,
                now,
            );
            assert_eq!(report.overall_severity, SafetySeverity::Block);
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule_id == "VITAL-HYPOTENSION-BLOCK"
                        && f.severity == SafetySeverity::Block),
                "expected VITAL-HYPOTENSION-BLOCK for {}",
                name
            );
        }

        // Normotensive SBP (>= 90) should not trigger
        let ok_sbp = make_trend(
            "8480-6",
            "Systolic BP",
            AnalyteKind::SystolicBp,
            "mmHg",
            118.0,
            now - chrono::Duration::hours(6),
            TrustTier::ClinicianVerifiedEhr,
        );
        let ok_chart = make_test_chart(now, vec![ok_sbp]);
        let ok_report = evaluate_order_proposal(
            &DraftOrderCandidate {
                medication_name: "lisinopril".to_string(),
                rxnorm_code: Some("29046".to_string()),
                dose_mg: Some(10.0),
                daily_frequency: Some(1.0),
                sig: "PO daily".to_string(),
            },
            &ok_chart,
            &lex,
            now,
        );
        assert!(
            !ok_report
                .findings
                .iter()
                .any(|f| f.rule_id == "VITAL-HYPOTENSION-BLOCK")
        );
    }

    fn test_prov(rt: &str, rid: &str, t: DateTime<Utc>) -> ProvenanceRef {
        ProvenanceRef {
            resource_type: rt.to_string(),
            resource_id: rid.to_string(),
            version_id: "v1".to_string(),
            content_sha256: "sha".to_string(),
            source_system: "epic-us-core".to_string(),
            fetched_at: t,
            recorded_at: t,
            effective_time: Some(t),
            trust_tier: TrustTier::ClinicianVerifiedEhr,
        }
    }

    fn make_med(name: &str, rxnorm: &str, t: DateTime<Utc>) -> CompiledMedication {
        CompiledMedication {
            medication_name: name.to_string(),
            rxnorm_code: Some(rxnorm.to_string()),
            dose_mg: Some(10.0),
            daily_frequency: Some(1.0),
            sig_text: "PO daily".to_string(),
            status: "active".to_string(),
            is_uncoded: false,
            primary_trust_tier: TrustTier::ClinicianVerifiedEhr,
            provenances: vec![test_prov(
                "MedicationRequest",
                &format!("med-{}", rxnorm),
                t,
            )],
            status_reason: None,
            hold_resume_date: None,
        }
    }

    fn make_cond(display: &str, code: &str, t: DateTime<Utc>) -> CompiledCondition {
        CompiledCondition {
            display: display.to_string(),
            code: Some(code.to_string()),
            clinical_status: "active".to_string(),
            provenances: vec![test_prov("Condition", &format!("cond-{}", code), t)],
        }
    }

    #[test]
    fn care_gaps_cover_all_rules_and_seed_profiles_deterministically() {
        use nextehr_core::compiler::{CompiledDocument, CompiledEncounter, CompiledPgxMarker};

        let now = Utc::now();
        let lex = ClinicalLexicon::default();

        // 1. Maria synthetic profile
        let mut maria = make_test_chart(
            now,
            vec![
                make_trend(
                    "98979-8",
                    "eGFR (CKD-EPI 2021)",
                    AnalyteKind::Egfr,
                    "mL/min/1.73m2",
                    28.0,
                    now - Duration::days(5),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "2160-0",
                    "Serum Creatinine",
                    AnalyteKind::Creatinine,
                    "mg/dL",
                    1.92,
                    now - Duration::days(5),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "2823-3",
                    "Serum Potassium",
                    AnalyteKind::Potassium,
                    "mmol/L",
                    5.2,
                    now - Duration::days(5),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "4548-4",
                    "Hemoglobin A1c",
                    AnalyteKind::Hba1c,
                    "%",
                    7.4,
                    now - Duration::days(5),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "6301-6",
                    "INR",
                    AnalyteKind::Inr,
                    "{INR}",
                    2.4,
                    now - Duration::days(5),
                    TrustTier::ClinicianVerifiedEhr,
                ),
            ],
        );
        maria.safety_banner.verified_egfr = Some(28.0);
        maria.active_medications = vec![
            make_med("Lisinopril 20mg daily", "29046", now - Duration::days(60)),
            make_med("Metformin 1000mg BID", "6809", now - Duration::days(90)),
            make_med("Warfarin 5mg daily", "11289", now - Duration::days(45)),
        ];
        maria.conditions = vec![
            make_cond(
                "Type 2 diabetes mellitus",
                "44054006",
                now - Duration::days(200),
            ),
            make_cond(
                "Chronic kidney disease stage 3B",
                "700379002",
                now - Duration::days(120),
            ),
        ];
        maria.encounters = vec![CompiledEncounter {
            id: "enc-maria-ckd-dm-followup".to_string(),
            class_display: "Outpatient".to_string(),
            reason: "Diabetes and CKD stage 3b follow-up; anticoagulation review".to_string(),
            period_start: Some(now - Duration::days(5)),
            status: "finished".to_string(),
            provenance: test_prov(
                "Encounter",
                "enc-maria-ckd-dm-followup",
                now - Duration::days(5),
            ),
            period_end: None,
            type_display: Some("Office visit".to_string()),
            practitioner: None,
        }];
        maria.documents = vec![CompiledDocument {
            id: "doc-part2-sud-counseling".to_string(),
            title: "42 CFR Part 2 SUD Recovery Counseling Note".to_string(),
            text_preview: "SUD Counseling Note".to_string(),
            created_at: now - Duration::days(14),
            provenance: test_prov(
                "DocumentReference",
                "doc-part2-sud-counseling",
                now - Duration::days(14),
            ),
            body_text: None,
            author: None,
            encounter_id: None,
            doc_type: None,
        }];
        let maria_safety = evaluate_chart_read_side(&maria, &lex, now);
        let maria_gaps = compute_care_gaps(&maria, &maria_safety);
        let maria_ids: Vec<&str> = maria_gaps.iter().map(|g| g.gap_id.as_str()).collect();
        assert_eq!(
            maria_ids,
            vec![
                "GAP-METFORMIN-EGFR",
                "GAP-SAFETY-BLOCK",
                "GAP-K-RAAS",
                "GAP-VITALS-STALE",
                "GAP-NOTE-MISSING",
            ]
        );
        assert_eq!(compute_care_gaps(&maria, &maria_safety), maria_gaps);

        // 2. Marcus synthetic profile
        let mut marcus = make_test_chart(
            now,
            vec![make_trend(
                "8480-6",
                "Systolic BP",
                AnalyteKind::SystolicBp,
                "mmHg",
                148.0,
                now - Duration::days(2),
                TrustTier::PatientDeviceStructured,
            )],
        );
        marcus.safety_banner.allergy_status = AllergyStatus::UnknownNoData;
        marcus.encounters = vec![CompiledEncounter {
            id: "enc-marcus-htn-visit".to_string(),
            class_display: "Outpatient".to_string(),
            reason: "Hypertension follow-up; home blood pressure review".to_string(),
            period_start: Some(now - Duration::days(21)),
            status: "finished".to_string(),
            provenance: test_prov(
                "Encounter",
                "enc-marcus-htn-visit",
                now - Duration::days(21),
            ),
            period_end: None,
            type_display: None,
            practitioner: None,
        }];
        let marcus_safety = evaluate_chart_read_side(&marcus, &lex, now);
        let marcus_gaps = compute_care_gaps(&marcus, &marcus_safety);
        let marcus_ids: Vec<&str> = marcus_gaps.iter().map(|g| g.gap_id.as_str()).collect();
        assert_eq!(
            marcus_ids,
            vec![
                "GAP-ALLERGY-UNKNOWN",
                "GAP-VITALS-STALE",
                "GAP-NOTE-MISSING"
            ]
        );

        // 3. David synthetic profile
        let mut david = make_test_chart(
            now,
            vec![
                make_trend(
                    "8480-6",
                    "Systolic BP",
                    AnalyteKind::SystolicBp,
                    "mmHg",
                    126.0,
                    now - Duration::days(3),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "8867-4",
                    "Heart Rate",
                    AnalyteKind::HeartRate,
                    "/min",
                    72.0,
                    now - Duration::days(3),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "2708-6",
                    "Oxygen Saturation (SpO2)",
                    AnalyteKind::Spo2,
                    "%",
                    98.0,
                    now - Duration::days(3),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "2823-3",
                    "Serum Potassium",
                    AnalyteKind::Potassium,
                    "mmol/L",
                    4.5,
                    now - Duration::days(4),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "4548-4",
                    "Hemoglobin A1c",
                    AnalyteKind::Hba1c,
                    "%",
                    6.9,
                    now - Duration::days(4),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "2160-0",
                    "Serum Creatinine",
                    AnalyteKind::Creatinine,
                    "mg/dL",
                    1.18,
                    now - Duration::days(4),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "98979-8",
                    "eGFR (CKD-EPI 2021)",
                    AnalyteKind::Egfr,
                    "mL/min/1.73m2",
                    71.0,
                    now - Duration::days(4),
                    TrustTier::ClinicianVerifiedEhr,
                ),
            ],
        );
        david.safety_banner.verified_egfr = Some(71.0);
        david.safety_banner.verified_crcl = Some(82.0);
        david.active_medications = vec![
            make_med("Carvedilol 12.5mg BID", "20352", now - Duration::days(300)),
            make_med("Clopidogrel 75mg daily", "32968", now - Duration::days(380)),
            make_med(
                "Sacubitril/Valsartan 49/51mg BID",
                "1656340",
                now - Duration::days(280),
            ),
        ];
        david.conditions = vec![
            make_cond(
                "Heart failure with reduced ejection fraction",
                "703272007",
                now - Duration::days(420),
            ),
            make_cond(
                "Type 2 diabetes mellitus",
                "44054006",
                now - Duration::days(900),
            ),
        ];
        david.pgx_markers = vec![CompiledPgxMarker {
            gene: "CYP2C19".to_string(),
            phenotype: "*2/*2 Poor Metabolizer".to_string(),
            loinc: Some("57132-3".to_string()),
            trust_tier: TrustTier::ClinicianVerifiedEhr,
            provenance: test_prov(
                "Observation",
                "obs-david-cyp2c19",
                now - Duration::days(200),
            ),
        }];
        david.encounters = vec![CompiledEncounter {
            id: "enc-david-hf-followup".to_string(),
            class_display: "Outpatient".to_string(),
            reason: "Heart failure follow-up".to_string(),
            period_start: Some(now - Duration::days(3)),
            status: "finished".to_string(),
            provenance: test_prov(
                "Encounter",
                "enc-david-hf-followup",
                now - Duration::days(3),
            ),
            period_end: None,
            type_display: None,
            practitioner: None,
        }];
        david.documents = vec![CompiledDocument {
            id: "doc-david-hf-followup-note".to_string(),
            title: "Heart failure follow-up — progress note".to_string(),
            text_preview: "Heart failure follow-up — progress note".to_string(),
            created_at: now - Duration::days(3),
            provenance: test_prov(
                "DocumentReference",
                "doc-david-hf-followup-note",
                now - Duration::days(3),
            ),
            body_text: Some("SOAP".to_string()),
            author: None,
            encounter_id: Some("enc-david-hf-followup".to_string()),
            doc_type: None,
        }];
        let david_safety = evaluate_chart_read_side(&david, &lex, now);
        let david_gaps = compute_care_gaps(&david, &david_safety);
        let david_ids: Vec<&str> = david_gaps.iter().map(|g| g.gap_id.as_str()).collect();
        assert_eq!(david_ids, vec!["GAP-SAFETY-BLOCK", "GAP-HFREF-PILLARS"]);

        // 4. Positive triggers for remaining rule ids:
        //    GAP-K-MONITOR, GAP-WARFARIN-INR, GAP-RENAL-MONITOR, GAP-A1C-OVERDUE,
        //    GAP-HFREF-GDMT, GAP-NOTE-PENDING
        let mut rest = make_test_chart(
            now,
            vec![
                make_trend(
                    "8480-6",
                    "Systolic BP",
                    AnalyteKind::SystolicBp,
                    "mmHg",
                    120.0,
                    now - Duration::days(10),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "8867-4",
                    "Heart Rate",
                    AnalyteKind::HeartRate,
                    "/min",
                    70.0,
                    now - Duration::days(10),
                    TrustTier::ClinicianVerifiedEhr,
                ),
                make_trend(
                    "2708-6",
                    "Oxygen Saturation (SpO2)",
                    AnalyteKind::Spo2,
                    "%",
                    99.0,
                    now - Duration::days(10),
                    TrustTier::ClinicianVerifiedEhr,
                ),
            ],
        );
        rest.active_medications = vec![
            make_med("Lisinopril 10mg daily", "29046", now - Duration::days(100)),
            make_med("Warfarin 5mg daily", "11289", now - Duration::days(100)),
        ];
        rest.conditions = vec![
            make_cond(
                "Type 2 diabetes mellitus",
                "44054006",
                now - Duration::days(300),
            ),
            make_cond(
                "Chronic kidney disease",
                "709044004",
                now - Duration::days(300),
            ),
            make_cond(
                "Heart failure with reduced ejection fraction",
                "703272007",
                now - Duration::days(300),
            ),
        ];
        let rest_safety = SafetyReport::from_findings(Vec::new());
        let rest_gaps = compute_care_gaps_with_context(
            &rest,
            &rest_safety,
            &lex,
            &CareGapContext {
                pending_draft_notes: 2,
            },
        );
        let rest_ids: Vec<&str> = rest_gaps.iter().map(|g| g.gap_id.as_str()).collect();
        assert_eq!(
            rest_ids,
            vec![
                "GAP-WARFARIN-INR",
                "GAP-A1C-OVERDUE",
                "GAP-HFREF-GDMT",
                "GAP-NOTE-PENDING",
                "GAP-RENAL-MONITOR",
                "GAP-K-MONITOR",
            ]
        );
        let counts = care_gap_counts(&rest_gaps);
        assert_eq!(
            counts,
            CareGapCounts {
                critical: 1,
                watch: 4,
                routine: 1,
            }
        );
    }

    #[test]
    fn senior_immunization_care_gaps_gate_on_age_65_and_verified_trust_tier() {
        use nextehr_core::compiler::CompiledImmunization;

        let now = Utc::now();
        let lex = ClinicalLexicon::default();

        // 1. 55.0-year-old chart must emit ZERO GAP-IMM-* gaps
        let chart_55 = make_test_chart(now, Vec::new());
        let safety_55 = evaluate_chart_read_side(&chart_55, &lex, now);
        let gaps_55 = compute_care_gaps(&chart_55, &safety_55);
        assert!(
            !gaps_55.iter().any(|g| g.gap_id.starts_with("GAP-IMM-")),
            "under-65 chart must not emit senior GAP-IMM-* gaps"
        );

        // 2. 68.0-year-old chart with 420-day-old flu shot and PPSV23 alone emits both GAP-IMM-* gaps
        let mut chart_68 = make_test_chart(now, Vec::new());
        chart_68.safety_banner.age_years = Some(68.0);
        let stale_flu_dt = now - Duration::days(420);
        chart_68.immunizations = vec![
            CompiledImmunization {
                id: "imm-flu-stale".to_string(),
                vaccine_display: "Influenza, high-dose seasonal".to_string(),
                cvx_code: Some("197".to_string()),
                status: "completed".to_string(),
                occurrence_time: Some(stale_flu_dt),
                lot_number: None,
                performer: None,
                trust_tier: TrustTier::ClinicianVerifiedEhr,
                provenance: test_prov("Immunization", "imm-flu-stale", stale_flu_dt),
            },
            CompiledImmunization {
                id: "imm-ppsv23-only".to_string(),
                vaccine_display: "Pneumococcal polysaccharide PPSV23".to_string(),
                cvx_code: Some("33".to_string()),
                status: "completed".to_string(),
                occurrence_time: Some(now - Duration::days(600)),
                lot_number: None,
                performer: None,
                trust_tier: TrustTier::ClinicianVerifiedEhr,
                provenance: test_prov("Immunization", "imm-ppsv23-only", now - Duration::days(600)),
            },
        ];
        let safety_68 = evaluate_chart_read_side(&chart_68, &lex, now);
        let gaps_68 = compute_care_gaps(&chart_68, &safety_68);
        assert!(gaps_68.iter().any(|g| g.gap_id == "GAP-IMM-INFLUENZA"
            && g.priority == CareGapPriority::Routine
            && g.action_kind == CareGapAction::Immunize));
        assert!(gaps_68.iter().any(|g| g.gap_id == "GAP-IMM-PNEUMOCOCCAL"
            && g.priority == CareGapPriority::Routine
            && g.action_kind == CareGapAction::Immunize));

        // 3. Unverified PatientSelfReported PCV20 + fresh flu must NOT clear either gap
        let mut unverified_prov = test_prov("Immunization", "imm-self-pcv20", now);
        unverified_prov.trust_tier = TrustTier::PatientSelfReported;
        chart_68.immunizations.push(CompiledImmunization {
            id: "imm-self-pcv20".to_string(),
            vaccine_display: "Pneumococcal conjugate PCV20".to_string(),
            cvx_code: Some("216".to_string()),
            status: "completed".to_string(),
            occurrence_time: Some(now - Duration::days(2)),
            lot_number: None,
            performer: None,
            trust_tier: TrustTier::PatientSelfReported,
            provenance: unverified_prov.clone(),
        });
        chart_68.immunizations.push(CompiledImmunization {
            id: "imm-self-flu".to_string(),
            vaccine_display: "Influenza, high-dose seasonal".to_string(),
            cvx_code: Some("197".to_string()),
            status: "completed".to_string(),
            occurrence_time: Some(now - Duration::days(2)),
            lot_number: None,
            performer: None,
            trust_tier: TrustTier::PatientSelfReported,
            provenance: unverified_prov,
        });
        let gaps_after_unverified = compute_care_gaps(&chart_68, &safety_68);
        assert!(
            gaps_after_unverified
                .iter()
                .any(|g| g.gap_id == "GAP-IMM-INFLUENZA")
        );
        assert!(
            gaps_after_unverified
                .iter()
                .any(|g| g.gap_id == "GAP-IMM-PNEUMOCOCCAL")
        );

        // 4. ClinicianVerifiedEhr completed PCV20 (CVX 216) + fresh high-dose flu (CVX 197) clear both
        chart_68.immunizations.push(CompiledImmunization {
            id: "imm-clin-pcv20".to_string(),
            vaccine_display: "Pneumococcal conjugate PCV20".to_string(),
            cvx_code: Some("216".to_string()),
            status: "completed".to_string(),
            occurrence_time: Some(now - Duration::days(1)),
            lot_number: Some("PCV-2026".to_string()),
            performer: Some("Dr. Rostova".to_string()),
            trust_tier: TrustTier::ClinicianVerifiedEhr,
            provenance: test_prov("Immunization", "imm-clin-pcv20", now - Duration::days(1)),
        });
        chart_68.immunizations.push(CompiledImmunization {
            id: "imm-clin-flu".to_string(),
            vaccine_display: "Influenza, high-dose seasonal".to_string(),
            cvx_code: Some("197".to_string()),
            status: "completed".to_string(),
            occurrence_time: Some(now - Duration::days(1)),
            lot_number: Some("FLU-2026".to_string()),
            performer: Some("Dr. Rostova".to_string()),
            trust_tier: TrustTier::ClinicianVerifiedEhr,
            provenance: test_prov("Immunization", "imm-clin-flu", now - Duration::days(1)),
        });
        let gaps_cleared = compute_care_gaps(&chart_68, &safety_68);
        assert!(
            !gaps_cleared
                .iter()
                .any(|g| g.gap_id.starts_with("GAP-IMM-"))
        );
    }
}
