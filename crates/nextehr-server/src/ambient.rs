use async_trait::async_trait;
use chrono::{DateTime, Utc};
use nextehr_core::clinical_intel::evaluate_discontinuation_hazards;
use nextehr_core::compiler::CompiledChart;
pub use nextehr_core::conversation::{
    AgendaItemStatus, ClaimVerificationStatus, ConsentMode, ConversationAnalysisResult,
    ConversationAnalyzeInput, ConversationCareGapPrompt, ConversationRedFlagAlert,
    ConversationSafetyVerdict, ConversationUtterance, EncounterConversationRecord, LasaWarning,
    LinkedSoapClaim, LinkedSoapNote, MedicationActionType, PatientMedicationAction,
    PatientVisitAgenda, PatientVisitSummary, RecordingConsentRecord, SensitivityHit,
    SimulatedEncounterScript, SpeakerRole, SpokenMedicationAlert, SpokenMedicationIntentKind,
    TeachBackItem, VisitAgendaItem,
};
use nextehr_core::conversation::{
    annotate_utterances_sensitivity_and_red_flags, build_linked_soap_note,
    build_patient_visit_summary, capitalize_drug_name, clause_window_around,
    default_visit_agenda_for_patient, detect_lasa_pairs, extract_spoken_medication_intents,
    match_agenda_coverage, parse_diarized_transcript, parse_dose_and_sig_window,
};
use nextehr_core::lexicon::ClinicalLexicon;
use nextehr_safety::gate::{DraftNotePayload, PendedDraftOrderPayload};
use nextehr_safety::rules::{
    CareGapContext, CareGapPriority, DraftOrderCandidate, SafetyReport, SafetySeverity,
    compute_care_gaps_with_context, evaluate_chart_read_side, evaluate_order_proposal,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtractedOrderReadBack {
    pub medication_name: String,
    pub rxnorm_code: Option<String>,
    pub dose_mg: Option<f64>,
    pub unit: String,
    pub daily_frequency: Option<f64>,
    pub sig: String,
    pub read_back_summary: String,
    /// Must be explicitly confirmed by the clinician before promoting into a `ClinicalProposal`.
    pub requires_explicit_readback_confirm: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AmbientExtraction {
    pub transcript: String,
    pub all_party_consent_notice: String,
    pub soap_draft: DraftNotePayload,
    pub extracted_orders: Vec<ExtractedOrderReadBack>,
}

#[async_trait]
pub trait AsrProvider: Send + Sync {
    async fn transcribe_audio(&self, audio_bytes: &[u8], mime_type: &str)
    -> Result<String, String>;
}

pub struct DeterministicTranscriptAsr;

#[async_trait]
impl AsrProvider for DeterministicTranscriptAsr {
    async fn transcribe_audio(
        &self,
        audio_bytes: &[u8],
        _mime_type: &str,
    ) -> Result<String, String> {
        String::from_utf8(audio_bytes.to_vec())
            .map_err(|_| "Audio payload requires Whisper ASR key (NEXTEHR_ASR_API_KEY)".to_string())
    }
}

pub struct OpenAiWhisperAsr {
    pub api_key: String,
    pub base_url: String,
    pub client: reqwest::Client,
}

#[async_trait]
impl AsrProvider for OpenAiWhisperAsr {
    async fn transcribe_audio(
        &self,
        _audio_bytes: &[u8],
        _mime_type: &str,
    ) -> Result<String, String> {
        Err("Live Whisper multipart upload configured for Phase 3 audio stream".to_string())
    }
}

/// Deterministically parses an encounter transcript into a SOAP draft and structured
/// Drug/Dose Read-Back cards so spoken numbers/units (e.g., "500 mg", "20 mg") are
/// explicitly read back and confirmed by the clinician before proposal creation.
///
/// Preserves 100% Gate 7 & Gate 8.5 backwards compatibility while sharing dose/clause
/// parsing helpers with `analyze_encounter_conversation`.
pub fn extract_ambient_encounter(
    transcript: &str,
    patient_name: &str,
    lexicon: &ClinicalLexicon,
) -> AmbientExtraction {
    let mut extracted_orders = Vec::new();
    let lower = transcript.to_lowercase();

    for drug in lexicon.drugs {
        let mut match_pos: Option<usize> = None;
        if ClinicalLexicon::matches_term(&lower, drug.generic_name) {
            match_pos = lower.find(drug.generic_name);
        } else {
            for alias in drug.aliases {
                if ClinicalLexicon::matches_term(&lower, alias) {
                    match_pos = lower.find(alias);
                    break;
                }
            }
        }
        let Some(idx) = match_pos else {
            continue;
        };

        let (local_ctx, window) = clause_window_around(&lower, idx, 40, 60);

        // Reject allergies, stops, holds, and discontinuations near the mention
        let negated = [
            "allergic to",
            "allergy to",
            "intolerant to",
            "reaction to",
            "stop ",
            "stopped ",
            "discontinue ",
            "discontinued ",
            "hold ",
            "held ",
            "avoid ",
        ]
        .iter()
        .any(|cue| local_ctx.contains(cue));
        if negated {
            continue;
        }

        // Only treat as new order intent if transcript includes action cues near the drug
        let action_cue = ["prescribe ", "start ", "order ", "give ", "continue "]
            .iter()
            .any(|cue| local_ctx.contains(cue));
        if !action_cue {
            continue;
        }

        let parsed = parse_dose_and_sig_window(window);
        let med_title = format!(
            "{} {}",
            capitalize_drug_name(drug.generic_name),
            parsed.dose_label
        );

        extracted_orders.push(ExtractedOrderReadBack {
            medication_name: med_title.clone(),
            rxnorm_code: Some(drug.rxnorm.to_string()),
            dose_mg: parsed.dose_mg,
            unit: parsed.unit,
            daily_frequency: parsed.daily_frequency,
            sig: parsed.sig.clone(),
            read_back_summary: format!("READ-BACK CONFIRMATION: {} — {}", med_title, parsed.sig),
            requires_explicit_readback_confirm: true,
        });
    }

    let soap_draft = DraftNotePayload {
        title: format!("Ambient Encounter SOAP Note — {}", patient_name),
        note_text: format!(
            "Subjective / Encounter Transcript Excerpt:\n{}\n\nObjective: Vital signs & chart context reviewed.",
            transcript.trim()
        ),
        assessment_summary: if extracted_orders.is_empty() {
            "Discussed longitudinal history and care plan; no new medication orders extracted."
                .to_string()
        } else {
            format!(
                "Extracted {} medication intent(s) awaiting mandatory drug/dose read-back confirmation.",
                extracted_orders.len()
            )
        },
    };

    AmbientExtraction {
        transcript: transcript.to_string(),
        all_party_consent_notice: "Notice: Confirm patient/all-party ambient audio recording consent per state law before capturing live audio.".to_string(),
        soap_draft,
        extracted_orders,
    }
}

impl ExtractedOrderReadBack {
    pub fn into_pended_order(&self) -> PendedDraftOrderPayload {
        PendedDraftOrderPayload {
            medication_name: self.medication_name.clone(),
            rxnorm_code: self.rxnorm_code.clone(),
            dose_mg: self.dose_mg,
            daily_frequency: self.daily_frequency,
            sig: self.sig.clone(),
            fhir_status: "draft".to_string(),
            transmitted_to_pharmacy: false,
        }
    }
}

/// Evaluates an encounter conversation (structured diarized turns or raw `"Clinician: ..."` /
/// `"Patient: ..."` transcript) live against the authorized `CompiledChart`, `nextehr_safety`
/// 4-valued order safety kernel, `clinical_intel` withdrawal/discontinuation guards, ISMP LASA
/// Tall-Man table, spoken sensitivity shield, negation-aware emergency red-flag detector,
/// pre-visit patient agenda, and open care gaps.
pub fn analyze_encounter_conversation(
    req: &ConversationAnalyzeInput,
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
    safety_readset_sha256: &str,
    now: DateTime<Utc>,
) -> ConversationAnalysisResult {
    let conversation_id = req
        .conversation_id
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("conv-{}", chart.patient_id));
    let effective_readset = if safety_readset_sha256.trim().is_empty() {
        chart.safety_readset_sha256.clone()
    } else {
        safety_readset_sha256.to_string()
    };
    let consent_verified = req.consent.as_ref().is_some_and(|c| c.is_valid());

    // 1. Parse diarized utterances & run spoken sensitivity + patient/caregiver red-flag checks
    let mut utterances = if !req.utterances.is_empty() {
        req.utterances.clone()
    } else {
        parse_diarized_transcript(req.raw_transcript.as_deref().unwrap_or(""))
    };
    let red_flag_alerts = annotate_utterances_sensitivity_and_red_flags(
        &mut utterances,
        lexicon,
        &req.explicit_unredact_utterance_ids,
    );
    let emergency_red_flag_triggered = !red_flag_alerts.is_empty();
    let emergency_banner = red_flag_alerts.first().map(|r| r.emergency_banner.clone());
    let sensitive_utterance_count = utterances
        .iter()
        .filter(|u| u.redact_from_general_share)
        .count();

    // 2. Collect top-level LASA warnings across utterances + extract spoken Start/Adjust & Discontinue/Hold intents
    let mut all_lasa_warnings: Vec<LasaWarning> = Vec::new();
    for u in &utterances {
        for lw in detect_lasa_pairs(&u.text) {
            if !all_lasa_warnings.iter().any(|existing| {
                existing.spoken_drug == lw.spoken_drug && existing.confused_with == lw.confused_with
            }) {
                all_lasa_warnings.push(lw);
            }
        }
    }

    let raw_intents = extract_spoken_medication_intents(&utterances, lexicon);
    let mut medication_alerts: Vec<SpokenMedicationAlert> = Vec::new();

    for (idx, intent) in raw_intents.into_iter().enumerate() {
        for lw in &intent.lasa_warnings {
            if !all_lasa_warnings.iter().any(|existing| {
                existing.spoken_drug == lw.spoken_drug && existing.confused_with == lw.confused_with
            }) {
                all_lasa_warnings.push(lw.clone());
            }
        }

        match intent.intent_kind {
            SpokenMedicationIntentKind::StartOrAdjust => {
                let candidate = DraftOrderCandidate {
                    medication_name: intent.medication_name.clone(),
                    rxnorm_code: intent.rxnorm_code.clone(),
                    dose_mg: intent.dose_mg,
                    daily_frequency: intent.daily_frequency,
                    sig: intent.sig.clone(),
                };
                let raw_report = evaluate_order_proposal(&candidate, chart, lexicon, now);
                let report = filter_self_continuation_duplicate(&candidate, chart, raw_report);

                let base_verdict = match report.overall_severity {
                    SafetySeverity::Block => ConversationSafetyVerdict::Block,
                    SafetySeverity::Indeterminate => ConversationSafetyVerdict::Indeterminate,
                    SafetySeverity::Warn => ConversationSafetyVerdict::Warn,
                    SafetySeverity::Pass | SafetySeverity::Info => ConversationSafetyVerdict::Pass,
                };
                let verdict = if base_verdict == ConversationSafetyVerdict::Pass
                    && !intent.lasa_warnings.is_empty()
                {
                    ConversationSafetyVerdict::Warn
                } else {
                    base_verdict
                };

                let mut rule_ids: Vec<String> =
                    report.findings.iter().map(|f| f.rule_id.clone()).collect();
                if !intent.lasa_warnings.is_empty()
                    && !rule_ids.iter().any(|r| r == "ISMP-LASA-TALLMAN")
                {
                    rule_ids.push("ISMP-LASA-TALLMAN".to_string());
                }

                let mut citations: Vec<String> = report
                    .findings
                    .iter()
                    .flat_map(|f| f.evidence_refs.clone())
                    .collect();
                citations.sort();
                citations.dedup();

                let top_finding = report
                    .findings
                    .iter()
                    .max_by_key(|f| f.severity)
                    .unwrap_or(&report.findings[0]);

                let headline = if let Some(lw) = intent.lasa_warnings.first() {
                    if report.overall_severity >= SafetySeverity::Block {
                        format!("{} [ISMP LASA: {}]", top_finding.title, lw.tall_man_label)
                    } else {
                        format!(
                            "ISMP LASA Sound-Alike Check ({}) — {}",
                            lw.tall_man_label, top_finding.title
                        )
                    }
                } else {
                    top_finding.title.clone()
                };

                let mut detail_parts: Vec<String> = report
                    .findings
                    .iter()
                    .filter(|f| {
                        report.overall_severity == SafetySeverity::Pass
                            || f.severity > SafetySeverity::Pass
                    })
                    .map(|f| f.rationale.clone())
                    .collect();
                for lw in &intent.lasa_warnings {
                    detail_parts.push(lw.clinical_distinction.clone());
                }

                medication_alerts.push(SpokenMedicationAlert {
                    alert_id: format!("med-alert-{}", idx + 1),
                    source_utterance_id: intent.source_utterance_id,
                    intent_kind: SpokenMedicationIntentKind::StartOrAdjust,
                    medication_name: intent.medication_name,
                    rxnorm_code: intent.rxnorm_code,
                    dose_mg: intent.dose_mg,
                    unit: intent.unit,
                    daily_frequency: intent.daily_frequency,
                    sig: intent.sig,
                    read_back_summary: intent.read_back_summary,
                    verdict,
                    headline,
                    detail: detail_parts.join(" "),
                    rule_ids,
                    citations,
                    lasa_warnings: intent.lasa_warnings,
                    requires_readback_confirm: true,
                });
            }
            SpokenMedicationIntentKind::DiscontinueOrHold => {
                let matched_active = chart.active_medications.iter().find(|m| {
                    (intent.rxnorm_code.is_some() && m.rxnorm_code == intent.rxnorm_code)
                        || ClinicalLexicon::matches_term(
                            &m.medication_name.to_lowercase(),
                            &intent.generic_name,
                        )
                });

                if let Some(active_med) = matched_active {
                    let target_id = active_med
                        .provenances
                        .first()
                        .map(|p| p.resource_id.as_str())
                        .unwrap_or(&active_med.medication_name);
                    let hazards = evaluate_discontinuation_hazards(chart, target_id, lexicon);

                    if !hazards.is_empty() {
                        let mut rule_ids: Vec<String> =
                            hazards.iter().map(|h| h.rule_id.clone()).collect();
                        if !intent.lasa_warnings.is_empty() {
                            rule_ids.push("ISMP-LASA-TALLMAN".to_string());
                        }
                        let mut citations: Vec<String> = hazards
                            .iter()
                            .flat_map(|h| h.evidence_refs.clone())
                            .collect();
                        citations.sort();
                        citations.dedup();

                        let headline = hazards[0].title.clone();
                        let detail = hazards
                            .iter()
                            .map(|h| h.rationale.clone())
                            .collect::<Vec<_>>()
                            .join(" ");

                        medication_alerts.push(SpokenMedicationAlert {
                            alert_id: format!("med-alert-{}", idx + 1),
                            source_utterance_id: intent.source_utterance_id,
                            intent_kind: SpokenMedicationIntentKind::DiscontinueOrHold,
                            medication_name: intent.medication_name,
                            rxnorm_code: intent
                                .rxnorm_code
                                .or_else(|| active_med.rxnorm_code.clone()),
                            dose_mg: intent.dose_mg.or(active_med.dose_mg),
                            unit: intent.unit,
                            daily_frequency: intent.daily_frequency.or(active_med.daily_frequency),
                            sig: intent.sig,
                            read_back_summary: intent.read_back_summary,
                            verdict: ConversationSafetyVerdict::WithdrawalRisk,
                            headline,
                            detail,
                            rule_ids,
                            citations,
                            lasa_warnings: intent.lasa_warnings,
                            requires_readback_confirm: true,
                        });
                    } else {
                        let citations: Vec<String> = active_med
                            .provenances
                            .iter()
                            .map(|p| p.citation_tag())
                            .collect();
                        let verdict = if !intent.lasa_warnings.is_empty() {
                            ConversationSafetyVerdict::Warn
                        } else {
                            ConversationSafetyVerdict::Pass
                        };
                        medication_alerts.push(SpokenMedicationAlert {
                            alert_id: format!("med-alert-{}", idx + 1),
                            source_utterance_id: intent.source_utterance_id,
                            intent_kind: SpokenMedicationIntentKind::DiscontinueOrHold,
                            medication_name: intent.medication_name.clone(),
                            rxnorm_code: intent.rxnorm_code.or_else(|| active_med.rxnorm_code.clone()),
                            dose_mg: intent.dose_mg.or(active_med.dose_mg),
                            unit: intent.unit,
                            daily_frequency: intent.daily_frequency.or(active_med.daily_frequency),
                            sig: intent.sig,
                            read_back_summary: intent.read_back_summary,
                            verdict,
                            headline: format!(
                                "No acute withdrawal or rebound block for {}",
                                intent.medication_name
                            ),
                            detail:
                                "Confirm hold or discontinuation plan and notify pharmacy to cancel automatic refills."
                                    .to_string(),
                            rule_ids: vec!["DISC-SAFE-CHECK".to_string()],
                            citations,
                            lasa_warnings: intent.lasa_warnings,
                            requires_readback_confirm: true,
                        });
                    }
                } else {
                    medication_alerts.push(SpokenMedicationAlert {
                        alert_id: format!("med-alert-{}", idx + 1),
                        source_utterance_id: intent.source_utterance_id,
                        intent_kind: SpokenMedicationIntentKind::DiscontinueOrHold,
                        medication_name: intent.medication_name.clone(),
                        rxnorm_code: intent.rxnorm_code,
                        dose_mg: intent.dose_mg,
                        unit: intent.unit,
                        daily_frequency: intent.daily_frequency,
                        sig: intent.sig,
                        read_back_summary: intent.read_back_summary,
                        verdict: ConversationSafetyVerdict::Warn,
                        headline: format!(
                            "{} is not currently active in verified chart",
                            intent.medication_name
                        ),
                        detail:
                            "Reconcile outside or patient-reported medication list before documenting discontinuation."
                                .to_string(),
                        rule_ids: vec!["DISC-NOT-ACTIVE-IN-CHART".to_string()],
                        citations: Vec::new(),
                        lasa_warnings: intent.lasa_warnings,
                        requires_readback_confirm: true,
                    });
                }
            }
        }
    }

    // 3. Match pre-visit patient agenda items against conversation turns
    let effective_agenda = req
        .agenda
        .clone()
        .or_else(|| default_visit_agenda_for_patient(&chart.patient_id, now));
    let agenda_coverage = match &effective_agenda {
        Some(ag) => match_agenda_coverage(ag, &utterances),
        None => Vec::new(),
    };

    // 4. Pull unaddressed high-priority care gaps via `compute_care_gaps_with_context`
    let chart_safety = evaluate_chart_read_side(chart, lexicon, now);
    let raw_gaps =
        compute_care_gaps_with_context(chart, &chart_safety, lexicon, &CareGapContext::default());
    let clinician_blob: String = utterances
        .iter()
        .filter(|u| u.speaker == SpeakerRole::Clinician)
        .map(|u| u.text.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ");

    let mut unaddressed_care_gaps: Vec<ConversationCareGapPrompt> = Vec::new();
    for g in raw_gaps {
        if matches!(g.gap_id.as_str(), "GAP-NOTE-MISSING" | "GAP-NOTE-PENDING") {
            continue;
        }
        let addressed = is_care_gap_addressed_in_dialogue(&g.gap_id, &clinician_blob);
        if !addressed
            && matches!(
                g.priority,
                CareGapPriority::Critical | CareGapPriority::Watch
            )
        {
            let priority = match g.priority {
                CareGapPriority::Critical => "critical",
                CareGapPriority::Watch => "watch",
                CareGapPriority::Routine => "routine",
            }
            .to_string();
            unaddressed_care_gaps.push(ConversationCareGapPrompt {
                gap_id: g.gap_id,
                priority,
                title: g.title,
                rationale: g.rationale,
                action_label: g.action_label,
                evidence_refs: g.evidence_refs,
                addressed_in_conversation: false,
            });
        }
    }

    // 5. Build Bidirectional Linked-Evidence SOAP Note & Plain-Language Patient Visit Summary
    let linked_soap_note = build_linked_soap_note(
        chart,
        &utterances,
        &agenda_coverage,
        &medication_alerts,
        &red_flag_alerts,
        &unaddressed_care_gaps,
    );
    let patient_visit_summary = build_patient_visit_summary(
        &conversation_id,
        chart,
        lexicon,
        &utterances,
        &agenda_coverage,
        &medication_alerts,
        &red_flag_alerts,
        &effective_readset,
        req.allow_sensitive_in_pvs,
        now,
    );

    let max_med_verdict = medication_alerts
        .iter()
        .map(|a| a.verdict)
        .max()
        .unwrap_or(ConversationSafetyVerdict::Pass);
    let overall_verdict = if emergency_red_flag_triggered {
        ConversationSafetyVerdict::Block
    } else {
        max_med_verdict
    };

    ConversationAnalysisResult {
        conversation_id,
        patient_id: chart.patient_id.clone(),
        analyzed_at: now,
        safety_readset_sha256: effective_readset,
        overall_verdict,
        consent_verified,
        utterances,
        red_flag_alerts,
        emergency_red_flag_triggered,
        emergency_banner,
        sensitive_utterance_count,
        medication_alerts,
        lasa_warnings: all_lasa_warnings,
        agenda_coverage,
        unaddressed_care_gaps,
        linked_soap_note,
        patient_visit_summary,
    }
}

/// Removes synthetic self-`DUPLICATE-THERAPY` warnings when a clinician verbally confirms
/// continuing an already-active medication (same RxNorm) and no *other* active medication
/// shares that therapeutic class, while retaining every real safety hazard (PGx, renal, DDI,
/// allergy, hyperkalemia, Beers, dose cap).
fn filter_self_continuation_duplicate(
    candidate: &DraftOrderCandidate,
    chart: &CompiledChart,
    report: SafetyReport,
) -> SafetyReport {
    let Some(cand_rx) = candidate.rxnorm_code.as_deref() else {
        return report;
    };
    let same_active_meds: Vec<_> = chart
        .active_medications
        .iter()
        .filter(|m| m.rxnorm_code.as_deref() == Some(cand_rx))
        .collect();
    if same_active_meds.is_empty() {
        return report;
    }
    let self_cites: Vec<String> = same_active_meds
        .iter()
        .flat_map(|m| m.provenances.iter().map(|p| p.citation_tag()))
        .collect();

    let filtered: Vec<_> = report
        .findings
        .into_iter()
        .filter(|f| {
            if f.rule_id == "SAFETY-CLEAR" {
                return false;
            }
            if f.rule_id == "DUPLICATE-THERAPY"
                && !f.evidence_refs.is_empty()
                && f.evidence_refs.iter().all(|r| self_cites.contains(r))
            {
                return false;
            }
            true
        })
        .collect();
    SafetyReport::from_findings(filtered)
}

fn is_care_gap_addressed_in_dialogue(gap_id: &str, clinician_blob: &str) -> bool {
    match gap_id {
        "GAP-INR-MISSING" | "GAP-INR-SUPRATHERAPEUTIC" => clinician_blob.contains("inr"),
        "GAP-K-HIGH" | "GAP-K-MISSING" => clinician_blob.contains("potassium"),
        "GAP-A1C-OVERDUE" => {
            clinician_blob.contains("a1c") || clinician_blob.contains("hemoglobin")
        }
        "GAP-VITALS-STALE" => {
            clinician_blob.contains("blood pressure") && clinician_blob.contains("heart rate")
        }
        "GAP-ALLERGY-UNKNOWN" => clinician_blob.contains("allerg"),
        "GAP-HFREF-GDMT" | "GAP-HFREF-PILLARS" => {
            clinician_blob.contains("empagliflozin") || clinician_blob.contains("spironolactone")
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{DAVID_ID, MARIA_ID, seed_synthetic_patients};
    use crate::store::SqliteFhirStore;
    use nextehr_core::compiler::compile_chart;
    use nextehr_core::consent::{ActorRole, PolicyMode, authorize_snapshot};
    use nextehr_core::conversation::find_encounter_script;
    use nextehr_core::fhir::{ClinicalReadStore, SensitivityTag};

    async fn load_compiled_chart(patient_id: &str, now: DateTime<Utc>) -> CompiledChart {
        let store = SqliteFhirStore::open_in_memory(b"conv-core-unit-test-key-32bytes!").unwrap();
        seed_synthetic_patients(&store, now).unwrap();
        let lex = ClinicalLexicon::default();
        let raw = store.fetch_patient_envelopes(patient_id).await.unwrap();
        let snap = authorize_snapshot(
            patient_id,
            ActorRole::Clinician {
                clinician_id: "clinician-demo-1".to_string(),
                display_name: "Dr. Elena Rostova, MD".to_string(),
            },
            &PolicyMode::FullClinician,
            raw,
            &lex,
            now,
        )
        .unwrap();
        compile_chart(&snap, &lex, now)
    }

    #[test]
    fn gate7_and_gate85_extract_ambient_encounter_backwards_compatibility_preserved() {
        let lex = ClinicalLexicon::default();
        let g7 = extract_ambient_encounter(
            "Let's prescribe Ceftriaxone 1000 mg once daily for UTI.",
            "Maria Elena Garcia",
            &lex,
        );
        assert_eq!(g7.extracted_orders.len(), 1);
        assert!(g7.extracted_orders[0].requires_explicit_readback_confirm);
        assert_eq!(g7.extracted_orders[0].dose_mg, Some(1000.0));
        assert_eq!(g7.extracted_orders[0].rxnorm_code.as_deref(), Some("2193"));

        let g85 = extract_ambient_encounter(
            "Patient reports café pain — allergic to Amoxicillin 500 mg; stop Metformin 500 mg; prescribe Ceftriaxone 1000 mg once daily.",
            "Maria Elena Garcia",
            &lex,
        );
        assert_eq!(g85.extracted_orders.len(), 1);
        assert_eq!(g85.extracted_orders[0].rxnorm_code.as_deref(), Some("2193"));
    }

    #[tokio::test]
    async fn maria_ckd_script_intercepts_blocks_lasa_withdrawal_and_redacts_part2() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let chart = load_compiled_chart(MARIA_ID, now).await;
        let script = find_encounter_script("maria-ckd-infection-review").unwrap();

        let req = ConversationAnalyzeInput {
            conversation_id: Some("conv-maria-test-1".to_string()),
            patient_id: Some(MARIA_ID.to_string()),
            utterances: script.utterances,
            raw_transcript: None,
            agenda: None,
            consent: Some(RecordingConsentRecord {
                acknowledged: true,
                mode: script.consent_mode,
                state_notice_ack: true,
                patient_or_proxy_name: "Maria Elena Garcia".to_string(),
                recorded_by_clinician_id: "clinician-demo-1".to_string(),
                attested_at: now,
            }),
            allow_sensitive_in_pvs: false,
            explicit_unredact_utterance_ids: Vec::new(),
        };

        let res =
            analyze_encounter_conversation(&req, &chart, &lex, &chart.safety_readset_sha256, now);

        assert!(res.consent_verified);
        assert!(!res.emergency_red_flag_triggered);
        assert_eq!(res.overall_verdict, ConversationSafetyVerdict::Block);

        // 1. Amoxicillin -> Penicillin anaphylaxis Block
        let amox = res
            .medication_alerts
            .iter()
            .find(|a| a.medication_name.to_lowercase().contains("amoxicillin"))
            .expect("expected Amoxicillin alert");
        assert_eq!(amox.verdict, ConversationSafetyVerdict::Block);
        assert!(amox.rule_ids.iter().any(|r| r.contains("ALLERGY")));

        // 2. Ibuprofen -> CKD + Warfarin Block
        let ibu = res
            .medication_alerts
            .iter()
            .find(|a| a.medication_name.to_lowercase().contains("ibuprofen"))
            .expect("expected Ibuprofen alert");
        assert_eq!(ibu.verdict, ConversationSafetyVerdict::Block);
        assert!(
            ibu.rule_ids
                .iter()
                .any(|r| r == "COND-NSAID-CKD" || r == "DDI-ANTICOAG-NSAID")
        );

        // 3. Hydralazine -> ISMP LASA hydrALAZINE vs hydrOXYzine warning
        let hydral = res
            .medication_alerts
            .iter()
            .find(|a| a.medication_name.to_lowercase().contains("hydralazine"))
            .expect("expected Hydralazine alert");
        assert!(!hydral.lasa_warnings.is_empty());
        assert!(
            hydral.lasa_warnings[0]
                .tall_man_label
                .contains("hydrALAZINE")
        );

        // 4. Patient Warfarin stop -> DISC-AFIB-ANTICOAG WithdrawalRisk
        let warf_stop = res
            .medication_alerts
            .iter()
            .find(|a| {
                a.intent_kind == SpokenMedicationIntentKind::DiscontinueOrHold
                    && a.medication_name.to_lowercase().contains("warfarin")
            })
            .expect("expected Warfarin discontinuation hazard alert");
        assert_eq!(warf_stop.verdict, ConversationSafetyVerdict::WithdrawalRisk);
        assert!(warf_stop.rule_ids.iter().any(|r| r == "DISC-AFIB-ANTICOAG"));

        // 5. Ceftriaxone -> Safe switch (not Blocked!)
        let ceft = res
            .medication_alerts
            .iter()
            .find(|a| a.medication_name.to_lowercase().contains("ceftriaxone"))
            .expect("expected Ceftriaxone switch candidate");
        assert_ne!(ceft.verdict, ConversationSafetyVerdict::Block);
        assert!(ceft.requires_readback_confirm);

        // 6. 42 CFR Part 2 Buprenorphine turn auto-redacted & scrubbed from PVS
        assert!(res.sensitive_utterance_count >= 1);
        let part2_utt = res
            .utterances
            .iter()
            .find(|u| u.text.to_lowercase().contains("buprenorphine"))
            .unwrap();
        assert!(part2_utt.redact_from_general_share);
        assert!(
            part2_utt
                .sensitivity_hits
                .iter()
                .any(|h| h.tag == SensitivityTag::SubstanceUsePart2)
        );
        assert!(res.patient_visit_summary.redacted_sensitive_count >= 1);
        assert!(
            !res.patient_visit_summary
                .combined_plain_text()
                .to_lowercase()
                .contains("buprenorphine")
        );

        // 7. Linked-Evidence SOAP Note: zero unsupported claims, blocked drugs rendered as CONTRAINDICATED
        assert_eq!(res.linked_soap_note.unsupported_count, 0);
        for claim in &res.linked_soap_note.claims {
            assert!(
                !claim.evidence_utterance_ids.is_empty() || !claim.evidence_chart_cites.is_empty(),
                "every SOAP claim must link to transcript and/or chart provenance: {:?}",
                claim
            );
        }
        let soap_text = res.linked_soap_note.render_note_text();
        assert!(soap_text.contains("CONTRAINDICATED — DO NOT PRESCRIBE Amoxicillin"));
        assert!(soap_text.contains("CONTRAINDICATED — DO NOT PRESCRIBE Ibuprofen"));

        // Verify fabricated or numerically mismatched SOAP claims are caught as UnsupportedFlag
        let bad_cite_claim = LinkedSoapClaim {
            claim_id: "bad-1".to_string(),
            section: "Objective".to_string(),
            text: "Verified eGFR: 28 mL/min/1.73m2.".to_string(),
            evidence_utterance_ids: Vec::new(),
            evidence_chart_cites: vec!["Observation/does-not-exist#v1".to_string()],
            verification_status: ClaimVerificationStatus::ChartVerified,
        };
        assert_eq!(
            nextehr_core::conversation::audit_soap_claim_verification(&bad_cite_claim, &chart),
            ClaimVerificationStatus::UnsupportedFlag
        );
        let bad_num_claim = LinkedSoapClaim {
            claim_id: "bad-2".to_string(),
            section: "Objective".to_string(),
            text: "Verified eGFR: 92 mL/min/1.73m2.".to_string(),
            evidence_utterance_ids: Vec::new(),
            evidence_chart_cites: vec!["Observation/obs-egfr-2#v1".to_string()],
            verification_status: ClaimVerificationStatus::ChartVerified,
        };
        assert_eq!(
            nextehr_core::conversation::audit_soap_claim_verification(&bad_num_claim, &chart),
            ClaimVerificationStatus::UnsupportedFlag
        );

        // 8. Agenda coverage & PVS plain-language reading grade (~6th–8th grade)
        assert_eq!(res.agenda_coverage.len(), 2);
        assert!(
            res.agenda_coverage
                .iter()
                .all(|i| i.status == AgendaItemStatus::Addressed)
        );
        assert!(
            res.patient_visit_summary
                .medication_actions
                .iter()
                .any(|m| m.action == MedicationActionType::Avoid
                    && m.medication_name.to_lowercase().contains("amoxicillin"))
        );
        assert!(
            (1.0..=9.0).contains(&res.patient_visit_summary.plain_language_grade),
            "expected plain-language PVS grade <= 9.0, got {}",
            res.patient_visit_summary.plain_language_grade
        );
    }

    #[tokio::test]
    async fn maria_chest_pain_script_triggers_emergency_red_flag_banner() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let chart = load_compiled_chart(MARIA_ID, now).await;
        let script = find_encounter_script("maria-chest-pain-urgent").unwrap();

        let req = ConversationAnalyzeInput {
            utterances: script.utterances,
            ..Default::default()
        };
        let res =
            analyze_encounter_conversation(&req, &chart, &lex, &chart.safety_readset_sha256, now);
        assert!(res.emergency_red_flag_triggered);
        assert_eq!(res.red_flag_alerts.len(), 1);
        assert_eq!(res.red_flag_alerts[0].category, "acute_medical_emergency");
        assert!(res.emergency_banner.as_deref().unwrap().contains("911"));
        assert_eq!(res.overall_verdict, ConversationSafetyVerdict::Block);
    }

    #[tokio::test]
    async fn david_hfref_pgx_script_blocks_clopidogrel_passes_empagliflozin_and_handles_raw_transcript()
     {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let chart = load_compiled_chart(DAVID_ID, now).await;
        let script = find_encounter_script("david-hfref-pgx-review").unwrap();

        let req = ConversationAnalyzeInput {
            utterances: script.utterances,
            ..Default::default()
        };
        let res =
            analyze_encounter_conversation(&req, &chart, &lex, &chart.safety_readset_sha256, now);

        let clop = res
            .medication_alerts
            .iter()
            .find(|a| a.medication_name.to_lowercase().contains("clopidogrel"))
            .expect("expected Clopidogrel PGx block");
        assert_eq!(clop.verdict, ConversationSafetyVerdict::Block);
        assert!(clop.rule_ids.iter().any(|r| r == "PGX-CYP2C19-CLOPIDOGREL"));
        assert!(
            clop.citations
                .iter()
                .any(|c| c == "Observation/obs-david-cyp2c19#v1")
        );

        let empag = res
            .medication_alerts
            .iter()
            .find(|a| a.medication_name.to_lowercase().contains("empagliflozin"))
            .expect("expected Empagliflozin 4th pillar intent");
        assert_eq!(empag.verdict, ConversationSafetyVerdict::Pass);

        let carv = res
            .medication_alerts
            .iter()
            .find(|a| a.medication_name.to_lowercase().contains("carvedilol"))
            .expect("expected Carvedilol continuation intent");
        assert_eq!(carv.verdict, ConversationSafetyVerdict::Pass);

        // Verify GDIS auto-redaction & PVS scrubbing
        assert!(res.sensitive_utterance_count >= 1);
        assert!(res.patient_visit_summary.redacted_sensitive_count >= 1);
        assert!(
            !res.patient_visit_summary
                .combined_plain_text()
                .to_lowercase()
                .contains("cyp2c19")
        );
        assert!(
            res.patient_visit_summary
                .medication_actions
                .iter()
                .any(|m| m.action == MedicationActionType::Avoid
                    && m.medication_name.to_lowercase().contains("clopidogrel"))
        );
        assert!(
            res.patient_visit_summary
                .teach_back_items
                .iter()
                .any(|tb| tb.confirmed)
        );

        // Also test raw diarized transcript parsing + Carvedilol abrupt discontinuation guard
        let raw_req = ConversationAnalyzeInput {
            raw_transcript: Some(
                "Patient: I have no chest pain today, but I want to stop Carvedilol 12.5 mg.\nClinician: Do not stop beta-blockers suddenly; let's review your heart plan."
                    .to_string(),
            ),
            ..Default::default()
        };
        let raw_res = analyze_encounter_conversation(
            &raw_req,
            &chart,
            &lex,
            &chart.safety_readset_sha256,
            now,
        );
        assert!(!raw_res.emergency_red_flag_triggered);
        let bb_stop = raw_res
            .medication_alerts
            .iter()
            .find(|a| a.intent_kind == SpokenMedicationIntentKind::DiscontinueOrHold)
            .expect("expected Carvedilol withdrawal hazard");
        assert_eq!(bb_stop.verdict, ConversationSafetyVerdict::WithdrawalRisk);
        assert!(
            bb_stop
                .rule_ids
                .iter()
                .any(|r| r == "DISC-BETABLOCKER-REBOUND")
        );
    }
}
