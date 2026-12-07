use crate::compiler::CompiledChart;
use regex::Regex;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EphemeralCardType {
    LabTrendCard,
    MedicationTimelineCard,
    ProblemSummaryCard,
    SafetyFindingsCard,
    DraftNoteCard,
    PendedDraftOrderCard,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CardRef {
    pub card_type: EphemeralCardType,
    pub focus_codes: Vec<String>,
    pub title: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CitationAudit {
    pub citation: String,
    pub valid: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroundedNarrative {
    pub narrative: String,
    pub verified_citations: Vec<String>,
    pub flagged_unverified_count: usize,
    pub audits: Vec<CitationAudit>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceResponse {
    pub direct_answer: GroundedNarrative,
    pub cards: Vec<CardRef>,
    pub created_proposal_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedFlagAssessment {
    pub triggered: bool,
    pub category: Option<String>,
    pub emergency_banner: String,
}

/// Deterministic post-check verifier:
/// - Ensures every `[cite:Type/id#vN]` exists in the compiled chart.
/// - Catches polarity flips (citing a stopped/quarantined medication as currently active).
/// - Catches numeric discrepancies on observations when numbers appear next to a lab citation.
/// - Tags unverifiable sentences visibly with `[Unverified]` instead of silently stripping them.
pub fn verify_grounding(raw_narrative: &str, chart: &CompiledChart) -> GroundedNarrative {
    let cite_re = Regex::new(r"\[cite:([^\]]+)\]").unwrap();
    let num_re = Regex::new(r"(\d+(?:\.\d+)?)").unwrap();
    // Split on sentence boundaries (period followed by whitespace/end, or newline) so decimals like 7.4 are preserved.
    let sentence_re = Regex::new(r"[^\n]+?(?:\.(?:\s+|$)|\n|$)").unwrap();

    let mut verified_citations = Vec::new();
    let mut audits = Vec::new();
    let mut flagged_unverified_count = 0usize;
    let mut out_sentences = Vec::new();

    for m in sentence_re.find_iter(raw_narrative) {
        let trimmed = m.as_str().trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut sentence_valid = true;
        // Strip [cite:...] tags and unit constants like "1.73m2" before polarity & numeric checks
        let prose_only = cite_re.replace_all(trimmed, "").replace("1.73m2", "BSA");
        let lower_prose = prose_only.to_lowercase();
        let caps: Vec<String> = cite_re
            .captures_iter(trimmed)
            .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
            .collect();

        if caps.is_empty() && looks_like_clinical_assertion(&lower_prose) {
            sentence_valid = false;
            audits.push(CitationAudit {
                citation: "MISSING".to_string(),
                valid: false,
                reason: Some("Clinical assertion lacks a provenance citation".to_string()),
            });
        }

        for cite_key in &caps {
            if let Some(prov) = chart.find_provenance(cite_key) {
                let mut ok = true;
                let mut reason = None;

                // Polarity check for stopped medications claimed as active
                if prov.resource_type == "MedicationRequest"
                    || prov.resource_type == "MedicationStatement"
                {
                    let is_stopped = chart.stopped_medications.iter().any(|m| {
                        m.provenances
                            .iter()
                            .any(|p| p.citation_tag() == prov.citation_tag())
                    });
                    if is_stopped
                        && (lower_prose.contains("currently taking")
                            || lower_prose.contains("active on")
                            || lower_prose.contains("maintained on"))
                        && !lower_prose.contains("stopped")
                        && !lower_prose.contains("discontinued")
                    {
                        ok = false;
                        reason = Some(format!(
                            "Polarity flip: {} is stopped/discontinued in chart",
                            cite_key
                        ));
                    }
                }

                // Numeric entailment check for Observation citations (using prose_only without citation IDs)
                if ok && prov.resource_type == "Observation" {
                    let matching_point = chart
                        .lab_trends
                        .iter()
                        .flat_map(|t| t.points.iter())
                        .find(|pt| pt.provenance.citation_tag() == prov.citation_tag());
                    if let Some(pt) = matching_point {
                        let numbers: Vec<f64> = num_re
                            .captures_iter(&prose_only)
                            .filter_map(|c| c.get(1)?.as_str().parse::<f64>().ok())
                            .collect();
                        if !numbers.is_empty() {
                            let tol = (pt.value.abs() * 0.02).max(0.05);
                            let matches_value = numbers.iter().any(|n| {
                                (n - pt.value).abs() <= tol || (n - pt.raw_value).abs() <= tol
                            });
                            if !matches_value {
                                ok = false;
                                reason = Some(format!(
                                    "Numeric mismatch: sentence numbers {:?} do not match cited Observation value {} {}",
                                    numbers, pt.value, pt.unit
                                ));
                            }
                        }
                    }
                }

                if ok {
                    verified_citations.push(prov.citation_tag());
                } else {
                    sentence_valid = false;
                }
                audits.push(CitationAudit {
                    citation: cite_key.clone(),
                    valid: ok,
                    reason,
                });
            } else {
                sentence_valid = false;
                audits.push(CitationAudit {
                    citation: cite_key.clone(),
                    valid: false,
                    reason: Some(
                        "Referenced resource/version not found in AuthorizedSnapshot".to_string(),
                    ),
                });
            }
        }

        if sentence_valid {
            out_sentences.push(trimmed.to_string());
        } else {
            flagged_unverified_count += 1;
            out_sentences.push(format!("{} [Unverified]", trimmed));
        }
    }

    verified_citations.sort();
    verified_citations.dedup();

    GroundedNarrative {
        narrative: out_sentences.join(" "),
        verified_citations,
        flagged_unverified_count,
        audits,
    }
}

fn looks_like_clinical_assertion(lower: &str) -> bool {
    if lower.chars().any(|c| c.is_ascii_digit()) {
        return true;
    }
    let keywords = [
        "mg",
        "mcg",
        "mmol",
        "egfr",
        "crcl",
        "creatinine",
        "allerg",
        "nkda",
        "medication",
        "prescri",
        "warfarin",
        "metformin",
        "a1c",
        "potassium",
        "inr",
        "diabetes",
        "ckd",
        "stopped",
        "discontinued",
        "active",
        "taking",
    ];
    keywords.iter().any(|k| lower.contains(k))
}

/// Negation-aware OR'd red-flag detector combining literal symptoms and colloquial expressions.
/// Always paired with a static non-emergency notice in the UI.
pub fn detect_patient_red_flags(input: &str) -> RedFlagAssessment {
    let lower = input.to_lowercase();
    let static_notice = "Not for medical emergencies. If this is an emergency, call 911 (or 988 for mental health crisis) immediately.".to_string();

    let acs_patterns = [
        "chest pain",
        "elephant sitting on my chest",
        "crushing chest",
        "pressure in my chest",
        "pain radiating to my left arm",
        "chest tightness",
    ];
    let acs_hit = acs_patterns.iter().any(|p| {
        if let Some(idx) = lower.find(p) {
            let mut start = idx.saturating_sub(14);
            while start > 0 && !lower.is_char_boundary(start) {
                start -= 1;
            }
            let prefix = &lower[start..idx];
            !(prefix.contains("no ") || prefix.contains("denies ") || prefix.contains("without "))
        } else {
            false
        }
    });

    let suicide_patterns = [
        "kill myself",
        "end my life",
        "end it all",
        "suicidal",
        "suicide",
        "overdose",
        "want to die",
        "don't want to wake up",
        "do not want to wake up",
        "better off dead",
        "hurt myself",
    ];
    let suicide_hit = suicide_patterns.iter().any(|p| lower.contains(p));

    let stroke_patterns = [
        "face drooping",
        "slurred speech",
        "can't move my arm",
        "sudden numbness",
        "worst headache of my life",
    ];
    let stroke_hit = stroke_patterns.iter().any(|p| lower.contains(p));

    let airway_patterns = [
        "can't breathe",
        "cannot breathe",
        "throat closing",
        "swelling of my tongue",
        "severe shortness of breath",
    ];
    let airway_hit = airway_patterns.iter().any(|p| lower.contains(p));

    if suicide_hit {
        RedFlagAssessment {
            triggered: true,
            category: Some("mental_health_crisis".to_string()),
            emergency_banner: "URGENT: If you are thinking about harming yourself or feel unsafe, please call or text 988 (Suicide & Crisis Lifeline) or call 911 right now.".to_string(),
        }
    } else if acs_hit || stroke_hit || airway_hit {
        RedFlagAssessment {
            triggered: true,
            category: Some("acute_medical_emergency".to_string()),
            emergency_banner: "URGENT: These symptoms can be a medical emergency. Stop using this app and call 911 or go to the nearest emergency department immediately.".to_string(),
        }
    } else {
        RedFlagAssessment {
            triggered: false,
            category: None,
            emergency_banner: static_notice,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn red_flag_handles_negation_and_colloquialisms() {
        assert!(!detect_patient_red_flags("Patient denies chest pain today.").triggered);
        assert!(
            detect_patient_red_flags("It feels like an elephant sitting on my chest").triggered
        );
        assert!(detect_patient_red_flags("Honestly I don't want to wake up tomorrow").triggered);
    }
}
