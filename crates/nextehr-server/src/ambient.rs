use async_trait::async_trait;
use nextehr_core::lexicon::ClinicalLexicon;
use nextehr_safety::gate::{DraftNotePayload, PendedDraftOrderPayload};
use regex::Regex;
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
pub fn extract_ambient_encounter(
    transcript: &str,
    patient_name: &str,
    lexicon: &ClinicalLexicon,
) -> AmbientExtraction {
    let mut extracted_orders = Vec::new();
    let lower = transcript.to_lowercase();
    let dose_re = Regex::new(r"(\d+(?:\.\d+)?)\s*(mg|mcg|g|units)").unwrap();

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

        // Compute safe UTF-8 clause boundaries around the drug mention (don't spill across ';' / '.' / newlines)
        let clause_start = lower[..idx]
            .rfind([';', '.', '\n'])
            .map(|pos| pos + 1)
            .unwrap_or(0);
        let char_bound = lower[..idx]
            .char_indices()
            .rev()
            .nth(40)
            .map(|(o, _)| o)
            .unwrap_or(0);
        let pre_start = clause_start.max(char_bound);
        let clause_end = lower[idx..]
            .find([';', '.', '\n'])
            .map(|off| idx + off)
            .unwrap_or(lower.len());
        let char_end = lower[idx..]
            .char_indices()
            .nth(60)
            .map(|(o, _)| idx + o)
            .unwrap_or(lower.len());
        let window_end = clause_end.min(char_end);
        let local_ctx = &lower[pre_start..window_end];
        let window = &lower[idx..window_end];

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

        let (dose_mg, unit) = if let Some(cap) = dose_re.captures(window) {
            let v = cap[1].parse::<f64>().ok();
            let u = cap[2].to_string();
            let mg = match (v, u.as_str()) {
                (Some(val), "g") => Some(val * 1000.0),
                (Some(val), "mcg") => Some(val / 1000.0),
                (Some(val), "mg") => Some(val),
                _ => None,
            };
            (mg, u)
        } else {
            (None, "mg".to_string())
        };

        let freq = if window.contains("twice daily") || window.contains("bid") {
            Some(2.0)
        } else if window.contains("three times") || window.contains("tid") {
            Some(3.0)
        } else if window.contains("four times") || window.contains("qid") || window.contains("q6h")
        {
            Some(4.0)
        } else {
            Some(1.0)
        };

        let dose_label = dose_mg
            .map(|d| format!("{} mg", d))
            .unwrap_or_else(|| "dose unspecified".to_string());
        let freq_label = match freq {
            Some(2.0) => "twice daily",
            Some(3.0) => "three times daily",
            Some(4.0) => "every 6 hours",
            _ => "once daily",
        };
        let sig = format!("Take {} {}", dose_label, freq_label);
        let med_title = format!("{} {}", capitalize(drug.generic_name), dose_label);

        extracted_orders.push(ExtractedOrderReadBack {
            medication_name: med_title.clone(),
            rxnorm_code: Some(drug.rxnorm.to_string()),
            dose_mg,
            unit,
            daily_frequency: freq,
            sig: sig.clone(),
            read_back_summary: format!("READ-BACK CONFIRMATION: {} — {}", med_title, sig),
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

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
    }
}
