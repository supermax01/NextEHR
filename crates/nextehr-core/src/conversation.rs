//! Pure Rust domain contracts and deterministic clinical helpers for the NextEHR
//! Conversation Studio (Pre-Visit Agenda, Cryptographic Recording Consent, Diarized
//! Sensitivity & Red-Flag Shield, ISMP LASA Tall-Man Guard, Bidirectional Linked-Evidence
//! SOAP Note, and Plain-Language Patient Visit Summary with Teach-Back).
//!
//! Crate boundary note: `nextehr-core` does not depend on `nextehr-safety`. Live 4-valued
//! safety evaluation (`evaluate_order_proposal` + `compute_care_gaps`) lives in
//! `nextehr-server::ambient::analyze_encounter_conversation`, which populates these contracts.

use crate::compiler::CompiledChart;
use crate::fhir::SensitivityTag;
use crate::grounding::{detect_patient_red_flags, verify_grounding};
use crate::lexicon::{AnalyteKind, ClinicalLexicon};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

// ============================================================================
// 1. Pre-Visit Patient Agenda
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgendaItemStatus {
    Unaddressed,
    Addressed,
    Deferred,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VisitAgendaItem {
    pub item_id: String,
    pub prompt: String,
    pub category: String,
    #[serde(default)]
    pub addressed_by_utterance_ids: Vec<String>,
    pub status: AgendaItemStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatientVisitAgenda {
    pub agenda_id: String,
    pub patient_id: String,
    pub preferred_language: String,
    pub symptom_changes: String,
    #[serde(default)]
    pub caregiver_note: Option<String>,
    #[serde(default)]
    pub items: Vec<VisitAgendaItem>,
    pub updated_at: DateTime<Utc>,
}

// ============================================================================
// 2. Cryptographic Recording Consent
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentMode {
    VerbalConfirmed,
    WrittenSigned,
    TranscriptOnlyNoAudio,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordingConsentRecord {
    pub acknowledged: bool,
    pub mode: ConsentMode,
    pub state_notice_ack: bool,
    pub patient_or_proxy_name: String,
    pub recorded_by_clinician_id: String,
    pub attested_at: DateTime<Utc>,
}

impl RecordingConsentRecord {
    pub fn is_valid(&self) -> bool {
        self.acknowledged
            && self.state_notice_ack
            && !self.patient_or_proxy_name.trim().is_empty()
            && !self.recorded_by_clinician_id.trim().is_empty()
    }
}

// ============================================================================
// 3. Diarized Utterances, Sensitivity Shield & Red-Flag Wrapper
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpeakerRole {
    Clinician,
    Patient,
    Caregiver,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SensitivityHit {
    pub tag: SensitivityTag,
    pub matched_cue: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationUtterance {
    pub utterance_id: String,
    pub speaker: SpeakerRole,
    #[serde(default)]
    pub start_ms: u64,
    #[serde(default)]
    pub end_ms: u64,
    pub text: String,
    #[serde(default)]
    pub redact_from_general_share: bool,
    #[serde(default)]
    pub sensitivity_hits: Vec<SensitivityHit>,
    #[serde(default)]
    pub red_flag_category: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationRedFlagAlert {
    pub utterance_id: String,
    pub speaker: SpeakerRole,
    pub category: String,
    pub emergency_banner: String,
    pub excerpt: String,
}

const SPOKEN_SENSITIVITY_CUES: &[(SensitivityTag, &[&str])] = &[
    // HL7 42CFRPART2 — Substance Use Disorder
    (
        SensitivityTag::SubstanceUsePart2,
        &[
            "suboxone",
            "buprenorphine",
            "subutex",
            "methadone",
            "naltrexone",
            "vivitrol",
            "alcohol rehab",
            "opioid use disorder",
            "substance use disorder",
            "recovery clinic",
            "addiction clinic",
            "part 2",
        ],
    ),
    // HL7 ETH — Behavioral Health / Psychotherapy
    (
        SensitivityTag::BehavioralHealth,
        &[
            "depression",
            "therapy",
            "psychotherapy",
            "panic",
            "ptsd",
            "ssri counseling",
            "psychiatric",
            "psychiatrist",
            "bipolar",
        ],
    ),
    // HL7 GDIS — Genetic & Pharmacogenomic Information
    (
        SensitivityTag::Genetic,
        &[
            "cyp2c19",
            "cyp2d6",
            "brca",
            "brca1",
            "brca2",
            "pharmacogenomics",
            "pharmacogenomic",
            "genetic test",
            "genetic testing",
            "hla-b",
            "tpmt",
        ],
    ),
    // HL7 HIV — HIV / PrEP / Viral Load
    (
        SensitivityTag::HivSti,
        &[
            "hiv",
            "prep",
            "biktarvy",
            "truvada",
            "descovy",
            "viral load",
            "antiretroviral",
        ],
    ),
    // HL7 SDV — Sexual, Reproductive & STI Health
    (
        SensitivityTag::ReproductiveHealth,
        &[
            "pregnancy termination",
            "abortion",
            "reproductive",
            "sti",
            "std",
            "chlamydia",
            "gonorrhea",
            "syphilis",
        ],
    ),
];

/// Detects spoken sensitive clinical disclosures across `42CFRPART2`, `ETH`, `GDIS`, `HIV`, and `SDV`
/// using strict word-bounded matching plus `ClinicalLexicon` drug sensitivity inference.
pub fn detect_spoken_sensitivity(text: &str, lexicon: &ClinicalLexicon) -> Vec<SensitivityHit> {
    let lower = text.to_lowercase();
    let mut hits: Vec<SensitivityHit> = Vec::new();
    let mut seen: HashSet<(SensitivityTag, String)> = HashSet::new();

    for &(tag, cues) in SPOKEN_SENSITIVITY_CUES {
        for &cue in cues {
            if ClinicalLexicon::matches_term(&lower, cue) {
                let key = (tag, cue.to_string());
                if seen.insert(key) {
                    hits.push(SensitivityHit {
                        tag,
                        matched_cue: cue.to_string(),
                    });
                }
            }
        }
    }

    for drug in lexicon.drugs {
        if let Some(tag) = drug.inferred_sensitivity {
            if ClinicalLexicon::matches_term(&lower, drug.generic_name) {
                let key = (tag, drug.generic_name.to_string());
                if seen.insert(key) {
                    hits.push(SensitivityHit {
                        tag,
                        matched_cue: drug.generic_name.to_string(),
                    });
                }
            } else {
                for &alias in drug.aliases {
                    if ClinicalLexicon::matches_term(&lower, alias) {
                        let key = (tag, alias.to_string());
                        if seen.insert(key) {
                            hits.push(SensitivityHit {
                                tag,
                                matched_cue: alias.to_string(),
                            });
                        }
                        break;
                    }
                }
            }
        }
    }

    hits
}

/// Parses raw diarized transcript lines (`"Clinician: ..."`, `"Patient: ..."`, `"Caregiver: ..."`)
/// into structured `ConversationUtterance` turns with deterministic monotonic timestamps.
pub fn parse_diarized_transcript(raw_transcript: &str) -> Vec<ConversationUtterance> {
    let ts_prefix_re = Regex::new(r"^\[(?:\d+:)?\d+(?:\.\d+)?s?\]\s*").unwrap();
    let mut utterances: Vec<ConversationUtterance> = Vec::new();

    for raw_line in raw_transcript.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let line = ts_prefix_re.replace(trimmed, "");
        let line_ref = line.trim();
        if line_ref.is_empty() {
            continue;
        }

        if let Some((speaker, body)) = split_speaker_prefix(line_ref) {
            let idx = utterances.len() as u64;
            let start_ms = idx * 6_000;
            let end_ms = start_ms + 5_400;
            utterances.push(ConversationUtterance {
                utterance_id: format!("utt-{}", idx + 1),
                speaker,
                start_ms,
                end_ms,
                text: body.trim().to_string(),
                redact_from_general_share: false,
                sensitivity_hits: Vec::new(),
                red_flag_category: None,
            });
        } else if let Some(last) = utterances.last_mut() {
            if !last.text.is_empty() {
                last.text.push(' ');
            }
            last.text.push_str(line_ref);
        } else {
            utterances.push(ConversationUtterance {
                utterance_id: "utt-1".to_string(),
                speaker: SpeakerRole::Clinician,
                start_ms: 0,
                end_ms: 5_400,
                text: line_ref.to_string(),
                redact_from_general_share: false,
                sensitivity_hits: Vec::new(),
                red_flag_category: None,
            });
        }
    }

    utterances
}

fn split_speaker_prefix(line: &str) -> Option<(SpeakerRole, &str)> {
    let (head, rest) = line.split_once(':')?;
    let h = head.trim().to_lowercase();
    if h.is_empty() || h.len() > 36 || rest.trim().is_empty() {
        return None;
    }
    if matches!(
        h.as_str(),
        "clinician" | "doctor" | "dr" | "md" | "provider" | "physician" | "np" | "pa" | "nurse"
    ) || h.starts_with("dr.")
        || h.starts_with("dr ")
    {
        Some((SpeakerRole::Clinician, rest))
    } else if matches!(h.as_str(), "patient" | "pt") || h.starts_with("patient ") {
        Some((SpeakerRole::Patient, rest))
    } else if matches!(
        h.as_str(),
        "caregiver" | "family" | "spouse" | "daughter" | "son" | "proxy" | "partner"
    ) || h.starts_with("caregiver ")
    {
        Some((SpeakerRole::Caregiver, rest))
    } else {
        None
    }
}

/// Annotates every utterance with spoken sensitivity tags (defaulting `redact_from_general_share = true`
/// whenever hits are non-empty unless the utterance ID is in `explicit_unredact_ids`) and runs
/// negation-aware `detect_patient_red_flags` on `Patient` and `Caregiver` turns.
pub fn annotate_utterances_sensitivity_and_red_flags(
    utterances: &mut [ConversationUtterance],
    lexicon: &ClinicalLexicon,
    explicit_unredact_ids: &[String],
) -> Vec<ConversationRedFlagAlert> {
    let mut red_flags = Vec::new();
    for (idx, u) in utterances.iter_mut().enumerate() {
        if u.utterance_id.trim().is_empty() {
            u.utterance_id = format!("utt-{}", idx + 1);
        }
        if u.end_ms == 0 && u.start_ms == 0 {
            u.start_ms = (idx as u64) * 6_000;
            u.end_ms = u.start_ms + 5_400;
        }
        let hits = detect_spoken_sensitivity(&u.text, lexicon);
        let explicitly_unredacted = explicit_unredact_ids.iter().any(|id| id == &u.utterance_id);
        if explicitly_unredacted {
            u.redact_from_general_share = false;
        } else if !hits.is_empty() {
            u.redact_from_general_share = true;
        }
        u.sensitivity_hits = hits;

        if matches!(u.speaker, SpeakerRole::Patient | SpeakerRole::Caregiver) {
            let rf = detect_patient_red_flags(&u.text);
            if rf.triggered {
                let category = rf
                    .category
                    .clone()
                    .unwrap_or_else(|| "acute_medical_emergency".to_string());
                u.red_flag_category = Some(category.clone());
                red_flags.push(ConversationRedFlagAlert {
                    utterance_id: u.utterance_id.clone(),
                    speaker: u.speaker,
                    category,
                    emergency_banner: rf.emergency_banner,
                    excerpt: u.text.clone(),
                });
            } else {
                u.red_flag_category = None;
            }
        }
    }
    red_flags
}

// ============================================================================
// 4. LASA (Look-Alike / Sound-Alike) ISMP Tall-Man Guard
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LasaWarning {
    pub spoken_drug: String,
    pub confused_with: String,
    pub tall_man_label: String,
    pub clinical_distinction: String,
}

struct LasaPairDef {
    drug_a: &'static str,
    tall_a: &'static str,
    role_a: &'static str,
    drug_b: &'static str,
    tall_b: &'static str,
    role_b: &'static str,
}

const LASA_HIGH_ALERT_PAIRS: &[LasaPairDef] = &[
    LasaPairDef {
        drug_a: "hydralazine",
        tall_a: "hydrALAZINE",
        role_a: "direct-acting vasodilator antihypertensive",
        drug_b: "hydroxyzine",
        tall_b: "hydrOXYzine",
        role_b: "H1-antihistamine / anxiolytic",
    },
    LasaPairDef {
        drug_a: "clonidine",
        tall_a: "cloNIDine",
        role_a: "central alpha-2 agonist antihypertensive",
        drug_b: "clonazepam",
        tall_b: "cloNAZepam",
        role_b: "long-acting Schedule IV benzodiazepine",
    },
    LasaPairDef {
        drug_a: "metformin",
        tall_a: "metFORMIN",
        role_a: "biguanide antidiabetic",
        drug_b: "metronidazole",
        tall_b: "metroNIDAZOLE",
        role_b: "nitroimidazole antimicrobial",
    },
    LasaPairDef {
        drug_a: "prednisone",
        tall_a: "predniSONE",
        role_a: "oral hepatic prodrug corticosteroid",
        drug_b: "prednisolone",
        tall_b: "predniSOLONE",
        role_b: "active corticosteroid metabolite",
    },
    LasaPairDef {
        drug_a: "tramadol",
        tall_a: "traMADol",
        role_a: "centrally acting Schedule IV opioid analgesic",
        drug_b: "trazodone",
        tall_b: "traZODone",
        role_b: "SARI antidepressant / sleep aid",
    },
    LasaPairDef {
        drug_a: "celecoxib",
        tall_a: "celeCOXib",
        role_a: "COX-2 selective NSAID",
        drug_b: "citalopram",
        tall_b: "ciTALopram",
        role_b: "SSRI antidepressant",
    },
    LasaPairDef {
        drug_a: "oxycodone",
        tall_a: "oxyCODONE",
        role_a: "Schedule II mu-opioid analgesic",
        drug_b: "oxybutynin",
        tall_b: "oxyBUTYnin",
        role_b: "antimuscarinic bladder antispasmodic",
    },
    LasaPairDef {
        drug_a: "glipizide",
        tall_a: "glipiZIDE",
        role_a: "short-acting sulfonylurea",
        drug_b: "glyburide",
        tall_b: "glyBURIDE",
        role_b: "long-acting sulfonylurea (AGS Beers high hypoglycemia risk)",
    },
];

/// Checks a medication name or spoken utterance for ISMP Look-Alike / Sound-Alike (LASA) pairs
/// and returns Tall-Man Lettering disambiguation warnings.
pub fn detect_lasa_pairs(medication_or_text: &str) -> Vec<LasaWarning> {
    let lower = medication_or_text.to_lowercase();
    let mut warnings = Vec::new();
    for pair in LASA_HIGH_ALERT_PAIRS {
        if ClinicalLexicon::matches_term(&lower, pair.drug_a) {
            warnings.push(LasaWarning {
                spoken_drug: pair.drug_a.to_string(),
                confused_with: pair.drug_b.to_string(),
                tall_man_label: format!("{} vs {}", pair.tall_a, pair.tall_b),
                clinical_distinction: format!(
                    "{} ({}) vs {} ({}) — confirm exact indication and spelling during verbal read-back.",
                    pair.tall_a, pair.role_a, pair.tall_b, pair.role_b
                ),
            });
        }
        if ClinicalLexicon::matches_term(&lower, pair.drug_b) {
            warnings.push(LasaWarning {
                spoken_drug: pair.drug_b.to_string(),
                confused_with: pair.drug_a.to_string(),
                tall_man_label: format!("{} vs {}", pair.tall_b, pair.tall_a),
                clinical_distinction: format!(
                    "{} ({}) vs {} ({}) — confirm exact indication and spelling during verbal read-back.",
                    pair.tall_b, pair.role_b, pair.tall_a, pair.role_a
                ),
            });
        }
    }
    warnings
}

// ============================================================================
// 5. Spoken Medication Intent & Shared Parsing Helpers
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConversationSafetyVerdict {
    Pass,
    Warn,
    Indeterminate,
    WithdrawalRisk,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpokenMedicationIntentKind {
    StartOrAdjust,
    DiscontinueOrHold,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpokenMedicationAlert {
    pub alert_id: String,
    pub source_utterance_id: String,
    pub intent_kind: SpokenMedicationIntentKind,
    pub medication_name: String,
    pub rxnorm_code: Option<String>,
    pub dose_mg: Option<f64>,
    pub unit: String,
    pub daily_frequency: Option<f64>,
    pub sig: String,
    pub read_back_summary: String,
    pub verdict: ConversationSafetyVerdict,
    pub headline: String,
    pub detail: String,
    pub rule_ids: Vec<String>,
    pub citations: Vec<String>,
    pub lasa_warnings: Vec<LasaWarning>,
    pub requires_readback_confirm: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedDoseAndSig {
    pub dose_mg: Option<f64>,
    pub unit: String,
    pub daily_frequency: Option<f64>,
    pub dose_label: String,
    pub sig: String,
}

/// Computes safe UTF-8 clause boundaries around a drug mention at byte offset `idx`
/// without spilling across sentence delimiters (`';'`, `'.'`, `'\n'`).
pub fn clause_window_around(
    lower: &str,
    idx: usize,
    pre_chars: usize,
    post_chars: usize,
) -> (&str, &str) {
    let clause_start = lower[..idx]
        .rfind([';', '.', '\n'])
        .map(|pos| pos + 1)
        .unwrap_or(0);
    let char_bound = lower[..idx]
        .char_indices()
        .rev()
        .nth(pre_chars)
        .map(|(o, _)| o)
        .unwrap_or(0);
    let pre_start = clause_start.max(char_bound);
    let clause_end = lower[idx..]
        .find([';', '.', '\n'])
        .map(|off| idx + off)
        .unwrap_or(lower.len());
    let char_end = lower[idx..]
        .char_indices()
        .nth(post_chars)
        .map(|(o, _)| idx + o)
        .unwrap_or(lower.len());
    let window_end = clause_end.min(char_end);
    (&lower[pre_start..window_end], &lower[idx..window_end])
}

/// Shared deterministic dose, unit, frequency, and sig extractor used by both
/// legacy `extract_ambient_encounter` and `analyze_encounter_conversation`.
pub fn parse_dose_and_sig_window(window: &str) -> ParsedDoseAndSig {
    let dose_re = Regex::new(r"(\d+(?:\.\d+)?)\s*(mg|mcg|g|units)").unwrap();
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

    let daily_frequency = if window.contains("twice daily") || window.contains("bid") {
        Some(2.0)
    } else if window.contains("three times") || window.contains("tid") {
        Some(3.0)
    } else if window.contains("four times") || window.contains("qid") || window.contains("q6h") {
        Some(4.0)
    } else {
        Some(1.0)
    };

    let dose_label = dose_mg
        .map(|d| format!("{} mg", d))
        .unwrap_or_else(|| "dose unspecified".to_string());
    let freq_label = match daily_frequency {
        Some(2.0) => "twice daily",
        Some(3.0) => "three times daily",
        Some(4.0) => "every 6 hours",
        _ => "once daily",
    };
    let sig = format!("Take {} {}", dose_label, freq_label);

    ParsedDoseAndSig {
        dose_mg,
        unit,
        daily_frequency,
        dose_label,
        sig,
    }
}

pub fn capitalize_drug_name(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        None => String::new(),
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
    }
}

/// Supplemental clinical & LASA medication candidates not present in `ClinicalLexicon::default().drugs`
/// so spoken LASA pairs (e.g., Hydralazine vs Hydroxyzine, Clonidine vs Clonazepam) and CPIC P2Y12
/// alternatives (Ticagrelor, Prasugrel) are deterministically extracted from encounter dialogue.
const SUPPLEMENTAL_SPOKEN_DRUGS: &[(&str, &str, &[&str])] = &[
    ("5470", "hydralazine", &["apresoline"]),
    ("5553", "hydroxyzine", &["vistaril", "atarax"]),
    ("2599", "clonidine", &["catapres"]),
    ("2598", "clonazepam", &["klonopin"]),
    ("6922", "metronidazole", &["flagyl"]),
    ("8640", "prednisone", &["deltasone"]),
    ("8638", "prednisolone", &["orapred"]),
    ("10737", "trazodone", &["desyrel"]),
    ("140587", "celecoxib", &["celebrex"]),
    ("32675", "oxybutynin", &["ditropan"]),
    ("1116632", "ticagrelor", &["brilinta"]),
    ("613391", "prasugrel", &["effient"]),
];

#[derive(Debug, Clone, PartialEq)]
pub struct RawSpokenMedicationIntent {
    pub source_utterance_id: String,
    pub speaker: SpeakerRole,
    pub intent_kind: SpokenMedicationIntentKind,
    pub generic_name: String,
    pub medication_name: String,
    pub rxnorm_code: Option<String>,
    pub dose_mg: Option<f64>,
    pub unit: String,
    pub daily_frequency: Option<f64>,
    pub sig: String,
    pub read_back_summary: String,
    pub lasa_warnings: Vec<LasaWarning>,
}

/// Extracts both `StartOrAdjust` and `DiscontinueOrHold` medication intents across diarized
/// encounter utterances, splitting multi-drug sentences into local sub-clauses so each drug
/// retains its exact spoken action polarity, dose, and frequency.
pub fn extract_spoken_medication_intents(
    utterances: &[ConversationUtterance],
    lexicon: &ClinicalLexicon,
) -> Vec<RawSpokenMedicationIntent> {
    let mut candidates: Vec<(String, Option<String>, Vec<String>)> = Vec::new();
    let mut seen_generics: HashSet<String> = HashSet::new();

    for d in lexicon.drugs {
        if seen_generics.insert(d.generic_name.to_lowercase()) {
            candidates.push((
                d.generic_name.to_string(),
                Some(d.rxnorm.to_string()),
                d.aliases.iter().map(|s| (*s).to_string()).collect(),
            ));
        }
    }
    for ov in &lexicon.overlay_drugs {
        if seen_generics.insert(ov.generic_name.to_lowercase()) {
            candidates.push((
                ov.generic_name.to_lowercase(),
                Some(ov.rxnorm.clone()),
                ov.aliases.iter().map(|a| a.to_lowercase()).collect(),
            ));
        }
    }
    for &(rx, generic, aliases) in SUPPLEMENTAL_SPOKEN_DRUGS {
        if seen_generics.insert(generic.to_string()) {
            candidates.push((
                generic.to_string(),
                Some(rx.to_string()),
                aliases.iter().map(|s| (*s).to_string()).collect(),
            ));
        }
    }

    let mut intents: Vec<RawSpokenMedicationIntent> = Vec::new();
    let mut dedup_keys: HashSet<(u8, String, String)> = HashSet::new();

    for u in utterances {
        let lower = u.text.to_lowercase();
        // Split utterance into fine-grained sub-clauses on sentence/comma boundaries so multi-drug
        // utterances ("avoid Amoxicillin, and instead prescribe Ceftriaxone 1000 mg") isolate polarity.
        for sub_clause in lower.split([';', '.', '\n', ',']) {
            let clause = sub_clause.trim();
            if clause.is_empty() {
                continue;
            }
            let mut hits_in_clause: Vec<(usize, &str, Option<&str>)> = Vec::new();
            for (generic, rxnorm, aliases) in &candidates {
                let mut pos: Option<usize> = None;
                if ClinicalLexicon::matches_term(clause, generic) {
                    pos = find_term_offset(clause, generic);
                } else {
                    for alias in aliases {
                        if ClinicalLexicon::matches_term(clause, alias) {
                            pos = find_term_offset(clause, alias);
                            break;
                        }
                    }
                }
                if let Some(idx) = pos {
                    hits_in_clause.push((idx, generic.as_str(), rxnorm.as_deref()));
                }
            }
            hits_in_clause.sort_by_key(|(idx, _, _)| *idx);

            for (pos_idx, &(drug_offset, generic, rxnorm)) in hits_in_clause.iter().enumerate() {
                let prev_end = if pos_idx > 0 {
                    hits_in_clause[pos_idx - 1].0
                } else {
                    0
                };
                let next_start = hits_in_clause
                    .get(pos_idx + 1)
                    .map(|(n, _, _)| *n)
                    .unwrap_or(clause.len());

                let pre_ctx = &clause[prev_end..next_start];
                let post_window = &clause[drug_offset..next_start];

                // 1. Check negated stop counseling ("do not stop Warfarin", "cannot stop") -> neither stop nor new Rx
                let negated_stop = [
                    "do not stop",
                    "don't stop",
                    "never stop",
                    "cannot stop",
                    "cannot simply stop",
                    "can't stop",
                    "do not hold",
                    "don't hold",
                    "not stopping",
                    "avoid stopping",
                ]
                .iter()
                .any(|cue| pre_ctx.contains(cue));
                if negated_stop {
                    continue;
                }

                // 2. Check DiscontinueOrHold cues (from Clinician or Patient/Caregiver)
                let is_stop_or_hold = [
                    "stop ",
                    "stopping ",
                    "stopped ",
                    "discontinue ",
                    "discontinuing ",
                    "discontinued ",
                    "hold ",
                    "holding ",
                    "pause ",
                    "pausing ",
                    "taper off ",
                    "wean off ",
                    "quit taking ",
                ]
                .iter()
                .any(|cue| pre_ctx.contains(cue));

                if is_stop_or_hold {
                    let parsed = parse_dose_and_sig_window(post_window);
                    let med_title = if parsed.dose_mg.is_some() {
                        format!("{} {}", capitalize_drug_name(generic), parsed.dose_label)
                    } else {
                        capitalize_drug_name(generic)
                    };
                    let key = (1u8, generic.to_string(), parsed.dose_label.clone());
                    if dedup_keys.insert(key) {
                        intents.push(RawSpokenMedicationIntent {
                            source_utterance_id: u.utterance_id.clone(),
                            speaker: u.speaker,
                            intent_kind: SpokenMedicationIntentKind::DiscontinueOrHold,
                            generic_name: generic.to_string(),
                            medication_name: med_title.clone(),
                            rxnorm_code: rxnorm.map(str::to_string),
                            dose_mg: parsed.dose_mg,
                            unit: parsed.unit,
                            daily_frequency: parsed.daily_frequency,
                            sig: "Discontinue or hold active regimen pending safety check"
                                .to_string(),
                            read_back_summary: format!(
                                "DISCONTINUATION / HOLD CHECK: {} — verify withdrawal and rebound safety before stopping",
                                med_title
                            ),
                            lasa_warnings: detect_lasa_pairs(generic),
                        });
                    }
                    continue;
                }

                // 3. Reject allergy / explicit avoidance / negative mentions
                let is_allergy_or_avoid = [
                    "allergic to",
                    "allergy to",
                    "intolerant to",
                    "reaction to",
                    "anaphylaxis",
                    "avoid ",
                    "avoiding ",
                    "do not take",
                    "don't take",
                    "do not prescribe",
                    "don't prescribe",
                    "contraindicated",
                    "instead of ",
                    "rather than ",
                    "ruled out ",
                    "held ",
                ]
                .iter()
                .any(|cue| pre_ctx.contains(cue));
                if is_allergy_or_avoid {
                    continue;
                }

                // 4. Check StartOrAdjust action cues
                let is_start_or_adjust = [
                    "prescribe ",
                    "prescribing ",
                    "start ",
                    "starting ",
                    "order ",
                    "ordering ",
                    "give ",
                    "giving ",
                    "continue ",
                    "continuing ",
                    "consider ",
                    "considering ",
                    "suggest ",
                    "suggesting ",
                    "switch to ",
                    "switching to ",
                    "try ",
                    "trying ",
                    "initiate ",
                    "initiating ",
                    "add ",
                    "adding ",
                    "increase ",
                    "increasing ",
                    "adjust ",
                    "adjusting ",
                    "recommend ",
                    "recommending ",
                    "put you on ",
                    "taking ",
                ]
                .iter()
                .any(|cue| pre_ctx.contains(cue));
                if !is_start_or_adjust {
                    continue;
                }

                // Patient saying "I have been taking my Lisinopril" without clinician order intent
                // shouldn't be treated as a new prescription proposal unless clinician speaks or
                // patient explicitly asks "can I take Ibuprofen" / "thinking of taking Ibuprofen".
                if u.speaker != SpeakerRole::Clinician
                    && !["can i take", "could i take", "might take", "start ", "try "]
                        .iter()
                        .any(|cue| pre_ctx.contains(cue))
                {
                    continue;
                }

                let parsed = parse_dose_and_sig_window(post_window);
                let med_title = format!("{} {}", capitalize_drug_name(generic), parsed.dose_label);
                let key = (0u8, generic.to_string(), parsed.dose_label.clone());
                if dedup_keys.insert(key) {
                    intents.push(RawSpokenMedicationIntent {
                        source_utterance_id: u.utterance_id.clone(),
                        speaker: u.speaker,
                        intent_kind: SpokenMedicationIntentKind::StartOrAdjust,
                        generic_name: generic.to_string(),
                        medication_name: med_title.clone(),
                        rxnorm_code: rxnorm.map(str::to_string),
                        dose_mg: parsed.dose_mg,
                        unit: parsed.unit,
                        daily_frequency: parsed.daily_frequency,
                        sig: parsed.sig.clone(),
                        read_back_summary: format!(
                            "READ-BACK CONFIRMATION: {} — {}",
                            med_title, parsed.sig
                        ),
                        lasa_warnings: detect_lasa_pairs(generic),
                    });
                }
            }
        }
    }

    intents
}

fn find_term_offset(haystack_lower: &str, needle_lower: &str) -> Option<usize> {
    if needle_lower.is_empty() {
        return None;
    }
    let mut search_from = 0usize;
    while let Some(rel) = haystack_lower[search_from..].find(needle_lower) {
        let start = search_from + rel;
        let end = start + needle_lower.len();
        let left_ok = start == 0
            || !haystack_lower[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        let right_ok = end == haystack_lower.len()
            || !haystack_lower[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if left_ok && right_ok {
            return Some(start);
        }
        let step = haystack_lower[start..]
            .chars()
            .next()
            .map(|c| c.len_utf8())
            .unwrap_or(1);
        search_from = start + step;
    }
    None
}

// ============================================================================
// 6. Agenda Coverage Matcher
// ============================================================================

const AGENDA_STOP_WORDS: &[&str] = &[
    "what", "when", "where", "which", "have", "with", "this", "that", "from", "your", "about",
    "been", "will", "would", "could", "should", "there", "their", "into", "also", "want", "wanted",
    "ask", "asking", "doctor", "today", "visit", "my", "the", "and", "for", "are", "can", "does",
    "how", "why", "some", "more", "like", "need", "know", "check", "review",
];

fn expand_agenda_keywords(prompt: &str, category: &str) -> Vec<String> {
    let combined = format!("{} {}", prompt.to_lowercase(), category.to_lowercase());
    let mut tokens: Vec<String> = combined
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|w| w.len() >= 4 && !AGENDA_STOP_WORDS.contains(w))
        .map(str::to_string)
        .collect();

    if combined.contains("swell") || combined.contains("ankle") || combined.contains("edema") {
        tokens.extend(
            ["swelling", "ankle", "ankles", "edema", "fluid", "weight"]
                .into_iter()
                .map(str::to_string),
        );
    }
    if combined.contains("kidney") || combined.contains("renal") || combined.contains("lab") {
        tokens.extend(
            ["kidney", "egfr", "creatinine", "potassium", "renal"]
                .into_iter()
                .map(str::to_string),
        );
    }
    if combined.contains("med")
        || combined.contains("pill")
        || combined.contains("warfarin")
        || combined.contains("bruis")
    {
        tokens.extend(
            [
                "medication",
                "medicine",
                "warfarin",
                "lisinopril",
                "bruising",
                "bleeding",
                "antibiotic",
                "ceftriaxone",
            ]
            .into_iter()
            .map(str::to_string),
        );
    }
    if combined.contains("breath") || combined.contains("heart") || combined.contains("fatigue") {
        tokens.extend(
            [
                "breath",
                "breathing",
                "shortness",
                "fatigue",
                "heart",
                "pillow",
                "empagliflozin",
                "entresto",
                "carvedilol",
            ]
            .into_iter()
            .map(str::to_string),
        );
    }
    if combined.contains("stent")
        || combined.contains("clopidogrel")
        || combined.contains("plavix")
        || combined.contains("genetic")
    {
        tokens.extend(
            [
                "stent",
                "clopidogrel",
                "plavix",
                "ticagrelor",
                "prasugrel",
                "cyp2c19",
                "antiplatelet",
            ]
            .into_iter()
            .map(str::to_string),
        );
    }

    tokens.sort();
    tokens.dedup();
    tokens
}

/// Deterministically matches pre-visit `PatientVisitAgenda` items against encounter utterances,
/// populating `addressed_by_utterance_ids` and transitioning items to `Addressed` or `Deferred`.
pub fn match_agenda_coverage(
    agenda: &PatientVisitAgenda,
    utterances: &[ConversationUtterance],
) -> Vec<VisitAgendaItem> {
    agenda
        .items
        .iter()
        .map(|item| {
            let keywords = expand_agenda_keywords(&item.prompt, &item.category);
            let mut matched_ids = Vec::new();
            let mut clinician_engaged = false;
            let mut deferred_cue = false;

            for u in utterances {
                let low = u.text.to_lowercase();
                let hit = keywords
                    .iter()
                    .any(|kw| ClinicalLexicon::matches_term(&low, kw) || low.contains(kw.as_str()));
                if hit {
                    matched_ids.push(u.utterance_id.clone());
                    if u.speaker == SpeakerRole::Clinician {
                        if low.contains("defer")
                            || low.contains("next visit")
                            || low.contains("address next time")
                            || low.contains("follow-up appointment to discuss")
                        {
                            deferred_cue = true;
                        } else {
                            clinician_engaged = true;
                        }
                    }
                }
            }

            let status = if matched_ids.is_empty() {
                if item.status == AgendaItemStatus::Deferred {
                    AgendaItemStatus::Deferred
                } else {
                    AgendaItemStatus::Unaddressed
                }
            } else if deferred_cue && !clinician_engaged {
                AgendaItemStatus::Deferred
            } else if clinician_engaged || matched_ids.len() >= 2 {
                AgendaItemStatus::Addressed
            } else {
                // Mentioned only once by patient without clinician follow-through remains Unaddressed
                AgendaItemStatus::Unaddressed
            };

            VisitAgendaItem {
                item_id: item.item_id.clone(),
                prompt: item.prompt.clone(),
                category: item.category.clone(),
                addressed_by_utterance_ids: matched_ids,
                status,
            }
        })
        .collect()
}

// ============================================================================
// 7. Bidirectional Linked-Evidence SOAP Note
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClaimVerificationStatus {
    DirectTranscript,
    ChartVerified,
    ClinicalInference,
    UnsupportedFlag,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedSoapClaim {
    pub claim_id: String,
    pub section: String,
    pub text: String,
    #[serde(default)]
    pub evidence_utterance_ids: Vec<String>,
    #[serde(default)]
    pub evidence_chart_cites: Vec<String>,
    pub verification_status: ClaimVerificationStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedSoapNote {
    pub title: String,
    pub claims: Vec<LinkedSoapClaim>,
    pub verified_count: usize,
    pub inference_count: usize,
    pub unsupported_count: usize,
    pub safety_banner_summary: String,
}

impl LinkedSoapNote {
    pub fn render_note_text(&self) -> String {
        let mut out = String::new();
        for section in ["Subjective", "Objective", "Assessment", "Plan"] {
            let sec_claims: Vec<&LinkedSoapClaim> = self
                .claims
                .iter()
                .filter(|c| c.section.eq_ignore_ascii_case(section))
                .collect();
            if sec_claims.is_empty() {
                continue;
            }
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(section);
            out.push_str(":\n");
            for c in sec_claims {
                out.push_str("- ");
                out.push_str(&c.text);
                for cite in &c.evidence_chart_cites {
                    out.push_str(&format!(" [cite:{}]", cite));
                }
                if !c.evidence_utterance_ids.is_empty() {
                    out.push_str(&format!(" ({})", c.evidence_utterance_ids.join(", ")));
                }
                out.push('\n');
            }
        }
        out.trim().to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationCareGapPrompt {
    pub gap_id: String,
    pub priority: String,
    pub title: String,
    pub rationale: String,
    pub action_label: String,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
    pub addressed_in_conversation: bool,
}

fn cite_exists_in_chart(cite: &str, chart: &CompiledChart) -> bool {
    chart.find_provenance(cite).is_some()
        || chart
            .unprocessed_quarantine
            .iter()
            .any(|q| format!("{}/{}#{}", q.resource_type, q.resource_id, q.version_id) == cite)
}

/// Audits a `LinkedSoapClaim` against the `CompiledChart` using `verify_grounding` whenever
/// chart fact citations are attached, downgrading invalid citations, numeric mismatches on
/// Objective/Assessment facts, or zero-evidence claims to `ClaimVerificationStatus::UnsupportedFlag`.
pub fn audit_soap_claim_verification(
    claim: &LinkedSoapClaim,
    chart: &CompiledChart,
) -> ClaimVerificationStatus {
    if claim.evidence_utterance_ids.is_empty() && claim.evidence_chart_cites.is_empty() {
        return ClaimVerificationStatus::UnsupportedFlag;
    }
    for cite in &claim.evidence_chart_cites {
        if !cite_exists_in_chart(cite, chart) {
            return ClaimVerificationStatus::UnsupportedFlag;
        }
    }
    if !claim.evidence_chart_cites.is_empty()
        && claim.verification_status == ClaimVerificationStatus::ChartVerified
        && !claim.section.eq_ignore_ascii_case("Plan")
    {
        let prov_cites: Vec<String> = claim
            .evidence_chart_cites
            .iter()
            .filter(|c| chart.find_provenance(c).is_some())
            .map(|c| format!("[cite:{}]", c))
            .collect();
        if !prov_cites.is_empty() {
            let probe = format!(
                "{} {}.",
                claim.text.trim_end_matches('.'),
                prov_cites.join(" ")
            );
            let grounded = verify_grounding(&probe, chart);
            if grounded
                .audits
                .iter()
                .any(|a| !a.valid && a.citation != "MISSING")
            {
                return ClaimVerificationStatus::UnsupportedFlag;
            }
        }
    }
    claim.verification_status
}

/// Constructs a bidirectional **Linked-Evidence SOAP Note** where every claim carries
/// `evidence_utterance_ids` and/or `evidence_chart_cites`, and every `Block` medication
/// alert is rendered as an explicit contraindication safeguard rather than a prescription.
pub fn build_linked_soap_note(
    chart: &CompiledChart,
    utterances: &[ConversationUtterance],
    agenda_coverage: &[VisitAgendaItem],
    med_alerts: &[SpokenMedicationAlert],
    red_flags: &[ConversationRedFlagAlert],
    unaddressed_gaps: &[ConversationCareGapPrompt],
) -> LinkedSoapNote {
    let mut claims: Vec<LinkedSoapClaim> = Vec::new();
    let mut next_id = 1usize;
    let mut push_claim = |section: &str,
                          text: String,
                          utt_ids: Vec<String>,
                          chart_cites: Vec<String>,
                          status: ClaimVerificationStatus| {
        let mut c = LinkedSoapClaim {
            claim_id: format!("soap-claim-{}", next_id),
            section: section.to_string(),
            text,
            evidence_utterance_ids: sorted_dedup(utt_ids),
            evidence_chart_cites: sorted_dedup(chart_cites),
            verification_status: status,
        };
        c.verification_status = audit_soap_claim_verification(&c, chart);
        next_id += 1;
        claims.push(c);
    };

    // ---- SUBJECTIVE ----
    for rf in red_flags {
        push_claim(
            "Subjective",
            format!(
                "URGENT PATIENT RED FLAG ({}): Spoken acute symptom disclosure requires immediate emergency triage — \"{}\".",
                rf.category, rf.excerpt
            ),
            vec![rf.utterance_id.clone()],
            Vec::new(),
            ClaimVerificationStatus::DirectTranscript,
        );
    }

    let patient_utts: Vec<&ConversationUtterance> = utterances
        .iter()
        .filter(|u| matches!(u.speaker, SpeakerRole::Patient | SpeakerRole::Caregiver))
        .collect();
    for u in &patient_utts {
        let speaker_label = match u.speaker {
            SpeakerRole::Caregiver => "Caregiver",
            _ => "Patient",
        };
        let privacy_prefix = if u.redact_from_general_share {
            "[Segmented Sensitive Disclosure] "
        } else {
            ""
        };
        push_claim(
            "Subjective",
            format!("{}{} reports: {}", privacy_prefix, speaker_label, u.text),
            vec![u.utterance_id.clone()],
            Vec::new(),
            ClaimVerificationStatus::DirectTranscript,
        );
    }
    if patient_utts.is_empty()
        && let Some(first) = utterances.first()
    {
        push_claim(
            "Subjective",
            format!("Encounter dialogue documented: {}", first.text),
            vec![first.utterance_id.clone()],
            Vec::new(),
            ClaimVerificationStatus::DirectTranscript,
        );
    }

    for item in agenda_coverage {
        if item.status == AgendaItemStatus::Addressed && !item.addressed_by_utterance_ids.is_empty()
        {
            push_claim(
                "Subjective",
                format!(
                    "Pre-visit patient agenda addressed ({}): {}",
                    item.category, item.prompt
                ),
                item.addressed_by_utterance_ids.clone(),
                Vec::new(),
                ClaimVerificationStatus::DirectTranscript,
            );
        }
    }

    // ---- OBJECTIVE ----
    if !chart.safety_banner.allergies.is_empty() {
        let al_labels: Vec<String> = chart
            .safety_banner
            .allergies
            .iter()
            .map(|a| format!("{} ({})", a.substance, a.criticality))
            .collect();
        let al_cites: Vec<String> = chart
            .safety_banner
            .allergies
            .iter()
            .map(|a| a.provenance.citation_tag())
            .collect();
        push_claim(
            "Objective",
            format!(
                "Verified allergy banner reviewed: {}.",
                al_labels.join("; ")
            ),
            Vec::new(),
            al_cites,
            ClaimVerificationStatus::ChartVerified,
        );
    }

    for trend in &chart.lab_trends {
        if matches!(
            trend.kind,
            AnalyteKind::Egfr
                | AnalyteKind::Creatinine
                | AnalyteKind::Potassium
                | AnalyteKind::Inr
                | AnalyteKind::Hba1c
                | AnalyteKind::SystolicBp
        ) && let Some(pt) = &trend.latest_verified
        {
            let matching_utts: Vec<String> = utterances
                .iter()
                .filter(|u| {
                    let l = u.text.to_lowercase();
                    l.contains(&trend.display.to_lowercase())
                        || (trend.kind == AnalyteKind::Egfr && l.contains("egfr"))
                        || (trend.kind == AnalyteKind::Creatinine && l.contains("creatinine"))
                        || (trend.kind == AnalyteKind::Potassium && l.contains("potassium"))
                })
                .map(|u| u.utterance_id.clone())
                .collect();
            push_claim(
                "Objective",
                format!("Verified {}: {} {}.", trend.display, pt.value, pt.unit),
                matching_utts,
                vec![pt.provenance.citation_tag()],
                ClaimVerificationStatus::ChartVerified,
            );
        }
    }

    for pgx in &chart.pgx_markers {
        if pgx.trust_tier.is_clinician_verified() {
            let matching_utts: Vec<String> = utterances
                .iter()
                .filter(|u| u.text.to_lowercase().contains(&pgx.gene.to_lowercase()))
                .map(|u| u.utterance_id.clone())
                .collect();
            push_claim(
                "Objective",
                format!(
                    "Verified pharmacogenomic marker {}: {}.",
                    pgx.gene, pgx.phenotype
                ),
                matching_utts,
                vec![pgx.provenance.citation_tag()],
                ClaimVerificationStatus::ChartVerified,
            );
        }
    }

    if !chart.active_medications.is_empty() {
        let med_names: Vec<String> = chart
            .active_medications
            .iter()
            .map(|m| m.medication_name.clone())
            .collect();
        let med_cites: Vec<String> = chart
            .active_medications
            .iter()
            .filter_map(|m| m.provenances.first().map(|p| p.citation_tag()))
            .collect();
        if !med_cites.is_empty() {
            push_claim(
                "Objective",
                format!(
                    "Active baseline chart regimen reviewed: {}.",
                    med_names.join(", ")
                ),
                Vec::new(),
                med_cites,
                ClaimVerificationStatus::ChartVerified,
            );
        }
    }

    // ---- ASSESSMENT ----
    let active_conds: Vec<_> = chart
        .conditions
        .iter()
        .filter(|c| c.clinical_status == "active" && !c.provenances.is_empty())
        .collect();
    if !active_conds.is_empty() {
        let cond_names: Vec<String> = active_conds.iter().map(|c| c.display.clone()).collect();
        let cond_cites: Vec<String> = active_conds
            .iter()
            .filter_map(|c| c.provenances.first().map(|p| p.citation_tag()))
            .collect();
        let clinician_utts: Vec<String> = utterances
            .iter()
            .filter(|u| u.speaker == SpeakerRole::Clinician)
            .take(2)
            .map(|u| u.utterance_id.clone())
            .collect();
        push_claim(
            "Assessment",
            format!(
                "Encounter synthesis across verified active problem list ({}) integrated with today's spoken symptom and medication safety review.",
                cond_names.join("; ")
            ),
            clinician_utts,
            cond_cites,
            ClaimVerificationStatus::ClinicalInference,
        );
    } else if let Some(first) = utterances.first() {
        push_claim(
            "Assessment",
            "Outpatient clinical assessment synthesized from today's encounter dialogue."
                .to_string(),
            vec![first.utterance_id.clone()],
            Vec::new(),
            ClaimVerificationStatus::ClinicalInference,
        );
    }

    // ---- PLAN ----
    for alert in med_alerts {
        match (alert.intent_kind, alert.verdict) {
            (SpokenMedicationIntentKind::StartOrAdjust, ConversationSafetyVerdict::Block) => {
                // CRITICAL: Translate blocked drugs into explicit contraindication statements rather than prescriptions!
                let status = if !alert.citations.is_empty() {
                    ClaimVerificationStatus::ChartVerified
                } else {
                    ClaimVerificationStatus::DirectTranscript
                };
                push_claim(
                    "Plan",
                    format!(
                        "CONTRAINDICATED — DO NOT PRESCRIBE {}: Live safety kernel intercepted spoken candidate ({} — {}).",
                        alert.medication_name, alert.headline, alert.detail
                    ),
                    vec![alert.source_utterance_id.clone()],
                    alert.citations.clone(),
                    status,
                );
            }
            (
                SpokenMedicationIntentKind::DiscontinueOrHold,
                ConversationSafetyVerdict::WithdrawalRisk | ConversationSafetyVerdict::Block,
            ) => {
                let status = if !alert.citations.is_empty() {
                    ClaimVerificationStatus::ChartVerified
                } else {
                    ClaimVerificationStatus::DirectTranscript
                };
                push_claim(
                    "Plan",
                    format!(
                        "DISCONTINUATION GUARD — DO NOT ABRUPTLY STOP {}: {} ({}). Counsel patient and document transition/taper plan.",
                        alert.medication_name, alert.headline, alert.detail
                    ),
                    vec![alert.source_utterance_id.clone()],
                    alert.citations.clone(),
                    status,
                );
            }
            (SpokenMedicationIntentKind::StartOrAdjust, verdict) => {
                let lasa_note = if let Some(lw) = alert.lasa_warnings.first() {
                    format!(" [ISMP LASA Tall-Man Check: {}]", lw.tall_man_label)
                } else {
                    String::new()
                };
                let status = if !alert.citations.is_empty() {
                    ClaimVerificationStatus::ChartVerified
                } else {
                    ClaimVerificationStatus::DirectTranscript
                };
                push_claim(
                    "Plan",
                    format!(
                        "Candidate order awaiting clinician read-back & two-phase sign-off: {} — {} (safety verdict: {:?}){}.",
                        alert.medication_name, alert.sig, verdict, lasa_note
                    ),
                    vec![alert.source_utterance_id.clone()],
                    alert.citations.clone(),
                    status,
                );
            }
            (SpokenMedicationIntentKind::DiscontinueOrHold, _) => {
                let status = if !alert.citations.is_empty() {
                    ClaimVerificationStatus::ChartVerified
                } else {
                    ClaimVerificationStatus::DirectTranscript
                };
                push_claim(
                    "Plan",
                    format!(
                        "Medication hold/discontinuation discussed pending clinician confirmation: {} ({}).",
                        alert.medication_name, alert.detail
                    ),
                    vec![alert.source_utterance_id.clone()],
                    alert.citations.clone(),
                    status,
                );
            }
        }
    }

    for gap in unaddressed_gaps.iter().take(3) {
        if !gap.evidence_refs.is_empty() {
            push_claim(
                "Plan",
                format!(
                    "Open care gap follow-up ({}): {} — {}.",
                    gap.priority, gap.title, gap.action_label
                ),
                Vec::new(),
                gap.evidence_refs.clone(),
                ClaimVerificationStatus::ChartVerified,
            );
        } else if let Some(first) = utterances.first() {
            push_claim(
                "Plan",
                format!(
                    "Open care gap follow-up ({}): {} — {}.",
                    gap.priority, gap.title, gap.action_label
                ),
                vec![first.utterance_id.clone()],
                Vec::new(),
                ClaimVerificationStatus::ClinicalInference,
            );
        }
    }

    let verified_count = claims
        .iter()
        .filter(|c| {
            matches!(
                c.verification_status,
                ClaimVerificationStatus::DirectTranscript | ClaimVerificationStatus::ChartVerified
            )
        })
        .count();
    let inference_count = claims
        .iter()
        .filter(|c| c.verification_status == ClaimVerificationStatus::ClinicalInference)
        .count();
    let unsupported_count = claims
        .iter()
        .filter(|c| c.verification_status == ClaimVerificationStatus::UnsupportedFlag)
        .count();

    let blocked_count = med_alerts
        .iter()
        .filter(|a| a.verdict == ConversationSafetyVerdict::Block)
        .count();
    let withdrawal_count = med_alerts
        .iter()
        .filter(|a| a.verdict == ConversationSafetyVerdict::WithdrawalRisk)
        .count();
    let lasa_count: usize = med_alerts.iter().map(|a| a.lasa_warnings.len()).sum();

    let safety_banner_summary = format!(
        "Live Conversation Safety Summary: {} Block interception(s), {} Withdrawal guard(s), {} LASA Tall-Man alert(s), {} Red-Flag alert(s); {} verified / {} inference / {} unsupported SOAP claim(s).",
        blocked_count,
        withdrawal_count,
        lasa_count,
        red_flags.len(),
        verified_count,
        inference_count,
        unsupported_count
    );

    LinkedSoapNote {
        title: format!(
            "Linked-Evidence Encounter SOAP Note — {}",
            chart.safety_banner.patient_name
        ),
        claims,
        verified_count,
        inference_count,
        unsupported_count,
        safety_banner_summary,
    }
}

// ============================================================================
// 8. Plain-Language Patient Visit Summary (PVS), Flesch-Kincaid & Scrubber
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MedicationActionType {
    Start,
    Adjust,
    Continue,
    Hold,
    Stop,
    Avoid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatientMedicationAction {
    pub medication_name: String,
    pub plain_purpose: String,
    pub instructions: String,
    pub action: MedicationActionType,
    #[serde(default)]
    pub source_utterance_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeachBackItem {
    pub item_id: String,
    pub topic: String,
    pub question_prompt: String,
    pub expected_teachback_point: String,
    #[serde(default)]
    pub confirmed: bool,
}

fn default_pvs_language() -> String {
    "en".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PatientVisitSummary {
    pub summary_id: String,
    pub conversation_id: String,
    pub patient_id: String,
    #[serde(default = "default_pvs_language")]
    pub language: String,
    pub title: String,
    pub visit_date: String,
    pub plain_language_grade: f64,
    pub discussed_points: Vec<String>,
    pub questions_answered: Vec<VisitAgendaItem>,
    pub medication_actions: Vec<PatientMedicationAction>,
    pub next_steps: Vec<String>,
    pub urgent_care_signs: Vec<String>,
    pub redacted_sensitive_count: usize,
    pub teach_back_items: Vec<TeachBackItem>,
    pub published_at: Option<DateTime<Utc>>,
    pub published_by_name: Option<String>,
    pub source_readset_sha256: String,
}

impl PatientVisitSummary {
    pub fn combined_plain_text(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        parts.extend(self.discussed_points.iter().cloned());
        for m in &self.medication_actions {
            parts.push(format!("{}. {}", m.plain_purpose, m.instructions));
        }
        parts.extend(self.next_steps.iter().cloned());
        parts.extend(self.urgent_care_signs.iter().cloned());
        parts.join(" ")
    }
}

/// Estimates the Flesch-Kincaid Grade Level (`0.39 * W/S + 11.8 * Syl/W - 15.59`)
/// using a deterministic vowel-group syllable estimator bounded at `>= 1.0`.
pub fn estimate_flesch_kincaid_grade(text: &str) -> f64 {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return 1.0;
    }

    let sentence_count = trimmed
        .split(['.', '!', '?', '\n'])
        .filter(|s| s.chars().any(|c| c.is_ascii_alphanumeric()))
        .count()
        .max(1);

    let words: Vec<&str> = trimmed
        .split_whitespace()
        .filter(|w| w.chars().any(|c| c.is_ascii_alphanumeric()))
        .collect();
    if words.is_empty() {
        return 1.0;
    }

    let total_words = words.len() as f64;
    let total_syllables: usize = words.iter().map(|w| count_word_syllables(w)).sum();

    let raw_grade = 0.39 * (total_words / (sentence_count as f64))
        + 11.8 * ((total_syllables as f64) / total_words)
        - 15.59;
    ((raw_grade.max(1.0)) * 10.0).round() / 10.0
}

fn count_word_syllables(raw_word: &str) -> usize {
    let letters: String = raw_word
        .chars()
        .filter(|c| c.is_ascii_alphabetic())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if letters.is_empty() {
        return 1;
    }
    if letters.len() <= 3 {
        return 1;
    }

    let is_vowel = |b: u8| matches!(b, b'a' | b'e' | b'i' | b'o' | b'u' | b'y');
    let bytes = letters.as_bytes();
    let mut groups = 0usize;
    let mut prev_vowel = false;
    for &b in bytes {
        let v = is_vowel(b);
        if v && !prev_vowel {
            groups += 1;
        }
        prev_vowel = v;
    }

    // Subtract silent trailing 'e' (unless ending in consonant + "le" such as "table")
    if letters.ends_with('e') && groups > 1 {
        let consonant_le =
            letters.ends_with("le") && bytes.len() >= 3 && !is_vowel(bytes[bytes.len() - 3]);
        if !consonant_le {
            groups -= 1;
        }
    } else if groups > 1
        && bytes.len() >= 3
        && ((letters.ends_with("ed") && !matches!(bytes[bytes.len() - 3], b't' | b'd'))
            || (letters.ends_with("es")
                && !matches!(bytes[bytes.len() - 3], b's' | b'z' | b'x' | b'c' | b'g')))
    {
        groups -= 1;
    }

    groups.max(1)
}

/// Scrubs discussed points (and sensitive-only medication rows) sourced solely from
/// `redact_from_general_share` utterances unless `allow_sensitive_override` is explicitly `true`,
/// recording `redacted_sensitive_count` so 42 CFR Part 2 / SUD or PGx discussions never leak
/// inadvertently into general shared summaries.
pub fn scrub_sensitive_from_summary(
    pvs: &PatientVisitSummary,
    utterances: &[ConversationUtterance],
    allow_sensitive_override: bool,
) -> PatientVisitSummary {
    if allow_sensitive_override {
        let mut out = pvs.clone();
        out.plain_language_grade = estimate_flesch_kincaid_grade(&out.combined_plain_text());
        return out;
    }

    let lex = ClinicalLexicon::default();
    let redacted_utts: Vec<&ConversationUtterance> = utterances
        .iter()
        .filter(|u| u.redact_from_general_share)
        .collect();
    let non_redacted_utts: Vec<&ConversationUtterance> = utterances
        .iter()
        .filter(|u| !u.redact_from_general_share)
        .collect();

    if redacted_utts.is_empty() {
        let mut out = pvs.clone();
        out.plain_language_grade = estimate_flesch_kincaid_grade(&out.combined_plain_text());
        return out;
    }

    let redacted_ids: HashSet<&str> = redacted_utts
        .iter()
        .map(|u| u.utterance_id.as_str())
        .collect();
    let non_redacted_ids: HashSet<&str> = non_redacted_utts
        .iter()
        .map(|u| u.utterance_id.as_str())
        .collect();

    // Collect sensitivity cues present in redacted utterances that do NOT appear in non-redacted turns.
    let mut redacted_only_cues: HashSet<String> = HashSet::new();
    for u in &redacted_utts {
        for hit in &u.sensitivity_hits {
            redacted_only_cues.insert(hit.matched_cue.to_lowercase());
        }
        for hit in detect_spoken_sensitivity(&u.text, &lex) {
            redacted_only_cues.insert(hit.matched_cue.to_lowercase());
        }
    }
    for u in &non_redacted_utts {
        let low = u.text.to_lowercase();
        redacted_only_cues.retain(|cue| !ClinicalLexicon::matches_term(&low, cue));
    }

    let mut removed_count = 0usize;
    let mut clean_points = Vec::new();
    for pt in &pvs.discussed_points {
        let pt_low = pt.to_lowercase();
        let mentions_redacted_id = redacted_ids
            .iter()
            .any(|id| ClinicalLexicon::matches_term(&pt_low, &id.to_lowercase()));
        let mentions_non_redacted_id = non_redacted_ids
            .iter()
            .any(|id| ClinicalLexicon::matches_term(&pt_low, &id.to_lowercase()));

        if mentions_redacted_id && !mentions_non_redacted_id {
            removed_count += 1;
            continue;
        }

        let hits_redacted_cue = redacted_only_cues
            .iter()
            .any(|cue| ClinicalLexicon::matches_term(&pt_low, cue));
        let hits_spoken_sens = !detect_spoken_sensitivity(pt, &lex).is_empty()
            && non_redacted_utts
                .iter()
                .all(|u| detect_spoken_sensitivity(&u.text, &lex).is_empty());

        if hits_redacted_cue || hits_spoken_sens {
            removed_count += 1;
            continue;
        }

        // Check if distinctive content words (>= 5 chars) match ONLY redacted utterances
        let pt_words: Vec<&str> = pt_low
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|w| w.len() >= 5 && !AGENDA_STOP_WORDS.contains(w))
            .collect();
        if !pt_words.is_empty() {
            let matches_redacted = redacted_utts.iter().any(|u| {
                let ul = u.text.to_lowercase();
                pt_words
                    .iter()
                    .filter(|w| ClinicalLexicon::matches_term(&ul, w))
                    .count()
                    >= 2
            });
            let matches_non_redacted = non_redacted_utts.iter().any(|u| {
                let ul = u.text.to_lowercase();
                pt_words
                    .iter()
                    .any(|w| ClinicalLexicon::matches_term(&ul, w))
            });
            if matches_redacted && !matches_non_redacted {
                removed_count += 1;
                continue;
            }
        }

        clean_points.push(strip_utt_tags(pt));
    }

    // Also scrub sensitive Part 2 / SUD / HIV / Behavioral medication rows sourced solely from redacted turns
    let mut clean_med_actions = Vec::new();
    for action in &pvs.medication_actions {
        let solely_from_redacted = !action.source_utterance_ids.is_empty()
            && action
                .source_utterance_ids
                .iter()
                .all(|id| redacted_ids.contains(id.as_str()));
        let med_is_sensitive = !detect_spoken_sensitivity(&action.medication_name, &lex).is_empty();
        if solely_from_redacted && med_is_sensitive {
            removed_count += 1;
            continue;
        }
        clean_med_actions.push(action.clone());
    }

    let mut out = pvs.clone();
    out.discussed_points = clean_points;
    out.medication_actions = clean_med_actions;
    out.redacted_sensitive_count = pvs.redacted_sensitive_count + removed_count;
    out.plain_language_grade = estimate_flesch_kincaid_grade(&out.combined_plain_text());
    out
}

fn strip_utt_tags(text: &str) -> String {
    let re = Regex::new(r"\s*\[utt-[^\]]+\]").unwrap();
    re.replace_all(text, "").trim().to_string()
}

fn plain_medication_purpose(med_name: &str, lexicon: &ClinicalLexicon) -> String {
    let low = med_name.to_lowercase();
    if low.contains("ceftriaxone") || low.contains("amoxicillin") || low.contains("metronidazole") {
        return "Treats bacterial infection.".to_string();
    }
    if low.contains("ibuprofen") || low.contains("naproxen") || low.contains("celecoxib") {
        return "Pain and swelling medicine (NSAID).".to_string();
    }
    if low.contains("warfarin") || low.contains("apixaban") || low.contains("rivaroxaban") {
        return "Blood thinner to help prevent stroke and clots.".to_string();
    }
    if low.contains("clopidogrel") || low.contains("ticagrelor") || low.contains("prasugrel") {
        return "Protects your heart stent from blood clots.".to_string();
    }
    if low.contains("hydralazine")
        || low.contains("lisinopril")
        || low.contains("amlodipine")
        || low.contains("clonidine")
        || low.contains("losartan")
    {
        return "Helps lower blood pressure and protect kidneys.".to_string();
    }
    if low.contains("hydroxyzine") {
        return "Helps calm itching or anxiety.".to_string();
    }
    if low.contains("empagliflozin") {
        return "Protects heart pumping strength and kidneys.".to_string();
    }
    if low.contains("carvedilol") || low.contains("metoprolol") {
        return "Supports steady heart rate and heart strength.".to_string();
    }
    if low.contains("sacubitril") || low.contains("entresto") {
        return "Supports heart pumping strength.".to_string();
    }
    if low.contains("allopurinol") {
        return "Helps prevent gout flares.".to_string();
    }
    if low.contains("metformin") || low.contains("glipizide") || low.contains("glyburide") {
        return "Helps control blood sugar.".to_string();
    }
    if let Some(d) = lexicon.lookup_drug(None, med_name)
        && let Some(cls) = d.classes.first()
    {
        return format!("Medicine ({:?}).", cls);
    }
    "Medicine reviewed during your visit.".to_string()
}

/// Builds a ~6th–8th grade Plain-Language Patient Visit Summary (PVS) with `Avoid` rows
/// for blocked drugs, `Start`/`Adjust`/`Continue`/`Hold`/`Stop` rows, Teach-Back prompts,
/// urgent warning signs, and default sensitive-disclosure scrubbing.
#[allow(clippy::too_many_arguments)]
pub fn build_patient_visit_summary(
    conversation_id: &str,
    chart: &CompiledChart,
    lexicon: &ClinicalLexicon,
    utterances: &[ConversationUtterance],
    agenda_coverage: &[VisitAgendaItem],
    med_alerts: &[SpokenMedicationAlert],
    red_flags: &[ConversationRedFlagAlert],
    safety_readset_sha256: &str,
    allow_sensitive_override: bool,
    now: DateTime<Utc>,
) -> PatientVisitSummary {
    let mut discussed_points: Vec<String> = Vec::new();

    if chart.safety_banner.verified_egfr.is_some() {
        discussed_points.push("We checked your kidney numbers and blood tests today.".to_string());
    } else {
        discussed_points.push("We reviewed your health history and symptoms today.".to_string());
    }

    let addressed_count = agenda_coverage
        .iter()
        .filter(|i| i.status == AgendaItemStatus::Addressed)
        .count();
    if addressed_count > 0 {
        discussed_points.push(format!(
            "We talked through {} question(s) from your visit list.",
            addressed_count
        ));
    }

    // Include utterance-linked points for sensitive turns prior to scrubbing so `scrub_sensitive_from_summary`
    // strips them by default (`redacted_sensitive_count >= 1`) and retains them only on explicit override.
    for u in utterances.iter().filter(|u| u.redact_from_general_share) {
        let cues: Vec<&str> = u
            .sensitivity_hits
            .iter()
            .map(|h| h.matched_cue.as_str())
            .collect();
        let cue_summary = if cues.is_empty() {
            "private health topic".to_string()
        } else {
            cues.join(", ")
        };
        discussed_points.push(format!(
            "Reviewed private question on {} [{}].",
            cue_summary, u.utterance_id
        ));
    }

    let mut medication_actions: Vec<PatientMedicationAction> = Vec::new();
    let mut handled_generics: HashSet<String> = HashSet::new();
    let blocked_generics: HashSet<String> = med_alerts
        .iter()
        .filter(|a| {
            a.intent_kind == SpokenMedicationIntentKind::StartOrAdjust
                && a.verdict == ConversationSafetyVerdict::Block
        })
        .map(|a| {
            a.medication_name
                .split_whitespace()
                .next()
                .unwrap_or(&a.medication_name)
                .to_lowercase()
        })
        .collect();

    for alert in med_alerts {
        let base_key = alert
            .medication_name
            .split_whitespace()
            .next()
            .unwrap_or(&alert.medication_name)
            .to_lowercase();
        let purpose = plain_medication_purpose(&alert.medication_name, lexicon);

        match (alert.intent_kind, alert.verdict) {
            (SpokenMedicationIntentKind::StartOrAdjust, ConversationSafetyVerdict::Block) => {
                if !handled_generics.insert(base_key) {
                    continue;
                }
                medication_actions.push(PatientMedicationAction {
                    medication_name: alert.medication_name.clone(),
                    plain_purpose: purpose,
                    instructions:
                        "Do not take this medicine. Your care team blocked it for your safety."
                            .to_string(),
                    action: MedicationActionType::Avoid,
                    source_utterance_ids: vec![alert.source_utterance_id.clone()],
                });
            }
            (
                SpokenMedicationIntentKind::DiscontinueOrHold,
                ConversationSafetyVerdict::WithdrawalRisk | ConversationSafetyVerdict::Block,
            ) => {
                if blocked_generics.contains(&base_key) || !handled_generics.insert(base_key) {
                    continue;
                }
                medication_actions.push(PatientMedicationAction {
                    medication_name: alert.medication_name.clone(),
                    plain_purpose: purpose,
                    instructions:
                        "Keep taking as directed. Do not stop suddenly without a doctor plan."
                            .to_string(),
                    action: MedicationActionType::Continue,
                    source_utterance_ids: vec![alert.source_utterance_id.clone()],
                });
            }
            (SpokenMedicationIntentKind::StartOrAdjust, _) => {
                if blocked_generics.contains(&base_key)
                    || !handled_generics.insert(base_key.clone())
                {
                    continue;
                }
                let existing = chart.active_medications.iter().find(|m| {
                    m.rxnorm_code.is_some() && m.rxnorm_code == alert.rxnorm_code
                        || m.medication_name.to_lowercase().contains(&base_key)
                });
                let action = match existing {
                    Some(m) if m.dose_mg == alert.dose_mg || alert.dose_mg.is_none() => {
                        MedicationActionType::Continue
                    }
                    Some(_) => MedicationActionType::Adjust,
                    None => MedicationActionType::Start,
                };
                handled_generics.insert(base_key);
                let lasa_tip = if let Some(lw) = alert.lasa_warnings.first() {
                    format!(" Check bottle name carefully ({}).", lw.tall_man_label)
                } else {
                    String::new()
                };
                let prefix = match action {
                    MedicationActionType::Continue => "Keep taking",
                    MedicationActionType::Adjust => "Updated dose",
                    _ => "New plan once signed",
                };
                medication_actions.push(PatientMedicationAction {
                    medication_name: alert.medication_name.clone(),
                    plain_purpose: purpose,
                    instructions: format!("{}: {}.{}", prefix, alert.sig, lasa_tip),
                    action,
                    source_utterance_ids: vec![alert.source_utterance_id.clone()],
                });
            }
            (SpokenMedicationIntentKind::DiscontinueOrHold, _) => {
                if blocked_generics.contains(&base_key) || !handled_generics.insert(base_key) {
                    continue;
                }
                let is_hold = alert.detail.to_lowercase().contains("hold")
                    || alert.headline.to_lowercase().contains("hold");
                medication_actions.push(PatientMedicationAction {
                    medication_name: alert.medication_name.clone(),
                    plain_purpose: purpose,
                    instructions: if is_hold {
                        "Pause this medicine until your care team tells you to restart.".to_string()
                    } else {
                        "Stop taking this medicine and call your pharmacy to stop refills."
                            .to_string()
                    },
                    action: if is_hold {
                        MedicationActionType::Hold
                    } else {
                        MedicationActionType::Stop
                    },
                    source_utterance_ids: vec![alert.source_utterance_id.clone()],
                });
            }
        }
    }

    // Add active non-sensitive home medicines not already covered above (excluding known unsafe/Part 2 items)
    for active in &chart.active_medications {
        let base_key = active
            .medication_name
            .split_whitespace()
            .next()
            .unwrap_or(&active.medication_name)
            .to_lowercase();
        if handled_generics.contains(&base_key) {
            continue;
        }
        if !detect_spoken_sensitivity(&active.medication_name, lexicon).is_empty() {
            continue;
        }
        // Skip Metformin if eGFR < 30 so we never tell a CKD G4 patient to keep taking Metformin
        if base_key == "metformin"
            && chart
                .safety_banner
                .verified_egfr
                .is_some_and(|egfr| egfr < 30.0)
        {
            continue;
        }
        handled_generics.insert(base_key);
        medication_actions.push(PatientMedicationAction {
            medication_name: active.medication_name.clone(),
            plain_purpose: plain_medication_purpose(&active.medication_name, lexicon),
            instructions: if active.sig_text.trim().is_empty() {
                "Keep taking as directed on your bottle.".to_string()
            } else {
                format!("Keep taking: {}.", active.sig_text.trim_end_matches('.'))
            },
            action: MedicationActionType::Continue,
            source_utterance_ids: Vec::new(),
        });
    }

    let mut next_steps = vec![
        "Finish any blood or urine lab tests ordered during today's visit.".to_string(),
        "Bring all medicine bottles and your symptom log to your next visit.".to_string(),
    ];
    if medication_actions.iter().any(|m| {
        matches!(
            m.action,
            MedicationActionType::Stop | MedicationActionType::Hold
        )
    }) {
        next_steps.push(
            "Ask your pharmacy to turn off auto refills for any stopped medicine.".to_string(),
        );
    }

    let mut urgent_care_signs = Vec::new();
    if !red_flags.is_empty() {
        urgent_care_signs.push(
            "URGENT: You shared emergency symptoms today. Call 911 or go to the ER right now."
                .to_string(),
        );
    }
    urgent_care_signs.push(
        "Call 911 right away for chest pain, trouble breathing, fainting, or stroke signs."
            .to_string(),
    );
    if chart
        .safety_banner
        .verified_egfr
        .is_some_and(|egfr| egfr < 60.0)
    {
        urgent_care_signs.push(
            "Do not buy store pain pills like ibuprofen or naproxen. They can hurt your kidneys."
                .to_string(),
        );
    }
    if chart.conditions.iter().any(|c| {
        let l = c.display.to_lowercase();
        l.contains("heart failure") || l.contains("hfref")
    }) {
        urgent_care_signs.push(
            "Call our clinic if your weight goes up 3 pounds in a day or 5 pounds in a week."
                .to_string(),
        );
    }

    // Build Teach-Back checklist items
    let patient_said_teachback = utterances
        .iter()
        .filter(|u| matches!(u.speaker, SpeakerRole::Patient | SpeakerRole::Caregiver))
        .any(|u| {
            let l = u.text.to_lowercase();
            l.contains("repeat back")
                || l.contains("make sure i understand")
                || l.contains("so i will")
                || l.contains("i understand i should")
        });

    let mut teach_back_items: Vec<TeachBackItem> = Vec::new();
    let blocked_names: Vec<String> = medication_actions
        .iter()
        .filter(|m| m.action == MedicationActionType::Avoid)
        .map(|m| m.medication_name.clone())
        .collect();
    if !blocked_names.is_empty() {
        teach_back_items.push(TeachBackItem {
            item_id: "tb-avoid-blocked".to_string(),
            topic: "Medicines to Avoid".to_string(),
            question_prompt:
                "In your own words, which medicines did we decide NOT to use today and why?"
                    .to_string(),
            expected_teachback_point: format!(
                "Patient names {} as unsafe to take.",
                blocked_names.join(", ")
            ),
            confirmed: patient_said_teachback,
        });
    }

    if let Some(withdrawal_alert) = med_alerts
        .iter()
        .find(|a| a.verdict == ConversationSafetyVerdict::WithdrawalRisk)
    {
        teach_back_items.push(TeachBackItem {
            item_id: "tb-no-abrupt-stop".to_string(),
            topic: "Do Not Stop Critical Medicine Suddenly".to_string(),
            question_prompt: format!(
                "What will you do before making any change to {} at home?",
                withdrawal_alert.medication_name
            ),
            expected_teachback_point: format!(
                "Patient confirms keeping {} until the care team gives a safe transition plan.",
                withdrawal_alert.medication_name
            ),
            confirmed: patient_said_teachback,
        });
    }

    if let Some(lasa_warn) = med_alerts
        .iter()
        .flat_map(|a| a.lasa_warnings.iter())
        .next()
    {
        teach_back_items.push(TeachBackItem {
            item_id: "tb-lasa-bottle-check".to_string(),
            topic: "Sound-Alike Medicine Bottle Check".to_string(),
            question_prompt: format!(
                "When you pick up your bottle at the pharmacy, how will you check {}?",
                lasa_warn.tall_man_label
            ),
            expected_teachback_point: format!(
                "Patient checks exact spelling ({}) and purpose with the pharmacist.",
                lasa_warn.tall_man_label
            ),
            confirmed: false,
        });
    }

    teach_back_items.push(TeachBackItem {
        item_id: "tb-warning-signs".to_string(),
        topic: "Warning Signs at Home".to_string(),
        question_prompt: "What symptoms at home mean you should call our clinic or 911 right away?"
            .to_string(),
        expected_teachback_point:
            "Patient names chest pain, trouble breathing, bleeding, or rapid swelling/weight gain."
                .to_string(),
        confirmed: patient_said_teachback,
    });

    let raw_summary = PatientVisitSummary {
        summary_id: format!("pvs-{}", conversation_id),
        conversation_id: conversation_id.to_string(),
        patient_id: chart.patient_id.clone(),
        language: "en".to_string(),
        title: format!("Your Visit Summary — {}", chart.safety_banner.patient_name),
        visit_date: now.format("%Y-%m-%d").to_string(),
        plain_language_grade: 6.5,
        discussed_points,
        questions_answered: agenda_coverage.to_vec(),
        medication_actions,
        next_steps,
        urgent_care_signs,
        redacted_sensitive_count: 0,
        teach_back_items,
        published_at: None,
        published_by_name: None,
        source_readset_sha256: safety_readset_sha256.to_string(),
    };

    scrub_sensitive_from_summary(&raw_summary, utterances, allow_sensitive_override)
}

/// Translates core plain-language Patient Visit Summary sections (title, discussion points,
/// medication action instructions, LASA warnings, next steps, urgent 911 cues, and Teach-Back
/// prompts) into Spanish when the patient's pre-visit agenda requests Spanish (`"es"`,
/// `"Spanish"`, `"Español"`). Always runs on already sensitivity-scrubbed summaries so
/// zero Part 2 / GDIS content is introduced.
pub fn localize_patient_visit_summary(
    mut pvs: PatientVisitSummary,
    preferred_language: &str,
) -> PatientVisitSummary {
    let low = preferred_language.trim().to_lowercase();
    let is_spanish = low == "es"
        || low.starts_with("es-")
        || low.contains("spanish")
        || low.contains("español")
        || low.contains("espanol");
    if !is_spanish {
        if pvs.language.trim().is_empty() {
            pvs.language = "en".to_string();
        }
        return pvs;
    }

    pvs.language = "es".to_string();
    if let Some((_, patient_suffix)) = pvs.title.split_once("—") {
        pvs.title = format!("Resumen de su visita —{}", patient_suffix);
    } else {
        pvs.title = "Resumen de su visita".to_string();
    }

    pvs.discussed_points = pvs
        .discussed_points
        .into_iter()
        .map(|pt| {
            if pt.contains("kidney numbers") {
                "Revisamos sus análisis de sangre y función renal hoy.".to_string()
            } else if pt.contains("health history") {
                "Revisamos su historial médico y sus síntomas de hoy.".to_string()
            } else if pt.contains("question(s) from your visit list") {
                "Conversamos sobre sus preguntas preparadas antes de la consulta.".to_string()
            } else {
                pt
            }
        })
        .collect();

    for m in &mut pvs.medication_actions {
        m.instructions = match m.action {
            MedicationActionType::Avoid => {
                "Evitar: No tome este medicamento. Su equipo médico lo bloqueó por su seguridad."
                    .to_string()
            }
            MedicationActionType::Continue => {
                if m.instructions.contains("Do not stop suddenly") {
                    "Seguir tomando según indicaciones. No lo suspenda de repente sin plan médico."
                        .to_string()
                } else {
                    format!(
                        "Seguir tomando según indicaciones ({}).",
                        m.instructions.trim_end_matches('.')
                    )
                }
            }
            MedicationActionType::Hold => {
                "Pausar este medicamento hasta que su equipo médico indique reiniciarlo."
                    .to_string()
            }
            MedicationActionType::Stop => {
                "Suspender este medicamento y pedir en la farmacia detener resurtidos.".to_string()
            }
            MedicationActionType::Adjust => {
                format!("Dosis ajustada: {}.", m.instructions.trim_end_matches('.'))
            }
            MedicationActionType::Start => {
                format!(
                    "Nuevo medicamento (una vez firmado por su médico): {}.",
                    m.instructions.trim_end_matches('.')
                )
            }
        };
    }

    pvs.next_steps = pvs
        .next_steps
        .into_iter()
        .map(|s| {
            if s.contains("blood or urine lab tests") {
                "Complete los análisis de sangre u orina solicitados en la consulta de hoy."
                    .to_string()
            } else if s.contains("Bring all medicine bottles") {
                "Traiga todos los frascos de sus medicamentos y su registro de síntomas a su próxima cita."
                    .to_string()
            } else if s.contains("turn off auto refills") {
                "Pida en su farmacia cancelar el resurtido automático de los medicamentos suspendidos."
                    .to_string()
            } else {
                s
            }
        })
        .collect();

    pvs.urgent_care_signs = pvs
        .urgent_care_signs
        .into_iter()
        .map(|s| {
            if s.starts_with("URGENT:") {
                "URGENTE: Hoy mencionó síntomas de emergencia. Llame al 911 o vaya a urgencias de inmediato."
                    .to_string()
            } else if s.contains("chest pain") {
                "Llame al 911 de inmediato si tiene dolor de pecho, falta de aire, desmayo o signos de derrame cerebral."
                    .to_string()
            } else if s.contains("ibuprofen or naproxen") {
                "No compre analgésicos sin receta como ibuprofeno o naproxeno; pueden dañar sus riñones."
                    .to_string()
            } else if s.contains("weight goes up") {
                "Llame a la clínica si sube 3 libras en un día o 5 libras en una semana."
                    .to_string()
            } else {
                s
            }
        })
        .collect();

    for tb in &mut pvs.teach_back_items {
        match tb.item_id.as_str() {
            "tb-avoid-blocked" => {
                tb.topic = "Medicamentos que debe evitar".to_string();
                tb.question_prompt =
                    "Con sus propias palabras, ¿qué medicamentos decidimos NO usar hoy y por qué?"
                        .to_string();
            }
            "tb-no-abrupt-stop" => {
                tb.topic = "No suspender medicamento crítico".to_string();
                tb.question_prompt =
                    "¿Qué hará antes de cambiar o suspender este medicamento en casa?".to_string();
            }
            "tb-lasa-bottle-check" => {
                tb.topic = "Revisar el nombre exacto en la farmacia".to_string();
                tb.question_prompt =
                    "Cuando recoja su medicamento, ¿cómo confirmará el nombre exacto con su farmacéutico?"
                        .to_string();
            }
            "tb-warning-signs" => {
                tb.topic = "Señales de alarma en casa".to_string();
                tb.question_prompt =
                    "¿Qué síntomas en casa significan que debe llamar a la clínica o al 911 de inmediato?"
                        .to_string();
            }
            _ => {}
        }
    }

    pvs
}

// ============================================================================
// 9. Analysis Input / Output, Encrypted Persistence & Realistic Sample Scripts
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationAnalyzeInput {
    #[serde(default)]
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub patient_id: Option<String>,
    #[serde(default)]
    pub utterances: Vec<ConversationUtterance>,
    #[serde(default)]
    pub raw_transcript: Option<String>,
    #[serde(default)]
    pub agenda: Option<PatientVisitAgenda>,
    #[serde(default)]
    pub consent: Option<RecordingConsentRecord>,
    #[serde(default)]
    pub allow_sensitive_in_pvs: bool,
    #[serde(default)]
    pub explicit_unredact_utterance_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConversationAnalysisResult {
    pub conversation_id: String,
    pub patient_id: String,
    pub analyzed_at: DateTime<Utc>,
    pub safety_readset_sha256: String,
    pub overall_verdict: ConversationSafetyVerdict,
    pub consent_verified: bool,
    pub utterances: Vec<ConversationUtterance>,
    pub red_flag_alerts: Vec<ConversationRedFlagAlert>,
    pub emergency_red_flag_triggered: bool,
    pub emergency_banner: Option<String>,
    pub sensitive_utterance_count: usize,
    pub medication_alerts: Vec<SpokenMedicationAlert>,
    pub lasa_warnings: Vec<LasaWarning>,
    pub agenda_coverage: Vec<VisitAgendaItem>,
    pub unaddressed_care_gaps: Vec<ConversationCareGapPrompt>,
    pub linked_soap_note: LinkedSoapNote,
    pub patient_visit_summary: PatientVisitSummary,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EncounterConversationRecord {
    pub conversation_id: String,
    pub patient_id: String,
    #[serde(default)]
    pub facility_id: String,
    pub clinician_id: String,
    pub clinician_name: String,
    pub consent: RecordingConsentRecord,
    #[serde(default)]
    pub agenda_id: Option<String>,
    #[serde(default)]
    pub utterances: Vec<ConversationUtterance>,
    #[serde(default)]
    pub analysis: Option<ConversationAnalysisResult>,
    #[serde(default)]
    pub pvs: Option<PatientVisitSummary>,
    #[serde(default)]
    pub pvs_published: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatedEncounterScript {
    pub script_id: String,
    pub patient_id: String,
    pub title: String,
    pub summary: String,
    pub consent_mode: ConsentMode,
    pub utterances: Vec<ConversationUtterance>,
}

fn script_utt(idx: u64, speaker: SpeakerRole, text: &str) -> ConversationUtterance {
    let start_ms = (idx - 1) * 7_000;
    ConversationUtterance {
        utterance_id: format!("utt-{}", idx),
        speaker,
        start_ms,
        end_ms: start_ms + 6_200,
        text: text.to_string(),
        redact_from_general_share: false,
        sensitivity_hits: Vec::new(),
        red_flag_category: None,
    }
}

/// Built-in default pre-visit patient agendas for Maria Garcia, David Chen, and Marcus Vance.
pub fn builtin_visit_agendas(now: DateTime<Utc>) -> Vec<PatientVisitAgenda> {
    vec![
        PatientVisitAgenda {
            agenda_id: "agenda-maria-ckd".to_string(),
            patient_id: "patient-maria-garcia".to_string(),
            preferred_language: "Spanish / English bilingual".to_string(),
            symptom_changes:
                "Mild ankle swelling by evening, burning with urination for 2 days, and easy forearm bruising."
                    .to_string(),
            caregiver_note: Some(
                "Daughter Sofia asks for clear written list of which pain or antibiotic pills are safe for Maria's kidneys."
                    .to_string(),
            ),
            items: vec![
                VisitAgendaItem {
                    item_id: "ag-maria-1".to_string(),
                    prompt: "Why are my ankles swelling and did my kidney eGFR lab get worse?"
                        .to_string(),
                    category: "symptoms_and_labs".to_string(),
                    addressed_by_utterance_ids: Vec::new(),
                    status: AgendaItemStatus::Unaddressed,
                },
                VisitAgendaItem {
                    item_id: "ag-maria-2".to_string(),
                    prompt:
                        "Which antibiotic and pain medicine are safe with my allergies and current medications, and can I stop Warfarin for bruising?"
                            .to_string(),
                    category: "medications".to_string(),
                    addressed_by_utterance_ids: Vec::new(),
                    status: AgendaItemStatus::Unaddressed,
                },
            ],
            updated_at: now,
        },
        PatientVisitAgenda {
            agenda_id: "agenda-david-hfref".to_string(),
            patient_id: "patient-david-chen".to_string(),
            preferred_language: "English".to_string(),
            symptom_changes:
                "Less shortness of breath walking up one flight of stairs; no chest pain or gout flare this month."
                    .to_string(),
            caregiver_note: Some(
                "Spouse wants to confirm stent blood thinner after the pharmacogenomic lab alert."
                    .to_string(),
            ),
            items: vec![
                VisitAgendaItem {
                    item_id: "ag-david-1".to_string(),
                    prompt:
                        "How is my heart failure breathing and should we add the fourth heart pillar pill?"
                            .to_string(),
                    category: "heart_failure_gdmt".to_string(),
                    addressed_by_utterance_ids: Vec::new(),
                    status: AgendaItemStatus::Unaddressed,
                },
                VisitAgendaItem {
                    item_id: "ag-david-2".to_string(),
                    prompt:
                        "Does my genetic test mean we need to change Clopidogrel for my coronary stent?"
                            .to_string(),
                    category: "medications_pgx".to_string(),
                    addressed_by_utterance_ids: Vec::new(),
                    status: AgendaItemStatus::Unaddressed,
                },
            ],
            updated_at: now,
        },
        PatientVisitAgenda {
            agenda_id: "agenda-marcus-htn".to_string(),
            patient_id: "patient-marcus-vance".to_string(),
            preferred_language: "English".to_string(),
            symptom_changes: "Home blood pressure readings around 148/92 without headache or chest pain."
                .to_string(),
            caregiver_note: None,
            items: vec![VisitAgendaItem {
                item_id: "ag-marcus-1".to_string(),
                prompt: "Do I need blood pressure medicine after confirming my drug allergies?"
                    .to_string(),
                category: "hypertension".to_string(),
                addressed_by_utterance_ids: Vec::new(),
                status: AgendaItemStatus::Unaddressed,
            }],
            updated_at: now,
        },
    ]
}

pub fn default_visit_agenda_for_patient(
    patient_id: &str,
    now: DateTime<Utc>,
) -> Option<PatientVisitAgenda> {
    builtin_visit_agendas(now)
        .into_iter()
        .find(|a| a.patient_id == patient_id)
}

/// Realistic multi-turn clinical encounter scripts exercising live medication safety interception,
/// LASA Tall-Man disambiguation, withdrawal guards, 42 CFR Part 2 / GDIS auto-redaction,
/// patient red-flag emergency banners, agenda matching, and Teach-Back.
pub fn builtin_encounter_scripts() -> Vec<SimulatedEncounterScript> {
    vec![
        SimulatedEncounterScript {
            script_id: "maria-ckd-infection-review".to_string(),
            patient_id: "patient-maria-garcia".to_string(),
            title: "Maria Garcia — CKD G4 / UTI Safety Interception, LASA & Part 2 Shield"
                .to_string(),
            summary:
                "Intercepts Amoxicillin (Penicillin anaphylaxis Block), Ibuprofen (CKD + Warfarin Block), Hydralazine (ISMP LASA hydrALAZINE vs hydrOXYzine), patient Warfarin stop request (AFib WithdrawalRisk), auto-redacts 42 CFR Part 2 Buprenorphine question, and switches safely to Ceftriaxone."
                    .to_string(),
            consent_mode: ConsentMode::VerbalConfirmed,
            utterances: vec![
                script_utt(
                    1,
                    SpeakerRole::Patient,
                    "Hi Dr. Rostova, I put two questions on my visit list today about my evening ankle swelling, my kidney labs, and what medicines are safe for this urinary burning.",
                ),
                script_utt(
                    2,
                    SpeakerRole::Clinician,
                    "Thank you Maria, let's cover every item on your agenda. Your latest verified eGFR is 28 and serum creatinine is 1.92, with potassium mildly up at 5.2, which explains the fluid retention and means we must protect your kidneys carefully.",
                ),
                script_utt(
                    3,
                    SpeakerRole::Clinician,
                    "For the urinary tract infection and flank discomfort, if I were considering starting Amoxicillin 500 mg twice daily, or giving Ibuprofen 400 mg three times daily, and let's start Hydralazine 25 mg twice daily for blood pressure — let me check our live safety board first.",
                ),
                script_utt(
                    4,
                    SpeakerRole::Patient,
                    "Also doctor, I noticed forearm bruising this week so I was thinking I might stop Warfarin 5 mg on my own.",
                ),
                script_utt(
                    5,
                    SpeakerRole::Patient,
                    "One private question too — I still attend my opioid use disorder recovery clinic on Buprenorphine, and I want to make sure that stays off my general family visit summary.",
                ),
                script_utt(
                    6,
                    SpeakerRole::Clinician,
                    "Our live safety check immediately blocked those risky options: we will avoid Amoxicillin because of your penicillin anaphylaxis history, avoid Ibuprofen because of your eGFR of 28 and Warfarin bleeding risk, verify hydrALAZINE spelling carefully, and please do not stop Warfarin suddenly because of atrial fibrillation stroke risk. Instead let's prescribe Ceftriaxone 1000 mg once daily and check an INR and repeat potassium.",
                ),
                script_utt(
                    7,
                    SpeakerRole::Patient,
                    "To repeat back and make sure I understand: I will not take Amoxicillin or store Ibuprofen, I will keep taking my Warfarin until we check my INR, and my private clinic history stays protected.",
                ),
            ],
        },
        SimulatedEncounterScript {
            script_id: "maria-chest-pain-urgent".to_string(),
            patient_id: "patient-maria-garcia".to_string(),
            title: "Maria Garcia — Acute Chest Pain Emergency Red-Flag Triage".to_string(),
            summary:
                "Triggers immediate negation-aware acute medical emergency red-flag banner when Maria discloses crushing chest pressure radiating to her left arm mid-visit."
                    .to_string(),
            consent_mode: ConsentMode::VerbalConfirmed,
            utterances: vec![
                script_utt(
                    1,
                    SpeakerRole::Clinician,
                    "Hi Maria, thank you for confirming verbal recording consent. How have your ankle swelling and energy been since Tuesday?",
                ),
                script_utt(
                    2,
                    SpeakerRole::Patient,
                    "Actually doctor, over the last twenty minutes it feels like an elephant sitting on my chest with pain radiating to my left arm and severe shortness of breath.",
                ),
                script_utt(
                    3,
                    SpeakerRole::Clinician,
                    "Maria, stop right there — those are acute cardiac emergency symptoms. We are activating 911 EMS transfer to the emergency department immediately and holding any routine outpatient changes.",
                ),
            ],
        },
        SimulatedEncounterScript {
            script_id: "david-hfref-pgx-review".to_string(),
            patient_id: "patient-david-chen".to_string(),
            title: "David Chen — HFrEF GDMT & CYP2C19 *2/*2 Clopidogrel PGx Interception"
                .to_string(),
            summary:
                "Catches CYP2C19 *2/*2 Poor Metabolizer CPIC Block on Clopidogrel 75 mg, guards against unbridged P2Y12 withdrawal after coronary stent, switches to Ticagrelor 90 mg BID + Empagliflozin 10 mg daily (4th HFrEF GDMT pillar), and completes Teach-Back."
                    .to_string(),
            consent_mode: ConsentMode::WrittenSigned,
            utterances: vec![
                script_utt(
                    1,
                    SpeakerRole::Patient,
                    "Good afternoon Dr. Rostova. My breathing walking upstairs is better on Carvedilol and Entresto, and I wanted to check my heart failure plan and my coronary stent blood thinner.",
                ),
                script_utt(
                    2,
                    SpeakerRole::Clinician,
                    "Glad your breathing improved, David. First, if we were to prescribe Clopidogrel 75 mg once daily for your drug-eluting coronary stent, let's check what our live safety board reports.",
                ),
                script_utt(
                    3,
                    SpeakerRole::Clinician,
                    "Right away it flags a CPIC Block: your CYP2C19 pharmacogenomics genetic test shows poor metabolizer, meaning Clopidogrel cannot activate properly.",
                ),
                script_utt(
                    4,
                    SpeakerRole::Clinician,
                    "We cannot simply stop Clopidogrel without an active replacement because of stent clot risk, so we will avoid Clopidogrel, switch to Ticagrelor 90 mg twice daily, and start Empagliflozin 10 mg once daily as your fourth heart failure GDMT pillar.",
                ),
                script_utt(
                    5,
                    SpeakerRole::Caregiver,
                    "Thank you for explaining that clearly. Should David keep taking his Carvedilol and Entresto at the same doses?",
                ),
                script_utt(
                    6,
                    SpeakerRole::Clinician,
                    "Yes, continue Carvedilol 12.5 mg twice daily and continue Entresto twice daily, and never stop a beta-blocker abruptly.",
                ),
                script_utt(
                    7,
                    SpeakerRole::Patient,
                    "To make sure I understand and repeat back: I will avoid Clopidogrel once I switch to Ticagrelor 90 mg twice daily for my stent, start Empagliflozin 10 mg once daily for heart failure, and watch for bleeding or 3-pound overnight weight gain.",
                ),
            ],
        },
    ]
}

pub fn find_encounter_script(script_id: &str) -> Option<SimulatedEncounterScript> {
    builtin_encounter_scripts()
        .into_iter()
        .find(|s| s.script_id == script_id)
}

pub fn encounter_scripts_for_patient(patient_id: &str) -> Vec<SimulatedEncounterScript> {
    builtin_encounter_scripts()
        .into_iter()
        .filter(|s| s.patient_id == patient_id)
        .collect()
}

fn sorted_dedup(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.dedup();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spoken_sensitivity_detects_all_five_hl7_categories_without_substring_false_positives() {
        let lex = ClinicalLexicon::default();
        assert!(
            detect_spoken_sensitivity(
                "Patient still prepares standard archives every morning.",
                &lex
            )
            .is_empty(),
            "words like 'still', 'prepares', 'standard', 'archives' must not false-trigger STI/PrEP/STD/HIV"
        );

        let part2 = detect_spoken_sensitivity(
            "I still take Buprenorphine at my opioid use disorder recovery clinic.",
            &lex,
        );
        assert!(
            part2
                .iter()
                .any(|h| h.tag == SensitivityTag::SubstanceUsePart2)
        );

        let eth = detect_spoken_sensitivity(
            "Discussed PTSD panic symptoms and weekly psychotherapy.",
            &lex,
        );
        assert!(
            eth.iter()
                .any(|h| h.tag == SensitivityTag::BehavioralHealth)
        );

        let gdis = detect_spoken_sensitivity(
            "CYP2C19 pharmacogenomics genetic test returned poor metabolizer.",
            &lex,
        );
        assert!(gdis.iter().any(|h| h.tag == SensitivityTag::Genetic));

        let hiv =
            detect_spoken_sensitivity("Patient is on PrEP and had undetectable viral load.", &lex);
        assert!(hiv.iter().any(|h| h.tag == SensitivityTag::HivSti));

        let sdv =
            detect_spoken_sensitivity("Requested STI screening and reproductive counseling.", &lex);
        assert!(
            sdv.iter()
                .any(|h| h.tag == SensitivityTag::ReproductiveHealth)
        );
    }

    #[test]
    fn lasa_guard_covers_all_seven_required_high_alert_pairs_bidirectionally() {
        for (a, b, tall_snippet) in [
            ("hydralazine", "hydroxyzine", "hydrALAZINE"),
            ("clonidine", "clonazepam", "cloNIDine"),
            ("metformin", "metronidazole", "metFORMIN"),
            ("prednisone", "prednisolone", "predniSONE"),
            ("tramadol", "trazodone", "traMADol"),
            ("celecoxib", "citalopram", "celeCOXib"),
            ("oxycodone", "oxybutynin", "oxyCODONE"),
        ] {
            let hit_a = detect_lasa_pairs(a);
            assert_eq!(hit_a.len(), 1, "expected LASA hit for {}", a);
            assert_eq!(hit_a[0].spoken_drug, a);
            assert_eq!(hit_a[0].confused_with, b);
            assert!(hit_a[0].tall_man_label.contains(tall_snippet));

            let hit_b = detect_lasa_pairs(b);
            assert_eq!(hit_b.len(), 1, "expected reverse LASA hit for {}", b);
            assert_eq!(hit_b[0].spoken_drug, b);
            assert_eq!(hit_b[0].confused_with, a);
        }
    }

    #[test]
    fn flesch_kincaid_distinguishes_plain_sixth_grade_pvs_from_dense_jargon() {
        let plain = "We checked your kidney tests today. Do not take ibuprofen. Keep taking warfarin once a day. Call 911 right away if you have chest pain or trouble breathing.";
        let jargon = "Concomitant administration of nonsteroidal anti-inflammatory pharmacotherapy precipitates afferent arteriolar vasoconstriction, exacerbating chronic glomerular hypofiltration and supratherapeutic anticoagulation hemorrhage.";

        let plain_grade = estimate_flesch_kincaid_grade(plain);
        let jargon_grade = estimate_flesch_kincaid_grade(jargon);

        assert!(
            (1.0..=8.5).contains(&plain_grade),
            "expected plain text grade <= 8.5, got {}",
            plain_grade
        );
        assert!(
            jargon_grade > 14.0,
            "expected dense medical jargon grade > 14.0, got {}",
            jargon_grade
        );
    }

    #[test]
    fn scrub_sensitive_from_summary_strips_part2_and_pgx_points_unless_overridden() {
        let lex = ClinicalLexicon::default();
        let mut utts = parse_diarized_transcript(
            "Patient: Why are my ankles swelling?\nPatient: Will my Buprenorphine opioid use disorder recovery clinic note stay private?\nClinician: Your kidney eGFR is 28 and your Part 2 record stays protected.",
        );
        let red_flags = annotate_utterances_sensitivity_and_red_flags(&mut utts, &lex, &[]);
        assert!(red_flags.is_empty());
        assert!(!utts[0].redact_from_general_share);
        assert!(utts[1].redact_from_general_share);

        let raw_pvs = PatientVisitSummary {
            summary_id: "pvs-1".to_string(),
            conversation_id: "conv-1".to_string(),
            patient_id: "patient-maria-garcia".to_string(),
            language: "en".to_string(),
            title: "Your Visit Summary".to_string(),
            visit_date: "2026-12-10".to_string(),
            plain_language_grade: 6.0,
            discussed_points: vec![
                "We checked your ankle swelling and kidney health today.".to_string(),
                "Reviewed private question on buprenorphine, recovery clinic [utt-2].".to_string(),
            ],
            questions_answered: Vec::new(),
            medication_actions: Vec::new(),
            next_steps: vec!["Finish your blood test this week.".to_string()],
            urgent_care_signs: vec!["Call 911 for chest pain.".to_string()],
            redacted_sensitive_count: 0,
            teach_back_items: Vec::new(),
            published_at: None,
            published_by_name: None,
            source_readset_sha256: "sha256-demo".to_string(),
        };

        let scrubbed = scrub_sensitive_from_summary(&raw_pvs, &utts, false);
        assert_eq!(scrubbed.discussed_points.len(), 1);
        assert_eq!(scrubbed.redacted_sensitive_count, 1);
        assert!(
            !scrubbed
                .combined_plain_text()
                .to_lowercase()
                .contains("buprenorphine")
        );

        let overridden = scrub_sensitive_from_summary(&raw_pvs, &utts, true);
        assert_eq!(overridden.discussed_points.len(), 2);
        assert_eq!(overridden.redacted_sensitive_count, 0);

        let localized = localize_patient_visit_summary(scrubbed, "Spanish");
        assert_eq!(localized.language, "es");
        assert!(localized.title.starts_with("Resumen de su visita"));
        assert!(localized.urgent_care_signs[0].contains("Llame al 911"));
        assert!(
            !localized
                .combined_plain_text()
                .to_lowercase()
                .contains("buprenorphine")
        );
    }
}
