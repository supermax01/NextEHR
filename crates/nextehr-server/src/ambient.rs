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
    localize_patient_visit_summary, match_agenda_coverage, parse_diarized_transcript,
    parse_dose_and_sig_window,
};
use nextehr_core::lexicon::ClinicalLexicon;
use nextehr_core::redacted::DataClass;
use nextehr_safety::gate::{DraftNotePayload, PendedDraftOrderPayload};
use nextehr_safety::rules::{
    CareGapContext, CareGapPriority, DraftOrderCandidate, SafetyReport, SafetySeverity,
    compute_care_gaps_with_context, evaluate_chart_read_side, evaluate_order_proposal,
};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use uuid::Uuid;

use crate::ssrf::{SsrfPolicy, validate_and_resolve_url};

pub const MAX_ASR_AUDIO_BYTES: usize = 25 * 1024 * 1024;
const MAX_ASR_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DEFAULT_CLINICAL_ASR_PROMPT: &str = "Clinical encounter with medication names and lab terms: eGFR, CrCl, SCr, HbA1c, INR, Amoxicillin, Penicillin, Warfarin, Ibuprofen, Lisinopril, Metformin, hydrALAZINE, hydrOXYzine, Buprenorphine, Clopidogrel, Empagliflozin, Carvedilol, Spironolactone.";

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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AsrSegment {
    pub start_ms: u64,
    pub end_ms: u64,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AsrTranscription {
    pub text: String,
    pub segments: Vec<AsrSegment>,
    pub language: Option<String>,
    pub duration_ms: Option<u64>,
    pub provider: String,
    pub model: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AsrStatusInfo {
    pub provider: String,
    pub mode: String,
    pub model: String,
    pub base_url: Option<String>,
    pub baa_eligible: bool,
    pub live_audio_configured: bool,
    pub max_upload_bytes: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum AsrError {
    #[error("HIPAA BAA policy block: cannot transmit LivePhi audio to non-BAA ASR provider")]
    BaaRequiredForLivePhi,
    #[error("Audio payload is empty")]
    EmptyAudio,
    #[error("Audio payload ({size} bytes) exceeds maximum limit of {max} bytes")]
    AudioTooLarge { size: usize, max: usize },
    #[error("Unsupported audio media type: {0}")]
    UnsupportedMediaType(String),
    #[error("SSRF policy blocked ASR endpoint: {0}")]
    SsrfBlocked(String),
    #[error("{0}")]
    NotConfigured(String),
    #[error("ASR transport error: {0}")]
    Transport(String),
}

#[async_trait]
pub trait AsrProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn model(&self) -> &str;
    fn is_baa_eligible(&self) -> bool;
    fn is_live_audio_configured(&self) -> bool;
    fn status_info(&self) -> AsrStatusInfo;

    #[allow(clippy::too_many_arguments)]
    async fn transcribe_audio(
        &self,
        audio_bytes: &[u8],
        mime_type: &str,
        filename: Option<&str>,
        language: Option<&str>,
        prompt_hint: Option<&str>,
        data_class: DataClass,
        ssrf_policy: &SsrfPolicy,
    ) -> Result<AsrTranscription, AsrError>;
}

pub fn enforce_asr_data_class_guard(
    provider: &dyn AsrProvider,
    data_class: DataClass,
) -> Result<(), AsrError> {
    if data_class == DataClass::LivePhi && !provider.is_baa_eligible() {
        return Err(AsrError::BaaRequiredForLivePhi);
    }
    Ok(())
}

fn looks_like_binary_audio(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"RIFF")
        || bytes.starts_with(b"ID3")
        || bytes.starts_with(b"OggS")
        || bytes.starts_with(b"fLaC")
        || bytes.starts_with(&[0x1a, 0x45, 0xdf, 0xa3])
        || (bytes.len() >= 2 && bytes[0] == 0xff && (bytes[1] & 0xe0) == 0xe0)
    {
        return true;
    }
    bytes.len() >= 12 && &bytes[4..8] == b"ftyp"
}

fn normalized_audio_extension(
    mime_type: &str,
    filename: Option<&str>,
) -> (&'static str, &'static str) {
    let base_mime = mime_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    match base_mime.as_str() {
        "audio/webm" | "video/webm" => ("audio.webm", "audio/webm"),
        "audio/wav" | "audio/x-wav" | "audio/wave" | "audio/vnd.wave" => ("audio.wav", "audio/wav"),
        "audio/mpeg" | "audio/mp3" => ("audio.mp3", "audio/mpeg"),
        "audio/mp4" | "audio/m4a" | "audio/x-m4a" | "audio/aac" => ("audio.m4a", "audio/mp4"),
        "audio/ogg" | "application/ogg" => ("audio.ogg", "audio/ogg"),
        "audio/flac" | "audio/x-flac" => ("audio.flac", "audio/flac"),
        _ => {
            let ext = filename
                .and_then(|f| f.rsplit('.').next())
                .map(|e| e.trim().to_ascii_lowercase())
                .unwrap_or_default();
            match ext.as_str() {
                "webm" => ("audio.webm", "audio/webm"),
                "wav" => ("audio.wav", "audio/wav"),
                "mp3" => ("audio.mp3", "audio/mpeg"),
                "m4a" | "aac" | "mp4" => ("audio.m4a", "audio/mp4"),
                "ogg" | "opus" => ("audio.ogg", "audio/ogg"),
                "flac" => ("audio.flac", "audio/flac"),
                _ => ("audio.webm", "audio/webm"),
            }
        }
    }
}

fn synthesize_segments_from_text(text: &str) -> (Vec<AsrSegment>, u64) {
    let mut segments = Vec::new();
    let mut cursor_ms = 0u64;
    for raw_line in text.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let words = trimmed.split_whitespace().count().max(1) as u64;
        let dur_ms = (words * 420).clamp(2400, 12_000);
        segments.push(AsrSegment {
            start_ms: cursor_ms,
            end_ms: cursor_ms + dur_ms,
            text: trimmed.to_string(),
        });
        cursor_ms += dur_ms + 400;
    }
    if segments.is_empty() && !text.trim().is_empty() {
        segments.push(AsrSegment {
            start_ms: 0,
            end_ms: 4500,
            text: text.trim().to_string(),
        });
        cursor_ms = 4500;
    }
    (segments, cursor_ms)
}

pub struct DeterministicTranscriptAsr;

#[async_trait]
impl AsrProvider for DeterministicTranscriptAsr {
    fn name(&self) -> &'static str {
        "deterministic-transcript-local"
    }

    fn model(&self) -> &str {
        "deterministic-text"
    }

    fn is_baa_eligible(&self) -> bool {
        true
    }

    fn is_live_audio_configured(&self) -> bool {
        false
    }

    fn status_info(&self) -> AsrStatusInfo {
        AsrStatusInfo {
            provider: self.name().to_string(),
            mode: "deterministic_local".to_string(),
            model: self.model().to_string(),
            base_url: None,
            baa_eligible: true,
            live_audio_configured: false,
            max_upload_bytes: MAX_ASR_AUDIO_BYTES,
        }
    }

    async fn transcribe_audio(
        &self,
        audio_bytes: &[u8],
        mime_type: &str,
        _filename: Option<&str>,
        language: Option<&str>,
        _prompt_hint: Option<&str>,
        data_class: DataClass,
        _ssrf_policy: &SsrfPolicy,
    ) -> Result<AsrTranscription, AsrError> {
        enforce_asr_data_class_guard(self, data_class)?;
        if audio_bytes.is_empty() {
            return Err(AsrError::EmptyAudio);
        }
        if audio_bytes.len() > MAX_ASR_AUDIO_BYTES {
            return Err(AsrError::AudioTooLarge {
                size: audio_bytes.len(),
                max: MAX_ASR_AUDIO_BYTES,
            });
        }
        let base_mime = mime_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if !base_mime.starts_with("text/") && looks_like_binary_audio(audio_bytes) {
            return Err(AsrError::NotConfigured(
                "No remote or local Whisper ASR server is configured. Set NEXTEHR_ASR_BASE_URL (e.g. http://127.0.0.1:8000/v1 for Faster-Whisper/whisper.cpp) or NEXTEHR_ASR_API_KEY / OPENAI_API_KEY, or use browser Live Dictation."
                    .to_string(),
            ));
        }
        let text = String::from_utf8(audio_bytes.to_vec()).map_err(|_| {
            AsrError::NotConfigured(
                "No remote or local Whisper ASR server is configured. Set NEXTEHR_ASR_BASE_URL (e.g. http://127.0.0.1:8000/v1 for Faster-Whisper/whisper.cpp) or NEXTEHR_ASR_API_KEY / OPENAI_API_KEY, or use browser Live Dictation."
                    .to_string(),
            )
        })?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(AsrError::EmptyAudio);
        }
        let (segments, duration_ms) = synthesize_segments_from_text(trimmed);
        Ok(AsrTranscription {
            text: trimmed.to_string(),
            segments,
            language: language
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            duration_ms: Some(duration_ms),
            provider: self.name().to_string(),
            model: self.model().to_string(),
        })
    }
}

pub struct OpenAiWhisperAsr {
    pub api_key: Option<String>,
    pub base_url: String,
    pub model: String,
    pub default_language: Option<String>,
    pub baa_eligible: bool,
    pub client: reqwest::Client,
}

#[allow(clippy::too_many_arguments)]
pub fn build_whisper_multipart_body(
    boundary: &str,
    audio_bytes: &[u8],
    filename: &str,
    content_type: &str,
    model: &str,
    language: Option<&str>,
    prompt_hint: Option<&str>,
    response_format: &str,
) -> Vec<u8> {
    let mut body = Vec::with_capacity(audio_bytes.len() + 1024);
    let safe_name: String = filename
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let safe_name = if safe_name.is_empty() {
        "audio.webm".to_string()
    } else {
        safe_name
    };

    let push_text = |buf: &mut Vec<u8>, name: &str, value: &str| {
        buf.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
        buf.extend_from_slice(
            format!("Content-Disposition: form-data; name=\"{}\"\r\n\r\n", name).as_bytes(),
        );
        buf.extend_from_slice(value.as_bytes());
        buf.extend_from_slice(b"\r\n");
    };

    push_text(&mut body, "model", model);
    push_text(&mut body, "response_format", response_format);
    if let Some(lang) = language.map(str::trim).filter(|s| !s.is_empty()) {
        push_text(&mut body, "language", lang);
    }
    if let Some(prompt) = prompt_hint.map(str::trim).filter(|s| !s.is_empty()) {
        push_text(&mut body, "prompt", prompt);
    }

    body.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
    body.extend_from_slice(
        format!(
            "Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n",
            safe_name
        )
        .as_bytes(),
    );
    body.extend_from_slice(format!("Content-Type: {}\r\n\r\n", content_type).as_bytes());
    body.extend_from_slice(audio_bytes);
    body.extend_from_slice(format!("\r\n--{}--\r\n", boundary).as_bytes());
    body
}

#[derive(Debug, Clone)]
pub struct ParsedMultipartForm {
    pub fields: HashMap<String, String>,
    pub file_bytes: Option<Vec<u8>>,
    pub file_name: Option<String>,
    pub file_content_type: Option<String>,
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn extract_multipart_attr(header_val: &str, attr: &str) -> Option<String> {
    let needle = format!("{}=", attr);
    for part in header_val.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed.strip_prefix(&needle) {
            return Some(rest.trim_matches('"').trim().to_string());
        }
    }
    None
}

pub fn parse_multipart_form_data(
    content_type: &str,
    body: &[u8],
) -> Result<ParsedMultipartForm, String> {
    let boundary = extract_multipart_attr(content_type, "boundary")
        .or_else(|| {
            content_type
                .split(';')
                .find_map(|p| p.trim().strip_prefix("boundary="))
                .map(|s| s.trim_matches('"').trim().to_string())
        })
        .filter(|b| !b.is_empty())
        .ok_or_else(|| "Missing multipart boundary in Content-Type".to_string())?;

    let delim = format!("--{}", boundary).into_bytes();
    let mut fields = HashMap::new();
    let mut file_bytes = None;
    let mut file_name = None;
    let mut file_content_type = None;

    let mut pos = match find_bytes(body, &delim) {
        Some(idx) => idx,
        None => return Err("Malformed multipart payload: boundary not found".to_string()),
    };

    while pos < body.len() {
        pos += delim.len();
        if body.get(pos..pos + 2) == Some(b"--") {
            break;
        }
        if body.get(pos..pos + 2) == Some(b"\r\n") {
            pos += 2;
        } else if body.get(pos..pos + 1) == Some(b"\n") {
            pos += 1;
        }

        let next_part_rel = find_bytes(&body[pos..], &delim)
            .ok_or_else(|| "Malformed multipart payload: closing boundary missing".to_string())?;
        let part_slice = &body[pos..pos + next_part_rel];
        pos += next_part_rel;

        let (hdr_bytes, data_slice) = if let Some(h_end) = find_bytes(part_slice, b"\r\n\r\n") {
            (&part_slice[..h_end], &part_slice[h_end + 4..])
        } else if let Some(h_end) = find_bytes(part_slice, b"\n\n") {
            (&part_slice[..h_end], &part_slice[h_end + 2..])
        } else {
            continue;
        };

        let data_slice = data_slice
            .strip_suffix(b"\r\n")
            .or_else(|| data_slice.strip_suffix(b"\n"))
            .unwrap_or(data_slice);

        let hdr_str = String::from_utf8_lossy(hdr_bytes);
        let mut field_name: Option<String> = None;
        let mut part_filename: Option<String> = None;
        let mut part_ct: Option<String> = None;
        for line in hdr_str.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let k_low = k.trim().to_ascii_lowercase();
                if k_low == "content-disposition" {
                    field_name = extract_multipart_attr(v, "name");
                    part_filename = extract_multipart_attr(v, "filename");
                } else if k_low == "content-type" {
                    part_ct = Some(v.trim().to_string());
                }
            }
        }

        let Some(name) = field_name else {
            continue;
        };
        if name == "file" || part_filename.is_some() {
            file_bytes = Some(data_slice.to_vec());
            file_name = part_filename;
            file_content_type = part_ct;
        } else {
            fields.insert(name, String::from_utf8_lossy(data_slice).trim().to_string());
        }
    }

    Ok(ParsedMultipartForm {
        fields,
        file_bytes,
        file_name,
        file_content_type,
    })
}

fn parse_whisper_json_or_text(
    raw_bytes: &[u8],
    fallback_lang: Option<&str>,
    provider: &str,
    model: &str,
) -> Result<AsrTranscription, AsrError> {
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(raw_bytes) {
        if let Some(err_msg) = val
            .pointer("/error/message")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            return Err(AsrError::Transport(err_msg.to_string()));
        }
        let text = val
            .get("text")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let language = val
            .get("language")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                fallback_lang
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            });
        let mut segments = Vec::new();
        if let Some(arr) = val.get("segments").and_then(|v| v.as_array()) {
            for seg in arr {
                let st_txt = seg
                    .get("text")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_string();
                if st_txt.is_empty() {
                    continue;
                }
                let start_ms = seg
                    .get("start")
                    .and_then(|v| v.as_f64())
                    .map(|s| (s.max(0.0) * 1000.0).round() as u64)
                    .unwrap_or(0);
                let end_ms = seg
                    .get("end")
                    .and_then(|v| v.as_f64())
                    .map(|s| (s.max(0.0) * 1000.0).round() as u64)
                    .unwrap_or(start_ms + 4000);
                segments.push(AsrSegment {
                    start_ms,
                    end_ms: end_ms.max(start_ms + 500),
                    text: st_txt,
                });
            }
        }
        let duration_ms = val
            .get("duration")
            .and_then(|v| v.as_f64())
            .map(|s| (s.max(0.0) * 1000.0).round() as u64)
            .or_else(|| segments.last().map(|s| s.end_ms));
        if segments.is_empty() && !text.is_empty() {
            let (synth, synth_dur) = synthesize_segments_from_text(&text);
            segments = synth;
            return Ok(AsrTranscription {
                text,
                segments,
                language,
                duration_ms: duration_ms.or(Some(synth_dur)),
                provider: provider.to_string(),
                model: model.to_string(),
            });
        }
        return Ok(AsrTranscription {
            text,
            segments,
            language,
            duration_ms,
            provider: provider.to_string(),
            model: model.to_string(),
        });
    }

    let text = String::from_utf8_lossy(raw_bytes).trim().to_string();
    if text.is_empty() {
        return Err(AsrError::Transport(
            "Upstream Whisper endpoint returned empty transcription".to_string(),
        ));
    }
    let (segments, duration_ms) = synthesize_segments_from_text(&text);
    Ok(AsrTranscription {
        text,
        segments,
        language: fallback_lang
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        duration_ms: Some(duration_ms),
        provider: provider.to_string(),
        model: model.to_string(),
    })
}

impl OpenAiWhisperAsr {
    #[allow(clippy::too_many_arguments)]
    async fn send_whisper_request(
        &self,
        endpoint: &str,
        audio_bytes: &[u8],
        filename: &str,
        content_type: &str,
        language: Option<&str>,
        prompt_hint: Option<&str>,
        response_format: &str,
        ssrf_policy: &SsrfPolicy,
    ) -> Result<(u16, Vec<u8>), AsrError> {
        let (url, host, pinned_addr) = validate_and_resolve_url(endpoint, ssrf_policy)
            .await
            .map_err(AsrError::SsrfBlocked)?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(60))
            .resolve(&host, pinned_addr)
            .build()
            .map_err(|e| AsrError::Transport(format!("HTTP client build error: {}", e)))?;

        let boundary = format!("nextehr-asr-{}", Uuid::new_v4().simple());
        let multipart_body = build_whisper_multipart_body(
            &boundary,
            audio_bytes,
            filename,
            content_type,
            &self.model,
            language,
            prompt_hint,
            response_format,
        );
        let mut req = client
            .post(url)
            .header(
                "Content-Type",
                format!("multipart/form-data; boundary={}", boundary),
            )
            .body(multipart_body);
        if let Some(key) = self
            .api_key
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty())
        {
            req = req.bearer_auth(key);
        }

        let mut resp = req
            .send()
            .await
            .map_err(|e| AsrError::Transport(format!("Upstream Whisper request failed: {}", e)))?;
        let status = resp.status().as_u16();
        let mut buf = Vec::new();
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| AsrError::Transport(format!("Failed reading Whisper body: {}", e)))?
        {
            if buf.len().saturating_add(chunk.len()) > MAX_ASR_RESPONSE_BYTES {
                return Err(AsrError::Transport(
                    "Upstream Whisper response exceeded size limit".to_string(),
                ));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok((status, buf))
    }
}

#[async_trait]
impl AsrProvider for OpenAiWhisperAsr {
    fn name(&self) -> &'static str {
        "openai-whisper"
    }

    fn model(&self) -> &str {
        &self.model
    }

    fn is_baa_eligible(&self) -> bool {
        self.baa_eligible
    }

    fn is_live_audio_configured(&self) -> bool {
        true
    }

    fn status_info(&self) -> AsrStatusInfo {
        AsrStatusInfo {
            provider: self.name().to_string(),
            mode: "openai_whisper_compatible".to_string(),
            model: self.model.clone(),
            base_url: Some(self.base_url.clone()),
            baa_eligible: self.baa_eligible,
            live_audio_configured: true,
            max_upload_bytes: MAX_ASR_AUDIO_BYTES,
        }
    }

    async fn transcribe_audio(
        &self,
        audio_bytes: &[u8],
        mime_type: &str,
        filename: Option<&str>,
        language: Option<&str>,
        prompt_hint: Option<&str>,
        data_class: DataClass,
        ssrf_policy: &SsrfPolicy,
    ) -> Result<AsrTranscription, AsrError> {
        enforce_asr_data_class_guard(self, data_class)?;
        if audio_bytes.is_empty() {
            return Err(AsrError::EmptyAudio);
        }
        if audio_bytes.len() > MAX_ASR_AUDIO_BYTES {
            return Err(AsrError::AudioTooLarge {
                size: audio_bytes.len(),
                max: MAX_ASR_AUDIO_BYTES,
            });
        }
        let (safe_name, safe_mime) = normalized_audio_extension(mime_type, filename);
        let endpoint = format!(
            "{}/audio/transcriptions",
            self.base_url.trim_end_matches('/')
        );
        let effective_lang = language.or(self.default_language.as_deref());
        let effective_prompt = prompt_hint
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or(Some(DEFAULT_CLINICAL_ASR_PROMPT));

        let (status, body) = self
            .send_whisper_request(
                &endpoint,
                audio_bytes,
                safe_name,
                safe_mime,
                effective_lang,
                effective_prompt,
                "verbose_json",
                ssrf_policy,
            )
            .await?;

        if (200..300).contains(&status) {
            return parse_whisper_json_or_text(&body, effective_lang, self.name(), &self.model);
        }

        let err_preview = String::from_utf8_lossy(&body).to_ascii_lowercase();
        if status == 400
            && (err_preview.contains("verbose_json") || err_preview.contains("response_format"))
        {
            let (retry_status, retry_body) = self
                .send_whisper_request(
                    &endpoint,
                    audio_bytes,
                    safe_name,
                    safe_mime,
                    effective_lang,
                    effective_prompt,
                    "json",
                    ssrf_policy,
                )
                .await?;
            if (200..300).contains(&retry_status) {
                return parse_whisper_json_or_text(
                    &retry_body,
                    effective_lang,
                    self.name(),
                    &self.model,
                );
            }
            return Err(AsrError::Transport(format!(
                "Upstream Whisper HTTP {}",
                retry_status
            )));
        }

        Err(AsrError::Transport(format!(
            "Upstream Whisper HTTP {}",
            status
        )))
    }
}

pub fn transcription_to_utterances(
    transcription: &AsrTranscription,
    default_speaker: SpeakerRole,
    existing: &[ConversationUtterance],
) -> Vec<ConversationUtterance> {
    let mut max_num = 0usize;
    for u in existing {
        if let Some(rest) = u
            .utterance_id
            .trim()
            .strip_prefix("utt-")
            .or_else(|| u.utterance_id.trim().strip_prefix("U"))
            .or_else(|| u.utterance_id.trim().strip_prefix("u"))
            && let Ok(n) = rest.parse::<usize>()
        {
            max_num = max_num.max(n);
        }
    }
    let mut next_idx = max_num.max(existing.len()) + 1;
    let base_offset_ms = existing
        .last()
        .map(|u| u.end_ms.saturating_add(600))
        .unwrap_or(0);

    let parse_speaker_prefix = |line: &str| -> (SpeakerRole, String) {
        let trimmed = line.trim();
        for (prefixes, role) in [
            (
                ["clinician:", "doctor:", "dr:", "provider:", "nurse:"] as [&str; 5],
                SpeakerRole::Clinician,
            ),
            (
                ["patient:", "pt:", "caller:", "speaker 2:", "client:"],
                SpeakerRole::Patient,
            ),
            (
                ["caregiver:", "spouse:", "family:", "partner:", "daughter:"],
                SpeakerRole::Caregiver,
            ),
        ] {
            let low = trimmed.to_ascii_lowercase();
            for p in prefixes {
                if low.starts_with(p) {
                    return (role, trimmed[p.len()..].trim().to_string());
                }
            }
        }
        (default_speaker, trimmed.to_string())
    };

    let mut out = Vec::new();
    if !transcription.segments.is_empty() {
        for seg in &transcription.segments {
            let trimmed = seg.text.trim();
            if trimmed.is_empty() {
                continue;
            }
            let (speaker, text) = parse_speaker_prefix(trimmed);
            if text.is_empty() {
                continue;
            }
            out.push(ConversationUtterance {
                utterance_id: format!("utt-{}", next_idx),
                speaker,
                start_ms: base_offset_ms.saturating_add(seg.start_ms),
                end_ms: base_offset_ms.saturating_add(seg.end_ms.max(seg.start_ms + 500)),
                text,
                redact_from_general_share: false,
                sensitivity_hits: Vec::new(),
                red_flag_category: None,
            });
            next_idx += 1;
        }
    } else if !transcription.text.trim().is_empty() {
        let parsed = parse_diarized_transcript(&transcription.text);
        let mut cursor = base_offset_ms;
        for u in parsed {
            let dur = u.end_ms.saturating_sub(u.start_ms).max(3200);
            out.push(ConversationUtterance {
                utterance_id: format!("utt-{}", next_idx),
                speaker: if transcription.text.contains(':') {
                    u.speaker
                } else {
                    default_speaker
                },
                start_ms: cursor,
                end_ms: cursor + dur,
                text: u.text,
                redact_from_general_share: false,
                sensitivity_hits: Vec::new(),
                red_flag_category: None,
            });
            cursor += dur + 400;
            next_idx += 1;
        }
    }
    out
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
    let preferred_language = req
        .agenda
        .as_ref()
        .map(|a| a.preferred_language.as_str())
        .unwrap_or("en");
    let patient_visit_summary = localize_patient_visit_summary(
        build_patient_visit_summary(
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
        ),
        preferred_language,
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

    #[tokio::test]
    async fn whisper_asr_multipart_upload_keyless_baa_and_ssrf_guards() {
        use axum::{Router, body::Bytes, extract::State, http::StatusCode, routing::post};
        use std::sync::{Arc, Mutex};

        type CapturedUpload = Arc<Mutex<Option<(String, Vec<u8>)>>>;
        let captured: CapturedUpload = Arc::new(Mutex::new(None));
        let cap_clone = captured.clone();

        let mock_app = Router::new().route(
            "/v1/audio/transcriptions",
            post(
                |State(cap): State<CapturedUpload>,
                 headers: axum::http::HeaderMap,
                 body: Bytes| async move {
                    let ct = headers
                        .get("content-type")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    *cap.lock().unwrap() = Some((ct, body.to_vec()));
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "text": "Clinician: Let's start Amoxicillin 500 mg TID.",
                            "language": "en",
                            "duration": 4.2,
                            "segments": [
                                { "start": 0.0, "end": 4.2, "text": "Clinician: Let's start Amoxicillin 500 mg TID." }
                            ]
                        })),
                    )
                },
            ),
        )
        .with_state(cap_clone);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, mock_app).await;
        });

        let asr = OpenAiWhisperAsr {
            api_key: None,
            base_url: format!("http://127.0.0.1:{}/v1", port),
            model: "whisper-1".to_string(),
            default_language: Some("en".to_string()),
            baa_eligible: false,
            client: reqwest::Client::new(),
        };

        // 1. LivePhi refused without BAA
        let phi_err = asr
            .transcribe_audio(
                b"RIFF\x00\x00\x00\x00WAVE",
                "audio/wav",
                Some("visit.wav"),
                None,
                None,
                DataClass::LivePhi,
                &SsrfPolicy::SYNTHETIC_WITH_LOOPBACK,
            )
            .await
            .unwrap_err();
        assert!(matches!(phi_err, AsrError::BaaRequiredForLivePhi));

        // 2. Strict SSRF policy blocks loopback HTTP
        let ssrf_err = asr
            .transcribe_audio(
                b"RIFF\x00\x00\x00\x00WAVE",
                "audio/wav",
                Some("visit.wav"),
                None,
                None,
                DataClass::SyntheticOnly,
                &SsrfPolicy::STRICT_HTTPS,
            )
            .await
            .unwrap_err();
        assert!(matches!(ssrf_err, AsrError::SsrfBlocked(_)));

        // 3. SyntheticOnly succeeds with keyless local Whisper endpoint + valid multipart round-trip
        let tr = asr
            .transcribe_audio(
                b"RIFF\x00\x00\x00\x00WAVE",
                "audio/wav",
                Some("visit.wav"),
                None,
                None,
                DataClass::SyntheticOnly,
                &SsrfPolicy::SYNTHETIC_WITH_LOOPBACK,
            )
            .await
            .unwrap();
        assert_eq!(tr.segments.len(), 1);
        assert_eq!(tr.segments[0].end_ms, 4200);
        assert!(tr.text.contains("Amoxicillin 500 mg"));

        let (sent_ct, sent_body) = captured.lock().unwrap().clone().unwrap();
        let parsed = parse_multipart_form_data(&sent_ct, &sent_body).unwrap();
        assert_eq!(
            parsed.fields.get("model").map(String::as_str),
            Some("whisper-1")
        );
        assert_eq!(
            parsed.file_bytes.as_deref(),
            Some(&b"RIFF\x00\x00\x00\x00WAVE"[..])
        );

        let utts = transcription_to_utterances(&tr, SpeakerRole::Clinician, &[]);
        assert_eq!(utts.len(), 1);
        assert_eq!(utts[0].speaker, SpeakerRole::Clinician);
        assert_eq!(utts[0].utterance_id, "utt-1");
    }
}
