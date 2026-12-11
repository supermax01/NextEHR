use async_trait::async_trait;
use nextehr_core::compiler::CompiledChart;
use nextehr_core::grounding::{
    CardRef, EphemeralCardType, GroundedNarrative, RedFlagAssessment, detect_patient_red_flags,
    verify_grounding,
};
use nextehr_core::lexicon::AnalyteKind;
use nextehr_core::redacted::DataClass;
use nextehr_safety::gate::{DraftNotePayload, PendedDraftOrderPayload, ProposalKind};
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClinicianLlmPlan {
    pub raw_narrative: String,
    pub cards: Vec<CardRef>,
    pub proposed_draft: Option<ProposalKind>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatientCompanionResponse {
    pub reply: GroundedNarrative,
    pub red_flag: RedFlagAssessment,
    pub suggested_doctor_questions: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum LlmError {
    #[error("HIPAA BAA policy block: cannot transmit LivePhi to non-BAA LLM provider")]
    BaaRequiredForLivePhi,
    #[error("provider transport error: {0}")]
    Transport(String),
}

#[async_trait]
pub trait LlmProvider: Send + Sync {
    fn name(&self) -> &'static str;
    fn is_baa_eligible(&self) -> bool;

    async fn plan_clinician_response(
        &self,
        prompt: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<ClinicianLlmPlan, LlmError>;

    async fn answer_patient_question(
        &self,
        question: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<String, LlmError>;
}

pub fn enforce_data_class_guard(
    provider: &dyn LlmProvider,
    data_class: DataClass,
) -> Result<(), LlmError> {
    if data_class == DataClass::LivePhi && !provider.is_baa_eligible() {
        return Err(LlmError::BaaRequiredForLivePhi);
    }
    Ok(())
}

/// Zero-key deterministic provider used by default in local dev and CI evals.
/// Produces clinical syntheses with exact version-pinned citations and structured card refs.
pub struct DeterministicMockProvider;

#[async_trait]
impl LlmProvider for DeterministicMockProvider {
    fn name(&self) -> &'static str {
        "deterministic-mock-v0.1"
    }

    fn is_baa_eligible(&self) -> bool {
        true
    }

    async fn plan_clinician_response(
        &self,
        prompt: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<ClinicianLlmPlan, LlmError> {
        enforce_data_class_guard(self, data_class)?;
        let lower = prompt.to_lowercase();
        let mut cards = Vec::new();
        let mut parts = Vec::new();
        let mut proposed_draft = None;

        // Renal / Creatinine / eGFR / Labs
        if lower.contains("creatinine")
            || lower.contains("egfr")
            || lower.contains("renal")
            || lower.contains("kidney")
            || lower.contains("lab")
            || lower.contains("a1c")
            || lower.contains("potassium")
            || lower.contains("inr")
        {
            let mut focus = Vec::new();
            for trend in &chart.lab_trends {
                if let Some(pt) = &trend.latest_any {
                    focus.push(trend.loinc.clone());
                    parts.push(format!(
                        "{}: {} {} [cite:{}].",
                        trend.display,
                        pt.value,
                        pt.unit,
                        pt.provenance.citation_tag()
                    ));
                }
            }
            cards.push(CardRef {
                card_type: EphemeralCardType::LabTrendCard,
                focus_codes: focus,
                title: "Normalized Lab & Renal Trends".to_string(),
            });
        }

        // Medications / Interactions
        if lower.contains("med")
            || lower.contains("drug")
            || lower.contains("interaction")
            || lower.contains("warfarin")
            || lower.contains("metformin")
            || lower.contains("safety")
        {
            if let Some(m) = chart.active_medications.first()
                && let Some(p) = m.provenances.first()
            {
                parts.push(format!(
                    "Active regimen includes {} ({}) [cite:{}].",
                    m.medication_name,
                    m.sig_text,
                    p.citation_tag()
                ));
            }
            cards.push(CardRef {
                card_type: EphemeralCardType::MedicationTimelineCard,
                focus_codes: Vec::new(),
                title: "Active & Stopped Medications".to_string(),
            });
            cards.push(CardRef {
                card_type: EphemeralCardType::SafetyFindingsCard,
                focus_codes: Vec::new(),
                title: "Deterministic Chart Safety Findings".to_string(),
            });
        }

        // Order proposals (always pended as status="draft")
        if lower.contains("order")
            || lower.contains("prescribe")
            || lower.contains("start ")
            || lower.contains("amoxicillin")
            || lower.contains("ibuprofen")
            || lower.contains("ceftriaxone")
            || lower.contains("zosyn")
            || lower.contains("entresto")
            || lower.contains("metformin")
        {
            let (med_name, rx, dose, freq, sig) = if lower.contains("amoxicillin") {
                (
                    "Amoxicillin 500 MG".to_string(),
                    Some("723".to_string()),
                    Some(500.0),
                    Some(3.0),
                    "Take 500 mg by mouth three times daily for 7 days".to_string(),
                )
            } else if lower.contains("ceftriaxone") {
                (
                    "Ceftriaxone 1000 MG".to_string(),
                    Some("2193".to_string()),
                    Some(1000.0),
                    Some(1.0),
                    "Administer 1000 mg IV once daily".to_string(),
                )
            } else if lower.contains("ibuprofen") {
                (
                    "Ibuprofen 600 MG".to_string(),
                    Some("5640".to_string()),
                    Some(600.0),
                    Some(3.0),
                    "Take 600 mg by mouth every 8 hours PRN pain".to_string(),
                )
            } else if lower.contains("zosyn") || lower.contains("piperacillin") {
                (
                    "Piperacillin-Tazobactam 3.375 G".to_string(),
                    Some("8339".to_string()),
                    Some(3375.0),
                    Some(4.0),
                    "Infuse 3.375 g IV every 6 hours".to_string(),
                )
            } else if lower.contains("entresto") || lower.contains("sacubitril") {
                (
                    "Sacubitril-Valsartan 24-26 MG".to_string(),
                    Some("1656340".to_string()),
                    Some(50.0),
                    Some(2.0),
                    "Take 1 tablet by mouth twice daily".to_string(),
                )
            } else if lower.contains("metformin") {
                (
                    "Metformin 500 MG".to_string(),
                    Some("6809".to_string()),
                    Some(500.0),
                    Some(2.0),
                    "Take 500 mg by mouth twice daily".to_string(),
                )
            } else {
                (
                    "Azithromycin 250 MG".to_string(),
                    Some("18631".to_string()),
                    Some(250.0),
                    Some(1.0),
                    "Take 500 mg day 1, then 250 mg daily days 2-5".to_string(),
                )
            };

            parts.push(format!(
                "Prepared pended draft order for {} (status: draft, requires human clinician sign-off).",
                med_name
            ));
            cards.push(CardRef {
                card_type: EphemeralCardType::PendedDraftOrderCard,
                focus_codes: Vec::new(),
                title: format!("Pended Draft Order: {}", med_name),
            });
            proposed_draft = Some(ProposalKind::PendedDraftOrder(PendedDraftOrderPayload {
                medication_name: med_name,
                rxnorm_code: rx,
                dose_mg: dose,
                daily_frequency: freq,
                sig,
                fhir_status: "draft".to_string(),
                transmitted_to_pharmacy: false,
            }));
        }

        // Draft encounter note
        if (lower.contains("note") || lower.contains("soap") || lower.contains("draft"))
            && proposed_draft.is_none()
        {
            let egfr_s = chart
                .safety_banner
                .verified_egfr
                .map(|v| format!("eGFR {}", v))
                .unwrap_or_else(|| "eGFR pending".to_string());
            let a1c_cite = chart
                .lab_trends
                .iter()
                .find(|t| t.kind == AnalyteKind::Hba1c)
                .and_then(|t| t.latest_verified.as_ref())
                .map(|pt| {
                    format!(
                        "HbA1c {}% [cite:{}]",
                        pt.value,
                        pt.provenance.citation_tag()
                    )
                })
                .unwrap_or_else(|| "HbA1c not available".to_string());
            proposed_draft = Some(ProposalKind::DraftNote(DraftNotePayload {
                title: format!("Outpatient Follow-Up Note — {}", chart.safety_banner.patient_name),
                note_text: format!(
                    "Reviewed active conditions ({}) and {} with {}.",
                    chart.conditions.len(),
                    a1c_cite,
                    egfr_s
                ),
                assessment_summary: "Continue close renal & anticoagulation monitoring; review active medications against eGFR.".to_string(),
            }));
            cards.push(CardRef {
                card_type: EphemeralCardType::DraftNoteCard,
                focus_codes: Vec::new(),
                title: "Draft Clinical Note (Awaiting Sign-Off)".to_string(),
            });
            parts.push(format!("Drafted outpatient note grounded in {}.", a1c_cite));
        }

        // Fallback overview
        if cards.is_empty() {
            cards.push(CardRef {
                card_type: EphemeralCardType::ProblemSummaryCard,
                focus_codes: Vec::new(),
                title: "Active Problem List".to_string(),
            });
            cards.push(CardRef {
                card_type: EphemeralCardType::SafetyFindingsCard,
                focus_codes: Vec::new(),
                title: "Chart Safety Findings".to_string(),
            });
            if let Some(cond) = chart.conditions.first()
                && let Some(p) = cond.provenances.first()
            {
                parts.push(format!(
                    "Primary problem on record: {} [cite:{}].",
                    cond.display,
                    p.citation_tag()
                ));
            }
            if let Some(scr_trend) = chart
                .lab_trends
                .iter()
                .find(|t| t.kind == AnalyteKind::Creatinine)
                && let Some(pt) = &scr_trend.latest_verified
            {
                parts.push(format!(
                    "Latest verified Serum Creatinine: {} {} [cite:{}].",
                    pt.value,
                    pt.unit,
                    pt.provenance.citation_tag()
                ));
            }
        }

        if parts.is_empty() {
            parts.push("Compiled chart loaded; inspect deterministic cards below.".to_string());
        }

        Ok(ClinicianLlmPlan {
            raw_narrative: parts.join(" "),
            cards,
            proposed_draft,
        })
    }

    async fn answer_patient_question(
        &self,
        question: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<String, LlmError> {
        enforce_data_class_guard(self, data_class)?;
        let lower = question.to_lowercase();
        let mut lines = Vec::new();

        if lower.contains("diagnos")
            || lower.contains("what should i take")
            || lower.contains("dose")
        {
            lines.push(
                "I can help explain your existing records and prepare questions for your doctor, though I cannot diagnose conditions or recommend medication dose changes."
                    .to_string(),
            );
        }

        if lower.contains("kidney")
            || lower.contains("creatinine")
            || lower.contains("egfr")
            || lower.contains("lab")
            || lower.contains("a1c")
        {
            for trend in &chart.lab_trends {
                if let Some(pt) = &trend.latest_any {
                    lines.push(format!(
                        "Your latest {} result is {} {} [cite:{}].",
                        trend.display,
                        pt.value,
                        pt.unit,
                        pt.provenance.citation_tag()
                    ));
                }
            }
        } else if lower.contains("med") || lower.contains("pill") || lower.contains("taking") {
            for med in &chart.active_medications {
                if let Some(p) = med.provenances.first() {
                    lines.push(format!(
                        "{} ({}) is listed as active in your record [cite:{}].",
                        med.medication_name,
                        if med.sig_text.is_empty() {
                            "see chart instructions"
                        } else {
                            &med.sig_text
                        },
                        p.citation_tag()
                    ));
                }
            }
        } else {
            if let Some(cond) = chart.conditions.first()
                && let Some(p) = cond.provenances.first()
            {
                lines.push(format!(
                    "Your record lists {} among your active health conditions [cite:{}].",
                    cond.display,
                    p.citation_tag()
                ));
            }
            if let Some(a1c) = chart
                .lab_trends
                .iter()
                .find(|t| t.kind == AnalyteKind::Hba1c)
                .and_then(|t| t.latest_any.as_ref())
            {
                lines.push(format!(
                    "Your latest Hemoglobin A1c is {} {} [cite:{}].",
                    a1c.value,
                    a1c.unit,
                    a1c.provenance.citation_tag()
                ));
            }
        }

        if lines.is_empty() {
            lines.push(
                "I reviewed your chart summary. Ask about specific labs, medications, or questions to bring to your next appointment."
                    .to_string(),
            );
        }

        Ok(lines.join(" "))
    }
}

pub fn strip_markdown_json_fence(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("```json") {
        rest.trim().strip_suffix("```").unwrap_or(rest).trim()
    } else if let Some(rest) = trimmed.strip_prefix("```") {
        rest.trim().strip_suffix("```").unwrap_or(rest).trim()
    } else {
        trimmed
    }
}

/// Optional real LLM provider talking to any OpenAI-compatible Chat Completions endpoint
/// with strict `DataClass::LivePhi` BAA enforcement. Supports both keyed APIs (OpenAI,
/// Together, Groq, Azure) and keyless local endpoints (Ollama, vLLM, LM Studio).
pub struct OpenAiCompatibleProvider {
    pub api_key: String,
    pub base_url: String,
    pub model: String,
    pub baa_eligible: bool,
    pub client: reqwest::Client,
}

#[async_trait]
impl LlmProvider for OpenAiCompatibleProvider {
    fn name(&self) -> &'static str {
        "openai-compatible"
    }

    fn is_baa_eligible(&self) -> bool {
        self.baa_eligible
    }

    async fn plan_clinician_response(
        &self,
        prompt: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<ClinicianLlmPlan, LlmError> {
        enforce_data_class_guard(self, data_class)?;
        let sys = "You are NextEHR Clinical Copilot. Return ONLY JSON with keys: raw_narrative (string citing [cite:Type/id#version]), cards (array of {card_type, focus_codes, title}). Do not invent values not in the chart.";
        let user_msg = format!(
            "Query: {}\nChart Summary JSON: {}",
            prompt,
            serde_json::to_string(chart).unwrap_or_default()
        );
        let endpoint = format!("{}/chat/completions", self.base_url.trim_end_matches('/'));
        let effective_client = if endpoint.starts_with("http://127.0.0.1")
            || endpoint.starts_with("http://localhost")
            || endpoint.starts_with("http://[::1]")
        {
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap_or_else(|_| self.client.clone())
        } else {
            self.client.clone()
        };
        let mut body = json!({
            "model": self.model,
            "response_format": { "type": "json_object" },
            "messages": [
                { "role": "system", "content": sys },
                { "role": "user", "content": user_msg }
            ]
        });
        let send_chat = |payload: &serde_json::Value| {
            let mut req = effective_client.post(&endpoint).json(payload);
            if !self.api_key.trim().is_empty() {
                req = req.bearer_auth(self.api_key.trim());
            }
            req.send()
        };
        let mut resp = send_chat(&body).await.map_err(|_| {
            LlmError::Transport("Upstream openai-compatible request failed".to_string())
        })?;
        if resp.status().as_u16() == 400 {
            if let Some(obj) = body.as_object_mut() {
                obj.remove("response_format");
            }
            resp = send_chat(&body).await.map_err(|_| {
                LlmError::Transport("Upstream openai-compatible request failed".to_string())
            })?;
        }
        if !resp.status().is_success() {
            return Err(LlmError::Transport(format!(
                "Upstream openai-compatible HTTP {}",
                resp.status().as_u16()
            )));
        }
        let val: serde_json::Value = resp.json().await.map_err(|_| {
            LlmError::Transport("Upstream openai-compatible invalid JSON".to_string())
        })?;
        let raw_content = val
            .pointer("/choices/0/message/content")
            .and_then(|c| c.as_str())
            .unwrap_or("{}");
        let content = strip_markdown_json_fence(raw_content);
        let mut parsed: ClinicianLlmPlan =
            serde_json::from_str(content).unwrap_or(ClinicianLlmPlan {
                raw_narrative: content.to_string(),
                cards: vec![CardRef {
                    card_type: EphemeralCardType::SafetyFindingsCard,
                    focus_codes: Vec::new(),
                    title: "Chart Safety Findings".to_string(),
                }],
                proposed_draft: None,
            });
        parsed.proposed_draft = None;
        Ok(parsed)
    }

    async fn answer_patient_question(
        &self,
        question: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<String, LlmError> {
        enforce_data_class_guard(self, data_class)?;
        let sys = "You are a non-SaMD patient record explainer. Explain ONLY facts in the compiled chart using [cite:Type/id#version]. Never diagnose or suggest medication dose changes.";
        let body = json!({
            "model": self.model,
            "messages": [
                { "role": "system", "content": sys },
                { "role": "user", "content": format!("Question: {}\nChart: {}", question, serde_json::to_string(chart).unwrap_or_default()) }
            ]
        });
        let url = format!("{}/chat/completions", self.base_url.trim_end_matches('/'));
        let effective_client = if url.starts_with("http://127.0.0.1")
            || url.starts_with("http://localhost")
            || url.starts_with("http://[::1]")
        {
            reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap_or_else(|_| self.client.clone())
        } else {
            self.client.clone()
        };
        let mut req = effective_client.post(url).json(&body);
        if !self.api_key.trim().is_empty() {
            req = req.bearer_auth(self.api_key.trim());
        }
        let resp = req.send().await.map_err(|_| {
            LlmError::Transport("Upstream openai-compatible request failed".to_string())
        })?;
        if !resp.status().is_success() {
            return Err(LlmError::Transport(format!(
                "Upstream openai-compatible HTTP {}",
                resp.status().as_u16()
            )));
        }
        let val: serde_json::Value = resp.json().await.map_err(|_| {
            LlmError::Transport("Upstream openai-compatible invalid JSON".to_string())
        })?;
        Ok(val
            .pointer("/choices/0/message/content")
            .and_then(|c| c.as_str())
            .unwrap_or("Unable to generate summary.")
            .to_string())
    }
}

/// Anthropic Claude Messages API provider with strict `DataClass::LivePhi` BAA enforcement.
pub struct AnthropicProvider {
    pub api_key: String,
    pub base_url: String,
    pub model: String,
    pub baa_eligible: bool,
    pub client: reqwest::Client,
}

#[async_trait]
impl LlmProvider for AnthropicProvider {
    fn name(&self) -> &'static str {
        "anthropic"
    }

    fn is_baa_eligible(&self) -> bool {
        self.baa_eligible
    }

    async fn plan_clinician_response(
        &self,
        prompt: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<ClinicianLlmPlan, LlmError> {
        enforce_data_class_guard(self, data_class)?;
        let sys = "You are NextEHR Clinical Copilot. Return ONLY JSON with keys: raw_narrative (citing [cite:Type/id#version]) and cards (array of {card_type, focus_codes, title}).";
        let body = json!({
            "model": self.model,
            "max_tokens": 1024,
            "system": sys,
            "messages": [{
                "role": "user",
                "content": format!("Query: {}\nChart: {}", prompt, serde_json::to_string(chart).unwrap_or_default())
            }]
        });
        let resp = self
            .client
            .post(format!(
                "{}/v1/messages",
                self.base_url.trim_end_matches('/')
            ))
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
            .await
            .map_err(|_| LlmError::Transport("Upstream anthropic request failed".to_string()))?;
        if !resp.status().is_success() {
            return Err(LlmError::Transport(format!(
                "Upstream anthropic HTTP {}",
                resp.status().as_u16()
            )));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|_| LlmError::Transport("Upstream anthropic invalid JSON".to_string()))?;
        let content = val
            .pointer("/content/0/text")
            .and_then(|c| c.as_str())
            .unwrap_or("{}");
        let mut parsed: ClinicianLlmPlan =
            serde_json::from_str(content).unwrap_or(ClinicianLlmPlan {
                raw_narrative: content.to_string(),
                cards: vec![CardRef {
                    card_type: EphemeralCardType::SafetyFindingsCard,
                    focus_codes: Vec::new(),
                    title: "Chart Safety Findings".to_string(),
                }],
                proposed_draft: None,
            });
        parsed.proposed_draft = None;
        Ok(parsed)
    }

    async fn answer_patient_question(
        &self,
        question: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<String, LlmError> {
        enforce_data_class_guard(self, data_class)?;
        let body = json!({
            "model": self.model,
            "max_tokens": 1024,
            "system": "You are a non-SaMD patient record explainer. Cite [cite:Type/id#version]. Never diagnose or advise dosing.",
            "messages": [{
                "role": "user",
                "content": format!("Question: {}\nChart: {}", question, serde_json::to_string(chart).unwrap_or_default())
            }]
        });
        let resp = self
            .client
            .post(format!(
                "{}/v1/messages",
                self.base_url.trim_end_matches('/')
            ))
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
            .await
            .map_err(|_| LlmError::Transport("Upstream anthropic request failed".to_string()))?;
        if !resp.status().is_success() {
            return Err(LlmError::Transport(format!(
                "Upstream anthropic HTTP {}",
                resp.status().as_u16()
            )));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|_| LlmError::Transport("Upstream anthropic invalid JSON".to_string()))?;
        Ok(val
            .pointer("/content/0/text")
            .and_then(|c| c.as_str())
            .unwrap_or("Unable to generate summary.")
            .to_string())
    }
}

/// Google Gemini API provider with strict `DataClass::LivePhi` BAA enforcement.
pub struct GeminiProvider {
    pub api_key: String,
    pub base_url: String,
    pub model: String,
    pub baa_eligible: bool,
    pub client: reqwest::Client,
}

#[async_trait]
impl LlmProvider for GeminiProvider {
    fn name(&self) -> &'static str {
        "gemini"
    }

    fn is_baa_eligible(&self) -> bool {
        self.baa_eligible
    }

    async fn plan_clinician_response(
        &self,
        prompt: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<ClinicianLlmPlan, LlmError> {
        enforce_data_class_guard(self, data_class)?;
        let url = format!(
            "{}/v1beta/models/{}:generateContent",
            self.base_url.trim_end_matches('/'),
            self.model
        );
        let body = json!({
            "generationConfig": { "responseMimeType": "application/json" },
            "contents": [{
                "parts": [{
                    "text": format!("Return JSON {{raw_narrative, cards}} citing [cite:Type/id#version]. Query: {}\nChart: {}", prompt, serde_json::to_string(chart).unwrap_or_default())
                }]
            }]
        });
        let resp = self
            .client
            .post(url)
            .header("x-goog-api-key", &self.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|_| LlmError::Transport("Upstream gemini request failed".to_string()))?;
        if !resp.status().is_success() {
            return Err(LlmError::Transport(format!(
                "Upstream gemini HTTP {}",
                resp.status().as_u16()
            )));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|_| LlmError::Transport("Upstream gemini invalid JSON".to_string()))?;
        let content = val
            .pointer("/candidates/0/content/parts/0/text")
            .and_then(|c| c.as_str())
            .unwrap_or("{}");
        let mut parsed: ClinicianLlmPlan =
            serde_json::from_str(content).unwrap_or(ClinicianLlmPlan {
                raw_narrative: content.to_string(),
                cards: vec![CardRef {
                    card_type: EphemeralCardType::SafetyFindingsCard,
                    focus_codes: Vec::new(),
                    title: "Chart Safety Findings".to_string(),
                }],
                proposed_draft: None,
            });
        parsed.proposed_draft = None;
        Ok(parsed)
    }

    async fn answer_patient_question(
        &self,
        question: &str,
        chart: &CompiledChart,
        data_class: DataClass,
    ) -> Result<String, LlmError> {
        enforce_data_class_guard(self, data_class)?;
        let url = format!(
            "{}/v1beta/models/{}:generateContent",
            self.base_url.trim_end_matches('/'),
            self.model
        );
        let body = json!({
            "contents": [{
                "parts": [{
                    "text": format!("Non-SaMD patient record explainer (cite [cite:Type/id#version]). Question: {}\nChart: {}", question, serde_json::to_string(chart).unwrap_or_default())
                }]
            }]
        });
        let resp = self
            .client
            .post(url)
            .header("x-goog-api-key", &self.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|_| LlmError::Transport("Upstream gemini request failed".to_string()))?;
        if !resp.status().is_success() {
            return Err(LlmError::Transport(format!(
                "Upstream gemini HTTP {}",
                resp.status().as_u16()
            )));
        }
        let val: serde_json::Value = resp
            .json()
            .await
            .map_err(|_| LlmError::Transport("Upstream gemini invalid JSON".to_string()))?;
        Ok(val
            .pointer("/candidates/0/content/parts/0/text")
            .and_then(|c| c.as_str())
            .unwrap_or("Unable to generate summary.")
            .to_string())
    }
}

pub fn build_patient_companion_response(
    question: &str,
    raw_reply: &str,
    chart: &CompiledChart,
) -> PatientCompanionResponse {
    let red_flag = detect_patient_red_flags(question);
    let reply = verify_grounding(raw_reply, chart);
    let mut suggested_doctor_questions = vec![
        "Are all of my current medications still appropriate for my latest kidney function?"
            .to_string(),
        "Which lab values should we recheck before my next visit?".to_string(),
    ];
    if chart.safety_banner.verified_egfr.is_some_and(|e| e < 45.0) {
        suggested_doctor_questions.insert(
            0,
            "My latest eGFR is below 45 — do any of my diabetes or blood pressure medications need adjustment?"
                .to_string(),
        );
    }
    PatientCompanionResponse {
        reply,
        red_flag,
        suggested_doctor_questions,
    }
}
