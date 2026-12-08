use crate::crypto::{EnvelopeCipher, KeyProvider, ct_eq, derive_passcode_hash, derive_subkey_hkdf};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use nextehr_core::compiler::{CompiledChart, compute_safety_readset_sha256};
use nextehr_core::consent::ConsentGrant;
use nextehr_core::fhir::{
    ClinicalReadStore, SensitivityTag, StoreError, StoredResourceEnvelope, canonical_json_string,
    detect_explicit_sensitivity, extract_fhir_effective_time, sha256_hex,
};
use nextehr_core::trust::TrustTier;
use nextehr_safety::gate::{
    ClinicalProposal, CommitOutcome, GateError, ProposalCommitTarget, ProposalKind, ProposalStatus,
    SignOffRequest, VerifiedHumanClinician, normalize_rejection_reason,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use uuid::Uuid;

type EnvelopeRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    bool,
    String,
);

type SmartStateRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);

type StepUpVerifyRow = (String, String, Option<String>, String, Option<String>);
type StepUpConsumeRow = (String, String, String, String, String, Option<String>);

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRecord {
    pub seq_id: i64,
    pub audit_id: String,
    pub patient_id: String,
    pub actor_kind: String,
    pub actor_id: String,
    pub action: String,
    pub resource_refs: Vec<String>,
    pub payload_sha256: String,
    pub prev_hash: String,
    pub entry_hmac: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareLinkRecord {
    pub share_id: String,
    pub patient_id: String,
    #[serde(skip_serializing)]
    pub passcode_sha256: String,
    pub include_sensitive: bool,
    pub include_unstructured_notes: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticatedAccount {
    pub user_id: String,
    pub role: String,
    pub display_name: String,
    pub npi: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareSession {
    pub session_token: String,
    pub share_id: String,
    pub patient_id: String,
    pub clinician_name: String,
    pub include_sensitive: bool,
    pub include_unstructured_notes: bool,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PatientListEntry {
    pub patient_id: String,
    pub display_name: String,
    pub resource_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditHeadAnchor {
    pub seq_id: i64,
    pub latest_audit_id: String,
    pub chain_head_hmac: String,
    pub chain_length: usize,
    pub anchored_at: DateTime<Utc>,
    pub anchor_signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkceAuthCodeRecord {
    pub code: String,
    pub patient_id: String,
    pub client_name: String,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub redirect_uri: Option<String>,
    pub code_challenge: String,
    pub resource_audience: String,
    pub allowed_sensitivities: Vec<SensitivityTag>,
    pub allow_unstructured_notes: bool,
    pub non_hipaa_disclosure_ack_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub used_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartLaunchStateRecord {
    pub state: String,
    pub iss: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_verifier: String,
    pub clinician_id: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PilotFeedbackRecord {
    pub feedback_id: String,
    pub clinician_id: String,
    pub sus_score: f64,
    pub nasa_tlx_load: f64,
    pub notes: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PilotDashboardSummary {
    pub total_queries: usize,
    pub avg_latency_ms: f64,
    pub total_proposals: usize,
    pub committed_proposals: usize,
    pub alert_counts: std::collections::BTreeMap<String, usize>,
    pub override_counts: std::collections::BTreeMap<String, usize>,
    pub feedback_count: usize,
    pub avg_sus_score: Option<f64>,
    pub avg_nasa_tlx: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepUpChallengeRecord {
    pub challenge_id: String,
    pub clinician_id: String,
    pub proposal_id: String,
    pub payload_sha256: String,
    pub nonce: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InBasketCategory {
    LabResult,
    RxRefill,
    PatientMessage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InBasketPriority {
    Routine,
    Urgent,
    Stat,
}

impl InBasketPriority {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Routine => "routine",
            Self::Urgent => "urgent",
            Self::Stat => "stat",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InBasketStatus {
    Unread,
    Acknowledged,
    Resolved,
}

impl InBasketStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unread => "unread",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InBasketRefillCandidate {
    pub medication_name: String,
    pub rxnorm_code: Option<String>,
    pub dose_mg: Option<f64>,
    pub daily_frequency: Option<f64>,
    pub sig: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InBasketReply {
    pub reply_id: String,
    pub author_kind: String, // "clinician" | "patient"
    pub author_display: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InBasketItem {
    pub item_id: String,
    pub patient_id: String,
    pub patient_name: String,
    pub category: InBasketCategory,
    pub priority: InBasketPriority,
    pub status: InBasketStatus,
    pub subject: String,
    pub body: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub lab_citation: Option<String>,
    #[serde(default)]
    pub refill_candidate: Option<InBasketRefillCandidate>,
    #[serde(default)]
    pub red_flag: Option<nextehr_core::grounding::RedFlagAssessment>,
    #[serde(default)]
    pub replies: Vec<InBasketReply>,
    #[serde(default)]
    pub acknowledged_by: Option<String>,
    #[serde(default)]
    pub resolved_by: Option<String>,
    #[serde(default)]
    pub staged_proposal_id: Option<String>,
    #[serde(default)]
    pub lexicon_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MedicationStatusUpdateOutcome {
    pub resource_type: String,
    pub resource_id: String,
    pub previous_status: String,
    pub new_status: String,
    pub new_version_id: String,
    pub written_ref: String,
    pub audit_id: String,
    pub pharmacy_notice: String,
}

#[derive(Debug, thiserror::Error)]
pub enum MedicationLifecycleError {
    #[error("patient not found: {0}")]
    PatientNotFound(String),
    #[error("medication not found: {0}")]
    MedicationNotFound(String),
    #[error("invalid transition: {0}")]
    InvalidTransition(String),
    #[error("stale read-set conflict: {0}")]
    StaleReadSet(String),
    #[error("storage error: {0}")]
    Backend(String),
}

#[derive(Clone)]
pub struct SqliteFhirStore {
    conn: Arc<Mutex<Connection>>,
    audit_hmac_key: Vec<u8>,
    key_provider: Arc<RwLock<Arc<dyn KeyProvider>>>,
}

impl SqliteFhirStore {
    pub fn open_in_memory(audit_hmac_key: impl Into<Vec<u8>>) -> Result<Self, StoreError> {
        let secret = audit_hmac_key.into();
        let audit_key =
            derive_subkey_hkdf(&secret, b"nextehr-audit-salt-v1", b"nextehr-audit-hmac-v1")
                .to_vec();
        let kek_secret = derive_subkey_hkdf(
            &secret,
            b"nextehr-kek-root-v1",
            b"nextehr-kek-from-single-secret-v1",
        );
        let conn = Connection::open_in_memory().map_err(|e| StoreError::Backend(e.to_string()))?;
        Self::init(conn, audit_key, EnvelopeCipher::from_secret(&kek_secret))
    }

    pub fn open_file(
        path: impl AsRef<Path>,
        audit_hmac_key: impl Into<Vec<u8>>,
    ) -> Result<Self, StoreError> {
        let secret = audit_hmac_key.into();
        let audit_key =
            derive_subkey_hkdf(&secret, b"nextehr-audit-salt-v1", b"nextehr-audit-hmac-v1")
                .to_vec();
        let kek_secret = derive_subkey_hkdf(
            &secret,
            b"nextehr-kek-root-v1",
            b"nextehr-kek-from-single-secret-v1",
        );
        let conn = Connection::open(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        Self::init(conn, audit_key, EnvelopeCipher::from_secret(&kek_secret))
    }

    pub fn open_with_kek(
        path: Option<&Path>,
        audit_hmac_key: impl Into<Vec<u8>>,
        master_kek_secret: &[u8],
    ) -> Result<Self, StoreError> {
        let conn = match path {
            Some(p) => Connection::open(p).map_err(|e| StoreError::Backend(e.to_string()))?,
            None => Connection::open_in_memory().map_err(|e| StoreError::Backend(e.to_string()))?,
        };
        Self::init(
            conn,
            audit_hmac_key.into(),
            EnvelopeCipher::from_secret(master_kek_secret),
        )
    }

    fn init(
        conn: Connection,
        audit_hmac_key: Vec<u8>,
        cipher: EnvelopeCipher,
    ) -> Result<Self, StoreError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS fhir_resources (
                patient_id TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                version_id TEXT NOT NULL,
                content_sha256 TEXT NOT NULL,
                source_system TEXT NOT NULL,
                trust_tier TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                effective_time TEXT,
                sensitivity_tags TEXT NOT NULL,
                is_part2_protected INTEGER NOT NULL DEFAULT 0,
                raw_json TEXT NOT NULL,
                PRIMARY KEY (patient_id, resource_type, resource_id)
            );

            CREATE TABLE IF NOT EXISTS fhir_resource_history (
                history_id INTEGER PRIMARY KEY AUTOINCREMENT,
                patient_id TEXT NOT NULL,
                resource_type TEXT NOT NULL,
                resource_id TEXT NOT NULL,
                version_id TEXT NOT NULL,
                content_sha256 TEXT NOT NULL,
                source_system TEXT NOT NULL DEFAULT 'unknown',
                trust_tier TEXT NOT NULL DEFAULT '\"patient_self_reported\"',
                fetched_at TEXT NOT NULL DEFAULT '',
                recorded_at TEXT NOT NULL,
                effective_time TEXT,
                sensitivity_tags TEXT NOT NULL DEFAULT '[]',
                is_part2_protected INTEGER NOT NULL DEFAULT 0,
                raw_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS patient_keys (
                patient_id TEXT PRIMARY KEY,
                wrapped_dek TEXT,
                shredded_at TEXT
            );

            CREATE TABLE IF NOT EXISTS oauth_auth_codes (
                code TEXT PRIMARY KEY,
                record_json TEXT NOT NULL,
                used_at TEXT
            );

            CREATE TABLE IF NOT EXISTS commit_intents (
                intent_id TEXT PRIMARY KEY,
                proposal_id TEXT NOT NULL,
                vendor TEXT NOT NULL,
                status TEXT NOT NULL,
                external_id TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pilot_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                latency_ms REAL NOT NULL,
                severity TEXT NOT NULL,
                override_rationale TEXT,
                draft_edit_distance INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS pilot_feedback (
                feedback_id TEXT PRIMARY KEY,
                clinician_id TEXT NOT NULL,
                sus_score REAL NOT NULL,
                nasa_tlx_load REAL NOT NULL,
                notes TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS consent_grants (
                grant_id TEXT PRIMARY KEY,
                patient_id TEXT NOT NULL,
                token_sha256 TEXT NOT NULL UNIQUE,
                grant_json TEXT NOT NULL,
                revoked_at TEXT
            );

            CREATE TABLE IF NOT EXISTS proposals (
                proposal_id TEXT PRIMARY KEY,
                patient_id TEXT NOT NULL,
                status TEXT NOT NULL,
                proposal_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS share_links (
                share_id TEXT PRIMARY KEY,
                patient_id TEXT NOT NULL,
                passcode_sha256 TEXT NOT NULL,
                include_sensitive INTEGER NOT NULL,
                include_unstructured_notes INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked_at TEXT
            );

            CREATE TABLE IF NOT EXISTS share_sessions (
                token_sha256 TEXT PRIMARY KEY,
                share_id TEXT NOT NULL,
                patient_id TEXT NOT NULL,
                clinician_name TEXT NOT NULL,
                include_sensitive INTEGER NOT NULL,
                include_unstructured_notes INTEGER NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS erx_transmissions (
                proposal_id TEXT PRIMARY KEY,
                external_rx_id TEXT NOT NULL,
                pharmacy_ncpdp TEXT NOT NULL,
                status TEXT NOT NULL,
                transmitted_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS user_accounts (
                user_id TEXT PRIMARY KEY,
                role TEXT NOT NULL,
                display_name TEXT NOT NULL,
                npi TEXT,
                passcode_salt TEXT NOT NULL,
                passcode_sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_failures (
                target_key TEXT PRIMARY KEY,
                failures INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT
            );

            CREATE TABLE IF NOT EXISTS remote_commit_claims (
                proposal_id TEXT PRIMARY KEY,
                intent_id TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS smart_launch_states (
                state TEXT PRIMARY KEY,
                iss TEXT NOT NULL,
                token_endpoint TEXT NOT NULL DEFAULT '',
                client_id TEXT NOT NULL DEFAULT '',
                redirect_uri TEXT NOT NULL DEFAULT '',
                code_verifier TEXT NOT NULL,
                clinician_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS step_up_challenges (
                challenge_id TEXT PRIMARY KEY,
                clinician_id TEXT NOT NULL,
                proposal_id TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                nonce TEXT NOT NULL,
                verified_token_sha256 TEXT,
                expires_at TEXT NOT NULL,
                consumed_at TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_events (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                audit_id TEXT NOT NULL UNIQUE,
                patient_id TEXT NOT NULL,
                actor_kind TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                action TEXT NOT NULL,
                resource_refs TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hmac TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS inbasket_items (
                item_id TEXT PRIMARY KEY,
                patient_id TEXT NOT NULL,
                coarse_priority TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                encrypted_payload TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_inbasket_patient_status
                ON inbasket_items(patient_id, status, updated_at);
            ",
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        // Idempotent migration for existing SQLite DBs missing v0.2 SMART columns
        let existing_cols: Vec<String> = {
            let mut stmt = conn
                .prepare("PRAGMA table_info(smart_launch_states)")
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(1))
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let mut cols = Vec::new();
            for r in rows {
                cols.push(r.map_err(|e| StoreError::Backend(e.to_string()))?);
            }
            cols
        };
        for col in ["token_endpoint", "client_id", "redirect_uri"] {
            if !existing_cols.iter().any(|c| c == col) {
                conn.execute(
                    &format!(
                        "ALTER TABLE smart_launch_states ADD COLUMN {} TEXT NOT NULL DEFAULT ''",
                        col
                    ),
                    [],
                )
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            }
        }

        let kp: Arc<dyn KeyProvider> = Arc::new(cipher);
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
            audit_hmac_key,
            key_provider: Arc::new(RwLock::new(kp)),
        })
    }

    fn current_key_provider(&self) -> Arc<dyn KeyProvider> {
        self.key_provider.read().expect("key_provider lock").clone()
    }

    pub fn active_kek_id(&self) -> String {
        self.current_key_provider().active_kek_id().to_string()
    }

    /// Re-wraps every non-shredded per-patient DEK atomically under a new `KeyProvider` without rewriting resource ciphertexts.
    pub fn rotate_master_kek(
        &self,
        new_provider: Arc<dyn KeyProvider>,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError> {
        let cur = self.current_key_provider();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rows: Vec<(String, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT patient_id, wrapped_dek FROM patient_keys WHERE shredded_at IS NULL AND wrapped_dek IS NOT NULL",
                )
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let mapped = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let mut v = Vec::new();
            for row in mapped {
                v.push(row.map_err(|e| StoreError::Backend(e.to_string()))?);
            }
            v
        };
        let mut rotated = 0usize;
        for (pid, old_wrapped) in &rows {
            let dek = cur
                .unwrap_dek(pid, old_wrapped)
                .map_err(StoreError::Backend)?;
            let new_wrapped = new_provider
                .wrap_dek(pid, &dek)
                .map_err(StoreError::Backend)?;
            tx.execute(
                "UPDATE patient_keys SET wrapped_dek = ?1 WHERE patient_id = ?2",
                params![new_wrapped, pid],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
            rotated += 1;
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        drop(conn);

        let new_kid = new_provider.active_kek_id().to_string();
        {
            let mut w = self.key_provider.write().expect("key_provider lock");
            *w = new_provider;
        }
        self.append_audit_event(
            "SYSTEM",
            "system_kms",
            &new_kid,
            "KMS_KEK_ROTATED",
            vec![format!("KeyProvider/{}", new_kid)],
            &sha256_hex(format!("{}|{}", new_kid, rotated).as_bytes()),
            now,
        )?;
        Ok(rotated)
    }

    fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, StoreError> {
        self.conn
            .lock()
            .map_err(|_| StoreError::Backend("SQLite store mutex poisoned".to_string()))
    }

    fn parse_rfc3339(s: &str, field: &str) -> Result<DateTime<Utc>, StoreError> {
        DateTime::parse_from_rfc3339(s)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|e| {
                StoreError::Backend(format!("Invalid RFC3339 timestamp for {}: {}", field, e))
            })
    }

    fn trust_tier_rank(tier: TrustTier) -> u8 {
        match tier {
            TrustTier::ClinicianVerifiedEhr => 4,
            TrustTier::PatientDeviceStructured => 3,
            TrustTier::ExternalAgentLogged => 2,
            TrustTier::PatientSelfReported => 1,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn envelope_aad(
        patient_id: &str,
        resource_type: &str,
        resource_id: &str,
        version_id: &str,
        trust_tier_json: &str,
        sensitivity_tags_json: &str,
        is_part2_protected: bool,
        content_sha256: &str,
    ) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            patient_id,
            resource_type,
            resource_id,
            version_id,
            trust_tier_json,
            sensitivity_tags_json,
            if is_part2_protected { 1 } else { 0 },
            content_sha256,
        )
    }

    fn is_auth_locked_locked(
        conn: &Connection,
        target_key: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let row: Option<(i64, Option<String>)> = conn
            .query_row(
                "SELECT failures, locked_until FROM auth_failures WHERE target_key = ?1",
                params![target_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        if let Some((_, Some(lu))) = row {
            let locked_until = Self::parse_rfc3339(&lu, "auth_failures.locked_until")?;
            if now < locked_until {
                return Ok(true);
            }
            conn.execute(
                "DELETE FROM auth_failures WHERE target_key = ?1",
                params![target_key],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        }
        Ok(false)
    }

    fn record_auth_failure_locked(
        conn: &Connection,
        target_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        const MAX_ATTEMPTS: i64 = 5;
        let current: i64 = conn
            .query_row(
                "SELECT failures FROM auth_failures WHERE target_key = ?1",
                params![target_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?
            .unwrap_or(0);
        let next = current + 1;
        let locked_until = if next >= MAX_ATTEMPTS {
            Some((now + chrono::Duration::minutes(15)).to_rfc3339())
        } else {
            None
        };
        conn.execute(
            "INSERT INTO auth_failures (target_key, failures, locked_until)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(target_key) DO UPDATE SET
               failures = excluded.failures,
               locked_until = COALESCE(excluded.locked_until, auth_failures.locked_until)",
            params![target_key, next, locked_until],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    fn clear_auth_failures_locked(conn: &Connection, target_key: &str) -> Result<(), StoreError> {
        conn.execute(
            "DELETE FROM auth_failures WHERE target_key = ?1",
            params![target_key],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    fn get_or_create_patient_dek(
        conn: &Connection,
        kp: &dyn KeyProvider,
        patient_id: &str,
    ) -> Result<[u8; 32], StoreError> {
        let existing: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT wrapped_dek, shredded_at FROM patient_keys WHERE patient_id = ?1",
                params![patient_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        match existing {
            Some((_, Some(_))) => Err(StoreError::Backend(
                "Patient vault was crypto-shredded".to_string(),
            )),
            Some((Some(wrapped), None)) => kp
                .unwrap_dek(patient_id, &wrapped)
                .map_err(StoreError::Backend),
            _ => {
                let dek = EnvelopeCipher::generate_dek();
                let wrapped = kp.wrap_dek(patient_id, &dek).map_err(StoreError::Backend)?;
                conn.execute(
                    "INSERT INTO patient_keys (patient_id, wrapped_dek, shredded_at)
                     VALUES (?1, ?2, NULL)",
                    params![patient_id, wrapped],
                )
                .map_err(|e| StoreError::Backend(e.to_string()))?;
                Ok(dek)
            }
        }
    }

    fn fetch_patient_dek(
        conn: &Connection,
        kp: &dyn KeyProvider,
        patient_id: &str,
    ) -> Result<Option<[u8; 32]>, StoreError> {
        let existing: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT wrapped_dek, shredded_at FROM patient_keys WHERE patient_id = ?1",
                params![patient_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        match existing {
            Some((_, Some(_))) => Err(StoreError::Backend(
                "Patient vault was crypto-shredded".to_string(),
            )),
            Some((Some(wrapped), None)) => kp
                .unwrap_dek(patient_id, &wrapped)
                .map(Some)
                .map_err(StoreError::Backend),
            _ => Ok(None),
        }
    }

    fn upsert_envelope_locked(
        conn: &Connection,
        dek: &[u8; 32],
        env: &StoredResourceEnvelope,
    ) -> Result<(), StoreError> {
        // Monotonic trust protection: lower-trust sources cannot overwrite higher-trust clinical rows
        let existing_tier: Option<String> = conn
            .query_row(
                "SELECT trust_tier FROM fhir_resources
                 WHERE patient_id = ?1 AND resource_type = ?2 AND resource_id = ?3",
                params![env.patient_id, env.resource_type, env.resource_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        if let Some(existing_s) = existing_tier
            && let Ok(parsed_existing) = serde_json::from_str::<TrustTier>(&existing_s)
            && Self::trust_tier_rank(env.trust_tier) < Self::trust_tier_rank(parsed_existing)
        {
            return Err(StoreError::Backend(format!(
                "Trust downgrade rejected: {:?} cannot overwrite {:?} on {}/{}",
                env.trust_tier, parsed_existing, env.resource_type, env.resource_id
            )));
        }

        let trust_s = serde_json::to_string(&env.trust_tier).unwrap();
        let tags_s = serde_json::to_string(&env.sensitivity_tags).unwrap();
        let plain_s = serde_json::to_string(&env.raw_json).unwrap();
        let aad = Self::envelope_aad(
            &env.patient_id,
            &env.resource_type,
            &env.resource_id,
            &env.version_id,
            &trust_s,
            &tags_s,
            env.is_part2_protected,
            &env.content_sha256,
        );
        let encrypted_s = EnvelopeCipher::encrypt_resource_json(dek, &aad, &plain_s)
            .map_err(StoreError::Backend)?;

        conn.execute(
            "INSERT INTO fhir_resources (
                patient_id, resource_type, resource_id, version_id, content_sha256,
                source_system, trust_tier, fetched_at, recorded_at, effective_time,
                sensitivity_tags, is_part2_protected, raw_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ON CONFLICT(patient_id, resource_type, resource_id) DO UPDATE SET
                version_id = excluded.version_id,
                content_sha256 = excluded.content_sha256,
                source_system = excluded.source_system,
                trust_tier = excluded.trust_tier,
                fetched_at = excluded.fetched_at,
                recorded_at = excluded.recorded_at,
                effective_time = excluded.effective_time,
                sensitivity_tags = excluded.sensitivity_tags,
                is_part2_protected = excluded.is_part2_protected,
                raw_json = excluded.raw_json",
            params![
                env.patient_id,
                env.resource_type,
                env.resource_id,
                env.version_id,
                env.content_sha256,
                env.source_system,
                trust_s,
                env.fetched_at.to_rfc3339(),
                env.recorded_at.to_rfc3339(),
                env.effective_time.map(|d| d.to_rfc3339()),
                tags_s,
                if env.is_part2_protected { 1 } else { 0 },
                encrypted_s,
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        conn.execute(
            "INSERT INTO fhir_resource_history (
                patient_id, resource_type, resource_id, version_id, content_sha256,
                source_system, trust_tier, fetched_at, recorded_at, effective_time,
                sensitivity_tags, is_part2_protected, raw_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                env.patient_id,
                env.resource_type,
                env.resource_id,
                env.version_id,
                env.content_sha256,
                env.source_system,
                trust_s,
                env.fetched_at.to_rfc3339(),
                env.recorded_at.to_rfc3339(),
                env.effective_time.map(|d| d.to_rfc3339()),
                tags_s,
                if env.is_part2_protected { 1 } else { 0 },
                encrypted_s,
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        Ok(())
    }

    pub fn upsert_envelope(&self, env: &StoredResourceEnvelope) -> Result<(), StoreError> {
        let kp = self.current_key_provider();
        let conn = self.lock_conn()?;
        let dek = Self::get_or_create_patient_dek(&conn, kp.as_ref(), &env.patient_id)?;
        Self::upsert_envelope_locked(&conn, &dek, env)
    }

    pub fn has_resource(
        &self,
        patient_id: &str,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.lock_conn()?;
        let exists: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = ?2 AND resource_id = ?3)",
                params![patient_id, resource_type, resource_id],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(exists != 0)
    }

    /// Writes clinician-entered envelopes + one zero-PHI audit row atomically. Returns audit_id.
    pub fn record_clinician_entries(
        &self,
        patient_id: &str,
        envelopes: &[StoredResourceEnvelope],
        clinician_id: &str,
        action: &str,
        now: DateTime<Utc>,
    ) -> Result<String, StoreError> {
        if envelopes.is_empty() || envelopes.iter().any(|env| env.patient_id != patient_id) {
            return Err(StoreError::Backend(
                "invalid clinician entry batch".to_string(),
            ));
        }

        let kp = self.current_key_provider();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let pat_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient'",
                params![patient_id],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        if pat_count == 0 {
            return Err(StoreError::PatientNotFound(patient_id.to_string()));
        }

        let dek = Self::fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
            .ok_or_else(|| StoreError::PatientNotFound(patient_id.to_string()))?;

        for env in envelopes {
            Self::upsert_envelope_locked(&tx, &dek, env)?;
        }

        let mut refs = Vec::with_capacity(1 + envelopes.len());
        refs.push(format!("Patient/{}", patient_id));
        for env in envelopes {
            refs.push(format!("{}/{}", env.resource_type, env.resource_id));
        }
        let mut content_hashes: Vec<&str> = envelopes
            .iter()
            .map(|e| e.content_sha256.as_str())
            .collect();
        content_hashes.sort_unstable();
        let payload = sha256_hex(content_hashes.join("\n").as_bytes());
        let audit_id = Self::append_audit_locked(
            &tx,
            &self.audit_hmac_key,
            patient_id,
            "clinician",
            clinician_id,
            action,
            refs,
            &payload,
            now,
        )?;
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(audit_id)
    }

    pub fn list_patients(&self) -> Result<Vec<PatientListEntry>, StoreError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT patient_id, COUNT(*) FROM fhir_resources GROUP BY patient_id ORDER BY patient_id",
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let mut list = Vec::new();
        for row in rows {
            let (pid, count) = row.map_err(|e| StoreError::Backend(e.to_string()))?;
            let is_shredded: Option<String> = conn
                .query_row(
                    "SELECT shredded_at FROM patient_keys WHERE patient_id = ?1",
                    params![pid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Backend(e.to_string()))?
                .flatten();
            if is_shredded.is_some() {
                continue;
            }
            let patient_json: Option<(String, String, String, String, bool, String, String)> = conn
                .query_row(
                    "SELECT resource_id, version_id, trust_tier, sensitivity_tags, is_part2_protected, content_sha256, raw_json
                     FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient' LIMIT 1",
                    params![pid],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get(3)?,
                            r.get::<_, i64>(4)? != 0,
                            r.get(5)?,
                            r.get(6)?,
                        ))
                    },
                )
                .optional()
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            let kp = self.current_key_provider();
            let dek_opt = Self::fetch_patient_dek(&conn, kp.as_ref(), &pid)
                .ok()
                .flatten();
            let display_name = patient_json
                .and_then(|(rid, vid, tier_s, tags_s, part2, sha, raw)| {
                    dek_opt.and_then(|dek| {
                        let aad = Self::envelope_aad(
                            &pid, "Patient", &rid, &vid, &tier_s, &tags_s, part2, &sha,
                        );
                        EnvelopeCipher::decrypt_resource_json(&dek, &aad, &raw).ok()
                    })
                })
                .and_then(|s| serde_json::from_str::<Value>(&s).ok())
                .and_then(|v| {
                    v.get("name")?
                        .as_array()?
                        .first()?
                        .get("text")?
                        .as_str()
                        .map(|s| s.to_string())
                })
                .unwrap_or_else(|| pid.clone());
            list.push(PatientListEntry {
                patient_id: pid,
                display_name,
                resource_count: count,
            });
        }
        Ok(list)
    }

    pub fn import_fhir_bundle(
        &self,
        patient_id: &str,
        bundle: &Value,
        source_system: &str,
        trust_tier: TrustTier,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError> {
        let entries = bundle
            .get("entry")
            .and_then(|e| e.as_array())
            .ok_or_else(|| StoreError::Backend("FHIR Bundle missing entry[]".to_string()))?;

        let expected_ref = format!("Patient/{}", patient_id);
        let mut envelopes = Vec::new();
        for entry in entries {
            let Some(res) = entry.get("resource") else {
                continue;
            };
            let rtype = res
                .get("resourceType")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            if rtype != "Patient" {
                let subj_ref = res
                    .pointer("/subject/reference")
                    .or_else(|| res.pointer("/patient/reference"))
                    .and_then(|v| v.as_str());
                if let Some(sref) = subj_ref
                    && sref != expected_ref
                {
                    return Err(StoreError::Backend(format!(
                        "Cross-patient resource reference '{}' rejected for patient '{}'",
                        sref, patient_id
                    )));
                }
            }
            let eff = extract_fhir_effective_time(res);
            let env = StoredResourceEnvelope::new(
                patient_id,
                source_system,
                trust_tier,
                "v1",
                now,
                eff,
                res.clone(),
            )
            .map_err(StoreError::Backend)?;
            envelopes.push(env);
        }

        let kp = self.current_key_provider();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let dek = Self::get_or_create_patient_dek(&tx, kp.as_ref(), patient_id)?;
        for env in &envelopes {
            Self::upsert_envelope_locked(&tx, &dek, env)?;
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(envelopes.len())
    }

    // ---- Consent Grant Management ----

    pub fn save_consent_grant(&self, grant: &ConsentGrant) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let json_s = serde_json::to_string(grant).unwrap();
        conn.execute(
            "INSERT INTO consent_grants (grant_id, patient_id, token_sha256, grant_json, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(grant_id) DO UPDATE SET
               grant_json = excluded.grant_json,
               revoked_at = excluded.revoked_at",
            params![
                grant.grant_id,
                grant.patient_id,
                grant.token_sha256,
                json_s,
                grant.revoked_at.map(|d| d.to_rfc3339())
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn list_grants_for_patient(
        &self,
        patient_id: &str,
    ) -> Result<Vec<ConsentGrant>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT grant_json FROM consent_grants WHERE patient_id = ?1 ORDER BY rowid DESC",
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map(params![patient_id], |r| r.get::<_, String>(0))
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let s = row.map_err(|e| StoreError::Backend(e.to_string()))?;
            if let Ok(g) = serde_json::from_str::<ConsentGrant>(&s) {
                out.push(g);
            }
        }
        Ok(out)
    }

    pub fn lookup_active_grant_by_token(
        &self,
        raw_bearer: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsentGrant>, StoreError> {
        let token_hash = sha256_hex(raw_bearer.as_bytes());
        let conn = self.conn.lock().unwrap();
        let grant_s: Option<String> = conn
            .query_row(
                "SELECT g.grant_json
                 FROM consent_grants g
                 LEFT JOIN patient_keys k ON g.patient_id = k.patient_id
                 WHERE g.token_sha256 = ?1
                   AND g.revoked_at IS NULL
                   AND k.shredded_at IS NULL",
                params![token_hash],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some(s) = grant_s else {
            return Ok(None);
        };
        let grant: ConsentGrant =
            serde_json::from_str(&s).map_err(|e| StoreError::Backend(e.to_string()))?;
        if grant.is_active(now) {
            Ok(Some(grant))
        } else {
            Ok(None)
        }
    }

    pub fn revoke_grant(
        &self,
        patient_id: &str,
        grant_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let grant_s: Option<String> = conn
            .query_row(
                "SELECT grant_json FROM consent_grants WHERE grant_id = ?1 AND patient_id = ?2",
                params![grant_id, patient_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some(s) = grant_s else {
            return Ok(false);
        };
        let mut grant: ConsentGrant =
            serde_json::from_str(&s).map_err(|e| StoreError::Backend(e.to_string()))?;
        grant.revoked_at = Some(now);
        let updated = serde_json::to_string(&grant).unwrap();
        conn.execute(
            "UPDATE consent_grants SET grant_json = ?1, revoked_at = ?2 WHERE grant_id = ?3",
            params![updated, now.to_rfc3339(), grant_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(true)
    }

    // ---- Proposals ----

    pub fn save_proposal(&self, proposal: &ClinicalProposal) -> Result<(), StoreError> {
        let kp = self.current_key_provider();
        let conn = self.lock_conn()?;
        let dek = Self::get_or_create_patient_dek(&conn, kp.as_ref(), &proposal.patient_id)?;
        let json_s = serde_json::to_string(proposal).unwrap();
        let aad = format!("{}|Proposal|{}", proposal.patient_id, proposal.proposal_id);
        let enc_json = EnvelopeCipher::encrypt_resource_json(&dek, &aad, &json_s)
            .map_err(StoreError::Backend)?;
        let status_s = serde_json::to_string(&proposal.status).unwrap();
        conn.execute(
            "INSERT INTO proposals (proposal_id, patient_id, status, proposal_json)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(proposal_id) DO UPDATE SET
               status = excluded.status,
               proposal_json = excluded.proposal_json",
            params![
                proposal.proposal_id,
                proposal.patient_id,
                status_s,
                enc_json
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn get_proposal(&self, proposal_id: &str) -> Result<Option<ClinicalProposal>, StoreError> {
        let conn = self.lock_conn()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT patient_id, proposal_json FROM proposals WHERE proposal_id = ?1",
                params![proposal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((pid, enc_s)) = row else {
            return Ok(None);
        };
        let kp = self.current_key_provider();
        let Some(dek) = Self::fetch_patient_dek(&conn, kp.as_ref(), &pid)? else {
            return Err(StoreError::Backend(
                "Missing patient DEK for proposal".to_string(),
            ));
        };
        let aad = format!("{}|Proposal|{}", pid, proposal_id);
        let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
            .map_err(StoreError::Backend)?;
        Ok(Some(
            serde_json::from_str(&plain_s).map_err(|e| StoreError::Backend(e.to_string()))?,
        ))
    }

    pub fn list_proposals_for_patient(
        &self,
        patient_id: &str,
    ) -> Result<Vec<ClinicalProposal>, StoreError> {
        let kp = self.current_key_provider();
        let conn = self.lock_conn()?;
        let dek_opt = Self::fetch_patient_dek(&conn, kp.as_ref(), patient_id)?;
        let mut stmt = conn
            .prepare("SELECT proposal_id, proposal_json FROM proposals WHERE patient_id = ?1 ORDER BY rowid DESC")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map(params![patient_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (prop_id, enc_s) = row.map_err(|e| StoreError::Backend(e.to_string()))?;
            let Some(ref dek) = dek_opt else {
                return Err(StoreError::Backend(
                    "Missing patient DEK for proposals".to_string(),
                ));
            };
            let aad = format!("{}|Proposal|{}", patient_id, prop_id);
            let plain_s = EnvelopeCipher::decrypt_resource_json(dek, &aad, &enc_s)
                .map_err(StoreError::Backend)?;
            let p: ClinicalProposal =
                serde_json::from_str(&plain_s).map_err(|e| StoreError::Backend(e.to_string()))?;
            out.push(p);
        }
        Ok(out)
    }

    pub fn reject_proposal(
        &self,
        proposal_id: &str,
        clinician_id: &str,
        clinician_name: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<ClinicalProposal, GateError> {
        let reason = normalize_rejection_reason(reason).ok_or_else(|| {
            GateError::Storage("rejection reason must be 8-500 characters".to_string())
        })?;
        let kp = self.current_key_provider();
        let mut conn = self
            .lock_conn()
            .map_err(|e| GateError::Storage(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| GateError::Storage(e.to_string()))?;

        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT patient_id, proposal_json FROM proposals WHERE proposal_id = ?1",
                params![proposal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| GateError::Storage(e.to_string()))?;
        let Some((patient_id, enc_s)) = row else {
            return Err(GateError::ProposalNotFound(proposal_id.to_string()));
        };

        let dek = Self::fetch_patient_dek(&tx, kp.as_ref(), &patient_id)
            .map_err(|e| GateError::Storage(e.to_string()))?
            .ok_or_else(|| GateError::Storage("Missing patient DEK for proposal".to_string()))?;
        let aad = format!("{}|Proposal|{}", patient_id, proposal_id);
        let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
            .map_err(GateError::Storage)?;
        let mut stored: ClinicalProposal =
            serde_json::from_str(&plain_s).map_err(|e| GateError::Storage(e.to_string()))?;

        if stored.status != ProposalStatus::PendingReview {
            return Err(GateError::AlreadyFinalized);
        }
        let has_remote_claim: Option<String> = tx
            .query_row(
                "SELECT status FROM remote_commit_claims WHERE proposal_id = ?1",
                params![proposal_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| GateError::Storage(e.to_string()))?;
        if has_remote_claim.is_some() {
            return Err(GateError::AlreadyFinalized);
        }

        stored.status = ProposalStatus::Rejected;
        stored.rejected_by_clinician_id = Some(clinician_id.to_string());
        stored.rejected_by_name = Some(clinician_name.to_string());
        stored.rejected_at = Some(now);
        stored.rejection_reason = Some(reason.clone());

        let updated_json =
            serde_json::to_string(&stored).map_err(|e| GateError::Storage(e.to_string()))?;
        let enc_updated = EnvelopeCipher::encrypt_resource_json(&dek, &aad, &updated_json)
            .map_err(GateError::Storage)?;
        let status_s = serde_json::to_string(&ProposalStatus::Rejected).unwrap();
        tx.execute(
            "UPDATE proposals SET status = ?1, proposal_json = ?2 WHERE proposal_id = ?3",
            params![status_s, enc_updated, proposal_id],
        )
        .map_err(|e| GateError::Storage(e.to_string()))?;

        let audit_payload = sha256_hex(
            format!(
                "proposal-reject|{}|{}",
                stored.payload_sha256,
                sha256_hex(reason.as_bytes())
            )
            .as_bytes(),
        );
        Self::append_audit_locked(
            &tx,
            &self.audit_hmac_key,
            &patient_id,
            "clinician",
            clinician_id,
            "CLINICAL_PROPOSAL_REJECTED",
            vec![format!("Proposal/{}", proposal_id)],
            &audit_payload,
            now,
        )
        .map_err(|e| GateError::Storage(e.to_string()))?;

        tx.commit().map_err(|e| GateError::Storage(e.to_string()))?;
        Ok(stored)
    }

    // ---- Doctor Share Links (POST-only passcode redemption) ----

    pub fn create_share_link(
        &self,
        patient_id: &str,
        passcode: &str,
        include_sensitive: bool,
        include_unstructured_notes: bool,
        now: DateTime<Utc>,
        ttl_hours: i64,
    ) -> Result<ShareLinkRecord, StoreError> {
        if !(1..=720).contains(&ttl_hours) {
            return Err(StoreError::Backend(
                "Share link ttl_hours must be between 1 and 720".to_string(),
            ));
        }
        let salt = Uuid::new_v4().simple().to_string();
        let stored_hash = format!("{}:{}", salt, derive_passcode_hash(&salt, passcode));
        let rec = ShareLinkRecord {
            share_id: format!("shl-{}", Uuid::new_v4()),
            patient_id: patient_id.to_string(),
            passcode_sha256: stored_hash,
            include_sensitive,
            include_unstructured_notes,
            created_at: now,
            expires_at: now + chrono::Duration::hours(ttl_hours),
            revoked_at: None,
        };
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO share_links (
                share_id, patient_id, passcode_sha256, include_sensitive,
                include_unstructured_notes, created_at, expires_at, revoked_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
            params![
                rec.share_id,
                rec.patient_id,
                rec.passcode_sha256,
                if rec.include_sensitive { 1 } else { 0 },
                if rec.include_unstructured_notes { 1 } else { 0 },
                rec.created_at.to_rfc3339(),
                rec.expires_at.to_rfc3339(),
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(rec)
    }

    pub fn get_share_link_meta(
        &self,
        share_id: &str,
    ) -> Result<Option<ShareLinkRecord>, StoreError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT share_id, patient_id, passcode_sha256, include_sensitive,
                        include_unstructured_notes, created_at, expires_at, revoked_at
                 FROM share_links WHERE share_id = ?1",
                params![share_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)? != 0,
                        r.get::<_, i64>(4)? != 0,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((id, pid, pass, sens, unst, cr, ex, rev)) = row else {
            return Ok(None);
        };
        Ok(Some(ShareLinkRecord {
            share_id: id,
            patient_id: pid,
            passcode_sha256: pass,
            include_sensitive: sens,
            include_unstructured_notes: unst,
            created_at: Self::parse_rfc3339(&cr, "share_links.created_at")?,
            expires_at: Self::parse_rfc3339(&ex, "share_links.expires_at")?,
            revoked_at: rev
                .as_deref()
                .map(|s| Self::parse_rfc3339(s, "share_links.revoked_at"))
                .transpose()?,
        }))
    }

    pub fn redeem_share_link(
        &self,
        share_id: &str,
        passcode: &str,
        clinician_name: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ShareSession>, StoreError> {
        let Some(rec) = self.get_share_link_meta(share_id)? else {
            return Ok(None);
        };
        if rec.revoked_at.is_some() || now >= rec.expires_at {
            return Ok(None);
        }
        let target_key = format!("share:{}", share_id);
        {
            let conn = self.lock_conn()?;
            if Self::is_auth_locked_locked(&conn, &target_key, now)? {
                return Ok(None);
            }
            let valid = if let Some((salt, expected)) = rec.passcode_sha256.split_once(':') {
                let cand = derive_passcode_hash(salt, passcode);
                ct_eq(cand.as_bytes(), expected.as_bytes())
            } else {
                let cand = sha256_hex(passcode.as_bytes());
                ct_eq(cand.as_bytes(), rec.passcode_sha256.as_bytes())
            };
            if !valid {
                Self::record_auth_failure_locked(&conn, &target_key, now)?;
                return Ok(None);
            }
            Self::clear_auth_failures_locked(&conn, &target_key)?;
        }

        let token = format!("shsess-{}", Uuid::new_v4());
        let token_hash = sha256_hex(token.as_bytes());
        let session = ShareSession {
            session_token: token,
            share_id: rec.share_id,
            patient_id: rec.patient_id,
            clinician_name: clinician_name.to_string(),
            include_sensitive: rec.include_sensitive,
            include_unstructured_notes: rec.include_unstructured_notes,
            expires_at: rec.expires_at,
        };
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO share_sessions (
                token_sha256, share_id, patient_id, clinician_name,
                include_sensitive, include_unstructured_notes, expires_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                token_hash,
                session.share_id,
                session.patient_id,
                session.clinician_name,
                if session.include_sensitive { 1 } else { 0 },
                if session.include_unstructured_notes {
                    1
                } else {
                    0
                },
                session.expires_at.to_rfc3339(),
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Some(session))
    }

    pub fn revoke_share_link(
        &self,
        patient_id: &str,
        share_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let updated = tx
            .execute(
                "UPDATE share_links SET revoked_at = ?1 WHERE share_id = ?2 AND patient_id = ?3 AND revoked_at IS NULL",
                params![now.to_rfc3339(), share_id, patient_id],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM share_sessions WHERE share_id = ?1 AND patient_id = ?2",
            params![share_id, patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(updated > 0)
    }

    pub fn lookup_share_session(
        &self,
        raw_token: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ShareSession>, StoreError> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT s.share_id, s.patient_id, s.clinician_name, s.include_sensitive,
                        s.include_unstructured_notes, s.expires_at
                 FROM share_sessions s
                 INNER JOIN share_links l ON s.share_id = l.share_id
                 WHERE s.token_sha256 = ?1 AND l.revoked_at IS NULL",
                params![token_hash],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)? != 0,
                        r.get::<_, i64>(4)? != 0,
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((sid, pid, cname, sens, unst, ex)) = row else {
            return Ok(None);
        };
        let exp = Self::parse_rfc3339(&ex, "share_sessions.expires_at")?;
        if now >= exp {
            return Ok(None);
        }
        Ok(Some(ShareSession {
            session_token: raw_token.to_string(),
            share_id: sid,
            patient_id: pid,
            clinician_name: cname,
            include_sensitive: sens,
            include_unstructured_notes: unst,
            expires_at: exp,
        }))
    }

    // ---- Signed Hash-Chained Audit Log (Zero Raw PHI) ----

    #[allow(clippy::too_many_arguments)]
    pub fn append_audit_event(
        &self,
        patient_id: &str,
        actor_kind: &str,
        actor_id: &str,
        action: &str,
        resource_refs: Vec<String>,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<String, StoreError> {
        let conn = self.conn.lock().unwrap();
        Self::append_audit_locked(
            &conn,
            &self.audit_hmac_key,
            patient_id,
            actor_kind,
            actor_id,
            action,
            resource_refs,
            payload_sha256,
            now,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_audit_locked(
        conn: &Connection,
        hmac_key: &[u8],
        patient_id: &str,
        actor_kind: &str,
        actor_id: &str,
        action: &str,
        resource_refs: Vec<String>,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<String, StoreError> {
        let prev_hash: String = conn
            .query_row(
                "SELECT entry_hmac FROM audit_events ORDER BY seq_id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?
            .unwrap_or_else(|| "GENESIS".to_string());

        let audit_id = format!("aud-{}", Uuid::new_v4());
        let refs_json = serde_json::to_string(&resource_refs).unwrap();
        let created_s = now.to_rfc3339();
        let entry_hmac = compute_audit_hmac(
            hmac_key,
            &audit_id,
            patient_id,
            actor_kind,
            actor_id,
            action,
            &refs_json,
            payload_sha256,
            &prev_hash,
            &created_s,
        );

        conn.execute(
            "INSERT INTO audit_events (
                audit_id, patient_id, actor_kind, actor_id, action,
                resource_refs, payload_sha256, prev_hash, entry_hmac, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                audit_id,
                patient_id,
                actor_kind,
                actor_id,
                action,
                refs_json,
                payload_sha256,
                prev_hash,
                entry_hmac,
                created_s,
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        Ok(audit_id)
    }

    pub fn list_audit_events(&self, patient_id: &str) -> Result<Vec<AuditEventRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT seq_id, audit_id, patient_id, actor_kind, actor_id, action,
                        resource_refs, payload_sha256, prev_hash, entry_hmac, created_at
                 FROM audit_events WHERE patient_id = ?1 ORDER BY seq_id DESC",
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map(params![patient_id], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                ))
            })
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let mut out = Vec::new();
        for row in rows {
            let (seq_id, audit_id, pid, ak, aid, act, refs_s, psha, prev, hmac_s, cr) =
                row.map_err(|e| StoreError::Backend(e.to_string()))?;
            let refs: Vec<String> = serde_json::from_str(&refs_s).unwrap_or_default();
            out.push(AuditEventRecord {
                seq_id,
                audit_id,
                patient_id: pid,
                actor_kind: ak,
                actor_id: aid,
                action: act,
                resource_refs: refs,
                payload_sha256: psha,
                prev_hash: prev,
                entry_hmac: hmac_s,
                created_at: Self::parse_rfc3339(&cr, "audit_events.created_at")?,
            });
        }
        Ok(out)
    }

    /// Verifies the entire HMAC-signed hash chain across `audit_events`.
    pub fn verify_audit_chain(&self) -> Result<usize, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT audit_id, patient_id, actor_kind, actor_id, action,
                        resource_refs, payload_sha256, prev_hash, entry_hmac, created_at
                 FROM audit_events ORDER BY seq_id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })
            .map_err(|e| e.to_string())?;

        let mut expected_prev = "GENESIS".to_string();
        let mut count = 0usize;
        for row in rows {
            let (audit_id, pid, ak, aid, act, refs_s, psha, prev, hmac_s, cr) =
                row.map_err(|e| e.to_string())?;
            if prev != expected_prev {
                return Err(format!(
                    "Audit chain broken at {}: expected prev_hash {}, got {}",
                    audit_id, expected_prev, prev
                ));
            }
            let expected_hmac = compute_audit_hmac(
                &self.audit_hmac_key,
                &audit_id,
                &pid,
                &ak,
                &aid,
                &act,
                &refs_s,
                &psha,
                &prev,
                &cr,
            );
            if expected_hmac != hmac_s {
                return Err(format!("Audit HMAC tamper detected on {}", audit_id));
            }
            expected_prev = hmac_s;
            count += 1;
        }
        Ok(count)
    }

    /// Test/eval helper to simulate direct DB tampering for Gate 2 verification.
    pub fn tamper_latest_audit_for_test(&self) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE audit_events SET action = 'TAMPERED_ACTION' WHERE seq_id = (SELECT MAX(seq_id) FROM audit_events)",
            [],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Test/eval helper to inspect raw stored `raw_json` column (verifying AES-256-GCM ciphertext).
    pub fn raw_stored_json_for_test(&self, patient_id: &str) -> Result<Vec<String>, String> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT raw_json FROM fhir_resources WHERE patient_id = ?1")
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![patient_id], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    /// Test/eval helper to corrupt one encrypted resource ciphertext to verify AEAD tamper fail-closed.
    pub fn corrupt_ciphertext_for_test(&self, patient_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE fhir_resources SET raw_json = 'enc:v1:AAAAAAAAAAAAAAAA:AAAA' WHERE patient_id = ?1 AND resource_type = 'Patient'",
            params![patient_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Test/eval helper to strip plaintext `sensitivity_tags` / `is_part2_protected` in SQLite to verify AEAD AAD tamper detection.
    pub fn tamper_sensitivity_tags_for_test(&self, patient_id: &str) -> Result<(), String> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE fhir_resources SET sensitivity_tags = '[]', is_part2_protected = 0 WHERE patient_id = ?1",
            params![patient_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Test/eval helper returning residual row counts across vault & OAuth tables for a patient.
    pub fn count_patient_residual_rows_for_test(&self, patient_id: &str) -> Result<i64, String> {
        let conn = self.conn.lock().unwrap();
        let total: i64 = conn
            .query_row(
                "SELECT
                    (SELECT COUNT(*) FROM fhir_resources WHERE patient_id = ?1)
                  + (SELECT COUNT(*) FROM fhir_resource_history WHERE patient_id = ?1)
                  + (SELECT COUNT(*) FROM proposals WHERE patient_id = ?1)
                  + (SELECT COUNT(*) FROM consent_grants WHERE patient_id = ?1)
                  + (SELECT COUNT(*) FROM share_links WHERE patient_id = ?1)
                  + (SELECT COUNT(*) FROM oauth_auth_codes WHERE json_extract(record_json, '$.patient_id') = ?1)
                  + (SELECT COUNT(*) FROM inbasket_items WHERE patient_id = ?1)",
                params![patient_id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        Ok(total)
    }

    /// Crypto-shreds a patient's DEK (Right to Delete) and purges plaintext metadata + tokens while preserving the zero-PHI HMAC audit chain.
    pub fn shred_patient_vault(
        &self,
        patient_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let exists: i64 = tx
            .query_row(
                "SELECT (EXISTS(SELECT 1 FROM patient_keys WHERE patient_id = ?1)
                         OR EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1)
                         OR EXISTS(SELECT 1 FROM proposals WHERE patient_id = ?1)
                         OR EXISTS(SELECT 1 FROM consent_grants WHERE patient_id = ?1)
                         OR EXISTS(SELECT 1 FROM inbasket_items WHERE patient_id = ?1))",
                params![patient_id],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        if exists == 0 {
            return Err(StoreError::PatientNotFound(patient_id.to_string()));
        }
        tx.execute(
            "INSERT INTO patient_keys (patient_id, wrapped_dek, shredded_at)
             VALUES (?1, NULL, ?2)
             ON CONFLICT(patient_id) DO UPDATE SET
               wrapped_dek = NULL,
               shredded_at = excluded.shredded_at",
            params![patient_id, now.to_rfc3339()],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM fhir_resources WHERE patient_id = ?1",
            params![patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM fhir_resource_history WHERE patient_id = ?1",
            params![patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM remote_commit_claims WHERE proposal_id IN (SELECT proposal_id FROM proposals WHERE patient_id = ?1)",
            params![patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM proposals WHERE patient_id = ?1",
            params![patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM consent_grants WHERE patient_id = ?1",
            params![patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM share_links WHERE patient_id = ?1",
            params![patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM share_sessions WHERE patient_id = ?1",
            params![patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM oauth_auth_codes WHERE json_extract(record_json, '$.patient_id') = ?1",
            params![patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM inbasket_items WHERE patient_id = ?1",
            params![patient_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        Self::append_audit_locked(
            &tx,
            &self.audit_hmac_key,
            patient_id,
            "patient_owner",
            patient_id,
            "VAULT_CRYPTO_SHREDDED",
            vec![format!("Patient/{}", patient_id)],
            &sha256_hex(patient_id.as_bytes()),
            now,
        )?;
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn is_patient_shredded(&self, patient_id: &str) -> Result<bool, StoreError> {
        let conn = self.lock_conn()?;
        let shredded: Option<Option<String>> = conn
            .query_row(
                "SELECT shredded_at FROM patient_keys WHERE patient_id = ?1",
                params![patient_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(shredded.flatten().is_some())
    }

    /// Exports a signed external anchor for the current head of the audit chain.
    pub fn export_audit_anchor(&self, now: DateTime<Utc>) -> Result<AuditHeadAnchor, StoreError> {
        let chain_length = self.verify_audit_chain().map_err(StoreError::Backend)?;
        let conn = self.conn.lock().unwrap();
        let row: Option<(i64, String, String)> = conn
            .query_row(
                "SELECT seq_id, audit_id, entry_hmac FROM audit_events ORDER BY seq_id DESC LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let (seq_id, latest_audit_id, chain_head_hmac) =
            row.unwrap_or((0, "NONE".to_string(), "GENESIS".to_string()));
        let anchored_s = now.to_rfc3339();
        let mut mac = HmacSha256::new_from_slice(&self.audit_hmac_key).expect("HMAC key valid");
        mac.update(
            format!(
                "ANCHOR|{}|{}|{}|{}|{}",
                seq_id, latest_audit_id, chain_head_hmac, chain_length, anchored_s
            )
            .as_bytes(),
        );
        let anchor_signature = hex::encode(mac.finalize().into_bytes());
        Ok(AuditHeadAnchor {
            seq_id,
            latest_audit_id,
            chain_head_hmac,
            chain_length,
            anchored_at: now,
            anchor_signature,
        })
    }

    /// Bi-temporal point-in-time query: reconstructs patient envelopes as of `as_of`.
    pub fn fetch_envelopes_as_of(
        &self,
        patient_id: &str,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        let kp = self.current_key_provider();
        let conn = self.conn.lock().unwrap();
        let dek = Self::fetch_patient_dek(&conn, kp.as_ref(), patient_id)?;
        let as_of_s = as_of.to_rfc3339();
        let mut stmt = conn
            .prepare(
                "SELECT h.patient_id, h.resource_type, h.resource_id, h.version_id, h.content_sha256,
                        h.source_system, h.trust_tier, h.fetched_at, h.recorded_at, h.effective_time,
                        h.sensitivity_tags, h.is_part2_protected, h.raw_json
                 FROM fhir_resource_history h
                 INNER JOIN (
                     SELECT resource_type, resource_id, MAX(history_id) AS max_hid
                     FROM fhir_resource_history
                     WHERE patient_id = ?1 AND recorded_at <= ?2
                     GROUP BY resource_type, resource_id
                 ) latest ON h.history_id = latest.max_hid",
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let rows = stmt
            .query_map(params![patient_id, as_of_s], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, i64>(11)? != 0,
                    r.get::<_, String>(12)?,
                ))
            })
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        Self::decode_envelope_rows(rows, dek)
    }

    // ---- OAuth 2.1 PKCE Auth Codes ----

    pub fn save_pkce_code(&self, rec: &PkceAuthCodeRecord) -> Result<(), StoreError> {
        let conn = self.lock_conn()?;
        let shredded: Option<Option<String>> = conn
            .query_row(
                "SELECT shredded_at FROM patient_keys WHERE patient_id = ?1",
                params![rec.patient_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        if shredded.flatten().is_some() {
            return Err(StoreError::Backend(
                "Patient vault was crypto-shredded".to_string(),
            ));
        }
        conn.execute(
            "INSERT INTO oauth_auth_codes (code, record_json, used_at) VALUES (?1, ?2, NULL)",
            params![rec.code, serde_json::to_string(rec).unwrap()],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn consume_pkce_code(
        &self,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PkceAuthCodeRecord>, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let row: Option<(String, Option<String>)> = tx
            .query_row(
                "SELECT record_json, used_at FROM oauth_auth_codes WHERE code = ?1",
                params![code],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((rec_s, used_at)) = row else {
            return Ok(None);
        };
        if used_at.is_some() {
            return Ok(None);
        }
        let mut rec: PkceAuthCodeRecord =
            serde_json::from_str(&rec_s).map_err(|e| StoreError::Backend(e.to_string()))?;
        let shredded: Option<Option<String>> = tx
            .query_row(
                "SELECT shredded_at FROM patient_keys WHERE patient_id = ?1",
                params![rec.patient_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        if shredded.flatten().is_some() || now >= rec.expires_at {
            return Ok(None);
        }
        rec.used_at = Some(now);
        tx.execute(
            "UPDATE oauth_auth_codes SET used_at = ?1 WHERE code = ?2 AND used_at IS NULL",
            params![now.to_rfc3339(), code],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Some(rec))
    }

    // ---- SMART on FHIR Single-Use PKCE Launch States ----

    pub fn save_smart_launch_state(&self, rec: &SmartLaunchStateRecord) -> Result<(), StoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO smart_launch_states (
                state, iss, token_endpoint, client_id, redirect_uri,
                code_verifier, clinician_id, created_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                rec.state,
                rec.iss,
                rec.token_endpoint,
                rec.client_id,
                rec.redirect_uri,
                rec.code_verifier,
                rec.clinician_id,
                rec.created_at.to_rfc3339(),
                rec.expires_at.to_rfc3339(),
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn consume_smart_launch_state(
        &self,
        state: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<SmartLaunchStateRecord>, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let row: Option<SmartStateRow> = tx
            .query_row(
                "SELECT iss, token_endpoint, client_id, redirect_uri, code_verifier,
                        clinician_id, created_at, expires_at
                 FROM smart_launch_states WHERE state = ?1",
                params![state],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                        r.get(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "DELETE FROM smart_launch_states WHERE state = ?1",
            params![state],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((iss, token_endpoint, client_id, redirect_uri, verifier, cid, created_s, exp_s)) =
            row
        else {
            return Ok(None);
        };
        let created_at = Self::parse_rfc3339(&created_s, "smart_launch_states.created_at")?;
        let expires_at = Self::parse_rfc3339(&exp_s, "smart_launch_states.expires_at")?;
        if now >= expires_at {
            return Ok(None);
        }
        Ok(Some(SmartLaunchStateRecord {
            state: state.to_string(),
            iss,
            token_endpoint,
            client_id,
            redirect_uri,
            code_verifier: verifier,
            clinician_id: cid,
            created_at,
            expires_at,
        }))
    }

    // ---- Cryptographic Step-Up Override Challenges ----

    pub fn create_step_up_challenge(
        &self,
        clinician_id: &str,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<StepUpChallengeRecord, StoreError> {
        let rec = StepUpChallengeRecord {
            challenge_id: format!("sup-{}", Uuid::new_v4()),
            clinician_id: clinician_id.to_string(),
            proposal_id: proposal_id.to_string(),
            payload_sha256: payload_sha256.to_string(),
            nonce: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            expires_at: now + chrono::Duration::minutes(5),
        };
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO step_up_challenges (
                challenge_id, clinician_id, proposal_id, payload_sha256,
                nonce, verified_token_sha256, expires_at, consumed_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, NULL)",
            params![
                rec.challenge_id,
                rec.clinician_id,
                rec.proposal_id,
                rec.payload_sha256,
                rec.nonce,
                rec.expires_at.to_rfc3339(),
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(rec)
    }

    pub fn verify_step_up_challenge(
        &self,
        challenge_id: &str,
        clinician_id: &str,
        nonce: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(String, DateTime<Utc>)>, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let row: Option<StepUpVerifyRow> = tx
            .query_row(
                "SELECT clinician_id, nonce, verified_token_sha256, expires_at, consumed_at
                 FROM step_up_challenges WHERE challenge_id = ?1",
                params![challenge_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((cid, expected_nonce, existing_tok, exp_s, consumed_at)) = row else {
            return Ok(None);
        };
        let expires_at = Self::parse_rfc3339(&exp_s, "step_up_challenges.expires_at")?;
        if cid != clinician_id
            || !ct_eq(nonce.trim().as_bytes(), expected_nonce.as_bytes())
            || existing_tok.is_some()
            || consumed_at.is_some()
            || now >= expires_at
        {
            return Ok(None);
        }
        let raw_token = format!("nx_stepup_{}", Uuid::new_v4().simple());
        let tok_hash = sha256_hex(raw_token.as_bytes());
        tx.execute(
            "UPDATE step_up_challenges SET verified_token_sha256 = ?1 WHERE challenge_id = ?2",
            params![tok_hash, challenge_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Some((raw_token, expires_at)))
    }

    pub fn consume_step_up_token(
        &self,
        raw_token: &str,
        clinician_id: &str,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let tok_hash = sha256_hex(raw_token.trim().as_bytes());
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let row: Option<StepUpConsumeRow> = tx
            .query_row(
                "SELECT challenge_id, clinician_id, proposal_id, payload_sha256, expires_at, consumed_at
                 FROM step_up_challenges WHERE verified_token_sha256 = ?1",
                params![tok_hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((cid_row, cid, pid, psha, exp_s, consumed_at)) = row else {
            return Ok(false);
        };
        let expires_at = Self::parse_rfc3339(&exp_s, "step_up_challenges.expires_at")?;
        if cid != clinician_id
            || pid != proposal_id
            || psha != payload_sha256
            || consumed_at.is_some()
            || now >= expires_at
        {
            return Ok(false);
        }
        tx.execute(
            "UPDATE step_up_challenges SET consumed_at = ?1 WHERE challenge_id = ?2 AND consumed_at IS NULL",
            params![now.to_rfc3339(), cid_row],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(true)
    }

    // ---- Atomic Remote Commit Claims (Prevents Double-Submit TOCTOU) ----

    pub fn claim_proposal_for_remote_commit(
        &self,
        proposal_id: &str,
        intent_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT patient_id, status FROM proposals WHERE proposal_id = ?1",
                params![proposal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((_, status_s)) = row else {
            return Ok(false);
        };
        if status_s != serde_json::to_string(&ProposalStatus::PendingReview).unwrap() {
            return Ok(false);
        }
        let inserted = tx
            .execute(
                "INSERT OR IGNORE INTO remote_commit_claims (proposal_id, intent_id, status, created_at)
                 VALUES (?1, ?2, 'IN_FLIGHT', ?3)",
                params![proposal_id, intent_id, now.to_rfc3339()],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(inserted == 1)
    }

    pub fn release_remote_commit_claim(&self, proposal_id: &str) -> Result<(), StoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM remote_commit_claims WHERE proposal_id = ?1 AND status = 'IN_FLIGHT'",
            params![proposal_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn finalize_remote_commit_claim(
        &self,
        proposal_id: &str,
        claim_status: &str,
    ) -> Result<(), StoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "UPDATE remote_commit_claims SET status = ?1 WHERE proposal_id = ?2",
            params![claim_status, proposal_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    // ---- Commit Intents (Outbox Saga for Remote EHRs) ----

    pub fn record_commit_intent(
        &self,
        intent_id: &str,
        proposal_id: &str,
        vendor: &str,
        status: &str,
        external_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO commit_intents (intent_id, proposal_id, vendor, status, external_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
             ON CONFLICT(intent_id) DO UPDATE SET
               status = excluded.status,
               external_id = excluded.external_id,
               updated_at = excluded.updated_at",
            params![
                intent_id,
                proposal_id,
                vendor,
                status,
                external_id,
                now.to_rfc3339()
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    // ---- Idempotent Single-Use eRx Transmission Lock ----

    pub fn claim_erx_transmission(
        &self,
        proposal_id: &str,
        pharmacy_ncpdp: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let conn = self.lock_conn()?;
        let affected = conn
            .execute(
                "INSERT OR IGNORE INTO erx_transmissions (
                    proposal_id, external_rx_id, pharmacy_ncpdp, status, transmitted_at
                 ) VALUES (?1, 'PENDING', ?2, 'IN_FLIGHT', ?3)",
                params![proposal_id, pharmacy_ncpdp, now.to_rfc3339()],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(affected == 1)
    }

    pub fn finalize_erx_transmission(
        &self,
        proposal_id: &str,
        external_rx_id: &str,
        status: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        tx.execute(
            "UPDATE erx_transmissions SET external_rx_id = ?1, status = ?2, transmitted_at = ?3
             WHERE proposal_id = ?4",
            params![external_rx_id, status, now.to_rfc3339(), proposal_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        // Promote committed MedicationRequest from "draft" -> "active" so live DDI checks see transmitted meds.
        let prop_row: Option<(String, String)> = tx
            .query_row(
                "SELECT patient_id, proposal_json FROM proposals WHERE proposal_id = ?1",
                params![proposal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let kp = self.current_key_provider();
        if let Some((pid, enc_prop)) = prop_row
            && let Some(dek) = Self::fetch_patient_dek(&tx, kp.as_ref(), &pid)?
        {
            let prop_aad = format!("{}|Proposal|{}", pid, proposal_id);
            let plain_prop = EnvelopeCipher::decrypt_resource_json(&dek, &prop_aad, &enc_prop)
                .map_err(StoreError::Backend)?;
            let prop: ClinicalProposal = serde_json::from_str(&plain_prop)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            if let Some(CommitOutcome::CommittedAtomic {
                resource_type,
                resource_id,
                ..
            }) = &prop.commit_outcome
                && resource_type == "MedicationRequest"
            {
                let res_row: Option<(String, String, String, String, String, bool, String)> = tx
                    .query_row(
                        "SELECT version_id, content_sha256, trust_tier, fetched_at, sensitivity_tags, is_part2_protected, raw_json
                         FROM fhir_resources
                         WHERE patient_id = ?1 AND resource_type = 'MedicationRequest' AND resource_id = ?2",
                        params![pid, resource_id],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get(3)?,
                                r.get(4)?,
                                r.get::<_, i64>(5)? != 0,
                                r.get(6)?,
                            ))
                        },
                    )
                    .optional()
                    .map_err(|e| StoreError::Backend(e.to_string()))?;

                if let Some((old_vid, old_sha, tier_s, fa, old_tags_s, old_part2, old_enc)) =
                    res_row
                {
                    let old_aad = Self::envelope_aad(
                        &pid,
                        "MedicationRequest",
                        resource_id,
                        &old_vid,
                        &tier_s,
                        &old_tags_s,
                        old_part2,
                        &old_sha,
                    );
                    let plain_res = EnvelopeCipher::decrypt_resource_json(&dek, &old_aad, &old_enc)
                        .map_err(StoreError::Backend)?;
                    let mut raw: Value = serde_json::from_str(&plain_res)
                        .map_err(|e| StoreError::Backend(e.to_string()))?;
                    if let Some(obj) = raw.as_object_mut() {
                        obj.insert("status".to_string(), json!("active"));
                        obj.insert("intent".to_string(), json!("order"));
                        obj.insert("meta".to_string(), json!({ "versionId": "v2" }));
                        obj.insert(
                            "extension".to_string(),
                            json!([
                                {
                                    "url": "https://nextehr.org/fhir/StructureDefinition/transmitted-to-pharmacy",
                                    "valueBoolean": true
                                },
                                {
                                    "url": "https://nextehr.org/fhir/StructureDefinition/external-rx-id",
                                    "valueString": external_rx_id
                                }
                            ]),
                        );
                    }
                    let new_vid = "v2";
                    let new_sha = sha256_hex(canonical_json_string(&raw).as_bytes());
                    let (tags, is_part2) = detect_explicit_sensitivity(&raw);
                    let new_tags_s = serde_json::to_string(&tags).unwrap();
                    let new_plain = serde_json::to_string(&raw).unwrap();
                    let new_aad = Self::envelope_aad(
                        &pid,
                        "MedicationRequest",
                        resource_id,
                        new_vid,
                        &tier_s,
                        &new_tags_s,
                        is_part2,
                        &new_sha,
                    );
                    let new_enc = EnvelopeCipher::encrypt_resource_json(&dek, &new_aad, &new_plain)
                        .map_err(StoreError::Backend)?;
                    let now_s = now.to_rfc3339();

                    tx.execute(
                        "UPDATE fhir_resources
                         SET version_id = ?1, content_sha256 = ?2, recorded_at = ?3,
                             sensitivity_tags = ?4, is_part2_protected = ?5, raw_json = ?6
                         WHERE patient_id = ?7 AND resource_type = 'MedicationRequest' AND resource_id = ?8",
                        params![
                            new_vid,
                            new_sha,
                            now_s,
                            new_tags_s,
                            if is_part2 { 1 } else { 0 },
                            new_enc,
                            pid,
                            resource_id,
                        ],
                    )
                    .map_err(|e| StoreError::Backend(e.to_string()))?;

                    tx.execute(
                        "INSERT INTO fhir_resource_history (
                            patient_id, resource_type, resource_id, version_id, content_sha256,
                            source_system, trust_tier, fetched_at, recorded_at, effective_time,
                            sensitivity_tags, is_part2_protected, raw_json
                        ) VALUES (?1, 'MedicationRequest', ?2, ?3, ?4, 'nextehr-erx-rail', ?5, ?6, ?7, ?7, ?8, ?9, ?10)",
                        params![
                            pid,
                            resource_id,
                            new_vid,
                            new_sha,
                            tier_s,
                            fa,
                            now_s,
                            new_tags_s,
                            if is_part2 { 1 } else { 0 },
                            new_enc,
                        ],
                    )
                    .map_err(|e| StoreError::Backend(e.to_string()))?;
                }
            }
        }
        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn release_erx_transmission(&self, proposal_id: &str) -> Result<(), StoreError> {
        let conn = self.lock_conn()?;
        conn.execute(
            "DELETE FROM erx_transmissions WHERE proposal_id = ?1 AND status = 'IN_FLIGHT'",
            params![proposal_id],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    // ---- User Accounts (Salted SHA-256 Passcode Verification) ----

    pub fn upsert_user_account(
        &self,
        user_id: &str,
        role: &str,
        display_name: &str,
        npi: Option<&str>,
        passcode: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let salt = Uuid::new_v4().simple().to_string();
        let digest = derive_passcode_hash(&salt, passcode);
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO user_accounts (
                user_id, role, display_name, npi, passcode_salt, passcode_sha256, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(user_id) DO UPDATE SET
               role = excluded.role,
               display_name = excluded.display_name,
               npi = excluded.npi,
               passcode_salt = excluded.passcode_salt,
               passcode_sha256 = excluded.passcode_sha256",
            params![
                user_id,
                role,
                display_name,
                npi,
                salt,
                digest,
                now.to_rfc3339()
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn verify_user_account(
        &self,
        user_id: &str,
        expected_role: &str,
        passcode: &str,
    ) -> Result<Option<AuthenticatedAccount>, StoreError> {
        let now = Utc::now();
        let target_key = format!("user:{}", user_id);
        let conn = self.lock_conn()?;
        if Self::is_auth_locked_locked(&conn, &target_key, now)? {
            return Ok(None);
        }
        let row: Option<(String, String, Option<String>, String, String)> = conn
            .query_row(
                "SELECT role, display_name, npi, passcode_salt, passcode_sha256
                 FROM user_accounts WHERE user_id = ?1",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((role, display_name, npi, salt, expected_hash)) = row else {
            return Ok(None);
        };
        if role != expected_role {
            return Ok(None);
        }
        let candidate = derive_passcode_hash(&salt, passcode);
        if !ct_eq(candidate.as_bytes(), expected_hash.as_bytes()) {
            Self::record_auth_failure_locked(&conn, &target_key, now)?;
            return Ok(None);
        }
        Self::clear_auth_failures_locked(&conn, &target_key)?;
        Ok(Some(AuthenticatedAccount {
            user_id: user_id.to_string(),
            role,
            display_name,
            npi,
        }))
    }

    pub fn seed_demo_accounts(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        let accounts: [(&str, &str, &str, Option<&str>, &str); 4] = [
            (
                "clinician-demo-1",
                "clinician",
                "Dr. Elena Rostova, MD",
                Some("1234567890"),
                "4829",
            ),
            (
                "patient-maria-garcia",
                "patient",
                "Maria Elena Garcia",
                None,
                "1234",
            ),
            (
                "patient-marcus-vance",
                "patient",
                "Marcus Vance",
                None,
                "1234",
            ),
            ("patient-david-chen", "patient", "David Chen", None, "1234"),
        ];
        for (user_id, role, display_name, npi, passcode) in accounts {
            let exists: bool = {
                let conn = self.lock_conn()?;
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM user_accounts WHERE user_id = ?1)",
                    params![user_id],
                    |r| r.get::<_, i64>(0),
                )
                .map(|v| v != 0)
                .map_err(|e| StoreError::Backend(e.to_string()))?
            };
            if !exists {
                self.upsert_user_account(user_id, role, display_name, npi, passcode, now)?;
            }
        }
        Ok(())
    }

    // ---- Pilot Telemetry ----

    pub fn record_pilot_metric(
        &self,
        latency_ms: f64,
        severity: &str,
        override_rationale: Option<&str>,
        draft_edit_distance: i64,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO pilot_metrics (latency_ms, severity, override_rationale, draft_edit_distance, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                latency_ms,
                severity,
                override_rationale,
                draft_edit_distance,
                now.to_rfc3339()
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn record_pilot_feedback(&self, fb: &PilotFeedbackRecord) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO pilot_feedback (feedback_id, clinician_id, sus_score, nasa_tlx_load, notes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                fb.feedback_id,
                fb.clinician_id,
                fb.sus_score,
                fb.nasa_tlx_load,
                fb.notes,
                fb.created_at.to_rfc3339()
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(())
    }

    pub fn get_pilot_dashboard(&self) -> Result<PilotDashboardSummary, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT latency_ms, severity, override_rationale FROM pilot_metrics")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let mut total_queries = 0usize;
        let mut sum_lat = 0.0f64;
        let mut alert_counts = std::collections::BTreeMap::new();
        let mut override_counts = std::collections::BTreeMap::new();
        for row in rows {
            let (lat, sev, ovr) = row.map_err(|e| StoreError::Backend(e.to_string()))?;
            total_queries += 1;
            sum_lat += lat;
            *alert_counts.entry(sev).or_insert(0) += 1;
            if let Some(o) = ovr {
                *override_counts.entry(o).or_insert(0) += 1;
            }
        }

        let total_proposals: usize =
            conn.query_row("SELECT COUNT(*) FROM proposals", [], |r| r.get::<_, i64>(0))
                .map_err(|e| StoreError::Backend(e.to_string()))? as usize;
        let committed_proposals: usize =
            conn.query_row(
                "SELECT COUNT(*) FROM proposals WHERE status = '\"committed\"'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map_err(|e| StoreError::Backend(e.to_string()))? as usize;

        let mut fb_stmt = conn
            .prepare("SELECT sus_score, nasa_tlx_load FROM pilot_feedback")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let fb_rows = fb_stmt
            .query_map([], |r| Ok((r.get::<_, f64>(0)?, r.get::<_, f64>(1)?)))
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let mut fb_count = 0usize;
        let mut sum_sus = 0.0;
        let mut sum_tlx = 0.0;
        for r in fb_rows {
            let (sus, tlx) = r.map_err(|e| StoreError::Backend(e.to_string()))?;
            fb_count += 1;
            sum_sus += sus;
            sum_tlx += tlx;
        }

        Ok(PilotDashboardSummary {
            total_queries,
            avg_latency_ms: if total_queries == 0 {
                0.0
            } else {
                (sum_lat / total_queries as f64 * 10.0).round() / 10.0
            },
            total_proposals,
            committed_proposals,
            alert_counts,
            override_counts,
            feedback_count: fb_count,
            avg_sus_score: if fb_count == 0 {
                None
            } else {
                Some((sum_sus / fb_count as f64 * 10.0).round() / 10.0)
            },
            avg_nasa_tlx: if fb_count == 0 {
                None
            } else {
                Some((sum_tlx / fb_count as f64 * 10.0).round() / 10.0)
            },
        })
    }

    // ---- Encrypted In Basket / Message Center (v0.9.0) ----

    fn inbasket_aad(
        patient_id: &str,
        item_id: &str,
        coarse_priority: &str,
        status: &str,
    ) -> String {
        format!(
            "{}|InBasket|{}|{}|{}",
            patient_id, item_id, coarse_priority, status
        )
    }

    pub fn has_inbasket_item(&self, item_id: &str) -> Result<bool, StoreError> {
        let conn = self.lock_conn()?;
        let exists: i64 = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM inbasket_items WHERE item_id = ?1)",
                params![item_id],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(exists != 0)
    }

    pub fn save_inbasket_item(
        &self,
        item: &InBasketItem,
        audit_actor: Option<(&str, &str, &str)>,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, StoreError> {
        let kp = self.current_key_provider();
        let mut conn = self.lock_conn()?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let dek = Self::get_or_create_patient_dek(&tx, kp.as_ref(), &item.patient_id)?;
        let coarse_priority = item.priority.as_str();
        let status_s = item.status.as_str();
        let aad = Self::inbasket_aad(&item.patient_id, &item.item_id, coarse_priority, status_s);
        let plain_s =
            serde_json::to_string(item).map_err(|e| StoreError::Backend(e.to_string()))?;
        let enc_s = EnvelopeCipher::encrypt_resource_json(&dek, &aad, &plain_s)
            .map_err(StoreError::Backend)?;

        tx.execute(
            "INSERT INTO inbasket_items (
                item_id, patient_id, coarse_priority, status, created_at, updated_at, encrypted_payload
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(item_id) DO UPDATE SET
                coarse_priority = excluded.coarse_priority,
                status = excluded.status,
                updated_at = excluded.updated_at,
                encrypted_payload = excluded.encrypted_payload",
            params![
                item.item_id,
                item.patient_id,
                coarse_priority,
                status_s,
                item.created_at.to_rfc3339(),
                item.updated_at.to_rfc3339(),
                enc_s,
            ],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;

        let audit_id = if let Some((actor_kind, actor_id, action)) = audit_actor {
            let payload_sha256 = sha256_hex(
                format!(
                    "inbasket-v1|{}|{}|{}",
                    item.item_id,
                    status_s,
                    now.to_rfc3339()
                )
                .as_bytes(),
            );
            Some(Self::append_audit_locked(
                &tx,
                &self.audit_hmac_key,
                &item.patient_id,
                actor_kind,
                actor_id,
                action,
                vec![format!("InBasket/{}", item.item_id)],
                &payload_sha256,
                now,
            )?)
        } else {
            None
        };

        tx.commit()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(audit_id)
    }

    pub fn get_inbasket_item(&self, item_id: &str) -> Result<Option<InBasketItem>, StoreError> {
        let kp = self.current_key_provider();
        let conn = self.lock_conn()?;
        let row: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT patient_id, coarse_priority, status, encrypted_payload
                 FROM inbasket_items WHERE item_id = ?1",
                params![item_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let Some((pid, prio_s, status_s, enc_s)) = row else {
            return Ok(None);
        };
        let dek = Self::fetch_patient_dek(&conn, kp.as_ref(), &pid)?
            .ok_or_else(|| StoreError::Backend("Missing patient DEK for InBasket item".into()))?;
        let aad = Self::inbasket_aad(&pid, item_id, &prio_s, &status_s);
        let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
            .map_err(StoreError::Backend)?;
        let item: InBasketItem =
            serde_json::from_str(&plain_s).map_err(|e| StoreError::Backend(e.to_string()))?;
        Ok(Some(item))
    }

    pub fn list_inbasket_items(
        &self,
        patient_id: Option<&str>,
        status: Option<InBasketStatus>,
    ) -> Result<Vec<InBasketItem>, StoreError> {
        let kp = self.current_key_provider();
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT i.item_id, i.patient_id, i.coarse_priority, i.status, i.encrypted_payload, k.shredded_at
                 FROM inbasket_items i
                 LEFT JOIN patient_keys k ON i.patient_id = k.patient_id
                 WHERE (?1 IS NULL OR i.patient_id = ?1)
                   AND (?2 IS NULL OR i.status = ?2)",
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let status_filter = status.map(|s| s.as_str().to_string());
        let rows = stmt
            .query_map(params![patient_id, status_filter], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, Option<String>>(5)?,
                ))
            })
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        let mut items = Vec::new();
        for row in rows {
            let (iid, pid, prio_s, status_s, enc_s, shredded_at) =
                row.map_err(|e| StoreError::Backend(e.to_string()))?;
            if shredded_at.is_some() {
                continue;
            }
            let dek = Self::fetch_patient_dek(&conn, kp.as_ref(), &pid)?.ok_or_else(|| {
                StoreError::Backend(format!("Missing patient DEK for InBasket item {}", iid))
            })?;
            let aad = Self::inbasket_aad(&pid, &iid, &prio_s, &status_s);
            let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
                .map_err(StoreError::Backend)?;
            let item: InBasketItem =
                serde_json::from_str(&plain_s).map_err(|e| StoreError::Backend(e.to_string()))?;
            items.push(item);
        }

        items.sort_by(|a, b| {
            (a.status == InBasketStatus::Resolved)
                .cmp(&(b.status == InBasketStatus::Resolved))
                .then_with(|| b.priority.cmp(&a.priority))
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| a.item_id.cmp(&b.item_id))
        });
        Ok(items)
    }

    pub fn list_patient_messages(&self, patient_id: &str) -> Result<Vec<InBasketItem>, StoreError> {
        let kp = self.current_key_provider();
        {
            let conn = self.lock_conn()?;
            // Fails closed with StoreError::Backend if patient vault was crypto-shredded
            let _ = Self::fetch_patient_dek(&conn, kp.as_ref(), patient_id)?;
            let pat_exists: i64 = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                    params![patient_id],
                    |r| r.get(0),
                )
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            if pat_exists == 0 {
                return Err(StoreError::PatientNotFound(patient_id.to_string()));
            }
        }
        let all = self.list_inbasket_items(Some(patient_id), None)?;
        Ok(all
            .into_iter()
            .filter(|i| i.category == InBasketCategory::PatientMessage)
            .collect())
    }

    pub fn raw_inbasket_ciphertexts_for_test(
        &self,
        patient_id: &str,
    ) -> Result<Vec<String>, String> {
        let conn = self.lock_conn().map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT encrypted_payload FROM inbasket_items WHERE patient_id = ?1 ORDER BY item_id",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![patient_id], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| e.to_string())?);
        }
        Ok(out)
    }

    // ---- Atomic Medication Lifecycle Mutation (v0.9.0) ----

    #[allow(clippy::too_many_arguments)]
    pub fn update_medication_status(
        &self,
        patient_id: &str,
        med_resource_id: &str,
        new_status: &str,
        status_reason_code: Option<&str>,
        reason_text: &str,
        hold_resume_date: Option<&str>,
        expected_readset_sha256: Option<&str>,
        clinician_id: &str,
        clinician_name: &str,
        now: DateTime<Utc>,
    ) -> Result<MedicationStatusUpdateOutcome, MedicationLifecycleError> {
        if !matches!(new_status, "stopped" | "on-hold") {
            return Err(MedicationLifecycleError::InvalidTransition(format!(
                "Invalid target status '{}'; only 'stopped' or 'on-hold' allowed (resuming must be staged via create_proposal)",
                new_status
            )));
        }

        let kp = self.current_key_provider();
        let mut conn = self
            .lock_conn()
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;

        let current_envs =
            Self::fetch_envelopes_locked(&tx, kp.as_ref(), patient_id).map_err(|e| match e {
                StoreError::PatientNotFound(p) => MedicationLifecycleError::PatientNotFound(p),
                StoreError::Backend(msg) => MedicationLifecycleError::Backend(msg),
            })?;
        if current_envs.is_empty() {
            return Err(MedicationLifecycleError::PatientNotFound(
                patient_id.to_string(),
            ));
        }

        if let Some(exp_sha) = expected_readset_sha256
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let actual_sha = compute_safety_readset_sha256(current_envs.iter());
            if actual_sha != exp_sha {
                return Err(MedicationLifecycleError::StaleReadSet(format!(
                    "expected safety_readset_sha256 {}, live is {}",
                    exp_sha, actual_sha
                )));
            }
        }

        let old_env = current_envs
            .iter()
            .find(|env| {
                matches!(
                    env.resource_type.as_str(),
                    "MedicationRequest" | "MedicationStatement"
                ) && env.resource_id == med_resource_id
            })
            .ok_or_else(|| {
                MedicationLifecycleError::MedicationNotFound(med_resource_id.to_string())
            })?;

        let previous_status = old_env
            .raw_json
            .get("status")
            .and_then(|v| v.as_str())
            .unwrap_or("active")
            .to_lowercase();
        if matches!(
            previous_status.as_str(),
            "stopped" | "cancelled" | "entered-in-error"
        ) {
            return Err(MedicationLifecycleError::InvalidTransition(
                "Medication is already discontinued".to_string(),
            ));
        }

        let new_version_id = old_env
            .version_id
            .strip_prefix('v')
            .and_then(|n| n.parse::<u32>().ok())
            .map(|n| format!("v{}", n + 1))
            .unwrap_or_else(|| format!("{}-next", old_env.version_id));

        let mut updated_raw = old_env.raw_json.clone();
        if let Some(obj) = updated_raw.as_object_mut() {
            obj.insert("status".to_string(), json!(new_status));
            let meta_entry = obj.entry("meta").or_insert_with(|| json!({}));
            if !meta_entry.is_object() {
                *meta_entry = json!({});
            }
            if let Some(meta_obj) = meta_entry.as_object_mut() {
                meta_obj.insert("versionId".to_string(), json!(new_version_id));
            }

            let trimmed_reason = reason_text.trim();
            let status_reason_val =
                if let Some(code) = status_reason_code.map(str::trim).filter(|s| !s.is_empty()) {
                    json!({
                        "coding": [{
                            "system": "http://snomed.info/sct",
                            "code": code,
                            "display": trimmed_reason
                        }],
                        "text": trimmed_reason
                    })
                } else {
                    json!({ "text": trimmed_reason })
                };
            obj.insert("statusReason".to_string(), status_reason_val);

            let reserved_urls = [
                "https://nextehr.org/fhir/StructureDefinition/medication-status-reason",
                "https://nextehr.org/fhir/StructureDefinition/status-updated-by",
                "https://nextehr.org/fhir/StructureDefinition/hold-resume-date",
            ];
            let mut exts: Vec<Value> = obj
                .get("extension")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter(|e| {
                            e.get("url")
                                .and_then(|u| u.as_str())
                                .is_none_or(|u| !reserved_urls.contains(&u))
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default();
            exts.push(json!({
                "url": "https://nextehr.org/fhir/StructureDefinition/medication-status-reason",
                "valueString": trimmed_reason
            }));
            exts.push(json!({
                "url": "https://nextehr.org/fhir/StructureDefinition/status-updated-by",
                "valueString": clinician_name
            }));
            if new_status == "on-hold"
                && let Some(hrd) = hold_resume_date.map(str::trim).filter(|s| !s.is_empty())
            {
                exts.push(json!({
                    "url": "https://nextehr.org/fhir/StructureDefinition/hold-resume-date",
                    "valueString": hrd
                }));
            }
            obj.insert("extension".to_string(), Value::Array(exts));
        }

        let mut updated_env = StoredResourceEnvelope::new(
            patient_id,
            &old_env.source_system,
            TrustTier::ClinicianVerifiedEhr,
            &new_version_id,
            now,
            old_env.effective_time,
            updated_raw,
        )
        .map_err(MedicationLifecycleError::Backend)?;
        updated_env.is_part2_protected |= old_env.is_part2_protected;
        for tag in &old_env.sensitivity_tags {
            if !updated_env.sensitivity_tags.contains(tag) {
                updated_env.sensitivity_tags.push(*tag);
            }
        }

        let dek = Self::fetch_patient_dek(&tx, kp.as_ref(), patient_id)
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?
            .ok_or_else(|| MedicationLifecycleError::PatientNotFound(patient_id.to_string()))?;
        Self::upsert_envelope_locked(&tx, &dek, &updated_env)
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;

        let rtype = updated_env.resource_type.clone();
        let action = if rtype == "MedicationRequest" {
            "CLINICIAN_MEDICATION_STATUS_UPDATED"
        } else {
            "CLINICIAN_MED_STATEMENT_RECONCILED"
        };
        let written_ref = format!("{}/{}#{}", rtype, med_resource_id, new_version_id);
        let audit_id = Self::append_audit_locked(
            &tx,
            &self.audit_hmac_key,
            patient_id,
            "clinician",
            clinician_id,
            action,
            vec![written_ref.clone()],
            &updated_env.content_sha256,
            now,
        )
        .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;

        tx.commit()
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;

        Ok(MedicationStatusUpdateOutcome {
            resource_type: rtype,
            resource_id: med_resource_id.to_string(),
            previous_status,
            new_status: new_status.to_string(),
            new_version_id,
            written_ref,
            audit_id,
            pharmacy_notice:
                "EHR medication status updated locally. Transmit NCPDP CancelRx or contact the dispensing pharmacy directly to halt automated refills."
                    .to_string(),
        })
    }

    fn fetch_envelopes_locked(
        conn: &Connection,
        kp: &dyn KeyProvider,
        patient_id: &str,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        let dek = Self::fetch_patient_dek(conn, kp, patient_id)?;
        let mut stmt = conn
            .prepare(
                "SELECT patient_id, resource_type, resource_id, version_id, content_sha256,
                        source_system, trust_tier, fetched_at, recorded_at, effective_time,
                        sensitivity_tags, is_part2_protected, raw_json
                 FROM fhir_resources WHERE patient_id = ?1",
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let rows = stmt
            .query_map(params![patient_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, Option<String>>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, i64>(11)? != 0,
                    r.get::<_, String>(12)?,
                ))
            })
            .map_err(|e| StoreError::Backend(e.to_string()))?;

        Self::decode_envelope_rows(rows, dek)
    }

    fn decode_envelope_rows<'a, I>(
        rows: rusqlite::MappedRows<'a, I>,
        dek: Option<[u8; 32]>,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError>
    where
        I: FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<EnvelopeRow>,
    {
        let mut out = Vec::new();
        for row in rows {
            let (pid, rtype, rid, vid, sha, src, tier_s, fa, ra, eff, tags_s, part2, raw_s) =
                row.map_err(|e| StoreError::Backend(e.to_string()))?;
            let trust_tier: TrustTier =
                serde_json::from_str(&tier_s).unwrap_or(TrustTier::PatientSelfReported);
            let mut sensitivity_tags: Vec<SensitivityTag> =
                serde_json::from_str(&tags_s).unwrap_or_default();

            let plain_s = match dek {
                Some(ref key) => {
                    let aad =
                        Self::envelope_aad(&pid, &rtype, &rid, &vid, &tier_s, &tags_s, part2, &sha);
                    EnvelopeCipher::decrypt_resource_json(key, &aad, &raw_s)
                        .map_err(StoreError::Backend)?
                }
                None => {
                    return Err(StoreError::Backend(format!(
                        "Missing DEK for patient {} (fail-closed)",
                        pid
                    )));
                }
            };

            let raw_json: Value =
                serde_json::from_str(&plain_s).map_err(|e| StoreError::Backend(e.to_string()))?;
            let actual_sha = sha256_hex(canonical_json_string(&raw_json).as_bytes());
            if actual_sha != sha {
                return Err(StoreError::Backend(format!(
                    "Envelope digest mismatch for {}/{}",
                    rtype, rid
                )));
            }
            let (re_tags, re_part2) = detect_explicit_sensitivity(&raw_json);
            for t in re_tags {
                if !sensitivity_tags.contains(&t) {
                    sensitivity_tags.push(t);
                }
            }
            let ra_dt = Self::parse_rfc3339(&ra, "fhir_resources.recorded_at")?;
            let fa_dt = Self::parse_rfc3339(&fa, "fhir_resources.fetched_at").unwrap_or(ra_dt);
            out.push(StoredResourceEnvelope {
                patient_id: pid,
                resource_type: rtype,
                resource_id: rid,
                version_id: vid,
                content_sha256: sha,
                source_system: src,
                trust_tier,
                fetched_at: fa_dt,
                recorded_at: ra_dt,
                effective_time: eff
                    .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
                    .map(|d| d.with_timezone(&Utc)),
                sensitivity_tags,
                is_part2_protected: part2 || re_part2,
                raw_json,
            });
        }
        Ok(out)
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_hmac(
    key: &[u8],
    audit_id: &str,
    patient_id: &str,
    actor_kind: &str,
    actor_id: &str,
    action: &str,
    refs_json: &str,
    payload_sha256: &str,
    prev_hash: &str,
    created_s: &str,
) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key valid");
    mac.update(
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}",
            audit_id,
            patient_id,
            actor_kind,
            actor_id,
            action,
            refs_json,
            payload_sha256,
            prev_hash,
            created_s
        )
        .as_bytes(),
    );
    hex::encode(mac.finalize().into_bytes())
}

#[async_trait]
impl ClinicalReadStore for SqliteFhirStore {
    async fn fetch_patient_envelopes(
        &self,
        patient_id: &str,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        let kp = self.current_key_provider();
        let conn = self.conn.lock().unwrap();
        let envs = Self::fetch_envelopes_locked(&conn, kp.as_ref(), patient_id)?;
        if envs.is_empty() {
            return Err(StoreError::PatientNotFound(patient_id.to_string()));
        }
        Ok(envs)
    }
}

#[async_trait]
impl ProposalCommitTarget for SqliteFhirStore {
    async fn commit_verified_proposal(
        &self,
        proposal: &ClinicalProposal,
        _live_chart: &CompiledChart,
        clinician: &VerifiedHumanClinician,
        sign_req: &SignOffRequest,
        now: DateTime<Utc>,
    ) -> Result<CommitOutcome, GateError> {
        let kp = self.current_key_provider();
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| GateError::Storage(e.to_string()))?;

        // 1. Re-verify inside BEGIN IMMEDIATE that proposal is still pending
        let dek = Self::get_or_create_patient_dek(&tx, kp.as_ref(), &proposal.patient_id)
            .map_err(|e| GateError::Storage(e.to_string()))?;
        let prop_row: Option<String> = tx
            .query_row(
                "SELECT proposal_json FROM proposals WHERE proposal_id = ?1",
                params![proposal.proposal_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| GateError::Storage(e.to_string()))?;
        let Some(prop_s) = prop_row else {
            return Err(GateError::ProposalNotFound(proposal.proposal_id.clone()));
        };
        let prop_aad = format!("{}|Proposal|{}", proposal.patient_id, proposal.proposal_id);
        let prop_plain = EnvelopeCipher::decrypt_resource_json(&dek, &prop_aad, &prop_s)
            .map_err(GateError::Storage)?;
        let mut stored_prop: ClinicalProposal =
            serde_json::from_str(&prop_plain).map_err(|e| GateError::Storage(e.to_string()))?;
        if stored_prop.status != ProposalStatus::PendingReview {
            return Err(GateError::AlreadyFinalized);
        }
        let has_remote_claim: Option<String> = tx
            .query_row(
                "SELECT status FROM remote_commit_claims WHERE proposal_id = ?1",
                params![proposal.proposal_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| GateError::Storage(e.to_string()))?;
        if has_remote_claim.is_some() {
            return Err(GateError::AlreadyFinalized);
        }

        // 2. Re-verify safety read-set inside SQLite write lock (eliminates TOCTOU race)
        let current_envs = Self::fetch_envelopes_locked(&tx, kp.as_ref(), &proposal.patient_id)
            .map_err(|e| GateError::Storage(e.to_string()))?;
        let current_readset_sha = compute_safety_readset_sha256(current_envs.iter());
        if current_readset_sha != proposal.base_safety_readset_sha256 {
            return Err(GateError::StaleReadSet);
        }

        // 3. Construct canonical FHIR resource (DraftNote -> DocumentReference; PendedDraftOrder -> MedicationRequest status="draft")
        let (resource_type, resource_id, raw_json) = match &proposal.kind {
            ProposalKind::DraftNote(note) => {
                let id = format!("doc-{}", Uuid::new_v4());
                let has_matching_encounter = !proposal.encounter_id.is_empty()
                    && current_envs.iter().any(|env| {
                        env.resource_type == "Encounter" && env.resource_id == proposal.encounter_id
                    });
                let mut json = json!({
                    "resourceType": "DocumentReference",
                    "id": id,
                    "status": "current",
                    "description": note.title,
                    "subject": { "reference": format!("Patient/{}", proposal.patient_id) },
                    "author": [{ "display": clinician.display_name() }],
                    "date": now.to_rfc3339(),
                    "content": [{
                        "attachment": {
                            "contentType": "text/plain",
                            "title": note.title,
                            "dataText": format!("{}\n\nAssessment: {}", note.note_text, note.assessment_summary)
                        }
                    }]
                });
                if has_matching_encounter && let Some(obj) = json.as_object_mut() {
                    obj.insert(
                        "context".to_string(),
                        json!({
                            "encounter": [{
                                "reference": format!("Encounter/{}", proposal.encounter_id)
                            }]
                        }),
                    );
                }
                ("DocumentReference".to_string(), id, json)
            }
            ProposalKind::PendedDraftOrder(ord) => {
                let id = format!("medreq-{}", Uuid::new_v4());
                let mut coding = Vec::new();
                if let Some(rx) = &ord.rxnorm_code {
                    coding.push(json!({
                        "system": "http://www.nlm.nih.gov/research/umls/rxnorm",
                        "code": rx,
                        "display": ord.medication_name
                    }));
                }
                let json = json!({
                    "resourceType": "MedicationRequest",
                    "id": id,
                    "status": "draft",
                    "intent": "proposal",
                    "subject": { "reference": format!("Patient/{}", proposal.patient_id) },
                    "authoredOn": now.to_rfc3339(),
                    "requester": { "display": clinician.display_name() },
                    "medicationCodeableConcept": {
                        "coding": coding,
                        "text": ord.medication_name
                    },
                    "dosageInstruction": [{
                        "text": ord.sig,
                        "doseAndRate": [{
                            "doseQuantity": {
                                "value": ord.dose_mg,
                                "unit": "mg"
                            }
                        }],
                        "timing": {
                            "repeat": {
                                "frequency": ord.daily_frequency
                            }
                        }
                    }],
                    "extension": [{
                        "url": "https://nextehr.org/fhir/StructureDefinition/transmitted-to-pharmacy",
                        "valueBoolean": false
                    }]
                });
                ("MedicationRequest".to_string(), id, json)
            }
        };

        let content_sha = sha256_hex(canonical_json_string(&raw_json).as_bytes());
        let trust_s = serde_json::to_string(&TrustTier::ClinicianVerifiedEhr).unwrap();
        let (tags, is_part2) = detect_explicit_sensitivity(&raw_json);
        let tags_s = serde_json::to_string(&tags).unwrap();
        let part2_int = if is_part2 { 1i64 } else { 0i64 };
        let raw_s = serde_json::to_string(&raw_json).unwrap();
        let version_id = "v1".to_string();
        let res_aad = Self::envelope_aad(
            &proposal.patient_id,
            &resource_type,
            &resource_id,
            &version_id,
            &trust_s,
            &tags_s,
            is_part2,
            &content_sha,
        );
        let enc_raw_s = EnvelopeCipher::encrypt_resource_json(&dek, &res_aad, &raw_s)
            .map_err(GateError::Storage)?;

        tx.execute(
            "INSERT INTO fhir_resources (
                patient_id, resource_type, resource_id, version_id, content_sha256,
                source_system, trust_tier, fetched_at, recorded_at, effective_time,
                sensitivity_tags, is_part2_protected, raw_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, 'nextehr-clinician-signoff', ?6, ?7, ?7, ?7, ?8, ?9, ?10)",
            params![
                proposal.patient_id,
                resource_type,
                resource_id,
                version_id,
                content_sha,
                trust_s,
                now.to_rfc3339(),
                tags_s,
                part2_int,
                enc_raw_s,
            ],
        )
        .map_err(|e| GateError::Storage(e.to_string()))?;

        tx.execute(
            "INSERT INTO fhir_resource_history (
                patient_id, resource_type, resource_id, version_id, content_sha256,
                source_system, trust_tier, fetched_at, recorded_at, effective_time,
                sensitivity_tags, is_part2_protected, raw_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, 'nextehr-clinician-signoff', ?6, ?7, ?7, ?7, ?8, ?9, ?10)",
            params![
                proposal.patient_id,
                resource_type,
                resource_id,
                version_id,
                content_sha,
                trust_s,
                now.to_rfc3339(),
                tags_s,
                part2_int,
                enc_raw_s,
            ],
        )
        .map_err(|e| GateError::Storage(e.to_string()))?;

        // 4. Write Provenance resource + signed AuditEvent + finalize proposal atomically
        let prov_id = format!("prov-{}", Uuid::new_v4());
        let prov_json = json!({
            "resourceType": "Provenance",
            "id": prov_id,
            "target": [{ "reference": format!("{}/{}", resource_type, resource_id) }],
            "recorded": now.to_rfc3339(),
            "agent": [{
                "who": { "display": clinician.display_name() },
                "type": { "text": "author" }
            }],
            "signature": [{
                "data": sign_req.confirmed_payload_sha256,
                "when": now.to_rfc3339(),
                "who": { "display": clinician.clinician_id() }
            }]
        });
        let prov_sha = sha256_hex(canonical_json_string(&prov_json).as_bytes());
        let prov_plain_s = serde_json::to_string(&prov_json).unwrap();
        let prov_enc_s = EnvelopeCipher::encrypt_resource_json(
            &dek,
            &Self::envelope_aad(
                &proposal.patient_id,
                "Provenance",
                &prov_id,
                "v1",
                &trust_s,
                "[]",
                false,
                &prov_sha,
            ),
            &prov_plain_s,
        )
        .map_err(GateError::Storage)?;
        tx.execute(
            "INSERT INTO fhir_resources (
                patient_id, resource_type, resource_id, version_id, content_sha256,
                source_system, trust_tier, fetched_at, recorded_at, effective_time,
                sensitivity_tags, is_part2_protected, raw_json
            ) VALUES (?1, 'Provenance', ?2, 'v1', ?3, 'nextehr-write-gate', ?4, ?5, ?5, ?5, '[]', 0, ?6)",
            params![
                proposal.patient_id,
                prov_id,
                prov_sha,
                trust_s,
                now.to_rfc3339(),
                prov_enc_s,
            ],
        )
        .map_err(|e| GateError::Storage(e.to_string()))?;
        tx.execute(
            "INSERT INTO fhir_resource_history (
                patient_id, resource_type, resource_id, version_id, content_sha256,
                source_system, trust_tier, fetched_at, recorded_at, effective_time,
                sensitivity_tags, is_part2_protected, raw_json
            ) VALUES (?1, 'Provenance', ?2, 'v1', ?3, 'nextehr-write-gate', ?4, ?5, ?5, ?5, '[]', 0, ?6)",
            params![
                proposal.patient_id,
                prov_id,
                prov_sha,
                trust_s,
                now.to_rfc3339(),
                prov_enc_s,
            ],
        )
        .map_err(|e| GateError::Storage(e.to_string()))?;

        let audit_id = Self::append_audit_locked(
            &tx,
            &self.audit_hmac_key,
            &proposal.patient_id,
            "clinician",
            clinician.clinician_id(),
            "CLINICAL_PROPOSAL_SIGNED_COMMIT",
            vec![
                format!("{}/{}", resource_type, resource_id),
                format!("Provenance/{}", prov_id),
            ],
            &proposal.payload_sha256,
            now,
        )
        .map_err(|e| GateError::Storage(e.to_string()))?;

        let outcome = CommitOutcome::CommittedAtomic {
            resource_type,
            resource_id,
            version_id,
            audit_id,
        };
        stored_prop.status = ProposalStatus::Committed;
        stored_prop.commit_outcome = Some(outcome.clone());
        stored_prop.signed_by_clinician_id = Some(clinician.clinician_id().to_string());
        stored_prop.signed_by_name = Some(clinician.display_name().to_string());
        stored_prop.override_rationale = sign_req.override_rationale;
        stored_prop.override_comment = sign_req.override_comment.clone();
        let enc_stored_prop = EnvelopeCipher::encrypt_resource_json(
            &dek,
            &prop_aad,
            &serde_json::to_string(&stored_prop).unwrap(),
        )
        .map_err(GateError::Storage)?;

        tx.execute(
            "UPDATE proposals SET status = ?1, proposal_json = ?2 WHERE proposal_id = ?3",
            params![
                serde_json::to_string(&ProposalStatus::Committed).unwrap(),
                enc_stored_prop,
                proposal.proposal_id,
            ],
        )
        .map_err(|e| GateError::Storage(e.to_string()))?;

        tx.commit().map_err(|e| GateError::Storage(e.to_string()))?;
        Ok(outcome)
    }
}
