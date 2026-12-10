//! PostgreSQL 16 clinical vault backend (`PostgresFhirStore`) and dedicated
//! `PgRuntimeBridge` (`nextehr-pg-runtime` OS thread + 2-worker `nextehr-pg-io`
//! Tokio runtime, 30s sync bridge budget mapping timeouts to
//! `StoreError::UnknownOutcome`, strict `live_phi` TLS enforcement, dedicated-conn
//! `schema_migrations` runner under `pg_advisory_lock(5, 0)`, and two-key
//! `pg_advisory_xact_lock` hierarchy `6 -> 2 -> 3 -> 4 -> 1`).

use crate::crypto::KeyProvider;
use crate::store::db::{DbConn, DbErr, LockNs, Row, SqlKind, SqlValue, to_pg_placeholders};
use crate::store::{
    AuditEventRecord, AuditHeadAnchor, AuthenticatedAccount, FhirConversationStore, InBasketItem,
    InBasketStatus, MedicationLifecycleError, MedicationStatusUpdateOutcome, PatientListEntry,
    PilotDashboardSummary, PilotFeedbackRecord, PkceAuthCodeRecord, ShareLinkRecord, ShareSession,
    SmartLaunchStateRecord, SqlStoreCore, StepUpChallengeRecord, core_ops,
};
use crate::vault::{EhrBackend, VaultStore};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use nextehr_core::compiler::CompiledChart;
use nextehr_core::consent::ConsentGrant;
use nextehr_core::conversation::{EncounterConversationRecord, PatientVisitAgenda};
use nextehr_core::ehr_v10::{
    AppointmentRecord, AppointmentStatus, ChartAmendmentView, CohortQueryRequest,
    CohortQueryResponse, CompiledDemographicsExt, CoverageRecord, CreateAppointmentRequest,
    CreateChartAmendmentRequest, CreateCoverageInput, CreateFacilityRequest,
    CreateFamilyHistoryRequest, CreateSuperbillRequest, DbEngineStatusResponse,
    DemographicsPatchRequest, ExternalResultResponse, FacilityRecord, PatientAppointmentRequest,
    PatientHistoryResponse, RecordExternalResultRequest, RegisterPatientRequest,
    RegisterPatientResponse, StaffRole, StartVisitResponse, SuperbillRecord, X12PreviewResponse,
    fmt_utc_micros,
};
use nextehr_core::fhir::{ClinicalReadStore, StoreError, StoredResourceEnvelope, sha256_hex};
use nextehr_core::lexicon::ClinicalLexicon;
use nextehr_core::redacted::DataClass;
use nextehr_core::trust::TrustTier;
use nextehr_safety::gate::{
    ClinicalProposal, CommitOutcome, GateError, ProposalCommitTarget, SignOffRequest,
    VerifiedHumanClinician,
};
use serde_json::Value;
use sqlx_core::arguments::Arguments;
use sqlx_core::column::Column;
use sqlx_core::decode::Decode;
use sqlx_core::error::Error as SqlxError;
use sqlx_core::executor::Executor;
use sqlx_core::query::query_with;
use sqlx_core::row::Row as SqlxRow;
use sqlx_core::type_info::TypeInfo;
use sqlx_core::value::ValueRef;
use sqlx_postgres::{
    PgArguments, PgConnectOptions, PgConnection, PgPool, PgPoolOptions, PgRow, PgSslMode, Postgres,
};
use std::collections::HashSet;
use std::str::FromStr;
use std::sync::mpsc::{RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

const BRIDGE_TIMEOUT: Duration = Duration::from_secs(30);
const POOL_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(10);

// ---- PostgreSQL 16 Migrations (BIGINT everywhere, COLLATE "C" on sort columns) ----

pub const PG_MIGRATION_V001_INITIAL_VAULT: &str = r#"
CREATE TABLE IF NOT EXISTS fhir_resources (
    patient_id TEXT COLLATE "C" NOT NULL,
    resource_type TEXT COLLATE "C" NOT NULL,
    resource_id TEXT COLLATE "C" NOT NULL,
    version_id TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    source_system TEXT NOT NULL,
    trust_tier TEXT NOT NULL,
    fetched_at TEXT NOT NULL,
    recorded_at TEXT COLLATE "C" NOT NULL,
    effective_time TEXT,
    sensitivity_tags TEXT NOT NULL,
    is_part2_protected BIGINT NOT NULL DEFAULT 0,
    raw_json TEXT NOT NULL,
    PRIMARY KEY (patient_id, resource_type, resource_id)
);

CREATE TABLE IF NOT EXISTS fhir_resource_history (
    history_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    patient_id TEXT COLLATE "C" NOT NULL,
    resource_type TEXT COLLATE "C" NOT NULL,
    resource_id TEXT COLLATE "C" NOT NULL,
    version_id TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    source_system TEXT NOT NULL DEFAULT 'unknown',
    trust_tier TEXT NOT NULL DEFAULT '"patient_self_reported"',
    fetched_at TEXT NOT NULL DEFAULT '',
    recorded_at TEXT COLLATE "C" NOT NULL,
    effective_time TEXT,
    sensitivity_tags TEXT NOT NULL DEFAULT '[]',
    is_part2_protected BIGINT NOT NULL DEFAULT 0,
    raw_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS patient_keys (
    patient_id TEXT COLLATE "C" PRIMARY KEY,
    wrapped_dek TEXT,
    shredded_at TEXT
);

CREATE TABLE IF NOT EXISTS oauth_auth_codes (
    code TEXT COLLATE "C" PRIMARY KEY,
    record_json TEXT NOT NULL,
    used_at TEXT
);

CREATE TABLE IF NOT EXISTS commit_intents (
    intent_id TEXT COLLATE "C" PRIMARY KEY,
    proposal_id TEXT COLLATE "C" NOT NULL,
    vendor TEXT NOT NULL,
    status TEXT NOT NULL,
    external_id TEXT,
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS pilot_metrics (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    latency_ms DOUBLE PRECISION NOT NULL,
    severity TEXT NOT NULL,
    override_rationale TEXT,
    draft_edit_distance BIGINT NOT NULL DEFAULT 0,
    created_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS pilot_feedback (
    feedback_id TEXT COLLATE "C" PRIMARY KEY,
    clinician_id TEXT COLLATE "C" NOT NULL,
    sus_score DOUBLE PRECISION NOT NULL,
    nasa_tlx_load DOUBLE PRECISION NOT NULL,
    notes TEXT NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS consent_grants (
    grant_id TEXT COLLATE "C" PRIMARY KEY,
    patient_id TEXT COLLATE "C" NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE,
    grant_json TEXT NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS proposals (
    proposal_id TEXT COLLATE "C" PRIMARY KEY,
    patient_id TEXT COLLATE "C" NOT NULL,
    status TEXT NOT NULL,
    proposal_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS share_links (
    share_id TEXT COLLATE "C" PRIMARY KEY,
    patient_id TEXT COLLATE "C" NOT NULL,
    passcode_sha256 TEXT NOT NULL,
    include_sensitive BIGINT NOT NULL,
    include_unstructured_notes BIGINT NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    expires_at TEXT COLLATE "C" NOT NULL,
    revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS share_sessions (
    token_sha256 TEXT PRIMARY KEY,
    share_id TEXT COLLATE "C" NOT NULL,
    patient_id TEXT COLLATE "C" NOT NULL,
    clinician_name TEXT NOT NULL,
    include_sensitive BIGINT NOT NULL,
    include_unstructured_notes BIGINT NOT NULL,
    expires_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS erx_transmissions (
    proposal_id TEXT COLLATE "C" PRIMARY KEY,
    external_rx_id TEXT NOT NULL,
    pharmacy_ncpdp TEXT NOT NULL,
    status TEXT NOT NULL,
    transmitted_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS user_accounts (
    user_id TEXT COLLATE "C" PRIMARY KEY,
    role TEXT NOT NULL,
    display_name TEXT NOT NULL,
    npi TEXT,
    passcode_salt TEXT NOT NULL,
    passcode_sha256 TEXT NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS auth_failures (
    target_key TEXT COLLATE "C" PRIMARY KEY,
    failures BIGINT NOT NULL DEFAULT 0,
    locked_until TEXT
);

CREATE TABLE IF NOT EXISTS remote_commit_claims (
    proposal_id TEXT COLLATE "C" PRIMARY KEY,
    intent_id TEXT COLLATE "C" NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS smart_launch_states (
    state TEXT COLLATE "C" PRIMARY KEY,
    iss TEXT NOT NULL,
    token_endpoint TEXT NOT NULL DEFAULT '',
    client_id TEXT NOT NULL DEFAULT '',
    redirect_uri TEXT NOT NULL DEFAULT '',
    code_verifier TEXT NOT NULL,
    clinician_id TEXT COLLATE "C" NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    expires_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS step_up_challenges (
    challenge_id TEXT COLLATE "C" PRIMARY KEY,
    clinician_id TEXT COLLATE "C" NOT NULL,
    proposal_id TEXT COLLATE "C" NOT NULL,
    payload_sha256 TEXT NOT NULL,
    nonce TEXT NOT NULL,
    verified_token_sha256 TEXT,
    expires_at TEXT COLLATE "C" NOT NULL,
    consumed_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    seq_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    audit_id TEXT COLLATE "C" NOT NULL UNIQUE,
    patient_id TEXT COLLATE "C" NOT NULL,
    actor_kind TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resource_refs TEXT NOT NULL,
    payload_sha256 TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hmac TEXT NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL
);
"#;

pub const PG_MIGRATION_V002_V09_CLINICAL: &str = r#"
CREATE TABLE IF NOT EXISTS inbasket_items (
    item_id TEXT COLLATE "C" PRIMARY KEY,
    patient_id TEXT COLLATE "C" NOT NULL,
    coarse_priority TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    encrypted_payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_inbasket_patient_status
    ON inbasket_items (patient_id, status, updated_at);
"#;

pub const PG_MIGRATION_V003_V10_STANDARD_EHR: &str = r#"
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT COLLATE "C" PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS system_kek_canary (
    canary_id TEXT COLLATE "C" PRIMARY KEY,
    wrapped_canary TEXT NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS facilities (
    facility_id TEXT COLLATE "C" PRIMARY KEY,
    name TEXT NOT NULL,
    npi TEXT NOT NULL,
    pos_code TEXT NOT NULL,
    address_line TEXT NOT NULL,
    city TEXT NOT NULL,
    state TEXT NOT NULL,
    postal_code TEXT NOT NULL,
    phone TEXT NOT NULL,
    active BIGINT NOT NULL DEFAULT 1,
    created_at TEXT COLLATE "C" NOT NULL
);

CREATE TABLE IF NOT EXISTS staff_facility_memberships (
    user_id TEXT COLLATE "C" NOT NULL,
    facility_id TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (user_id, facility_id)
);

CREATE TABLE IF NOT EXISTS patient_facility_links (
    patient_id TEXT COLLATE "C" NOT NULL,
    facility_id TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY (patient_id, facility_id)
);

CREATE TABLE IF NOT EXISTS fhir_search_index (
    patient_id TEXT COLLATE "C" NOT NULL,
    resource_id TEXT COLLATE "C" NOT NULL,
    resource_type TEXT COLLATE "C" NOT NULL,
    code_system TEXT COLLATE "C" NOT NULL,
    code_value TEXT COLLATE "C" NOT NULL,
    numeric_val DOUBLE PRECISION,
    unit TEXT,
    status TEXT NOT NULL,
    sensitivity_class TEXT NOT NULL DEFAULT 'general',
    recorded_at TEXT COLLATE "C" NOT NULL,
    recorded_epoch_us BIGINT NOT NULL DEFAULT 0,
    classifier_manifest_sha TEXT NOT NULL,
    PRIMARY KEY (patient_id, resource_type, resource_id, code_system, code_value)
);

CREATE INDEX IF NOT EXISTS idx_fhir_search_lookup
    ON fhir_search_index (code_system, code_value, status, numeric_val);
CREATE INDEX IF NOT EXISTS idx_fhir_search_patient
    ON fhir_search_index (patient_id, resource_type);

CREATE TABLE IF NOT EXISTS appointments (
    appointment_id TEXT COLLATE "C" PRIMARY KEY,
    patient_id TEXT COLLATE "C" NOT NULL,
    clinician_id TEXT COLLATE "C" NOT NULL,
    facility_id TEXT COLLATE "C" NOT NULL,
    start_at TEXT COLLATE "C" NOT NULL,
    end_at TEXT COLLATE "C" NOT NULL,
    start_epoch_us BIGINT NOT NULL,
    end_epoch_us BIGINT NOT NULL,
    duration_minutes BIGINT NOT NULL,
    status TEXT NOT NULL,
    is_part2_service BIGINT NOT NULL DEFAULT 0,
    encounter_id TEXT,
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    encrypted_payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_appointments_clinician_slot
    ON appointments (clinician_id, start_epoch_us, end_epoch_us);
CREATE INDEX IF NOT EXISTS idx_appointments_patient_slot
    ON appointments (patient_id, start_epoch_us, end_epoch_us);
CREATE INDEX IF NOT EXISTS idx_appointments_facility
    ON appointments (facility_id, start_epoch_us);

CREATE TABLE IF NOT EXISTS coverages (
    coverage_id TEXT COLLATE "C" PRIMARY KEY,
    patient_id TEXT COLLATE "C" NOT NULL,
    priority_order BIGINT NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    encrypted_payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_coverages_patient
    ON coverages (patient_id, priority_order, coverage_id);

CREATE TABLE IF NOT EXISTS chart_amendments (
    amendment_id TEXT COLLATE "C" PRIMARY KEY,
    patient_id TEXT COLLATE "C" NOT NULL,
    target_resource_type TEXT NOT NULL,
    target_resource_id TEXT COLLATE "C" NOT NULL,
    version_num BIGINT NOT NULL,
    amendment_status TEXT NOT NULL,
    author_id TEXT COLLATE "C" NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    encrypted_payload TEXT NOT NULL,
    UNIQUE (patient_id, version_num)
);

CREATE OR REPLACE FUNCTION nextehr_chart_amendments_guard()
RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'chart_amendments rows are immutable; UPDATE forbidden';
    ELSIF TG_OP = 'TRUNCATE' THEN
        RAISE EXCEPTION 'chart_amendments rows are immutable; TRUNCATE forbidden';
    ELSIF TG_OP = 'DELETE' THEN
        IF COALESCE(current_setting('nextehr.shred_mode', true), 'off') <> 'on' THEN
            RAISE EXCEPTION 'chart_amendments rows are immutable; DELETE forbidden outside vault shred';
        END IF;
        RETURN OLD;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_chart_amendments_no_update ON chart_amendments;
CREATE TRIGGER trg_chart_amendments_no_update
    BEFORE UPDATE ON chart_amendments
    FOR EACH ROW EXECUTE FUNCTION nextehr_chart_amendments_guard();

DROP TRIGGER IF EXISTS trg_chart_amendments_no_delete ON chart_amendments;
CREATE TRIGGER trg_chart_amendments_no_delete
    BEFORE DELETE ON chart_amendments
    FOR EACH ROW EXECUTE FUNCTION nextehr_chart_amendments_guard();

DROP TRIGGER IF EXISTS trg_chart_amendments_no_truncate ON chart_amendments;
CREATE TRIGGER trg_chart_amendments_no_truncate
    BEFORE TRUNCATE ON chart_amendments
    FOR EACH STATEMENT EXECUTE FUNCTION nextehr_chart_amendments_guard();

CREATE TABLE IF NOT EXISTS superbills (
    superbill_id TEXT COLLATE "C" PRIMARY KEY,
    claim_control_id TEXT COLLATE "C" NOT NULL,
    patient_id TEXT COLLATE "C" NOT NULL,
    encounter_id TEXT,
    facility_id TEXT COLLATE "C" NOT NULL,
    rendering_clinician_id TEXT COLLATE "C" NOT NULL,
    coverage_id TEXT,
    service_date TEXT COLLATE "C" NOT NULL,
    place_of_service TEXT NOT NULL,
    status TEXT NOT NULL,
    total_charge_cents BIGINT NOT NULL,
    part2_tpo_consent_attested BIGINT NOT NULL DEFAULT 0,
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    encrypted_payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_superbills_patient
    ON superbills (patient_id, created_at, superbill_id);

ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS facility_id TEXT;
ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS step_up_pin_salt TEXT;
ALTER TABLE user_accounts ADD COLUMN IF NOT EXISTS step_up_pin_sha256 TEXT;
ALTER TABLE oauth_auth_codes ADD COLUMN IF NOT EXISTS patient_id TEXT COLLATE "C";
ALTER TABLE consent_grants ADD COLUMN IF NOT EXISTS created_seq BIGINT GENERATED BY DEFAULT AS IDENTITY;
ALTER TABLE proposals ADD COLUMN IF NOT EXISTS created_seq BIGINT GENERATED BY DEFAULT AS IDENTITY;
ALTER TABLE fhir_resource_history ADD COLUMN IF NOT EXISTS recorded_epoch_us BIGINT NOT NULL DEFAULT 0;
ALTER TABLE step_up_challenges ADD COLUMN IF NOT EXISTS action_scope TEXT NOT NULL DEFAULT 'proposal_override';
ALTER TABLE step_up_challenges ADD COLUMN IF NOT EXISTS target_id TEXT;

UPDATE oauth_auth_codes
   SET patient_id = (record_json::jsonb ->> 'patient_id')
 WHERE patient_id IS NULL;

DELETE FROM step_up_challenges
 WHERE proposal_id IN (
     SELECT proposal_id FROM proposals
      WHERE patient_id IN (SELECT patient_id FROM patient_keys WHERE shredded_at IS NOT NULL)
 );
DELETE FROM commit_intents
 WHERE proposal_id IN (
     SELECT proposal_id FROM proposals
      WHERE patient_id IN (SELECT patient_id FROM patient_keys WHERE shredded_at IS NOT NULL)
 );
DELETE FROM erx_transmissions
 WHERE proposal_id IN (
     SELECT proposal_id FROM proposals
      WHERE patient_id IN (SELECT patient_id FROM patient_keys WHERE shredded_at IS NOT NULL)
 );
DELETE FROM remote_commit_claims
 WHERE proposal_id IN (
     SELECT proposal_id FROM proposals
      WHERE patient_id IN (SELECT patient_id FROM patient_keys WHERE shredded_at IS NOT NULL)
 );
DELETE FROM share_sessions
 WHERE patient_id IN (SELECT patient_id FROM patient_keys WHERE shredded_at IS NOT NULL);
DELETE FROM share_links
 WHERE patient_id IN (SELECT patient_id FROM patient_keys WHERE shredded_at IS NOT NULL);
DELETE FROM oauth_auth_codes
 WHERE patient_id IN (SELECT patient_id FROM patient_keys WHERE shredded_at IS NOT NULL);
DELETE FROM user_accounts
 WHERE role = 'patient'
   AND user_id IN (SELECT patient_id FROM patient_keys WHERE shredded_at IS NOT NULL);
"#;

pub const PG_MIGRATION_V004_CONVERSATION_STUDIO: &str = r#"
CREATE TABLE IF NOT EXISTS patient_visit_agendas (
    patient_id TEXT COLLATE "C" PRIMARY KEY,
    facility_id TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    encrypted_payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS encounter_conversations (
    conversation_id TEXT COLLATE "C" PRIMARY KEY,
    patient_id TEXT COLLATE "C" NOT NULL,
    facility_id TEXT COLLATE "C" NOT NULL,
    clinician_id TEXT COLLATE "C" NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL,
    updated_at TEXT COLLATE "C" NOT NULL,
    pvs_published BIGINT NOT NULL DEFAULT 0,
    pvs_published_at TEXT COLLATE "C",
    encrypted_payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_encounter_conversations_patient_updated
    ON encounter_conversations (patient_id, updated_at);
"#;

pub const PG_MIGRATIONS: &[(&str, &str, &str)] = &[
    (
        "v001_initial_vault",
        "Initial encrypted FHIR vault, PKCE/SMART state, consent grants, proposals, and HMAC audit chain",
        PG_MIGRATION_V001_INITIAL_VAULT,
    ),
    (
        "v002_v09_clinical",
        "Encrypted clinical In Basket and message center",
        PG_MIGRATION_V002_V09_CLINICAL,
    ),
    (
        "v003_v10_standard_ehr",
        "Multi-facility ABAC, derived general-sensitivity search index, scheduling, coverage, immutable HMAC amendments, superbills, and KEK canary",
        PG_MIGRATION_V003_V10_STANDARD_EHR,
    ),
    (
        "v004_conversation_studio",
        "Encrypted pre-visit patient agendas and live safety-checked encounter conversations with PVS publication metadata",
        PG_MIGRATION_V004_CONVERSATION_STUDIO,
    ),
];

// ---- Strict `live_phi` Postgres TLS & Dev-Password Policy (`P1-5`) ----

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1"
}

fn url_has_sslrootcert(database_url: &str) -> bool {
    let Some((_, query)) = database_url.split_once('?') else {
        return false;
    };
    let query = query.split('#').next().unwrap_or(query);
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && matches!(
                k.trim().to_ascii_lowercase().as_str(),
                "sslrootcert" | "ssl-root-cert" | "ssl-ca"
            )
            && !v.trim().is_empty()
        {
            return true;
        }
    }
    false
}

pub fn validate_schema_identifier(schema_name: &str) -> Result<(), StoreError> {
    let bytes = schema_name.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return Err(StoreError::Backend(
            "Invalid PostgreSQL schema name length".to_string(),
        ));
    }
    let first_ok = bytes[0].is_ascii_alphabetic() || bytes[0] == b'_';
    let rest_ok = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !first_ok || !rest_ok {
        return Err(StoreError::Backend(format!(
            "Invalid PostgreSQL schema identifier '{}'",
            schema_name
        )));
    }
    Ok(())
}

/// Validates `NEXTEHR_DATABASE_URL` against `DataClass` startup security policy (`P1-5`).
pub fn validate_postgres_url_policy(
    database_url: &str,
    data_class: DataClass,
) -> Result<PgConnectOptions, StoreError> {
    let trimmed = database_url.trim();
    if !(trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://")) {
        return Err(StoreError::Backend(
            "NEXTEHR_DATABASE_URL must start with postgres:// or postgresql://".to_string(),
        ));
    }
    if data_class == DataClass::LivePhi && trimmed.contains("nextehr_dev_only") {
        return Err(StoreError::Backend(
            "Default development database password 'nextehr_dev_only' is forbidden in live_phi mode"
                .to_string(),
        ));
    }
    let opts = PgConnectOptions::from_str(trimmed)
        .map_err(|e| StoreError::Backend(format!("Invalid PostgreSQL URL: {}", e)))?;

    if data_class == DataClass::LivePhi
        && opts.get_socket().is_none()
        && !is_loopback_host(opts.get_host())
    {
        let ssl_mode = opts.get_ssl_mode();
        let has_ca = url_has_sslrootcert(trimmed);
        let ok = match ssl_mode {
            PgSslMode::VerifyFull => true,
            PgSslMode::VerifyCa => has_ca,
            PgSslMode::Disable | PgSslMode::Allow | PgSslMode::Prefer | PgSslMode::Require => false,
        };
        if !ok {
            return Err(StoreError::Backend(
                "live_phi mode requires sslmode=verify-full (or sslmode=verify-ca with sslrootcert=) for non-loopback PostgreSQL hosts"
                    .to_string(),
            ));
        }
    }
    Ok(opts)
}

// ---- SQLx Error & Row Mapping ----

fn map_sqlx_err(err: SqlxError) -> DbErr {
    match err {
        SqlxError::RowNotFound => DbErr::NoRows,
        SqlxError::Database(db_err) => {
            if let Some(code) = db_err.code() {
                DbErr::backend(format!("[sqlstate {}] {}", code, db_err.message()))
            } else {
                DbErr::backend(db_err.message().to_string())
            }
        }
        SqlxError::PoolTimedOut => DbErr::Store(StoreError::UnknownOutcome(
            "PostgreSQL connection pool acquire timed out".to_string(),
        )),
        other => DbErr::backend(other.to_string()),
    }
}

fn bind_pg_arguments(params: Vec<SqlValue>) -> Result<PgArguments, DbErr> {
    let mut args = PgArguments::default();
    for val in params {
        let res = match val {
            SqlValue::Null(SqlKind::Int) => args.add(None::<i64>),
            SqlValue::Null(SqlKind::Real) => args.add(None::<f64>),
            SqlValue::Null(SqlKind::Text) => args.add(None::<String>),
            SqlValue::Int(v) => args.add(v),
            SqlValue::Real(v) => args.add(v),
            SqlValue::Text(s) => args.add(s),
        };
        res.map_err(|e| DbErr::backend(format!("Postgres parameter bind error: {}", e)))?;
    }
    Ok(args)
}

fn decode_pg_row(pg_row: &PgRow) -> Result<Row, DbErr> {
    let cols = pg_row.columns();
    let mut values = Vec::with_capacity(cols.len());
    for (idx, col) in cols.iter().enumerate() {
        let raw = pg_row.try_get_raw(idx).map_err(map_sqlx_err)?;
        let tname = col.type_info().name();
        if raw.is_null() || tname.eq_ignore_ascii_case("VOID") {
            let kind = match tname {
                "INT8" | "INT4" | "INT2" | "BOOL" => SqlKind::Int,
                "FLOAT8" | "FLOAT4" => SqlKind::Real,
                _ => SqlKind::Text,
            };
            values.push(SqlValue::Null(kind));
            continue;
        }
        let val = match tname {
            "BOOL" => {
                let b = <bool as Decode<Postgres>>::decode(raw)
                    .map_err(|e| DbErr::backend(format!("PG BOOL decode error: {}", e)))?;
                SqlValue::Int(i64::from(b))
            }
            "INT8" => {
                let v = <i64 as Decode<Postgres>>::decode(raw)
                    .map_err(|e| DbErr::backend(format!("PG INT8 decode error: {}", e)))?;
                SqlValue::Int(v)
            }
            "INT4" => {
                let v = <i32 as Decode<Postgres>>::decode(raw)
                    .map_err(|e| DbErr::backend(format!("PG INT4 decode error: {}", e)))?;
                SqlValue::Int(i64::from(v))
            }
            "INT2" => {
                let v = <i16 as Decode<Postgres>>::decode(raw)
                    .map_err(|e| DbErr::backend(format!("PG INT2 decode error: {}", e)))?;
                SqlValue::Int(i64::from(v))
            }
            "FLOAT8" => {
                let v = <f64 as Decode<Postgres>>::decode(raw)
                    .map_err(|e| DbErr::backend(format!("PG FLOAT8 decode error: {}", e)))?;
                SqlValue::Real(v)
            }
            "FLOAT4" => {
                let v = <f32 as Decode<Postgres>>::decode(raw)
                    .map_err(|e| DbErr::backend(format!("PG FLOAT4 decode error: {}", e)))?;
                SqlValue::Real(f64::from(v))
            }
            "TIMESTAMPTZ" => {
                let dt = <DateTime<Utc> as Decode<Postgres>>::decode(raw)
                    .map_err(|e| DbErr::backend(format!("PG TIMESTAMPTZ decode error: {}", e)))?;
                SqlValue::Text(fmt_utc_micros(dt))
            }
            _ => {
                let s = <String as Decode<Postgres>>::decode(raw).map_err(|e| {
                    DbErr::backend(format!("PG {} text decode error: {}", tname, e))
                })?;
                SqlValue::Text(s)
            }
        };
        values.push(val);
    }
    Ok(Row { values })
}

// ---- Dedicated-Connection Migration Runner (`R2-P1-6`) ----

async fn run_pg_migrations(pool: &PgPool) -> Result<(), StoreError> {
    let mut conn = pool
        .acquire()
        .await
        .map_err(|e| StoreError::Backend(format!("Failed to acquire migration conn: {}", e)))?;

    (&mut *conn)
        .execute("SELECT pg_advisory_lock(5, 0)")
        .await
        .map_err(|e| {
            StoreError::Backend(format!("Failed to acquire migration lock (5,0): {}", e))
        })?;

    let result = apply_pg_migrations_locked(&mut conn).await;

    let unlock_res = (&mut *conn)
        .execute("SELECT pg_advisory_unlock(5, 0)")
        .await;

    result?;
    unlock_res.map_err(|e| {
        StoreError::Backend(format!("Failed to release migration lock (5,0): {}", e))
    })?;
    Ok(())
}

async fn apply_pg_migrations_locked(conn: &mut PgConnection) -> Result<(), StoreError> {
    (&mut *conn)
        .execute(
            r#"
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version TEXT COLLATE "C" PRIMARY KEY,
                description TEXT NOT NULL,
                applied_at TEXT COLLATE "C" NOT NULL,
                checksum_sha256 TEXT NOT NULL
            );
            "#,
        )
        .await
        .map_err(|e| StoreError::Backend(format!("Failed creating schema_migrations: {}", e)))?;

    for (version, description, ddl_sql) in PG_MIGRATIONS {
        let checksum = sha256_hex(ddl_sql.as_bytes());
        let mut check_args = PgArguments::default();
        check_args
            .add(*version)
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let existing = (&mut *conn)
            .fetch_optional(query_with::<Postgres, _>(
                "SELECT checksum_sha256 FROM schema_migrations WHERE version = $1",
                check_args,
            ))
            .await
            .map_err(|e| StoreError::Backend(format!("Migration lookup failed: {}", e)))?;

        if let Some(row) = existing {
            let stored_sha: String = row
                .try_get(0)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            if stored_sha != checksum {
                return Err(StoreError::Backend(format!(
                    "schema_migrations checksum mismatch on {}: expected {}, stored {}",
                    version, checksum, stored_sha
                )));
            }
            continue;
        }

        (&mut *conn)
            .execute("BEGIN; SET LOCAL statement_timeout = 0;")
            .await
            .map_err(|e| StoreError::Backend(format!("Migration BEGIN failed: {}", e)))?;

        if let Err(e) = (&mut *conn).execute(*ddl_sql).await {
            let _ = (&mut *conn).execute("ROLLBACK").await;
            return Err(StoreError::Backend(format!(
                "PostgreSQL migration {} failed: {}",
                version, e
            )));
        }

        let applied_at = fmt_utc_micros(Utc::now());
        let mut ins_args = PgArguments::default();
        let bind_res = ins_args
            .add(*version)
            .and_then(|()| ins_args.add(*description))
            .and_then(|()| ins_args.add(applied_at))
            .and_then(|()| ins_args.add(checksum));
        if let Err(e) = bind_res {
            let _ = (&mut *conn).execute("ROLLBACK").await;
            return Err(StoreError::Backend(e.to_string()));
        }

        if let Err(e) = (&mut *conn)
            .execute(query_with::<Postgres, _>(
                "INSERT INTO schema_migrations (version, description, applied_at, checksum_sha256)
                 VALUES ($1, $2, $3, $4)",
                ins_args,
            ))
            .await
        {
            let _ = (&mut *conn).execute("ROLLBACK").await;
            return Err(StoreError::Backend(format!(
                "Recording migration {} failed: {}",
                version, e
            )));
        }

        (&mut *conn)
            .execute("COMMIT")
            .await
            .map_err(|e| StoreError::Backend(format!("Migration COMMIT failed: {}", e)))?;
    }

    Ok(())
}

// ---- `PgSession` Actor Bridge (`30s` Budget -> `StoreError::UnknownOutcome`) ----

enum PgCmd {
    Begin(SyncSender<Result<(), DbErr>>),
    Commit(SyncSender<Result<(), DbErr>>),
    Rollback(Option<SyncSender<Result<(), DbErr>>>),
    AdvisoryLock {
        ns: LockNs,
        key: String,
        reply: SyncSender<Result<(), DbErr>>,
    },
    Execute {
        sql: String,
        params: Vec<SqlValue>,
        reply: SyncSender<Result<u64, DbErr>>,
    },
    Query {
        sql: String,
        params: Vec<SqlValue>,
        reply: SyncSender<Result<Vec<Row>, DbErr>>,
    },
    Batch {
        sql: String,
        reply: SyncSender<Result<(), DbErr>>,
    },
}

pub struct PgSession {
    cmd_tx: tokio::sync::mpsc::UnboundedSender<PgCmd>,
}

fn check_not_bridge_thread() -> Result<(), StoreError> {
    if matches!(
        std::thread::current().name(),
        Some("nextehr-pg-runtime" | "nextehr-pg-io")
    ) {
        return Err(StoreError::Backend(
            "PgRuntimeBridge re-entrancy forbidden".to_string(),
        ));
    }
    Ok(())
}

fn recv_with_budget<T>(rx: std::sync::mpsc::Receiver<Result<T, DbErr>>) -> Result<T, DbErr> {
    match rx.recv_timeout(BRIDGE_TIMEOUT) {
        Ok(res) => res,
        Err(RecvTimeoutError::Timeout) => Err(DbErr::Store(StoreError::UnknownOutcome(
            "Postgres query timed out; transaction outcome indeterminate".to_string(),
        ))),
        Err(RecvTimeoutError::Disconnected) => Err(DbErr::backend(
            "PgRuntimeBridge session worker disconnected".to_string(),
        )),
    }
}

impl PgSession {
    pub fn begin(&self) -> Result<(), DbErr> {
        let (tx, rx) = sync_channel(1);
        self.cmd_tx
            .send(PgCmd::Begin(tx))
            .map_err(|_| DbErr::backend("PgSession channel closed"))?;
        recv_with_budget(rx)
    }

    pub fn commit(&self) -> Result<(), DbErr> {
        let (tx, rx) = sync_channel(1);
        self.cmd_tx
            .send(PgCmd::Commit(tx))
            .map_err(|_| DbErr::backend("PgSession channel closed"))?;
        recv_with_budget(rx)
    }

    pub fn rollback_nowait(&self) {
        let _ = self.cmd_tx.send(PgCmd::Rollback(None));
    }

    pub fn advisory_xact_lock(&self, ns: LockNs, key: &str) -> Result<(), DbErr> {
        let (tx, rx) = sync_channel(1);
        self.cmd_tx
            .send(PgCmd::AdvisoryLock {
                ns,
                key: key.to_string(),
                reply: tx,
            })
            .map_err(|_| DbErr::backend("PgSession channel closed"))?;
        recv_with_budget(rx)
    }

    pub fn execute(&self, sql: &str, params: Vec<SqlValue>) -> Result<u64, DbErr> {
        let (tx, rx) = sync_channel(1);
        self.cmd_tx
            .send(PgCmd::Execute {
                sql: to_pg_placeholders(sql),
                params,
                reply: tx,
            })
            .map_err(|_| DbErr::backend("PgSession channel closed"))?;
        recv_with_budget(rx)
    }

    pub fn query(&self, sql: &str, params: Vec<SqlValue>) -> Result<Vec<Row>, DbErr> {
        let (tx, rx) = sync_channel(1);
        self.cmd_tx
            .send(PgCmd::Query {
                sql: to_pg_placeholders(sql),
                params,
                reply: tx,
            })
            .map_err(|_| DbErr::backend("PgSession channel closed"))?;
        recv_with_budget(rx)
    }

    pub fn batch(&self, sql: &str) -> Result<(), DbErr> {
        let (tx, rx) = sync_channel(1);
        self.cmd_tx
            .send(PgCmd::Batch {
                sql: sql.to_string(),
                reply: tx,
            })
            .map_err(|_| DbErr::backend("PgSession channel closed"))?;
        recv_with_budget(rx)
    }
}

async fn run_pg_session_worker(
    pool: PgPool,
    init_reply: SyncSender<Result<(), DbErr>>,
    mut cmd_rx: tokio::sync::mpsc::UnboundedReceiver<PgCmd>,
) {
    let mut conn = match pool.acquire().await {
        Ok(c) => {
            let _ = init_reply.send(Ok(()));
            c
        }
        Err(e) => {
            let _ = init_reply.send(Err(map_sqlx_err(e)));
            return;
        }
    };

    let mut in_tx = false;
    let mut max_lock_rank: u8 = 0;
    let mut held_locks: HashSet<(u8, String)> = HashSet::new();

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            PgCmd::Begin(reply) => {
                let res = (&mut *conn)
                    .execute("BEGIN")
                    .await
                    .map(|_| {
                        in_tx = true;
                        max_lock_rank = 0;
                        held_locks.clear();
                    })
                    .map_err(map_sqlx_err);
                let _ = reply.send(res);
            }
            PgCmd::Commit(reply) => {
                let res = (&mut *conn)
                    .execute("COMMIT")
                    .await
                    .map(|_| {
                        in_tx = false;
                        max_lock_rank = 0;
                        held_locks.clear();
                    })
                    .map_err(map_sqlx_err);
                let _ = reply.send(res);
            }
            PgCmd::Rollback(reply) => {
                let res = (&mut *conn)
                    .execute("ROLLBACK")
                    .await
                    .map(|_| {})
                    .map_err(map_sqlx_err);
                in_tx = false;
                max_lock_rank = 0;
                held_locks.clear();
                if let Some(r) = reply {
                    let _ = r.send(res);
                }
            }
            PgCmd::AdvisoryLock { ns, key, reply } => {
                if !in_tx {
                    let _ = reply.send(Err(DbErr::backend(
                        "pg_advisory_xact_lock requires an active transaction",
                    )));
                    continue;
                }
                let rank = ns.rank();
                let lock_id = (rank, key.clone());
                if held_locks.contains(&lock_id) {
                    let _ = reply.send(Ok(()));
                    continue;
                }
                if rank < max_lock_rank {
                    let _ = reply.send(Err(DbErr::backend(format!(
                        "Advisory lock hierarchy violation: attempted rank {} after rank {}",
                        rank, max_lock_rank
                    ))));
                    continue;
                }
                let res = match ns {
                    LockNs::KekShared => (&mut *conn)
                        .execute("SELECT pg_advisory_xact_lock_shared(6, 0)")
                        .await
                        .map(|_| ())
                        .map_err(map_sqlx_err),
                    LockNs::KekExclusive => (&mut *conn)
                        .execute("SELECT pg_advisory_xact_lock(6, 0)")
                        .await
                        .map(|_| ())
                        .map_err(map_sqlx_err),
                    LockNs::Audit => (&mut *conn)
                        .execute("SELECT pg_advisory_xact_lock(1, 0)")
                        .await
                        .map(|_| ())
                        .map_err(map_sqlx_err),
                    LockNs::Patient | LockNs::Schedule | LockNs::Amendment => {
                        let mut args = PgArguments::default();
                        let bind_res = args
                            .add(ns.namespace())
                            .and_then(|()| args.add(key.clone()));
                        match bind_res {
                            Ok(()) => (&mut *conn)
                                .execute(query_with::<Postgres, _>(
                                    "SELECT pg_advisory_xact_lock($1::int4, hashtext($2))",
                                    args,
                                ))
                                .await
                                .map(|_| ())
                                .map_err(map_sqlx_err),
                            Err(e) => Err(DbErr::backend(e.to_string())),
                        }
                    }
                };
                if res.is_ok() {
                    max_lock_rank = rank;
                    held_locks.insert(lock_id);
                }
                let _ = reply.send(res);
            }
            PgCmd::Execute { sql, params, reply } => {
                let res = match bind_pg_arguments(params) {
                    Ok(args) => (&mut *conn)
                        .execute(query_with::<Postgres, _>(sql.as_str(), args))
                        .await
                        .map(|qr| qr.rows_affected())
                        .map_err(map_sqlx_err),
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            PgCmd::Query { sql, params, reply } => {
                let res = match bind_pg_arguments(params) {
                    Ok(args) => match (&mut *conn)
                        .fetch_all(query_with::<Postgres, _>(sql.as_str(), args))
                        .await
                    {
                        Ok(pg_rows) => {
                            let mut out = Vec::with_capacity(pg_rows.len());
                            let mut err = None;
                            for r in &pg_rows {
                                match decode_pg_row(r) {
                                    Ok(decoded) => out.push(decoded),
                                    Err(e) => {
                                        err = Some(e);
                                        break;
                                    }
                                }
                            }
                            match err {
                                Some(e) => Err(e),
                                None => Ok(out),
                            }
                        }
                        Err(e) => Err(map_sqlx_err(e)),
                    },
                    Err(e) => Err(e),
                };
                let _ = reply.send(res);
            }
            PgCmd::Batch { sql, reply } => {
                let res = (&mut *conn)
                    .execute(sql.as_str())
                    .await
                    .map(|_| ())
                    .map_err(map_sqlx_err);
                let _ = reply.send(res);
            }
        }
    }

    if in_tx {
        let _ = (&mut *conn).execute("ROLLBACK").await;
    }
}

// ---- `PgRuntimeBridgeInner` & `PostgresFhirStore` (`P1-4`) ----

struct PgRuntimeBridgeInner {
    pool: PgPool,
    handle: tokio::runtime::Handle,
    shutdown_tx: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

impl Drop for PgRuntimeBridgeInner {
    fn drop(&mut self) {
        // Fires ONLY when the last Arc<PgRuntimeBridgeInner> clone drops.
        if let Ok(mut guard) = self.shutdown_tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.send(());
        }
    }
}

#[derive(Clone)]
pub struct PostgresFhirStore {
    bridge: Arc<PgRuntimeBridgeInner>,
    audit_hmac_key: Vec<u8>,
    key_provider: Arc<RwLock<Arc<dyn KeyProvider>>>,
    schema_name: String,
}

impl PostgresFhirStore {
    pub fn open_url(
        database_url: &str,
        audit_hmac_key: impl Into<Vec<u8>>,
        key_provider: Arc<dyn KeyProvider>,
        data_class: DataClass,
    ) -> Result<Self, StoreError> {
        Self::open_in_schema(
            database_url,
            "public",
            audit_hmac_key,
            key_provider,
            data_class,
        )
    }

    pub fn open_in_schema(
        database_url: &str,
        schema_name: &str,
        audit_hmac_key: impl Into<Vec<u8>>,
        key_provider: Arc<dyn KeyProvider>,
        data_class: DataClass,
    ) -> Result<Self, StoreError> {
        check_not_bridge_thread()?;
        validate_schema_identifier(schema_name)?;
        let connect_opts = validate_postgres_url_policy(database_url, data_class)?;
        let schema_owned = schema_name.to_string();
        let schema_for_thread = schema_owned.clone();

        let (init_tx, init_rx) = sync_channel::<
            Result<
                (
                    PgPool,
                    tokio::runtime::Handle,
                    tokio::sync::oneshot::Sender<()>,
                ),
                StoreError,
            >,
        >(1);

        std::thread::Builder::new()
            .name("nextehr-pg-runtime".to_string())
            .spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .thread_name("nextehr-pg-io")
                    .enable_all()
                    .build()
                {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = init_tx.send(Err(StoreError::Backend(format!(
                            "Failed to build nextehr-pg-runtime Tokio runtime: {}",
                            e
                        ))));
                        return;
                    }
                };

                let handle = rt.handle().clone();
                rt.block_on(async move {
                    if schema_for_thread != "public" {
                        let boot_pool = match PgPoolOptions::new()
                            .max_connections(1)
                            .acquire_timeout(POOL_ACQUIRE_TIMEOUT)
                            .connect_with(connect_opts.clone())
                            .await
                        {
                            Ok(p) => p,
                            Err(e) => {
                                let _ = init_tx.send(Err(StoreError::Backend(format!(
                                    "Failed connecting to PostgreSQL for schema init: {}",
                                    e
                                ))));
                                return;
                            }
                        };
                        let create_sql =
                            format!("CREATE SCHEMA IF NOT EXISTS \"{}\"", schema_for_thread);
                        let create_res = (&boot_pool).execute(create_sql.as_str()).await;
                        boot_pool.close().await;
                        if let Err(e) = create_res {
                            let _ = init_tx.send(Err(StoreError::Backend(format!(
                                "Failed creating PostgreSQL schema '{}': {}",
                                schema_for_thread, e
                            ))));
                            return;
                        }
                    }

                    let schema_hook = schema_for_thread.clone();
                    let pool = match PgPoolOptions::new()
                        .max_connections(24)
                        .acquire_timeout(POOL_ACQUIRE_TIMEOUT)
                        .after_connect(move |conn, _meta| {
                            let init_sql = if schema_hook != "public" {
                                format!(
                                    "SET search_path TO \"{}\"; \
                                     SET statement_timeout = '15s'; \
                                     SET idle_in_transaction_session_timeout = '30s';",
                                    schema_hook
                                )
                            } else {
                                "SET statement_timeout = '15s'; \
                                 SET idle_in_transaction_session_timeout = '30s';"
                                    .to_string()
                            };
                            Box::pin(async move {
                                use sqlx_core::connection::Connection as _;
                                conn.ping().await?;
                                (&mut *conn).execute(init_sql.as_str()).await?;
                                Ok(())
                            })
                        })
                        .connect_with(connect_opts)
                        .await
                    {
                        Ok(p) => p,
                        Err(e) => {
                            let _ = init_tx.send(Err(StoreError::Backend(format!(
                                "PostgreSQL pool connect failed: {}",
                                e
                            ))));
                            return;
                        }
                    };

                    if let Err(e) = run_pg_migrations(&pool).await {
                        pool.close().await;
                        let _ = init_tx.send(Err(e));
                        return;
                    }

                    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
                    if init_tx
                        .send(Ok((pool.clone(), handle, shutdown_tx)))
                        .is_err()
                    {
                        pool.close().await;
                        return;
                    }

                    let _ = shutdown_rx.await;
                    pool.close().await;
                });
            })
            .map_err(|e| {
                StoreError::Backend(format!("Failed spawning nextehr-pg-runtime thread: {}", e))
            })?;

        let (pool, handle, shutdown_tx) = match init_rx.recv_timeout(BRIDGE_TIMEOUT) {
            Ok(Ok(tuple)) => tuple,
            Ok(Err(e)) => return Err(e),
            Err(RecvTimeoutError::Timeout) => {
                return Err(StoreError::UnknownOutcome(
                    "PostgreSQL startup & migration timed out".to_string(),
                ));
            }
            Err(RecvTimeoutError::Disconnected) => {
                return Err(StoreError::Backend(
                    "PostgreSQL startup thread terminated unexpectedly".to_string(),
                ));
            }
        };

        let store = Self {
            bridge: Arc::new(PgRuntimeBridgeInner {
                pool,
                handle,
                shutdown_tx: Mutex::new(Some(shutdown_tx)),
            }),
            audit_hmac_key: audit_hmac_key.into(),
            key_provider: Arc::new(RwLock::new(key_provider)),
            schema_name: schema_owned,
        };

        store.verify_or_init_kek_canary(Utc::now())?;
        let lexicon = ClinicalLexicon::default();
        store.ensure_search_index_current(&lexicon)?;
        Ok(store)
    }

    pub fn schema_name(&self) -> &str {
        &self.schema_name
    }

    /// Drops an isolated non-public PostgreSQL test schema (`DROP SCHEMA "<name>" CASCADE`).
    pub fn drop_isolated_schema(&self) -> Result<(), StoreError> {
        if self.schema_name == "public" {
            return Err(StoreError::Backend(
                "Refusing to drop 'public' PostgreSQL schema".to_string(),
            ));
        }
        validate_schema_identifier(&self.schema_name)?;
        let session = self.open_session()?;
        let sql = format!("DROP SCHEMA IF EXISTS \"{}\" CASCADE", self.schema_name);
        session.batch(&sql).map_err(StoreError::from)
    }

    pub fn open_session(&self) -> Result<PgSession, StoreError> {
        check_not_bridge_thread()?;
        let (cmd_tx, cmd_rx) = tokio::sync::mpsc::unbounded_channel();
        let (init_tx, init_rx) = sync_channel(1);
        let pool = self.bridge.pool.clone();
        self.bridge.handle.spawn(async move {
            run_pg_session_worker(pool, init_tx, cmd_rx).await;
        });
        recv_with_budget(init_rx).map_err(StoreError::from)?;
        Ok(PgSession { cmd_tx })
    }

    /// Non-blocking async bridge executing blocking session orchestration on an OS worker
    /// thread (never blocking `nextehr-pg-io`) and resolving via `tokio::sync::oneshot::channel()`.
    async fn run_async<R, F>(&self, op: F) -> Result<R, StoreError>
    where
        R: Send + 'static,
        F: FnOnce(PostgresFhirStore) -> R + Send + 'static,
    {
        let this = self.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        if let Err(e) = std::thread::Builder::new()
            .name("nextehr-pg-call".to_string())
            .spawn(move || {
                let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| op(this)));
                let _ = tx.send(res);
            })
        {
            return Err(StoreError::Backend(format!(
                "PostgreSQL async bridge spawn failed: {}",
                e
            )));
        }
        match rx.await {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(_)) => Err(StoreError::Backend(
                "PostgreSQL async bridge worker panicked".to_string(),
            )),
            Err(_) => Err(StoreError::Backend(
                "PostgreSQL async bridge oneshot cancelled".to_string(),
            )),
        }
    }
}

impl SqlStoreCore for PostgresFhirStore {
    fn engine_label(&self) -> &'static str {
        "postgres"
    }

    fn audit_hmac_key(&self) -> &[u8] {
        &self.audit_hmac_key
    }

    fn key_provider_lock(&self) -> &RwLock<Arc<dyn KeyProvider>> {
        &self.key_provider
    }

    fn open_db_conn(&self) -> Result<DbConn<'_>, StoreError> {
        Ok(DbConn::Pg(self.open_session()?))
    }
}

impl EhrBackend for PostgresFhirStore {
    fn db_engine_name(&self) -> &'static str {
        "postgres"
    }

    fn get_db_engine_status(&self) -> Result<DbEngineStatusResponse, StoreError> {
        core_ops::get_db_engine_status(self)
    }

    fn has_any_vault_initialized(&self) -> Result<bool, StoreError> {
        core_ops::has_any_vault_initialized(self)
    }

    fn active_kek_id(&self) -> String {
        core_ops::active_kek_id(self)
    }

    fn verify_or_init_kek_canary(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        core_ops::verify_or_init_kek_canary(self, now)
    }

    fn rotate_master_kek(
        &self,
        new_provider: Arc<dyn KeyProvider>,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError> {
        core_ops::rotate_master_kek(self, new_provider, now)
    }

    fn rotate_master_kek_to_provisioned_id(
        &self,
        new_kek_id: &str,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError> {
        core_ops::rotate_master_kek_to_provisioned_id(self, new_kek_id, actor_id, now)
    }

    fn ensure_search_index_current(&self, lexicon: &ClinicalLexicon) -> Result<usize, StoreError> {
        core_ops::ensure_search_index_current(self, lexicon)
    }

    fn upsert_envelope(&self, env: &StoredResourceEnvelope) -> Result<(), StoreError> {
        core_ops::upsert_envelope(self, env)
    }

    fn has_resource(
        &self,
        patient_id: &str,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<bool, StoreError> {
        core_ops::has_resource(self, patient_id, resource_type, resource_id)
    }

    fn record_clinician_entries(
        &self,
        patient_id: &str,
        envelopes: &[StoredResourceEnvelope],
        clinician_id: &str,
        action: &str,
        now: DateTime<Utc>,
    ) -> Result<String, StoreError> {
        core_ops::record_clinician_entries(self, patient_id, envelopes, clinician_id, action, now)
    }

    fn list_patients(&self) -> Result<Vec<PatientListEntry>, StoreError> {
        core_ops::list_patients(self, None)
    }

    fn list_patients_for_facility(
        &self,
        facility_id: &str,
    ) -> Result<Vec<PatientListEntry>, StoreError> {
        core_ops::list_patients(self, Some(facility_id))
    }

    fn import_fhir_bundle(
        &self,
        patient_id: &str,
        bundle: &Value,
        source_system: &str,
        trust_tier: TrustTier,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError> {
        core_ops::import_fhir_bundle(self, patient_id, bundle, source_system, trust_tier, now)
    }

    fn save_consent_grant(&self, grant: &ConsentGrant) -> Result<(), StoreError> {
        core_ops::save_consent_grant(self, grant)
    }

    fn list_grants_for_patient(&self, patient_id: &str) -> Result<Vec<ConsentGrant>, StoreError> {
        core_ops::list_grants_for_patient(self, patient_id)
    }

    fn lookup_active_grant_by_token(
        &self,
        raw_bearer: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsentGrant>, StoreError> {
        core_ops::lookup_active_grant_by_token(self, raw_bearer, now)
    }

    fn revoke_grant(
        &self,
        patient_id: &str,
        grant_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        core_ops::revoke_grant(self, patient_id, grant_id, now)
    }

    fn save_proposal(&self, proposal: &ClinicalProposal) -> Result<(), StoreError> {
        core_ops::save_proposal(self, proposal)
    }

    fn get_proposal(&self, proposal_id: &str) -> Result<Option<ClinicalProposal>, StoreError> {
        core_ops::get_proposal(self, proposal_id)
    }

    fn list_proposals_for_patient(
        &self,
        patient_id: &str,
    ) -> Result<Vec<ClinicalProposal>, StoreError> {
        core_ops::list_proposals_for_patient(self, patient_id)
    }

    fn reject_proposal(
        &self,
        proposal_id: &str,
        clinician_id: &str,
        clinician_name: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<ClinicalProposal, GateError> {
        core_ops::reject_proposal(self, proposal_id, clinician_id, clinician_name, reason, now)
    }

    fn create_share_link(
        &self,
        patient_id: &str,
        passcode: &str,
        include_sensitive: bool,
        include_unstructured_notes: bool,
        now: DateTime<Utc>,
        ttl_hours: i64,
    ) -> Result<ShareLinkRecord, StoreError> {
        core_ops::create_share_link(
            self,
            patient_id,
            passcode,
            include_sensitive,
            include_unstructured_notes,
            now,
            ttl_hours,
        )
    }

    fn get_share_link_meta(&self, share_id: &str) -> Result<Option<ShareLinkRecord>, StoreError> {
        core_ops::get_share_link_meta(self, share_id)
    }

    fn redeem_share_link(
        &self,
        share_id: &str,
        passcode: &str,
        clinician_name: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ShareSession>, StoreError> {
        core_ops::redeem_share_link(self, share_id, passcode, clinician_name, now)
    }

    fn revoke_share_link(
        &self,
        patient_id: &str,
        share_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        core_ops::revoke_share_link(self, patient_id, share_id, now)
    }

    fn lookup_share_session(
        &self,
        raw_token: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ShareSession>, StoreError> {
        core_ops::lookup_share_session(self, raw_token, now)
    }

    fn append_audit_event(
        &self,
        patient_id: &str,
        actor_kind: &str,
        actor_id: &str,
        action: &str,
        resource_refs: Vec<String>,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<String, StoreError> {
        core_ops::append_audit_event(
            self,
            patient_id,
            actor_kind,
            actor_id,
            action,
            resource_refs,
            payload_sha256,
            now,
        )
    }

    fn list_audit_events(&self, patient_id: &str) -> Result<Vec<AuditEventRecord>, StoreError> {
        core_ops::list_audit_events(self, patient_id)
    }

    fn verify_audit_chain(&self) -> Result<usize, String> {
        core_ops::verify_audit_chain(self)
    }

    fn tamper_latest_audit_for_test(&self) -> Result<(), String> {
        core_ops::tamper_latest_audit_for_test(self)
    }

    fn raw_stored_json_for_test(&self, patient_id: &str) -> Result<Vec<String>, String> {
        core_ops::raw_stored_json_for_test(self, patient_id)
    }

    fn corrupt_ciphertext_for_test(&self, patient_id: &str) -> Result<(), String> {
        core_ops::corrupt_ciphertext_for_test(self, patient_id)
    }

    fn tamper_sensitivity_tags_for_test(&self, patient_id: &str) -> Result<(), String> {
        core_ops::tamper_sensitivity_tags_for_test(self, patient_id)
    }

    fn count_patient_residual_rows_for_test(&self, patient_id: &str) -> Result<i64, String> {
        core_ops::count_patient_residual_rows_for_test(self, patient_id)
    }

    fn count_search_index_rows_for_test(&self, patient_id: Option<&str>) -> Result<i64, String> {
        core_ops::count_search_index_rows_for_test(self, patient_id)
    }

    fn count_sensitive_search_index_rows_for_test(&self) -> Result<i64, String> {
        core_ops::count_sensitive_search_index_rows_for_test(self)
    }

    fn verify_shred_table_coverage_for_test(&self) -> Result<(), String> {
        core_ops::verify_shred_table_coverage_for_test(self)
    }

    fn scan_all_plaintext_columns_for_test(&self, needle: &str) -> Result<Vec<String>, String> {
        core_ops::scan_all_plaintext_columns_for_test(self, needle)
    }

    fn try_raw_update_amendment_for_test(&self, amendment_id: &str) -> Result<(), String> {
        core_ops::try_raw_update_amendment_for_test(self, amendment_id)
    }

    fn try_raw_delete_amendment_for_test(&self, amendment_id: &str) -> Result<(), String> {
        core_ops::try_raw_delete_amendment_for_test(self, amendment_id)
    }

    fn try_raw_truncate_amendments_for_test(&self) -> Result<(), String> {
        core_ops::try_raw_truncate_amendments_for_test(self)
    }

    fn tamper_amendment_author_bypassing_triggers_for_test(
        &self,
        amendment_id: &str,
    ) -> Result<(), String> {
        core_ops::tamper_amendment_author_bypassing_triggers_for_test(self, amendment_id)
    }

    fn simulate_tail_delete_amendment_bypassing_triggers_for_test(
        &self,
        patient_id: &str,
    ) -> Result<(), String> {
        core_ops::simulate_tail_delete_amendment_bypassing_triggers_for_test(self, patient_id)
    }

    fn shred_patient_vault(&self, patient_id: &str, now: DateTime<Utc>) -> Result<(), StoreError> {
        core_ops::shred_patient_vault_with_policy(
            self,
            patient_id,
            "patient_owner",
            patient_id,
            "patient_self_shred",
            false,
            now,
        )
    }

    fn shred_patient_vault_with_policy(
        &self,
        patient_id: &str,
        actor_kind: &str,
        actor_id: &str,
        reason_code: &str,
        retain_dea_tombstone: bool,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        core_ops::shred_patient_vault_with_policy(
            self,
            patient_id,
            actor_kind,
            actor_id,
            reason_code,
            retain_dea_tombstone,
            now,
        )
    }

    fn is_patient_shredded(&self, patient_id: &str) -> Result<bool, StoreError> {
        core_ops::is_patient_shredded(self, patient_id)
    }

    fn export_audit_anchor(&self, now: DateTime<Utc>) -> Result<AuditHeadAnchor, StoreError> {
        core_ops::export_audit_anchor(self, now)
    }

    fn fetch_envelopes_as_of(
        &self,
        patient_id: &str,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        core_ops::fetch_envelopes_as_of(self, patient_id, as_of)
    }

    fn save_pkce_code(&self, rec: &PkceAuthCodeRecord) -> Result<(), StoreError> {
        core_ops::save_pkce_code(self, rec)
    }

    fn consume_pkce_code(
        &self,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PkceAuthCodeRecord>, StoreError> {
        core_ops::consume_pkce_code(self, code, now)
    }

    fn save_smart_launch_state(&self, rec: &SmartLaunchStateRecord) -> Result<(), StoreError> {
        core_ops::save_smart_launch_state(self, rec)
    }

    fn consume_smart_launch_state(
        &self,
        state: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<SmartLaunchStateRecord>, StoreError> {
        core_ops::consume_smart_launch_state(self, state, now)
    }

    fn create_step_up_challenge(
        &self,
        clinician_id: &str,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<StepUpChallengeRecord, StoreError> {
        core_ops::create_scoped_step_up_challenge(
            self,
            clinician_id,
            "proposal_override",
            Some(proposal_id),
            proposal_id,
            payload_sha256,
            now,
        )
    }

    fn create_scoped_step_up_challenge(
        &self,
        actor_id: &str,
        action_scope: &str,
        target_id: Option<&str>,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<StepUpChallengeRecord, StoreError> {
        core_ops::create_scoped_step_up_challenge(
            self,
            actor_id,
            action_scope,
            target_id,
            proposal_id,
            payload_sha256,
            now,
        )
    }

    fn verify_step_up_challenge(
        &self,
        challenge_id: &str,
        clinician_id: &str,
        nonce: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(String, DateTime<Utc>)>, StoreError> {
        core_ops::verify_step_up_challenge(self, challenge_id, clinician_id, nonce, now)
    }

    fn verify_staff_step_up_pin(
        &self,
        user_id: &str,
        step_up_pin: &str,
        client_ip: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        core_ops::verify_staff_step_up_pin(self, user_id, step_up_pin, client_ip, now)
    }

    fn consume_step_up_token(
        &self,
        raw_token: &str,
        clinician_id: &str,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        core_ops::consume_step_up_token(
            self,
            raw_token,
            clinician_id,
            proposal_id,
            payload_sha256,
            now,
        )
    }

    fn consume_scoped_step_up_token(
        &self,
        raw_token: &str,
        expected_actor_id: Option<&str>,
        expected_action_scope: &str,
        expected_target_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, StoreError> {
        core_ops::consume_scoped_step_up_token(
            self,
            raw_token,
            expected_actor_id,
            expected_action_scope,
            expected_target_id,
            now,
        )
    }

    fn claim_proposal_for_remote_commit(
        &self,
        proposal_id: &str,
        intent_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        core_ops::claim_proposal_for_remote_commit(self, proposal_id, intent_id, now)
    }

    fn release_remote_commit_claim(&self, proposal_id: &str) -> Result<(), StoreError> {
        core_ops::release_remote_commit_claim(self, proposal_id)
    }

    fn finalize_remote_commit_claim(
        &self,
        proposal_id: &str,
        claim_status: &str,
    ) -> Result<(), StoreError> {
        core_ops::finalize_remote_commit_claim(self, proposal_id, claim_status)
    }

    fn record_commit_intent(
        &self,
        intent_id: &str,
        proposal_id: &str,
        vendor: &str,
        status: &str,
        external_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        core_ops::record_commit_intent(
            self,
            intent_id,
            proposal_id,
            vendor,
            status,
            external_id,
            now,
        )
    }

    fn claim_erx_transmission(
        &self,
        proposal_id: &str,
        pharmacy_ncpdp: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        core_ops::claim_erx_transmission(self, proposal_id, pharmacy_ncpdp, now)
    }

    fn finalize_erx_transmission(
        &self,
        proposal_id: &str,
        external_rx_id: &str,
        status: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        core_ops::finalize_erx_transmission(self, proposal_id, external_rx_id, status, now)
    }

    fn release_erx_transmission(&self, proposal_id: &str) -> Result<(), StoreError> {
        core_ops::release_erx_transmission(self, proposal_id)
    }

    fn upsert_user_account(
        &self,
        user_id: &str,
        role: &str,
        display_name: &str,
        npi: Option<&str>,
        passcode: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        core_ops::upsert_user_account(self, user_id, role, display_name, npi, passcode, now)
    }

    fn upsert_staff_account(
        &self,
        user_id: &str,
        role: StaffRole,
        display_name: &str,
        npi: Option<&str>,
        default_facility_id: &str,
        login_passcode: &str,
        step_up_pin: &str,
        facility_memberships: &[&str],
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        core_ops::upsert_staff_account(
            self,
            user_id,
            role,
            display_name,
            npi,
            default_facility_id,
            login_passcode,
            step_up_pin,
            facility_memberships,
            now,
        )
    }

    fn verify_user_account(
        &self,
        user_id: &str,
        expected_role: &str,
        passcode: &str,
    ) -> Result<Option<AuthenticatedAccount>, StoreError> {
        core_ops::verify_user_account(self, user_id, expected_role, passcode, "local")
    }

    fn verify_user_account_with_ip(
        &self,
        user_id: &str,
        expected_role: &str,
        passcode: &str,
        client_ip: &str,
    ) -> Result<Option<AuthenticatedAccount>, StoreError> {
        core_ops::verify_user_account(self, user_id, expected_role, passcode, client_ip)
    }

    fn verify_staff_account(
        &self,
        user_id: &str,
        passcode: &str,
        client_ip: &str,
    ) -> Result<Option<AuthenticatedAccount>, StoreError> {
        core_ops::verify_staff_account(self, user_id, passcode, client_ip)
    }

    fn get_account_role(&self, user_id: &str) -> Result<Option<String>, StoreError> {
        core_ops::get_account_role(self, user_id)
    }

    fn seed_demo_accounts(&self, now: DateTime<Utc>) -> Result<(), StoreError> {
        core_ops::seed_demo_accounts(self, now)
    }

    fn is_staff_member_of_facility(
        &self,
        user_id: &str,
        facility_id: &str,
    ) -> Result<bool, StoreError> {
        core_ops::is_staff_member_of_facility(self, user_id, facility_id)
    }

    fn list_staff_facilities(&self, user_id: &str) -> Result<Vec<String>, StoreError> {
        core_ops::list_staff_facilities(self, user_id)
    }

    fn is_patient_linked_to_facility(
        &self,
        patient_id: &str,
        facility_id: &str,
    ) -> Result<bool, StoreError> {
        core_ops::is_patient_linked_to_facility(self, patient_id, facility_id)
    }

    fn link_patient_to_facility(
        &self,
        patient_id: &str,
        facility_id: &str,
    ) -> Result<(), StoreError> {
        core_ops::link_patient_to_facility(self, patient_id, facility_id)
    }

    fn list_facilities(&self) -> Result<Vec<FacilityRecord>, StoreError> {
        core_ops::list_facilities(self)
    }

    fn get_facility(&self, facility_id: &str) -> Result<Option<FacilityRecord>, StoreError> {
        core_ops::get_facility(self, facility_id)
    }

    fn upsert_facility_seed(&self, facility: &FacilityRecord) -> Result<(), StoreError> {
        core_ops::upsert_facility_seed(self, facility)
    }

    fn create_facility(
        &self,
        req: &CreateFacilityRequest,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<FacilityRecord, StoreError> {
        core_ops::create_facility(self, req, actor_id, now)
    }

    fn record_pilot_metric(
        &self,
        latency_ms: f64,
        severity: &str,
        override_rationale: Option<&str>,
        draft_edit_distance: i64,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        core_ops::record_pilot_metric(
            self,
            latency_ms,
            severity,
            override_rationale,
            draft_edit_distance,
            now,
        )
    }

    fn record_pilot_feedback(&self, fb: &PilotFeedbackRecord) -> Result<(), StoreError> {
        core_ops::record_pilot_feedback(self, fb)
    }

    fn get_pilot_dashboard(&self) -> Result<PilotDashboardSummary, StoreError> {
        core_ops::get_pilot_dashboard(self)
    }

    fn has_inbasket_item(&self, item_id: &str) -> Result<bool, StoreError> {
        core_ops::has_inbasket_item(self, item_id)
    }

    fn save_inbasket_item(
        &self,
        item: &InBasketItem,
        audit_actor: Option<(&str, &str, &str)>,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, StoreError> {
        core_ops::save_inbasket_item(self, item, audit_actor, now)
    }

    fn get_inbasket_item(&self, item_id: &str) -> Result<Option<InBasketItem>, StoreError> {
        core_ops::get_inbasket_item(self, item_id)
    }

    fn list_inbasket_items(
        &self,
        patient_id: Option<&str>,
        status: Option<InBasketStatus>,
    ) -> Result<Vec<InBasketItem>, StoreError> {
        core_ops::list_inbasket_items(self, patient_id, status)
    }

    fn list_patient_messages(&self, patient_id: &str) -> Result<Vec<InBasketItem>, StoreError> {
        core_ops::list_patient_messages(self, patient_id)
    }

    fn raw_inbasket_ciphertexts_for_test(&self, patient_id: &str) -> Result<Vec<String>, String> {
        core_ops::raw_inbasket_ciphertexts_for_test(self, patient_id)
    }

    fn update_medication_status(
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
        core_ops::update_medication_status(
            self,
            patient_id,
            med_resource_id,
            new_status,
            status_reason_code,
            reason_text,
            hold_resume_date,
            expected_readset_sha256,
            clinician_id,
            clinician_name,
            now,
        )
    }

    fn list_appointments(
        &self,
        facility_id: Option<&str>,
        clinician_id: Option<&str>,
        patient_id: Option<&str>,
        date_yyyy_mm_dd: Option<&str>,
        include_clinical_reason: bool,
    ) -> Result<Vec<AppointmentRecord>, StoreError> {
        core_ops::list_appointments(
            self,
            facility_id,
            clinician_id,
            patient_id,
            date_yyyy_mm_dd,
            include_clinical_reason,
        )
    }

    fn get_appointment(
        &self,
        appointment_id: &str,
        include_clinical_reason: bool,
    ) -> Result<Option<AppointmentRecord>, StoreError> {
        core_ops::get_appointment(self, appointment_id, include_clinical_reason)
    }

    fn upsert_appointment_seed(&self, appt: &AppointmentRecord) -> Result<(), StoreError> {
        core_ops::upsert_appointment_seed(self, appt)
    }

    fn create_appointment(
        &self,
        req: &CreateAppointmentRequest,
        actor_id: &str,
        idempotency_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(AppointmentRecord, bool), StoreError> {
        core_ops::create_appointment(self, req, actor_id, idempotency_key, now)
    }

    fn request_patient_appointment(
        &self,
        patient_id: &str,
        req: &PatientAppointmentRequest,
        now: DateTime<Utc>,
    ) -> Result<AppointmentRecord, StoreError> {
        core_ops::request_patient_appointment(self, patient_id, req, now)
    }

    fn update_appointment_status(
        &self,
        appointment_id: &str,
        new_status: AppointmentStatus,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<AppointmentRecord, StoreError> {
        core_ops::update_appointment_status(self, appointment_id, new_status, actor_id, now)
    }

    fn start_appointment_visit(
        &self,
        appointment_id: &str,
        actor_id: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<StartVisitResponse, StoreError> {
        core_ops::start_appointment_visit(self, appointment_id, actor_id, lexicon, now)
    }

    fn register_patient(
        &self,
        req: &RegisterPatientRequest,
        active_facility_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<(RegisterPatientResponse, bool), StoreError> {
        core_ops::register_patient(
            self,
            req,
            active_facility_id,
            actor_id,
            idempotency_key,
            lexicon,
            now,
        )
    }

    fn patch_patient_demographics(
        &self,
        patient_id: &str,
        patch: &DemographicsPatchRequest,
        if_match_version: Option<&str>,
        actor_id: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<CompiledDemographicsExt, StoreError> {
        core_ops::patch_patient_demographics(
            self,
            patient_id,
            patch,
            if_match_version,
            actor_id,
            lexicon,
            now,
        )
    }

    fn list_coverages(&self, patient_id: &str) -> Result<Vec<CoverageRecord>, StoreError> {
        core_ops::list_coverages(self, patient_id)
    }

    fn upsert_coverage_seed(&self, cov: &CoverageRecord) -> Result<(), StoreError> {
        core_ops::upsert_coverage_seed(self, cov)
    }

    fn add_coverage(
        &self,
        patient_id: &str,
        input: &CreateCoverageInput,
        actor_id: &str,
        idempotency_key: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<CoverageRecord, StoreError> {
        core_ops::add_coverage(self, patient_id, input, actor_id, idempotency_key, now)
    }

    fn add_family_history(
        &self,
        patient_id: &str,
        req: &CreateFamilyHistoryRequest,
        actor_id: &str,
        idempotency_key: Option<&str>,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<StoredResourceEnvelope, StoreError> {
        core_ops::add_family_history(
            self,
            patient_id,
            req,
            actor_id,
            idempotency_key,
            lexicon,
            now,
        )
    }

    fn run_cohort_query(
        &self,
        req: &CohortQueryRequest,
        active_facility_id: &str,
        actor_id: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<CohortQueryResponse, StoreError> {
        core_ops::run_cohort_query(self, req, active_facility_id, actor_id, lexicon, now)
    }

    fn record_external_result_with_routing(
        &self,
        patient_id: &str,
        req: &RecordExternalResultRequest,
        actor_id: &str,
        idempotency_key: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<(ExternalResultResponse, bool), StoreError> {
        core_ops::record_external_result_with_routing(
            self,
            patient_id,
            req,
            actor_id,
            idempotency_key,
            lexicon,
            now,
        )
    }

    fn create_chart_amendment(
        &self,
        patient_id: &str,
        req: &CreateChartAmendmentRequest,
        author_id: &str,
        author_display: &str,
        idempotency_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(ChartAmendmentView, bool), StoreError> {
        core_ops::create_chart_amendment(
            self,
            patient_id,
            req,
            author_id,
            author_display,
            idempotency_key,
            now,
        )
    }

    fn verify_patient_amendment_chain(&self, patient_id: &str) -> Result<usize, String> {
        core_ops::verify_patient_amendment_chain(self, patient_id)
    }

    fn get_patient_history(
        &self,
        patient_id: &str,
        include_sensitive: bool,
        lexicon: &ClinicalLexicon,
    ) -> Result<PatientHistoryResponse, StoreError> {
        core_ops::get_patient_history(self, patient_id, include_sensitive, lexicon)
    }

    fn list_superbills(&self, patient_id: &str) -> Result<Vec<SuperbillRecord>, StoreError> {
        core_ops::list_superbills(self, patient_id)
    }

    fn get_superbill(&self, superbill_id: &str) -> Result<Option<SuperbillRecord>, StoreError> {
        core_ops::get_superbill(self, superbill_id)
    }

    fn upsert_superbill_seed(&self, sb: &SuperbillRecord) -> Result<(), StoreError> {
        core_ops::upsert_superbill_seed(self, sb)
    }

    fn create_superbill(
        &self,
        patient_id: &str,
        req: &CreateSuperbillRequest,
        rendering_clinician_id: &str,
        rendering_clinician_name: &str,
        rendering_npi: &str,
        idempotency_key: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<(SuperbillRecord, bool), StoreError> {
        core_ops::create_superbill(
            self,
            patient_id,
            req,
            rendering_clinician_id,
            rendering_clinician_name,
            rendering_npi,
            idempotency_key,
            lexicon,
            now,
        )
    }

    fn preview_superbill_x12(
        &self,
        superbill_id: &str,
        now: DateTime<Utc>,
    ) -> Result<X12PreviewResponse, StoreError> {
        core_ops::preview_superbill_x12(self, superbill_id, now)
    }
}

#[async_trait]
impl ClinicalReadStore for PostgresFhirStore {
    async fn fetch_patient_envelopes(
        &self,
        patient_id: &str,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        let pid = patient_id.to_string();
        self.run_async(move |s| core_ops::fetch_patient_envelopes_sync(&s, &pid))
            .await?
    }
}

#[async_trait]
impl ProposalCommitTarget for PostgresFhirStore {
    async fn commit_verified_proposal(
        &self,
        proposal: &ClinicalProposal,
        _live_chart: &CompiledChart,
        clinician: &VerifiedHumanClinician,
        sign_req: &SignOffRequest,
        now: DateTime<Utc>,
    ) -> Result<CommitOutcome, GateError> {
        let prop = proposal.clone();
        let clin = clinician.clone();
        let req = sign_req.clone();
        self.run_async(move |s| {
            core_ops::commit_verified_proposal_sync(&s, &prop, &clin, &req, now)
        })
        .await
        .map_err(|e| GateError::Storage(e.to_string()))?
    }
}

#[async_trait]
impl VaultStore for PostgresFhirStore {
    async fn upsert_envelope_async(&self, env: &StoredResourceEnvelope) -> Result<(), StoreError> {
        let env_owned = env.clone();
        self.run_async(move |s| core_ops::upsert_envelope(&s, &env_owned))
            .await?
    }

    async fn list_patients_async(&self) -> Result<Vec<PatientListEntry>, StoreError> {
        self.run_async(move |s| core_ops::list_patients(&s, None))
            .await?
    }

    async fn shred_vault_async(
        &self,
        patient_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let pid = patient_id.to_string();
        self.run_async(move |s| {
            core_ops::shred_patient_vault_with_policy(
                &s,
                &pid,
                "patient_owner",
                &pid,
                "patient_self_shred",
                false,
                now,
            )
        })
        .await?
    }

    async fn verify_audit_chain_async(&self) -> Result<usize, StoreError> {
        self.run_async(move |s| core_ops::verify_audit_chain(&s).map_err(StoreError::Backend))
            .await?
    }

    fn active_kek_id(&self) -> String {
        core_ops::active_kek_id(self)
    }
}

impl PostgresFhirStore {
    pub fn upsert_patient_visit_agenda(
        &self,
        agenda: &PatientVisitAgenda,
        facility_id: &str,
        now: DateTime<Utc>,
    ) -> Result<PatientVisitAgenda, StoreError> {
        core_ops::upsert_patient_visit_agenda(self, agenda, facility_id, now)
    }

    pub fn get_patient_visit_agenda(
        &self,
        patient_id: &str,
    ) -> Result<Option<PatientVisitAgenda>, StoreError> {
        core_ops::get_patient_visit_agenda(self, patient_id)
    }

    pub fn save_encounter_conversation(
        &self,
        record: &EncounterConversationRecord,
        now: DateTime<Utc>,
    ) -> Result<EncounterConversationRecord, StoreError> {
        core_ops::save_encounter_conversation(self, record, now)
    }

    pub fn list_encounter_conversations(
        &self,
        patient_id: &str,
    ) -> Result<Vec<EncounterConversationRecord>, StoreError> {
        core_ops::list_encounter_conversations(self, patient_id)
    }

    pub fn get_encounter_conversation(
        &self,
        patient_id: &str,
        conversation_id: &str,
    ) -> Result<Option<EncounterConversationRecord>, StoreError> {
        core_ops::get_encounter_conversation(self, patient_id, conversation_id)
    }
}

impl FhirConversationStore for PostgresFhirStore {
    fn upsert_patient_visit_agenda(
        &self,
        agenda: &PatientVisitAgenda,
        facility_id: &str,
        now: DateTime<Utc>,
    ) -> Result<PatientVisitAgenda, StoreError> {
        core_ops::upsert_patient_visit_agenda(self, agenda, facility_id, now)
    }

    fn get_patient_visit_agenda(
        &self,
        patient_id: &str,
    ) -> Result<Option<PatientVisitAgenda>, StoreError> {
        core_ops::get_patient_visit_agenda(self, patient_id)
    }

    fn save_encounter_conversation(
        &self,
        record: &EncounterConversationRecord,
        now: DateTime<Utc>,
    ) -> Result<EncounterConversationRecord, StoreError> {
        core_ops::save_encounter_conversation(self, record, now)
    }

    fn list_encounter_conversations(
        &self,
        patient_id: &str,
    ) -> Result<Vec<EncounterConversationRecord>, StoreError> {
        core_ops::list_encounter_conversations(self, patient_id)
    }

    fn get_encounter_conversation(
        &self,
        patient_id: &str,
        conversation_id: &str,
    ) -> Result<Option<EncounterConversationRecord>, StoreError> {
        core_ops::get_encounter_conversation(self, patient_id, conversation_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_phi_postgres_tls_policy_enforced() {
        // Loopback allowed without verify-full in dev/local tunnel
        assert!(
            validate_postgres_url_policy(
                "postgres://nextehr:strong_prod_secret_0123456789@127.0.0.1:5432/nextehr",
                DataClass::LivePhi
            )
            .is_ok()
        );

        // Dev password rejected in live_phi even on loopback
        assert!(
            validate_postgres_url_policy(
                "postgres://nextehr:nextehr_dev_only@127.0.0.1:5432/nextehr",
                DataClass::LivePhi
            )
            .is_err()
        );

        // Remote host in live_phi rejects disable/prefer/require
        for bad_mode in ["disable", "allow", "prefer", "require"] {
            let url = format!(
                "postgres://nextehr:strong_prod_secret_0123456789@db.hospital.internal:5432/nextehr?sslmode={}",
                bad_mode
            );
            assert!(
                validate_postgres_url_policy(&url, DataClass::LivePhi).is_err(),
                "expected sslmode={} to fail in live_phi",
                bad_mode
            );
        }

        // Remote host in live_phi accepts verify-full
        assert!(
            validate_postgres_url_policy(
                "postgres://nextehr:strong_prod_secret_0123456789@db.hospital.internal:5432/nextehr?sslmode=verify-full",
                DataClass::LivePhi
            )
            .is_ok()
        );

        // verify-ca requires sslrootcert
        assert!(
            validate_postgres_url_policy(
                "postgres://nextehr:strong_prod_secret_0123456789@db.hospital.internal:5432/nextehr?sslmode=verify-ca",
                DataClass::LivePhi
            )
            .is_err()
        );
        assert!(
            validate_postgres_url_policy(
                "postgres://nextehr:strong_prod_secret_0123456789@db.hospital.internal:5432/nextehr?sslmode=verify-ca&sslrootcert=/etc/ssl/cert.pem",
                DataClass::LivePhi
            )
            .is_ok()
        );
    }

    #[test]
    fn reentrancy_guard_rejects_bridge_threads() {
        let res = std::thread::Builder::new()
            .name("nextehr-pg-io".to_string())
            .spawn(check_not_bridge_thread)
            .map_err(|e| e.to_string())
            .and_then(|jh| jh.join().map_err(|_| "join err".to_string()));
        assert!(matches!(res, Ok(Err(StoreError::Backend(_)))));
    }

    #[test]
    fn pg_ddl_has_zero_prohibited_int4_keywords() {
        let banned_int_word = ["INT", "EGER"].concat();
        for (ver, _, sql) in PG_MIGRATIONS {
            for token in sql.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
                assert!(
                    !token.eq_ignore_ascii_case("SERIAL"),
                    "SERIAL banned in {}",
                    ver
                );
                assert!(
                    !token.eq_ignore_ascii_case(&banned_int_word),
                    "legacy 32-bit int keyword banned in {}",
                    ver
                );
            }
        }
    }

    fn ensure_ok(cond: bool, msg: &str) -> Result<(), String> {
        if cond { Ok(()) } else { Err(msg.to_string()) }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn postgres_live_parity_and_concurrency_when_url_set() -> Result<(), String> {
        use crate::crypto::MultiVersionKeyRing;
        use crate::vault::EhrStore;

        let Ok(pg_url) = std::env::var("NEXTEHR_TEST_POSTGRES_URL") else {
            return Ok(());
        };
        if pg_url.trim().is_empty() {
            return Ok(());
        }

        let schema = format!("v10_pg_test_{}", uuid::Uuid::new_v4().simple());
        let audit_key = b"pg16-audit-hmac-32bytes-00000001";
        let kek_secret = b"pg16-kek-v1-sec-32bytes-00000001";
        let ring = Arc::new(MultiVersionKeyRing::dev_ring_from_secret(kek_secret));

        let store = EhrStore::open_postgres_in_schema(
            &pg_url,
            &schema,
            audit_key.to_vec(),
            ring,
            DataClass::SyntheticOnly,
        )
        .map_err(|e| format!("open_postgres_in_schema failed: {}", e))?;

        let test_res =
            run_live_postgres_parity_suite(&pg_url, &schema, &store, audit_key, kek_secret).await;
        let cleanup_res = store
            .drop_isolated_postgres_schema()
            .map_err(|e| format!("drop_isolated_postgres_schema failed: {}", e));

        test_res?;
        cleanup_res?;
        Ok(())
    }

    async fn run_live_postgres_parity_suite(
        pg_url: &str,
        schema: &str,
        store: &crate::vault::EhrStore,
        audit_key: &[u8],
        kek_secret: &[u8],
    ) -> Result<(), String> {
        use crate::crypto::MultiVersionKeyRing;
        use crate::fixtures::{DAVID_ID, ensure_v10_demo_fixtures, seed_synthetic_patients};
        use crate::vault::{EhrStore, VaultStore};
        use nextehr_core::ehr_v10::{
            CohortComparator, CohortPurposeOfUse, CohortQueryRequest, CreateAppointmentRequest,
            CreateChartAmendmentRequest, CreateFamilyHistoryRequest, PatientAppointmentRequest,
            RecordExternalResultRequest, RegisterPatientRequest, ResultSeverity,
        };
        use nextehr_core::fhir::ClinicalReadStore;

        let now = Utc::now();
        let status = store
            .get_db_engine_status()
            .map_err(|e| format!("get_db_engine_status: {}", e))?;
        ensure_ok(status.engine == "postgres", "expected postgres engine")?;
        ensure_ok(
            status.migrations.len() == 4,
            "expected 4 applied migrations",
        )?;

        // Seed Gate 1-16 synthetic patients + v1.0 demo fixtures idempotently
        seed_synthetic_patients(store, now)
            .map_err(|e| format!("seed_synthetic_patients: {}", e))?;
        ensure_v10_demo_fixtures(store, now)
            .map_err(|e| format!("ensure_v10_demo_fixtures 1: {}", e))?;
        ensure_v10_demo_fixtures(store, now)
            .map_err(|e| format!("ensure_v10_demo_fixtures 2: {}", e))?;

        ensure_ok(
            store
                .count_sensitive_search_index_rows_for_test()
                .map_err(|e| e.to_string())?
                == 0,
            "expected 0 sensitive search index rows",
        )?;

        let x12 = store
            .preview_superbill_x12("sb-david-hf-1", now)
            .map_err(|e| format!("preview_superbill_x12: {}", e))?;
        ensure_ok(
            x12.implementation_guide == "005010X222A1"
                && x12.segments.first().map(|s| s.len()) == Some(105),
            "expected 005010X222A1 and 105-char ISA in X12 preview",
        )?;

        // Async trait parity (ClinicalReadStore + VaultStore via non-blocking run_async bridge)
        let david_envs = ClinicalReadStore::fetch_patient_envelopes(store, DAVID_ID)
            .await
            .map_err(|e| format!("async fetch_patient_envelopes: {}", e))?;
        ensure_ok(!david_envs.is_empty(), "expected non-empty David envelopes")?;

        // Schema-driven information_schema shred meta-test on PostgreSQL 16 (P1-10)
        store
            .verify_shred_table_coverage_for_test()
            .map_err(|e| format!("pg verify_shred_table_coverage_for_test: {}", e))?;

        // 20-way concurrent slot race on Postgres advisory lock (3, hashtext(clinician_id))
        let slot_start = now + chrono::Duration::hours(48);
        let mut slot_handles = Vec::with_capacity(20);
        for idx in 0..20usize {
            let s = store.clone();
            slot_handles.push(std::thread::spawn(move || {
                s.create_appointment(
                    &CreateAppointmentRequest {
                        patient_id: DAVID_ID.to_string(),
                        clinician_id: "clinician-demo-1".to_string(),
                        facility_id: "fac-main".to_string(),
                        start_at: slot_start,
                        duration_minutes: 30,
                        appointment_type: "follow_up".to_string(),
                        reason: Some(format!("Concurrent slot race {}", idx)),
                        notes: Some("Exam 2".to_string()),
                        is_part2_service: false,
                        status: None,
                    },
                    "frontdesk-demo-1",
                    &format!("idemp-pg-race-{}", idx),
                    now,
                )
            }));
        }
        let mut wins = 0usize;
        let mut conflicts = 0usize;
        for h in slot_handles {
            let res = h
                .join()
                .map_err(|_| "slot race thread failed".to_string())?;
            match res {
                Ok(_) => wins += 1,
                Err(StoreError::SlotConflict(_)) => conflicts += 1,
                Err(other) => return Err(format!("unexpected slot race error: {}", other)),
            }
        }
        ensure_ok(
            wins == 1 && conflicts == 19,
            &format!(
                "expected 1 win and 19 conflicts, got {} wins / {} conflicts",
                wins, conflicts
            ),
        )?;

        // 50-way concurrent audit chain append on Postgres advisory lock (1, 0)
        let mut audit_handles = Vec::with_capacity(10);
        for t_idx in 0..10usize {
            let s = store.clone();
            audit_handles.push(std::thread::spawn(move || -> Result<(), String> {
                for e_idx in 0..5usize {
                    s.append_audit_event(
                        DAVID_ID,
                        "clinician",
                        "clinician-demo-1",
                        "CONCURRENT_PG_AUDIT_TEST",
                        vec![format!("Test/{}-{}", t_idx, e_idx)],
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                        Utc::now(),
                    )
                    .map_err(|e| e.to_string())?;
                }
                Ok(())
            }));
        }
        for h in audit_handles {
            h.join().map_err(|_| "audit thread failed".to_string())??;
        }
        let verified_events = VaultStore::verify_audit_chain_async(store)
            .await
            .map_err(|e| format!("verify_audit_chain_async after 50-way race: {}", e))?;
        ensure_ok(
            verified_events >= 50,
            "expected >= 50 verified audit events",
        )?;

        // Registration + zero plaintext leak + GINA FamilyMemberHistory + Cohort + Critical Lab + Amendments
        let lex = ClinicalLexicon::default();
        let (reg, _) = store
            .register_patient(
                &RegisterPatientRequest {
                    given_name: "Elena".to_string(),
                    family_name: "Morales".to_string(),
                    birth_date: "1982-06-15".to_string(),
                    gender: "female".to_string(),
                    code_status: Some("Full Code".to_string()),
                    mrn: Some("MRN-990211".to_string()),
                    preferred_language: Some("es".to_string()),
                    race_text: None,
                    ethnicity_text: None,
                    phone: Some("617-555-0199".to_string()),
                    email: None,
                    address_line: Some("42 Beacon St".to_string()),
                    city: Some("Boston".to_string()),
                    state: Some("MA".to_string()),
                    postal_code: Some("02108-1102".to_string()),
                    smoking_snomed_code: Some("8517006".to_string()),
                    initial_coverage: None,
                    portal_passcode: Some("4321".to_string()),
                },
                "fac-main",
                "frontdesk-demo-1",
                "idemp-pg-reg-elena",
                &lex,
                now,
            )
            .map_err(|e| format!("register_patient: {}", e))?;

        let leaks = store
            .scan_all_plaintext_columns_for_test("Elena Morales")
            .map_err(|e| format!("scan_all_plaintext_columns_for_test: {}", e))?;
        ensure_ok(
            leaks.is_empty(),
            &format!("unexpected plaintext name leaks in Postgres: {:?}", leaks),
        )?;

        let idx_before = store
            .count_search_index_rows_for_test(Some(&reg.patient_id))
            .map_err(|e| e.to_string())?;
        store
            .add_family_history(
                &reg.patient_id,
                &CreateFamilyHistoryRequest {
                    relationship_code: "MTH".to_string(),
                    relationship_display: "Mother".to_string(),
                    condition_display: "BRCA1 pathogenic variant carrier".to_string(),
                    snomed_code: Some("412734009".to_string()),
                    onset_age_years: Some(44),
                    deceased: false,
                },
                "clinician-demo-1",
                Some("idemp-pg-fmh-brca"),
                &lex,
                now,
            )
            .map_err(|e| format!("add_family_history: {}", e))?;
        let idx_after = store
            .count_search_index_rows_for_test(Some(&reg.patient_id))
            .map_err(|e| e.to_string())?;
        ensure_ok(
            idx_before == idx_after,
            "genetic FamilyMemberHistory must not index into fhir_search_index",
        )?;

        let sens_cohort = store.run_cohort_query(
            &CohortQueryRequest {
                resource_type: None,
                code_system: Some("SNOMED".to_string()),
                code_value: "412734009".to_string(),
                comparator: None,
                threshold_value: None,
                status: None,
                lookback_days: None,
                purpose_of_use: CohortPurposeOfUse::Treatment,
                require_active_grant: false,
            },
            "fac-main",
            "clinician-demo-1",
            &lex,
            now,
        );
        ensure_ok(
            matches!(sens_cohort, Err(StoreError::SensitiveCohortCode(_))),
            "expected SensitiveCohortCode error",
        )?;

        let general_cohort = store
            .run_cohort_query(
                &CohortQueryRequest {
                    resource_type: Some("Observation".to_string()),
                    code_system: Some("LOINC".to_string()),
                    code_value: "4548-4".to_string(),
                    comparator: Some(CohortComparator::Gte),
                    threshold_value: Some(7.0),
                    status: None,
                    lookback_days: None,
                    purpose_of_use: CohortPurposeOfUse::Operations,
                    require_active_grant: false,
                },
                "fac-main",
                "clinician-demo-1",
                &lex,
                now,
            )
            .map_err(|e| format!("general run_cohort_query: {}", e))?;
        ensure_ok(
            general_cohort.total_matched >= 1,
            "expected >= 1 HbA1c >= 7.0 cohort match on Postgres",
        )?;

        let (ext_res, _) = store
            .record_external_result_with_routing(
                &reg.patient_id,
                &RecordExternalResultRequest {
                    loinc_code: "2823-3".to_string(),
                    display: "Potassium".to_string(),
                    value: Some(6.8),
                    unit: Some("mmol/L".to_string()),
                    value_text: None,
                    source_lab: "Quest Diagnostics".to_string(),
                    interpretation: Some("N".to_string()),
                    effective_time: Some(now),
                    notes: None,
                },
                "clinician-demo-1",
                "idemp-pg-ext-k",
                &lex,
                now,
            )
            .map_err(|e| format!("record_external_result_with_routing: {}", e))?;
        ensure_ok(
            ext_res.severity == ResultSeverity::Critical && ext_res.inbasket_item_id.is_some(),
            "expected Critical potassium escalation + InBasket routing",
        )?;

        let (am1, _) = store
            .create_chart_amendment(
                &reg.patient_id,
                &CreateChartAmendmentRequest {
                    target_resource_type: "Observation".to_string(),
                    target_resource_id: ext_res.observation_id.clone(),
                    addendum_text: "Confirmed non-hemolyzed redraw ordered.".to_string(),
                    reason: "Critical potassium addendum".to_string(),
                    requested_by: Some("clinician".to_string()),
                    amendment_status: Some("appended".to_string()),
                    denial_reason: None,
                },
                "clinician-demo-1",
                "Dr. Elena Rostova, MD",
                "idemp-pg-am-1",
                now,
            )
            .map_err(|e| format!("create_chart_amendment 1: {}", e))?;
        store
            .create_chart_amendment(
                &reg.patient_id,
                &CreateChartAmendmentRequest {
                    target_resource_type: "Observation".to_string(),
                    target_resource_id: ext_res.observation_id,
                    addendum_text: "Repeat potassium 4.5 mmol/L.".to_string(),
                    reason: "Repeat potassium confirmation".to_string(),
                    requested_by: Some("patient".to_string()),
                    amendment_status: Some("accepted".to_string()),
                    denial_reason: None,
                },
                "clinician-demo-1",
                "Dr. Elena Rostova, MD",
                "idemp-pg-am-2",
                now,
            )
            .map_err(|e| format!("create_chart_amendment 2: {}", e))?;
        ensure_ok(
            store
                .verify_patient_amendment_chain(&reg.patient_id)
                .map_err(|e| e.to_string())?
                == 2,
            "expected 2 verified chart amendments",
        )?;

        // PostgreSQL BEFORE UPDATE / BEFORE DELETE / BEFORE TRUNCATE triggers reject raw mutations
        ensure_ok(
            store
                .try_raw_update_amendment_for_test(&am1.amendment_id)
                .is_err(),
            "expected Postgres trigger to reject UPDATE on chart_amendments",
        )?;
        ensure_ok(
            store
                .try_raw_delete_amendment_for_test(&am1.amendment_id)
                .is_err(),
            "expected Postgres trigger to reject DELETE on chart_amendments",
        )?;
        ensure_ok(
            store.try_raw_truncate_amendments_for_test().is_err(),
            "expected Postgres trigger to reject TRUNCATE on chart_amendments",
        )?;

        // Crypto-shred + 0 residual rows + anti-resurrection on Postgres
        store
            .shred_patient_vault_with_policy(
                &reg.patient_id,
                "admin",
                "admin-demo-1",
                "test_record",
                false,
                now,
            )
            .map_err(|e| format!("shred_patient_vault_with_policy: {}", e))?;
        ensure_ok(
            store
                .count_patient_residual_rows_for_test(&reg.patient_id)
                .map_err(|e| e.to_string())?
                == 0,
            "expected 0 residual rows after Postgres shred",
        )?;
        ensure_ok(
            matches!(
                store.request_patient_appointment(
                    &reg.patient_id,
                    &PatientAppointmentRequest {
                        preferred_start_at: now + chrono::Duration::hours(72),
                        duration_minutes: Some(30),
                        appointment_type: None,
                        reason: None,
                        clinician_id: None,
                        facility_id: None,
                    },
                    now,
                ),
                Err(StoreError::VaultShredded(_))
            ),
            "expected VaultShredded anti-resurrection on Postgres",
        )?;

        // Secretless KEK rotation on Postgres + boot canary verification on reopen (P0-1)
        let rotated = store
            .rotate_master_kek_to_provisioned_id("kms-kek-v2", "admin-demo-1", now)
            .map_err(|e| format!("rotate_master_kek_to_provisioned_id: {}", e))?;
        ensure_ok(rotated >= 3, "expected >= 3 active patient DEKs rotated")?;
        ensure_ok(
            store.active_kek_id() == "kms-kek-v2",
            "expected active_kek_id == kms-kek-v2",
        )?;

        let incomplete_ring = Arc::new(MultiVersionKeyRing::new("local-kek-v1", kek_secret));
        let bad_reopen = EhrStore::open_postgres_in_schema(
            pg_url,
            schema,
            audit_key.to_vec(),
            incomplete_ring,
            DataClass::SyntheticOnly,
        );
        ensure_ok(
            bad_reopen.is_err(),
            "expected boot canary to reject incomplete keyring missing kms-kek-v2",
        )?;

        let good_ring = Arc::new(MultiVersionKeyRing::dev_ring_from_secret(kek_secret));
        let good_reopen = EhrStore::open_postgres_in_schema(
            pg_url,
            schema,
            audit_key.to_vec(),
            good_ring,
            DataClass::SyntheticOnly,
        )
        .map_err(|e| format!("good reopen failed: {}", e))?;
        ensure_ok(
            good_reopen.active_kek_id() == "kms-kek-v2",
            "expected reopened Postgres store to sync active_kek_id == kms-kek-v2",
        )?;

        store
            .verify_audit_chain()
            .map_err(|e| format!("final verify_audit_chain: {}", e))?;
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn postgres_concurrent_run_async_no_deadlock_when_url_set() -> Result<(), String> {
        use crate::crypto::MultiVersionKeyRing;
        use crate::fixtures::{DAVID_ID, seed_synthetic_patients};
        use crate::vault::EhrStore;
        use nextehr_core::fhir::ClinicalReadStore;
        use std::time::Instant;

        let Ok(pg_url) = std::env::var("NEXTEHR_TEST_POSTGRES_URL") else {
            return Ok(());
        };
        if pg_url.trim().is_empty() {
            return Ok(());
        }

        let schema = format!("v10_pg_async_{}", uuid::Uuid::new_v4().simple());
        let ring = Arc::new(MultiVersionKeyRing::dev_ring_from_secret(
            b"pg16-kek-async-32bytes-000000001",
        ));
        let store = EhrStore::open_postgres_in_schema(
            &pg_url,
            &schema,
            b"pg16-audit-async-32bytes-0000001".to_vec(),
            ring,
            DataClass::SyntheticOnly,
        )
        .map_err(|e| format!("open_postgres_in_schema failed: {}", e))?;

        let run_res: Result<(), String> = async {
            seed_synthetic_patients(&store, Utc::now())
                .map_err(|e| format!("seed_synthetic_patients: {}", e))?;

            let started = Instant::now();
            let mut join_set = tokio::task::JoinSet::new();
            for _ in 0..12usize {
                let s = store.clone();
                join_set.spawn(async move {
                    ClinicalReadStore::fetch_patient_envelopes(&s, DAVID_ID).await
                });
            }

            let mut completed = 0usize;
            while let Some(joined) = join_set.join_next().await {
                let envs = joined
                    .map_err(|e| format!("task join error: {}", e))?
                    .map_err(|e| format!("fetch_patient_envelopes error: {}", e))?;
                ensure_ok(!envs.is_empty(), "expected non-empty David envelopes")?;
                completed += 1;
            }
            let elapsed = started.elapsed();
            ensure_ok(completed == 12, "expected all 12 async reads to complete")?;
            ensure_ok(
                elapsed < Duration::from_secs(5),
                &format!(
                    "expected 12 concurrent run_async reads in < 5s, took {:?}",
                    elapsed
                ),
            )?;
            Ok(())
        }
        .await;

        let cleanup_res = store
            .drop_isolated_postgres_schema()
            .map_err(|e| format!("drop_isolated_postgres_schema: {}", e));

        run_res?;
        cleanup_res?;
        Ok(())
    }
}
