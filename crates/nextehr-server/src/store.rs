use crate::crypto::{
    EnvelopeCipher, KeyProvider, MultiVersionKeyRing, ct_eq, derive_passcode_hash,
    derive_subkey_hkdf,
};
use crate::vault::VaultStore;
pub use crate::vault::{EhrBackend, EhrStore, SqliteFhirStore};
use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use hmac::{Hmac, Mac};
use nextehr_core::compiler::{CompiledChart, compile_chart, compute_safety_readset_sha256};
use nextehr_core::consent::{
    ActorRole, ConsentGrant, PolicyMode, authorize_snapshot, infer_effective_sensitivities,
};
use nextehr_core::conversation::{EncounterConversationRecord, PatientVisitAgenda};
use nextehr_core::ehr_v10::{
    ADMIN_SHRED_REASON_CODES, AMENDMENT_GENESIS_HASH, AMENDMENT_HMAC_DOMAIN, AMENDMENT_STATUSES,
    APPOINTMENT_MAX_DURATION_MINUTES, APPOINTMENT_MIN_DURATION_MINUTES, AppointmentRecord,
    AppointmentStatus, COHORT_SENSITIVE_MESSAGE, ChartAmendmentView, CohortPatientMatch,
    CohortQueryRequest, CohortQueryResponse, CompiledDemographicsExt, CoverageRecord,
    CreateAppointmentRequest, CreateChartAmendmentRequest, CreateCoverageInput,
    CreateFacilityRequest, CreateFamilyHistoryRequest, CreateSuperbillRequest,
    DbEngineStatusResponse, DemographicsPatchRequest, ExternalResultResponse, FacilityRecord,
    PATIENT_OPEN_REQUESTS_PER_DAY_LIMIT, PatientAppointmentRequest, PatientHistoryResponse,
    RecordExternalResultRequest, RegisterPatientRequest, RegisterPatientResponse,
    ResourceVersionHistoryItem, ResultSeverity, SchemaMigrationRecord, StaffRole,
    StartVisitResponse, SuperbillRecord, US_CORE_ETHNICITY_EXTENSION_URL,
    US_CORE_RACE_EXTENSION_URL, X12ClaimContext, X12Error, X12Party, X12PreviewResponse,
    apply_demographics_patch, claim_control_id_from_superbill_id, day_truncate,
    effective_result_severity, epoch_micros, family_member_history_json, fmt_utc_micros,
    generate_x12_837p, intervals_overlap, is_sensitive_cohort_code, len_prefixed,
    mrn_identifier_json, part2_claim_guard_triggered, sensitivity_class, smoking_observation_json,
    superbill_total_cents, validate_superbill_structure, validate_zip_plus4, withheld_bucket,
    x12_identifier, x12_party_from_patient_json,
};
use nextehr_core::fhir::{
    ClinicalReadStore, SensitivityTag, StoreError, StoredResourceEnvelope, canonical_json_string,
    detect_explicit_sensitivity, extract_fhir_effective_time, sha256_hex,
};
use nextehr_core::lexicon::ClinicalLexicon;
use nextehr_core::trust::TrustTier;
use nextehr_safety::gate::{
    ClinicalProposal, CommitOutcome, GateError, ProposalCommitTarget, ProposalKind, ProposalStatus,
    SignOffRequest, VerifiedHumanClinician, normalize_rejection_reason,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use uuid::Uuid;

// ============================================================================
// Dialect-Neutral SQL Layer (`db`)
// ============================================================================

pub mod db {
    use nextehr_core::fhir::StoreError;
    use std::cell::Cell;
    use std::fmt;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Dialect {
        Sqlite,
        Postgres,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SqlKind {
        Int,
        Real,
        Text,
    }

    #[derive(Debug, Clone, PartialEq)]
    pub enum SqlValue {
        Null(SqlKind),
        Int(i64),
        Real(f64),
        Text(String),
    }

    #[derive(Debug, Clone)]
    pub enum DbErr {
        NoRows,
        Store(StoreError),
    }

    impl DbErr {
        pub fn backend(msg: impl Into<String>) -> Self {
            DbErr::Store(StoreError::Backend(msg.into()))
        }

        pub fn is_retryable(&self) -> bool {
            match self {
                DbErr::Store(StoreError::Backend(m)) => {
                    m.contains("[sqlstate 40P01]") || m.contains("[sqlstate 40001]")
                }
                _ => false,
            }
        }
    }

    impl fmt::Display for DbErr {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                DbErr::NoRows => write!(f, "query returned no rows"),
                DbErr::Store(StoreError::Backend(m)) => write!(f, "{}", m),
                DbErr::Store(e) => write!(f, "{}", e),
            }
        }
    }

    impl std::error::Error for DbErr {}

    impl From<DbErr> for StoreError {
        fn from(e: DbErr) -> Self {
            match e {
                DbErr::NoRows => StoreError::Backend("query returned no rows".to_string()),
                DbErr::Store(s) => s,
            }
        }
    }

    impl From<StoreError> for DbErr {
        fn from(e: StoreError) -> Self {
            DbErr::Store(e)
        }
    }

    impl From<rusqlite::Error> for DbErr {
        fn from(e: rusqlite::Error) -> Self {
            match e {
                rusqlite::Error::QueryReturnedNoRows => DbErr::NoRows,
                other => DbErr::backend(other.to_string()),
            }
        }
    }

    pub trait OptionalExt<T> {
        fn optional(self) -> Result<Option<T>, DbErr>;
    }

    impl<T> OptionalExt<T> for Result<T, DbErr> {
        fn optional(self) -> Result<Option<T>, DbErr> {
            match self {
                Ok(v) => Ok(Some(v)),
                Err(DbErr::NoRows) => Ok(None),
                Err(e) => Err(e),
            }
        }
    }

    pub trait ToSqlValue {
        fn to_sql_value(&self) -> SqlValue;
    }

    pub trait SqlKindOf {
        const KIND: SqlKind;
    }

    macro_rules! int_to_sql {
        ($($t:ty),*) => {$(
            impl ToSqlValue for $t {
                fn to_sql_value(&self) -> SqlValue {
                    SqlValue::Int(*self as i64)
                }
            }
            impl SqlKindOf for $t {
                const KIND: SqlKind = SqlKind::Int;
            }
        )*};
    }
    int_to_sql!(i64, i32, u32, u8, u16, i16);

    impl ToSqlValue for usize {
        fn to_sql_value(&self) -> SqlValue {
            SqlValue::Int(i64::try_from(*self).unwrap_or(i64::MAX))
        }
    }
    impl SqlKindOf for usize {
        const KIND: SqlKind = SqlKind::Int;
    }
    impl ToSqlValue for bool {
        fn to_sql_value(&self) -> SqlValue {
            SqlValue::Int(i64::from(*self))
        }
    }
    impl SqlKindOf for bool {
        const KIND: SqlKind = SqlKind::Int;
    }
    impl ToSqlValue for f64 {
        fn to_sql_value(&self) -> SqlValue {
            SqlValue::Real(*self)
        }
    }
    impl SqlKindOf for f64 {
        const KIND: SqlKind = SqlKind::Real;
    }
    impl ToSqlValue for str {
        fn to_sql_value(&self) -> SqlValue {
            SqlValue::Text(self.to_string())
        }
    }
    impl SqlKindOf for str {
        const KIND: SqlKind = SqlKind::Text;
    }
    impl ToSqlValue for String {
        fn to_sql_value(&self) -> SqlValue {
            SqlValue::Text(self.clone())
        }
    }
    impl SqlKindOf for String {
        const KIND: SqlKind = SqlKind::Text;
    }
    impl<T: ToSqlValue + ?Sized> ToSqlValue for &T {
        fn to_sql_value(&self) -> SqlValue {
            (**self).to_sql_value()
        }
    }
    impl<T: SqlKindOf + ?Sized> SqlKindOf for &T {
        const KIND: SqlKind = T::KIND;
    }
    impl<T: ToSqlValue + SqlKindOf> ToSqlValue for Option<T> {
        fn to_sql_value(&self) -> SqlValue {
            match self {
                Some(v) => v.to_sql_value(),
                None => SqlValue::Null(T::KIND),
            }
        }
    }
    impl ToSqlValue for SqlValue {
        fn to_sql_value(&self) -> SqlValue {
            self.clone()
        }
    }

    pub type Params<'p> = &'p [&'p dyn ToSqlValue];

    pub fn collect_params(params: Params<'_>) -> Vec<SqlValue> {
        params.iter().map(|p| p.to_sql_value()).collect()
    }

    pub trait FromSqlValue: Sized {
        fn from_sql_value(v: &SqlValue) -> Result<Self, DbErr>;
    }

    fn type_err(want: &str, got: &SqlValue) -> DbErr {
        DbErr::backend(format!(
            "column decode error: expected {}, got {:?}",
            want, got
        ))
    }

    impl FromSqlValue for i64 {
        fn from_sql_value(v: &SqlValue) -> Result<Self, DbErr> {
            match v {
                SqlValue::Int(i) => Ok(*i),
                SqlValue::Real(f) if f.fract() == 0.0 => Ok(*f as i64),
                SqlValue::Text(s) => s.trim().parse::<i64>().map_err(|_| type_err("i64", v)),
                other => Err(type_err("i64", other)),
            }
        }
    }

    macro_rules! int_from_sql {
        ($($t:ty),*) => {$(
            impl FromSqlValue for $t {
                fn from_sql_value(v: &SqlValue) -> Result<Self, DbErr> {
                    let i = i64::from_sql_value(v)?;
                    <$t>::try_from(i).map_err(|_| type_err(stringify!($t), v))
                }
            }
        )*};
    }
    int_from_sql!(i32, u32, u8, u16, usize);

    impl FromSqlValue for bool {
        fn from_sql_value(v: &SqlValue) -> Result<Self, DbErr> {
            Ok(i64::from_sql_value(v)? != 0)
        }
    }

    impl FromSqlValue for f64 {
        fn from_sql_value(v: &SqlValue) -> Result<Self, DbErr> {
            match v {
                SqlValue::Real(f) => Ok(*f),
                SqlValue::Int(i) => Ok(*i as f64),
                other => Err(type_err("f64", other)),
            }
        }
    }

    impl FromSqlValue for String {
        fn from_sql_value(v: &SqlValue) -> Result<Self, DbErr> {
            match v {
                SqlValue::Text(s) => Ok(s.clone()),
                SqlValue::Int(i) => Ok(i.to_string()),
                SqlValue::Real(f) => Ok(f.to_string()),
                other => Err(type_err("text", other)),
            }
        }
    }

    impl<T: FromSqlValue> FromSqlValue for Option<T> {
        fn from_sql_value(v: &SqlValue) -> Result<Self, DbErr> {
            match v {
                SqlValue::Null(_) => Ok(None),
                other => T::from_sql_value(other).map(Some),
            }
        }
    }

    pub trait RowIndex {
        fn row_index(&self) -> usize;
    }
    macro_rules! row_index {
        ($($t:ty),*) => {$(
            impl RowIndex for $t {
                fn row_index(&self) -> usize {
                    usize::try_from(*self).unwrap_or(usize::MAX)
                }
            }
        )*};
    }
    row_index!(i32, usize, u32, i64);

    #[derive(Debug, Clone, PartialEq)]
    pub struct Row {
        pub values: Vec<SqlValue>,
    }

    impl Row {
        pub fn get<I: RowIndex, T: FromSqlValue>(&self, idx: I) -> Result<T, DbErr> {
            let i = idx.row_index();
            let v = self
                .values
                .get(i)
                .ok_or_else(|| DbErr::backend(format!("column index {} out of range", i)))?;
            T::from_sql_value(v)
        }
    }

    #[derive(Debug, Clone, Copy)]
    pub enum TransactionBehavior {
        Immediate,
    }

    /// Fixed PostgreSQL advisory-lock hierarchy (`6 -> 2 -> 3 -> 4 -> 1`, §1.4.3).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LockNs {
        KekShared,
        KekExclusive,
        Patient,
        Schedule,
        Amendment,
        Audit,
    }

    impl LockNs {
        pub fn namespace(self) -> i32 {
            match self {
                LockNs::Audit => 1,
                LockNs::Patient => 2,
                LockNs::Schedule => 3,
                LockNs::Amendment => 4,
                LockNs::KekShared | LockNs::KekExclusive => 6,
            }
        }

        pub fn rank(self) -> u8 {
            match self {
                LockNs::KekShared | LockNs::KekExclusive => 5,
                LockNs::Patient => 10,
                LockNs::Schedule => 20,
                LockNs::Amendment => 30,
                LockNs::Audit => 40,
            }
        }
    }

    pub enum DbConn<'a> {
        Sqlite(std::sync::MutexGuard<'a, rusqlite::Connection>),
        Pg(crate::pg_store::PgSession),
    }

    fn to_rusqlite(v: SqlValue) -> rusqlite::types::Value {
        match v {
            SqlValue::Null(_) => rusqlite::types::Value::Null,
            SqlValue::Int(i) => rusqlite::types::Value::Integer(i),
            SqlValue::Real(f) => rusqlite::types::Value::Real(f),
            SqlValue::Text(s) => rusqlite::types::Value::Text(s),
        }
    }

    fn sqlite_rows(
        conn: &rusqlite::Connection,
        sql: &str,
        params: Vec<SqlValue>,
    ) -> Result<Vec<Row>, DbErr> {
        let mut stmt = conn.prepare_cached(sql)?;
        let ncols = stmt.column_count();
        let mut rows = stmt.query(rusqlite::params_from_iter(
            params.into_iter().map(to_rusqlite),
        ))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let mut values = Vec::with_capacity(ncols);
            for i in 0..ncols {
                let v = match r.get_ref(i)? {
                    rusqlite::types::ValueRef::Null => SqlValue::Null(SqlKind::Text),
                    rusqlite::types::ValueRef::Integer(i) => SqlValue::Int(i),
                    rusqlite::types::ValueRef::Real(f) => SqlValue::Real(f),
                    rusqlite::types::ValueRef::Text(t) => {
                        SqlValue::Text(String::from_utf8_lossy(t).into_owned())
                    }
                    rusqlite::types::ValueRef::Blob(b) => {
                        SqlValue::Text(String::from_utf8_lossy(b).into_owned())
                    }
                };
                values.push(v);
            }
            out.push(Row { values });
        }
        Ok(out)
    }

    impl<'a> DbConn<'a> {
        pub fn dialect(&self) -> Dialect {
            match self {
                DbConn::Sqlite(_) => Dialect::Sqlite,
                DbConn::Pg(_) => Dialect::Postgres,
            }
        }

        pub fn is_postgres(&self) -> bool {
            matches!(self, DbConn::Pg(_))
        }

        pub fn pick<'s>(&self, sqlite: &'s str, postgres: &'s str) -> &'s str {
            match self {
                DbConn::Sqlite(_) => sqlite,
                DbConn::Pg(_) => postgres,
            }
        }

        pub fn execute(&self, sql: &str, params: Params<'_>) -> Result<usize, DbErr> {
            let vals = collect_params(params);
            match self {
                DbConn::Sqlite(c) => {
                    let mut stmt = c.prepare_cached(sql)?;
                    Ok(stmt.execute(rusqlite::params_from_iter(
                        vals.into_iter().map(to_rusqlite),
                    ))?)
                }
                DbConn::Pg(s) => s.execute(sql, vals).map(|n| n as usize),
            }
        }

        pub fn query_rows(&self, sql: &str, params: Params<'_>) -> Result<Vec<Row>, DbErr> {
            let vals = collect_params(params);
            match self {
                DbConn::Sqlite(c) => sqlite_rows(c, sql, vals),
                DbConn::Pg(s) => s.query(sql, vals),
            }
        }

        pub fn query_row<T, F>(&self, sql: &str, params: Params<'_>, f: F) -> Result<T, DbErr>
        where
            F: FnOnce(&Row) -> Result<T, DbErr>,
        {
            let rows = self.query_rows(sql, params)?;
            match rows.first() {
                Some(r) => f(r),
                None => Err(DbErr::NoRows),
            }
        }

        pub fn prepare(&self, sql: &str) -> Result<Stmt<'_, 'a>, DbErr> {
            Ok(Stmt {
                conn: self,
                sql: sql.to_string(),
            })
        }

        pub fn execute_batch(&self, sql: &str) -> Result<(), DbErr> {
            match self {
                DbConn::Sqlite(c) => Ok(c.execute_batch(sql)?),
                DbConn::Pg(s) => s.batch(sql),
            }
        }

        pub fn transaction_with_behavior(
            &self,
            _behavior: TransactionBehavior,
        ) -> Result<Tx<'_, 'a>, DbErr> {
            match self {
                DbConn::Sqlite(c) => c.execute_batch("BEGIN IMMEDIATE")?,
                DbConn::Pg(s) => s.begin()?,
            }
            Ok(Tx {
                conn: self,
                done: Cell::new(false),
            })
        }

        pub fn advisory_lock(&self, ns: LockNs, key: &str) -> Result<(), DbErr> {
            match self {
                DbConn::Sqlite(_) => Ok(()),
                DbConn::Pg(s) => s.advisory_xact_lock(ns, key),
            }
        }
    }

    pub struct Stmt<'c, 'a> {
        conn: &'c DbConn<'a>,
        sql: String,
    }

    impl Stmt<'_, '_> {
        pub fn query_map<T, F>(
            &mut self,
            params: Params<'_>,
            mut f: F,
        ) -> Result<std::vec::IntoIter<Result<T, DbErr>>, DbErr>
        where
            F: FnMut(&Row) -> Result<T, DbErr>,
        {
            let rows = self.conn.query_rows(&self.sql, params)?;
            Ok(rows.iter().map(&mut f).collect::<Vec<_>>().into_iter())
        }
    }

    pub struct Tx<'c, 'a> {
        conn: &'c DbConn<'a>,
        done: Cell<bool>,
    }

    impl<'a> std::ops::Deref for Tx<'_, 'a> {
        type Target = DbConn<'a>;
        fn deref(&self) -> &Self::Target {
            self.conn
        }
    }

    impl Tx<'_, '_> {
        pub fn commit(self) -> Result<(), DbErr> {
            self.done.set(true);
            match self.conn {
                DbConn::Sqlite(c) => Ok(c.execute_batch("COMMIT")?),
                DbConn::Pg(s) => s.commit(),
            }
        }
    }

    impl Drop for Tx<'_, '_> {
        fn drop(&mut self) {
            if !self.done.get() {
                match self.conn {
                    DbConn::Sqlite(c) => {
                        let _ = c.execute_batch("ROLLBACK");
                    }
                    DbConn::Pg(s) => s.rollback_nowait(),
                }
            }
        }
    }

    pub trait IntoStoreErr {
        fn into_store_err(self) -> StoreError;
    }
    impl IntoStoreErr for DbErr {
        fn into_store_err(self) -> StoreError {
            self.into()
        }
    }
    impl IntoStoreErr for StoreError {
        fn into_store_err(self) -> StoreError {
            self
        }
    }
    impl IntoStoreErr for serde_json::Error {
        fn into_store_err(self) -> StoreError {
            StoreError::Backend(self.to_string())
        }
    }
    impl IntoStoreErr for String {
        fn into_store_err(self) -> StoreError {
            StoreError::Backend(self)
        }
    }

    pub fn be<E: IntoStoreErr>(e: E) -> StoreError {
        e.into_store_err()
    }

    pub fn to_pg_placeholders(sql: &str) -> String {
        let mut out = String::with_capacity(sql.len() + 8);
        let mut in_quote = false;
        let mut chars = sql.chars().peekable();
        let mut auto_idx = 0usize;
        while let Some(c) = chars.next() {
            if c == '\'' {
                in_quote = !in_quote;
                out.push(c);
                continue;
            }
            if c == '?' && !in_quote {
                let mut digits = String::new();
                while let Some(d) = chars.peek() {
                    if d.is_ascii_digit() {
                        digits.push(*d);
                        chars.next();
                    } else {
                        break;
                    }
                }
                if digits.is_empty() {
                    auto_idx += 1;
                    digits = auto_idx.to_string();
                }
                out.push('$');
                out.push_str(&digits);
                continue;
            }
            out.push(c);
        }
        out
    }
}

#[macro_export]
#[doc(hidden)]
macro_rules! sql_params {
    () => {
        &[] as &[&dyn $crate::store::db::ToSqlValue]
    };
    ($($p:expr),+ $(,)?) => {
        &[$(&$p as &dyn $crate::store::db::ToSqlValue),+] as &[&dyn $crate::store::db::ToSqlValue]
    };
}
pub use crate::sql_params as params;

use self::db::{DbConn, DbErr, LockNs, OptionalExt, Row as DbRow, TransactionBehavior, be};

// ============================================================================
// Public Domain & Store Records
// ============================================================================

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
type StepUpConsumeRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    Option<String>,
);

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
    #[serde(default)]
    pub facility_id: Option<String>,
    #[serde(default)]
    pub permitted_facilities: Vec<String>,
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
    pub alert_counts: BTreeMap<String, usize>,
    pub override_counts: BTreeMap<String, usize>,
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
    #[serde(default)]
    pub action_scope: String,
    #[serde(default)]
    pub target_id: Option<String>,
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
    pub author_kind: String,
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

// ============================================================================
// SQLite Migrations (`v001`–`v003`, Checksummed & Legacy-Safe `R2-P1-6`)
// ============================================================================

pub const SQLITE_MIGRATION_V001_INITIAL_VAULT: &str = "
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
";

pub const SQLITE_MIGRATION_V002_V09_CLINICAL: &str = "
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
";

pub const SQLITE_MIGRATION_V003_V10_STANDARD_EHR: &str = "
CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS system_kek_canary (
    canary_id TEXT PRIMARY KEY,
    wrapped_canary TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS facilities (
    facility_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    npi TEXT NOT NULL,
    pos_code TEXT NOT NULL,
    address_line TEXT NOT NULL,
    city TEXT NOT NULL,
    state TEXT NOT NULL,
    postal_code TEXT NOT NULL,
    phone TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS staff_facility_memberships (
    user_id TEXT NOT NULL,
    facility_id TEXT NOT NULL,
    PRIMARY KEY (user_id, facility_id)
);

CREATE TABLE IF NOT EXISTS patient_facility_links (
    patient_id TEXT NOT NULL,
    facility_id TEXT NOT NULL,
    PRIMARY KEY (patient_id, facility_id)
);

CREATE TABLE IF NOT EXISTS fhir_search_index (
    patient_id TEXT NOT NULL,
    resource_id TEXT NOT NULL,
    resource_type TEXT NOT NULL,
    code_system TEXT NOT NULL,
    code_value TEXT NOT NULL,
    numeric_val DOUBLE PRECISION,
    unit TEXT,
    status TEXT NOT NULL,
    sensitivity_class TEXT NOT NULL DEFAULT 'general',
    recorded_at TEXT NOT NULL,
    recorded_epoch_us INTEGER NOT NULL DEFAULT 0,
    classifier_manifest_sha TEXT NOT NULL,
    PRIMARY KEY (patient_id, resource_type, resource_id, code_system, code_value)
);

CREATE INDEX IF NOT EXISTS idx_fhir_search_lookup
    ON fhir_search_index (code_system, code_value, status, numeric_val);
CREATE INDEX IF NOT EXISTS idx_fhir_search_patient
    ON fhir_search_index (patient_id, resource_type);

CREATE TABLE IF NOT EXISTS appointments (
    appointment_id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    clinician_id TEXT NOT NULL,
    facility_id TEXT NOT NULL,
    start_at TEXT NOT NULL,
    end_at TEXT NOT NULL,
    start_epoch_us INTEGER NOT NULL,
    end_epoch_us INTEGER NOT NULL,
    duration_minutes INTEGER NOT NULL,
    status TEXT NOT NULL,
    is_part2_service INTEGER NOT NULL DEFAULT 0,
    encounter_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_appointments_clinician_slot
    ON appointments (clinician_id, start_epoch_us, end_epoch_us);
CREATE INDEX IF NOT EXISTS idx_appointments_patient_slot
    ON appointments (patient_id, start_epoch_us, end_epoch_us);
CREATE INDEX IF NOT EXISTS idx_appointments_facility
    ON appointments (facility_id, start_epoch_us);

CREATE TABLE IF NOT EXISTS coverages (
    coverage_id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    priority_order INTEGER NOT NULL,
    status TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_coverages_patient
    ON coverages (patient_id, priority_order, coverage_id);

CREATE TABLE IF NOT EXISTS shred_guard (
    guard_id INTEGER PRIMARY KEY,
    active INTEGER NOT NULL DEFAULT 0
);
INSERT INTO shred_guard (guard_id, active) VALUES (1, 0) ON CONFLICT(guard_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS chart_amendments (
    amendment_id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    target_resource_type TEXT NOT NULL,
    target_resource_id TEXT NOT NULL,
    version_num INTEGER NOT NULL,
    amendment_status TEXT NOT NULL,
    author_id TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL,
    UNIQUE (patient_id, version_num)
);

CREATE TRIGGER IF NOT EXISTS trg_chart_amendments_no_update
BEFORE UPDATE ON chart_amendments
BEGIN
    SELECT RAISE(ABORT, 'chart_amendments rows are immutable; UPDATE forbidden');
END;

CREATE TRIGGER IF NOT EXISTS trg_chart_amendments_no_delete
BEFORE DELETE ON chart_amendments
WHEN NOT EXISTS (SELECT 1 FROM shred_guard WHERE guard_id = 1 AND active = 1)
BEGIN
    SELECT RAISE(ABORT, 'chart_amendments rows are immutable; DELETE forbidden outside vault shred');
END;

CREATE TABLE IF NOT EXISTS superbills (
    superbill_id TEXT PRIMARY KEY,
    claim_control_id TEXT NOT NULL,
    patient_id TEXT NOT NULL,
    encounter_id TEXT,
    facility_id TEXT NOT NULL,
    rendering_clinician_id TEXT NOT NULL,
    coverage_id TEXT,
    service_date TEXT NOT NULL,
    place_of_service TEXT NOT NULL,
    status TEXT NOT NULL,
    total_charge_cents INTEGER NOT NULL,
    part2_tpo_consent_attested INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_superbills_patient
    ON superbills (patient_id, created_at, superbill_id);
";

const SQLITE_MIGRATION_V004_CONVERSATION_STUDIO: &str = "
CREATE TABLE IF NOT EXISTS patient_visit_agendas (
    patient_id TEXT PRIMARY KEY,
    facility_id TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    encrypted_payload TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS encounter_conversations (
    conversation_id TEXT PRIMARY KEY,
    patient_id TEXT NOT NULL,
    facility_id TEXT NOT NULL,
    clinician_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    pvs_published INTEGER NOT NULL DEFAULT 0,
    pvs_published_at TEXT,
    encrypted_payload TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_encounter_conversations_patient_updated
    ON encounter_conversations (patient_id, updated_at);
";

pub const SQLITE_MIGRATIONS: &[(&str, &str, &str)] = &[
    (
        "v001_initial_vault",
        "Initial encrypted FHIR vault, PKCE/SMART state, consent grants, proposals, and HMAC audit chain",
        SQLITE_MIGRATION_V001_INITIAL_VAULT,
    ),
    (
        "v002_v09_clinical",
        "Encrypted clinical In Basket and message center",
        SQLITE_MIGRATION_V002_V09_CLINICAL,
    ),
    (
        "v003_v10_standard_ehr",
        "Multi-facility ABAC, derived general-sensitivity search index, scheduling, coverage, immutable HMAC amendments, superbills, and KEK canary",
        SQLITE_MIGRATION_V003_V10_STANDARD_EHR,
    ),
    (
        "v004_conversation_studio",
        "Encrypted pre-visit patient agendas and live safety-checked encounter conversations with PVS publication metadata",
        SQLITE_MIGRATION_V004_CONVERSATION_STUDIO,
    ),
];

fn sqlite_ensure_column(
    conn: &rusqlite::Connection,
    table: &str,
    col: &str,
    ddl_suffix: &str,
) -> Result<(), StoreError> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({})", table))
        .map_err(|e| StoreError::Backend(e.to_string()))?;
    let rows = stmt
        .query_map([], |r| r.get::<_, String>(1))
        .map_err(|e| StoreError::Backend(e.to_string()))?;
    let mut exists = false;
    for r in rows {
        if r.map_err(|e| StoreError::Backend(e.to_string()))? == col {
            exists = true;
            break;
        }
    }
    if !exists {
        conn.execute(
            &format!("ALTER TABLE {} ADD COLUMN {} {}", table, col, ddl_suffix),
            [],
        )
        .map_err(|e| StoreError::Backend(e.to_string()))?;
    }
    Ok(())
}

fn run_sqlite_migrations(conn: &rusqlite::Connection) -> Result<(), StoreError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA foreign_keys = ON;
        PRAGMA busy_timeout = 5000;
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version TEXT PRIMARY KEY,
            description TEXT NOT NULL,
            applied_at TEXT NOT NULL,
            checksum_sha256 TEXT NOT NULL
        );
        ",
    )
    .map_err(|e| StoreError::Backend(e.to_string()))?;

    for (version, description, ddl_sql) in SQLITE_MIGRATIONS {
        let checksum = sha256_hex(ddl_sql.as_bytes());
        let existing: Option<String> = match conn.query_row(
            "SELECT checksum_sha256 FROM schema_migrations WHERE version = ?1",
            rusqlite::params![version],
            |r| r.get(0),
        ) {
            Ok(s) => Some(s),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(StoreError::Backend(e.to_string())),
        };
        if let Some(stored_sha) = existing {
            if stored_sha != checksum {
                return Err(StoreError::Backend(format!(
                    "schema_migrations checksum mismatch on {}: expected {}, stored {}",
                    version, checksum, stored_sha
                )));
            }
            continue;
        }

        conn.execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let step_res = (|| -> Result<(), StoreError> {
            conn.execute_batch(ddl_sql)
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            if *version == "v001_initial_vault" {
                for col in ["token_endpoint", "client_id", "redirect_uri"] {
                    sqlite_ensure_column(
                        conn,
                        "smart_launch_states",
                        col,
                        "TEXT NOT NULL DEFAULT ''",
                    )?;
                }
            }
            if *version == "v003_v10_standard_ehr" {
                sqlite_ensure_column(conn, "user_accounts", "facility_id", "TEXT")?;
                sqlite_ensure_column(conn, "user_accounts", "step_up_pin_salt", "TEXT")?;
                sqlite_ensure_column(conn, "user_accounts", "step_up_pin_sha256", "TEXT")?;
                sqlite_ensure_column(conn, "oauth_auth_codes", "patient_id", "TEXT")?;
                sqlite_ensure_column(
                    conn,
                    "consent_grants",
                    "created_seq",
                    "INTEGER NOT NULL DEFAULT 0",
                )?;
                sqlite_ensure_column(
                    conn,
                    "proposals",
                    "created_seq",
                    "INTEGER NOT NULL DEFAULT 0",
                )?;
                sqlite_ensure_column(
                    conn,
                    "fhir_resource_history",
                    "recorded_epoch_us",
                    "INTEGER NOT NULL DEFAULT 0",
                )?;
                sqlite_ensure_column(
                    conn,
                    "step_up_challenges",
                    "action_scope",
                    "TEXT NOT NULL DEFAULT 'proposal_override'",
                )?;
                sqlite_ensure_column(conn, "step_up_challenges", "target_id", "TEXT")?;

                conn.execute_batch(
                    "
                    UPDATE consent_grants SET created_seq = rowid WHERE created_seq = 0;
                    UPDATE proposals SET created_seq = rowid WHERE created_seq = 0;
                    UPDATE oauth_auth_codes
                       SET patient_id = json_extract(record_json, '$.patient_id')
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
                    ",
                )
                .map_err(|e| StoreError::Backend(e.to_string()))?;
            }

            conn.execute(
                "INSERT INTO schema_migrations (version, description, applied_at, checksum_sha256)
                 VALUES (?1, ?2, ?3, ?4)",
                rusqlite::params![version, description, fmt_utc_micros(Utc::now()), checksum],
            )
            .map_err(|e| StoreError::Backend(e.to_string()))?;
            Ok(())
        })();

        match step_res {
            Ok(()) => conn
                .execute_batch("COMMIT")
                .map_err(|e| StoreError::Backend(e.to_string()))?,
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                return Err(e);
            }
        }
    }
    Ok(())
}

// ============================================================================
// `SqliteBackend` & `SqlStoreCore`
// ============================================================================

pub(crate) trait SqlStoreCore: Send + Sync {
    fn engine_label(&self) -> &'static str;
    fn audit_hmac_key(&self) -> &[u8];
    fn key_provider_lock(&self) -> &RwLock<Arc<dyn KeyProvider>>;
    fn open_db_conn(&self) -> Result<DbConn<'_>, StoreError>;
}

#[derive(Clone)]
pub struct SqliteBackend {
    conn: Arc<Mutex<rusqlite::Connection>>,
    audit_hmac_key: Vec<u8>,
    key_provider: Arc<RwLock<Arc<dyn KeyProvider>>>,
}

impl SqliteBackend {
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
        let conn = rusqlite::Connection::open_in_memory()
            .map_err(|e| StoreError::Backend(e.to_string()))?;
        let ring = MultiVersionKeyRing::dev_ring_from_secret(&kek_secret);
        Self::init(conn, audit_key, Arc::new(ring))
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
        let conn =
            rusqlite::Connection::open(path).map_err(|e| StoreError::Backend(e.to_string()))?;
        let ring = MultiVersionKeyRing::dev_ring_from_secret(&kek_secret);
        Self::init(conn, audit_key, Arc::new(ring))
    }

    pub fn open_with_kek(
        path: Option<&Path>,
        audit_hmac_key: impl Into<Vec<u8>>,
        master_kek_secret: &[u8],
    ) -> Result<Self, StoreError> {
        let conn = match path {
            Some(p) => {
                rusqlite::Connection::open(p).map_err(|e| StoreError::Backend(e.to_string()))?
            }
            None => rusqlite::Connection::open_in_memory()
                .map_err(|e| StoreError::Backend(e.to_string()))?,
        };
        let ring = MultiVersionKeyRing::dev_ring_from_secret(master_kek_secret);
        Self::init(conn, audit_hmac_key.into(), Arc::new(ring))
    }

    pub fn open_with_key_provider(
        path: Option<&Path>,
        audit_hmac_key: impl Into<Vec<u8>>,
        key_provider: Arc<dyn KeyProvider>,
    ) -> Result<Self, StoreError> {
        let conn = match path {
            Some(p) => {
                rusqlite::Connection::open(p).map_err(|e| StoreError::Backend(e.to_string()))?
            }
            None => rusqlite::Connection::open_in_memory()
                .map_err(|e| StoreError::Backend(e.to_string()))?,
        };
        Self::init(conn, audit_hmac_key.into(), key_provider)
    }

    fn init(
        conn: rusqlite::Connection,
        audit_hmac_key: Vec<u8>,
        key_provider: Arc<dyn KeyProvider>,
    ) -> Result<Self, StoreError> {
        run_sqlite_migrations(&conn)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            audit_hmac_key,
            key_provider: Arc::new(RwLock::new(key_provider)),
        };
        core_ops::verify_or_init_kek_canary(&store, Utc::now())?;
        let lexicon = ClinicalLexicon::default();
        core_ops::ensure_search_index_current(&store, &lexicon)?;
        Ok(store)
    }
}

impl SqlStoreCore for SqliteBackend {
    fn engine_label(&self) -> &'static str {
        "sqlite"
    }

    fn audit_hmac_key(&self) -> &[u8] {
        &self.audit_hmac_key
    }

    fn key_provider_lock(&self) -> &RwLock<Arc<dyn KeyProvider>> {
        &self.key_provider
    }

    fn open_db_conn(&self) -> Result<DbConn<'_>, StoreError> {
        let guard = self
            .conn
            .lock()
            .map_err(|_| StoreError::Backend("SQLite store mutex poisoned".to_string()))?;
        Ok(DbConn::Sqlite(guard))
    }
}

// ============================================================================
// Shared Dialect-Safe Core Store Operations (`core_ops`)
// ============================================================================

pub(crate) mod core_ops {
    use super::*;

    const CANARY_PATIENT_DOMAIN: &str = "__system_kek_canary__";
    const CANARY_EXPECTED_BYTES: [u8; 32] = [
        0x4e, 0x65, 0x78, 0x74, 0x45, 0x48, 0x52, 0x2d, 0x6b, 0x65, 0x6b, 0x2d, 0x63, 0x61, 0x6e,
        0x61, 0x72, 0x79, 0x2d, 0x76, 0x31, 0x2d, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30,
        0x30, 0x31,
    ];

    pub(super) fn current_kp(store: &dyn SqlStoreCore) -> Result<Arc<dyn KeyProvider>, StoreError> {
        store
            .key_provider_lock()
            .read()
            .map(|g| g.clone())
            .map_err(|_| StoreError::Backend("key_provider lock poisoned".to_string()))
    }

    pub(super) fn parse_rfc3339(s: &str, field: &str) -> Result<DateTime<Utc>, StoreError> {
        DateTime::parse_from_rfc3339(s)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|e| {
                StoreError::Backend(format!("Invalid RFC3339 timestamp for {}: {}", field, e))
            })
    }

    pub(super) fn reject_nul(field: &str, s: &str) -> Result<(), StoreError> {
        if s.contains('\0') {
            return Err(StoreError::InvalidInput(format!(
                "NUL byte forbidden in {}",
                field
            )));
        }
        Ok(())
    }

    pub(super) fn deterministic_idemp_suffix(
        actor_id: &str,
        route_tag: &str,
        idempotency_key: &str,
    ) -> Result<String, StoreError> {
        let key = idempotency_key.trim();
        if key.is_empty() {
            return Err(StoreError::InvalidInput(
                "Idempotency-Key header is required and must not be blank".to_string(),
            ));
        }
        reject_nul("Idempotency-Key", key)?;
        let digest = sha256_hex(format!("idemp|{}|{}|{}", actor_id, route_tag, key).as_bytes());
        Ok(digest[..20].to_string())
    }

    /// Retries PostgreSQL `40P01` (deadlock) / `40001` (serialization) errors up to 3 times.
    pub(super) fn with_retry<T, F>(mut op: F) -> Result<T, StoreError>
    where
        F: FnMut() -> Result<T, DbErr>,
    {
        let backoffs_ms = [15u64, 35, 75];
        for (attempt, delay) in backoffs_ms.iter().enumerate() {
            match op() {
                Ok(v) => return Ok(v),
                Err(e) if e.is_retryable() => {
                    let jitter = u64::from(Uuid::new_v4().as_u128() as u8 % 17);
                    std::thread::sleep(std::time::Duration::from_millis(*delay + jitter));
                    if attempt + 1 == backoffs_ms.len() {
                        break;
                    }
                }
                Err(e) => return Err(e.into()),
            }
        }
        op().map_err(StoreError::from)
    }

    pub(super) fn trust_tier_rank(tier: TrustTier) -> u8 {
        match tier {
            TrustTier::ClinicianVerifiedEhr => 4,
            TrustTier::PatientDeviceStructured => 3,
            TrustTier::ExternalAgentLogged => 2,
            TrustTier::PatientSelfReported => 1,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn envelope_aad(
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

    pub(super) fn inbasket_aad(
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

    pub(super) fn superbill_aad(
        patient_id: &str,
        superbill_id: &str,
        claim_control_id: &str,
    ) -> String {
        format!(
            "{}|Superbill|{}|{}",
            patient_id, superbill_id, claim_control_id
        )
    }

    pub(super) fn amendment_aad(patient_id: &str, amendment_id: &str, version_num: i64) -> String {
        format!(
            "{}|ChartAmendment|{}|{}",
            patient_id, amendment_id, version_num
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn compute_audit_hmac(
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
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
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

    pub(super) fn derive_amend_hmac_key(audit_hmac_key: &[u8]) -> [u8; 32] {
        derive_subkey_hkdf(
            audit_hmac_key,
            b"nextehr-v10",
            AMENDMENT_HMAC_DOMAIN.as_bytes(),
        )
    }

    pub(super) fn hmac_sha256_hex(key: &[u8], data: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
        mac.update(data);
        hex::encode(mac.finalize().into_bytes())
    }

    /// Enforces `R2-P1-1`: aborts with `StoreError::VaultShredded` (`410`) if the patient was
    /// crypto-shredded so no pre-shred JWT or staff call can resurrect orphan rows.
    pub(super) fn assert_patient_active_locked(
        conn: &DbConn<'_>,
        patient_id: &str,
    ) -> Result<(), DbErr> {
        let shredded: Option<Option<String>> = conn
            .query_row(
                "SELECT shredded_at FROM patient_keys WHERE patient_id = ?1",
                params![patient_id],
                |r| r.get(0),
            )
            .optional()?;
        if shredded.flatten().is_some() {
            return Err(DbErr::Store(StoreError::VaultShredded(
                patient_id.to_string(),
            )));
        }
        Ok(())
    }

    pub(super) fn read_persisted_active_kek_id(conn: &DbConn<'_>) -> Result<Option<String>, DbErr> {
        conn.query_row(
            "SELECT value FROM system_settings WHERE key = 'active_kek_id'",
            params![],
            |r| r.get(0),
        )
        .optional()
    }

    pub(super) fn get_or_create_patient_dek(
        conn: &DbConn<'_>,
        kp: &dyn KeyProvider,
        patient_id: &str,
    ) -> Result<[u8; 32], DbErr> {
        conn.advisory_lock(LockNs::KekShared, "active_kek")?;
        conn.advisory_lock(LockNs::Patient, patient_id)?;
        let existing: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT wrapped_dek, shredded_at FROM patient_keys WHERE patient_id = ?1",
                params![patient_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        match existing {
            Some((_, Some(_))) => Err(DbErr::Store(StoreError::VaultShredded(
                patient_id.to_string(),
            ))),
            Some((Some(wrapped), None)) => {
                kp.unwrap_dek(patient_id, &wrapped).map_err(DbErr::backend)
            }
            _ => {
                let dek = EnvelopeCipher::generate_dek();
                let target_kid = read_persisted_active_kek_id(conn)?
                    .unwrap_or_else(|| kp.active_kek_id().to_string());
                let wrapped = if kp.has_kek_id(&target_kid) {
                    kp.wrap_dek_with_kek_id(&target_kid, patient_id, &dek)
                } else {
                    kp.wrap_dek(patient_id, &dek)
                }
                .map_err(DbErr::backend)?;
                conn.execute(
                    "INSERT INTO patient_keys (patient_id, wrapped_dek, shredded_at)
                     VALUES (?1, ?2, NULL)
                     ON CONFLICT (patient_id) DO UPDATE SET wrapped_dek = excluded.wrapped_dek",
                    params![patient_id, wrapped],
                )?;
                Ok(dek)
            }
        }
    }

    pub(super) fn fetch_patient_dek(
        conn: &DbConn<'_>,
        kp: &dyn KeyProvider,
        patient_id: &str,
    ) -> Result<Option<[u8; 32]>, DbErr> {
        let existing: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT wrapped_dek, shredded_at FROM patient_keys WHERE patient_id = ?1",
                params![patient_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        match existing {
            Some((_, Some(_))) => Err(DbErr::Store(StoreError::VaultShredded(
                patient_id.to_string(),
            ))),
            Some((Some(wrapped), None)) => kp
                .unwrap_dek(patient_id, &wrapped)
                .map(Some)
                .map_err(DbErr::backend),
            _ => Ok(None),
        }
    }

    pub(super) fn resolve_patient_display_name_locked(
        conn: &DbConn<'_>,
        kp: &dyn KeyProvider,
        patient_id: &str,
    ) -> Option<String> {
        let dek = fetch_patient_dek(conn, kp, patient_id).ok().flatten()?;
        let row: (String, String, String, String, bool, String, String) = conn
            .query_row(
                "SELECT resource_id, version_id, trust_tier, sensitivity_tags, is_part2_protected, content_sha256, raw_json
                 FROM fhir_resources
                 WHERE patient_id = ?1 AND resource_type = 'Patient'
                 ORDER BY resource_id ASC LIMIT 1",
                params![patient_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get::<_, bool>(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()
            .ok()
            .flatten()?;
        let (rid, vid, tier_s, tags_s, part2, sha, raw) = row;
        let aad = envelope_aad(
            patient_id, "Patient", &rid, &vid, &tier_s, &tags_s, part2, &sha,
        );
        let plain = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &raw).ok()?;
        let v: Value = serde_json::from_str(&plain).ok()?;
        let name_obj = v.get("name")?.as_array()?.first()?;
        if let Some(t) = name_obj
            .get("text")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return Some(t.to_string());
        }
        let given = name_obj
            .get("given")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let family = name_obj
            .get("family")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .trim();
        let full = format!("{} {}", given, family).trim().to_string();
        (!full.is_empty()).then_some(full)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn append_audit_locked(
        conn: &DbConn<'_>,
        hmac_key: &[u8],
        patient_id: &str,
        actor_kind: &str,
        actor_id: &str,
        action: &str,
        resource_refs: Vec<String>,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<String, DbErr> {
        conn.advisory_lock(LockNs::Audit, "global_audit_chain")?;
        let prev_hash: String = conn
            .query_row(
                "SELECT entry_hmac FROM audit_events ORDER BY seq_id DESC LIMIT 1",
                params![],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "GENESIS".to_string());

        let audit_id = format!("aud-{}", Uuid::new_v4());
        let refs_json = serde_json::to_string(&resource_refs).map_err(be)?;
        let created_s = fmt_utc_micros(now);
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
        )?;

        Ok(audit_id)
    }

    // ---- General-Sensitivity `fhir_search_index` Builder (`P0-4`, `P1-18`, `R2-P1-9`) ----

    fn day_midnight_epoch_us(day_yyyy_mm_dd: &str) -> i64 {
        NaiveDate::parse_from_str(day_yyyy_mm_dd, "%Y-%m-%d")
            .ok()
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|ndt| ndt.and_utc().timestamp_micros())
            .unwrap_or(0)
    }

    fn extract_resource_status(rtype: &str, raw: &Value) -> String {
        match rtype {
            "Condition" | "AllergyIntolerance" => raw
                .pointer("/clinicalStatus/coding/0/code")
                .and_then(Value::as_str)
                .or_else(|| raw.get("status").and_then(Value::as_str))
                .unwrap_or("active")
                .trim()
                .to_ascii_lowercase(),
            _ => raw
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("active")
                .trim()
                .to_ascii_lowercase(),
        }
    }

    fn extract_resource_codings(rtype: &str, raw: &Value) -> Vec<(String, String, String)> {
        let mut out = Vec::new();
        let mut push_cc = |cc: Option<&Value>| {
            let Some(arr) = cc.and_then(|v| v.get("coding")).and_then(Value::as_array) else {
                return;
            };
            let fallback_text = cc
                .and_then(|v| v.get("text"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            for item in arr {
                let sys = item
                    .get("system")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim();
                let code = item
                    .get("code")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim();
                let disp = item
                    .get("display")
                    .and_then(Value::as_str)
                    .unwrap_or(fallback_text)
                    .trim();
                if !sys.is_empty() && !code.is_empty() {
                    out.push((sys.to_string(), code.to_string(), disp.to_string()));
                }
            }
        };

        match rtype {
            "Observation" | "Condition" | "AllergyIntolerance" | "ServiceRequest" => {
                push_cc(raw.get("code"));
            }
            "MedicationRequest" | "MedicationStatement" => {
                push_cc(raw.get("medicationCodeableConcept"));
            }
            "Immunization" => {
                push_cc(raw.get("vaccineCode"));
            }
            "Encounter" => {
                if let Some(types) = raw.get("type").and_then(Value::as_array) {
                    for cc in types {
                        push_cc(Some(cc));
                    }
                }
            }
            _ => {}
        }
        out
    }

    pub(super) fn index_envelope_locked(
        conn: &DbConn<'_>,
        env: &StoredResourceEnvelope,
        lexicon: &ClinicalLexicon,
    ) -> Result<usize, DbErr> {
        conn.execute(
            "DELETE FROM fhir_search_index
             WHERE patient_id = ?1 AND resource_type = ?2 AND resource_id = ?3",
            params![env.patient_id, env.resource_type, env.resource_id],
        )?;

        if !matches!(
            env.resource_type.as_str(),
            "Observation"
                | "Condition"
                | "MedicationRequest"
                | "MedicationStatement"
                | "AllergyIntolerance"
                | "Immunization"
                | "ServiceRequest"
                | "Encounter"
        ) {
            return Ok(0);
        }

        let eff_tags = infer_effective_sensitivities(env, lexicon);
        if env.is_part2_protected
            || sensitivity_class(&eff_tags, env.is_part2_protected) != "general"
        {
            // Strict P0-4 rule: sensitive resources produce ZERO rows in `fhir_search_index`.
            return Ok(0);
        }

        let codings = extract_resource_codings(&env.resource_type, &env.raw_json);
        if codings.is_empty() {
            return Ok(0);
        }

        let status = extract_resource_status(&env.resource_type, &env.raw_json);
        let dt = env.effective_time.unwrap_or(env.recorded_at);
        let day_s = day_truncate(dt);
        let day_us = day_midnight_epoch_us(&day_s);
        let manifest_sha = lexicon.manifest().dataset_sha256;

        let raw_qty: Option<(f64, String)> = if env.resource_type == "Observation" {
            env.raw_json
                .pointer("/valueQuantity/value")
                .and_then(Value::as_f64)
                .map(|val| {
                    let u = env
                        .raw_json
                        .pointer("/valueQuantity/code")
                        .and_then(Value::as_str)
                        .or_else(|| {
                            env.raw_json
                                .pointer("/valueQuantity/unit")
                                .and_then(Value::as_str)
                        })
                        .unwrap_or_default()
                        .to_string();
                    (val, u)
                })
        } else {
            None
        };

        let mut inserted = 0usize;
        let mut seen = BTreeSet::new();
        for (code_sys, code_val, disp) in codings {
            if !seen.insert((code_sys.clone(), code_val.clone())) {
                continue;
            }
            if is_sensitive_cohort_code(Some(&code_sys), &code_val, lexicon) {
                continue;
            }

            let (numeric_val, unit): (Option<f64>, Option<String>) = match &raw_qty {
                Some((v, raw_u)) => lexicon
                    .lookup_analyte(Some(&code_val), &disp)
                    .and_then(|analyte| lexicon.normalize_quantity(analyte, *v, raw_u))
                    .map(|(nv, nu)| (Some(nv), Some(nu)))
                    .unwrap_or((None, None)),
                None => (None, None),
            };

            conn.execute(
                "INSERT INTO fhir_search_index (
                    patient_id, resource_id, resource_type, code_system, code_value,
                    numeric_val, unit, status, sensitivity_class, recorded_at,
                    recorded_epoch_us, classifier_manifest_sha
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'general', ?9, ?10, ?11)
                ON CONFLICT (patient_id, resource_type, resource_id, code_system, code_value) DO UPDATE SET
                    numeric_val = excluded.numeric_val,
                    unit = excluded.unit,
                    status = excluded.status,
                    recorded_at = excluded.recorded_at,
                    recorded_epoch_us = excluded.recorded_epoch_us,
                    classifier_manifest_sha = excluded.classifier_manifest_sha",
                params![
                    env.patient_id,
                    env.resource_id,
                    env.resource_type,
                    code_sys,
                    code_val,
                    numeric_val,
                    unit,
                    status,
                    day_s,
                    day_us,
                    manifest_sha,
                ],
            )?;
            inserted += 1;
        }
        Ok(inserted)
    }

    pub(super) fn upsert_envelope_locked(
        conn: &DbConn<'_>,
        dek: &[u8; 32],
        env: &StoredResourceEnvelope,
        lexicon: &ClinicalLexicon,
    ) -> Result<(), DbErr> {
        assert_patient_active_locked(conn, &env.patient_id)?;

        let existing_tier: Option<String> = conn
            .query_row(
                "SELECT trust_tier FROM fhir_resources
                 WHERE patient_id = ?1 AND resource_type = ?2 AND resource_id = ?3",
                params![env.patient_id, env.resource_type, env.resource_id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(existing_s) = existing_tier
            && let Ok(parsed_existing) = serde_json::from_str::<TrustTier>(&existing_s)
            && trust_tier_rank(env.trust_tier) < trust_tier_rank(parsed_existing)
        {
            return Err(DbErr::backend(format!(
                "Trust downgrade rejected: {:?} cannot overwrite {:?} on {}/{}",
                env.trust_tier, parsed_existing, env.resource_type, env.resource_id
            )));
        }

        let trust_s = serde_json::to_string(&env.trust_tier).map_err(be)?;
        let tags_s = serde_json::to_string(&env.sensitivity_tags).map_err(be)?;
        let plain_s = serde_json::to_string(&env.raw_json).map_err(be)?;
        let aad = envelope_aad(
            &env.patient_id,
            &env.resource_type,
            &env.resource_id,
            &env.version_id,
            &trust_s,
            &tags_s,
            env.is_part2_protected,
            &env.content_sha256,
        );
        let encrypted_s =
            EnvelopeCipher::encrypt_resource_json(dek, &aad, &plain_s).map_err(DbErr::backend)?;
        let fa_s = fmt_utc_micros(env.fetched_at);
        let ra_s = fmt_utc_micros(env.recorded_at);
        let ra_us = epoch_micros(env.recorded_at);
        let eff_s = env.effective_time.map(fmt_utc_micros);
        let part2_i = i64::from(env.is_part2_protected);

        conn.execute(
            "INSERT INTO fhir_resources (
                patient_id, resource_type, resource_id, version_id, content_sha256,
                source_system, trust_tier, fetched_at, recorded_at, effective_time,
                sensitivity_tags, is_part2_protected, raw_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ON CONFLICT (patient_id, resource_type, resource_id) DO UPDATE SET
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
                fa_s,
                ra_s,
                eff_s,
                tags_s,
                part2_i,
                encrypted_s,
            ],
        )?;

        conn.execute(
            "INSERT INTO fhir_resource_history (
                patient_id, resource_type, resource_id, version_id, content_sha256,
                source_system, trust_tier, fetched_at, recorded_at, effective_time,
                sensitivity_tags, is_part2_protected, raw_json, recorded_epoch_us
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                env.patient_id,
                env.resource_type,
                env.resource_id,
                env.version_id,
                env.content_sha256,
                env.source_system,
                trust_s,
                fa_s,
                ra_s,
                eff_s,
                tags_s,
                part2_i,
                encrypted_s,
                ra_us,
            ],
        )?;

        // §2.3.5: automatically link Patient resources to `fac-main` so ad-hoc / Gate 1–16 patients resolve cleanly.
        if env.resource_type == "Patient" {
            conn.execute(
                "INSERT INTO patient_facility_links (patient_id, facility_id)
                 VALUES (?1, 'fac-main')
                 ON CONFLICT (patient_id, facility_id) DO NOTHING",
                params![env.patient_id],
            )?;
        }

        index_envelope_locked(conn, env, lexicon)?;
        Ok(())
    }

    pub(super) fn fetch_envelopes_locked(
        conn: &DbConn<'_>,
        kp: &dyn KeyProvider,
        patient_id: &str,
    ) -> Result<Vec<StoredResourceEnvelope>, DbErr> {
        let dek = fetch_patient_dek(conn, kp, patient_id)?;
        let mut stmt = conn.prepare(
            "SELECT patient_id, resource_type, resource_id, version_id, content_sha256,
                    source_system, trust_tier, fetched_at, recorded_at, effective_time,
                    sensitivity_tags, is_part2_protected, raw_json
             FROM fhir_resources
             WHERE patient_id = ?1
             ORDER BY resource_type ASC, resource_id ASC",
        )?;
        let rows = stmt.query_map(params![patient_id], decode_raw_envelope_row)?;
        decode_envelope_rows(rows, dek)
    }

    fn decode_raw_envelope_row(r: &DbRow) -> Result<EnvelopeRow, DbErr> {
        Ok((
            r.get(0)?,
            r.get(1)?,
            r.get(2)?,
            r.get(3)?,
            r.get(4)?,
            r.get(5)?,
            r.get(6)?,
            r.get(7)?,
            r.get(8)?,
            r.get(9)?,
            r.get(10)?,
            r.get::<_, bool>(11)?,
            r.get(12)?,
        ))
    }

    fn decode_envelope_rows<I>(
        rows: I,
        dek: Option<[u8; 32]>,
    ) -> Result<Vec<StoredResourceEnvelope>, DbErr>
    where
        I: Iterator<Item = Result<EnvelopeRow, DbErr>>,
    {
        let mut out = Vec::new();
        for row in rows {
            let (pid, rtype, rid, vid, sha, src, tier_s, fa, ra, eff, tags_s, part2, raw_s) = row?;
            let trust_tier: TrustTier =
                serde_json::from_str(&tier_s).unwrap_or(TrustTier::PatientSelfReported);
            let mut sensitivity_tags: Vec<SensitivityTag> =
                serde_json::from_str(&tags_s).unwrap_or_default();

            let plain_s = match dek {
                Some(ref key) => {
                    let aad = envelope_aad(&pid, &rtype, &rid, &vid, &tier_s, &tags_s, part2, &sha);
                    EnvelopeCipher::decrypt_resource_json(key, &aad, &raw_s)
                        .map_err(DbErr::backend)?
                }
                None => {
                    return Err(DbErr::backend(format!(
                        "Missing DEK for patient {} (fail-closed)",
                        pid
                    )));
                }
            };

            let raw_json: Value = serde_json::from_str(&plain_s).map_err(be)?;
            let actual_sha = sha256_hex(canonical_json_string(&raw_json).as_bytes());
            if actual_sha != sha {
                return Err(DbErr::backend(format!(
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
            let ra_dt = parse_rfc3339(&ra, "fhir_resources.recorded_at")?;
            let fa_dt = parse_rfc3339(&fa, "fhir_resources.fetched_at").unwrap_or(ra_dt);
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

    // ---- Auth Lockouts (`(user, ip)` & Global IP Cap, `P1-16`) ----

    fn is_auth_locked_locked(
        conn: &DbConn<'_>,
        target_key: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, DbErr> {
        let row: Option<(i64, Option<String>)> = conn
            .query_row(
                "SELECT failures, locked_until FROM auth_failures WHERE target_key = ?1",
                params![target_key],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((_, Some(lu))) = row {
            let locked_until = parse_rfc3339(&lu, "auth_failures.locked_until")?;
            if now < locked_until {
                return Ok(true);
            }
            conn.execute(
                "DELETE FROM auth_failures WHERE target_key = ?1",
                params![target_key],
            )?;
        }
        Ok(false)
    }

    fn record_auth_failure_with_cap_locked(
        conn: &DbConn<'_>,
        target_key: &str,
        max_attempts: i64,
        now: DateTime<Utc>,
    ) -> Result<(), DbErr> {
        let current: i64 = conn
            .query_row(
                "SELECT failures FROM auth_failures WHERE target_key = ?1",
                params![target_key],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        let next = current + 1;
        let locked_until = if next >= max_attempts {
            Some(fmt_utc_micros(now + chrono::Duration::minutes(15)))
        } else {
            None
        };
        conn.execute(
            "INSERT INTO auth_failures (target_key, failures, locked_until)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (target_key) DO UPDATE SET
               failures = excluded.failures,
               locked_until = COALESCE(excluded.locked_until, auth_failures.locked_until)",
            params![target_key, next, locked_until],
        )?;
        Ok(())
    }

    fn clear_auth_failures_locked(conn: &DbConn<'_>, target_key: &str) -> Result<(), DbErr> {
        conn.execute(
            "DELETE FROM auth_failures WHERE target_key = ?1",
            params![target_key],
        )?;
        Ok(())
    }

    // ---- Engine Status, Boot Canary & KEK Rotation (`P0-1`, `R2-P1-10`) ----

    pub(crate) fn active_kek_id(store: &dyn SqlStoreCore) -> String {
        if let Ok(conn) = store.open_db_conn()
            && let Ok(Some(persisted)) = read_persisted_active_kek_id(&conn)
        {
            return persisted;
        }
        current_kp(store)
            .map(|kp| kp.active_kek_id().to_string())
            .unwrap_or_else(|_| "local-kek-v1".to_string())
    }

    pub(crate) fn has_any_vault_initialized(store: &dyn SqlStoreCore) -> Result<bool, StoreError> {
        let conn = store.open_db_conn()?;
        conn.query_row(
            "SELECT (EXISTS(SELECT 1 FROM patient_keys) OR EXISTS(SELECT 1 FROM fhir_resources))",
            params![],
            |r| r.get::<_, bool>(0),
        )
        .map_err(be)
    }

    pub(crate) fn get_db_engine_status(
        store: &dyn SqlStoreCore,
    ) -> Result<DbEngineStatusResponse, StoreError> {
        let conn = store.open_db_conn()?;
        let engine_version: String = if conn.is_postgres() {
            conn.query_row("SHOW server_version", params![], |r| r.get(0))
                .map(|v: String| format!("PostgreSQL {}", v))
                .map_err(be)?
        } else {
            conn.query_row("SELECT sqlite_version()", params![], |r| r.get(0))
                .map(|v: String| format!("SQLite {}", v))
                .map_err(be)?
        };

        let mut stmt = conn
            .prepare(
                "SELECT version, description, applied_at, checksum_sha256
                 FROM schema_migrations ORDER BY version ASC",
            )
            .map_err(be)?;
        let mig_rows = stmt
            .query_map(params![], |r| {
                Ok(SchemaMigrationRecord {
                    version: r.get(0)?,
                    description: r.get(1)?,
                    applied_at: r.get(2)?,
                    checksum_sha256: r.get(3)?,
                })
            })
            .map_err(be)?;
        let mut migrations = Vec::new();
        for m in mig_rows {
            migrations.push(m.map_err(be)?);
        }

        let count_idx_sql = conn.pick(
            "SELECT COUNT(*) FROM fhir_search_index",
            "SELECT COUNT(*)::BIGINT FROM fhir_search_index",
        );
        let search_index_row_count: i64 = conn
            .query_row(count_idx_sql, params![], |r| r.get(0))
            .map_err(be)?;

        let count_fac_sql = conn.pick(
            "SELECT COUNT(*) FROM facilities WHERE active = 1",
            "SELECT COUNT(*)::BIGINT FROM facilities WHERE active = 1",
        );
        let facility_count: i64 = conn
            .query_row(count_fac_sql, params![], |r| r.get(0))
            .map_err(be)?;

        let active_kid = read_persisted_active_kek_id(&conn)
            .map_err(be)?
            .unwrap_or_else(|| {
                current_kp(store)
                    .map(|kp| kp.active_kek_id().to_string())
                    .unwrap_or_else(|_| "local-kek-v1".to_string())
            });

        Ok(DbEngineStatusResponse {
            engine: store.engine_label().to_string(),
            engine_version,
            migrations,
            search_index_row_count: usize::try_from(search_index_row_count).unwrap_or(0),
            facility_count: usize::try_from(facility_count).unwrap_or(0),
            active_kek_id: active_kid,
        })
    }

    pub(crate) fn verify_or_init_kek_canary(
        store: &dyn SqlStoreCore,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::KekExclusive, "active_kek")?;

            let mut kp = current_kp(store)?;
            let now_s = fmt_utc_micros(now);

            if let Some(persisted_kid) = read_persisted_active_kek_id(&tx)? {
                if !kp.has_kek_id(&persisted_kid) {
                    return Err(DbErr::backend(format!(
                        "KEK ring cannot unwrap stored DEKs: missing persisted active_kek_id '{}'",
                        persisted_kid
                    )));
                }
                if persisted_kid != kp.active_kek_id() {
                    let promoted = kp
                        .promote_provisioned_kek(&persisted_kid)
                        .map_err(DbErr::backend)?;
                    let mut w = store
                        .key_provider_lock()
                        .write()
                        .map_err(|_| DbErr::backend("key_provider lock poisoned"))?;
                    *w = promoted.clone();
                    kp = promoted;
                }
            } else {
                tx.execute(
                    "INSERT INTO system_settings (key, value, updated_at)
                     VALUES ('active_kek_id', ?1, ?2)
                     ON CONFLICT (key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
                    params![kp.active_kek_id(), now_s],
                )?;
            }

            let canary_row: Option<String> = tx
                .query_row(
                    "SELECT wrapped_canary FROM system_kek_canary WHERE canary_id = 'primary'",
                    params![],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(wrapped) = canary_row {
                let unwrapped = kp
                    .unwrap_dek(CANARY_PATIENT_DOMAIN, &wrapped)
                    .map_err(|e| {
                        DbErr::backend(format!("KEK ring boot canary unwrap failed: {}", e))
                    })?;
                if !ct_eq(&unwrapped, &CANARY_EXPECTED_BYTES) {
                    return Err(DbErr::backend("KEK ring boot canary payload mismatch"));
                }
            } else {
                let wrapped = kp
                    .wrap_dek(CANARY_PATIENT_DOMAIN, &CANARY_EXPECTED_BYTES)
                    .map_err(DbErr::backend)?;
                tx.execute(
                    "INSERT INTO system_kek_canary (canary_id, wrapped_canary, updated_at)
                     VALUES ('primary', ?1, ?2)",
                    params![wrapped, now_s],
                )?;
            }

            let sample_dek: Option<(String, String)> = tx
                .query_row(
                    "SELECT patient_id, wrapped_dek
                     FROM patient_keys
                     WHERE shredded_at IS NULL AND wrapped_dek IS NOT NULL
                     ORDER BY patient_id ASC LIMIT 1",
                    params![],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some((pid, wrapped_dek)) = sample_dek {
                kp.unwrap_dek(&pid, &wrapped_dek).map_err(|e| {
                    DbErr::backend(format!(
                        "KEK ring cannot unwrap stored DEK for patient '{}': {}",
                        pid, e
                    ))
                })?;
            }

            tx.commit()?;
            Ok(())
        })
    }

    fn rotate_kek_internal(
        store: &dyn SqlStoreCore,
        new_provider: Arc<dyn KeyProvider>,
        actor_kind: &str,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::KekExclusive, "active_kek")?;

            let mut w = store
                .key_provider_lock()
                .write()
                .map_err(|_| DbErr::backend("key_provider lock poisoned"))?;
            let cur = w.clone();

            let mut stmt = tx.prepare(
                "SELECT patient_id, wrapped_dek
                 FROM patient_keys
                 WHERE shredded_at IS NULL AND wrapped_dek IS NOT NULL
                 ORDER BY patient_id ASC",
            )?;
            let mapped = stmt.query_map(params![], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            let mut rows = Vec::new();
            for row in mapped {
                rows.push(row?);
            }

            let mut rotated = 0usize;
            for (pid, old_wrapped) in &rows {
                let dek = cur.unwrap_dek(pid, old_wrapped).map_err(DbErr::backend)?;
                let new_wrapped = new_provider.wrap_dek(pid, &dek).map_err(DbErr::backend)?;
                tx.execute(
                    "UPDATE patient_keys SET wrapped_dek = ?1 WHERE patient_id = ?2",
                    params![new_wrapped, pid],
                )?;
                rotated += 1;
            }

            let new_kid = new_provider.active_kek_id().to_string();
            let now_s = fmt_utc_micros(now);
            let wrapped_canary = new_provider
                .wrap_dek(CANARY_PATIENT_DOMAIN, &CANARY_EXPECTED_BYTES)
                .map_err(DbErr::backend)?;
            tx.execute(
                "INSERT INTO system_kek_canary (canary_id, wrapped_canary, updated_at)
                 VALUES ('primary', ?1, ?2)
                 ON CONFLICT (canary_id) DO UPDATE SET
                   wrapped_canary = excluded.wrapped_canary,
                   updated_at = excluded.updated_at",
                params![wrapped_canary, now_s],
            )?;
            tx.execute(
                "INSERT INTO system_settings (key, value, updated_at)
                 VALUES ('active_kek_id', ?1, ?2)
                 ON CONFLICT (key) DO UPDATE SET
                   value = excluded.value,
                   updated_at = excluded.updated_at",
                params![new_kid, now_s],
            )?;

            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                "SYSTEM",
                actor_kind,
                actor_id,
                "KMS_KEK_ROTATED",
                vec![format!("KeyProvider/{}", new_kid)],
                &sha256_hex(format!("{}|{}", new_kid, rotated).as_bytes()),
                now,
            )?;

            tx.commit()?;
            *w = new_provider.clone();
            Ok(rotated)
        })
    }

    pub(crate) fn rotate_master_kek(
        store: &dyn SqlStoreCore,
        new_provider: Arc<dyn KeyProvider>,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError> {
        let kid = new_provider.active_kek_id().to_string();
        rotate_kek_internal(store, new_provider, "system_kms", &kid, now)
    }

    pub(crate) fn rotate_master_kek_to_provisioned_id(
        store: &dyn SqlStoreCore,
        new_kek_id: &str,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError> {
        let trimmed = new_kek_id.trim();
        if trimmed.is_empty() {
            return Err(StoreError::InvalidInput(
                "new_kek_id must not be blank".to_string(),
            ));
        }
        let cur = current_kp(store)?;
        let promoted = cur
            .promote_provisioned_kek(trimmed)
            .map_err(|_| StoreError::KekNotProvisioned(trimmed.to_string()))?;
        rotate_kek_internal(store, promoted, "admin", actor_id, now)
    }

    pub(crate) fn ensure_search_index_current(
        store: &dyn SqlStoreCore,
        lexicon: &ClinicalLexicon,
    ) -> Result<usize, StoreError> {
        let manifest_sha = lexicon.manifest().dataset_sha256;
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let stale: bool = conn.query_row(
                "SELECT (
                    EXISTS(SELECT 1 FROM fhir_search_index WHERE classifier_manifest_sha <> ?1)
                    OR (
                        NOT EXISTS(SELECT 1 FROM fhir_search_index)
                        AND EXISTS(
                            SELECT 1 FROM fhir_resources
                            WHERE resource_type IN ('Observation', 'Condition', 'MedicationRequest', 'MedicationStatement', 'AllergyIntolerance', 'Immunization', 'ServiceRequest')
                        )
                    )
                )",
                params![manifest_sha],
                |r| r.get(0),
            )?;
            if !stale {
                return Ok(0);
            }

            let kp = current_kp(store)?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute("DELETE FROM fhir_search_index", params![])?;

            let mut p_stmt = tx.prepare(
                "SELECT DISTINCT f.patient_id
                 FROM fhir_resources f
                 LEFT JOIN patient_keys k ON k.patient_id = f.patient_id
                 WHERE k.shredded_at IS NULL
                 ORDER BY f.patient_id ASC",
            )?;
            let pids_iter = p_stmt.query_map(params![], |r| r.get::<_, String>(0))?;
            let mut pids = Vec::new();
            for p in pids_iter {
                pids.push(p?);
            }

            let mut total = 0usize;
            for pid in pids {
                tx.advisory_lock(LockNs::Patient, &pid)?;
                let envs = fetch_envelopes_locked(&tx, kp.as_ref(), &pid)?;
                for env in &envs {
                    total += index_envelope_locked(&tx, env, lexicon)?;
                }
            }
            tx.commit()?;
            Ok(total)
        })
    }

    // ---- Existing v0.9 Store Methods (Dialect-Neutral & Shred-Hardened) ----

    pub(crate) fn upsert_envelope(
        store: &dyn SqlStoreCore,
        env: &StoredResourceEnvelope,
    ) -> Result<(), StoreError> {
        let lexicon = ClinicalLexicon::default();
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let dek = get_or_create_patient_dek(&tx, kp.as_ref(), &env.patient_id)?;
            upsert_envelope_locked(&tx, &dek, env, &lexicon)?;
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn has_resource(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = store.open_db_conn()?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = ?2 AND resource_id = ?3)",
            params![patient_id, resource_type, resource_id],
            |r| r.get::<_, bool>(0),
        )
        .map_err(be)
    }

    pub(crate) fn record_clinician_entries(
        store: &dyn SqlStoreCore,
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
        let lexicon = ClinicalLexicon::default();
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let pat_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![patient_id],
                |r| r.get(0),
            )?;
            if !pat_exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            }

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;

            for env in envelopes {
                upsert_envelope_locked(&tx, &dek, env, &lexicon)?;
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
            let audit_id = append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                "clinician",
                clinician_id,
                action,
                refs,
                &payload,
                now,
            )?;
            tx.commit()?;
            Ok(audit_id)
        })
    }

    pub(crate) fn list_patients(
        store: &dyn SqlStoreCore,
        facility_filter: Option<&str>,
    ) -> Result<Vec<PatientListEntry>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let rows: Vec<(String, usize)> = if let Some(fid) = facility_filter {
            let sql = conn.pick(
                "SELECT f.patient_id, COUNT(*)
                 FROM fhir_resources f
                 INNER JOIN patient_facility_links pfl ON pfl.patient_id = f.patient_id
                 WHERE pfl.facility_id = ?1
                 GROUP BY f.patient_id
                 ORDER BY f.patient_id ASC",
                "SELECT f.patient_id, COUNT(*)::BIGINT
                 FROM fhir_resources f
                 INNER JOIN patient_facility_links pfl ON pfl.patient_id = f.patient_id
                 WHERE pfl.facility_id = ?1
                 GROUP BY f.patient_id
                 ORDER BY f.patient_id ASC",
            );
            let mut stmt = conn.prepare(sql).map_err(be)?;
            let mapped = stmt
                .query_map(params![fid], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, usize>(1)?))
                })
                .map_err(be)?;
            let mut out = Vec::new();
            for item in mapped {
                out.push(item.map_err(be)?);
            }
            out
        } else {
            let sql = conn.pick(
                "SELECT patient_id, COUNT(*) FROM fhir_resources GROUP BY patient_id ORDER BY patient_id ASC",
                "SELECT patient_id, COUNT(*)::BIGINT FROM fhir_resources GROUP BY patient_id ORDER BY patient_id ASC",
            );
            let mut stmt = conn.prepare(sql).map_err(be)?;
            let mapped = stmt
                .query_map(params![], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, usize>(1)?))
                })
                .map_err(be)?;
            let mut out = Vec::new();
            for item in mapped {
                out.push(item.map_err(be)?);
            }
            out
        };

        let mut list = Vec::new();
        for (pid, count) in rows {
            let shredded: Option<String> = conn
                .query_row(
                    "SELECT shredded_at FROM patient_keys WHERE patient_id = ?1",
                    params![pid],
                    |r| r.get(0),
                )
                .optional()
                .map_err(be)?
                .flatten();
            if shredded.is_some() {
                continue;
            }
            let display_name = resolve_patient_display_name_locked(&conn, kp.as_ref(), &pid)
                .unwrap_or_else(|| pid.clone());
            list.push(PatientListEntry {
                patient_id: pid,
                display_name,
                resource_count: count,
            });
        }
        Ok(list)
    }

    pub(crate) fn import_fhir_bundle(
        store: &dyn SqlStoreCore,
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

        let lexicon = ClinicalLexicon::default();
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let dek = get_or_create_patient_dek(&tx, kp.as_ref(), patient_id)?;
            for env in &envelopes {
                upsert_envelope_locked(&tx, &dek, env, &lexicon)?;
            }
            let refs: Vec<String> = envelopes
                .iter()
                .map(|e| format!("{}/{}", e.resource_type, e.resource_id))
                .collect();
            let payload_sha = sha256_hex(
                format!("bundle-import|{}|{}", source_system, envelopes.len()).as_bytes(),
            );
            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                "interop_import",
                source_system,
                "FHIR_BUNDLE_IMPORTED",
                refs,
                &payload_sha,
                now,
            )?;
            tx.commit()?;
            Ok(envelopes.len())
        })
    }

    pub(crate) fn save_consent_grant(
        store: &dyn SqlStoreCore,
        grant: &ConsentGrant,
    ) -> Result<(), StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, &grant.patient_id)?;
            assert_patient_active_locked(&tx, &grant.patient_id)?;
            let json_s = serde_json::to_string(grant).map_err(be)?;
            let rev_s = grant.revoked_at.map(fmt_utc_micros);
            if tx.is_postgres() {
                tx.execute(
                    "INSERT INTO consent_grants (grant_id, patient_id, token_sha256, grant_json, revoked_at)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (grant_id) DO UPDATE SET
                       grant_json = excluded.grant_json,
                       revoked_at = excluded.revoked_at",
                    params![grant.grant_id, grant.patient_id, grant.token_sha256, json_s, rev_s],
                )?;
            } else {
                let next_seq: i64 = tx.query_row(
                    "SELECT COALESCE(MAX(created_seq), 0) + 1 FROM consent_grants",
                    params![],
                    |r| r.get(0),
                )?;
                tx.execute(
                    "INSERT INTO consent_grants (grant_id, patient_id, token_sha256, grant_json, revoked_at, created_seq)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT (grant_id) DO UPDATE SET
                       grant_json = excluded.grant_json,
                       revoked_at = excluded.revoked_at",
                    params![
                        grant.grant_id,
                        grant.patient_id,
                        grant.token_sha256,
                        json_s,
                        rev_s,
                        next_seq
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn list_grants_for_patient(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<ConsentGrant>, StoreError> {
        let conn = store.open_db_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT grant_json FROM consent_grants
                 WHERE patient_id = ?1
                 ORDER BY created_seq DESC, grant_id DESC",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![patient_id], |r| r.get::<_, String>(0))
            .map_err(be)?;
        let mut out = Vec::new();
        for row in rows {
            let s = row.map_err(be)?;
            if let Ok(g) = serde_json::from_str::<ConsentGrant>(&s) {
                out.push(g);
            }
        }
        Ok(out)
    }

    pub(crate) fn lookup_active_grant_by_token(
        store: &dyn SqlStoreCore,
        raw_bearer: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsentGrant>, StoreError> {
        let token_hash = sha256_hex(raw_bearer.as_bytes());
        let conn = store.open_db_conn()?;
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
            .map_err(be)?;
        let Some(s) = grant_s else {
            return Ok(None);
        };
        let grant: ConsentGrant = serde_json::from_str(&s).map_err(be)?;
        if grant.is_active(now) {
            Ok(Some(grant))
        } else {
            Ok(None)
        }
    }

    pub(crate) fn revoke_grant(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        grant_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;
            let grant_s: Option<String> = tx
                .query_row(
                    "SELECT grant_json FROM consent_grants WHERE grant_id = ?1 AND patient_id = ?2",
                    params![grant_id, patient_id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(s) = grant_s else {
                return Ok(false);
            };
            let mut grant: ConsentGrant = serde_json::from_str(&s).map_err(be)?;
            grant.revoked_at = Some(now);
            let updated = serde_json::to_string(&grant).map_err(be)?;
            tx.execute(
                "UPDATE consent_grants SET grant_json = ?1, revoked_at = ?2 WHERE grant_id = ?3",
                params![updated, fmt_utc_micros(now), grant_id],
            )?;
            tx.commit()?;
            Ok(true)
        })
    }

    pub(crate) fn save_proposal(
        store: &dyn SqlStoreCore,
        proposal: &ClinicalProposal,
    ) -> Result<(), StoreError> {
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let dek = get_or_create_patient_dek(&tx, kp.as_ref(), &proposal.patient_id)?;
            let json_s = serde_json::to_string(proposal).map_err(be)?;
            let aad = format!("{}|Proposal|{}", proposal.patient_id, proposal.proposal_id);
            let enc_json = EnvelopeCipher::encrypt_resource_json(&dek, &aad, &json_s)
                .map_err(DbErr::backend)?;
            let status_s = serde_json::to_string(&proposal.status).map_err(be)?;
            if tx.is_postgres() {
                tx.execute(
                    "INSERT INTO proposals (proposal_id, patient_id, status, proposal_json)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT (proposal_id) DO UPDATE SET
                       status = excluded.status,
                       proposal_json = excluded.proposal_json",
                    params![
                        proposal.proposal_id,
                        proposal.patient_id,
                        status_s,
                        enc_json
                    ],
                )?;
            } else {
                let next_seq: i64 = tx.query_row(
                    "SELECT COALESCE(MAX(created_seq), 0) + 1 FROM proposals",
                    params![],
                    |r| r.get(0),
                )?;
                tx.execute(
                    "INSERT INTO proposals (proposal_id, patient_id, status, proposal_json, created_seq)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT (proposal_id) DO UPDATE SET
                       status = excluded.status,
                       proposal_json = excluded.proposal_json",
                    params![
                        proposal.proposal_id,
                        proposal.patient_id,
                        status_s,
                        enc_json,
                        next_seq
                    ],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn get_proposal(
        store: &dyn SqlStoreCore,
        proposal_id: &str,
    ) -> Result<Option<ClinicalProposal>, StoreError> {
        let conn = store.open_db_conn()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT patient_id, proposal_json FROM proposals WHERE proposal_id = ?1",
                params![proposal_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(be)?;
        let Some((pid, enc_s)) = row else {
            return Ok(None);
        };
        let kp = current_kp(store)?;
        let Some(dek) = fetch_patient_dek(&conn, kp.as_ref(), &pid).map_err(be)? else {
            return Err(StoreError::Backend(
                "Missing patient DEK for proposal".to_string(),
            ));
        };
        let aad = format!("{}|Proposal|{}", pid, proposal_id);
        let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
            .map_err(StoreError::Backend)?;
        Ok(Some(serde_json::from_str(&plain_s).map_err(be)?))
    }

    pub(crate) fn list_proposals_for_patient(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<ClinicalProposal>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let dek_opt = fetch_patient_dek(&conn, kp.as_ref(), patient_id).map_err(be)?;
        let mut stmt = conn
            .prepare(
                "SELECT proposal_id, proposal_json
                 FROM proposals
                 WHERE patient_id = ?1
                 ORDER BY created_seq DESC, proposal_id DESC",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![patient_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(be)?;
        let mut out = Vec::new();
        for row in rows {
            let (prop_id, enc_s) = row.map_err(be)?;
            let Some(ref dek) = dek_opt else {
                return Err(StoreError::Backend(
                    "Missing patient DEK for proposals".to_string(),
                ));
            };
            let aad = format!("{}|Proposal|{}", patient_id, prop_id);
            let plain_s = EnvelopeCipher::decrypt_resource_json(dek, &aad, &enc_s)
                .map_err(StoreError::Backend)?;
            let p: ClinicalProposal = serde_json::from_str(&plain_s).map_err(be)?;
            out.push(p);
        }
        Ok(out)
    }

    pub(crate) fn reject_proposal(
        store: &dyn SqlStoreCore,
        proposal_id: &str,
        clinician_id: &str,
        clinician_name: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<ClinicalProposal, GateError> {
        let reason = normalize_rejection_reason(reason).ok_or_else(|| {
            GateError::Storage("rejection reason must be 8-500 characters".to_string())
        })?;
        let kp = current_kp(store).map_err(|e| GateError::Storage(e.to_string()))?;
        let conn = store
            .open_db_conn()
            .map_err(|e| GateError::Storage(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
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
        tx.advisory_lock(LockNs::Patient, &patient_id)
            .map_err(|e| GateError::Storage(e.to_string()))?;
        assert_patient_active_locked(&tx, &patient_id)
            .map_err(|e| GateError::Storage(e.to_string()))?;

        let dek = fetch_patient_dek(&tx, kp.as_ref(), &patient_id)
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
        let status_s = serde_json::to_string(&ProposalStatus::Rejected)
            .map_err(|e| GateError::Storage(e.to_string()))?;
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
        append_audit_locked(
            &tx,
            store.audit_hmac_key(),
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

    pub(crate) fn commit_verified_proposal_sync(
        store: &dyn SqlStoreCore,
        proposal: &ClinicalProposal,
        clinician: &VerifiedHumanClinician,
        sign_req: &SignOffRequest,
        now: DateTime<Utc>,
    ) -> Result<CommitOutcome, GateError> {
        let lexicon = ClinicalLexicon::default();
        let kp = current_kp(store).map_err(|e| GateError::Storage(e.to_string()))?;
        let conn = store
            .open_db_conn()
            .map_err(|e| GateError::Storage(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| GateError::Storage(e.to_string()))?;

        let dek = get_or_create_patient_dek(&tx, kp.as_ref(), &proposal.patient_id)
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

        let current_envs = fetch_envelopes_locked(&tx, kp.as_ref(), &proposal.patient_id)
            .map_err(|e| GateError::Storage(e.to_string()))?;
        let current_readset_sha = compute_safety_readset_sha256(current_envs.iter());
        if current_readset_sha != proposal.base_safety_readset_sha256 {
            return Err(GateError::StaleReadSet);
        }

        let (resource_type, resource_id, raw_json) = match &proposal.kind {
            ProposalKind::DraftNote(note) => {
                let id = format!("doc-{}", Uuid::new_v4());
                let has_matching_encounter = !proposal.encounter_id.is_empty()
                    && current_envs.iter().any(|env| {
                        env.resource_type == "Encounter" && env.resource_id == proposal.encounter_id
                    });
                let mut doc_json = json!({
                    "resourceType": "DocumentReference",
                    "id": id,
                    "status": "current",
                    "description": note.title,
                    "subject": { "reference": format!("Patient/{}", proposal.patient_id) },
                    "author": [{ "display": clinician.display_name() }],
                    "date": fmt_utc_micros(now),
                    "content": [{
                        "attachment": {
                            "contentType": "text/plain",
                            "title": note.title,
                            "dataText": format!("{}\n\nAssessment: {}", note.note_text, note.assessment_summary)
                        }
                    }]
                });
                if has_matching_encounter && let Some(obj) = doc_json.as_object_mut() {
                    obj.insert(
                        "context".to_string(),
                        json!({
                            "encounter": [{
                                "reference": format!("Encounter/{}", proposal.encounter_id)
                            }]
                        }),
                    );
                }
                ("DocumentReference".to_string(), id, doc_json)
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
                let med_json = json!({
                    "resourceType": "MedicationRequest",
                    "id": id,
                    "status": "draft",
                    "intent": "proposal",
                    "subject": { "reference": format!("Patient/{}", proposal.patient_id) },
                    "authoredOn": fmt_utc_micros(now),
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
                ("MedicationRequest".to_string(), id, med_json)
            }
        };

        let version_id = "v1".to_string();
        let committed_env = StoredResourceEnvelope::new(
            &proposal.patient_id,
            "nextehr-clinician-signoff",
            TrustTier::ClinicianVerifiedEhr,
            &version_id,
            now,
            Some(now),
            raw_json,
        )
        .map_err(GateError::Storage)?;
        upsert_envelope_locked(&tx, &dek, &committed_env, &lexicon)
            .map_err(|e| GateError::Storage(e.to_string()))?;

        let prov_id = format!("prov-{}", Uuid::new_v4());
        let prov_json = json!({
            "resourceType": "Provenance",
            "id": prov_id,
            "target": [{ "reference": format!("{}/{}", resource_type, resource_id) }],
            "recorded": fmt_utc_micros(now),
            "agent": [{
                "who": { "display": clinician.display_name() },
                "type": { "text": "author" }
            }],
            "signature": [{
                "data": sign_req.confirmed_payload_sha256,
                "when": fmt_utc_micros(now),
                "who": { "display": clinician.clinician_id() }
            }]
        });
        let prov_env = StoredResourceEnvelope::new(
            &proposal.patient_id,
            "nextehr-write-gate",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            prov_json,
        )
        .map_err(GateError::Storage)?;
        upsert_envelope_locked(&tx, &dek, &prov_env, &lexicon)
            .map_err(|e| GateError::Storage(e.to_string()))?;

        let pre_audit_id = format!("aud-{}", Uuid::new_v4());
        let outcome = CommitOutcome::CommittedAtomic {
            resource_type: resource_type.clone(),
            resource_id: resource_id.clone(),
            version_id,
            audit_id: pre_audit_id,
        };
        stored_prop.status = ProposalStatus::Committed;
        stored_prop.commit_outcome = Some(outcome);
        stored_prop.signed_by_clinician_id = Some(clinician.clinician_id().to_string());
        stored_prop.signed_by_name = Some(clinician.display_name().to_string());
        stored_prop.override_rationale = sign_req.override_rationale;
        stored_prop.override_comment = sign_req.override_comment.clone();

        let audit_id = append_audit_locked(
            &tx,
            store.audit_hmac_key(),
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

        let final_outcome = CommitOutcome::CommittedAtomic {
            resource_type,
            resource_id,
            version_id: "v1".to_string(),
            audit_id,
        };
        stored_prop.commit_outcome = Some(final_outcome.clone());
        let enc_stored_prop = EnvelopeCipher::encrypt_resource_json(
            &dek,
            &prop_aad,
            &serde_json::to_string(&stored_prop).map_err(|e| GateError::Storage(e.to_string()))?,
        )
        .map_err(GateError::Storage)?;

        let committed_s = serde_json::to_string(&ProposalStatus::Committed)
            .map_err(|e| GateError::Storage(e.to_string()))?;
        tx.execute(
            "UPDATE proposals SET status = ?1, proposal_json = ?2 WHERE proposal_id = ?3",
            params![committed_s, enc_stored_prop, proposal.proposal_id],
        )
        .map_err(|e| GateError::Storage(e.to_string()))?;

        tx.commit().map_err(|e| GateError::Storage(e.to_string()))?;
        Ok(final_outcome)
    }

    pub(crate) fn fetch_patient_envelopes_sync(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let envs = fetch_envelopes_locked(&conn, kp.as_ref(), patient_id).map_err(be)?;
        if envs.is_empty() {
            return Err(StoreError::PatientNotFound(patient_id.to_string()));
        }
        Ok(envs)
    }

    // ---- Share Links & Sessions ----

    pub(crate) fn create_share_link(
        store: &dyn SqlStoreCore,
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
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;
            tx.execute(
                "INSERT INTO share_links (
                    share_id, patient_id, passcode_sha256, include_sensitive,
                    include_unstructured_notes, created_at, expires_at, revoked_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
                params![
                    rec.share_id,
                    rec.patient_id,
                    rec.passcode_sha256,
                    i64::from(rec.include_sensitive),
                    i64::from(rec.include_unstructured_notes),
                    fmt_utc_micros(rec.created_at),
                    fmt_utc_micros(rec.expires_at),
                ],
            )?;
            tx.commit()?;
            Ok(rec.clone())
        })
    }

    pub(crate) fn get_share_link_meta(
        store: &dyn SqlStoreCore,
        share_id: &str,
    ) -> Result<Option<ShareLinkRecord>, StoreError> {
        let conn = store.open_db_conn()?;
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
                        r.get::<_, bool>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, String>(6)?,
                        r.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(be)?;
        let Some((id, pid, pass, sens, unst, cr, ex, rev)) = row else {
            return Ok(None);
        };
        Ok(Some(ShareLinkRecord {
            share_id: id,
            patient_id: pid,
            passcode_sha256: pass,
            include_sensitive: sens,
            include_unstructured_notes: unst,
            created_at: parse_rfc3339(&cr, "share_links.created_at")?,
            expires_at: parse_rfc3339(&ex, "share_links.expires_at")?,
            revoked_at: rev
                .as_deref()
                .map(|s| parse_rfc3339(s, "share_links.revoked_at"))
                .transpose()?,
        }))
    }

    pub(crate) fn redeem_share_link(
        store: &dyn SqlStoreCore,
        share_id: &str,
        passcode: &str,
        clinician_name: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ShareSession>, StoreError> {
        let Some(rec) = get_share_link_meta(store, share_id)? else {
            return Ok(None);
        };
        if rec.revoked_at.is_some() || now >= rec.expires_at {
            return Ok(None);
        }
        if is_patient_shredded(store, &rec.patient_id)? {
            return Ok(None);
        }
        let target_key = format!("share:{}", share_id);
        {
            let conn = store.open_db_conn()?;
            if is_auth_locked_locked(&conn, &target_key, now).map_err(be)? {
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
                record_auth_failure_with_cap_locked(&conn, &target_key, 5, now).map_err(be)?;
                return Ok(None);
            }
            clear_auth_failures_locked(&conn, &target_key).map_err(be)?;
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
        let conn = store.open_db_conn()?;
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
                i64::from(session.include_sensitive),
                i64::from(session.include_unstructured_notes),
                fmt_utc_micros(session.expires_at),
            ],
        )
        .map_err(be)?;
        Ok(Some(session))
    }

    pub(crate) fn revoke_share_link(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        share_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;
            let updated = tx.execute(
                "UPDATE share_links SET revoked_at = ?1 WHERE share_id = ?2 AND patient_id = ?3 AND revoked_at IS NULL",
                params![fmt_utc_micros(now), share_id, patient_id],
            )?;
            tx.execute(
                "DELETE FROM share_sessions WHERE share_id = ?1 AND patient_id = ?2",
                params![share_id, patient_id],
            )?;
            tx.commit()?;
            Ok(updated > 0)
        })
    }

    pub(crate) fn lookup_share_session(
        store: &dyn SqlStoreCore,
        raw_token: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ShareSession>, StoreError> {
        let token_hash = sha256_hex(raw_token.as_bytes());
        let conn = store.open_db_conn()?;
        let row = conn
            .query_row(
                "SELECT s.share_id, s.patient_id, s.clinician_name, s.include_sensitive,
                        s.include_unstructured_notes, s.expires_at
                 FROM share_sessions s
                 INNER JOIN share_links l ON s.share_id = l.share_id
                 LEFT JOIN patient_keys k ON s.patient_id = k.patient_id
                 WHERE s.token_sha256 = ?1 AND l.revoked_at IS NULL AND k.shredded_at IS NULL",
                params![token_hash],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, bool>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()
            .map_err(be)?;
        let Some((sid, pid, cname, sens, unst, ex)) = row else {
            return Ok(None);
        };
        let exp = parse_rfc3339(&ex, "share_sessions.expires_at")?;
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

    // ---- Audit Chain & Test Helpers ----

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn append_audit_event(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        actor_kind: &str,
        actor_id: &str,
        action: &str,
        resource_refs: Vec<String>,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<String, StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let id = append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                actor_kind,
                actor_id,
                action,
                resource_refs.clone(),
                payload_sha256,
                now,
            )?;
            tx.commit()?;
            Ok(id)
        })
    }

    pub(crate) fn list_audit_events(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<AuditEventRecord>, StoreError> {
        let conn = store.open_db_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT seq_id, audit_id, patient_id, actor_kind, actor_id, action,
                        resource_refs, payload_sha256, prev_hash, entry_hmac, created_at
                 FROM audit_events WHERE patient_id = ?1 ORDER BY seq_id DESC",
            )
            .map_err(be)?;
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
            .map_err(be)?;

        let mut out = Vec::new();
        for row in rows {
            let (seq_id, audit_id, pid, ak, aid, act, refs_s, psha, prev, hmac_s, cr) =
                row.map_err(be)?;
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
                created_at: parse_rfc3339(&cr, "audit_events.created_at")?,
            });
        }
        Ok(out)
    }

    pub(crate) fn verify_audit_chain(store: &dyn SqlStoreCore) -> Result<usize, String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT audit_id, patient_id, actor_kind, actor_id, action,
                        resource_refs, payload_sha256, prev_hash, entry_hmac, created_at
                 FROM audit_events ORDER BY seq_id ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![], |r| {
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
                store.audit_hmac_key(),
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

    pub(crate) fn export_audit_anchor(
        store: &dyn SqlStoreCore,
        now: DateTime<Utc>,
    ) -> Result<AuditHeadAnchor, StoreError> {
        let chain_length = verify_audit_chain(store).map_err(StoreError::Backend)?;
        let conn = store.open_db_conn()?;
        let row: Option<(i64, String, String)> = conn
            .query_row(
                "SELECT seq_id, audit_id, entry_hmac FROM audit_events ORDER BY seq_id DESC LIMIT 1",
                params![],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(be)?;
        let (seq_id, latest_audit_id, chain_head_hmac) =
            row.unwrap_or((0, "NONE".to_string(), "GENESIS".to_string()));
        let anchored_s = fmt_utc_micros(now);
        let mut mac =
            HmacSha256::new_from_slice(store.audit_hmac_key()).expect("HMAC accepts any key");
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

    pub(crate) fn tamper_latest_audit_for_test(store: &dyn SqlStoreCore) -> Result<(), String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE audit_events SET action = 'TAMPERED_ACTION' WHERE seq_id = (SELECT MAX(seq_id) FROM audit_events)",
            params![],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub(crate) fn raw_stored_json_for_test(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<String>, String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT raw_json FROM fhir_resources WHERE patient_id = ?1 ORDER BY resource_type ASC, resource_id ASC",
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

    pub(crate) fn corrupt_ciphertext_for_test(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<(), String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE fhir_resources SET raw_json = 'enc:v1:AAAAAAAAAAAAAAAA:AAAA' WHERE patient_id = ?1 AND resource_type = 'Patient'",
            params![patient_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub(crate) fn tamper_sensitivity_tags_for_test(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<(), String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE fhir_resources SET sensitivity_tags = '[]', is_part2_protected = 0 WHERE patient_id = ?1",
            params![patient_id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    // ---- Complete Crypto-Shredding, Proposal-Child Purge & Schema Meta-Test (`P0-5`, `P1-10`) ----

    pub const SHRED_COVERED_TABLES: &[&str] = &[
        "fhir_search_index",
        "fhir_resources",
        "fhir_resource_history",
        "proposals",
        "step_up_challenges",
        "commit_intents",
        "erx_transmissions",
        "remote_commit_claims",
        "consent_grants",
        "share_sessions",
        "share_links",
        "oauth_auth_codes",
        "inbasket_items",
        "appointments",
        "coverages",
        "chart_amendments",
        "superbills",
        "patient_visit_agendas",
        "encounter_conversations",
        "patient_facility_links",
        "user_accounts",
        "auth_failures",
    ];

    pub const SHRED_RETAINED_TABLES: &[&str] = &[
        "patient_keys",               // NULL wrapped_dek + shredded_at tombstone
        "audit_events",               // Zero-PHI HMAC ledger
        "staff_facility_memberships", // Staff-only (`user_id` is staff)
    ];

    pub(crate) fn shred_patient_vault_with_policy(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        actor_kind: &str,
        actor_id: &str,
        reason_code: &str,
        retain_dea_tombstone: bool,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        if actor_kind == "admin" && !ADMIN_SHRED_REASON_CODES.contains(&reason_code) {
            return Err(StoreError::InvalidInput(format!(
                "invalid admin shred reason_code '{}'",
                reason_code
            )));
        }
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            tx.advisory_lock(LockNs::Amendment, patient_id)?;

            let exists: bool = tx.query_row(
                "SELECT (
                    EXISTS(SELECT 1 FROM patient_keys WHERE patient_id = ?1)
                    OR EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1)
                    OR EXISTS(SELECT 1 FROM proposals WHERE patient_id = ?1)
                    OR EXISTS(SELECT 1 FROM consent_grants WHERE patient_id = ?1)
                    OR EXISTS(SELECT 1 FROM inbasket_items WHERE patient_id = ?1)
                    OR EXISTS(SELECT 1 FROM appointments WHERE patient_id = ?1)
                    OR EXISTS(SELECT 1 FROM coverages WHERE patient_id = ?1)
                    OR EXISTS(SELECT 1 FROM patient_visit_agendas WHERE patient_id = ?1)
                    OR EXISTS(SELECT 1 FROM encounter_conversations WHERE patient_id = ?1)
                )",
                params![patient_id],
                |r| r.get(0),
            )?;
            if !exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            }

            let mut p_stmt = tx.prepare(
                "SELECT proposal_id FROM proposals WHERE patient_id = ?1 ORDER BY proposal_id ASC",
            )?;
            let p_iter = p_stmt.query_map(params![patient_id], |r| r.get::<_, String>(0))?;
            let mut proposal_ids = Vec::new();
            for pid_res in p_iter {
                proposal_ids.push(pid_res?);
            }

            for prop_id in &proposal_ids {
                tx.execute(
                    "DELETE FROM step_up_challenges WHERE proposal_id = ?1",
                    params![prop_id],
                )?;
                tx.execute(
                    "DELETE FROM commit_intents WHERE proposal_id = ?1",
                    params![prop_id],
                )?;
                tx.execute(
                    "DELETE FROM remote_commit_claims WHERE proposal_id = ?1",
                    params![prop_id],
                )?;
                if retain_dea_tombstone {
                    tx.execute(
                        "UPDATE erx_transmissions
                         SET pharmacy_ncpdp = 'REDACTED_SHRED', status = 'LEGAL_HOLD_SHREDDED'
                         WHERE proposal_id = ?1",
                        params![prop_id],
                    )?;
                } else {
                    tx.execute(
                        "DELETE FROM erx_transmissions WHERE proposal_id = ?1",
                        params![prop_id],
                    )?;
                }
            }
            tx.execute(
                "DELETE FROM step_up_challenges WHERE target_id = ?1",
                params![patient_id],
            )?;

            // Activate session/tx shred bypass for mandatory BEFORE DELETE trigger on `chart_amendments`.
            if tx.is_postgres() {
                tx.execute_batch("SET LOCAL nextehr.shred_mode = 'on';")?;
                tx.execute(
                    "DELETE FROM chart_amendments WHERE patient_id = ?1",
                    params![patient_id],
                )?;
                tx.execute_batch("SET LOCAL nextehr.shred_mode = 'off';")?;
            } else {
                tx.execute(
                    "UPDATE shred_guard SET active = 1 WHERE guard_id = 1",
                    params![],
                )?;
                tx.execute(
                    "DELETE FROM chart_amendments WHERE patient_id = ?1",
                    params![patient_id],
                )?;
                tx.execute(
                    "UPDATE shred_guard SET active = 0 WHERE guard_id = 1",
                    params![],
                )?;
            }

            tx.execute(
                "DELETE FROM fhir_search_index WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM fhir_resources WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM fhir_resource_history WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM proposals WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM consent_grants WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM share_sessions WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM share_links WHERE patient_id = ?1",
                params![patient_id],
            )?;
            let oauth_del = tx.pick(
                "DELETE FROM oauth_auth_codes WHERE patient_id = ?1 OR json_extract(record_json, '$.patient_id') = ?1",
                "DELETE FROM oauth_auth_codes WHERE patient_id = ?1 OR (record_json::jsonb ->> 'patient_id') = ?1",
            );
            tx.execute(oauth_del, params![patient_id])?;
            tx.execute(
                "DELETE FROM inbasket_items WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM appointments WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM coverages WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM superbills WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM patient_visit_agendas WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM encounter_conversations WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM patient_facility_links WHERE patient_id = ?1",
                params![patient_id],
            )?;
            tx.execute(
                "DELETE FROM user_accounts WHERE user_id = ?1 AND role = 'patient'",
                params![patient_id],
            )?;
            let user_prefix = format!("user:{}%", patient_id);
            let stepup_prefix = format!("stepup:{}%", patient_id);
            tx.execute(
                "DELETE FROM auth_failures WHERE target_key LIKE ?1 OR target_key LIKE ?2",
                params![user_prefix, stepup_prefix],
            )?;

            tx.execute(
                "INSERT INTO patient_keys (patient_id, wrapped_dek, shredded_at)
                 VALUES (?1, NULL, ?2)
                 ON CONFLICT (patient_id) DO UPDATE SET
                   wrapped_dek = NULL,
                   shredded_at = excluded.shredded_at",
                params![patient_id, fmt_utc_micros(now)],
            )?;

            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                actor_kind,
                actor_id,
                "VAULT_CRYPTO_SHREDDED",
                vec![format!("Patient/{}", patient_id)],
                &sha256_hex(format!("{}|{}", patient_id, reason_code).as_bytes()),
                now,
            )?;

            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn is_patient_shredded(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = store.open_db_conn()?;
        let shredded: Option<Option<String>> = conn
            .query_row(
                "SELECT shredded_at FROM patient_keys WHERE patient_id = ?1",
                params![patient_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(be)?;
        Ok(shredded.flatten().is_some())
    }

    pub(crate) fn count_search_index_rows_for_test(
        store: &dyn SqlStoreCore,
        patient_id: Option<&str>,
    ) -> Result<i64, String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        if let Some(pid) = patient_id {
            let sql = conn.pick(
                "SELECT COUNT(*) FROM fhir_search_index WHERE patient_id = ?1",
                "SELECT COUNT(*)::BIGINT FROM fhir_search_index WHERE patient_id = ?1",
            );
            conn.query_row(sql, params![pid], |r| r.get(0))
                .map_err(|e| e.to_string())
        } else {
            let sql = conn.pick(
                "SELECT COUNT(*) FROM fhir_search_index",
                "SELECT COUNT(*)::BIGINT FROM fhir_search_index",
            );
            conn.query_row(sql, params![], |r| r.get(0))
                .map_err(|e| e.to_string())
        }
    }

    pub(crate) fn count_sensitive_search_index_rows_for_test(
        store: &dyn SqlStoreCore,
    ) -> Result<i64, String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let sql = conn.pick(
            "SELECT COUNT(*) FROM fhir_search_index WHERE sensitivity_class <> 'general'",
            "SELECT COUNT(*)::BIGINT FROM fhir_search_index WHERE sensitivity_class <> 'general'",
        );
        conn.query_row(sql, params![], |r| r.get(0))
            .map_err(|e| e.to_string())
    }

    pub(crate) fn count_patient_residual_rows_for_test(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<i64, String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let user_prefix = format!("user:{}%", patient_id);
        let stepup_prefix = format!("stepup:{}%", patient_id);
        let sql = conn.pick(
            "SELECT
                (SELECT COUNT(*) FROM fhir_search_index WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM fhir_resources WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM fhir_resource_history WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM proposals WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM consent_grants WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM share_links WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM share_sessions WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM oauth_auth_codes WHERE patient_id = ?1 OR json_extract(record_json, '$.patient_id') = ?1)
              + (SELECT COUNT(*) FROM inbasket_items WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM appointments WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM coverages WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM chart_amendments WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM superbills WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM patient_visit_agendas WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM encounter_conversations WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM patient_facility_links WHERE patient_id = ?1)
              + (SELECT COUNT(*) FROM user_accounts WHERE user_id = ?1 AND role = 'patient')
              + (SELECT COUNT(*) FROM auth_failures WHERE target_key LIKE ?2 OR target_key LIKE ?3)
              + (SELECT COUNT(*) FROM step_up_challenges WHERE target_id = ?1 OR (action_scope = 'proposal_override' AND NOT EXISTS (SELECT 1 FROM proposals p WHERE p.proposal_id = step_up_challenges.proposal_id)))
              + (SELECT COUNT(*) FROM commit_intents WHERE NOT EXISTS (SELECT 1 FROM proposals p WHERE p.proposal_id = commit_intents.proposal_id))
              + (SELECT COUNT(*) FROM remote_commit_claims WHERE NOT EXISTS (SELECT 1 FROM proposals p WHERE p.proposal_id = remote_commit_claims.proposal_id))
              + (SELECT COUNT(*) FROM erx_transmissions WHERE status <> 'LEGAL_HOLD_SHREDDED' AND NOT EXISTS (SELECT 1 FROM proposals p WHERE p.proposal_id = erx_transmissions.proposal_id))",
            "SELECT (
                (SELECT COUNT(*)::BIGINT FROM fhir_search_index WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM fhir_resources WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM fhir_resource_history WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM proposals WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM consent_grants WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM share_links WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM share_sessions WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM oauth_auth_codes WHERE patient_id = ?1 OR (record_json::jsonb ->> 'patient_id') = ?1)
              + (SELECT COUNT(*)::BIGINT FROM inbasket_items WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM appointments WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM coverages WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM chart_amendments WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM superbills WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM patient_visit_agendas WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM encounter_conversations WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM patient_facility_links WHERE patient_id = ?1)
              + (SELECT COUNT(*)::BIGINT FROM user_accounts WHERE user_id = ?1 AND role = 'patient')
              + (SELECT COUNT(*)::BIGINT FROM auth_failures WHERE target_key LIKE ?2 OR target_key LIKE ?3)
              + (SELECT COUNT(*)::BIGINT FROM step_up_challenges WHERE target_id = ?1 OR (action_scope = 'proposal_override' AND NOT EXISTS (SELECT 1 FROM proposals p WHERE p.proposal_id = step_up_challenges.proposal_id)))
              + (SELECT COUNT(*)::BIGINT FROM commit_intents WHERE NOT EXISTS (SELECT 1 FROM proposals p WHERE p.proposal_id = commit_intents.proposal_id))
              + (SELECT COUNT(*)::BIGINT FROM remote_commit_claims WHERE NOT EXISTS (SELECT 1 FROM proposals p WHERE p.proposal_id = remote_commit_claims.proposal_id))
              + (SELECT COUNT(*)::BIGINT FROM erx_transmissions WHERE status <> 'LEGAL_HOLD_SHREDDED' AND NOT EXISTS (SELECT 1 FROM proposals p WHERE p.proposal_id = erx_transmissions.proposal_id))
            )::BIGINT",
        );
        conn.query_row(sql, params![patient_id, user_prefix, stepup_prefix], |r| {
            r.get(0)
        })
        .map_err(|e| e.to_string())
    }

    /// Schema-driven meta-test (`P1-10`): discovers every table in the active database
    /// schema containing `patient_id`, `user_id`, or `proposal_id` and fails loudly if
    /// any table is absent from `SHRED_COVERED_TABLES ∪ SHRED_RETAINED_TABLES`.
    pub(crate) fn verify_shred_table_coverage_for_test(
        store: &dyn SqlStoreCore,
    ) -> Result<(), String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let mut discovered = BTreeSet::new();
        if conn.is_postgres() {
            let mut stmt = conn
                .prepare(
                    "SELECT DISTINCT table_name
                     FROM information_schema.columns
                     WHERE table_schema = current_schema()
                       AND column_name IN ('patient_id', 'user_id', 'proposal_id')
                     ORDER BY table_name ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            for r in rows {
                discovered.insert(r.map_err(|e| e.to_string())?);
            }
        } else {
            let mut t_stmt = conn
                .prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
                )
                .map_err(|e| e.to_string())?;
            let t_rows = t_stmt
                .query_map(params![], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            let mut tables = Vec::new();
            for t in t_rows {
                tables.push(t.map_err(|e| e.to_string())?);
            }
            for tbl in tables {
                let mut c_stmt = conn
                    .prepare(&format!("PRAGMA table_info({})", tbl))
                    .map_err(|e| e.to_string())?;
                let c_rows = c_stmt
                    .query_map(params![], |r| r.get::<_, String>(1))
                    .map_err(|e| e.to_string())?;
                for c in c_rows {
                    let col = c.map_err(|e| e.to_string())?;
                    if matches!(col.as_str(), "patient_id" | "user_id" | "proposal_id") {
                        discovered.insert(tbl.clone());
                        break;
                    }
                }
            }
        }

        let allowed: BTreeSet<&str> = SHRED_COVERED_TABLES
            .iter()
            .chain(SHRED_RETAINED_TABLES.iter())
            .copied()
            .collect();
        let uncovered: Vec<String> = discovered
            .into_iter()
            .filter(|t| !allowed.contains(t.as_str()))
            .collect();
        if !uncovered.is_empty() {
            return Err(format!(
                "Uncovered patient/user/proposal tables missing from shred coverage: {:?}",
                uncovered
            ));
        }
        Ok(())
    }

    /// Scans every `TEXT` column of every user table in the database for `needle` (`R2-P1-7`).
    pub(crate) fn scan_all_plaintext_columns_for_test(
        store: &dyn SqlStoreCore,
        needle: &str,
    ) -> Result<Vec<String>, String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let mut table_cols: Vec<(String, String)> = Vec::new();
        if conn.is_postgres() {
            let mut stmt = conn
                .prepare(
                    "SELECT table_name, column_name
                     FROM information_schema.columns
                     WHERE table_schema = current_schema()
                       AND data_type IN ('text', 'character varying', 'character')
                     ORDER BY table_name ASC, column_name ASC",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map(params![], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })
                .map_err(|e| e.to_string())?;
            for row in rows {
                table_cols.push(row.map_err(|e| e.to_string())?);
            }
        } else {
            let mut t_stmt = conn
                .prepare(
                    "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC",
                )
                .map_err(|e| e.to_string())?;
            let t_rows = t_stmt
                .query_map(params![], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            let mut tables = Vec::new();
            for t in t_rows {
                tables.push(t.map_err(|e| e.to_string())?);
            }
            for tbl in tables {
                let mut c_stmt = conn
                    .prepare(&format!("PRAGMA table_info({})", tbl))
                    .map_err(|e| e.to_string())?;
                let c_rows = c_stmt
                    .query_map(params![], |r| {
                        Ok((r.get::<_, String>(1)?, r.get::<_, String>(2)?))
                    })
                    .map_err(|e| e.to_string())?;
                for r in c_rows {
                    let (col, ty) = r.map_err(|e| e.to_string())?;
                    if ty.to_ascii_uppercase().contains("TEXT") || ty.is_empty() {
                        table_cols.push((tbl.clone(), col));
                    }
                }
            }
        }

        let pattern = format!("%{}%", needle);
        let mut hits = Vec::new();
        for (tbl, col) in table_cols {
            let q = format!(
                "SELECT EXISTS(SELECT 1 FROM \"{}\" WHERE \"{}\" LIKE ?1)",
                tbl, col
            );
            let matched: bool = conn
                .query_row(&q, params![pattern], |r| r.get(0))
                .map_err(|e| e.to_string())?;
            if matched {
                hits.push(format!("{}.{}", tbl, col));
            }
        }
        Ok(hits)
    }

    pub(crate) fn fetch_envelopes_as_of(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let dek = fetch_patient_dek(&conn, kp.as_ref(), patient_id).map_err(be)?;
        let as_of_us = epoch_micros(as_of);
        let as_of_s = fmt_utc_micros(as_of);
        let mut stmt = conn
            .prepare(
                "SELECT h.patient_id, h.resource_type, h.resource_id, h.version_id, h.content_sha256,
                        h.source_system, h.trust_tier, h.fetched_at, h.recorded_at, h.effective_time,
                        h.sensitivity_tags, h.is_part2_protected, h.raw_json
                 FROM fhir_resource_history h
                 INNER JOIN (
                     SELECT resource_type, resource_id, MAX(history_id) AS max_hid
                     FROM fhir_resource_history
                     WHERE patient_id = ?1
                       AND ((recorded_epoch_us > 0 AND recorded_epoch_us <= ?2) OR (recorded_epoch_us = 0 AND recorded_at <= ?3))
                     GROUP BY resource_type, resource_id
                 ) latest ON h.history_id = latest.max_hid
                 ORDER BY h.resource_type ASC, h.resource_id ASC",
            )
            .map_err(be)?;

        let rows = stmt
            .query_map(
                params![patient_id, as_of_us, as_of_s],
                decode_raw_envelope_row,
            )
            .map_err(be)?;
        decode_envelope_rows(rows, dek).map_err(be)
    }

    // ---- PKCE, SMART, Step-Up, Remote Commit, Commit Intents, eRx ----

    pub(crate) fn save_pkce_code(
        store: &dyn SqlStoreCore,
        rec: &PkceAuthCodeRecord,
    ) -> Result<(), StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, &rec.patient_id)?;
            assert_patient_active_locked(&tx, &rec.patient_id)?;
            tx.execute(
                "INSERT INTO oauth_auth_codes (code, record_json, used_at, patient_id)
                 VALUES (?1, ?2, NULL, ?3)",
                params![
                    rec.code,
                    serde_json::to_string(rec).map_err(be)?,
                    rec.patient_id
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn consume_pkce_code(
        store: &dyn SqlStoreCore,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PkceAuthCodeRecord>, StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT record_json, used_at FROM oauth_auth_codes WHERE code = ?1",
                    params![code],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((rec_s, used_at)) = row else {
                return Ok(None);
            };
            if used_at.is_some() {
                return Ok(None);
            }
            let mut rec: PkceAuthCodeRecord = serde_json::from_str(&rec_s).map_err(be)?;
            let shredded: Option<Option<String>> = tx
                .query_row(
                    "SELECT shredded_at FROM patient_keys WHERE patient_id = ?1",
                    params![rec.patient_id],
                    |r| r.get(0),
                )
                .optional()?;
            if shredded.flatten().is_some() || now >= rec.expires_at {
                return Ok(None);
            }
            rec.used_at = Some(now);
            let affected = tx.execute(
                "UPDATE oauth_auth_codes SET used_at = ?1 WHERE code = ?2 AND used_at IS NULL",
                params![fmt_utc_micros(now), code],
            )?;
            tx.commit()?;
            Ok((affected == 1).then_some(rec))
        })
    }

    pub(crate) fn save_smart_launch_state(
        store: &dyn SqlStoreCore,
        rec: &SmartLaunchStateRecord,
    ) -> Result<(), StoreError> {
        let conn = store.open_db_conn()?;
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
                fmt_utc_micros(rec.created_at),
                fmt_utc_micros(rec.expires_at),
            ],
        )
        .map_err(be)?;
        Ok(())
    }

    pub(crate) fn consume_smart_launch_state(
        store: &dyn SqlStoreCore,
        state: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<SmartLaunchStateRecord>, StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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
                .optional()?;
            tx.execute(
                "DELETE FROM smart_launch_states WHERE state = ?1",
                params![state],
            )?;
            tx.commit()?;
            let Some((
                iss,
                token_endpoint,
                client_id,
                redirect_uri,
                verifier,
                cid,
                created_s,
                exp_s,
            )) = row
            else {
                return Ok(None);
            };
            let created_at = parse_rfc3339(&created_s, "smart_launch_states.created_at")?;
            let expires_at = parse_rfc3339(&exp_s, "smart_launch_states.expires_at")?;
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
        })
    }

    pub(crate) fn create_scoped_step_up_challenge(
        store: &dyn SqlStoreCore,
        actor_id: &str,
        action_scope: &str,
        target_id: Option<&str>,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<StepUpChallengeRecord, StoreError> {
        let rec = StepUpChallengeRecord {
            challenge_id: format!("sup-{}", Uuid::new_v4()),
            clinician_id: actor_id.to_string(),
            proposal_id: proposal_id.to_string(),
            payload_sha256: payload_sha256.to_string(),
            nonce: format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()),
            expires_at: now + chrono::Duration::minutes(5),
            action_scope: action_scope.to_string(),
            target_id: target_id.map(str::to_string),
        };
        let conn = store.open_db_conn()?;
        conn.execute(
            "INSERT INTO step_up_challenges (
                challenge_id, clinician_id, proposal_id, payload_sha256,
                nonce, verified_token_sha256, expires_at, consumed_at,
                action_scope, target_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, NULL, ?6, NULL, ?7, ?8)",
            params![
                rec.challenge_id,
                rec.clinician_id,
                rec.proposal_id,
                rec.payload_sha256,
                rec.nonce,
                fmt_utc_micros(rec.expires_at),
                rec.action_scope,
                rec.target_id,
            ],
        )
        .map_err(be)?;
        Ok(rec)
    }

    pub(crate) fn verify_step_up_challenge(
        store: &dyn SqlStoreCore,
        challenge_id: &str,
        clinician_id: &str,
        nonce: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(String, DateTime<Utc>)>, StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row: Option<StepUpVerifyRow> = tx
                .query_row(
                    "SELECT clinician_id, nonce, verified_token_sha256, expires_at, consumed_at
                     FROM step_up_challenges WHERE challenge_id = ?1",
                    params![challenge_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .optional()?;
            let Some((cid, expected_nonce, existing_tok, exp_s, consumed_at)) = row else {
                return Ok(None);
            };
            let expires_at = parse_rfc3339(&exp_s, "step_up_challenges.expires_at")?;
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
            )?;
            tx.commit()?;
            Ok(Some((raw_token, expires_at)))
        })
    }

    /// Verifies a staff account's DISTINCT `step_up_pin_sha256` (never login `passcode_sha256`, `P1-16`).
    pub(crate) fn verify_staff_step_up_pin(
        store: &dyn SqlStoreCore,
        user_id: &str,
        step_up_pin: &str,
        client_ip: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let ip_bucket = if client_ip.trim().is_empty() {
            "local"
        } else {
            client_ip.trim()
        };
        let target_key = format!("stepup:{}:ip:{}", user_id, ip_bucket);
        let global_ip_key = format!("ip:{}", ip_bucket);
        let conn = store.open_db_conn()?;
        if is_auth_locked_locked(&conn, &target_key, now).map_err(be)?
            || is_auth_locked_locked(&conn, &global_ip_key, now).map_err(be)?
        {
            return Ok(false);
        }
        let row: Option<(String, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT role, step_up_pin_salt, step_up_pin_sha256
                 FROM user_accounts WHERE user_id = ?1",
                params![user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(be)?;
        let Some((role_s, Some(salt), Some(expected_hash))) = row else {
            record_auth_failure_with_cap_locked(&conn, &target_key, 5, now).map_err(be)?;
            record_auth_failure_with_cap_locked(&conn, &global_ip_key, 25, now).map_err(be)?;
            return Ok(false);
        };
        if StaffRole::from_role_str(&role_s).is_none() {
            return Ok(false);
        }
        let candidate = derive_passcode_hash(&salt, step_up_pin);
        if !ct_eq(candidate.as_bytes(), expected_hash.as_bytes()) {
            record_auth_failure_with_cap_locked(&conn, &target_key, 5, now).map_err(be)?;
            record_auth_failure_with_cap_locked(&conn, &global_ip_key, 25, now).map_err(be)?;
            return Ok(false);
        }
        clear_auth_failures_locked(&conn, &target_key).map_err(be)?;
        Ok(true)
    }

    pub(crate) fn consume_step_up_token(
        store: &dyn SqlStoreCore,
        raw_token: &str,
        clinician_id: &str,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let tok_hash = sha256_hex(raw_token.trim().as_bytes());
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row: Option<(String, String, String, String, String, Option<String>)> = tx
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
                .optional()?;
            let Some((cid_row, cid, pid, psha, exp_s, consumed_at)) = row else {
                return Ok(false);
            };
            let expires_at = parse_rfc3339(&exp_s, "step_up_challenges.expires_at")?;
            if cid != clinician_id
                || pid != proposal_id
                || psha != payload_sha256
                || consumed_at.is_some()
                || now >= expires_at
            {
                return Ok(false);
            }
            let affected = tx.execute(
                "UPDATE step_up_challenges SET consumed_at = ?1 WHERE challenge_id = ?2 AND consumed_at IS NULL",
                params![fmt_utc_micros(now), cid_row],
            )?;
            tx.commit()?;
            Ok(affected == 1)
        })
    }

    pub(crate) fn consume_scoped_step_up_token(
        store: &dyn SqlStoreCore,
        raw_token: &str,
        expected_actor_id: Option<&str>,
        expected_action_scope: &str,
        expected_target_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, StoreError> {
        let trimmed = raw_token.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let tok_hash = sha256_hex(trimmed.as_bytes());
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row: Option<StepUpConsumeRow> = tx
                .query_row(
                    "SELECT challenge_id, clinician_id, proposal_id, payload_sha256, expires_at,
                            consumed_at, action_scope, target_id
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
                            r.get(6)?,
                            r.get(7)?,
                        ))
                    },
                )
                .optional()?;
            let Some((cid_row, actor_id, _pid, _psha, exp_s, consumed_at, scope, target)) = row
            else {
                return Ok(None);
            };
            let expires_at = parse_rfc3339(&exp_s, "step_up_challenges.expires_at")?;
            if consumed_at.is_some() || now >= expires_at || scope != expected_action_scope {
                return Ok(None);
            }
            if let Some(exp_actor) = expected_actor_id
                && actor_id != exp_actor
            {
                return Ok(None);
            }
            if let Some(exp_target) = expected_target_id
                && target.as_deref() != Some(exp_target)
            {
                return Ok(None);
            }
            let affected = tx.execute(
                "UPDATE step_up_challenges SET consumed_at = ?1 WHERE challenge_id = ?2 AND consumed_at IS NULL",
                params![fmt_utc_micros(now), cid_row],
            )?;
            tx.commit()?;
            Ok((affected == 1).then_some(actor_id))
        })
    }

    pub(crate) fn claim_proposal_for_remote_commit(
        store: &dyn SqlStoreCore,
        proposal_id: &str,
        intent_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let row: Option<(String, String)> = tx
                .query_row(
                    "SELECT patient_id, status FROM proposals WHERE proposal_id = ?1",
                    params![proposal_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((_, status_s)) = row else {
                return Ok(false);
            };
            let pending_s = serde_json::to_string(&ProposalStatus::PendingReview).map_err(be)?;
            if status_s != pending_s {
                return Ok(false);
            }
            let inserted = tx.execute(
                "INSERT INTO remote_commit_claims (proposal_id, intent_id, status, created_at)
                 VALUES (?1, ?2, 'IN_FLIGHT', ?3)
                 ON CONFLICT (proposal_id) DO NOTHING",
                params![proposal_id, intent_id, fmt_utc_micros(now)],
            )?;
            tx.commit()?;
            Ok(inserted == 1)
        })
    }

    pub(crate) fn release_remote_commit_claim(
        store: &dyn SqlStoreCore,
        proposal_id: &str,
    ) -> Result<(), StoreError> {
        let conn = store.open_db_conn()?;
        conn.execute(
            "DELETE FROM remote_commit_claims WHERE proposal_id = ?1 AND status = 'IN_FLIGHT'",
            params![proposal_id],
        )
        .map_err(be)?;
        Ok(())
    }

    pub(crate) fn finalize_remote_commit_claim(
        store: &dyn SqlStoreCore,
        proposal_id: &str,
        claim_status: &str,
    ) -> Result<(), StoreError> {
        let conn = store.open_db_conn()?;
        conn.execute(
            "UPDATE remote_commit_claims SET status = ?1 WHERE proposal_id = ?2",
            params![claim_status, proposal_id],
        )
        .map_err(be)?;
        Ok(())
    }

    pub(crate) fn record_commit_intent(
        store: &dyn SqlStoreCore,
        intent_id: &str,
        proposal_id: &str,
        vendor: &str,
        status: &str,
        external_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let conn = store.open_db_conn()?;
        let now_s = fmt_utc_micros(now);
        conn.execute(
            "INSERT INTO commit_intents (intent_id, proposal_id, vendor, status, external_id, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (intent_id) DO UPDATE SET
               status = excluded.status,
               external_id = excluded.external_id,
               updated_at = excluded.updated_at",
            params![intent_id, proposal_id, vendor, status, external_id, now_s, now_s],
        )
        .map_err(be)?;
        Ok(())
    }

    pub(crate) fn claim_erx_transmission(
        store: &dyn SqlStoreCore,
        proposal_id: &str,
        pharmacy_ncpdp: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let conn = store.open_db_conn()?;
        let affected = conn
            .execute(
                "INSERT INTO erx_transmissions (
                    proposal_id, external_rx_id, pharmacy_ncpdp, status, transmitted_at
                 ) VALUES (?1, 'PENDING', ?2, 'IN_FLIGHT', ?3)
                 ON CONFLICT (proposal_id) DO NOTHING",
                params![proposal_id, pharmacy_ncpdp, fmt_utc_micros(now)],
            )
            .map_err(be)?;
        Ok(affected == 1)
    }

    pub(crate) fn finalize_erx_transmission(
        store: &dyn SqlStoreCore,
        proposal_id: &str,
        external_rx_id: &str,
        status: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let lexicon = ClinicalLexicon::default();
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE erx_transmissions SET external_rx_id = ?1, status = ?2, transmitted_at = ?3
                 WHERE proposal_id = ?4",
                params![external_rx_id, status, fmt_utc_micros(now), proposal_id],
            )?;

            let prop_row: Option<(String, String)> = tx
                .query_row(
                    "SELECT patient_id, proposal_json FROM proposals WHERE proposal_id = ?1",
                    params![proposal_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;

            if let Some((pid, enc_prop)) = prop_row {
                tx.advisory_lock(LockNs::Patient, &pid)?;
                if let Some(dek) = fetch_patient_dek(&tx, kp.as_ref(), &pid)? {
                    let prop_aad = format!("{}|Proposal|{}", pid, proposal_id);
                    let plain_prop =
                        EnvelopeCipher::decrypt_resource_json(&dek, &prop_aad, &enc_prop)
                            .map_err(DbErr::backend)?;
                    let prop: ClinicalProposal = serde_json::from_str(&plain_prop).map_err(be)?;
                    if let Some(CommitOutcome::CommittedAtomic {
                        resource_type,
                        resource_id,
                        ..
                    }) = &prop.commit_outcome
                        && resource_type == "MedicationRequest"
                    {
                        let res_row: Option<(String, String, String, String, String, bool, String)> =
                            tx.query_row(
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
                                        r.get::<_, bool>(5)?,
                                        r.get(6)?,
                                    ))
                                },
                            )
                            .optional()?;

                        if let Some((
                            old_vid,
                            old_sha,
                            tier_s,
                            _fa,
                            old_tags_s,
                            old_part2,
                            old_enc,
                        )) = res_row
                        {
                            let old_aad = envelope_aad(
                                &pid,
                                "MedicationRequest",
                                resource_id,
                                &old_vid,
                                &tier_s,
                                &old_tags_s,
                                old_part2,
                                &old_sha,
                            );
                            let plain_res =
                                EnvelopeCipher::decrypt_resource_json(&dek, &old_aad, &old_enc)
                                    .map_err(DbErr::backend)?;
                            let mut raw: Value = serde_json::from_str(&plain_res).map_err(be)?;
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
                            let env = StoredResourceEnvelope::new(
                                &pid,
                                "nextehr-erx-rail",
                                TrustTier::ClinicianVerifiedEhr,
                                "v2",
                                now,
                                Some(now),
                                raw,
                            )
                            .map_err(DbErr::backend)?;
                            upsert_envelope_locked(&tx, &dek, &env, &lexicon)?;
                        }
                    }
                }
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn release_erx_transmission(
        store: &dyn SqlStoreCore,
        proposal_id: &str,
    ) -> Result<(), StoreError> {
        let conn = store.open_db_conn()?;
        conn.execute(
            "DELETE FROM erx_transmissions WHERE proposal_id = ?1 AND status = 'IN_FLIGHT'",
            params![proposal_id],
        )
        .map_err(be)?;
        Ok(())
    }

    // ---- User & Multi-Role Staff Accounts + Facilities (`P1-1`, `P1-16`, `R2-P1-7`) ----

    pub(crate) fn upsert_user_account(
        store: &dyn SqlStoreCore,
        user_id: &str,
        role: &str,
        display_name: &str,
        npi: Option<&str>,
        passcode: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let salt = Uuid::new_v4().simple().to_string();
        let digest = derive_passcode_hash(&salt, passcode);
        // R2-P1-7: Never store plaintext patient human names in `user_accounts.display_name`.
        let stored_display = if role == "patient" { "" } else { display_name };
        let default_fac = if role == "patient" {
            None
        } else {
            Some("fac-main")
        };
        let conn = store.open_db_conn()?;
        conn.execute(
            "INSERT INTO user_accounts (
                user_id, role, display_name, npi, passcode_salt, passcode_sha256, created_at, facility_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT (user_id) DO UPDATE SET
               role = excluded.role,
               display_name = excluded.display_name,
               npi = excluded.npi,
               passcode_salt = excluded.passcode_salt,
               passcode_sha256 = excluded.passcode_sha256,
               facility_id = COALESCE(user_accounts.facility_id, excluded.facility_id)",
            params![
                user_id,
                role,
                stored_display,
                npi,
                salt,
                digest,
                fmt_utc_micros(now),
                default_fac,
            ],
        )
        .map_err(be)?;
        if role != "patient" {
            conn.execute(
                "INSERT INTO staff_facility_memberships (user_id, facility_id)
                 VALUES (?1, 'fac-main')
                 ON CONFLICT (user_id, facility_id) DO NOTHING",
                params![user_id],
            )
            .map_err(be)?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn upsert_staff_account(
        store: &dyn SqlStoreCore,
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
        if ct_eq(login_passcode.as_bytes(), step_up_pin.as_bytes()) {
            return Err(StoreError::InvalidInput(
                "step_up_pin must be distinct from login passcode".to_string(),
            ));
        }
        let login_salt = Uuid::new_v4().simple().to_string();
        let login_digest = derive_passcode_hash(&login_salt, login_passcode);
        let step_salt = Uuid::new_v4().simple().to_string();
        let step_digest = derive_passcode_hash(&step_salt, step_up_pin);

        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "INSERT INTO user_accounts (
                    user_id, role, display_name, npi, passcode_salt, passcode_sha256,
                    created_at, facility_id, step_up_pin_salt, step_up_pin_sha256
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
                 ON CONFLICT (user_id) DO UPDATE SET
                   role = excluded.role,
                   display_name = excluded.display_name,
                   npi = excluded.npi,
                   passcode_salt = excluded.passcode_salt,
                   passcode_sha256 = excluded.passcode_sha256,
                   facility_id = excluded.facility_id,
                   step_up_pin_salt = excluded.step_up_pin_salt,
                   step_up_pin_sha256 = excluded.step_up_pin_sha256",
                params![
                    user_id,
                    role.as_str(),
                    display_name,
                    npi,
                    login_salt,
                    login_digest,
                    fmt_utc_micros(now),
                    default_facility_id,
                    step_salt,
                    step_digest,
                ],
            )?;
            for fid in facility_memberships {
                tx.execute(
                    "INSERT INTO staff_facility_memberships (user_id, facility_id)
                     VALUES (?1, ?2)
                     ON CONFLICT (user_id, facility_id) DO NOTHING",
                    params![user_id, *fid],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    fn list_staff_facilities_locked(
        conn: &DbConn<'_>,
        user_id: &str,
    ) -> Result<Vec<String>, DbErr> {
        let mut stmt = conn.prepare(
            "SELECT facility_id FROM staff_facility_memberships WHERE user_id = ?1 ORDER BY facility_id ASC",
        )?;
        let rows = stmt.query_map(params![user_id], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub(crate) fn verify_user_account(
        store: &dyn SqlStoreCore,
        user_id: &str,
        expected_role: &str,
        passcode: &str,
        client_ip: &str,
    ) -> Result<Option<AuthenticatedAccount>, StoreError> {
        let now = Utc::now();
        let ip_bucket = if client_ip.trim().is_empty() {
            "local"
        } else {
            client_ip.trim()
        };
        let target_key = format!("user:{}:ip:{}", user_id, ip_bucket);
        let global_ip_key = format!("ip:{}", ip_bucket);
        let conn = store.open_db_conn()?;
        if is_auth_locked_locked(&conn, &target_key, now).map_err(be)?
            || is_auth_locked_locked(&conn, &global_ip_key, now).map_err(be)?
        {
            return Ok(None);
        }
        type AccountVerifyRow = (
            String,
            String,
            Option<String>,
            String,
            String,
            Option<String>,
        );
        let row: Option<AccountVerifyRow> = conn
            .query_row(
                "SELECT role, display_name, npi, passcode_salt, passcode_sha256, facility_id
                 FROM user_accounts WHERE user_id = ?1",
                params![user_id],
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
            .map_err(be)?;
        let Some((role, stored_display, npi, salt, expected_hash, fac_id)) = row else {
            return Ok(None);
        };

        let role_matches = if expected_role == "clinician" {
            // Legacy `/api/v1/auth/clinician/login` caller: match any staff role (`Physician`, `NurseMa`, `FrontDesk`, `Admin`)
            StaffRole::from_role_str(&role).is_some()
        } else {
            role == expected_role
        };
        if !role_matches {
            return Ok(None);
        }

        if role == "patient" {
            let shredded: Option<Option<String>> = conn
                .query_row(
                    "SELECT shredded_at FROM patient_keys WHERE patient_id = ?1",
                    params![user_id],
                    |r| r.get(0),
                )
                .optional()
                .map_err(be)?;
            if shredded.flatten().is_some() {
                return Ok(None);
            }
        }

        let candidate = derive_passcode_hash(&salt, passcode);
        if !ct_eq(candidate.as_bytes(), expected_hash.as_bytes()) {
            record_auth_failure_with_cap_locked(&conn, &target_key, 5, now).map_err(be)?;
            record_auth_failure_with_cap_locked(&conn, &global_ip_key, 25, now).map_err(be)?;
            return Ok(None);
        }
        clear_auth_failures_locked(&conn, &target_key).map_err(be)?;

        let display_name = if role == "patient" && stored_display.trim().is_empty() {
            let kp = current_kp(store)?;
            resolve_patient_display_name_locked(&conn, kp.as_ref(), user_id)
                .unwrap_or_else(|| user_id.to_string())
        } else if stored_display.trim().is_empty() {
            user_id.to_string()
        } else {
            stored_display
        };

        let permitted_facilities = if role == "patient" {
            Vec::new()
        } else {
            list_staff_facilities_locked(&conn, user_id).map_err(be)?
        };
        let normalized_role = if let Some(sr) = StaffRole::from_role_str(&role) {
            sr.as_str().to_string()
        } else {
            role
        };

        Ok(Some(AuthenticatedAccount {
            user_id: user_id.to_string(),
            role: normalized_role,
            display_name,
            npi,
            facility_id: fac_id,
            permitted_facilities,
        }))
    }

    pub(crate) fn verify_staff_account(
        store: &dyn SqlStoreCore,
        user_id: &str,
        passcode: &str,
        client_ip: &str,
    ) -> Result<Option<AuthenticatedAccount>, StoreError> {
        verify_user_account(store, user_id, "clinician", passcode, client_ip)
    }

    pub(crate) fn get_account_role(
        store: &dyn SqlStoreCore,
        user_id: &str,
    ) -> Result<Option<String>, StoreError> {
        let conn = store.open_db_conn()?;
        conn.query_row(
            "SELECT role FROM user_accounts WHERE user_id = ?1",
            params![user_id],
            |r| r.get(0),
        )
        .optional()
        .map_err(be)
    }

    pub(crate) fn seed_demo_accounts(
        store: &dyn SqlStoreCore,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        // 5 Staff accounts with distinct step-up PINs & facility memberships (§2.3.4)
        type StaffSeedSpec<'a> = (
            &'a str,
            StaffRole,
            &'a str,
            Option<&'a str>,
            &'a str,
            &'a str,
            &'a str,
            &'a [&'a str],
        );
        let staff: [StaffSeedSpec<'_>; 5] = [
            (
                "clinician-demo-1",
                StaffRole::Physician,
                "Dr. Elena Rostova, MD",
                Some("1234567890"),
                "fac-main",
                "4829",
                "7391",
                &["fac-main", "fac-west"],
            ),
            (
                "nurse-demo-1",
                StaffRole::NurseMa,
                "Maya Lin, RN",
                None,
                "fac-main",
                "4829",
                "6284",
                &["fac-main"],
            ),
            (
                "frontdesk-demo-1",
                StaffRole::FrontDesk,
                "Jordan Diaz",
                None,
                "fac-main",
                "4829",
                "5173",
                &["fac-main"],
            ),
            (
                "admin-demo-1",
                StaffRole::Admin,
                "Sam Patel, MHA",
                None,
                "fac-main",
                "4829",
                "8492",
                &["fac-main", "fac-west"],
            ),
            (
                "admin-demo-2",
                StaffRole::Admin,
                "Marcus Thorne, CISSP",
                None,
                "fac-main",
                "4829",
                "9513",
                &["fac-main", "fac-west"],
            ),
        ];

        for (uid, role, name, npi, default_fac, login_pin, step_pin, memberships) in staff {
            let needs_seed: bool = {
                let conn = store.open_db_conn()?;
                let row: Option<(Option<String>, Option<String>)> = conn
                    .query_row(
                        "SELECT step_up_pin_sha256, facility_id FROM user_accounts WHERE user_id = ?1",
                        params![uid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()
                    .map_err(be)?;
                match row {
                    None => true,
                    Some((step_sha, fac)) => step_sha.is_none() || fac.is_none(),
                }
            };
            if needs_seed {
                upsert_staff_account(
                    store,
                    uid,
                    role,
                    name,
                    npi,
                    default_fac,
                    login_pin,
                    step_pin,
                    memberships,
                    now,
                )?;
            } else {
                let conn = store.open_db_conn()?;
                for fid in memberships {
                    conn.execute(
                        "INSERT INTO staff_facility_memberships (user_id, facility_id)
                         VALUES (?1, ?2)
                         ON CONFLICT (user_id, facility_id) DO NOTHING",
                        params![uid, *fid],
                    )
                    .map_err(be)?;
                }
            }
        }

        // 3 Demo patient portal logins (shred-safe + zero plaintext display_name per R2-P1-7)
        for pid in [
            "patient-maria-garcia",
            "patient-marcus-vance",
            "patient-david-chen",
        ] {
            if is_patient_shredded(store, pid)? {
                continue;
            }
            let exists: bool = {
                let conn = store.open_db_conn()?;
                conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM user_accounts WHERE user_id = ?1)",
                    params![pid],
                    |r| r.get(0),
                )
                .map_err(be)?
            };
            if !exists {
                upsert_user_account(store, pid, "patient", "", None, "1234", now)?;
            }
        }
        Ok(())
    }

    pub(crate) fn is_staff_member_of_facility(
        store: &dyn SqlStoreCore,
        user_id: &str,
        facility_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = store.open_db_conn()?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM staff_facility_memberships WHERE user_id = ?1 AND facility_id = ?2)",
            params![user_id, facility_id],
            |r| r.get(0),
        )
        .map_err(be)
    }

    pub(crate) fn list_staff_facilities(
        store: &dyn SqlStoreCore,
        user_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        let conn = store.open_db_conn()?;
        list_staff_facilities_locked(&conn, user_id).map_err(be)
    }

    pub(crate) fn is_patient_linked_to_facility(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        facility_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = store.open_db_conn()?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM patient_facility_links WHERE patient_id = ?1 AND facility_id = ?2)",
            params![patient_id, facility_id],
            |r| r.get(0),
        )
        .map_err(be)
    }

    pub(crate) fn link_patient_to_facility(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        facility_id: &str,
    ) -> Result<(), StoreError> {
        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;
            tx.execute(
                "INSERT INTO patient_facility_links (patient_id, facility_id)
                 VALUES (?1, ?2)
                 ON CONFLICT (patient_id, facility_id) DO NOTHING",
                params![patient_id, facility_id],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn list_facilities(
        store: &dyn SqlStoreCore,
    ) -> Result<Vec<FacilityRecord>, StoreError> {
        let conn = store.open_db_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT facility_id, name, npi, pos_code, address_line, city, state,
                        postal_code, phone, active, created_at
                 FROM facilities ORDER BY facility_id ASC",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![], |r| {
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
                    r.get::<_, bool>(9)?,
                    r.get::<_, String>(10)?,
                ))
            })
            .map_err(be)?;
        let mut out = Vec::new();
        for row in rows {
            let (fid, name, npi, pos, addr, city, st, zip, phone, active, cr) = row.map_err(be)?;
            out.push(FacilityRecord {
                facility_id: fid,
                name,
                npi,
                pos_code: pos,
                address_line: addr,
                city,
                state: st,
                postal_code: zip,
                phone,
                active,
                created_at: parse_rfc3339(&cr, "facilities.created_at")?,
            });
        }
        Ok(out)
    }

    pub(crate) fn get_facility(
        store: &dyn SqlStoreCore,
        facility_id: &str,
    ) -> Result<Option<FacilityRecord>, StoreError> {
        let conn = store.open_db_conn()?;
        let row = conn
            .query_row(
                "SELECT facility_id, name, npi, pos_code, address_line, city, state,
                        postal_code, phone, active, created_at
                 FROM facilities WHERE facility_id = ?1",
                params![facility_id],
                |r| {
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
                        r.get::<_, bool>(9)?,
                        r.get::<_, String>(10)?,
                    ))
                },
            )
            .optional()
            .map_err(be)?;
        let Some((fid, name, npi, pos, addr, city, st, zip, phone, active, cr)) = row else {
            return Ok(None);
        };
        Ok(Some(FacilityRecord {
            facility_id: fid,
            name,
            npi,
            pos_code: pos,
            address_line: addr,
            city,
            state: st,
            postal_code: zip,
            phone,
            active,
            created_at: parse_rfc3339(&cr, "facilities.created_at")?,
        }))
    }

    pub(crate) fn upsert_facility_seed(
        store: &dyn SqlStoreCore,
        facility: &FacilityRecord,
    ) -> Result<(), StoreError> {
        let conn = store.open_db_conn()?;
        conn.execute(
            "INSERT INTO facilities (
                facility_id, name, npi, pos_code, address_line, city, state,
                postal_code, phone, active, created_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT (facility_id) DO NOTHING",
            params![
                facility.facility_id,
                facility.name,
                facility.npi,
                facility.pos_code,
                facility.address_line,
                facility.city,
                facility.state,
                facility.postal_code,
                facility.phone,
                i64::from(facility.active),
                fmt_utc_micros(facility.created_at),
            ],
        )
        .map_err(be)?;
        Ok(())
    }

    pub(crate) fn create_facility(
        store: &dyn SqlStoreCore,
        req: &CreateFacilityRequest,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<FacilityRecord, StoreError> {
        reject_nul("name", &req.name)?;
        reject_nul("address_line", &req.address_line)?;
        req.validate().map_err(StoreError::InvalidInput)?;

        let fid = req
            .facility_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                format!(
                    "fac-{}",
                    &sha256_hex(format!("fac|{}|{}", req.name, req.npi).as_bytes())[..10]
                )
            });
        if !fid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(StoreError::InvalidInput(
                "facility_id must contain only ASCII letters, digits, '-' or '_'".to_string(),
            ));
        }

        let rec = FacilityRecord {
            facility_id: fid.clone(),
            name: req.name.trim().to_string(),
            npi: req.npi.trim().to_string(),
            pos_code: req
                .pos_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("11")
                .to_string(),
            address_line: req.address_line.trim().to_string(),
            city: req.city.trim().to_string(),
            state: req.state.trim().to_ascii_uppercase(),
            postal_code: req.postal_code.trim().to_string(),
            phone: req.phone.trim().to_string(),
            active: true,
            created_at: now,
        };

        with_retry(|| {
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let inserted = tx.execute(
                "INSERT INTO facilities (
                    facility_id, name, npi, pos_code, address_line, city, state,
                    postal_code, phone, active, created_at
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 1, ?10)
                 ON CONFLICT (facility_id) DO NOTHING",
                params![
                    rec.facility_id,
                    rec.name,
                    rec.npi,
                    rec.pos_code,
                    rec.address_line,
                    rec.city,
                    rec.state,
                    rec.postal_code,
                    rec.phone,
                    fmt_utc_micros(rec.created_at),
                ],
            )?;
            if inserted == 0 {
                return Err(DbErr::Store(StoreError::InvalidInput(format!(
                    "facility_id '{}' already exists",
                    rec.facility_id
                ))));
            }
            tx.execute(
                "INSERT INTO staff_facility_memberships (user_id, facility_id)
                 VALUES (?1, ?2)
                 ON CONFLICT (user_id, facility_id) DO NOTHING",
                params![actor_id, rec.facility_id],
            )?;
            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                "SYSTEM",
                "admin",
                actor_id,
                "FACILITY_CREATED",
                vec![format!("Facility/{}", rec.facility_id)],
                &sha256_hex(format!("{}|{}", rec.facility_id, rec.npi).as_bytes()),
                now,
            )?;
            tx.commit()?;
            Ok(rec.clone())
        })
    }

    // ---- Pilot Telemetry, In Basket & Medication Lifecycle ----

    pub(crate) fn record_pilot_metric(
        store: &dyn SqlStoreCore,
        latency_ms: f64,
        severity: &str,
        override_rationale: Option<&str>,
        draft_edit_distance: i64,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        let conn = store.open_db_conn()?;
        conn.execute(
            "INSERT INTO pilot_metrics (latency_ms, severity, override_rationale, draft_edit_distance, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                latency_ms,
                severity,
                override_rationale,
                draft_edit_distance,
                fmt_utc_micros(now)
            ],
        )
        .map_err(be)?;
        Ok(())
    }

    pub(crate) fn record_pilot_feedback(
        store: &dyn SqlStoreCore,
        fb: &PilotFeedbackRecord,
    ) -> Result<(), StoreError> {
        let conn = store.open_db_conn()?;
        conn.execute(
            "INSERT INTO pilot_feedback (feedback_id, clinician_id, sus_score, nasa_tlx_load, notes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                fb.feedback_id,
                fb.clinician_id,
                fb.sus_score,
                fb.nasa_tlx_load,
                fb.notes,
                fmt_utc_micros(fb.created_at)
            ],
        )
        .map_err(be)?;
        Ok(())
    }

    pub(crate) fn get_pilot_dashboard(
        store: &dyn SqlStoreCore,
    ) -> Result<PilotDashboardSummary, StoreError> {
        let conn = store.open_db_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT latency_ms, severity, override_rationale FROM pilot_metrics ORDER BY id ASC",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![], |r| {
                Ok((
                    r.get::<_, f64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, Option<String>>(2)?,
                ))
            })
            .map_err(be)?;

        let mut total_queries = 0usize;
        let mut sum_lat = 0.0f64;
        let mut alert_counts = BTreeMap::new();
        let mut override_counts = BTreeMap::new();
        for row in rows {
            let (lat, sev, ovr) = row.map_err(be)?;
            total_queries += 1;
            sum_lat += lat;
            *alert_counts.entry(sev).or_insert(0) += 1;
            if let Some(o) = ovr {
                *override_counts.entry(o).or_insert(0) += 1;
            }
        }

        let tot_sql = conn.pick(
            "SELECT COUNT(*) FROM proposals",
            "SELECT COUNT(*)::BIGINT FROM proposals",
        );
        let total_proposals: usize = conn
            .query_row(tot_sql, params![], |r| r.get(0))
            .map_err(be)?;
        let com_sql = conn.pick(
            "SELECT COUNT(*) FROM proposals WHERE status = '\"committed\"'",
            "SELECT COUNT(*)::BIGINT FROM proposals WHERE status = '\"committed\"'",
        );
        let committed_proposals: usize = conn
            .query_row(com_sql, params![], |r| r.get(0))
            .map_err(be)?;

        let mut fb_stmt = conn
            .prepare("SELECT sus_score, nasa_tlx_load FROM pilot_feedback ORDER BY feedback_id ASC")
            .map_err(be)?;
        let fb_rows = fb_stmt
            .query_map(params![], |r| {
                Ok((r.get::<_, f64>(0)?, r.get::<_, f64>(1)?))
            })
            .map_err(be)?;
        let mut fb_count = 0usize;
        let mut sum_sus = 0.0;
        let mut sum_tlx = 0.0;
        for r in fb_rows {
            let (sus, tlx) = r.map_err(be)?;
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

    pub(crate) fn has_inbasket_item(
        store: &dyn SqlStoreCore,
        item_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = store.open_db_conn()?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM inbasket_items WHERE item_id = ?1)",
            params![item_id],
            |r| r.get(0),
        )
        .map_err(be)
    }

    pub(super) fn save_inbasket_item_locked(
        conn: &DbConn<'_>,
        dek: &[u8; 32],
        item: &InBasketItem,
    ) -> Result<(), DbErr> {
        let coarse_priority = item.priority.as_str();
        let status_s = item.status.as_str();
        let aad = inbasket_aad(&item.patient_id, &item.item_id, coarse_priority, status_s);
        let plain_s = serde_json::to_string(item).map_err(be)?;
        let enc_s =
            EnvelopeCipher::encrypt_resource_json(dek, &aad, &plain_s).map_err(DbErr::backend)?;
        conn.execute(
            "INSERT INTO inbasket_items (
                item_id, patient_id, coarse_priority, status, created_at, updated_at, encrypted_payload
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (item_id) DO UPDATE SET
                coarse_priority = excluded.coarse_priority,
                status = excluded.status,
                updated_at = excluded.updated_at,
                encrypted_payload = excluded.encrypted_payload",
            params![
                item.item_id,
                item.patient_id,
                coarse_priority,
                status_s,
                fmt_utc_micros(item.created_at),
                fmt_utc_micros(item.updated_at),
                enc_s,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn save_inbasket_item(
        store: &dyn SqlStoreCore,
        item: &InBasketItem,
        audit_actor: Option<(&str, &str, &str)>,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, StoreError> {
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let dek = get_or_create_patient_dek(&tx, kp.as_ref(), &item.patient_id)?;
            save_inbasket_item_locked(&tx, &dek, item)?;

            let audit_id = if let Some((actor_kind, actor_id, action)) = audit_actor {
                let payload_sha256 = sha256_hex(
                    format!(
                        "inbasket-v1|{}|{}|{}",
                        item.item_id,
                        item.status.as_str(),
                        fmt_utc_micros(now)
                    )
                    .as_bytes(),
                );
                Some(append_audit_locked(
                    &tx,
                    store.audit_hmac_key(),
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

            tx.commit()?;
            Ok(audit_id)
        })
    }

    pub(crate) fn get_inbasket_item(
        store: &dyn SqlStoreCore,
        item_id: &str,
    ) -> Result<Option<InBasketItem>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let row: Option<(String, String, String, String)> = conn
            .query_row(
                "SELECT patient_id, coarse_priority, status, encrypted_payload
                 FROM inbasket_items WHERE item_id = ?1",
                params![item_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(be)?;
        let Some((pid, prio_s, status_s, enc_s)) = row else {
            return Ok(None);
        };
        let dek = fetch_patient_dek(&conn, kp.as_ref(), &pid)
            .map_err(be)?
            .ok_or_else(|| StoreError::Backend("Missing patient DEK for InBasket item".into()))?;
        let aad = inbasket_aad(&pid, item_id, &prio_s, &status_s);
        let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
            .map_err(StoreError::Backend)?;
        let item: InBasketItem = serde_json::from_str(&plain_s).map_err(be)?;
        Ok(Some(item))
    }

    pub(crate) fn list_inbasket_items(
        store: &dyn SqlStoreCore,
        patient_id: Option<&str>,
        status: Option<InBasketStatus>,
    ) -> Result<Vec<InBasketItem>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT i.item_id, i.patient_id, i.coarse_priority, i.status, i.encrypted_payload, k.shredded_at
                 FROM inbasket_items i
                 LEFT JOIN patient_keys k ON i.patient_id = k.patient_id
                 WHERE (?1 IS NULL OR i.patient_id = ?1)
                   AND (?2 IS NULL OR i.status = ?2)
                 ORDER BY i.item_id ASC",
            )
            .map_err(be)?;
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
            .map_err(be)?;

        let mut items = Vec::new();
        for row in rows {
            let (iid, pid, prio_s, status_s, enc_s, shredded_at) = row.map_err(be)?;
            if shredded_at.is_some() {
                continue;
            }
            let dek = fetch_patient_dek(&conn, kp.as_ref(), &pid)
                .map_err(be)?
                .ok_or_else(|| {
                    StoreError::Backend(format!("Missing patient DEK for InBasket item {}", iid))
                })?;
            let aad = inbasket_aad(&pid, &iid, &prio_s, &status_s);
            let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
                .map_err(StoreError::Backend)?;
            let item: InBasketItem = serde_json::from_str(&plain_s).map_err(be)?;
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

    pub(crate) fn list_patient_messages(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<InBasketItem>, StoreError> {
        let kp = current_kp(store)?;
        {
            let conn = store.open_db_conn()?;
            let _ = fetch_patient_dek(&conn, kp.as_ref(), patient_id).map_err(be)?;
            let pat_exists: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                    params![patient_id],
                    |r| r.get(0),
                )
                .map_err(be)?;
            if !pat_exists {
                return Err(StoreError::PatientNotFound(patient_id.to_string()));
            }
        }
        let all = list_inbasket_items(store, Some(patient_id), None)?;
        Ok(all
            .into_iter()
            .filter(|i| i.category == InBasketCategory::PatientMessage)
            .collect())
    }

    pub(crate) fn raw_inbasket_ciphertexts_for_test(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<String>, String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let mut stmt = conn
            .prepare(
                "SELECT encrypted_payload FROM inbasket_items WHERE patient_id = ?1 ORDER BY item_id ASC",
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

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn update_medication_status(
        store: &dyn SqlStoreCore,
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
        let lexicon = ClinicalLexicon::default();
        let kp = current_kp(store).map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;
        let conn = store
            .open_db_conn()
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;
        tx.advisory_lock(LockNs::Patient, patient_id)
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;

        let current_envs = fetch_envelopes_locked(&tx, kp.as_ref(), patient_id)
            .map_err(StoreError::from)
            .map_err(|e| match e {
                StoreError::PatientNotFound(p) => MedicationLifecycleError::PatientNotFound(p),
                other => MedicationLifecycleError::Backend(other.to_string()),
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

        let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?
            .ok_or_else(|| MedicationLifecycleError::PatientNotFound(patient_id.to_string()))?;
        upsert_envelope_locked(&tx, &dek, &updated_env, &lexicon)
            .map_err(|e| MedicationLifecycleError::Backend(e.to_string()))?;

        let rtype = updated_env.resource_type.clone();
        let action = if rtype == "MedicationRequest" {
            "CLINICIAN_MEDICATION_STATUS_UPDATED"
        } else {
            "CLINICIAN_MED_STATEMENT_RECONCILED"
        };
        let written_ref = format!("{}/{}#{}", rtype, med_resource_id, new_version_id);
        let audit_id = append_audit_locked(
            &tx,
            store.audit_hmac_key(),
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

    // ========================================================================
    // Pillar 2 — Clinic Scheduling (`appointments`, Overlap Guard, `start-visit`)
    // ========================================================================

    #[allow(clippy::too_many_arguments)]
    fn decrypt_appointment_row(
        conn: &DbConn<'_>,
        kp: &dyn KeyProvider,
        appt_id: &str,
        pid: &str,
        clin_id: &str,
        fac_id: &str,
        enc_payload: &str,
        include_clinical_reason: bool,
    ) -> Result<AppointmentRecord, DbErr> {
        let dek = fetch_patient_dek(conn, kp, pid)?
            .ok_or_else(|| DbErr::backend(format!("Missing DEK for appointment {}", appt_id)))?;
        let aad = format!("{}|Appointment|{}|{}|{}", pid, appt_id, clin_id, fac_id);
        let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, enc_payload)
            .map_err(DbErr::backend)?;
        let mut rec: AppointmentRecord = serde_json::from_str(&plain_s).map_err(be)?;
        // R2-P1-7: Always resolve human patient_name dynamically from encrypted Patient vault.
        rec.patient_name =
            resolve_patient_display_name_locked(conn, kp, pid).unwrap_or_else(|| pid.to_string());
        if !include_clinical_reason {
            rec.reason = None;
            rec.notes = None;
        }
        Ok(rec)
    }

    fn resolve_clinician_display_locked(conn: &DbConn<'_>, clinician_id: &str) -> String {
        conn.query_row(
            "SELECT display_name FROM user_accounts WHERE user_id = ?1",
            params![clinician_id],
            |r| r.get::<_, String>(0),
        )
        .optional()
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| clinician_id.to_string())
    }

    fn check_slot_overlap_locked(
        conn: &DbConn<'_>,
        clinician_id: &str,
        patient_id: &str,
        start_us: i64,
        end_us: i64,
        exclude_appointment_id: Option<&str>,
    ) -> Result<(), DbErr> {
        let mut stmt = conn.prepare(
            "SELECT appointment_id, start_epoch_us, end_epoch_us
             FROM appointments
             WHERE (clinician_id = ?1 OR patient_id = ?2)
               AND status IN ('scheduled', 'checked_in', 'roomed', 'in_progress')
               AND start_epoch_us < ?3
               AND end_epoch_us > ?4
             ORDER BY appointment_id ASC",
        )?;
        let rows = stmt.query_map(params![clinician_id, patient_id, end_us, start_us], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for row in rows {
            let (existing_id, ex_start, ex_end) = row?;
            if exclude_appointment_id == Some(existing_id.as_str()) {
                continue;
            }
            if intervals_overlap(start_us, end_us, ex_start, ex_end) {
                return Err(DbErr::Store(StoreError::SlotConflict(
                    "slot_conflict".to_string(),
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn list_appointments(
        store: &dyn SqlStoreCore,
        facility_id: Option<&str>,
        clinician_id: Option<&str>,
        patient_id: Option<&str>,
        date_yyyy_mm_dd: Option<&str>,
        include_clinical_reason: bool,
    ) -> Result<Vec<AppointmentRecord>, StoreError> {
        let day_bounds: Option<(i64, i64)> =
            if let Some(d_str) = date_yyyy_mm_dd.map(str::trim).filter(|s| !s.is_empty()) {
                let d = NaiveDate::parse_from_str(d_str, "%Y-%m-%d").map_err(|_| {
                    StoreError::InvalidInput("date must be formatted YYYY-MM-DD".to_string())
                })?;
                let start_dt = d
                    .and_hms_opt(0, 0, 0)
                    .ok_or_else(|| StoreError::InvalidInput("invalid date".to_string()))?
                    .and_utc();
                let end_dt = start_dt + chrono::Duration::days(1);
                Some((epoch_micros(start_dt), epoch_micros(end_dt)))
            } else {
                None
            };

        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT a.appointment_id, a.patient_id, a.clinician_id, a.facility_id,
                        a.start_epoch_us, a.encrypted_payload, k.shredded_at
                 FROM appointments a
                 LEFT JOIN patient_keys k ON k.patient_id = a.patient_id
                 WHERE (?1 IS NULL OR a.facility_id = ?1)
                   AND (?2 IS NULL OR a.clinician_id = ?2)
                   AND (?3 IS NULL OR a.patient_id = ?3)
                 ORDER BY a.start_epoch_us ASC, a.appointment_id ASC",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![facility_id, clinician_id, patient_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, i64>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, Option<String>>(6)?,
                ))
            })
            .map_err(be)?;

        let mut out = Vec::new();
        for row in rows {
            let (aid, pid, cid, fid, start_us, enc_s, shredded) = row.map_err(be)?;
            if shredded.is_some() {
                continue;
            }
            if let Some((lo, hi)) = day_bounds
                && !(start_us >= lo && start_us < hi)
            {
                continue;
            }
            let rec = decrypt_appointment_row(
                &conn,
                kp.as_ref(),
                &aid,
                &pid,
                &cid,
                &fid,
                &enc_s,
                include_clinical_reason,
            )
            .map_err(be)?;
            out.push(rec);
        }
        Ok(out)
    }

    pub(crate) fn get_appointment(
        store: &dyn SqlStoreCore,
        appointment_id: &str,
        include_clinical_reason: bool,
    ) -> Result<Option<AppointmentRecord>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let row: Option<(String, String, String, String, Option<String>)> = conn
            .query_row(
                "SELECT a.patient_id, a.clinician_id, a.facility_id, a.encrypted_payload, k.shredded_at
                 FROM appointments a
                 LEFT JOIN patient_keys k ON k.patient_id = a.patient_id
                 WHERE a.appointment_id = ?1",
                params![appointment_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(be)?;
        let Some((pid, cid, fid, enc_s, shredded)) = row else {
            return Ok(None);
        };
        if shredded.is_some() {
            return Err(StoreError::VaultShredded(pid));
        }
        let rec = decrypt_appointment_row(
            &conn,
            kp.as_ref(),
            appointment_id,
            &pid,
            &cid,
            &fid,
            &enc_s,
            include_clinical_reason,
        )
        .map_err(be)?;
        Ok(Some(rec))
    }

    fn write_appointment_row_locked(
        conn: &DbConn<'_>,
        dek: &[u8; 32],
        appt: &AppointmentRecord,
    ) -> Result<(), DbErr> {
        let mut storage_copy = appt.clone();
        // R2-P1-7: Strip denormalized patient_name before serializing; resolved from vault on read.
        storage_copy.patient_name.clear();
        let aad = storage_copy.aead_aad();
        let plain_s = serde_json::to_string(&storage_copy).map_err(be)?;
        let enc_s =
            EnvelopeCipher::encrypt_resource_json(dek, &aad, &plain_s).map_err(DbErr::backend)?;
        conn.execute(
            "INSERT INTO appointments (
                appointment_id, patient_id, clinician_id, facility_id,
                start_at, end_at, start_epoch_us, end_epoch_us, duration_minutes,
                status, is_part2_service, encounter_id, created_at, updated_at, encrypted_payload
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT (appointment_id) DO UPDATE SET
                status = excluded.status,
                encounter_id = excluded.encounter_id,
                updated_at = excluded.updated_at,
                encrypted_payload = excluded.encrypted_payload",
            params![
                appt.appointment_id,
                appt.patient_id,
                appt.clinician_id,
                appt.facility_id,
                fmt_utc_micros(appt.start_at),
                fmt_utc_micros(appt.end_at),
                epoch_micros(appt.start_at),
                epoch_micros(appt.end_at),
                appt.duration_minutes,
                appt.status.as_str(),
                i64::from(appt.is_part2_service),
                appt.encounter_id,
                fmt_utc_micros(appt.created_at),
                fmt_utc_micros(appt.updated_at),
                enc_s,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn upsert_appointment_seed(
        store: &dyn SqlStoreCore,
        appt: &AppointmentRecord,
    ) -> Result<(), StoreError> {
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM appointments WHERE appointment_id = ?1)",
                params![appt.appointment_id],
                |r| r.get(0),
            )?;
            if exists {
                return Ok(());
            }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let dek = get_or_create_patient_dek(&tx, kp.as_ref(), &appt.patient_id)?;
            tx.advisory_lock(LockNs::Schedule, &appt.clinician_id)?;
            write_appointment_row_locked(&tx, &dek, appt)?;
            tx.execute(
                "INSERT INTO patient_facility_links (patient_id, facility_id)
                 VALUES (?1, ?2)
                 ON CONFLICT (patient_id, facility_id) DO NOTHING",
                params![appt.patient_id, appt.facility_id],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn create_appointment(
        store: &dyn SqlStoreCore,
        req: &CreateAppointmentRequest,
        actor_id: &str,
        idempotency_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(AppointmentRecord, bool), StoreError> {
        reject_nul("patient_id", &req.patient_id)?;
        reject_nul("appointment_type", &req.appointment_type)?;
        if let Some(r) = &req.reason {
            reject_nul("reason", r)?;
        }
        if let Some(n) = &req.notes {
            reject_nul("notes", n)?;
        }
        if !(APPOINTMENT_MIN_DURATION_MINUTES..=APPOINTMENT_MAX_DURATION_MINUTES)
            .contains(&req.duration_minutes)
        {
            return Err(StoreError::InvalidInput(format!(
                "duration_minutes must be between {} and {}",
                APPOINTMENT_MIN_DURATION_MINUTES, APPOINTMENT_MAX_DURATION_MINUTES
            )));
        }
        if req.appointment_type.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "appointment_type is required".to_string(),
            ));
        }
        let clin_id = if req.clinician_id.trim().is_empty() {
            actor_id.to_string()
        } else {
            req.clinician_id.trim().to_string()
        };
        let fac_id = if req.facility_id.trim().is_empty() {
            "fac-main".to_string()
        } else {
            req.facility_id.trim().to_string()
        };
        let idemp = deterministic_idemp_suffix(actor_id, "create_appointment", idempotency_key)?;
        let appointment_id = format!("appt-{}", idemp);
        let status = req.status.unwrap_or(AppointmentStatus::Scheduled);
        let end_at = req.start_at + chrono::Duration::minutes(req.duration_minutes);
        let start_us = epoch_micros(req.start_at);
        let end_us = epoch_micros(end_at);

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Fixed lock order: 6 -> 2 (patient) -> 3 (clinician schedule) -> 1 (audit)
            tx.advisory_lock(LockNs::KekShared, "active_kek")?;
            tx.advisory_lock(LockNs::Patient, req.patient_id.trim())?;
            tx.advisory_lock(LockNs::Schedule, &clin_id)?;
            assert_patient_active_locked(&tx, req.patient_id.trim())?;

            let existing_row: Option<(String, String, String, String)> = tx
                .query_row(
                    "SELECT patient_id, clinician_id, facility_id, encrypted_payload
                     FROM appointments WHERE appointment_id = ?1",
                    params![appointment_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            if let Some((pid, cid, fid, enc_s)) = existing_row {
                let rec = decrypt_appointment_row(
                    &tx,
                    kp.as_ref(),
                    &appointment_id,
                    &pid,
                    &cid,
                    &fid,
                    &enc_s,
                    true,
                )?;
                tx.commit()?;
                return Ok((rec, false));
            }

            let pat_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![req.patient_id.trim()],
                |r| r.get(0),
            )?;
            if !pat_exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    req.patient_id.trim().to_string(),
                )));
            }

            if status.blocks_slot() {
                check_slot_overlap_locked(
                    &tx,
                    &clin_id,
                    req.patient_id.trim(),
                    start_us,
                    end_us,
                    None,
                )?;
            }

            let dek = fetch_patient_dek(&tx, kp.as_ref(), req.patient_id.trim())?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(req.patient_id.clone())))?;
            let patient_name =
                resolve_patient_display_name_locked(&tx, kp.as_ref(), req.patient_id.trim())
                    .unwrap_or_else(|| req.patient_id.trim().to_string());
            let clinician_name = resolve_clinician_display_locked(&tx, &clin_id);

            let rec = AppointmentRecord {
                appointment_id: appointment_id.clone(),
                patient_id: req.patient_id.trim().to_string(),
                patient_name,
                clinician_id: clin_id.clone(),
                clinician_name,
                facility_id: fac_id.clone(),
                start_at: req.start_at,
                end_at,
                duration_minutes: req.duration_minutes,
                status,
                appointment_type: req.appointment_type.trim().to_string(),
                reason: req
                    .reason
                    .as_ref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                notes: req
                    .notes
                    .as_ref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                is_part2_service: req.is_part2_service,
                encounter_id: None,
                created_at: now,
                updated_at: now,
            };

            write_appointment_row_locked(&tx, &dek, &rec)?;
            tx.execute(
                "INSERT INTO patient_facility_links (patient_id, facility_id)
                 VALUES (?1, ?2)
                 ON CONFLICT (patient_id, facility_id) DO NOTHING",
                params![rec.patient_id, rec.facility_id],
            )?;

            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                &rec.patient_id,
                "staff",
                actor_id,
                "APPOINTMENT_SCHEDULED",
                vec![format!("Appointment/{}", rec.appointment_id)],
                &sha256_hex(
                    format!(
                        "{}|{}|{}|{}",
                        rec.appointment_id,
                        rec.facility_id,
                        rec.status.as_str(),
                        start_us
                    )
                    .as_bytes(),
                ),
                now,
            )?;

            tx.commit()?;
            Ok((rec, true))
        })
    }

    pub(crate) fn request_patient_appointment(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        req: &PatientAppointmentRequest,
        now: DateTime<Utc>,
    ) -> Result<AppointmentRecord, StoreError> {
        let duration = req.duration_minutes.unwrap_or(30);
        if !(APPOINTMENT_MIN_DURATION_MINUTES..=APPOINTMENT_MAX_DURATION_MINUTES)
            .contains(&duration)
        {
            return Err(StoreError::InvalidInput(format!(
                "duration_minutes must be between {} and {}",
                APPOINTMENT_MIN_DURATION_MINUTES, APPOINTMENT_MAX_DURATION_MINUTES
            )));
        }
        if let Some(r) = &req.reason {
            reject_nul("reason", r)?;
        }
        let clin_id = req
            .clinician_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("clinician-demo-1")
            .to_string();
        let fac_id = req
            .facility_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("fac-main")
            .to_string();
        let appt_type = req
            .appointment_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("follow_up")
            .to_string();

        let today_prefix = format!("{}%", day_truncate(now));

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let pat_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![patient_id],
                |r| r.get(0),
            )?;
            if !pat_exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            }

            let count_sql = tx.pick(
                "SELECT COUNT(*) FROM appointments WHERE patient_id = ?1 AND status = 'requested' AND created_at LIKE ?2",
                "SELECT COUNT(*)::BIGINT FROM appointments WHERE patient_id = ?1 AND status = 'requested' AND created_at LIKE ?2",
            );
            let open_today: usize =
                tx.query_row(count_sql, params![patient_id, today_prefix], |r| r.get(0))?;
            if open_today >= PATIENT_OPEN_REQUESTS_PER_DAY_LIMIT {
                return Err(DbErr::Store(StoreError::InvalidInput(
                    "Daily limit of 5 open patient appointment requests exceeded".to_string(),
                )));
            }

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;
            let patient_name = resolve_patient_display_name_locked(&tx, kp.as_ref(), patient_id)
                .unwrap_or_else(|| patient_id.to_string());
            let clinician_name = resolve_clinician_display_locked(&tx, &clin_id);

            let appointment_id = format!("appt-req-{}", &Uuid::new_v4().simple().to_string()[..16]);
            let end_at = req.preferred_start_at + chrono::Duration::minutes(duration);
            let rec = AppointmentRecord {
                appointment_id: appointment_id.clone(),
                patient_id: patient_id.to_string(),
                patient_name,
                clinician_id: clin_id.clone(),
                clinician_name,
                facility_id: fac_id.clone(),
                start_at: req.preferred_start_at,
                end_at,
                duration_minutes: duration,
                status: AppointmentStatus::Requested,
                appointment_type: appt_type.clone(),
                reason: req
                    .reason
                    .as_ref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                notes: None,
                is_part2_service: false,
                encounter_id: None,
                created_at: now,
                updated_at: now,
            };

            write_appointment_row_locked(&tx, &dek, &rec)?;
            tx.execute(
                "INSERT INTO patient_facility_links (patient_id, facility_id)
                 VALUES (?1, ?2)
                 ON CONFLICT (patient_id, facility_id) DO NOTHING",
                params![rec.patient_id, rec.facility_id],
            )?;
            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                "patient",
                patient_id,
                "PATIENT_APPOINTMENT_REQUESTED",
                vec![format!("Appointment/{}", rec.appointment_id)],
                &sha256_hex(rec.appointment_id.as_bytes()),
                now,
            )?;
            tx.commit()?;
            Ok(rec)
        })
    }

    pub(crate) fn update_appointment_status(
        store: &dyn SqlStoreCore,
        appointment_id: &str,
        new_status: AppointmentStatus,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<AppointmentRecord, StoreError> {
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let meta: Option<(String, String, String, String)> = tx
                .query_row(
                    "SELECT patient_id, clinician_id, facility_id, encrypted_payload
                     FROM appointments WHERE appointment_id = ?1",
                    params![appointment_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((pid, cid, fid, enc_s)) = meta else {
                return Err(DbErr::Store(StoreError::InvalidInput(format!(
                    "Appointment '{}' not found",
                    appointment_id
                ))));
            };

            tx.advisory_lock(LockNs::Patient, &pid)?;
            tx.advisory_lock(LockNs::Schedule, &cid)?;
            assert_patient_active_locked(&tx, &pid)?;

            let mut appt = decrypt_appointment_row(
                &tx,
                kp.as_ref(),
                appointment_id,
                &pid,
                &cid,
                &fid,
                &enc_s,
                true,
            )?;
            if appt.status == AppointmentStatus::Completed {
                return Err(DbErr::Store(StoreError::InvalidInput(
                    "Completed appointment is terminal and cannot transition".to_string(),
                )));
            }

            if new_status.blocks_slot() {
                check_slot_overlap_locked(
                    &tx,
                    &appt.clinician_id,
                    &appt.patient_id,
                    epoch_micros(appt.start_at),
                    epoch_micros(appt.end_at),
                    Some(appointment_id),
                )?;
            }

            let dek = fetch_patient_dek(&tx, kp.as_ref(), &pid)?
                .ok_or_else(|| DbErr::backend("Missing patient DEK for appointment update"))?;
            appt.status = new_status;
            appt.updated_at = now;
            write_appointment_row_locked(&tx, &dek, &appt)?;

            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                &pid,
                "staff",
                actor_id,
                "APPOINTMENT_STATUS_UPDATED",
                vec![format!("Appointment/{}", appointment_id)],
                &sha256_hex(format!("{}|{}", appointment_id, new_status.as_str()).as_bytes()),
                now,
            )?;

            tx.commit()?;
            Ok(appt)
        })
    }

    pub(crate) fn start_appointment_visit(
        store: &dyn SqlStoreCore,
        appointment_id: &str,
        actor_id: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<StartVisitResponse, StoreError> {
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let meta: Option<(String, String, String, String)> = tx
                .query_row(
                    "SELECT patient_id, clinician_id, facility_id, encrypted_payload
                     FROM appointments WHERE appointment_id = ?1",
                    params![appointment_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;
            let Some((pid, cid, fid, enc_s)) = meta else {
                return Err(DbErr::Store(StoreError::InvalidInput(format!(
                    "Appointment '{}' not found",
                    appointment_id
                ))));
            };

            tx.advisory_lock(LockNs::Patient, &pid)?;
            tx.advisory_lock(LockNs::Schedule, &cid)?;
            assert_patient_active_locked(&tx, &pid)?;

            let mut appt = decrypt_appointment_row(
                &tx,
                kp.as_ref(),
                appointment_id,
                &pid,
                &cid,
                &fid,
                &enc_s,
                true,
            )?;
            if let Some(existing_enc_id) = appt.encounter_id.clone() {
                tx.commit()?;
                return Ok(StartVisitResponse {
                    appointment: appt,
                    encounter_id: existing_enc_id,
                    created: false,
                });
            }
            if matches!(
                appt.status,
                AppointmentStatus::Cancelled
                    | AppointmentStatus::NoShow
                    | AppointmentStatus::Completed
            ) {
                return Err(DbErr::Store(StoreError::InvalidInput(format!(
                    "Cannot start visit from terminal appointment status '{}'",
                    appt.status.as_str()
                ))));
            }

            check_slot_overlap_locked(
                &tx,
                &appt.clinician_id,
                &appt.patient_id,
                epoch_micros(appt.start_at),
                epoch_micros(appt.end_at),
                Some(appointment_id),
            )?;

            let dek = fetch_patient_dek(&tx, kp.as_ref(), &pid)?
                .ok_or_else(|| DbErr::backend("Missing patient DEK for start-visit"))?;
            let enc_id = format!("enc-visit-{}", appointment_id);
            let reason_text = appt
                .reason
                .clone()
                .unwrap_or_else(|| format!("{} outpatient visit", appt.appointment_type));
            let mut enc_json = json!({
                "resourceType": "Encounter",
                "id": enc_id,
                "status": "in-progress",
                "class": {
                    "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode",
                    "code": "AMB",
                    "display": "ambulatory"
                },
                "type": [{
                    "coding": [{
                        "system": "http://snomed.info/sct",
                        "code": "185349003",
                        "display": "Encounter for check up"
                    }],
                    "text": appt.appointment_type
                }],
                "subject": { "reference": format!("Patient/{}", pid) },
                "period": { "start": fmt_utc_micros(now) },
                "reasonCode": [{ "text": reason_text }]
            });
            if appt.is_part2_service
                && let Some(obj) = enc_json.as_object_mut()
            {
                obj.insert(
                    "meta".to_string(),
                    json!({
                        "security": [{
                            "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode",
                            "code": "ETH"
                        }]
                    }),
                );
            }
            let mut enc_env = StoredResourceEnvelope::new(
                &pid,
                "nextehr-clinic-schedule",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now),
                enc_json,
            )
            .map_err(DbErr::backend)?;
            if appt.is_part2_service {
                enc_env.is_part2_protected = true;
                if !enc_env
                    .sensitivity_tags
                    .contains(&SensitivityTag::SubstanceUsePart2)
                {
                    enc_env
                        .sensitivity_tags
                        .push(SensitivityTag::SubstanceUsePart2);
                }
            }
            upsert_envelope_locked(&tx, &dek, &enc_env, lexicon)?;

            appt.status = AppointmentStatus::InProgress;
            appt.encounter_id = Some(enc_id.clone());
            appt.updated_at = now;
            write_appointment_row_locked(&tx, &dek, &appt)?;

            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                &pid,
                "staff",
                actor_id,
                "APPOINTMENT_VISIT_STARTED",
                vec![
                    format!("Appointment/{}", appointment_id),
                    format!("Encounter/{}", enc_id),
                ],
                &enc_env.content_sha256,
                now,
            )?;

            tx.commit()?;
            Ok(StartVisitResponse {
                appointment: appt,
                encounter_id: enc_id,
                created: true,
            })
        })
    }

    // ========================================================================
    // Pillar 3 — Registration, USCDI `PATCH` (`412`), Coverage & Family History
    // ========================================================================

    fn write_coverage_row_locked(
        conn: &DbConn<'_>,
        dek: &[u8; 32],
        cov: &CoverageRecord,
    ) -> Result<(), DbErr> {
        let aad = cov.aead_aad();
        let plain_s = serde_json::to_string(cov).map_err(be)?;
        let enc_s =
            EnvelopeCipher::encrypt_resource_json(dek, &aad, &plain_s).map_err(DbErr::backend)?;
        conn.execute(
            "INSERT INTO coverages (
                coverage_id, patient_id, priority_order, status, created_at, updated_at, encrypted_payload
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT (coverage_id) DO UPDATE SET
                priority_order = excluded.priority_order,
                status = excluded.status,
                updated_at = excluded.updated_at,
                encrypted_payload = excluded.encrypted_payload",
            params![
                cov.coverage_id,
                cov.patient_id,
                i64::from(cov.priority_order),
                cov.status,
                fmt_utc_micros(cov.created_at),
                fmt_utc_micros(cov.updated_at),
                enc_s,
            ],
        )?;
        Ok(())
    }

    fn build_registered_patient_json(
        patient_id: &str,
        mrn: &str,
        req: &RegisterPatientRequest,
    ) -> Value {
        let full_name = format!("{} {}", req.given_name.trim(), req.family_name.trim());
        let mut telecom = Vec::new();
        if let Some(ph) = req
            .phone
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            telecom.push(json!({ "system": "phone", "use": "mobile", "value": ph }));
        }
        if let Some(em) = req
            .email
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            telecom.push(json!({ "system": "email", "value": em }));
        }
        let mut exts = Vec::new();
        if let Some(cs) = req
            .code_status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            exts.push(json!({
                "url": "https://nextehr.org/fhir/StructureDefinition/code-status",
                "valueString": cs
            }));
        }
        if let Some(race) = req
            .race_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            exts.push(json!({
                "url": US_CORE_RACE_EXTENSION_URL,
                "extension": [{ "url": "text", "valueString": race }]
            }));
        }
        if let Some(eth) = req
            .ethnicity_text
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            exts.push(json!({
                "url": US_CORE_ETHNICITY_EXTENSION_URL,
                "extension": [{ "url": "text", "valueString": eth }]
            }));
        }

        let mut pat = json!({
            "resourceType": "Patient",
            "id": patient_id,
            "meta": { "versionId": "v1" },
            "identifier": [mrn_identifier_json(mrn)],
            "name": [{
                "use": "official",
                "text": full_name,
                "family": req.family_name.trim(),
                "given": [req.given_name.trim()]
            }],
            "gender": req.gender.trim(),
            "birthDate": req.birth_date.trim(),
        });
        if let Some(obj) = pat.as_object_mut() {
            if !telecom.is_empty() {
                obj.insert("telecom".to_string(), Value::Array(telecom));
            }
            if req
                .address_line
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty())
                || req.city.as_deref().is_some_and(|s| !s.trim().is_empty())
            {
                obj.insert(
                    "address".to_string(),
                    json!([{
                        "use": "home",
                        "line": [req.address_line.as_deref().unwrap_or("").trim()],
                        "city": req.city.as_deref().unwrap_or("").trim(),
                        "state": req.state.as_deref().unwrap_or("").trim(),
                        "postalCode": req.postal_code.as_deref().unwrap_or("").trim()
                    }]),
                );
            }
            if let Some(lang) = req
                .preferred_language
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                obj.insert(
                    "communication".to_string(),
                    json!([{
                        "language": { "text": lang },
                        "preferred": true
                    }]),
                );
            }
            if !exts.is_empty() {
                obj.insert("extension".to_string(), Value::Array(exts));
            }
        }
        pat
    }

    pub(crate) fn register_patient(
        store: &dyn SqlStoreCore,
        req: &RegisterPatientRequest,
        active_facility_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<(RegisterPatientResponse, bool), StoreError> {
        reject_nul("given_name", &req.given_name)?;
        reject_nul("family_name", &req.family_name)?;
        reject_nul("birth_date", &req.birth_date)?;
        if let Some(m) = &req.mrn {
            reject_nul("mrn", m)?;
        }
        req.validate(now.date_naive())
            .map_err(StoreError::InvalidInput)?;

        let idemp = deterministic_idemp_suffix(actor_id, "register_patient", idempotency_key)?;
        let patient_id = format!("patient-{}", idemp);
        let mrn = req
            .mrn
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("MRN-{}", idemp[..8].to_ascii_uppercase()));
        let fac_id = if active_facility_id.trim().is_empty() {
            "fac-main"
        } else {
            active_facility_id.trim()
        };

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::KekShared, "active_kek")?;
            tx.advisory_lock(LockNs::Patient, &patient_id)?;
            assert_patient_active_locked(&tx, &patient_id)?;

            let already_exists: Option<String> = tx
                .query_row(
                    "SELECT version_id FROM fhir_resources
                     WHERE patient_id = ?1 AND resource_type = 'Patient' AND resource_id = ?1",
                    params![patient_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(ver) = already_exists {
                let cov_id: Option<String> = tx
                    .query_row(
                        "SELECT coverage_id FROM coverages WHERE patient_id = ?1 ORDER BY priority_order ASC, coverage_id ASC LIMIT 1",
                        params![patient_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                let smk_id = format!("obs-smoking-{}", idemp);
                let has_smk: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Observation' AND resource_id = ?2)",
                    params![patient_id, smk_id],
                    |r| r.get(0),
                )?;
                let has_portal: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM user_accounts WHERE user_id = ?1 AND role = 'patient')",
                    params![patient_id],
                    |r| r.get(0),
                )?;
                let prev_aud: String = tx
                    .query_row(
                        "SELECT audit_id FROM audit_events WHERE patient_id = ?1 AND action = 'PATIENT_REGISTERED' ORDER BY seq_id DESC LIMIT 1",
                        params![patient_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .unwrap_or_else(|| "aud-idempotent".to_string());
                tx.commit()?;
                return Ok((
                    RegisterPatientResponse {
                        patient_id: patient_id.clone(),
                        mrn: mrn.clone(),
                        patient_version_id: ver,
                        coverage_id: cov_id,
                        smoking_observation_id: has_smk.then_some(smk_id),
                        portal_login_created: has_portal,
                        audit_id: prev_aud,
                    },
                    false,
                ));
            }

            let dek = get_or_create_patient_dek(&tx, kp.as_ref(), &patient_id)?;
            let pat_json = build_registered_patient_json(&patient_id, &mrn, req);
            let pat_env = StoredResourceEnvelope::new(
                &patient_id,
                "nextehr-registration",
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(now),
                pat_json,
            )
            .map_err(DbErr::backend)?;
            upsert_envelope_locked(&tx, &dek, &pat_env, lexicon)?;

            tx.execute(
                "INSERT INTO patient_facility_links (patient_id, facility_id)
                 VALUES (?1, ?2)
                 ON CONFLICT (patient_id, facility_id) DO NOTHING",
                params![patient_id, fac_id],
            )?;

            let mut refs = vec![format!("Patient/{}", patient_id)];

            let smoking_observation_id = if let Some(snomed) = req
                .smoking_snomed_code
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let obs_id = format!("obs-smoking-{}", idemp);
                let obs_json = smoking_observation_json(&obs_id, &patient_id, snomed, now)
                    .ok_or_else(|| {
                        DbErr::Store(StoreError::InvalidInput(
                            "Invalid smoking_snomed_code".to_string(),
                        ))
                    })?;
                let obs_env = StoredResourceEnvelope::new(
                    &patient_id,
                    "nextehr-registration",
                    TrustTier::ClinicianVerifiedEhr,
                    "v1",
                    now,
                    Some(now),
                    obs_json,
                )
                .map_err(DbErr::backend)?;
                upsert_envelope_locked(&tx, &dek, &obs_env, lexicon)?;
                refs.push(format!("Observation/{}", obs_id));
                Some(obs_id)
            } else {
                None
            };

            let coverage_id = if let Some(cov_in) = &req.initial_coverage {
                let cid = format!("cov-init-{}", idemp);
                let cov = CoverageRecord {
                    coverage_id: cid.clone(),
                    patient_id: patient_id.clone(),
                    priority_order: cov_in.priority_order,
                    status: "active".to_string(),
                    payer_id: cov_in.payer_id.trim().to_string(),
                    payer_name: cov_in.payer_name.trim().to_string(),
                    plan_name: cov_in.plan_name.trim().to_string(),
                    member_id: cov_in.member_id.trim().to_string(),
                    group_number: cov_in
                        .group_number
                        .as_ref()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty()),
                    subscriber_name: cov_in.subscriber_name.trim().to_string(),
                    subscriber_relationship: cov_in.subscriber_relationship.trim().to_string(),
                    copay_cents: cov_in.copay_cents,
                    created_at: now,
                    updated_at: now,
                };
                write_coverage_row_locked(&tx, &dek, &cov)?;
                refs.push(format!("Coverage/{}", cid));
                Some(cid)
            } else {
                None
            };

            let portal_login_created = if let Some(pin) = req
                .portal_passcode
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                reject_nul("portal_passcode", pin)?;
                let salt = Uuid::new_v4().simple().to_string();
                let digest = derive_passcode_hash(&salt, pin);
                // R2-P1-7: Store empty string in `user_accounts.display_name` for patients!
                tx.execute(
                    "INSERT INTO user_accounts (
                        user_id, role, display_name, npi, passcode_salt, passcode_sha256, created_at
                     ) VALUES (?1, 'patient', '', NULL, ?2, ?3, ?4)
                     ON CONFLICT (user_id) DO UPDATE SET
                        passcode_salt = excluded.passcode_salt,
                        passcode_sha256 = excluded.passcode_sha256",
                    params![patient_id, salt, digest, fmt_utc_micros(now)],
                )?;
                true
            } else {
                false
            };

            let audit_id = append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                &patient_id,
                "staff",
                actor_id,
                "PATIENT_REGISTERED",
                refs,
                &pat_env.content_sha256,
                now,
            )?;

            tx.commit()?;
            Ok((
                RegisterPatientResponse {
                    patient_id: patient_id.clone(),
                    mrn: mrn.clone(),
                    patient_version_id: "v1".to_string(),
                    coverage_id,
                    smoking_observation_id,
                    portal_login_created,
                    audit_id,
                },
                true,
            ))
        })
    }

    fn normalize_if_match(raw: &str) -> String {
        raw.trim()
            .trim_start_matches("W/")
            .trim_matches('"')
            .trim()
            .to_string()
    }

    pub(crate) fn patch_patient_demographics(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        patch: &DemographicsPatchRequest,
        if_match_version: Option<&str>,
        actor_id: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<CompiledDemographicsExt, StoreError> {
        let expected_ver = if_match_version
            .map(normalize_if_match)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                patch
                    .expected_version_id
                    .as_deref()
                    .map(normalize_if_match)
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| {
                StoreError::InvalidInput(
                    "expected_version_id or If-Match header is required for demographics PATCH"
                        .to_string(),
                )
            })?;

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let envs = fetch_envelopes_locked(&tx, kp.as_ref(), patient_id)?;
            let Some(pat_env) = envs.iter().find(|e| e.resource_type == "Patient") else {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            };
            if pat_env.version_id != expected_ver {
                return Err(DbErr::Store(StoreError::PreconditionFailed(format!(
                    "stale Patient version: expected '{}', current is '{}'",
                    expected_ver, pat_env.version_id
                ))));
            }

            let next_ver = pat_env
                .version_id
                .strip_prefix('v')
                .and_then(|n| n.parse::<u32>().ok())
                .map(|n| format!("v{}", n + 1))
                .unwrap_or_else(|| format!("{}-next", pat_env.version_id));

            let mut updated_json = pat_env.raw_json.clone();
            apply_demographics_patch(&mut updated_json, patch);
            if let Some(obj) = updated_json.as_object_mut() {
                let meta = obj.entry("meta").or_insert_with(|| json!({}));
                if let Some(m) = meta.as_object_mut() {
                    m.insert("versionId".to_string(), json!(next_ver));
                }
            }

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;
            let new_env = StoredResourceEnvelope::new(
                patient_id,
                "nextehr-demographics",
                TrustTier::ClinicianVerifiedEhr,
                &next_ver,
                now,
                Some(now),
                updated_json,
            )
            .map_err(DbErr::backend)?;
            upsert_envelope_locked(&tx, &dek, &new_env, lexicon)?;

            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                "staff",
                actor_id,
                "PATIENT_DEMOGRAPHICS_UPDATED",
                vec![format!("Patient/{}#{}", patient_id, next_ver)],
                &new_env.content_sha256,
                now,
            )?;

            let all_envs = fetch_envelopes_locked(&tx, kp.as_ref(), patient_id)?;
            let snap = authorize_snapshot(
                patient_id,
                ActorRole::Clinician {
                    clinician_id: actor_id.to_string(),
                    display_name: actor_id.to_string(),
                },
                &PolicyMode::FullClinician,
                all_envs,
                lexicon,
                now,
            )
            .map_err(|e| DbErr::backend(e.to_string()))?;
            let compiled = compile_chart(&snap, lexicon, now);
            tx.commit()?;
            Ok(compiled.demographics.unwrap_or(CompiledDemographicsExt {
                patient_version_id: next_ver,
                ..Default::default()
            }))
        })
    }

    pub(crate) fn list_coverages(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<CoverageRecord>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        assert_patient_active_locked(&conn, patient_id).map_err(be)?;
        let dek_opt = fetch_patient_dek(&conn, kp.as_ref(), patient_id).map_err(be)?;
        let mut stmt = conn
            .prepare(
                "SELECT coverage_id, encrypted_payload
                 FROM coverages
                 WHERE patient_id = ?1
                 ORDER BY priority_order ASC, coverage_id ASC",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![patient_id], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(be)?;

        let mut out = Vec::new();
        for row in rows {
            let (cid, enc_s) = row.map_err(be)?;
            let Some(ref dek) = dek_opt else {
                return Err(StoreError::Backend(
                    "Missing patient DEK for coverages".to_string(),
                ));
            };
            let aad = format!("{}|Coverage|{}", patient_id, cid);
            let plain_s = EnvelopeCipher::decrypt_resource_json(dek, &aad, &enc_s)
                .map_err(StoreError::Backend)?;
            let cov: CoverageRecord = serde_json::from_str(&plain_s).map_err(be)?;
            out.push(cov);
        }
        Ok(out)
    }

    pub(crate) fn upsert_coverage_seed(
        store: &dyn SqlStoreCore,
        cov: &CoverageRecord,
    ) -> Result<(), StoreError> {
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM coverages WHERE coverage_id = ?1)",
                params![cov.coverage_id],
                |r| r.get(0),
            )?;
            if exists {
                return Ok(());
            }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let dek = get_or_create_patient_dek(&tx, kp.as_ref(), &cov.patient_id)?;
            write_coverage_row_locked(&tx, &dek, cov)?;
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn add_coverage(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        input: &CreateCoverageInput,
        actor_id: &str,
        idempotency_key: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<CoverageRecord, StoreError> {
        reject_nul("payer_id", &input.payer_id)?;
        reject_nul("member_id", &input.member_id)?;
        reject_nul("subscriber_name", &input.subscriber_name)?;
        input.validate().map_err(StoreError::InvalidInput)?;

        let cov_id = if let Some(ik) = idempotency_key.map(str::trim).filter(|s| !s.is_empty()) {
            format!(
                "cov-{}",
                deterministic_idemp_suffix(actor_id, "add_coverage", ik)?
            )
        } else {
            format!("cov-{}", &Uuid::new_v4().simple().to_string()[..16])
        };

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let pat_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![patient_id],
                |r| r.get(0),
            )?;
            if !pat_exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            }

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;

            if let Some(existing_enc) = tx
                .query_row(
                    "SELECT encrypted_payload FROM coverages WHERE coverage_id = ?1 AND patient_id = ?2",
                    params![cov_id, patient_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
            {
                let aad = format!("{}|Coverage|{}", patient_id, cov_id);
                let plain = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &existing_enc)
                    .map_err(DbErr::backend)?;
                let cov: CoverageRecord = serde_json::from_str(&plain).map_err(be)?;
                tx.commit()?;
                return Ok(cov);
            }

            let cov = CoverageRecord {
                coverage_id: cov_id.clone(),
                patient_id: patient_id.to_string(),
                priority_order: input.priority_order,
                status: "active".to_string(),
                payer_id: input.payer_id.trim().to_string(),
                payer_name: input.payer_name.trim().to_string(),
                plan_name: input.plan_name.trim().to_string(),
                member_id: input.member_id.trim().to_string(),
                group_number: input
                    .group_number
                    .as_ref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                subscriber_name: input.subscriber_name.trim().to_string(),
                subscriber_relationship: input.subscriber_relationship.trim().to_string(),
                copay_cents: input.copay_cents,
                created_at: now,
                updated_at: now,
            };

            write_coverage_row_locked(&tx, &dek, &cov)?;
            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                "staff",
                actor_id,
                "COVERAGE_RECORDED",
                vec![format!("Coverage/{}", cov.coverage_id)],
                &sha256_hex(format!("{}|{}", cov.coverage_id, cov.priority_order).as_bytes()),
                now,
            )?;
            tx.commit()?;
            Ok(cov)
        })
    }

    pub(crate) fn add_family_history(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        req: &CreateFamilyHistoryRequest,
        actor_id: &str,
        idempotency_key: Option<&str>,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<StoredResourceEnvelope, StoreError> {
        reject_nul("relationship_code", &req.relationship_code)?;
        reject_nul("condition_display", &req.condition_display)?;
        if req.relationship_code.trim().is_empty() || req.condition_display.trim().is_empty() {
            return Err(StoreError::InvalidInput(
                "relationship_code and condition_display are required".to_string(),
            ));
        }
        let fmh_id = if let Some(ik) = idempotency_key.map(str::trim).filter(|s| !s.is_empty()) {
            format!(
                "fmh-{}",
                deterministic_idemp_suffix(actor_id, "add_fmh", ik)?
            )
        } else {
            format!("fmh-{}", &Uuid::new_v4().simple().to_string()[..16])
        };

        let raw_json = family_member_history_json(&fmh_id, patient_id, req, now);
        let mut env = StoredResourceEnvelope::new(
            patient_id,
            "nextehr-family-history",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            raw_json,
        )
        .map_err(StoreError::Backend)?;
        let inferred = infer_effective_sensitivities(&env, lexicon);
        for t in inferred {
            if !env.sensitivity_tags.contains(&t) {
                env.sensitivity_tags.push(t);
            }
        }

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let pat_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![patient_id],
                |r| r.get(0),
            )?;
            if !pat_exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            }

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;
            upsert_envelope_locked(&tx, &dek, &env, lexicon)?;
            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                "clinician",
                actor_id,
                "FAMILY_HISTORY_RECORDED",
                vec![format!("FamilyMemberHistory/{}", fmh_id)],
                &env.content_sha256,
                now,
            )?;
            tx.commit()?;
            Ok(env.clone())
        })
    }

    // ========================================================================
    // Pillar 4/5 — General-Sensitivity Cohort Query (`P0-3`, `P1-1`, `R2-P1-9`)
    // ========================================================================

    fn normalize_code_system_filter(sys: &str) -> Vec<String> {
        let trimmed = sys.trim();
        match trimmed.to_ascii_lowercase().as_str() {
            "loinc" | "http://loinc.org" => {
                vec!["http://loinc.org".to_string(), "LOINC".to_string()]
            }
            "snomed" | "snomed-ct" | "http://snomed.info/sct" => {
                vec!["http://snomed.info/sct".to_string(), "SNOMED".to_string()]
            }
            "rxnorm" | "http://www.nlm.nih.gov/research/umls/rxnorm" => vec![
                "http://www.nlm.nih.gov/research/umls/rxnorm".to_string(),
                "RxNorm".to_string(),
            ],
            "icd10" | "icd-10" | "icd-10-cm" | "http://hl7.org/fhir/sid/icd-10-cm" => vec![
                "http://hl7.org/fhir/sid/icd-10-cm".to_string(),
                "http://hl7.org/fhir/sid/icd-10".to_string(),
                "ICD-10".to_string(),
            ],
            _ => vec![trimmed.to_string()],
        }
    }

    pub(crate) fn run_cohort_query(
        store: &dyn SqlStoreCore,
        req: &CohortQueryRequest,
        active_facility_id: &str,
        actor_id: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<CohortQueryResponse, StoreError> {
        let code_val = req.code_value.trim();
        if code_val.is_empty() {
            return Err(StoreError::InvalidInput(
                "code_value is required for cohort query".to_string(),
            ));
        }
        reject_nul("code_value", code_val)?;
        if req.comparator.is_some() != req.threshold_value.is_some() {
            return Err(StoreError::InvalidInput(
                "comparator and threshold_value must be provided together".to_string(),
            ));
        }

        // P0-3: Reject sensitive codes BEFORE touching `fhir_search_index` (422 with zero counts).
        if is_sensitive_cohort_code(req.code_system.as_deref(), code_val, lexicon) {
            return Err(StoreError::SensitiveCohortCode(
                COHORT_SENSITIVE_MESSAGE.to_string(),
            ));
        }

        let cutoff_epoch_us: Option<i64> = req.lookback_days.map(|days| {
            let cutoff_day = day_truncate(now - chrono::Duration::days(i64::from(days)));
            day_midnight_epoch_us(&cutoff_day)
        });
        let accepted_systems: Option<Vec<String>> = req
            .code_system
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_code_system_filter);
        let rtype_filter = req
            .resource_type
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let status_filter = req
            .status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase);

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            // R2-P1-9: Evaluate latest recorded entry per (patient_id, code_system, code_value)
            // within the caller's active facility across general-sensitivity rows ONLY.
            let mut stmt = tx.prepare(
                "SELECT patient_id, resource_type, resource_id, code_system, code_value,
                        numeric_val, unit, status, recorded_at, recorded_epoch_us
                 FROM (
                     SELECT i.patient_id, i.resource_type, i.resource_id, i.code_system, i.code_value,
                            i.numeric_val, i.unit, i.status, i.recorded_at, i.recorded_epoch_us,
                            ROW_NUMBER() OVER (
                                PARTITION BY i.patient_id, i.code_system, i.code_value
                                ORDER BY i.recorded_epoch_us DESC, i.resource_id ASC
                            ) AS rn
                     FROM fhir_search_index i
                     INNER JOIN patient_keys k ON k.patient_id = i.patient_id
                     INNER JOIN patient_facility_links pfl ON pfl.patient_id = i.patient_id
                     WHERE k.shredded_at IS NULL
                       AND pfl.facility_id = ?1
                       AND i.sensitivity_class = 'general'
                       AND i.code_value = ?2
                       AND (?3 IS NULL OR i.resource_type = ?3)
                 ) ranked
                 WHERE rn = 1
                 ORDER BY patient_id ASC, resource_id ASC",
            )?;
            let rows =
                stmt.query_map(params![active_facility_id, code_val, rtype_filter], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, String>(4)?,
                        r.get::<_, Option<f64>>(5)?,
                        r.get::<_, Option<String>>(6)?,
                        r.get::<_, String>(7)?,
                        r.get::<_, String>(8)?,
                        r.get::<_, i64>(9)?,
                    ))
                })?;

            let mut candidates = Vec::new();
            for row in rows {
                let (pid, rtype, rid, csys, cval, num_v, unit, st, rec_at, rec_us) = row?;
                if let Some(ref sys_list) = accepted_systems
                    && !sys_list.iter().any(|s| s.eq_ignore_ascii_case(&csys))
                {
                    continue;
                }
                if let Some(ref st_want) = status_filter
                    && !st.eq_ignore_ascii_case(st_want)
                {
                    continue;
                }
                if let Some(min_us) = cutoff_epoch_us
                    && rec_us < min_us
                {
                    continue;
                }
                if let (Some(comp), Some(thresh)) = (req.comparator, req.threshold_value) {
                    let Some(val) = num_v else {
                        continue;
                    };
                    if !comp.matches(val, thresh) {
                        continue;
                    }
                }
                candidates.push((pid, rtype, rid, csys, cval, num_v, unit, rec_at));
            }

            let mut matches = Vec::new();
            let mut withheld_count = 0usize;
            let mut seen_patients = BTreeSet::new();

            for (pid, rtype, rid, csys, cval, num_v, unit, rec_at) in candidates {
                if !seen_patients.insert(pid.clone()) {
                    continue;
                }
                let envs = fetch_envelopes_locked(&tx, kp.as_ref(), &pid)?;
                if req.require_active_grant {
                    let mut g_stmt = tx.prepare(
                        "SELECT grant_json FROM consent_grants
                         WHERE patient_id = ?1 AND revoked_at IS NULL
                         ORDER BY created_seq DESC, grant_id DESC",
                    )?;
                    let g_rows = g_stmt.query_map(params![pid], |r| r.get::<_, String>(0))?;
                    let mut authorized = false;
                    for gr in g_rows {
                        if let Ok(grant) = serde_json::from_str::<ConsentGrant>(&gr?)
                            && grant.is_active(now)
                            && let Ok(snap) = authorize_snapshot(
                                &pid,
                                ActorRole::ExternalMcpAgent {
                                    grant_id: grant.grant_id.clone(),
                                    client_name: grant.client_name.clone(),
                                },
                                &PolicyMode::ConsentFilteredGrant(grant),
                                envs.clone(),
                                lexicon,
                                now,
                            )
                            && snap
                                .envelopes()
                                .iter()
                                .any(|e| e.resource_type == rtype && e.resource_id == rid)
                        {
                            authorized = true;
                            break;
                        }
                    }
                    if !authorized {
                        withheld_count += 1;
                        continue;
                    }
                }

                let snap = authorize_snapshot(
                    &pid,
                    ActorRole::Clinician {
                        clinician_id: actor_id.to_string(),
                        display_name: actor_id.to_string(),
                    },
                    &PolicyMode::FullClinician,
                    envs,
                    lexicon,
                    now,
                )
                .map_err(|e| DbErr::backend(e.to_string()))?;
                let chart = compile_chart(&snap, lexicon, now);
                let display_name = if chart.safety_banner.patient_name.trim().is_empty() {
                    pid.clone()
                } else {
                    chart.safety_banner.patient_name.clone()
                };
                let biological_sex = chart.safety_banner.biological_sex.and_then(|s| {
                    serde_json::to_value(s)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_string))
                });
                matches.push(CohortPatientMatch {
                    patient_id: pid,
                    display_name,
                    age_years: chart.safety_banner.age_years,
                    biological_sex,
                    matched_resource_type: rtype,
                    matched_resource_id: rid,
                    code_system: csys,
                    code_value: cval,
                    latest_numeric_val: num_v,
                    unit,
                    recorded_at: rec_at,
                });
            }

            let purpose_str = match req.purpose_of_use {
                nextehr_core::ehr_v10::CohortPurposeOfUse::Treatment => "treatment",
                nextehr_core::ehr_v10::CohortPurposeOfUse::Operations => "operations",
            };
            let query_hash = sha256_hex(
                format!(
                    "cohort|{}|{}|{}|{}",
                    active_facility_id,
                    purpose_str,
                    code_val,
                    matches.len()
                )
                .as_bytes(),
            );
            let audit_id = append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                "SYSTEM",
                "clinician",
                actor_id,
                "CLINICIAN_COHORT_QUERY",
                vec![format!("Facility/{}", active_facility_id)],
                &query_hash,
                now,
            )?;

            // §3.2.4: Per-patient HIPAA disclosure accounting row visible in `/api/v1/patient/{id}/audit`.
            for m in &matches {
                append_audit_locked(
                    &tx,
                    store.audit_hmac_key(),
                    &m.patient_id,
                    "clinician",
                    actor_id,
                    "COHORT_RESULT_DISCLOSED",
                    vec![format!(
                        "{}/{}",
                        m.matched_resource_type, m.matched_resource_id
                    )],
                    &query_hash,
                    now,
                )?;
            }

            tx.commit()?;
            Ok(CohortQueryResponse {
                executed_at: now,
                db_engine: store.engine_label().to_string(),
                purpose_of_use: req.purpose_of_use,
                facility_id: active_facility_id.to_string(),
                total_matched: matches.len(),
                withheld_bucket: req
                    .require_active_grant
                    .then(|| withheld_bucket(withheld_count)),
                matches,
                audit_id,
            })
        })
    }

    // ========================================================================
    // Pillar 5 — Atomic UCUM External Results & Server-Escalate-Only Routing
    // ========================================================================

    pub(crate) fn record_external_result_with_routing(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        req: &RecordExternalResultRequest,
        actor_id: &str,
        idempotency_key: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<(ExternalResultResponse, bool), StoreError> {
        let loinc = req.loinc_code.trim();
        let display = req.display.trim();
        let source_lab = req.source_lab.trim();
        if loinc.is_empty() || display.is_empty() || source_lab.is_empty() {
            return Err(StoreError::InvalidInput(
                "loinc_code, display, and source_lab are required".to_string(),
            ));
        }
        reject_nul("loinc_code", loinc)?;
        reject_nul("display", display)?;
        reject_nul("source_lab", source_lab)?;
        if req.value.is_none()
            && req
                .value_text
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .is_empty()
        {
            return Err(StoreError::InvalidInput(
                "either numeric value or value_text is required".to_string(),
            ));
        }

        let eff_time = req.effective_time.unwrap_or(now);
        if eff_time > now + chrono::Duration::minutes(5) {
            return Err(StoreError::InvalidInput(
                "effective_time cannot be more than 5 minutes in the future".to_string(),
            ));
        }

        let analyte = lexicon.lookup_analyte(Some(loinc), display);
        let (normalized_value, normalized_unit): (Option<f64>, Option<String>) = if let Some(val) =
            req.value
        {
            if !val.is_finite() {
                return Err(StoreError::InvalidInput("value must be finite".to_string()));
            }
            let raw_unit = req.unit.as_deref().map(str::trim).unwrap_or_default();
            if let Some(a) = analyte {
                if raw_unit.is_empty() {
                    return Err(StoreError::InvalidInput(format!(
                        "unit is required for bounded analyte '{}' (canonical '{}')",
                        a.display, a.canonical_unit
                    )));
                }
                let (nv, nu) = lexicon.normalize_quantity(a, val, raw_unit).ok_or_else(|| {
                        StoreError::InvalidInput(format!(
                            "Unknown or unconvertible UCUM unit '{}' for {} (expected canonical '{}' or convertible molar/mass unit)",
                            raw_unit, a.display, a.canonical_unit
                        ))
                    })?;
                (Some(nv), Some(nu))
            } else {
                (
                    Some(val),
                    (!raw_unit.is_empty()).then(|| raw_unit.to_string()),
                )
            }
        } else {
            (None, None)
        };

        // R2-P1-8: Server-escalate-only severity = max(client_interpretation, server_lexicon_bounds).
        let severity =
            effective_result_severity(req.interpretation.as_deref(), analyte, normalized_value);

        let idemp = deterministic_idemp_suffix(actor_id, "external_result", idempotency_key)?;
        let obs_id = format!("obs-ext-{}", idemp);
        let ib_id = format!("ib-ext-{}", idemp);

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let pat_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![patient_id],
                |r| r.get(0),
            )?;
            if !pat_exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            }

            let already: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Observation' AND resource_id = ?2)",
                params![patient_id, obs_id],
                |r| r.get(0),
            )?;
            if already {
                let has_ib: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM inbasket_items WHERE item_id = ?1)",
                    params![ib_id],
                    |r| r.get(0),
                )?;
                let prev_aud: String = tx
                    .query_row(
                        "SELECT audit_id FROM audit_events WHERE patient_id = ?1 AND action = 'CLINICIAN_EXTERNAL_RESULT_RECORDED' ORDER BY seq_id DESC LIMIT 1",
                        params![patient_id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .unwrap_or_else(|| "aud-idempotent".to_string());
                tx.commit()?;
                return Ok((
                    ExternalResultResponse {
                        observation_id: obs_id.clone(),
                        normalized_value,
                        normalized_unit: normalized_unit.clone(),
                        severity,
                        inbasket_item_id: has_ib.then(|| ib_id.clone()),
                        audit_id: prev_aud,
                    },
                    false,
                ));
            }

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;

            let interp_code = match severity {
                ResultSeverity::Critical => "HH",
                ResultSeverity::Abnormal => "A",
                ResultSeverity::Normal => "N",
            };
            let mut obs_json = json!({
                "resourceType": "Observation",
                "id": obs_id,
                "status": "final",
                "category": [{
                    "coding": [{
                        "system": "http://terminology.hl7.org/CodeSystem/observation-category",
                        "code": "laboratory"
                    }]
                }],
                "code": {
                    "coding": [{
                        "system": "http://loinc.org",
                        "code": loinc,
                        "display": display
                    }],
                    "text": display
                },
                "subject": { "reference": format!("Patient/{}", patient_id) },
                "effectiveDateTime": fmt_utc_micros(eff_time),
                "performer": [{ "display": source_lab }],
                "interpretation": [{
                    "coding": [{
                        "system": "http://terminology.hl7.org/CodeSystem/v3-ObservationInterpretation",
                        "code": interp_code
                    }]
                }]
            });
            if let Some(obj) = obs_json.as_object_mut() {
                if let Some(nv) = normalized_value {
                    let u = normalized_unit.clone().unwrap_or_default();
                    obj.insert(
                        "valueQuantity".to_string(),
                        json!({
                            "value": nv,
                            "unit": u,
                            "system": "http://unitsofmeasure.org",
                            "code": u
                        }),
                    );
                } else if let Some(vt) = req.value_text.as_deref() {
                    obj.insert("valueString".to_string(), json!(vt.trim()));
                }
                if let Some(notes) = req
                    .notes
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    obj.insert("note".to_string(), json!([{ "text": notes }]));
                }
            }

            let mut obs_env = StoredResourceEnvelope::new(
                patient_id,
                source_lab,
                TrustTier::ClinicianVerifiedEhr,
                "v1",
                now,
                Some(eff_time),
                obs_json,
            )
            .map_err(DbErr::backend)?;
            for tag in infer_effective_sensitivities(&obs_env, lexicon) {
                if !obs_env.sensitivity_tags.contains(&tag) {
                    obs_env.sensitivity_tags.push(tag);
                }
            }
            upsert_envelope_locked(&tx, &dek, &obs_env, lexicon)?;

            let mut refs = vec![format!("Observation/{}", obs_id)];
            let inbasket_item_id = if severity.routes_to_inbasket() {
                let patient_name =
                    resolve_patient_display_name_locked(&tx, kp.as_ref(), patient_id)
                        .unwrap_or_else(|| patient_id.to_string());
                let priority = match severity {
                    ResultSeverity::Critical => InBasketPriority::Stat,
                    ResultSeverity::Abnormal => InBasketPriority::Urgent,
                    ResultSeverity::Normal => InBasketPriority::Routine,
                };
                let val_summary = match (normalized_value, normalized_unit.as_deref()) {
                    (Some(v), Some(u)) => format!("{} {}", v, u),
                    (Some(v), None) => format!("{}", v),
                    _ => req
                        .value_text
                        .as_deref()
                        .unwrap_or("abnormal")
                        .trim()
                        .to_string(),
                };
                let item = InBasketItem {
                    item_id: ib_id.clone(),
                    patient_id: patient_id.to_string(),
                    patient_name,
                    category: InBasketCategory::LabResult,
                    priority,
                    status: InBasketStatus::Unread,
                    subject: format!(
                        "{} external result: {} = {} ({})",
                        if severity == ResultSeverity::Critical {
                            "CRITICAL"
                        } else {
                            "Abnormal"
                        },
                        display,
                        val_summary,
                        source_lab
                    ),
                    body: format!(
                        "External diagnostic result from {}: {} (LOINC {}) = {} [severity={}].",
                        source_lab,
                        display,
                        loinc,
                        val_summary,
                        severity.as_str()
                    ),
                    created_at: now,
                    updated_at: now,
                    lab_citation: Some(format!("Observation/{}", obs_id)),
                    refill_candidate: None,
                    red_flag: None,
                    replies: Vec::new(),
                    acknowledged_by: None,
                    resolved_by: None,
                    staged_proposal_id: None,
                    lexicon_version: format!(
                        "nextehr-redflag-lexicon-v{}",
                        env!("CARGO_PKG_VERSION")
                    ),
                };
                save_inbasket_item_locked(&tx, &dek, &item)?;
                refs.push(format!("InBasket/{}", ib_id));
                Some(ib_id.clone())
            } else {
                None
            };

            let audit_id = append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                "staff",
                actor_id,
                "CLINICIAN_EXTERNAL_RESULT_RECORDED",
                refs,
                &obs_env.content_sha256,
                now,
            )?;

            tx.commit()?;
            Ok((
                ExternalResultResponse {
                    observation_id: obs_id.clone(),
                    normalized_value,
                    normalized_unit: normalized_unit.clone(),
                    severity,
                    inbasket_item_id,
                    audit_id,
                },
                true,
            ))
        })
    }

    // ========================================================================
    // Pillar 5 — HKDF-Keyed HMAC Chart Amendments & Audit-Anchor Verification
    // ========================================================================

    #[derive(Debug, Clone, Serialize, Deserialize)]
    struct EncryptedAmendmentPayload {
        author_display: String,
        requested_by: String,
        reason: String,
        addendum_text: String,
        #[serde(default)]
        denial_reason: Option<String>,
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_amendment_entry_hmac(
        amend_key: &[u8; 32],
        prev_hash: &str,
        version_num: i64,
        amendment_id: &str,
        patient_id: &str,
        target_resource_type: &str,
        target_resource_id: &str,
        amendment_status: &str,
        author_id: &str,
        created_at_micros: &str,
        encrypted_payload: &str,
    ) -> String {
        let ver_be = version_num.to_be_bytes();
        let encoded = len_prefixed(&[
            AMENDMENT_HMAC_DOMAIN.as_bytes(),
            prev_hash.as_bytes(),
            &ver_be,
            amendment_id.as_bytes(),
            patient_id.as_bytes(),
            target_resource_type.as_bytes(),
            target_resource_id.as_bytes(),
            amendment_status.as_bytes(),
            author_id.as_bytes(),
            created_at_micros.as_bytes(),
            encrypted_payload.as_bytes(),
        ]);
        hmac_sha256_hex(amend_key, &encoded)
    }

    pub(crate) fn create_chart_amendment(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        req: &CreateChartAmendmentRequest,
        author_id: &str,
        author_display: &str,
        idempotency_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(ChartAmendmentView, bool), StoreError> {
        let tr_type = req.target_resource_type.trim();
        let tr_id = req.target_resource_id.trim();
        let addendum = req.addendum_text.trim();
        let reason = req.reason.trim();
        if tr_type.is_empty() || tr_id.is_empty() || addendum.is_empty() || reason.is_empty() {
            return Err(StoreError::InvalidInput(
                "target_resource_type, target_resource_id, addendum_text, and reason are required"
                    .to_string(),
            ));
        }
        reject_nul("target_resource_type", tr_type)?;
        reject_nul("target_resource_id", tr_id)?;
        reject_nul("addendum_text", addendum)?;
        reject_nul("reason", reason)?;

        let status = req
            .amendment_status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("appended");
        if !AMENDMENT_STATUSES.contains(&status) {
            return Err(StoreError::InvalidInput(format!(
                "amendment_status must be one of {:?}",
                AMENDMENT_STATUSES
            )));
        }
        if status == "denied"
            && req
                .denial_reason
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .is_empty()
        {
            return Err(StoreError::InvalidInput(
                "denial_reason is required when amendment_status == 'denied'".to_string(),
            ));
        }
        let requested_by = req
            .requested_by
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("clinician")
            .to_string();

        let idemp = deterministic_idemp_suffix(author_id, "chart_amendment", idempotency_key)?;
        let amendment_id = format!("amend-{}", idemp);
        let amend_key = derive_amend_hmac_key(store.audit_hmac_key());

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Fixed lock order: 6 -> 2 (patient) -> 4 (amendment chain) -> 1 (audit)
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            tx.advisory_lock(LockNs::Amendment, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;

            if let Some((
                ex_tr_type,
                ex_tr_id,
                ex_ver,
                ex_status,
                ex_author,
                ex_prev,
                ex_entry,
                ex_cr,
                ex_enc,
            )) = tx
                .query_row(
                    "SELECT target_resource_type, target_resource_id, version_num, amendment_status,
                            author_id, prev_hash, entry_hash, created_at, encrypted_payload
                     FROM chart_amendments WHERE amendment_id = ?1 AND patient_id = ?2",
                    params![amendment_id, patient_id],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, i64>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, String>(4)?,
                            r.get::<_, String>(5)?,
                            r.get::<_, String>(6)?,
                            r.get::<_, String>(7)?,
                            r.get::<_, String>(8)?,
                        ))
                    },
                )
                .optional()?
            {
                let aad = amendment_aad(patient_id, &amendment_id, ex_ver);
                let plain = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &ex_enc)
                    .map_err(DbErr::backend)?;
                let pay: EncryptedAmendmentPayload = serde_json::from_str(&plain).map_err(be)?;
                tx.commit()?;
                return Ok((
                    ChartAmendmentView {
                        amendment_id: amendment_id.clone(),
                        patient_id: patient_id.to_string(),
                        target_resource_type: ex_tr_type,
                        target_resource_id: ex_tr_id,
                        version_num: ex_ver,
                        amendment_status: ex_status,
                        author_id: ex_author,
                        author_display: pay.author_display,
                        requested_by: pay.requested_by,
                        reason: pay.reason,
                        addendum_text: pay.addendum_text,
                        denial_reason: pay.denial_reason,
                        prev_hash: ex_prev,
                        entry_hash: ex_entry,
                        created_at: parse_rfc3339(&ex_cr, "chart_amendments.created_at")?,
                    },
                    false,
                ));
            }

            let target_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = ?2 AND resource_id = ?3)",
                params![patient_id, tr_type, tr_id],
                |r| r.get(0),
            )?;
            if !target_exists {
                return Err(DbErr::Store(StoreError::InvalidInput(format!(
                    "Target resource {}/{} not found for patient {}",
                    tr_type, tr_id, patient_id
                ))));
            }

            let head: Option<(i64, String)> = tx
                .query_row(
                    "SELECT version_num, entry_hash
                     FROM chart_amendments
                     WHERE patient_id = ?1
                     ORDER BY version_num DESC LIMIT 1",
                    params![patient_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (version_num, prev_hash) = match head {
                Some((v, h)) => (v + 1, h),
                None => (1, AMENDMENT_GENESIS_HASH.to_string()),
            };

            let payload = EncryptedAmendmentPayload {
                author_display: author_display.to_string(),
                requested_by: requested_by.clone(),
                reason: reason.to_string(),
                addendum_text: addendum.to_string(),
                denial_reason: req
                    .denial_reason
                    .as_ref()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
            };
            let aad = amendment_aad(patient_id, &amendment_id, version_num);
            let plain_s = serde_json::to_string(&payload).map_err(be)?;
            let enc_s = EnvelopeCipher::encrypt_resource_json(&dek, &aad, &plain_s)
                .map_err(DbErr::backend)?;
            let created_s = fmt_utc_micros(now);
            let created_dt = parse_rfc3339(&created_s, "chart_amendments.created_at")?;

            let entry_hash = compute_amendment_entry_hmac(
                &amend_key,
                &prev_hash,
                version_num,
                &amendment_id,
                patient_id,
                tr_type,
                tr_id,
                status,
                author_id,
                &created_s,
                &enc_s,
            );

            tx.execute(
                "INSERT INTO chart_amendments (
                    amendment_id, patient_id, target_resource_type, target_resource_id,
                    version_num, amendment_status, author_id, prev_hash, entry_hash,
                    created_at, encrypted_payload
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                params![
                    amendment_id,
                    patient_id,
                    tr_type,
                    tr_id,
                    version_num,
                    status,
                    author_id,
                    prev_hash,
                    entry_hash,
                    created_s,
                    enc_s,
                ],
            )?;

            // R2-P0-3: Anchor exact `version_num` and `entry_hash` in `audit_events`!
            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                "clinician",
                author_id,
                "CHART_AMENDMENT_COMMITTED",
                vec![
                    format!("ChartAmendment/{}#v{}", amendment_id, version_num),
                    format!("{}/{}", tr_type, tr_id),
                ],
                &entry_hash,
                now,
            )?;

            tx.commit()?;
            Ok((
                ChartAmendmentView {
                    amendment_id: amendment_id.clone(),
                    patient_id: patient_id.to_string(),
                    target_resource_type: tr_type.to_string(),
                    target_resource_id: tr_id.to_string(),
                    version_num,
                    amendment_status: status.to_string(),
                    author_id: author_id.to_string(),
                    author_display: payload.author_display,
                    requested_by: payload.requested_by,
                    reason: payload.reason,
                    addendum_text: payload.addendum_text,
                    denial_reason: payload.denial_reason,
                    prev_hash,
                    entry_hash,
                    created_at: created_dt,
                },
                true,
            ))
        })
    }

    /// Verifies all 4 invariants of `R2-P0-3`:
    /// (1) contiguous `version_num` `1..=n`, (2) `prev_hash` linkage from `GENESIS`,
    /// (3) recomputed HKDF-keyed `HMAC-SHA256`, and (4) count & head `entry_hash`
    /// matching `CHART_AMENDMENT_COMMITTED` anchors in `audit_events`.
    pub(crate) fn verify_patient_amendment_chain(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<usize, String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let amend_key = derive_amend_hmac_key(store.audit_hmac_key());
        let mut stmt = conn
            .prepare(
                "SELECT amendment_id, target_resource_type, target_resource_id, version_num,
                        amendment_status, author_id, prev_hash, entry_hash, created_at, encrypted_payload
                 FROM chart_amendments
                 WHERE patient_id = ?1
                 ORDER BY version_num ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![patient_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })
            .map_err(|e| e.to_string())?;

        let mut expected_prev = AMENDMENT_GENESIS_HASH.to_string();
        let mut count = 0usize;
        for (expected_ver, row) in (1i64..).zip(rows) {
            let (aid, tr_type, tr_id, ver, st, author, prev, entry_h, cr, enc_s) =
                row.map_err(|e| e.to_string())?;
            if ver != expected_ver {
                return Err(format!(
                    "Amendment chain version gap on {}: expected v{}, found v{}",
                    aid, expected_ver, ver
                ));
            }
            if prev != expected_prev {
                return Err(format!(
                    "Amendment chain prev_hash mismatch on {}: expected {}, found {}",
                    aid, expected_prev, prev
                ));
            }
            let recomputed = compute_amendment_entry_hmac(
                &amend_key, &prev, ver, &aid, patient_id, &tr_type, &tr_id, &st, &author, &cr,
                &enc_s,
            );
            if !ct_eq(recomputed.as_bytes(), entry_h.as_bytes()) {
                return Err(format!("Amendment HMAC tamper detected on {}", aid));
            }
            expected_prev = entry_h;
            count += 1;
        }

        // Cross-check count & head against `CHART_AMENDMENT_COMMITTED` anchors in `audit_events`
        // (unless the patient vault was crypto-shredded, in which case amendments are 0 by design).
        let shredded: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM patient_keys WHERE patient_id = ?1 AND shredded_at IS NOT NULL)",
                params![patient_id],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        if !shredded {
            let mut a_stmt = conn
                .prepare(
                    "SELECT payload_sha256
                     FROM audit_events
                     WHERE patient_id = ?1 AND action = 'CHART_AMENDMENT_COMMITTED'
                     ORDER BY seq_id ASC",
                )
                .map_err(|e| e.to_string())?;
            let a_rows = a_stmt
                .query_map(params![patient_id], |r| r.get::<_, String>(0))
                .map_err(|e| e.to_string())?;
            let mut anchors = Vec::new();
            for ar in a_rows {
                anchors.push(ar.map_err(|e| e.to_string())?);
            }
            if anchors.len() != count {
                return Err(format!(
                    "Amendment count mismatch against audit_events anchors: table has {}, audit ledger anchored {}",
                    count,
                    anchors.len()
                ));
            }
            if let Some(last_anchor) = anchors.last()
                && !ct_eq(last_anchor.as_bytes(), expected_prev.as_bytes())
            {
                return Err(
                    "Amendment chain head entry_hash does not match latest CHART_AMENDMENT_COMMITTED audit anchor"
                        .to_string(),
                );
            }
        }

        Ok(count)
    }

    pub(crate) fn try_raw_update_amendment_for_test(
        store: &dyn SqlStoreCore,
        amendment_id: &str,
    ) -> Result<(), String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        conn.execute(
            "UPDATE chart_amendments SET author_id = 'tampered' WHERE amendment_id = ?1",
            params![amendment_id],
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    pub(crate) fn try_raw_delete_amendment_for_test(
        store: &dyn SqlStoreCore,
        amendment_id: &str,
    ) -> Result<(), String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        conn.execute(
            "DELETE FROM chart_amendments WHERE amendment_id = ?1",
            params![amendment_id],
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    pub(crate) fn try_raw_truncate_amendments_for_test(
        store: &dyn SqlStoreCore,
    ) -> Result<(), String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        if conn.is_postgres() {
            conn.execute_batch("TRUNCATE TABLE chart_amendments;")
                .map_err(|e| e.to_string())
        } else {
            conn.execute("DELETE FROM chart_amendments", params![])
                .map(|_| ())
                .map_err(|e| e.to_string())
        }
    }

    pub(crate) fn tamper_amendment_author_bypassing_triggers_for_test(
        store: &dyn SqlStoreCore,
        amendment_id: &str,
    ) -> Result<(), String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if tx.is_postgres() {
            tx.execute_batch(
                "DROP TRIGGER IF EXISTS trg_chart_amendments_no_update ON chart_amendments;",
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "UPDATE chart_amendments SET author_id = 'rogue-dba' WHERE amendment_id = ?1",
                params![amendment_id],
            )
            .map_err(|e| e.to_string())?;
            tx.execute_batch(
                "CREATE TRIGGER trg_chart_amendments_no_update
                 BEFORE UPDATE ON chart_amendments
                 FOR EACH ROW EXECUTE FUNCTION nextehr_chart_amendments_guard();",
            )
            .map_err(|e| e.to_string())?;
        } else {
            tx.execute_batch("DROP TRIGGER IF EXISTS trg_chart_amendments_no_update;")
                .map_err(|e| e.to_string())?;
            tx.execute(
                "UPDATE chart_amendments SET author_id = 'rogue-dba' WHERE amendment_id = ?1",
                params![amendment_id],
            )
            .map_err(|e| e.to_string())?;
            tx.execute_batch(
                "CREATE TRIGGER trg_chart_amendments_no_update
                 BEFORE UPDATE ON chart_amendments
                 BEGIN
                     SELECT RAISE(ABORT, 'chart_amendments rows are immutable; UPDATE forbidden');
                 END;",
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    pub(crate) fn simulate_tail_delete_amendment_bypassing_triggers_for_test(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<(), String> {
        let conn = store.open_db_conn().map_err(|e| e.to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| e.to_string())?;
        if tx.is_postgres() {
            tx.execute_batch("SET LOCAL nextehr.shred_mode = 'on';")
                .map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM chart_amendments
                 WHERE patient_id = ?1
                   AND version_num = (SELECT MAX(version_num) FROM chart_amendments WHERE patient_id = ?1)",
                params![patient_id],
            )
            .map_err(|e| e.to_string())?;
            tx.execute_batch("SET LOCAL nextehr.shred_mode = 'off';")
                .map_err(|e| e.to_string())?;
        } else {
            tx.execute(
                "UPDATE shred_guard SET active = 1 WHERE guard_id = 1",
                params![],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "DELETE FROM chart_amendments
                 WHERE patient_id = ?1
                   AND version_num = (SELECT MAX(version_num) FROM chart_amendments WHERE patient_id = ?1)",
                params![patient_id],
            )
            .map_err(|e| e.to_string())?;
            tx.execute(
                "UPDATE shred_guard SET active = 0 WHERE guard_id = 1",
                params![],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    fn summarize_fhir_resource(rtype: &str, raw: &Value) -> String {
        match rtype {
            "Patient" => raw
                .pointer("/name/0/text")
                .and_then(Value::as_str)
                .map(|n| format!("Demographics ({})", n))
                .unwrap_or_else(|| "Patient demographics".to_string()),
            "Observation" => {
                let label = raw
                    .pointer("/code/text")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        raw.pointer("/code/coding/0/display")
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("Observation");
                if let Some(v) = raw.pointer("/valueQuantity/value").and_then(Value::as_f64) {
                    let u = raw
                        .pointer("/valueQuantity/unit")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    format!("{}: {} {}", label, v, u).trim().to_string()
                } else if let Some(cc) = raw
                    .pointer("/valueCodeableConcept/text")
                    .and_then(Value::as_str)
                {
                    format!("{}: {}", label, cc)
                } else {
                    label.to_string()
                }
            }
            "MedicationRequest" | "MedicationStatement" => {
                let med = raw
                    .pointer("/medicationCodeableConcept/text")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        raw.pointer("/medicationCodeableConcept/coding/0/display")
                            .and_then(Value::as_str)
                    })
                    .unwrap_or("Medication");
                let st = raw
                    .get("status")
                    .and_then(Value::as_str)
                    .unwrap_or("active");
                format!("{} [{}]", med, st)
            }
            "Condition" => raw
                .pointer("/code/text")
                .and_then(Value::as_str)
                .or_else(|| {
                    raw.pointer("/code/coding/0/display")
                        .and_then(Value::as_str)
                })
                .unwrap_or("Condition")
                .to_string(),
            "DocumentReference" => raw
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("Clinical note")
                .to_string(),
            _ => format!("{} record", rtype),
        }
    }

    pub(crate) fn get_patient_history(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        include_sensitive: bool,
        lexicon: &ClinicalLexicon,
    ) -> Result<PatientHistoryResponse, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        assert_patient_active_locked(&conn, patient_id).map_err(be)?;

        let pat_exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![patient_id],
                |r| r.get(0),
            )
            .map_err(be)?;
        if !pat_exists {
            return Err(StoreError::PatientNotFound(patient_id.to_string()));
        }

        let dek = fetch_patient_dek(&conn, kp.as_ref(), patient_id)
            .map_err(be)?
            .ok_or_else(|| StoreError::PatientNotFound(patient_id.to_string()))?;

        let mut h_stmt = conn
            .prepare(
                "SELECT patient_id, resource_type, resource_id, version_id, content_sha256,
                        source_system, trust_tier, fetched_at, recorded_at, effective_time,
                        sensitivity_tags, is_part2_protected, raw_json
                 FROM fhir_resource_history
                 WHERE patient_id = ?1
                 ORDER BY history_id DESC",
            )
            .map_err(be)?;
        let h_rows = h_stmt
            .query_map(params![patient_id], decode_raw_envelope_row)
            .map_err(be)?;
        let decoded_envs = decode_envelope_rows(h_rows, Some(dek)).map_err(be)?;

        let mut sensitive_targets: BTreeSet<(String, String)> = BTreeSet::new();
        let mut resource_versions = Vec::new();
        for env in decoded_envs {
            let eff_tags = infer_effective_sensitivities(&env, lexicon);
            let is_sens = env.is_part2_protected
                || sensitivity_class(&eff_tags, env.is_part2_protected) != "general";
            if is_sens {
                sensitive_targets.insert((env.resource_type.clone(), env.resource_id.clone()));
            }
            if !include_sensitive && is_sens {
                continue;
            }
            resource_versions.push(ResourceVersionHistoryItem {
                summary: summarize_fhir_resource(&env.resource_type, &env.raw_json),
                resource_type: env.resource_type,
                resource_id: env.resource_id,
                version_id: env.version_id,
                content_sha256: env.content_sha256,
                source_system: env.source_system,
                trust_tier: env.trust_tier,
                recorded_at: env.recorded_at,
            });
        }

        let mut a_stmt = conn
            .prepare(
                "SELECT amendment_id, target_resource_type, target_resource_id, version_num,
                        amendment_status, author_id, prev_hash, entry_hash, created_at, encrypted_payload
                 FROM chart_amendments
                 WHERE patient_id = ?1
                 ORDER BY version_num DESC",
            )
            .map_err(be)?;
        let a_rows = a_stmt
            .query_map(params![patient_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                ))
            })
            .map_err(be)?;

        let mut amendments = Vec::new();
        for row in a_rows {
            let (aid, tr_type, tr_id, ver, st, author_id, prev, entry_h, cr, enc_s) =
                row.map_err(be)?;
            // R2-P0-3: Amendments inherit target resource sensitivity (withheld from restricted shares).
            if !include_sensitive && sensitive_targets.contains(&(tr_type.clone(), tr_id.clone())) {
                continue;
            }
            let aad = amendment_aad(patient_id, &aid, ver);
            let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
                .map_err(StoreError::Backend)?;
            let pay: EncryptedAmendmentPayload = serde_json::from_str(&plain_s).map_err(be)?;
            amendments.push(ChartAmendmentView {
                amendment_id: aid,
                patient_id: patient_id.to_string(),
                target_resource_type: tr_type,
                target_resource_id: tr_id,
                version_num: ver,
                amendment_status: st,
                author_id,
                author_display: pay.author_display,
                requested_by: pay.requested_by,
                reason: pay.reason,
                addendum_text: pay.addendum_text,
                denial_reason: pay.denial_reason,
                prev_hash: prev,
                entry_hash: entry_h,
                created_at: parse_rfc3339(&cr, "chart_amendments.created_at")?,
            });
        }
        drop(conn);

        let amendment_chain_valid = verify_patient_amendment_chain(store, patient_id).is_ok();
        Ok(PatientHistoryResponse {
            patient_id: patient_id.to_string(),
            amendment_chain_valid,
            amendment_count: amendments.len(),
            resource_versions,
            amendments,
        })
    }

    // ========================================================================
    // Pillar 6 — Superbills, Part 2 Claim Guard & X12 837P (`005010X222A1`)
    // ========================================================================

    fn write_superbill_row_locked(
        conn: &DbConn<'_>,
        dek: &[u8; 32],
        sb: &SuperbillRecord,
    ) -> Result<(), DbErr> {
        let aad = superbill_aad(&sb.patient_id, &sb.superbill_id, &sb.claim_control_id);
        let plain_s = serde_json::to_string(sb).map_err(be)?;
        let enc_s =
            EnvelopeCipher::encrypt_resource_json(dek, &aad, &plain_s).map_err(DbErr::backend)?;
        conn.execute(
            "INSERT INTO superbills (
                superbill_id, claim_control_id, patient_id, encounter_id, facility_id,
                rendering_clinician_id, coverage_id, service_date, place_of_service,
                status, total_charge_cents, part2_tpo_consent_attested,
                created_at, updated_at, encrypted_payload
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT (superbill_id) DO UPDATE SET
                status = excluded.status,
                updated_at = excluded.updated_at,
                encrypted_payload = excluded.encrypted_payload",
            params![
                sb.superbill_id,
                sb.claim_control_id,
                sb.patient_id,
                sb.encounter_id,
                sb.facility_id,
                sb.rendering_clinician_id,
                sb.coverage_id,
                sb.service_date,
                sb.place_of_service,
                sb.status,
                sb.total_charge_cents,
                i64::from(sb.part2_tpo_consent_attested),
                fmt_utc_micros(sb.created_at),
                fmt_utc_micros(sb.updated_at),
                enc_s,
            ],
        )?;
        Ok(())
    }

    pub(crate) fn upsert_superbill_seed(
        store: &dyn SqlStoreCore,
        sb: &SuperbillRecord,
    ) -> Result<(), StoreError> {
        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let exists: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM superbills WHERE superbill_id = ?1)",
                params![sb.superbill_id],
                |r| r.get(0),
            )?;
            if exists {
                return Ok(());
            }
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let dek = get_or_create_patient_dek(&tx, kp.as_ref(), &sb.patient_id)?;
            write_superbill_row_locked(&tx, &dek, sb)?;
            tx.commit()?;
            Ok(())
        })
    }

    pub(crate) fn list_superbills(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<SuperbillRecord>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        assert_patient_active_locked(&conn, patient_id).map_err(be)?;
        let dek_opt = fetch_patient_dek(&conn, kp.as_ref(), patient_id).map_err(be)?;
        let mut stmt = conn
            .prepare(
                "SELECT superbill_id, claim_control_id, encrypted_payload
                 FROM superbills
                 WHERE patient_id = ?1
                 ORDER BY created_at DESC, superbill_id DESC",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![patient_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })
            .map_err(be)?;

        let mut out = Vec::new();
        for row in rows {
            let (sbid, ccid, enc_s) = row.map_err(be)?;
            let Some(ref dek) = dek_opt else {
                return Err(StoreError::Backend(
                    "Missing patient DEK for superbills".to_string(),
                ));
            };
            let aad = superbill_aad(patient_id, &sbid, &ccid);
            let plain = EnvelopeCipher::decrypt_resource_json(dek, &aad, &enc_s)
                .map_err(StoreError::Backend)?;
            out.push(serde_json::from_str(&plain).map_err(be)?);
        }
        Ok(out)
    }

    pub(crate) fn get_superbill(
        store: &dyn SqlStoreCore,
        superbill_id: &str,
    ) -> Result<Option<SuperbillRecord>, StoreError> {
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT patient_id, claim_control_id, encrypted_payload
                 FROM superbills WHERE superbill_id = ?1",
                params![superbill_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(be)?;
        let Some((pid, ccid, enc_s)) = row else {
            return Ok(None);
        };
        assert_patient_active_locked(&conn, &pid).map_err(be)?;
        let dek = fetch_patient_dek(&conn, kp.as_ref(), &pid)
            .map_err(be)?
            .ok_or_else(|| StoreError::Backend("Missing patient DEK for superbill".to_string()))?;
        let aad = superbill_aad(&pid, superbill_id, &ccid);
        let plain = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
            .map_err(StoreError::Backend)?;
        Ok(Some(serde_json::from_str(&plain).map_err(be)?))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn create_superbill(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        req: &CreateSuperbillRequest,
        rendering_clinician_id: &str,
        rendering_clinician_name: &str,
        rendering_npi: &str,
        idempotency_key: &str,
        _lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<(SuperbillRecord, bool), StoreError> {
        let idemp = deterministic_idemp_suffix(
            rendering_clinician_id,
            "create_superbill",
            idempotency_key,
        )?;
        let superbill_id = format!("sb-{}", idemp);
        let claim_control_id = claim_control_id_from_superbill_id(&superbill_id);

        let fac_id = if req.facility_id.trim().is_empty() {
            "fac-main".to_string()
        } else {
            req.facility_id.trim().to_string()
        };
        let facility = get_facility(store, &fac_id)?.ok_or_else(|| {
            StoreError::InvalidInput(format!("Billing facility '{}' not found", fac_id))
        })?;
        validate_zip_plus4(&facility.postal_code).map_err(StoreError::InvalidInput)?;

        let service_date = if req.service_date.trim().is_empty() {
            day_truncate(now)
        } else {
            req.service_date.trim().to_string()
        };
        let pos = if req.place_of_service.trim().is_empty() {
            facility.pos_code.clone()
        } else {
            req.place_of_service.trim().to_string()
        };

        // R2-P1-12: Reject delimiter-bearing structured codes with `422 x12_invalid_identifier`.
        for d in &req.diagnoses {
            x12_identifier("icd10_code", &d.icd10_code)
                .map_err(|e| StoreError::X12InvalidIdentifier(e.to_string()))?;
        }
        for li in &req.line_items {
            x12_identifier("cpt_hcpcs_code", &li.cpt_hcpcs_code)
                .map_err(|e| StoreError::X12InvalidIdentifier(e.to_string()))?;
            for m in &li.modifiers {
                x12_identifier("modifier", m)
                    .map_err(|e| StoreError::X12InvalidIdentifier(e.to_string()))?;
            }
        }

        // §3.5.3 + R2-P1-2: Expanded 42 CFR Part 2 claim guard (excludes F17* tobacco).
        if part2_claim_guard_triggered(&req.diagnoses, &req.line_items)
            && !req.part2_tpo_consent_attested
        {
            return Err(StoreError::Part2ConsentRequired(
                "part2_tpo_consent_required".to_string(),
            ));
        }

        let total_charge_cents = superbill_total_cents(&req.line_items);
        let npi_str = if rendering_npi.trim().is_empty() {
            "1234567893".to_string()
        } else {
            rendering_npi.trim().to_string()
        };

        let sb = SuperbillRecord {
            superbill_id: superbill_id.clone(),
            claim_control_id: claim_control_id.clone(),
            patient_id: patient_id.to_string(),
            encounter_id: req
                .encounter_id
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            facility_id: fac_id,
            rendering_clinician_id: rendering_clinician_id.to_string(),
            rendering_clinician_name: rendering_clinician_name.to_string(),
            rendering_npi: npi_str,
            coverage_id: req
                .coverage_id
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            service_date,
            place_of_service: pos,
            status: "ready_for_claim".to_string(),
            diagnoses: req.diagnoses.clone(),
            line_items: req.line_items.clone(),
            total_charge_cents,
            part2_tpo_consent_attested: req.part2_tpo_consent_attested,
            created_at: now,
            updated_at: now,
        };
        validate_superbill_structure(&sb).map_err(StoreError::InvalidInput)?;

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let pat_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![patient_id],
                |r| r.get(0),
            )?;
            if !pat_exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            }

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;

            if let Some((ex_ccid, ex_enc)) = tx
                .query_row(
                    "SELECT claim_control_id, encrypted_payload FROM superbills WHERE superbill_id = ?1 AND patient_id = ?2",
                    params![superbill_id, patient_id],
                    |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
                )
                .optional()?
            {
                let aad = superbill_aad(patient_id, &superbill_id, &ex_ccid);
                let plain = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &ex_enc)
                    .map_err(DbErr::backend)?;
                let existing: SuperbillRecord = serde_json::from_str(&plain).map_err(be)?;
                tx.commit()?;
                return Ok((existing, false));
            }

            write_superbill_row_locked(&tx, &dek, &sb)?;
            append_audit_locked(
                &tx,
                store.audit_hmac_key(),
                patient_id,
                "clinician",
                rendering_clinician_id,
                "SUPERBILL_CREATED",
                vec![format!("Superbill/{}", sb.superbill_id)],
                &sha256_hex(
                    format!(
                        "{}|{}|{}",
                        sb.superbill_id, sb.claim_control_id, sb.total_charge_cents
                    )
                    .as_bytes(),
                ),
                now,
            )?;
            tx.commit()?;
            Ok((sb.clone(), true))
        })
    }

    pub(crate) fn preview_superbill_x12(
        store: &dyn SqlStoreCore,
        superbill_id: &str,
        now: DateTime<Utc>,
    ) -> Result<X12PreviewResponse, StoreError> {
        let sb = get_superbill(store, superbill_id)?.ok_or_else(|| {
            StoreError::PatientNotFound(format!("Superbill '{}' not found", superbill_id))
        })?;
        let facility = get_facility(store, &sb.facility_id)?.ok_or_else(|| {
            StoreError::InvalidInput(format!("Billing facility '{}' not found", sb.facility_id))
        })?;
        let coverages = list_coverages(store, &sb.patient_id)?;
        let coverage = if let Some(ref cid) = sb.coverage_id {
            coverages
                .into_iter()
                .find(|c| &c.coverage_id == cid)
                .ok_or_else(|| StoreError::InvalidInput(format!("Coverage '{}' not found", cid)))?
        } else {
            coverages
                .into_iter()
                .find(|c| c.status == "active")
                .ok_or_else(|| {
                    StoreError::InvalidInput(
                        "Active insurance coverage is required for X12 837P claim generation"
                            .to_string(),
                    )
                })?
        };

        let envs = fetch_patient_envelopes_sync(store, &sb.patient_id)?;
        let pat_env = envs
            .iter()
            .find(|e| e.resource_type == "Patient")
            .ok_or_else(|| StoreError::PatientNotFound(sb.patient_id.clone()))?;
        let patient_party = x12_party_from_patient_json(&pat_env.raw_json);

        let subscriber: Option<X12Party> = if coverage.subscriber_relationship != "self" {
            let parts: Vec<&str> = coverage.subscriber_name.split_whitespace().collect();
            let (given, family) = match parts.as_slice() {
                [] => ("SUBSCRIBER".to_string(), "UNKNOWN".to_string()),
                [only] => (only.to_string(), only.to_string()),
                many => (many[0].to_string(), many[many.len() - 1].to_string()),
            };
            Some(X12Party {
                given,
                family,
                birth_date: "1970-01-01".to_string(),
                gender: "unknown".to_string(),
                address_line: patient_party.address_line.clone(),
                city: patient_party.city.clone(),
                state: patient_party.state.clone(),
                postal_code: patient_party.postal_code.clone(),
            })
        } else {
            None
        };

        let ctx = X12ClaimContext {
            superbill: sb,
            facility,
            coverage,
            patient: patient_party,
            subscriber,
            interchange_control_number: 1,
            generated_at: now,
        };
        generate_x12_837p(&ctx).map_err(|e| match e {
            X12Error::InvalidIdentifier(m) => StoreError::X12InvalidIdentifier(m),
            X12Error::Validation(m) => StoreError::InvalidInput(m),
        })
    }

    // ========================================================================
    // Conversation Studio (`v004_conversation_studio`) — Encrypted Agendas & Encounters
    // ========================================================================

    fn visit_agenda_aad(patient_id: &str, facility_id: &str) -> String {
        format!(
            "nextehr:v1:patient_visit_agendas:{}:{}",
            patient_id, facility_id
        )
    }

    fn encounter_conversation_aad(
        patient_id: &str,
        conversation_id: &str,
        facility_id: &str,
        clinician_id: &str,
        pvs_published: bool,
    ) -> String {
        format!(
            "nextehr:v1:encounter_conversations:{}:{}:{}:{}:{}",
            patient_id,
            conversation_id,
            facility_id,
            clinician_id,
            i64::from(pvs_published)
        )
    }

    pub(crate) fn upsert_patient_visit_agenda(
        store: &dyn SqlStoreCore,
        agenda: &PatientVisitAgenda,
        facility_id: &str,
        now: DateTime<Utc>,
    ) -> Result<PatientVisitAgenda, StoreError> {
        let patient_id = agenda.patient_id.trim();
        if patient_id.is_empty() {
            return Err(StoreError::InvalidInput(
                "patient_id is required for patient visit agenda".to_string(),
            ));
        }
        reject_nul("agenda.patient_id", patient_id)?;
        reject_nul("facility_id", facility_id)?;

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let pat_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![patient_id],
                |r| r.get(0),
            )?;
            if !pat_exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            }

            let resolved_facility = if !facility_id.trim().is_empty() {
                facility_id.trim().to_string()
            } else {
                tx.query_row(
                    "SELECT facility_id FROM patient_facility_links WHERE patient_id = ?1 ORDER BY facility_id ASC LIMIT 1",
                    params![patient_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .unwrap_or_else(|| "fac-main".to_string())
            };

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;
            let mut saved = agenda.clone();
            saved.patient_id = patient_id.to_string();
            if saved.agenda_id.trim().is_empty() {
                saved.agenda_id = format!("agenda-{}", patient_id);
            }
            saved.updated_at = now;

            let aad = visit_agenda_aad(patient_id, &resolved_facility);
            let plain_s = serde_json::to_string(&saved).map_err(be)?;
            let enc_s = EnvelopeCipher::encrypt_resource_json(&dek, &aad, &plain_s)
                .map_err(DbErr::backend)?;

            tx.execute(
                "INSERT INTO patient_visit_agendas (
                    patient_id, facility_id, updated_at, encrypted_payload
                 ) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT (patient_id) DO UPDATE SET
                    facility_id = excluded.facility_id,
                    updated_at = excluded.updated_at,
                    encrypted_payload = excluded.encrypted_payload",
                params![patient_id, resolved_facility, fmt_utc_micros(now), enc_s,],
            )?;

            tx.commit()?;
            Ok(saved)
        })
    }

    pub(crate) fn get_patient_visit_agenda(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Option<PatientVisitAgenda>, StoreError> {
        if is_patient_shredded(store, patient_id)? {
            return Err(StoreError::VaultShredded(patient_id.to_string()));
        }
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT facility_id, encrypted_payload
                 FROM patient_visit_agendas
                 WHERE patient_id = ?1",
                params![patient_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(be)?;
        let Some((fac_id, enc_s)) = row else {
            return Ok(None);
        };
        let dek = fetch_patient_dek(&conn, kp.as_ref(), patient_id)
            .map_err(be)?
            .ok_or_else(|| {
                StoreError::Backend("Missing patient DEK for patient_visit_agendas".into())
            })?;
        let aad = visit_agenda_aad(patient_id, &fac_id);
        let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
            .map_err(StoreError::Backend)?;
        let agenda: PatientVisitAgenda = serde_json::from_str(&plain_s).map_err(be)?;
        Ok(Some(agenda))
    }

    pub(crate) fn save_encounter_conversation(
        store: &dyn SqlStoreCore,
        record: &EncounterConversationRecord,
        now: DateTime<Utc>,
    ) -> Result<EncounterConversationRecord, StoreError> {
        let patient_id = record.patient_id.trim();
        let conversation_id = record.conversation_id.trim();
        let clinician_id = record.clinician_id.trim();
        if patient_id.is_empty() || conversation_id.is_empty() || clinician_id.is_empty() {
            return Err(StoreError::InvalidInput(
                "patient_id, conversation_id, and clinician_id are required".to_string(),
            ));
        }
        reject_nul("record.patient_id", patient_id)?;
        reject_nul("record.conversation_id", conversation_id)?;
        reject_nul("record.clinician_id", clinician_id)?;
        reject_nul("record.facility_id", &record.facility_id)?;

        with_retry(|| {
            let kp = current_kp(store)?;
            let conn = store.open_db_conn()?;
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.advisory_lock(LockNs::Patient, patient_id)?;
            assert_patient_active_locked(&tx, patient_id)?;

            let pat_exists: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM fhir_resources WHERE patient_id = ?1 AND resource_type = 'Patient')",
                params![patient_id],
                |r| r.get(0),
            )?;
            if !pat_exists {
                return Err(DbErr::Store(StoreError::PatientNotFound(
                    patient_id.to_string(),
                )));
            }

            if let Some(existing_pid) = tx
                .query_row(
                    "SELECT patient_id FROM encounter_conversations WHERE conversation_id = ?1",
                    params![conversation_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                && existing_pid != patient_id
            {
                return Err(DbErr::Store(StoreError::InvalidInput(
                    "conversation_id already belongs to another patient".to_string(),
                )));
            }

            let resolved_facility = if !record.facility_id.trim().is_empty() {
                record.facility_id.trim().to_string()
            } else {
                tx.query_row(
                    "SELECT facility_id FROM patient_facility_links WHERE patient_id = ?1 ORDER BY facility_id ASC LIMIT 1",
                    params![patient_id],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
                .unwrap_or_else(|| "fac-main".to_string())
            };

            let dek = fetch_patient_dek(&tx, kp.as_ref(), patient_id)?
                .ok_or_else(|| DbErr::Store(StoreError::PatientNotFound(patient_id.to_string())))?;
            let mut saved = record.clone();
            saved.patient_id = patient_id.to_string();
            saved.conversation_id = conversation_id.to_string();
            saved.clinician_id = clinician_id.to_string();
            saved.facility_id = resolved_facility;
            saved.updated_at = now;

            let pvs_pub_i64 = i64::from(saved.pvs_published);
            let pvs_published_at: Option<String> = if saved.pvs_published {
                saved
                    .pvs
                    .as_ref()
                    .and_then(|p| p.published_at)
                    .map(fmt_utc_micros)
                    .or_else(|| Some(fmt_utc_micros(now)))
            } else {
                None
            };

            let aad = encounter_conversation_aad(
                &saved.patient_id,
                &saved.conversation_id,
                &saved.facility_id,
                &saved.clinician_id,
                saved.pvs_published,
            );
            let plain_s = serde_json::to_string(&saved).map_err(be)?;
            let enc_s = EnvelopeCipher::encrypt_resource_json(&dek, &aad, &plain_s)
                .map_err(DbErr::backend)?;

            tx.execute(
                "INSERT INTO encounter_conversations (
                    conversation_id, patient_id, facility_id, clinician_id,
                    created_at, updated_at, pvs_published, pvs_published_at, encrypted_payload
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
                 ON CONFLICT (conversation_id) DO UPDATE SET
                    facility_id = excluded.facility_id,
                    clinician_id = excluded.clinician_id,
                    updated_at = excluded.updated_at,
                    pvs_published = excluded.pvs_published,
                    pvs_published_at = excluded.pvs_published_at,
                    encrypted_payload = excluded.encrypted_payload",
                params![
                    saved.conversation_id,
                    saved.patient_id,
                    saved.facility_id,
                    saved.clinician_id,
                    fmt_utc_micros(saved.created_at),
                    fmt_utc_micros(saved.updated_at),
                    pvs_pub_i64,
                    pvs_published_at,
                    enc_s,
                ],
            )?;

            tx.commit()?;
            Ok(saved)
        })
    }

    pub(crate) fn list_encounter_conversations(
        store: &dyn SqlStoreCore,
        patient_id: &str,
    ) -> Result<Vec<EncounterConversationRecord>, StoreError> {
        if is_patient_shredded(store, patient_id)? {
            return Err(StoreError::VaultShredded(patient_id.to_string()));
        }
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT conversation_id, facility_id, clinician_id, pvs_published, encrypted_payload
                 FROM encounter_conversations
                 WHERE patient_id = ?1
                 ORDER BY updated_at DESC, conversation_id DESC",
            )
            .map_err(be)?;
        let rows = stmt
            .query_map(params![patient_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, bool>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(be)?;

        let mut raw_rows = Vec::new();
        for row in rows {
            raw_rows.push(row.map_err(be)?);
        }
        if raw_rows.is_empty() {
            return Ok(Vec::new());
        }

        let dek = fetch_patient_dek(&conn, kp.as_ref(), patient_id)
            .map_err(be)?
            .ok_or_else(|| {
                StoreError::Backend("Missing patient DEK for encounter_conversations".into())
            })?;

        let mut records = Vec::with_capacity(raw_rows.len());
        for (conv_id, fac_id, clin_id, pvs_pub, enc_s) in raw_rows {
            let aad = encounter_conversation_aad(patient_id, &conv_id, &fac_id, &clin_id, pvs_pub);
            let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
                .map_err(StoreError::Backend)?;
            let rec: EncounterConversationRecord = serde_json::from_str(&plain_s).map_err(be)?;
            records.push(rec);
        }

        records.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.created_at.cmp(&a.created_at))
                .then_with(|| b.conversation_id.cmp(&a.conversation_id))
        });
        Ok(records)
    }

    pub(crate) fn get_encounter_conversation(
        store: &dyn SqlStoreCore,
        patient_id: &str,
        conversation_id: &str,
    ) -> Result<Option<EncounterConversationRecord>, StoreError> {
        if is_patient_shredded(store, patient_id)? {
            return Err(StoreError::VaultShredded(patient_id.to_string()));
        }
        let kp = current_kp(store)?;
        let conn = store.open_db_conn()?;
        let row: Option<(String, String, bool, String)> = conn
            .query_row(
                "SELECT facility_id, clinician_id, pvs_published, encrypted_payload
                 FROM encounter_conversations
                 WHERE patient_id = ?1 AND conversation_id = ?2",
                params![patient_id, conversation_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(be)?;
        let Some((fac_id, clin_id, pvs_pub, enc_s)) = row else {
            return Ok(None);
        };
        let dek = fetch_patient_dek(&conn, kp.as_ref(), patient_id)
            .map_err(be)?
            .ok_or_else(|| {
                StoreError::Backend("Missing patient DEK for encounter_conversations".into())
            })?;
        let aad =
            encounter_conversation_aad(patient_id, conversation_id, &fac_id, &clin_id, pvs_pub);
        let plain_s = EnvelopeCipher::decrypt_resource_json(&dek, &aad, &enc_s)
            .map_err(StoreError::Backend)?;
        let rec: EncounterConversationRecord = serde_json::from_str(&plain_s).map_err(be)?;
        Ok(Some(rec))
    }
}

/// Dual-engine storage contract for Conversation Studio (`v004_conversation_studio`)
/// implemented on both `SqliteBackend`, `PostgresFhirStore`, and `EhrStore`.
pub trait FhirConversationStore: Send + Sync {
    fn upsert_patient_visit_agenda(
        &self,
        agenda: &PatientVisitAgenda,
        facility_id: &str,
        now: DateTime<Utc>,
    ) -> Result<PatientVisitAgenda, StoreError>;
    fn get_patient_visit_agenda(
        &self,
        patient_id: &str,
    ) -> Result<Option<PatientVisitAgenda>, StoreError>;
    fn save_encounter_conversation(
        &self,
        record: &EncounterConversationRecord,
        now: DateTime<Utc>,
    ) -> Result<EncounterConversationRecord, StoreError>;
    fn list_encounter_conversations(
        &self,
        patient_id: &str,
    ) -> Result<Vec<EncounterConversationRecord>, StoreError>;
    fn get_encounter_conversation(
        &self,
        patient_id: &str,
        conversation_id: &str,
    ) -> Result<Option<EncounterConversationRecord>, StoreError>;
}

// ============================================================================
// `SqliteBackend` Trait Implementations
// ============================================================================

impl EhrBackend for SqliteBackend {
    fn db_engine_name(&self) -> &'static str {
        "sqlite"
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
impl ClinicalReadStore for SqliteBackend {
    async fn fetch_patient_envelopes(
        &self,
        patient_id: &str,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        core_ops::fetch_patient_envelopes_sync(self, patient_id)
    }
}

#[async_trait]
impl ProposalCommitTarget for SqliteBackend {
    async fn commit_verified_proposal(
        &self,
        proposal: &ClinicalProposal,
        _live_chart: &CompiledChart,
        clinician: &VerifiedHumanClinician,
        sign_req: &SignOffRequest,
        now: DateTime<Utc>,
    ) -> Result<CommitOutcome, GateError> {
        core_ops::commit_verified_proposal_sync(self, proposal, clinician, sign_req, now)
    }
}

#[async_trait]
impl VaultStore for SqliteBackend {
    async fn upsert_envelope_async(&self, env: &StoredResourceEnvelope) -> Result<(), StoreError> {
        core_ops::upsert_envelope(self, env)
    }

    async fn list_patients_async(&self) -> Result<Vec<PatientListEntry>, StoreError> {
        core_ops::list_patients(self, None)
    }

    async fn shred_vault_async(
        &self,
        patient_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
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

    async fn verify_audit_chain_async(&self) -> Result<usize, StoreError> {
        core_ops::verify_audit_chain(self).map_err(StoreError::Backend)
    }

    fn active_kek_id(&self) -> String {
        core_ops::active_kek_id(self)
    }
}

impl SqliteBackend {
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

impl FhirConversationStore for SqliteBackend {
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

impl EhrStore {
    pub fn upsert_patient_visit_agenda(
        &self,
        agenda: &PatientVisitAgenda,
        facility_id: &str,
        now: DateTime<Utc>,
    ) -> Result<PatientVisitAgenda, StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.upsert_patient_visit_agenda(agenda, facility_id, now),
            EhrStore::Postgres(p) => p.upsert_patient_visit_agenda(agenda, facility_id, now),
        }
    }

    pub fn get_patient_visit_agenda(
        &self,
        patient_id: &str,
    ) -> Result<Option<PatientVisitAgenda>, StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.get_patient_visit_agenda(patient_id),
            EhrStore::Postgres(p) => p.get_patient_visit_agenda(patient_id),
        }
    }

    pub fn save_encounter_conversation(
        &self,
        record: &EncounterConversationRecord,
        now: DateTime<Utc>,
    ) -> Result<EncounterConversationRecord, StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.save_encounter_conversation(record, now),
            EhrStore::Postgres(p) => p.save_encounter_conversation(record, now),
        }
    }

    pub fn list_encounter_conversations(
        &self,
        patient_id: &str,
    ) -> Result<Vec<EncounterConversationRecord>, StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.list_encounter_conversations(patient_id),
            EhrStore::Postgres(p) => p.list_encounter_conversations(patient_id),
        }
    }

    pub fn get_encounter_conversation(
        &self,
        patient_id: &str,
        conversation_id: &str,
    ) -> Result<Option<EncounterConversationRecord>, StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.get_encounter_conversation(patient_id, conversation_id),
            EhrStore::Postgres(p) => p.get_encounter_conversation(patient_id, conversation_id),
        }
    }
}

impl FhirConversationStore for EhrStore {
    fn upsert_patient_visit_agenda(
        &self,
        agenda: &PatientVisitAgenda,
        facility_id: &str,
        now: DateTime<Utc>,
    ) -> Result<PatientVisitAgenda, StoreError> {
        EhrStore::upsert_patient_visit_agenda(self, agenda, facility_id, now)
    }

    fn get_patient_visit_agenda(
        &self,
        patient_id: &str,
    ) -> Result<Option<PatientVisitAgenda>, StoreError> {
        EhrStore::get_patient_visit_agenda(self, patient_id)
    }

    fn save_encounter_conversation(
        &self,
        record: &EncounterConversationRecord,
        now: DateTime<Utc>,
    ) -> Result<EncounterConversationRecord, StoreError> {
        EhrStore::save_encounter_conversation(self, record, now)
    }

    fn list_encounter_conversations(
        &self,
        patient_id: &str,
    ) -> Result<Vec<EncounterConversationRecord>, StoreError> {
        EhrStore::list_encounter_conversations(self, patient_id)
    }

    fn get_encounter_conversation(
        &self,
        patient_id: &str,
        conversation_id: &str,
    ) -> Result<Option<EncounterConversationRecord>, StoreError> {
        EhrStore::get_encounter_conversation(self, patient_id, conversation_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextehr_core::ehr_v10::{CohortComparator, CohortPurposeOfUse};

    #[test]
    fn schema_driven_shred_meta_test_and_anti_resurrection_pass() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let store = EhrStore::open_in_memory(b"store-v10-unit-test-key-32bytes1").unwrap();

        // 1. Schema-driven shred table coverage meta-test (P1-10)
        store.verify_shred_table_coverage_for_test().unwrap();

        let status = store.get_db_engine_status().unwrap();
        assert_eq!(status.engine, "sqlite");
        assert_eq!(status.migrations.len(), 4);
        assert_eq!(status.active_kek_id, "local-kek-v1");

        // 2. Register Elena Morales with coverage, smoking status & portal PIN; verify zero plaintext!
        let (reg, created) = store
            .register_patient(
                &RegisterPatientRequest {
                    given_name: "Elena".to_string(),
                    family_name: "Morales".to_string(),
                    birth_date: "1984-06-15".to_string(),
                    gender: "female".to_string(),
                    code_status: Some("Full code".to_string()),
                    mrn: Some("MRN-ELENA-1".to_string()),
                    preferred_language: Some("Spanish".to_string()),
                    race_text: None,
                    ethnicity_text: Some("Hispanic or Latino".to_string()),
                    phone: Some("617-555-0144".to_string()),
                    email: Some("elena@example.org".to_string()),
                    address_line: Some("100 Longwood Ave".to_string()),
                    city: Some("Boston".to_string()),
                    state: Some("MA".to_string()),
                    postal_code: Some("02115-1111".to_string()),
                    smoking_snomed_code: Some("266919005".to_string()),
                    initial_coverage: Some(CreateCoverageInput {
                        priority_order: 1,
                        payer_id: "AETNA".to_string(),
                        payer_name: "Aetna".to_string(),
                        plan_name: "PPO".to_string(),
                        member_id: "AET-ELENA-9988".to_string(),
                        group_number: None,
                        subscriber_name: "Elena Morales".to_string(),
                        subscriber_relationship: "self".to_string(),
                        copay_cents: Some(2500),
                    }),
                    portal_passcode: Some("4321".to_string()),
                },
                "fac-main",
                "clinician-demo-1",
                "idemp-reg-elena-1",
                &lex,
                now,
            )
            .unwrap();
        assert!(created);
        assert_eq!(
            store
                .scan_all_plaintext_columns_for_test("Elena Morales")
                .unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            store
                .scan_all_plaintext_columns_for_test("AET-ELENA-9988")
                .unwrap(),
            Vec::<String>::new()
        );

        // Patient login resolves human name from vault despite empty `user_accounts.display_name`
        let acct = store
            .verify_user_account(&reg.patient_id, "patient", "4321")
            .unwrap()
            .unwrap();
        assert_eq!(acct.display_name, "Elena Morales");

        // BRCA genetic FamilyMemberHistory writes ZERO rows to `fhir_search_index` (P0-4)
        let before_idx = store
            .count_search_index_rows_for_test(Some(&reg.patient_id))
            .unwrap();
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
                Some("idemp-fmh-brca"),
                &lex,
                now,
            )
            .unwrap();
        let after_idx = store
            .count_search_index_rows_for_test(Some(&reg.patient_id))
            .unwrap();
        assert_eq!(before_idx, after_idx);
        assert_eq!(
            store.count_sensitive_search_index_rows_for_test().unwrap(),
            0
        );

        // Sensitive cohort query returns Err(SensitiveCohortCode) before touching index
        assert!(matches!(
            store.run_cohort_query(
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
            ),
            Err(StoreError::SensitiveCohortCode(_))
        ));

        // External Potassium 6.8 mmol/L with client "N" escalates to Critical + InBasket (R2-P1-8)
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
                "idemp-ext-k-68",
                &lex,
                now,
            )
            .unwrap();
        assert_eq!(ext_res.severity, ResultSeverity::Critical);
        assert!(ext_res.inbasket_item_id.is_some());

        // Chart amendments: triggers reject raw UPDATE/DELETE, and HMAC + anchor checks catch tamper & tail delete (R2-P0-3)
        let (am1, _) = store
            .create_chart_amendment(
                &reg.patient_id,
                &CreateChartAmendmentRequest {
                    target_resource_type: "Observation".to_string(),
                    target_resource_id: ext_res.observation_id.clone(),
                    addendum_text: "Confirmed non-hemolyzed redraw ordered.".to_string(),
                    reason: "Critical potassium follow-up addendum".to_string(),
                    requested_by: Some("clinician".to_string()),
                    amendment_status: Some("appended".to_string()),
                    denial_reason: None,
                },
                "clinician-demo-1",
                "Dr. Elena Rostova, MD",
                "idemp-am-1",
                now,
            )
            .unwrap();
        let (_am2, _) = store
            .create_chart_amendment(
                &reg.patient_id,
                &CreateChartAmendmentRequest {
                    target_resource_type: "Observation".to_string(),
                    target_resource_id: ext_res.observation_id.clone(),
                    addendum_text: "Repeat serum potassium 4.6 mmol/L.".to_string(),
                    reason: "Repeat result addendum".to_string(),
                    requested_by: Some("patient".to_string()),
                    amendment_status: Some("accepted".to_string()),
                    denial_reason: None,
                },
                "clinician-demo-1",
                "Dr. Elena Rostova, MD",
                "idemp-am-2",
                now,
            )
            .unwrap();
        assert_eq!(
            store
                .verify_patient_amendment_chain(&reg.patient_id)
                .unwrap(),
            2
        );
        assert!(
            store
                .try_raw_update_amendment_for_test(&am1.amendment_id)
                .is_err()
        );
        assert!(
            store
                .try_raw_delete_amendment_for_test(&am1.amendment_id)
                .is_err()
        );
        assert!(store.try_raw_truncate_amendments_for_test().is_err());

        // Shred vault & verify 0 residual rows + anti-resurrection (R2-P1-1)
        store
            .shred_patient_vault_with_policy(
                &reg.patient_id,
                "admin",
                "admin-demo-1",
                "test_record",
                false,
                now,
            )
            .unwrap();
        assert_eq!(
            store
                .count_patient_residual_rows_for_test(&reg.patient_id)
                .unwrap(),
            0
        );
        assert!(
            store
                .verify_user_account(&reg.patient_id, "patient", "4321")
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            store.create_share_link(&reg.patient_id, "9999", false, false, now, 24),
            Err(StoreError::VaultShredded(_))
        ));
        assert!(matches!(
            store.request_patient_appointment(
                &reg.patient_id,
                &PatientAppointmentRequest {
                    preferred_start_at: now + chrono::Duration::hours(24),
                    duration_minutes: Some(30),
                    appointment_type: None,
                    reason: None,
                    clinician_id: None,
                    facility_id: None,
                },
                now,
            ),
            Err(StoreError::VaultShredded(_))
        ));
        assert_eq!(
            store
                .count_patient_residual_rows_for_test(&reg.patient_id)
                .unwrap(),
            0
        );
        assert!(store.verify_audit_chain().is_ok());

        let _ = CohortComparator::Gte;
    }

    #[test]
    fn kek_secretless_rotation_and_boot_canary_fast_fail() {
        let now = Utc::now();
        let tmp_path = std::env::temp_dir().join(format!("nextehr-canary-{}.db", Uuid::new_v4()));
        {
            let store = EhrStore::open_with_kek(
                Some(&tmp_path),
                b"audit-key-canary-32bytes-0000001",
                b"kek-v1-secret-32bytes-0000000001",
            )
            .unwrap();
            let lex = ClinicalLexicon::default();
            store
                .register_patient(
                    &RegisterPatientRequest {
                        given_name: "Canary".to_string(),
                        family_name: "Patient".to_string(),
                        birth_date: "1990-01-01".to_string(),
                        gender: "male".to_string(),
                        code_status: None,
                        mrn: None,
                        preferred_language: None,
                        race_text: None,
                        ethnicity_text: None,
                        phone: None,
                        email: None,
                        address_line: None,
                        city: None,
                        state: None,
                        postal_code: None,
                        smoking_snomed_code: None,
                        initial_coverage: None,
                        portal_passcode: None,
                    },
                    "fac-main",
                    "admin-demo-1",
                    "idemp-canary-pat",
                    &lex,
                    now,
                )
                .unwrap();

            // Unprovisioned KEK returns 422 KekNotProvisioned
            assert!(matches!(
                store.rotate_master_kek_to_provisioned_id("missing-kek-v99", "admin-demo-1", now),
                Err(StoreError::KekNotProvisioned(_))
            ));

            // Pre-provisioned `kms-kek-v2` rotates cleanly without raw secrets
            let rotated = store
                .rotate_master_kek_to_provisioned_id("kms-kek-v2", "admin-demo-1", now)
                .unwrap();
            assert_eq!(rotated, 1);
            assert_eq!(store.active_kek_id(), "kms-kek-v2");
        }

        // Reopening with a ring MISSING `kms-kek-v2` MUST fail closed at boot!
        let incomplete_ring = Arc::new(MultiVersionKeyRing::new(
            "local-kek-v1",
            b"kek-v1-secret-32bytes-0000000001",
        ));
        assert!(
            EhrStore::open_sqlite_with_key_provider(
                Some(&tmp_path),
                b"audit-key-canary-32bytes-0000001".to_vec(),
                incomplete_ring,
            )
            .is_err()
        );

        // Reopening with dev ring containing `kms-kek-v2` + `local-kek-v1` succeeds and syncs active_kek_id!
        let reopened = EhrStore::open_with_kek(
            Some(&tmp_path),
            b"audit-key-canary-32bytes-0000001",
            b"kek-v1-secret-32bytes-0000000001",
        )
        .unwrap();
        assert_eq!(reopened.active_kek_id(), "kms-kek-v2");
        assert_eq!(reopened.list_patients().unwrap().len(), 1);
        let _ = std::fs::remove_file(&tmp_path);
    }
}
