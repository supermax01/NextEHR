use crate::crypto::{KeyProvider, MultiVersionKeyRing};
use crate::pg_store::PostgresFhirStore;
use crate::store::{
    AuditEventRecord, AuditHeadAnchor, AuthenticatedAccount, InBasketItem, InBasketStatus,
    MedicationLifecycleError, MedicationStatusUpdateOutcome, PatientListEntry,
    PilotDashboardSummary, PilotFeedbackRecord, PkceAuthCodeRecord, ShareLinkRecord, ShareSession,
    SmartLaunchStateRecord, SqliteBackend, StepUpChallengeRecord,
};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use nextehr_core::compiler::CompiledChart;
use nextehr_core::consent::ConsentGrant;
use nextehr_core::ehr_v10::{
    AppointmentRecord, AppointmentStatus, ChartAmendmentView, CohortQueryRequest,
    CohortQueryResponse, CompiledDemographicsExt, CoverageRecord, CreateAppointmentRequest,
    CreateChartAmendmentRequest, CreateCoverageInput, CreateFacilityRequest,
    CreateFamilyHistoryRequest, CreateSuperbillRequest, DbEngineStatusResponse,
    DemographicsPatchRequest, ExternalResultResponse, FacilityRecord, PatientAppointmentRequest,
    PatientHistoryResponse, RecordExternalResultRequest, RegisterPatientRequest,
    RegisterPatientResponse, StaffRole, StartVisitResponse, SuperbillRecord, X12PreviewResponse,
};
use nextehr_core::fhir::{ClinicalReadStore, StoreError, StoredResourceEnvelope};
use nextehr_core::lexicon::ClinicalLexicon;
use nextehr_core::redacted::DataClass;
use nextehr_core::trust::TrustTier;
use nextehr_safety::gate::{
    ClinicalProposal, CommitOutcome, GateError, ProposalCommitTarget, SignOffRequest,
    VerifiedHumanClinician,
};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;

/// Async storage abstraction allowing SQLite or PostgreSQL 16 backends to sit
/// behind NextEHR's consent firewall and write gate.
#[async_trait]
pub trait VaultStore: ClinicalReadStore + Send + Sync {
    async fn upsert_envelope_async(&self, env: &StoredResourceEnvelope) -> Result<(), StoreError>;
    async fn list_patients_async(&self) -> Result<Vec<PatientListEntry>, StoreError>;
    async fn shred_vault_async(
        &self,
        patient_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    async fn verify_audit_chain_async(&self) -> Result<usize, StoreError>;
    fn active_kek_id(&self) -> String;
}

/// Compile-enforced parity contract covering every public clinical vault, RBAC,
/// scheduling, registration, derived general-sensitivity search index, external
/// result, tamper-evident amendment, superbill/X12, and crypto-shred method on
/// both `SqliteBackend` and `PostgresFhirStore`.
#[allow(clippy::too_many_arguments)]
pub trait EhrBackend: ClinicalReadStore + ProposalCommitTarget + VaultStore + Send + Sync {
    fn db_engine_name(&self) -> &'static str;
    fn get_db_engine_status(&self) -> Result<DbEngineStatusResponse, StoreError>;
    fn has_any_vault_initialized(&self) -> Result<bool, StoreError>;
    fn active_kek_id(&self) -> String;
    fn verify_or_init_kek_canary(&self, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn rotate_master_kek(
        &self,
        new_provider: Arc<dyn KeyProvider>,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError>;
    fn rotate_master_kek_to_provisioned_id(
        &self,
        new_kek_id: &str,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError>;
    fn ensure_search_index_current(&self, lexicon: &ClinicalLexicon) -> Result<usize, StoreError>;

    fn upsert_envelope(&self, env: &StoredResourceEnvelope) -> Result<(), StoreError>;
    fn has_resource(
        &self,
        patient_id: &str,
        resource_type: &str,
        resource_id: &str,
    ) -> Result<bool, StoreError>;
    fn record_clinician_entries(
        &self,
        patient_id: &str,
        envelopes: &[StoredResourceEnvelope],
        clinician_id: &str,
        action: &str,
        now: DateTime<Utc>,
    ) -> Result<String, StoreError>;
    fn list_patients(&self) -> Result<Vec<PatientListEntry>, StoreError>;
    fn list_patients_for_facility(
        &self,
        facility_id: &str,
    ) -> Result<Vec<PatientListEntry>, StoreError>;
    fn import_fhir_bundle(
        &self,
        patient_id: &str,
        bundle: &Value,
        source_system: &str,
        trust_tier: TrustTier,
        now: DateTime<Utc>,
    ) -> Result<usize, StoreError>;

    fn save_consent_grant(&self, grant: &ConsentGrant) -> Result<(), StoreError>;
    fn list_grants_for_patient(&self, patient_id: &str) -> Result<Vec<ConsentGrant>, StoreError>;
    fn lookup_active_grant_by_token(
        &self,
        raw_bearer: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ConsentGrant>, StoreError>;
    fn revoke_grant(
        &self,
        patient_id: &str,
        grant_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;

    fn save_proposal(&self, proposal: &ClinicalProposal) -> Result<(), StoreError>;
    fn get_proposal(&self, proposal_id: &str) -> Result<Option<ClinicalProposal>, StoreError>;
    fn list_proposals_for_patient(
        &self,
        patient_id: &str,
    ) -> Result<Vec<ClinicalProposal>, StoreError>;
    fn reject_proposal(
        &self,
        proposal_id: &str,
        clinician_id: &str,
        clinician_name: &str,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<ClinicalProposal, GateError>;

    fn create_share_link(
        &self,
        patient_id: &str,
        passcode: &str,
        include_sensitive: bool,
        include_unstructured_notes: bool,
        now: DateTime<Utc>,
        ttl_hours: i64,
    ) -> Result<ShareLinkRecord, StoreError>;
    fn get_share_link_meta(&self, share_id: &str) -> Result<Option<ShareLinkRecord>, StoreError>;
    fn redeem_share_link(
        &self,
        share_id: &str,
        passcode: &str,
        clinician_name: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ShareSession>, StoreError>;
    fn revoke_share_link(
        &self,
        patient_id: &str,
        share_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;
    fn lookup_share_session(
        &self,
        raw_token: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<ShareSession>, StoreError>;

    fn append_audit_event(
        &self,
        patient_id: &str,
        actor_kind: &str,
        actor_id: &str,
        action: &str,
        resource_refs: Vec<String>,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<String, StoreError>;
    fn list_audit_events(&self, patient_id: &str) -> Result<Vec<AuditEventRecord>, StoreError>;
    fn verify_audit_chain(&self) -> Result<usize, String>;
    fn tamper_latest_audit_for_test(&self) -> Result<(), String>;
    fn raw_stored_json_for_test(&self, patient_id: &str) -> Result<Vec<String>, String>;
    fn corrupt_ciphertext_for_test(&self, patient_id: &str) -> Result<(), String>;
    fn tamper_sensitivity_tags_for_test(&self, patient_id: &str) -> Result<(), String>;
    fn count_patient_residual_rows_for_test(&self, patient_id: &str) -> Result<i64, String>;
    fn count_search_index_rows_for_test(&self, patient_id: Option<&str>) -> Result<i64, String>;
    fn count_sensitive_search_index_rows_for_test(&self) -> Result<i64, String>;
    fn verify_shred_table_coverage_for_test(&self) -> Result<(), String>;
    fn scan_all_plaintext_columns_for_test(&self, needle: &str) -> Result<Vec<String>, String>;
    fn try_raw_update_amendment_for_test(&self, amendment_id: &str) -> Result<(), String>;
    fn try_raw_delete_amendment_for_test(&self, amendment_id: &str) -> Result<(), String>;
    fn try_raw_truncate_amendments_for_test(&self) -> Result<(), String>;
    fn tamper_amendment_author_bypassing_triggers_for_test(
        &self,
        amendment_id: &str,
    ) -> Result<(), String>;
    fn simulate_tail_delete_amendment_bypassing_triggers_for_test(
        &self,
        patient_id: &str,
    ) -> Result<(), String>;

    fn shred_patient_vault(&self, patient_id: &str, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn shred_patient_vault_with_policy(
        &self,
        patient_id: &str,
        actor_kind: &str,
        actor_id: &str,
        reason_code: &str,
        retain_dea_tombstone: bool,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    fn is_patient_shredded(&self, patient_id: &str) -> Result<bool, StoreError>;
    fn export_audit_anchor(&self, now: DateTime<Utc>) -> Result<AuditHeadAnchor, StoreError>;
    fn fetch_envelopes_as_of(
        &self,
        patient_id: &str,
        as_of: DateTime<Utc>,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError>;

    fn save_pkce_code(&self, rec: &PkceAuthCodeRecord) -> Result<(), StoreError>;
    fn consume_pkce_code(
        &self,
        code: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<PkceAuthCodeRecord>, StoreError>;
    fn save_smart_launch_state(&self, rec: &SmartLaunchStateRecord) -> Result<(), StoreError>;
    fn consume_smart_launch_state(
        &self,
        state: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<SmartLaunchStateRecord>, StoreError>;

    fn create_step_up_challenge(
        &self,
        clinician_id: &str,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<StepUpChallengeRecord, StoreError>;
    fn create_scoped_step_up_challenge(
        &self,
        actor_id: &str,
        action_scope: &str,
        target_id: Option<&str>,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<StepUpChallengeRecord, StoreError>;
    fn verify_step_up_challenge(
        &self,
        challenge_id: &str,
        clinician_id: &str,
        nonce: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<(String, DateTime<Utc>)>, StoreError>;
    fn verify_staff_step_up_pin(
        &self,
        user_id: &str,
        step_up_pin: &str,
        client_ip: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;
    fn consume_step_up_token(
        &self,
        raw_token: &str,
        clinician_id: &str,
        proposal_id: &str,
        payload_sha256: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;
    fn consume_scoped_step_up_token(
        &self,
        raw_token: &str,
        expected_actor_id: Option<&str>,
        expected_action_scope: &str,
        expected_target_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, StoreError>;

    fn claim_proposal_for_remote_commit(
        &self,
        proposal_id: &str,
        intent_id: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;
    fn release_remote_commit_claim(&self, proposal_id: &str) -> Result<(), StoreError>;
    fn finalize_remote_commit_claim(
        &self,
        proposal_id: &str,
        claim_status: &str,
    ) -> Result<(), StoreError>;
    fn record_commit_intent(
        &self,
        intent_id: &str,
        proposal_id: &str,
        vendor: &str,
        status: &str,
        external_id: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;

    fn claim_erx_transmission(
        &self,
        proposal_id: &str,
        pharmacy_ncpdp: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError>;
    fn finalize_erx_transmission(
        &self,
        proposal_id: &str,
        external_rx_id: &str,
        status: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    fn release_erx_transmission(&self, proposal_id: &str) -> Result<(), StoreError>;

    fn upsert_user_account(
        &self,
        user_id: &str,
        role: &str,
        display_name: &str,
        npi: Option<&str>,
        passcode: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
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
    ) -> Result<(), StoreError>;
    fn verify_user_account(
        &self,
        user_id: &str,
        expected_role: &str,
        passcode: &str,
    ) -> Result<Option<AuthenticatedAccount>, StoreError>;
    fn verify_user_account_with_ip(
        &self,
        user_id: &str,
        expected_role: &str,
        passcode: &str,
        client_ip: &str,
    ) -> Result<Option<AuthenticatedAccount>, StoreError>;
    fn verify_staff_account(
        &self,
        user_id: &str,
        passcode: &str,
        client_ip: &str,
    ) -> Result<Option<AuthenticatedAccount>, StoreError>;
    fn get_account_role(&self, user_id: &str) -> Result<Option<String>, StoreError>;
    fn seed_demo_accounts(&self, now: DateTime<Utc>) -> Result<(), StoreError>;

    fn is_staff_member_of_facility(
        &self,
        user_id: &str,
        facility_id: &str,
    ) -> Result<bool, StoreError>;
    fn list_staff_facilities(&self, user_id: &str) -> Result<Vec<String>, StoreError>;
    fn is_patient_linked_to_facility(
        &self,
        patient_id: &str,
        facility_id: &str,
    ) -> Result<bool, StoreError>;
    fn link_patient_to_facility(
        &self,
        patient_id: &str,
        facility_id: &str,
    ) -> Result<(), StoreError>;
    fn list_facilities(&self) -> Result<Vec<FacilityRecord>, StoreError>;
    fn get_facility(&self, facility_id: &str) -> Result<Option<FacilityRecord>, StoreError>;
    fn upsert_facility_seed(&self, facility: &FacilityRecord) -> Result<(), StoreError>;
    fn create_facility(
        &self,
        req: &CreateFacilityRequest,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<FacilityRecord, StoreError>;

    fn record_pilot_metric(
        &self,
        latency_ms: f64,
        severity: &str,
        override_rationale: Option<&str>,
        draft_edit_distance: i64,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError>;
    fn record_pilot_feedback(&self, fb: &PilotFeedbackRecord) -> Result<(), StoreError>;
    fn get_pilot_dashboard(&self) -> Result<PilotDashboardSummary, StoreError>;

    fn has_inbasket_item(&self, item_id: &str) -> Result<bool, StoreError>;
    fn save_inbasket_item(
        &self,
        item: &InBasketItem,
        audit_actor: Option<(&str, &str, &str)>,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, StoreError>;
    fn get_inbasket_item(&self, item_id: &str) -> Result<Option<InBasketItem>, StoreError>;
    fn list_inbasket_items(
        &self,
        patient_id: Option<&str>,
        status: Option<InBasketStatus>,
    ) -> Result<Vec<InBasketItem>, StoreError>;
    fn list_patient_messages(&self, patient_id: &str) -> Result<Vec<InBasketItem>, StoreError>;
    fn raw_inbasket_ciphertexts_for_test(&self, patient_id: &str) -> Result<Vec<String>, String>;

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
    ) -> Result<MedicationStatusUpdateOutcome, MedicationLifecycleError>;

    fn list_appointments(
        &self,
        facility_id: Option<&str>,
        clinician_id: Option<&str>,
        patient_id: Option<&str>,
        date_yyyy_mm_dd: Option<&str>,
        include_clinical_reason: bool,
    ) -> Result<Vec<AppointmentRecord>, StoreError>;
    fn get_appointment(
        &self,
        appointment_id: &str,
        include_clinical_reason: bool,
    ) -> Result<Option<AppointmentRecord>, StoreError>;
    fn upsert_appointment_seed(&self, appt: &AppointmentRecord) -> Result<(), StoreError>;
    fn create_appointment(
        &self,
        req: &CreateAppointmentRequest,
        actor_id: &str,
        idempotency_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(AppointmentRecord, bool), StoreError>;
    fn request_patient_appointment(
        &self,
        patient_id: &str,
        req: &PatientAppointmentRequest,
        now: DateTime<Utc>,
    ) -> Result<AppointmentRecord, StoreError>;
    fn update_appointment_status(
        &self,
        appointment_id: &str,
        new_status: AppointmentStatus,
        actor_id: &str,
        now: DateTime<Utc>,
    ) -> Result<AppointmentRecord, StoreError>;
    fn start_appointment_visit(
        &self,
        appointment_id: &str,
        actor_id: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<StartVisitResponse, StoreError>;

    fn register_patient(
        &self,
        req: &RegisterPatientRequest,
        active_facility_id: &str,
        actor_id: &str,
        idempotency_key: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<(RegisterPatientResponse, bool), StoreError>;
    fn patch_patient_demographics(
        &self,
        patient_id: &str,
        patch: &DemographicsPatchRequest,
        if_match_version: Option<&str>,
        actor_id: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<CompiledDemographicsExt, StoreError>;
    fn list_coverages(&self, patient_id: &str) -> Result<Vec<CoverageRecord>, StoreError>;
    fn upsert_coverage_seed(&self, cov: &CoverageRecord) -> Result<(), StoreError>;
    fn add_coverage(
        &self,
        patient_id: &str,
        input: &CreateCoverageInput,
        actor_id: &str,
        idempotency_key: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<CoverageRecord, StoreError>;
    fn add_family_history(
        &self,
        patient_id: &str,
        req: &CreateFamilyHistoryRequest,
        actor_id: &str,
        idempotency_key: Option<&str>,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<StoredResourceEnvelope, StoreError>;

    fn run_cohort_query(
        &self,
        req: &CohortQueryRequest,
        active_facility_id: &str,
        actor_id: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<CohortQueryResponse, StoreError>;

    fn record_external_result_with_routing(
        &self,
        patient_id: &str,
        req: &RecordExternalResultRequest,
        actor_id: &str,
        idempotency_key: &str,
        lexicon: &ClinicalLexicon,
        now: DateTime<Utc>,
    ) -> Result<(ExternalResultResponse, bool), StoreError>;

    fn create_chart_amendment(
        &self,
        patient_id: &str,
        req: &CreateChartAmendmentRequest,
        author_id: &str,
        author_display: &str,
        idempotency_key: &str,
        now: DateTime<Utc>,
    ) -> Result<(ChartAmendmentView, bool), StoreError>;
    fn verify_patient_amendment_chain(&self, patient_id: &str) -> Result<usize, String>;
    fn get_patient_history(
        &self,
        patient_id: &str,
        include_sensitive: bool,
        lexicon: &ClinicalLexicon,
    ) -> Result<PatientHistoryResponse, StoreError>;

    fn list_superbills(&self, patient_id: &str) -> Result<Vec<SuperbillRecord>, StoreError>;
    fn get_superbill(&self, superbill_id: &str) -> Result<Option<SuperbillRecord>, StoreError>;
    fn upsert_superbill_seed(&self, sb: &SuperbillRecord) -> Result<(), StoreError>;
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
    ) -> Result<(SuperbillRecord, bool), StoreError>;
    fn preview_superbill_x12(
        &self,
        superbill_id: &str,
        now: DateTime<Utc>,
    ) -> Result<X12PreviewResponse, StoreError>;
}

/// Unified clinical store runtime enum supporting both embedded SQLite and
/// PostgreSQL 16 behind identical encrypted, HMAC-chained, consent-enforced APIs.
#[derive(Clone)]
pub enum EhrStore {
    Sqlite(SqliteBackend),
    Postgres(PostgresFhirStore),
}

pub type SqliteFhirStore = EhrStore;

macro_rules! delegate_ehr_store {
    ($self:ident, $method:ident ( $($arg:expr),* )) => {
        match $self {
            EhrStore::Sqlite(s) => EhrBackend::$method(s, $($arg),*),
            EhrStore::Postgres(p) => EhrBackend::$method(p, $($arg),*),
        }
    };
}

macro_rules! impl_ehr_store_delegation {
    ($(
        fn $name:ident ( &self $(, $arg:ident : $arg_ty:ty )* ) -> $ret:ty ;
    )*) => {
        impl EhrStore {
            $(
                #[allow(clippy::too_many_arguments)]
                pub fn $name(&self $(, $arg: $arg_ty )*) -> $ret {
                    delegate_ehr_store!(self, $name( $($arg),* ))
                }
            )*
        }

        impl EhrBackend for EhrStore {
            $(
                #[allow(clippy::too_many_arguments)]
                fn $name(&self $(, $arg: $arg_ty )*) -> $ret {
                    delegate_ehr_store!(self, $name( $($arg),* ))
                }
            )*
        }
    };
}

impl EhrStore {
    pub fn open_in_memory(audit_hmac_key: impl Into<Vec<u8>>) -> Result<Self, StoreError> {
        Ok(Self::Sqlite(SqliteBackend::open_in_memory(audit_hmac_key)?))
    }

    pub fn open_file(
        path: impl AsRef<Path>,
        audit_hmac_key: impl Into<Vec<u8>>,
    ) -> Result<Self, StoreError> {
        Ok(Self::Sqlite(SqliteBackend::open_file(
            path,
            audit_hmac_key,
        )?))
    }

    pub fn open_with_kek(
        path: Option<&Path>,
        audit_hmac_key: impl Into<Vec<u8>>,
        master_kek_secret: &[u8],
    ) -> Result<Self, StoreError> {
        Ok(Self::Sqlite(SqliteBackend::open_with_kek(
            path,
            audit_hmac_key,
            master_kek_secret,
        )?))
    }

    pub fn open_sqlite_with_key_provider(
        path: Option<&Path>,
        audit_hmac_key: impl Into<Vec<u8>>,
        key_provider: Arc<dyn KeyProvider>,
    ) -> Result<Self, StoreError> {
        Ok(Self::Sqlite(SqliteBackend::open_with_key_provider(
            path,
            audit_hmac_key,
            key_provider,
        )?))
    }

    pub fn open_postgres(
        database_url: &str,
        audit_hmac_key: impl Into<Vec<u8>>,
        key_provider: Arc<dyn KeyProvider>,
        data_class: DataClass,
    ) -> Result<Self, StoreError> {
        Ok(Self::Postgres(PostgresFhirStore::open_url(
            database_url,
            audit_hmac_key,
            key_provider,
            data_class,
        )?))
    }

    pub fn open_postgres_in_schema(
        database_url: &str,
        schema_name: &str,
        audit_hmac_key: impl Into<Vec<u8>>,
        key_provider: Arc<dyn KeyProvider>,
        data_class: DataClass,
    ) -> Result<Self, StoreError> {
        Ok(Self::Postgres(PostgresFhirStore::open_in_schema(
            database_url,
            schema_name,
            audit_hmac_key,
            key_provider,
            data_class,
        )?))
    }

    /// Opens `EhrStore::Postgres` when `NEXTEHR_DATABASE_URL` is set, or
    /// `EhrStore::Sqlite` (`NEXTEHR_DB_PATH`, default `"nextehr.db"` / `":memory:"`),
    /// always constructing a `MultiVersionKeyRing` and running the boot canary (`P0-1`).
    pub fn open_from_env(
        hmac_secret: &[u8],
        master_kek_secret: &[u8],
        data_class: DataClass,
    ) -> Result<Self, StoreError> {
        let ring = MultiVersionKeyRing::from_env(
            master_kek_secret,
            data_class == DataClass::SyntheticOnly,
        )
        .map_err(StoreError::Backend)?;
        let kp: Arc<dyn KeyProvider> = Arc::new(ring);

        if let Ok(pg_url) = std::env::var("NEXTEHR_DATABASE_URL")
            && !pg_url.trim().is_empty()
        {
            return Self::open_postgres(&pg_url, hmac_secret.to_vec(), kp, data_class);
        }

        let db_path = std::env::var("NEXTEHR_DB_PATH").unwrap_or_else(|_| "nextehr.db".to_string());
        if db_path == ":memory:" {
            Self::open_sqlite_with_key_provider(None, hmac_secret.to_vec(), kp)
        } else {
            Self::open_sqlite_with_key_provider(Some(Path::new(&db_path)), hmac_secret.to_vec(), kp)
        }
    }

    pub fn drop_isolated_postgres_schema(&self) -> Result<(), StoreError> {
        match self {
            EhrStore::Sqlite(_) => Ok(()),
            EhrStore::Postgres(pg) => pg.drop_isolated_schema(),
        }
    }
}

impl_ehr_store_delegation! {
    fn db_engine_name(&self) -> &'static str;
    fn get_db_engine_status(&self) -> Result<DbEngineStatusResponse, StoreError>;
    fn has_any_vault_initialized(&self) -> Result<bool, StoreError>;
    fn active_kek_id(&self) -> String;
    fn verify_or_init_kek_canary(&self, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn rotate_master_kek(&self, new_provider: Arc<dyn KeyProvider>, now: DateTime<Utc>) -> Result<usize, StoreError>;
    fn rotate_master_kek_to_provisioned_id(&self, new_kek_id: &str, actor_id: &str, now: DateTime<Utc>) -> Result<usize, StoreError>;
    fn ensure_search_index_current(&self, lexicon: &ClinicalLexicon) -> Result<usize, StoreError>;
    fn upsert_envelope(&self, env: &StoredResourceEnvelope) -> Result<(), StoreError>;
    fn has_resource(&self, patient_id: &str, resource_type: &str, resource_id: &str) -> Result<bool, StoreError>;
    fn record_clinician_entries(&self, patient_id: &str, envelopes: &[StoredResourceEnvelope], clinician_id: &str, action: &str, now: DateTime<Utc>) -> Result<String, StoreError>;
    fn list_patients(&self) -> Result<Vec<PatientListEntry>, StoreError>;
    fn list_patients_for_facility(&self, facility_id: &str) -> Result<Vec<PatientListEntry>, StoreError>;
    fn import_fhir_bundle(&self, patient_id: &str, bundle: &Value, source_system: &str, trust_tier: TrustTier, now: DateTime<Utc>) -> Result<usize, StoreError>;
    fn save_consent_grant(&self, grant: &ConsentGrant) -> Result<(), StoreError>;
    fn list_grants_for_patient(&self, patient_id: &str) -> Result<Vec<ConsentGrant>, StoreError>;
    fn lookup_active_grant_by_token(&self, raw_bearer: &str, now: DateTime<Utc>) -> Result<Option<ConsentGrant>, StoreError>;
    fn revoke_grant(&self, patient_id: &str, grant_id: &str, now: DateTime<Utc>) -> Result<bool, StoreError>;
    fn save_proposal(&self, proposal: &ClinicalProposal) -> Result<(), StoreError>;
    fn get_proposal(&self, proposal_id: &str) -> Result<Option<ClinicalProposal>, StoreError>;
    fn list_proposals_for_patient(&self, patient_id: &str) -> Result<Vec<ClinicalProposal>, StoreError>;
    fn reject_proposal(&self, proposal_id: &str, clinician_id: &str, clinician_name: &str, reason: &str, now: DateTime<Utc>) -> Result<ClinicalProposal, GateError>;
    fn create_share_link(&self, patient_id: &str, passcode: &str, include_sensitive: bool, include_unstructured_notes: bool, now: DateTime<Utc>, ttl_hours: i64) -> Result<ShareLinkRecord, StoreError>;
    fn get_share_link_meta(&self, share_id: &str) -> Result<Option<ShareLinkRecord>, StoreError>;
    fn redeem_share_link(&self, share_id: &str, passcode: &str, clinician_name: &str, now: DateTime<Utc>) -> Result<Option<ShareSession>, StoreError>;
    fn revoke_share_link(&self, patient_id: &str, share_id: &str, now: DateTime<Utc>) -> Result<bool, StoreError>;
    fn lookup_share_session(&self, raw_token: &str, now: DateTime<Utc>) -> Result<Option<ShareSession>, StoreError>;
    fn append_audit_event(&self, patient_id: &str, actor_kind: &str, actor_id: &str, action: &str, resource_refs: Vec<String>, payload_sha256: &str, now: DateTime<Utc>) -> Result<String, StoreError>;
    fn list_audit_events(&self, patient_id: &str) -> Result<Vec<AuditEventRecord>, StoreError>;
    fn verify_audit_chain(&self) -> Result<usize, String>;
    fn tamper_latest_audit_for_test(&self) -> Result<(), String>;
    fn raw_stored_json_for_test(&self, patient_id: &str) -> Result<Vec<String>, String>;
    fn corrupt_ciphertext_for_test(&self, patient_id: &str) -> Result<(), String>;
    fn tamper_sensitivity_tags_for_test(&self, patient_id: &str) -> Result<(), String>;
    fn count_patient_residual_rows_for_test(&self, patient_id: &str) -> Result<i64, String>;
    fn count_search_index_rows_for_test(&self, patient_id: Option<&str>) -> Result<i64, String>;
    fn count_sensitive_search_index_rows_for_test(&self) -> Result<i64, String>;
    fn verify_shred_table_coverage_for_test(&self) -> Result<(), String>;
    fn scan_all_plaintext_columns_for_test(&self, needle: &str) -> Result<Vec<String>, String>;
    fn try_raw_update_amendment_for_test(&self, amendment_id: &str) -> Result<(), String>;
    fn try_raw_delete_amendment_for_test(&self, amendment_id: &str) -> Result<(), String>;
    fn try_raw_truncate_amendments_for_test(&self) -> Result<(), String>;
    fn tamper_amendment_author_bypassing_triggers_for_test(&self, amendment_id: &str) -> Result<(), String>;
    fn simulate_tail_delete_amendment_bypassing_triggers_for_test(&self, patient_id: &str) -> Result<(), String>;
    fn shred_patient_vault(&self, patient_id: &str, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn shred_patient_vault_with_policy(&self, patient_id: &str, actor_kind: &str, actor_id: &str, reason_code: &str, retain_dea_tombstone: bool, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn is_patient_shredded(&self, patient_id: &str) -> Result<bool, StoreError>;
    fn export_audit_anchor(&self, now: DateTime<Utc>) -> Result<AuditHeadAnchor, StoreError>;
    fn fetch_envelopes_as_of(&self, patient_id: &str, as_of: DateTime<Utc>) -> Result<Vec<StoredResourceEnvelope>, StoreError>;
    fn save_pkce_code(&self, rec: &PkceAuthCodeRecord) -> Result<(), StoreError>;
    fn consume_pkce_code(&self, code: &str, now: DateTime<Utc>) -> Result<Option<PkceAuthCodeRecord>, StoreError>;
    fn save_smart_launch_state(&self, rec: &SmartLaunchStateRecord) -> Result<(), StoreError>;
    fn consume_smart_launch_state(&self, state: &str, now: DateTime<Utc>) -> Result<Option<SmartLaunchStateRecord>, StoreError>;
    fn create_step_up_challenge(&self, clinician_id: &str, proposal_id: &str, payload_sha256: &str, now: DateTime<Utc>) -> Result<StepUpChallengeRecord, StoreError>;
    fn create_scoped_step_up_challenge(&self, actor_id: &str, action_scope: &str, target_id: Option<&str>, proposal_id: &str, payload_sha256: &str, now: DateTime<Utc>) -> Result<StepUpChallengeRecord, StoreError>;
    fn verify_step_up_challenge(&self, challenge_id: &str, clinician_id: &str, nonce: &str, now: DateTime<Utc>) -> Result<Option<(String, DateTime<Utc>)>, StoreError>;
    fn verify_staff_step_up_pin(&self, user_id: &str, step_up_pin: &str, client_ip: &str, now: DateTime<Utc>) -> Result<bool, StoreError>;
    fn consume_step_up_token(&self, raw_token: &str, clinician_id: &str, proposal_id: &str, payload_sha256: &str, now: DateTime<Utc>) -> Result<bool, StoreError>;
    fn consume_scoped_step_up_token(&self, raw_token: &str, expected_actor_id: Option<&str>, expected_action_scope: &str, expected_target_id: Option<&str>, now: DateTime<Utc>) -> Result<Option<String>, StoreError>;
    fn claim_proposal_for_remote_commit(&self, proposal_id: &str, intent_id: &str, now: DateTime<Utc>) -> Result<bool, StoreError>;
    fn release_remote_commit_claim(&self, proposal_id: &str) -> Result<(), StoreError>;
    fn finalize_remote_commit_claim(&self, proposal_id: &str, claim_status: &str) -> Result<(), StoreError>;
    fn record_commit_intent(&self, intent_id: &str, proposal_id: &str, vendor: &str, status: &str, external_id: Option<&str>, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn claim_erx_transmission(&self, proposal_id: &str, pharmacy_ncpdp: &str, now: DateTime<Utc>) -> Result<bool, StoreError>;
    fn finalize_erx_transmission(&self, proposal_id: &str, external_rx_id: &str, status: &str, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn release_erx_transmission(&self, proposal_id: &str) -> Result<(), StoreError>;
    fn upsert_user_account(&self, user_id: &str, role: &str, display_name: &str, npi: Option<&str>, passcode: &str, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn upsert_staff_account(&self, user_id: &str, role: StaffRole, display_name: &str, npi: Option<&str>, default_facility_id: &str, login_passcode: &str, step_up_pin: &str, facility_memberships: &[&str], now: DateTime<Utc>) -> Result<(), StoreError>;
    fn verify_user_account(&self, user_id: &str, expected_role: &str, passcode: &str) -> Result<Option<AuthenticatedAccount>, StoreError>;
    fn verify_user_account_with_ip(&self, user_id: &str, expected_role: &str, passcode: &str, client_ip: &str) -> Result<Option<AuthenticatedAccount>, StoreError>;
    fn verify_staff_account(&self, user_id: &str, passcode: &str, client_ip: &str) -> Result<Option<AuthenticatedAccount>, StoreError>;
    fn get_account_role(&self, user_id: &str) -> Result<Option<String>, StoreError>;
    fn seed_demo_accounts(&self, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn is_staff_member_of_facility(&self, user_id: &str, facility_id: &str) -> Result<bool, StoreError>;
    fn list_staff_facilities(&self, user_id: &str) -> Result<Vec<String>, StoreError>;
    fn is_patient_linked_to_facility(&self, patient_id: &str, facility_id: &str) -> Result<bool, StoreError>;
    fn link_patient_to_facility(&self, patient_id: &str, facility_id: &str) -> Result<(), StoreError>;
    fn list_facilities(&self) -> Result<Vec<FacilityRecord>, StoreError>;
    fn get_facility(&self, facility_id: &str) -> Result<Option<FacilityRecord>, StoreError>;
    fn upsert_facility_seed(&self, facility: &FacilityRecord) -> Result<(), StoreError>;
    fn create_facility(&self, req: &CreateFacilityRequest, actor_id: &str, now: DateTime<Utc>) -> Result<FacilityRecord, StoreError>;
    fn record_pilot_metric(&self, latency_ms: f64, severity: &str, override_rationale: Option<&str>, draft_edit_distance: i64, now: DateTime<Utc>) -> Result<(), StoreError>;
    fn record_pilot_feedback(&self, fb: &PilotFeedbackRecord) -> Result<(), StoreError>;
    fn get_pilot_dashboard(&self) -> Result<PilotDashboardSummary, StoreError>;
    fn has_inbasket_item(&self, item_id: &str) -> Result<bool, StoreError>;
    fn save_inbasket_item(&self, item: &InBasketItem, audit_actor: Option<(&str, &str, &str)>, now: DateTime<Utc>) -> Result<Option<String>, StoreError>;
    fn get_inbasket_item(&self, item_id: &str) -> Result<Option<InBasketItem>, StoreError>;
    fn list_inbasket_items(&self, patient_id: Option<&str>, status: Option<InBasketStatus>) -> Result<Vec<InBasketItem>, StoreError>;
    fn list_patient_messages(&self, patient_id: &str) -> Result<Vec<InBasketItem>, StoreError>;
    fn raw_inbasket_ciphertexts_for_test(&self, patient_id: &str) -> Result<Vec<String>, String>;
    fn update_medication_status(&self, patient_id: &str, med_resource_id: &str, new_status: &str, status_reason_code: Option<&str>, reason_text: &str, hold_resume_date: Option<&str>, expected_readset_sha256: Option<&str>, clinician_id: &str, clinician_name: &str, now: DateTime<Utc>) -> Result<MedicationStatusUpdateOutcome, MedicationLifecycleError>;
    fn list_appointments(&self, facility_id: Option<&str>, clinician_id: Option<&str>, patient_id: Option<&str>, date_yyyy_mm_dd: Option<&str>, include_clinical_reason: bool) -> Result<Vec<AppointmentRecord>, StoreError>;
    fn get_appointment(&self, appointment_id: &str, include_clinical_reason: bool) -> Result<Option<AppointmentRecord>, StoreError>;
    fn upsert_appointment_seed(&self, appt: &AppointmentRecord) -> Result<(), StoreError>;
    fn create_appointment(&self, req: &CreateAppointmentRequest, actor_id: &str, idempotency_key: &str, now: DateTime<Utc>) -> Result<(AppointmentRecord, bool), StoreError>;
    fn request_patient_appointment(&self, patient_id: &str, req: &PatientAppointmentRequest, now: DateTime<Utc>) -> Result<AppointmentRecord, StoreError>;
    fn update_appointment_status(&self, appointment_id: &str, new_status: AppointmentStatus, actor_id: &str, now: DateTime<Utc>) -> Result<AppointmentRecord, StoreError>;
    fn start_appointment_visit(&self, appointment_id: &str, actor_id: &str, lexicon: &ClinicalLexicon, now: DateTime<Utc>) -> Result<StartVisitResponse, StoreError>;
    fn register_patient(&self, req: &RegisterPatientRequest, active_facility_id: &str, actor_id: &str, idempotency_key: &str, lexicon: &ClinicalLexicon, now: DateTime<Utc>) -> Result<(RegisterPatientResponse, bool), StoreError>;
    fn patch_patient_demographics(&self, patient_id: &str, patch: &DemographicsPatchRequest, if_match_version: Option<&str>, actor_id: &str, lexicon: &ClinicalLexicon, now: DateTime<Utc>) -> Result<CompiledDemographicsExt, StoreError>;
    fn list_coverages(&self, patient_id: &str) -> Result<Vec<CoverageRecord>, StoreError>;
    fn upsert_coverage_seed(&self, cov: &CoverageRecord) -> Result<(), StoreError>;
    fn add_coverage(&self, patient_id: &str, input: &CreateCoverageInput, actor_id: &str, idempotency_key: Option<&str>, now: DateTime<Utc>) -> Result<CoverageRecord, StoreError>;
    fn add_family_history(&self, patient_id: &str, req: &CreateFamilyHistoryRequest, actor_id: &str, idempotency_key: Option<&str>, lexicon: &ClinicalLexicon, now: DateTime<Utc>) -> Result<StoredResourceEnvelope, StoreError>;
    fn run_cohort_query(&self, req: &CohortQueryRequest, active_facility_id: &str, actor_id: &str, lexicon: &ClinicalLexicon, now: DateTime<Utc>) -> Result<CohortQueryResponse, StoreError>;
    fn record_external_result_with_routing(&self, patient_id: &str, req: &RecordExternalResultRequest, actor_id: &str, idempotency_key: &str, lexicon: &ClinicalLexicon, now: DateTime<Utc>) -> Result<(ExternalResultResponse, bool), StoreError>;
    fn create_chart_amendment(&self, patient_id: &str, req: &CreateChartAmendmentRequest, author_id: &str, author_display: &str, idempotency_key: &str, now: DateTime<Utc>) -> Result<(ChartAmendmentView, bool), StoreError>;
    fn verify_patient_amendment_chain(&self, patient_id: &str) -> Result<usize, String>;
    fn get_patient_history(&self, patient_id: &str, include_sensitive: bool, lexicon: &ClinicalLexicon) -> Result<PatientHistoryResponse, StoreError>;
    fn list_superbills(&self, patient_id: &str) -> Result<Vec<SuperbillRecord>, StoreError>;
    fn get_superbill(&self, superbill_id: &str) -> Result<Option<SuperbillRecord>, StoreError>;
    fn upsert_superbill_seed(&self, sb: &SuperbillRecord) -> Result<(), StoreError>;
    fn create_superbill(&self, patient_id: &str, req: &CreateSuperbillRequest, rendering_clinician_id: &str, rendering_clinician_name: &str, rendering_npi: &str, idempotency_key: &str, lexicon: &ClinicalLexicon, now: DateTime<Utc>) -> Result<(SuperbillRecord, bool), StoreError>;
    fn preview_superbill_x12(&self, superbill_id: &str, now: DateTime<Utc>) -> Result<X12PreviewResponse, StoreError>;
}

#[async_trait]
impl ClinicalReadStore for EhrStore {
    async fn fetch_patient_envelopes(
        &self,
        patient_id: &str,
    ) -> Result<Vec<StoredResourceEnvelope>, StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.fetch_patient_envelopes(patient_id).await,
            EhrStore::Postgres(p) => p.fetch_patient_envelopes(patient_id).await,
        }
    }
}

#[async_trait]
impl ProposalCommitTarget for EhrStore {
    async fn commit_verified_proposal(
        &self,
        proposal: &ClinicalProposal,
        live_chart: &CompiledChart,
        clinician: &VerifiedHumanClinician,
        sign_req: &SignOffRequest,
        now: DateTime<Utc>,
    ) -> Result<CommitOutcome, GateError> {
        match self {
            EhrStore::Sqlite(s) => {
                s.commit_verified_proposal(proposal, live_chart, clinician, sign_req, now)
                    .await
            }
            EhrStore::Postgres(p) => {
                p.commit_verified_proposal(proposal, live_chart, clinician, sign_req, now)
                    .await
            }
        }
    }
}

#[async_trait]
impl VaultStore for EhrStore {
    async fn upsert_envelope_async(&self, env: &StoredResourceEnvelope) -> Result<(), StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.upsert_envelope_async(env).await,
            EhrStore::Postgres(p) => p.upsert_envelope_async(env).await,
        }
    }

    async fn list_patients_async(&self) -> Result<Vec<PatientListEntry>, StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.list_patients_async().await,
            EhrStore::Postgres(p) => p.list_patients_async().await,
        }
    }

    async fn shred_vault_async(
        &self,
        patient_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.shred_vault_async(patient_id, now).await,
            EhrStore::Postgres(p) => p.shred_vault_async(patient_id, now).await,
        }
    }

    async fn verify_audit_chain_async(&self) -> Result<usize, StoreError> {
        match self {
            EhrStore::Sqlite(s) => s.verify_audit_chain_async().await,
            EhrStore::Postgres(p) => p.verify_audit_chain_async().await,
        }
    }

    fn active_kek_id(&self) -> String {
        EhrStore::active_kek_id(self)
    }
}
