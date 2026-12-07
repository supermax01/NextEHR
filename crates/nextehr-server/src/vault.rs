use crate::store::{PatientListEntry, SqliteFhirStore};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use nextehr_core::fhir::{ClinicalReadStore, StoreError, StoredResourceEnvelope};

/// Storage abstraction allowing SQLite or future Postgres/KMS backends
/// to sit cleanly behind NextEHR's consent firewall and write gate.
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

#[async_trait]
impl VaultStore for SqliteFhirStore {
    async fn upsert_envelope_async(&self, env: &StoredResourceEnvelope) -> Result<(), StoreError> {
        self.upsert_envelope(env)
    }

    async fn list_patients_async(&self) -> Result<Vec<PatientListEntry>, StoreError> {
        self.list_patients()
    }

    async fn shred_vault_async(
        &self,
        patient_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), StoreError> {
        self.shred_patient_vault(patient_id, now)
    }

    async fn verify_audit_chain_async(&self) -> Result<usize, StoreError> {
        self.verify_audit_chain().map_err(StoreError::Backend)
    }

    fn active_kek_id(&self) -> String {
        SqliteFhirStore::active_kek_id(self)
    }
}
