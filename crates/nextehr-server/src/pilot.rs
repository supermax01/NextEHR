use crate::store::{PilotDashboardSummary, PilotFeedbackRecord, SqliteFhirStore};
use chrono::Utc;
use nextehr_core::fhir::StoreError;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Debug, Deserialize)]
pub struct SubmitPilotFeedbackReq {
    pub clinician_id: String,
    pub sus_score: f64,
    pub nasa_tlx_load: f64,
    pub notes: String,
}

pub fn save_feedback(
    store: &SqliteFhirStore,
    req: SubmitPilotFeedbackReq,
) -> Result<PilotFeedbackRecord, StoreError> {
    let rec = PilotFeedbackRecord {
        feedback_id: format!("fb-{}", Uuid::new_v4()),
        clinician_id: req.clinician_id,
        sus_score: req.sus_score.clamp(0.0, 100.0),
        nasa_tlx_load: req.nasa_tlx_load.clamp(0.0, 100.0),
        notes: req.notes,
        created_at: Utc::now(),
    };
    store.record_pilot_feedback(&rec)?;
    Ok(rec)
}

pub fn dashboard(store: &SqliteFhirStore) -> Result<PilotDashboardSummary, StoreError> {
    store.get_pilot_dashboard()
}
