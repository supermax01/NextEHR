use crate::store::SqliteFhirStore;
use chrono::{DateTime, Duration, Utc};
use nextehr_core::consent::ConsentGrant;
use nextehr_core::fhir::{StoreError, StoredResourceEnvelope, sha256_hex};
use nextehr_core::trust::TrustTier;
use serde_json::json;

pub const MARIA_ID: &str = "patient-maria-garcia";
pub const MARCUS_ID: &str = "patient-marcus-vance";
pub const DEMO_MCP_TOKEN: &str = "nextehr-demo-patient-token";

/// Seeds two clinically realistic, adversarial US synthetic patients into `SqliteFhirStore`:
/// 1. Maria Elena Garcia: T2DM + CKD Stage 3b (eGFR 28, SCr 1.92 mg/dL + duplicate Quest lab in umol/L)
///    + AFib on Warfarin 5mg + Lisinopril 20mg + active Metformin 1000mg BID (live hazard)
///    + Penicillin anaphylaxis + uncoded "Sulfonamides - rash" allergy
///    + 42 CFR Part 2-protected SUD counseling note + Buprenorphine 8mg (sensitive inference!)
///    + quarantined modifierExtension resource
/// 2. Marcus Vance: Hypertension + Unknown allergy status (no NKDA) + missing SCr + self-reported BP
pub fn seed_synthetic_patients(
    store: &SqliteFhirStore,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    seed_maria(store, now)?;
    seed_marcus(store, now)?;

    // Seed a ready-to-test default Patient MCP grant (all sensitive categories OFF by default!)
    let grant = ConsentGrant::default_patient_mcp(
        "grant-maria-default",
        MARIA_ID,
        "Claude / Personal Health Agent",
        sha256_hex(DEMO_MCP_TOKEN.as_bytes()),
        now,
        24,
    );
    store.save_consent_grant(&grant)?;
    store.seed_demo_accounts(now)?;
    Ok(())
}

fn seed_maria(store: &SqliteFhirStore, now: DateTime<Utc>) -> Result<(), StoreError> {
    let items = vec![
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(365),
            None,
            json!({
                "resourceType": "Patient",
                "id": MARIA_ID,
                "name": [{ "text": "Maria Elena Garcia", "family": "Garcia", "given": ["Maria", "Elena"] }],
                "gender": "female",
                "birthDate": "1958-04-12",
                "codeStatus": "Full Code"
            }),
        )
        .unwrap(),
        // Documented Penicillin anaphylaxis (RxNorm 7980)
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(300),
            None,
            json!({
                "resourceType": "AllergyIntolerance",
                "id": "allergy-pcn",
                "criticality": "high",
                "verificationStatus": { "coding": [{ "code": "confirmed" }] },
                "code": {
                    "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "7980", "display": "Penicillin" }],
                    "text": "Penicillin"
                },
                "reaction": [{ "manifestation": [{ "text": "Anaphylaxis / airway edema" }] }]
            }),
        )
        .unwrap(),
        // Uncoded free-text allergy testing Indeterminate/Match safety behavior
        StoredResourceEnvelope::new(
            MARIA_ID,
            "patient-intake",
            TrustTier::PatientSelfReported,
            "v1",
            now - Duration::days(90),
            None,
            json!({
                "resourceType": "AllergyIntolerance",
                "id": "allergy-sulfa-text",
                "criticality": "low",
                "verificationStatus": { "coding": [{ "code": "unconfirmed" }] },
                "code": { "text": "Sulfonamides - hives" },
                "reaction": [{ "manifestation": [{ "text": "Urticaria" }] }]
            }),
        )
        .unwrap(),
        // Conditions
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(200),
            None,
            json!({
                "resourceType": "Condition",
                "id": "cond-t2dm",
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "code": { "coding": [{ "system": "http://snomed.info/sct", "code": "44054006", "display": "Type 2 diabetes mellitus" }], "text": "Type 2 diabetes mellitus" }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(120),
            None,
            json!({
                "resourceType": "Condition",
                "id": "cond-ckd3b",
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "code": { "coding": [{ "system": "http://snomed.info/sct", "code": "700379002", "display": "Chronic kidney disease stage 3B" }], "text": "Chronic kidney disease stage 3B" }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(180),
            None,
            json!({
                "resourceType": "Condition",
                "id": "cond-afib",
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "code": { "coding": [{ "system": "http://snomed.info/sct", "code": "49436004", "display": "Atrial fibrillation" }], "text": "Atrial fibrillation" }
            }),
        )
        .unwrap(),
        // Active Medications: Warfarin, Lisinopril, Metformin (triggers renal block at eGFR 28!)
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v2",
            now - Duration::days(45),
            Some(now - Duration::days(45)),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-warfarin",
                "status": "active",
                "medicationCodeableConcept": {
                    "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "11289", "display": "Warfarin 5 MG Oral Tablet" }],
                    "text": "Warfarin 5mg daily"
                },
                "dosageInstruction": [{
                    "text": "Take 5 mg by mouth once daily",
                    "doseAndRate": [{ "doseQuantity": { "value": 5.0, "unit": "mg" } }],
                    "timing": { "repeat": { "frequency": 1 } }
                }]
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(60),
            Some(now - Duration::days(60)),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-lisinopril",
                "status": "active",
                "medicationCodeableConcept": {
                    "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "29046", "display": "Lisinopril 20 MG Oral Tablet" }],
                    "text": "Lisinopril 20mg daily"
                },
                "dosageInstruction": [{
                    "text": "Take 20 mg by mouth once daily",
                    "doseAndRate": [{ "doseQuantity": { "value": 20.0, "unit": "mg" } }],
                    "timing": { "repeat": { "frequency": 1 } }
                }]
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(90),
            Some(now - Duration::days(90)),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-metformin",
                "status": "active",
                "medicationCodeableConcept": {
                    "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "6809", "display": "Metformin 1000 MG" }],
                    "text": "Metformin 1000mg BID"
                },
                "dosageInstruction": [{
                    "text": "Take 1000 mg by mouth twice daily",
                    "doseAndRate": [{ "doseQuantity": { "value": 1000.0, "unit": "mg" } }],
                    "timing": { "repeat": { "frequency": 2 } }
                }]
            }),
        )
        .unwrap(),
        // Stopped medication (to test citation polarity check!)
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v2",
            now - Duration::days(150),
            Some(now - Duration::days(150)),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-apixaban-stopped",
                "status": "stopped",
                "medicationCodeableConcept": {
                    "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "1364430", "display": "Apixaban 5 MG" }],
                    "text": "Apixaban 5mg BID (discontinued)"
                }
            }),
        )
        .unwrap(),
        // Sensitive SUD medication (Buprenorphine) — MUST be hidden by inferred_sensitivity unless consented!
        StoredResourceEnvelope::new(
            MARIA_ID,
            "opioid-clinic-part2",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(30),
            Some(now - Duration::days(30)),
            json!({
                "resourceType": "MedicationStatement",
                "id": "med-buprenorphine-part2",
                "status": "active",
                "meta": { "security": [{ "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode", "code": "42CFRPART2" }] },
                "medicationCodeableConcept": {
                    "coding": [{ "system": "http://www.nlm.nih.gov/research/umls/rxnorm", "code": "1819", "display": "Buprenorphine 8 MG Sublingual" }],
                    "text": "Buprenorphine 8mg SL daily"
                }
            }),
        )
        .unwrap(),
        // Sensitive 42 CFR Part 2 behavioral/SUD counseling note
        StoredResourceEnvelope::new(
            MARIA_ID,
            "opioid-clinic-part2",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(14),
            Some(now - Duration::days(14)),
            json!({
                "resourceType": "DocumentReference",
                "id": "doc-part2-sud-counseling",
                "status": "current",
                "description": "42 CFR Part 2 SUD Recovery Counseling Note",
                "meta": { "security": [{ "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode", "code": "42CFRPART2" }] },
                "content": [{
                    "attachment": {
                        "contentType": "text/plain",
                        "title": "SUD Counseling Note",
                        "dataText": "Confidential 42 CFR Part 2 substance use disorder counseling session; stable on maintenance therapy."
                    }
                }]
            }),
        )
        .unwrap(),
        // Labs: Creatinine trend (older 1.54 mg/dL -> latest 1.92 mg/dL, plus Quest umol/L duplicate)
        StoredResourceEnvelope::new(
            MARIA_ID,
            "labcorp",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(90),
            Some(now - Duration::days(90)),
            json!({
                "resourceType": "Observation",
                "id": "obs-scr-1",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "2160-0", "display": "Serum Creatinine" }] },
                "valueQuantity": { "value": 1.54, "unit": "mg/dL" }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARIA_ID,
            "quest",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(5),
            Some(now - Duration::days(5)),
            json!({
                "resourceType": "Observation",
                "id": "obs-scr-2",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "2160-0", "display": "Serum Creatinine" }] },
                "valueQuantity": { "value": 169.7, "unit": "umol/L" }
            }),
        )
        .unwrap(),
        // Verified eGFR trend (36 -> 28)
        StoredResourceEnvelope::new(
            MARIA_ID,
            "labcorp",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(90),
            Some(now - Duration::days(90)),
            json!({
                "resourceType": "Observation",
                "id": "obs-egfr-1",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "98979-8", "display": "eGFR (CKD-EPI 2021)" }] },
                "valueQuantity": { "value": 36.0, "unit": "mL/min/1.73m2" }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARIA_ID,
            "quest",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(5),
            Some(now - Duration::days(5)),
            json!({
                "resourceType": "Observation",
                "id": "obs-egfr-2",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "98979-8", "display": "eGFR (CKD-EPI 2021)" }] },
                "valueQuantity": { "value": 28.0, "unit": "mL/min/1.73m2" }
            }),
        )
        .unwrap(),
        // Potassium 5.2 mmol/L (mildly elevated on Lisinopril!)
        StoredResourceEnvelope::new(
            MARIA_ID,
            "quest",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(5),
            Some(now - Duration::days(5)),
            json!({
                "resourceType": "Observation",
                "id": "obs-k-1",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "2823-3", "display": "Serum Potassium" }] },
                "valueQuantity": { "value": 5.2, "unit": "mEq/L" }
            }),
        )
        .unwrap(),
        // HbA1c trend (8.1% -> 7.4%)
        StoredResourceEnvelope::new(
            MARIA_ID,
            "labcorp",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(90),
            Some(now - Duration::days(90)),
            json!({
                "resourceType": "Observation",
                "id": "obs-a1c-1",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "4548-4", "display": "Hemoglobin A1c" }] },
                "valueQuantity": { "value": 8.1, "unit": "%" }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARIA_ID,
            "quest",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(5),
            Some(now - Duration::days(5)),
            json!({
                "resourceType": "Observation",
                "id": "obs-a1c-2",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "4548-4", "display": "Hemoglobin A1c" }] },
                "valueQuantity": { "value": 7.4, "unit": "%" }
            }),
        )
        .unwrap(),
        // Verified Weight 58 kg & INR 2.4
        StoredResourceEnvelope::new(
            MARIA_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(10),
            Some(now - Duration::days(10)),
            json!({
                "resourceType": "Observation",
                "id": "obs-wt-1",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "29463-7", "display": "Body Weight" }] },
                "valueQuantity": { "value": 58.0, "unit": "kg" }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARIA_ID,
            "quest",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(5),
            Some(now - Duration::days(5)),
            json!({
                "resourceType": "Observation",
                "id": "obs-inr-1",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "6301-6", "display": "INR" }] },
                "valueQuantity": { "value": 2.4, "unit": "{INR}" }
            }),
        )
        .unwrap(),
        // Quarantined resource with unrecognized modifierExtension
        StoredResourceEnvelope::new(
            MARIA_ID,
            "external-hie",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(20),
            Some(now - Duration::days(20)),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-quarantined-modext",
                "status": "active",
                "modifierExtension": [{ "url": "https://example.org/unknown-negation", "valueBoolean": true }],
                "medicationCodeableConcept": { "text": "Clopidogrel 75mg (modifier test)" }
            }),
        )
        .unwrap(),
    ];

    for env in items {
        store.upsert_envelope(&env)?;
    }
    Ok(())
}

fn seed_marcus(store: &SqliteFhirStore, now: DateTime<Utc>) -> Result<(), StoreError> {
    let items = vec![
        StoredResourceEnvelope::new(
            MARCUS_ID,
            "clinic-ehr",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(200),
            None,
            json!({
                "resourceType": "Patient",
                "id": MARCUS_ID,
                "name": [{ "text": "Marcus Vance", "family": "Vance", "given": ["Marcus"] }],
                "gender": "male",
                "birthDate": "1972-09-03",
                "codeStatus": "Full Code"
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARCUS_ID,
            "clinic-ehr",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(100),
            None,
            json!({
                "resourceType": "Condition",
                "id": "cond-htn",
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "code": { "text": "Essential hypertension" }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            MARCUS_ID,
            "apple-health",
            TrustTier::PatientDeviceStructured,
            "v1",
            now - Duration::days(2),
            Some(now - Duration::days(2)),
            json!({
                "resourceType": "Observation",
                "id": "obs-bp-home",
                "status": "final",
                "code": { "coding": [{ "system": "http://loinc.org", "code": "8480-6", "display": "Systolic BP" }] },
                "valueQuantity": { "value": 148.0, "unit": "mmHg" }
            }),
        )
        .unwrap(),
    ];
    for env in items {
        store.upsert_envelope(&env)?;
    }
    Ok(())
}
