use crate::store::SqliteFhirStore;
use chrono::{DateTime, Duration, Utc};
use nextehr_core::consent::ConsentGrant;
use nextehr_core::fhir::{StoreError, StoredResourceEnvelope, sha256_hex};
use nextehr_core::trust::TrustTier;
use serde_json::json;

pub const MARIA_ID: &str = "patient-maria-garcia";
pub const MARCUS_ID: &str = "patient-marcus-vance";
pub const DAVID_ID: &str = "patient-david-chen";
pub const DEMO_MCP_TOKEN: &str = "nextehr-demo-patient-token";

/// Seeds three clinically realistic, adversarial US synthetic patients into `SqliteFhirStore`:
/// 1. Maria Elena Garcia: T2DM + CKD Stage 3b (eGFR 28, SCr 1.92 mg/dL + duplicate Quest lab in umol/L)
///    + AFib on Warfarin 5mg + Lisinopril 20mg + active Metformin 1000mg BID (live hazard)
///    + Penicillin anaphylaxis + uncoded "Sulfonamides - hives" allergy
///    + 42 CFR Part 2-protected SUD counseling note + Buprenorphine 8mg (sensitive inference!)
///    + quarantined modifierExtension resource + recent outpatient encounter
/// 2. Marcus Vance: Hypertension + Unknown allergy status (no NKDA) + missing SCr + self-reported BP
///    + recent outpatient encounter
/// 3. David Chen: HFrEF (LVEF 35%) + CAD s/p PCI-DES + Gout + T2DM + NKDA + CYP2C19 *2/*2 Poor
///    Metabolizer on Clopidogrel (PGx Block) + Carvedilol + Sacubitril/Valsartan + Allopurinol
///    + verified clinic vitals, labs, 2 encounters, and 2 linked signed clinical notes
pub fn seed_synthetic_patients(
    store: &SqliteFhirStore,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    seed_maria(store, now)?;
    seed_marcus(store, now)?;
    seed_david(store, now)?;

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

/// Idempotent v0.8 fixture top-up for an already-seeded SyntheticOnly DB.
pub fn ensure_v08_demo_fixtures(
    store: &SqliteFhirStore,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    let patients = store.list_patients()?;
    if !patients.iter().any(|p| p.patient_id == DAVID_ID) && !store.is_patient_shredded(DAVID_ID)? {
        seed_david(store, now)?;
    }
    if patients.iter().any(|p| p.patient_id == MARIA_ID)
        && !store.has_resource(MARIA_ID, "Encounter", "enc-maria-ckd-dm-followup")?
    {
        store.upsert_envelope(&maria_v08_encounter(now))?;
    }
    if patients.iter().any(|p| p.patient_id == MARCUS_ID)
        && !store.has_resource(MARCUS_ID, "Encounter", "enc-marcus-htn-visit")?
    {
        store.upsert_envelope(&marcus_v08_encounter(now))?;
    }
    store.seed_demo_accounts(now)?;
    Ok(())
}

fn maria_v08_encounter(now: DateTime<Utc>) -> StoredResourceEnvelope {
    StoredResourceEnvelope::new(
        MARIA_ID,
        "epic-us-core",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        now - Duration::days(5),
        Some(now - Duration::days(5)),
        json!({
            "resourceType": "Encounter",
            "id": "enc-maria-ckd-dm-followup",
            "status": "finished",
            "class": {
                "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode",
                "code": "AMB",
                "display": "Outpatient"
            },
            "type": [{ "text": "Office visit" }],
            "subject": { "reference": format!("Patient/{}", MARIA_ID) },
            "period": {
                "start": (now - Duration::days(5)).to_rfc3339(),
                "end": (now - Duration::days(5) + Duration::minutes(30)).to_rfc3339()
            },
            "reasonCode": [{ "text": "Diabetes and CKD stage 3b follow-up; anticoagulation review" }],
            "participant": [{ "individual": { "display": "Dr. Elena Rostova, MD" } }]
        }),
    )
    .unwrap()
}

fn marcus_v08_encounter(now: DateTime<Utc>) -> StoredResourceEnvelope {
    StoredResourceEnvelope::new(
        MARCUS_ID,
        "clinic-ehr",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        now - Duration::days(21),
        Some(now - Duration::days(21)),
        json!({
            "resourceType": "Encounter",
            "id": "enc-marcus-htn-visit",
            "status": "finished",
            "class": {
                "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode",
                "code": "AMB",
                "display": "Outpatient"
            },
            "type": [{ "text": "Office visit" }],
            "subject": { "reference": format!("Patient/{}", MARCUS_ID) },
            "period": {
                "start": (now - Duration::days(21)).to_rfc3339(),
                "end": (now - Duration::days(21) + Duration::minutes(20)).to_rfc3339()
            },
            "reasonCode": [{ "text": "Hypertension follow-up; home blood pressure review" }],
            "participant": [{ "individual": { "display": "Dr. Elena Rostova, MD" } }]
        }),
    )
    .unwrap()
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
        maria_v08_encounter(now),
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
        marcus_v08_encounter(now),
    ];
    for env in items {
        store.upsert_envelope(&env)?;
    }
    Ok(())
}

fn david_vital(
    id: &str,
    codings: serde_json::Value,
    value: f64,
    unit: &str,
    ts: DateTime<Utc>,
) -> StoredResourceEnvelope {
    StoredResourceEnvelope::new(
        DAVID_ID,
        "epic-us-core",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        ts,
        Some(ts),
        json!({
            "resourceType": "Observation",
            "id": id,
            "status": "final",
            "category": [{
                "coding": [{
                    "system": "http://terminology.hl7.org/CodeSystem/observation-category",
                    "code": "vital-signs"
                }]
            }],
            "code": { "coding": codings },
            "subject": { "reference": format!("Patient/{}", DAVID_ID) },
            "valueQuantity": {
                "value": value,
                "unit": unit,
                "system": "http://unitsofmeasure.org",
                "code": unit
            }
        }),
    )
    .unwrap()
}

fn david_lab(
    id: &str,
    loinc: &str,
    display: &str,
    value: f64,
    unit: &str,
    ts: DateTime<Utc>,
) -> StoredResourceEnvelope {
    StoredResourceEnvelope::new(
        DAVID_ID,
        "quest",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        ts,
        Some(ts),
        json!({
            "resourceType": "Observation",
            "id": id,
            "status": "final",
            "code": { "coding": [{ "system": "http://loinc.org", "code": loinc, "display": display }] },
            "valueQuantity": { "value": value, "unit": unit }
        }),
    )
    .unwrap()
}

fn seed_david(store: &SqliteFhirStore, now: DateTime<Utc>) -> Result<(), StoreError> {
    let t_95 = now - Duration::days(95);
    let t_94 = now - Duration::days(94);
    let t_4 = now - Duration::days(4);
    let t_3 = now - Duration::days(3);

    let hf_followup_body = "SUBJECTIVE\nMr. Chen returns for heart failure follow-up. Walks two blocks before dyspnea (NYHA class II). No orthopnea, PND, or chest pain since PCI. No gout flare in six months. Reports adherence to carvedilol, sacubitril/valsartan, allopurinol, and clopidogrel.\n\nOBJECTIVE\nBP 126/78 mmHg, HR 72 bpm, SpO2 98% on room air, T 36.7 °C, weight 82 kg (down from 84.5 kg). JVP not elevated. Lungs clear. No peripheral edema.\nLabs: SCr 1.18 mg/dL, eGFR 71, K+ 4.5 mmol/L, HbA1c 6.9%, ALT 28 U/L, AST 24 U/L.\n\nASSESSMENT\n1. HFrEF (LVEF 35%), NYHA II, euvolemic on beta-blocker and ARNI.\n2. CAD s/p PCI with drug-eluting stent on clopidogrel. Genotype-guided antiplatelet review flagged by the safety kernel: reduced clopidogrel activation expected.\n3. Gout, quiescent on allopurinol; renal function stable.\n4. Type 2 diabetes, diet-controlled, HbA1c 6.9%.\n\nPLAN\n- Continue carvedilol 12.5 mg BID and sacubitril/valsartan 49/51 mg BID; uptitrate if BP allows.\n- Discuss switching clopidogrel to ticagrelor or prasugrel with interventional cardiology.\n- Consider an SGLT2 inhibitor for HFrEF and diabetes.\n- Repeat BMP in 4 weeks. Return in 3 months.";

    let cardiology_consult_body = "REASON FOR CONSULTATION\nIschemic cardiomyopathy after anterior STEMI treated with PCI and a drug-eluting stent to the proximal LAD in 2025.\n\nFINDINGS\nEchocardiogram: LVEF 35% with anterior wall hypokinesis; no significant valvular disease. BP 134/82 mmHg, HR 78 bpm, SpO2 97%, weight 84.5 kg. SCr 1.22 mg/dL, eGFR 68, K+ 4.7 mmol/L, HbA1c 7.2%.\n\nIMPRESSION\nHFrEF, NYHA class II, on guideline-directed beta-blocker and ARNI.\n\nRECOMMENDATIONS\n1. Continue carvedilol and titrate toward target dose as tolerated.\n2. Continue sacubitril/valsartan 49/51 mg BID; recheck potassium and creatinine in 2 weeks.\n3. Continue clopidogrel for at least 12 months after PCI; obtain a genotype-guided antiplatelet review.\n4. Consider a mineralocorticoid antagonist and an SGLT2 inhibitor at follow-up.";

    let items = vec![
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(900),
            None,
            json!({
                "resourceType": "Patient",
                "id": DAVID_ID,
                "name": [{ "text": "David Chen", "family": "Chen", "given": ["David"] }],
                "gender": "male",
                "birthDate": "1972-03-18",
                "codeStatus": "Full Code"
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(400),
            None,
            json!({
                "resourceType": "AllergyIntolerance",
                "id": "allergy-david-nkda",
                "verificationStatus": { "coding": [{ "code": "confirmed" }] },
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "code": {
                    "coding": [{
                        "system": "http://snomed.info/sct",
                        "code": "716186003",
                        "display": "No known allergy"
                    }],
                    "text": "No known drug allergies"
                }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(420),
            None,
            json!({
                "resourceType": "Condition",
                "id": "cond-david-hfref",
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "code": {
                    "coding": [{
                        "system": "http://snomed.info/sct",
                        "code": "703272007",
                        "display": "Heart failure with reduced ejection fraction"
                    }],
                    "text": "Heart failure with reduced ejection fraction (LVEF 35%)"
                }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(400),
            None,
            json!({
                "resourceType": "Condition",
                "id": "cond-david-cad",
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "code": {
                    "coding": [{
                        "system": "http://snomed.info/sct",
                        "code": "53741008",
                        "display": "Coronary arteriosclerosis"
                    }],
                    "text": "Coronary artery disease s/p PCI with drug-eluting stent"
                }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(700),
            None,
            json!({
                "resourceType": "Condition",
                "id": "cond-david-gout",
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "code": {
                    "coding": [{
                        "system": "http://snomed.info/sct",
                        "code": "90560007",
                        "display": "Gout"
                    }],
                    "text": "Gout"
                }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(900),
            None,
            json!({
                "resourceType": "Condition",
                "id": "cond-david-t2dm",
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "code": {
                    "coding": [{
                        "system": "http://snomed.info/sct",
                        "code": "44054006",
                        "display": "Type 2 diabetes mellitus"
                    }],
                    "text": "Type 2 diabetes mellitus"
                }
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(300),
            Some(now - Duration::days(300)),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-david-carvedilol",
                "status": "active",
                "medicationCodeableConcept": {
                    "coding": [{
                        "system": "http://www.nlm.nih.gov/research/umls/rxnorm",
                        "code": "20352",
                        "display": "Carvedilol 12.5 MG Oral Tablet"
                    }],
                    "text": "Carvedilol 12.5mg BID"
                },
                "dosageInstruction": [{
                    "text": "Take 12.5 mg by mouth twice daily",
                    "doseAndRate": [{ "doseQuantity": { "value": 12.5, "unit": "mg" } }],
                    "timing": { "repeat": { "frequency": 2 } }
                }]
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(280),
            Some(now - Duration::days(280)),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-david-entresto",
                "status": "active",
                "medicationCodeableConcept": {
                    "coding": [{
                        "system": "http://www.nlm.nih.gov/research/umls/rxnorm",
                        "code": "1656340",
                        "display": "sacubitril 49 MG / valsartan 51 MG Oral Tablet"
                    }],
                    "text": "Sacubitril/Valsartan 49/51mg BID"
                },
                "dosageInstruction": [{
                    "text": "Take 49/51 mg by mouth twice daily",
                    "doseAndRate": [{ "doseQuantity": { "value": 100.0, "unit": "mg" } }],
                    "timing": { "repeat": { "frequency": 2 } }
                }]
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(650),
            Some(now - Duration::days(650)),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-david-allopurinol",
                "status": "active",
                "medicationCodeableConcept": {
                    "coding": [{
                        "system": "http://www.nlm.nih.gov/research/umls/rxnorm",
                        "code": "519",
                        "display": "Allopurinol 300 MG Oral Tablet"
                    }],
                    "text": "Allopurinol 300mg daily"
                },
                "dosageInstruction": [{
                    "text": "Take 300 mg by mouth once daily",
                    "doseAndRate": [{ "doseQuantity": { "value": 300.0, "unit": "mg" } }],
                    "timing": { "repeat": { "frequency": 1 } }
                }]
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(380),
            Some(now - Duration::days(380)),
            json!({
                "resourceType": "MedicationRequest",
                "id": "med-david-clopidogrel",
                "status": "active",
                "medicationCodeableConcept": {
                    "coding": [{
                        "system": "http://www.nlm.nih.gov/research/umls/rxnorm",
                        "code": "32968",
                        "display": "Clopidogrel 75 MG Oral Tablet"
                    }],
                    "text": "Clopidogrel 75mg daily"
                },
                "dosageInstruction": [{
                    "text": "Take 75 mg by mouth once daily",
                    "doseAndRate": [{ "doseQuantity": { "value": 75.0, "unit": "mg" } }],
                    "timing": { "repeat": { "frequency": 1 } }
                }]
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now - Duration::days(200),
            Some(now - Duration::days(200)),
            json!({
                "resourceType": "Observation",
                "id": "obs-david-cyp2c19",
                "status": "final",
                "code": {
                    "coding": [{
                        "system": "http://loinc.org",
                        "code": "57132-3",
                        "display": "CYP2C19 gene product metabolic activity interpretation"
                    }]
                },
                "valueCodeableConcept": { "text": "*2/*2 Poor Metabolizer" }
            }),
        )
        .unwrap(),
        // Vitals @ 94 d
        david_vital(
            "obs-david-sbp-1",
            json!([{ "system": "http://loinc.org", "code": "8480-6", "display": "Systolic BP" }]),
            134.0,
            "mmHg",
            t_94,
        ),
        david_vital(
            "obs-david-dbp-1",
            json!([{ "system": "http://loinc.org", "code": "8462-4", "display": "Diastolic BP" }]),
            82.0,
            "mmHg",
            t_94,
        ),
        david_vital(
            "obs-david-hr-1",
            json!([{ "system": "http://loinc.org", "code": "8867-4", "display": "Heart Rate" }]),
            78.0,
            "/min",
            t_94,
        ),
        david_vital(
            "obs-david-spo2-1",
            json!([
                { "system": "http://loinc.org", "code": "2708-6", "display": "Oxygen Saturation (SpO2)" },
                { "system": "http://loinc.org", "code": "59408-5", "display": "Oxygen Saturation by Pulse Oximetry" }
            ]),
            97.0,
            "%",
            t_94,
        ),
        david_vital(
            "obs-david-temp-1",
            json!([{ "system": "http://loinc.org", "code": "8310-5", "display": "Body Temperature" }]),
            36.8,
            "Cel",
            t_94,
        ),
        david_vital(
            "obs-david-wt-1",
            json!([{ "system": "http://loinc.org", "code": "29463-7", "display": "Body Weight" }]),
            84.5,
            "kg",
            t_94,
        ),
        // Vitals @ 3 d
        david_vital(
            "obs-david-sbp-2",
            json!([{ "system": "http://loinc.org", "code": "8480-6", "display": "Systolic BP" }]),
            126.0,
            "mmHg",
            t_3,
        ),
        david_vital(
            "obs-david-dbp-2",
            json!([{ "system": "http://loinc.org", "code": "8462-4", "display": "Diastolic BP" }]),
            78.0,
            "mmHg",
            t_3,
        ),
        david_vital(
            "obs-david-hr-2",
            json!([{ "system": "http://loinc.org", "code": "8867-4", "display": "Heart Rate" }]),
            72.0,
            "/min",
            t_3,
        ),
        david_vital(
            "obs-david-spo2-2",
            json!([
                { "system": "http://loinc.org", "code": "2708-6", "display": "Oxygen Saturation (SpO2)" },
                { "system": "http://loinc.org", "code": "59408-5", "display": "Oxygen Saturation by Pulse Oximetry" }
            ]),
            98.0,
            "%",
            t_3,
        ),
        david_vital(
            "obs-david-temp-2",
            json!([{ "system": "http://loinc.org", "code": "8310-5", "display": "Body Temperature" }]),
            36.7,
            "Cel",
            t_3,
        ),
        david_vital(
            "obs-david-wt-2",
            json!([{ "system": "http://loinc.org", "code": "29463-7", "display": "Body Weight" }]),
            82.0,
            "kg",
            t_3,
        ),
        // Labs @ 95 d
        david_lab(
            "obs-david-scr-1",
            "2160-0",
            "Serum Creatinine",
            1.22,
            "mg/dL",
            t_95,
        ),
        david_lab(
            "obs-david-egfr-1",
            "98979-8",
            "eGFR (CKD-EPI 2021)",
            68.0,
            "mL/min/1.73m2",
            t_95,
        ),
        david_lab(
            "obs-david-k-1",
            "2823-3",
            "Serum Potassium",
            4.7,
            "mmol/L",
            t_95,
        ),
        david_lab(
            "obs-david-a1c-1",
            "4548-4",
            "Hemoglobin A1c",
            7.2,
            "%",
            t_95,
        ),
        // Labs @ 4 d
        david_lab(
            "obs-david-scr-2",
            "2160-0",
            "Serum Creatinine",
            1.18,
            "mg/dL",
            t_4,
        ),
        david_lab(
            "obs-david-egfr-2",
            "98979-8",
            "eGFR (CKD-EPI 2021)",
            71.0,
            "mL/min/1.73m2",
            t_4,
        ),
        david_lab(
            "obs-david-k-2",
            "2823-3",
            "Serum Potassium",
            4.5,
            "mmol/L",
            t_4,
        ),
        david_lab("obs-david-a1c-2", "4548-4", "Hemoglobin A1c", 6.9, "%", t_4),
        david_lab(
            "obs-david-alt-1",
            "1742-6",
            "Alanine aminotransferase (ALT)",
            28.0,
            "U/L",
            t_4,
        ),
        david_lab(
            "obs-david-ast-1",
            "1920-8",
            "Aspartate aminotransferase (AST)",
            24.0,
            "U/L",
            t_4,
        ),
        // Encounters
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            t_94,
            Some(t_94),
            json!({
                "resourceType": "Encounter",
                "id": "enc-david-cardiology",
                "status": "finished",
                "class": {
                    "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode",
                    "code": "AMB",
                    "display": "Outpatient"
                },
                "type": [{ "text": "Cardiology consultation" }],
                "subject": { "reference": format!("Patient/{}", DAVID_ID) },
                "period": {
                    "start": t_94.to_rfc3339(),
                    "end": (t_94 + Duration::minutes(45)).to_rfc3339()
                },
                "reasonCode": [{ "text": "Ischemic cardiomyopathy; GDMT titration" }],
                "participant": [{ "individual": { "display": "Dr. Priya Raman, MD (Cardiology)" } }]
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            t_3,
            Some(t_3),
            json!({
                "resourceType": "Encounter",
                "id": "enc-david-hf-followup",
                "status": "finished",
                "class": {
                    "system": "http://terminology.hl7.org/CodeSystem/v3-ActCode",
                    "code": "AMB",
                    "display": "Outpatient"
                },
                "type": [{ "text": "Office visit" }],
                "subject": { "reference": format!("Patient/{}", DAVID_ID) },
                "period": {
                    "start": t_3.to_rfc3339(),
                    "end": (t_3 + Duration::minutes(30)).to_rfc3339()
                },
                "reasonCode": [{ "text": "Heart failure follow-up; antiplatelet review" }],
                "participant": [{ "individual": { "display": "Dr. Elena Rostova, MD" } }]
            }),
        )
        .unwrap(),
        // Signed DocumentReferences
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            t_94,
            Some(t_94),
            json!({
                "resourceType": "DocumentReference",
                "id": "doc-david-cardiology-consult",
                "status": "current",
                "docStatus": "final",
                "type": {
                    "coding": [{
                        "system": "http://loinc.org",
                        "code": "11488-4",
                        "display": "Consult note"
                    }],
                    "text": "Consult note"
                },
                "description": "Cardiology consultation note",
                "subject": { "reference": format!("Patient/{}", DAVID_ID) },
                "date": t_94.to_rfc3339(),
                "author": [{ "display": "Dr. Priya Raman, MD (Cardiology)" }],
                "context": { "encounter": [{ "reference": "Encounter/enc-david-cardiology" }] },
                "content": [{
                    "attachment": {
                        "contentType": "text/plain",
                        "title": "Cardiology consultation note",
                        "dataText": cardiology_consult_body
                    }
                }]
            }),
        )
        .unwrap(),
        StoredResourceEnvelope::new(
            DAVID_ID,
            "epic-us-core",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            t_3,
            Some(t_3),
            json!({
                "resourceType": "DocumentReference",
                "id": "doc-david-hf-followup-note",
                "status": "current",
                "docStatus": "final",
                "type": {
                    "coding": [{
                        "system": "http://loinc.org",
                        "code": "11506-3",
                        "display": "Progress note"
                    }],
                    "text": "Progress note"
                },
                "description": "Heart failure follow-up — progress note",
                "subject": { "reference": format!("Patient/{}", DAVID_ID) },
                "date": t_3.to_rfc3339(),
                "author": [{ "display": "Dr. Elena Rostova, MD" }],
                "context": { "encounter": [{ "reference": "Encounter/enc-david-hf-followup" }] },
                "content": [{
                    "attachment": {
                        "contentType": "text/plain",
                        "title": "Heart failure follow-up — progress note",
                        "dataText": hf_followup_body
                    }
                }]
            }),
        )
        .unwrap(),
    ];

    for env in items {
        store.upsert_envelope(&env)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nextehr_core::compiler::{AllergyStatus, compile_chart};
    use nextehr_core::consent::{ActorRole, PolicyMode, authorize_snapshot};
    use nextehr_core::fhir::ClinicalReadStore;
    use nextehr_core::lexicon::{AnalyteKind, ClinicalLexicon};
    use nextehr_safety::gate::{
        DraftNotePayload, GateError, ProposalKind, ProposalStatus, SignOffRequest,
        auth_mint_human_clinician_capability, create_proposal, sign_and_commit_proposal,
    };
    use nextehr_safety::rules::{SafetySeverity, compute_care_gaps, evaluate_chart_read_side};

    #[tokio::test]
    async fn seeds_v08_patients_and_validates_store_workflows() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let store = SqliteFhirStore::open_in_memory(b"fixtures-v08-test-key-32bytes-01").unwrap();
        seed_synthetic_patients(&store, now).unwrap();

        // Idempotent top-up + demo account verification
        ensure_v08_demo_fixtures(&store, now).unwrap();
        assert!(
            store
                .verify_user_account(DAVID_ID, "patient", "1234")
                .unwrap()
                .is_some()
        );

        // David clinician chart
        let david_envs = store.fetch_patient_envelopes(DAVID_ID).await.unwrap();
        let david_snap = authorize_snapshot(
            DAVID_ID,
            ActorRole::Clinician {
                clinician_id: "clinician-demo-1".into(),
                display_name: "Dr. Elena Rostova, MD".into(),
            },
            &PolicyMode::FullClinician,
            david_envs,
            &lex,
            now,
        )
        .unwrap();
        let david_chart = compile_chart(&david_snap, &lex, now);
        assert_eq!(
            david_chart.safety_banner.allergy_status,
            AllergyStatus::NkdaDocumented
        );
        assert_eq!(david_chart.safety_banner.verified_egfr, Some(71.0));
        assert_eq!(david_chart.encounters.len(), 2);
        assert!(david_chart.encounters[0].period_start > david_chart.encounters[1].period_start);
        assert_eq!(david_chart.documents.len(), 2);
        assert!(david_chart.documents[0].created_at > david_chart.documents[1].created_at);
        assert_eq!(
            david_chart.documents[0].encounter_id.as_deref(),
            Some("enc-david-hf-followup")
        );
        for doc in &david_chart.documents {
            assert!(doc.body_text.as_deref().is_some_and(|b| b.len() > 400));
        }
        let hr = david_chart
            .lab_trends
            .iter()
            .find(|t| t.kind == AnalyteKind::HeartRate)
            .and_then(|t| t.latest_verified.as_ref())
            .unwrap();
        assert_eq!(hr.value, 72.0);
        let spo2 = david_chart
            .lab_trends
            .iter()
            .find(|t| t.kind == AnalyteKind::Spo2)
            .and_then(|t| t.latest_verified.as_ref())
            .unwrap();
        assert_eq!(spo2.value, 98.0);
        let temp = david_chart
            .lab_trends
            .iter()
            .find(|t| t.kind == AnalyteKind::Temperature)
            .and_then(|t| t.latest_verified.as_ref())
            .unwrap();
        assert_eq!(temp.value, 36.7);

        let david_safety = evaluate_chart_read_side(&david_chart, &lex, now);
        assert_eq!(david_safety.overall_severity, SafetySeverity::Block);
        assert!(
            david_safety
                .findings
                .iter()
                .any(|f| f.rule_id == "PGX-CYP2C19-CLOPIDOGREL")
        );
        assert!(
            !david_safety
                .findings
                .iter()
                .any(|f| f.rule_id == "LEXICON-UNCODED-DRUG"
                    || f.rule_id == "DDI-UNKNOWN-ACTIVE-MED")
        );
        let david_gaps: Vec<String> = compute_care_gaps(&david_chart, &david_safety)
            .into_iter()
            .map(|g| g.gap_id)
            .collect();
        assert_eq!(david_gaps, vec!["GAP-SAFETY-BLOCK", "GAP-HFREF-PILLARS"]);

        // Maria default MCP grant must still have documents.is_empty()
        let maria_envs = store.fetch_patient_envelopes(MARIA_ID).await.unwrap();
        let mcp_grant = store
            .lookup_active_grant_by_token(DEMO_MCP_TOKEN, now)
            .unwrap()
            .unwrap();
        let maria_mcp_snap = authorize_snapshot(
            MARIA_ID,
            ActorRole::ExternalMcpAgent {
                grant_id: mcp_grant.grant_id.clone(),
                client_name: mcp_grant.client_name.clone(),
            },
            &PolicyMode::ConsentFilteredGrant(mcp_grant),
            maria_envs.clone(),
            &lex,
            now,
        )
        .unwrap();
        let maria_mcp_chart = compile_chart(&maria_mcp_snap, &lex, now);
        assert!(maria_mcp_chart.documents.is_empty());
        assert_eq!(maria_mcp_chart.encounters.len(), 1);

        // Maria clinician chart + signing visit note linked to enc-maria-ckd-dm-followup clears GAP-NOTE-MISSING
        let maria_snap = authorize_snapshot(
            MARIA_ID,
            ActorRole::Clinician {
                clinician_id: "clinician-demo-1".into(),
                display_name: "Dr. Elena Rostova, MD".into(),
            },
            &PolicyMode::FullClinician,
            maria_envs,
            &lex,
            now,
        )
        .unwrap();
        let maria_chart = compile_chart(&maria_snap, &lex, now);
        let maria_safety = evaluate_chart_read_side(&maria_chart, &lex, now);
        let maria_gap_ids: Vec<String> = compute_care_gaps(&maria_chart, &maria_safety)
            .into_iter()
            .map(|g| g.gap_id)
            .collect();
        assert!(maria_gap_ids.contains(&"GAP-NOTE-MISSING".to_string()));

        // Reject proposal lifecycle
        let prop_to_reject = create_proposal(
            MARIA_ID,
            "enc-maria-ckd-dm-followup",
            ProposalKind::DraftNote(DraftNotePayload {
                title: "Draft".into(),
                note_text: "Body".into(),
                assessment_summary: "Stable".into(),
            }),
            &maria_chart,
            &lex,
            now,
        );
        store.save_proposal(&prop_to_reject).unwrap();
        let rejected = store
            .reject_proposal(
                &prop_to_reject.proposal_id,
                "clinician-demo-1",
                "Dr. Elena Rostova, MD",
                "  Duplicate   draft  note  ",
                now,
            )
            .unwrap();
        assert_eq!(rejected.status, ProposalStatus::Rejected);
        assert_eq!(
            rejected.rejection_reason.as_deref(),
            Some("Duplicate draft note")
        );
        assert_eq!(
            store.reject_proposal(
                &prop_to_reject.proposal_id,
                "clinician-demo-1",
                "Dr. Elena Rostova, MD",
                "Duplicate draft note",
                now
            ),
            Err(GateError::AlreadyFinalized)
        );

        // Sign linked visit note -> clears GAP-NOTE-MISSING
        let note_prop = create_proposal(
            MARIA_ID,
            "enc-maria-ckd-dm-followup",
            ProposalKind::DraftNote(DraftNotePayload {
                title: "Visit Progress Note".into(),
                note_text: "Follow-up visit".into(),
                assessment_summary: "CKD3b/DM".into(),
            }),
            &maria_chart,
            &lex,
            now,
        );
        store.save_proposal(&note_prop).unwrap();
        let clinician =
            auth_mint_human_clinician_capability("clinician-demo-1", "Dr. Elena Rostova, MD", now)
                .unwrap();
        sign_and_commit_proposal(
            &store,
            &note_prop,
            &maria_chart,
            &clinician,
            &SignOffRequest {
                confirmed_payload_sha256: note_prop.payload_sha256.clone(),
                ack_warnings_or_indeterminate: false,
                override_rationale: None,
                override_comment: None,
            },
            &lex,
            now,
        )
        .await
        .unwrap();

        let maria_after_envs = store.fetch_patient_envelopes(MARIA_ID).await.unwrap();
        let maria_after_snap = authorize_snapshot(
            MARIA_ID,
            ActorRole::Clinician {
                clinician_id: "clinician-demo-1".into(),
                display_name: "Dr. Elena Rostova, MD".into(),
            },
            &PolicyMode::FullClinician,
            maria_after_envs,
            &lex,
            now,
        )
        .unwrap();
        let maria_after_chart = compile_chart(&maria_after_snap, &lex, now);
        let maria_after_gaps: Vec<String> = compute_care_gaps(&maria_after_chart, &maria_safety)
            .into_iter()
            .map(|g| g.gap_id)
            .collect();
        assert!(!maria_after_gaps.contains(&"GAP-NOTE-MISSING".to_string()));

        // Marcus direct clinician NKDA entry clears GAP-ALLERGY-UNKNOWN
        let nkda_env = StoredResourceEnvelope::new(
            MARCUS_ID,
            "nextehr-clinician-entry",
            TrustTier::ClinicianVerifiedEhr,
            "v1",
            now,
            Some(now),
            json!({
                "resourceType": "AllergyIntolerance",
                "id": "allergy-nkda-test",
                "clinicalStatus": { "coding": [{ "code": "active" }] },
                "verificationStatus": { "coding": [{ "code": "confirmed" }] },
                "code": {
                    "coding": [{ "system": "http://snomed.info/sct", "code": "716186003", "display": "No known allergy" }],
                    "text": "No known drug allergies"
                }
            }),
        )
        .unwrap();
        store
            .record_clinician_entries(
                MARCUS_ID,
                &[nkda_env],
                "clinician-demo-1",
                "CLINICIAN_ALLERGY_RECORDED",
                now,
            )
            .unwrap();
        assert!(store.verify_audit_chain().is_ok());
    }
}
