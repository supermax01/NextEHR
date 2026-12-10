use crate::store::{
    InBasketCategory, InBasketItem, InBasketPriority, InBasketRefillCandidate, InBasketStatus,
    SqliteFhirStore,
};
use chrono::{DateTime, Duration, Utc};
use nextehr_core::consent::ConsentGrant;
use nextehr_core::conversation::default_visit_agenda_for_patient;
use nextehr_core::ehr_v10::{
    AppointmentRecord, AppointmentStatus, CoverageRecord, FacilityRecord, SuperbillDiagnosis,
    SuperbillLineItem, SuperbillRecord, US_CORE_ETHNICITY_EXTENSION_URL,
    US_CORE_RACE_EXTENSION_URL, day_truncate, mrn_identifier_json,
};
use nextehr_core::fhir::{StoreError, StoredResourceEnvelope, sha256_hex};
use nextehr_core::lexicon::ClinicalLexicon;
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
    for item in default_v09_inbasket_items(now) {
        store.save_inbasket_item(&item, None, now)?;
    }
    seed_v10_non_fhir_demo_tables(store, now)?;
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

/// Idempotent v0.9 fixture top-up for an already-seeded SyntheticOnly DB.
pub fn ensure_v09_demo_fixtures(
    store: &SqliteFhirStore,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    ensure_v08_demo_fixtures(store, now)?;
    let patients = store.list_patients()?;

    if patients.iter().any(|p| p.patient_id == MARIA_ID) {
        if !store.has_resource(MARIA_ID, "Immunization", "imm-maria-flu-prior")? {
            store.upsert_envelope(&maria_v09_flu_prior(now))?;
        }
        if !store.has_resource(MARIA_ID, "ServiceRequest", "sr-maria-nephrology-referral")? {
            store.upsert_envelope(&maria_v09_nephrology_referral(now))?;
        }
        if !store.has_resource(MARIA_ID, "ServiceRequest", "sr-maria-uacr-lab")? {
            store.upsert_envelope(&maria_v09_uacr_lab(now))?;
        }
    }

    if patients.iter().any(|p| p.patient_id == DAVID_ID) {
        if !store.has_resource(DAVID_ID, "Immunization", "imm-david-flu-current")? {
            store.upsert_envelope(&david_v09_flu_current(now))?;
        }
        if !store.has_resource(DAVID_ID, "ServiceRequest", "sr-david-echo-followup")? {
            store.upsert_envelope(&david_v09_echo_followup(now))?;
        }
    }

    for item in default_v09_inbasket_items(now) {
        if patients.iter().any(|p| p.patient_id == item.patient_id)
            && !store.has_inbasket_item(&item.item_id)?
        {
            store.save_inbasket_item(&item, None, now)?;
        }
    }
    Ok(())
}

/// Idempotent v1.0 fixture top-up (`P1-11`, `R2-P0-2`): seeds facilities, 5 multi-role staff
/// accounts with distinct step-up PINs & facility memberships, patient-facility links,
/// appointments, coverages, and David's superbill (`sb-david-hf-1`) without adding any FHIR
/// resources to the 3 pinned patients or rewriting existing `Patient` `v1` records.
pub fn ensure_v10_demo_fixtures(
    store: &SqliteFhirStore,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    ensure_v09_demo_fixtures(store, now)?;
    seed_v10_non_fhir_demo_tables(store, now)?;
    store.ensure_search_index_current(&ClinicalLexicon::default())?;
    Ok(())
}

fn seed_v10_non_fhir_demo_tables(
    store: &SqliteFhirStore,
    now: DateTime<Utc>,
) -> Result<(), StoreError> {
    // 1. Facilities (Verified Luhn NPIs & 9-digit ZIP+4 for X12 2010AA N403, R2-P1-3)
    for fac in [
        FacilityRecord {
            facility_id: "fac-main".to_string(),
            name: "NextEHR Main Outpatient Clinic".to_string(),
            npi: "1992701239".to_string(),
            pos_code: "11".to_string(),
            address_line: "450 Brookline Ave".to_string(),
            city: "Boston".to_string(),
            state: "MA".to_string(),
            postal_code: "02215-1234".to_string(),
            phone: "617-555-0100".to_string(),
            active: true,
            created_at: now - Duration::days(365),
        },
        FacilityRecord {
            facility_id: "fac-west".to_string(),
            name: "NextEHR Westside Cardiology & Nephrology".to_string(),
            npi: "1245319599".to_string(),
            pos_code: "11".to_string(),
            address_line: "820 Huntington Ave".to_string(),
            city: "Boston".to_string(),
            state: "MA".to_string(),
            postal_code: "02115-5678".to_string(),
            phone: "617-555-0199".to_string(),
            active: true,
            created_at: now - Duration::days(365),
        },
    ] {
        store.upsert_facility_seed(&fac)?;
    }

    // 2. 5 Staff accounts + facility memberships
    store.seed_demo_accounts(now)?;

    let maria_active = !store.is_patient_shredded(MARIA_ID)?
        && store.has_resource(MARIA_ID, "Patient", MARIA_ID)?;
    let marcus_active = !store.is_patient_shredded(MARCUS_ID)?
        && store.has_resource(MARCUS_ID, "Patient", MARCUS_ID)?;
    let david_active = !store.is_patient_shredded(DAVID_ID)?
        && store.has_resource(DAVID_ID, "Patient", DAVID_ID)?;

    // 3. Patient-facility links (§2.3.5)
    if maria_active {
        store.link_patient_to_facility(MARIA_ID, "fac-main")?;
    }
    if marcus_active {
        store.link_patient_to_facility(MARCUS_ID, "fac-main")?;
    }
    if david_active {
        store.link_patient_to_facility(DAVID_ID, "fac-main")?;
        store.link_patient_to_facility(DAVID_ID, "fac-west")?;
    }

    // 4. Clinic appointments (`appointments` table ONLY, `encounter_id: None`, R2-P0-2)
    if maria_active {
        store.upsert_appointment_seed(&AppointmentRecord {
            appointment_id: "appt-maria-ckd-followup".to_string(),
            patient_id: MARIA_ID.to_string(),
            patient_name: String::new(),
            clinician_id: "clinician-demo-1".to_string(),
            clinician_name: "Dr. Elena Rostova, MD".to_string(),
            facility_id: "fac-main".to_string(),
            start_at: now + Duration::hours(2),
            end_at: now + Duration::hours(2) + Duration::minutes(30),
            duration_minutes: 30,
            status: AppointmentStatus::CheckedIn,
            appointment_type: "follow_up".to_string(),
            reason: Some("CKD stage 3b & potassium 5.2 follow-up".to_string()),
            notes: None,
            is_part2_service: false,
            encounter_id: None,
            created_at: now - Duration::days(2),
            updated_at: now - Duration::minutes(15),
        })?;
        store.upsert_coverage_seed(&CoverageRecord {
            coverage_id: "cov-maria-primary".to_string(),
            patient_id: MARIA_ID.to_string(),
            priority_order: 1,
            status: "active".to_string(),
            payer_id: "BCBSMA".to_string(),
            payer_name: "Blue Cross Blue Shield of MA".to_string(),
            plan_name: "Medicare Advantage PPO".to_string(),
            member_id: "BCB-88492011".to_string(),
            group_number: Some("GRP-MA-100".to_string()),
            subscriber_name: "Maria Elena Garcia".to_string(),
            subscriber_relationship: "self".to_string(),
            copay_cents: Some(2500),
            created_at: now - Duration::days(180),
            updated_at: now - Duration::days(30),
        })?;
        if store.get_patient_visit_agenda(MARIA_ID)?.is_none()
            && let Some(agenda) = default_visit_agenda_for_patient(MARIA_ID, now)
        {
            store.upsert_patient_visit_agenda(&agenda, "fac-main", now)?;
        }
    }

    if marcus_active {
        store.upsert_appointment_seed(&AppointmentRecord {
            appointment_id: "appt-marcus-bp-check".to_string(),
            patient_id: MARCUS_ID.to_string(),
            patient_name: String::new(),
            clinician_id: "clinician-demo-1".to_string(),
            clinician_name: "Dr. Elena Rostova, MD".to_string(),
            facility_id: "fac-main".to_string(),
            start_at: now + Duration::hours(3),
            end_at: now + Duration::hours(3) + Duration::minutes(30),
            duration_minutes: 30,
            status: AppointmentStatus::Scheduled,
            appointment_type: "follow_up".to_string(),
            reason: Some("Hypertension clinic BP verification & allergy confirmation".to_string()),
            notes: None,
            is_part2_service: false,
            encounter_id: None,
            created_at: now - Duration::days(3),
            updated_at: now - Duration::days(1),
        })?;
        store.upsert_coverage_seed(&CoverageRecord {
            coverage_id: "cov-marcus-primary".to_string(),
            patient_id: MARCUS_ID.to_string(),
            priority_order: 1,
            status: "active".to_string(),
            payer_id: "UHC01".to_string(),
            payer_name: "UnitedHealthcare".to_string(),
            plan_name: "Choice Plus PPO".to_string(),
            member_id: "UHC-55103948".to_string(),
            group_number: Some("GRP-UHC-220".to_string()),
            subscriber_name: "Marcus Vance".to_string(),
            subscriber_relationship: "self".to_string(),
            copay_cents: Some(3000),
            created_at: now - Duration::days(150),
            updated_at: now - Duration::days(20),
        })?;
    }

    if david_active {
        store.upsert_appointment_seed(&AppointmentRecord {
            appointment_id: "appt-david-hf-gdmt".to_string(),
            patient_id: DAVID_ID.to_string(),
            patient_name: String::new(),
            clinician_id: "clinician-demo-1".to_string(),
            clinician_name: "Dr. Elena Rostova, MD".to_string(),
            facility_id: "fac-west".to_string(),
            start_at: now + Duration::hours(4),
            end_at: now + Duration::hours(4) + Duration::minutes(30),
            duration_minutes: 30,
            status: AppointmentStatus::Roomed,
            appointment_type: "follow_up".to_string(),
            reason: Some("HFrEF GDMT titration & CYP2C19 antiplatelet switch".to_string()),
            notes: None,
            is_part2_service: false,
            encounter_id: None,
            created_at: now - Duration::days(2),
            updated_at: now - Duration::minutes(10),
        })?;
        store.upsert_coverage_seed(&CoverageRecord {
            coverage_id: "cov-david-primary".to_string(),
            patient_id: DAVID_ID.to_string(),
            priority_order: 1,
            status: "active".to_string(),
            payer_id: "AETNA".to_string(),
            payer_name: "Aetna Commercial".to_string(),
            plan_name: "Open Access Elect Choice".to_string(),
            member_id: "AET-77319024".to_string(),
            group_number: Some("GRP-AET-410".to_string()),
            subscriber_name: "David Chen".to_string(),
            subscriber_relationship: "self".to_string(),
            copay_cents: Some(2000),
            created_at: now - Duration::days(240),
            updated_at: now - Duration::days(14),
        })?;
        store.upsert_superbill_seed(&SuperbillRecord {
            superbill_id: "sb-david-hf-1".to_string(),
            claim_control_id: "SBDAVIDHF1".to_string(),
            patient_id: DAVID_ID.to_string(),
            encounter_id: Some("enc-david-hf-followup".to_string()),
            facility_id: "fac-main".to_string(),
            rendering_clinician_id: "clinician-demo-1".to_string(),
            rendering_clinician_name: "Dr. Elena Rostova, MD".to_string(),
            rendering_npi: "1234567890".to_string(),
            coverage_id: Some("cov-david-primary".to_string()),
            service_date: day_truncate(now - Duration::days(3)),
            place_of_service: "11".to_string(),
            status: "ready_for_claim".to_string(),
            diagnoses: vec![
                SuperbillDiagnosis {
                    pointer: 1,
                    icd10_code: "I50.22".to_string(),
                    description: "Chronic systolic (congestive) heart failure".to_string(),
                },
                SuperbillDiagnosis {
                    pointer: 2,
                    icd10_code: "I25.10".to_string(),
                    description: "Atherosclerotic heart disease of native coronary artery"
                        .to_string(),
                },
                SuperbillDiagnosis {
                    pointer: 3,
                    icd10_code: "E11.9".to_string(),
                    description: "Type 2 diabetes mellitus without complications".to_string(),
                },
            ],
            line_items: vec![
                SuperbillLineItem {
                    line_num: 1,
                    cpt_hcpcs_code: "99214".to_string(),
                    modifiers: Vec::new(),
                    description: "Office/outpatient visit est, moderate MDM".to_string(),
                    units: 1,
                    unit_charge_cents: 18500,
                    diagnosis_pointers: vec![1, 2, 3],
                },
                SuperbillLineItem {
                    line_num: 2,
                    cpt_hcpcs_code: "93000".to_string(),
                    modifiers: Vec::new(),
                    description: "Electrocardiogram, routine ECG with at least 12 leads"
                        .to_string(),
                    units: 1,
                    unit_charge_cents: 4500,
                    diagnosis_pointers: vec![1, 2],
                },
            ],
            total_charge_cents: 23000,
            part2_tpo_consent_attested: false,
            created_at: now - Duration::days(3),
            updated_at: now - Duration::days(3),
        })?;
        if store.get_patient_visit_agenda(DAVID_ID)?.is_none()
            && let Some(agenda) = default_visit_agenda_for_patient(DAVID_ID, now)
        {
            store.upsert_patient_visit_agenda(&agenda, "fac-main", now)?;
        }
    }

    store.ensure_search_index_current(&ClinicalLexicon::default())?;
    Ok(())
}

fn maria_v09_flu_prior(now: DateTime<Utc>) -> StoredResourceEnvelope {
    let occ = now - Duration::days(420);
    StoredResourceEnvelope::new(
        MARIA_ID,
        "epic-us-core",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        occ,
        Some(occ),
        json!({
            "resourceType": "Immunization",
            "id": "imm-maria-flu-prior",
            "status": "completed",
            "primarySource": true,
            "vaccineCode": {
                "coding": [{
                    "system": "http://hl7.org/fhir/sid/cvx",
                    "code": "197",
                    "display": "Influenza, high-dose seasonal"
                }],
                "text": "Influenza, high-dose seasonal"
            },
            "patient": { "reference": format!("Patient/{}", MARIA_ID) },
            "occurrenceDateTime": occ.to_rfc3339(),
            "lotNumber": "HD-2025-44",
            "performer": [{ "actor": { "display": "Dr. Elena Rostova, MD" } }]
        }),
    )
    .unwrap()
}

fn maria_v09_nephrology_referral(now: DateTime<Utc>) -> StoredResourceEnvelope {
    let ts = now - Duration::days(5);
    StoredResourceEnvelope::new(
        MARIA_ID,
        "epic-us-core",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        ts,
        Some(ts),
        json!({
            "resourceType": "ServiceRequest",
            "id": "sr-maria-nephrology-referral",
            "status": "active",
            "intent": "order",
            "priority": "urgent",
            "category": [{
                "coding": [{
                    "system": "http://snomed.info/sct",
                    "code": "3457005",
                    "display": "Patient referral"
                }],
                "text": "referral"
            }],
            "code": {
                "coding": [{
                    "system": "http://snomed.info/sct",
                    "code": "306206005",
                    "display": "Referral to nephrology service"
                }],
                "text": "Referral to nephrology service"
            },
            "subject": { "reference": format!("Patient/{}", MARIA_ID) },
            "authoredOn": ts.to_rfc3339(),
            "requester": { "display": "Dr. Elena Rostova, MD" },
            "reasonCode": [{ "text": "CKD stage progression (eGFR 28 mL/min/1.73m²)" }]
        }),
    )
    .unwrap()
}

fn maria_v09_uacr_lab(now: DateTime<Utc>) -> StoredResourceEnvelope {
    let ts = now - Duration::days(5);
    StoredResourceEnvelope::new(
        MARIA_ID,
        "epic-us-core",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        ts,
        Some(ts),
        json!({
            "resourceType": "ServiceRequest",
            "id": "sr-maria-uacr-lab",
            "status": "active",
            "intent": "order",
            "priority": "routine",
            "category": [{
                "coding": [{
                    "system": "http://snomed.info/sct",
                    "code": "108252007",
                    "display": "Laboratory procedure"
                }],
                "text": "laboratory"
            }],
            "code": {
                "coding": [{
                    "system": "http://loinc.org",
                    "code": "14959-1",
                    "display": "Microalbumin/Creatinine [Mass Ratio] in Urine"
                }],
                "text": "Microalbumin/Creatinine [Mass Ratio] in Urine"
            },
            "subject": { "reference": format!("Patient/{}", MARIA_ID) },
            "authoredOn": ts.to_rfc3339(),
            "requester": { "display": "Dr. Elena Rostova, MD" },
            "reasonCode": [{ "text": "KDIGO albuminuria A-stage classification" }]
        }),
    )
    .unwrap()
}

fn david_v09_flu_current(now: DateTime<Utc>) -> StoredResourceEnvelope {
    let occ = now - Duration::days(45);
    StoredResourceEnvelope::new(
        DAVID_ID,
        "epic-us-core",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        occ,
        Some(occ),
        json!({
            "resourceType": "Immunization",
            "id": "imm-david-flu-current",
            "status": "completed",
            "primarySource": true,
            "vaccineCode": {
                "coding": [{
                    "system": "http://hl7.org/fhir/sid/cvx",
                    "code": "141",
                    "display": "Influenza, seasonal, injectable"
                }],
                "text": "Influenza, seasonal, injectable"
            },
            "patient": { "reference": format!("Patient/{}", DAVID_ID) },
            "occurrenceDateTime": occ.to_rfc3339(),
            "lotNumber": "QIV-2026-88",
            "performer": [{ "actor": { "display": "Dr. Elena Rostova, MD" } }]
        }),
    )
    .unwrap()
}

fn david_v09_echo_followup(now: DateTime<Utc>) -> StoredResourceEnvelope {
    let ts = now - Duration::days(3);
    StoredResourceEnvelope::new(
        DAVID_ID,
        "epic-us-core",
        TrustTier::ClinicianVerifiedEhr,
        "v1",
        ts,
        Some(ts),
        json!({
            "resourceType": "ServiceRequest",
            "id": "sr-david-echo-followup",
            "status": "active",
            "intent": "order",
            "priority": "routine",
            "category": [{
                "coding": [{
                    "system": "http://snomed.info/sct",
                    "code": "363679005",
                    "display": "Imaging"
                }],
                "text": "imaging"
            }],
            "code": {
                "coding": [{
                    "system": "http://snomed.info/sct",
                    "code": "40701008",
                    "display": "Transthoracic echocardiography"
                }],
                "text": "Transthoracic echocardiography"
            },
            "subject": { "reference": format!("Patient/{}", DAVID_ID) },
            "authoredOn": ts.to_rfc3339(),
            "requester": { "display": "Dr. Elena Rostova, MD" },
            "reasonCode": [{ "text": "HFrEF LVEF 35% reassessment post-GDMT" }]
        }),
    )
    .unwrap()
}

fn default_v09_inbasket_items(now: DateTime<Utc>) -> Vec<InBasketItem> {
    let marcus_subj = "Home blood pressure cuff readings around 148/92";
    let marcus_body = "Hi Dr. Rostova, my home blood pressure cuff readings this week have been around 148/92 mmHg without chest pain or dizziness. Should I come in for a clinic BP check and confirm my drug allergy status?";
    let marcus_rf = nextehr_core::grounding::detect_patient_red_flags(&format!(
        "{} {}",
        marcus_subj, marcus_body
    ));

    vec![
        InBasketItem {
            item_id: "ib-maria-critical-k".to_string(),
            patient_id: MARIA_ID.to_string(),
            patient_name: "Maria Elena Garcia".to_string(),
            category: InBasketCategory::LabResult,
            priority: InBasketPriority::Stat,
            status: InBasketStatus::Unread,
            subject: "Critical Lab: Potassium 5.2 mmol/L on Lisinopril + CKD (eGFR 28)"
                .to_string(),
            body: "Verified Quest Serum Potassium returned at 5.2 mmol/L (> 5.0 mmol/L threshold) in a patient with verified eGFR 28 mL/min/1.73m² on active Lisinopril 20 mg daily. Review RAAS dosing and order repeat BMP."
                .to_string(),
            created_at: now - Duration::hours(4),
            updated_at: now - Duration::hours(4),
            lab_citation: Some("Observation/obs-k-1#v1".to_string()),
            refill_candidate: None,
            red_flag: None,
            replies: Vec::new(),
            acknowledged_by: None,
            resolved_by: None,
            staged_proposal_id: None,
            lexicon_version: concat!("nextehr-redflag-lexicon-v", env!("CARGO_PKG_VERSION"))
                .to_string(),
        },
        InBasketItem {
            item_id: "ib-maria-metformin-refill".to_string(),
            patient_id: MARIA_ID.to_string(),
            patient_name: "Maria Elena Garcia".to_string(),
            category: InBasketCategory::RxRefill,
            priority: InBasketPriority::Urgent,
            status: InBasketStatus::Unread,
            subject: "Pharmacy Renewal Request: Metformin 1000 mg PO BID".to_string(),
            body: "Community pharmacy renewal request for Metformin 1000 mg oral tablet (Take 1000 mg PO twice daily, 0 refills remaining). Requires live two-phase safety gate review against current eGFR."
                .to_string(),
            created_at: now - Duration::hours(6),
            updated_at: now - Duration::hours(6),
            lab_citation: None,
            refill_candidate: Some(InBasketRefillCandidate {
                medication_name: "Metformin".to_string(),
                rxnorm_code: Some("6809".to_string()),
                dose_mg: Some(1000.0),
                daily_frequency: Some(2.0),
                sig: "1000 mg PO BID".to_string(),
            }),
            red_flag: None,
            replies: Vec::new(),
            acknowledged_by: None,
            resolved_by: None,
            staged_proposal_id: None,
            lexicon_version: concat!("nextehr-redflag-lexicon-v", env!("CARGO_PKG_VERSION"))
                .to_string(),
        },
        InBasketItem {
            item_id: "ib-david-pgx-result".to_string(),
            patient_id: DAVID_ID.to_string(),
            patient_name: "David Chen".to_string(),
            category: InBasketCategory::LabResult,
            priority: InBasketPriority::Stat,
            status: InBasketStatus::Unread,
            subject: "Actionable PGx Result: CYP2C19 *2/*2 Poor Metabolizer on active Clopidogrel"
                .to_string(),
            body: "CPIC Level A / FDA Boxed Warning alert: CYP2C19 *2/*2 Poor Metabolizer confirmed in patient with CAD s/p PCI drug-eluting stent on active Clopidogrel 75 mg daily. Evaluate conversion to Ticagrelor or Prasugrel."
                .to_string(),
            created_at: now - Duration::hours(3),
            updated_at: now - Duration::hours(3),
            lab_citation: Some("Observation/obs-david-cyp2c19#v1".to_string()),
            refill_candidate: None,
            red_flag: None,
            replies: Vec::new(),
            acknowledged_by: None,
            resolved_by: None,
            staged_proposal_id: None,
            lexicon_version: concat!("nextehr-redflag-lexicon-v", env!("CARGO_PKG_VERSION"))
                .to_string(),
        },
        InBasketItem {
            item_id: "ib-marcus-bp-msg".to_string(),
            patient_id: MARCUS_ID.to_string(),
            patient_name: "Marcus Vance".to_string(),
            category: InBasketCategory::PatientMessage,
            priority: InBasketPriority::Routine,
            status: InBasketStatus::Unread,
            subject: marcus_subj.to_string(),
            body: marcus_body.to_string(),
            created_at: now - Duration::hours(12),
            updated_at: now - Duration::hours(12),
            lab_citation: None,
            refill_candidate: None,
            red_flag: Some(marcus_rf),
            replies: Vec::new(),
            acknowledged_by: None,
            resolved_by: None,
            staged_proposal_id: None,
            lexicon_version: concat!("nextehr-redflag-lexicon-v", env!("CARGO_PKG_VERSION"))
                .to_string(),
        },
    ]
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
                "identifier": [mrn_identifier_json("MRN-100421")],
                "name": [{ "use": "official", "text": "Maria Elena Garcia", "family": "Garcia", "given": ["Maria", "Elena"] }],
                "gender": "female",
                "birthDate": "1958-04-12",
                "codeStatus": "Full Code",
                "telecom": [
                    { "system": "phone", "use": "mobile", "value": "617-555-0142" },
                    { "system": "email", "value": "maria.garcia.demo@example.org" }
                ],
                "address": [{
                    "use": "home",
                    "line": ["184 Boylston St Apt 4B"],
                    "city": "Boston",
                    "state": "MA",
                    "postalCode": "02116-4608"
                }],
                "communication": [{
                    "language": { "text": "Spanish" },
                    "preferred": true
                }],
                "extension": [
                    {
                        "url": US_CORE_RACE_EXTENSION_URL,
                        "extension": [{ "url": "text", "valueString": "White" }]
                    },
                    {
                        "url": US_CORE_ETHNICITY_EXTENSION_URL,
                        "extension": [{ "url": "text", "valueString": "Hispanic or Latino" }]
                    }
                ]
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
        maria_v09_flu_prior(now),
        maria_v09_nephrology_referral(now),
        maria_v09_uacr_lab(now),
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
                "identifier": [mrn_identifier_json("MRN-100422")],
                "name": [{ "use": "official", "text": "Marcus Vance", "family": "Vance", "given": ["Marcus"] }],
                "gender": "male",
                "birthDate": "1972-09-03",
                "codeStatus": "Full Code",
                "telecom": [
                    { "system": "phone", "use": "mobile", "value": "617-555-0188" },
                    { "system": "email", "value": "marcus.vance.demo@example.org" }
                ],
                "address": [{
                    "use": "home",
                    "line": ["77 Massachusetts Ave"],
                    "city": "Cambridge",
                    "state": "MA",
                    "postalCode": "02139-4307"
                }],
                "communication": [{
                    "language": { "text": "English" },
                    "preferred": true
                }],
                "extension": [
                    {
                        "url": US_CORE_RACE_EXTENSION_URL,
                        "extension": [{ "url": "text", "valueString": "Black or African American" }]
                    },
                    {
                        "url": US_CORE_ETHNICITY_EXTENSION_URL,
                        "extension": [{ "url": "text", "valueString": "Not Hispanic or Latino" }]
                    }
                ]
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
                "identifier": [mrn_identifier_json("MRN-100423")],
                "name": [{ "use": "official", "text": "David Chen", "family": "Chen", "given": ["David"] }],
                "gender": "male",
                "birthDate": "1972-03-18",
                "codeStatus": "Full Code",
                "telecom": [
                    { "system": "phone", "use": "mobile", "value": "617-555-0193" },
                    { "system": "email", "value": "david.chen.demo@example.org" }
                ],
                "address": [{
                    "use": "home",
                    "line": ["312 Beacon St"],
                    "city": "Boston",
                    "state": "MA",
                    "postalCode": "02116-1104"
                }],
                "communication": [{
                    "language": { "text": "English" },
                    "preferred": true
                }],
                "extension": [
                    {
                        "url": US_CORE_RACE_EXTENSION_URL,
                        "extension": [{ "url": "text", "valueString": "Asian" }]
                    },
                    {
                        "url": US_CORE_ETHNICITY_EXTENSION_URL,
                        "extension": [{ "url": "text", "valueString": "Not Hispanic or Latino" }]
                    }
                ]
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
        david_v09_flu_current(now),
        david_v09_echo_followup(now),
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

    #[tokio::test]
    async fn v09_fixtures_encrypt_inbasket_and_support_atomic_med_discontinue_and_shred() {
        use nextehr_core::clinical_intel::{
            HandoffAudience, build_handoff_summary, compute_clinical_scores,
            compute_coding_preview, evaluate_discontinuation_hazards,
        };
        use nextehr_core::validator::validate_us_core_resource;

        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let store = SqliteFhirStore::open_in_memory(b"fixtures-v09-test-key-32bytes-01").unwrap();
        seed_synthetic_patients(&store, now).unwrap();
        ensure_v09_demo_fixtures(&store, now).unwrap();

        // Validate US Core structure of v0.9 seeded Immunization & ServiceRequest envelopes
        for env in [
            maria_v09_flu_prior(now),
            maria_v09_nephrology_referral(now),
            maria_v09_uacr_lab(now),
            david_v09_flu_current(now),
            david_v09_echo_followup(now),
        ] {
            let vr = validate_us_core_resource(&env.raw_json);
            assert!(vr.valid, "US Core validation failed: {:?}", vr.issues);
        }

        // Verify InBasket ciphertexts at rest start with enc:v1: and never contain plaintext PHI
        let maria_ciphers = store.raw_inbasket_ciphertexts_for_test(MARIA_ID).unwrap();
        assert_eq!(maria_ciphers.len(), 2);
        for ct in &maria_ciphers {
            assert!(ct.starts_with("enc:v1:"));
            assert!(!ct.contains("Metformin"));
            assert!(!ct.contains("Potassium"));
        }
        let all_ib = store.list_inbasket_items(None, None).unwrap();
        assert_eq!(all_ib.len(), 4);
        assert_eq!(all_ib[0].priority, InBasketPriority::Stat);

        // Verify David discontinuation guard on Clopidogrel vs Maria zero hazard on Metformin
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
        let david_hazards =
            evaluate_discontinuation_hazards(&david_chart, "med-david-clopidogrel", &lex);
        assert!(
            david_hazards
                .iter()
                .any(|h| h.rule_id == "DISC-DAPT-P2Y12" && h.severity == "high_risk")
        );

        let maria_envs = store.fetch_patient_envelopes(MARIA_ID).await.unwrap();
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
        assert!(evaluate_discontinuation_hazards(&maria_chart, "med-metformin", &lex).is_empty());

        let maria_scores = compute_clinical_scores(&maria_chart, &lex);
        assert_eq!(maria_scores.kdigo_ckd.g_stage.as_deref(), Some("G4"));
        assert!(maria_scores.kdigo_ckd.problem_list_discordance.is_some());

        let maria_coding = compute_coding_preview(&maria_chart, 0, 1);
        assert_eq!(maria_coding.mdm.suggested_cpt, "99215");
        assert!(
            maria_coding
                .diagnoses
                .iter()
                .any(|d| d.icd10_code == "E11.22")
        );
        assert!(
            maria_coding
                .diagnoses
                .iter()
                .any(|d| d.icd10_code == "F11.20" && d.part2_tpo_consent_required)
        );

        // Discontinue Maria's Metformin atomically -> bumps version to v2, changes safety_readset_sha256, clears Block & GAP-METFORMIN-EGFR
        let old_sha = maria_chart.safety_readset_sha256.clone();
        let outcome = store
            .update_medication_status(
                MARIA_ID,
                "med-metformin",
                "stopped",
                Some("700379002"),
                "Contraindicated at verified eGFR 28 mL/min/1.73m2",
                None,
                Some(&old_sha),
                "clinician-demo-1",
                "Dr. Elena Rostova, MD",
                now,
            )
            .unwrap();
        assert_eq!(outcome.new_version_id, "v2");
        assert_eq!(outcome.new_status, "stopped");

        let maria_envs_after = store.fetch_patient_envelopes(MARIA_ID).await.unwrap();
        let maria_snap_after = authorize_snapshot(
            MARIA_ID,
            ActorRole::Clinician {
                clinician_id: "clinician-demo-1".into(),
                display_name: "Dr. Elena Rostova, MD".into(),
            },
            &PolicyMode::FullClinician,
            maria_envs_after.clone(),
            &lex,
            now,
        )
        .unwrap();
        let maria_chart_after = compile_chart(&maria_snap_after, &lex, now);
        assert_ne!(maria_chart_after.safety_readset_sha256, old_sha);
        let safety_after = evaluate_chart_read_side(&maria_chart_after, &lex, now);
        assert!(
            !safety_after
                .findings
                .iter()
                .any(|f| f.rule_id == "RENAL-METFORMIN-CONTRAINDICATED")
        );
        let gaps_after = compute_care_gaps(&maria_chart_after, &safety_after);
        assert!(!gaps_after.iter().any(|g| g.gap_id == "GAP-METFORMIN-EGFR"));
        assert!(gaps_after.iter().any(|g| g.gap_id == "GAP-IMM-INFLUENZA"));
        assert!(
            gaps_after
                .iter()
                .any(|g| g.gap_id == "GAP-IMM-PNEUMOCOCCAL")
        );

        // Verify unconsented Share AVS completely omits Part 2 Buprenorphine while showing stopped Metformin + pharmacy notice
        let share_snap = authorize_snapshot(
            MARIA_ID,
            ActorRole::DoctorShareClinician {
                share_id: "sh-1".into(),
                clinician_name: "Dr. Share".into(),
            },
            &PolicyMode::SharePolicy {
                share_id: "sh-1".into(),
                clinician_name: "Dr. Share".into(),
                include_sensitive: false,
                include_unstructured_notes: false,
            },
            maria_envs_after,
            &lex,
            now,
        )
        .unwrap();
        let share_chart = compile_chart(&share_snap, &lex, now);
        let handoff =
            build_handoff_summary(&share_chart, HandoffAudience::ClinicianShare, &[], &[], &[]);
        let handoff_json = serde_json::to_string(&handoff).unwrap().to_lowercase();
        assert!(!handoff_json.contains("buprenorphine"));
        assert!(handoff_json.contains("metformin"));
        assert!(handoff.privacy_notice.is_some());
        assert!(handoff.patient_avs.pharmacy_cancellation_notice.is_some());

        // Crypto-shred Marcus (who has an InBasket message) -> 0 residual rows & valid audit chain
        store.shred_patient_vault(MARCUS_ID, now).unwrap();
        assert_eq!(
            store
                .count_patient_residual_rows_for_test(MARCUS_ID)
                .unwrap(),
            0
        );
        assert!(store.verify_audit_chain().is_ok());
    }

    #[tokio::test]
    async fn v10_fixtures_idempotent_zero_sensitive_index_and_x12_valid() {
        let now = Utc::now();
        let lex = ClinicalLexicon::default();
        let store = SqliteFhirStore::open_in_memory(b"fixtures-v10-test-key-32bytes-01").unwrap();
        seed_synthetic_patients(&store, now).unwrap();
        ensure_v10_demo_fixtures(&store, now).unwrap();
        ensure_v10_demo_fixtures(&store, now).unwrap();

        let db_status = store.get_db_engine_status().unwrap();
        assert_eq!(db_status.migrations.len(), 4);
        assert_eq!(db_status.facility_count, 2);
        assert!(db_status.search_index_row_count > 0);
        assert_eq!(
            store.count_sensitive_search_index_rows_for_test().unwrap(),
            0
        );
        assert_eq!(
            store
                .get_patient_visit_agenda(MARIA_ID)
                .unwrap()
                .expect("seeded Maria pre-visit agenda")
                .items
                .len(),
            2
        );
        assert_eq!(
            store
                .get_patient_visit_agenda(DAVID_ID)
                .unwrap()
                .expect("seeded David pre-visit agenda")
                .items
                .len(),
            2
        );
        assert!(
            store
                .scan_all_plaintext_columns_for_test("Sofia")
                .unwrap()
                .is_empty(),
            "pre-visit agenda caregiver notes must never appear in plaintext SQL columns"
        );

        let maria_envs = store.fetch_patient_envelopes(MARIA_ID).await.unwrap();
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
        assert_eq!(maria_chart.encounters.len(), 1);
        assert_eq!(maria_chart.documents.len(), 1);
        assert_eq!(maria_chart.unprocessed_quarantine.len(), 1);
        assert_eq!(
            maria_chart
                .demographics
                .as_ref()
                .and_then(|d| d.mrn.as_deref()),
            Some("MRN-100421")
        );

        // Verify seeded David superbill produces a 105+1-char ISA conformant X12 837P preview
        let x12 = store.preview_superbill_x12("sb-david-hf-1", now).unwrap();
        assert_eq!(x12.implementation_guide, "005010X222A1");
        assert_eq!(x12.usage_indicator, "T");
        assert_eq!(x12.total_charge_cents, 23000);
        assert_eq!(x12.formatted_total, "230.00");
        assert_eq!(x12.segments[0].len(), 105);
    }
}
