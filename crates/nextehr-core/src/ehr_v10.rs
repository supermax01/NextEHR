//! NextEHR v1.0.0 "Standard EHR" shared data contracts and pure helpers.
//!
//! This module is deliberately storage- and transport-agnostic: every type here is a plain
//! serde contract (snake_case enums) shared by `nextehr-server` (SQLite + PostgreSQL 16
//! backends, HTTP routes), `nextehr-eval` (Gate 17) and mirrored in `frontend/src/types.ts`.
//!
//! Contents:
//! - Deterministic RBAC (`StaffRole` × 14 `Permission`s, locked 4×14 matrix, spec §3.1.A).
//! - Clinic scheduling (`AppointmentStatus`, `AppointmentRecord`, requests/responses).
//! - Registration, USCDI demographics, coverage, smoking status (LOINC 72166-2), family history.
//! - General-sensitivity cohort query contracts + pre-query sensitive-code rejection (§3.2).
//! - External diagnostic results with server-escalate-only severity (§3.3, R2-P1-8).
//! - Immutable chart amendment contracts + `len_prefixed` hash framing (§3.4).
//! - Superbill validation, 42 CFR Part 2 claim guard (F17 excluded, R2-P1-2) and a
//!   005010X222A1-conformant ANSI X12 837P generator (§3.5, R2-P1-3, R2-P1-12).

use crate::fhir::SensitivityTag;
use crate::lexicon::{AnalyteKind, ClinicalLexicon, LoincAnalyte};
use crate::trust::{ProvenanceRef, TrustTier};
use chrono::{DateTime, NaiveDate, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

// ===================================================================================
// §3.1.A Deterministic RBAC
// ===================================================================================

/// Staff role, resolved server-side from `user_accounts.role` (never trusted from JWT claims).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StaffRole {
    Physician,
    NurseMa,
    FrontDesk,
    Admin,
}

/// The 14 locked v1.0 permissions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Permission {
    ViewDemographics,
    EditDemographics,
    ManageAppointments,
    ViewClinicalChart,
    SignEncounterNote,
    PlaceOrders,
    PrescribeMeds,
    EnterExternalResults,
    AmendChart,
    ManageBilling,
    RunCohortQuery,
    ManageAdmin,
    ShredVault,
    ManageConsent,
}

impl Permission {
    pub const ALL: [Permission; 14] = [
        Permission::ViewDemographics,
        Permission::EditDemographics,
        Permission::ManageAppointments,
        Permission::ViewClinicalChart,
        Permission::SignEncounterNote,
        Permission::PlaceOrders,
        Permission::PrescribeMeds,
        Permission::EnterExternalResults,
        Permission::AmendChart,
        Permission::ManageBilling,
        Permission::RunCohortQuery,
        Permission::ManageAdmin,
        Permission::ShredVault,
        Permission::ManageConsent,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ViewDemographics => "view_demographics",
            Self::EditDemographics => "edit_demographics",
            Self::ManageAppointments => "manage_appointments",
            Self::ViewClinicalChart => "view_clinical_chart",
            Self::SignEncounterNote => "sign_encounter_note",
            Self::PlaceOrders => "place_orders",
            Self::PrescribeMeds => "prescribe_meds",
            Self::EnterExternalResults => "enter_external_results",
            Self::AmendChart => "amend_chart",
            Self::ManageBilling => "manage_billing",
            Self::RunCohortQuery => "run_cohort_query",
            Self::ManageAdmin => "manage_admin",
            Self::ShredVault => "shred_vault",
            Self::ManageConsent => "manage_consent",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let t = s.trim();
        Self::ALL.iter().copied().find(|p| p.as_str() == t)
    }
}

const PHYSICIAN_PERMISSIONS: &[Permission] = &[
    Permission::ViewDemographics,
    Permission::EditDemographics,
    Permission::ManageAppointments,
    Permission::ViewClinicalChart,
    Permission::SignEncounterNote,
    Permission::PlaceOrders,
    Permission::PrescribeMeds,
    Permission::EnterExternalResults,
    Permission::AmendChart,
    Permission::ManageBilling,
    Permission::RunCohortQuery,
    Permission::ManageConsent,
];

const NURSE_MA_PERMISSIONS: &[Permission] = &[
    Permission::ViewDemographics,
    Permission::EditDemographics,
    Permission::ManageAppointments,
    Permission::ViewClinicalChart,
    Permission::PlaceOrders,
    Permission::EnterExternalResults,
];

const FRONT_DESK_PERMISSIONS: &[Permission] = &[
    Permission::ViewDemographics,
    Permission::EditDemographics,
    Permission::ManageAppointments,
    Permission::ManageConsent,
];

const ADMIN_PERMISSIONS: &[Permission] = &[
    Permission::ViewDemographics,
    Permission::ManageAdmin,
    Permission::ShredVault,
    Permission::ManageConsent,
];

impl StaffRole {
    pub const ALL: [StaffRole; 4] = [
        StaffRole::Physician,
        StaffRole::NurseMa,
        StaffRole::FrontDesk,
        StaffRole::Admin,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Physician => "physician",
            Self::NurseMa => "nurse_ma",
            Self::FrontDesk => "front_desk",
            Self::Admin => "admin",
        }
    }

    /// Human-readable label for the RBAC matrix UI.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Physician => "Physician",
            Self::NurseMa => "Nurse / Medical Assistant",
            Self::FrontDesk => "Front Desk",
            Self::Admin => "Administrator",
        }
    }

    /// Parses a stored `user_accounts.role` or JWT `role` string. Legacy v0.9 clinician roles
    /// (`"clinician"`, `"attending_physician"`, `"nurse_practitioner"`, `"np"`, `"pa"`) map to
    /// `Physician`. Empty, `"patient"`, and unknown role strings return `None` (fail closed).
    pub fn from_role_str(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "physician"
            | "clinician"
            | "attending_physician"
            | "nurse_practitioner"
            | "np"
            | "pa" => Some(Self::Physician),
            "nurse_ma" | "nurse" | "ma" | "medical_assistant" => Some(Self::NurseMa),
            "front_desk" | "frontdesk" => Some(Self::FrontDesk),
            "admin" | "administrator" => Some(Self::Admin),
            _ => None,
        }
    }

    /// Locked 4 × 14 matrix (spec §3.1.A).
    pub fn permissions(&self) -> &'static [Permission] {
        match self {
            Self::Physician => PHYSICIAN_PERMISSIONS,
            Self::NurseMa => NURSE_MA_PERMISSIONS,
            Self::FrontDesk => FRONT_DESK_PERMISSIONS,
            Self::Admin => ADMIN_PERMISSIONS,
        }
    }

    pub fn has_permission(&self, perm: Permission) -> bool {
        self.permissions().contains(&perm)
    }
}

pub const RBAC_ERROR_INSUFFICIENT_ROLE: &str = "insufficient_role_permission";
pub const RBAC_ERROR_FACILITY_NOT_PERMITTED: &str = "facility_not_permitted";

/// Structured `403` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacDeniedBody {
    pub error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_permission: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facility_id: Option<String>,
    pub actor_role: String,
}

impl RbacDeniedBody {
    /// `{ "error": "insufficient_role_permission", "required_permission", "actor_role" }`
    pub fn insufficient(required: Permission, actor_role: StaffRole) -> Self {
        Self {
            error: RBAC_ERROR_INSUFFICIENT_ROLE.to_string(),
            required_permission: Some(required.as_str().to_string()),
            facility_id: None,
            actor_role: actor_role.as_str().to_string(),
        }
    }

    /// `{ "error": "facility_not_permitted", "facility_id", "actor_role" }`
    pub fn facility_not_permitted(facility_id: &str, actor_role: StaffRole) -> Self {
        Self {
            error: RBAC_ERROR_FACILITY_NOT_PERMITTED.to_string(),
            required_permission: None,
            facility_id: Some(facility_id.to_string()),
            actor_role: actor_role.as_str().to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacRoleMatrixEntry {
    pub role: StaffRole,
    pub label: String,
    pub permissions: Vec<Permission>,
}

/// `GET /api/v1/clinician/rbac-matrix`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RbacMatrixResponse {
    pub roles: Vec<RbacRoleMatrixEntry>,
    pub all_permissions: Vec<Permission>,
}

impl RbacMatrixResponse {
    pub fn locked() -> Self {
        Self {
            roles: StaffRole::ALL
                .iter()
                .map(|r| RbacRoleMatrixEntry {
                    role: *r,
                    label: r.label().to_string(),
                    permissions: r.permissions().to_vec(),
                })
                .collect(),
            all_permissions: Permission::ALL.to_vec(),
        }
    }
}

// ===================================================================================
// §2.1.A Scheduling
// ===================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppointmentStatus {
    Requested,
    Scheduled,
    CheckedIn,
    Roomed,
    InProgress,
    Completed,
    Cancelled,
    NoShow,
}

impl AppointmentStatus {
    pub const ALL: [AppointmentStatus; 8] = [
        Self::Requested,
        Self::Scheduled,
        Self::CheckedIn,
        Self::Roomed,
        Self::InProgress,
        Self::Completed,
        Self::Cancelled,
        Self::NoShow,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Requested => "requested",
            Self::Scheduled => "scheduled",
            Self::CheckedIn => "checked_in",
            Self::Roomed => "roomed",
            Self::InProgress => "in_progress",
            Self::Completed => "completed",
            Self::Cancelled => "cancelled",
            Self::NoShow => "no_show",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let t = s.trim().to_ascii_lowercase();
        Self::ALL.iter().copied().find(|st| st.as_str() == t)
    }

    /// Active statuses that occupy a clinician/patient slot (half-open overlap check).
    pub fn blocks_slot(&self) -> bool {
        matches!(
            self,
            Self::Scheduled | Self::CheckedIn | Self::Roomed | Self::InProgress
        )
    }

    /// `Completed` is terminal (`PATCH .../status` away from it → `400`). `Cancelled` and
    /// `NoShow` may be reactivated (re-running the `409` overlap check).
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Completed)
    }
}

pub const APPOINTMENT_MIN_DURATION_MINUTES: i64 = 5;
pub const APPOINTMENT_MAX_DURATION_MINUTES: i64 = 480;
pub const PATIENT_OPEN_REQUESTS_PER_DAY_LIMIT: usize = 5;

/// Half-open `[start, end)` interval overlap.
pub fn intervals_overlap(a_start: i64, a_end: i64, b_start: i64, b_end: i64) -> bool {
    a_start < b_end && a_end > b_start
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppointmentRecord {
    pub appointment_id: String,
    pub patient_id: String,
    pub patient_name: String,
    pub clinician_id: String,
    pub clinician_name: String,
    pub facility_id: String,
    pub start_at: DateTime<Utc>,
    pub end_at: DateTime<Utc>,
    pub duration_minutes: i64,
    pub status: AppointmentStatus,
    pub appointment_type: String,
    /// Masked to `None` (`null`) for callers without `Permission::ViewClinicalChart`.
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub is_part2_service: bool,
    #[serde(default)]
    pub encounter_id: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl AppointmentRecord {
    /// Immutable AEAD AAD (excludes mutable status/timestamps, P1-2).
    pub fn aead_aad(&self) -> String {
        format!(
            "{}|Appointment|{}|{}|{}",
            self.patient_id, self.appointment_id, self.clinician_id, self.facility_id
        )
    }

    /// Strips `reason`/`notes` for callers lacking `ViewClinicalChart` (P1-15).
    pub fn mask_for_role(&mut self, role: StaffRole) {
        if !role.has_permission(Permission::ViewClinicalChart) {
            self.reason = None;
            self.notes = None;
        }
    }
}

/// `POST /api/v1/clinician/appointments`. `clinician_id` / `facility_id` default to `""`
/// when omitted; the server substitutes the caller / active verified facility.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateAppointmentRequest {
    pub patient_id: String,
    #[serde(default)]
    pub clinician_id: String,
    #[serde(default)]
    pub facility_id: String,
    pub start_at: DateTime<Utc>,
    pub duration_minutes: i64,
    pub appointment_type: String,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub is_part2_service: bool,
    #[serde(default)]
    pub status: Option<AppointmentStatus>,
}

/// `POST /api/v1/patient/appointments/request` (creates `Requested`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatientAppointmentRequest {
    pub preferred_start_at: DateTime<Utc>,
    #[serde(default)]
    pub duration_minutes: Option<i64>,
    #[serde(default)]
    pub appointment_type: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default, alias = "preferred_clinician_id")]
    pub clinician_id: Option<String>,
    #[serde(default)]
    pub facility_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateAppointmentStatusRequest {
    pub status: AppointmentStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartVisitResponse {
    pub appointment: AppointmentRecord,
    pub encounter_id: String,
    /// `false` when the visit had already been started (idempotent replay).
    pub created: bool,
}

// ===================================================================================
// §2.1.B Registration, demographics, coverage, smoking, family history
// ===================================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledDemographicsExt {
    #[serde(default)]
    pub mrn: Option<String>,
    #[serde(default)]
    pub preferred_language: Option<String>,
    #[serde(default)]
    pub race_text: Option<String>,
    #[serde(default)]
    pub ethnicity_text: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub address_line: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub postal_code: Option<String>,
    #[serde(default)]
    pub patient_version_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSmokingStatus {
    pub snomed_code: String,
    pub display: String,
    pub recorded_at: DateTime<Utc>,
    pub provenance: ProvenanceRef,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledFamilyMemberHistory {
    pub id: String,
    pub relationship_code: String,
    pub relationship_display: String,
    pub condition_display: String,
    #[serde(default)]
    pub snomed_code: Option<String>,
    #[serde(default)]
    pub onset_age_years: Option<u32>,
    #[serde(default)]
    pub deceased: bool,
    pub provenance: ProvenanceRef,
}

pub const SMOKING_STATUS_LOINC: &str = "72166-2";
pub const US_CORE_SMOKING_STATUS_PROFILE: &str =
    "http://hl7.org/fhir/us/core/StructureDefinition/us-core-smokingstatus";
pub const US_CORE_RACE_EXTENSION_URL: &str =
    "http://hl7.org/fhir/us/core/StructureDefinition/us-core-race";
pub const US_CORE_ETHNICITY_EXTENSION_URL: &str =
    "http://hl7.org/fhir/us/core/StructureDefinition/us-core-ethnicity";

/// US Core smoking status SNOMED value set (spec §2.2.6), `(code, display)`.
pub const SMOKING_SNOMED_VALUE_SET: &[(&str, &str)] = &[
    ("266919005", "Never smoked tobacco"),
    ("8517006", "Former smoker"),
    ("449868002", "Smokes tobacco daily"),
    ("428041000124106", "Occasional tobacco smoker"),
    ("77176002", "Smoker"),
    ("266927001", "Tobacco smoking consumption unknown"),
];

/// Returns the canonical display for a smoking-status SNOMED code, or `None` if the code is
/// outside the value set (→ `400`).
pub fn smoking_status_display(code: &str) -> Option<&'static str> {
    let t = code.trim();
    SMOKING_SNOMED_VALUE_SET
        .iter()
        .find(|(c, _)| *c == t)
        .map(|(_, d)| *d)
}

pub const SUBSCRIBER_RELATIONSHIPS: &[&str] = &["self", "spouse", "child", "other"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageRecord {
    pub coverage_id: String,
    pub patient_id: String,
    /// 1 = Primary, 2 = Secondary
    pub priority_order: u32,
    /// "active" | "cancelled"
    pub status: String,
    pub payer_id: String,
    pub payer_name: String,
    pub plan_name: String,
    pub member_id: String,
    #[serde(default)]
    pub group_number: Option<String>,
    pub subscriber_name: String,
    /// "self" | "spouse" | "child" | "other"
    pub subscriber_relationship: String,
    #[serde(default)]
    pub copay_cents: Option<i64>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl CoverageRecord {
    /// Immutable AEAD AAD (excludes mutable status/priority, P1-2).
    pub fn aead_aad(&self) -> String {
        format!("{}|Coverage|{}", self.patient_id, self.coverage_id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateCoverageInput {
    pub priority_order: u32,
    pub payer_id: String,
    pub payer_name: String,
    pub plan_name: String,
    pub member_id: String,
    #[serde(default)]
    pub group_number: Option<String>,
    pub subscriber_name: String,
    pub subscriber_relationship: String,
    #[serde(default)]
    pub copay_cents: Option<i64>,
}

impl CreateCoverageInput {
    /// Field-level validation (`400` on error).
    pub fn validate(&self) -> Result<(), String> {
        if !(1..=9).contains(&self.priority_order) {
            return Err("priority_order must be between 1 and 9".to_string());
        }
        for (name, v) in [
            ("payer_id", &self.payer_id),
            ("payer_name", &self.payer_name),
            ("plan_name", &self.plan_name),
            ("member_id", &self.member_id),
            ("subscriber_name", &self.subscriber_name),
        ] {
            if v.trim().is_empty() {
                return Err(format!("{} is required", name));
            }
        }
        if !SUBSCRIBER_RELATIONSHIPS.contains(&self.subscriber_relationship.as_str()) {
            return Err("subscriber_relationship must be self|spouse|child|other".to_string());
        }
        if self.copay_cents.is_some_and(|c| c < 0) {
            return Err("copay_cents must be non-negative".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterPatientRequest {
    pub given_name: String,
    pub family_name: String,
    /// YYYY-MM-DD
    pub birth_date: String,
    /// "female" | "male" | "other" | "unknown"
    pub gender: String,
    #[serde(default)]
    pub code_status: Option<String>,
    #[serde(default)]
    pub mrn: Option<String>,
    #[serde(default)]
    pub preferred_language: Option<String>,
    #[serde(default)]
    pub race_text: Option<String>,
    #[serde(default)]
    pub ethnicity_text: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub address_line: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub postal_code: Option<String>,
    #[serde(default)]
    pub smoking_snomed_code: Option<String>,
    #[serde(default)]
    pub initial_coverage: Option<CreateCoverageInput>,
    #[serde(default)]
    pub portal_passcode: Option<String>,
}

pub const PATIENT_GENDERS: &[&str] = &["female", "male", "other", "unknown"];

impl RegisterPatientRequest {
    /// Field-level validation (`400` on error): names, birth date, gender, smoking value set,
    /// optional coverage.
    pub fn validate(&self, today: NaiveDate) -> Result<(), String> {
        if self.given_name.trim().is_empty() || self.family_name.trim().is_empty() {
            return Err("given_name and family_name are required".to_string());
        }
        let bd = NaiveDate::parse_from_str(self.birth_date.trim(), "%Y-%m-%d")
            .map_err(|_| "birth_date must be YYYY-MM-DD".to_string())?;
        if bd > today {
            return Err("birth_date cannot be in the future".to_string());
        }
        if !PATIENT_GENDERS.contains(&self.gender.as_str()) {
            return Err("gender must be female|male|other|unknown".to_string());
        }
        if let Some(code) = self.smoking_snomed_code.as_deref()
            && smoking_status_display(code).is_none()
        {
            return Err(
                "smoking_snomed_code is not in the US Core smoking status value set".to_string(),
            );
        }
        if let Some(cov) = &self.initial_coverage {
            cov.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterPatientResponse {
    pub patient_id: String,
    pub mrn: String,
    pub patient_version_id: String,
    #[serde(default)]
    pub coverage_id: Option<String>,
    #[serde(default)]
    pub smoking_observation_id: Option<String>,
    pub portal_login_created: bool,
    pub audit_id: String,
}

/// `PATCH /api/v1/clinician/patients/{id}/demographics` (`expected_version_id` or `If-Match`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemographicsPatchRequest {
    #[serde(default)]
    pub expected_version_id: Option<String>,
    #[serde(default)]
    pub given_name: Option<String>,
    #[serde(default)]
    pub family_name: Option<String>,
    #[serde(default)]
    pub birth_date: Option<String>,
    #[serde(default)]
    pub gender: Option<String>,
    #[serde(default)]
    pub mrn: Option<String>,
    #[serde(default)]
    pub preferred_language: Option<String>,
    #[serde(default)]
    pub race_text: Option<String>,
    #[serde(default)]
    pub ethnicity_text: Option<String>,
    #[serde(default)]
    pub phone: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub address_line: Option<String>,
    #[serde(default)]
    pub city: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub postal_code: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateFamilyHistoryRequest {
    /// HL7 v3 RoleCode, e.g. "MTH", "FTH", "SIS", "BRO".
    pub relationship_code: String,
    pub relationship_display: String,
    pub condition_display: String,
    #[serde(default)]
    pub snomed_code: Option<String>,
    #[serde(default)]
    pub onset_age_years: Option<u32>,
    #[serde(default)]
    pub deceased: bool,
}

/// Applies a USCDI demographics patch to a FHIR R4 `Patient` JSON in place (pure helper used
/// by both backends so the produced `Patient` vN is identical on SQLite and PostgreSQL).
pub fn apply_demographics_patch(patient: &mut Value, patch: &DemographicsPatchRequest) {
    let Some(obj) = patient.as_object_mut() else {
        return;
    };
    if patch.given_name.is_some() || patch.family_name.is_some() {
        let mut name = obj
            .get("name")
            .and_then(|n| n.as_array())
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or_else(|| serde_json::json!({"use": "official"}));
        if let Some(g) = &patch.given_name {
            name["given"] = serde_json::json!([g.trim()]);
        }
        if let Some(f) = &patch.family_name {
            name["family"] = Value::String(f.trim().to_string());
        }
        let given = name
            .get("given")
            .and_then(|g| g.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default();
        let family = name
            .get("family")
            .and_then(|f| f.as_str())
            .unwrap_or_default();
        name["text"] = Value::String(format!("{} {}", given, family).trim().to_string());
        let mut names = obj
            .get("name")
            .and_then(|n| n.as_array())
            .cloned()
            .unwrap_or_default();
        if names.is_empty() {
            names.push(name);
        } else {
            names[0] = name;
        }
        obj.insert("name".to_string(), Value::Array(names));
    }
    if let Some(bd) = &patch.birth_date {
        obj.insert(
            "birthDate".to_string(),
            Value::String(bd.trim().to_string()),
        );
    }
    if let Some(g) = &patch.gender {
        obj.insert("gender".to_string(), Value::String(g.trim().to_string()));
    }
    if let Some(mrn) = &patch.mrn {
        let mut ids: Vec<Value> = obj
            .get("identifier")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        ids.retain(|id| !is_mrn_identifier(id));
        ids.insert(0, mrn_identifier_json(mrn.trim()));
        obj.insert("identifier".to_string(), Value::Array(ids));
    }
    if let Some(lang) = &patch.preferred_language {
        obj.insert(
            "communication".to_string(),
            serde_json::json!([{
                "language": {"text": lang.trim()},
                "preferred": true
            }]),
        );
    }
    if patch.phone.is_some() || patch.email.is_some() {
        let mut telecom: Vec<Value> = obj
            .get("telecom")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        for (system, val) in [("phone", &patch.phone), ("email", &patch.email)] {
            if let Some(v) = val {
                telecom.retain(|t| t.get("system").and_then(|s| s.as_str()) != Some(system));
                if !v.trim().is_empty() {
                    telecom.push(serde_json::json!({"system": system, "value": v.trim()}));
                }
            }
        }
        obj.insert("telecom".to_string(), Value::Array(telecom));
    }
    if patch.address_line.is_some()
        || patch.city.is_some()
        || patch.state.is_some()
        || patch.postal_code.is_some()
    {
        let mut addr = obj
            .get("address")
            .and_then(|a| a.as_array())
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or_else(|| serde_json::json!({"use": "home"}));
        if let Some(l) = &patch.address_line {
            addr["line"] = serde_json::json!([l.trim()]);
        }
        if let Some(c) = &patch.city {
            addr["city"] = Value::String(c.trim().to_string());
        }
        if let Some(s) = &patch.state {
            addr["state"] = Value::String(s.trim().to_string());
        }
        if let Some(p) = &patch.postal_code {
            addr["postalCode"] = Value::String(p.trim().to_string());
        }
        let mut addrs = obj
            .get("address")
            .and_then(|a| a.as_array())
            .cloned()
            .unwrap_or_default();
        if addrs.is_empty() {
            addrs.push(addr);
        } else {
            addrs[0] = addr;
        }
        obj.insert("address".to_string(), Value::Array(addrs));
    }
    for (url, val) in [
        (US_CORE_RACE_EXTENSION_URL, &patch.race_text),
        (US_CORE_ETHNICITY_EXTENSION_URL, &patch.ethnicity_text),
    ] {
        if let Some(text) = val {
            let mut exts: Vec<Value> = obj
                .get("extension")
                .and_then(|v| v.as_array())
                .cloned()
                .unwrap_or_default();
            exts.retain(|e| e.get("url").and_then(|u| u.as_str()) != Some(url));
            exts.push(serde_json::json!({
                "url": url,
                "extension": [{"url": "text", "valueString": text.trim()}]
            }));
            obj.insert("extension".to_string(), Value::Array(exts));
        }
    }
}

pub const MRN_IDENTIFIER_SYSTEM: &str = "urn:nextehr:mrn";

pub fn mrn_identifier_json(mrn: &str) -> Value {
    serde_json::json!({
        "use": "usual",
        "type": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/v2-0203", "code": "MR"}], "text": "Medical Record Number"},
        "system": MRN_IDENTIFIER_SYSTEM,
        "value": mrn
    })
}

/// True if a FHIR `Identifier` JSON is an MRN (`type.coding[].code == "MR"` or MRN system).
pub fn is_mrn_identifier(id: &Value) -> bool {
    if id.get("system").and_then(|s| s.as_str()) == Some(MRN_IDENTIFIER_SYSTEM) {
        return true;
    }
    id.pointer("/type/coding")
        .and_then(|c| c.as_array())
        .is_some_and(|codings| {
            codings
                .iter()
                .any(|c| c.get("code").and_then(|v| v.as_str()) == Some("MR"))
        })
}

/// Builds a US Core smoking status `Observation` (LOINC 72166-2) JSON.
pub fn smoking_observation_json(
    observation_id: &str,
    patient_id: &str,
    snomed_code: &str,
    effective: DateTime<Utc>,
) -> Option<Value> {
    let display = smoking_status_display(snomed_code)?;
    Some(serde_json::json!({
        "resourceType": "Observation",
        "id": observation_id,
        "meta": {"profile": [US_CORE_SMOKING_STATUS_PROFILE]},
        "status": "final",
        "category": [{"coding": [{"system": "http://terminology.hl7.org/CodeSystem/observation-category", "code": "social-history"}]}],
        "code": {"coding": [{"system": "http://loinc.org", "code": SMOKING_STATUS_LOINC, "display": "Tobacco smoking status"}], "text": "Tobacco smoking status"},
        "subject": {"reference": format!("Patient/{}", patient_id)},
        "effectiveDateTime": fmt_utc_micros(effective),
        "valueCodeableConcept": {"coding": [{"system": "http://snomed.info/sct", "code": snomed_code.trim(), "display": display}], "text": display}
    }))
}

/// Builds a FHIR R4 `FamilyMemberHistory` JSON from a request.
pub fn family_member_history_json(
    fmh_id: &str,
    patient_id: &str,
    req: &CreateFamilyHistoryRequest,
    recorded: DateTime<Utc>,
) -> Value {
    let mut condition = serde_json::json!({
        "code": {"text": req.condition_display.trim()}
    });
    if let Some(code) = req.snomed_code.as_deref().filter(|c| !c.trim().is_empty()) {
        condition["code"]["coding"] = serde_json::json!([{
            "system": "http://snomed.info/sct",
            "code": code.trim(),
            "display": req.condition_display.trim()
        }]);
    }
    if let Some(age) = req.onset_age_years {
        condition["onsetAge"] = serde_json::json!({
            "value": age, "unit": "a", "system": "http://unitsofmeasure.org", "code": "a"
        });
    }
    serde_json::json!({
        "resourceType": "FamilyMemberHistory",
        "id": fmh_id,
        "status": "completed",
        "patient": {"reference": format!("Patient/{}", patient_id)},
        "date": fmt_utc_micros(recorded),
        "relationship": {
            "coding": [{"system": "http://terminology.hl7.org/CodeSystem/v3-RoleCode", "code": req.relationship_code.trim(), "display": req.relationship_display.trim()}],
            "text": req.relationship_display.trim()
        },
        "deceasedBoolean": req.deceased,
        "condition": [condition]
    })
}

// ===================================================================================
// §3.2 General-sensitivity cohort query
// ===================================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CohortPurposeOfUse {
    Treatment,
    Operations,
}

impl CohortPurposeOfUse {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Treatment => "treatment",
            Self::Operations => "operations",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CohortComparator {
    Gt,
    Gte,
    Lt,
    Lte,
    Eq,
}

impl CohortComparator {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Gt => "gt",
            Self::Gte => "gte",
            Self::Lt => "lt",
            Self::Lte => "lte",
            Self::Eq => "eq",
        }
    }

    /// SQL operator (both dialects).
    pub fn sql_operator(&self) -> &'static str {
        match self {
            Self::Gt => ">",
            Self::Gte => ">=",
            Self::Lt => "<",
            Self::Lte => "<=",
            Self::Eq => "=",
        }
    }

    pub fn matches(&self, value: f64, threshold: f64) -> bool {
        match self {
            Self::Gt => value > threshold,
            Self::Gte => value >= threshold,
            Self::Lt => value < threshold,
            Self::Lte => value <= threshold,
            Self::Eq => (value - threshold).abs() < 1e-9,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CohortQueryRequest {
    #[serde(default)]
    pub resource_type: Option<String>,
    #[serde(default)]
    pub code_system: Option<String>,
    pub code_value: String,
    #[serde(default)]
    pub comparator: Option<CohortComparator>,
    #[serde(default)]
    pub threshold_value: Option<f64>,
    #[serde(default)]
    pub status: Option<String>,
    /// Optional recency window (R2-P1-9); evaluated against the latest value per patient.
    #[serde(default)]
    pub lookback_days: Option<u32>,
    pub purpose_of_use: CohortPurposeOfUse,
    #[serde(default)]
    pub require_active_grant: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CohortPatientMatch {
    pub patient_id: String,
    pub display_name: String,
    pub age_years: Option<f64>,
    pub biological_sex: Option<String>,
    pub matched_resource_type: String,
    pub matched_resource_id: String,
    pub code_system: String,
    pub code_value: String,
    pub latest_numeric_val: Option<f64>,
    pub unit: Option<String>,
    /// YYYY-MM-DD
    pub recorded_at: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CohortQueryResponse {
    pub executed_at: DateTime<Utc>,
    pub db_engine: String,
    pub purpose_of_use: CohortPurposeOfUse,
    pub facility_id: String,
    pub total_matched: usize,
    /// `None`, or `Some("0" | "<11" | ">=11")` when `require_active_grant == true`.
    #[serde(default)]
    pub withheld_bucket: Option<String>,
    pub matches: Vec<CohortPatientMatch>,
    pub audit_id: String,
}

pub const COHORT_SENSITIVE_ERROR: &str = "sensitive_code_cohort_unsupported";
pub const COHORT_SENSITIVE_MESSAGE: &str = "Sensitive 42 CFR Part 2, HIV/STI, genetic, behavioral, and reproductive codes are excluded from population cohort search";

/// Coarse withheld-count bucket (never an exact integer, P0-3).
pub fn withheld_bucket(n: usize) -> String {
    match n {
        0 => "0".to_string(),
        1..=10 => "<11".to_string(),
        _ => ">=11".to_string(),
    }
}

/// Pharmacogenomic / genetic LOINC codes (mirrors consent inference).
pub const GENETIC_LOINC_CODES: &[&str] = &["57132-3", "79716-7", "50956-2", "79712-6", "79723-3"];

/// SNOMED CT hereditary / genetic marker concepts (GINA-protected).
pub const GENETIC_SNOMED_CODES: &[&str] = &[
    "412734009", // BRCA gene mutation positive
    "58756001",  // Huntington's chorea
    "718220008", // Hereditary breast and ovarian cancer syndrome
    "315058005", // Lynch syndrome (HNPCC)
    "190905008", // Cystic fibrosis
    "16402000",  // Sickle cell trait
    "421527002", // Factor V Leiden
];

const SUD_SNOMED_CODES: &[&str] = &[
    "5602001",   // Opioid abuse
    "75544000",  // Opioid dependence
    "191816009", // Drug dependence
    "66590003",  // Alcohol dependence
    "7200002",   // Alcoholism
    "15167005",  // Alcohol abuse
    "26416006",  // Drug abuse
    "714829008", // Opioid use disorder
];

const HIV_STI_SNOMED_CODES: &[&str] = &[
    "86406008",  // HIV infection
    "165816005", // HIV positive
    "62479008",  // AIDS
    "76272004",  // Syphilis
    "105629000", // Chlamydial infection
    "15628003",  // Gonorrhea
];

const BEHAVIORAL_SNOMED_CODES: &[&str] = &[
    "35489007",  // Depressive disorder
    "370143000", // Major depressive disorder
    "13746004",  // Bipolar disorder
    "58214004",  // Schizophrenia
    "47505003",  // PTSD
    "197480006", // Anxiety disorder
];

const REPRODUCTIVE_SNOMED_CODES: &[&str] = &[
    "77386006", // Pregnancy
    "72892002", // Normal pregnancy
    "57797005", // Induced termination of pregnancy
];

const SENSITIVE_TEXT_MARKERS: &[&str] = &[
    "opioid use",
    "substance use",
    "alcohol use disorder",
    "42 cfr part 2",
    "buprenorphine",
    "methadone",
    "naltrexone",
    "hiv",
    "aids",
    "prep",
    "syphilis",
    "chlamydia",
    "gonorrh",
    "pregnan",
    "abortion",
    "hcg",
    "depression",
    "bipolar",
    "schizophren",
    "ptsd",
    "suicid",
    "brca",
    "huntington",
    "genetic",
    "genotype",
    "cyp2c19",
    "cyp2d6",
    "hla-b",
];

/// True if a free-text term / display mentions a hereditary genetic marker.
pub fn text_mentions_genetic_marker(text: &str) -> bool {
    let lower = text.to_lowercase();
    [
        "brca",
        "huntington",
        "genetic",
        "genotype",
        "gene mutation",
        "mutation carrier",
        "lynch syndrome",
        "hereditary breast",
        "hereditary ovarian",
        "hereditary cancer",
        "hereditary nonpolyposis",
        "hereditary hemochromatosis",
        "factor v leiden",
        "tay-sachs",
        "cystic fibrosis",
        "sickle cell",
        "cyp2c19",
        "cyp2d6",
        "hla-b",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// True if `(code, text)` denotes a hereditary / genetic marker (SNOMED/LOINC code or text).
pub fn is_genetic_marker(code: Option<&str>, text: &str) -> bool {
    if let Some(c) = code.map(str::trim).filter(|c| !c.is_empty())
        && (GENETIC_SNOMED_CODES.contains(&c) || GENETIC_LOINC_CODES.contains(&c))
    {
        return true;
    }
    text_mentions_genetic_marker(text)
}

fn normalize_icd10(code: &str) -> String {
    code.trim()
        .chars()
        .filter(|c| *c != '.')
        .collect::<String>()
        .to_ascii_uppercase()
}

/// ICD-10-CM 42 CFR Part 2 SUD ranges: F10–F16 and F18–F19. **F17 (nicotine) is excluded**
/// per 42 CFR §2.11 (tobacco/caffeine are not "substance use disorder"), R2-P1-2.
pub fn is_part2_sud_icd10(code: &str) -> bool {
    let c = normalize_icd10(code);
    let b = c.as_bytes();
    b.len() >= 3 && b[0] == b'F' && b[1] == b'1' && matches!(b[2], b'0'..=b'6' | b'8' | b'9')
}

fn is_sensitive_icd10(code: &str) -> bool {
    let c = normalize_icd10(code);
    if c.len() < 3 {
        return false;
    }
    if is_part2_sud_icd10(&c) {
        return true;
    }
    let cat = &c[..3];
    let letter = cat.as_bytes()[0];
    let num: u32 = match cat[1..].parse() {
        Ok(n) => n,
        Err(_) => return false,
    };
    match letter {
        // Behavioral health F20–F69, F90–F99
        b'F' => (20..=69).contains(&num) || (90..=99).contains(&num),
        // HIV disease
        b'B' => num == 20,
        // STIs A50–A64
        b'A' => (50..=64).contains(&num),
        // Pregnancy with abortive outcome O00–O08 (all O-codes are reproductive)
        b'O' => true,
        b'R' => num == 75,
        b'Z' => {
            matches!(num, 21 | 33 | 14 | 15 | 32)
                || c.starts_with("Z3A")
                || c.starts_with("Z113")
                || c.starts_with("Z114")
                || c.starts_with("Z206")
                || c.starts_with("Z717")
        }
        _ => false,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CodeSystemKind {
    RxNorm,
    Loinc,
    Icd10,
    Snomed,
    Unknown,
}

fn classify_code_system(system: Option<&str>) -> CodeSystemKind {
    let Some(s) = system.map(|s| s.trim().to_ascii_lowercase()) else {
        return CodeSystemKind::Unknown;
    };
    if s.contains("rxnorm") {
        CodeSystemKind::RxNorm
    } else if s.contains("loinc") {
        CodeSystemKind::Loinc
    } else if s.contains("icd") {
        CodeSystemKind::Icd10
    } else if s.contains("snomed") || s.contains("sct") {
        CodeSystemKind::Snomed
    } else {
        CodeSystemKind::Unknown
    }
}

/// Pre-query sensitive-code rejection for the population cohort query (P0-3). Returns `true`
/// for 42 CFR Part 2 SUD (F10–F16/F18–F19; F17 tobacco excluded), HIV/STI, genetic,
/// behavioral-health and reproductive codes across RxNorm / LOINC / ICD-10 / SNOMED, using
/// lexicon drug & analyte sensitivity plus conservative free-text markers. When the code
/// system is absent or unrecognized every classifier is applied (fail-closed).
pub fn is_sensitive_cohort_code(
    code_system: Option<&str>,
    code_value: &str,
    lexicon: &ClinicalLexicon,
) -> bool {
    let code = code_value.trim();
    if code.is_empty() {
        return false;
    }
    let kind = classify_code_system(code_system);
    let all = kind == CodeSystemKind::Unknown;

    if all || kind == CodeSystemKind::RxNorm {
        if lexicon
            .lookup_drug_components(Some(code), "")
            .iter()
            .any(|d| d.inferred_sensitivity.is_some())
        {
            return true;
        }
        if lexicon
            .lookup_overlay_drug(Some(code), "")
            .is_some_and(|d| {
                !lexicon
                    .inferred_sensitivities_in_text(&d.generic_name)
                    .is_empty()
            })
        {
            return true;
        }
    }
    if all || kind == CodeSystemKind::Loinc {
        if GENETIC_LOINC_CODES.contains(&code) {
            return true;
        }
        if lexicon
            .analytes
            .iter()
            .find(|a| a.loinc == code)
            .is_some_and(|a| {
                a.inferred_sensitivity.is_some()
                    || matches!(a.kind, AnalyteKind::HivViralLoad | AnalyteKind::BetaHcg)
            })
        {
            return true;
        }
    }
    if (all || kind == CodeSystemKind::Icd10) && is_sensitive_icd10(code) {
        return true;
    }
    if (all || kind == CodeSystemKind::Snomed)
        && (GENETIC_SNOMED_CODES.contains(&code)
            || SUD_SNOMED_CODES.contains(&code)
            || HIV_STI_SNOMED_CODES.contains(&code)
            || BEHAVIORAL_SNOMED_CODES.contains(&code)
            || REPRODUCTIVE_SNOMED_CODES.contains(&code))
    {
        return true;
    }
    // Free-text code values (e.g. "buprenorphine", "HIV viral load").
    if !lexicon.inferred_sensitivities_in_text(code).is_empty() {
        return true;
    }
    let lower = code.to_lowercase();
    SENSITIVE_TEXT_MARKERS
        .iter()
        .any(|m| ClinicalLexicon::matches_term(&lower, m) || (m.len() >= 6 && lower.contains(m)))
}

/// Maps an inferred sensitivity tag set to the `fhir_search_index.sensitivity_class` column.
pub fn sensitivity_class<'a, I>(tags: I, is_part2: bool) -> &'static str
where
    I: IntoIterator<Item = &'a SensitivityTag>,
{
    let mut any = is_part2;
    for t in tags {
        if *t != SensitivityTag::UnstructuredNarrative {
            any = true;
        }
    }
    if any { "sensitive" } else { "general" }
}

// ===================================================================================
// §3.5 Facilities, DB status
// ===================================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FacilityRecord {
    pub facility_id: String,
    pub name: String,
    pub npi: String,
    pub pos_code: String,
    pub address_line: String,
    pub city: String,
    pub state: String,
    /// 9-digit ZIP+4, e.g. "02215-1234"
    pub postal_code: String,
    pub phone: String,
    pub active: bool,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateFacilityRequest {
    #[serde(default)]
    pub facility_id: Option<String>,
    pub name: String,
    pub npi: String,
    #[serde(default)]
    pub pos_code: Option<String>,
    pub address_line: String,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub phone: String,
}

impl CreateFacilityRequest {
    /// `400` on error: Luhn NPI, ZIP+4, 2-letter state, 2-digit POS.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty()
            || self.address_line.trim().is_empty()
            || self.city.trim().is_empty()
        {
            return Err("name, address_line and city are required".to_string());
        }
        if !validate_npi_luhn(self.npi.trim()) {
            return Err("npi must be a Luhn-valid 10-digit NPI".to_string());
        }
        validate_zip_plus4(&self.postal_code)?;
        let st = self.state.trim();
        if st.len() != 2 || !st.chars().all(|c| c.is_ascii_alphabetic()) {
            return Err("state must be a 2-letter code".to_string());
        }
        if let Some(pos) = &self.pos_code
            && (pos.len() != 2 || !pos.chars().all(|c| c.is_ascii_digit()))
        {
            return Err("pos_code must be 2 digits".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaMigrationRecord {
    pub version: String,
    pub description: String,
    pub applied_at: String,
    pub checksum_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbEngineStatusResponse {
    /// "sqlite" | "postgres"
    pub engine: String,
    pub engine_version: String,
    pub migrations: Vec<SchemaMigrationRecord>,
    pub search_index_row_count: usize,
    pub facility_count: usize,
    pub active_kek_id: String,
}

// ===================================================================================
// §3.3 External diagnostic results (server-escalate-only severity, R2-P1-8)
// ===================================================================================

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecordExternalResultRequest {
    pub loinc_code: String,
    pub display: String,
    #[serde(default)]
    pub value: Option<f64>,
    #[serde(default)]
    pub unit: Option<String>,
    #[serde(default)]
    pub value_text: Option<String>,
    pub source_lab: String,
    /// "N" | "H" | "L" | "HH" | "LL" | "critical" | "abnormal"
    #[serde(default)]
    pub interpretation: Option<String>,
    #[serde(default)]
    pub effective_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub notes: Option<String>,
}

/// `Normal < Abnormal < Critical`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultSeverity {
    Normal,
    Abnormal,
    Critical,
}

impl ResultSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Abnormal => "abnormal",
            Self::Critical => "critical",
        }
    }

    pub fn routes_to_inbasket(&self) -> bool {
        !matches!(self, Self::Normal)
    }
}

/// Client-supplied interpretation rank. `None`/empty/"N"/"normal" → `Normal`;
/// "H"/"L"/"A"/"abnormal" → `Abnormal`; "HH"/"LL"/"AA"/"critical"/"panic" → `Critical`.
/// Unrecognized non-empty codes rank `Abnormal` (fail-safe: routed for review).
pub fn severity_from_interpretation(interpretation: Option<&str>) -> ResultSeverity {
    let Some(raw) = interpretation.map(str::trim).filter(|s| !s.is_empty()) else {
        return ResultSeverity::Normal;
    };
    match raw.to_ascii_lowercase().as_str() {
        "n" | "normal" | "neg" | "negative" => ResultSeverity::Normal,
        "hh" | "ll" | "aa" | "critical" | "panic" | "c" | "critical_high" | "critical_low" => {
            ResultSeverity::Critical
        }
        _ => ResultSeverity::Abnormal,
    }
}

/// Server-side severity from lexicon reference bounds and critical (panic) thresholds on a
/// value already normalized to `analyte.canonical_unit`.
pub fn severity_from_bounds(analyte: &LoincAnalyte, normalized_value: f64) -> ResultSeverity {
    let v = normalized_value;
    let critical = match analyte.kind {
        AnalyteKind::Potassium => v <= 2.8 || v >= 6.0,
        AnalyteKind::Sodium => v <= 120.0 || v >= 160.0,
        AnalyteKind::Glucose => v <= 50.0 || v >= 400.0,
        AnalyteKind::Inr => v >= 5.0,
        AnalyteKind::Platelets => v <= 20.0 || v >= 1000.0,
        AnalyteKind::SystolicBp => v <= 70.0 || v >= 180.0,
        AnalyteKind::DiastolicBp => v >= 120.0,
        AnalyteKind::HeartRate => v <= 40.0 || v >= 150.0,
        AnalyteKind::Spo2 => v <= 88.0,
        AnalyteKind::Temperature => v <= 35.0 || v >= 40.0,
        AnalyteKind::Creatinine => v >= 5.0,
        AnalyteKind::Egfr => v < 15.0,
        _ => false,
    };
    if critical {
        return ResultSeverity::Critical;
    }
    let below = analyte.kind != AnalyteKind::Inr && analyte.ref_low.is_some_and(|lo| v < lo);
    let above = analyte.ref_high.is_some_and(|hi| v > hi);
    if below || above {
        ResultSeverity::Abnormal
    } else {
        ResultSeverity::Normal
    }
}

/// Effective severity = max(client interpretation, server lexicon bounds). The server only
/// escalates, never downgrades (R2-P1-8).
pub fn effective_result_severity(
    interpretation: Option<&str>,
    analyte: Option<&LoincAnalyte>,
    normalized_value: Option<f64>,
) -> ResultSeverity {
    let client = severity_from_interpretation(interpretation);
    let server = match (analyte, normalized_value) {
        (Some(a), Some(v)) => severity_from_bounds(a, v),
        _ => ResultSeverity::Normal,
    };
    client.max(server)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExternalResultResponse {
    pub observation_id: String,
    #[serde(default)]
    pub normalized_value: Option<f64>,
    #[serde(default)]
    pub normalized_unit: Option<String>,
    pub severity: ResultSeverity,
    #[serde(default)]
    pub inbasket_item_id: Option<String>,
    pub audit_id: String,
}

// ===================================================================================
// §3.4 Amendments & history
// ===================================================================================

pub const AMENDMENT_STATUSES: &[&str] = &["accepted", "appended", "denied"];
pub const AMENDMENT_GENESIS_HASH: &str = "GENESIS";
pub const AMENDMENT_HMAC_DOMAIN: &str = "nextehr-amend-hmac-v1";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateChartAmendmentRequest {
    pub target_resource_type: String,
    pub target_resource_id: String,
    pub addendum_text: String,
    pub reason: String,
    #[serde(default)]
    pub requested_by: Option<String>,
    /// "accepted" | "appended" | "denied"
    #[serde(default)]
    pub amendment_status: Option<String>,
    #[serde(default)]
    pub denial_reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChartAmendmentView {
    pub amendment_id: String,
    pub patient_id: String,
    pub target_resource_type: String,
    pub target_resource_id: String,
    pub version_num: i64,
    pub amendment_status: String,
    pub author_id: String,
    pub author_display: String,
    pub requested_by: String,
    pub reason: String,
    pub addendum_text: String,
    #[serde(default)]
    pub denial_reason: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceVersionHistoryItem {
    pub resource_type: String,
    pub resource_id: String,
    pub version_id: String,
    pub content_sha256: String,
    pub source_system: String,
    pub trust_tier: TrustTier,
    pub recorded_at: DateTime<Utc>,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatientHistoryResponse {
    pub patient_id: String,
    pub amendment_chain_valid: bool,
    pub amendment_count: usize,
    pub resource_versions: Vec<ResourceVersionHistoryItem>,
    pub amendments: Vec<ChartAmendmentView>,
}

/// Unambiguous framing: each field encoded as `u32::to_be_bytes(len) || bytes`.
pub fn len_prefixed(fields: &[&[u8]]) -> Vec<u8> {
    let total: usize = fields.iter().map(|f| 4 + f.len()).sum();
    let mut out = Vec::with_capacity(total);
    for f in fields {
        out.extend_from_slice(&(f.len() as u32).to_be_bytes());
        out.extend_from_slice(f);
    }
    out
}

// ===================================================================================
// Time helpers
// ===================================================================================

/// RFC 3339 UTC with exactly 6 fractional digits and `Z` (stable across both engines).
pub fn fmt_utc_micros(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Micros, true)
}

pub fn epoch_micros(dt: DateTime<Utc>) -> i64 {
    dt.timestamp_micros()
}

/// `YYYY-MM-DD` (day-truncated, used for de-identified index timestamps).
pub fn day_truncate(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%d").to_string()
}

// ===================================================================================
// §3.5 Superbill
// ===================================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuperbillDiagnosis {
    pub pointer: u8,
    pub icd10_code: String,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuperbillLineItem {
    pub line_num: u8,
    pub cpt_hcpcs_code: String,
    #[serde(default)]
    pub modifiers: Vec<String>,
    pub description: String,
    pub units: u32,
    pub unit_charge_cents: i64,
    pub diagnosis_pointers: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuperbillRecord {
    pub superbill_id: String,
    /// <= 20 `[A-Z0-9]` chars for BHT03 & CLM01
    pub claim_control_id: String,
    pub patient_id: String,
    #[serde(default)]
    pub encounter_id: Option<String>,
    pub facility_id: String,
    pub rendering_clinician_id: String,
    pub rendering_clinician_name: String,
    pub rendering_npi: String,
    #[serde(default)]
    pub coverage_id: Option<String>,
    pub service_date: String,
    pub place_of_service: String,
    pub status: String,
    pub diagnoses: Vec<SuperbillDiagnosis>,
    pub line_items: Vec<SuperbillLineItem>,
    pub total_charge_cents: i64,
    #[serde(default)]
    pub part2_tpo_consent_attested: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// `POST /api/v1/clinician/patients/{id}/superbills`. Omitted `facility_id` /
/// `service_date` / `place_of_service` default to `""` and are filled by the server
/// (active facility, today, facility POS).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSuperbillRequest {
    #[serde(default)]
    pub encounter_id: Option<String>,
    #[serde(default)]
    pub facility_id: String,
    #[serde(default)]
    pub coverage_id: Option<String>,
    #[serde(default)]
    pub service_date: String,
    #[serde(default)]
    pub place_of_service: String,
    pub diagnoses: Vec<SuperbillDiagnosis>,
    pub line_items: Vec<SuperbillLineItem>,
    #[serde(default)]
    pub part2_tpo_consent_attested: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct X12PreviewResponse {
    pub superbill_id: String,
    pub claim_control_id: String,
    /// "005010X222A1"
    pub implementation_guide: String,
    /// "T"
    pub usage_indicator: String,
    /// Transaction-set segment count (`SE01`, `ST`..=`SE` inclusive).
    pub segment_count: usize,
    pub total_charge_cents: i64,
    /// e.g. "230.00"
    pub formatted_total: String,
    pub edi_837p: String,
    /// Every segment of the interchange (`ISA`..=`IEA`), without the `~` terminator.
    pub segments: Vec<String>,
}

pub const ADMIN_SHRED_REASON_CODES: &[&str] = &[
    "duplicate_registration",
    "test_record",
    "verified_patient_request",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminShredRequest {
    pub confirm_patient_id: String,
    /// "duplicate_registration" | "test_record" | "verified_patient_request"
    pub reason_code: String,
    /// Step-up token minted by a DISTINCT Admin `sub`.
    pub second_approver_step_up: String,
}

impl AdminShredRequest {
    pub fn reason_code_valid(&self) -> bool {
        ADMIN_SHRED_REASON_CODES.contains(&self.reason_code.as_str())
    }
}

/// Validates a 10-digit NPI with the CMS Luhn check over the `80840` card-issuer prefix.
pub fn validate_npi_luhn(npi: &str) -> bool {
    let b = npi.as_bytes();
    if b.len() != 10 || !b.iter().all(u8::is_ascii_digit) {
        return false;
    }
    let payload: Vec<u32> = b"80840"
        .iter()
        .chain(b[..9].iter())
        .map(|c| u32::from(c - b'0'))
        .collect();
    let mut sum = 0u32;
    // Double every second digit starting from the rightmost payload digit.
    for (i, d) in payload.iter().rev().enumerate() {
        let mut v = *d;
        if i.is_multiple_of(2) {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    let check = (10 - (sum % 10)) % 10;
    check == u32::from(b[9] - b'0')
}

/// Legacy synthetic demo rendering NPI pinned in `user_accounts` for `clinician-demo-1`.
pub const DEMO_LEGACY_RENDERING_NPI: &str = "1234567890";
/// Luhn-valid substitute emitted in Loop 2310B `NM1*82` for the legacy demo NPI (R2-P1-3).
pub const DEMO_SUBSTITUTE_RENDERING_NPI: &str = "1234567893";
/// Synthetic billing-provider EIN emitted in 2010AA `REF*EI` (test-mode interchange only).
pub const SYNTHETIC_BILLING_EIN: &str = "990000001";
pub const X12_SENDER_ID: &str = "NEXTEHR";
pub const X12_IMPLEMENTATION_GUIDE: &str = "005010X222A1";

/// Deterministic `claim_control_id`: uppercase `[A-Z0-9]` of `superbill_id`, at most 20 chars.
/// `"sb-david-hf-1"` → `"SBDAVIDHF1"`.
pub fn claim_control_id_from_superbill_id(superbill_id: &str) -> String {
    let id: String = superbill_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .take(20)
        .collect();
    if id.is_empty() { "SB0".to_string() } else { id }
}

/// Strips `-` and requires exactly 9 ASCII digits (ZIP+4). Returns the 9-digit form.
pub fn validate_zip_plus4(postal_code: &str) -> Result<String, String> {
    let digits: String = postal_code.trim().chars().filter(|c| *c != '-').collect();
    if digits.len() == 9 && digits.chars().all(|c| c.is_ascii_digit()) {
        Ok(digits)
    } else {
        Err(format!(
            "postal_code must be a 9-digit ZIP+4 (e.g. 02215-1234), got {:?}",
            postal_code
        ))
    }
}

/// Structural superbill validation (§3.5.2; `400` on violation).
pub fn validate_superbill_structure(sb: &SuperbillRecord) -> Result<(), String> {
    let ccid = &sb.claim_control_id;
    if ccid.is_empty()
        || ccid.len() > 20
        || !ccid
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
    {
        return Err("claim_control_id must be 1..=20 uppercase [A-Z0-9] chars".to_string());
    }
    if !(1..=12).contains(&sb.diagnoses.len()) {
        return Err("superbill requires 1..=12 diagnoses".to_string());
    }
    if !(1..=50).contains(&sb.line_items.len()) {
        return Err("superbill requires 1..=50 line items".to_string());
    }
    for (i, dx) in sb.diagnoses.iter().enumerate() {
        if usize::from(dx.pointer) != i + 1 {
            return Err(format!(
                "diagnosis pointers must be sequential from 1 (found {} at position {})",
                dx.pointer,
                i + 1
            ));
        }
        let code = normalize_icd10(&dx.icd10_code);
        if code.len() < 3 || !code.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(format!("invalid ICD-10 code {:?}", dx.icd10_code));
        }
    }
    let dx_count = sb.diagnoses.len() as u8;
    let mut total: i64 = 0;
    for (i, li) in sb.line_items.iter().enumerate() {
        if usize::from(li.line_num) != i + 1 {
            return Err("line_num must be sequential from 1".to_string());
        }
        if li.cpt_hcpcs_code.trim().is_empty() {
            return Err(format!("line {} requires a CPT/HCPCS code", li.line_num));
        }
        if li.units < 1 {
            return Err(format!("line {} units must be >= 1", li.line_num));
        }
        if li.unit_charge_cents <= 0 {
            return Err(format!(
                "line {} unit_charge_cents must be > 0",
                li.line_num
            ));
        }
        if !(1..=4).contains(&li.diagnosis_pointers.len()) {
            return Err(format!(
                "line {} requires 1..=4 diagnosis pointers",
                li.line_num
            ));
        }
        if li
            .diagnosis_pointers
            .iter()
            .any(|p| *p < 1 || *p > dx_count)
        {
            return Err(format!(
                "line {} diagnosis pointer out of range 1..={}",
                li.line_num, dx_count
            ));
        }
        if li.modifiers.len() > 4 {
            return Err(format!("line {} allows at most 4 modifiers", li.line_num));
        }
        let line_total = li
            .unit_charge_cents
            .checked_mul(i64::from(li.units))
            .ok_or_else(|| "line charge overflow".to_string())?;
        total = total
            .checked_add(line_total)
            .ok_or_else(|| "total charge overflow".to_string())?;
    }
    if total != sb.total_charge_cents {
        return Err(format!(
            "total_charge_cents {} does not equal sum of lines {}",
            sb.total_charge_cents, total
        ));
    }
    if NaiveDate::parse_from_str(&sb.service_date, "%Y-%m-%d").is_err() {
        return Err("service_date must be YYYY-MM-DD".to_string());
    }
    if sb.place_of_service.len() != 2 || !sb.place_of_service.chars().all(|c| c.is_ascii_digit()) {
        return Err("place_of_service must be a 2-digit CMS POS code".to_string());
    }
    Ok(())
}

/// Sum of `units * unit_charge_cents` (saturating).
pub fn superbill_total_cents(lines: &[SuperbillLineItem]) -> i64 {
    lines.iter().fold(0i64, |acc, li| {
        acc.saturating_add(li.unit_charge_cents.saturating_mul(i64::from(li.units)))
    })
}

fn hcpcs_in_range(code: &str, letter: char, lo: u32, hi: u32) -> bool {
    let c = code.trim().to_ascii_uppercase();
    let mut chars = c.chars();
    if chars.next() != Some(letter) {
        return false;
    }
    let rest: String = chars.collect();
    rest.len() == 4 && rest.parse::<u32>().is_ok_and(|n| (lo..=hi).contains(&n))
}

/// OTP / SUD-treatment HCPCS: H0001–H0050, G2067–G2088, J0571–J0575.
pub fn is_part2_hcpcs(code: &str) -> bool {
    hcpcs_in_range(code, 'H', 1, 50)
        || hcpcs_in_range(code, 'G', 2067, 2088)
        || hcpcs_in_range(code, 'J', 571, 575)
}

fn description_mentions_sud(text: &str) -> bool {
    let lower = text.to_lowercase();
    if lower.contains("nicotine") || lower.contains("tobacco") {
        // Tobacco is excluded from 42 CFR Part 2 (§2.11); only flag if another SUD is named.
        return [
            "opioid",
            "alcohol",
            "cannabis",
            "cocaine",
            "stimulant",
            "sedative",
            "hallucinogen",
            "inhalant",
        ]
        .iter()
        .any(|s| {
            lower.contains(s) && (lower.contains("use disorder") || lower.contains("dependence"))
        });
    }
    [
        "opioid use",
        "opioid dependence",
        "opioid abuse",
        "alcohol use disorder",
        "alcohol dependence",
        "alcohol abuse",
        "substance use disorder",
        "cannabis use disorder",
        "cannabis dependence",
        "cocaine use",
        "cocaine dependence",
        "stimulant use disorder",
        "sedative use disorder",
        "methadone maintenance",
        "opioid treatment program",
    ]
    .iter()
    .any(|kw| lower.contains(kw))
}

/// Expanded 42 CFR Part 2 claim guard: ICD-10 F10–F16/F18–F19 (F17 tobacco excluded,
/// R2-P1-2) or SUD diagnosis text, AND/OR OTP HCPCS line codes. Caller returns
/// `409 part2_tpo_consent_required` when this is `true` and consent is not attested.
pub fn part2_claim_guard_triggered(
    diagnoses: &[SuperbillDiagnosis],
    line_items: &[SuperbillLineItem],
) -> bool {
    diagnoses
        .iter()
        .any(|d| is_part2_sud_icd10(&d.icd10_code) || description_mentions_sud(&d.description))
        || line_items.iter().any(|l| is_part2_hcpcs(&l.cpt_hcpcs_code))
}

// ===================================================================================
// §3.5.4 ANSI X12 837P (005010X222A1)
// ===================================================================================

/// Demographic party rendered in 2010BA / 2010CA.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct X12Party {
    pub given: String,
    pub family: String,
    /// YYYY-MM-DD
    pub birth_date: String,
    /// FHIR gender ("female" | "male" | "other" | "unknown")
    pub gender: String,
    pub address_line: String,
    pub city: String,
    pub state: String,
    pub postal_code: String,
}

/// Extracts an `X12Party` from a FHIR R4 `Patient` JSON (official name preferred).
pub fn x12_party_from_patient_json(patient: &Value) -> X12Party {
    let str_at = |v: Option<&Value>| -> String {
        v.and_then(|x| x.as_str())
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let names = patient.get("name").and_then(|n| n.as_array());
    let name = names.and_then(|arr| {
        arr.iter()
            .find(|n| n.get("use").and_then(|u| u.as_str()) == Some("official"))
            .or_else(|| arr.first())
    });
    let family = str_at(name.and_then(|n| n.get("family")));
    let given = name
        .and_then(|n| n.get("given"))
        .and_then(|g| g.as_array())
        .and_then(|g| g.first())
        .and_then(|g| g.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    let addr = patient
        .get("address")
        .and_then(|a| a.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|a| a.get("use").and_then(|u| u.as_str()) == Some("home"))
                .or_else(|| arr.first())
        });
    let address_line = addr
        .and_then(|a| a.get("line"))
        .and_then(|l| l.as_array())
        .and_then(|l| l.first())
        .and_then(|l| l.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    X12Party {
        given,
        family,
        birth_date: str_at(patient.get("birthDate")),
        gender: str_at(patient.get("gender")),
        address_line,
        city: str_at(addr.and_then(|a| a.get("city"))),
        state: str_at(addr.and_then(|a| a.get("state"))),
        postal_code: str_at(addr.and_then(|a| a.get("postalCode"))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X12ClaimContext {
    pub superbill: SuperbillRecord,
    pub facility: FacilityRecord,
    pub coverage: CoverageRecord,
    pub patient: X12Party,
    /// Subscriber demographics when `coverage.subscriber_relationship != "self"`. When `None`,
    /// the subscriber name is parsed from `coverage.subscriber_name` and the patient's
    /// address is used (same household).
    pub subscriber: Option<X12Party>,
    pub interchange_control_number: u32,
    pub generated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum X12Error {
    /// A structured identifier/code contains X12 delimiters or non-basic characters, or an
    /// NPI fails Luhn → `422 { "error": "x12_invalid_identifier" }` (R2-P1-12).
    #[error("x12_invalid_identifier: {0}")]
    InvalidIdentifier(String),
    /// Structural / required-field violation → `400`.
    #[error("x12_validation_failed: {0}")]
    Validation(String),
}

impl X12Error {
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidIdentifier(_) => "x12_invalid_identifier",
            Self::Validation(_) => "x12_validation_failed",
        }
    }
}

/// Transliterates free text to X12 basic uppercase `[A-Z0-9 -./]`: accented Latin letters
/// fold to ASCII (`á→A`, `ñ→N`, `ß→SS`), `&` → `AND`, delimiters (`~ * : ^`), control chars
/// and all other punctuation are removed; whitespace is collapsed.
pub fn x12_transliterate(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        let lower: String = ch.to_lowercase().collect();
        let mapped: &str = match lower.as_str() {
            "à" | "á" | "â" | "ã" | "ä" | "å" | "ā" | "ă" | "ą" => "A",
            "ç" | "ć" | "č" => "C",
            "ď" | "đ" | "ð" => "D",
            "è" | "é" | "ê" | "ë" | "ē" | "ė" | "ę" | "ě" => "E",
            "ğ" => "G",
            "ì" | "í" | "î" | "ï" | "ī" | "į" | "ı" => "I",
            "ł" | "ľ" => "L",
            "ñ" | "ń" | "ň" => "N",
            "ò" | "ó" | "ô" | "õ" | "ö" | "ø" | "ō" | "ő" => "O",
            "ŕ" | "ř" => "R",
            "ś" | "š" | "ş" => "S",
            "ť" | "ţ" => "T",
            "ù" | "ú" | "û" | "ü" | "ū" | "ů" | "ű" => "U",
            "ý" | "ÿ" => "Y",
            "ź" | "ż" | "ž" => "Z",
            "ß" => "SS",
            "æ" => "AE",
            "œ" => "OE",
            "þ" => "TH",
            "&" => " AND ",
            "-" => "-",
            "." => ".",
            "/" => "/",
            _ => {
                if ch.is_ascii_alphanumeric() {
                    out.push(ch.to_ascii_uppercase());
                } else if ch.is_whitespace() || ch == ',' || ch == '_' {
                    out.push(' ');
                }
                continue;
            }
        };
        out.push_str(mapped);
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn x12_text(field: &str, value: &str) -> Result<String, X12Error> {
    let t = x12_transliterate(value);
    if t.is_empty() {
        Err(X12Error::Validation(format!(
            "{} is required and must contain X12 basic characters",
            field
        )))
    } else {
        Ok(t)
    }
}

/// Structured identifiers/codes: must match `^[A-Za-z0-9._-]+$`; never silently stripped.
pub fn x12_identifier(field: &str, value: &str) -> Result<String, X12Error> {
    let v = value.trim();
    if v.is_empty()
        || !v
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(X12Error::InvalidIdentifier(format!(
            "{} contains X12 delimiters or non-basic characters",
            field
        )));
    }
    Ok(v.to_string())
}

/// Formats cents as an X12 `R` decimal with trailing zeros suppressed (`23000` → `"230"`).
pub fn x12_amount(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let c = cents.unsigned_abs();
    let whole = c / 100;
    let frac = c % 100;
    if frac == 0 {
        format!("{}{}", sign, whole)
    } else if frac.is_multiple_of(10) {
        format!("{}{}.{}", sign, whole, frac / 10)
    } else {
        format!("{}{}.{:02}", sign, whole, frac)
    }
}

/// Display total, e.g. `23000` → `"230.00"`.
pub fn format_cents(cents: i64) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let c = cents.unsigned_abs();
    format!("{}{}.{:02}", sign, c / 100, c % 100)
}

fn pad15(s: &str) -> String {
    format!("{:<15}", s)
}

fn d8(field: &str, date: &str) -> Result<String, X12Error> {
    NaiveDate::parse_from_str(date.trim(), "%Y-%m-%d")
        .map(|d| d.format("%Y%m%d").to_string())
        .map_err(|_| X12Error::Validation(format!("{} must be YYYY-MM-DD", field)))
}

fn dmg_gender(g: &str) -> &'static str {
    match g.trim().to_ascii_lowercase().as_str() {
        "female" | "f" => "F",
        "male" | "m" => "M",
        _ => "U",
    }
}

fn x12_state(field: &str, s: &str) -> Result<String, X12Error> {
    let t = s.trim().to_ascii_uppercase();
    if t.len() == 2 && t.chars().all(|c| c.is_ascii_uppercase()) {
        Ok(t)
    } else {
        Err(X12Error::Validation(format!(
            "{} must be a 2-letter state code",
            field
        )))
    }
}

fn x12_zip(field: &str, s: &str) -> Result<String, X12Error> {
    let digits: String = s.trim().chars().filter(|c| *c != '-').collect();
    if (digits.len() == 5 || digits.len() == 9) && digits.chars().all(|c| c.is_ascii_digit()) {
        Ok(digits)
    } else {
        Err(X12Error::Validation(format!(
            "{} must be a 5- or 9-digit ZIP",
            field
        )))
    }
}

/// Splits a display name ("Dr. Elena Rostova, MD") into `(given, family)`.
fn split_display_name(name: &str) -> (String, String) {
    let base = name.split(',').next().unwrap_or_default().trim();
    let mut tokens: Vec<&str> = base.split_whitespace().collect();
    if tokens.first().is_some_and(|t| {
        matches!(
            t.to_ascii_lowercase().trim_end_matches('.'),
            "dr" | "mr" | "mrs" | "ms" | "mx"
        )
    }) {
        tokens.remove(0);
    }
    match tokens.len() {
        0 => (String::new(), String::new()),
        1 => (String::new(), tokens[0].to_string()),
        n => (tokens[0].to_string(), tokens[n - 1].to_string()),
    }
}

fn pat_relationship_code(rel: &str) -> &'static str {
    match rel {
        "spouse" => "01",
        "child" => "19",
        _ => "G8",
    }
}

fn claim_filing_indicator(coverage: &CoverageRecord) -> &'static str {
    let payer = format!("{} {}", coverage.payer_name, coverage.plan_name).to_ascii_uppercase();
    if payer.contains("MEDICARE ADVANTAGE") {
        "16"
    } else if payer.contains("MEDICARE") {
        "MB"
    } else if payer.contains("MEDICAID") {
        "MC"
    } else if payer.contains("BLUE CROSS") || payer.contains("BLUE SHIELD") {
        "BL"
    } else {
        "CI"
    }
}

struct RenderedParty {
    family: String,
    given: String,
    address_line: String,
    city: String,
    state: String,
    zip: String,
    dob: Option<String>,
    gender: &'static str,
}

fn render_party(
    label: &str,
    p: &X12Party,
    require_demographics: bool,
) -> Result<RenderedParty, X12Error> {
    let family = x12_text(&format!("{} family name", label), &p.family)?;
    let given = x12_transliterate(&p.given);
    let address_line = x12_text(&format!("{} address line", label), &p.address_line)?;
    let city = x12_text(&format!("{} city", label), &p.city)?;
    let state = x12_state(&format!("{} state", label), &p.state)?;
    let zip = x12_zip(&format!("{} postal code", label), &p.postal_code)?;
    let dob = if p.birth_date.trim().is_empty() {
        if require_demographics {
            return Err(X12Error::Validation(format!(
                "{} birth_date is required",
                label
            )));
        }
        None
    } else {
        Some(d8(&format!("{} birth_date", label), &p.birth_date)?)
    };
    Ok(RenderedParty {
        family,
        given,
        address_line,
        city,
        state,
        zip,
        dob,
        gender: dmg_gender(&p.gender),
    })
}

fn push_party_demographics(segs: &mut Vec<String>, p: &RenderedParty) {
    segs.push(format!("N3*{}", p.address_line));
    segs.push(format!("N4*{}*{}*{}", p.city, p.state, p.zip));
    if let Some(dob) = &p.dob {
        segs.push(format!("DMG*D8*{}*{}", dob, p.gender));
    }
}

fn nm1_person(entity: &str, p: &RenderedParty, id: Option<(&str, &str)>) -> String {
    let mut s = format!("NM1*{}*1*{}", entity, p.family);
    match id {
        Some((qual, val)) => {
            s.push_str(&format!("*{}****{}*{}", p.given, qual, val));
        }
        None => {
            if !p.given.is_empty() {
                s.push_str(&format!("*{}", p.given));
            }
        }
    }
    s
}

/// Generates a 005010X222A1-conformant professional claim (test-mode interchange, `ISA15=T`).
///
/// - `ISA` is exactly 105 characters + `~`; `ISA16 = ':'`, `ISA11 = '^'`.
/// - `BHT03` and `CLM01` carry `claim_control_id` (≤ 20 chars).
/// - Non-self subscriber emits Loop 2000C (`HL*3*2*23*0`, `PAT*01|19|G8`, `NM1*QC`).
/// - Billing NPI (2010AA) and rendering NPI (2310B) must pass Luhn; the legacy synthetic
///   demo NPI `1234567890` is substituted with `1234567893` in 2310B (documented, R2-P1-3).
/// - Free text is transliterated; identifiers with delimiters are rejected (R2-P1-12).
pub fn generate_x12_837p(ctx: &X12ClaimContext) -> Result<X12PreviewResponse, X12Error> {
    let sb = &ctx.superbill;
    let cov = &ctx.coverage;
    let fac = &ctx.facility;

    // ---- Structured identifiers first (422 on delimiter / non-basic chars) ----
    let ccid = x12_identifier("claim_control_id", &sb.claim_control_id)?;
    let payer_id = x12_identifier("payer_id", &cov.payer_id)?;
    let member_id = x12_identifier("member_id", &cov.member_id)?;
    let group_number = match cov.group_number.as_deref().map(str::trim) {
        Some(g) if !g.is_empty() => Some(x12_identifier("group_number", g)?),
        _ => None,
    };
    let billing_npi = x12_identifier("billing_npi", &fac.npi)?;
    if !validate_npi_luhn(&billing_npi) {
        return Err(X12Error::InvalidIdentifier(
            "billing_npi fails the NPI Luhn check".to_string(),
        ));
    }
    let rendering_raw = x12_identifier("rendering_npi", &sb.rendering_npi)?;
    let rendering_npi = if rendering_raw == DEMO_LEGACY_RENDERING_NPI {
        DEMO_SUBSTITUTE_RENDERING_NPI.to_string()
    } else if validate_npi_luhn(&rendering_raw) {
        rendering_raw
    } else {
        return Err(X12Error::InvalidIdentifier(
            "rendering_npi fails the NPI Luhn check".to_string(),
        ));
    };
    let mut dx_codes = Vec::with_capacity(sb.diagnoses.len());
    for dx in &sb.diagnoses {
        let c = x12_identifier("icd10_code", &dx.icd10_code)?;
        dx_codes.push(normalize_icd10(&c));
    }
    let mut line_codes = Vec::with_capacity(sb.line_items.len());
    for li in &sb.line_items {
        let code = x12_identifier("cpt_hcpcs_code", &li.cpt_hcpcs_code)?.to_ascii_uppercase();
        let mut mods = Vec::with_capacity(li.modifiers.len());
        for m in &li.modifiers {
            mods.push(x12_identifier("modifier", m)?.to_ascii_uppercase());
        }
        line_codes.push((code, mods));
    }
    if payer_id.len() > 15 {
        return Err(X12Error::Validation(
            "payer_id must be at most 15 characters (ISA08)".to_string(),
        ));
    }

    // ---- Structural validation (400) ----
    validate_superbill_structure(sb).map_err(X12Error::Validation)?;
    let billing_zip = validate_zip_plus4(&fac.postal_code).map_err(X12Error::Validation)?;
    if ctx.interchange_control_number == 0 || ctx.interchange_control_number > 999_999_999 {
        return Err(X12Error::Validation(
            "interchange_control_number must be 1..=999999999".to_string(),
        ));
    }
    if !SUBSCRIBER_RELATIONSHIPS.contains(&cov.subscriber_relationship.as_str()) {
        return Err(X12Error::Validation(
            "subscriber_relationship must be self|spouse|child|other".to_string(),
        ));
    }

    let facility_name = x12_text("billing provider name", &fac.name)?;
    let facility_addr = x12_text("billing provider address", &fac.address_line)?;
    let facility_city = x12_text("billing provider city", &fac.city)?;
    let facility_state = x12_state("billing provider state", &fac.state)?;
    let facility_phone: String = fac.phone.chars().filter(|c| c.is_ascii_digit()).collect();
    if facility_phone.len() != 10 {
        return Err(X12Error::Validation(
            "billing provider phone must have 10 digits".to_string(),
        ));
    }
    let payer_name = x12_text("payer name", &cov.payer_name)?;
    let patient = render_party("patient", &ctx.patient, true)?;
    let is_self = cov.subscriber_relationship == "self";
    let subscriber = if is_self {
        None
    } else {
        let sub_party = match &ctx.subscriber {
            Some(s) => s.clone(),
            None => {
                let (given, family) = split_display_name(&cov.subscriber_name);
                X12Party {
                    given,
                    family,
                    birth_date: String::new(),
                    gender: String::new(),
                    address_line: ctx.patient.address_line.clone(),
                    city: ctx.patient.city.clone(),
                    state: ctx.patient.state.clone(),
                    postal_code: ctx.patient.postal_code.clone(),
                }
            }
        };
        Some(render_party("subscriber", &sub_party, false)?)
    };
    let (rend_given_raw, rend_family_raw) = split_display_name(&sb.rendering_clinician_name);
    let rendering = RenderedParty {
        family: x12_text("rendering provider family name", &rend_family_raw)?,
        given: x12_transliterate(&rend_given_raw),
        address_line: String::new(),
        city: String::new(),
        state: String::new(),
        zip: String::new(),
        dob: None,
        gender: "U",
    };
    let service_d8 = d8("service_date", &sb.service_date)?;

    let gen_at = ctx.generated_at;
    let icn9 = format!("{:09}", ctx.interchange_control_number);
    let gcn = ctx.interchange_control_number.to_string();

    let mut segs: Vec<String> = Vec::new();
    let isa = format!(
        "ISA*00*{}*00*{}*ZZ*{}*ZZ*{}*{}*{}*^*00501*{}*0*T*:",
        " ".repeat(10),
        " ".repeat(10),
        pad15(X12_SENDER_ID),
        pad15(&payer_id),
        gen_at.format("%y%m%d"),
        gen_at.format("%H%M"),
        icn9
    );
    debug_assert_eq!(isa.len(), 105);
    segs.push(isa);
    segs.push(format!(
        "GS*HC*{}*{}*{}*{}*{}*X*{}",
        X12_SENDER_ID,
        payer_id,
        gen_at.format("%Y%m%d"),
        gen_at.format("%H%M"),
        gcn,
        X12_IMPLEMENTATION_GUIDE
    ));
    let st_index = segs.len();
    segs.push(format!("ST*837*0001*{}", X12_IMPLEMENTATION_GUIDE));
    segs.push(format!(
        "BHT*0019*00*{}*{}*{}*CH",
        ccid,
        gen_at.format("%Y%m%d"),
        gen_at.format("%H%M")
    ));
    // 1000A Submitter
    segs.push(format!(
        "NM1*41*2*{}*****46*{}",
        facility_name, X12_SENDER_ID
    ));
    segs.push(format!("PER*IC*{}*TE*{}", facility_name, facility_phone));
    // 1000B Receiver
    segs.push(format!("NM1*40*2*{}*****46*{}", payer_name, payer_id));
    // 2000A Billing provider
    segs.push("HL*1**20*1".to_string());
    segs.push(format!("NM1*85*2*{}*****XX*{}", facility_name, billing_npi));
    segs.push(format!("N3*{}", facility_addr));
    segs.push(format!(
        "N4*{}*{}*{}",
        facility_city, facility_state, billing_zip
    ));
    segs.push(format!("REF*EI*{}", SYNTHETIC_BILLING_EIN));
    // 2000B Subscriber
    let filing = claim_filing_indicator(cov);
    let group = group_number.clone().unwrap_or_default();
    if is_self {
        segs.push("HL*2*1*22*0".to_string());
        segs.push(format!("SBR*P*18*{}******{}", group, filing));
        segs.push(nm1_person("IL", &patient, Some(("MI", &member_id))));
        push_party_demographics(&mut segs, &patient);
    } else {
        let sub = subscriber
            .as_ref()
            .ok_or_else(|| X12Error::Validation("subscriber required".to_string()))?;
        segs.push("HL*2*1*22*1".to_string());
        segs.push(format!("SBR*P**{}******{}", group, filing));
        segs.push(nm1_person("IL", sub, Some(("MI", &member_id))));
        push_party_demographics(&mut segs, sub);
    }
    // 2010BB Payer
    segs.push(format!("NM1*PR*2*{}*****PI*{}", payer_name, payer_id));
    // 2000C Patient (dependent)
    if !is_self {
        segs.push("HL*3*2*23*0".to_string());
        segs.push(format!(
            "PAT*{}",
            pat_relationship_code(&cov.subscriber_relationship)
        ));
        segs.push(nm1_person("QC", &patient, None));
        push_party_demographics(&mut segs, &patient);
    }
    // 2300 Claim
    segs.push(format!(
        "CLM*{}*{}***{}:B:1*Y*A*Y*Y",
        ccid,
        x12_amount(sb.total_charge_cents),
        sb.place_of_service
    ));
    let hi: Vec<String> = dx_codes
        .iter()
        .enumerate()
        .map(|(i, c)| format!("{}:{}", if i == 0 { "ABK" } else { "ABF" }, c))
        .collect();
    segs.push(format!("HI*{}", hi.join("*")));
    // 2310B Rendering provider
    segs.push(nm1_person("82", &rendering, Some(("XX", &rendering_npi))));
    // 2400 Service lines
    for (li, (code, mods)) in sb.line_items.iter().zip(line_codes.iter()) {
        segs.push(format!("LX*{}", li.line_num));
        let mut proc = format!("HC:{}", code);
        for m in mods {
            proc.push(':');
            proc.push_str(m);
        }
        let ptrs: Vec<String> = li
            .diagnosis_pointers
            .iter()
            .map(|p| p.to_string())
            .collect();
        segs.push(format!(
            "SV1*{}*{}*UN*{}***{}",
            proc,
            x12_amount(li.unit_charge_cents * i64::from(li.units)),
            li.units,
            ptrs.join(":")
        ));
        segs.push(format!("DTP*472*D8*{}", service_d8));
    }
    let se_count = segs.len() - st_index + 1;
    segs.push(format!("SE*{}*0001", se_count));
    segs.push(format!("GE*1*{}", gcn));
    segs.push(format!("IEA*1*{}", icn9));

    let edi: String = segs.iter().map(|s| format!("{}~", s)).collect();
    Ok(X12PreviewResponse {
        superbill_id: sb.superbill_id.clone(),
        claim_control_id: ccid,
        implementation_guide: X12_IMPLEMENTATION_GUIDE.to_string(),
        usage_indicator: "T".to_string(),
        segment_count: se_count,
        total_charge_cents: sb.total_charge_cents,
        formatted_total: format_cents(sb.total_charge_cents),
        edi_837p: edi,
        segments: segs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn ts() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 10, 15, 4, 5).unwrap()
    }

    fn david_superbill() -> SuperbillRecord {
        SuperbillRecord {
            superbill_id: "sb-david-hf-1".to_string(),
            claim_control_id: claim_control_id_from_superbill_id("sb-david-hf-1"),
            patient_id: "pt-david".to_string(),
            encounter_id: Some("enc-david-hf-followup".to_string()),
            facility_id: "fac-main".to_string(),
            rendering_clinician_id: "clinician-demo-1".to_string(),
            rendering_clinician_name: "Dr. Elena Rostova, MD".to_string(),
            rendering_npi: "1234567890".to_string(),
            coverage_id: Some("cov-david-primary".to_string()),
            service_date: "2026-12-10".to_string(),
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
                    modifiers: vec![],
                    description: "Office/outpatient visit est, moderate MDM".to_string(),
                    units: 1,
                    unit_charge_cents: 18500,
                    diagnosis_pointers: vec![1, 2, 3],
                },
                SuperbillLineItem {
                    line_num: 2,
                    cpt_hcpcs_code: "93000".to_string(),
                    modifiers: vec![],
                    description: "Electrocardiogram, routine ECG with at least 12 leads"
                        .to_string(),
                    units: 1,
                    unit_charge_cents: 4500,
                    diagnosis_pointers: vec![1, 2],
                },
            ],
            total_charge_cents: 23000,
            part2_tpo_consent_attested: false,
            created_at: ts(),
            updated_at: ts(),
        }
    }

    fn fac_main() -> FacilityRecord {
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
            created_at: ts(),
        }
    }

    fn coverage(rel: &str, member: &str) -> CoverageRecord {
        CoverageRecord {
            coverage_id: "cov-david-primary".to_string(),
            patient_id: "pt-david".to_string(),
            priority_order: 1,
            status: "active".to_string(),
            payer_id: "AETNA".to_string(),
            payer_name: "Aetna Commercial".to_string(),
            plan_name: "Open Access Elect Choice".to_string(),
            member_id: member.to_string(),
            group_number: None,
            subscriber_name: "Lucía Chen".to_string(),
            subscriber_relationship: rel.to_string(),
            copay_cents: Some(2000),
            created_at: ts(),
            updated_at: ts(),
        }
    }

    fn patient() -> X12Party {
        x12_party_from_patient_json(&serde_json::json!({
            "resourceType": "Patient",
            "id": "pt-david",
            "name": [{"use": "official", "family": "Chen", "given": ["David", "W"]}],
            "gender": "male",
            "birthDate": "1964-03-02",
            "address": [{"use": "home", "line": ["12 Peña St, Apt 3"], "city": "Boston", "state": "MA", "postalCode": "02118"}]
        }))
    }

    fn ctx(rel: &str, member: &str) -> X12ClaimContext {
        X12ClaimContext {
            superbill: david_superbill(),
            facility: fac_main(),
            coverage: coverage(rel, member),
            patient: patient(),
            subscriber: None,
            interchange_control_number: 1,
            generated_at: ts(),
        }
    }

    fn seg<'a>(r: &'a X12PreviewResponse, prefix: &str) -> Vec<&'a String> {
        r.segments
            .iter()
            .filter(|s| s.starts_with(prefix))
            .collect()
    }

    #[test]
    fn rbac_matrix_is_locked() {
        assert_eq!(StaffRole::Physician.permissions().len(), 12);
        assert_eq!(StaffRole::NurseMa.permissions().len(), 6);
        assert_eq!(StaffRole::FrontDesk.permissions().len(), 4);
        assert_eq!(StaffRole::Admin.permissions().len(), 4);
        assert!(!StaffRole::Physician.has_permission(Permission::ManageAdmin));
        assert!(!StaffRole::Physician.has_permission(Permission::ShredVault));
        assert!(StaffRole::Admin.has_permission(Permission::ShredVault));
        assert!(!StaffRole::Admin.has_permission(Permission::ViewClinicalChart));
        assert!(!StaffRole::FrontDesk.has_permission(Permission::ViewClinicalChart));
        assert!(StaffRole::FrontDesk.has_permission(Permission::ManageConsent));
        assert!(!StaffRole::NurseMa.has_permission(Permission::PrescribeMeds));
        for r in StaffRole::ALL {
            assert!(r.has_permission(Permission::ViewDemographics));
            assert_eq!(StaffRole::from_role_str(r.as_str()), Some(r));
            assert_eq!(
                serde_json::to_value(r).unwrap(),
                Value::String(r.as_str().to_string())
            );
        }
        for p in Permission::ALL {
            assert_eq!(
                serde_json::to_value(p).unwrap(),
                Value::String(p.as_str().to_string())
            );
            assert_eq!(Permission::parse(p.as_str()), Some(p));
        }
        assert_eq!(
            StaffRole::from_role_str("clinician"),
            Some(StaffRole::Physician)
        );
        assert_eq!(
            StaffRole::from_role_str("attending_physician"),
            Some(StaffRole::Physician)
        );
        assert_eq!(StaffRole::from_role_str("np"), Some(StaffRole::Physician));
        assert_eq!(StaffRole::from_role_str("pa"), Some(StaffRole::Physician));
        assert_eq!(StaffRole::from_role_str(""), None);
        assert_eq!(StaffRole::from_role_str("patient"), None);
        assert_eq!(StaffRole::from_role_str("superuser"), None);
        let m = RbacMatrixResponse::locked();
        assert_eq!(m.roles.len(), 4);
        assert_eq!(m.all_permissions.len(), 14);
    }

    #[test]
    fn rbac_denied_body_shapes() {
        let b = serde_json::to_value(RbacDeniedBody::insufficient(
            Permission::PrescribeMeds,
            StaffRole::NurseMa,
        ))
        .unwrap();
        assert_eq!(
            b,
            serde_json::json!({"error": "insufficient_role_permission", "required_permission": "prescribe_meds", "actor_role": "nurse_ma"})
        );
        let f = serde_json::to_value(RbacDeniedBody::facility_not_permitted(
            "fac-west",
            StaffRole::FrontDesk,
        ))
        .unwrap();
        assert_eq!(
            f,
            serde_json::json!({"error": "facility_not_permitted", "facility_id": "fac-west", "actor_role": "front_desk"})
        );
    }

    #[test]
    fn appointment_status_semantics() {
        assert!(AppointmentStatus::CheckedIn.blocks_slot());
        assert!(!AppointmentStatus::Requested.blocks_slot());
        assert!(!AppointmentStatus::Cancelled.blocks_slot());
        assert!(AppointmentStatus::Completed.is_terminal());
        assert!(!AppointmentStatus::NoShow.is_terminal());
        for s in AppointmentStatus::ALL {
            assert_eq!(AppointmentStatus::parse(s.as_str()), Some(s));
            assert_eq!(
                serde_json::to_value(s).unwrap(),
                Value::String(s.as_str().to_string())
            );
        }
        assert!(intervals_overlap(0, 30, 29, 60));
        assert!(!intervals_overlap(0, 30, 30, 60));
    }

    #[test]
    fn appointment_masking_for_non_clinical_roles() {
        let mut a = AppointmentRecord {
            appointment_id: "a".into(),
            patient_id: "p".into(),
            patient_name: "P".into(),
            clinician_id: "c".into(),
            clinician_name: "C".into(),
            facility_id: "fac-main".into(),
            start_at: ts(),
            end_at: ts(),
            duration_minutes: 30,
            status: AppointmentStatus::Scheduled,
            appointment_type: "follow_up".into(),
            reason: Some("CKD stage 3b & potassium 5.2".into()),
            notes: Some("n".into()),
            is_part2_service: false,
            encounter_id: None,
            created_at: ts(),
            updated_at: ts(),
        };
        let mut b = a.clone();
        b.mask_for_role(StaffRole::NurseMa);
        assert!(b.reason.is_some());
        a.mask_for_role(StaffRole::FrontDesk);
        assert!(a.reason.is_none() && a.notes.is_none());
    }

    #[test]
    fn create_appointment_request_tolerates_omitted_ids() {
        let r: CreateAppointmentRequest = serde_json::from_value(serde_json::json!({
            "patient_id": "p", "start_at": "2026-12-10T15:00:00Z", "duration_minutes": 30,
            "appointment_type": "follow_up"
        }))
        .unwrap();
        assert_eq!(r.clinician_id, "");
        assert!(!r.is_part2_service);
        let pr: PatientAppointmentRequest = serde_json::from_value(serde_json::json!({
            "preferred_start_at": "2026-12-11T15:00:00Z", "preferred_clinician_id": "clinician-demo-1", "reason": "bp"
        }))
        .unwrap();
        assert_eq!(pr.clinician_id.as_deref(), Some("clinician-demo-1"));
    }

    #[test]
    fn smoking_value_set() {
        assert_eq!(SMOKING_SNOMED_VALUE_SET.len(), 6);
        assert_eq!(
            smoking_status_display("266919005"),
            Some("Never smoked tobacco")
        );
        assert_eq!(smoking_status_display("8517006"), Some("Former smoker"));
        assert_eq!(smoking_status_display("12345"), None);
        let obs = smoking_observation_json("obs-1", "p1", "8517006", ts()).unwrap();
        assert_eq!(obs["code"]["coding"][0]["code"], "72166-2");
        assert_eq!(obs["valueCodeableConcept"]["coding"][0]["code"], "8517006");
        assert!(smoking_observation_json("obs-1", "p1", "999", ts()).is_none());
    }

    #[test]
    fn register_request_validation() {
        let mut r: RegisterPatientRequest = serde_json::from_value(serde_json::json!({
            "given_name": "Ana", "family_name": "Peña", "birth_date": "1980-01-02", "gender": "female",
            "smoking_snomed_code": "449868002"
        }))
        .unwrap();
        let today = ts().date_naive();
        assert!(r.validate(today).is_ok());
        r.smoking_snomed_code = Some("1".into());
        assert!(r.validate(today).is_err());
        r.smoking_snomed_code = None;
        r.birth_date = "2099-01-01".into();
        assert!(r.validate(today).is_err());
    }

    #[test]
    fn demographics_patch_applies_uscdi_fields() {
        let mut p = serde_json::json!({
            "resourceType": "Patient", "id": "p1",
            "name": [{"use": "official", "family": "Old", "given": ["Ana"]}],
            "identifier": [{"system": MRN_IDENTIFIER_SYSTEM, "value": "MRN-1"}]
        });
        let patch = DemographicsPatchRequest {
            family_name: Some("Peña".into()),
            mrn: Some("MRN-2".into()),
            phone: Some("617-555-0101".into()),
            race_text: Some("Asian".into()),
            postal_code: Some("02115".into()),
            preferred_language: Some("Spanish".into()),
            ..Default::default()
        };
        apply_demographics_patch(&mut p, &patch);
        assert_eq!(p["name"][0]["family"], "Peña");
        assert_eq!(p["name"][0]["text"], "Ana Peña");
        assert_eq!(p["identifier"].as_array().unwrap().len(), 1);
        assert_eq!(p["identifier"][0]["value"], "MRN-2");
        assert_eq!(p["telecom"][0]["value"], "617-555-0101");
        assert_eq!(p["address"][0]["postalCode"], "02115");
        assert_eq!(p["communication"][0]["language"]["text"], "Spanish");
        assert_eq!(p["extension"][0]["url"], US_CORE_RACE_EXTENSION_URL);
    }

    #[test]
    fn cohort_comparator_and_bucket() {
        assert!(CohortComparator::Gt.matches(7.5, 7.0));
        assert!(!CohortComparator::Gt.matches(7.0, 7.0));
        assert!(CohortComparator::Gte.matches(7.0, 7.0));
        assert!(CohortComparator::Lt.matches(6.9, 7.0));
        assert!(CohortComparator::Lte.matches(7.0, 7.0));
        assert!(CohortComparator::Eq.matches(7.0, 7.0));
        assert_eq!(withheld_bucket(0), "0");
        assert_eq!(withheld_bucket(1), "<11");
        assert_eq!(withheld_bucket(10), "<11");
        assert_eq!(withheld_bucket(11), ">=11");
        let r: CohortQueryRequest = serde_json::from_value(serde_json::json!({
            "code_value": "4548-4", "comparator": "gte", "threshold_value": 7.0,
            "purpose_of_use": "treatment", "lookback_days": 365
        }))
        .unwrap();
        assert_eq!(r.lookback_days, Some(365));
        assert!(!r.require_active_grant);
        assert!(
            serde_json::from_value::<CohortQueryRequest>(serde_json::json!({"code_value": "x"}))
                .is_err(),
            "purpose_of_use is required"
        );
    }

    #[test]
    fn sensitive_cohort_codes() {
        let lex = ClinicalLexicon::default();
        let rx = Some("http://www.nlm.nih.gov/research/umls/rxnorm");
        let loinc = Some("http://loinc.org");
        let icd = Some("http://hl7.org/fhir/sid/icd-10-cm");
        let sct = Some("http://snomed.info/sct");
        assert!(is_sensitive_cohort_code(rx, "1819", &lex), "buprenorphine");
        assert!(is_sensitive_cohort_code(loinc, "20447-9", &lex), "HIV VL");
        assert!(is_sensitive_cohort_code(loinc, "57132-3", &lex), "CYP2C19");
        assert!(is_sensitive_cohort_code(loinc, "21198-7", &lex), "beta-hCG");
        assert!(is_sensitive_cohort_code(icd, "F11.20", &lex));
        assert!(is_sensitive_cohort_code(icd, "F10.10", &lex));
        assert!(is_sensitive_cohort_code(icd, "F19", &lex));
        assert!(is_sensitive_cohort_code(icd, "B20", &lex));
        assert!(is_sensitive_cohort_code(icd, "Z21", &lex));
        assert!(is_sensitive_cohort_code(icd, "F32.9", &lex), "depression");
        assert!(is_sensitive_cohort_code(sct, "412734009", &lex), "BRCA");
        assert!(is_sensitive_cohort_code(None, "1819", &lex));
        assert!(is_sensitive_cohort_code(None, "buprenorphine", &lex));
        assert!(is_sensitive_cohort_code(None, "F11.20", &lex));
        // General codes stay queryable.
        assert!(!is_sensitive_cohort_code(loinc, "4548-4", &lex), "HbA1c");
        assert!(
            !is_sensitive_cohort_code(loinc, "2823-3", &lex),
            "potassium"
        );
        assert!(!is_sensitive_cohort_code(icd, "E11.9", &lex));
        assert!(!is_sensitive_cohort_code(icd, "I50.22", &lex));
        assert!(!is_sensitive_cohort_code(icd, "N18.32", &lex));
        assert!(!is_sensitive_cohort_code(None, "I10", &lex));
        assert!(!is_sensitive_cohort_code(rx, "29046", &lex), "lisinopril");
        // F17 tobacco is NOT Part 2 (42 CFR §2.11).
        assert!(!is_sensitive_cohort_code(icd, "F17.210", &lex));
        assert!(!is_sensitive_cohort_code(loinc, SMOKING_STATUS_LOINC, &lex));
        assert!(!is_sensitive_cohort_code(sct, "77176002", &lex));
    }

    #[test]
    fn genetic_marker_detection() {
        assert!(is_genetic_marker(Some("412734009"), ""));
        assert!(is_genetic_marker(None, "BRCA1 mutation"));
        assert!(is_genetic_marker(None, "Huntington disease"));
        assert!(!is_genetic_marker(
            Some("44054006"),
            "Type 2 diabetes mellitus"
        ));
        assert!(!is_genetic_marker(
            Some("53741008"),
            "Coronary arteriosclerosis"
        ));
    }

    #[test]
    fn result_severity_escalates_only() {
        assert!(ResultSeverity::Normal < ResultSeverity::Abnormal);
        assert!(ResultSeverity::Abnormal < ResultSeverity::Critical);
        assert_eq!(severity_from_interpretation(None), ResultSeverity::Normal);
        assert_eq!(
            severity_from_interpretation(Some("N")),
            ResultSeverity::Normal
        );
        assert_eq!(
            severity_from_interpretation(Some("H")),
            ResultSeverity::Abnormal
        );
        assert_eq!(
            severity_from_interpretation(Some("abnormal")),
            ResultSeverity::Abnormal
        );
        assert_eq!(
            severity_from_interpretation(Some("HH")),
            ResultSeverity::Critical
        );
        assert_eq!(
            severity_from_interpretation(Some("critical")),
            ResultSeverity::Critical
        );
        let lex = ClinicalLexicon::default();
        let k = lex.lookup_analyte(Some("2823-3"), "").unwrap();
        assert_eq!(
            effective_result_severity(Some("N"), Some(k), Some(6.8)),
            ResultSeverity::Critical
        );
        assert_eq!(
            effective_result_severity(Some("N"), Some(k), Some(5.4)),
            ResultSeverity::Abnormal
        );
        assert_eq!(
            effective_result_severity(Some("N"), Some(k), Some(4.2)),
            ResultSeverity::Normal
        );
        // Never downgrades a client-critical flag.
        assert_eq!(
            effective_result_severity(Some("HH"), Some(k), Some(4.2)),
            ResultSeverity::Critical
        );
        assert_eq!(
            serde_json::to_value(ResultSeverity::Critical).unwrap(),
            Value::String("critical".into())
        );
    }

    #[test]
    fn len_prefixed_framing_is_unambiguous() {
        let a = len_prefixed(&[b"ab", b"c"]);
        let b = len_prefixed(&[b"a", b"bc"]);
        assert_ne!(a, b);
        assert_eq!(a, vec![0, 0, 0, 2, b'a', b'b', 0, 0, 0, 1, b'c']);
        assert_eq!(len_prefixed(&[]), Vec::<u8>::new());
    }

    #[test]
    fn time_helpers() {
        let t = Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(fmt_utc_micros(t), "2026-01-02T03:04:05.000000Z");
        assert_eq!(epoch_micros(t), t.timestamp() * 1_000_000);
        assert_eq!(day_truncate(t), "2026-01-02");
    }

    #[test]
    fn npi_luhn() {
        for ok in ["1234567893", "1992701239", "1881605673", "1245319599"] {
            assert!(validate_npi_luhn(ok), "{ok} should be valid");
        }
        for bad in [
            "1234567890",
            "1992701234",
            "1881605678",
            "123456789",
            "12345678a3",
            "",
        ] {
            assert!(!validate_npi_luhn(bad), "{bad} should be invalid");
        }
    }

    #[test]
    fn claim_control_id_and_zip() {
        assert_eq!(
            claim_control_id_from_superbill_id("sb-david-hf-1"),
            "SBDAVIDHF1"
        );
        let long = claim_control_id_from_superbill_id("sb-0f8e2c1a-1234-4bcd-9e8f-aabbccddeeff");
        assert_eq!(long.len(), 20);
        assert_eq!(claim_control_id_from_superbill_id("---"), "SB0");
        assert_eq!(validate_zip_plus4("02215-1234").unwrap(), "022151234");
        assert!(validate_zip_plus4("02215").is_err());
        assert!(validate_zip_plus4("0221A-1234").is_err());
    }

    #[test]
    fn superbill_structure_validation() {
        let sb = david_superbill();
        assert!(validate_superbill_structure(&sb).is_ok());
        let mut bad = sb.clone();
        bad.line_items[0].unit_charge_cents = 0;
        assert!(validate_superbill_structure(&bad).is_err());
        let mut bad = sb.clone();
        bad.line_items[0].diagnosis_pointers = vec![4];
        assert!(validate_superbill_structure(&bad).is_err());
        let mut bad = sb.clone();
        bad.line_items[0].diagnosis_pointers = vec![1, 2, 3, 1, 2];
        assert!(validate_superbill_structure(&bad).is_err());
        let mut bad = sb.clone();
        bad.total_charge_cents = 1;
        assert!(validate_superbill_structure(&bad).is_err());
        let mut bad = sb.clone();
        bad.diagnoses.clear();
        assert!(validate_superbill_structure(&bad).is_err());
        let mut bad = sb.clone();
        bad.claim_control_id = "sb-lower".into();
        assert!(validate_superbill_structure(&bad).is_err());
        let mut bad = sb;
        bad.line_items[1].units = 0;
        assert!(validate_superbill_structure(&bad).is_err());
    }

    #[test]
    fn part2_guard_excludes_f17_and_catches_hcpcs() {
        let dx = |c: &str, d: &str| SuperbillDiagnosis {
            pointer: 1,
            icd10_code: c.into(),
            description: d.into(),
        };
        let li = |c: &str| SuperbillLineItem {
            line_num: 1,
            cpt_hcpcs_code: c.into(),
            modifiers: vec![],
            description: "x".into(),
            units: 1,
            unit_charge_cents: 100,
            diagnosis_pointers: vec![1],
        };
        let office = [li("99213")];
        assert!(part2_claim_guard_triggered(
            &[dx("F11.20", "Opioid dependence, uncomplicated")],
            &office
        ));
        assert!(part2_claim_guard_triggered(&[dx("F10.20", "x")], &office));
        assert!(part2_claim_guard_triggered(&[dx("F19.10", "x")], &office));
        assert!(!part2_claim_guard_triggered(
            &[dx(
                "F17.210",
                "Nicotine dependence, cigarettes, uncomplicated"
            )],
            &office
        ));
        assert!(!part2_claim_guard_triggered(
            &[dx("E11.9", "T2DM")],
            &office
        ));
        assert!(part2_claim_guard_triggered(
            &[dx("E11.9", "T2DM")],
            &[li("H0020")]
        ));
        assert!(part2_claim_guard_triggered(
            &[dx("E11.9", "T2DM")],
            &[li("H0001")]
        ));
        assert!(part2_claim_guard_triggered(
            &[dx("E11.9", "T2DM")],
            &[li("G2067")]
        ));
        assert!(part2_claim_guard_triggered(
            &[dx("E11.9", "T2DM")],
            &[li("J0572")]
        ));
        assert!(!part2_claim_guard_triggered(
            &[dx("E11.9", "T2DM")],
            &[li("H0051")]
        ));
        assert!(!part2_claim_guard_triggered(
            &[dx("E11.9", "T2DM")],
            &[li("G2089")]
        ));
        assert!(!part2_claim_guard_triggered(
            &[dx("E11.9", "T2DM")],
            &[li("J0570")]
        ));
        assert!(part2_claim_guard_triggered(
            &[dx("Z00.00", "Alcohol use disorder, moderate")],
            &office
        ));
    }

    #[test]
    fn transliteration_and_identifier_rules() {
        assert_eq!(x12_transliterate("José Peña-Núñez"), "JOSE PENA-NUNEZ");
        assert_eq!(x12_transliterate("A*B~C:D^E\r\n"), "ABCDE");
        assert_eq!(
            x12_transliterate("Westside Cardiology & Nephrology"),
            "WESTSIDE CARDIOLOGY AND NEPHROLOGY"
        );
        assert_eq!(x12_transliterate("12 Peña St, Apt 3"), "12 PENA ST APT 3");
        assert_eq!(x12_transliterate("Straße"), "STRASSE");
        assert!(matches!(
            x12_identifier("member_id", "AET*77319024"),
            Err(X12Error::InvalidIdentifier(_))
        ));
        assert!(matches!(
            x12_identifier("member_id", "AET~1"),
            Err(X12Error::InvalidIdentifier(_))
        ));
        assert!(matches!(
            x12_identifier("member_id", "AÉT1"),
            Err(X12Error::InvalidIdentifier(_))
        ));
        assert_eq!(
            x12_identifier("member_id", "AET-77319024").unwrap(),
            "AET-77319024"
        );
        assert_eq!(x12_amount(23000), "230");
        assert_eq!(x12_amount(18550), "185.5");
        assert_eq!(x12_amount(18505), "185.05");
        assert_eq!(format_cents(23000), "230.00");
    }

    #[test]
    fn x12_self_subscriber_conformance() {
        let r = generate_x12_837p(&ctx("self", "AET-77319024")).unwrap();
        let isa = &r.segments[0];
        assert_eq!(isa.len(), 105, "ISA must be exactly 105 chars: {isa:?}");
        assert!(r.edi_837p.starts_with(&format!("{isa}~")));
        assert_eq!(&r.edi_837p[105..106], "~");
        let isa_el: Vec<&str> = isa.split('*').collect();
        assert_eq!(isa_el.len(), 17);
        assert_eq!(isa_el[6].len(), 15);
        assert_eq!(isa_el[8].len(), 15);
        assert_eq!(isa_el[13], "000000001");
        assert_eq!(isa_el[15], "T");
        assert_eq!(isa_el[16], ":");
        assert_eq!(r.usage_indicator, "T");
        assert_eq!(r.implementation_guide, "005010X222A1");
        assert_eq!(r.claim_control_id, "SBDAVIDHF1");
        assert_eq!(r.formatted_total, "230.00");
        // BHT03 / CLM01
        assert_eq!(seg(&r, "BHT*")[0].split('*').nth(3), Some("SBDAVIDHF1"));
        let clm = seg(&r, "CLM*")[0];
        let clm01 = clm.split('*').nth(1).unwrap();
        assert!(clm01.len() <= 20);
        assert_eq!(clm, "CLM*SBDAVIDHF1*230***11:B:1*Y*A*Y*Y");
        // SE01 exact count
        let st = r
            .segments
            .iter()
            .position(|s| s.starts_with("ST*"))
            .unwrap();
        let se = r
            .segments
            .iter()
            .position(|s| s.starts_with("SE*"))
            .unwrap();
        let se01: usize = r.segments[se].split('*').nth(1).unwrap().parse().unwrap();
        assert_eq!(se01, se - st + 1);
        assert_eq!(r.segment_count, se01);
        // 2010AA billing NPI + ZIP+4
        assert!(
            r.segments
                .contains(&"NM1*85*2*NEXTEHR MAIN OUTPATIENT CLINIC*****XX*1992701239".to_string())
        );
        assert!(r.segments.contains(&"N4*BOSTON*MA*022151234".to_string()));
        // 2310B demo NPI substituted
        assert!(
            r.segments
                .contains(&"NM1*82*1*ROSTOVA*ELENA****XX*1234567893".to_string())
        );
        assert!(!r.edi_837p.contains("1234567890"));
        // Self subscriber: no 2000C
        assert!(r.segments.contains(&"HL*2*1*22*0".to_string()));
        assert!(r.segments.contains(&"SBR*P*18*******CI".to_string()));
        assert!(seg(&r, "PAT*").is_empty());
        assert!(seg(&r, "NM1*QC").is_empty());
        assert!(
            r.segments
                .contains(&"NM1*IL*1*CHEN*DAVID****MI*AET-77319024".to_string())
        );
        assert!(r.segments.contains(&"N3*12 PENA ST APT 3".to_string()));
        assert!(r.segments.contains(&"DMG*D8*19640302*M".to_string()));
        assert!(
            r.segments
                .contains(&"HI*ABK:I5022*ABF:I2510*ABF:E119".to_string())
        );
        assert!(
            r.segments
                .contains(&"SV1*HC:99214*185*UN*1***1:2:3".to_string())
        );
        assert!(
            r.segments
                .contains(&"SV1*HC:93000*45*UN*1***1:2".to_string())
        );
        assert_eq!(seg(&r, "DTP*472*D8*20261210").len(), 2);
        assert_eq!(r.segments.last().unwrap(), "IEA*1*000000001");
        // Every non-ISA segment is delimiter-clean (no stray terminators / empty trailing elements).
        for s in &r.segments {
            assert!(!s.contains('~'));
            assert!(!s.ends_with('*'), "trailing empty element in {s}");
        }
        assert_eq!(r.edi_837p.matches('~').count(), r.segments.len());
    }

    #[test]
    fn x12_dependent_subscriber_emits_loop_2000c() {
        for (rel, code) in [("spouse", "01"), ("child", "19"), ("other", "G8")] {
            let r = generate_x12_837p(&ctx(rel, "AET77319024")).unwrap();
            assert!(r.segments.contains(&"HL*2*1*22*1".to_string()));
            assert!(r.segments.contains(&"SBR*P********CI".to_string()));
            assert!(r.segments.contains(&"HL*3*2*23*0".to_string()));
            assert!(r.segments.contains(&format!("PAT*{code}")));
            assert!(r.segments.contains(&"NM1*QC*1*CHEN*DAVID".to_string()));
            assert!(
                r.segments
                    .contains(&"NM1*IL*1*CHEN*LUCIA****MI*AET77319024".to_string())
            );
            let hl3 = r.segments.iter().position(|s| s == "HL*3*2*23*0").unwrap();
            let pr = r
                .segments
                .iter()
                .position(|s| s.starts_with("NM1*PR"))
                .unwrap();
            let clm = r
                .segments
                .iter()
                .position(|s| s.starts_with("CLM*"))
                .unwrap();
            assert!(pr < hl3 && hl3 < clm);
            // Patient DMG appears after NM1*QC
            let qc = r
                .segments
                .iter()
                .position(|s| s.starts_with("NM1*QC"))
                .unwrap();
            assert_eq!(r.segments[qc + 3], "DMG*D8*19640302*M");
            let st = r
                .segments
                .iter()
                .position(|s| s.starts_with("ST*"))
                .unwrap();
            let se = r
                .segments
                .iter()
                .position(|s| s.starts_with("SE*"))
                .unwrap();
            assert_eq!(r.segment_count, se - st + 1);
            assert_eq!(r.segments[0].len(), 105);
        }
    }

    #[test]
    fn x12_rejects_identifiers_with_delimiters() {
        let err = generate_x12_837p(&ctx("self", "AET*77319024")).unwrap_err();
        assert!(matches!(err, X12Error::InvalidIdentifier(_)));
        assert_eq!(err.error_code(), "x12_invalid_identifier");
        let mut c = ctx("self", "AET1");
        c.superbill.diagnoses[0].icd10_code = "I50:22".into();
        assert!(matches!(
            generate_x12_837p(&c),
            Err(X12Error::InvalidIdentifier(_))
        ));
        let mut c = ctx("self", "AET1");
        c.superbill.line_items[0].modifiers = vec!["2^5".into()];
        assert!(matches!(
            generate_x12_837p(&c),
            Err(X12Error::InvalidIdentifier(_))
        ));
        let mut c = ctx("self", "AET1");
        c.coverage.group_number = Some("GRP~1".into());
        assert!(matches!(
            generate_x12_837p(&c),
            Err(X12Error::InvalidIdentifier(_))
        ));
    }

    #[test]
    fn x12_rejects_bad_npis_and_zip() {
        let mut c = ctx("self", "AET1");
        c.facility.npi = "1992701234".into();
        assert!(matches!(
            generate_x12_837p(&c),
            Err(X12Error::InvalidIdentifier(_))
        ));
        let mut c = ctx("self", "AET1");
        c.superbill.rendering_npi = "1881605678".into();
        assert!(matches!(
            generate_x12_837p(&c),
            Err(X12Error::InvalidIdentifier(_))
        ));
        let mut c = ctx("self", "AET1");
        c.superbill.rendering_npi = "1881605673".into();
        let r = generate_x12_837p(&c).unwrap();
        assert!(r.edi_837p.contains("XX*1881605673~"));
        let mut c = ctx("self", "AET1");
        c.facility.postal_code = "02215".into();
        assert!(matches!(
            generate_x12_837p(&c),
            Err(X12Error::Validation(_))
        ));
        let mut c = ctx("self", "AET1");
        c.patient.address_line = "***".into();
        assert!(matches!(
            generate_x12_837p(&c),
            Err(X12Error::Validation(_))
        ));
        let mut c = ctx("self", "AET1");
        c.interchange_control_number = 0;
        assert!(matches!(
            generate_x12_837p(&c),
            Err(X12Error::Validation(_))
        ));
    }

    #[test]
    fn x12_isa_length_holds_for_long_payer_and_large_icn() {
        let mut c = ctx("self", "AET1");
        c.coverage.payer_id = "ABCDEFGHIJKLMNO".into();
        c.interchange_control_number = 999_999_999;
        let r = generate_x12_837p(&c).unwrap();
        assert_eq!(r.segments[0].len(), 105);
        assert!(r.segments[0].contains("*999999999*"));
        c.coverage.payer_id = "ABCDEFGHIJKLMNOP".into();
        assert!(matches!(
            generate_x12_837p(&c),
            Err(X12Error::Validation(_))
        ));
    }

    #[test]
    fn x12_party_from_patient_json_reads_uscdi_fields() {
        let p = patient();
        assert_eq!(p.family, "Chen");
        assert_eq!(p.given, "David");
        assert_eq!(p.birth_date, "1964-03-02");
        assert_eq!(p.postal_code, "02118");
        assert_eq!(
            x12_party_from_patient_json(&serde_json::json!({})),
            X12Party::default()
        );
    }

    #[test]
    fn facility_request_validation() {
        let mut f = CreateFacilityRequest {
            facility_id: None,
            name: "West".into(),
            npi: "1245319599".into(),
            pos_code: Some("11".into()),
            address_line: "820 Huntington Ave".into(),
            city: "Boston".into(),
            state: "MA".into(),
            postal_code: "02115-5678".into(),
            phone: "617-555-0199".into(),
        };
        assert!(f.validate().is_ok());
        f.npi = "1234567890".into();
        assert!(f.validate().is_err());
    }
}
