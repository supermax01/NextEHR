import "../styles/clinical_v10.css";
import type { JSX } from "react";
import { createPortal } from "react-dom";
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { ApiError, api } from "../api";
import type {
  AdminShredReasonCode,
  AdminShredResponse,
  AmendmentRequestRecord,
  AmendmentStatus,
  AppointmentRecord,
  AppointmentStatus,
  CodingPreviewResponse,
  CohortComparator,
  CohortPurposeOfUse,
  CohortQueryResponse,
  CompiledChart,
  CoverageRecord,
  CreateCoverageRequest,
  DbStatusResponse,
  ExternalResultResponse,
  FacilityRecord,
  InBasketItem,
  PatientHistoryResponse,
  PatientListEntry,
  Permission,
  RbacMatrixResponse,
  RbacRoleMatrixEntry,
  SmokingSnomedCode,
  StaffRole,
  SubscriberRelationship,
  SuperbillDiagnosisInput,
  SuperbillLineItemInput,
  SuperbillRecord,
  X12PreviewResponse,
} from "../types";

// ============================================================================
// Frozen Export #1: V10ActorContext (§5.1)
// ============================================================================

export interface V10ActorContext {
  clinicianJwt: string;
  actorId: string;
  displayName: string;
  role: StaffRole;
  facilityId: string;
  permissions: Permission[];
}

// ============================================================================
// Shared Clinical & Regulatory Constants / Helpers
// ============================================================================

const ALL_PERMISSIONS_ORDERED: Permission[] = [
  "view_demographics",
  "edit_demographics",
  "manage_appointments",
  "view_clinical_chart",
  "sign_encounter_note",
  "place_orders",
  "prescribe_meds",
  "enter_external_results",
  "amend_chart",
  "manage_billing",
  "run_cohort_query",
  "manage_admin",
  "shred_vault",
  "manage_consent",
];

const PERMISSION_LABELS: Record<Permission, string> = {
  view_demographics: "View Demographics",
  edit_demographics: "Edit Demographics & Intake",
  manage_appointments: "Manage Schedule & Visits",
  view_clinical_chart: "View Clinical Chart",
  sign_encounter_note: "Sign Encounter Notes",
  place_orders: "Place Lab / Service Orders",
  prescribe_meds: "Prescribe Medications (eRx)",
  enter_external_results: "Enter External Lab Results",
  amend_chart: "Commit Chart Amendments",
  manage_billing: "Superbills & X12 837P",
  run_cohort_query: "Population Cohort Query",
  manage_admin: "System & Facility Admin",
  shred_vault: "Dual-Control Vault Shred",
  manage_consent: "Record Consent / Intake Notices",
};

const LOCKED_RBAC_ROLES: RbacRoleMatrixEntry[] = [
  {
    role: "physician",
    label: "Physician",
    permissions: [
      "view_demographics",
      "edit_demographics",
      "manage_appointments",
      "view_clinical_chart",
      "sign_encounter_note",
      "place_orders",
      "prescribe_meds",
      "enter_external_results",
      "amend_chart",
      "manage_billing",
      "run_cohort_query",
      "manage_consent",
    ],
  },
  {
    role: "nurse_ma",
    label: "Nurse / MA",
    permissions: [
      "view_demographics",
      "edit_demographics",
      "manage_appointments",
      "view_clinical_chart",
      "place_orders",
      "enter_external_results",
    ],
  },
  {
    role: "front_desk",
    label: "Front Desk",
    permissions: [
      "view_demographics",
      "edit_demographics",
      "manage_appointments",
      "manage_consent",
    ],
  },
  {
    role: "admin",
    label: "Admin",
    permissions: [
      "view_demographics",
      "manage_admin",
      "shred_vault",
      "manage_consent",
    ],
  },
];

const US_CORE_SMOKING_SNOMED_OPTIONS: { code: SmokingSnomedCode; display: string }[] = [
  { code: "266919005", display: "Never smoked tobacco (266919005)" },
  { code: "8517006", display: "Ex-smoker / former smoker (8517006)" },
  { code: "449868002", display: "Current every day smoker (449868002)" },
  { code: "428041000124106", display: "Current some day smoker (428041000124106)" },
  { code: "77176002", display: "Smoker, current status unknown (77176002)" },
  { code: "266927001", display: "Unknown if ever smoked (266927001)" },
];

const FAMILY_RELATIONSHIP_OPTIONS: { code: string; display: string }[] = [
  { code: "MTH", display: "Mother" },
  { code: "FTH", display: "Father" },
  { code: "SIS", display: "Sister" },
  { code: "BRO", display: "Brother" },
  { code: "GRMTH", display: "Grandmother" },
  { code: "GRFTH", display: "Grandfather" },
  { code: "AUNT", display: "Aunt" },
  { code: "UNCLE", display: "Uncle" },
  { code: "CHILD", display: "Child" },
];

interface ExternalAnalytePreset {
  label: string;
  loinc: string;
  display: string;
  canonicalUnit: string;
  acceptedUnits: string[];
  sampleNote: string;
}

const EXTERNAL_ANALYTE_PRESETS: ExternalAnalytePreset[] = [
  {
    label: "Potassium",
    loinc: "2823-3",
    display: "Potassium [Moles/volume] in Serum or Plasma",
    canonicalUnit: "mmol/L",
    acceptedUnits: ["mmol/L", "mEq/L"],
    sampleNote: "Critical high ≥ 6.0 mmol/L auto-escalates to STAT In Basket alert",
  },
  {
    label: "Creatinine",
    loinc: "2160-0",
    display: "Creatinine [Mass/volume] in Serum or Plasma",
    canonicalUnit: "mg/dL",
    acceptedUnits: ["mg/dL", "umol/L"],
    sampleNote: "Molar umol/L values normalize to canonical mg/dL via UCUM (÷ 88.4)",
  },
  {
    label: "eGFR (CKD-EPI)",
    loinc: "98979-8",
    display: "Glomerular filtration rate/1.73 sq M.predicted",
    canonicalUnit: "mL/min/1.73m2",
    acceptedUnits: ["mL/min/1.73m2"],
    sampleNote: "Canonical renal dosing threshold analyte",
  },
  {
    label: "HbA1c",
    loinc: "4548-4",
    display: "Hemoglobin A1c/Hemoglobin.total in Blood",
    canonicalUnit: "%",
    acceptedUnits: ["%"],
    sampleNote: "Glycemic control longitudinal analyte",
  },
  {
    label: "Glucose",
    loinc: "2345-7",
    display: "Glucose [Mass/volume] in Serum or Plasma",
    canonicalUnit: "mg/dL",
    acceptedUnits: ["mg/dL", "mmol/L"],
    sampleNote: "Molar mmol/L values normalize to canonical mg/dL via UCUM",
  },
  {
    label: "Sodium",
    loinc: "2951-2",
    display: "Sodium [Moles/volume] in Serum or Plasma",
    canonicalUnit: "mmol/L",
    acceptedUnits: ["mmol/L", "mEq/L"],
    sampleNote: "Electrolyte surveillance analyte",
  },
  {
    label: "INR",
    loinc: "6301-6",
    display: "INR in Platelet poor plasma by Coagulation assay",
    canonicalUnit: "{INR}",
    acceptedUnits: ["{INR}", "1"],
    sampleNote: "Anticoagulation supratherapeutic > 4.0 routes to In Basket",
  },
  {
    label: "Platelets",
    loinc: "777-3",
    display: "Platelets [#/volume] in Blood by Automated count",
    canonicalUnit: "10*3/uL",
    acceptedUnits: ["10*3/uL"],
    sampleNote: "Hematologic threshold surveillance",
  },
];

function hasActorPerm(actor: V10ActorContext | undefined, perm: Permission): boolean {
  if (!actor) return false;
  if (Array.isArray(actor.permissions) && actor.permissions.length > 0) {
    return actor.permissions.includes(perm);
  }
  const fallback = LOCKED_RBAC_ROLES.find((r) => r.role === actor.role);
  return fallback ? fallback.permissions.includes(perm) : false;
}

function decodeStaffRoleFromJwt(jwt?: string): StaffRole | undefined {
  if (!jwt) return undefined;
  try {
    const seg = jwt.split(".")[1];
    if (!seg) return undefined;
    const json = JSON.parse(atob(seg.replace(/-/g, "+").replace(/_/g, "/"))) as {
      role?: string;
    };
    if (
      json.role === "physician" ||
      json.role === "nurse_ma" ||
      json.role === "front_desk" ||
      json.role === "admin"
    ) {
      return json.role;
    }
    if (json.role === "attending_physician" || json.role === "clinician") {
      return "physician";
    }
    return undefined;
  } catch {
    return undefined;
  }
}

function parseErrorDetail(err: unknown): {
  status?: number;
  code?: string;
  message: string;
} {
  if (err instanceof ApiError) {
    const body = err.parsedBody;
    let bodyMessage: string | undefined;
    if (body && typeof body === "object") {
      const rec = body as Record<string, unknown>;
      if (typeof rec.message === "string" && rec.message.trim()) {
        bodyMessage = rec.message.trim();
      } else if (typeof rec.detail === "string" && rec.detail.trim()) {
        bodyMessage = rec.detail.trim();
      } else if (
        typeof rec.error === "string" &&
        typeof rec.required_permission === "string"
      ) {
        bodyMessage = `Role "${String(rec.actor_role ?? "staff")}" lacks required permission "${rec.required_permission}".`;
      } else if (typeof rec.error === "string") {
        bodyMessage = rec.error;
      }
    }
    return {
      status: err.status,
      code: err.code,
      message: bodyMessage ?? err.message ?? `HTTP ${err.status}`,
    };
  }
  if (err instanceof Error) {
    return { message: err.message };
  }
  return { message: String(err) };
}

function formatDateTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatCents(cents?: number | null): string {
  if (cents == null || Number.isNaN(cents)) return "—";
  return `$${(cents / 100).toFixed(2)}`;
}

function toLocalDateTimeInputValue(date: Date): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(
    date.getHours()
  )}:${pad(date.getMinutes())}`;
}

function localInputToIsoUtc(localValue: string): string | null {
  const trimmed = localValue.trim();
  if (!trimmed) return null;
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) return null;
  return parsed.toISOString();
}

function shortHash(hash?: string | null, width = 12): string {
  if (!hash) return "—";
  if (hash === "GENESIS" || hash.length <= width + 2) return hash;
  return `${hash.slice(0, width)}…`;
}

function appointmentStatusMeta(status: AppointmentStatus): {
  label: string;
  toneClass: string;
} {
  switch (status) {
    case "requested":
      return { label: "Requested", toneClass: "status status-watch" };
    case "scheduled":
      return { label: "Scheduled", toneClass: "status status-info" };
    case "checked_in":
      return { label: "Checked In", toneClass: "status status-info" };
    case "roomed":
      return { label: "Roomed", toneClass: "status status-watch" };
    case "in_progress":
      return { label: "In Progress", toneClass: "status status-ok" };
    case "completed":
      return { label: "Completed", toneClass: "status status-ok" };
    case "no_show":
      return { label: "No-Show", toneClass: "status status-critical" };
    case "cancelled":
      return { label: "Cancelled", toneClass: "status status-indeterminate" };
  }
}

function isGeneticFamilyMarker(conditionDisplay: string, snomedCode?: string | null): boolean {
  const code = (snomedCode ?? "").trim();
  if (code === "412734009" || code === "412738007" || code === "718220008") {
    return true;
  }
  return /\b(brca|brca1|brca2|genetic|hereditary|lynch|huntington|mutation|carrier|germline|cyp2c19)\b/i.test(
    conditionDisplay
  );
}

/**
 * 42 CFR Part 2 SUD billing detector (`R2-P1-2`):
 * Matches ICD-10 F10..F16 and F18..F19 (explicitly EXCLUDING F17* nicotine/tobacco per 42 CFR §2.11!)
 * plus OTP/SUD HCPCS H0001..H0050, G2067..G2088, J0571..J0575.
 */
function isPart2Icd10Code(codeRaw: string, descriptionRaw = ""): boolean {
  const code = codeRaw.trim().toUpperCase();
  if (code.startsWith("F17")) return false;
  if (/^F1[0-689](\.|$|[A-Z0-9])/.test(code)) return true;
  return /\b(opioid|buprenorphine|methadone|substance use|alcohol use disorder|cocaine|sedative abuse|part 2)\b/i.test(
    descriptionRaw
  );
}

function isPart2CptHcpcsCode(codeRaw: string): boolean {
  const code = codeRaw.trim().toUpperCase();
  const hMatch = /^H00(\d{2})$/.exec(code);
  if (hMatch) {
    const n = Number(hMatch[1]);
    if (n >= 1 && n <= 50) return true;
  }
  const gMatch = /^G20(\d{2})$/.exec(code);
  if (gMatch) {
    const n = Number(gMatch[1]);
    if (n >= 67 && n <= 88) return true;
  }
  const jMatch = /^J057(\d)$/.exec(code);
  if (jMatch) {
    const n = Number(jMatch[1]);
    if (n >= 1 && n <= 5) return true;
  }
  return false;
}

function parseAmendmentRequestFromInBasket(item: InBasketItem): AmendmentRequestRecord | null {
  const match = /Chart amendment request\s*\(([^/\s)]+)\/([^)]+)\)/i.exec(item.subject);
  if (!match) return null;
  const targetType = match[1] ?? "DocumentReference";
  const targetId = match[2] ?? "unknown";
  let reason = item.body;
  let requestedText = item.body;
  const lines = item.body.split("\n");
  for (const line of lines) {
    if (line.startsWith("Reason:")) {
      reason = line.slice("Reason:".length).trim();
    } else if (line.startsWith("Requested text:")) {
      requestedText = line.slice("Requested text:".length).trim();
    }
  }
  return {
    request_id: item.item_id,
    patient_id: item.patient_id,
    target_resource_type: targetType,
    target_resource_id: targetId,
    reason,
    requested_text: requestedText,
    status: item.status === "resolved" ? "accepted" : "pending",
    created_at: item.created_at,
  };
}

// ============================================================================
// Frozen Export #2: ClinicScheduleView (§5.1)
// ============================================================================

const SCHEDULE_STATUS_FLOW: { status: AppointmentStatus; label: string }[] = [
  { status: "checked_in", label: "Checked In" },
  { status: "roomed", label: "Roomed" },
  { status: "in_progress", label: "In Progress" },
  { status: "completed", label: "Completed" },
  { status: "no_show", label: "No-Show" },
  { status: "cancelled", label: "Cancelled" },
];

export function ClinicScheduleView(props: {
  actor: V10ActorContext;
  facilities: FacilityRecord[];
  patients: PatientListEntry[];
  selectedPatientId: string;
  onSelectPatient: (patientId: string) => void;
  onVisitStarted: (patientId: string, encounterId: string, updatedChart: CompiledChart) => void;
}): JSX.Element {
  const { actor, facilities, patients, selectedPatientId, onSelectPatient, onVisitStarted } = props;
  const canManageAppts = hasActorPerm(actor, "manage_appointments");
  const canViewChart = hasActorPerm(actor, "view_clinical_chart");

  const [facilityFilter, setFacilityFilter] = useState<string>(actor.facilityId || "fac-main");
  const [dateFilter, setDateFilter] = useState<string>("");
  const [clinicianFilter, setClinicianFilter] = useState<string>("");
  const [appointments, setAppointments] = useState<AppointmentRecord[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [busyApptId, setBusyApptId] = useState<string | null>(null);
  const [actionBanner, setActionBanner] = useState<{
    tone: "ok" | "watch" | "critical";
    text: string;
  } | null>(null);

  // New Appointment Form State
  const [showCreateForm, setShowCreateForm] = useState<boolean>(false);
  const [newPatientId, setNewPatientId] = useState<string>(
    selectedPatientId || patients[0]?.patient_id || ""
  );
  const [newClinicianId, setNewClinicianId] = useState<string>(
    actor.role === "physician" ? actor.actorId : "clinician-demo-1"
  );
  const [newStartLocal, setNewStartLocal] = useState<string>(() => {
    const d = new Date(Date.now() + 60 * 60 * 1000);
    d.setMinutes(0, 0, 0);
    return toLocalDateTimeInputValue(d);
  });
  const [newDuration, setNewDuration] = useState<number>(30);
  const [newApptType, setNewApptType] = useState<string>("follow_up");
  const [newReason, setNewReason] = useState<string>("");
  const [newNotes, setNewNotes] = useState<string>("");
  const [newIsPart2, setNewIsPart2] = useState<boolean>(false);
  const [creating, setCreating] = useState<boolean>(false);
  const [slotConflictBanner, setSlotConflictBanner] = useState<boolean>(false);
  const [createErr, setCreateErr] = useState<string | null>(null);

  useEffect(() => {
    if (actor.facilityId) {
      setFacilityFilter(actor.facilityId);
    }
  }, [actor.facilityId]);

  useEffect(() => {
    if (selectedPatientId) {
      setNewPatientId(selectedPatientId);
    } else if (!newPatientId && patients[0]?.patient_id) {
      setNewPatientId(patients[0].patient_id);
    }
  }, [selectedPatientId, patients, newPatientId]);

  const loadSchedule = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setLoadErr(null);
      try {
        const rows = await api.listAppointments(
          actor.clinicianJwt,
          {
            facility_id: facilityFilter || actor.facilityId,
            clinician_id: clinicianFilter.trim() || undefined,
            date: dateFilter.trim() || undefined,
          },
          facilityFilter || actor.facilityId,
          signal
        );
        if (signal?.aborted) return;
        const sorted = [...rows].sort((a, b) => a.start_at.localeCompare(b.start_at));
        setAppointments(sorted);
      } catch (err) {
        if (signal?.aborted) return;
        const detail = parseErrorDetail(err);
        if (detail.code === "facility_not_permitted" || detail.status === 403) {
          setLoadErr(
            `Facility access restricted (HTTP 403): ${actor.displayName} (${actor.role}) is not assigned to facility "${facilityFilter}".`
          );
        } else {
          setLoadErr(detail.message);
        }
        setAppointments([]);
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [actor.clinicianJwt, actor.displayName, actor.facilityId, actor.role, clinicianFilter, dateFilter, facilityFilter]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadSchedule(controller.signal);
    return () => controller.abort();
  }, [loadSchedule]);

  const counts = useMemo(() => {
    let activeBlocking = 0;
    let arrivedOrRoomed = 0;
    let inProgress = 0;
    let completed = 0;
    for (const a of appointments) {
      if (
        a.status === "scheduled" ||
        a.status === "checked_in" ||
        a.status === "roomed" ||
        a.status === "in_progress"
      ) {
        activeBlocking += 1;
      }
      if (a.status === "checked_in" || a.status === "roomed") arrivedOrRoomed += 1;
      if (a.status === "in_progress") inProgress += 1;
      if (a.status === "completed") completed += 1;
    }
    return { activeBlocking, arrivedOrRoomed, inProgress, completed };
  }, [appointments]);

  async function handleCreateAppointment(e: FormEvent) {
    e.preventDefault();
    setSlotConflictBanner(false);
    setCreateErr(null);
    setActionBanner(null);

    if (!canManageAppts) {
      setCreateErr("Current role lacks manage_appointments permission.");
      return;
    }
    if (!newPatientId.trim()) {
      setCreateErr("Select or enter a patient ID.");
      return;
    }
    const isoStart = localInputToIsoUtc(newStartLocal);
    if (!isoStart) {
      setCreateErr("Provide a valid start date and time.");
      return;
    }
    if (!Number.isFinite(newDuration) || newDuration < 5 || newDuration > 480) {
      setCreateErr("Appointment duration must be between 5 and 480 minutes.");
      return;
    }

    const targetFacility = facilityFilter || actor.facilityId || "fac-main";
    setCreating(true);
    try {
      const created = await api.createAppointment(
        {
          patient_id: newPatientId.trim(),
          clinician_id: newClinicianId.trim() || "clinician-demo-1",
          facility_id: targetFacility,
          start_at: isoStart,
          duration_minutes: Math.round(newDuration),
          appointment_type: newApptType,
          reason: newReason.trim() || null,
          notes: newNotes.trim() || null,
          is_part2_service: newIsPart2,
        },
        actor.clinicianJwt,
        targetFacility
      );
      setAppointments((prev) =>
        [...prev, created].sort((a, b) => a.start_at.localeCompare(b.start_at))
      );
      setShowCreateForm(false);
      setNewReason("");
      setNewNotes("");
      setNewIsPart2(false);
      setActionBanner({
        tone: "ok",
        text: `Scheduled ${created.patient_name} (${created.duration_minutes} min ${created.appointment_type.replace(/_/g, " ")}) at ${formatDateTime(created.start_at)}.`,
      });
    } catch (err) {
      const detail = parseErrorDetail(err);
      if (detail.status === 409 || detail.code === "slot_conflict") {
        setSlotConflictBanner(true);
      } else {
        setCreateErr(detail.message);
      }
    } finally {
      setCreating(false);
    }
  }

  async function handleStatusTransition(appt: AppointmentRecord, nextStatus: AppointmentStatus) {
    if (!canManageAppts) return;
    setBusyApptId(appt.appointment_id);
    setActionBanner(null);
    setSlotConflictBanner(false);
    try {
      const updated = await api.updateAppointmentStatus(
        appt.appointment_id,
        { status: nextStatus },
        actor.clinicianJwt,
        facilityFilter || actor.facilityId
      );
      setAppointments((prev) =>
        prev.map((item) => (item.appointment_id === updated.appointment_id ? updated : item))
      );
      setActionBanner({
        tone: "ok",
        text: `Updated ${updated.patient_name} appointment to ${appointmentStatusMeta(updated.status).label}.`,
      });
    } catch (err) {
      const detail = parseErrorDetail(err);
      if (detail.status === 409 || detail.code === "slot_conflict") {
        setActionBanner({
          tone: "watch",
          text: "Slot conflict (HTTP 409): Reactivating this appointment overlaps another active provider or patient time window. Conflicting details are withheld.",
        });
      } else {
        setActionBanner({ tone: "critical", text: detail.message });
      }
    } finally {
      setBusyApptId(null);
    }
  }

  async function handleStartVisit(appt: AppointmentRecord) {
    if (!canManageAppts || !canViewChart) return;
    setBusyApptId(appt.appointment_id);
    setActionBanner(null);
    try {
      const res = await api.startVisit(
        appt.appointment_id,
        actor.clinicianJwt,
        facilityFilter || actor.facilityId
      );
      setAppointments((prev) =>
        prev.map((item) =>
          item.appointment_id === res.appointment.appointment_id ? res.appointment : item
        )
      );
      onSelectPatient(res.appointment.patient_id);
      onVisitStarted(res.appointment.patient_id, res.encounter_id, res.chart);
      setActionBanner({
        tone: "ok",
        text: res.already_started
          ? `Opened linked Encounter ${res.encounter_id} for ${res.appointment.patient_name}.`
          : `Started visit and linked Encounter ${res.encounter_id} for ${res.appointment.patient_name}.`,
      });
    } catch (err) {
      const detail = parseErrorDetail(err);
      setActionBanner({ tone: "critical", text: detail.message });
    } finally {
      setBusyApptId(null);
    }
  }

  const facilityOptions = useMemo(() => {
    if (facilities.length > 0) return facilities;
    return [
      {
        facility_id: actor.facilityId || "fac-main",
        name:
          actor.facilityId === "fac-west"
            ? "NextEHR Westside Cardiology & Nephrology"
            : "NextEHR Main Outpatient Clinic",
        npi: "1992701239",
        pos_code: "11",
        address_line: "450 Brookline Ave",
        city: "Boston",
        state: "MA",
        postal_code: "02215-1234",
        phone: "617-555-0100",
        active: true,
        created_at: "",
      },
    ];
  }, [actor.facilityId, facilities]);

  return (
    <div className="v10-suite">
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">Multi-Facility Outpatient Scheduling · ABAC</span>
            <h3 className="v10-title">Provider Day Schedule &amp; Visit Intake</h3>
            <p className="v10-desc">
              Half-open slot conflict protection across provider and patient calendars with
              role-scoped clinical reason privacy.
            </p>
          </div>
          <div className="v10-toolbar">
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void loadSchedule()}
              disabled={loading}
            >
              {loading ? "Refreshing…" : "Refresh"}
            </button>
            {canManageAppts && (
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  setShowCreateForm((v) => !v);
                  setSlotConflictBanner(false);
                  setCreateErr(null);
                }}
              >
                {showCreateForm ? "Close booking form" : "+ New appointment"}
              </button>
            )}
          </div>
        </div>

        <div className="v10-kpi-strip">
          <div className="v10-kpi-cell">
            <span className="v10-kpi-label">Active Slots</span>
            <span className="v10-kpi-val">{counts.activeBlocking}</span>
            <span className="v10-kpi-sub">Blocking calendar time</span>
          </div>
          <div className="v10-kpi-cell">
            <span className="v10-kpi-label">Arrived / Roomed</span>
            <span className="v10-kpi-val">{counts.arrivedOrRoomed}</span>
            <span className="v10-kpi-sub">Ready for clinician</span>
          </div>
          <div className="v10-kpi-cell">
            <span className="v10-kpi-label">In Progress</span>
            <span className="v10-kpi-val">{counts.inProgress}</span>
            <span className="v10-kpi-sub">Active encounter</span>
          </div>
          <div className="v10-kpi-cell">
            <span className="v10-kpi-label">Completed</span>
            <span className="v10-kpi-val">{counts.completed}</span>
            <span className="v10-kpi-sub">Terminal visit state</span>
          </div>
        </div>

        <div className="v10-filter-bar">
          <label className="v10-filter-item">
            <span className="v10-label">Facility (X-Facility-Id)</span>
            <select
              className="input input-sm"
              value={facilityFilter}
              onChange={(e) => setFacilityFilter(e.target.value)}
            >
              {facilityOptions.map((f) => (
                <option key={f.facility_id} value={f.facility_id}>
                  {f.name} ({f.facility_id})
                </option>
              ))}
            </select>
          </label>

          <label className="v10-filter-item">
            <span className="v10-label">Schedule Date</span>
            <input
              type="date"
              className="input input-sm"
              value={dateFilter}
              onChange={(e) => setDateFilter(e.target.value)}
            />
          </label>

          <label className="v10-filter-item">
            <span className="v10-label">Provider Filter</span>
            <input
              type="text"
              className="input input-sm mono"
              placeholder="All providers (e.g. clinician-demo-1)"
              value={clinicianFilter}
              onChange={(e) => setClinicianFilter(e.target.value)}
            />
          </label>

          <div className="v10-filter-actions">
            <button
              type="button"
              className={`pill ${dateFilter === new Date().toISOString().slice(0, 10) ? "active" : ""}`}
              onClick={() => setDateFilter(new Date().toISOString().slice(0, 10))}
            >
              Today (UTC)
            </button>
            <button
              type="button"
              className={`pill ${dateFilter === "" ? "active" : ""}`}
              onClick={() => setDateFilter("")}
            >
              All dates
            </button>
          </div>
        </div>

        {!canViewChart && (
          <div className="notice notice-info">
            <div className="v10-notice-body">
              <strong>Minimum-Necessary Privacy Active ({actor.role}):</strong> Clinical visit
              reasons and encounter start actions are withheld for roles without{" "}
              <code>view_clinical_chart</code>.
            </div>
          </div>
        )}

        {!canManageAppts && (
          <div className="notice notice-watch">
            <div className="v10-notice-body">
              <strong>Read-Only Schedule ({actor.role}):</strong> Your role lacks{" "}
              <code>manage_appointments</code>; booking and status transitions are disabled.
            </div>
          </div>
        )}

        {showCreateForm && canManageAppts && (
          <form className="v10-subcard v10-form" onSubmit={handleCreateAppointment}>
            <div className="v10-head">
              <div className="v10-head-titles">
                <span className="eyebrow">Idempotent Slot Reservation</span>
                <h4 className="v10-subtitle">Book Outpatient Appointment</h4>
              </div>
              <span className="tag tag-mono">{facilityFilter || actor.facilityId}</span>
            </div>

            {slotConflictBanner && (
              <div className="notice notice-watch" role="alert">
                <div className="v10-notice-body">
                  <strong>Time Slot Conflict (HTTP 409 · slot_conflict):</strong> The requested
                  window overlaps an active scheduled, checked-in, roomed, or in-progress visit for
                  this provider or patient. Conflicting patient details are never disclosed; choose
                  another start time or duration.
                </div>
              </div>
            )}

            {createErr && (
              <div className="notice notice-critical" role="alert">
                <div className="v10-notice-body">{createErr}</div>
              </div>
            )}

            <div className="v10-form-grid-3">
              <label className="v10-field">
                <span className="v10-label">Patient</span>
                {patients.length > 0 ? (
                  <select
                    className="input input-sm"
                    value={newPatientId}
                    onChange={(e) => setNewPatientId(e.target.value)}
                  >
                    {patients.map((p) => (
                      <option key={p.patient_id} value={p.patient_id}>
                        {p.display_name} ({p.patient_id})
                      </option>
                    ))}
                  </select>
                ) : (
                  <input
                    type="text"
                    className="input input-sm mono"
                    value={newPatientId}
                    onChange={(e) => setNewPatientId(e.target.value)}
                    placeholder="patient-maria-garcia"
                    required
                  />
                )}
              </label>

              <label className="v10-field">
                <span className="v10-label">Rendering Provider ID</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={newClinicianId}
                  onChange={(e) => setNewClinicianId(e.target.value)}
                  placeholder="clinician-demo-1"
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Visit Type</span>
                <select
                  className="input input-sm"
                  value={newApptType}
                  onChange={(e) => setNewApptType(e.target.value)}
                >
                  <option value="follow_up">Follow-up visit</option>
                  <option value="new_patient">New patient intake</option>
                  <option value="chronic_care">Chronic disease management</option>
                  <option value="urgent_visit">Same-day urgent evaluation</option>
                  <option value="telehealth">Telehealth video visit</option>
                </select>
              </label>

              <label className="v10-field">
                <span className="v10-label">Start Date &amp; Time</span>
                <input
                  type="datetime-local"
                  className="input input-sm"
                  value={newStartLocal}
                  onChange={(e) => setNewStartLocal(e.target.value)}
                  required
                />
              </label>

              <div className="v10-field">
                <label className="v10-label" htmlFor="v10-appt-duration">
                  <span>Duration (minutes)</span>
                  <span className="v10-hint">5–480 min</span>
                </label>
                <input
                  id="v10-appt-duration"
                  type="number"
                  min={5}
                  max={480}
                  step={5}
                  className="input input-sm"
                  value={newDuration}
                  onChange={(e) => setNewDuration(Number(e.target.value))}
                  required
                />
                <div className="v10-chip-row">
                  {[15, 30, 45, 60].map((mins) => (
                    <button
                      key={mins}
                      type="button"
                      className={`pill ${newDuration === mins ? "active" : ""}`}
                      onClick={() => setNewDuration(mins)}
                    >
                      {mins}m
                    </button>
                  ))}
                </div>
              </div>

              <label className="v10-field">
                <span className="v10-label">Clinical Visit Reason (optional)</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={newReason}
                  onChange={(e) => setNewReason(e.target.value)}
                  placeholder="Masked from non-clinical roles at read time"
                />
              </label>

              <label className="v10-field v10-span-full">
                <span className="v10-label">Intake / Scheduling Notes (optional)</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={newNotes}
                  onChange={(e) => setNewNotes(e.target.value)}
                  placeholder="Interpreter or rooming preparation notes"
                />
              </label>

              <label className="v10-check-row v10-span-full">
                <input
                  type="checkbox"
                  checked={newIsPart2}
                  onChange={(e) => setNewIsPart2(e.target.checked)}
                />
                <span>
                  <strong>42 CFR Part 2 Protected Service</strong> — excludes appointment from{" "}
                  <code>fhir_search_index</code> and unconsented external disclosures.
                </span>
              </label>
            </div>

            <div className="v10-form-actions">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowCreateForm(false)}
                disabled={creating}
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-primary btn-sm" disabled={creating}>
                {creating ? "Booking slot…" : "Confirm appointment"}
              </button>
            </div>
          </form>
        )}

        {actionBanner && (
          <div className={`notice notice-${actionBanner.tone}`}>
            <div className="v10-notice-body">{actionBanner.text}</div>
          </div>
        )}

        {loadErr ? (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{loadErr}</div>
          </div>
        ) : loading ? (
          <p className="v10-empty">Loading facility schedule…</p>
        ) : appointments.length === 0 ? (
          <p className="v10-empty">
            No appointments found for facility <code>{facilityFilter || actor.facilityId}</code>
            {dateFilter ? ` on ${dateFilter}` : ""}.
          </p>
        ) : (
          <div className="v10-table-wrap">
            <table className="v10-table">
              <thead>
                <tr>
                  <th>Time &amp; Window</th>
                  <th>Patient</th>
                  <th>Provider &amp; Site</th>
                  <th>Status</th>
                  <th>Status Flow &amp; Encounter</th>
                </tr>
              </thead>
              <tbody>
                {appointments.map((appt) => {
                  const statusMeta = appointmentStatusMeta(appt.status);
                  const isBusy = busyApptId === appt.appointment_id;
                  const isTerminalCompleted = appt.status === "completed";
                  const canStartThisVisit =
                    canManageAppts &&
                    canViewChart &&
                    !isTerminalCompleted &&
                    appt.status !== "cancelled" &&
                    appt.status !== "no_show";

                  return (
                    <tr
                      key={appt.appointment_id}
                      className={appt.patient_id === selectedPatientId ? "is-selected" : undefined}
                    >
                      <td>
                        <div className="v10-cell-primary">{formatDateTime(appt.start_at)}</div>
                        <div className="v10-cell-secondary">
                          {appt.duration_minutes} min · {appt.appointment_type.replace(/_/g, " ")}
                        </div>
                        {appt.is_part2_service && (
                          <div className="v10-chip-row" style={{ marginTop: 4 }}>
                            <span className="tag">42 CFR Part 2</span>
                          </div>
                        )}
                      </td>

                      <td>
                        <div className="v10-cell-primary">
                          <button
                            type="button"
                            className="link"
                            onClick={() => onSelectPatient(appt.patient_id)}
                          >
                            {appt.patient_name}
                          </button>
                        </div>
                        <div className="v10-cell-secondary mono">{appt.patient_id}</div>
                        {appt.reason != null && appt.reason.trim() !== "" && (
                          <div className="v10-cell-secondary">{appt.reason}</div>
                        )}
                        {appt.notes != null && appt.notes.trim() !== "" && (
                          <div className="v10-cell-secondary muted">Note: {appt.notes}</div>
                        )}
                      </td>

                      <td>
                        <div className="v10-cell-primary">{appt.clinician_name}</div>
                        <div className="v10-cell-secondary mono">
                          {appt.clinician_id} · {appt.facility_id}
                        </div>
                        {appt.encounter_id && (
                          <div className="v10-chip-row" style={{ marginTop: 4 }}>
                            <span className="tag tag-mono">Encounter/{appt.encounter_id}</span>
                          </div>
                        )}
                      </td>

                      <td>
                        <span className={statusMeta.toneClass}>{statusMeta.label}</span>
                      </td>

                      <td>
                        <div className="v10-stack-xs">
                          <div className="v10-row-actions">
                            <button
                              type="button"
                              className="btn btn-primary btn-sm"
                              disabled={!canStartThisVisit || isBusy}
                              title={
                                !canManageAppts
                                  ? "Requires manage_appointments permission"
                                  : !canViewChart
                                    ? "Requires view_clinical_chart permission"
                                    : isTerminalCompleted
                                      ? "Visit already completed"
                                      : "Atomically start or open linked FHIR Encounter"
                              }
                              onClick={() => void handleStartVisit(appt)}
                            >
                              {appt.encounter_id ? "Open Visit" : "Start Visit"}
                            </button>
                          </div>
                          <div className="v10-row-actions">
                            {SCHEDULE_STATUS_FLOW.map((step) => (
                              <button
                                key={step.status}
                                type="button"
                                className={`btn btn-sm ${appt.status === step.status ? "btn-ghost" : ""}`}
                                disabled={
                                  !canManageAppts ||
                                  isBusy ||
                                  isTerminalCompleted ||
                                  appt.status === step.status
                                }
                                onClick={() => void handleStatusTransition(appt, step.status)}
                              >
                                {step.label}
                              </button>
                            ))}
                          </div>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

// ============================================================================
// Frozen Export #3: PatientRegistrationModal (§5.1 + R2-P1-11 createPortal)
// ============================================================================

export function PatientRegistrationModal(props: {
  open: boolean;
  actor: V10ActorContext;
  onClose: () => void;
  onRegistered: (newPatientId: string) => void;
}): JSX.Element | null {
  const { open, actor, onClose, onRegistered } = props;
  const canRegister = hasActorPerm(actor, "edit_demographics");

  const [givenName, setGivenName] = useState("");
  const [familyName, setFamilyName] = useState("");
  const [birthDate, setBirthDate] = useState("");
  const [gender, setGender] = useState<"female" | "male" | "other" | "unknown">("female");
  const [codeStatus, setCodeStatus] = useState("Full code");
  const [mrn, setMrn] = useState("");
  const [preferredLanguage, setPreferredLanguage] = useState("English");
  const [raceText, setRaceText] = useState("");
  const [ethnicityText, setEthnicityText] = useState("");
  const [phone, setPhone] = useState("");
  const [email, setEmail] = useState("");
  const [addressLine, setAddressLine] = useState("");
  const [city, setCity] = useState("");
  const [stateCode, setStateCode] = useState("");
  const [postalCode, setPostalCode] = useState("");
  const [smokingCode, setSmokingCode] = useState<string>("");
  const [portalPasscode, setPortalPasscode] = useState("");

  const [includeCoverage, setIncludeCoverage] = useState(false);
  const [payerId, setPayerId] = useState("BCBSMA");
  const [payerName, setPayerName] = useState("Blue Cross Blue Shield of MA");
  const [planName, setPlanName] = useState("PPO Select");
  const [memberId, setMemberId] = useState("");
  const [groupNumber, setGroupNumber] = useState("");
  const [subscriberName, setSubscriberName] = useState("");
  const [subscriberRel, setSubscriberRel] = useState<SubscriberRelationship>("self");
  const [copayDollars, setCopayDollars] = useState("25.00");

  const [submitting, setSubmitting] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape" && !submitting) {
        onClose();
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose, submitting]);

  if (!open || typeof document === "undefined") {
    return null;
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setErrMsg(null);

    if (!canRegister) {
      setErrMsg("Your staff role lacks edit_demographics permission to register patients.");
      return;
    }
    const cleanGiven = givenName.trim();
    const cleanFamily = familyName.trim();
    if (!cleanGiven || !cleanFamily) {
      setErrMsg("Given name and family name are required.");
      return;
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(birthDate.trim())) {
      setErrMsg("Birth date must be in YYYY-MM-DD format.");
      return;
    }

    let initialCoverage: CreateCoverageRequest | null = null;
    if (includeCoverage) {
      const cleanPayerId = payerId.trim();
      const cleanPayerName = payerName.trim();
      const cleanPlan = planName.trim();
      const cleanMember = memberId.trim();
      const resolvedSubName =
        subscriberName.trim() ||
        (subscriberRel === "self" ? `${cleanGiven} ${cleanFamily}` : "");
      if (!cleanPayerId || !cleanPayerName || !cleanPlan || !cleanMember || !resolvedSubName) {
        setErrMsg(
          "Primary insurance coverage requires Payer ID, Payer Name, Plan Name, Member ID, and Subscriber Name."
        );
        return;
      }
      const parsedCopay = copayDollars.trim() ? Number(copayDollars) : NaN;
      const copayCents =
        Number.isFinite(parsedCopay) && parsedCopay >= 0
          ? Math.round(parsedCopay * 100)
          : null;

      initialCoverage = {
        priority_order: 1,
        payer_id: cleanPayerId,
        payer_name: cleanPayerName,
        plan_name: cleanPlan,
        member_id: cleanMember,
        group_number: groupNumber.trim() || null,
        subscriber_name: resolvedSubName,
        subscriber_relationship: subscriberRel,
        copay_cents: copayCents,
      };
    }

    setSubmitting(true);
    try {
      const res = await api.registerPatient(
        {
          given_name: cleanGiven,
          family_name: cleanFamily,
          birth_date: birthDate.trim(),
          gender,
          code_status: codeStatus.trim() || "Full code",
          mrn: mrn.trim() || null,
          preferred_language: preferredLanguage.trim() || null,
          race_text: raceText.trim() || null,
          ethnicity_text: ethnicityText.trim() || null,
          phone: phone.trim() || null,
          email: email.trim() || null,
          address_line: addressLine.trim() || null,
          city: city.trim() || null,
          state: stateCode.trim() || null,
          postal_code: postalCode.trim() || null,
          smoking_snomed_code: (smokingCode.trim() as SmokingSnomedCode) || null,
          initial_coverage: initialCoverage,
          portal_passcode: portalPasscode.trim() || null,
        },
        actor.clinicianJwt,
        actor.facilityId
      );

      setGivenName("");
      setFamilyName("");
      setBirthDate("");
      setMemberId("");
      setPortalPasscode("");
      onRegistered(res.patient_id);
      onClose();
    } catch (err) {
      setErrMsg(parseErrorDetail(err).message);
    } finally {
      setSubmitting(false);
    }
  }

  return createPortal(
    <div
      className="v10-modal-backdrop"
      role="dialog"
      aria-modal="true"
      aria-labelledby="v10-reg-modal-title"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !submitting) {
          onClose();
        }
      }}
    >
      <div className="v10-modal-card">
        <div className="v10-modal-header">
          <div className="v10-head-titles">
            <span className="eyebrow">
              Per-Patient AES-256-GCM Vault Initialization · {actor.facilityId}
            </span>
            <h3 id="v10-reg-modal-title" className="v10-title">
              Register New Patient (USCDI v3 Intake)
            </h3>
            <p className="v10-desc">
              Generates a dedicated DEK wrapped under active KEK, encrypted Patient v1 resource,
              facility membership link, and fail-closed zero-grant default consent posture.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={onClose}
            disabled={submitting}
          >
            Close
          </button>
        </div>

        <form className="v10-modal-body" onSubmit={handleSubmit}>
          {!canRegister && (
            <div className="notice notice-watch">
              <div className="v10-notice-body">
                Role <code>{actor.role}</code> lacks <code>edit_demographics</code> permission.
              </div>
            </div>
          )}

          {errMsg && (
            <div className="notice notice-critical" role="alert">
              <div className="v10-notice-body">{errMsg}</div>
            </div>
          )}

          <div className="v10-form-grid-3">
            <label className="v10-field">
              <span className="v10-label">Given Name *</span>
              <input
                type="text"
                className="input input-sm"
                value={givenName}
                onChange={(e) => setGivenName(e.target.value)}
                placeholder="Elena"
                required
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Family Name *</span>
              <input
                type="text"
                className="input input-sm"
                value={familyName}
                onChange={(e) => setFamilyName(e.target.value)}
                placeholder="Morales"
                required
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Date of Birth *</span>
              <input
                type="date"
                className="input input-sm"
                value={birthDate}
                onChange={(e) => setBirthDate(e.target.value)}
                required
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Administrative Sex / Gender</span>
              <select
                className="input input-sm"
                value={gender}
                onChange={(e) =>
                  setGender(e.target.value as "female" | "male" | "other" | "unknown")
                }
              >
                <option value="female">Female</option>
                <option value="male">Male</option>
                <option value="other">Other</option>
                <option value="unknown">Unknown</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">Code Status</span>
              <select
                className="input input-sm"
                value={codeStatus}
                onChange={(e) => setCodeStatus(e.target.value)}
              >
                <option value="Full code">Full code</option>
                <option value="DNR / DNI">DNR / DNI</option>
                <option value="DNR only">DNR only</option>
                <option value="Comfort measures">Comfort measures</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">
                <span>MRN</span>
                <span className="v10-hint">Auto if blank</span>
              </span>
              <input
                type="text"
                className="input input-sm mono"
                value={mrn}
                onChange={(e) => setMrn(e.target.value)}
                placeholder="MRN-auto"
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Preferred Language</span>
              <input
                type="text"
                className="input input-sm"
                value={preferredLanguage}
                onChange={(e) => setPreferredLanguage(e.target.value)}
                placeholder="English / Spanish"
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">USCDI Race</span>
              <input
                type="text"
                className="input input-sm"
                value={raceText}
                onChange={(e) => setRaceText(e.target.value)}
                placeholder="Optional USCDI text"
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">USCDI Ethnicity</span>
              <input
                type="text"
                className="input input-sm"
                value={ethnicityText}
                onChange={(e) => setEthnicityText(e.target.value)}
                placeholder="Optional USCDI text"
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Phone</span>
              <input
                type="tel"
                className="input input-sm"
                value={phone}
                onChange={(e) => setPhone(e.target.value)}
                placeholder="617-555-0142"
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Email</span>
              <input
                type="email"
                className="input input-sm"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="patient@example.org"
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Portal Passcode (optional)</span>
              <input
                type="password"
                className="input input-sm mono"
                value={portalPasscode}
                onChange={(e) => setPortalPasscode(e.target.value)}
                placeholder="Zero-plaintext vault login"
              />
            </label>

            <label className="v10-field v10-span-full">
              <span className="v10-label">Street Address</span>
              <input
                type="text"
                className="input input-sm"
                value={addressLine}
                onChange={(e) => setAddressLine(e.target.value)}
                placeholder="145 Tremont St Apt 4B"
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">City</span>
              <input
                type="text"
                className="input input-sm"
                value={city}
                onChange={(e) => setCity(e.target.value)}
                placeholder="Boston"
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">State</span>
              <input
                type="text"
                className="input input-sm"
                value={stateCode}
                onChange={(e) => setStateCode(e.target.value)}
                placeholder="MA"
                maxLength={2}
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Postal Code</span>
              <input
                type="text"
                className="input input-sm mono"
                value={postalCode}
                onChange={(e) => setPostalCode(e.target.value)}
                placeholder="02111-1234"
              />
            </label>
          </div>

          <div className="v10-section-divider">
            <label className="v10-field">
              <span className="v10-label">
                <span>Smoking Status (LOINC 72166-2 · US Core SNOMED CT Value Set)</span>
                <span className="v10-hint">Validated 6-code set</span>
              </span>
              <select
                className="input input-sm"
                value={smokingCode}
                onChange={(e) => setSmokingCode(e.target.value)}
              >
                <option value="">Not recorded at intake</option>
                {US_CORE_SMOKING_SNOMED_OPTIONS.map((opt) => (
                  <option key={opt.code} value={opt.code}>
                    {opt.display}
                  </option>
                ))}
              </select>
            </label>
          </div>

          <div className="v10-section-divider">
            <label className="v10-check-row">
              <input
                type="checkbox"
                checked={includeCoverage}
                onChange={(e) => setIncludeCoverage(e.target.checked)}
              />
              <span>
                <strong>Add Primary Insurance Coverage</strong> (encrypted inside patient vault;
                ready for X12 837P Loop 2000B/2010BA)
              </span>
            </label>

            {includeCoverage && (
              <div className="v10-subcard v10-form-grid-3">
                <label className="v10-field">
                  <span className="v10-label">Payer EDI ID *</span>
                  <input
                    type="text"
                    className="input input-sm mono"
                    value={payerId}
                    onChange={(e) => setPayerId(e.target.value)}
                    placeholder="BCBSMA"
                    required
                  />
                </label>

                <label className="v10-field">
                  <span className="v10-label">Payer Name *</span>
                  <input
                    type="text"
                    className="input input-sm"
                    value={payerName}
                    onChange={(e) => setPayerName(e.target.value)}
                    placeholder="Blue Cross Blue Shield of MA"
                    required
                  />
                </label>

                <label className="v10-field">
                  <span className="v10-label">Plan Name *</span>
                  <input
                    type="text"
                    className="input input-sm"
                    value={planName}
                    onChange={(e) => setPlanName(e.target.value)}
                    placeholder="PPO Select"
                    required
                  />
                </label>

                <label className="v10-field">
                  <span className="v10-label">Member ID *</span>
                  <input
                    type="text"
                    className="input input-sm mono"
                    value={memberId}
                    onChange={(e) => setMemberId(e.target.value)}
                    placeholder="BCB-90411234"
                    required
                  />
                </label>

                <label className="v10-field">
                  <span className="v10-label">Group Number</span>
                  <input
                    type="text"
                    className="input input-sm mono"
                    value={groupNumber}
                    onChange={(e) => setGroupNumber(e.target.value)}
                    placeholder="GRP-1040"
                  />
                </label>

                <label className="v10-field">
                  <span className="v10-label">Subscriber Relationship</span>
                  <select
                    className="input input-sm"
                    value={subscriberRel}
                    onChange={(e) => setSubscriberRel(e.target.value as SubscriberRelationship)}
                  >
                    <option value="self">Self (18)</option>
                    <option value="spouse">Spouse (01 · Loop 2000C)</option>
                    <option value="child">Child (19 · Loop 2000C)</option>
                    <option value="other">Other (G8 · Loop 2000C)</option>
                  </select>
                </label>

                <label className="v10-field">
                  <span className="v10-label">Subscriber Full Name</span>
                  <input
                    type="text"
                    className="input input-sm"
                    value={subscriberName}
                    onChange={(e) => setSubscriberName(e.target.value)}
                    placeholder={
                      subscriberRel === "self"
                        ? "Defaults to patient name"
                        : "Required for dependent Loop 2000C"
                    }
                  />
                </label>

                <label className="v10-field">
                  <span className="v10-label">Office Copay (USD)</span>
                  <input
                    type="number"
                    min={0}
                    step="0.01"
                    className="input input-sm"
                    value={copayDollars}
                    onChange={(e) => setCopayDollars(e.target.value)}
                  />
                </label>
              </div>
            )}
          </div>

          <div className="v10-form-actions">
            <button
              type="button"
              className="btn btn-sm"
              onClick={onClose}
              disabled={submitting}
            >
              Cancel
            </button>
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={submitting || !canRegister}
            >
              {submitting ? "Creating encrypted vault…" : "Register patient"}
            </button>
          </div>
        </form>
      </div>
    </div>,
    document.body
  );
}

// ============================================================================
// Frozen Export #4: CohortRegistryView (§5.1 + §3.2)
// ============================================================================

interface CohortPreset {
  label: string;
  resourceType: string;
  codeSystem: string;
  codeValue: string;
  comparator: CohortComparator | "";
  threshold: string;
  isSensitiveGuardDemo?: boolean;
}

const COHORT_PRESETS: CohortPreset[] = [
  {
    label: "HbA1c ≥ 6.5% (LOINC 4548-4)",
    resourceType: "Observation",
    codeSystem: "http://loinc.org",
    codeValue: "4548-4",
    comparator: "gte",
    threshold: "6.5",
  },
  {
    label: "Creatinine > 1.5 mg/dL (LOINC 2160-0)",
    resourceType: "Observation",
    codeSystem: "http://loinc.org",
    codeValue: "2160-0",
    comparator: "gt",
    threshold: "1.5",
  },
  {
    label: "eGFR < 45 (LOINC 98979-8)",
    resourceType: "Observation",
    codeSystem: "http://loinc.org",
    codeValue: "98979-8",
    comparator: "lt",
    threshold: "45",
  },
  {
    label: "Potassium ≥ 5.0 mmol/L (LOINC 2823-3)",
    resourceType: "Observation",
    codeSystem: "http://loinc.org",
    codeValue: "2823-3",
    comparator: "gte",
    threshold: "5.0",
  },
  {
    label: "Type 2 Diabetes (SNOMED 44054006)",
    resourceType: "Condition",
    codeSystem: "http://snomed.info/sct",
    codeValue: "44054006",
    comparator: "",
    threshold: "",
  },
  {
    label: "Part 2 Guard Test: Buprenorphine (RxNorm 1819)",
    resourceType: "MedicationRequest",
    codeSystem: "http://www.nlm.nih.gov/research/umls/rxnorm",
    codeValue: "1819",
    comparator: "",
    threshold: "",
    isSensitiveGuardDemo: true,
  },
];

export function CohortRegistryView(props: {
  actor: V10ActorContext;
  onOpenPatientChart: (patientId: string) => void;
}): JSX.Element {
  const { actor, onOpenPatientChart } = props;
  const canRunCohort = hasActorPerm(actor, "run_cohort_query");

  const [purposeOfUse, setPurposeOfUse] = useState<CohortPurposeOfUse>("treatment");
  const [resourceType, setResourceType] = useState<string>("Observation");
  const [codeSystem, setCodeSystem] = useState<string>("http://loinc.org");
  const [codeValue, setCodeValue] = useState<string>("4548-4");
  const [comparator, setComparator] = useState<CohortComparator | "">("gte");
  const [thresholdText, setThresholdText] = useState<string>("6.5");
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [lookbackDaysText, setLookbackDaysText] = useState<string>("");
  const [requireActiveGrant, setRequireActiveGrant] = useState<boolean>(false);

  const [running, setRunning] = useState<boolean>(false);
  const [result, setResult] = useState<CohortQueryResponse | null>(null);
  const [sensitiveBlockedMsg, setSensitiveBlockedMsg] = useState<string | null>(null);
  const [queryErr, setQueryErr] = useState<string | null>(null);

  function applyPreset(p: CohortPreset) {
    setResourceType(p.resourceType);
    setCodeSystem(p.codeSystem);
    setCodeValue(p.codeValue);
    setComparator(p.comparator);
    setThresholdText(p.threshold);
    setSensitiveBlockedMsg(null);
    setQueryErr(null);
  }

  async function handleRunQuery(e: FormEvent) {
    e.preventDefault();
    setSensitiveBlockedMsg(null);
    setQueryErr(null);

    if (!canRunCohort) {
      setQueryErr("Role lacks run_cohort_query permission (Physician role required).");
      return;
    }
    const cleanCode = codeValue.trim();
    if (!cleanCode) {
      setQueryErr("Enter an analyte LOINC, condition ICD-10/SNOMED, or medication RxNorm code.");
      return;
    }

    let thresholdVal: number | null = null;
    if (comparator) {
      const parsed = Number(thresholdText);
      if (!thresholdText.trim() || !Number.isFinite(parsed)) {
        setQueryErr("Enter a numeric threshold value when a comparator is selected.");
        return;
      }
      thresholdVal = parsed;
    }

    let lookbackDays: number | null = null;
    if (lookbackDaysText.trim()) {
      const parsedDays = Number(lookbackDaysText);
      if (!Number.isInteger(parsedDays) || parsedDays <= 0) {
        setQueryErr("Lookback window must be a positive integer number of days.");
        return;
      }
      lookbackDays = parsedDays;
    }

    setRunning(true);
    try {
      const res = await api.runCohortQuery(
        {
          resource_type: resourceType || null,
          code_system: codeSystem || null,
          code_value: cleanCode,
          comparator: comparator || null,
          threshold_value: thresholdVal,
          status: statusFilter || null,
          lookback_days: lookbackDays,
          purpose_of_use: purposeOfUse,
          require_active_grant: requireActiveGrant,
        },
        actor.clinicianJwt,
        actor.facilityId
      );
      setResult(res);
    } catch (err) {
      const detail = parseErrorDetail(err);
      setResult(null);
      if (detail.status === 422 || detail.code === "sensitive_code_cohort_unsupported") {
        setSensitiveBlockedMsg(
          detail.message ||
            "Sensitive 42 CFR Part 2, HIV/STI, genetic, behavioral, and reproductive codes are excluded from population cohort search."
        );
      } else {
        setQueryErr(detail.message);
      }
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="v10-suite">
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">
              General-Sensitivity Derived Search Index · Latest-Value Registry
            </span>
            <h3 className="v10-title">Population Cohort &amp; Quality Registry</h3>
            <p className="v10-desc">
              Evaluates UCUM-normalized latest patient values scoped to{" "}
              <code>{actor.facilityId}</code> and logs per-patient{" "}
              <code>COHORT_RESULT_DISCLOSED</code> HIPAA audit disclosures.
            </p>
          </div>
          <span className="tag tag-mono">Facility: {actor.facilityId}</span>
        </div>

        {!canRunCohort && (
          <div className="notice notice-watch">
            <div className="v10-notice-body">
              <strong>Restricted Module ({actor.role}):</strong> Population cohort queries require{" "}
              <code>run_cohort_query</code> (Physician role).
            </div>
          </div>
        )}

        <div className="v10-stack-xs">
          <span className="v10-label">Quick Clinical Registry Presets</span>
          <div className="v10-chip-row">
            {COHORT_PRESETS.map((p) => (
              <button
                key={p.label}
                type="button"
                className={`pill ${codeValue === p.codeValue ? "active" : ""}`}
                onClick={() => applyPreset(p)}
              >
                {p.label}
              </button>
            ))}
          </div>
        </div>

        <form className="v10-subcard v10-form" onSubmit={handleRunQuery}>
          <div className="v10-form-grid-4">
            <label className="v10-field">
              <span className="v10-label">Purpose of Use *</span>
              <select
                className="input input-sm"
                value={purposeOfUse}
                onChange={(e) => setPurposeOfUse(e.target.value as CohortPurposeOfUse)}
              >
                <option value="treatment">Treatment (Care Management)</option>
                <option value="operations">Operations (Quality / Safety)</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">FHIR Resource Type</span>
              <select
                className="input input-sm"
                value={resourceType}
                onChange={(e) => setResourceType(e.target.value)}
              >
                <option value="">Any indexed resource</option>
                <option value="Observation">Observation (Lab / Vital)</option>
                <option value="Condition">Condition (Problem List)</option>
                <option value="MedicationRequest">MedicationRequest</option>
                <option value="Immunization">Immunization</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">Code System</span>
              <select
                className="input input-sm"
                value={codeSystem}
                onChange={(e) => setCodeSystem(e.target.value)}
              >
                <option value="">Any code system</option>
                <option value="http://loinc.org">LOINC (http://loinc.org)</option>
                <option value="http://snomed.info/sct">SNOMED CT (http://snomed.info/sct)</option>
                <option value="http://hl7.org/fhir/sid/icd-10-cm">ICD-10-CM</option>
                <option value="http://www.nlm.nih.gov/research/umls/rxnorm">RxNorm</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">Code Value *</span>
              <input
                type="text"
                className="input input-sm mono"
                value={codeValue}
                onChange={(e) => setCodeValue(e.target.value)}
                placeholder="4548-4 / I50.22 / 44054006"
                required
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Numeric Comparator</span>
              <select
                className="input input-sm"
                value={comparator}
                onChange={(e) => setComparator(e.target.value as CohortComparator | "")}
              >
                <option value="">Code presence only</option>
                <option value="gt">Gt (&gt;)</option>
                <option value="gte">Gte (≥)</option>
                <option value="lt">Lt (&lt;)</option>
                <option value="lte">Lte (≤)</option>
                <option value="eq">Eq (=)</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">Canonical Threshold</span>
              <input
                type="number"
                step="any"
                className="input input-sm"
                value={thresholdText}
                onChange={(e) => setThresholdText(e.target.value)}
                placeholder={comparator ? "e.g. 6.5" : "Select comparator"}
                disabled={!comparator}
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Resource Status</span>
              <select
                className="input input-sm"
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
              >
                <option value="">Any status</option>
                <option value="final">final</option>
                <option value="active">active</option>
                <option value="completed">completed</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">
                <span>Lookback Days</span>
                <span className="v10-hint">Optional</span>
              </span>
              <input
                type="number"
                min={1}
                step={1}
                className="input input-sm"
                value={lookbackDaysText}
                onChange={(e) => setLookbackDaysText(e.target.value)}
                placeholder="All history (e.g. 365)"
              />
            </label>

            <label className="v10-check-row v10-span-full">
              <input
                type="checkbox"
                checked={requireActiveGrant}
                onChange={(e) => setRequireActiveGrant(e.target.checked)}
              />
              <span>
                <strong>Require active patient consent grant</strong> — filters results through
                each patient&apos;s active authorization snapshot and reports withheld records only
                as a coarse k-anonymity bucket (<code>0</code>, <code>&lt;11</code>,{" "}
                <code>&gt;=11</code>).
              </span>
            </label>
          </div>

          <div className="v10-form-actions">
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={running || !canRunCohort}
            >
              {running ? "Executing cohort query…" : "Run population query"}
            </button>
          </div>
        </form>

        {sensitiveBlockedMsg && (
          <div className="notice notice-watch" role="alert">
            <div className="v10-notice-body">
              <strong>
                Sensitive Cohort Query Blocked (HTTP 422 · sensitive_code_cohort_unsupported)
              </strong>
              <span>{sensitiveBlockedMsg}</span>
              <span className="v10-hint">
                42 CFR Part 2 SUD (ICD-10 F10–F16, F18–F19, RxNorm 1819 Buprenorphine), HIV/STI,
                GINA genetic (BRCA, CYP2C19), behavioral, and reproductive records never enter{" "}
                <code>fhir_search_index</code>; zero patient counts are returned.
              </span>
            </div>
          </div>
        )}

        {queryErr && (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{queryErr}</div>
          </div>
        )}

        {result && (
          <div className="v10-stack-sm">
            <div className="v10-head">
              <div className="v10-chip-row">
                <span className="status status-ok">
                  {result.total_matched} matched patient{result.total_matched === 1 ? "" : "s"}
                </span>
                <span className="tag tag-mono">Engine: {result.db_engine}</span>
                <span className="tag tag-mono">Facility: {result.facility_id}</span>
                <span className="tag">Purpose: {result.purpose_of_use}</span>
                {result.withheld_bucket != null && (
                  <span className="tag tag-mono">
                    Withheld bucket: {result.withheld_bucket}
                  </span>
                )}
              </div>
              <span className="tag tag-mono">Audit: {shortHash(result.audit_id, 14)}</span>
            </div>

            {result.matches.length === 0 ? (
              <p className="v10-empty">
                Zero general-sensitivity records in facility <code>{result.facility_id}</code>{" "}
                matched this predicate.
              </p>
            ) : (
              <div className="v10-table-wrap">
                <table className="v10-table">
                  <thead>
                    <tr>
                      <th>Patient</th>
                      <th>Matched Resource</th>
                      <th>Code</th>
                      <th className="v10-col-num">Latest Canonical Value</th>
                      <th>Recorded (Day-Truncated)</th>
                      <th>Chart</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.matches.map((m) => (
                      <tr key={`${m.patient_id}-${m.matched_resource_type}-${m.matched_resource_id}`}>
                        <td>
                          <div className="v10-cell-primary">{m.display_name}</div>
                          <div className="v10-cell-secondary">
                            <span className="mono">{m.patient_id}</span>
                            {m.age_years != null ? ` · ${Math.floor(m.age_years)}y` : ""}
                            {m.biological_sex ? ` · ${m.biological_sex}` : ""}
                          </div>
                        </td>
                        <td>
                          <span className="tag tag-mono">
                            {m.matched_resource_type}/{m.matched_resource_id}
                          </span>
                        </td>
                        <td className="mono">{m.code_value}</td>
                        <td className="v10-col-num">
                          {m.latest_numeric_val != null ? (
                            <strong>
                              {Number(m.latest_numeric_val.toFixed(2))} {m.unit ?? ""}
                            </strong>
                          ) : (
                            <span className="muted">Present</span>
                          )}
                        </td>
                        <td className="mono">{m.recorded_at}</td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            onClick={() => onOpenPatientChart(m.patient_id)}
                          >
                            Open chart
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}
      </section>
    </div>
  );
}

// ============================================================================
// Frozen Export #5: DemographicsAndCoveragePanel (§5.1 + §2.1.B)
// ============================================================================

export function DemographicsAndCoveragePanel(props: {
  actor?: V10ActorContext;
  patientId: string;
  chart: CompiledChart;
  readOnly?: boolean;
  onChartUpdated: (updatedChart?: CompiledChart) => void;
  onCiteClick?: (ref: string) => void;
}): JSX.Element {
  const { actor, patientId, chart, readOnly = false, onChartUpdated, onCiteClick } = props;

  const canEditDemographics = !readOnly && hasActorPerm(actor, "edit_demographics");
  const canAddCoverage =
    !readOnly &&
    (hasActorPerm(actor, "edit_demographics") || hasActorPerm(actor, "manage_billing"));
  const canAddFamilyHistory = !readOnly && hasActorPerm(actor, "view_clinical_chart");
  const canFetchCoverages = Boolean(actor?.clinicianJwt) && hasActorPerm(actor, "view_demographics");

  const demo = chart.demographics;
  const smoking = chart.smoking_status;
  const familyHistory = chart.family_history ?? [];

  // Demographics edit state
  const [editingDemo, setEditingDemo] = useState(false);
  const [prefLang, setPrefLang] = useState(demo?.preferred_language ?? "");
  const [raceText, setRaceText] = useState(demo?.race_text ?? "");
  const [ethnicityText, setEthnicityText] = useState(demo?.ethnicity_text ?? "");
  const [phone, setPhone] = useState(demo?.phone ?? "");
  const [email, setEmail] = useState(demo?.email ?? "");
  const [addressLine, setAddressLine] = useState(demo?.address_line ?? "");
  const [city, setCity] = useState(demo?.city ?? "");
  const [stateCode, setStateCode] = useState(demo?.state ?? "");
  const [postalCode, setPostalCode] = useState(demo?.postal_code ?? "");
  const [codeStatus, setCodeStatus] = useState(chart.safety_banner.code_status || "Full code");
  const [smokingSnomed, setSmokingSnomed] = useState(smoking?.snomed_code ?? "");
  const [savingDemo, setSavingDemo] = useState(false);
  const [staleConflict412, setStaleConflict412] = useState(false);
  const [demoNotice, setDemoNotice] = useState<{
    tone: "ok" | "critical";
    text: string;
  } | null>(null);

  useEffect(() => {
    setPrefLang(demo?.preferred_language ?? "");
    setRaceText(demo?.race_text ?? "");
    setEthnicityText(demo?.ethnicity_text ?? "");
    setPhone(demo?.phone ?? "");
    setEmail(demo?.email ?? "");
    setAddressLine(demo?.address_line ?? "");
    setCity(demo?.city ?? "");
    setStateCode(demo?.state ?? "");
    setPostalCode(demo?.postal_code ?? "");
    setCodeStatus(chart.safety_banner.code_status || "Full code");
    setSmokingSnomed(smoking?.snomed_code ?? "");
    setStaleConflict412(false);
  }, [
    patientId,
    demo?.patient_version_id,
    demo?.preferred_language,
    demo?.race_text,
    demo?.ethnicity_text,
    demo?.phone,
    demo?.email,
    demo?.address_line,
    demo?.city,
    demo?.state,
    demo?.postal_code,
    chart.safety_banner.code_status,
    smoking?.snomed_code,
  ]);

  // Coverages state
  const [coverages, setCoverages] = useState<CoverageRecord[]>([]);
  const [loadingCov, setLoadingCov] = useState(false);
  const [covErr, setCovErr] = useState<string | null>(null);
  const [showAddCov, setShowAddCov] = useState(false);
  const [covPriority, setCovPriority] = useState<number>(2);
  const [covPayerId, setCovPayerId] = useState("BCBSMA");
  const [covPayerName, setCovPayerName] = useState("Blue Cross Blue Shield of MA");
  const [covPlanName, setCovPlanName] = useState("Supplemental PPO");
  const [covMemberId, setCovMemberId] = useState("");
  const [covGroupNum, setCovGroupNum] = useState("");
  const [covSubName, setCovSubName] = useState(chart.safety_banner.patient_name || "");
  const [covSubRel, setCovSubRel] = useState<SubscriberRelationship>("self");
  const [covCopayDollars, setCovCopayDollars] = useState("20.00");
  const [savingCov, setSavingCov] = useState(false);

  const loadCoverages = useCallback(
    async (signal?: AbortSignal) => {
      if (!canFetchCoverages || !actor?.clinicianJwt) {
        setCoverages([]);
        return;
      }
      setLoadingCov(true);
      setCovErr(null);
      try {
        const list = await api.listCoverages(
          patientId,
          actor.clinicianJwt,
          actor.facilityId,
          signal
        );
        if (signal?.aborted) return;
        const sorted = [...list].sort((a, b) => a.priority_order - b.priority_order);
        setCoverages(sorted);
        setCovPriority(sorted.length === 0 ? 1 : 2);
      } catch (err) {
        if (!signal?.aborted) setCovErr(parseErrorDetail(err).message);
      } finally {
        if (!signal?.aborted) setLoadingCov(false);
      }
    },
    [actor?.clinicianJwt, actor?.facilityId, canFetchCoverages, patientId]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadCoverages(controller.signal);
    return () => controller.abort();
  }, [loadCoverages]);

  // Family Member History state
  const [showAddFmh, setShowAddFmh] = useState(false);
  const [fmhRelCode, setFmhRelCode] = useState("MTH");
  const [fmhCondition, setFmhCondition] = useState("");
  const [fmhSnomed, setFmhSnomed] = useState("");
  const [fmhOnsetAge, setFmhOnsetAge] = useState("");
  const [fmhDeceased, setFmhDeceased] = useState(false);
  const [savingFmh, setSavingFmh] = useState(false);
  const [fmhErr, setFmhErr] = useState<string | null>(null);

  const draftIsGenetic = isGeneticFamilyMarker(fmhCondition, fmhSnomed);

  async function handleSaveDemographics(e: FormEvent) {
    e.preventDefault();
    if (!actor || !canEditDemographics) return;
    setSavingDemo(true);
    setStaleConflict412(false);
    setDemoNotice(null);
    const expectedVersion = demo?.patient_version_id || "1";
    try {
      const res = await api.patchDemographics(
        patientId,
        {
          expected_version_id: expectedVersion,
          preferred_language: prefLang.trim() || null,
          race_text: raceText.trim() || null,
          ethnicity_text: ethnicityText.trim() || null,
          phone: phone.trim() || null,
          email: email.trim() || null,
          address_line: addressLine.trim() || null,
          city: city.trim() || null,
          state: stateCode.trim() || null,
          postal_code: postalCode.trim() || null,
          code_status: codeStatus.trim() || null,
          smoking_snomed_code: (smokingSnomed.trim() as SmokingSnomedCode) || null,
        },
        actor.clinicianJwt,
        actor.facilityId,
        expectedVersion
      );
      setEditingDemo(false);
      setDemoNotice({
        tone: "ok",
        text: `Saved USCDI demographics (Patient version bumped to v${res.version_id} · audit ${shortHash(res.audit_id, 12)}).`,
      });
      onChartUpdated(res.chart ?? undefined);
    } catch (err) {
      const detail = parseErrorDetail(err);
      if (detail.status === 412) {
        setStaleConflict412(true);
      } else {
        setDemoNotice({ tone: "critical", text: detail.message });
      }
    } finally {
      setSavingDemo(false);
    }
  }

  async function handleAddCoverage(e: FormEvent) {
    e.preventDefault();
    if (!actor || !canAddCoverage) return;
    setCovErr(null);
    if (!covPayerId.trim() || !covPayerName.trim() || !covPlanName.trim() || !covMemberId.trim()) {
      setCovErr("Payer ID, Payer Name, Plan Name, and Member ID are required.");
      return;
    }
    const subName = covSubName.trim() || chart.safety_banner.patient_name;
    const parsedCopay = covCopayDollars.trim() ? Number(covCopayDollars) : NaN;
    const copayCents =
      Number.isFinite(parsedCopay) && parsedCopay >= 0 ? Math.round(parsedCopay * 100) : null;

    setSavingCov(true);
    try {
      await api.addCoverage(
        patientId,
        {
          priority_order: covPriority,
          payer_id: covPayerId.trim(),
          payer_name: covPayerName.trim(),
          plan_name: covPlanName.trim(),
          member_id: covMemberId.trim(),
          group_number: covGroupNum.trim() || null,
          subscriber_name: subName,
          subscriber_relationship: covSubRel,
          copay_cents: copayCents,
        },
        actor.clinicianJwt,
        actor.facilityId
      );
      setCovMemberId("");
      setCovGroupNum("");
      setShowAddCov(false);
      await loadCoverages();
    } catch (err) {
      setCovErr(parseErrorDetail(err).message);
    } finally {
      setSavingCov(false);
    }
  }

  async function handleAddFamilyHistory(e: FormEvent) {
    e.preventDefault();
    if (!actor || !canAddFamilyHistory) return;
    setFmhErr(null);
    if (!fmhCondition.trim()) {
      setFmhErr("Condition description is required.");
      return;
    }
    const relObj = FAMILY_RELATIONSHIP_OPTIONS.find((r) => r.code === fmhRelCode) ?? {
      code: fmhRelCode,
      display: fmhRelCode,
    };
    let onsetAge: number | null = null;
    if (fmhOnsetAge.trim()) {
      const parsed = Number(fmhOnsetAge);
      if (!Number.isInteger(parsed) || parsed < 0 || parsed > 130) {
        setFmhErr("Onset age must be an integer between 0 and 130.");
        return;
      }
      onsetAge = parsed;
    }

    setSavingFmh(true);
    try {
      const res = await api.addFamilyHistory(
        patientId,
        {
          relationship_code: relObj.code,
          relationship_display: relObj.display,
          condition_display: fmhCondition.trim(),
          snomed_code: fmhSnomed.trim() || null,
          onset_age_years: onsetAge,
          deceased: fmhDeceased,
        },
        actor.clinicianJwt,
        actor.facilityId
      );
      setFmhCondition("");
      setFmhSnomed("");
      setFmhOnsetAge("");
      setFmhDeceased(false);
      setShowAddFmh(false);
      onChartUpdated(res.chart);
    } catch (err) {
      setFmhErr(parseErrorDetail(err).message);
    } finally {
      setSavingFmh(false);
    }
  }

  return (
    <div className="v10-suite">
      {/* 1. USCDI v3 Demographics & Smoking Status */}
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">USCDI v3 Patient Identity &amp; Social History</span>
            <h3 className="v10-title">Demographics &amp; Smoking Status (LOINC 72166-2)</h3>
          </div>
          <div className="v10-toolbar">
            <span className="tag tag-mono">
              Patient v{demo?.patient_version_id || "1"}
            </span>
            {demo?.mrn && <span className="tag tag-mono">{demo.mrn}</span>}
            {canEditDemographics && (
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => {
                  setEditingDemo((v) => !v);
                  setStaleConflict412(false);
                  setDemoNotice(null);
                }}
              >
                {editingDemo ? "Cancel edit" : "Edit demographics"}
              </button>
            )}
          </div>
        </div>

        {staleConflict412 && (
          <div className="notice notice-watch" role="alert">
            <div className="v10-notice-body">
              <strong>Optimistic Concurrency Conflict (HTTP 412 Precondition Failed):</strong>{" "}
              Patient resource version <code>v{demo?.patient_version_id || "1"}</code> is stale
              because another clinician or intake session modified demographics.
              <div className="v10-toolbar" style={{ marginTop: 6 }}>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => {
                    setStaleConflict412(false);
                    setEditingDemo(false);
                    onChartUpdated(undefined);
                  }}
                >
                  Reload latest chart version
                </button>
              </div>
            </div>
          </div>
        )}

        {demoNotice && (
          <div className={`notice notice-${demoNotice.tone}`}>
            <div className="v10-notice-body">{demoNotice.text}</div>
          </div>
        )}

        {!editingDemo ? (
          <div className="v10-kv-grid">
            <div className="v10-kv-item">
              <span className="v10-kv-dt">Full Name</span>
              <p className="v10-kv-dd">{chart.safety_banner.patient_name}</p>
            </div>
            <div className="v10-kv-item">
              <span className="v10-kv-dt">Birth Date &amp; Sex</span>
              <p className="v10-kv-dd">
                {chart.safety_banner.birth_date || "—"} ·{" "}
                {chart.safety_banner.biological_sex || "unspecified"}
              </p>
            </div>
            <div className="v10-kv-item">
              <span className="v10-kv-dt">Code Status</span>
              <p className="v10-kv-dd">{chart.safety_banner.code_status}</p>
            </div>
            <div className="v10-kv-item">
              <span className="v10-kv-dt">Preferred Language</span>
              <p className="v10-kv-dd">{demo?.preferred_language || "Not recorded"}</p>
            </div>
            <div className="v10-kv-item">
              <span className="v10-kv-dt">USCDI Race / Ethnicity</span>
              <p className="v10-kv-dd">
                {[demo?.race_text, demo?.ethnicity_text].filter(Boolean).join(" · ") ||
                  "Not recorded"}
              </p>
            </div>
            <div className="v10-kv-item">
              <span className="v10-kv-dt">Telecom (Phone / Email)</span>
              <p className="v10-kv-dd">
                {[demo?.phone, demo?.email].filter(Boolean).join(" · ") || "Not recorded"}
              </p>
            </div>
            <div className="v10-kv-item">
              <span className="v10-kv-dt">Residential Address</span>
              <p className="v10-kv-dd">
                {[demo?.address_line, demo?.city, demo?.state, demo?.postal_code]
                  .filter(Boolean)
                  .join(", ") || "Not recorded"}
              </p>
            </div>
            <div className="v10-kv-item v10-span-full">
              <span className="v10-kv-dt">Smoking Status (LOINC 72166-2 · US Core)</span>
              <div className="v10-kv-dd">
                {smoking ? (
                  <div className="v10-chip-row">
                    <strong>{smoking.display}</strong>
                    <span className="tag tag-mono">SNOMED {smoking.snomed_code}</span>
                    <span className="muted">Recorded {formatDateTime(smoking.recorded_at)}</span>
                    {onCiteClick && (
                      <button
                        type="button"
                        className="cite-chip"
                        onClick={() =>
                          onCiteClick(
                            `${smoking.provenance.resource_type}/${smoking.provenance.resource_id}`
                          )
                        }
                      >
                        {smoking.provenance.resource_type}/{smoking.provenance.resource_id}
                      </button>
                    )}
                  </div>
                ) : (
                  <span className="muted">No LOINC 72166-2 smoking assessment recorded</span>
                )}
              </div>
            </div>
          </div>
        ) : (
          <form className="v10-subcard v10-form" onSubmit={handleSaveDemographics}>
            <div className="v10-head">
              <span className="eyebrow">
                Version-Guarded PATCH (If-Match: v{demo?.patient_version_id || "1"})
              </span>
            </div>
            <div className="v10-form-grid-3">
              <label className="v10-field">
                <span className="v10-label">Preferred Language</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={prefLang}
                  onChange={(e) => setPrefLang(e.target.value)}
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">USCDI Race</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={raceText}
                  onChange={(e) => setRaceText(e.target.value)}
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">USCDI Ethnicity</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={ethnicityText}
                  onChange={(e) => setEthnicityText(e.target.value)}
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Phone</span>
                <input
                  type="tel"
                  className="input input-sm"
                  value={phone}
                  onChange={(e) => setPhone(e.target.value)}
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Email</span>
                <input
                  type="email"
                  className="input input-sm"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Code Status</span>
                <select
                  className="input input-sm"
                  value={codeStatus}
                  onChange={(e) => setCodeStatus(e.target.value)}
                >
                  <option value="Full code">Full code</option>
                  <option value="DNR / DNI">DNR / DNI</option>
                  <option value="DNR only">DNR only</option>
                  <option value="Comfort measures">Comfort measures</option>
                </select>
              </label>

              <label className="v10-field v10-span-full">
                <span className="v10-label">Street Address</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={addressLine}
                  onChange={(e) => setAddressLine(e.target.value)}
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">City</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={city}
                  onChange={(e) => setCity(e.target.value)}
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">State</span>
                <input
                  type="text"
                  className="input input-sm"
                  maxLength={2}
                  value={stateCode}
                  onChange={(e) => setStateCode(e.target.value)}
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Postal Code</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={postalCode}
                  onChange={(e) => setPostalCode(e.target.value)}
                />
              </label>

              <label className="v10-field v10-span-full">
                <span className="v10-label">Smoking Status (LOINC 72166-2 · US Core SNOMED)</span>
                <select
                  className="input input-sm"
                  value={smokingSnomed}
                  onChange={(e) => setSmokingSnomed(e.target.value)}
                >
                  <option value="">Keep unchanged / none</option>
                  {US_CORE_SMOKING_SNOMED_OPTIONS.map((opt) => (
                    <option key={opt.code} value={opt.code}>
                      {opt.display}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <div className="v10-form-actions">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setEditingDemo(false)}
                disabled={savingDemo}
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-primary btn-sm" disabled={savingDemo}>
                {savingDemo ? "Saving PATCH…" : "Save demographics"}
              </button>
            </div>
          </form>
        )}
      </section>

      {/* 2. Primary / Secondary Insurance Coverage */}
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">Encrypted Vault Coverage · X12 837P Loop 2000B / 2000C</span>
            <h3 className="v10-title">Insurance Coverage</h3>
          </div>
          {canAddCoverage && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setShowAddCov((v) => !v)}
            >
              {showAddCov ? "Cancel" : "+ Add coverage"}
            </button>
          )}
        </div>

        {covErr && (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{covErr}</div>
          </div>
        )}

        {showAddCov && canAddCoverage && (
          <form className="v10-subcard v10-form" onSubmit={handleAddCoverage}>
            <div className="v10-form-grid-3">
              <label className="v10-field">
                <span className="v10-label">Priority Order</span>
                <select
                  className="input input-sm"
                  value={covPriority}
                  onChange={(e) => setCovPriority(Number(e.target.value))}
                >
                  <option value={1}>1 — Primary Coverage</option>
                  <option value={2}>2 — Secondary Coverage</option>
                </select>
              </label>

              <label className="v10-field">
                <span className="v10-label">Payer EDI ID *</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={covPayerId}
                  onChange={(e) => setCovPayerId(e.target.value)}
                  placeholder="BCBSMA / AETNA / UHC01"
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Payer Name *</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={covPayerName}
                  onChange={(e) => setCovPayerName(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Plan Name *</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={covPlanName}
                  onChange={(e) => setCovPlanName(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Member ID *</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={covMemberId}
                  onChange={(e) => setCovMemberId(e.target.value)}
                  placeholder="ASCII alphanumeric/hyphen"
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Group Number</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={covGroupNum}
                  onChange={(e) => setCovGroupNum(e.target.value)}
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Subscriber Name *</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={covSubName}
                  onChange={(e) => setCovSubName(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Relationship</span>
                <select
                  className="input input-sm"
                  value={covSubRel}
                  onChange={(e) => setCovSubRel(e.target.value as SubscriberRelationship)}
                >
                  <option value="self">Self (18)</option>
                  <option value="spouse">Spouse (01)</option>
                  <option value="child">Child (19)</option>
                  <option value="other">Other (G8)</option>
                </select>
              </label>

              <label className="v10-field">
                <span className="v10-label">Copay (USD)</span>
                <input
                  type="number"
                  min={0}
                  step="0.01"
                  className="input input-sm"
                  value={covCopayDollars}
                  onChange={(e) => setCovCopayDollars(e.target.value)}
                />
              </label>
            </div>

            <div className="v10-form-actions">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowAddCov(false)}
                disabled={savingCov}
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-primary btn-sm" disabled={savingCov}>
                {savingCov ? "Saving coverage…" : "Save coverage"}
              </button>
            </div>
          </form>
        )}

        {!canFetchCoverages ? (
          <p className="v10-empty">
            Subscriber billing coverages are omitted in unauthenticated / read-only share mode.
          </p>
        ) : loadingCov ? (
          <p className="v10-empty">Loading patient coverages…</p>
        ) : coverages.length === 0 ? (
          <p className="v10-empty">No active insurance coverage on file.</p>
        ) : (
          <div className="v10-table-wrap">
            <table className="v10-table">
              <thead>
                <tr>
                  <th>Priority</th>
                  <th>Payer &amp; Plan</th>
                  <th>Member &amp; Group</th>
                  <th>Subscriber</th>
                  <th className="v10-col-num">Copay</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {coverages.map((c) => (
                  <tr key={c.coverage_id}>
                    <td>
                      <span className="tag">
                        {c.priority_order === 1
                          ? "Primary (1)"
                          : c.priority_order === 2
                            ? "Secondary (2)"
                            : `Order ${c.priority_order}`}
                      </span>
                    </td>
                    <td>
                      <div className="v10-cell-primary">{c.payer_name}</div>
                      <div className="v10-cell-secondary">
                        {c.plan_name} · <span className="mono">{c.payer_id}</span>
                      </div>
                    </td>
                    <td className="mono">
                      <div>{c.member_id}</div>
                      {c.group_number && <div className="muted">Grp: {c.group_number}</div>}
                    </td>
                    <td>
                      <div>{c.subscriber_name}</div>
                      <div className="v10-cell-secondary">Rel: {c.subscriber_relationship}</div>
                    </td>
                    <td className="v10-col-num">{formatCents(c.copay_cents)}</td>
                    <td>
                      <span
                        className={`status ${c.status === "active" ? "status-ok" : "status-indeterminate"}`}
                      >
                        {c.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 3. Family Member Health History (GINA Genetic Privacy Aware) */}
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">FHIR FamilyMemberHistory · GINA Genetic Sensitivity</span>
            <h3 className="v10-title">Family Health History</h3>
            <p className="v10-desc">
              Hereditary and germline genetic markers (e.g. BRCA1/2) are automatically tagged{" "}
              <code>SensitivityTag::Genetic</code> under GINA and excluded from{" "}
              <code>fhir_search_index</code> and unconsented shares.
            </p>
          </div>
          {canAddFamilyHistory && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setShowAddFmh((v) => !v)}
            >
              {showAddFmh ? "Cancel" : "+ Add family history"}
            </button>
          )}
        </div>

        {fmhErr && (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{fmhErr}</div>
          </div>
        )}

        {showAddFmh && canAddFamilyHistory && (
          <form className="v10-subcard v10-form" onSubmit={handleAddFamilyHistory}>
            <div className="v10-chip-row">
              <button
                type="button"
                className="pill"
                onClick={() => {
                  setFmhRelCode("MTH");
                  setFmhCondition("BRCA1 gene mutation positive (hereditary breast/ovarian risk)");
                  setFmhSnomed("412734009");
                  setFmhOnsetAge("44");
                }}
              >
                Preset: Mother — BRCA1 carrier (412734009)
              </button>
              <button
                type="button"
                className="pill"
                onClick={() => {
                  setFmhRelCode("FTH");
                  setFmhCondition("Premature coronary artery disease");
                  setFmhSnomed("53741008");
                  setFmhOnsetAge("51");
                }}
              >
                Preset: Father — Premature CAD (53741008)
              </button>
              <button
                type="button"
                className="pill"
                onClick={() => {
                  setFmhRelCode("SIS");
                  setFmhCondition("Type 2 diabetes mellitus");
                  setFmhSnomed("44054006");
                  setFmhOnsetAge("48");
                }}
              >
                Preset: Sister — Type 2 Diabetes
              </button>
            </div>

            {draftIsGenetic && (
              <div className="notice notice-info">
                <div className="v10-notice-body">
                  <strong>GINA Genetic Privacy Tag Detected:</strong> This entry will be classified{" "}
                  <code>SensitivityTag::Genetic</code>, omitted from the derived SQL search index,
                  and withheld from external MCP/share sessions unless genetic disclosure is
                  explicitly authorized.
                </div>
              </div>
            )}

            <div className="v10-form-grid-4">
              <label className="v10-field">
                <span className="v10-label">Relationship</span>
                <select
                  className="input input-sm"
                  value={fmhRelCode}
                  onChange={(e) => setFmhRelCode(e.target.value)}
                >
                  {FAMILY_RELATIONSHIP_OPTIONS.map((r) => (
                    <option key={r.code} value={r.code}>
                      {r.display} ({r.code})
                    </option>
                  ))}
                </select>
              </label>

              <label className="v10-field">
                <span className="v10-label">SNOMED CT Code</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={fmhSnomed}
                  onChange={(e) => setFmhSnomed(e.target.value)}
                  placeholder="e.g. 412734009"
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Onset Age (years)</span>
                <input
                  type="number"
                  min={0}
                  max={130}
                  className="input input-sm"
                  value={fmhOnsetAge}
                  onChange={(e) => setFmhOnsetAge(e.target.value)}
                  placeholder="Optional"
                />
              </label>

              <label className="v10-check-row" style={{ alignSelf: "end", paddingBottom: 6 }}>
                <input
                  type="checkbox"
                  checked={fmhDeceased}
                  onChange={(e) => setFmhDeceased(e.target.checked)}
                />
                <span>Relative deceased</span>
              </label>

              <label className="v10-field v10-span-full">
                <span className="v10-label">Condition / Hereditary Finding *</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={fmhCondition}
                  onChange={(e) => setFmhCondition(e.target.value)}
                  placeholder="e.g. BRCA1 mutation carrier / Premature myocardial infarction"
                  required
                />
              </label>
            </div>

            <div className="v10-form-actions">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowAddFmh(false)}
                disabled={savingFmh}
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-primary btn-sm" disabled={savingFmh}>
                {savingFmh ? "Recording…" : "Save family history"}
              </button>
            </div>
          </form>
        )}

        {familyHistory.length === 0 ? (
          <p className="v10-empty">No structured family health history entries recorded.</p>
        ) : (
          <div className="v10-table-wrap">
            <table className="v10-table">
              <thead>
                <tr>
                  <th>Relative</th>
                  <th>Condition &amp; Sensitivity</th>
                  <th>Onset / Vital</th>
                  <th>Provenance</th>
                </tr>
              </thead>
              <tbody>
                {familyHistory.map((item) => {
                  const genetic = isGeneticFamilyMarker(item.condition_display, item.snomed_code);
                  const ref = `${item.provenance.resource_type}/${item.provenance.resource_id}`;
                  return (
                    <tr key={item.id}>
                      <td>
                        <div className="v10-cell-primary">{item.relationship_display}</div>
                        <div className="v10-cell-secondary mono">{item.relationship_code}</div>
                      </td>
                      <td>
                        <div className="v10-cell-primary">
                          <span>{item.condition_display}</span>
                          {genetic && <span className="tag">GINA Genetic Alert</span>}
                        </div>
                        {item.snomed_code && (
                          <div className="v10-cell-secondary mono">
                            SNOMED {item.snomed_code}
                          </div>
                        )}
                      </td>
                      <td>
                        {item.onset_age_years != null ? `Onset ${item.onset_age_years}y` : "—"}
                        {item.deceased ? " · Deceased" : ""}
                      </td>
                      <td>
                        {onCiteClick ? (
                          <button
                            type="button"
                            className="cite-chip"
                            onClick={() => onCiteClick(ref)}
                          >
                            {ref}
                          </button>
                        ) : (
                          <span className="mono">{ref}</span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

// ============================================================================
// Frozen Export #6: ExternalResultsEntryPanel (§5.1 + §3.3 + R2-P1-8)
// ============================================================================

export function ExternalResultsEntryPanel(props: {
  actor: V10ActorContext;
  patientId: string;
  onResultRecorded: (updatedChart: CompiledChart) => void;
}): JSX.Element {
  const { actor, patientId, onResultRecorded } = props;
  const canEnterResults = hasActorPerm(actor, "enter_external_results");

  const [sourceLab, setSourceLab] = useState("Quest Diagnostics");
  const [loincCode, setLoincCode] = useState(EXTERNAL_ANALYTE_PRESETS[0].loinc);
  const [display, setDisplay] = useState(EXTERNAL_ANALYTE_PRESETS[0].display);
  const [numericText, setNumericText] = useState("5.4");
  const [unit, setUnit] = useState(EXTERNAL_ANALYTE_PRESETS[0].canonicalUnit);
  const [valueText, setValueText] = useState("");
  const [clientInterp, setClientInterp] = useState<string>("N");
  const [effectiveLocal, setEffectiveLocal] = useState<string>(() =>
    toLocalDateTimeInputValue(new Date())
  );
  const [notes, setNotes] = useState("");

  const [submitting, setSubmitting] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [lastOutcome, setLastOutcome] = useState<{
    submittedValue?: number | null;
    submittedUnit?: string | null;
    submittedInterp?: string | null;
    response: ExternalResultResponse;
  } | null>(null);

  const activePreset = useMemo(
    () => EXTERNAL_ANALYTE_PRESETS.find((p) => p.loinc === loincCode.trim()),
    [loincCode]
  );

  function selectAnalytePreset(p: ExternalAnalytePreset) {
    setLoincCode(p.loinc);
    setDisplay(p.display);
    setUnit(p.canonicalUnit);
    setErrMsg(null);
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setErrMsg(null);

    if (!canEnterResults) {
      setErrMsg("Role lacks enter_external_results permission.");
      return;
    }
    if (!loincCode.trim() || !display.trim() || !sourceLab.trim()) {
      setErrMsg("Source laboratory, LOINC code, and analyte display name are required.");
      return;
    }

    const hasNumeric = numericText.trim() !== "";
    const parsedNum = hasNumeric ? Number(numericText) : null;
    if (hasNumeric && (parsedNum == null || !Number.isFinite(parsedNum))) {
      setErrMsg("Numeric result value must be a valid finite number.");
      return;
    }
    if (!hasNumeric && !valueText.trim()) {
      setErrMsg("Provide either a numeric result value or a qualitative text result.");
      return;
    }
    if (hasNumeric && !unit.trim()) {
      setErrMsg("UCUM unit is required for numeric laboratory observations.");
      return;
    }

    const isoEffective = effectiveLocal.trim() ? localInputToIsoUtc(effectiveLocal) : null;
    if (effectiveLocal.trim() && !isoEffective) {
      setErrMsg("Effective collection timestamp is invalid.");
      return;
    }

    setSubmitting(true);
    try {
      const submittedInterp = clientInterp || null;
      const res = await api.recordExternalResult(
        patientId,
        {
          loinc_code: loincCode.trim(),
          display: display.trim(),
          value: parsedNum,
          unit: hasNumeric ? unit.trim() : null,
          value_text: valueText.trim() || null,
          source_lab: sourceLab.trim(),
          interpretation: submittedInterp,
          effective_time: isoEffective,
          notes: notes.trim() || null,
        },
        actor.clinicianJwt,
        actor.facilityId
      );
      setLastOutcome({
        submittedValue: parsedNum,
        submittedUnit: hasNumeric ? unit.trim() : null,
        submittedInterp,
        response: res,
      });
      setNotes("");
      onResultRecorded(res.chart);
    } catch (err) {
      setErrMsg(parseErrorDetail(err).message);
    } finally {
      setSubmitting(false);
    }
  }

  const escalatedFromNormal =
    lastOutcome != null &&
    (lastOutcome.submittedInterp === "N" || !lastOutcome.submittedInterp) &&
    (lastOutcome.response.severity === "critical" ||
      lastOutcome.response.severity === "abnormal");

  return (
    <div className="v10-suite">
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">
              Atomic Reference Lab Intake · UCUM Normalization &amp; In Basket Escalation
            </span>
            <h3 className="v10-title">Enter External Diagnostic Result</h3>
            <p className="v10-desc">
              Normalizes incoming Quest / LabCorp results to canonical UCUM analyte units and
              enforces server-escalate-only threshold safety (<code>max(client_flag, lexicon_bounds)</code>).
            </p>
          </div>
          <span className="tag tag-mono">Patient: {patientId}</span>
        </div>

        {!canEnterResults && (
          <div className="notice notice-watch">
            <div className="v10-notice-body">
              Role <code>{actor.role}</code> lacks <code>enter_external_results</code> permission.
            </div>
          </div>
        )}

        <div className="v10-stack-xs">
          <span className="v10-label">Bounded Lexicon Analyte Presets</span>
          <div className="v10-chip-row">
            {EXTERNAL_ANALYTE_PRESETS.map((p) => (
              <button
                key={p.loinc}
                type="button"
                className={`pill ${loincCode === p.loinc ? "active" : ""}`}
                onClick={() => selectAnalytePreset(p)}
              >
                {p.label} ({p.loinc} · {p.canonicalUnit})
              </button>
            ))}
          </div>
        </div>

        {lastOutcome && (
          <div
            className={`notice ${
              lastOutcome.response.severity === "critical"
                ? "notice-critical"
                : lastOutcome.response.severity === "abnormal"
                  ? "notice-watch"
                  : "notice-ok"
            }`}
            role="status"
          >
            <div className="v10-notice-body">
              <strong>
                {lastOutcome.response.severity === "critical"
                  ? "CRITICAL External Result Recorded & Routed to STAT In Basket"
                  : lastOutcome.response.severity === "abnormal"
                    ? "Abnormal External Result Recorded & Routed to In Basket"
                    : "External Result Recorded (Within Normal Reference Range)"}
              </strong>
              <span>
                Observation <code>{lastOutcome.response.observation_id}</code> committed (audit{" "}
                <code>{shortHash(lastOutcome.response.audit_id, 14)}</code>).
                {lastOutcome.response.normalized_value != null &&
                  lastOutcome.response.normalized_unit && (
                    <>
                      {" "}
                      Canonical UCUM value:{" "}
                      <strong>
                        {Number(lastOutcome.response.normalized_value.toFixed(3))}{" "}
                        {lastOutcome.response.normalized_unit}
                      </strong>
                      {lastOutcome.submittedUnit &&
                      lastOutcome.submittedUnit !== lastOutcome.response.normalized_unit
                        ? ` (normalized from ${lastOutcome.submittedValue} ${lastOutcome.submittedUnit})`
                        : ""}
                      .
                    </>
                  )}
              </span>
              {escalatedFromNormal && (
                <span>
                  <strong>Server Auto-Escalation Triggered:</strong> Client flag{" "}
                  <code>{lastOutcome.submittedInterp || "none"}</code> was automatically escalated
                  to <code>{lastOutcome.response.severity.toUpperCase()}</code> by ClinicalLexicon
                  physiological bounds (server never downgrades abnormal/critical labs).
                </span>
              )}
              {lastOutcome.response.inbasket_item_id && (
                <span>
                  Routed In Basket alert:{" "}
                  <code>{lastOutcome.response.inbasket_item_id}</code>
                </span>
              )}
            </div>
          </div>
        )}

        {errMsg && (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{errMsg}</div>
          </div>
        )}

        <form className="v10-subcard v10-form" onSubmit={handleSubmit}>
          <div className="v10-form-grid-3">
            <label className="v10-field">
              <span className="v10-label">Performing Reference Lab *</span>
              <select
                className="input input-sm"
                value={sourceLab}
                onChange={(e) => setSourceLab(e.target.value)}
              >
                <option value="Quest Diagnostics">Quest Diagnostics</option>
                <option value="LabCorp">LabCorp</option>
                <option value="Mayo Clinic Laboratories">Mayo Clinic Laboratories</option>
                <option value="ARUP Laboratories">ARUP Laboratories</option>
                <option value="External Hospital Lab">External Hospital Lab</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">LOINC Code *</span>
              <input
                type="text"
                className="input input-sm mono"
                value={loincCode}
                onChange={(e) => setLoincCode(e.target.value)}
                placeholder="2823-3"
                required
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Analyte Display *</span>
              <input
                type="text"
                className="input input-sm"
                value={display}
                onChange={(e) => setDisplay(e.target.value)}
                required
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Numeric Value</span>
              <input
                type="number"
                step="any"
                className="input input-sm"
                value={numericText}
                onChange={(e) => setNumericText(e.target.value)}
                placeholder="e.g. 6.8 or 169.7"
              />
            </label>

            <div className="v10-field">
              <label className="v10-label" htmlFor="v10-ext-ucum">
                <span>UCUM Unit</span>
                {activePreset && (
                  <span className="v10-hint">Canonical: {activePreset.canonicalUnit}</span>
                )}
              </label>
              <input
                id="v10-ext-ucum"
                type="text"
                className="input input-sm mono"
                value={unit}
                onChange={(e) => setUnit(e.target.value)}
                placeholder="mmol/L / mg/dL / umol/L"
              />
              {activePreset && activePreset.acceptedUnits.length > 1 && (
                <div className="v10-chip-row">
                  {activePreset.acceptedUnits.map((u) => (
                    <button
                      key={u}
                      type="button"
                      className={`pill ${unit === u ? "active" : ""}`}
                      onClick={() => setUnit(u)}
                    >
                      {u}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <label className="v10-field">
              <span className="v10-label">Collection / Effective Time</span>
              <input
                type="datetime-local"
                className="input input-sm"
                value={effectiveLocal}
                onChange={(e) => setEffectiveLocal(e.target.value)}
              />
              <span className="v10-hint">Timestamps &gt;5 min in future rejected (HTTP 400)</span>
            </label>

            <label className="v10-field">
              <span className="v10-label">Client Feed Flag</span>
              <select
                className="input input-sm"
                value={clientInterp}
                onChange={(e) => setClientInterp(e.target.value)}
              >
                <option value="">Auto-classify from bounds</option>
                <option value="N">N — Normal (escalated if out-of-bounds)</option>
                <option value="H">H — High (Abnormal)</option>
                <option value="L">L — Low (Abnormal)</option>
                <option value="HH">HH — Critical High</option>
                <option value="LL">LL — Critical Low</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">Qualitative Value (if non-numeric)</span>
              <input
                type="text"
                className="input input-sm"
                value={valueText}
                onChange={(e) => setValueText(e.target.value)}
                placeholder="Optional text result"
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Accession / Specimen Note</span>
              <input
                type="text"
                className="input input-sm"
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
                placeholder="e.g. Non-hemolyzed venous draw"
              />
            </label>
          </div>

          {activePreset && <p className="v10-hint">{activePreset.sampleNote}</p>}

          <div className="v10-form-actions">
            <button
              type="submit"
              className="btn btn-primary btn-sm"
              disabled={submitting || !canEnterResults}
            >
              {submitting ? "Recording & evaluating bounds…" : "Commit external result"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}

// ============================================================================
// Frozen Export #7: ChartHistoryAndAmendmentsPanel (§5.1 + §3.4)
// ============================================================================

export function ChartHistoryAndAmendmentsPanel(props: {
  actor?: V10ActorContext;
  patientJwt?: string;
  shareSession?: string;
  patientId: string;
  chart: CompiledChart;
  readOnly?: boolean;
}): JSX.Element {
  const { actor, patientJwt, shareSession, patientId, chart, readOnly = false } = props;

  const isPatientMode = Boolean(patientJwt) && !actor;
  const canClinicianAmend = !readOnly && hasActorPerm(actor, "amend_chart");
  const canClinicianReadInBasket = !readOnly && hasActorPerm(actor, "view_clinical_chart");
  const canPatientRequestAmend = !readOnly && isPatientMode;

  const [history, setHistory] = useState<PatientHistoryResponse | null>(null);
  const [inbasketRequests, setInbasketRequests] = useState<AmendmentRequestRecord[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadErr, setLoadErr] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<string>("ALL");

  // Clinician Amend Chart Form
  const [targetResource, setTargetResource] = useState<string>(`Patient/${patientId}`);
  const [customResourceType, setCustomResourceType] = useState<string>("Patient");
  const [customResourceId, setCustomResourceId] = useState<string>(patientId);
  const [amendStatus, setAmendStatus] = useState<AmendmentStatus>("appended");
  const [requestedBy, setRequestedBy] = useState<"clinician" | "patient">("clinician");
  const [amendReason, setAmendReason] = useState<string>("");
  const [addendumText, setAddendumText] = useState<string>("");
  const [denialReason, setDenialReason] = useState<string>("");
  const [submittingAmend, setSubmittingAmend] = useState<boolean>(false);
  const [amendNotice, setAmendNotice] = useState<{
    tone: "ok" | "critical";
    text: string;
  } | null>(null);

  // Clinician Review of Pending Patient Request
  const [reviewingReqId, setReviewingReqId] = useState<string | null>(null);
  const [reviewDenialReason, setReviewDenialReason] = useState<string>("");
  const [reviewAddendumText, setReviewAddendumText] = useState<string>("");

  // Patient §170.315(d)(4) Request Form
  const [patTarget, setPatTarget] = useState<string>(`Patient/${patientId}`);
  const [patReason, setPatReason] = useState<string>("");
  const [patRequestedText, setPatRequestedText] = useState<string>("");
  const [submittingPatReq, setSubmittingPatReq] = useState<boolean>(false);
  const [localSubmittedRequests, setLocalSubmittedRequests] = useState<AmendmentRequestRecord[]>(
    []
  );

  const loadHistory = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setLoadErr(null);
      try {
        const jwt = actor?.clinicianJwt ?? patientJwt;
        const hist = await api.getPatientHistory(
          patientId,
          jwt,
          shareSession,
          actor?.facilityId,
          signal
        );
        if (signal?.aborted) return;
        setHistory(hist);

        if (canClinicianReadInBasket && actor?.clinicianJwt) {
          const ib = await api
            .listInBasket(
              actor.clinicianJwt,
              { patientId, facilityId: actor.facilityId },
              actor.facilityId,
              signal
            )
            .catch(() => null);
          if (!signal?.aborted && ib) {
            const parsed = ib.items
              .map(parseAmendmentRequestFromInBasket)
              .filter((x): x is AmendmentRequestRecord => x !== null);
            setInbasketRequests(parsed);
          }
        } else if (isPatientMode && patientJwt) {
          const msgs = await api
            .listPatientMessages(patientId, patientJwt, signal)
            .catch(() => null);
          if (!signal?.aborted && msgs) {
            const parsed = msgs.messages
              .map(parseAmendmentRequestFromInBasket)
              .filter((x): x is AmendmentRequestRecord => x !== null);
            setInbasketRequests(parsed);
          }
        }
      } catch (err) {
        if (!signal?.aborted) setLoadErr(parseErrorDetail(err).message);
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [
      actor?.clinicianJwt,
      actor?.facilityId,
      canClinicianReadInBasket,
      isPatientMode,
      patientId,
      patientJwt,
      shareSession,
    ]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadHistory(controller.signal);
    return () => controller.abort();
  }, [loadHistory]);

  const targetOptions = useMemo(() => {
    const seen = new Set<string>();
    const list: { ref: string; label: string }[] = [];
    const pushOpt = (rtype: string, rid: string, desc: string) => {
      const ref = `${rtype}/${rid}`;
      if (seen.has(ref)) return;
      seen.add(ref);
      list.push({ ref, label: `${ref} — ${desc}` });
    };
    pushOpt("Patient", patientId, chart.safety_banner.patient_name);
    for (const enc of chart.encounters) {
      pushOpt("Encounter", enc.id, enc.reason || enc.class_display);
    }
    for (const doc of chart.documents) {
      pushOpt("DocumentReference", doc.id, doc.title);
    }
    for (const v of history?.resource_versions ?? []) {
      pushOpt(v.resource_type, v.resource_id, v.summary || `v${v.version_id}`);
    }
    return list;
  }, [chart.documents, chart.encounters, chart.safety_banner.patient_name, history?.resource_versions, patientId]);

  useEffect(() => {
    if (targetResource !== "CUSTOM") {
      const idx = targetResource.indexOf("/");
      if (idx > 0) {
        setCustomResourceType(targetResource.slice(0, idx));
        setCustomResourceId(targetResource.slice(idx + 1));
      }
    }
  }, [targetResource]);

  const mergedRequests = useMemo(() => {
    const byId = new Map<string, AmendmentRequestRecord>();
    for (const r of history?.amendment_requests ?? []) {
      byId.set(r.request_id, r);
    }
    for (const r of inbasketRequests) {
      if (!byId.has(r.request_id)) byId.set(r.request_id, r);
    }
    for (const r of localSubmittedRequests) {
      if (!byId.has(r.request_id)) byId.set(r.request_id, r);
    }
    return Array.from(byId.values()).sort((a, b) => b.created_at.localeCompare(a.created_at));
  }, [history?.amendment_requests, inbasketRequests, localSubmittedRequests]);

  const resourceTypes = useMemo(() => {
    const types = new Set<string>();
    for (const v of history?.resource_versions ?? []) {
      types.add(v.resource_type);
    }
    return ["ALL", ...Array.from(types).sort()];
  }, [history?.resource_versions]);

  const filteredVersions = useMemo(() => {
    const all = history?.resource_versions ?? [];
    if (typeFilter === "ALL") return all;
    return all.filter((v) => v.resource_type === typeFilter);
  }, [history?.resource_versions, typeFilter]);

  async function handleClinicianAmend(e: FormEvent) {
    e.preventDefault();
    if (!actor || !canClinicianAmend) return;
    setAmendNotice(null);

    const rType = customResourceType.trim();
    const rId = customResourceId.trim();
    if (!rType || !rId || !amendReason.trim() || !addendumText.trim()) {
      setAmendNotice({
        tone: "critical",
        text: "Target resource, clinical reason, and addendum text are required.",
      });
      return;
    }
    if (amendStatus === "denied" && !denialReason.trim()) {
      setAmendNotice({
        tone: "critical",
        text: "ONC §170.315(d)(4) requires a written denial rationale when denying an amendment.",
      });
      return;
    }

    setSubmittingAmend(true);
    try {
      const created = await api.createChartAmendment(
        patientId,
        {
          target_resource_type: rType,
          target_resource_id: rId,
          addendum_text: addendumText.trim(),
          reason: amendReason.trim(),
          requested_by: requestedBy,
          amendment_status: amendStatus,
          denial_reason: amendStatus === "denied" ? denialReason.trim() : null,
        },
        actor.clinicianJwt,
        actor.facilityId
      );
      setAmendReason("");
      setAddendumText("");
      setDenialReason("");
      setAmendNotice({
        tone: "ok",
        text: `Appended immutable amendment v${created.version_num} (entry HMAC ${shortHash(created.entry_hash, 14)}).`,
      });
      await loadHistory();
    } catch (err) {
      setAmendNotice({ tone: "critical", text: parseErrorDetail(err).message });
    } finally {
      setSubmittingAmend(false);
    }
  }

  async function handleReviewDecision(req: AmendmentRequestRecord, decision: "accepted" | "denied") {
    if (!actor || !canClinicianAmend) return;
    setAmendNotice(null);
    if (decision === "denied" && !reviewDenialReason.trim()) {
      setAmendNotice({
        tone: "critical",
        text: "Provide a denial rationale before denying a patient amendment request.",
      });
      return;
    }
    setSubmittingAmend(true);
    try {
      const text =
        reviewAddendumText.trim() ||
        (decision === "accepted"
          ? req.requested_text
          : `Patient amendment request reviewed and denied: ${reviewDenialReason.trim()}`);
      const created = await api.reviewAmendmentRequest(
        patientId,
        req.request_id,
        {
          target_resource_type: req.target_resource_type,
          target_resource_id: req.target_resource_id,
          decision,
          addendum_text: text,
          reason: req.reason || `ONC §170.315(d)(4) review of ${req.request_id}`,
          denial_reason: decision === "denied" ? reviewDenialReason.trim() : null,
        },
        actor.clinicianJwt,
        actor.facilityId
      );
      await api
        .actOnInBasketItem(
          req.request_id,
          {
            action: "resolve",
            note: `Amendment ${decision} (v${created.version_num})`,
          },
          actor.clinicianJwt,
          actor.facilityId
        )
        .catch(() => null);
      setReviewingReqId(null);
      setReviewDenialReason("");
      setReviewAddendumText("");
      setAmendNotice({
        tone: "ok",
        text: `Recorded ${decision} disposition as amendment v${created.version_num}.`,
      });
      await loadHistory();
    } catch (err) {
      setAmendNotice({ tone: "critical", text: parseErrorDetail(err).message });
    } finally {
      setSubmittingAmend(false);
    }
  }

  async function handlePatientRequestSubmit(e: FormEvent) {
    e.preventDefault();
    if (!patientJwt || !canPatientRequestAmend) return;
    setAmendNotice(null);

    const slash = patTarget.indexOf("/");
    const rType = slash > 0 ? patTarget.slice(0, slash) : "Patient";
    const rId = slash > 0 ? patTarget.slice(slash + 1) : patientId;
    if (!patReason.trim() || !patRequestedText.trim()) {
      setAmendNotice({
        tone: "critical",
        text: "Describe both the reason for the request and the requested correction/addendum.",
      });
      return;
    }

    setSubmittingPatReq(true);
    try {
      const rec = await api.requestPatientAmendment(
        patientId,
        {
          target_resource_type: rType,
          target_resource_id: rId,
          reason: patReason.trim(),
          requested_amendment_text: patRequestedText.trim(),
          addendum_text: patRequestedText.trim(),
        },
        patientJwt
      );
      setLocalSubmittedRequests((prev) => [rec, ...prev]);
      setPatReason("");
      setPatRequestedText("");
      setAmendNotice({
        tone: "ok",
        text: `Submitted ONC §170.315(d)(4) chart amendment request (${rec.request_id}) to your care team.`,
      });
    } catch (err) {
      setAmendNotice({ tone: "critical", text: parseErrorDetail(err).message });
    } finally {
      setSubmittingPatReq(false);
    }
  }

  return (
    <div className="v10-suite">
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">
              ONC §170.315(d)(4) Amendments · HKDF-Keyed HMAC-SHA256 Lineage
            </span>
            <h3 className="v10-title">Immutable Version History &amp; Chart Amendments</h3>
            <p className="v10-desc">
              Append-only <code>chart_amendments</code> protected by SQL{" "}
              <code>BEFORE UPDATE / DELETE / TRUNCATE</code> triggers and verified against{" "}
              <code>CHART_AMENDMENT_COMMITTED</code> audit anchors.
            </p>
          </div>
          <div className="v10-toolbar">
            {history && (
              <span
                className={`status ${
                  history.amendment_chain_valid ? "status-ok" : "status-critical"
                }`}
              >
                {history.amendment_chain_valid
                  ? "HMAC Chain & Audit Anchor Verified"
                  : "Chain Integrity Failure"}
              </span>
            )}
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void loadHistory()}
              disabled={loading}
            >
              Refresh
            </button>
          </div>
        </div>

        {amendNotice && (
          <div className={`notice notice-${amendNotice.tone}`}>
            <div className="v10-notice-body">{amendNotice.text}</div>
          </div>
        )}

        {loadErr && (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{loadErr}</div>
          </div>
        )}

        {/* Patient Mode: Submit ONC §170.315(d)(4) Amendment Request */}
        {canPatientRequestAmend && (
          <form className="v10-subcard v10-form" onSubmit={handlePatientRequestSubmit}>
            <div className="v10-head">
              <div className="v10-head-titles">
                <span className="eyebrow">Patient Right to Request Amendment (HIPAA / ONC)</span>
                <h4 className="v10-subtitle">Request a Chart Correction or Addendum</h4>
              </div>
            </div>

            <div className="v10-form-grid-2">
              <label className="v10-field">
                <span className="v10-label">Record to Amend</span>
                <select
                  className="input input-sm"
                  value={patTarget}
                  onChange={(e) => setPatTarget(e.target.value)}
                >
                  {targetOptions.map((opt) => (
                    <option key={opt.ref} value={opt.ref}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </label>

              <label className="v10-field">
                <span className="v10-label">Reason for Request *</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={patReason}
                  onChange={(e) => setPatReason(e.target.value)}
                  placeholder="e.g. Clarify onset date or home medication details"
                  required
                />
              </label>

              <label className="v10-field v10-span-full">
                <span className="v10-label">Requested Addendum Text *</span>
                <textarea
                  rows={3}
                  className="input input-sm"
                  value={patRequestedText}
                  onChange={(e) => setPatRequestedText(e.target.value)}
                  placeholder="Enter the exact clarification you would like appended to your medical record"
                  required
                />
              </label>
            </div>

            <div className="v10-form-actions">
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={submittingPatReq}
              >
                {submittingPatReq ? "Submitting request…" : "Submit amendment request"}
              </button>
            </div>
          </form>
        )}

        {/* Patient Amendment Requests Inbox (visible when requests exist) */}
        {mergedRequests.length > 0 && (
          <div className="v10-subcard">
            <div className="v10-head">
              <div className="v10-head-titles">
                <span className="eyebrow">ONC §170.315(d)(4) Workflow</span>
                <h4 className="v10-subtitle">
                  Patient Amendment Requests ({mergedRequests.length})
                </h4>
              </div>
            </div>

            <ul className="v10-timeline">
              {mergedRequests.map((req) => {
                const isPending = req.status === "pending";
                const isReviewing = reviewingReqId === req.request_id;
                return (
                  <li key={req.request_id} className="v10-subcard-canvas">
                    <div className="v10-head">
                      <div className="v10-chip-row">
                        <span
                          className={`status ${
                            req.status === "accepted"
                              ? "status-ok"
                              : req.status === "denied"
                                ? "status-critical"
                                : "status-watch"
                          }`}
                        >
                          {req.status}
                        </span>
                        <span className="tag tag-mono">
                          {req.target_resource_type}/{req.target_resource_id}
                        </span>
                        <span className="muted">{formatDateTime(req.created_at)}</span>
                      </div>
                      {canClinicianAmend && isPending && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => {
                            setReviewingReqId(isReviewing ? null : req.request_id);
                            setReviewAddendumText(req.requested_text);
                            setReviewDenialReason("");
                          }}
                        >
                          {isReviewing ? "Close review" : "Review (Accept / Deny)"}
                        </button>
                      )}
                    </div>
                    <div className="v10-desc">
                      <strong>Reason:</strong> {req.reason}
                    </div>
                    <div className="v10-desc">
                      <strong>Requested Addendum:</strong> {req.requested_text}
                    </div>

                    {canClinicianAmend && isReviewing && (
                      <div className="v10-subcard v10-form">
                        <label className="v10-field">
                          <span className="v10-label">Clinician Addendum / Attestation Note</span>
                          <textarea
                            rows={2}
                            className="input input-sm"
                            value={reviewAddendumText}
                            onChange={(e) => setReviewAddendumText(e.target.value)}
                          />
                        </label>
                        <label className="v10-field">
                          <span className="v10-label">
                            Denial Rationale (required if denying under §170.315(d)(4))
                          </span>
                          <input
                            type="text"
                            className="input input-sm"
                            value={reviewDenialReason}
                            onChange={(e) => setReviewDenialReason(e.target.value)}
                            placeholder="e.g. Original record is accurate and complete as authored"
                          />
                        </label>
                        <div className="v10-form-actions">
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            disabled={submittingAmend}
                            onClick={() => void handleReviewDecision(req, "denied")}
                          >
                            Deny with rationale
                          </button>
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={submittingAmend}
                            onClick={() => void handleReviewDecision(req, "accepted")}
                          >
                            Accept &amp; append to chart
                          </button>
                        </div>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          </div>
        )}

        {/* Clinician Amend Chart Form */}
        {canClinicianAmend && (
          <form className="v10-subcard v10-form" onSubmit={handleClinicianAmend}>
            <div className="v10-head">
              <div className="v10-head-titles">
                <span className="eyebrow">Clinician Cryptographic Addendum</span>
                <h4 className="v10-subtitle">Append Immutable Chart Amendment</h4>
              </div>
            </div>

            <div className="v10-form-grid-3">
              <label className="v10-field">
                <span className="v10-label">Target Chart Resource</span>
                <select
                  className="input input-sm"
                  value={targetResource}
                  onChange={(e) => setTargetResource(e.target.value)}
                >
                  {targetOptions.map((opt) => (
                    <option key={opt.ref} value={opt.ref}>
                      {opt.label}
                    </option>
                  ))}
                  <option value="CUSTOM">Custom resource reference…</option>
                </select>
              </label>

              <label className="v10-field">
                <span className="v10-label">Requested By</span>
                <select
                  className="input input-sm"
                  value={requestedBy}
                  onChange={(e) => setRequestedBy(e.target.value as "clinician" | "patient")}
                >
                  <option value="clinician">Clinician-initiated addendum</option>
                  <option value="patient">Patient §170.315(d)(4) request</option>
                </select>
              </label>

              <label className="v10-field">
                <span className="v10-label">Disposition Status</span>
                <select
                  className="input input-sm"
                  value={amendStatus}
                  onChange={(e) => setAmendStatus(e.target.value as AmendmentStatus)}
                >
                  <option value="appended">Appended (Clinician addendum)</option>
                  <option value="accepted">Accepted (Patient request)</option>
                  <option value="denied">Denied (Records formal denial)</option>
                </select>
              </label>

              {targetResource === "CUSTOM" && (
                <>
                  <label className="v10-field">
                    <span className="v10-label">Resource Type *</span>
                    <input
                      type="text"
                      className="input input-sm mono"
                      value={customResourceType}
                      onChange={(e) => setCustomResourceType(e.target.value)}
                      placeholder="DocumentReference"
                      required
                    />
                  </label>
                  <label className="v10-field">
                    <span className="v10-label">Resource ID *</span>
                    <input
                      type="text"
                      className="input input-sm mono"
                      value={customResourceId}
                      onChange={(e) => setCustomResourceId(e.target.value)}
                      required
                    />
                  </label>
                </>
              )}

              <label className="v10-field v10-span-full">
                <span className="v10-label">Amendment Reason *</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={amendReason}
                  onChange={(e) => setAmendReason(e.target.value)}
                  placeholder="e.g. Late laboratory clarification or patient-reported history correction"
                  required
                />
              </label>

              <label className="v10-field v10-span-full">
                <span className="v10-label">Signed Addendum Text *</span>
                <textarea
                  rows={3}
                  className="input input-sm"
                  value={addendumText}
                  onChange={(e) => setAddendumText(e.target.value)}
                  placeholder="Appended verbatim without overwriting historical FHIR versions"
                  required
                />
              </label>

              {amendStatus === "denied" && (
                <label className="v10-field v10-span-full">
                  <span className="v10-label">Formal Denial Rationale (§170.315(d)(4)) *</span>
                  <input
                    type="text"
                    className="input input-sm"
                    value={denialReason}
                    onChange={(e) => setDenialReason(e.target.value)}
                    placeholder="Written explanation provided to patient"
                    required
                  />
                </label>
              )}
            </div>

            <div className="v10-form-actions">
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={submittingAmend}
              >
                {submittingAmend ? "Signing HMAC chain…" : "Sign & append amendment"}
              </button>
            </div>
          </form>
        )}

        {/* Cryptographic Chart Amendments Timeline */}
        <div className="v10-stack-sm">
          <div className="v10-head">
            <h4 className="v10-subtitle">
              Cryptographic Chart Amendments ({history?.amendments.length ?? 0})
            </h4>
          </div>

          {loading ? (
            <p className="v10-empty">Verifying amendment HMAC chain…</p>
          ) : !history || history.amendments.length === 0 ? (
            <p className="v10-empty">
              No chart amendments committed yet; chain head is at GENESIS.
            </p>
          ) : (
            <ul className="v10-timeline">
              {history.amendments.map((a) => {
                const statusTone =
                  a.amendment_status === "accepted"
                    ? "is-accepted"
                    : a.amendment_status === "denied"
                      ? "is-denied"
                      : "is-appended";
                return (
                  <li key={a.amendment_id} className={`v10-amend-item ${statusTone}`}>
                    <div className="v10-head">
                      <div className="v10-chip-row">
                        <span className="tag tag-mono">v{a.version_num}</span>
                        <span
                          className={`status ${
                            a.amendment_status === "accepted"
                              ? "status-ok"
                              : a.amendment_status === "denied"
                                ? "status-critical"
                                : "status-info"
                          }`}
                        >
                          {a.amendment_status}
                        </span>
                        <span className="tag tag-mono">
                          {a.target_resource_type}/{a.target_resource_id}
                        </span>
                        <span className="tag">Req: {a.requested_by}</span>
                      </div>
                      <span className="muted">
                        {a.author_display} · {formatDateTime(a.created_at)}
                      </span>
                    </div>

                    <div className="v10-desc">
                      <strong>Reason:</strong> {a.reason}
                    </div>
                    <div className="v10-desc">{a.addendum_text}</div>
                    {a.denial_reason && (
                      <div className="notice notice-watch">
                        <div className="v10-notice-body">
                          <strong>Denial Rationale:</strong> {a.denial_reason}
                        </div>
                      </div>
                    )}

                    <div className="v10-hash-bar">
                      <span className="v10-hash-chip" title={a.prev_hash}>
                        prev: {shortHash(a.prev_hash, 12)}
                      </span>
                      <span className="v10-hash-chip" title={a.entry_hash}>
                        hmac: {shortHash(a.entry_hash, 16)}
                      </span>
                      <span className="status status-ok">Attested</span>
                    </div>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* Immutable FHIR Resource Version Lineage */}
        <div className="v10-section-divider">
          <div className="v10-head">
            <h4 className="v10-subtitle">
              Immutable FHIR Resource Versions ({filteredVersions.length})
            </h4>
            <div className="v10-chip-row">
              {resourceTypes.map((rt) => (
                <button
                  key={rt}
                  type="button"
                  className={`pill ${typeFilter === rt ? "active" : ""}`}
                  onClick={() => setTypeFilter(rt)}
                >
                  {rt}
                </button>
              ))}
            </div>
          </div>

          {filteredVersions.length === 0 ? (
            <p className="v10-empty">No historical FHIR resource versions recorded.</p>
          ) : (
            <div className="v10-table-wrap">
              <table className="v10-table">
                <thead>
                  <tr>
                    <th>Resource</th>
                    <th>Version</th>
                    <th>Summary</th>
                    <th>Trust &amp; Source</th>
                    <th>Content SHA-256</th>
                    <th>Recorded</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredVersions.map((v) => (
                    <tr key={`${v.resource_type}-${v.resource_id}-${v.version_id}`}>
                      <td className="mono">
                        {v.resource_type}/{v.resource_id}
                      </td>
                      <td>
                        <span className="tag tag-mono">v{v.version_id}</span>
                      </td>
                      <td>{v.summary}</td>
                      <td>
                        <div>{v.trust_tier.replace(/_/g, " ")}</div>
                        <div className="v10-cell-secondary">{v.source_system}</div>
                      </td>
                      <td className="mono" title={v.content_sha256}>
                        {shortHash(v.content_sha256, 12)}
                      </td>
                      <td>{formatDateTime(v.recorded_at)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </section>
    </div>
  );
}

// ============================================================================
// Frozen Export #8: SuperbillAndX12View (§5.1 + §3.5)
// ============================================================================

interface EditableLineItem {
  cpt_hcpcs_code: string;
  modifiersText: string;
  description: string;
  units: number;
  unitChargeDollars: string;
  diagnosisPointers: number[];
}

export function SuperbillAndX12View(props: {
  actor: V10ActorContext;
  patientId: string;
  chart: CompiledChart;
}): JSX.Element {
  const { actor, patientId, chart } = props;
  const canManageBilling = hasActorPerm(actor, "manage_billing");

  const [superbills, setSuperbills] = useState<SuperbillRecord[]>([]);
  const [coverages, setCoverages] = useState<CoverageRecord[]>([]);
  const [codingPreview, setCodingPreview] = useState<CodingPreviewResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadErr, setLoadErr] = useState<string | null>(null);

  const [selectedSuperbillId, setSelectedSuperbillId] = useState<string | null>(null);
  const [x12Preview, setX12Preview] = useState<X12PreviewResponse | null>(null);
  const [loadingX12, setLoadingX12] = useState<boolean>(false);
  const [x12Err, setX12Err] = useState<string | null>(null);
  const [copiedEdi, setCopiedEdi] = useState<boolean>(false);

  // Fee Sheet Creator State
  const [showCreator, setShowCreator] = useState<boolean>(false);
  const [encounterId, setEncounterId] = useState<string>(chart.encounters[0]?.id ?? "");
  const [coverageId, setCoverageId] = useState<string>("");
  const [serviceDate, setServiceDate] = useState<string>(() =>
    new Date().toISOString().slice(0, 10)
  );
  const [placeOfService, setPlaceOfService] = useState<string>("11");
  const [diagnoses, setDiagnoses] = useState<SuperbillDiagnosisInput[]>([
    { pointer: 1, icd10_code: "I10", description: "Essential (primary) hypertension" },
  ]);
  const [lineItems, setLineItems] = useState<EditableLineItem[]>([
    {
      cpt_hcpcs_code: "99214",
      modifiersText: "",
      description: "Office/outpatient visit est, moderate MDM",
      units: 1,
      unitChargeDollars: "185.00",
      diagnosisPointers: [1],
    },
  ]);
  const [part2Attested, setPart2Attested] = useState<boolean>(false);
  const [creatingSb, setCreatingSb] = useState<boolean>(false);
  const [part2Required409, setPart2Required409] = useState<boolean>(false);
  const [invalidId422, setInvalidId422] = useState<string | null>(null);
  const [createErr, setCreateErr] = useState<string | null>(null);

  const loadPreviewForSuperbill = useCallback(
    async (superbillId: string) => {
      if (!canManageBilling) return;
      setSelectedSuperbillId(superbillId);
      setLoadingX12(true);
      setX12Err(null);
      setCopiedEdi(false);
      try {
        const preview = await api.getSuperbillX12Preview(
          superbillId,
          actor.clinicianJwt,
          actor.facilityId
        );
        setX12Preview(preview);
      } catch (err) {
        const detail = parseErrorDetail(err);
        setX12Preview(null);
        if (detail.status === 422 || detail.code === "x12_invalid_identifier") {
          setX12Err(
            `X12 837P Identifier Validation Failed (HTTP 422 · x12_invalid_identifier): ${detail.message}`
          );
        } else if (detail.status === 409 || detail.code === "part2_tpo_consent_required") {
          setX12Err(
            "42 CFR Part 2 TPO Consent Required (HTTP 409): Superbill contains SUD diagnoses or OTP HCPCS without written Part 2 TPO consent attestation."
          );
        } else {
          setX12Err(detail.message);
        }
      } finally {
        setLoadingX12(false);
      }
    },
    [actor.clinicianJwt, actor.facilityId, canManageBilling]
  );

  const loadBillingWorkspace = useCallback(
    async (signal?: AbortSignal) => {
      if (!canManageBilling) {
        setLoading(false);
        return;
      }
      setLoading(true);
      setLoadErr(null);
      try {
        const [sbs, covs, coding] = await Promise.all([
          api.listSuperbills(patientId, actor.clinicianJwt, actor.facilityId, signal),
          api
            .listCoverages(patientId, actor.clinicianJwt, actor.facilityId, signal)
            .catch(() => [] as CoverageRecord[]),
          api
            .getCodingPreview(patientId, actor.clinicianJwt, actor.facilityId, signal)
            .catch(() => null),
        ]);
        if (signal?.aborted) return;
        setSuperbills(sbs);
        setCoverages(covs);
        setCodingPreview(coding);
        if (covs[0]?.coverage_id) {
          setCoverageId(covs[0].coverage_id);
        } else {
          setCoverageId("");
        }
        if (sbs[0]?.superbill_id) {
          void loadPreviewForSuperbill(sbs[0].superbill_id);
        } else {
          setSelectedSuperbillId(null);
          setX12Preview(null);
        }
      } catch (err) {
        if (!signal?.aborted) setLoadErr(parseErrorDetail(err).message);
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [actor.clinicianJwt, actor.facilityId, canManageBilling, loadPreviewForSuperbill, patientId]
  );

  useEffect(() => {
    setEncounterId(chart.encounters[0]?.id ?? "");
  }, [patientId, chart.encounters]);

  useEffect(() => {
    const controller = new AbortController();
    void loadBillingWorkspace(controller.signal);
    return () => controller.abort();
  }, [loadBillingWorkspace]);

  const detectedPart2Items = useMemo(() => {
    const hits: string[] = [];
    for (const d of diagnoses) {
      if (isPart2Icd10Code(d.icd10_code, d.description)) {
        hits.push(`ICD-10 ${d.icd10_code.trim().toUpperCase()}`);
      }
    }
    for (const l of lineItems) {
      if (isPart2CptHcpcsCode(l.cpt_hcpcs_code)) {
        hits.push(`HCPCS ${l.cpt_hcpcs_code.trim().toUpperCase()}`);
      }
    }
    return hits;
  }, [diagnoses, lineItems]);

  const draftTotalCents = useMemo(() => {
    let total = 0;
    for (const item of lineItems) {
      const dollars = Number(item.unitChargeDollars);
      if (Number.isFinite(dollars) && dollars > 0 && item.units > 0) {
        total += Math.round(dollars * 100) * item.units;
      }
    }
    return total;
  }, [lineItems]);

  function populateFromCodingPreview() {
    if (codingPreview && codingPreview.diagnoses.length > 0) {
      const mapped = codingPreview.diagnoses.slice(0, 12).map((d, idx) => ({
        pointer: idx + 1,
        icd10_code: d.icd10_code,
        description: d.icd10_description || d.condition_display,
      }));
      setDiagnoses(mapped);
      const suggestedCpt = codingPreview.mdm.suggested_cpt || "99214";
      const defaultCharge =
        suggestedCpt === "99215" ? "245.00" : suggestedCpt === "99213" ? "130.00" : "185.00";
      setLineItems([
        {
          cpt_hcpcs_code: suggestedCpt,
          modifiersText: "",
          description: `Office/outpatient E/M (${codingPreview.mdm.mdm_complexity} MDM)`,
          units: 1,
          unitChargeDollars: defaultCharge,
          diagnosisPointers: mapped.slice(0, 4).map((_, i) => i + 1),
        },
      ]);
      return;
    }
    if (chart.conditions.length > 0) {
      const fallback = chart.conditions.slice(0, 4).map((c, idx) => ({
        pointer: idx + 1,
        icd10_code: c.code && /^[A-Z]\d/i.test(c.code) ? c.code : "Z00.00",
        description: c.display,
      }));
      setDiagnoses(fallback);
    }
  }

  function addDiagnosisRow() {
    if (diagnoses.length >= 12) return;
    setDiagnoses((prev) => [
      ...prev,
      { pointer: prev.length + 1, icd10_code: "", description: "" },
    ]);
  }

  function removeDiagnosisRow(idx: number) {
    if (diagnoses.length <= 1) return;
    const next = diagnoses
      .filter((_, i) => i !== idx)
      .map((d, i) => ({ ...d, pointer: i + 1 }));
    setDiagnoses(next);
    const maxPtr = next.length;
    setLineItems((prev) =>
      prev.map((li) => {
        const filtered = li.diagnosisPointers.filter((p) => p <= maxPtr);
        return { ...li, diagnosisPointers: filtered.length > 0 ? filtered : [1] };
      })
    );
  }

  function toggleLinePointer(lineIdx: number, ptr: number) {
    setLineItems((prev) =>
      prev.map((line, i) => {
        if (i !== lineIdx) return line;
        const exists = line.diagnosisPointers.includes(ptr);
        if (exists) {
          if (line.diagnosisPointers.length <= 1) return line;
          return {
            ...line,
            diagnosisPointers: line.diagnosisPointers.filter((p) => p !== ptr),
          };
        }
        if (line.diagnosisPointers.length >= 4) return line;
        return {
          ...line,
          diagnosisPointers: [...line.diagnosisPointers, ptr].sort((a, b) => a - b),
        };
      })
    );
  }

  async function handleCreateSuperbill(e: FormEvent) {
    e.preventDefault();
    setPart2Required409(false);
    setInvalidId422(null);
    setCreateErr(null);

    if (!canManageBilling) {
      setCreateErr("Role lacks manage_billing permission.");
      return;
    }
    if (diagnoses.length < 1 || diagnoses.length > 12) {
      setCreateErr("Superbill must contain between 1 and 12 ICD-10 diagnoses.");
      return;
    }
    for (let i = 0; i < diagnoses.length; i++) {
      const d = diagnoses[i];
      if (!d || !d.icd10_code.trim() || !d.description.trim()) {
        setCreateErr(`Diagnosis #${i + 1} requires both an ICD-10 code and description.`);
        return;
      }
    }
    if (lineItems.length < 1 || lineItems.length > 50) {
      setCreateErr("Superbill must contain between 1 and 50 CPT/HCPCS service lines.");
      return;
    }

    const formattedLines: SuperbillLineItemInput[] = [];
    for (let i = 0; i < lineItems.length; i++) {
      const line = lineItems[i];
      if (!line) continue;
      const chargeNum = Number(line.unitChargeDollars);
      const cents = Math.round(chargeNum * 100);
      if (!line.cpt_hcpcs_code.trim() || !line.description.trim()) {
        setCreateErr(`Service line #${i + 1} requires a CPT/HCPCS code and description.`);
        return;
      }
      if (!Number.isInteger(line.units) || line.units < 1) {
        setCreateErr(`Service line #${i + 1} units must be ≥ 1.`);
        return;
      }
      if (!Number.isFinite(chargeNum) || cents <= 0) {
        setCreateErr(`Service line #${i + 1} unit charge must be greater than $0.00.`);
        return;
      }
      const validPtrs = line.diagnosisPointers.filter(
        (p) => p >= 1 && p <= diagnoses.length
      );
      if (validPtrs.length < 1 || validPtrs.length > 4) {
        setCreateErr(`Service line #${i + 1} must reference 1 to 4 valid diagnosis pointers.`);
        return;
      }
      const modifiers = line.modifiersText
        .split(",")
        .map((m) => m.trim())
        .filter(Boolean);

      formattedLines.push({
        line_num: i + 1,
        cpt_hcpcs_code: line.cpt_hcpcs_code.trim().toUpperCase(),
        modifiers,
        description: line.description.trim(),
        units: line.units,
        unit_charge_cents: cents,
        diagnosis_pointers: validPtrs,
      });
    }

    setCreatingSb(true);
    try {
      const created = await api.createSuperbill(
        patientId,
        {
          encounter_id: encounterId.trim() || null,
          facility_id: actor.facilityId,
          coverage_id: coverageId || null,
          service_date: serviceDate,
          place_of_service: placeOfService,
          status: "ready_for_claim",
          diagnoses: diagnoses.map((d, idx) => ({
            pointer: idx + 1,
            icd10_code: d.icd10_code.trim().toUpperCase(),
            description: d.description.trim(),
          })),
          line_items: formattedLines,
          part2_tpo_consent_attested: part2Attested,
        },
        actor.clinicianJwt,
        actor.facilityId
      );
      setSuperbills((prev) => [created, ...prev]);
      setShowCreator(false);
      await loadPreviewForSuperbill(created.superbill_id);
    } catch (err) {
      const detail = parseErrorDetail(err);
      if (detail.status === 409 || detail.code === "part2_tpo_consent_required") {
        setPart2Required409(true);
      } else if (detail.status === 422 || detail.code === "x12_invalid_identifier") {
        setInvalidId422(detail.message);
      } else {
        setCreateErr(detail.message);
      }
    } finally {
      setCreatingSb(false);
    }
  }

  const x12LinesText = useMemo(() => {
    if (!x12Preview) return "";
    if (Array.isArray(x12Preview.segments) && x12Preview.segments.length > 0) {
      return x12Preview.segments
        .map((seg) => {
          const s = seg.trim();
          return s.endsWith("~") ? s : `${s}~`;
        })
        .join("\n");
    }
    return x12Preview.edi_837p
      .split("~")
      .map((s) => s.trim())
      .filter(Boolean)
      .map((s) => `${s}~`)
      .join("\n");
  }, [x12Preview]);

  const isaSegmentLength = useMemo(() => {
    if (!x12Preview) return null;
    const first =
      x12Preview.segments[0]?.trim() ?? x12Preview.edi_837p.split("~")[0]?.trim() ?? "";
    const withoutTilde = first.endsWith("~") ? first.slice(0, -1) : first;
    return withoutTilde.startsWith("ISA*") ? withoutTilde.length : null;
  }, [x12Preview]);

  return (
    <div className="v10-suite">
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">
              Encounter Fee Sheet · ANSI X12 837P (005010X222A1 · ISA15=T)
            </span>
            <h3 className="v10-title">Superbills &amp; EDI Claim Generation</h3>
            <p className="v10-desc">
              Luhn-verified 2010AA/2310B NPIs, 9-digit ZIP+4 validation, 42 CFR Part 2 SUD claim
              guard (excluding F17* tobacco), and strict X12 delimiter rejection.
            </p>
          </div>
          {canManageBilling && (
            <div className="v10-toolbar">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => void loadBillingWorkspace()}
                disabled={loading}
              >
                Refresh
              </button>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                onClick={() => {
                  setShowCreator((v) => !v);
                  setPart2Required409(false);
                  setInvalidId422(null);
                  setCreateErr(null);
                }}
              >
                {showCreator ? "Close Fee Sheet" : "+ New Superbill"}
              </button>
            </div>
          )}
        </div>

        {!canManageBilling && (
          <div className="notice notice-watch">
            <div className="v10-notice-body">
              <strong>Billing Restricted ({actor.role}):</strong> Fee Sheet authoring and X12 837P
              claim previews require <code>manage_billing</code> (Physician role).
            </div>
          </div>
        )}

        {loadErr && (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{loadErr}</div>
          </div>
        )}

        {/* Fee Sheet Creator */}
        {showCreator && canManageBilling && (
          <form className="v10-subcard v10-form" onSubmit={handleCreateSuperbill}>
            <div className="v10-head">
              <div className="v10-head-titles">
                <span className="eyebrow">Professional Claim Fee Sheet</span>
                <h4 className="v10-subtitle">Author Encounter Superbill</h4>
              </div>
              <div className="v10-toolbar">
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={populateFromCodingPreview}
                >
                  Import chart ICD-10 &amp; MDM suggestions
                </button>
                <span className="tag tag-mono">Total: {formatCents(draftTotalCents)}</span>
              </div>
            </div>

            {part2Required409 && (
              <div className="notice notice-watch" role="alert">
                <div className="v10-notice-body">
                  <strong>
                    42 CFR Part 2 TPO Consent Attestation Required (HTTP 409 ·
                    part2_tpo_consent_required):
                  </strong>{" "}
                  This superbill contains 42 CFR Part 2 SUD diagnosis codes (ICD-10{" "}
                  <code>F10–F16</code> / <code>F18–F19</code>) or OTP HCPCS codes (
                  <code>H0001–H0050</code>, <code>G2067–G2088</code>, <code>J0571–J0575</code>).
                  Verify written patient Part 2 TPO disclosure consent and check the attestation
                  box below before submitting.
                </div>
              </div>
            )}

            {invalidId422 && (
              <div className="notice notice-critical" role="alert">
                <div className="v10-notice-body">
                  <strong>
                    Invalid X12 Structured Identifier (HTTP 422 · x12_invalid_identifier):
                  </strong>{" "}
                  {invalidId422} — Structured EDI identifiers and codes containing X12 delimiters (
                  <code>*</code>, <code>~</code>, <code>:</code>, <code>^</code>) or non-ASCII
                  characters are rejected rather than silently stripped.
                </div>
              </div>
            )}

            {createErr && (
              <div className="notice notice-critical" role="alert">
                <div className="v10-notice-body">{createErr}</div>
              </div>
            )}

            <div className="v10-form-grid-4">
              <label className="v10-field">
                <span className="v10-label">Linked Encounter</span>
                <select
                  className="input input-sm"
                  value={encounterId}
                  onChange={(e) => setEncounterId(e.target.value)}
                >
                  <option value="">Unlinked / direct outpatient claim</option>
                  {chart.encounters.map((enc) => (
                    <option key={enc.id} value={enc.id}>
                      {enc.id} ({enc.reason || enc.class_display})
                    </option>
                  ))}
                </select>
              </label>

              <label className="v10-field">
                <span className="v10-label">Subscriber Coverage</span>
                <select
                  className="input input-sm"
                  value={coverageId}
                  onChange={(e) => setCoverageId(e.target.value)}
                >
                  <option value="">Self-pay / default primary</option>
                  {coverages.map((c) => (
                    <option key={c.coverage_id} value={c.coverage_id}>
                      #{c.priority_order} {c.payer_name} ({c.member_id})
                    </option>
                  ))}
                </select>
              </label>

              <label className="v10-field">
                <span className="v10-label">Service Date *</span>
                <input
                  type="date"
                  className="input input-sm"
                  value={serviceDate}
                  onChange={(e) => setServiceDate(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Place of Service (CLM05-1)</span>
                <select
                  className="input input-sm"
                  value={placeOfService}
                  onChange={(e) => setPlaceOfService(e.target.value)}
                >
                  <option value="11">11 — Office</option>
                  <option value="02">02 — Telehealth</option>
                  <option value="21">21 — Inpatient Hospital</option>
                  <option value="22">22 — On Campus Outpatient Hospital</option>
                  <option value="23">23 — Emergency Room</option>
                </select>
              </label>
            </div>

            {/* Diagnoses 1..12 */}
            <div className="v10-section-divider">
              <div className="v10-head">
                <span className="v10-label">
                  ICD-10-CM Diagnoses (Loop 2300 HI · Pointers 1–{diagnoses.length} of max 12)
                </span>
                <div className="v10-chip-row">
                  <button
                    type="button"
                    className="pill"
                    onClick={() => {
                      if (diagnoses.length >= 12) return;
                      setDiagnoses((prev) => [
                        ...prev,
                        {
                          pointer: prev.length + 1,
                          icd10_code: "F17.210",
                          description: "Nicotine dependence, cigarettes, uncomplicated",
                        },
                      ]);
                    }}
                  >
                    + F17.210 Nicotine (Exempt from Part 2)
                  </button>
                  <button
                    type="button"
                    className="pill"
                    onClick={() => {
                      if (diagnoses.length >= 12) return;
                      setDiagnoses((prev) => [
                        ...prev,
                        {
                          pointer: prev.length + 1,
                          icd10_code: "F11.20",
                          description: "Opioid dependence, uncomplicated",
                        },
                      ]);
                    }}
                  >
                    + F11.20 Opioid SUD (42 CFR Part 2)
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={addDiagnosisRow}
                    disabled={diagnoses.length >= 12}
                  >
                    + Add diagnosis
                  </button>
                </div>
              </div>

              <div className="v10-stack-xs">
                {diagnoses.map((diag, idx) => (
                  <div key={idx} className="v10-form-grid-4">
                    <div className="v10-field">
                      <span className="v10-label">Pointer #{idx + 1} ICD-10 *</span>
                      <input
                        type="text"
                        className="input input-sm mono"
                        value={diag.icd10_code}
                        onChange={(e) =>
                          setDiagnoses((prev) =>
                            prev.map((d, i) =>
                              i === idx ? { ...d, icd10_code: e.target.value } : d
                            )
                          )
                        }
                        placeholder="I50.22"
                        required
                      />
                    </div>
                    <div className="v10-field" style={{ gridColumn: "span 2" }}>
                      <span className="v10-label">Diagnosis Description *</span>
                      <input
                        type="text"
                        className="input input-sm"
                        value={diag.description}
                        onChange={(e) =>
                          setDiagnoses((prev) =>
                            prev.map((d, i) =>
                              i === idx ? { ...d, description: e.target.value } : d
                            )
                          )
                        }
                        placeholder="Chronic systolic (congestive) heart failure"
                        required
                      />
                    </div>
                    <div className="v10-field" style={{ alignSelf: "end" }}>
                      <button
                        type="button"
                        className="btn btn-sm"
                        disabled={diagnoses.length <= 1}
                        onClick={() => removeDiagnosisRow(idx)}
                      >
                        Remove
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* CPT / HCPCS Service Lines */}
            <div className="v10-section-divider">
              <div className="v10-head">
                <span className="v10-label">
                  CPT / HCPCS Service Lines (Loop 2400 SV1 · 1–4 Diagnosis Pointers per line)
                </span>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() =>
                    setLineItems((prev) => [
                      ...prev,
                      {
                        cpt_hcpcs_code: "93000",
                        modifiersText: "",
                        description: "Electrocardiogram, routine ECG with at least 12 leads",
                        units: 1,
                        unitChargeDollars: "45.00",
                        diagnosisPointers: [1],
                      },
                    ])
                  }
                  disabled={lineItems.length >= 50}
                >
                  + Add CPT/HCPCS line
                </button>
              </div>

              <div className="v10-stack-sm">
                {lineItems.map((line, idx) => (
                  <div key={idx} className="v10-fee-line">
                    <div className="v10-form-grid-4">
                      <label className="v10-field">
                        <span className="v10-label">Line #{idx + 1} CPT/HCPCS *</span>
                        <input
                          type="text"
                          className="input input-sm mono"
                          value={line.cpt_hcpcs_code}
                          onChange={(e) =>
                            setLineItems((prev) =>
                              prev.map((l, i) =>
                                i === idx ? { ...l, cpt_hcpcs_code: e.target.value } : l
                              )
                            )
                          }
                          placeholder="99214 / H0020"
                          required
                        />
                      </label>

                      <label className="v10-field">
                        <span className="v10-label">Modifiers (comma-sep)</span>
                        <input
                          type="text"
                          className="input input-sm mono"
                          value={line.modifiersText}
                          onChange={(e) =>
                            setLineItems((prev) =>
                              prev.map((l, i) =>
                                i === idx ? { ...l, modifiersText: e.target.value } : l
                              )
                            )
                          }
                          placeholder="25"
                        />
                      </label>

                      <label className="v10-field">
                        <span className="v10-label">Units *</span>
                        <input
                          type="number"
                          min={1}
                          step={1}
                          className="input input-sm"
                          value={line.units}
                          onChange={(e) =>
                            setLineItems((prev) =>
                              prev.map((l, i) =>
                                i === idx ? { ...l, units: Number(e.target.value) } : l
                              )
                            )
                          }
                          required
                        />
                      </label>

                      <label className="v10-field">
                        <span className="v10-label">Unit Charge (USD) *</span>
                        <input
                          type="number"
                          min="0.01"
                          step="0.01"
                          className="input input-sm"
                          value={line.unitChargeDollars}
                          onChange={(e) =>
                            setLineItems((prev) =>
                              prev.map((l, i) =>
                                i === idx ? { ...l, unitChargeDollars: e.target.value } : l
                              )
                            )
                          }
                          required
                        />
                      </label>

                      <label className="v10-field v10-span-full">
                        <span className="v10-label">Procedure Description *</span>
                        <input
                          type="text"
                          className="input input-sm"
                          value={line.description}
                          onChange={(e) =>
                            setLineItems((prev) =>
                              prev.map((l, i) =>
                                i === idx ? { ...l, description: e.target.value } : l
                              )
                            )
                          }
                          required
                        />
                      </label>
                    </div>

                    <div className="v10-head">
                      <div className="v10-ptr-group">
                        <span className="v10-label">Diagnosis Pointers (1–4):</span>
                        {diagnoses.map((d, dIdx) => {
                          const ptr = dIdx + 1;
                          const checked = line.diagnosisPointers.includes(ptr);
                          return (
                            <label
                              key={ptr}
                              className={`v10-ptr-pill ${checked ? "is-checked" : ""}`}
                            >
                              <input
                                type="checkbox"
                                checked={checked}
                                onChange={() => toggleLinePointer(idx, ptr)}
                              />
                              <span>
                                #{ptr} {d.icd10_code || "?"}
                              </span>
                            </label>
                          );
                        })}
                      </div>
                      {lineItems.length > 1 && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() =>
                            setLineItems((prev) => prev.filter((_, i) => i !== idx))
                          }
                        >
                          Remove line
                        </button>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* 42 CFR Part 2 TPO Consent Attestation */}
            <div
              className={
                detectedPart2Items.length > 0 ? "notice notice-watch" : "v10-section-divider"
              }
            >
              <div className="v10-notice-body">
                {detectedPart2Items.length > 0 && (
                  <div>
                    <strong>
                      42 CFR Part 2 SUD / OTP Codes Detected ({detectedPart2Items.join(", ")}):
                    </strong>{" "}
                    Written patient Part 2 TPO billing disclosure consent is mandatory before
                    generating an X12 837P claim.
                  </div>
                )}
                <label className="v10-check-row">
                  <input
                    type="checkbox"
                    checked={part2Attested}
                    onChange={(e) => setPart2Attested(e.target.checked)}
                  />
                  <span>
                    <strong>Attest 42 CFR Part 2 Written TPO Billing Consent</strong> (
                    <code>part2_tpo_consent_attested</code>)
                  </span>
                </label>
              </div>
            </div>

            <div className="v10-form-actions">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowCreator(false)}
                disabled={creatingSb}
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-primary btn-sm" disabled={creatingSb}>
                {creatingSb
                  ? "Generating Superbill…"
                  : `Create Superbill (${formatCents(draftTotalCents)})`}
              </button>
            </div>
          </form>
        )}

        {/* Existing Superbills Table */}
        {canManageBilling && (
          <div className="v10-stack-sm">
            <h4 className="v10-subtitle">Recorded Superbills ({superbills.length})</h4>
            {loading ? (
              <p className="v10-empty">Loading patient superbills…</p>
            ) : superbills.length === 0 ? (
              <p className="v10-empty">
                No superbills created for this patient yet. Click &ldquo;+ New Superbill&rdquo; to
                author a fee sheet.
              </p>
            ) : (
              <div className="v10-table-wrap">
                <table className="v10-table">
                  <thead>
                    <tr>
                      <th>Claim Control (CLM01)</th>
                      <th>Service Date &amp; POS</th>
                      <th>Diagnoses (ICD-10)</th>
                      <th>Service Lines (CPT/HCPCS)</th>
                      <th className="v10-col-num">Total Charge</th>
                      <th>EDI 837P</th>
                    </tr>
                  </thead>
                  <tbody>
                    {superbills.map((sb) => (
                      <tr
                        key={sb.superbill_id}
                        className={
                          sb.superbill_id === selectedSuperbillId ? "is-selected" : undefined
                        }
                      >
                        <td>
                          <div className="v10-cell-primary mono">{sb.claim_control_id}</div>
                          <div className="v10-cell-secondary">
                            <span className="status status-ok">{sb.status}</span>
                            {sb.part2_tpo_consent_attested && (
                              <>
                                {" "}
                                · <span className="tag">Part 2 TPO Attested</span>
                              </>
                            )}
                          </div>
                        </td>
                        <td>
                          <div>{sb.service_date}</div>
                          <div className="v10-cell-secondary mono">
                            POS {sb.place_of_service} · {sb.facility_id}
                          </div>
                        </td>
                        <td>
                          {sb.diagnoses.map((d) => (
                            <div key={d.pointer} className="mono">
                              #{d.pointer} {d.icd10_code}
                            </div>
                          ))}
                        </td>
                        <td>
                          {sb.line_items.map((l) => (
                            <div key={l.line_num} className="mono">
                              {l.cpt_hcpcs_code} ×{l.units} ({formatCents(l.unit_charge_cents)}) → [
                              {l.diagnosis_pointers.join(",")}]
                            </div>
                          ))}
                        </td>
                        <td className="v10-col-num">
                          <strong>{formatCents(sb.total_charge_cents)}</strong>
                        </td>
                        <td>
                          <button
                            type="button"
                            className="btn btn-primary btn-sm"
                            disabled={loadingX12 && selectedSuperbillId === sb.superbill_id}
                            onClick={() => void loadPreviewForSuperbill(sb.superbill_id)}
                          >
                            Preview X12 837P
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* ANSI X12 837P (005010X222A1) 1-Segment-Per-Line Preview */}
        {x12Err && (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{x12Err}</div>
          </div>
        )}

        {x12Preview && (
          <div className="v10-section-divider">
            <div className="v10-head">
              <div className="v10-head-titles">
                <span className="eyebrow">ANSI X12 837P Professional Claim Preview</span>
                <h4 className="v10-subtitle">
                  Claim Control <code>{x12Preview.claim_control_id}</code> · $
                  {x12Preview.formatted_total}
                </h4>
              </div>
              <div className="v10-chip-row">
                <span className="tag tag-mono">IG: {x12Preview.implementation_guide}</span>
                <span className="tag tag-mono">ISA15={x12Preview.usage_indicator}</span>
                <span className="tag tag-mono">{x12Preview.segment_count} segments</span>
                {isaSegmentLength != null && (
                  <span className="tag tag-mono">ISA: {isaSegmentLength}+1 chars</span>
                )}
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => {
                    if (navigator.clipboard) {
                      void navigator.clipboard.writeText(x12Preview.edi_837p).then(() => {
                        setCopiedEdi(true);
                      });
                    }
                  }}
                >
                  {copiedEdi ? "Copied 837P" : "Copy raw EDI"}
                </button>
              </div>
            </div>

            <div className="v10-x12-wrap">
              <pre className="code-box v10-x12-box">{x12LinesText}</pre>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}

// ============================================================================
// Frozen Export #9: PatientAppointmentsPanel (§5.1 + §2.2.5)
// ============================================================================

export function PatientAppointmentsPanel(props: {
  patientId: string;
  patientJwt: string;
}): JSX.Element {
  const { patientId, patientJwt } = props;

  const [appointments, setAppointments] = useState<AppointmentRecord[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [loadErr, setLoadErr] = useState<string | null>(null);

  const [facilityId, setFacilityId] = useState<string>("fac-main");
  const [preferredClinicianId, setPreferredClinicianId] = useState<string>("clinician-demo-1");
  const [preferredLocal, setPreferredLocal] = useState<string>(() => {
    const tomorrow = new Date(Date.now() + 24 * 60 * 60 * 1000);
    tomorrow.setHours(10, 0, 0, 0);
    return toLocalDateTimeInputValue(tomorrow);
  });
  const [durationMinutes, setDurationMinutes] = useState<number>(30);
  const [appointmentType, setAppointmentType] = useState<string>("follow_up");
  const [reason, setReason] = useState<string>("");
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [banner, setBanner] = useState<{ tone: "ok" | "critical"; text: string } | null>(null);

  const loadAppointments = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setLoadErr(null);
      try {
        const list = await api.listPatientAppointments(patientId, patientJwt, signal);
        if (signal?.aborted) return;
        setAppointments([...list].sort((a, b) => a.start_at.localeCompare(b.start_at)));
      } catch (err) {
        if (!signal?.aborted) setLoadErr(parseErrorDetail(err).message);
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [patientId, patientJwt]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadAppointments(controller.signal);
    return () => controller.abort();
  }, [loadAppointments]);

  async function handleRequestSubmit(e: FormEvent) {
    e.preventDefault();
    setBanner(null);

    const isoStart = localInputToIsoUtc(preferredLocal);
    if (!isoStart) {
      setBanner({ tone: "critical", text: "Select a valid preferred date and time." });
      return;
    }
    if (!reason.trim()) {
      setBanner({ tone: "critical", text: "Briefly describe the reason for your visit." });
      return;
    }

    setSubmitting(true);
    try {
      const created = await api.requestPatientAppointment(
        patientId,
        {
          facility_id: facilityId,
          preferred_clinician_id: preferredClinicianId.trim() || "clinician-demo-1",
          clinician_id: preferredClinicianId.trim() || "clinician-demo-1",
          preferred_start_at: isoStart,
          duration_minutes: durationMinutes,
          appointment_type: appointmentType,
          reason: reason.trim(),
        },
        patientJwt
      );
      setAppointments((prev) =>
        [...prev, created].sort((a, b) => a.start_at.localeCompare(b.start_at))
      );
      setReason("");
      setBanner({
        tone: "ok",
        text: `Appointment request submitted (${created.appointment_id} · status: Requested) for ${formatDateTime(created.start_at)}.`,
      });
    } catch (err) {
      setBanner({ tone: "critical", text: parseErrorDetail(err).message });
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="v10-suite">
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">Patient Health Vault · Outpatient Scheduling</span>
            <h3 className="v10-title">Upcoming Visits &amp; Appointment Requests</h3>
            <p className="v10-desc">
              For chest pain, severe shortness of breath, or medical emergencies, call 911
              immediately rather than requesting a clinic visit online.
            </p>
          </div>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void loadAppointments()}
            disabled={loading}
          >
            Refresh
          </button>
        </div>

        {banner && (
          <div className={`notice notice-${banner.tone}`}>
            <div className="v10-notice-body">{banner.text}</div>
          </div>
        )}

        {loadErr ? (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{loadErr}</div>
          </div>
        ) : loading ? (
          <p className="v10-empty">Loading your appointments…</p>
        ) : appointments.length === 0 ? (
          <p className="v10-empty">You have no upcoming or past appointments on file.</p>
        ) : (
          <div className="v10-table-wrap">
            <table className="v10-table">
              <thead>
                <tr>
                  <th>Date &amp; Time</th>
                  <th>Clinician &amp; Clinic</th>
                  <th>Visit Type &amp; Reason</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {appointments.map((appt) => {
                  const meta = appointmentStatusMeta(appt.status);
                  return (
                    <tr key={appt.appointment_id}>
                      <td>
                        <div className="v10-cell-primary">{formatDateTime(appt.start_at)}</div>
                        <div className="v10-cell-secondary">{appt.duration_minutes} min</div>
                      </td>
                      <td>
                        <div className="v10-cell-primary">{appt.clinician_name}</div>
                        <div className="v10-cell-secondary mono">{appt.facility_id}</div>
                      </td>
                      <td>
                        <div>{appt.appointment_type.replace(/_/g, " ")}</div>
                        {appt.reason && <div className="v10-cell-secondary">{appt.reason}</div>}
                      </td>
                      <td>
                        <span className={meta.toneClass}>{meta.label}</span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}

        <form className="v10-subcard v10-form" onSubmit={handleRequestSubmit}>
          <div className="v10-head">
            <div className="v10-head-titles">
              <span className="eyebrow">Self-Service Intake</span>
              <h4 className="v10-subtitle">Request a New Clinic Appointment</h4>
            </div>
          </div>

          <div className="v10-form-grid-3">
            <label className="v10-field">
              <span className="v10-label">Clinic Location</span>
              <select
                className="input input-sm"
                value={facilityId}
                onChange={(e) => setFacilityId(e.target.value)}
              >
                <option value="fac-main">NextEHR Main Outpatient Clinic (fac-main)</option>
                <option value="fac-west">
                  NextEHR Westside Cardiology &amp; Nephrology (fac-west)
                </option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">Preferred Clinician</span>
              <select
                className="input input-sm"
                value={preferredClinicianId}
                onChange={(e) => setPreferredClinicianId(e.target.value)}
              >
                <option value="clinician-demo-1">Dr. Elena Rostova, MD</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">Visit Category</span>
              <select
                className="input input-sm"
                value={appointmentType}
                onChange={(e) => setAppointmentType(e.target.value)}
              >
                <option value="follow_up">Follow-up visit</option>
                <option value="medication_review">Medication &amp; lab review</option>
                <option value="new_visit">New clinical concern</option>
                <option value="telehealth">Telehealth consultation</option>
              </select>
            </label>

            <label className="v10-field">
              <span className="v10-label">Preferred Date &amp; Time *</span>
              <input
                type="datetime-local"
                className="input input-sm"
                value={preferredLocal}
                onChange={(e) => setPreferredLocal(e.target.value)}
                required
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Preferred Duration</span>
              <select
                className="input input-sm"
                value={durationMinutes}
                onChange={(e) => setDurationMinutes(Number(e.target.value))}
              >
                <option value={15}>15 minutes</option>
                <option value={30}>30 minutes</option>
                <option value={45}>45 minutes</option>
              </select>
            </label>

            <label className="v10-field v10-span-full">
              <span className="v10-label">Reason for Visit *</span>
              <textarea
                rows={2}
                className="input input-sm"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="Share questions or symptoms you want to discuss with your clinician"
                required
              />
            </label>
          </div>

          <div className="v10-form-actions">
            <button type="submit" className="btn btn-primary btn-sm" disabled={submitting}>
              {submitting ? "Sending request…" : "Request appointment"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}

// ============================================================================
// Frozen Export #10: PilotDatabaseAndRbacPanel (§5.1 + §1.4 + §3.1 + P0-5)
// ============================================================================

export function PilotDatabaseAndRbacPanel(props: {
  clinicianJwt: string;
  actorRole?: StaffRole;
}): JSX.Element {
  const { clinicianJwt, actorRole } = props;
  const effectiveRole = useMemo(
    () => actorRole ?? decodeStaffRoleFromJwt(clinicianJwt),
    [actorRole, clinicianJwt]
  );
  const isAdmin = effectiveRole === "admin";

  const [dbStatus, setDbStatus] = useState<DbStatusResponse | null>(null);
  const [dbErr, setDbErr] = useState<string | null>(null);
  const [facilities, setFacilities] = useState<FacilityRecord[]>([]);
  const [facErr, setFacErr] = useState<string | null>(null);
  const [rbacMatrix, setRbacMatrix] = useState<RbacMatrixResponse | null>(null);
  const [patients, setPatients] = useState<PatientListEntry[]>([]);
  const [loading, setLoading] = useState<boolean>(true);

  // Add Facility Form (Admin only)
  const [showAddFacility, setShowAddFacility] = useState<boolean>(false);
  const [facId, setFacId] = useState<string>("");
  const [facName, setFacName] = useState<string>("");
  const [facNpi, setFacNpi] = useState<string>("1467560003");
  const [facPos, setFacPos] = useState<string>("11");
  const [facAddress, setFacAddress] = useState<string>("55 Fruit St");
  const [facCity, setFacCity] = useState<string>("Boston");
  const [facState, setFacState] = useState<string>("MA");
  const [facZip, setFacZip] = useState<string>("02114-2696");
  const [facPhone, setFacPhone] = useState<string>("617-555-0188");
  const [creatingFac, setCreatingFac] = useState<boolean>(false);
  const [createFacNotice, setCreateFacNotice] = useState<{
    tone: "ok" | "critical";
    text: string;
  } | null>(null);

  // Dual-Control Admin Vault Shred State (P0-5)
  const [shredTargetId, setShredTargetId] = useState<string>("");
  const [confirmPatientId, setConfirmPatientId] = useState<string>("");
  const [reasonCode, setReasonCode] = useState<AdminShredReasonCode>("duplicate_registration");
  const [primaryStepUpPin, setPrimaryStepUpPin] = useState<string>("");
  const [primaryStepUpToken, setPrimaryStepUpToken] = useState<string>("");
  const [secondAdminId, setSecondAdminId] = useState<string>("admin-demo-2");
  const [secondAdminLoginPin, setSecondAdminLoginPin] = useState<string>("");
  const [secondAdminStepUpPin, setSecondAdminStepUpPin] = useState<string>("");
  const [secondApproverToken, setSecondApproverToken] = useState<string>("");
  const [mintingPrimary, setMintingPrimary] = useState<boolean>(false);
  const [mintingSecond, setMintingSecond] = useState<boolean>(false);
  const [shredding, setShredding] = useState<boolean>(false);
  const [shredErr, setShredErr] = useState<string | null>(null);
  const [shredResult, setShredResult] = useState<AdminShredResponse | null>(null);

  const loadGovernance = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setDbErr(null);
      setFacErr(null);
      const [dbOutcome, facOutcome, rbacOutcome, ptsOutcome] = await Promise.allSettled([
        api.getDbStatus(clinicianJwt, signal),
        api.getFacilities(clinicianJwt, signal),
        api.getRbacMatrix(clinicianJwt, signal),
        api.listPatients(clinicianJwt, signal),
      ]);
      if (signal?.aborted) return;

      if (dbOutcome.status === "fulfilled") {
        setDbStatus(dbOutcome.value);
      } else {
        setDbStatus(null);
        setDbErr(parseErrorDetail(dbOutcome.reason).message);
      }

      if (facOutcome.status === "fulfilled") {
        setFacilities(facOutcome.value);
      } else {
        setFacErr(parseErrorDetail(facOutcome.reason).message);
      }

      if (rbacOutcome.status === "fulfilled") {
        setRbacMatrix(rbacOutcome.value);
      }

      if (ptsOutcome.status === "fulfilled") {
        setPatients(ptsOutcome.value);
      }
      setLoading(false);
    },
    [clinicianJwt]
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadGovernance(controller.signal);
    return () => controller.abort();
  }, [loadGovernance]);

  async function handleCreateFacility(e: FormEvent) {
    e.preventDefault();
    setCreateFacNotice(null);
    if (!isAdmin) {
      setCreateFacNotice({
        tone: "critical",
        text: "Creating facilities requires manage_admin permission (Admin role only).",
      });
      return;
    }
    setCreatingFac(true);
    try {
      const created = await api.createFacility(
        {
          facility_id: facId.trim() || null,
          name: facName.trim(),
          npi: facNpi.trim(),
          pos_code: facPos.trim() || "11",
          address_line: facAddress.trim(),
          city: facCity.trim(),
          state: facState.trim().toUpperCase(),
          postal_code: facZip.trim(),
          phone: facPhone.trim(),
        },
        clinicianJwt
      );
      setFacilities((prev) => [...prev, created]);
      setFacId("");
      setFacName("");
      setShowAddFacility(false);
      setCreateFacNotice({
        tone: "ok",
        text: `Registered facility ${created.name} (${created.facility_id} · NPI ${created.npi}).`,
      });
      void loadGovernance();
    } catch (err) {
      setCreateFacNotice({ tone: "critical", text: parseErrorDetail(err).message });
    } finally {
      setCreatingFac(false);
    }
  }

  async function handleMintPrimaryStepUp() {
    setShredErr(null);
    const target = shredTargetId.trim();
    if (!target) {
      setShredErr("Enter or select the target patient ID before requesting a step-up challenge.");
      return;
    }
    if (!primaryStepUpPin.trim()) {
      setShredErr("Enter Primary Admin step-up PIN (demo admin-demo-1 step-up PIN: 8492).");
      return;
    }
    setMintingPrimary(true);
    try {
      const challenge = await api.stepUpChallenge(
        { action: "admin_shred", target_id: target },
        clinicianJwt
      );
      const verified = await api.stepUpVerify(
        challenge.challenge_id,
        challenge.nonce,
        primaryStepUpPin.trim(),
        clinicianJwt
      );
      setPrimaryStepUpToken(verified.step_up_token);
      setPrimaryStepUpPin("");
    } catch (err) {
      setShredErr(`Primary Admin step-up failed: ${parseErrorDetail(err).message}`);
    } finally {
      setMintingPrimary(false);
    }
  }

  async function handleMintSecondAdminStepUp() {
    setShredErr(null);
    const target = shredTargetId.trim();
    if (!target) {
      setShredErr("Enter or select the target patient ID first.");
      return;
    }
    if (!secondAdminId.trim() || !secondAdminLoginPin.trim() || !secondAdminStepUpPin.trim()) {
      setShredErr(
        "Enter Second Admin ID, login PIN (demo: 4829), and distinct step-up PIN (demo admin-demo-2: 9513)."
      );
      return;
    }
    setMintingSecond(true);
    try {
      const loginRes = await api.clinicianLogin(
        secondAdminId.trim(),
        undefined,
        secondAdminLoginPin.trim()
      );
      const challenge = await api.stepUpChallenge(
        { action: "admin_shred", target_id: target },
        loginRes.access_token
      );
      const verified = await api.stepUpVerify(
        challenge.challenge_id,
        challenge.nonce,
        secondAdminStepUpPin.trim(),
        loginRes.access_token
      );
      setSecondApproverToken(verified.step_up_token);
      setSecondAdminLoginPin("");
      setSecondAdminStepUpPin("");
    } catch (err) {
      setShredErr(`Second Approver step-up failed: ${parseErrorDetail(err).message}`);
    } finally {
      setMintingSecond(false);
    }
  }

  async function handleExecuteAdminShred(e: FormEvent) {
    e.preventDefault();
    setShredErr(null);
    setShredResult(null);

    const target = shredTargetId.trim();
    if (!target || confirmPatientId.trim() !== target) {
      setShredErr("confirm_patient_id must match the target patient ID character-for-character.");
      return;
    }
    if (!primaryStepUpToken.trim()) {
      setShredErr("Mint or paste the Primary Admin X-Step-Up-Token first.");
      return;
    }
    if (!secondApproverToken.trim()) {
      setShredErr("Mint or paste a Second Approver Admin step-up token (distinct Admin sub).");
      return;
    }

    setShredding(true);
    try {
      const res = await api.adminShredPatientVault(
        target,
        {
          confirm_patient_id: confirmPatientId.trim(),
          reason_code: reasonCode,
          second_approver_step_up: secondApproverToken.trim(),
        },
        primaryStepUpToken.trim(),
        clinicianJwt
      );
      setShredResult(res);
      setPrimaryStepUpToken("");
      setSecondApproverToken("");
      setConfirmPatientId("");
      void loadGovernance();
    } catch (err) {
      setShredErr(parseErrorDetail(err).message);
    } finally {
      setShredding(false);
    }
  }

  const matrixRoles = rbacMatrix?.roles?.length ? rbacMatrix.roles : LOCKED_RBAC_ROLES;
  const matrixPermissions =
    rbacMatrix?.all_permissions?.length ? rbacMatrix.all_permissions : ALL_PERMISSIONS_ORDERED;

  const isPostgres = dbStatus?.engine?.toLowerCase().includes("postgres");

  return (
    <div className="v10-suite">
      {/* 1. Live Database Engine & schema_migrations (v001-v003) */}
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">Dual-Engine Clinical Data Repository · Pillar 1</span>
            <h3 className="v10-title">Database Engine, Migrations &amp; Derived Search Index</h3>
            <p className="v10-desc">
              Compile-enforced parity across PostgreSQL 16 (<code>PgRuntimeBridge</code>) and
              SQLite WAL with SHA-256 checksummed <code>schema_migrations</code>.
            </p>
          </div>
          <div className="v10-toolbar">
            {dbStatus && (
              <span className="status status-ok">
                {isPostgres ? "PostgreSQL 16" : "SQLite (WAL)"}
              </span>
            )}
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => void loadGovernance()}
              disabled={loading}
            >
              Refresh status
            </button>
          </div>
        </div>

        {dbErr ? (
          <div className="notice notice-watch">
            <div className="v10-notice-body">
              <strong>Engine Status Restricted:</strong> {dbErr} (Requires{" "}
              <code>manage_admin</code> or <code>physician</code> role.)
            </div>
          </div>
        ) : dbStatus ? (
          <>
            <div className="v10-kpi-strip">
              <div className="v10-kpi-cell">
                <span className="v10-kpi-label">Active DB Engine</span>
                <span className="v10-kpi-val">
                  {isPostgres ? "PostgreSQL 16" : "SQLite"}
                </span>
                <span className="v10-kpi-sub mono">{dbStatus.engine_version}</span>
              </div>
              <div className="v10-kpi-cell">
                <span className="v10-kpi-label">fhir_search_index</span>
                <span className="v10-kpi-val">{dbStatus.search_index_row_count}</span>
                <span className="v10-kpi-sub">General-sensitivity tokens (0 Part 2/GINA)</span>
              </div>
              <div className="v10-kpi-cell">
                <span className="v10-kpi-label">Active KEK Kid</span>
                <span className="v10-kpi-val mono" style={{ fontSize: 16 }}>
                  {dbStatus.active_kek_id}
                </span>
                <span className="v10-kpi-sub">MultiVersionKeyRing canary OK</span>
              </div>
              <div className="v10-kpi-cell">
                <span className="v10-kpi-label">Facilities</span>
                <span className="v10-kpi-val">{dbStatus.facility_count}</span>
                <span className="v10-kpi-sub">ABAC clinic sites</span>
              </div>
            </div>

            <div className="v10-table-wrap">
              <table className="v10-table">
                <thead>
                  <tr>
                    <th>Migration Version</th>
                    <th>Description</th>
                    <th>Applied At (UTC)</th>
                    <th>SHA-256 Checksum</th>
                  </tr>
                </thead>
                <tbody>
                  {dbStatus.migrations.map((m) => (
                    <tr key={m.version}>
                      <td className="mono">
                        <strong>{m.version}</strong>
                      </td>
                      <td>{m.description}</td>
                      <td className="mono">{formatDateTime(m.applied_at)}</td>
                      <td className="mono" title={m.checksum_sha256}>
                        {shortHash(m.checksum_sha256, 18)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        ) : (
          <p className="v10-empty">Loading database engine telemetry…</p>
        )}
      </section>

      {/* 2. Multi-Facility Directory & Admin Facility Creator */}
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">Multi-Facility ABAC &amp; X12 2010AA Billing Entities</span>
            <h3 className="v10-title">Clinic Facilities Directory</h3>
          </div>
          {isAdmin ? (
            <button
              type="button"
              className="btn btn-primary btn-sm"
              onClick={() => {
                setShowAddFacility((v) => !v);
                setCreateFacNotice(null);
              }}
            >
              {showAddFacility ? "Close form" : "+ Add Facility"}
            </button>
          ) : (
            <span className="tag">Admin role required to add facilities</span>
          )}
        </div>

        {createFacNotice && (
          <div className={`notice notice-${createFacNotice.tone}`}>
            <div className="v10-notice-body">{createFacNotice.text}</div>
          </div>
        )}

        {facErr && (
          <div className="notice notice-critical">
            <div className="v10-notice-body">{facErr}</div>
          </div>
        )}

        {showAddFacility && isAdmin && (
          <form className="v10-subcard v10-form" onSubmit={handleCreateFacility}>
            <div className="v10-form-grid-3">
              <label className="v10-field">
                <span className="v10-label">
                  <span>Facility ID</span>
                  <span className="v10-hint">Optional slug</span>
                </span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={facId}
                  onChange={(e) => setFacId(e.target.value)}
                  placeholder="fac-north"
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Facility Name *</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={facName}
                  onChange={(e) => setFacName(e.target.value)}
                  placeholder="NextEHR North Shore Specialty"
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">
                  <span>10-Digit Billing NPI *</span>
                  <span className="v10-hint">Luhn-valid</span>
                </span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={facNpi}
                  onChange={(e) => setFacNpi(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">POS Code</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={facPos}
                  onChange={(e) => setFacPos(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Street Address *</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={facAddress}
                  onChange={(e) => setFacAddress(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">City *</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={facCity}
                  onChange={(e) => setFacCity(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">State *</span>
                <input
                  type="text"
                  maxLength={2}
                  className="input input-sm"
                  value={facState}
                  onChange={(e) => setFacState(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">
                  <span>9-Digit ZIP+4 (N403) *</span>
                  <span className="v10-hint">e.g. 02114-2696</span>
                </span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={facZip}
                  onChange={(e) => setFacZip(e.target.value)}
                  required
                />
              </label>

              <label className="v10-field">
                <span className="v10-label">Phone *</span>
                <input
                  type="tel"
                  className="input input-sm"
                  value={facPhone}
                  onChange={(e) => setFacPhone(e.target.value)}
                  required
                />
              </label>
            </div>

            <div className="v10-form-actions">
              <button
                type="button"
                className="btn btn-sm"
                onClick={() => setShowAddFacility(false)}
                disabled={creatingFac}
              >
                Cancel
              </button>
              <button type="submit" className="btn btn-primary btn-sm" disabled={creatingFac}>
                {creatingFac ? "Creating…" : "Create facility"}
              </button>
            </div>
          </form>
        )}

        {facilities.length === 0 ? (
          <p className="v10-empty">No facilities returned.</p>
        ) : (
          <div className="v10-table-wrap">
            <table className="v10-table">
              <thead>
                <tr>
                  <th>Facility ID</th>
                  <th>Clinic Name</th>
                  <th>Billing NPI</th>
                  <th>POS</th>
                  <th>Address (X12 2010AA ZIP+4)</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {facilities.map((f) => (
                  <tr key={f.facility_id}>
                    <td className="mono">
                      <strong>{f.facility_id}</strong>
                    </td>
                    <td>{f.name}</td>
                    <td className="mono">{f.npi}</td>
                    <td className="mono">{f.pos_code}</td>
                    <td>
                      {f.address_line}, {f.city}, {f.state}{" "}
                      <span className="mono">{f.postal_code}</span> · {f.phone}
                    </td>
                    <td>
                      <span className={`status ${f.active ? "status-ok" : "status-indeterminate"}`}>
                        {f.active ? "Active" : "Inactive"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* 3. Deterministic 4 x 14 RBAC Permissions Matrix */}
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">Server-Enforced Access Control · §3.1.A</span>
            <h3 className="v10-title">4 × 14 Staff RBAC Permissions Matrix</h3>
            <p className="v10-desc">
              Permissions are evaluated server-side per request; Physician lacks{" "}
              <code>manage_admin</code> and <code>shred_vault</code>, while Admin has zero clinical
              chart or prescribing access.
            </p>
          </div>
          {effectiveRole && <span className="tag tag-mono">Active role: {effectiveRole}</span>}
        </div>

        <div className="v10-table-wrap">
          <table className="v10-table v10-rbac-table">
            <thead>
              <tr>
                <th>Permission</th>
                {matrixRoles.map((r) => (
                  <th
                    key={r.role}
                    className={`v10-col-center ${
                      effectiveRole === r.role ? "is-active-role" : ""
                    }`}
                  >
                    <div>{r.label}</div>
                    <div className="mono" style={{ fontWeight: 400, textTransform: "none" }}>
                      {r.permissions.length}/{matrixPermissions.length}
                    </div>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {matrixPermissions.map((perm) => (
                <tr key={perm}>
                  <td>
                    <div className="v10-cell-primary">
                      {PERMISSION_LABELS[perm] ?? perm}
                    </div>
                    <div className="v10-cell-secondary mono">{perm}</div>
                  </td>
                  {matrixRoles.map((r) => {
                    const allowed = r.permissions.includes(perm);
                    return (
                      <td
                        key={r.role}
                        className={`v10-col-center ${
                          effectiveRole === r.role ? "is-active-role" : ""
                        }`}
                      >
                        <span className={allowed ? "v10-perm-yes" : "v10-perm-no"}>
                          {allowed ? "Allowed" : "—"}
                        </span>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* 4. Dual-Control Admin Vault Crypto-Shred (P0-5) */}
      <section className="v10-card">
        <div className="v10-head">
          <div className="v10-head-titles">
            <span className="eyebrow">Two-Person Rule · Anti-Resurrection Tombstone (P0-5)</span>
            <h3 className="v10-title">Dual-Control Admin Vault Crypto-Shred</h3>
            <p className="v10-desc">
              Irreversibly destroys a patient&apos;s wrapped DEK and all patient-scoped rows across
              every table while preserving the zero-PHI HMAC audit chain. Requires step-up tokens
              from <strong>two distinct Admin accounts</strong> using their dedicated step-up PINs.
            </p>
          </div>
          <span className={`status ${isAdmin ? "status-watch" : "status-indeterminate"}`}>
            {isAdmin ? "Admin Dual-Control Armed" : "Admin Role Required"}
          </span>
        </div>

        {!isAdmin && (
          <div className="notice notice-info">
            <div className="v10-notice-body">
              Signed in as <code>{effectiveRole ?? "non-admin"}</code>. Dual-control vault
              shredding requires <code>shred_vault</code> (<code>admin-demo-1</code> step-up PIN{" "}
              <code>8492</code> + <code>admin-demo-2</code> step-up PIN <code>9513</code>).
            </div>
          </div>
        )}

        {shredResult && (
          <div className="notice notice-ok" role="status">
            <div className="v10-notice-body">
              <strong>
                Patient Vault Crypto-Shredded ({shredResult.patient_id}):
              </strong>{" "}
              Wrapped DEK destroyed, anti-resurrection 410/401 tombstone active, HMAC audit chain
              preserved ({shredResult.audit_chain_preserved ? "verified" : "alert"}).
              {shredResult.audit_id ? ` Audit ID: ${shredResult.audit_id}` : ""}
            </div>
          </div>
        )}

        {shredErr && (
          <div className="notice notice-critical" role="alert">
            <div className="v10-notice-body">{shredErr}</div>
          </div>
        )}

        <form className="v10-subcard v10-form" onSubmit={handleExecuteAdminShred}>
          <div className="v10-form-grid-3">
            <label className="v10-field">
              <span className="v10-label">Target Patient ID *</span>
              <input
                type="text"
                list="v10-admin-shred-patients"
                className="input input-sm mono"
                value={shredTargetId}
                onChange={(e) => setShredTargetId(e.target.value)}
                placeholder="e.g. newly registered test patient ID"
                disabled={!isAdmin}
                required
              />
              <datalist id="v10-admin-shred-patients">
                {patients.map((p) => (
                  <option key={p.patient_id} value={p.patient_id}>
                    {p.display_name}
                  </option>
                ))}
              </datalist>
            </label>

            <label className="v10-field">
              <span className="v10-label">Type Patient ID to Confirm *</span>
              <input
                type="text"
                className="input input-sm mono"
                value={confirmPatientId}
                onChange={(e) => setConfirmPatientId(e.target.value)}
                placeholder="Must match target ID exactly"
                disabled={!isAdmin}
                required
              />
            </label>

            <label className="v10-field">
              <span className="v10-label">Governance Reason Code *</span>
              <select
                className="input input-sm"
                value={reasonCode}
                onChange={(e) => setReasonCode(e.target.value as AdminShredReasonCode)}
                disabled={!isAdmin}
              >
                <option value="duplicate_registration">duplicate_registration</option>
                <option value="test_record">test_record</option>
                <option value="verified_patient_request">verified_patient_request</option>
              </select>
            </label>
          </div>

          <div className="v10-form-grid-2">
            {/* Primary Admin Step-Up */}
            <div className="v10-subcard-canvas">
              <div className="v10-head">
                <span className="v10-label">1. Primary Admin Step-Up (X-Step-Up-Token)</span>
                {primaryStepUpToken && <span className="status status-ok">Verified</span>}
              </div>
              <label className="v10-field">
                <span className="v10-hint">
                  Distinct step-up PIN (demo <code>admin-demo-1</code>: <code>8492</code>; login
                  PIN 4829 is rejected)
                </span>
                <div className="v10-toolbar">
                  <input
                    type="password"
                    className="input input-sm mono"
                    style={{ flex: 1 }}
                    value={primaryStepUpPin}
                    onChange={(e) => setPrimaryStepUpPin(e.target.value)}
                    placeholder="Primary step-up PIN"
                    disabled={!isAdmin || mintingPrimary}
                  />
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={!isAdmin || mintingPrimary}
                    onClick={() => void handleMintPrimaryStepUp()}
                  >
                    {mintingPrimary ? "Verifying…" : "Verify 1st Admin"}
                  </button>
                </div>
              </label>
              <label className="v10-field">
                <span className="v10-label">Primary Step-Up Token</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={primaryStepUpToken}
                  onChange={(e) => setPrimaryStepUpToken(e.target.value)}
                  placeholder="Minted via step-up/verify or paste token"
                  disabled={!isAdmin}
                />
              </label>
            </div>

            {/* Second Approver Admin Step-Up */}
            <div className="v10-subcard-canvas">
              <div className="v10-head">
                <span className="v10-label">2. Second Distinct Admin Approver</span>
                {secondApproverToken && <span className="status status-ok">Verified</span>}
              </div>
              <div className="v10-form-grid-3">
                <label className="v10-field">
                  <span className="v10-hint">2nd Admin ID</span>
                  <input
                    type="text"
                    className="input input-sm mono"
                    value={secondAdminId}
                    onChange={(e) => setSecondAdminId(e.target.value)}
                    placeholder="admin-demo-2"
                    disabled={!isAdmin || mintingSecond}
                  />
                </label>
                <label className="v10-field">
                  <span className="v10-hint">Login PIN (4829)</span>
                  <input
                    type="password"
                    className="input input-sm mono"
                    value={secondAdminLoginPin}
                    onChange={(e) => setSecondAdminLoginPin(e.target.value)}
                    placeholder="4829"
                    disabled={!isAdmin || mintingSecond}
                  />
                </label>
                <label className="v10-field">
                  <span className="v10-hint">Step-Up PIN (9513)</span>
                  <input
                    type="password"
                    className="input input-sm mono"
                    value={secondAdminStepUpPin}
                    onChange={(e) => setSecondAdminStepUpPin(e.target.value)}
                    placeholder="9513"
                    disabled={!isAdmin || mintingSecond}
                  />
                </label>
              </div>
              <div className="v10-toolbar">
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!isAdmin || mintingSecond}
                  onClick={() => void handleMintSecondAdminStepUp()}
                >
                  {mintingSecond ? "Verifying…" : "Verify 2nd Admin (Co-Sign)"}
                </button>
              </div>
              <label className="v10-field">
                <span className="v10-label">second_approver_step_up Token</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  value={secondApproverToken}
                  onChange={(e) => setSecondApproverToken(e.target.value)}
                  placeholder="Distinct Admin step-up token"
                  disabled={!isAdmin}
                />
              </label>
            </div>
          </div>

          <div className="v10-form-actions">
            <button
              type="submit"
              className="btn btn-danger btn-sm"
              disabled={
                !isAdmin ||
                shredding ||
                !shredTargetId.trim() ||
                confirmPatientId.trim() !== shredTargetId.trim() ||
                !primaryStepUpToken.trim() ||
                !secondApproverToken.trim()
              }
            >
              {shredding
                ? "Executing cryptographic shred…"
                : "Execute Dual-Control Vault Crypto-Shred"}
            </button>
          </div>
        </form>
      </section>
    </div>
  );
}
