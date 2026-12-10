import React, { useEffect, useState } from "react";
import { ApiError, api } from "../api";
import {
  AuditHeadAnchor,
  DemoAccountsInfo,
  Hti1DsiAttributesResponse,
  PilotDashboardSummary,
  PilotRotateKekResponse,
  SecurityPosture,
  StaffRole,
  ValidationResult,
} from "../types";
import { Hti1DsiPanel } from "../components/ClinicalSuiteV09";
import { PilotDatabaseAndRbacPanel } from "../components/ClinicalSuiteV10";
import { Download, KeyRound, LogOut, ShieldAlert, Upload } from "lucide-react";
import "../styles/workspace.css";

const SESSION_STAFF_KEYS = [
  "nextehr_clinician_id",
  "nextehr_clinician_name",
  "nextehr_clinician_role",
  "nextehr_clinician_facility_id",
  "nextehr_clinician_permitted_facilities",
];

function normalizeStaffRole(raw?: string | null): StaffRole {
  switch (raw) {
    case "nurse_ma":
      return "nurse_ma";
    case "front_desk":
      return "front_desk";
    case "admin":
      return "admin";
    case "physician":
    case "attending_physician":
    case "clinician":
    case "nurse_practitioner":
    case "np":
    case "pa":
    default:
      return "physician";
  }
}

function decodeStaffJwtClaims(tok?: string): {
  sub?: string;
  displayName?: string;
  role: StaffRole;
  facilityId?: string;
} {
  if (!tok) {
    return {
      role: normalizeStaffRole(sessionStorage.getItem("nextehr_clinician_role")),
      facilityId: sessionStorage.getItem("nextehr_clinician_facility_id") ?? undefined,
    };
  }
  try {
    const part = tok.split(".")[1];
    if (!part) throw new Error("malformed");
    const payload = JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as {
      sub?: string;
      display_name?: string;
      role?: string;
      facility_id?: string;
    };
    return {
      sub: payload.sub,
      displayName: payload.display_name,
      role: normalizeStaffRole(payload.role ?? sessionStorage.getItem("nextehr_clinician_role")),
      facilityId:
        payload.facility_id ?? sessionStorage.getItem("nextehr_clinician_facility_id") ?? "fac-main",
    };
  } catch {
    return {
      role: normalizeStaffRole(sessionStorage.getItem("nextehr_clinician_role")),
      facilityId: sessionStorage.getItem("nextehr_clinician_facility_id") ?? "fac-main",
    };
  }
}

/** Returns a stored JWT only if it is well-formed and not (nearly) expired; otherwise clears it. */
function readStoredJwt(key: string, relatedKeys: string[] = []): string | undefined {
  const tok = sessionStorage.getItem(key);
  if (!tok) return undefined;
  try {
    const part = tok.split(".")[1];
    if (!part) throw new Error("malformed");
    const payload = JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as { exp?: number };
    if (typeof payload.exp === "number" && payload.exp * 1000 <= Date.now() + 30_000) {
      throw new Error("expired");
    }
    return tok;
  } catch {
    for (const k of [key, ...relatedKeys]) sessionStorage.removeItem(k);
    return undefined;
  }
}

const PILOT_ROLE_PRESETS: {
  id: string;
  label: string;
  role: StaffRole;
  roleBadge: string;
  loginPin: string;
  stepUpHint: string;
}[] = [
  {
    id: "admin-demo-1",
    label: "Sam Patel, MHA (Admin)",
    role: "admin",
    roleBadge: "Admin",
    loginPin: "4829",
    stepUpHint: "Step-up PIN 8492",
  },
  {
    id: "clinician-demo-1",
    label: "Dr. Elena Rostova (Physician)",
    role: "physician",
    roleBadge: "Physician",
    loginPin: "4829",
    stepUpHint: "Step-up PIN 7391",
  },
  {
    id: "nurse-demo-1",
    label: "Maya Lin, RN (Nurse/MA)",
    role: "nurse_ma",
    roleBadge: "Nurse/MA",
    loginPin: "4829",
    stepUpHint: "Step-up PIN 6284",
  },
  {
    id: "frontdesk-demo-1",
    label: "Jordan Diaz (Front Desk)",
    role: "front_desk",
    roleBadge: "Front Desk",
    loginPin: "4829",
    stepUpHint: "Step-up PIN 5173",
  },
];

const ROLE_DISPLAY_LABEL: Record<StaffRole, string> = {
  physician: "Physician",
  nurse_ma: "Nurse / MA",
  front_desk: "Front Desk",
  admin: "Admin",
};

const SAMPLE_FHIR = JSON.stringify(
  {
    resourceType: "MedicationRequest",
    id: "med-test",
    status: "draft",
    intent: "proposal",
    subject: { reference: "Patient/patient-maria-garcia" },
    medicationCodeableConcept: {
      coding: [
        {
          system: "http://www.nlm.nih.gov/research/umls/rxnorm",
          code: "2193",
          display: "Ceftriaxone",
        },
      ],
    },
  },
  null,
  2
);

export function PilotPage() {
  const [clinicianJwt, setClinicianJwt] = useState<string | undefined>(() =>
    readStoredJwt("nextehr_clinician_jwt", SESSION_STAFF_KEYS)
  );
  const initialClaims = decodeStaffJwtClaims(clinicianJwt);
  const [clinicianId, setClinicianId] = useState(
    () => initialClaims.sub ?? sessionStorage.getItem("nextehr_clinician_id") ?? "admin-demo-1"
  );
  const [actorRole, setActorRole] = useState<StaffRole>(() => initialClaims.role);
  const [facilityId, setFacilityId] = useState<string>(
    () => initialClaims.facilityId ?? "fac-main"
  );
  const [clinicianPasscode, setClinicianPasscode] = useState("");
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [demoInfo, setDemoInfo] = useState<DemoAccountsInfo | null>(null);

  const [dash, setDash] = useState<PilotDashboardSummary | null>(null);
  const [anchor, setAnchor] = useState<AuditHeadAnchor | null>(null);
  const [posture, setPosture] = useState<SecurityPosture | null>(null);
  const [dsiAttributes, setDsiAttributes] = useState<Hti1DsiAttributesResponse | null>(null);
  const [dsiLoading, setDsiLoading] = useState(false);
  const [dsiErr, setDsiErr] = useState<string | null>(null);
  const [sus, setSus] = useState(87.5);
  const [tlx, setTlx] = useState(22);
  const [notes, setNotes] = useState("Zero-chrome cards cut chart lookup time dramatically.");
  const [fbSaved, setFbSaved] = useState(false);
  const [submittingFb, setSubmittingFb] = useState(false);
  const [actionErr, setActionErr] = useState<string | null>(null);

  const [fhirInput, setFhirInput] = useState(SAMPLE_FHIR);
  const [valResult, setValResult] = useState<ValidationResult | null>(null);

  const [ndjsonPreview, setNdjsonPreview] = useState<string | null>(null);
  const [exportingNdjson, setExportingNdjson] = useState(false);
  const [ndjsonImportText, setNdjsonImportText] = useState("");
  const [importingNdjson, setImportingNdjson] = useState(false);
  const [ndjsonImportResult, setNdjsonImportResult] = useState<{
    imported_count: number;
    patient_count: number;
    patient_ids: string[];
  } | null>(null);

  // Secretless P0-1 Runtime KEK rotation + Admin Step-Up PIN
  const [newKekId, setNewKekId] = useState("kms-kek-v2");
  const [adminStepUpPin, setAdminStepUpPin] = useState("");
  const [rotatingKek, setRotatingKek] = useState(false);
  const [kekRotateResult, setKekRotateResult] = useState<PilotRotateKekResponse | null>(null);

  const canViewPilotTelemetry = actorRole === "admin" || actorRole === "physician";
  const isAdmin = actorRole === "admin";
  const isLivePhi = posture?.data_class === "live_phi";

  useEffect(() => {
    if (clinicianJwt) return;
    const controller = new AbortController();
    api.demoAccounts(controller.signal).then(setDemoInfo).catch(() => null);
    return () => controller.abort();
  }, [clinicianJwt]);

  async function load(jwt: string, role: StaffRole, facId?: string, signal?: AbortSignal) {
    if (role !== "admin" && role !== "physician") {
      setDash(null);
      setAnchor(null);
      setPosture(null);
      setDsiAttributes(null);
      setDsiLoading(false);
      return;
    }
    // pilotDashboard is the single auth probe: a stale token yields one 401 (then logout)
    // instead of parallel 401s.
    const d = await api.pilotDashboard(jwt, signal, facId);
    if (signal?.aborted) return;
    setDsiLoading(true);
    setDsiErr(null);
    const [a, p, dsiOutcome] = await Promise.all([
      api.auditAnchor(jwt, signal, facId),
      api.securityPosture(jwt, signal, facId),
      api
        .getDsiAttributes(jwt, signal, facId)
        .then((res) => ({ ok: true as const, res }))
        .catch((err: unknown) => ({ ok: false as const, err })),
    ]);
    if (signal?.aborted) return;
    setDash(d);
    setAnchor(a);
    setPosture(p);
    setDsiLoading(false);
    if (dsiOutcome.ok) {
      setDsiAttributes(dsiOutcome.res);
      setDsiErr(null);
    } else {
      const err = dsiOutcome.err;
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError && err.status === 401) throw err;
      setDsiErr(err instanceof Error ? err.message : String(err));
    }
  }

  function handleLogout(nextPresetId?: string) {
    sessionStorage.removeItem("nextehr_clinician_jwt");
    for (const k of SESSION_STAFF_KEYS) sessionStorage.removeItem(k);
    setClinicianJwt(undefined);
    if (nextPresetId) {
      setClinicianId(nextPresetId);
      setClinicianPasscode("4829");
    }
    setDash(null);
    setAnchor(null);
    setPosture(null);
    setDsiAttributes(null);
    setDsiLoading(false);
    setDsiErr(null);
    setValResult(null);
    setNdjsonPreview(null);
    setNdjsonImportText("");
    setNdjsonImportResult(null);
    setNewKekId("kms-kek-v2");
    setAdminStepUpPin("");
    setKekRotateResult(null);
    setActionErr(null);
  }

  useEffect(() => {
    if (!clinicianJwt) return;
    const claims = decodeStaffJwtClaims(clinicianJwt);
    setActorRole(claims.role);
    if (claims.facilityId) setFacilityId(claims.facilityId);
    const controller = new AbortController();
    load(clinicianJwt, claims.role, claims.facilityId, controller.signal).catch((err) => {
      if (err instanceof DOMException && err.name === "AbortError") return;
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setActionErr(err instanceof Error ? err.message : String(err));
    });
    return () => controller.abort();
  }, [clinicianJwt]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setLoginErr(null);
    try {
      const res = await api.clinicianLogin(clinicianId.trim(), undefined, clinicianPasscode);
      const claims = decodeStaffJwtClaims(res.access_token);
      const resolvedRole = res.role ? normalizeStaffRole(res.role) : claims.role;
      const resolvedFacility = res.facility_id ?? claims.facilityId ?? "fac-main";
      const permittedFacilities = res.permitted_facilities ?? res.facilities;
      sessionStorage.setItem("nextehr_clinician_jwt", res.access_token);
      sessionStorage.setItem("nextehr_clinician_id", res.clinician_id);
      sessionStorage.setItem("nextehr_clinician_name", res.display_name);
      sessionStorage.setItem("nextehr_clinician_role", resolvedRole);
      sessionStorage.setItem("nextehr_clinician_facility_id", resolvedFacility);
      if (permittedFacilities && permittedFacilities.length > 0) {
        sessionStorage.setItem(
          "nextehr_clinician_permitted_facilities",
          JSON.stringify(permittedFacilities)
        );
      }
      setClinicianId(res.clinician_id);
      setActorRole(resolvedRole);
      setFacilityId(resolvedFacility);
      setClinicianJwt(res.access_token);
      setClinicianPasscode("");
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleSubmitFeedback(e: React.FormEvent) {
    e.preventDefault();
    if (!clinicianJwt || submittingFb || !canViewPilotTelemetry) return;
    setSubmittingFb(true);
    setFbSaved(false);
    setActionErr(null);
    try {
      await api.pilotFeedback(
        {
          clinician_id: clinicianId,
          sus_score: sus,
          nasa_tlx_load: tlx,
          notes,
        },
        clinicianJwt,
        facilityId
      );
      setFbSaved(true);
      await load(clinicianJwt, actorRole, facilityId);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setActionErr(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmittingFb(false);
    }
  }

  async function handleValidate() {
    if (!clinicianJwt) return;
    setActionErr(null);
    try {
      const parsed = JSON.parse(fhirInput);
      const res = await api.validateFhir(parsed, clinicianJwt, facilityId);
      setValResult(res);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        handleLogout();
        return;
      }
      setActionErr(e instanceof Error ? e.message : String(e));
    }
  }

  async function mintAdminStepUpToken(action: "rotate_kek" | "bulk_fhir"): Promise<string> {
    if (!clinicianJwt) throw new Error("Sign in required.");
    const pin = adminStepUpPin.trim();
    if (!pin) {
      throw new Error("Enter your distinct Admin step-up PIN (demo: 8492) before proceeding.");
    }
    const challenge = await api.stepUpChallenge({ action }, clinicianJwt, facilityId);
    const verified = await api.stepUpVerify(
      challenge.challenge_id,
      challenge.nonce,
      pin,
      clinicianJwt,
      facilityId
    );
    return verified.step_up_token;
  }

  async function handleBulkExportNdjson() {
    if (!clinicianJwt || exportingNdjson || !isAdmin) return;
    setExportingNdjson(true);
    setActionErr(null);
    try {
      const stepUpToken = await mintAdminStepUpToken("bulk_fhir");
      const ndjson = await api.bulkExportNdjson(clinicianJwt, undefined, stepUpToken, facilityId);
      setNdjsonPreview(ndjson);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && !adminStepUpPin.trim()) {
        handleLogout();
        return;
      }
      setActionErr(err instanceof Error ? err.message : String(err));
    } finally {
      setExportingNdjson(false);
    }
  }

  async function handleBulkImportNdjson() {
    if (!clinicianJwt || importingNdjson || !ndjsonImportText.trim() || !isAdmin) return;
    setImportingNdjson(true);
    setNdjsonImportResult(null);
    setActionErr(null);
    try {
      const stepUpToken = await mintAdminStepUpToken("bulk_fhir");
      const res = await api.bulkImportNdjson(
        ndjsonImportText,
        clinicianJwt,
        stepUpToken,
        facilityId
      );
      setNdjsonImportResult(res);
      await load(clinicianJwt, actorRole, facilityId);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401 && !adminStepUpPin.trim()) {
        handleLogout();
        return;
      }
      setActionErr(err instanceof Error ? err.message : String(err));
    } finally {
      setImportingNdjson(false);
    }
  }

  async function handleRotateKek(e: React.FormEvent) {
    e.preventDefault();
    if (!clinicianJwt || rotatingKek || !isAdmin || isLivePhi) return;
    const trimmedId = newKekId.trim();
    if (!trimmedId) {
      setActionErr("Target pre-provisioned KEK ID is required (e.g. kms-kek-v2).");
      return;
    }
    if (!adminStepUpPin.trim()) {
      setActionErr("Distinct Admin step-up PIN is required (demo: 8492).");
      return;
    }
    setRotatingKek(true);
    setKekRotateResult(null);
    setActionErr(null);
    try {
      const stepUpToken = await mintAdminStepUpToken("rotate_kek");
      const res = await api.rotateKek(
        { new_kek_id: trimmedId },
        clinicianJwt,
        stepUpToken,
        facilityId
      );
      setKekRotateResult(res);
      setAdminStepUpPin("");
      await load(clinicianJwt, actorRole, facilityId);
    } catch (err) {
      setActionErr(err instanceof Error ? err.message : String(err));
    } finally {
      setRotatingKek(false);
    }
  }

  if (!clinicianJwt) {
    return (
      <div className="ws-auth">
        <div className="card auth-card">
          <span className="eyebrow">Pilot, DB engine &amp; RBAC console</span>
          <h1 className="auth-title">Staff &amp; Admin sign-in</h1>
          <p className="auth-lede">
            Database engine telemetry, PostgreSQL 16 / SQLite migrations, 4×14 RBAC governance,
            secretless KEK rotation, and the US Core validator sit behind role-scoped JWT auth.
          </p>
          {demoInfo?.enabled !== false && (
            <>
              <div className="auth-hint">
                Demo login PIN <span className="mono">4829</span> · Distinct step-up PINs: Admin{" "}
                <span className="mono">8492</span> (2nd Admin <span className="mono">admin-demo-2</span>:{" "}
                <span className="mono">9513</span>) · Physician <span className="mono">7391</span>
              </div>
              <div className="ws-role-presets" role="group" aria-label="Demo staff presets">
                {PILOT_ROLE_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    className={`ws-role-preset${clinicianId === preset.id ? " is-active" : ""}`}
                    onClick={() => {
                      setClinicianId(preset.id);
                      setClinicianPasscode(preset.loginPin);
                      setLoginErr(null);
                    }}
                  >
                    <span className="ws-role-preset-title">{preset.label}</span>
                    <span className="ws-role-preset-sub">
                      {preset.id} · {preset.stepUpHint}
                    </span>
                  </button>
                ))}
              </div>
            </>
          )}
          <form className="auth-form" onSubmit={handleLogin}>
            <label>
              Staff / Clinician ID
              <input
                className="input"
                placeholder="admin-demo-1"
                value={clinicianId}
                onChange={(e) => setClinicianId(e.target.value)}
                autoComplete="username"
                required
              />
            </label>
            <label>
              Login PIN / Passcode
              <input
                className="input"
                type="password"
                placeholder="Login PIN (demo: 4829)"
                value={clinicianPasscode}
                onChange={(e) => setClinicianPasscode(e.target.value)}
                autoComplete="current-password"
                required
              />
            </label>
            {loginErr && (
              <div className="notice notice-critical" role="alert" style={{ marginBottom: 0 }}>
                {loginErr}
              </div>
            )}
            <button type="submit" className="btn btn-primary">
              Sign in to pilot &amp; governance console
            </button>
          </form>
        </div>
      </div>
    );
  }

  const runtimeVersion = posture?.version ?? "1.0.0";

  return (
    <div className="container">
      <div className="page-head">
        <div>
          <span className="eyebrow">Pilot, DB engine &amp; validator · zero-PHI</span>
          <h1 className="page-title">Shadow-pilot &amp; governance console</h1>
          <p className="page-lede">
            Dual-engine PostgreSQL 16 + SQLite migrations, multi-facility 4×14 RBAC matrix,
            secretless KEK ring promotion, external audit head verification, ONC HTI-1
            §170.315(b)(11) DSI transparency, and US Core 6.1 profile validation.
          </p>
        </div>
        <div className="nav-pills">
          <span className="tag">{ROLE_DISPLAY_LABEL[actorRole]}</span>
          <span className="tag tag-mono">{facilityId}</span>
          <button type="button" className="btn btn-sm" onClick={() => handleLogout()}>
            <LogOut size={14} /> Sign out <span className="mono">{clinicianId}</span>
          </button>
        </div>
      </div>

      {actionErr && (
        <div className="notice notice-critical" role="alert">
          {actionErr}
        </div>
      )}

      {!canViewPilotTelemetry && (
        <div className="notice notice-watch" role="status">
          <ShieldAlert size={15} />
          <div>
            <strong>Role-restricted telemetry ({ROLE_DISPLAY_LABEL[actorRole]}):</strong> System
            security posture, audit anchor, and pilot metrics require <code>manage_admin</code> or{" "}
            <code>Physician</code> role, and KEK rotation / facility management require{" "}
            <code>Admin</code>.{" "}
            <button
              type="button"
              className="link"
              onClick={() => handleLogout("admin-demo-1")}
            >
              Switch to Sam Patel, MHA (Admin · admin-demo-1)
            </button>
          </div>
        </div>
      )}

      {dash && (
        <div className="grid-2">
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">Clinical workflow metrics</h3>
            </div>
            <dl className="sh-metrics">
              <dt>Total copilot queries</dt>
              <dd>{dash.total_queries}</dd>
              <dt>Avg query latency</dt>
              <dd>{dash.avg_latency_ms} ms</dd>
              <dt>Proposals created / signed</dt>
              <dd>
                {dash.total_proposals} / {dash.committed_proposals}
              </dd>
              <dt>Mean SUS score</dt>
              <dd>{dash.avg_sus_score ?? "—"}</dd>
              <dt>Mean NASA-TLX load</dt>
              <dd>{dash.avg_nasa_tlx ?? "—"}</dd>
            </dl>
          </div>

          <div className="card">
            <div className="card-header">
              <h3 className="card-title">External audit chain anchor</h3>
              <span className="tag tag-mono">HMAC-SHA256 signed</span>
            </div>
            {anchor && (
              <dl className="sh-kv">
                <dt>Chain length</dt>
                <dd className="mono">{anchor.chain_length}</dd>
                <dt>Latest audit ID</dt>
                <dd className="mono">{anchor.latest_audit_id}</dd>
                <dt>Head HMAC</dt>
                <dd className="mono">{anchor.chain_head_hmac.slice(0, 24)}…</dd>
                <dt>Anchor signature</dt>
                <dd className="mono">{anchor.anchor_signature.slice(0, 24)}…</dd>
              </dl>
            )}
          </div>
        </div>
      )}

      {posture && (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">System security &amp; terminology posture</h3>
            <span
              className={posture.audit_chain_valid ? "status status-ok" : "status status-critical"}
            >
              {posture.audit_chain_valid ? "Audit chain verified" : "Audit chain error"}
            </span>
          </div>
          <dl className="sh-kv">
            <dt>Kernel version</dt>
            <dd className="mono">
              v{posture.version}
              {posture.db_engine ? ` · engine ${posture.db_engine}` : ""} · data class{" "}
              {posture.data_class}
            </dd>
            <dt>Active KEK ID</dt>
            <dd className="mono">{posture.active_kek_id}</dd>
            <dt>Terminology pack</dt>
            <dd className="mono">
              {posture.terminology_manifest.pack_id} ({posture.terminology_manifest.version}) ·
              SHA-256 {posture.terminology_manifest.dataset_sha256.slice(0, 16)}…
            </dd>
            <dt>Lexicon coverage</dt>
            <dd>
              {posture.terminology_manifest.drug_count} drugs ·{" "}
              {posture.terminology_manifest.combo_count} combos ·{" "}
              {posture.terminology_manifest.analyte_count} LOINC analytes
            </dd>
          </dl>
        </div>
      )}

      <PilotDatabaseAndRbacPanel clinicianJwt={clinicianJwt} actorRole={actorRole} />

      {canViewPilotTelemetry && (
        <Hti1DsiPanel
          attributes={dsiAttributes}
          loading={dsiLoading && !dsiAttributes}
          error={dsiErr}
        />
      )}

      <div className="grid-2">
        {canViewPilotTelemetry && (
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">Clinician pilot feedback</h3>
              <span className="tag">SUS + NASA-TLX</span>
            </div>
            <form onSubmit={handleSubmitFeedback} className="sh-stack">
              <label className="sh-field">
                System Usability Scale (0–100)
                <input
                  className="input"
                  type="number"
                  min={0}
                  max={100}
                  step="0.5"
                  value={sus}
                  onChange={(e) => setSus(Number(e.target.value))}
                />
              </label>
              <label className="sh-field">
                NASA-TLX cognitive load (0–100, lower is better)
                <input
                  className="input"
                  type="number"
                  min={0}
                  max={100}
                  step="0.5"
                  value={tlx}
                  onChange={(e) => setTlx(Number(e.target.value))}
                />
              </label>
              <label className="sh-field">
                Notes
                <textarea
                  className="input"
                  rows={2}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                />
              </label>
              <div className="sh-actions">
                <button type="submit" className="btn btn-primary" disabled={submittingFb}>
                  {submittingFb ? "Recording…" : "Record feedback"}
                </button>
                {fbSaved && <span className="status status-ok">Recorded</span>}
              </div>
            </form>
          </div>
        )}

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">US Core 6.1 profile validator</h3>
          </div>
          <div className="sh-stack">
            <textarea
              className="input mono"
              rows={8}
              aria-label="FHIR resource JSON"
              value={fhirInput}
              onChange={(e) => setFhirInput(e.target.value)}
            />
            <div className="sh-actions">
              <button type="button" className="btn btn-primary" onClick={handleValidate}>
                Validate resource
              </button>
            </div>
            {valResult && (
              <div
                className={valResult.valid ? "notice notice-ok" : "notice notice-critical"}
                style={{ marginBottom: 0 }}
              >
                <div style={{ minWidth: 0 }}>
                  <strong>{valResult.valid ? "US Core valid" : "Validation errors"}</strong>
                  <div className="mono">{valResult.profile}</div>
                  {valResult.issues.length > 0 && (
                    <ul className="sh-issues">
                      {valResult.issues.map((iss, i) => (
                        <li key={i}>
                          [{iss.severity}] <span className="mono">{iss.path}</span>: {iss.message}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-header">
          <h3 className="card-title">Bulk FHIR R4 NDJSON interop &amp; secretless KEK rotation</h3>
          <span className="tag tag-mono">v{runtimeVersion} interop</span>
        </div>

        {!isAdmin && (
          <div className="notice notice-watch">
            <ShieldAlert size={15} />
            <div>
              <strong>Admin authorization required (<code>manage_admin</code>):</strong> Bulk NDJSON
              export/import and secretless master KEK rotation require an <strong>Admin</strong>{" "}
              session plus a distinct step-up PIN. Currently signed in as{" "}
              <strong>{ROLE_DISPLAY_LABEL[actorRole]}</strong> (
              <span className="mono">{clinicianId}</span>).{" "}
              <button
                type="button"
                className="link"
                onClick={() => handleLogout("admin-demo-1")}
              >
                Sign in as Sam Patel, MHA (admin-demo-1 · step-up PIN 8492)
              </button>
            </div>
          </div>
        )}

        {isLivePhi && (
          <div className="notice notice-critical">
            <ShieldAlert size={15} />
            <div>
              <strong>Live PHI safeguard active:</strong> Runtime HTTP KEK rotation is disabled when{" "}
              <code>data_class === &quot;live_phi&quot;</code>. Rotate KEKs through KMS/environment
              configuration and restart the service.
            </div>
          </div>
        )}

        <div className="grid-2">
          <div className="sh-stack">
            <div>
              <h4 className="sh-subhead">Bulk FHIR R4 NDJSON export</h4>
              <p className="muted" style={{ marginTop: 0, marginBottom: 10 }}>
                Export vault records as Bulk FHIR R4 NDJSON lines (Admin +{" "}
                <code>X-Step-Up-Token</code> scoped to <code>bulk_fhir</code>).
              </p>
              <button
                type="button"
                className="btn btn-primary"
                disabled={!isAdmin || exportingNdjson || !adminStepUpPin.trim()}
                onClick={handleBulkExportNdjson}
              >
                <Download size={14} /> {exportingNdjson ? "Exporting…" : "Export all NDJSON"}
              </button>
              {ndjsonPreview !== null && (
                <pre className="code-box" style={{ maxHeight: 220, marginTop: 12 }}>
                  {ndjsonPreview || "(empty NDJSON export)"}
                </pre>
              )}
            </div>

            <div className="sh-rule-top">
              <h4 className="sh-subhead">Import bulk NDJSON</h4>
              <textarea
                className="input mono"
                rows={5}
                aria-label="Bulk NDJSON input"
                placeholder="Paste Bulk FHIR R4 NDJSON lines (one JSON resource per line)…"
                value={ndjsonImportText}
                disabled={!isAdmin}
                onChange={(e) => setNdjsonImportText(e.target.value)}
              />
              <div className="sh-actions" style={{ marginTop: 10 }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={
                    !isAdmin ||
                    importingNdjson ||
                    !ndjsonImportText.trim() ||
                    !adminStepUpPin.trim()
                  }
                  onClick={handleBulkImportNdjson}
                >
                  <Upload size={14} /> {importingNdjson ? "Importing…" : "Import bulk NDJSON"}
                </button>
              </div>
              {ndjsonImportResult && (
                <div className="notice notice-ok" style={{ marginTop: 10, marginBottom: 0 }}>
                  <div>
                    Imported {ndjsonImportResult.imported_count} resource(s) across{" "}
                    {ndjsonImportResult.patient_count} patient(s)
                    {ndjsonImportResult.patient_ids.length > 0
                      ? ` (${ndjsonImportResult.patient_ids.join(", ")})`
                      : ""}
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="sh-stack">
            <div>
              <h4 className="sh-subhead">Secretless master KEK rotation (ring promotion)</h4>
              <p className="muted" style={{ margin: 0 }}>
                Promote a pre-provisioned standby KEK ID in <code>MultiVersionKeyRing</code> and
                atomically re-wrap all per-patient DEKs without transmitting raw secret material
                over HTTP. Requires Admin role + distinct step-up PIN (demo:{" "}
                <span className="mono">8492</span>).
              </p>
            </div>
            <form onSubmit={handleRotateKek} className="sh-stack">
              <label className="sh-field">
                Pre-provisioned KEK ID
                <input
                  className="input mono"
                  placeholder="kms-kek-v2"
                  value={newKekId}
                  disabled={!isAdmin || isLivePhi}
                  onChange={(e) => setNewKekId(e.target.value)}
                  required
                />
              </label>
              <label className="sh-field">
                Admin step-up PIN (distinct from login PIN · demo: 8492)
                <input
                  className="input mono"
                  type="password"
                  autoComplete="one-time-code"
                  placeholder="Enter Admin step-up PIN (demo: 8492)"
                  value={adminStepUpPin}
                  disabled={!isAdmin}
                  onChange={(e) => setAdminStepUpPin(e.target.value)}
                  required
                />
              </label>
              <div className="sh-actions">
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={
                    !isAdmin ||
                    isLivePhi ||
                    rotatingKek ||
                    !newKekId.trim() ||
                    !adminStepUpPin.trim()
                  }
                >
                  <KeyRound size={14} />{" "}
                  {rotatingKek ? "Verifying step-up & rotating…" : "Promote & rotate master KEK"}
                </button>
              </div>
            </form>
            {kekRotateResult && (
              <div className="notice notice-ok" style={{ marginBottom: 0 }}>
                <div>
                  Rotated <span className="mono">{kekRotateResult.previous_kek_id}</span> →{" "}
                  <span className="mono">{kekRotateResult.active_kek_id}</span> (
                  {kekRotateResult.rotated_patients} patient DEK(s), audit chain valid:{" "}
                  {String(kekRotateResult.audit_chain_valid)})
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
