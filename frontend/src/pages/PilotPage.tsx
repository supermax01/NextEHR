import React, { useEffect, useState } from "react";
import { ApiError, api } from "../api";
import {
  AuditHeadAnchor,
  DemoAccountsInfo,
  PilotDashboardSummary,
  SecurityPosture,
  ValidationResult,
} from "../types";
import { Activity, CheckCircle2, Download, KeyRound, Lock, LogOut, ShieldCheck, Upload } from "lucide-react";

const SAMPLE_FHIR = JSON.stringify(
  {
    resourceType: "MedicationRequest",
    id: "med-test",
    status: "draft",
    intent: "proposal",
    subject: { reference: "Patient/patient-maria-garcia" },
    medicationCodeableConcept: {
      coding: [{ system: "http://www.nlm.nih.gov/research/umls/rxnorm", code: "2193", display: "Ceftriaxone" }],
    },
  },
  null,
  2
);

export function PilotPage() {
  const [clinicianJwt, setClinicianJwt] = useState<string | undefined>(
    () => sessionStorage.getItem("nextehr_clinician_jwt") ?? undefined
  );
  const [clinicianId, setClinicianId] = useState(
    () => sessionStorage.getItem("nextehr_clinician_id") ?? "clinician-demo-1"
  );
  const [clinicianPasscode, setClinicianPasscode] = useState("");
  const [loginErr, setLoginErr] = useState<string | null>(null);
  const [demoInfo, setDemoInfo] = useState<DemoAccountsInfo | null>(null);

  const [dash, setDash] = useState<PilotDashboardSummary | null>(null);
  const [anchor, setAnchor] = useState<AuditHeadAnchor | null>(null);
  const [posture, setPosture] = useState<SecurityPosture | null>(null);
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

  const [newKekId, setNewKekId] = useState("");
  const [newKekSecret, setNewKekSecret] = useState("");
  const [rotatingKek, setRotatingKek] = useState(false);
  const [kekRotateResult, setKekRotateResult] = useState<{
    previous_kek_id: string;
    active_kek_id: string;
    rotated_patients: number;
    audit_chain_valid: boolean;
  } | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    api.demoAccounts(controller.signal).then(setDemoInfo).catch(() => null);
    return () => controller.abort();
  }, []);

  async function load(jwt: string, signal?: AbortSignal) {
    const [d, a, p] = await Promise.all([
      api.pilotDashboard(jwt, signal),
      api.auditAnchor(jwt, signal),
      api.securityPosture(jwt, signal),
    ]);
    if (signal?.aborted) return;
    setDash(d);
    setAnchor(a);
    setPosture(p);
  }

  function handleLogout() {
    sessionStorage.removeItem("nextehr_clinician_jwt");
    sessionStorage.removeItem("nextehr_clinician_id");
    sessionStorage.removeItem("nextehr_clinician_name");
    setClinicianJwt(undefined);
    setDash(null);
    setAnchor(null);
    setPosture(null);
    setValResult(null);
    setNdjsonPreview(null);
    setNdjsonImportText("");
    setNdjsonImportResult(null);
    setNewKekId("");
    setNewKekSecret("");
    setKekRotateResult(null);
    setActionErr(null);
  }

  useEffect(() => {
    if (!clinicianJwt) return;
    const controller = new AbortController();
    load(clinicianJwt, controller.signal).catch((err) => {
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
      sessionStorage.setItem("nextehr_clinician_jwt", res.access_token);
      sessionStorage.setItem("nextehr_clinician_id", res.clinician_id);
      sessionStorage.setItem("nextehr_clinician_name", res.display_name);
      setClinicianId(res.clinician_id);
      setClinicianJwt(res.access_token);
      setClinicianPasscode("");
    } catch (err) {
      setLoginErr(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleSubmitFeedback(e: React.FormEvent) {
    e.preventDefault();
    if (!clinicianJwt || submittingFb) return;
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
        clinicianJwt
      );
      setFbSaved(true);
      await load(clinicianJwt);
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
      const res = await api.validateFhir(parsed, clinicianJwt);
      setValResult(res);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        handleLogout();
        return;
      }
      setActionErr(e instanceof Error ? e.message : String(e));
    }
  }

  async function handleBulkExportNdjson() {
    if (!clinicianJwt || exportingNdjson) return;
    setExportingNdjson(true);
    setActionErr(null);
    try {
      const ndjson = await api.bulkExportNdjson(clinicianJwt);
      setNdjsonPreview(ndjson);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setActionErr(err instanceof Error ? err.message : String(err));
    } finally {
      setExportingNdjson(false);
    }
  }

  async function handleBulkImportNdjson() {
    if (!clinicianJwt || importingNdjson || !ndjsonImportText.trim()) return;
    setImportingNdjson(true);
    setNdjsonImportResult(null);
    setActionErr(null);
    try {
      const res = await api.bulkImportNdjson(ndjsonImportText, clinicianJwt);
      setNdjsonImportResult(res);
      await load(clinicianJwt);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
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
    if (!clinicianJwt || rotatingKek) return;
    const trimmedId = newKekId.trim();
    if (!trimmedId) {
      setActionErr("New KEK ID is required.");
      return;
    }
    if (newKekSecret.length < 32) {
      setActionErr("New KEK secret must be at least 32 characters.");
      return;
    }
    setRotatingKek(true);
    setKekRotateResult(null);
    setActionErr(null);
    try {
      const res = await api.rotateKek(trimmedId, newKekSecret, clinicianJwt);
      setKekRotateResult(res);
      setNewKekId("");
      await load(clinicianJwt);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        handleLogout();
        return;
      }
      setActionErr(err instanceof Error ? err.message : String(err));
    } finally {
      setNewKekSecret("");
      setRotatingKek(false);
    }
  }

  if (!clinicianJwt) {
    return (
      <div className="container" style={{ maxWidth: 480, paddingTop: 48 }}>
        <div className="card">
          <div className="card-header">
            <h2 className="card-title">
              <Lock size={16} style={{ verticalAlign: "text-bottom", marginRight: 8 }} />
              Clinician Sign-In — Pilot Telemetry
            </h2>
          </div>
          {demoInfo?.enabled && (
            <div className="badge badge-info" style={{ marginBottom: 10 }}>
              Synthetic Sandbox • Demo clinician ID: clinician-demo-1 • Demo passcode: 4829
            </div>
          )}
          <form onSubmit={handleLogin} style={{ display: "grid", gap: 10 }}>
            <input
              className="input"
              placeholder="Clinician ID"
              value={clinicianId}
              onChange={(e) => setClinicianId(e.target.value)}
              required
            />
            <input
              className="input"
              type="password"
              placeholder="Clinician Passcode"
              value={clinicianPasscode}
              onChange={(e) => setClinicianPasscode(e.target.value)}
              required
            />
            {loginErr && <div className="badge badge-block">{loginErr}</div>}
            <button type="submit" className="btn btn-primary">
              Sign In to Pilot Telemetry
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="container">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          flexWrap: "wrap",
          gap: 10,
          marginBottom: 12,
        }}
      >
        <div>
          <h1 style={{ margin: "0 0 6px", fontSize: 24 }}>
            Shadow-Pilot Telemetry, Audit Anchor & US Core Validator
          </h1>
          <p className="muted" style={{ margin: 0 }}>
            Zero-PHI clinical performance telemetry (SUS, NASA-TLX, safety gate distributions) &
            external audit head verification.
          </p>
        </div>
        <button type="button" className="btn" onClick={handleLogout}>
          <LogOut size={14} /> Sign Out ({clinicianId})
        </button>
      </div>

      {actionErr && (
        <div className="badge badge-block" style={{ display: "flex", marginBottom: 12 }}>
          {actionErr}
        </div>
      )}

      {dash && (
        <div className="grid-2">
          <div className="card">
            <div className="card-header">
              <h3 className="card-title">
                <Activity size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                Clinical Workflow Metrics
              </h3>
            </div>
            <div style={{ display: "grid", gap: 6, fontSize: 14 }}>
              <div>Total Copilot Queries: <strong>{dash.total_queries}</strong></div>
              <div>Avg Query Latency: <strong>{dash.avg_latency_ms} ms</strong></div>
              <div>Proposals Created / Signed: <strong>{dash.total_proposals} / {dash.committed_proposals}</strong></div>
              <div>Mean SUS Score: <strong>{dash.avg_sus_score ?? "—"}</strong></div>
              <div>Mean NASA-TLX Load: <strong>{dash.avg_nasa_tlx ?? "—"}</strong></div>
            </div>
          </div>

          <div className="card">
            <div className="card-header">
              <h3 className="card-title">
                <ShieldCheck size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
                External Audit Chain Anchor
              </h3>
              <span className="badge badge-pass">HMAC-SHA256 Signed</span>
            </div>
            {anchor && (
              <div className="mono" style={{ display: "grid", gap: 6 }}>
                <div>Chain Length: {anchor.chain_length}</div>
                <div>Latest Audit ID: {anchor.latest_audit_id}</div>
                <div>Head HMAC: {anchor.chain_head_hmac.slice(0, 24)}…</div>
                <div>Anchor Sig: {anchor.anchor_signature.slice(0, 24)}…</div>
              </div>
            )}
          </div>
        </div>
      )}

      {posture && (
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">
              <ShieldCheck size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
              System Security &amp; Terminology Posture
            </h3>
            <span className={posture.audit_chain_valid ? "badge badge-pass" : "badge badge-block"}>
              {posture.audit_chain_valid ? "Audit Chain Verified" : "Audit Chain Error"}
            </span>
          </div>
          <div className="mono" style={{ display: "grid", gap: 6, fontSize: 13 }}>
            <div>
              Kernel Version: {posture.version} • Data Class: {posture.data_class}
            </div>
            <div>Active KEK ID: {posture.active_kek_id}</div>
            <div>
              Terminology Pack: {posture.terminology_manifest.pack_id} (
              {posture.terminology_manifest.version}) • SHA-256:{" "}
              {posture.terminology_manifest.dataset_sha256.slice(0, 16)}…
            </div>
            <div>
              Lexicon Coverage: {posture.terminology_manifest.drug_count} drugs /{" "}
              {posture.terminology_manifest.combo_count} combos /{" "}
              {posture.terminology_manifest.analyte_count} LOINC analytes
            </div>
          </div>
        </div>
      )}

      <div className="grid-2">
        <div className="card">
          <div className="card-header">
            <h3 className="card-title">Submit Clinician Pilot Feedback (SUS + NASA-TLX)</h3>
          </div>
          <form onSubmit={handleSubmitFeedback} style={{ display: "grid", gap: 10 }}>
            <label className="muted">
              System Usability Scale (0–100):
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
            <label className="muted">
              NASA-TLX Cognitive Load (0–100, lower is better):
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
            <textarea
              className="input"
              rows={2}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
            <button type="submit" className="btn btn-primary" disabled={submittingFb}>
              {submittingFb ? "Recording..." : "Record Feedback"}
            </button>
            {fbSaved && (
              <span className="badge badge-pass">
                <CheckCircle2 size={14} /> Recorded
              </span>
            )}
          </form>
        </div>

        <div className="card">
          <div className="card-header">
            <h3 className="card-title">US Core 6.1 Profile Validator</h3>
          </div>
          <textarea
            className="input mono"
            rows={8}
            value={fhirInput}
            onChange={(e) => setFhirInput(e.target.value)}
          />
          <button type="button" className="btn btn-primary" style={{ marginTop: 10 }} onClick={handleValidate}>
            Validate Resource
          </button>
          {valResult && (
            <div style={{ marginTop: 10 }}>
              <span className={valResult.valid ? "badge badge-pass" : "badge badge-block"}>
                {valResult.valid ? "US CORE VALID" : "VALIDATION ERRORS"}
              </span>
              <div className="mono muted" style={{ marginTop: 4 }}>{valResult.profile}</div>
              {valResult.issues.map((iss, i) => (
                <div key={i} className="muted" style={{ marginTop: 4 }}>
                  • [{iss.severity}] {iss.path}: {iss.message}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      <div className="card" style={{ marginTop: 12 }}>
        <div className="card-header">
          <h3 className="card-title">
            <KeyRound size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
            Bulk FHIR R4 NDJSON Interop &amp; Runtime KEK Rotation
          </h3>
          <span className="badge badge-info">v0.7.0 Visual Cockpit &amp; Interop</span>
        </div>

        <div className="grid-2">
          <div style={{ display: "grid", gap: 12, alignContent: "start" }}>
            <div>
              <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 6 }}>
                Bulk FHIR R4 NDJSON Export
              </div>
              <p className="muted" style={{ marginTop: 0, marginBottom: 8 }}>
                Export all vault records as Bulk FHIR R4 NDJSON lines.
              </p>
              <button
                type="button"
                className="btn btn-primary"
                disabled={exportingNdjson}
                onClick={handleBulkExportNdjson}
              >
                <Download size={14} /> {exportingNdjson ? "Exporting..." : "Export All NDJSON"}
              </button>
              {ndjsonPreview !== null && (
                <pre className="code-box" style={{ maxHeight: 220, marginTop: 10 }}>
                  {ndjsonPreview || "(empty NDJSON export)"}
                </pre>
              )}
            </div>

            <div style={{ paddingTop: 10, borderTop: "1px solid var(--border)" }}>
              <div style={{ fontWeight: 600, fontSize: 14, marginBottom: 6 }}>
                Import Bulk NDJSON
              </div>
              <textarea
                className="input mono"
                rows={5}
                placeholder='Paste Bulk FHIR R4 NDJSON lines (one JSON resource per line)...'
                value={ndjsonImportText}
                onChange={(e) => setNdjsonImportText(e.target.value)}
              />
              <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap", marginTop: 8 }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={importingNdjson || !ndjsonImportText.trim()}
                  onClick={handleBulkImportNdjson}
                >
                  <Upload size={14} /> {importingNdjson ? "Importing..." : "Import Bulk NDJSON"}
                </button>
                {ndjsonImportResult && (
                  <span className="badge badge-pass">
                    <CheckCircle2 size={14} /> Imported {ndjsonImportResult.imported_count} resource(s) across{" "}
                    {ndjsonImportResult.patient_count} patient(s)
                    {ndjsonImportResult.patient_ids.length > 0
                      ? ` (${ndjsonImportResult.patient_ids.join(", ")})`
                      : ""}
                  </span>
                )}
              </div>
            </div>
          </div>

          <div style={{ display: "grid", gap: 10, alignContent: "start" }}>
            <div style={{ fontWeight: 600, fontSize: 14 }}>
              Rotate Master KEK (Envelope Re-Wrap)
            </div>
            <p className="muted" style={{ margin: 0 }}>
              Re-wrap all per-patient Data Encryption Keys (DEKs) under a new Master Key Encryption Key
              without downtime. Requires a 32+ character secret.
            </p>
            <form onSubmit={handleRotateKek} style={{ display: "grid", gap: 10 }}>
              <label className="muted">
                New KEK ID
                <input
                  className="input mono"
                  placeholder="e.g. kek-2026-q4-v2"
                  value={newKekId}
                  onChange={(e) => setNewKekId(e.target.value)}
                  required
                />
              </label>
              <label className="muted">
                New KEK Secret (32+ characters)
                <input
                  className="input mono"
                  type="password"
                  minLength={32}
                  autoComplete="new-password"
                  placeholder="Enter 32+ character master KEK secret..."
                  value={newKekSecret}
                  onChange={(e) => setNewKekSecret(e.target.value)}
                  required
                />
              </label>
              <button
                type="submit"
                className="btn btn-primary"
                disabled={rotatingKek || !newKekId.trim() || newKekSecret.length < 32}
              >
                <KeyRound size={14} /> {rotatingKek ? "Rotating Master KEK..." : "Rotate Master KEK"}
              </button>
            </form>
            {kekRotateResult && (
              <div className="badge badge-pass" style={{ display: "flex", flexWrap: "wrap" }}>
                <CheckCircle2 size={14} /> Rotated {kekRotateResult.previous_kek_id} →{" "}
                {kekRotateResult.active_kek_id} ({kekRotateResult.rotated_patients} patient DEK(s),
                audit chain valid: {String(kekRotateResult.audit_chain_valid)})
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
