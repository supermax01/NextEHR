import React, { useEffect, useState } from "react";
import { ApiError, api } from "../api";
import {
  AuditHeadAnchor,
  DemoAccountsInfo,
  Hti1DsiAttributesResponse,
  PilotDashboardSummary,
  SecurityPosture,
  ValidationResult,
} from "../types";
import { Hti1DsiPanel } from "../components/ClinicalSuiteV09";
import { Download, KeyRound, LogOut, Upload } from "lucide-react";

/** Returns a stored JWT only if it is well-formed and not (nearly) expired; otherwise clears it. */
function readStoredJwt(key: string, relatedKeys: string[] = []): string | undefined {
  const tok = sessionStorage.getItem(key);
  if (!tok) return undefined;
  try {
    const part = tok.split(".")[1];
    if (!part) throw new Error("malformed");
    const payload = JSON.parse(atob(part.replace(/-/g, "+").replace(/_/g, "/"))) as { exp?: number };
    if (typeof payload.exp === "number" && payload.exp * 1000 <= Date.now() + 30_000) throw new Error("expired");
    return tok;
  } catch {
    for (const k of [key, ...relatedKeys]) sessionStorage.removeItem(k);
    return undefined;
  }
}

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
  const [clinicianJwt, setClinicianJwt] = useState<string | undefined>(() =>
    readStoredJwt("nextehr_clinician_jwt", ["nextehr_clinician_id", "nextehr_clinician_name"])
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
    // Demo credentials are only needed for the sign-in hint.
    if (clinicianJwt) return;
    const controller = new AbortController();
    api.demoAccounts(controller.signal).then(setDemoInfo).catch(() => null);
    return () => controller.abort();
  }, [clinicianJwt]);

  async function load(jwt: string, signal?: AbortSignal) {
    // pilotDashboard is the single auth probe: a stale token yields one 401 (then logout)
    // instead of parallel 401s.
    const d = await api.pilotDashboard(jwt, signal);
    if (signal?.aborted) return;
    setDsiLoading(true);
    setDsiErr(null);
    const [a, p, dsiOutcome] = await Promise.all([
      api.auditAnchor(jwt, signal),
      api.securityPosture(jwt, signal),
      api
        .getDsiAttributes(jwt, signal)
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

  function handleLogout() {
    sessionStorage.removeItem("nextehr_clinician_jwt");
    sessionStorage.removeItem("nextehr_clinician_id");
    sessionStorage.removeItem("nextehr_clinician_name");
    setClinicianJwt(undefined);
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
      <div className="container container-narrow">
        <div className="card auth-card">
          <span className="eyebrow">Pilot &amp; validator</span>
          <h1 className="auth-title">Clinician sign-in</h1>
          <p className="auth-lede">
            Pilot telemetry, the audit anchor, and the US Core validator sit behind deny-by-default
            JWT authentication.
          </p>
          {demoInfo?.enabled && (
            <div className="auth-hint">
              Synthetic sandbox · ID <span className="mono">clinician-demo-1</span> · passcode{" "}
              <span className="mono">4829</span>
            </div>
          )}
          <form className="auth-form" onSubmit={handleLogin}>
            <label>
              Clinician ID
              <input
                className="input"
                placeholder="Clinician ID"
                value={clinicianId}
                onChange={(e) => setClinicianId(e.target.value)}
                autoComplete="username"
                required
              />
            </label>
            <label>
              Passcode
              <input
                className="input"
                type="password"
                placeholder="Clinician passcode"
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
              Sign in to pilot telemetry
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="container">
      <div className="page-head">
        <div>
          <span className="eyebrow">Pilot &amp; validator · zero-PHI</span>
          <h1 className="page-title">Shadow-pilot telemetry</h1>
          <p className="page-lede">
            Clinical performance telemetry (SUS, NASA-TLX, safety gate distributions), external audit
            head verification, ONC HTI-1 §170.315(b)(11) DSI source attributes, and US Core 6.1
            profile validation.
          </p>
        </div>
        <button type="button" className="btn btn-sm" onClick={handleLogout}>
          <LogOut size={14} /> Sign out <span className="mono">{clinicianId}</span>
        </button>
      </div>

      {actionErr && (
        <div className="notice notice-critical" role="alert">
          {actionErr}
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
            <span className={posture.audit_chain_valid ? "status status-ok" : "status status-critical"}>
              {posture.audit_chain_valid ? "Audit chain verified" : "Audit chain error"}
            </span>
          </div>
          <dl className="sh-kv">
            <dt>Kernel version</dt>
            <dd className="mono">
              {posture.version} · data class {posture.data_class}
            </dd>
            <dt>Active KEK ID</dt>
            <dd className="mono">{posture.active_kek_id}</dd>
            <dt>Terminology pack</dt>
            <dd className="mono">
              {posture.terminology_manifest.pack_id} ({posture.terminology_manifest.version}) · SHA-256{" "}
              {posture.terminology_manifest.dataset_sha256.slice(0, 16)}…
            </dd>
            <dt>Lexicon coverage</dt>
            <dd>
              {posture.terminology_manifest.drug_count} drugs · {posture.terminology_manifest.combo_count}{" "}
              combos · {posture.terminology_manifest.analyte_count} LOINC analytes
            </dd>
          </dl>
        </div>
      )}

      <Hti1DsiPanel
        attributes={dsiAttributes}
        loading={dsiLoading && !dsiAttributes}
        error={dsiErr}
      />

      <div className="grid-2">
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
              <div className={valResult.valid ? "notice notice-ok" : "notice notice-critical"} style={{ marginBottom: 0 }}>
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
          <h3 className="card-title">Bulk FHIR R4 NDJSON interop &amp; runtime KEK rotation</h3>
          <span className="tag">v0.9.0 interop</span>
        </div>

        <div className="grid-2">
          <div className="sh-stack">
            <div>
              <h4 className="sh-subhead">Bulk FHIR R4 NDJSON export</h4>
              <p className="muted" style={{ marginTop: 0, marginBottom: 10 }}>
                Export all vault records as Bulk FHIR R4 NDJSON lines.
              </p>
              <button
                type="button"
                className="btn btn-primary"
                disabled={exportingNdjson}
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
                onChange={(e) => setNdjsonImportText(e.target.value)}
              />
              <div className="sh-actions" style={{ marginTop: 10 }}>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={importingNdjson || !ndjsonImportText.trim()}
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
              <h4 className="sh-subhead">Rotate master KEK (envelope re-wrap)</h4>
              <p className="muted" style={{ margin: 0 }}>
                Re-wrap all per-patient Data Encryption Keys (DEKs) under a new Master Key Encryption
                Key without downtime. Requires a 32+ character secret.
              </p>
            </div>
            <form onSubmit={handleRotateKek} className="sh-stack">
              <label className="sh-field">
                New KEK ID
                <input
                  className="input mono"
                  placeholder="e.g. kek-2026-q4-v2"
                  value={newKekId}
                  onChange={(e) => setNewKekId(e.target.value)}
                  required
                />
              </label>
              <label className="sh-field">
                New KEK secret (32+ characters)
                <input
                  className="input mono"
                  type="password"
                  minLength={32}
                  autoComplete="new-password"
                  placeholder="Enter 32+ character master KEK secret…"
                  value={newKekSecret}
                  onChange={(e) => setNewKekSecret(e.target.value)}
                  required
                />
              </label>
              <div className="sh-actions">
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={rotatingKek || !newKekId.trim() || newKekSecret.length < 32}
                >
                  <KeyRound size={14} /> {rotatingKek ? "Rotating master KEK…" : "Rotate master KEK"}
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
