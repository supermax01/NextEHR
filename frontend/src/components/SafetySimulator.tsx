import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { ApiError, api } from "../api";
import {
  ClinicalProposal,
  PendedDraftOrderKind,
  SafetySimulationRequest,
  SafetySimulationResponse,
  SafetySeverity,
} from "../types";
import { severityClass } from "./ClinicalCards";
import { Gauge, Pill, ShieldAlert, Sparkles } from "lucide-react";

export interface SimulatorPreset {
  label: string;
  medication_name: string;
  rxnorm_code: string;
  dose_mg: number;
  daily_frequency: number;
  sig: string;
}

export const SIMULATOR_PRESETS: SimulatorPreset[] = [
  { label: "Amoxicillin", medication_name: "Amoxicillin 500 MG", rxnorm_code: "723", dose_mg: 500, daily_frequency: 3, sig: "Take 500 mg by mouth three times daily" },
  { label: "Ceftriaxone", medication_name: "Ceftriaxone 1000 MG", rxnorm_code: "2193", dose_mg: 1000, daily_frequency: 1, sig: "1 g IV once daily" },
  { label: "Ibuprofen", medication_name: "Ibuprofen 600 MG", rxnorm_code: "5640", dose_mg: 600, daily_frequency: 3, sig: "Take 600 mg by mouth three times daily" },
  { label: "Metformin", medication_name: "Metformin 500 MG", rxnorm_code: "6809", dose_mg: 500, daily_frequency: 2, sig: "Take 500 mg by mouth twice daily" },
  { label: "Lisinopril", medication_name: "Lisinopril 10 MG", rxnorm_code: "29046", dose_mg: 10, daily_frequency: 1, sig: "Take 10 mg by mouth once daily" },
  { label: "Oxycodone", medication_name: "Oxycodone 5 MG", rxnorm_code: "7804", dose_mg: 5, daily_frequency: 4, sig: "Take 5 mg by mouth every 6 hours as needed" },
];

export const SEVERITY_RANK: Record<SafetySeverity, number> = { pass: 0, info: 1, warn: 2, indeterminate: 3, block: 4 };

export interface SafetySimulatorProps {
  patientId: string;
  clinicianJwt: string;
  disabled?: boolean; // true in as_of replay
  disabledReason?: string;
  onStageProposal: (kind: PendedDraftOrderKind) => Promise<ClinicalProposal>;
  onCiteClick: (citeRef: string) => void;
  onUnauthorized?: () => void; // invoked on ApiError 401 from simulate
}

interface FormState {
  name: string;
  rxnorm: string;
  dose: string;
  freq: string;
  sig: string;
}

const EMPTY_FORM: FormState = { name: "", rxnorm: "", dose: "", freq: "", sig: "" };

const VERDICT_TEXT: Record<SafetySeverity, { label: string; detail: string }> = {
  pass: { label: "Pass", detail: "No deterministic safety findings for this candidate order." },
  info: { label: "Info", detail: "Informational findings only — review before drafting." },
  warn: { label: "Warn", detail: "Warnings must be acknowledged at sign-off." },
  indeterminate: {
    label: "Indeterminate",
    detail: "Required chart data is missing or unverified — the engine cannot clear this order.",
  },
  block: {
    label: "Block",
    detail: "Hard stop — signing would require an explicit, audited override justification.",
  },
};

const CITE_REF_RE = /^[A-Za-z]+\/[^#\s]+/;

function parseOptionalNumber(raw: string, field: string, errors: string[]): number | null {
  const s = raw.trim();
  if (s === "") return null;
  const n = Number(s);
  if (!Number.isFinite(n)) {
    errors.push(`${field} must be a finite number`);
    return null;
  }
  return n;
}

function buildRequest(
  patientId: string,
  form: FormState
): { request: SafetySimulationRequest | null; errors: string[] } {
  const errors: string[] = [];
  const name = form.name.trim();
  if (name.length === 0 || [...name].length > 200) errors.push("Medication name must be 1–200 characters");
  const rx = form.rxnorm.trim();
  if (rx !== "" && !/^\d{1,12}$/.test(rx)) errors.push("RxNorm code must be a numeric RxCUI (max 12 digits)");
  const dose = parseOptionalNumber(form.dose, "Dose (mg)", errors);
  const freq = parseOptionalNumber(form.freq, "Daily frequency", errors);
  const sigTrim = form.sig.trim();
  if ([...sigTrim].length > 500) errors.push("Sig must be at most 500 characters");
  if (errors.length > 0) return { request: null, errors };
  const effectiveSig =
    sigTrim || `${name}${dose !== null ? ` ${dose} mg` : ""}${freq !== null ? ` ${freq}x daily` : ""}`;
  return {
    request: {
      patient_id: patientId,
      medication_name: name,
      rxnorm_code: rx || null,
      dose_mg: dose,
      daily_frequency: freq,
      sig: effectiveSig,
    },
    errors,
  };
}

function presetToForm(p: SimulatorPreset): FormState {
  return {
    name: p.medication_name,
    rxnorm: p.rxnorm_code,
    dose: String(p.dose_mg),
    freq: String(p.daily_frequency),
    sig: p.sig,
  };
}

export function SafetySimulator({
  patientId,
  clinicianJwt,
  disabled = false,
  disabledReason,
  onStageProposal,
  onCiteClick,
  onUnauthorized,
}: SafetySimulatorProps) {
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [result, setResult] = useState<SafetySimulationResponse | null>(null);
  const [lastRequest, setLastRequest] = useState<SafetySimulationRequest | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [showValidation, setShowValidation] = useState(false);
  const [staging, setStaging] = useState(false);
  const [stageMsg, setStageMsg] = useState<string | null>(null);
  const [stageErr, setStageErr] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const built = useMemo(() => buildRequest(patientId, form), [patientId, form]);
  const currentRequest = built.request;

  const runSimulation = async (req: SafetySimulationRequest) => {
    if (disabled) return;
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    setRunning(true);
    setError(null);
    setStageMsg(null);
    setStageErr(null);
    try {
      const res = await api.simulateSafety(req, clinicianJwt, controller.signal);
      if (controller.signal.aborted) return;
      setResult(res);
      setLastRequest(req);
    } catch (e) {
      if (controller.signal.aborted || (e instanceof DOMException && e.name === "AbortError")) return;
      if (e instanceof ApiError && e.status === 401) {
        setError("Clinician session expired or unauthorized (401).");
        onUnauthorized?.();
      } else {
        setError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setRunning(false);
      }
    }
  };

  const handleSubmit = (e: FormEvent) => {
    e.preventDefault();
    setShowValidation(true);
    if (currentRequest) void runSimulation(currentRequest);
  };

  const handlePreset = (p: SimulatorPreset) => {
    if (disabled) return;
    const next = presetToForm(p);
    setForm(next);
    setShowValidation(false);
    const { request } = buildRequest(patientId, next);
    if (request) void runSimulation(request);
  };

  const update = (field: keyof FormState) => (e: { target: { value: string } }) =>
    setForm((prev) => ({ ...prev, [field]: e.target.value }));

  const inSync =
    lastRequest !== null &&
    currentRequest !== null &&
    JSON.stringify(lastRequest) === JSON.stringify(currentRequest);
  const canStage = result !== null && inSync && !staging && !running && !disabled;
  const isBlock = result?.safety_report.overall_severity === "block";

  const handleStage = async () => {
    if (!canStage || !lastRequest) return;
    const kind: PendedDraftOrderKind = {
      kind: "pended_draft_order",
      medication_name: lastRequest.medication_name,
      rxnorm_code: lastRequest.rxnorm_code || null,
      dose_mg: lastRequest.dose_mg ?? null,
      daily_frequency: lastRequest.daily_frequency ?? null,
      sig: lastRequest.sig ?? "",
      fhir_status: "draft",
      transmitted_to_pharmacy: false,
    };
    setStaging(true);
    setStageMsg(null);
    setStageErr(null);
    try {
      const prop = await onStageProposal(kind);
      setStageMsg(
        `Draft ${prop.proposal_id.slice(0, 8)} staged — gate ${prop.safety_report.overall_severity.toUpperCase()}. Review & sign below.`
      );
    } catch (e) {
      setStageErr(e instanceof Error ? e.message : String(e));
    } finally {
      setStaging(false);
    }
  };

  const sortedFindings = result
    ? [...result.safety_report.findings].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity])
    : [];
  const sev = result?.safety_report.overall_severity;

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">
          <Sparkles size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
          Pre-Draft Safety Simulator
        </h3>
        <span className="badge badge-info">Read-only · Deterministic kernel</span>
      </div>

      {disabled && (
        <div className="badge badge-warn" style={{ display: "flex", marginBottom: 12 }}>
          {disabledReason ?? "Safety simulation is currently disabled."}
        </div>
      )}

      <div className="sim-disclaimer">
        Simulation only — nothing is saved, ordered, or transmitted. Staging creates a pending draft that still
        requires your signature (and Block override justification).
      </div>

      <div className="sim-grid">
        <div>
          <div className="sim-presets" role="group" aria-label="Simulation presets">
            {SIMULATOR_PRESETS.map((p) => (
              <button
                key={p.label}
                type="button"
                className="pill"
                disabled={disabled || running}
                onClick={() => handlePreset(p)}
                title={`${p.medication_name} (RxCUI ${p.rxnorm_code}) — ${p.sig}`}
              >
                {p.label}
              </button>
            ))}
          </div>

          <form className="sim-form" onSubmit={handleSubmit} noValidate>
            <fieldset disabled={disabled} style={{ border: 0, padding: 0, margin: 0, minWidth: 0 }}>
              <label className="sim-field">
                <span>Medication name *</span>
                <input
                  className="input"
                  value={form.name}
                  onChange={update("name")}
                  maxLength={200}
                  placeholder="e.g. Amoxicillin 500 MG"
                />
              </label>
              <label className="sim-field">
                <span>RxNorm RxCUI</span>
                <input
                  className="input mono"
                  value={form.rxnorm}
                  onChange={update("rxnorm")}
                  inputMode="numeric"
                  maxLength={12}
                  placeholder="optional, e.g. 723"
                />
              </label>
              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 10 }}>
                <label className="sim-field">
                  <span>Dose (mg)</span>
                  <input
                    className="input"
                    value={form.dose}
                    onChange={update("dose")}
                    inputMode="decimal"
                    placeholder="optional"
                  />
                </label>
                <label className="sim-field">
                  <span>Daily frequency</span>
                  <input
                    className="input"
                    value={form.freq}
                    onChange={update("freq")}
                    inputMode="decimal"
                    placeholder="optional"
                  />
                </label>
              </div>
              <label className="sim-field">
                <span>Sig</span>
                <input
                  className="input"
                  value={form.sig}
                  onChange={update("sig")}
                  maxLength={500}
                  placeholder="optional — auto-generated if blank"
                />
              </label>
              {showValidation && built.errors.length > 0 && (
                <div className="badge badge-block" style={{ display: "flex", flexDirection: "column", alignItems: "flex-start" }}>
                  {built.errors.map((er) => (
                    <span key={er}>{er}</span>
                  ))}
                </div>
              )}
              <div className="sim-stage-row">
                <button type="submit" className="btn btn-primary" disabled={disabled || running || !currentRequest}>
                  <Gauge size={14} />
                  {running ? "Simulating…" : "Simulate Safety"}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={disabled || running}
                  onClick={() => {
                    setForm(EMPTY_FORM);
                    setShowValidation(false);
                  }}
                >
                  Clear
                </button>
              </div>
            </fieldset>
          </form>
        </div>

        <div>
          {error && (
            <div className="badge badge-block" style={{ display: "flex", marginBottom: 10 }}>
              {error}
            </div>
          )}
          {!result && !error && (
            <div className="muted" style={{ padding: "12px 0" }}>
              Pick a preset or enter a candidate order, then run the simulation to see the deterministic verdict
              before anything is drafted.
            </div>
          )}
          {result && sev && (
            <div aria-live="polite">
              <div className={`sim-verdict sim-verdict-${sev}`}>
                <ShieldAlert size={18} />
                <div>
                  <div style={{ fontWeight: 800, letterSpacing: "0.02em" }}>
                    {VERDICT_TEXT[sev].label.toUpperCase()}
                  </div>
                  <div style={{ fontSize: 12.5 }}>{VERDICT_TEXT[sev].detail}</div>
                </div>
              </div>

              <div className="muted" style={{ display: "flex", flexWrap: "wrap", gap: "4px 12px", margin: "8px 0" }}>
                <span>
                  Policy <span className="mono">{result.safety_report.policy_engine_version}</span>
                </span>
                <span>
                  Readset <span className="mono">{result.safety_readset_sha256.slice(0, 12)}</span>
                </span>
                <span>
                  Terminology <span className="mono">{result.terminology_sha256.slice(0, 8)}</span>
                </span>
                <span>Evaluated {new Date(result.evaluated_at).toLocaleTimeString()}</span>
              </div>

              <div style={{ display: "flex", flexWrap: "wrap", gap: 6, marginBottom: 8 }}>
                {result.completeness === "complete" ? (
                  <span className="badge badge-pass">Complete chart</span>
                ) : (
                  <span className="badge badge-warn">Partial record — segments withheld</span>
                )}
                {result.simulation_only && <span className="badge badge-info">simulation_only</span>}
              </div>
              {result.notices.map((n) => (
                <div key={`${n.code}-${n.text}`} className="muted" style={{ fontSize: 12, marginBottom: 4 }}>
                  <span className="mono">{n.code}</span> {n.text}
                </div>
              ))}

              {sortedFindings.length === 0 && <div className="muted">No findings.</div>}
              {sortedFindings.map((f, idx) => (
                <div key={`${f.rule_id}-${idx}`} className="sim-finding">
                  <div style={{ display: "flex", justifyContent: "space-between", gap: 8, alignItems: "flex-start" }}>
                    <strong>{f.title}</strong>
                    <span className={severityClass(f.severity)}>{f.severity.toUpperCase()}</span>
                  </div>
                  <div className="mono muted" style={{ marginTop: 2 }}>
                    {f.rule_id}
                  </div>
                  <div className="muted" style={{ marginTop: 4 }}>
                    {f.rationale}
                  </div>
                  {f.evidence_refs.length > 0 && (
                    <div className="sim-evidence">
                      {f.evidence_refs.map((ref, ri) =>
                        CITE_REF_RE.test(ref) ? (
                          <button
                            key={`${ref}-${ri}`}
                            type="button"
                            className="cite-chip"
                            onClick={() => onCiteClick(ref)}
                            title="Inspect FHIR provenance"
                          >
                            {ref}
                          </button>
                        ) : (
                          <span key={`${ref}-${ri}`} className="mono">
                            {ref}
                          </span>
                        )
                      )}
                    </div>
                  )}
                </div>
              ))}

              <div className="sim-stage-row">
                <button
                  type="button"
                  className={`btn ${isBlock ? "btn-danger" : "btn-primary"}`}
                  disabled={!canStage}
                  onClick={() => void handleStage()}
                >
                  <Pill size={14} />
                  {staging
                    ? "Staging…"
                    : isBlock
                    ? "Stage Draft Anyway — Block override required at sign-off"
                    : "Stage as Reviewable Draft Order"}
                </button>
                {!inSync && !running && (
                  <span className="muted">Form changed since last simulation — re-run to stage.</span>
                )}
              </div>
              {stageMsg && (
                <div className="badge badge-pass" style={{ display: "flex", marginTop: 8 }}>
                  {stageMsg}
                </div>
              )}
              {stageErr && (
                <div className="badge badge-block" style={{ display: "flex", marginTop: 8 }}>
                  Staging failed: {stageErr}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
