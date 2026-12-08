import "../styles/clinical.css";
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { ApiError, api } from "../api";
import {
  ClinicalProposal,
  PendedDraftOrderKind,
  SafetySimulationRequest,
  SafetySimulationResponse,
  SafetySeverity,
} from "../types";
import { FindingRows, severityLabel, severityTone } from "./ClinicalCards";
import { Gauge } from "lucide-react";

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
  onOpenOrders?: () => void; // after successful staging, render "View in Orders →"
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
  onOpenOrders,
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
        `Draft ${prop.proposal_id.slice(0, 8)} staged — gate ${severityLabel(
          prop.safety_report.overall_severity
        )}. Review & sign in Orders.`
      );
    } catch (e) {
      setStageErr(e instanceof Error ? e.message : String(e));
    } finally {
      setStaging(false);
    }
  };

  const findings = result ? result.safety_report.findings : [];
  const sev = result?.safety_report.overall_severity;

  return (
    <section className="card sim">
      <header className="card-header">
        <div>
          <span className="eyebrow">Read-only · deterministic kernel</span>
          <h3 className="section-title">Pre-draft safety simulator</h3>
        </div>
      </header>

      {disabled && (
        <div className="notice notice-watch">{disabledReason ?? "Safety simulation is currently disabled."}</div>
      )}

      <p className="sim-note">
        Simulation only — nothing is saved, ordered, or transmitted. Staging creates a pending draft that still
        requires your signature (and Block override justification).
      </p>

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
            <fieldset disabled={disabled}>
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
              <div className="sim-row-2">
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
                <div className="notice notice-critical" role="alert">
                  <ul className="sim-errors">
                    {built.errors.map((er) => (
                      <li key={er}>{er}</li>
                    ))}
                  </ul>
                </div>
              )}
              <div className="sim-stage-row">
                <button type="submit" className="btn btn-primary" disabled={disabled || running || !currentRequest}>
                  <Gauge size={14} />
                  {running ? "Simulating…" : "Simulate safety"}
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
          {error && <div className="notice notice-critical">{error}</div>}
          {!result && !error && (
            <p className="sim-empty">
              Pick a preset or enter a candidate order, then run the simulation to see the deterministic verdict
              before anything is drafted.
            </p>
          )}
          {result && sev && (
            <div aria-live="polite">
              <div className={`sim-verdict tone-${severityTone(sev)}`}>
                <span className="sim-verdict-word">{VERDICT_TEXT[sev].label}</span>
                <p className="sim-verdict-detail">{VERDICT_TEXT[sev].detail}</p>
              </div>

              <div className="sim-meta">
                <span>policy {result.safety_report.policy_engine_version}</span>
                <span>readset {result.safety_readset_sha256.slice(0, 12)}</span>
                <span>terminology {result.terminology_sha256.slice(0, 8)}</span>
                <span>evaluated {new Date(result.evaluated_at).toLocaleTimeString()}</span>
              </div>

              <div className="sim-tags">
                {result.completeness === "complete" ? (
                  <span className="tag">Complete chart</span>
                ) : (
                  <span className="tag">Partial record · segments withheld</span>
                )}
                {result.simulation_only && <span className="tag tag-mono">simulation_only</span>}
              </div>
              {result.notices.map((n) => (
                <p key={`${n.code}-${n.text}`} className="sim-notice">
                  <span className="mono">{n.code}</span>
                  {n.text}
                </p>
              ))}

              {findings.length === 0 ? (
                <p className="sfc-empty">No findings.</p>
              ) : (
                <FindingRows findings={findings} onCiteClick={onCiteClick} />
              )}

              <div className="sim-stage-row">
                <button
                  type="button"
                  className={`btn ${isBlock ? "btn-danger" : "btn-primary"}`}
                  disabled={!canStage}
                  onClick={() => void handleStage()}
                >
                  {staging
                    ? "Staging…"
                    : isBlock
                    ? "Stage draft (override required at sign-off)"
                    : "Stage as reviewable draft"}
                </button>
                {!inSync && !running && (
                  <span className="sim-stage-hint">Form changed since last simulation — re-run to stage.</span>
                )}
              </div>
              {(stageMsg || stageErr) && (
                <div className="sim-msgs">
                  {stageMsg && (
                    <div className="notice notice-ok">
                      <div className="sim-msg-row">
                        <span>{stageMsg}</span>
                        {onOpenOrders && (
                          <button type="button" className="link" onClick={onOpenOrders}>
                            View in Orders →
                          </button>
                        )}
                      </div>
                    </div>
                  )}
                  {stageErr && <div className="notice notice-critical">Staging failed: {stageErr}</div>}
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
