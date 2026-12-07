import React, { useState } from "react";
import { api } from "../api";
import {
  ClinicalProposal,
  CompiledChart,
  CompiledLabTrend,
  SafetyFinding,
  SafetyReport,
  SafetySeverity,
} from "../types";
import { AlertTriangle, CheckCircle2, FileText, Pill, ShieldAlert, ShieldCheck } from "lucide-react";

export function severityClass(sev: SafetySeverity): string {
  switch (sev) {
    case "block":
      return "badge badge-block";
    case "warn":
      return "badge badge-warn";
    case "indeterminate":
      return "badge badge-indeterminate";
    case "info":
      return "badge badge-info";
    case "pass":
      return "badge badge-pass";
  }
}

export function CitedText({
  text,
  onCiteClick,
}: {
  text: string;
  onCiteClick: (citeRef: string) => void;
}) {
  const parts = text.split(/(\[cite:[^\]]+\]|\[Unverified\])/g);
  return (
    <span>
      {parts.map((part, idx) => {
        if (part.startsWith("[cite:") && part.endsWith("]")) {
          const ref = part.slice(6, -1);
          return (
            <button
              key={idx}
              type="button"
              className="cite-chip"
              onClick={() => onCiteClick(ref)}
              title="Inspect FHIR provenance"
            >
              {ref}
            </button>
          );
        }
        if (part === "[Unverified]") {
          return (
            <span key={idx} className="unverified-tag">
              Unverified
            </span>
          );
        }
        return <React.Fragment key={idx}>{part}</React.Fragment>;
      })}
    </span>
  );
}

export function SafetyStrip({ chart }: { chart: CompiledChart }) {
  const b = chart.safety_banner;
  return (
    <div className="safety-strip">
      <div>
        <strong>{b.patient_name}</strong>{" "}
        <span style={{ color: "#94a3b8" }}>
          ({b.age_years ? `${Math.round(b.age_years)}y` : "Age ?"} • {b.code_status})
        </span>
      </div>
      <div>
        {b.allergy_status === "known_allergies" && (
          <span className="badge badge-block">
            <ShieldAlert size={13} /> Allergies: {b.allergies.map((a) => a.substance).join(", ")}
          </span>
        )}
        {b.allergy_status === "nkda_documented" && (
          <span className="badge badge-pass">NKDA Documented</span>
        )}
        {b.allergy_status === "unknown_no_data" && (
          <span className="badge badge-warn">
            <AlertTriangle size={13} /> Allergy Status: UNKNOWN
          </span>
        )}
      </div>
      <div className="mono" style={{ color: "#cbd5e1" }}>
        eGFR: {b.verified_egfr ?? "—"} | CrCl: {b.verified_crcl ?? "—"} | SCr:{" "}
        {b.verified_scr_mg_dl ? `${b.verified_scr_mg_dl} mg/dL` : "—"}
        {chart.terminology_sha256 ? ` • Term: ${chart.terminology_sha256.slice(0, 8)}` : ""}
      </div>
      {b.pregnancy_indicator && <span className="badge badge-warn">Pregnancy Active</span>}
      {b.lactation_indicator && <span className="badge badge-warn">Lactation Active</span>}
      {b.hepatic_impairment_indicator && (
        <span className="badge badge-block">Hepatic Impairment</span>
      )}
      {chart.pgx_markers && chart.pgx_markers.length > 0 && (
        <span className="badge badge-warn">
          PGx: {chart.pgx_markers.map((m) => `${m.gene} (${m.phenotype})`).join(", ")}
        </span>
      )}
      {b.completeness === "partial_record_withheld" && (
        <span className="badge badge-indeterminate">
          Partial Record — Privacy Segments Withheld
        </span>
      )}
    </div>
  );
}

function LabSparkline({ trend }: { trend: CompiledLabTrend }) {
  const pts = trend.points;
  if (pts.length < 2) return null;
  const vals = pts.map((p) => p.value);
  const min = Math.min(...vals);
  const max = Math.max(...vals);
  const span = max - min || 1;
  const w = 140;
  const h = 34;
  const poly = pts
    .map((p, idx) => {
      const x = (idx / (pts.length - 1)) * (w - 8) + 4;
      const y = h - 4 - ((p.value - min) / span) * (h - 8);
      return `${x},${y}`;
    })
    .join(" ");

  return (
    <svg width={w} height={h} aria-label={`${trend.display} trend`}>
      <polyline
        fill="none"
        stroke={trend.is_abnormal ? "#b91c1c" : "#0f766e"}
        strokeWidth="2.2"
        points={poly}
      />
      {pts.map((p, idx) => {
        const x = (idx / (pts.length - 1)) * (w - 8) + 4;
        const y = h - 4 - ((p.value - min) / span) * (h - 8);
        return (
          <circle
            key={idx}
            cx={x}
            cy={y}
            r="3"
            fill={trend.is_abnormal ? "#b91c1c" : "#0f766e"}
          />
        );
      })}
    </svg>
  );
}

export function LabTrendCard({
  chart,
  focusCodes,
  onCiteClick,
}: {
  chart: CompiledChart;
  focusCodes: string[];
  onCiteClick: (citeRef: string) => void;
}) {
  const list =
    focusCodes.length > 0
      ? chart.lab_trends.filter((t) => focusCodes.includes(t.loinc))
      : chart.lab_trends;
  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">Normalized Lab & Renal Trends (UCUM Canonical)</h3>
        <span className="badge badge-info">Deterministic Compilation</span>
      </div>
      <div className="grid-2">
        {list.map((t) => {
          const latest = t.latest_verified ?? t.latest_any;
          return (
            <div
              key={t.loinc}
              style={{
                border: "1px solid var(--border)",
                borderRadius: 10,
                padding: 12,
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 10,
              }}
            >
              <div>
                <div style={{ fontWeight: 600, fontSize: 14 }}>
                  {t.display}{" "}
                  {t.is_abnormal && <span className="badge badge-block">Abnormal</span>}
                </div>
                <div style={{ fontSize: 20, fontWeight: 700, marginTop: 4 }}>
                  {latest ? `${latest.value} ${latest.unit}` : "—"}
                </div>
                {latest && (
                  <div className="muted" style={{ fontSize: 12 }}>
                    Observed: {new Date(latest.effective_time).toLocaleDateString()}
                    {latest.raw_unit !== latest.unit
                      ? ` (from ${latest.raw_value} ${latest.raw_unit})`
                      : ""}
                  </div>
                )}
                {latest && (
                  <button
                    type="button"
                    className="cite-chip"
                    style={{ marginTop: 6 }}
                    onClick={() =>
                      onCiteClick(
                        `${latest.provenance.resource_type}/${latest.provenance.resource_id}#${latest.provenance.version_id}`
                      )
                    }
                  >
                    {latest.provenance.resource_type}/{latest.provenance.resource_id}#
                    {latest.provenance.version_id}
                  </button>
                )}
              </div>
              <LabSparkline trend={t} />
            </div>
          );
        })}
      </div>
    </div>
  );
}

export function MedicationTimelineCard({
  chart,
  onCiteClick,
}: {
  chart: CompiledChart;
  onCiteClick: (citeRef: string) => void;
}) {
  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">
          <Pill size={15} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
          Active & Stopped Medications
        </h3>
        <span className="muted">TrustTier Verified</span>
      </div>
      {chart.active_medications.map((m, i) => (
        <div
          key={i}
          style={{
            padding: "8px 0",
            borderBottom: "1px solid var(--border)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 8,
          }}
        >
          <div>
            <strong>{m.medication_name}</strong>{" "}
            <span className="muted">{m.sig_text}</span>
            <div style={{ marginTop: 4, display: "flex", gap: 6, flexWrap: "wrap" }}>
              <span
                className={
                  m.status === "active"
                    ? "badge badge-info"
                    : m.status === "draft"
                    ? "badge badge-warn"
                    : "badge badge-indeterminate"
                }
              >
                status: {m.status}
              </span>
              <span
                className={
                  m.primary_trust_tier === "clinician_verified_ehr"
                    ? "badge badge-pass"
                    : "badge badge-warn"
                }
              >
                {m.primary_trust_tier}
              </span>
            </div>
          </div>
          <div>
            {m.provenances[0] && (
              <button
                type="button"
                className="cite-chip"
                onClick={() =>
                  onCiteClick(
                    `${m.provenances[0].resource_type}/${m.provenances[0].resource_id}#${m.provenances[0].version_id}`
                  )
                }
              >
                {m.provenances[0].resource_type}/{m.provenances[0].resource_id}
              </button>
            )}
          </div>
        </div>
      ))}
      {chart.stopped_medications.length > 0 && (
        <div style={{ marginTop: 10 }}>
          <div className="muted" style={{ fontWeight: 600 }}>
            Discontinued / Stopped:
          </div>
          {chart.stopped_medications.map((m, i) => (
            <div key={i} className="muted" style={{ marginTop: 4 }}>
              • {m.medication_name} ({m.status})
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function ProblemSummaryCard({ chart }: { chart: CompiledChart }) {
  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">Active Problem List</h3>
        <span className="muted">{chart.conditions.length} conditions</span>
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
        {chart.conditions.map((c, idx) => (
          <span key={idx} className="badge badge-info">
            {c.display}
          </span>
        ))}
      </div>
      {chart.contradiction_flags.length > 0 && (
        <div style={{ marginTop: 12 }}>
          {chart.contradiction_flags.map((cf, i) => (
            <div key={i} className="badge badge-warn" style={{ display: "flex", marginTop: 6 }}>
              <AlertTriangle size={14} /> {cf.summary}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export function SafetyFindingsCard({ report }: { report: SafetyReport }) {
  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">
          <ShieldCheck size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
          Deterministic Safety Findings ({report.policy_engine_version})
        </h3>
        <span className={severityClass(report.overall_severity)}>
          {report.overall_severity.toUpperCase()}
        </span>
      </div>
      {report.findings.map((f: SafetyFinding, idx: number) => (
        <div
          key={idx}
          style={{
            padding: "10px 12px",
            borderRadius: 10,
            border: "1px solid var(--border)",
            marginBottom: 8,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", gap: 8 }}>
            <strong>{f.title}</strong>
            <span className={severityClass(f.severity)}>{f.severity.toUpperCase()}</span>
          </div>
          <div className="muted" style={{ marginTop: 4 }}>
            {f.rationale}
          </div>
        </div>
      ))}
    </div>
  );
}

export function ProposalSignCard({
  proposal,
  clinicianJwt,
  replayMode,
  remoteFhirConfigured,
  remoteVendor,
  onSigned,
}: {
  proposal: ClinicalProposal;
  clinicianJwt?: string;
  replayMode?: boolean;
  remoteFhirConfigured?: boolean;
  remoteVendor?: string;
  onSigned: (proposalId: string, msg: string) => void;
}) {
  const [ackWarn, setAckWarn] = useState(false);
  const [overrideRationale, setOverrideRationale] = useState("clinical_benefit_outweighs_risk");
  const [overrideComment, setOverrideComment] = useState("");
  const [stepUpPasscode, setStepUpPasscode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [erxStatus, setErxStatus] = useState<string | null>(null);
  const [erxSubmitting, setErxSubmitting] = useState(false);
  const [showErxConfirm, setShowErxConfirm] = useState(false);
  const [ncpdpInput, setNcpdpInput] = useState("1099284");
  const [erxErr, setErxErr] = useState<string | null>(null);

  const sev = proposal.safety_report.overall_severity;
  const needsBlockOverride = sev === "block";
  const needsWarnConfirm = sev === "warn" || sev === "indeterminate";

  function buildSignOff() {
    return {
      confirmed_payload_sha256: proposal.payload_sha256,
      ack_warnings_or_indeterminate: ackWarn || !needsWarnConfirm,
      override_rationale: needsBlockOverride ? overrideRationale : null,
      override_comment: needsBlockOverride ? overrideComment : null,
    };
  }

  async function handleSign(remote = false) {
    if (replayMode || submitting) return;
    setErr(null);
    setSubmitting(true);
    try {
      let stepUpToken: string | undefined;
      if (!remote && needsBlockOverride && stepUpPasscode.trim() && clinicianJwt) {
        const ch = await api.stepUpChallenge(proposal.proposal_id, clinicianJwt);
        const ver = await api.stepUpVerify(
          ch.challenge_id,
          ch.nonce,
          stepUpPasscode.trim(),
          clinicianJwt
        );
        stepUpToken = ver.step_up_token;
      }
      const data = remote
        ? await api.remoteFhirCommit(proposal.proposal_id, buildSignOff(), clinicianJwt)
        : await api.signProposal(proposal.proposal_id, buildSignOff(), clinicianJwt, stepUpToken);
      setStepUpPasscode("");
      if (data.mode === "unknown_outcome") {
        setErr(
          `Remote outbox intent ${data.intent_id} returned unknown_outcome — reconcile with remote EHR before retrying; do not duplicate order.`
        );
        return;
      }
      const refId =
        data.mode === "committed_atomic" ? data.resource_id : data.external_id;
      onSigned(proposal.proposal_id, `Committed (${refId ?? data.mode})`);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleConfirmErx() {
    if (erxSubmitting) return;
    const clean = ncpdpInput.trim();
    if (!/^\d{7,}$/.test(clean)) {
      setErxErr("Pharmacy NCPDP ID must be at least 7 numeric digits.");
      return;
    }
    setErxErr(null);
    setErxSubmitting(true);
    try {
      const data = await api.transmitErx(proposal.proposal_id, clean, clinicianJwt);
      setErxStatus(`${data.rail_name}: ${data.external_rx_id} (${data.status})`);
      setShowErxConfirm(false);
    } catch (e) {
      setErxErr(e instanceof Error ? e.message : String(e));
    } finally {
      setErxSubmitting(false);
    }
  }

  const isTransmitted =
    proposal.kind.kind === "pended_draft_order" &&
    (proposal.kind.transmitted_to_pharmacy || Boolean(erxStatus));

  const statusBadgeText =
    proposal.status === "committed"
      ? "COMMITTED"
      : proposal.status === "pending_review"
      ? `GATE: ${sev.toUpperCase()}`
      : proposal.status.toUpperCase();

  return (
    <div className="card" style={{ borderColor: sev === "block" ? "#fca5a5" : "#99f6e4" }}>
      <div className="card-header">
        <h3 className="card-title">
          <FileText size={15} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
          {proposal.kind.kind === "pended_draft_order"
            ? `Pended Draft Order — ${proposal.kind.medication_name}`
            : `Draft Clinical Note — ${proposal.kind.title}`}
        </h3>
        <span className={severityClass(sev)}>{statusBadgeText}</span>
      </div>

      {proposal.kind.kind === "pended_draft_order" ? (
        <div>
          <div style={{ fontSize: 14, fontWeight: 600 }}>{proposal.kind.sig}</div>
          <div className="badge badge-info" style={{ marginTop: 6 }}>
            FHIR status: {proposal.kind.fhir_status} •{" "}
            {isTransmitted ? "Transmitted" : "Not Transmitted to Pharmacy"}
          </div>
        </div>
      ) : (
        <div className="muted" style={{ whiteSpace: "pre-wrap" }}>
          {proposal.kind.note_text}
          {"\n"}
          <strong>Assessment:</strong> {proposal.kind.assessment_summary}
        </div>
      )}

      <div style={{ marginTop: 12 }}>
        {proposal.safety_report.findings.map((f, i) => (
          <div key={i} style={{ marginBottom: 6, fontSize: 13 }}>
            <span className={severityClass(f.severity)}>{f.severity.toUpperCase()}</span>{" "}
            <strong>{f.title}:</strong> <span className="muted">{f.rationale}</span>
          </div>
        ))}
      </div>

      <div className="mono muted" style={{ marginTop: 8 }}>
        Payload SHA-256: {proposal.payload_sha256.slice(0, 16)}… | ReadSet:{" "}
        {proposal.base_safety_readset_sha256.slice(0, 16)}…
      </div>

      {proposal.status === "pending_review" ? (
        <div style={{ marginTop: 14, paddingTop: 12, borderTop: "1px solid var(--border)" }}>
          {needsWarnConfirm && (
            <label style={{ display: "flex", gap: 8, alignItems: "center", fontSize: 13, marginBottom: 10 }}>
              <input
                type="checkbox"
                checked={ackWarn}
                onChange={(e) => setAckWarn(e.target.checked)}
              />
              I reviewed the deterministic warning / indeterminate findings and verify parameters.
            </label>
          )}
          {needsBlockOverride && (
            <div style={{ display: "grid", gap: 8, marginBottom: 10 }}>
              <div className="badge badge-block">
                BLOCK OVERRIDE REQUIRED — Step-Up Clinical Justification
              </div>
              <select
                className="input"
                value={overrideRationale}
                onChange={(e) => setOverrideRationale(e.target.value)}
              >
                <option value="clinical_benefit_outweighs_risk">
                  Clinical benefit outweighs documented risk
                </option>
                <option value="previous_tolerance_documented">
                  Previous tolerance documented with patient
                </option>
                <option value="dose_already_renally_adjusted">
                  Dose already adjusted for renal clearance
                </option>
                <option value="palliative_comfort_care">Palliative / comfort care protocol</option>
              </select>
              <input
                className="input"
                placeholder="Enter mandatory clinical override justification (min 8 chars)..."
                value={overrideComment}
                onChange={(e) => setOverrideComment(e.target.value)}
              />
              <input
                type="password"
                className="input"
                placeholder="Step-up passcode (optional in synthetic_only, required in live_phi)..."
                value={stepUpPasscode}
                onChange={(e) => setStepUpPasscode(e.target.value)}
              />
            </div>
          )}
          {err && (
            <div className="badge badge-block" style={{ marginBottom: 8 }}>
              {err}
            </div>
          )}
          <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button
              type="button"
              className={needsBlockOverride ? "btn btn-danger" : "btn btn-primary"}
              disabled={
                replayMode ||
                submitting ||
                (needsWarnConfirm && !ackWarn) ||
                (needsBlockOverride && overrideComment.trim().length < 8)
              }
              onClick={() => handleSign(false)}
            >
              <CheckCircle2 size={15} />
              {submitting
                ? "Verifying ReadSet & Signing..."
                : needsBlockOverride
                ? "Override Block & Sign Draft"
                : "Approve & Sign Draft"}
            </button>
            {remoteFhirConfigured && (
              <button
                type="button"
                className="btn"
                disabled={
                  replayMode ||
                  submitting ||
                  (needsWarnConfirm && !ackWarn) ||
                  (needsBlockOverride && overrideComment.trim().length < 8)
                }
                onClick={() => handleSign(true)}
              >
                Commit to Remote FHIR R4 ({remoteVendor ?? "Remote EHR"})
              </button>
            )}
          </div>
        </div>
      ) : proposal.status === "committed" ? (
        <div style={{ marginTop: 12, display: "grid", gap: 8 }}>
          <div style={{ display: "flex", gap: 10, alignItems: "center", flexWrap: "wrap" }}>
            <span className="badge badge-pass">
              <CheckCircle2 size={14} /> Signed & Atomically Committed
              {proposal.signed_by_name ? ` by ${proposal.signed_by_name}` : ""}
            </span>
            {proposal.override_rationale && (
              <span className="badge badge-warn">
                Override: {proposal.override_rationale}
                {proposal.override_comment ? ` — "${proposal.override_comment}"` : ""}
              </span>
            )}
            {proposal.kind.kind === "pended_draft_order" && !erxStatus && (
              <button
                type="button"
                className="btn"
                disabled={erxSubmitting}
                onClick={() => setShowErxConfirm(true)}
              >
                Transmit to eRx Sandbox
              </button>
            )}
            {erxStatus && <span className="badge badge-info">{erxStatus}</span>}
          </div>
          {showErxConfirm && (
            <div
              style={{
                border: "1px solid var(--border)",
                borderRadius: 10,
                padding: 12,
                background: "#f8fafc",
                display: "grid",
                gap: 8,
              }}
            >
              <strong style={{ fontSize: 13 }}>Confirm Pharmacy NCPDP Transmission</strong>
              <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
                <input
                  className="input"
                  style={{ width: 200 }}
                  placeholder="7+ digit NCPDP ID"
                  value={ncpdpInput}
                  onChange={(e) => setNcpdpInput(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={erxSubmitting}
                  onClick={handleConfirmErx}
                >
                  {erxSubmitting ? "Dispatching..." : "Confirm & Dispatch eRx"}
                </button>
                <button
                  type="button"
                  className="btn"
                  disabled={erxSubmitting}
                  onClick={() => setShowErxConfirm(false)}
                >
                  Cancel
                </button>
              </div>
              {erxErr && <div className="badge badge-block">{erxErr}</div>}
            </div>
          )}
        </div>
      ) : (
        <div style={{ marginTop: 12 }}>
          <span className="badge badge-block">
            Proposal {proposal.status.toUpperCase()} — Cannot Sign or Transmit
          </span>
        </div>
      )}
    </div>
  );
}
