import "../styles/clinical.css";
import React, { useState } from "react";
import { api } from "../api";
import {
  ClinicalProposal,
  CompiledChart,
  CompiledLabTrend,
  CompiledMedication,
  SafetyFinding,
  SafetyReport,
  SafetySeverity,
} from "../types";
import { CheckCircle2 } from "lucide-react";
import { citationFor, formatClinicalValue, trustTierLabel } from "./ClinicalCharts";

// ---------------------------------------------------------------------------
// Severity helpers
// ---------------------------------------------------------------------------

export type Tone = "critical" | "watch" | "ok" | "info" | "indeterminate";

/** block→critical, warn→watch, indeterminate→indeterminate, info→info, pass→ok */
export function severityTone(sev: SafetySeverity): Tone {
  switch (sev) {
    case "block":
      return "critical";
    case "warn":
      return "watch";
    case "indeterminate":
      return "indeterminate";
    case "info":
      return "info";
    case "pass":
      return "ok";
  }
}

/** UNCHANGED legacy return values (legacy layer styles .badge-*). */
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

/** Sentence-case severity word. */
export function severityLabel(sev: SafetySeverity): string {
  switch (sev) {
    case "block":
      return "Block";
    case "warn":
      return "Warn";
    case "indeterminate":
      return "Indeterminate";
    case "info":
      return "Info";
    case "pass":
      return "Pass";
  }
}

const SEVERITY_ORDER: Record<SafetySeverity, number> = { pass: 0, info: 1, warn: 2, indeterminate: 3, block: 4 };

function sortFindings(findings: SafetyFinding[]): SafetyFinding[] {
  return [...findings].sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
}

const CITE_TOKEN_RE = /\[cite:([^\]]+)\]/g;
const EVIDENCE_REF_RE = /^[A-Za-z]+\/[^#\s]+/;

/** Unique [cite:…] refs in first-appearance order (numbering source of truth). */
export function extractCiteRefs(text: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const m of text.matchAll(CITE_TOKEN_RE)) {
    const ref = m[1];
    if (!seen.has(ref)) {
      seen.add(ref);
      out.push(ref);
    }
  }
  return out;
}

function fmtDate(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

function fmtDateTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}

function capitalize(s: string): string {
  return s.length > 0 ? s[0].toUpperCase() + s.slice(1).replace(/_/g, " ") : s;
}

// ---------------------------------------------------------------------------
// CitedText — OpenEvidence superscript numerals (default) or inline chips
// ---------------------------------------------------------------------------

export interface CitedTextProps {
  text: string;
  onCiteClick: (citeRef: string) => void;
  activeCiteRef?: string | null;
  variant?: "superscript" | "inline"; // default "superscript"
}

export function CitedText({ text, onCiteClick, activeCiteRef = null, variant = "superscript" }: CitedTextProps) {
  const refs = extractCiteRefs(text);
  const parts = text.split(/(\[cite:[^\]]+\]|\[Unverified\])/g);
  const isCite = (p: string | undefined) => p !== undefined && p.startsWith("[cite:") && p.endsWith("]");
  return (
    <span className="cited-text">
      {parts.map((part, idx) => {
        if (isCite(part)) {
          const ref = part.slice(6, -1);
          const active = activeCiteRef !== null && activeCiteRef === ref;
          if (variant === "inline") {
            return (
              <button
                key={idx}
                type="button"
                className={`cite-chip${active ? " is-active" : ""}`}
                onClick={() => onCiteClick(ref)}
                title="Inspect FHIR source"
                aria-pressed={active}
              >
                {ref}
              </button>
            );
          }
          const n = refs.indexOf(ref) + 1;
          return (
            <sup key={idx} className="cite-sup-wrap">
              <button
                type="button"
                className={`cite-sup${active ? " is-active" : ""}`}
                onClick={() => onCiteClick(ref)}
                title={ref}
                aria-label={`Source ${n}: ${ref}`}
                aria-pressed={active}
              >
                {n}
              </button>
            </sup>
          );
        }
        if (part === "[Unverified]") {
          return (
            <span key={idx} className="unverified-tag">
              Unverified
            </span>
          );
        }
        // Superscripts sit tight against the preceding word and following punctuation (no orphan spaces).
        let text = part;
        if (variant === "superscript") {
          if (isCite(parts[idx + 1])) text = text.replace(/\s+$/, "");
          if (isCite(parts[idx - 1])) text = text.replace(/^\s+([.,;:!?)\]])/, "$1");
        }
        return <React.Fragment key={idx}>{text}</React.Fragment>;
      })}
    </span>
  );
}

// ---------------------------------------------------------------------------
// SafetyStrip — quiet 2-row architectural patient safety header
// ---------------------------------------------------------------------------

export interface SafetyStripProps {
  chart: CompiledChart;
  safetyReport?: SafetyReport | null; // enables the "N blocked" fact
  asOf?: string | null; // non-null ⇒ historical state
  onOpenHazards?: () => void; // click on "N blocked / review" fact
}

type MetricTone = "critical" | "watch" | "ok" | "none";

function renalTone(v: number | null | undefined): MetricTone {
  if (v === null || v === undefined || !Number.isFinite(v)) return "none";
  if (v < 30) return "critical";
  if (v < 60) return "watch";
  return "ok";
}

export function SafetyStrip({ chart, safetyReport = null, asOf = null, onOpenHazards }: SafetyStripProps) {
  const b = chart.safety_banner;
  const age =
    b.age_years !== null && b.age_years !== undefined && Number.isFinite(b.age_years)
      ? `${Math.floor(b.age_years)} y`
      : "Age unknown";

  const allergyTone: "critical" | "watch" | "ok" =
    b.allergy_status === "known_allergies" ? "critical" : b.allergy_status === "nkda_documented" ? "ok" : "watch";
  const allergyText =
    b.allergy_status === "known_allergies"
      ? b.allergies.map((a) => a.substance).join(" · ") || "Documented"
      : b.allergy_status === "nkda_documented"
      ? "NKDA"
      : "Not documented";

  const egfr = b.verified_egfr ?? null;
  const crcl = b.verified_crcl ?? null;
  const scr = b.verified_scr_mg_dl ?? null;
  const egfrTone = renalTone(egfr);
  const crclTone = renalTone(crcl);

  const flags: { label: string; tone: "watch" | "critical" }[] = [];
  if (b.pregnancy_indicator) flags.push({ label: "Pregnancy", tone: "watch" });
  if (b.lactation_indicator) flags.push({ label: "Lactation", tone: "watch" });
  if (b.hepatic_impairment_indicator) flags.push({ label: "Hepatic impairment", tone: "critical" });
  for (const m of chart.pgx_markers ?? []) flags.push({ label: `PGx ${m.gene} ${m.phenotype}`, tone: "watch" });

  const nBlock = safetyReport ? safetyReport.findings.filter((f) => f.severity === "block").length : 0;
  const kernelBlock = safetyReport?.overall_severity === "block";
  const hazardText =
    nBlock > 0 ? `${nBlock} order${nBlock > 1 ? "s" : ""} blocked →` : kernelBlock ? "Kernel: block →" : null;

  const sha = chart.terminology_sha256;

  return (
    <header className={`ss${asOf ? " is-historical" : ""}`} aria-label="Patient safety header">
      <div className="ss-row ss-id">
        <h1 className="ss-name">{b.patient_name}</h1>
        <span className="ss-demo">
          {age}
          {b.birth_date ? ` · DOB ${fmtDate(b.birth_date)}` : ""}
        </span>
        {b.code_status && <span className="tag">{b.code_status}</span>}
        {b.completeness === "partial_record_withheld" && (
          <span className="status status-indeterminate">Partial record · segments withheld</span>
        )}
        <span className="ss-spacer" />
        {asOf ? (
          <span className="ss-time is-historical">Historical view · as of {fmtDateTime(asOf)}</span>
        ) : (
          <span className="ss-time">
            <span className="ss-live-dot" aria-hidden="true" />
            Live
          </span>
        )}
        {sha && (
          <span className="ss-term mono" title="Terminology manifest SHA-256">
            term {sha.slice(0, 8)}
          </span>
        )}
      </div>
      <div className="ss-row ss-facts">
        <div className={`ss-fact ss-allergy is-${allergyTone}`}>
          <span className="ss-label">Allergies</span>
          <span className="ss-dot" aria-hidden="true" />
          <span className="ss-value">{allergyText}</span>
        </div>
        <span className="ss-sep" aria-hidden="true" />
        <div className="ss-fact ss-renal">
          <span className="ss-label">Renal</span>
          <span className={`ss-metric is-${egfrTone}`}>
            <span className="ss-dot" aria-hidden="true" />
            eGFR <b>{egfr !== null ? formatClinicalValue("egfr", egfr) : "—"}</b>
          </span>
          <span className={`ss-metric is-${crclTone}`}>
            <span className="ss-dot" aria-hidden="true" />
            CrCl <b>{crcl !== null ? formatClinicalValue("crcl", crcl) : "—"}</b>
          </span>
          <span className="ss-metric">
            SCr <b>{scr !== null ? formatClinicalValue("creatinine", scr) : "—"}</b>
            {scr !== null ? " mg/dL" : ""}
          </span>
        </div>
        {flags.length > 0 && (
          <>
            <span className="ss-sep" aria-hidden="true" />
            <div className="ss-fact ss-flags">
              {flags.map((f) => (
                <span key={f.label} className={`status status-${f.tone}`}>
                  {f.label}
                </span>
              ))}
            </div>
          </>
        )}
        {hazardText && (
          <>
            <span className="ss-spacer" />
            {onOpenHazards ? (
              <button type="button" className="ss-hazard" onClick={onOpenHazards}>
                {hazardText}
              </button>
            ) : (
              <span className="ss-hazard">{hazardText.replace(/ →$/, "")}</span>
            )}
          </>
        )}
      </div>
    </header>
  );
}

// ---------------------------------------------------------------------------
// LabTrendCard
// ---------------------------------------------------------------------------

export interface LabTrendCardProps {
  chart: CompiledChart;
  focusCodes?: string[];
  onCiteClick: (citeRef: string) => void;
  activeCiteRef?: string | null;
}

function LabSparkline({ trend }: { trend: CompiledLabTrend }) {
  const pts = trend.points
    .map((p) => ({ p, ms: new Date(p.effective_time).getTime() }))
    .filter((e) => Number.isFinite(e.ms) && Number.isFinite(e.p.value))
    .sort((a, b) => a.ms - b.ms);
  if (pts.length < 2) return null;
  const vals = pts.map((e) => e.p.value);
  let lo = Math.min(...vals);
  let hi = Math.max(...vals);
  if (hi - lo === 0) {
    lo -= 1;
    hi += 1;
  }
  const t0 = pts[0].ms;
  const span = pts[pts.length - 1].ms - t0 || 1;
  const xOf = (ms: number) => 2 + ((ms - t0) / span) * 116;
  const yOf = (v: number) => 25 - ((v - lo) / (hi - lo)) * 22;
  const last = pts[pts.length - 1];
  return (
    <svg className="ltc-spark" viewBox="0 0 120 28" preserveAspectRatio="none" aria-hidden="true">
      <polyline className="ltc-spark-line" points={pts.map((e) => `${xOf(e.ms)},${yOf(e.p.value)}`).join(" ")} />
      <line
        className="ltc-spark-end"
        x1={xOf(last.ms)}
        y1={yOf(last.p.value)}
        x2={xOf(last.ms)}
        y2={yOf(last.p.value)}
      />
    </svg>
  );
}

export function LabTrendCard({ chart, focusCodes = [], onCiteClick, activeCiteRef = null }: LabTrendCardProps) {
  const list =
    focusCodes.length > 0 ? chart.lab_trends.filter((t) => focusCodes.includes(t.loinc)) : chart.lab_trends;
  return (
    <section className="card ltc">
      <header className="card-header">
        <div>
          <span className="eyebrow">Labs · UCUM canonical</span>
          <h3 className="section-title">Normalized lab trends</h3>
        </div>
        <span className="tag">Deterministic compilation</span>
      </header>
      {list.length === 0 ? (
        <p className="ltc-empty">No lab trends in this snapshot.</p>
      ) : (
        <div className="ltc-grid">
          {list.map((t) => {
            const latest = t.latest_verified ?? t.latest_any ?? null;
            const cite = latest ? citationFor(latest.provenance) : null;
            const converted = latest ? latest.raw_unit !== latest.unit : false;
            const active = cite !== null && activeCiteRef !== null && activeCiteRef === cite;
            return (
              <div key={`${t.loinc}-${t.kind}`} className={`ltc-cell${t.is_abnormal ? " is-abnormal" : ""}`}>
                <div className="ltc-head">
                  <span className="ltc-name">{t.display}</span>
                  {t.is_abnormal && <span className="status status-watch">Abnormal</span>}
                </div>
                <div className="ltc-figure">
                  <span className="ltc-num">{latest ? formatClinicalValue(t.kind, latest.value) : "—"}</span>
                  {latest && <span className="ltc-unit">{latest.unit}</span>}
                  {latest && !t.latest_verified && <span className="unverified-tag">Unverified</span>}
                </div>
                <LabSparkline trend={t} />
                {latest && (
                  <div className="ltc-foot">
                    <span>
                      {fmtDate(latest.effective_time)}
                      {converted ? ` · from ${formatClinicalValue("", latest.raw_value)} ${latest.raw_unit}` : ""}
                    </span>
                    {cite && (
                      <button
                        type="button"
                        className={`cite-chip${active ? " is-active" : ""}`}
                        onClick={() => onCiteClick(cite)}
                        title={`Inspect FHIR source ${cite}`}
                        aria-pressed={active}
                      >
                        {latest.provenance.resource_type}/{latest.provenance.resource_id}
                      </button>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// MedicationTimelineCard
// ---------------------------------------------------------------------------

export interface MedicationTimelineCardProps {
  chart: CompiledChart;
  onCiteClick: (citeRef: string) => void;
  activeCiteRef?: string | null;
}

function medStatusTone(status: string): Tone {
  return status === "active" ? "ok" : status === "draft" ? "watch" : "indeterminate";
}

function MedRow({
  m,
  stopped,
  onCiteClick,
  activeCiteRef,
}: {
  m: CompiledMedication;
  stopped: boolean;
  onCiteClick: (citeRef: string) => void;
  activeCiteRef: string | null;
}) {
  const prov = m.provenances[0];
  const cite = prov ? citationFor(prov) : null;
  const isActive = cite !== null && activeCiteRef !== null && activeCiteRef === cite;
  return (
    <li className={`mtc-row${isActive ? " is-active" : ""}${stopped ? " is-stopped" : ""}`}>
      <div className="mtc-main">
        <div className="mtc-name">{m.medication_name}</div>
        {m.sig_text && <div className="mtc-sig">{m.sig_text}</div>}
      </div>
      <div className="mtc-meta">
        <span className={`status status-${medStatusTone(m.status)}`}>{capitalize(m.status)}</span>
        <span className="tag">{trustTierLabel(m.primary_trust_tier)}</span>
        {prov && cite && (
          <button
            type="button"
            className={`cite-chip${isActive ? " is-active" : ""}`}
            onClick={() => onCiteClick(cite)}
            title={`Inspect FHIR source ${cite}`}
            aria-pressed={isActive}
          >
            {prov.resource_type}/{prov.resource_id}
          </button>
        )}
      </div>
    </li>
  );
}

export function MedicationTimelineCard({ chart, onCiteClick, activeCiteRef = null }: MedicationTimelineCardProps) {
  const active = chart.active_medications;
  const stopped = chart.stopped_medications;
  return (
    <section className="card mtc">
      <header className="card-header">
        <div>
          <span className="eyebrow">Medications</span>
          <h3 className="section-title">Active &amp; stopped</h3>
        </div>
        <span className="mtc-count">
          {active.length} active · {stopped.length} stopped
        </span>
      </header>
      {active.length === 0 ? (
        <p className="mtc-empty">No active medications in this snapshot.</p>
      ) : (
        <ul className="mtc-list">
          {active.map((m, i) => (
            <MedRow key={`a-${i}`} m={m} stopped={false} onCiteClick={onCiteClick} activeCiteRef={activeCiteRef} />
          ))}
        </ul>
      )}
      {stopped.length > 0 && (
        <details className="mtc-stopped">
          <summary>Discontinued ({stopped.length})</summary>
          <ul className="mtc-list">
            {stopped.map((m, i) => (
              <MedRow key={`s-${i}`} m={m} stopped onCiteClick={onCiteClick} activeCiteRef={activeCiteRef} />
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// ProblemSummaryCard
// ---------------------------------------------------------------------------

export interface ProblemSummaryCardProps {
  chart: CompiledChart;
  onCiteClick?: (citeRef: string) => void;
}

export function ProblemSummaryCard({ chart, onCiteClick }: ProblemSummaryCardProps) {
  const n = chart.conditions.length;
  return (
    <section className="card psm">
      <header className="card-header">
        <div>
          <span className="eyebrow">Problems</span>
          <h3 className="section-title">Active problem list</h3>
        </div>
        <span className="psm-count">
          {n} condition{n === 1 ? "" : "s"}
        </span>
      </header>
      <ul className="psm-list">
        {chart.conditions.map((c, idx) => {
          const prov = c.provenances[0];
          return (
            <li key={idx} className="psm-row">
              <span>{c.display}</span>
              {c.code && <span className="psm-code mono">{c.code}</span>}
              {prov && onCiteClick && (
                <button
                  type="button"
                  className="cite-chip"
                  onClick={() => onCiteClick(citationFor(prov))}
                  title={`Inspect FHIR source ${citationFor(prov)}`}
                >
                  source
                </button>
              )}
            </li>
          );
        })}
      </ul>
      {chart.contradiction_flags.map((cf, i) => (
        <div key={i} className="notice notice-watch psm-flag">
          {cf.summary}
        </div>
      ))}
    </section>
  );
}

// ---------------------------------------------------------------------------
// SafetyFindingsCard
// ---------------------------------------------------------------------------

export interface SafetyFindingsCardProps {
  report: SafetyReport;
  onCiteClick?: (citeRef: string) => void;
  id?: string;
}

/** Shared finding row markup (also used by SafetySimulator). */
export function FindingRows({
  findings,
  onCiteClick,
}: {
  findings: SafetyFinding[];
  onCiteClick?: (citeRef: string) => void;
}) {
  return (
    <ol className="sfc-list">
      {sortFindings(findings).map((f, idx) => (
        <li key={`${f.rule_id}-${idx}`} className={`sfc-row sev-${f.severity}`}>
          <span className={`status status-${severityTone(f.severity)}`}>{severityLabel(f.severity)}</span>
          <div className="sfc-body">
            <div className="sfc-title">{f.title}</div>
            <div className="sfc-rationale">{f.rationale}</div>
            {f.evidence_refs.length > 0 && onCiteClick && (
              <div className="sfc-evidence">
                {f.evidence_refs.map((ref, ri) =>
                  EVIDENCE_REF_RE.test(ref) ? (
                    <button
                      key={`${ref}-${ri}`}
                      type="button"
                      className="cite-chip"
                      onClick={() => onCiteClick(ref)}
                      title="Inspect FHIR source"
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
            <div className="sfc-rule mono">{f.rule_id}</div>
          </div>
        </li>
      ))}
    </ol>
  );
}

export function SafetyFindingsCard({ report, onCiteClick, id }: SafetyFindingsCardProps) {
  return (
    <section className="card sfc" id={id}>
      <header className="card-header">
        <div>
          <span className="eyebrow">Deterministic safety kernel · {report.policy_engine_version}</span>
          <h3 className="section-title">Safety findings</h3>
        </div>
        <span className={`status status-${severityTone(report.overall_severity)}`}>
          {severityLabel(report.overall_severity)}
        </span>
      </header>
      {report.findings.length === 0 ? (
        <p className="sfc-empty">No findings.</p>
      ) : (
        <FindingRows findings={report.findings} onCiteClick={onCiteClick} />
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// ProposalSignCard — Orders sign gate (logic unchanged; presentation only)
// ---------------------------------------------------------------------------

export interface ProposalSignCardProps {
  proposal: ClinicalProposal;
  clinicianJwt?: string;
  replayMode?: boolean;
  remoteFhirConfigured?: boolean;
  remoteVendor?: string;
  onSigned: (proposalId: string, msg: string) => void;
  compact?: boolean; // true inside the 380px Orders pane
  onCiteClick?: (citeRef: string) => void;
}

export function ProposalSignCard({
  proposal,
  clinicianJwt,
  replayMode,
  remoteFhirConfigured,
  remoteVendor,
  onSigned,
  compact = false,
  onCiteClick,
}: ProposalSignCardProps) {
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
        const ver = await api.stepUpVerify(ch.challenge_id, ch.nonce, stepUpPasscode.trim(), clinicianJwt);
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
      const refId = data.mode === "committed_atomic" ? data.resource_id : data.external_id;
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

  const isOrder = proposal.kind.kind === "pended_draft_order";
  const isTransmitted =
    proposal.kind.kind === "pended_draft_order" && (proposal.kind.transmitted_to_pharmacy || Boolean(erxStatus));

  const tone = severityTone(sev);
  const gateText =
    proposal.status === "committed"
      ? "Committed"
      : proposal.status === "pending_review"
      ? sev === "block"
        ? "Blocked"
        : sev === "warn"
        ? "Review"
        : sev === "indeterminate"
        ? "Insufficient data"
        : "Clear"
      : capitalize(proposal.status);
  const gateTone: Tone =
    proposal.status === "committed" ? "ok" : proposal.status === "pending_review" ? tone : "critical";

  const signDisabled =
    replayMode ||
    submitting ||
    (needsWarnConfirm && !ackWarn) ||
    (needsBlockOverride && overrideComment.trim().length < 8);

  // Sign button rule: clean = ink primary; warn/indeterminate = secondary bordered (enabled after ack);
  // block = outlined crimson danger (enabled after ≥8-char justification). Never the sienna accent.
  const signClass = needsBlockOverride ? "btn btn-danger" : needsWarnConfirm ? "btn" : "btn btn-primary";

  const findings = sortFindings(proposal.safety_report.findings);

  return (
    <article
      className={`psc psc-${tone}${compact ? " psc-compact" : ""}${
        proposal.status === "committed" ? " is-committed" : ""
      }`}
    >
      <header className="psc-head">
        <span className={`status status-${gateTone}`}>{gateText}</span>
        <span className="psc-kind eyebrow">{isOrder ? "Pended draft order" : "Draft note"}</span>
      </header>
      <h4 className="psc-title">
        {proposal.kind.kind === "pended_draft_order" ? proposal.kind.medication_name : proposal.kind.title}
      </h4>

      {proposal.kind.kind === "pended_draft_order" ? (
        <div className="psc-sig">{proposal.kind.sig}</div>
      ) : (
        <div className="psc-note">
          {proposal.kind.note_text}
          <p>
            <strong>Assessment:</strong> {proposal.kind.assessment_summary}
          </p>
        </div>
      )}

      {proposal.kind.kind === "pended_draft_order" && (
        <div className="psc-facts">
          <span className="tag">FHIR {proposal.kind.fhir_status}</span>
          <span className="tag">{isTransmitted ? "Transmitted" : "Not transmitted"}</span>
        </div>
      )}

      {findings.length > 0 && (
        <ul className="psc-findings">
          {findings.map((f, i) => (
            <li key={`${f.rule_id}-${i}`}>
              <span className={`status status-${severityTone(f.severity)}`}>{severityLabel(f.severity)}</span>
              <span>
                <b>{f.title}.</b> {f.rationale}
                {onCiteClick &&
                  !compact &&
                  f.evidence_refs
                    .filter((ref) => EVIDENCE_REF_RE.test(ref))
                    .map((ref, ri) => (
                      <button
                        key={`${ref}-${ri}`}
                        type="button"
                        className="cite-chip"
                        onClick={() => onCiteClick(ref)}
                        title="Inspect FHIR source"
                      >
                        {ref}
                      </button>
                    ))}
              </span>
            </li>
          ))}
        </ul>
      )}

      <div className="psc-hash mono">
        payload {proposal.payload_sha256.slice(0, 16)}… · readset {proposal.base_safety_readset_sha256.slice(0, 16)}…
      </div>

      {proposal.status === "pending_review" ? (
        <div className="psc-gate">
          {needsWarnConfirm && (
            <label className="psc-ack">
              <input type="checkbox" checked={ackWarn} onChange={(e) => setAckWarn(e.target.checked)} />
              <span>I reviewed the warning / indeterminate findings and verified parameters.</span>
            </label>
          )}
          {needsBlockOverride && (
            <div className="psc-override">
              <div className="notice notice-critical">
                Block override requires a documented clinical justification (min 8 characters) and, in live PHI
                mode, step-up re-authentication.
              </div>
              <select
                className="input input-sm"
                aria-label="Override rationale"
                value={overrideRationale}
                onChange={(e) => setOverrideRationale(e.target.value)}
              >
                <option value="clinical_benefit_outweighs_risk">Clinical benefit outweighs documented risk</option>
                <option value="previous_tolerance_documented">Previous tolerance documented with patient</option>
                <option value="dose_already_renally_adjusted">Dose already adjusted for renal clearance</option>
                <option value="palliative_comfort_care">Palliative / comfort care protocol</option>
              </select>
              <input
                className="input input-sm"
                aria-label="Clinical override justification"
                placeholder="Clinical override justification (min 8 characters)"
                value={overrideComment}
                onChange={(e) => setOverrideComment(e.target.value)}
              />
              <input
                type="password"
                className="input input-sm"
                aria-label="Step-up passcode"
                placeholder="Step-up passcode (optional in synthetic_only, required in live_phi)"
                value={stepUpPasscode}
                onChange={(e) => setStepUpPasscode(e.target.value)}
              />
            </div>
          )}
          {err && <div className="notice notice-critical">{err}</div>}
          <div className="psc-actions">
            <button type="button" className={signClass} disabled={signDisabled} onClick={() => handleSign(false)}>
              <CheckCircle2 size={14} />
              {submitting
                ? "Verifying readset & signing…"
                : needsBlockOverride
                ? "Override & sign"
                : "Approve & sign"}
            </button>
            {remoteFhirConfigured && (
              <button
                type="button"
                className="btn btn-ghost btn-sm"
                disabled={signDisabled}
                onClick={() => handleSign(true)}
                title="Commit to remote FHIR R4 EHR"
              >
                Commit to {remoteVendor ?? "remote EHR"}
              </button>
            )}
          </div>
        </div>
      ) : proposal.status === "committed" ? (
        <div className="psc-committed">
          <div className="psc-committed-row">
            <span className="status status-ok">
              Signed &amp; committed{proposal.signed_by_name ? ` by ${proposal.signed_by_name}` : ""}
            </span>
            {proposal.override_rationale && (
              <span className="tag">
                Override: {proposal.override_rationale}
                {proposal.override_comment ? ` — "${proposal.override_comment}"` : ""}
              </span>
            )}
          </div>
          {(proposal.kind.kind === "pended_draft_order" && !erxStatus) || erxStatus ? (
            <div className="psc-committed-row">
              {proposal.kind.kind === "pended_draft_order" && !erxStatus && (
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={erxSubmitting}
                  onClick={() => setShowErxConfirm(true)}
                >
                  Transmit to eRx sandbox
                </button>
              )}
              {erxStatus && <span className="status status-info">{erxStatus}</span>}
            </div>
          ) : null}
          {showErxConfirm && (
            <div className="psc-erx">
              <div className="psc-erx-title">Confirm pharmacy NCPDP transmission</div>
              <div className="psc-erx-row">
                <input
                  className="input input-sm"
                  aria-label="Pharmacy NCPDP ID"
                  placeholder="7+ digit NCPDP ID"
                  value={ncpdpInput}
                  onChange={(e) => setNcpdpInput(e.target.value)}
                />
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={erxSubmitting}
                  onClick={handleConfirmErx}
                >
                  {erxSubmitting ? "Dispatching…" : "Confirm & dispatch eRx"}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={erxSubmitting}
                  onClick={() => setShowErxConfirm(false)}
                >
                  Cancel
                </button>
              </div>
              {erxErr && <div className="notice notice-critical">{erxErr}</div>}
            </div>
          )}
        </div>
      ) : (
        <div className="psc-other">
          <div className="notice notice-critical">Proposal {proposal.status} — cannot sign or transmit</div>
        </div>
      )}
    </article>
  );
}
