import "../styles/clinical.css";
import React, { useEffect, useRef, useState } from "react";
import { api, ApiError } from "../api";
import {
  ClinicalProposal,
  CompiledChart,
  CompiledLabTrend,
  CompiledMedication,
  RejectProposalResponse,
  SafetyFinding,
  SafetyReport,
  SafetySeverity,
} from "../types";
import { CheckCircle2, Plus } from "lucide-react";
import { citationFor, displayUnit, formatClinicalValue, trustTierLabel } from "./ClinicalCharts";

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

  if (variant === "inline") {
    return (
      <span className="cited-text">
        {parts.map((part, idx) => {
          if (!part) return null;
          if (isCite(part)) {
            const ref = part.slice(6, -1);
            const active = activeCiteRef !== null && activeCiteRef === ref;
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

  type RawToken = { kind: "cite"; ref: string } | { kind: "unverified" } | { kind: "text"; value: string };
  const rawTokens: RawToken[] = [];
  for (const part of parts) {
    if (!part) continue;
    if (isCite(part)) rawTokens.push({ kind: "cite", ref: part.slice(6, -1) });
    else if (part === "[Unverified]") rawTokens.push({ kind: "unverified" });
    else rawTokens.push({ kind: "text", value: part });
  }

  // Superscripts sit tight against the preceding word and following punctuation (no orphan spaces).
  const trimmedTokens: RawToken[] = [];
  for (let i = 0; i < rawTokens.length; i++) {
    const tok = rawTokens[i];
    if (tok.kind === "text") {
      let v = tok.value;
      if (rawTokens[i + 1]?.kind === "cite") v = v.replace(/\s+$/, "");
      if (rawTokens[i - 1]?.kind === "cite") v = v.replace(/^\s+([.,;:!?)\]])/, "$1");
      if (v.length > 0) trimmedTokens.push({ kind: "text", value: v });
    } else {
      trimmedTokens.push(tok);
    }
  }

  type RenderSeg = { kind: "cite_run"; refs: string[] } | { kind: "unverified" } | { kind: "text"; value: string };
  const segs: RenderSeg[] = [];
  for (const tok of trimmedTokens) {
    if (tok.kind === "cite") {
      const prev = segs[segs.length - 1];
      if (prev && prev.kind === "cite_run") {
        prev.refs.push(tok.ref);
      } else {
        segs.push({ kind: "cite_run", refs: [tok.ref] });
      }
    } else {
      segs.push(tok);
    }
  }

  return (
    <span className="cited-text">
      {segs.map((seg, idx) => {
        if (seg.kind === "cite_run") {
          return (
            <sup key={idx} className={`cite-sup-wrap${seg.refs.length > 1 ? " cite-sup-run" : ""}`}>
              {seg.refs.map((ref, ri) => {
                const n = refs.indexOf(ref) + 1;
                const active = activeCiteRef !== null && activeCiteRef === ref;
                return (
                  <React.Fragment key={`${ref}-${ri}`}>
                    {ri > 0 && (
                      <span className="cite-sup-sep" aria-hidden="true">
                        ,
                      </span>
                    )}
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
                  </React.Fragment>
                );
              })}
            </sup>
          );
        }
        if (seg.kind === "unverified") {
          return (
            <span key={idx} className="unverified-tag">
              Unverified
            </span>
          );
        }
        return <React.Fragment key={idx}>{seg.value}</React.Fragment>;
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
  onAddAllergy?: () => void; // omitted in share/replay/patient ⇒ no "Add" button
  onCiteClick?: (citeRef: string) => void; // popover "source" links
}

type MetricTone = "critical" | "watch" | "ok" | "none";

function renalTone(v: number | null | undefined): MetricTone {
  if (v === null || v === undefined || !Number.isFinite(v)) return "none";
  if (v < 30) return "critical";
  if (v < 60) return "watch";
  return "ok";
}

export function SafetyStrip({
  chart,
  safetyReport = null,
  asOf = null,
  onOpenHazards,
  onAddAllergy,
  onCiteClick,
}: SafetyStripProps) {
  const [allergyOpen, setAllergyOpen] = useState(false);
  const anchorRef = useRef<HTMLDivElement | null>(null);
  const triggerRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    setAllergyOpen(false);
  }, [chart.patient_id]);

  useEffect(() => {
    if (!allergyOpen) return;
    const onDown = (ev: MouseEvent) => {
      if (anchorRef.current && !anchorRef.current.contains(ev.target as Node)) {
        setAllergyOpen(false);
      }
    };
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        ev.stopPropagation();
        setAllergyOpen(false);
        triggerRef.current?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [allergyOpen]);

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
      <div className={`ss-row ss-facts${allergyOpen ? " is-pop-open" : ""}`}>
        <div className="ss-allergy-anchor" ref={anchorRef}>
          <button
            ref={triggerRef}
            type="button"
            className={`ss-fact ss-allergy ss-allergy-btn is-${allergyTone}`}
            aria-haspopup="dialog"
            aria-expanded={allergyOpen}
            onClick={() => setAllergyOpen((o) => !o)}
          >
            <span className="ss-label">Allergies</span>
            <span className="ss-dot" aria-hidden="true" />
            <span className="ss-value">{allergyText}</span>
          </button>
          {allergyOpen && (
            <div role="dialog" aria-label="Allergies" className="popover ss-pop">
              {b.allergy_status === "known_allergies" && b.allergies.length > 0 ? (
                b.allergies.map((a, idx) => {
                  const cite = citationFor(a.provenance);
                  const critLabel =
                    a.criticality === "unable-to-assess"
                      ? "Unable to assess"
                      : a.criticality
                      ? capitalize(a.criticality)
                      : "";
                  return (
                    <div key={`${cite}-${idx}`} className="ss-pop-row">
                      <div className="ss-pop-head">
                        <strong className="ss-pop-substance">{a.substance}</strong>
                        {a.criticality === "high" ? (
                          <span className="status status-critical">High criticality</span>
                        ) : critLabel ? (
                          <span className="tag">{critLabel}</span>
                        ) : null}
                        {a.is_uncoded && <span className="tag">Uncoded</span>}
                      </div>
                      {a.reaction && <div className="ss-pop-sub">Reaction: {a.reaction}</div>}
                      <div className="ss-pop-sub">
                        <span>
                          {capitalize(a.verification_status)} · {trustTierLabel(a.provenance.trust_tier)}
                        </span>
                        {onCiteClick && (
                          <button
                            type="button"
                            className="cite-chip"
                            onClick={() => {
                              setAllergyOpen(false);
                              triggerRef.current?.focus();
                              onCiteClick(cite);
                            }}
                          >
                            source
                          </button>
                        )}
                      </div>
                    </div>
                  );
                })
              ) : b.allergy_status === "nkda_documented" ? (
                <div className="ss-pop-row">No known drug allergies (clinician-verified)</div>
              ) : (
                <div className="notice notice-watch">Allergy status not documented — new orders will Block.</div>
              )}
              {onAddAllergy && (
                <div className="ss-pop-foot">
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => {
                      setAllergyOpen(false);
                      triggerRef.current?.focus();
                      onAddAllergy();
                    }}
                  >
                    Add allergy / NKDA
                  </button>
                </div>
              )}
            </div>
          )}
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
            const unitDisp = latest ? displayUnit(latest.unit) : "";
            const rawUnitDisp = latest ? displayUnit(latest.raw_unit) : "";
            return (
              <div key={`${t.loinc}-${t.kind}`} className={`ltc-cell${t.is_abnormal ? " is-abnormal" : ""}`}>
                <div className="ltc-head">
                  <span className="ltc-name">{t.display}</span>
                  {t.is_abnormal && <span className="status status-watch">Abnormal</span>}
                </div>
                <div className="ltc-figure">
                  <span className="ltc-num">{latest ? formatClinicalValue(t.kind, latest.value) : "—"}</span>
                  {latest && unitDisp && <span className="ltc-unit">{unitDisp}</span>}
                  {latest && !t.latest_verified && <span className="unverified-tag">Unverified</span>}
                </div>
                <LabSparkline trend={t} />
                {latest && (
                  <div className="ltc-foot">
                    <span>
                      {fmtDate(latest.effective_time)}
                      {converted
                        ? ` · from ${formatClinicalValue("", latest.raw_value)}${rawUnitDisp ? ` ${rawUnitDisp}` : ""}`
                        : ""}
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
  onAddCondition?: () => void;
}

export function ProblemSummaryCard({ chart, onCiteClick, onAddCondition }: ProblemSummaryCardProps) {
  const n = chart.conditions.length;
  return (
    <section className="card psm">
      <header className="card-header">
        <div>
          <span className="eyebrow">Problems</span>
          <h3 className="section-title">Active problem list</h3>
        </div>
        <div className="psm-head-actions">
          <span className="psm-count">
            {n} condition{n === 1 ? "" : "s"}
          </span>
          {onAddCondition && (
            <button type="button" className="btn btn-ghost btn-sm psm-add" onClick={onAddCondition}>
              <Plus size={14} />
              Add problem
            </button>
          )}
        </div>
      </header>
      <ul className="psm-list">
        {chart.conditions.map((c, idx) => {
          const prov = c.provenances[0];
          const inactive = c.clinical_status !== "active";
          return (
            <li key={idx} className={`psm-row${inactive ? " is-inactive" : ""}`}>
              <span>{c.display}</span>
              {inactive && <span className="tag">{capitalize(c.clinical_status)}</span>}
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

const QUICK_REJECT_REASONS = [
  "Not clinically indicated",
  "Duplicate therapy",
  "Allergy / intolerance risk",
  "Dose or frequency incorrect",
  "Patient declined",
] as const;

export interface ProposalSignCardProps {
  proposal: ClinicalProposal;
  clinicianJwt?: string;
  replayMode?: boolean;
  remoteFhirConfigured?: boolean;
  remoteVendor?: string;
  onSigned: (proposalId: string, msg: string) => void;
  onRejected?: (res: RejectProposalResponse) => void;
  stale?: boolean;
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
  onRejected,
  stale = false,
  compact = false,
  onCiteClick,
}: ProposalSignCardProps) {
  const [ackWarn, setAckWarn] = useState(false);
  const [overrideRationale, setOverrideRationale] = useState("clinical_benefit_outweighs_risk");
  const [overrideComment, setOverrideComment] = useState("");
  const [stepUpPasscode, setStepUpPasscode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [showReject, setShowReject] = useState(false);
  const [rejectReason, setRejectReason] = useState("");
  const [rejecting, setRejecting] = useState(false);
  const [rejectErr, setRejectErr] = useState<string | null>(null);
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
    if (replayMode || stale || submitting || rejecting) return;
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

  async function handleReject() {
    if (replayMode || !clinicianJwt || !onRejected || rejecting || submitting) return;
    const normalized = rejectReason.replace(/\s+/g, " ").trim();
    if (normalized.length < 8) {
      setRejectErr("Reason must be at least 8 characters.");
      return;
    }
    setRejectErr(null);
    setRejecting(true);
    try {
      const res = await api.rejectProposal(proposal.proposal_id, normalized, clinicianJwt);
      setShowReject(false);
      setRejectReason("");
      onRejected(res);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setRejectErr("Already finalized — refresh");
      } else {
        setRejectErr(e instanceof Error ? e.message : String(e));
      }
    } finally {
      setRejecting(false);
    }
  }

  const isOrder = proposal.kind.kind === "pended_draft_order";
  const isTransmitted =
    proposal.kind.kind === "pended_draft_order" && (proposal.kind.transmitted_to_pharmacy || Boolean(erxStatus));

  const expiresMs = Date.parse(proposal.expires_at);
  const isExpiredPending =
    proposal.status === "pending_review" && Number.isFinite(expiresMs) && expiresMs <= Date.now();
  const isEffectivelyExpired = proposal.status === "expired" || isExpiredPending;
  const isLivePending = proposal.status === "pending_review" && !isEffectivelyExpired;

  const tone = severityTone(sev);
  const gateText =
    proposal.status === "committed"
      ? "Committed"
      : proposal.status === "rejected"
      ? "Rejected"
      : isEffectivelyExpired
      ? "Expired"
      : isLivePending
      ? sev === "block"
        ? "Blocked"
        : sev === "warn"
        ? "Review"
        : sev === "indeterminate"
        ? "Insufficient data"
        : "Clear"
      : capitalize(proposal.status);
  const gateTone: Tone =
    proposal.status === "committed"
      ? "ok"
      : proposal.status === "rejected" || isEffectivelyExpired
      ? "indeterminate"
      : isLivePending
      ? tone
      : "indeterminate";

  const signDisabled =
    Boolean(replayMode) ||
    stale ||
    submitting ||
    rejecting ||
    (needsWarnConfirm && !ackWarn) ||
    (needsBlockOverride && overrideComment.trim().length < 8);

  const normalizedRejectLen = rejectReason.replace(/\s+/g, " ").trim().length;

  // Sign button rule: clean = ink primary; warn/indeterminate = secondary bordered (enabled after ack);
  // block = outlined crimson danger (enabled after ≥8-char justification). Never the sienna accent.
  const signClass = needsBlockOverride ? "btn btn-danger" : needsWarnConfirm ? "btn" : "btn btn-primary";

  const findings = sortFindings(proposal.safety_report.findings);
  const cardTone = isLivePending ? tone : gateTone;

  return (
    <article
      className={`psc psc-${cardTone}${compact ? " psc-compact" : ""}${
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

      {isLivePending ? (
        <div className="psc-gate">
          {stale && (
            <div className="notice notice-watch psc-stale">
              Chart changed since this draft was staged — re-stage before signing.
            </div>
          )}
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
            {onRejected && (
              <button
                type="button"
                className="btn btn-ghost btn-sm psc-reject-toggle"
                disabled={Boolean(replayMode || !clinicianJwt || submitting || rejecting)}
                aria-expanded={showReject}
                onClick={() => {
                  setShowReject((v) => !v);
                  setRejectErr(null);
                }}
              >
                Reject
              </button>
            )}
          </div>
          {onRejected && showReject && (
            <div className="psc-reject">
              <div className="psc-reject-chips" role="group" aria-label="Quick rejection reasons">
                {QUICK_REJECT_REASONS.map((r) => (
                  <button
                    key={r}
                    type="button"
                    className="pill"
                    disabled={rejecting}
                    onClick={() => {
                      setRejectReason(r);
                      setRejectErr(null);
                    }}
                  >
                    {r}
                  </button>
                ))}
              </div>
              <textarea
                className="input input-sm"
                rows={2}
                aria-label="Reason for rejection"
                maxLength={500}
                placeholder="Reason (min 8 characters) — e.g. duplicate therapy, allergy, not indicated"
                value={rejectReason}
                onChange={(e) => setRejectReason(e.target.value)}
              />
              {rejectErr && <div className="notice notice-critical">{rejectErr}</div>}
              <div className="psc-actions">
                <button
                  type="button"
                  className="btn btn-danger btn-sm"
                  disabled={Boolean(replayMode || !clinicianJwt || rejecting || normalizedRejectLen < 8)}
                  onClick={handleReject}
                >
                  {rejecting ? "Rejecting…" : "Reject draft"}
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={rejecting}
                  onClick={() => {
                    setShowReject(false);
                    setRejectErr(null);
                  }}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}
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
      ) : proposal.status === "rejected" ? (
        <div className="psc-other">
          <div className="psc-other-head">
            <span className="status status-indeterminate">
              Rejected{proposal.rejected_by_name ? ` by ${proposal.rejected_by_name}` : ""}
            </span>
            {proposal.rejected_at && <span className="psc-other-date">{fmtDateTime(proposal.rejected_at)}</span>}
          </div>
          {proposal.rejection_reason && <blockquote className="psc-reason">{proposal.rejection_reason}</blockquote>}
        </div>
      ) : isEffectivelyExpired ? (
        <div className="psc-other">
          <span className="status status-indeterminate">Expired — re-stage to sign</span>
        </div>
      ) : (
        <div className="psc-other">
          <div className="notice notice-critical">Proposal {proposal.status} — cannot sign or transmit</div>
        </div>
      )}
    </article>
  );
}
