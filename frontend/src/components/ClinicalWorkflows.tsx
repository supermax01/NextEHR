import "../styles/clinical.css";
import React, {
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import { ApiError, api } from "../api";
import {
  AllergyStatus,
  CareGapAction,
  CareGapItem,
  ClinicalProposal,
  ClinicalWriteResponse,
  CompiledChart,
  CompiledDocument,
  CompiledEncounter,
  CompiledLabTrend,
  LabPoint,
  OrganLens,
  ProposalKind,
  WorklistRow,
  WorkspaceResponse,
} from "../types";
import { CitedText, severityLabel, severityTone } from "./ClinicalCards";
import {
  ANALYTE_SPECS,
  AnalyteSpec,
  ORGAN_LENSES,
  analyteSpecFor,
  citationFor,
  displayUnit,
  formatClinicalValue,
  trustTierLabel,
} from "./ClinicalCharts";
import { ArrowDown, ArrowUp, ArrowUpDown, RefreshCw, X } from "lucide-react";

// ---------------------------------------------------------------------------
// Shared internal helpers
// ---------------------------------------------------------------------------

const DAY_MS = 86_400_000;
const SHORT_MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
const EVIDENCE_REF_RE = /^[A-Za-z]+\/[^#\s]+/;

function pad2(n: number): string {
  return n < 10 ? `0${n}` : String(n);
}

function fmtNum(v: number): string {
  if (!Number.isFinite(v)) return String(v);
  if (Number.isInteger(v)) return String(v);
  const abs = Math.abs(v);
  const digits = abs >= 100 ? 0 : abs >= 10 ? 1 : 2;
  return String(Number(v.toFixed(digits)));
}

function capitalize(s: string): string {
  return s.length > 0 ? s[0].toUpperCase() + s.slice(1).replace(/_/g, " ") : s;
}

function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, Math.max(1, n - 1))}…` : s;
}

function fmtDate(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

function fmtDateTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleString(undefined, {
        day: "numeric",
        month: "short",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
}

function fmtShortVisitDate(iso: string | null | undefined): string {
  if (!iso) return "Visit";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const sameYear = d.getFullYear() === new Date().getFullYear();
  return sameYear
    ? `${SHORT_MONTHS[d.getMonth()]} ${d.getDate()}`
    : `${SHORT_MONTHS[d.getMonth()]} ${d.getDate()}, '${String(d.getFullYear()).slice(-2)}`;
}

function fmtTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function fmtUtcDayMon(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return `${d.getUTCDate()} ${SHORT_MONTHS[d.getUTCMonth()]}`;
}

function fmtIsoDayDate(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso.slice(0, 10);
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
}

function localDatetimeInputNow(): string {
  const d = new Date();
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(
    d.getMinutes()
  )}`;
}

function localDateToday(): string {
  const d = new Date();
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}

function breachesCritical(spec: AnalyteSpec, value: number): boolean {
  if (!spec.critical) return false;
  return spec.critical.direction === "above" ? value > spec.critical.value : value < spec.critical.value;
}

function refRangeText(spec: AnalyteSpec): string {
  if (spec.refLow !== null && spec.refHigh !== null) return `${fmtNum(spec.refLow)}–${fmtNum(spec.refHigh)}`;
  if (spec.refLow !== null) return `≥ ${fmtNum(spec.refLow)}`;
  if (spec.refHigh !== null) return `≤ ${fmtNum(spec.refHigh)}`;
  return "—";
}

function isWordBoundary(text: string, idx: number): boolean {
  if (idx <= 0) return true;
  return /[\s\-_/·.,:()[\]]/.test(text[idx - 1]);
}

// ---------------------------------------------------------------------------
// Pure helpers (exported per §4.3)
// ---------------------------------------------------------------------------

/** 0 = no match; subsequence match, +3 word-start, +2 consecutive, case-insensitive. */
export function fuzzyScore(query: string, text: string): number {
  const q = query.trim().toLowerCase();
  if (!q) return 1;
  const t = text.toLowerCase();
  if (q.length > t.length) return 0;

  // Optimal subsequence DP for normal UI query/item lengths so word-boundary matches win over earlier stray letters.
  if (q.length <= 40 && t.length <= 320) {
    const m = q.length;
    const n = t.length;
    const NEG = -1e9;
    // dpPrev[j] = best score ending with q[i-1] matched specifically at t[j]
    let dpPrev = new Int32Array(n).fill(NEG);
    for (let j = 0; j < n; j++) {
      if (t[j] === q[0]) {
        dpPrev[j] = 1 + (isWordBoundary(t, j) ? 3 : 0);
      }
    }
    for (let i = 1; i < m; i++) {
      const dpCur = new Int32Array(n).fill(NEG);
      let bestNonConsec = NEG;
      for (let j = i; j < n; j++) {
        // Any match of q[i-1] at index <= j - 2 can transition non-consecutively to j
        if (j - 2 >= i - 1 && dpPrev[j - 2] > bestNonConsec) {
          bestNonConsec = dpPrev[j - 2];
        }
        if (t[j] === q[i]) {
          const base = 1 + (isWordBoundary(t, j) ? 3 : 0);
          let best = NEG;
          if (dpPrev[j - 1] > NEG / 2) {
            best = dpPrev[j - 1] + base + 2; // consecutive bonus +2
          }
          if (bestNonConsec > NEG / 2) {
            const cand = bestNonConsec + base;
            if (cand > best) best = cand;
          }
          dpCur[j] = best;
        }
      }
      dpPrev = dpCur;
    }
    let ans = NEG;
    for (let j = m - 1; j < n; j++) {
      if (dpPrev[j] > ans) ans = dpPrev[j];
    }
    if (ans <= 0) return 0;
    return ans + (t.startsWith(q) ? 2 : 0);
  }

  // Greedy fallback for unusually long strings
  let qi = 0;
  let score = 0;
  let prevMatch = -2;
  for (let ti = 0; ti < t.length && qi < q.length; ti++) {
    if (t[ti] === q[qi]) {
      score += 1;
      if (isWordBoundary(t, ti)) score += 3;
      if (prevMatch === ti - 1) score += 2;
      prevMatch = ti;
      qi++;
    }
  }
  return qi === q.length ? score : 0;
}

export interface SoapSections {
  subjective: string;
  objective: string;
  assessment: string;
  plan: string;
}

function verifiedTrendPoint(chart: CompiledChart, kind: string): LabPoint | null {
  for (const t of chart.lab_trends) {
    if (t.kind === kind && t.latest_verified && t.latest_verified.trust_tier === "clinician_verified_ehr") {
      return t.latest_verified;
    }
  }
  return null;
}

function macroDateSuffix(effectiveIso: string, asOfMs: number): string {
  const dMon = fmtUtcDayMon(effectiveIso);
  const effMs = Date.parse(effectiveIso);
  if (Number.isFinite(asOfMs) && Number.isFinite(effMs)) {
    const ageDays = Math.floor((asOfMs - effMs) / DAY_MS);
    if (ageDays > 90) {
      return ` (${dMon}) — ${ageDays} d old`;
    }
  }
  return ` (${dMon})`;
}

/** Deterministic verified-only vitals & labs macro with provenance [cite:…] tokens. */
export function buildVerifiedVitalsLabsMacro(chart: CompiledChart): string {
  const asOfMs = Date.parse(chart.as_of);

  // Line 1: Vitals
  const vitalParts: string[] = [];
  const sbp = verifiedTrendPoint(chart, "systolic_bp");
  const dbp = verifiedTrendPoint(chart, "diastolic_bp");
  if (sbp && dbp) {
    const vSbp = formatClinicalValue("systolic_bp", sbp.value);
    const vDbp = formatClinicalValue("diastolic_bp", dbp.value);
    const cSbp = citationFor(sbp.provenance);
    const cDbp = citationFor(dbp.provenance);
    vitalParts.push(`BP ${vSbp}/${vDbp} mmHg[cite:${cSbp}][cite:${cDbp}]${macroDateSuffix(sbp.effective_time, asOfMs)}`);
  }

  const singleVitals: { kind: string; label: string; tightPercent?: boolean }[] = [
    { kind: "heart_rate", label: "HR" },
    { kind: "spo2", label: "SpO₂", tightPercent: true },
    { kind: "temperature", label: "T" },
    { kind: "weight", label: "Wt" },
  ];
  for (const sv of singleVitals) {
    const pt = verifiedTrendPoint(chart, sv.kind);
    if (!pt) continue;
    const val = formatClinicalValue(sv.kind, pt.value);
    const u = displayUnit(pt.unit);
    const cite = citationFor(pt.provenance);
    const unitPart = sv.tightPercent || u === "%" ? "%" : u ? ` ${u}` : "";
    vitalParts.push(`${sv.label} ${val}${unitPart}[cite:${cite}]${macroDateSuffix(pt.effective_time, asOfMs)}`);
  }

  // Line 2: Labs
  const labSpecs: { kind: string; label: string }[] = [
    { kind: "creatinine", label: "SCr" },
    { kind: "egfr", label: "eGFR" },
    { kind: "potassium", label: "K+" },
    { kind: "sodium", label: "Na+" },
    { kind: "hba1c", label: "HbA1c" },
    { kind: "inr", label: "INR" },
    { kind: "glucose", label: "Glu" },
    { kind: "platelets", label: "Plt" },
    { kind: "alt", label: "ALT" },
    { kind: "ast", label: "AST" },
  ];
  const labParts: string[] = [];
  for (const ls of labSpecs) {
    const pt = verifiedTrendPoint(chart, ls.kind);
    if (!pt) continue;
    const val = formatClinicalValue(ls.kind, pt.value);
    const u = displayUnit(pt.unit);
    const cite = citationFor(pt.provenance);
    const unitPart = u === "%" ? "%" : u ? ` ${u}` : "";
    labParts.push(`${ls.label} ${val}${unitPart}[cite:${cite}]${macroDateSuffix(pt.effective_time, asOfMs)}`);
  }

  const vitalsLine =
    vitalParts.length > 0 ? `Vitals (verified): ${vitalParts.join(" · ")}` : "Vitals (verified): none on file";
  const labsLine = labParts.length > 0 ? `Labs (verified): ${labParts.join(" · ")}` : "Labs (verified): none on file";
  return `${vitalsLine}\n${labsLine}`;
}

export function buildSoapTemplate(chart: CompiledChart): SoapSections {
  const activeConditions = chart.conditions.filter((c) => c.clinical_status === "active");
  const assessment =
    activeConditions.length > 0
      ? activeConditions.map((c, i) => `${i + 1}. ${c.display} — `).join("\n")
      : "1. ";
  return {
    subjective: "Chief concern: \nHPI: \nROS: ",
    objective: `${buildVerifiedVitalsLabsMacro(chart)}\nExam: `,
    assessment,
    plan: "- \n- Follow-up: ",
  };
}

export function soapToDraftNote(title: string, s: SoapSections): Extract<ProposalKind, { kind: "draft_note" }> {
  const cleanTitle = title.trim() || "Progress note";
  const note_text = `SUBJECTIVE\n${s.subjective}\n\nOBJECTIVE\n${s.objective}\n\nASSESSMENT\n${s.assessment}\n\nPLAN\n${s.plan}`;
  const firstLine =
    s.assessment
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.length > 0) ?? "";
  const assessment_summary = firstLine ? firstLine.slice(0, 200) : "See assessment";
  return {
    kind: "draft_note",
    title: cleanTitle,
    note_text,
    assessment_summary,
  };
}

/** Deterministic follow-up prompts (≤3), de-duplicated case-insensitively against lastQuery (§5.4). */
export function deriveFollowUps(ws: WorkspaceResponse, chart: CompiledChart | null, lastQuery: string): string[] {
  const out: string[] = [];
  const seen = new Set<string>([lastQuery.trim().toLowerCase()]);
  const push = (prompt: string) => {
    const k = prompt.trim().toLowerCase();
    if (!k || seen.has(k)) return;
    seen.add(k);
    out.push(prompt);
  };

  const PROMPTS = {
    meds: "Review active medications and safety interactions",
    renal: "Show renal function, creatinine, and eGFR",
    soap: "Draft outpatient follow-up SOAP note",
  } as const;

  if (ws.created_proposal_ids.length > 0) {
    push(PROMPTS.meds);
  }
  if (ws.cards.some((c) => c.card_type === "lab_trend_card")) {
    push(PROMPTS.meds);
    push(PROMPTS.soap);
  }
  if (ws.cards.some((c) => c.card_type === "medication_timeline_card" || c.card_type === "safety_findings_card")) {
    push(PROMPTS.renal);
    push(PROMPTS.soap);
  }
  if (chart) {
    const hasCyp2c19Flag = (chart.pgx_markers ?? []).some(
      (m) => m.gene.toUpperCase() === "CYP2C19" && /poor|intermediate/i.test(m.phenotype)
    );
    const hasClopidogrel = chart.active_medications.some(
      (m) => /clopidogrel|plavix/i.test(m.medication_name) || m.rxnorm_code === "32968"
    );
    if (hasCyp2c19Flag && hasClopidogrel) {
      push(PROMPTS.meds);
    }
  }

  push(PROMPTS.renal);
  push(PROMPTS.meds);
  push(PROMPTS.soap);

  return out.slice(0, 3);
}

// ---------------------------------------------------------------------------
// 4.3.1 WorklistView
// ---------------------------------------------------------------------------

export interface WorklistViewProps {
  rows: WorklistRow[];
  loading?: boolean;
  error?: string | null;
  generatedAt?: string | null;
  activePatientId?: string;
  onOpenPatient: (patientId: string) => void;
  onRefresh?: () => void;
}

type WorklistSortCol = "default" | "patient" | "egfr" | "gaps" | "orders";

export function WorklistView({
  rows,
  loading = false,
  error = null,
  generatedAt = null,
  activePatientId,
  onOpenPatient,
  onRefresh,
}: WorklistViewProps) {
  const [sortCol, setSortCol] = useState<WorklistSortCol>("default");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("asc");

  const toggleSort = (col: Exclude<WorklistSortCol, "default">) => {
    const initialDir: "asc" | "desc" = col === "patient" || col === "egfr" ? "asc" : "desc";
    if (sortCol !== col) {
      setSortCol(col);
      setSortDir(initialDir);
    } else if (sortDir === initialDir) {
      setSortDir(initialDir === "asc" ? "desc" : "asc");
    } else {
      setSortCol("default");
    }
  };

  const sortedRows = useMemo(() => {
    if (sortCol === "default") return rows;
    const mul = sortDir === "asc" ? 1 : -1;
    return [...rows].sort((a, b) => {
      if (sortCol === "patient") {
        return mul * a.display_name.localeCompare(b.display_name);
      }
      if (sortCol === "egfr") {
        const av = a.verified_egfr ?? Number.POSITIVE_INFINITY;
        const bv = b.verified_egfr ?? Number.POSITIVE_INFINITY;
        if (av !== bv) return mul * (av - bv);
        return a.display_name.localeCompare(b.display_name);
      }
      if (sortCol === "gaps") {
        const ac = a.care_gap_counts;
        const bc = b.care_gap_counts;
        if (ac.critical !== bc.critical) return mul * (ac.critical - bc.critical);
        if (ac.watch !== bc.watch) return mul * (ac.watch - bc.watch);
        if (ac.routine !== bc.routine) return mul * (ac.routine - bc.routine);
        return a.display_name.localeCompare(b.display_name);
      }
      if (a.pending_proposals !== b.pending_proposals) {
        return mul * (a.pending_proposals - b.pending_proposals);
      }
      if (a.pending_block_proposals !== b.pending_block_proposals) {
        return mul * (a.pending_block_proposals - b.pending_block_proposals);
      }
      return a.display_name.localeCompare(b.display_name);
    });
  }, [rows, sortCol, sortDir]);

  const ariaSortFor = (col: Exclude<WorklistSortCol, "default">): "ascending" | "descending" | "none" => {
    if (sortCol !== col) return "none";
    return sortDir === "asc" ? "ascending" : "descending";
  };

  const SortIcon = ({ col }: { col: Exclude<WorklistSortCol, "default"> }) => {
    if (sortCol !== col) return <ArrowUpDown size={12} aria-hidden="true" />;
    return sortDir === "asc" ? <ArrowUp size={12} aria-hidden="true" /> : <ArrowDown size={12} aria-hidden="true" />;
  };

  return (
    <section className="card wl">
      <header className="card-header wl-head">
        <div>
          <span className="eyebrow">Clinic worklist</span>
          <h3 className="section-title">Active panel ({rows.length})</h3>
        </div>
        <div className="wl-head-actions">
          {generatedAt && <span className="muted">Updated {fmtTime(generatedAt)}</span>}
          {onRefresh && (
            <button type="button" className="btn btn-ghost btn-sm" disabled={loading} onClick={onRefresh}>
              <RefreshCw size={13} />
              Refresh
            </button>
          )}
        </div>
      </header>

      {error && <div className="notice notice-critical">{error}</div>}

      {!loading && rows.length === 0 ? (
        <p className="lcc-empty">No patients in this workspace.</p>
      ) : (
        <div className="wl-scroll">
          <table className="wl-table">
            <thead>
              <tr>
                <th className="wl-col-dot">
                  <span className="visually-hidden">Safety</span>
                </th>
                <th aria-sort={ariaSortFor("patient")}>
                  <button type="button" className="wl-sort" onClick={() => toggleSort("patient")}>
                    Patient
                    <SortIcon col="patient" />
                  </button>
                </th>
                <th>Allergies</th>
                <th aria-sort={ariaSortFor("egfr")} className="wl-num">
                  <button type="button" className="wl-sort wl-sort-num" onClick={() => toggleSort("egfr")}>
                    eGFR
                    <SortIcon col="egfr" />
                  </button>
                </th>
                <th className="wl-num">Vitals</th>
                <th aria-sort={ariaSortFor("gaps")}>
                  <button type="button" className="wl-sort" onClick={() => toggleSort("gaps")}>
                    Gaps
                    <SortIcon col="gaps" />
                  </button>
                </th>
                <th aria-sort={ariaSortFor("orders")} className="wl-num">
                  <button type="button" className="wl-sort wl-sort-num" onClick={() => toggleSort("orders")}>
                    Ord
                    <SortIcon col="orders" />
                  </button>
                </th>
                <th>Visit</th>
              </tr>
            </thead>
            <tbody>
              {loading && rows.length === 0
                ? [0, 1, 2].map((i) => (
                    <tr key={`skel-${i}`} className="wl-skel" aria-hidden="true">
                      <td colSpan={8}>
                        <span className="wl-skel-bar" />
                      </td>
                    </tr>
                  ))
                : sortedRows.map((r) => {
                    const isActive = activePatientId === r.patient_id;
                    const tone = severityTone(r.overall_severity);
                    const sex = r.biological_sex === "female" ? "F" : r.biological_sex === "male" ? "M" : "";
                    const age =
                      r.age_years !== null && r.age_years !== undefined && Number.isFinite(r.age_years)
                        ? `${Math.floor(r.age_years)} y`
                        : "—";
                    const egfr = r.verified_egfr ?? null;
                    const egfrTone = egfr === null ? "" : egfr < 30 ? " is-critical" : egfr < 60 ? " is-watch" : "";
                    const sbp = r.latest_vitals.systolic_bp ?? null;
                    const dbp = r.latest_vitals.diastolic_bp ?? null;
                    const bpUnv = Boolean((sbp && !sbp.verified) || (dbp && !dbp.verified));
                    const bpText =
                      sbp && dbp
                        ? `${formatClinicalValue("systolic_bp", sbp.value)}/${formatClinicalValue(
                            "diastolic_bp",
                            dbp.value
                          )}${bpUnv ? "*" : ""}`
                        : sbp
                        ? `${formatClinicalValue("systolic_bp", sbp.value)}/—${!sbp.verified ? "*" : ""}`
                        : "—";
                    const hr = r.latest_vitals.heart_rate ?? null;
                    const spo2 = r.latest_vitals.spo2 ?? null;
                    const hrText = hr ? `${formatClinicalValue("heart_rate", hr.value)}${!hr.verified ? "*" : ""}` : "—";
                    const spo2Text = spo2 ? `${formatClinicalValue("spo2", spo2.value)}%${!spo2.verified ? "*" : ""}` : "—";
                    const vitalsUnv = Boolean(bpUnv || (hr && !hr.verified) || (spo2 && !spo2.verified));
                    const gapTooltip =
                      r.top_care_gaps.length > 0
                        ? r.top_care_gaps.map((g) => g.title).join(" • ")
                        : "No open care gaps";
                    const totalGaps =
                      r.care_gap_counts.critical + r.care_gap_counts.watch + r.care_gap_counts.routine;

                    return (
                      <tr
                        key={r.patient_id}
                        tabIndex={0}
                        aria-current={isActive ? "true" : undefined}
                        className={`wl-row${isActive ? " is-active" : ""}`}
                        onClick={() => onOpenPatient(r.patient_id)}
                        onKeyDown={(ev) => {
                          if (ev.key === "Enter" || ev.key === " ") {
                            ev.preventDefault();
                            onOpenPatient(r.patient_id);
                          }
                        }}
                      >
                        <td className="wl-col-dot">
                          <span
                            className={`wl-dot is-${tone}`}
                            title={`Safety kernel: ${severityLabel(r.overall_severity)}`}
                          />
                        </td>
                        <td>
                          <div className="wl-patient">
                            <span className="wl-patient-top">
                              <span className="wl-name">{r.display_name}</span>
                              <span className="wl-demo">
                                {age}
                                {sex ? ` · ${sex}` : ""}
                              </span>
                            </span>
                            {r.pgx_flags.length > 0 && (
                              <span className="wl-pgx">
                                {r.pgx_flags.map((flag) => {
                                  const gene = flag.split(/\s+/)[0] || flag;
                                  return (
                                    <span key={flag} className="tag" title={`PGx ${flag}`}>
                                      PGx {gene}
                                    </span>
                                  );
                                })}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="wl-nowrap">
                          {r.allergy_status === "nkda_documented" ? (
                            <span className="status status-ok">NKDA</span>
                          ) : r.allergy_status === "known_allergies" ? (
                            <span className="status status-critical">{r.allergy_count} allergy</span>
                          ) : (
                            <span className="status status-watch">Unknown</span>
                          )}
                        </td>
                        <td className={`wl-num${egfrTone}`}>
                          {egfr !== null ? formatClinicalValue("egfr", egfr) : "—"}
                        </td>
                        <td
                          className="wl-num"
                          title={
                            sbp || hr || spo2
                              ? vitalsUnv
                                ? "Includes patient-reported / device reading (*)"
                                : "Clinician-verified vitals"
                              : undefined
                          }
                        >
                          <div className="wl-vitals">
                            <span className="wl-vitals-bp">{bpText}</span>
                            {(hr || spo2) && (
                              <span className="wl-vitals-sub">
                                {hrText} · {spo2Text}
                              </span>
                            )}
                          </div>
                        </td>
                        <td title={gapTooltip}>
                          {totalGaps === 0 ? (
                            <span className="muted">0</span>
                          ) : (
                            <div className="wl-gaps">
                              {r.care_gap_counts.critical > 0 && (
                                <span className="wl-chip is-critical">{r.care_gap_counts.critical} crit</span>
                              )}
                              {r.care_gap_counts.watch > 0 && (
                                <span className="wl-chip is-watch">{r.care_gap_counts.watch} watch</span>
                              )}
                              {r.care_gap_counts.routine > 0 && (
                                <span className="wl-chip is-routine">{r.care_gap_counts.routine} rout</span>
                              )}
                            </div>
                          )}
                        </td>
                        <td className="wl-num">
                          {r.pending_proposals > 0 ? (
                            <span className={`wl-orders${r.pending_block_proposals > 0 ? " is-critical" : ""}`}>
                              {r.pending_proposals}
                            </span>
                          ) : (
                            <span className="muted">0</span>
                          )}
                        </td>
                        <td>
                          {r.last_encounter ? (
                            <div className="wl-visit" title={r.last_encounter.reason || r.last_encounter.class_display}>
                              <span className="wl-visit-date">
                                {fmtShortVisitDate(r.last_encounter.period_start)}
                              </span>
                              <span className="wl-visit-reason">
                                {truncate(r.last_encounter.reason || r.last_encounter.class_display, 24)}
                              </span>
                            </div>
                          ) : (
                            <span className="muted">—</span>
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
  );
}

// ---------------------------------------------------------------------------
// 4.3.2 ClinicalFlowsheet
// ---------------------------------------------------------------------------

export interface ClinicalFlowsheetProps {
  chart: CompiledChart;
  onCiteClick: (citeRef: string) => void;
  activeCiteRef?: string | null;
  lens?: OrganLens; // controlled; default "all"
  onLensChange?: (lens: OrganLens) => void;
  audience?: "clinician" | "patient"; // patient ⇒ no critical labels, softer copy
  maxColumns?: number; // default 8
}

type FlowsheetGroupName =
  | "Vitals"
  | "Renal"
  | "Electrolytes"
  | "Anticoag / Heme"
  | "Metabolic / Hepatic"
  | "Other";

const FLOWSHEET_GROUP_ORDER: FlowsheetGroupName[] = [
  "Vitals",
  "Renal",
  "Electrolytes",
  "Anticoag / Heme",
  "Metabolic / Hepatic",
  "Other",
];

const VITAL_KIND_ORDER = ["systolic_bp", "diastolic_bp", "heart_rate", "spo2", "temperature", "weight"];
const SPEC_KEYS = Object.keys(ANALYTE_SPECS);

function localDayKey(iso: string): string | null {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`;
}

function fmtFlowsheetColDate(dayKey: string, includeYear: boolean): string {
  const [y, m, d] = dayKey.split("-").map(Number);
  const mon = SHORT_MONTHS[(m || 1) - 1] ?? "";
  return includeYear ? `${mon} ${d}, ${y}` : `${mon} ${d}`;
}

function flowsheetGroupFor(kind: string, spec: AnalyteSpec): FlowsheetGroupName {
  if (VITAL_KIND_ORDER.includes(kind)) return "Vitals";
  if (spec.lens === "renal") return "Renal";
  if (spec.lens === "electrolytes_vitals") return "Electrolytes";
  if (spec.lens === "anticoag_heme") return "Anticoag / Heme";
  if (spec.lens === "metabolic") return "Metabolic / Hepatic";
  return "Other";
}

interface FlowsheetCellData {
  text: string;
  flag: "!" | "H" | "L" | null;
  tone: "critical" | "watch" | "normal";
  unverified: boolean;
  cite: string;
  title: string;
}

interface FlowsheetRowModel {
  key: string;
  group: FlowsheetGroupName;
  sortIdx: number;
  label: string;
  unit: string;
  refText: string;
  byDay: Map<string, FlowsheetCellData>;
}

function latestPointsByDay(trend: CompiledLabTrend): Map<string, { p: LabPoint; ms: number }> {
  const map = new Map<string, { p: LabPoint; ms: number }>();
  for (const p of trend.points) {
    if (!Number.isFinite(p.value)) continue;
    const ms = new Date(p.effective_time).getTime();
    const dk = localDayKey(p.effective_time);
    if (!Number.isFinite(ms) || !dk) continue;
    const prev = map.get(dk);
    if (!prev || ms >= prev.ms) {
      map.set(dk, { p, ms });
    }
  }
  return map;
}

function evalSingleCell(
  spec: AnalyteSpec,
  kind: string,
  p: LabPoint,
  audience: "clinician" | "patient"
): FlowsheetCellData {
  const text = formatClinicalValue(kind, p.value);
  const crit = breachesCritical(spec, p.value);
  const high = spec.refHigh !== null && p.value > spec.refHigh;
  const low = spec.refLow !== null && p.value < spec.refLow;
  const watch = !crit && (high || low);
  const unverified = p.trust_tier !== "clinician_verified_ehr";
  const cite = citationFor(p.provenance);

  let tone: "critical" | "watch" | "normal" = "normal";
  let flag: "!" | "H" | "L" | null = null;
  if (crit) {
    if (audience === "patient") {
      tone = "watch";
      flag = spec.critical?.direction === "below" ? "L" : "H";
    } else {
      tone = "critical";
      flag = "!";
    }
  } else if (watch) {
    tone = "watch";
    flag = high ? "H" : "L";
  }

  const tierTitle = trustTierLabel(p.trust_tier);
  const statusNote =
    crit && audience === "patient"
      ? "Outside typical range — discuss with your care team"
      : crit
      ? `Beyond critical threshold (${spec.critical?.label ?? ""})`
      : watch
      ? "Outside reference range"
      : "";
  const title = [tierTitle, statusNote, fmtDateTime(p.effective_time)].filter(Boolean).join(" · ");

  return { text, flag, tone, unverified, cite, title };
}

export function ClinicalFlowsheet({
  chart,
  onCiteClick,
  activeCiteRef = null,
  lens,
  onLensChange,
  audience = "clinician",
  maxColumns = 8,
}: ClinicalFlowsheetProps) {
  const [innerLens, setInnerLens] = useState<OrganLens>("all");
  const activeLens = lens ?? innerLens;

  const selectLens = (l: OrganLens) => {
    if (lens === undefined) setInnerLens(l);
    onLensChange?.(l);
  };

  const { groupedRows, visibleDays, olderDays } = useMemo(() => {
    const visibleTrends = chart.lab_trends.filter((t) => {
      if (activeLens === "all") return true;
      return analyteSpecFor(t.kind, t.display).lens === activeLens;
    });

    const sbpTrend = visibleTrends.find((t) => t.kind === "systolic_bp") ?? null;
    const dbpTrend = visibleTrends.find((t) => t.kind === "diastolic_bp") ?? null;
    const sbpByDay = sbpTrend ? latestPointsByDay(sbpTrend) : null;
    const dbpByDay = dbpTrend ? latestPointsByDay(dbpTrend) : null;
    const canMergeBp =
      sbpByDay !== null &&
      dbpByDay !== null &&
      Array.from(sbpByDay.keys()).some((dk) => dbpByDay.has(dk));

    const rows: FlowsheetRowModel[] = [];
    const allDaySet = new Set<string>();

    if (canMergeBp && sbpTrend && dbpTrend && sbpByDay && dbpByDay) {
      const sbpSpec = analyteSpecFor("systolic_bp");
      const dbpSpec = analyteSpecFor("diastolic_bp");
      const bpDays = new Set<string>([...sbpByDay.keys(), ...dbpByDay.keys()]);
      const byDay = new Map<string, FlowsheetCellData>();
      for (const dk of bpDays) {
        allDaySet.add(dk);
        const s = sbpByDay.get(dk)?.p ?? null;
        const d = dbpByDay.get(dk)?.p ?? null;
        if (s && d) {
          const text = `${formatClinicalValue("systolic_bp", s.value)}/${formatClinicalValue("diastolic_bp", d.value)}`;
          const crit = breachesCritical(sbpSpec, s.value) || breachesCritical(dbpSpec, d.value);
          const high =
            (sbpSpec.refHigh !== null && s.value > sbpSpec.refHigh) ||
            (dbpSpec.refHigh !== null && d.value > dbpSpec.refHigh);
          const low =
            (sbpSpec.refLow !== null && s.value < sbpSpec.refLow) ||
            (dbpSpec.refLow !== null && d.value < dbpSpec.refLow);
          const watch = !crit && (high || low);
          const unverified =
            s.trust_tier !== "clinician_verified_ehr" || d.trust_tier !== "clinician_verified_ehr";
          const cite = citationFor(s.provenance);
          const tone: "critical" | "watch" | "normal" = crit
            ? audience === "patient"
              ? "watch"
              : "critical"
            : watch
            ? "watch"
            : "normal";
          const flag: "!" | "H" | "L" | null = crit
            ? audience === "patient"
              ? "L"
              : "!"
            : watch
            ? high
              ? "H"
              : "L"
            : null;
          const tierTitle = unverified ? trustTierLabel(s.trust_tier) : "Clinician-verified EHR";
          byDay.set(dk, {
            text,
            flag,
            tone,
            unverified,
            cite,
            title: `${tierTitle} · ${fmtDateTime(s.effective_time)}`,
          });
        } else if (s) {
          const single = evalSingleCell(sbpSpec, "systolic_bp", s, audience);
          byDay.set(dk, { ...single, text: `${single.text}/—` });
        } else if (d) {
          const single = evalSingleCell(dbpSpec, "diastolic_bp", d, audience);
          byDay.set(dk, { ...single, text: `—/${single.text}` });
        }
      }
      rows.push({
        key: "merged-bp",
        group: "Vitals",
        sortIdx: 0,
        label: "BP",
        unit: "mmHg",
        refText: "90–129 / 60–80",
        byDay,
      });
    }

    for (const t of visibleTrends) {
      if (canMergeBp && (t.kind === "systolic_bp" || t.kind === "diastolic_bp")) continue;
      const spec = analyteSpecFor(t.kind, t.display);
      const group = flowsheetGroupFor(t.kind, spec);
      const ptsByDay = latestPointsByDay(t);
      const byDay = new Map<string, FlowsheetCellData>();
      for (const [dk, entry] of ptsByDay.entries()) {
        allDaySet.add(dk);
        byDay.set(dk, evalSingleCell(spec, t.kind, entry.p, audience));
      }
      const vitalIdx = VITAL_KIND_ORDER.indexOf(t.kind);
      const specIdx = SPEC_KEYS.indexOf(t.kind);
      rows.push({
        key: `${t.loinc}-${t.kind}`,
        group,
        sortIdx: group === "Vitals" ? (vitalIdx === -1 ? 99 : vitalIdx) : specIdx === -1 ? 999 : specIdx,
        label: spec.label,
        unit: displayUnit(t.canonical_unit),
        refText: refRangeText(spec),
        byDay,
      });
    }

    const sortedDays = Array.from(allDaySet).sort((a, b) => b.localeCompare(a));
    const cap = Math.max(1, maxColumns);
    const visDays = sortedDays.slice(0, cap);
    const oldDays = sortedDays.slice(cap);

    const groups: { group: FlowsheetGroupName; rows: FlowsheetRowModel[] }[] = [];
    for (const g of FLOWSHEET_GROUP_ORDER) {
      const gRows = rows.filter((r) => r.group === g).sort((a, b) => a.sortIdx - b.sortIdx || a.label.localeCompare(b.label));
      if (gRows.length > 0) groups.push({ group: g, rows: gRows });
    }

    return { groupedRows: groups, visibleDays: visDays, olderDays: oldDays };
  }, [chart.lab_trends, activeLens, audience, maxColumns]);

  const asOfYear = useMemo(() => {
    const d = new Date(chart.as_of);
    return Number.isNaN(d.getTime()) ? new Date().getFullYear() : d.getFullYear();
  }, [chart.as_of]);

  const colCount = 2 + visibleDays.length + (olderDays.length > 0 ? 1 : 0);

  return (
    <section className="card fs">
      <header className="lcc-header">
        <div className="lcc-titles">
          <span className="eyebrow">{audience === "patient" ? "Your records" : "Tabular flowsheet"}</span>
          <h3 className="section-title">Labs &amp; vitals flowsheet</h3>
        </div>
        <div className="seg seg-sm" role="group" aria-label="Flowsheet organ-system lens">
          {ORGAN_LENSES.map((l) => {
            const active = activeLens === l.id;
            return (
              <button
                key={l.id}
                type="button"
                className={`seg-btn${active ? " is-active" : ""}`}
                aria-pressed={active}
                onClick={() => selectLens(l.id)}
              >
                {l.label}
              </button>
            );
          })}
        </div>
      </header>

      {groupedRows.length === 0 || visibleDays.length === 0 ? (
        <p className="lcc-empty">No labs or vitals in this snapshot.</p>
      ) : (
        <div className="fs-scroll">
          <table className="fs-table">
            <thead>
              <tr>
                <th className="fs-col-label">Analyte</th>
                <th className="fs-col-ref">Ref</th>
                {visibleDays.map((dk, ci) => {
                  const colYear = Number(dk.slice(0, 4));
                  const showYear = ci === 0 && colYear !== asOfYear;
                  return (
                    <th key={dk} className="fs-col-day">
                      {fmtFlowsheetColDate(dk, showYear)}
                    </th>
                  );
                })}
                {olderDays.length > 0 && <th className="fs-col-day fs-col-earlier">Earlier ({olderDays.length})</th>}
              </tr>
            </thead>
            <tbody>
              {groupedRows.map((grp) => (
                <React.Fragment key={grp.group}>
                  <tr className="fs-group-row">
                    <th colSpan={colCount} className="fs-group">
                      {grp.group}
                    </th>
                  </tr>
                  {grp.rows.map((row) => {
                    let earlierCell: FlowsheetCellData | null = null;
                    for (const od of olderDays) {
                      const c = row.byDay.get(od);
                      if (c) {
                        earlierCell = c;
                        break;
                      }
                    }
                    return (
                      <tr key={row.key} className="fs-row">
                        <th scope="row" className="fs-label">
                          <span className="fs-label-name">{row.label}</span>
                          {row.unit && <span className="fs-label-unit">{row.unit}</span>}
                        </th>
                        <td className="fs-ref">{row.refText}</td>
                        {visibleDays.map((dk) => {
                          const cell = row.byDay.get(dk) ?? null;
                          if (!cell) {
                            return (
                              <td key={dk} className="fs-td">
                                <span className="fs-empty">—</span>
                              </td>
                            );
                          }
                          const isActive = activeCiteRef !== null && activeCiteRef === cell.cite;
                          const cls = [
                            "fs-cell",
                            cell.tone === "critical" ? "is-critical" : cell.tone === "watch" ? "is-watch" : "",
                            cell.unverified ? "is-unverified" : "",
                            isActive ? "is-active" : "",
                          ]
                            .filter(Boolean)
                            .join(" ");
                          return (
                            <td key={dk} className="fs-td">
                              <button
                                type="button"
                                className={cls}
                                title={cell.title}
                                aria-pressed={isActive}
                                onClick={() => onCiteClick(cell.cite)}
                              >
                                {cell.text}
                                {cell.flag && <sup className="fs-flag">{cell.flag}</sup>}
                              </button>
                            </td>
                          );
                        })}
                        {olderDays.length > 0 && (
                          <td className="fs-td fs-td-earlier">
                            {earlierCell ? (
                              <button
                                type="button"
                                className={`fs-cell is-earlier${
                                  activeCiteRef !== null && activeCiteRef === earlierCell.cite ? " is-active" : ""
                                }`}
                                title={earlierCell.title}
                                onClick={() => onCiteClick(earlierCell.cite)}
                              >
                                {earlierCell.text}
                              </button>
                            ) : (
                              <span className="fs-empty">—</span>
                            )}
                          </td>
                        )}
                      </tr>
                    );
                  })}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// 4.3.3 EncountersNotesPanel
// ---------------------------------------------------------------------------

export interface EncountersNotesPanelProps {
  chart: CompiledChart;
  patientId: string;
  clinicianJwt?: string;
  readOnly?: boolean; // share / replay / patient ⇒ reader only, no editor
  audience?: "clinician" | "patient";
  onCiteClick: (citeRef: string) => void;
  activeCiteRef?: string | null;
  onStaged?: (proposal: ClinicalProposal) => void;
  onUnauthorized?: () => void;
}

type TimelineEntry =
  | { kind: "encounter"; key: string; sortMs: number; encounter: CompiledEncounter; docs: CompiledDocument[] }
  | { kind: "standalone_doc"; key: string; sortMs: number; doc: CompiledDocument };

function isAllCapsHeading(line: string): boolean {
  const t = line.trim();
  if (t.length < 2 || t.length > 40) return false;
  return /^[A-Z][A-Z0-9\s/&()-]*$/.test(t) && /[A-Z]{2}/.test(t);
}

function splitNoteBodyBlocks(body: string): { heading: boolean; text: string }[] {
  const lines = body.replace(/\r\n/g, "\n").split("\n");
  const blocks: { heading: boolean; text: string }[] = [];
  let buf: string[] = [];

  const flush = () => {
    if (buf.length === 0) return;
    // Trim leading/trailing blank lines around headings so spacing is controlled by .en-h
    while (buf.length > 0 && buf[0].trim() === "") buf.shift();
    while (buf.length > 0 && buf[buf.length - 1].trim() === "") buf.pop();
    if (buf.length > 0) {
      blocks.push({ heading: false, text: buf.join("\n") });
    }
    buf = [];
  };

  for (const line of lines) {
    if (isAllCapsHeading(line)) {
      flush();
      blocks.push({ heading: true, text: line.trim() });
    } else {
      buf.push(line);
    }
  }
  flush();
  return blocks;
}

function autoRows(text: string): number {
  const count = text.split("\n").length;
  return Math.min(14, Math.max(3, count));
}

export function EncountersNotesPanel({
  chart,
  patientId,
  clinicianJwt,
  readOnly = false,
  audience = "clinician",
  onCiteClick,
  activeCiteRef = null,
  onStaged,
  onUnauthorized,
}: EncountersNotesPanelProps) {
  const canEdit = !readOnly && Boolean(clinicianJwt) && audience !== "patient";

  const entries = useMemo<TimelineEntry[]>(() => {
    const encIds = new Set(chart.encounters.map((e) => e.id));
    const list: TimelineEntry[] = [];

    for (const enc of chart.encounters) {
      const docs = chart.documents.filter((d) => d.encounter_id === enc.id);
      const iso = enc.period_start ?? enc.provenance.effective_time ?? enc.provenance.recorded_at;
      const ms = new Date(iso).getTime();
      list.push({
        kind: "encounter",
        key: `enc:${enc.id}`,
        sortMs: Number.isFinite(ms) ? ms : 0,
        encounter: enc,
        docs,
      });
    }

    for (const doc of chart.documents) {
      if (!doc.encounter_id || !encIds.has(doc.encounter_id)) {
        const ms = new Date(doc.created_at).getTime();
        list.push({
          kind: "standalone_doc",
          key: `doc:${doc.id}`,
          sortMs: Number.isFinite(ms) ? ms : 0,
          doc,
        });
      }
    }

    return list.sort((a, b) => b.sortMs - a.sortMs);
  }, [chart.encounters, chart.documents]);

  const defaultSelectedKey = useMemo(() => {
    const withDoc = entries.find(
      (e) => e.kind === "standalone_doc" || (e.kind === "encounter" && e.docs.length > 0)
    );
    return withDoc?.key ?? entries[0]?.key ?? null;
  }, [entries]);

  const [selectedKey, setSelectedKey] = useState<string | null>(defaultSelectedKey);
  const [selectedDocId, setSelectedDocId] = useState<string | null>(null);
  const itemRefs = useRef<(HTMLButtonElement | null)[]>([]);

  useEffect(() => {
    if (!selectedKey || !entries.some((e) => e.key === selectedKey)) {
      setSelectedKey(defaultSelectedKey);
    }
  }, [entries, selectedKey, defaultSelectedKey]);

  const selectedEntry = entries.find((e) => e.key === selectedKey) ?? entries[0] ?? null;

  const activeDoc: CompiledDocument | null = useMemo(() => {
    if (!selectedEntry) return null;
    if (selectedEntry.kind === "standalone_doc") return selectedEntry.doc;
    if (selectedEntry.docs.length === 0) return null;
    return selectedEntry.docs.find((d) => d.id === selectedDocId) ?? selectedEntry.docs[0];
  }, [selectedEntry, selectedDocId]);

  // SOAP editor state (never persisted to storage)
  const defaultTitle = `Progress note — ${fmtIsoDayDate(chart.as_of)}`;
  const [noteTitle, setNoteTitle] = useState(defaultTitle);
  const [soap, setSoap] = useState<SoapSections>({ subjective: "", objective: "", assessment: "", plan: "" });
  const [linkedEncounterId, setLinkedEncounterId] = useState<string>(() => {
    const unnoted = chart.encounters.find((e) => !chart.documents.some((d) => d.encounter_id === e.id));
    return unnoted?.id ?? chart.encounters[0]?.id ?? "";
  });
  const [staging, setStaging] = useState(false);
  const [stageErr, setStageErr] = useState<string | null>(null);
  const [stageOk, setStageOk] = useState<string | null>(null);

  const subjRef = useRef<HTMLTextAreaElement | null>(null);
  const objRef = useRef<HTMLTextAreaElement | null>(null);
  const soapBoxRef = useRef<HTMLDivElement | null>(null);

  const handleTimelineKey = (ev: ReactKeyboardEvent, index: number) => {
    if (entries.length === 0) return;
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      const next = Math.min(entries.length - 1, index + 1);
      setSelectedKey(entries[next].key);
      setSelectedDocId(null);
      itemRefs.current[next]?.focus();
    } else if (ev.key === "ArrowUp") {
      ev.preventDefault();
      const prev = Math.max(0, index - 1);
      setSelectedKey(entries[prev].key);
      setSelectedDocId(null);
      itemRefs.current[prev]?.focus();
    }
  };

  const handleInsertTemplate = () => {
    setSoap(buildSoapTemplate(chart));
    setStageOk(null);
    setStageErr(null);
  };

  const handleInsertMacro = () => {
    const macro = buildVerifiedVitalsLabsMacro(chart);
    const el = objRef.current;
    setSoap((prev) => {
      const cur = prev.objective;
      if (!cur) return { ...prev, objective: macro };
      if (el && typeof el.selectionStart === "number" && typeof el.selectionEnd === "number") {
        const start = el.selectionStart;
        const end = el.selectionEnd;
        const before = cur.slice(0, start);
        const after = cur.slice(end);
        const leadSep = before.length > 0 && !before.endsWith("\n") ? "\n" : "";
        const trailSep = after.length > 0 && !after.startsWith("\n") ? "\n" : "";
        return { ...prev, objective: `${before}${leadSep}${macro}${trailSep}${after}` };
      }
      return { ...prev, objective: `${cur}${cur.endsWith("\n") ? "" : "\n"}${macro}` };
    });
    setStageOk(null);
    setStageErr(null);
  };

  const openEditorForEncounter = (enc: CompiledEncounter) => {
    setLinkedEncounterId(enc.id);
    if (enc.period_start) {
      setNoteTitle(`Progress note — ${fmtIsoDayDate(enc.period_start)}`);
    }
    setStageOk(null);
    setStageErr(null);
    soapBoxRef.current?.scrollIntoView({ behavior: "smooth", block: "nearest" });
    subjRef.current?.focus();
  };

  const totalChars =
    soap.subjective.length + soap.objective.length + soap.assessment.length + soap.plan.length;
  const canStage =
    canEdit && !staging && (soap.assessment.trim().length > 0 || soap.plan.trim().length > 0);

  const handleStageNote = async (ev: FormEvent) => {
    ev.preventDefault();
    if (!canStage || !clinicianJwt) return;
    setStaging(true);
    setStageErr(null);
    setStageOk(null);
    try {
      const draft = soapToDraftNote(noteTitle, soap);
      const prop = await api.createProposal(
        patientId,
        draft,
        clinicianJwt,
        linkedEncounterId || undefined
      );
      setSoap({ subjective: "", objective: "", assessment: "", plan: "" });
      setNoteTitle(defaultTitle);
      setStageOk("Staged in Orders for signature.");
      onStaged?.(prop);
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onUnauthorized?.();
        return;
      }
      setStageErr(e instanceof Error ? e.message : String(e));
    } finally {
      setStaging(false);
    }
  };

  const docCite = activeDoc ? citationFor(activeDoc.provenance) : null;
  const docCiteActive = docCite !== null && activeCiteRef !== null && activeCiteRef === docCite;
  const docBlocks = useMemo(
    () => (activeDoc ? splitNoteBodyBlocks(activeDoc.body_text ?? activeDoc.text_preview) : []),
    [activeDoc]
  );

  return (
    <div className="en-wrap">
      {chart.documents.length === 0 && chart.completeness === "partial_record_withheld" && (
        <div className="notice notice-info">
          Notes may be withheld by the patient&apos;s sharing settings.
        </div>
      )}

      <section className="card en">
        <header className="card-header">
          <div>
            <span className="eyebrow">{audience === "patient" ? "Your visits" : "Encounters & notes"}</span>
            <h3 className="section-title">Visits &amp; signed notes</h3>
          </div>
          <span className="muted">
            {chart.encounters.length} visit{chart.encounters.length === 1 ? "" : "s"} · {chart.documents.length} signed
            note{chart.documents.length === 1 ? "" : "s"}
          </span>
        </header>

        {entries.length === 0 ? (
          <p className="lcc-empty">No visits or clinical notes recorded in this snapshot.</p>
        ) : (
          <div className="en-grid">
            <div className="en-timeline" role="listbox" aria-label="Visits and notes timeline">
              {entries.map((entry, idx) => {
                const isSelected = selectedEntry?.key === entry.key;
                if (entry.kind === "encounter") {
                  const enc = entry.encounter;
                  const typeLabel = enc.type_display ?? enc.class_display;
                  return (
                    <button
                      key={entry.key}
                      ref={(el) => {
                        itemRefs.current[idx] = el;
                      }}
                      type="button"
                      role="option"
                      aria-selected={isSelected}
                      className={`en-item${isSelected ? " is-active" : ""}`}
                      onClick={() => {
                        setSelectedKey(entry.key);
                        setSelectedDocId(null);
                      }}
                      onKeyDown={(ev) => handleTimelineKey(ev, idx)}
                    >
                      <div className="en-item-head">
                        <span className="en-date">
                          {enc.period_start ? fmtDate(enc.period_start) : "Undated visit"}
                        </span>
                        {enc.status && enc.status !== "finished" && <span className="tag">{enc.status}</span>}
                        <span className="en-note-count">
                          {entry.docs.length > 0
                            ? `${entry.docs.length} note${entry.docs.length > 1 ? "s" : ""}`
                            : "No note"}
                        </span>
                      </div>
                      <div className="en-type">{typeLabel}</div>
                      {enc.reason && <div className="en-reason">{enc.reason}</div>}
                      {enc.practitioner && <div className="en-practitioner">{enc.practitioner}</div>}
                    </button>
                  );
                }
                const doc = entry.doc;
                return (
                  <button
                    key={entry.key}
                    ref={(el) => {
                      itemRefs.current[idx] = el;
                    }}
                    type="button"
                    role="option"
                    aria-selected={isSelected}
                    className={`en-item${isSelected ? " is-active" : ""}`}
                    onClick={() => {
                      setSelectedKey(entry.key);
                      setSelectedDocId(doc.id);
                    }}
                    onKeyDown={(ev) => handleTimelineKey(ev, idx)}
                  >
                    <div className="en-item-head">
                      <span className="en-date">{fmtDate(doc.created_at)}</span>
                      <span className="en-note-count">Standalone</span>
                    </div>
                    <div className="en-type">Note · {doc.title}</div>
                    {doc.author && <div className="en-practitioner">{doc.author}</div>}
                  </button>
                );
              })}
            </div>

            <div className="en-reader">
              {selectedEntry?.kind === "encounter" && selectedEntry.docs.length > 1 && (
                <div className="seg seg-sm en-doc-tabs" role="tablist" aria-label="Linked visit notes">
                  {selectedEntry.docs.map((d) => {
                    const active = activeDoc?.id === d.id;
                    return (
                      <button
                        key={d.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        className={`seg-btn${active ? " is-active" : ""}`}
                        onClick={() => setSelectedDocId(d.id)}
                      >
                        {truncate(d.title, 28)}
                      </button>
                    );
                  })}
                </div>
              )}

              {activeDoc && docCite ? (
                <article className="en-doc">
                  <h4 className="en-doc-title">{activeDoc.title}</h4>
                  <div className="en-meta">
                    <span>
                      {[activeDoc.author, activeDoc.doc_type, fmtDateTime(activeDoc.created_at)]
                        .filter(Boolean)
                        .join(" · ")}
                    </span>
                    <button
                      type="button"
                      className={`cite-chip${docCiteActive ? " is-active" : ""}`}
                      aria-pressed={docCiteActive}
                      onClick={() => onCiteClick(docCite)}
                      title={`Inspect FHIR source ${docCite}`}
                    >
                      {docCite}
                    </button>
                  </div>
                  <div className="en-body">
                    {docBlocks.map((b, i) =>
                      b.heading ? (
                        <div key={i} className="en-h">
                          {b.text}
                        </div>
                      ) : (
                        <div key={i} className="en-chunk">
                          <CitedText
                            text={b.text}
                            onCiteClick={onCiteClick}
                            activeCiteRef={activeCiteRef}
                            variant="superscript"
                          />
                        </div>
                      )
                    )}
                  </div>
                </article>
              ) : selectedEntry?.kind === "encounter" ? (
                <div className="en-empty">
                  <p className="muted">No signed note for this visit.</p>
                  {canEdit && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => openEditorForEncounter(selectedEntry.encounter)}
                    >
                      Write note for this visit
                    </button>
                  )}
                </div>
              ) : (
                <div className="en-empty">
                  <p className="muted">Select a visit or note to read.</p>
                </div>
              )}
            </div>
          </div>
        )}
      </section>

      {canEdit && (
        <section className="card soap" ref={soapBoxRef} aria-label="SOAP note composer">
          <header className="card-header">
            <div>
              <span className="eyebrow">Draft documentation · safety-gated</span>
              <h3 className="section-title">Compose SOAP progress note</h3>
            </div>
            <div className="soap-toolbar">
              <button type="button" className="btn btn-sm" onClick={handleInsertTemplate}>
                Insert SOAP template
              </button>
              <button type="button" className="btn btn-sm" onClick={handleInsertMacro}>
                Insert verified vitals &amp; labs
              </button>
            </div>
          </header>

          {stageOk && <div className="notice notice-ok">{stageOk}</div>}
          {stageErr && <div className="notice notice-critical">{stageErr}</div>}

          <form className="soap-form" onSubmit={handleStageNote}>
            <div className="field-grid">
              <label className="field">
                <span>Note title</span>
                <input
                  type="text"
                  className="input input-sm"
                  value={noteTitle}
                  onChange={(e) => setNoteTitle(e.target.value)}
                  placeholder={defaultTitle}
                />
              </label>
              <label className="field">
                <span>Linked visit</span>
                <select
                  className="input input-sm"
                  value={linkedEncounterId}
                  onChange={(e) => setLinkedEncounterId(e.target.value)}
                >
                  <option value="">Standalone (unlinked)</option>
                  {chart.encounters.map((enc) => (
                    <option key={enc.id} value={enc.id}>
                      {enc.period_start ? fmtDate(enc.period_start) : "Visit"} ·{" "}
                      {truncate(enc.reason || enc.type_display || enc.class_display, 42)}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            <label className="soap-field">
              <span className="eyebrow">Subjective</span>
              <textarea
                ref={subjRef}
                className="input"
                rows={autoRows(soap.subjective)}
                placeholder="History of present illness, interval symptoms, adherence…"
                value={soap.subjective}
                onChange={(e) => setSoap((prev) => ({ ...prev, subjective: e.target.value }))}
              />
            </label>

            <label className="soap-field">
              <span className="eyebrow">Objective</span>
              <textarea
                ref={objRef}
                className="input"
                rows={autoRows(soap.objective)}
                placeholder="Verified vitals, physical exam, normalized lab results…"
                value={soap.objective}
                onChange={(e) => setSoap((prev) => ({ ...prev, objective: e.target.value }))}
              />
            </label>

            <label className="soap-field">
              <span className="eyebrow">Assessment</span>
              <textarea
                className="input"
                rows={autoRows(soap.assessment)}
                placeholder="Problem-oriented clinical assessment…"
                value={soap.assessment}
                onChange={(e) => setSoap((prev) => ({ ...prev, assessment: e.target.value }))}
              />
            </label>

            <label className="soap-field">
              <span className="eyebrow">Plan</span>
              <textarea
                className="input"
                rows={autoRows(soap.plan)}
                placeholder="Diagnostic, therapeutic, monitoring, and follow-up plan…"
                value={soap.plan}
                onChange={(e) => setSoap((prev) => ({ ...prev, plan: e.target.value }))}
              />
            </label>

            <div className="soap-foot">
              <span className="muted">{totalChars} characters · Staging creates an unsigned draft in Orders</span>
              <button type="submit" className="btn btn-primary" disabled={!canStage}>
                {staging ? "Staging…" : "Stage note for signature"}
              </button>
            </div>
          </form>
        </section>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 4.3.4 CareGapsPanel
// ---------------------------------------------------------------------------

export function careGapActionDefaultLabel(action: CareGapAction): string {
  switch (action) {
    case "simulate":
      return "Simulate alternative";
    case "order_labs":
      return "Order labs";
    case "record_vitals":
      return "Record vitals";
    case "document_allergy":
      return "Document allergy";
    case "review_meds":
      return "Review medications";
    case "draft_note":
      return "Draft note";
    case "immunize":
      return "Record vaccine";
  }
}

export interface CareGapsPanelProps {
  gaps: CareGapItem[];
  loading?: boolean;
  error?: string | null;
  readOnly?: boolean; // share / replay / patient ⇒ no action buttons
  compact?: boolean; // Overview teaser: top 3 + "View all"
  onAction?: (gap: CareGapItem) => void;
  onViewAll?: () => void;
  onCiteClick?: (citeRef: string) => void;
}

export function CareGapsPanel({
  gaps,
  loading = false,
  error = null,
  readOnly = false,
  compact = false,
  onAction,
  onViewAll,
  onCiteClick,
}: CareGapsPanelProps) {
  const counts = useMemo(() => {
    let critical = 0;
    let watch = 0;
    let routine = 0;
    for (const g of gaps) {
      if (g.priority === "critical") critical++;
      else if (g.priority === "watch") watch++;
      else routine++;
    }
    return { critical, watch, routine };
  }, [gaps]);

  const shown = compact ? gaps.slice(0, 3) : gaps;

  return (
    <section className={`card cg${compact ? " cg-compact" : ""}`}>
      <header className="card-header cg-head">
        <div>
          <span className="eyebrow">Deterministic care gaps</span>
          <h3 className="section-title">What needs attention</h3>
        </div>
        <div className="cg-counts">
          {counts.critical > 0 && <span className="status status-critical">{counts.critical} critical</span>}
          {counts.watch > 0 && <span className="status status-watch">{counts.watch} watch</span>}
          {counts.routine > 0 && <span className="cg-routine-count">{counts.routine} routine</span>}
          {!loading && gaps.length === 0 && <span className="status status-ok">All clear</span>}
        </div>
      </header>

      {error && <div className="notice notice-critical">{error}</div>}

      {loading && gaps.length === 0 ? (
        <p className="cg-loading">Computing care gaps…</p>
      ) : gaps.length === 0 ? (
        <div className="notice notice-ok cg-empty">No open care gaps for this snapshot.</div>
      ) : (
        <>
          <ul className="cg-list">
            {shown.map((gap) => {
              const statusTone =
                gap.priority === "critical" ? "critical" : gap.priority === "watch" ? "watch" : "info";
              return (
                <li key={gap.gap_id} className={`cg-row is-${gap.priority}`}>
                  <div className="cg-body">
                    <div className="cg-title-row">
                      <span className={`status status-${statusTone}`}>{capitalize(gap.priority)}</span>
                      <span className="cg-title">{gap.title}</span>
                    </div>
                    <p className="cg-rationale">{gap.rationale}</p>
                    {(gap.last_observed_at || (onCiteClick && gap.evidence_refs.length > 0) || !compact) && (
                      <div className="cg-meta">
                        {gap.last_observed_at && (
                          <span className="muted">Last observed {fmtDate(gap.last_observed_at)}</span>
                        )}
                        {onCiteClick &&
                          gap.evidence_refs.map((ref, ri) =>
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
                              <span key={`${ref}-${ri}`} className="mono muted">
                                {ref}
                              </span>
                            )
                          )}
                        {!compact && <span className="mono cg-rule-id">{gap.gap_id}</span>}
                      </div>
                    )}
                  </div>
                  {!readOnly && onAction && (
                    <div className="cg-actions">
                      <button
                        type="button"
                        className="btn btn-sm"
                        data-action-kind={gap.action_kind}
                        onClick={() => onAction(gap)}
                      >
                        {gap.action_label || careGapActionDefaultLabel(gap.action_kind)}
                      </button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
          {compact && onViewAll && gaps.length > 0 && (
            <div className="cg-foot">
              <button type="button" className="link" onClick={onViewAll}>
                View all {gaps.length} →
              </button>
            </div>
          )}
        </>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// 4.3.5 QuickRecordModal
// ---------------------------------------------------------------------------

export type QuickRecordMode = "vitals" | "allergy" | "condition";

export interface QuickRecordModalProps {
  open: boolean;
  mode: QuickRecordMode;
  patientId: string;
  patientName: string;
  clinicianJwt: string;
  allergyStatus?: AllergyStatus; // hides NKDA option when known_allergies / nkda_documented
  onModeChange: (mode: QuickRecordMode) => void;
  onClose: () => void;
  onRecorded: (res: ClinicalWriteResponse, mode: QuickRecordMode) => void;
  onUnauthorized?: () => void;
}

function parseOptionalNumber(raw: string): { present: boolean; valid: boolean; value: number } {
  const trimmed = raw.trim();
  if (!trimmed) return { present: false, valid: true, value: NaN };
  const n = Number(trimmed);
  if (!Number.isFinite(n)) return { present: true, valid: false, value: NaN };
  return { present: true, valid: true, value: n };
}

export function QuickRecordModal({
  open,
  mode,
  patientId,
  patientName,
  clinicianJwt,
  allergyStatus,
  onModeChange,
  onClose,
  onRecorded,
  onUnauthorized,
}: QuickRecordModalProps) {
  const modalRef = useRef<HTMLDivElement | null>(null);
  const firstInputRef = useRef<HTMLInputElement | null>(null);

  // Vitals fields
  const [sbpRaw, setSbpRaw] = useState("");
  const [dbpRaw, setDbpRaw] = useState("");
  const [hrRaw, setHrRaw] = useState("");
  const [spo2Raw, setSpo2Raw] = useState("");
  const [tempRaw, setTempRaw] = useState("");
  const [tempUnit, setTempUnit] = useState<"C" | "F">("C");
  const [wtRaw, setWtRaw] = useState("");
  const [measuredAt, setMeasuredAt] = useState(localDatetimeInputNow);
  const [measuredAtEdited, setMeasuredAtEdited] = useState(false);

  // Allergy fields
  const allowNkda = allergyStatus !== "known_allergies" && allergyStatus !== "nkda_documented";
  const [allergyEntryKind, setAllergyEntryKind] = useState<"substance" | "nkda">("substance");
  const [substance, setSubstance] = useState("");
  const [reaction, setReaction] = useState("");
  const [criticality, setCriticality] = useState<"low" | "high" | "unable-to-assess">("unable-to-assess");

  // Condition fields
  const [condDisplay, setCondDisplay] = useState("");
  const [snomedCode, setSnomedCode] = useState("");
  const [condStatus, setCondStatus] = useState<"active" | "resolved">("active");
  const [onsetDate, setOnsetDate] = useState("");

  const [submitting, setSubmitting] = useState(false);
  const [serverErr, setServerErr] = useState<string | null>(null);

  useEffect(() => {
    if (!allowNkda && allergyEntryKind === "nkda") {
      setAllergyEntryKind("substance");
    }
  }, [allowNkda, allergyEntryKind]);

  useEffect(() => {
    if (!open) return;
    setServerErr(null);
    setMeasuredAt(localDatetimeInputNow());
    setMeasuredAtEdited(false);
    const prevActive = document.activeElement as HTMLElement | null;
    const raf = window.requestAnimationFrame(() => {
      firstInputRef.current?.focus();
    });
    return () => {
      window.cancelAnimationFrame(raf);
      prevActive?.focus?.();
    };
  }, [open, mode]);

  // Validation: Vitals (mirrors §2.5 verbatim)
  const vitalsCheck = useMemo(() => {
    const errors: Record<string, string> = {};
    const preview: string[] = [];

    const sbp = parseOptionalNumber(sbpRaw);
    const dbp = parseOptionalNumber(dbpRaw);
    const hr = parseOptionalNumber(hrRaw);
    const spo2 = parseOptionalNumber(spo2Raw);
    const temp = parseOptionalNumber(tempRaw);
    const wt = parseOptionalNumber(wtRaw);

    let count = 0;

    if (sbp.present !== dbp.present) {
      errors.bp = "Enter both systolic and diastolic BP.";
    } else if (sbp.present && dbp.present) {
      if (!sbp.valid || sbp.value < 40 || sbp.value > 300) {
        errors.bp = "Systolic BP must be 40–300 mmHg.";
      } else if (!dbp.valid || dbp.value < 20 || dbp.value > 200) {
        errors.bp = "Diastolic BP must be 20–200 mmHg.";
      } else if (dbp.value >= sbp.value) {
        errors.bp = "Diastolic BP must be lower than systolic BP.";
      } else {
        count += 2;
        preview.push(`BP ${Math.round(sbp.value)}/${Math.round(dbp.value)} mmHg`);
      }
    }

    if (hr.present) {
      if (!hr.valid || hr.value < 20 || hr.value > 250) {
        errors.hr = "Heart rate must be 20–250 bpm.";
      } else {
        count += 1;
        preview.push(`HR ${Math.round(hr.value)} bpm`);
      }
    }

    if (spo2.present) {
      if (!spo2.valid || spo2.value < 40 || spo2.value > 100) {
        errors.spo2 = "SpO₂ must be 40–100%.";
      } else {
        count += 1;
        preview.push(`SpO₂ ${Math.round(spo2.value)}%`);
      }
    }

    if (temp.present) {
      if (!temp.valid) {
        errors.temp = "Enter a numeric temperature.";
      } else {
        const c = tempUnit === "F" ? ((temp.value - 32) * 5) / 9 : temp.value;
        if (c < 30 || c > 45) {
          errors.temp =
            tempUnit === "F" ? "Temperature must be 86–113 °F (30–45 °C)." : "Temperature must be 30–45 °C.";
        } else {
          count += 1;
          preview.push(`T ${c.toFixed(1)} °C`);
        }
      }
    }

    if (wt.present) {
      if (!wt.valid || wt.value < 1 || wt.value > 500) {
        errors.wt = "Weight must be 1–500 kg.";
      } else {
        count += 1;
        preview.push(`Wt ${wt.value.toFixed(1)} kg`);
      }
    }

    if (measuredAtEdited && measuredAt.trim()) {
      const ms = new Date(measuredAt).getTime();
      const now = Date.now();
      if (!Number.isFinite(ms)) {
        errors.time = "Invalid measurement timestamp.";
      } else if (ms < now - 30 * DAY_MS || ms > now + 5 * 60_000) {
        errors.time = "Must be within the last 30 days and not in the future.";
      }
    }

    const ok = count > 0 && Object.keys(errors).length === 0;
    return { errors, preview, ok, sbp, dbp, hr, spo2, temp, wt };
  }, [sbpRaw, dbpRaw, hrRaw, spo2Raw, tempRaw, tempUnit, wtRaw, measuredAt, measuredAtEdited]);

  // Validation: Allergy
  const allergyCheck = useMemo(() => {
    const errors: Record<string, string> = {};
    if (allergyEntryKind === "nkda") {
      return { errors, ok: allowNkda };
    }
    const sub = substance.trim();
    if (sub.length > 0 && (sub.length < 2 || sub.length > 120)) {
      errors.substance = "Substance must be 2–120 characters.";
    }
    if (reaction.trim().length > 160) {
      errors.reaction = "Reaction must be 160 characters or fewer.";
    }
    const ok = sub.length >= 2 && sub.length <= 120 && Object.keys(errors).length === 0;
    return { errors, ok };
  }, [allergyEntryKind, allowNkda, substance, reaction]);

  // Validation: Condition
  const conditionCheck = useMemo(() => {
    const errors: Record<string, string> = {};
    const disp = condDisplay.trim();
    if (disp.length > 0 && (disp.length < 2 || disp.length > 160)) {
      errors.display = "Problem name must be 2–160 characters.";
    }
    const code = snomedCode.trim();
    if (code.length > 0 && !/^\d{6,18}$/.test(code)) {
      errors.snomed = "SNOMED code must be 6–18 digits.";
    }
    if (onsetDate.trim()) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(onsetDate.trim()) || onsetDate.trim() > localDateToday()) {
        errors.onset = "Onset date cannot be in the future.";
      }
    }
    const ok = disp.length >= 2 && disp.length <= 160 && Object.keys(errors).length === 0;
    return { errors, ok };
  }, [condDisplay, snomedCode, onsetDate]);

  if (!open) return null;

  const canSubmit =
    mode === "vitals" ? vitalsCheck.ok : mode === "allergy" ? allergyCheck.ok : conditionCheck.ok;

  const resetForm = () => {
    setSbpRaw("");
    setDbpRaw("");
    setHrRaw("");
    setSpo2Raw("");
    setTempRaw("");
    setWtRaw("");
    setMeasuredAtEdited(false);
    setSubstance("");
    setReaction("");
    setCriticality("unable-to-assess");
    setAllergyEntryKind("substance");
    setCondDisplay("");
    setSnomedCode("");
    setCondStatus("active");
    setOnsetDate("");
    setServerErr(null);
  };

  const submitRecord = async () => {
    if (!canSubmit || submitting) return;
    setSubmitting(true);
    setServerErr(null);
    try {
      let res: ClinicalWriteResponse;
      if (mode === "vitals") {
        res = await api.recordVitals(
          patientId,
          {
            systolic_bp: vitalsCheck.sbp.present ? vitalsCheck.sbp.value : undefined,
            diastolic_bp: vitalsCheck.dbp.present ? vitalsCheck.dbp.value : undefined,
            heart_rate: vitalsCheck.hr.present ? vitalsCheck.hr.value : undefined,
            spo2: vitalsCheck.spo2.present ? vitalsCheck.spo2.value : undefined,
            temperature: vitalsCheck.temp.present ? vitalsCheck.temp.value : undefined,
            temperature_unit: vitalsCheck.temp.present ? tempUnit : undefined,
            weight_kg: vitalsCheck.wt.present ? vitalsCheck.wt.value : undefined,
            effective_time:
              measuredAtEdited && measuredAt.trim() ? new Date(measuredAt).toISOString() : undefined,
          },
          clinicianJwt
        );
      } else if (mode === "allergy") {
        res =
          allergyEntryKind === "nkda"
            ? await api.recordAllergy(patientId, { nkda: true }, clinicianJwt)
            : await api.recordAllergy(
                patientId,
                {
                  substance: substance.trim(),
                  reaction: reaction.trim() || undefined,
                  criticality,
                },
                clinicianJwt
              );
      } else {
        res = await api.recordCondition(
          patientId,
          {
            display: condDisplay.trim(),
            snomed_code: snomedCode.trim() || undefined,
            clinical_status: condStatus,
            onset_date: onsetDate.trim() || undefined,
          },
          clinicianJwt
        );
      }
      resetForm();
      onRecorded(res, mode);
      onClose();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        onUnauthorized?.();
        return;
      }
      setServerErr(e instanceof Error ? e.message : String(e));
    } finally {
      setSubmitting(false);
    }
  };

  const handleDialogKeyDown = (ev: ReactKeyboardEvent) => {
    if (ev.key === "Escape") {
      if (!submitting) {
        ev.preventDefault();
        ev.stopPropagation();
        onClose();
      }
      return;
    }
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
      ev.preventDefault();
      void submitRecord();
      return;
    }
    if (ev.key === "Tab" && modalRef.current) {
      const focusable = Array.from(
        modalRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )
      );
      if (focusable.length === 0) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (ev.shiftKey && document.activeElement === first) {
        ev.preventDefault();
        last.focus();
      } else if (!ev.shiftKey && document.activeElement === last) {
        ev.preventDefault();
        first.focus();
      }
    }
  };

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(ev) => {
        if (ev.target === ev.currentTarget && !submitting) onClose();
      }}
    >
      <div
        ref={modalRef}
        className="modal-card qr"
        role="dialog"
        aria-modal="true"
        aria-labelledby="qr-modal-title"
        onKeyDown={handleDialogKeyDown}
      >
        <header className="modal-head">
          <h2 id="qr-modal-title" className="modal-title">
            Record for {patientName}
          </h2>
          <div className="seg seg-sm qr-tabs" role="tablist" aria-label="Clinical entry category">
            {(
              [
                { id: "vitals", label: "Vitals" },
                { id: "allergy", label: "Allergy" },
                { id: "condition", label: "Problem" },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={mode === tab.id}
                className={`seg-btn${mode === tab.id ? " is-active" : ""}`}
                disabled={submitting}
                onClick={() => {
                  setServerErr(null);
                  onModeChange(tab.id);
                }}
              >
                {tab.label}
              </button>
            ))}
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm btn-icon"
            aria-label="Close"
            disabled={submitting}
            onClick={onClose}
          >
            <X size={15} />
          </button>
        </header>

        <form
          onSubmit={(ev) => {
            ev.preventDefault();
            void submitRecord();
          }}
        >
          <div className="modal-body">
            {serverErr && <div className="notice notice-critical">{serverErr}</div>}

            {mode === "vitals" && (
              <>
                <div className="field-grid">
                  <div className={`field field-span-2${vitalsCheck.errors.bp ? " is-invalid" : ""}`}>
                    <span>Blood pressure (mmHg)</span>
                    <div className="qr-bp-row">
                      <input
                        ref={firstInputRef}
                        type="text"
                        inputMode="numeric"
                        className="input"
                        aria-label="Systolic blood pressure"
                        placeholder="Systolic (120)"
                        value={sbpRaw}
                        onChange={(e) => setSbpRaw(e.target.value)}
                      />
                      <span className="qr-bp-slash" aria-hidden="true">
                        /
                      </span>
                      <input
                        type="text"
                        inputMode="numeric"
                        className="input"
                        aria-label="Diastolic blood pressure"
                        placeholder="Diastolic (80)"
                        value={dbpRaw}
                        onChange={(e) => setDbpRaw(e.target.value)}
                      />
                      <span className="field-hint">mmHg</span>
                    </div>
                    {vitalsCheck.errors.bp && <span className="field-error">{vitalsCheck.errors.bp}</span>}
                  </div>

                  <label className={`field${vitalsCheck.errors.hr ? " is-invalid" : ""}`}>
                    <span>Heart rate (bpm)</span>
                    <input
                      type="text"
                      inputMode="numeric"
                      className="input"
                      placeholder="72"
                      value={hrRaw}
                      onChange={(e) => setHrRaw(e.target.value)}
                    />
                    {vitalsCheck.errors.hr && <span className="field-error">{vitalsCheck.errors.hr}</span>}
                  </label>

                  <label className={`field${vitalsCheck.errors.spo2 ? " is-invalid" : ""}`}>
                    <span>SpO₂ (%)</span>
                    <input
                      type="text"
                      inputMode="numeric"
                      className="input"
                      placeholder="98"
                      value={spo2Raw}
                      onChange={(e) => setSpo2Raw(e.target.value)}
                    />
                    {vitalsCheck.errors.spo2 && <span className="field-error">{vitalsCheck.errors.spo2}</span>}
                  </label>

                  <div className={`field${vitalsCheck.errors.temp ? " is-invalid" : ""}`}>
                    <div className="qr-label-row">
                      <span>Temperature</span>
                      <div className="seg seg-sm" role="group" aria-label="Temperature unit">
                        <button
                          type="button"
                          className={`seg-btn${tempUnit === "C" ? " is-active" : ""}`}
                          aria-pressed={tempUnit === "C"}
                          onClick={() => setTempUnit("C")}
                        >
                          °C
                        </button>
                        <button
                          type="button"
                          className={`seg-btn${tempUnit === "F" ? " is-active" : ""}`}
                          aria-pressed={tempUnit === "F"}
                          onClick={() => setTempUnit("F")}
                        >
                          °F
                        </button>
                      </div>
                    </div>
                    <input
                      type="text"
                      inputMode="decimal"
                      className="input"
                      aria-label="Body temperature"
                      placeholder={tempUnit === "F" ? "98.6" : "36.8"}
                      value={tempRaw}
                      onChange={(e) => setTempRaw(e.target.value)}
                    />
                    {vitalsCheck.errors.temp && <span className="field-error">{vitalsCheck.errors.temp}</span>}
                  </div>

                  <label className={`field${vitalsCheck.errors.wt ? " is-invalid" : ""}`}>
                    <span>Weight (kg)</span>
                    <input
                      type="text"
                      inputMode="decimal"
                      className="input"
                      placeholder="75.0"
                      value={wtRaw}
                      onChange={(e) => setWtRaw(e.target.value)}
                    />
                    {vitalsCheck.errors.wt && <span className="field-error">{vitalsCheck.errors.wt}</span>}
                  </label>

                  <label className={`field field-span-2${vitalsCheck.errors.time ? " is-invalid" : ""}`}>
                    <span>Measured at</span>
                    <input
                      type="datetime-local"
                      className="input"
                      value={measuredAt}
                      onChange={(e) => {
                        setMeasuredAt(e.target.value);
                        setMeasuredAtEdited(true);
                      }}
                    />
                    {vitalsCheck.errors.time && <span className="field-error">{vitalsCheck.errors.time}</span>}
                  </label>
                </div>

                {vitalsCheck.preview.length > 0 && (
                  <div className="qr-preview">Will record: {vitalsCheck.preview.join(" · ")}</div>
                )}
              </>
            )}

            {mode === "allergy" && (
              <div className="field-grid">
                {allowNkda && (
                  <div className="field field-span-2">
                    <span>Documentation type</span>
                    <div className="qr-radio-row" role="radiogroup" aria-label="Allergy entry type">
                      <label className="qr-radio">
                        <input
                          type="radio"
                          name="qr-allergy-kind"
                          checked={allergyEntryKind === "substance"}
                          onChange={() => setAllergyEntryKind("substance")}
                        />
                        <span>Specific substance</span>
                      </label>
                      <label className="qr-radio">
                        <input
                          type="radio"
                          name="qr-allergy-kind"
                          checked={allergyEntryKind === "nkda"}
                          onChange={() => setAllergyEntryKind("nkda")}
                        />
                        <span>NKDA (No known drug allergies)</span>
                      </label>
                    </div>
                  </div>
                )}

                {allergyEntryKind === "nkda" ? (
                  <div className="notice notice-ok field-span-2">
                    Records clinician-verified No Known Drug Allergies (SNOMED 716186003) and clears the
                    unknown-allergy safety gate.
                  </div>
                ) : (
                  <>
                    <label className={`field field-span-2${allergyCheck.errors.substance ? " is-invalid" : ""}`}>
                      <span>Substance</span>
                      <input
                        ref={firstInputRef}
                        type="text"
                        className="input"
                        placeholder="e.g. Penicillin, Amoxicillin, Sulfamethoxazole"
                        maxLength={120}
                        value={substance}
                        onChange={(e) => setSubstance(e.target.value)}
                      />
                      <span className="field-hint">
                        Coded via RxNorm when recognized; uncoded entries make cross-reactivity checks Indeterminate.
                      </span>
                      {allergyCheck.errors.substance && (
                        <span className="field-error">{allergyCheck.errors.substance}</span>
                      )}
                    </label>

                    <label className={`field field-span-2${allergyCheck.errors.reaction ? " is-invalid" : ""}`}>
                      <span>Reaction / manifestation (optional)</span>
                      <input
                        type="text"
                        className="input"
                        placeholder="e.g. Anaphylaxis, urticaria, angioedema"
                        maxLength={160}
                        value={reaction}
                        onChange={(e) => setReaction(e.target.value)}
                      />
                      {allergyCheck.errors.reaction && (
                        <span className="field-error">{allergyCheck.errors.reaction}</span>
                      )}
                    </label>

                    <div className="field field-span-2">
                      <span>Criticality</span>
                      <div className="seg seg-sm" role="group" aria-label="Allergy criticality">
                        {(
                          [
                            { id: "low", label: "Low" },
                            { id: "high", label: "High" },
                            { id: "unable-to-assess", label: "Unable to assess" },
                          ] as const
                        ).map((opt) => (
                          <button
                            key={opt.id}
                            type="button"
                            className={`seg-btn${criticality === opt.id ? " is-active" : ""}`}
                            aria-pressed={criticality === opt.id}
                            onClick={() => setCriticality(opt.id)}
                          >
                            {opt.label}
                          </button>
                        ))}
                      </div>
                    </div>
                  </>
                )}
              </div>
            )}

            {mode === "condition" && (
              <div className="field-grid">
                <label className={`field field-span-2${conditionCheck.errors.display ? " is-invalid" : ""}`}>
                  <span>Condition / diagnosis</span>
                  <input
                    ref={firstInputRef}
                    type="text"
                    className="input"
                    placeholder="e.g. Hyperlipidemia, Essential hypertension"
                    maxLength={160}
                    value={condDisplay}
                    onChange={(e) => setCondDisplay(e.target.value)}
                  />
                  {conditionCheck.errors.display && (
                    <span className="field-error">{conditionCheck.errors.display}</span>
                  )}
                </label>

                <label className={`field${conditionCheck.errors.snomed ? " is-invalid" : ""}`}>
                  <span>SNOMED CT code (optional)</span>
                  <input
                    type="text"
                    inputMode="numeric"
                    className="input mono"
                    placeholder="e.g. 55822004"
                    maxLength={18}
                    value={snomedCode}
                    onChange={(e) => setSnomedCode(e.target.value)}
                  />
                  {conditionCheck.errors.snomed && (
                    <span className="field-error">{conditionCheck.errors.snomed}</span>
                  )}
                </label>

                <label className={`field${conditionCheck.errors.onset ? " is-invalid" : ""}`}>
                  <span>Onset date (optional)</span>
                  <input
                    type="date"
                    className="input"
                    max={localDateToday()}
                    value={onsetDate}
                    onChange={(e) => setOnsetDate(e.target.value)}
                  />
                  {conditionCheck.errors.onset && (
                    <span className="field-error">{conditionCheck.errors.onset}</span>
                  )}
                </label>

                <div className="field field-span-2">
                  <span>Clinical status</span>
                  <div className="seg seg-sm" role="group" aria-label="Condition clinical status">
                    {(
                      [
                        { id: "active", label: "Active" },
                        { id: "resolved", label: "Resolved" },
                      ] as const
                    ).map((opt) => (
                      <button
                        key={opt.id}
                        type="button"
                        className={`seg-btn${condStatus === opt.id ? " is-active" : ""}`}
                        aria-pressed={condStatus === opt.id}
                        onClick={() => setCondStatus(opt.id)}
                      >
                        {opt.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>

          <footer className="modal-foot">
            <span className="modal-foot-hint">
              <span className="kbd">⌘</span>
              <span className="kbd">↵</span> to save
            </span>
            <button type="button" className="btn" disabled={submitting} onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={!canSubmit || submitting}>
              {submitting ? "Saving…" : "Record"}
            </button>
          </footer>
        </form>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 4.3.6 CommandPalette
// ---------------------------------------------------------------------------

export interface CommandItem {
  id: string;
  group: "Patients" | "Views" | "Actions" | "Assistant" | "Clinic" | "Governance" | (string & {});
  label: string;
  hint?: string;
  keywords?: string;
  disabled?: boolean;
  run: () => void;
}

export interface CommandPaletteProps {
  open: boolean;
  items: CommandItem[];
  onClose: () => void;
  placeholder?: string;
}

export function CommandPalette({
  open,
  items,
  onClose,
  placeholder = "Search patients, views, actions…",
}: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const optionRefs = useRef<(HTMLLIElement | null)[]>([]);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setActiveIndex(0);
    const prevActive = document.activeElement as HTMLElement | null;
    const raf = window.requestAnimationFrame(() => {
      inputRef.current?.focus();
    });
    return () => {
      window.cancelAnimationFrame(raf);
      prevActive?.focus?.();
    };
  }, [open]);

  const { groups, flatItems } = useMemo(() => {
    const q = query.trim();
    let ranked: CommandItem[];
    if (!q) {
      ranked = items.slice(0, 50);
    } else {
      ranked = items
        .map((item, index) => ({
          item,
          index,
          score: fuzzyScore(q, `${item.label} ${item.keywords ?? ""} ${item.group}`),
        }))
        .filter((entry) => entry.score > 0)
        .sort((a, b) => b.score - a.score || a.index - b.index)
        .slice(0, 50)
        .map((entry) => entry.item);
    }

    const groupMap = new Map<CommandItem["group"], CommandItem[]>();
    for (const item of ranked) {
      const bucket = groupMap.get(item.group);
      if (bucket) bucket.push(item);
      else groupMap.set(item.group, [item]);
    }
    const grouped = Array.from(groupMap.entries()).map(([group, list]) => ({ group, items: list }));
    const flat = grouped.flatMap((g) => g.items);
    return { groups: grouped, flatItems: flat };
  }, [items, query]);

  useEffect(() => {
    const firstEnabled = flatItems.findIndex((it) => !it.disabled);
    setActiveIndex(firstEnabled >= 0 ? firstEnabled : 0);
  }, [query, flatItems.length]);

  useEffect(() => {
    if (!open) return;
    optionRefs.current[activeIndex]?.scrollIntoView({ block: "nearest" });
  }, [activeIndex, open]);

  if (!open) return null;

  const moveSelection = (delta: 1 | -1) => {
    const n = flatItems.length;
    if (n === 0) return;
    for (let step = 1; step <= n; step++) {
      const idx = (activeIndex + delta * step + n) % n;
      if (!flatItems[idx]?.disabled) {
        setActiveIndex(idx);
        return;
      }
    }
  };

  const handleKeyDown = (ev: ReactKeyboardEvent) => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      onClose();
      return;
    }
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      moveSelection(1);
      return;
    }
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      moveSelection(-1);
      return;
    }
    if (ev.key === "Home") {
      ev.preventDefault();
      const first = flatItems.findIndex((it) => !it.disabled);
      if (first >= 0) setActiveIndex(first);
      return;
    }
    if (ev.key === "End") {
      ev.preventDefault();
      for (let i = flatItems.length - 1; i >= 0; i--) {
        if (!flatItems[i].disabled) {
          setActiveIndex(i);
          break;
        }
      }
      return;
    }
    if (ev.key === "Enter") {
      ev.preventDefault();
      const target = flatItems[activeIndex];
      if (target && !target.disabled) {
        target.run();
        onClose();
      }
    }
  };

  const activeItem = flatItems[activeIndex] ?? null;
  let runningIdx = -1;

  return (
    <div
      className="modal-backdrop"
      onMouseDown={(ev) => {
        if (ev.target === ev.currentTarget) onClose();
      }}
    >
      <div className="modal-card cp" role="dialog" aria-modal="true" aria-label="Command palette">
        <input
          ref={inputRef}
          type="text"
          className="cp-input"
          role="combobox"
          aria-expanded="true"
          aria-controls="cp-list"
          aria-activedescendant={activeItem ? `cp-opt-${activeItem.id}` : undefined}
          placeholder={placeholder}
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          onKeyDown={handleKeyDown}
        />

        <ul id="cp-list" role="listbox" className="cp-list">
          {flatItems.length === 0 ? (
            <li className="cp-empty">No matches.</li>
          ) : (
            groups.map((grp) => (
              <React.Fragment key={grp.group}>
                <li className="cp-group" role="presentation">
                  {grp.group}
                </li>
                {grp.items.map((item) => {
                  runningIdx += 1;
                  const idx = runningIdx;
                  const isActive = idx === activeIndex && !item.disabled;
                  return (
                    <li
                      key={item.id}
                      id={`cp-opt-${item.id}`}
                      ref={(el) => {
                        optionRefs.current[idx] = el;
                      }}
                      role="option"
                      aria-selected={isActive}
                      aria-disabled={item.disabled || undefined}
                      className={`cp-item${isActive ? " is-active" : ""}${item.disabled ? " is-disabled" : ""}`}
                      onMouseEnter={() => {
                        if (!item.disabled) setActiveIndex(idx);
                      }}
                      onClick={() => {
                        if (item.disabled) return;
                        item.run();
                        onClose();
                      }}
                    >
                      <span className="cp-label">{item.label}</span>
                      {item.hint && <span className="cp-hint">{item.hint}</span>}
                    </li>
                  );
                })}
              </React.Fragment>
            ))
          )}
        </ul>

        <div className="cp-foot">
          <span>
            <span className="kbd">↑</span>
            <span className="kbd">↓</span> navigate
          </span>
          <span>
            <span className="kbd">↵</span> open
          </span>
          <span>
            <span className="kbd">esc</span> close
          </span>
        </div>
      </div>
    </div>
  );
}
