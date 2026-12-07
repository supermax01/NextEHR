import { useMemo, useState, type KeyboardEvent, type ReactNode } from "react";
import {
  CompiledChart,
  CompiledLabTrend,
  CompiledMedication,
  LabPoint,
  OrganLens,
  SafetyReport,
  TrustTier,
} from "../types";
import { Activity, ChartLine, Droplet, FlaskConical, HeartPulse, ShieldAlert } from "lucide-react";

// ---------------------------------------------------------------------------
// Analyte specs (keys = Rust `AnalyteKind` snake_case). Reference ranges mirror
// the lexicon analyte table; critical thresholds mirror the deterministic
// safety kernel (`above` => value > threshold, `below` => value < threshold).
// ---------------------------------------------------------------------------

export interface AnalyteSpec {
  kind: string;
  label: string;
  shortLabel: string;
  lens: OrganLens | null; // null => only visible under "all"
  refLow: number | null;
  refHigh: number | null;
  critical: { value: number; direction: "below" | "above"; label: string } | null;
  color: string;
}

export const ANALYTE_SPECS: Record<string, AnalyteSpec> = {
  creatinine: {
    kind: "creatinine",
    label: "Serum Creatinine",
    shortLabel: "SCr",
    lens: "renal",
    refLow: 0.6,
    refHigh: 1.2,
    critical: null,
    color: "#0f766e",
  },
  egfr: {
    kind: "egfr",
    label: "eGFR",
    shortLabel: "eGFR",
    lens: "renal",
    refLow: 60,
    refHigh: null,
    critical: { value: 30, direction: "below", label: "eGFR < 30" },
    color: "#0e7490",
  },
  inr: {
    kind: "inr",
    label: "INR",
    shortLabel: "INR",
    lens: "anticoag_heme",
    refLow: 2.0,
    refHigh: 3.0,
    critical: { value: 3.5, direction: "above", label: "INR > 3.5" },
    color: "#7c3aed",
  },
  platelets: {
    kind: "platelets",
    label: "Platelets",
    shortLabel: "Plt",
    lens: "anticoag_heme",
    refLow: 150,
    refHigh: 450,
    critical: { value: 50, direction: "below", label: "Plt < 50" },
    color: "#9333ea",
  },
  potassium: {
    kind: "potassium",
    label: "Potassium",
    shortLabel: "K+",
    lens: "electrolytes_vitals",
    refLow: 3.5,
    refHigh: 5.1,
    critical: { value: 5.2, direction: "above", label: "K+ > 5.2" },
    color: "#c2410c",
  },
  sodium: {
    kind: "sodium",
    label: "Sodium",
    shortLabel: "Na+",
    lens: "electrolytes_vitals",
    refLow: 135,
    refHigh: 145,
    critical: { value: 130, direction: "below", label: "Na+ < 130" },
    color: "#ca8a04",
  },
  systolic_bp: {
    kind: "systolic_bp",
    label: "Systolic Blood Pressure",
    shortLabel: "SBP",
    lens: "electrolytes_vitals",
    refLow: 90,
    refHigh: 129,
    critical: { value: 90, direction: "below", label: "SBP < 90" },
    color: "#be123c",
  },
  diastolic_bp: {
    kind: "diastolic_bp",
    label: "Diastolic Blood Pressure",
    shortLabel: "DBP",
    lens: "electrolytes_vitals",
    refLow: 60,
    refHigh: 80,
    critical: null,
    color: "#db2777",
  },
  hba1c: {
    kind: "hba1c",
    label: "Hemoglobin A1c",
    shortLabel: "A1c",
    lens: "metabolic",
    refLow: 4.0,
    refHigh: 5.6,
    critical: null,
    color: "#2563eb",
  },
  glucose: {
    kind: "glucose",
    label: "Glucose",
    shortLabel: "Glu",
    lens: "metabolic",
    refLow: 70,
    refHigh: 99,
    critical: { value: 70, direction: "below", label: "Glucose < 70" },
    color: "#1d4ed8",
  },
  weight: {
    kind: "weight",
    label: "Body Weight",
    shortLabel: "Wt",
    lens: "metabolic",
    refLow: null,
    refHigh: null,
    critical: null,
    color: "#475569",
  },
  alt: {
    kind: "alt",
    label: "ALT",
    shortLabel: "ALT",
    lens: "metabolic",
    refLow: 7,
    refHigh: 40,
    critical: null,
    color: "#65a30d",
  },
  ast: {
    kind: "ast",
    label: "AST",
    shortLabel: "AST",
    lens: "metabolic",
    refLow: 8,
    refHigh: 40,
    critical: null,
    color: "#4d7c0f",
  },
  bilirubin: {
    kind: "bilirubin",
    label: "Total Bilirubin",
    shortLabel: "Bili",
    lens: "metabolic",
    refLow: 0.1,
    refHigh: 1.2,
    critical: null,
    color: "#a16207",
  },
  hiv_viral_load: {
    kind: "hiv_viral_load",
    label: "HIV Viral Load",
    shortLabel: "VL",
    lens: null,
    refLow: null,
    refHigh: null,
    critical: null,
    color: "#64748b",
  },
  beta_hcg: {
    kind: "beta_hcg",
    label: "Beta hCG",
    shortLabel: "hCG",
    lens: null,
    refLow: null,
    refHigh: null,
    critical: null,
    color: "#64748b",
  },
};

const SPEC_ORDER: string[] = Object.keys(ANALYTE_SPECS);

export function analyteSpecFor(kind: string, fallbackLabel?: string): AnalyteSpec {
  const known = ANALYTE_SPECS[kind];
  if (known) return known;
  const label = fallbackLabel || kind;
  return {
    kind,
    label,
    shortLabel: label.length > 8 ? `${label.slice(0, 7)}…` : label,
    lens: null,
    refLow: null,
    refHigh: null,
    critical: null,
    color: "#64748b",
  };
}

export const ORGAN_LENSES: { id: OrganLens; label: string }[] = [
  { id: "all", label: "All" },
  { id: "renal", label: "Renal" },
  { id: "anticoag_heme", label: "Anticoag / Heme" },
  { id: "metabolic", label: "Metabolic / Hepatic" },
  { id: "electrolytes_vitals", label: "Electrolytes / Vitals" },
];

const LENS_RANK: Record<string, number> = {
  renal: 0,
  anticoag_heme: 1,
  electrolytes_vitals: 2,
  metabolic: 3,
};

export function trustTierLabel(t: TrustTier): string {
  switch (t) {
    case "clinician_verified_ehr":
      return "Clinician-verified EHR";
    case "patient_device_structured":
      return "Patient device (structured)";
    case "patient_self_reported":
      return "Patient self-reported";
    case "external_agent_logged":
      return "External agent logged";
  }
}

export function citationFor(p: { resource_type: string; resource_id: string; version_id: string }): string {
  return `${p.resource_type}/${p.resource_id}#${p.version_id}`;
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

const DAY_MS = 86_400_000;

function fmtNum(v: number): string {
  if (!Number.isFinite(v)) return String(v);
  if (Number.isInteger(v)) return String(v);
  const abs = Math.abs(v);
  const digits = abs >= 100 ? 0 : abs >= 10 ? 1 : 2;
  return String(Number(v.toFixed(digits)));
}

function fmtShortDate(ms: number): string {
  return new Date(ms).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

function fmtDateTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

function fmtDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString();
}

function toMs(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const t = new Date(iso).getTime();
  return Number.isNaN(t) ? null : t;
}

function breachesCritical(spec: AnalyteSpec, value: number): boolean {
  if (!spec.critical) return false;
  return spec.critical.direction === "above" ? value > spec.critical.value : value < spec.critical.value;
}

function outsideRef(spec: AnalyteSpec, value: number): boolean {
  if (spec.refLow !== null && value < spec.refLow) return true;
  if (spec.refHigh !== null && value > spec.refHigh) return true;
  return false;
}

function medEventTime(m: CompiledMedication): number | null {
  const p = m.provenances[0];
  if (!p) return null;
  return toMs(p.effective_time) ?? toMs(p.recorded_at);
}

function medEventIso(m: CompiledMedication): string | null {
  const p = m.provenances[0];
  if (!p) return null;
  return p.effective_time ?? p.recorded_at;
}

interface TimeDomain {
  t0: number;
  t1: number;
  rawT0: number;
  rawT1: number;
}

function buildTimeDomain(times: number[]): TimeDomain {
  const finite = times.filter((t) => Number.isFinite(t));
  let rawT0 = finite.length > 0 ? Math.min(...finite) : Date.now() - DAY_MS;
  let rawT1 = finite.length > 0 ? Math.max(...finite) : Date.now() + DAY_MS;
  if (rawT1 - rawT0 < DAY_MS) {
    const mid = (rawT0 + rawT1) / 2;
    rawT0 = mid - DAY_MS;
    rawT1 = mid + DAY_MS;
  }
  const pad = (rawT1 - rawT0) * 0.03;
  return { t0: rawT0 - pad, t1: rawT1 + pad, rawT0, rawT1 };
}

function timeTicks(d: TimeDomain, n = 5): number[] {
  const out: number[] = [];
  for (let i = 0; i < n; i++) out.push(d.rawT0 + ((d.rawT1 - d.rawT0) * i) / (n - 1));
  return out;
}

function activateOnKey(e: KeyboardEvent, fn: () => void) {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    fn();
  }
}

function truncate(s: string, n: number): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

// Point glyphs keyed on TrustTier (asymmetric trust made visible).
function PointGlyph({ tier, x, y, r, className }: { tier: TrustTier; x: number; y: number; r: number; className: string }) {
  switch (tier) {
    case "clinician_verified_ehr":
      return <circle cx={x} cy={y} r={r} className={`${className} lcc-pt-verified`} />;
    case "patient_device_structured":
      return (
        <polygon
          points={`${x},${y - r - 1} ${x + r + 1},${y} ${x},${y + r + 1} ${x - r - 1},${y}`}
          className={`${className} lcc-pt-device`}
        />
      );
    case "patient_self_reported":
      return <circle cx={x} cy={y} r={r} className={`${className} lcc-pt-self`} />;
    case "external_agent_logged":
      return (
        <polygon
          points={`${x},${y - r - 1} ${x + r + 1},${y + r} ${x - r - 1},${y + r}`}
          className={`${className} lcc-pt-agent`}
        />
      );
  }
}

// ---------------------------------------------------------------------------
// LongitudinalClinicalChart
// ---------------------------------------------------------------------------

export interface LongitudinalClinicalChartProps {
  chart: CompiledChart;
  onCiteClick: (citeRef: string) => void;
  lens?: OrganLens; // controlled if provided
  onLensChange?: (lens: OrganLens) => void;
  showMedicationEvents?: boolean; // default true
  compact?: boolean; // default false (lane 96px; compact 64px)
  audience?: "clinician" | "patient"; // default "clinician"
  title?: string;
}

interface TooltipState {
  xPct: number;
  yPct: number;
  lines: ReactNode[];
}

const VB_W = 960;
const GUTTER_L = 120;
const GUTTER_R = 16;
const TOP_PAD = 6;
const MED_LANE_H = 28;
const LANE_GAP = 8;
const AXIS_H = 26;

function laneSortKey(t: CompiledLabTrend): [number, number, string] {
  const spec = analyteSpecFor(t.kind, t.display);
  const lensRank = spec.lens ? (LENS_RANK[spec.lens] ?? 4) : 4;
  const idx = SPEC_ORDER.indexOf(t.kind);
  return [lensRank, idx === -1 ? 999 : idx, t.display];
}

function ChartLegend({ audience }: { audience: "clinician" | "patient" }) {
  const item = (glyph: ReactNode, label: string) => (
    <span className="lcc-legend-item" key={label}>
      <svg width="14" height="14" viewBox="0 0 14 14" aria-hidden="true">
        {glyph}
      </svg>
      {label}
    </span>
  );
  return (
    <div className="lcc-legend" aria-label="Chart legend">
      {item(<PointGlyph tier="clinician_verified_ehr" x={7} y={7} r={4} className="lcc-pt" />, "Verified EHR")}
      {item(<PointGlyph tier="patient_device_structured" x={7} y={7} r={4} className="lcc-pt" />, "Patient device")}
      {item(<PointGlyph tier="patient_self_reported" x={7} y={7} r={4} className="lcc-pt" />, "Self-reported")}
      {item(<PointGlyph tier="external_agent_logged" x={7} y={7} r={4} className="lcc-pt" />, "External agent")}
      {item(<rect x={1} y={3} width={12} height={8} className="lcc-ref-band" />, "Reference range")}
      {item(
        <line x1={1} y1={7} x2={13} y2={7} className="lcc-critical-line" strokeDasharray="3 2" />,
        audience === "patient" ? "Clinician safety threshold" : "Critical threshold"
      )}
      {item(<polygon points="7,2 12,11 2,11" className="lcc-med-marker lcc-med-start" />, "Med active (recorded)")}
      {item(<rect x={3} y={3} width={8} height={8} className="lcc-med-marker lcc-med-stop" />, "Med stopped (recorded)")}
    </div>
  );
}

export function LongitudinalClinicalChart({
  chart,
  onCiteClick,
  lens,
  onLensChange,
  showMedicationEvents = true,
  compact = false,
  audience = "clinician",
  title = "Longitudinal Labs, Vitals & Medication Events",
}: LongitudinalClinicalChartProps) {
  const [innerLens, setInnerLens] = useState<OrganLens>("all");
  const [tooltip, setTooltip] = useState<TooltipState | null>(null);
  const activeLens: OrganLens = lens ?? innerLens;

  const selectLens = (l: OrganLens) => {
    if (lens === undefined) setInnerLens(l);
    onLensChange?.(l);
    setTooltip(null);
  };

  const lanes = useMemo(() => {
    const filtered = chart.lab_trends.filter((t) => {
      if (activeLens === "all") return true;
      return analyteSpecFor(t.kind, t.display).lens === activeLens;
    });
    return [...filtered].sort((a, b) => {
      const ka = laneSortKey(a);
      const kb = laneSortKey(b);
      if (ka[0] !== kb[0]) return ka[0] - kb[0];
      if (ka[1] !== kb[1]) return ka[1] - kb[1];
      return ka[2].localeCompare(kb[2]);
    });
  }, [chart.lab_trends, activeLens]);

  const medEvents = useMemo(() => {
    if (!showMedicationEvents) return [];
    const out: { med: CompiledMedication; t: number; stopped: boolean }[] = [];
    for (const m of chart.active_medications) {
      const t = medEventTime(m);
      if (t !== null) out.push({ med: m, t, stopped: false });
    }
    for (const m of chart.stopped_medications) {
      const t = medEventTime(m);
      if (t !== null) out.push({ med: m, t, stopped: true });
    }
    return out;
  }, [chart.active_medications, chart.stopped_medications, showMedicationEvents]);

  const lensLabel = ORGAN_LENSES.find((l) => l.id === activeLens)?.label ?? activeLens;

  const header = (
    <div className="lcc-header">
      <h3 className="card-title">
        <ChartLine size={16} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
        {title}
      </h3>
      <div className="lcc-lens-pills" role="group" aria-label="Organ-system lens">
        {ORGAN_LENSES.map((l) => (
          <button
            key={l.id}
            type="button"
            className={`pill ${activeLens === l.id ? "active" : ""}`}
            aria-pressed={activeLens === l.id}
            onClick={() => selectLens(l.id)}
          >
            {l.label}
          </button>
        ))}
      </div>
    </div>
  );

  if (chart.lab_trends.length === 0) {
    return (
      <div className="card">
        {header}
        <div className="lcc-empty">No lab or vital trends in this snapshot.</div>
      </div>
    );
  }

  if (lanes.length === 0) {
    return (
      <div className="card">
        {header}
        <ChartLegend audience={audience} />
        <div className="lcc-empty">No {lensLabel} analytes in this snapshot.</div>
      </div>
    );
  }

  // ---- geometry -----------------------------------------------------------
  const laneH = compact ? 64 : 96;
  const medH = showMedicationEvents ? MED_LANE_H : 0;
  const lanesTop = TOP_PAD + medH;
  const lanesBottom = lanesTop + lanes.length * laneH + (lanes.length - 1) * LANE_GAP;
  const H = lanesBottom + AXIS_H;
  const plotL = GUTTER_L;
  const plotR = VB_W - GUTTER_R;

  const allTimes: number[] = [];
  for (const t of lanes) for (const p of t.points) {
    const ms = toMs(p.effective_time);
    if (ms !== null) allTimes.push(ms);
  }
  for (const e of medEvents) allTimes.push(e.t);
  const asOfMs = toMs(chart.as_of);
  if (asOfMs !== null) allTimes.push(asOfMs);
  const domain = buildTimeDomain(allTimes);
  const xOf = (ms: number) => plotL + ((ms - domain.t0) / (domain.t1 - domain.t0)) * (plotR - plotL);
  const ticks = timeTicks(domain);

  const showTip = (x: number, y: number, lines: ReactNode[]) =>
    setTooltip({ xPct: (x / VB_W) * 100, yPct: (y / H) * 100, lines });
  const hideTip = () => setTooltip(null);

  const thresholdText = (spec: AnalyteSpec) =>
    audience === "patient" ? "Clinician safety threshold" : spec.critical?.label ?? "";

  return (
    <div className="card">
      {header}
      <ChartLegend audience={audience} />
      <div className="lcc-wrap" onMouseLeave={hideTip}>
        <svg
          className="lcc-svg"
          viewBox={`0 0 ${VB_W} ${H}`}
          width="100%"
          role="img"
          aria-label={`${title}: ${lanes.length} analyte lane(s)`}
        >
          {/* vertical grid at date ticks */}
          {ticks.map((t, i) => (
            <line key={`g${i}`} x1={xOf(t)} x2={xOf(t)} y1={lanesTop} y2={lanesBottom} className="lcc-grid-line" />
          ))}

          {/* as_of marker */}
          {asOfMs !== null && (
            <line
              x1={xOf(asOfMs)}
              x2={xOf(asOfMs)}
              y1={TOP_PAD}
              y2={lanesBottom}
              className="lcc-grid-line lcc-asof-line"
            >
              <title>{`Snapshot as of ${fmtDateTime(chart.as_of)}`}</title>
            </line>
          )}

          {/* lanes */}
          {lanes.map((trend, li) => {
            const spec = analyteSpecFor(trend.kind, trend.display);
            const top = lanesTop + li * (laneH + LANE_GAP);
            const bottom = top + laneH;
            const innerTop = top + 8;
            const innerBottom = bottom - 6;

            const vals: number[] = trend.points.map((p) => p.value).filter((v) => Number.isFinite(v));
            if (spec.refLow !== null) vals.push(spec.refLow);
            if (spec.refHigh !== null) vals.push(spec.refHigh);
            if (spec.critical) vals.push(spec.critical.value);
            let vMin = vals.length ? Math.min(...vals) : 0;
            let vMax = vals.length ? Math.max(...vals) : 1;
            if (vMax - vMin === 0) {
              vMin -= 1;
              vMax += 1;
            } else {
              const pad = (vMax - vMin) * 0.1;
              vMin -= pad;
              vMax += pad;
            }
            const yOf = (v: number) => innerBottom - ((v - vMin) / (vMax - vMin)) * (innerBottom - innerTop);
            const clampY = (y: number) => Math.min(bottom, Math.max(top, y));

            let band: { y: number; h: number } | null = null;
            if (spec.refLow !== null || spec.refHigh !== null) {
              const yHigh = spec.refHigh !== null ? clampY(yOf(spec.refHigh)) : top;
              const yLow = spec.refLow !== null ? clampY(yOf(spec.refLow)) : bottom;
              band = { y: Math.min(yHigh, yLow), h: Math.abs(yLow - yHigh) };
            }

            const pts = [...trend.points]
              .map((p) => ({ p, ms: toMs(p.effective_time) }))
              .filter((e): e is { p: LabPoint; ms: number } => e.ms !== null && Number.isFinite(e.p.value))
              .sort((a, b) => a.ms - b.ms);
            const latest = trend.latest_verified ?? trend.latest_any;
            const critY = spec.critical ? yOf(spec.critical.value) : null;

            return (
              <g key={`${trend.loinc}-${trend.kind}`}>
                <rect x={plotL} y={top} width={plotR - plotL} height={laneH} className="lcc-lane-bg" />
                {band && band.h > 0 && (
                  <rect x={plotL} y={band.y} width={plotR - plotL} height={band.h} className="lcc-ref-band" />
                )}
                {spec.critical && critY !== null && critY >= top && critY <= bottom && (
                  <g>
                    <line
                      x1={plotL}
                      x2={plotR}
                      y1={critY}
                      y2={critY}
                      className="lcc-critical-line"
                      strokeDasharray="6 4"
                    />
                    <text
                      x={plotR - 4}
                      y={critY - 3 < top + 9 ? critY + 11 : critY - 3}
                      textAnchor="end"
                      className="lcc-critical-label"
                    >
                      {thresholdText(spec)}
                    </text>
                  </g>
                )}

                {/* gutter label */}
                <text x={8} y={top + 18} className="lcc-lane-label">
                  <tspan fontWeight={700}>{spec.shortLabel}</tspan>
                  <title>{spec.label}</title>
                </text>
                <text x={8} y={top + 34} className="lcc-lane-label lcc-lane-value">
                  {latest ? `${fmtNum(latest.value)} ${latest.unit}` : "—"}
                </text>
                {!compact && latest && (
                  <text x={8} y={top + 50} className="lcc-lane-label lcc-lane-sub">
                    {trend.latest_verified ? "verified" : "UNVERIFIED"}
                    {trend.is_abnormal ? " · abnormal" : ""}
                  </text>
                )}

                {pts.length >= 2 && (
                  <polyline
                    className="lcc-series"
                    points={pts.map((e) => `${xOf(e.ms)},${yOf(e.p.value)}`).join(" ")}
                    style={{ stroke: trend.is_abnormal ? "var(--danger)" : spec.color }}
                  />
                )}

                {pts.map((e, pi) => {
                  const x = xOf(e.ms);
                  const y = yOf(e.p.value);
                  const crit = breachesCritical(spec, e.p.value);
                  const cite = citationFor(e.p.provenance);
                  const converted = e.p.raw_unit !== e.p.unit || e.p.raw_value !== e.p.value;
                  const valueText = `${fmtNum(e.p.value)} ${e.p.unit}`;
                  const aria = `${spec.label} ${valueText} on ${fmtDate(e.p.effective_time)}, ${trustTierLabel(
                    e.p.trust_tier
                  )}${crit ? ", beyond safety threshold" : ""}. Open FHIR provenance ${cite}`;
                  const lines: ReactNode[] = [
                    <strong key="l">{spec.label}</strong>,
                    <span key="v">
                      {valueText}
                      {converted ? ` (from ${fmtNum(e.p.raw_value)} ${e.p.raw_unit})` : ""}
                      {crit ? ` — ${audience === "patient" ? "beyond clinician safety threshold" : spec.critical?.label}` : ""}
                    </span>,
                    <span key="d">{fmtDateTime(e.p.effective_time)}</span>,
                    <span key="t">{trustTierLabel(e.p.trust_tier)}</span>,
                    <span key="s">Source: {e.p.provenance.source_system}</span>,
                    <span key="c" className="mono">
                      {cite}
                    </span>,
                    <em key="h">Click to open FHIR provenance</em>,
                  ];
                  const open = () => onCiteClick(cite);
                  return (
                    <g
                      key={`${cite}-${pi}`}
                      role="button"
                      tabIndex={0}
                      aria-label={aria}
                      className="lcc-pt-group"
                      onMouseEnter={() => showTip(x, y, lines)}
                      onFocus={() => showTip(x, y, lines)}
                      onBlur={hideTip}
                      onClick={open}
                      onKeyDown={(ev) => activateOnKey(ev, open)}
                    >
                      <circle cx={x} cy={y} r={10} className="lcc-pt-hit" />
                      <PointGlyph
                        tier={e.p.trust_tier}
                        x={x}
                        y={y}
                        r={4.5}
                        className={`lcc-pt${crit ? " lcc-pt-critical" : ""}`}
                      />
                    </g>
                  );
                })}
              </g>
            );
          })}

          {/* medication events */}
          {showMedicationEvents && (
            <g>
              <text x={8} y={TOP_PAD + 18} className="lcc-lane-label">
                <tspan fontWeight={700}>Meds</tspan>
              </text>
              {medEvents.map((ev, i) => {
                const x = xOf(ev.t);
                const cy = TOP_PAD + MED_LANE_H / 2;
                const prov = ev.med.provenances[0];
                const cite = citationFor(prov);
                const iso = medEventIso(ev.med) ?? "";
                const lines: ReactNode[] = [
                  <strong key="n">{ev.med.medication_name}</strong>,
                  <span key="st">Status: {ev.med.status}</span>,
                  <span key="sig">{ev.med.sig_text}</span>,
                  <span key="t">{trustTierLabel(ev.med.primary_trust_tier)}</span>,
                  <span key="r">recorded {fmtDate(iso)}</span>,
                  <span key="c" className="mono">
                    {cite}
                  </span>,
                  <em key="h">Click to open FHIR provenance</em>,
                ];
                const open = () => onCiteClick(cite);
                return (
                  <g key={`${cite}-${i}`}>
                    <line
                      x1={x}
                      x2={x}
                      y1={cy + 7}
                      y2={lanesBottom}
                      className={`lcc-med-line ${ev.stopped ? "lcc-med-line-stop" : ""}`}
                      strokeDasharray="3 4"
                    />
                    <g
                      role="button"
                      tabIndex={0}
                      aria-label={`${ev.med.medication_name}, ${ev.med.status}, recorded ${fmtDate(
                        iso
                      )}. Open FHIR provenance ${cite}`}
                      className="lcc-pt-group"
                      onMouseEnter={() => showTip(x, cy, lines)}
                      onFocus={() => showTip(x, cy, lines)}
                      onBlur={hideTip}
                      onClick={open}
                      onKeyDown={(e) => activateOnKey(e, open)}
                    >
                      <circle cx={x} cy={cy} r={10} className="lcc-pt-hit" />
                      {ev.stopped ? (
                        <rect x={x - 5} y={cy - 5} width={10} height={10} className="lcc-med-marker lcc-med-stop" />
                      ) : (
                        <polygon
                          points={`${x},${cy - 6} ${x + 6},${cy + 5} ${x - 6},${cy + 5}`}
                          className="lcc-med-marker lcc-med-start"
                        />
                      )}
                    </g>
                  </g>
                );
              })}
            </g>
          )}

          {/* date axis */}
          <line x1={plotL} x2={plotR} y1={lanesBottom + 2} y2={lanesBottom + 2} className="lcc-axis" />
          {ticks.map((t, i) => (
            <text
              key={`t${i}`}
              x={xOf(t)}
              y={lanesBottom + 18}
              textAnchor={i === 0 ? "start" : i === ticks.length - 1 ? "end" : "middle"}
              className="lcc-axis"
            >
              {fmtShortDate(t)}
            </text>
          ))}
        </svg>
        {tooltip && (
          <div
            className="lcc-tooltip"
            role="tooltip"
            style={{
              left: `${Math.min(88, Math.max(12, tooltip.xPct))}%`,
              top: `${tooltip.yPct}%`,
            }}
          >
            {tooltip.lines}
          </div>
        )}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------------------
// OrganSystemKpiGrid
// ---------------------------------------------------------------------------

export type KpiStatus = "ok" | "watch" | "critical" | "unknown";

const KPI_RANK: Record<KpiStatus, number> = { ok: 0, unknown: 1, watch: 2, critical: 3 };

export interface OrganSystemKpiGridProps {
  chart: CompiledChart;
  safetyReport: SafetyReport | null;
  activeLens: OrganLens;
  onFocusLens: (lens: OrganLens) => void;
  onFocusHazards?: () => void;
}

interface MetricEval {
  kind: string;
  present: boolean;
  status: KpiStatus;
  point: LabPoint | null;
  unverified: boolean;
}

function evalMetric(chart: CompiledChart, kind: string): MetricEval {
  const spec = analyteSpecFor(kind);
  const trend = chart.lab_trends.find((t) => t.kind === kind);
  const lv = trend?.latest_verified ?? null;
  const la = trend?.latest_any ?? null;
  if (!trend || (!lv && !la)) {
    return { kind, present: false, status: "unknown", point: null, unverified: false };
  }
  const candidates = [lv, la].filter((p): p is LabPoint => p !== null);
  let status: KpiStatus;
  if (candidates.some((p) => breachesCritical(spec, p.value))) status = "critical";
  else if (trend.is_abnormal || candidates.some((p) => outsideRef(spec, p.value))) status = "watch";
  else if (lv) status = "ok"; // asymmetric trust: only verified data can clear
  else status = "unknown";
  return { kind, present: true, status, point: lv ?? la, unverified: !lv };
}

function worstStatus(evals: { present: boolean; status: KpiStatus }[]): KpiStatus {
  const present = evals.filter((e) => e.present);
  if (present.length === 0) return "unknown";
  return present.reduce<KpiStatus>((acc, e) => (KPI_RANK[e.status] > KPI_RANK[acc] ? e.status : acc), "ok");
}

const KPI_STATUS_LABEL: Record<KpiStatus, string> = {
  ok: "OK",
  watch: "WATCH",
  critical: "CRITICAL",
  unknown: "UNKNOWN",
};

function MetricLine({ m }: { m: MetricEval }) {
  const spec = analyteSpecFor(m.kind);
  return (
    <div className="kpi-sub">
      <span>{spec.shortLabel}</span>{" "}
      <strong>{m.point ? `${fmtNum(m.point.value)} ${m.point.unit}` : "—"}</strong>
      {m.point && m.unverified && <span className="unverified-tag">Unverified</span>}
    </div>
  );
}

export function OrganSystemKpiGrid({
  chart,
  safetyReport,
  activeLens,
  onFocusLens,
  onFocusHazards,
}: OrganSystemKpiGridProps) {
  const banner = chart.safety_banner;

  // Renal
  const egfr = evalMetric(chart, "egfr");
  const scr = evalMetric(chart, "creatinine");
  const renalEvals: { present: boolean; status: KpiStatus }[] = [egfr, scr];
  const egfrSpec = ANALYTE_SPECS.egfr;
  if (banner.verified_egfr !== null && banner.verified_egfr !== undefined) {
    const v = banner.verified_egfr;
    renalEvals.push({
      present: true,
      status: breachesCritical(egfrSpec, v) ? "critical" : outsideRef(egfrSpec, v) ? "watch" : "ok",
    });
  }
  const renalStatus = worstStatus(renalEvals);
  const egfrValue =
    banner.verified_egfr ?? (egfr.point ? egfr.point.value : null);
  const egfrUnverified = (banner.verified_egfr === null || banner.verified_egfr === undefined) && egfr.unverified;

  // Anticoag / Heme
  const inr = evalMetric(chart, "inr");
  const plt = evalMetric(chart, "platelets");
  const heme = worstStatus([inr, plt]);

  // Metabolic
  const a1c = evalMetric(chart, "hba1c");
  const glu = evalMetric(chart, "glucose");
  const metab = worstStatus([a1c, glu]);

  // Electrolytes / Vitals
  const k = evalMetric(chart, "potassium");
  const na = evalMetric(chart, "sodium");
  const sbp = evalMetric(chart, "systolic_bp");
  const lytes = worstStatus([k, na, sbp]);

  // Hazards
  const findings = safetyReport?.findings ?? [];
  const nBlock = findings.filter((f) => f.severity === "block").length;
  const nInd = findings.filter((f) => f.severity === "indeterminate").length;
  const nWarn = findings.filter((f) => f.severity === "warn").length;
  let hazardStatus: KpiStatus = "unknown";
  if (safetyReport) {
    const s = safetyReport.overall_severity;
    hazardStatus = s === "block" ? "critical" : s === "warn" || s === "indeterminate" ? "watch" : "ok";
  }

  const primary = (m: MetricEval) => (
    <>
      {m.point ? `${fmtNum(m.point.value)}` : "—"}
      {m.point && <span className="kpi-unit"> {m.point.unit}</span>}
      {m.point && m.unverified && <span className="unverified-tag">Unverified</span>}
    </>
  );

  const tile = (
    id: OrganLens,
    icon: ReactNode,
    label: string,
    status: KpiStatus,
    value: ReactNode,
    subs: ReactNode
  ) => (
    <button
      key={id}
      type="button"
      aria-pressed={activeLens === id}
      className={`kpi-tile kpi-${status} ${activeLens === id ? "active" : ""}`}
      onClick={() => onFocusLens(id)}
      title={`Focus ${label} lens`}
    >
      <div className="kpi-title">
        {icon}
        {label}
      </div>
      <div className="kpi-value">{value}</div>
      {subs}
      <div className="kpi-status">{KPI_STATUS_LABEL[status]}</div>
    </button>
  );

  return (
    <div className="kpi-grid" role="group" aria-label="Organ-system KPIs">
      {tile(
        "renal",
        <Droplet size={14} />,
        "Renal",
        renalStatus,
        <>
          {egfrValue !== null ? `eGFR ${fmtNum(egfrValue)}` : "eGFR —"}
          {egfrValue !== null && <span className="kpi-unit"> mL/min/1.73m²</span>}
          {egfrValue !== null && egfrUnverified && <span className="unverified-tag">Unverified</span>}
        </>,
        <>
          <MetricLine m={scr} />
          <div className="kpi-sub">
            <span>CrCl</span>{" "}
            <strong>
              {banner.verified_crcl !== null && banner.verified_crcl !== undefined
                ? `${fmtNum(banner.verified_crcl)} mL/min`
                : "—"}
            </strong>
          </div>
        </>
      )}
      {tile(
        "anticoag_heme",
        <HeartPulse size={14} />,
        "Anticoag / Heme",
        heme,
        inr.present ? <>INR {primary(inr)}</> : "INR —",
        <MetricLine m={plt} />
      )}
      {tile(
        "metabolic",
        <FlaskConical size={14} />,
        "Metabolic",
        metab,
        a1c.present ? <>A1c {primary(a1c)}</> : "A1c —",
        <MetricLine m={glu} />
      )}
      {tile(
        "electrolytes_vitals",
        <Activity size={14} />,
        "Electrolytes / Vitals",
        lytes,
        k.present ? <>K+ {primary(k)}</> : "K+ —",
        <>
          <MetricLine m={na} />
          <MetricLine m={sbp} />
        </>
      )}
      <button
        type="button"
        aria-pressed={false}
        className={`kpi-tile kpi-${hazardStatus}`}
        onClick={() => onFocusHazards?.()}
        title="Jump to deterministic safety findings"
      >
        <div className="kpi-title">
          <ShieldAlert size={14} />
          Active Safety Hazards
        </div>
        <div className="kpi-value">
          {safetyReport ? safetyReport.overall_severity.toUpperCase() : "—"}
        </div>
        <div className="kpi-sub">
          <strong>{nBlock}</strong> block · <strong>{nInd}</strong> indeterminate · <strong>{nWarn}</strong> warn
        </div>
        <div className="kpi-status">{KPI_STATUS_LABEL[hazardStatus]}</div>
      </button>
    </div>
  );
}

// ---------------------------------------------------------------------------
// MedicationTimelineStrip
// ---------------------------------------------------------------------------

export interface MedicationTimelineStripProps {
  chart: CompiledChart;
  onCiteClick?: (citeRef: string) => void;
}

const MTS_LABEL_W = 230;
const MTS_ROW_H = 26;
const MTS_AXIS_H = 24;

export function MedicationTimelineStrip({ chart, onCiteClick }: MedicationTimelineStripProps) {
  const rows = [
    ...chart.active_medications.map((m) => ({ med: m, stopped: false })),
    ...chart.stopped_medications.map((m) => ({ med: m, stopped: true })),
  ].map((r) => ({ ...r, t: medEventTime(r.med), iso: medEventIso(r.med) }));

  if (rows.length === 0) {
    return <div className="lcc-empty">No medications recorded in this snapshot.</div>;
  }

  const asOfMs = toMs(chart.as_of);
  const times = rows.map((r) => r.t).filter((t): t is number => t !== null);
  if (asOfMs !== null) times.push(asOfMs);
  const domain = buildTimeDomain(times);
  const plotL = MTS_LABEL_W;
  const plotR = VB_W - GUTTER_R;
  const xOf = (ms: number) => plotL + ((ms - domain.t0) / (domain.t1 - domain.t0)) * (plotR - plotL);
  const H = rows.length * MTS_ROW_H + MTS_AXIS_H + 6;
  const axisY = rows.length * MTS_ROW_H + 4;
  const ticks = timeTicks(domain);
  const asOfX = asOfMs !== null ? xOf(asOfMs) : plotR;

  return (
    <svg
      className="mts-svg"
      viewBox={`0 0 ${VB_W} ${H}`}
      width="100%"
      role="img"
      aria-label={`Medication timeline: ${chart.active_medications.length} active, ${chart.stopped_medications.length} stopped`}
    >
      {ticks.map((t, i) => (
        <line key={`g${i}`} x1={xOf(t)} x2={xOf(t)} y1={0} y2={axisY} className="lcc-grid-line" />
      ))}
      {rows.map((r, i) => {
        const cy = i * MTS_ROW_H + MTS_ROW_H / 2 + 2;
        const prov = r.med.provenances[0];
        const cite = prov ? citationFor(prov) : null;
        const clickable = Boolean(onCiteClick && cite);
        const open = () => {
          if (cite) onCiteClick?.(cite);
        };
        const x = r.t !== null ? xOf(r.t) : null;
        const tip = `${r.med.medication_name} — ${r.med.status}${r.med.sig_text ? ` — ${r.med.sig_text}` : ""}${
          r.iso ? ` — recorded ${fmtDate(r.iso)}` : ""
        } — ${trustTierLabel(r.med.primary_trust_tier)}${cite ? ` — ${cite}` : ""}`;
        return (
          <g
            key={`${cite ?? r.med.medication_name}-${i}`}
            className={clickable ? "mts-row mts-row-clickable" : "mts-row"}
            role={clickable ? "button" : undefined}
            tabIndex={clickable ? 0 : undefined}
            aria-label={clickable ? `${tip}. Open FHIR provenance` : tip}
            onClick={clickable ? open : undefined}
            onKeyDown={clickable ? (e) => activateOnKey(e, open) : undefined}
          >
            <title>{tip}</title>
            <rect x={0} y={cy - MTS_ROW_H / 2} width={VB_W} height={MTS_ROW_H} className="mts-row-bg" />
            <text x={8} y={cy + 4} className={`mts-row-label ${r.stopped ? "mts-row-label-stopped" : ""}`}>
              {truncate(r.med.medication_name, 30)}
              {r.stopped ? " (stopped)" : ""}
            </text>
            {x !== null && !r.stopped && (
              <>
                <rect
                  x={x}
                  y={cy - 4}
                  width={Math.max(2, asOfX - x)}
                  height={8}
                  rx={4}
                  className="mts-bar-active"
                />
                <polygon points={`${x},${cy - 7} ${x + 7},${cy + 6} ${x - 7},${cy + 6}`} className="mts-marker-start" />
              </>
            )}
            {x !== null && r.stopped && (
              <rect x={x - 6} y={cy - 6} width={12} height={12} className="mts-marker-stop" />
            )}
            {x === null && (
              <text x={plotL + 4} y={cy + 4} className="mts-row-label mts-row-label-stopped">
                no recorded date
              </text>
            )}
          </g>
        );
      })}
      <line x1={plotL} x2={plotR} y1={axisY} y2={axisY} className="lcc-axis" />
      {ticks.map((t, i) => (
        <text
          key={`t${i}`}
          x={xOf(t)}
          y={axisY + 16}
          textAnchor={i === 0 ? "start" : i === ticks.length - 1 ? "end" : "middle"}
          className="lcc-axis"
        >
          {fmtShortDate(t)}
        </text>
      ))}
    </svg>
  );
}
