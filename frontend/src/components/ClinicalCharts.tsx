import "../styles/clinical.css";
import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type ReactNode,
  type RefObject,
} from "react";
import {
  CompiledChart,
  CompiledLabTrend,
  CompiledMedication,
  LabPoint,
  OrganLens,
  SafetyReport,
  SafetySeverity,
  TrustTier,
} from "../types";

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
    color: "var(--chart-series)",
  },
  egfr: {
    kind: "egfr",
    label: "eGFR",
    shortLabel: "eGFR",
    lens: "renal",
    refLow: 60,
    refHigh: null,
    critical: { value: 30, direction: "below", label: "eGFR < 30" },
    color: "var(--chart-series)",
  },
  inr: {
    kind: "inr",
    label: "INR",
    shortLabel: "INR",
    lens: "anticoag_heme",
    refLow: 2.0,
    refHigh: 3.0,
    critical: { value: 3.5, direction: "above", label: "INR > 3.5" },
    color: "var(--chart-series)",
  },
  platelets: {
    kind: "platelets",
    label: "Platelets",
    shortLabel: "Plt",
    lens: "anticoag_heme",
    refLow: 150,
    refHigh: 450,
    critical: { value: 50, direction: "below", label: "Plt < 50" },
    color: "var(--chart-series)",
  },
  potassium: {
    kind: "potassium",
    label: "Potassium",
    shortLabel: "K+",
    lens: "electrolytes_vitals",
    refLow: 3.5,
    refHigh: 5.1,
    critical: { value: 5.2, direction: "above", label: "K+ > 5.2" },
    color: "var(--chart-series)",
  },
  sodium: {
    kind: "sodium",
    label: "Sodium",
    shortLabel: "Na+",
    lens: "electrolytes_vitals",
    refLow: 135,
    refHigh: 145,
    critical: { value: 130, direction: "below", label: "Na+ < 130" },
    color: "var(--chart-series)",
  },
  systolic_bp: {
    kind: "systolic_bp",
    label: "Systolic Blood Pressure",
    shortLabel: "SBP",
    lens: "electrolytes_vitals",
    refLow: 90,
    refHigh: 129,
    critical: { value: 90, direction: "below", label: "SBP < 90" },
    color: "var(--chart-series)",
  },
  diastolic_bp: {
    kind: "diastolic_bp",
    label: "Diastolic Blood Pressure",
    shortLabel: "DBP",
    lens: "electrolytes_vitals",
    refLow: 60,
    refHigh: 80,
    critical: null,
    color: "var(--chart-series)",
  },
  heart_rate: {
    kind: "heart_rate",
    label: "Heart Rate",
    shortLabel: "HR",
    lens: "electrolytes_vitals",
    refLow: 60,
    refHigh: 100,
    critical: { value: 40, direction: "below", label: "HR < 40" },
    color: "var(--chart-series)",
  },
  spo2: {
    kind: "spo2",
    label: "Oxygen Saturation",
    shortLabel: "SpO₂",
    lens: "electrolytes_vitals",
    refLow: 95,
    refHigh: 100,
    critical: { value: 90, direction: "below", label: "SpO₂ < 90" },
    color: "var(--chart-series)",
  },
  temperature: {
    kind: "temperature",
    label: "Temperature",
    shortLabel: "Temp",
    lens: "electrolytes_vitals",
    refLow: 36.1,
    refHigh: 37.8,
    critical: { value: 38.0, direction: "above", label: "T > 38.0" },
    color: "var(--chart-series)",
  },
  hba1c: {
    kind: "hba1c",
    label: "Hemoglobin A1c",
    shortLabel: "A1c",
    lens: "metabolic",
    refLow: 4.0,
    refHigh: 5.6,
    critical: null,
    color: "var(--chart-series)",
  },
  glucose: {
    kind: "glucose",
    label: "Glucose",
    shortLabel: "Glu",
    lens: "metabolic",
    refLow: 70,
    refHigh: 99,
    critical: { value: 70, direction: "below", label: "Glucose < 70" },
    color: "var(--chart-series)",
  },
  weight: {
    kind: "weight",
    label: "Body Weight",
    shortLabel: "Wt",
    lens: "metabolic",
    refLow: null,
    refHigh: null,
    critical: null,
    color: "var(--chart-series)",
  },
  alt: {
    kind: "alt",
    label: "ALT",
    shortLabel: "ALT",
    lens: "metabolic",
    refLow: 7,
    refHigh: 40,
    critical: null,
    color: "var(--chart-series)",
  },
  ast: {
    kind: "ast",
    label: "AST",
    shortLabel: "AST",
    lens: "metabolic",
    refLow: 8,
    refHigh: 40,
    critical: null,
    color: "var(--chart-series)",
  },
  bilirubin: {
    kind: "bilirubin",
    label: "Total Bilirubin",
    shortLabel: "Bili",
    lens: "metabolic",
    refLow: 0.1,
    refHigh: 1.2,
    critical: null,
    color: "var(--chart-series)",
  },
  hiv_viral_load: {
    kind: "hiv_viral_load",
    label: "HIV Viral Load",
    shortLabel: "VL",
    lens: null,
    refLow: null,
    refHigh: null,
    critical: null,
    color: "var(--chart-series)",
  },
  beta_hcg: {
    kind: "beta_hcg",
    label: "Beta hCG",
    shortLabel: "hCG",
    lens: null,
    refLow: null,
    refHigh: null,
    critical: null,
    color: "var(--chart-series)",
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
    color: "var(--chart-series)",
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

const DP0_KINDS = new Set([
  "egfr",
  "crcl",
  "sodium",
  "glucose",
  "platelets",
  "systolic_bp",
  "diastolic_bp",
  "heart_rate",
  "spo2",
  "alt",
  "ast",
]);
const DP1_KINDS = new Set(["potassium", "inr", "hba1c", "bilirubin", "weight", "temperature"]);

/** Display precision layer. eGFR/CrCl int; SCr 2dp; K+/INR/A1c/bili/weight 1dp; Na/glucose/plt/BP/ALT/AST int; else smart. */
export function formatClinicalValue(kind: string, value: number): string {
  if (!Number.isFinite(value)) return String(value);
  if (DP0_KINDS.has(kind)) {
    const r = Math.round(value);
    return String(r === 0 ? 0 : r);
  }
  if (kind === "creatinine") return value.toFixed(2);
  if (DP1_KINDS.has(kind)) return value.toFixed(1);
  return fmtNum(value);
}

const MIN_MEASURED_WIDTH = 320;
const FALLBACK_WIDTH = 720;

/** Hook: measured content-box width of a container (ResizeObserver), min 320. Charts render with viewBox width = measured px so text never scales down. */
export function useElementWidth<T extends HTMLElement>(): [RefObject<T | null>, number] {
  const ref = useRef<T | null>(null);
  const [width, setWidth] = useState(0);
  const observed = useRef<{ el: T; ro: ResizeObserver | null } | null>(null);

  // Runs after every commit so the observer follows the ref even when the
  // measured element mounts later (e.g. after an empty state).
  useLayoutEffect(() => {
    const el = ref.current;
    if (observed.current?.el === el) return;
    observed.current?.ro?.disconnect();
    observed.current = null;
    if (!el) return;
    const apply = (w: number) => {
      if (!Number.isFinite(w) || w <= 0) return;
      setWidth((prev) => (Math.abs(prev - w) < 0.5 ? prev : w));
    };
    const cs = window.getComputedStyle(el);
    const pad = (parseFloat(cs.paddingLeft) || 0) + (parseFloat(cs.paddingRight) || 0);
    apply(el.clientWidth - pad);
    let ro: ResizeObserver | null = null;
    if (typeof ResizeObserver !== "undefined") {
      ro = new ResizeObserver((entries) => {
        for (const entry of entries) apply(entry.contentRect.width);
      });
      ro.observe(el);
    }
    observed.current = { el, ro };
  });

  useEffect(
    () => () => {
      observed.current?.ro?.disconnect();
      observed.current = null;
    },
    []
  );

  const w = width > 0 ? width : FALLBACK_WIDTH;
  return [ref, Math.max(MIN_MEASURED_WIDTH, Math.floor(w))];
}

function fmtAxisDate(ms: number, withYear: boolean): string {
  return new Date(ms).toLocaleDateString(
    undefined,
    withYear ? { month: "short", day: "numeric", year: "numeric" } : { month: "short", day: "numeric" }
  );
}

function fmtDateTime(iso: string): string {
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

function fmtDate(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

function toMs(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const t = new Date(iso).getTime();
  return Number.isNaN(t) ? null : t;
}

function capitalize(s: string): string {
  return s.length > 0 ? s[0].toUpperCase() + s.slice(1).replace(/_/g, " ") : s;
}

/** Canonical UCUM → clinician display. Dimensionless pseudo-units render as "". */
export function displayUnit(unit: string | null | undefined): string {
  if (!unit) return "";
  switch (unit) {
    case "1":
    case "{INR}":
    case "{ratio}":
    case "{index}":
      return "";
    case "/min":
    case "{beats}/min":
      return "bpm";
    case "Cel":
      return "°C";
    case "[degF]":
      return "°F";
    case "mm[Hg]":
      return "mmHg";
    case "10*3/uL":
      return "×10³/µL";
    case "mL/min/1.73m2":
      return "mL/min/1.73 m²";
    case "umol/L":
      return "µmol/L";
    default:
      return unit;
  }
}

const unitLabel = displayUnit;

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
  return s.length > n ? `${s.slice(0, Math.max(1, n - 1))}…` : s;
}

function sortedPoints(trend: CompiledLabTrend): { p: LabPoint; ms: number }[] {
  return trend.points
    .map((p) => ({ p, ms: toMs(p.effective_time) }))
    .filter((e): e is { p: LabPoint; ms: number } => e.ms !== null && Number.isFinite(e.p.value))
    .sort((a, b) => a.ms - b.ms);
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
  compact?: boolean; // default false (lane 88px; compact 60px)
  audience?: "clinician" | "patient"; // default "clinician"
  title?: string; // default "Longitudinal labs & vitals"
  activeCiteRef?: string | null; // point whose citationFor(...) === activeCiteRef gets .is-active ring
}

interface TooltipState {
  x: number;
  y: number;
  label: string;
  value: string;
  unit?: string;
  critical?: boolean;
  meta: string[];
  flag?: string;
  citeRef?: string;
}

const LCC_GUTTER_R = 12;
const LCC_TOP_PAD = 4;
const LCC_MED_LANE_H = 28;
const LCC_AXIS_H = 24;

function laneSortKey(t: CompiledLabTrend): [number, number, string] {
  const spec = analyteSpecFor(t.kind, t.display);
  const lensRank = spec.lens ? (LENS_RANK[spec.lens] ?? 4) : 4;
  const idx = SPEC_ORDER.indexOf(t.kind);
  return [lensRank, idx === -1 ? 999 : idx, t.display];
}

function TrustKey() {
  const item = (glyph: ReactNode, label: string) => (
    <span className="lcc-key-item" key={label}>
      <svg viewBox="0 0 12 12" aria-hidden="true">
        {glyph}
      </svg>
      {label}
    </span>
  );
  return (
    <div className="lcc-key" aria-label="Data source key">
      {item(<PointGlyph tier="clinician_verified_ehr" x={6} y={6} r={3.5} className="lcc-pt" />, "Verified EHR")}
      {item(<PointGlyph tier="patient_device_structured" x={6} y={6} r={3.5} className="lcc-pt" />, "Patient device")}
      {item(<PointGlyph tier="patient_self_reported" x={6} y={6} r={3.5} className="lcc-pt" />, "Self-reported")}
      {item(<PointGlyph tier="external_agent_logged" x={6} y={6} r={3.5} className="lcc-pt" />, "External agent")}
      {item(<rect x={0} y={2} width={12} height={8} className="lcc-ref-band" />, "Reference range")}
    </div>
  );
}

function refCaption(spec: AnalyteSpec): string | null {
  if (spec.refLow !== null && spec.refHigh !== null) return `ref ${fmtNum(spec.refLow)}–${fmtNum(spec.refHigh)}`;
  if (spec.refLow !== null) return `ref ≥ ${fmtNum(spec.refLow)}`;
  if (spec.refHigh !== null) return `ref ≤ ${fmtNum(spec.refHigh)}`;
  return null;
}

export function LongitudinalClinicalChart({
  chart,
  onCiteClick,
  lens,
  onLensChange,
  showMedicationEvents = true,
  compact = false,
  audience = "clinician",
  title = "Longitudinal labs & vitals",
  activeCiteRef = null,
}: LongitudinalClinicalChartProps) {
  const [wrapRef, W] = useElementWidth<HTMLDivElement>();
  const [innerLens, setInnerLens] = useState<OrganLens>("all");
  const [tooltip, setTooltip] = useState<TooltipState | null>(null);
  const [medGuideX, setMedGuideX] = useState<number | null>(null);
  const [crossX, setCrossX] = useState<number | null>(null);
  const [crossMs, setCrossMs] = useState<number | null>(null);
  const activeLens: OrganLens = lens ?? innerLens;

  const hideTip = () => {
    setTooltip(null);
    setMedGuideX(null);
    setCrossX(null);
    setCrossMs(null);
  };

  const selectLens = (l: OrganLens) => {
    if (lens === undefined) setInnerLens(l);
    onLensChange?.(l);
    hideTip();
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
  const rootClass = `card lcc${compact ? " lcc-compact" : ""}`;

  const header = (
    <header className="lcc-header">
      <div className="lcc-titles">
        <span className="eyebrow">{audience === "patient" ? "Your records" : "Trends"}</span>
        <h3 className="section-title">{title}</h3>
      </div>
      <div className="seg seg-sm" role="group" aria-label="Organ-system lens">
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
  );

  if (chart.lab_trends.length === 0) {
    return (
      <section className={rootClass}>
        {header}
        <p className="lcc-empty">No lab or vital trends in this snapshot.</p>
      </section>
    );
  }

  if (lanes.length === 0) {
    return (
      <section className={rootClass}>
        {header}
        <TrustKey />
        <p className="lcc-empty">No {lensLabel} analytes in this snapshot.</p>
      </section>
    );
  }

  // ---- geometry (measured width; text stays at true pixel size) -----------
  const gutterL = W < 560 ? 96 : 132;
  const laneH = compact ? 60 : 88;
  const medH = showMedicationEvents && medEvents.length > 0 ? LCC_MED_LANE_H : 0;
  const lanesTop = LCC_TOP_PAD + medH;
  const lanesBottom = lanesTop + lanes.length * laneH;
  const H = lanesBottom + LCC_AXIS_H;
  const plotL = gutterL;
  const plotR = W - LCC_GUTTER_R;
  const medCy = LCC_TOP_PAD + LCC_MED_LANE_H / 2;

  const allTimes: number[] = [];
  for (const t of lanes)
    for (const p of t.points) {
      const ms = toMs(p.effective_time);
      if (ms !== null) allTimes.push(ms);
    }
  for (const e of medEvents) allTimes.push(e.t);
  const asOfMs = toMs(chart.as_of);
  if (asOfMs !== null) allTimes.push(asOfMs);
  const domain = buildTimeDomain(allTimes);
  const xOf = (ms: number) => plotL + ((ms - domain.t0) / (domain.t1 - domain.t0)) * (plotR - plotL);
  const ticks = timeTicks(domain);

  const showTip = (t: TooltipState) => setTooltip(t);
  const showLabPointTip = (t: TooltipState, x: number, ms: number) => {
    setTooltip(t);
    setCrossX(x);
    setCrossMs(ms);
  };
  const onPointKey = (ev: KeyboardEvent, open: () => void) => {
    if (ev.key === "Escape") {
      hideTip();
      return;
    }
    activateOnKey(ev, open);
  };

  const thresholdText = (spec: AnalyteSpec) => {
    if (audience === "patient") return "clinician safety threshold";
    if (!spec.critical) return "";
    return `critical ${spec.critical.direction === "below" ? "<" : ">"} ${fmtNum(spec.critical.value)}`;
  };

  const crossLabel = crossX !== null && crossMs !== null ? fmtAxisDate(crossMs, true) : "";
  const crossPillW = crossLabel ? crossLabel.length * 6.4 + 12 : 0;
  const crossPillX =
    crossX !== null ? Math.min(Math.max(crossX - crossPillW / 2, plotL), Math.max(plotL, plotR - crossPillW)) : 0;

  let tipNode: ReactNode = null;
  if (tooltip) {
    const below = tooltip.y < 170;
    const left = Math.min(Math.max(tooltip.x, 110), Math.max(110, W - 110));
    tipNode = (
      <div className={`lcc-tooltip${below ? " is-below" : ""}`} role="tooltip" style={{ left, top: tooltip.y }}>
        <div className="lcc-tt-label">{tooltip.label}</div>
        <div className={`lcc-tt-value${tooltip.critical ? " is-critical" : ""}`}>
          {tooltip.value}
          {tooltip.unit ? <span className="lcc-tt-unit"> {tooltip.unit}</span> : null}
        </div>
        {tooltip.meta.map((m, i) => (
          <div key={i} className="lcc-tt-meta">
            {m}
          </div>
        ))}
        {tooltip.flag && <div className="lcc-tt-flag">{tooltip.flag}</div>}
        {tooltip.citeRef && <div className="lcc-tt-ref">{tooltip.citeRef}</div>}
        {tooltip.citeRef && <div className="lcc-tt-cta">Inspect FHIR source →</div>}
      </div>
    );
  }

  return (
    <section className={rootClass}>
      {header}
      <TrustKey />
      <div className="lcc-wrap" ref={wrapRef} onMouseLeave={hideTip}>
        <svg
          className="lcc-svg"
          viewBox={`0 0 ${W} ${H}`}
          width={W}
          height={H}
          role="group"
          aria-label={`${title}: ${lanes.length} analyte lane(s)${medH > 0 ? `, ${medEvents.length} medication event(s)` : ""}`}
        >
          {/* vertical date gridlines */}
          {ticks.map((t, i) => (
            <line key={`g${i}`} x1={xOf(t)} x2={xOf(t)} y1={lanesTop} y2={lanesBottom} className="lcc-grid-line" />
          ))}

          {/* lab point hover / focus crosshair */}
          {crossX !== null && crossMs !== null && (
            <g className="lcc-crosshair" aria-hidden="true">
              <line x1={crossX} x2={crossX} y1={lanesTop} y2={lanesBottom} className="lcc-crosshair-line" />
              <rect x={crossPillX} y={lanesBottom + 3} width={crossPillW} height={16} rx={3} className="lcc-crosshair-pill" />
              <text
                x={crossPillX + crossPillW / 2}
                y={lanesBottom + 15}
                textAnchor="middle"
                className="lcc-crosshair-date"
              >
                {crossLabel}
              </text>
            </g>
          )}

          {/* single med hover guide (no full-height dashed med lines) */}
          {medGuideX !== null && (
            <line
              className="lcc-med-guide"
              x1={medGuideX}
              x2={medGuideX}
              y1={medCy + 6}
              y2={lanesBottom}
            />
          )}

          {/* lanes */}
          {lanes.map((trend, li) => {
            const spec = analyteSpecFor(trend.kind, trend.display);
            const top = lanesTop + li * laneH;
            const bottom = top + laneH;
            const innerTop = top + 10;
            const innerBottom = bottom - 8;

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
            const refText = refCaption(spec);

            const pts = sortedPoints(trend);
            const latest = trend.latest_verified ?? trend.latest_any ?? null;
            const latestCrit = latest ? breachesCritical(spec, latest.value) : false;
            const latestWatch = latest ? !latestCrit && outsideRef(spec, latest.value) : false;
            const critY = spec.critical ? yOf(spec.critical.value) : null;
            const latestUnit = latest ? displayUnit(latest.unit) : "";
            const showUnit = latestUnit !== "" && (gutterL >= 132 || latestUnit.length <= 6);

            let threshPlacement: { x: number; y: number; anchor: "start" | "middle" | "end"; text: string } | null =
              null;
            if (spec.critical && critY !== null && critY >= top && critY <= bottom) {
              const tText = thresholdText(spec);
              const w = tText.length * 5.9 + 4;
              const h = 11;
              const obstacles: [number, number, number, number][] = pts.map((e) => {
                const px = xOf(e.ms);
                const py = yOf(e.p.value);
                return [px - 6, py - 6, px + 6, py + 6];
              });
              if (band && band.h >= 14 && refText) {
                obstacles.push([plotL + 2, band.y + 1, plotL + 4 + refText.length * 5.6, band.y + 13]);
              }
              const candidates: { anchor: "start" | "middle" | "end"; x: number; baseline: number }[] = [
                { anchor: "end", x: plotR - 4, baseline: critY - 4 },
                { anchor: "end", x: plotR - 4, baseline: critY + 12 },
                { anchor: "start", x: plotL + 4, baseline: critY - 4 },
                { anchor: "start", x: plotL + 4, baseline: critY + 12 },
                { anchor: "middle", x: (plotL + plotR) / 2, baseline: critY - 4 },
              ];
              const boxFor = (c: {
                anchor: "start" | "middle" | "end";
                x: number;
                baseline: number;
              }): [number, number, number, number] => {
                const y0 = c.baseline - h + 2;
                const y1 = c.baseline + 2;
                if (c.anchor === "end") return [c.x - w, y0, c.x, y1];
                if (c.anchor === "start") return [c.x, y0, c.x + w, y1];
                return [c.x - w / 2, y0, c.x + w / 2, y1];
              };
              const chosen =
                candidates.find((c) => {
                  const [x0, y0, x1, y1] = boxFor(c);
                  if (y0 < top + 1 || y1 > bottom - 1) return false;
                  if (x0 < plotL || x1 > plotR) return false;
                  return !obstacles.some(([ox0, oy0, ox1, oy1]) => x0 < ox1 && x1 > ox0 && y0 < oy1 && y1 > oy0);
                }) ?? candidates[0];
              threshPlacement = { x: chosen.x, y: chosen.baseline, anchor: chosen.anchor, text: tText };
            }

            return (
              <g key={`${trend.loinc}-${trend.kind}`} className="lcc-lane">
                {band && band.h > 0 && (
                  <rect x={plotL} y={band.y} width={plotR - plotL} height={band.h} className="lcc-ref-band" />
                )}
                {band && band.h >= 14 && refText && (
                  <text x={plotL + 4} y={band.y + 11} className="lcc-ref-label">
                    {refText}
                  </text>
                )}
                {threshPlacement && critY !== null && (
                  <g>
                    <line x1={plotL} x2={plotR} y1={critY} y2={critY} className="lcc-threshold" />
                    <text
                      x={threshPlacement.x}
                      y={threshPlacement.y}
                      textAnchor={threshPlacement.anchor}
                      className="lcc-threshold-label"
                    >
                      {threshPlacement.text}
                    </text>
                  </g>
                )}

                {/* gutter: label / latest value / verification */}
                <text x={0} y={top + 18} className="lcc-lane-label">
                  {spec.shortLabel}
                  <title>{spec.label}</title>
                </text>
                <text
                  x={0}
                  y={top + 39}
                  className={`lcc-lane-value${latestCrit ? " is-critical" : latestWatch ? " is-watch" : ""}`}
                >
                  {latest ? formatClinicalValue(spec.kind, latest.value) : "—"}
                  {latest && showUnit && (
                    <tspan className="lcc-lane-unit" dx={4}>
                      {latestUnit}
                    </tspan>
                  )}
                </text>
                {!compact && latest && (
                  <text
                    x={0}
                    y={top + 56}
                    className={`lcc-lane-sub${trend.latest_verified ? "" : " is-unverified"}`}
                  >
                    {trend.latest_verified ? "verified" : "unverified"}
                  </text>
                )}

                {li < lanes.length - 1 && (
                  <line x1={0} x2={plotR} y1={bottom} y2={bottom} className="lcc-lane-rule" />
                )}

                {pts.length >= 2 && (
                  <polyline
                    className="lcc-series"
                    points={pts.map((e) => `${xOf(e.ms)},${yOf(e.p.value)}`).join(" ")}
                  />
                )}

                {pts.map((e, pi) => {
                  const x = xOf(e.ms);
                  const y = yOf(e.p.value);
                  const crit = breachesCritical(spec, e.p.value);
                  const watch = !crit && outsideRef(spec, e.p.value);
                  const cite = citationFor(e.p.provenance);
                  const converted = e.p.raw_unit !== e.p.unit || e.p.raw_value !== e.p.value;
                  const valueText = formatClinicalValue(spec.kind, e.p.value);
                  const unit = displayUnit(e.p.unit);
                  const rawUnitDisp = displayUnit(e.p.raw_unit);
                  const aria = `${spec.label} ${valueText}${unit ? ` ${unit}` : ""} on ${fmtDate(
                    e.p.effective_time
                  )}, ${trustTierLabel(e.p.trust_tier)}${
                    crit ? ", beyond safety threshold" : watch ? ", outside reference range" : ""
                  }. Open FHIR provenance ${cite}`;
                  const tip: TooltipState = {
                    x,
                    y,
                    label: spec.label,
                    value: valueText,
                    unit,
                    critical: crit,
                    meta: [
                      `${fmtDateTime(e.p.effective_time)} · ${trustTierLabel(e.p.trust_tier)}`,
                      `Source: ${e.p.provenance.source_system}${
                        converted
                          ? ` · (from ${fmtNum(e.p.raw_value)}${rawUnitDisp ? ` ${rawUnitDisp}` : ""})`
                          : ""
                      }`,
                    ],
                    flag: crit
                      ? audience === "patient"
                        ? "Beyond clinician safety threshold"
                        : `Beyond critical threshold (${spec.critical?.label ?? ""})`
                      : undefined,
                    citeRef: cite,
                  };
                  const open = () => onCiteClick(cite);
                  const isActive = activeCiteRef !== null && activeCiteRef === cite;
                  return (
                    <g
                      key={`${cite}-${pi}`}
                      role="button"
                      tabIndex={0}
                      aria-label={aria}
                      aria-current={isActive ? "true" : undefined}
                      className={`lcc-pt-group${isActive ? " is-active" : ""}`}
                      onMouseEnter={() => showLabPointTip(tip, x, e.ms)}
                      onFocus={() => showLabPointTip(tip, x, e.ms)}
                      onBlur={hideTip}
                      onClick={open}
                      onKeyDown={(ev) => onPointKey(ev, open)}
                    >
                      <circle cx={x} cy={y} r={10} className="lcc-pt-hit" />
                      <PointGlyph
                        tier={e.p.trust_tier}
                        x={x}
                        y={y}
                        r={3.5}
                        className={`lcc-pt${crit ? " lcc-pt-critical" : watch ? " lcc-pt-watch" : ""}`}
                      />
                    </g>
                  );
                })}
              </g>
            );
          })}

          {/* as_of marker */}
          {asOfMs !== null && (
            <line x1={xOf(asOfMs)} x2={xOf(asOfMs)} y1={LCC_TOP_PAD} y2={lanesBottom} className="lcc-asof">
              <title>{`Snapshot as of ${fmtDateTime(chart.as_of)}`}</title>
            </line>
          )}

          {/* MEDS lane: markers only */}
          {medH > 0 && (
            <g className="lcc-meds">
              <text x={0} y={LCC_TOP_PAD + 18} className="lcc-lane-label">
                Meds
              </text>
              <line x1={0} x2={plotR} y1={lanesTop} y2={lanesTop} className="lcc-lane-rule" />
              {medEvents.map((ev, i) => {
                const x = xOf(ev.t);
                const prov = ev.med.provenances[0];
                const cite = citationFor(prov);
                const iso = medEventIso(ev.med) ?? "";
                const tip: TooltipState = {
                  x,
                  y: medCy,
                  label: ev.stopped ? "Medication stopped" : "Medication start",
                  value: ev.med.medication_name,
                  meta: [
                    `${capitalize(ev.med.status)} · ${trustTierLabel(ev.med.primary_trust_tier)}`,
                    ...(ev.med.sig_text ? [ev.med.sig_text] : []),
                    `Recorded ${fmtDate(iso)}`,
                  ],
                  citeRef: cite,
                };
                const open = () => onCiteClick(cite);
                const enter = () => {
                  showTip(tip);
                  setMedGuideX(x);
                };
                const isActive = activeCiteRef !== null && activeCiteRef === cite;
                return (
                  <g
                    key={`${cite}-${i}`}
                    role="button"
                    tabIndex={0}
                    aria-label={`${ev.med.medication_name}, ${ev.med.status}, recorded ${fmtDate(
                      iso
                    )}. Open FHIR provenance ${cite}`}
                    aria-current={isActive ? "true" : undefined}
                    className={`lcc-pt-group lcc-med-group${isActive ? " is-active" : ""}`}
                    onMouseEnter={enter}
                    onMouseLeave={() => setMedGuideX(null)}
                    onFocus={enter}
                    onBlur={hideTip}
                    onClick={open}
                    onKeyDown={(e) => onPointKey(e, open)}
                  >
                    <circle cx={x} cy={medCy} r={9} className="lcc-pt-hit" />
                    {ev.stopped ? (
                      <rect x={x - 3.5} y={medCy - 3.5} width={7} height={7} className="lcc-med-stop" />
                    ) : (
                      <polygon
                        points={`${x},${medCy - 4.5} ${x + 4},${medCy + 2.5} ${x - 4},${medCy + 2.5}`}
                        className="lcc-med-start"
                      />
                    )}
                  </g>
                );
              })}
            </g>
          )}

          {/* date axis */}
          <line x1={plotL} x2={plotR} y1={lanesBottom} y2={lanesBottom} className="lcc-axis-line" />
          {ticks.map((t, i) => {
            const muted = crossX !== null && Math.abs(xOf(t) - crossX) < crossPillW;
            return (
              <text
                key={`t${i}`}
                x={xOf(t)}
                y={lanesBottom + 16}
                textAnchor={i === 0 ? "start" : i === ticks.length - 1 ? "end" : "middle"}
                className={`lcc-axis-text${muted ? " is-muted" : ""}`}
              >
                {fmtAxisDate(t, i === 0)}
              </text>
            );
          })}
        </svg>
        {tipNode}
      </div>
    </section>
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

const KPI_STATE_LABEL: Record<KpiStatus, string> = {
  ok: "",
  watch: "Watch",
  critical: "Critical",
  unknown: "Unknown",
};

const KERNEL_VERDICT: Record<SafetySeverity, string> = {
  block: "Block",
  warn: "Warn",
  indeterminate: "Indeterminate",
  info: "Info",
  pass: "Pass",
};

function KpiSpark({ chart, kind }: { chart: CompiledChart; kind: string }) {
  const trend = chart.lab_trends.find((t) => t.kind === kind);
  if (!trend) return null;
  const pts = sortedPoints(trend);
  if (pts.length < 2) return null;
  const spec = analyteSpecFor(kind);
  const vals = pts.map((e) => e.p.value);
  let lo = Math.min(...vals);
  let hi = Math.max(...vals);
  if (hi - lo === 0) {
    lo -= 1;
    hi += 1;
  } else {
    const pad = (hi - lo) * 0.1;
    lo -= pad;
    hi += pad;
  }
  const t0 = pts[0].ms;
  const span = pts[pts.length - 1].ms - t0 || 1;
  const xOf = (ms: number) => 2 + ((ms - t0) / span) * 116;
  const yOf = (v: number) => 18 - ((v - lo) / (hi - lo)) * 16;
  const clamp = (y: number) => Math.min(20, Math.max(0, y));
  let band: { y: number; h: number } | null = null;
  if (spec.refLow !== null || spec.refHigh !== null) {
    const yTop = spec.refHigh !== null ? clamp(yOf(spec.refHigh)) : 0;
    const yBot = spec.refLow !== null ? clamp(yOf(spec.refLow)) : 20;
    if (yBot - yTop > 0) band = { y: yTop, h: yBot - yTop };
  }
  const last = pts[pts.length - 1];
  const ex = xOf(last.ms);
  const ey = yOf(last.p.value);
  return (
    <svg className="kpi-spark" viewBox="0 0 120 20" preserveAspectRatio="none" aria-hidden="true">
      {band && <rect className="kpi-spark-ref" x={0} y={band.y} width={120} height={band.h} />}
      <polyline className="kpi-spark-line" points={pts.map((e) => `${xOf(e.ms)},${yOf(e.p.value)}`).join(" ")} />
      <line className="kpi-spark-end" x1={ex} y1={ey} x2={ex} y2={ey} />
    </svg>
  );
}

function SubMetric({ m, label }: { m: MetricEval; label?: string }) {
  const spec = analyteSpecFor(m.kind);
  const unit = m.point ? unitLabel(m.point.unit) : "";
  return (
    <span className="kpi-sub-item">
      {label ?? spec.shortLabel} <b>{m.point ? formatClinicalValue(m.kind, m.point.value) : "—"}</b>
      {m.point && unit ? ` ${unit}` : ""}
      {m.point && m.unverified && <span className="kpi-sub-unv"> unverified</span>}
    </span>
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
  const egfrValue = banner.verified_egfr ?? (egfr.point ? egfr.point.value : null);
  const egfrUnverified =
    (banner.verified_egfr === null || banner.verified_egfr === undefined) && egfr.unverified;
  const scrValue = banner.verified_scr_mg_dl ?? (scr.point ? scr.point.value : null);
  const scrUnverified =
    (banner.verified_scr_mg_dl === null || banner.verified_scr_mg_dl === undefined) && scr.unverified;
  const crcl = banner.verified_crcl ?? null;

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

  // Safety kernel (NOT a 5th cell)
  const findings = safetyReport?.findings ?? [];
  const nBlock = findings.filter((f) => f.severity === "block").length;
  const nInd = findings.filter((f) => f.severity === "indeterminate").length;
  const nWarn = findings.filter((f) => f.severity === "warn").length;
  let hazardStatus: KpiStatus = "unknown";
  if (safetyReport) {
    const s = safetyReport.overall_severity;
    hazardStatus = s === "block" ? "critical" : s === "warn" ? "watch" : s === "indeterminate" ? "unknown" : "ok";
  }
  const countParts: string[] = [];
  if (nBlock > 0) countParts.push(`${nBlock} block`);
  if (nInd > 0) countParts.push(`${nInd} indeterminate`);
  if (nWarn > 0) countParts.push(`${nWarn} warn`);
  const counts = !safetyReport
    ? "Kernel has not evaluated this snapshot"
    : countParts.length > 0
    ? countParts.join(" · ")
    : findings.length > 0
    ? `${findings.length} informational`
    : "No findings";

  const cell = (
    id: OrganLens,
    label: string,
    fullLabel: string,
    status: KpiStatus,
    figure: { name: string; kind: string; value: number | null; unit: string; unverified: boolean },
    sub: ReactNode,
    sparkKind: string
  ) => {
    const active = activeLens === id;
    return (
      <button
        key={id}
        type="button"
        className={`kpi-cell kpi-${status}${active ? " is-active" : ""}`}
        aria-pressed={active}
        onClick={() => onFocusLens(id)}
        title={`Focus ${fullLabel} lens`}
      >
        <span className="kpi-head">
          <span className="kpi-dot" aria-hidden="true" />
          <span className="kpi-label">{label}</span>
          {status !== "ok" && <span className="kpi-state">{KPI_STATE_LABEL[status]}</span>}
        </span>
        <span className="kpi-figure">
          <span className="kpi-name">{figure.name}</span>
          <span className="kpi-num">
            {figure.value !== null ? formatClinicalValue(figure.kind, figure.value) : "—"}
          </span>
          {figure.value !== null && figure.unit && <span className="kpi-unit">{figure.unit}</span>}
          {figure.value !== null && figure.unverified && <span className="unverified-tag">Unverified</span>}
        </span>
        <span className="kpi-sub">{sub}</span>
        <KpiSpark chart={chart} kind={sparkKind} />
      </button>
    );
  };

  const primary = (name: string, m: MetricEval) => ({
    name,
    kind: m.kind,
    value: m.point ? m.point.value : null,
    unit: m.point ? unitLabel(m.point.unit) : "",
    unverified: m.unverified,
  });

  return (
    <div className="kpi" role="group" aria-label="Organ-system KPIs">
      <div className="kpi-bar">
        {cell(
          "renal",
          "Renal",
          "Renal",
          renalStatus,
          { name: "eGFR", kind: "egfr", value: egfrValue, unit: displayUnit("mL/min/1.73m2"), unverified: egfrUnverified },
          <>
            <span className="kpi-sub-item">
              SCr <b>{scrValue !== null ? formatClinicalValue("creatinine", scrValue) : "—"}</b>
              {scrValue !== null ? ` ${displayUnit("mg/dL")}` : ""}
              {scrValue !== null && scrUnverified && <span className="kpi-sub-unv"> unverified</span>}
            </span>
            {" · "}
            <span className="kpi-sub-item">
              CrCl <b>{crcl !== null ? formatClinicalValue("crcl", crcl) : "—"}</b>
              {crcl !== null ? ` ${displayUnit("mL/min")}` : ""}
            </span>
          </>,
          "egfr"
        )}
        {cell(
          "anticoag_heme",
          "Heme · Coag",
          "Anticoag / Heme",
          heme,
          primary("INR", inr),
          <SubMetric m={plt} />,
          "inr"
        )}
        {cell("metabolic", "Metabolic", "Metabolic / Hepatic", metab, primary("A1c", a1c), <SubMetric m={glu} />, "hba1c")}
        {cell(
          "electrolytes_vitals",
          "Lytes · BP",
          "Electrolytes / Vitals",
          lytes,
          primary("K+", k),
          <>
            <SubMetric m={na} />
            {" · "}
            <SubMetric m={sbp} />
          </>,
          "potassium"
        )}
      </div>
      <button
        type="button"
        className={`kpi-kernel kpi-${hazardStatus}`}
        onClick={() => onFocusHazards?.()}
        title="Jump to deterministic safety findings"
      >
        <span className="kpi-dot" aria-hidden="true" />
        <span className="kpi-kernel-label">Safety kernel</span>
        <span className="kpi-kernel-verdict">
          {safetyReport ? KERNEL_VERDICT[safetyReport.overall_severity] : "Not evaluated"}
        </span>
        <span className="kpi-kernel-counts">{counts}</span>
        <span className="kpi-kernel-cta">Review findings →</span>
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
  activeCiteRef?: string | null;
}

const MTS_ROW_H = 28;
const MTS_AXIS_H = 24;
const MTS_GUTTER_R = 12;

export function MedicationTimelineStrip({ chart, onCiteClick, activeCiteRef = null }: MedicationTimelineStripProps) {
  const [wrapRef, W] = useElementWidth<HTMLDivElement>();
  const rows = [
    ...chart.active_medications.map((m) => ({ med: m, stopped: false })),
    ...chart.stopped_medications.map((m) => ({ med: m, stopped: true })),
  ].map((r) => ({ ...r, t: medEventTime(r.med), iso: medEventIso(r.med) }));

  if (rows.length === 0) {
    return (
      <div className="mts" ref={wrapRef}>
        <p className="lcc-empty">No medications recorded in this snapshot.</p>
      </div>
    );
  }

  const labelW = Math.min(220, W * 0.32);
  const plotL = labelW;
  const plotR = W - MTS_GUTTER_R;
  const asOfMs = toMs(chart.as_of);
  const times = rows.map((r) => r.t).filter((t): t is number => t !== null);
  if (asOfMs !== null) times.push(asOfMs);
  const domain = buildTimeDomain(times);
  const xOf = (ms: number) => plotL + ((ms - domain.t0) / (domain.t1 - domain.t0)) * (plotR - plotL);
  const axisY = rows.length * MTS_ROW_H;
  const H = axisY + MTS_AXIS_H;
  const ticks = timeTicks(domain);
  const asOfX = asOfMs !== null ? xOf(asOfMs) : plotR;
  const maxChars = Math.max(8, Math.floor((labelW - 16) / 6.8));

  return (
    <div className="mts" ref={wrapRef}>
      <svg
        className="mts-svg"
        viewBox={`0 0 ${W} ${H}`}
        width={W}
        height={H}
        role="group"
        aria-label={`Medication timeline: ${chart.active_medications.length} active, ${chart.stopped_medications.length} stopped`}
      >
        {ticks.map((t, i) => (
          <line key={`g${i}`} x1={xOf(t)} x2={xOf(t)} y1={0} y2={axisY} className="lcc-grid-line" />
        ))}
        {rows.map((r, i) => {
          const top = i * MTS_ROW_H;
          const cy = top + MTS_ROW_H / 2;
          const prov = r.med.provenances[0];
          const cite = prov ? citationFor(prov) : null;
          const clickable = Boolean(onCiteClick && cite);
          const isActive = cite !== null && activeCiteRef !== null && activeCiteRef === cite;
          const open = () => {
            if (cite) onCiteClick?.(cite);
          };
          const x = r.t !== null ? xOf(r.t) : null;
          const tip = `${r.med.medication_name} — ${r.med.status}${r.med.sig_text ? ` — ${r.med.sig_text}` : ""}${
            r.iso ? ` — recorded ${fmtDate(r.iso)}` : ""
          } — ${trustTierLabel(r.med.primary_trust_tier)}${cite ? ` — ${cite}` : ""}`;
          const nameChars = r.stopped ? Math.max(6, maxChars - 10) : maxChars;
          return (
            <g
              key={`${cite ?? r.med.medication_name}-${i}`}
              className={`mts-row${clickable ? " is-clickable" : ""}${isActive ? " is-active" : ""}`}
              role={clickable ? "button" : undefined}
              tabIndex={clickable ? 0 : undefined}
              aria-label={clickable ? `${tip}. Open FHIR provenance` : tip}
              aria-current={isActive ? "true" : undefined}
              onClick={clickable ? open : undefined}
              onKeyDown={clickable ? (e) => activateOnKey(e, open) : undefined}
            >
              <title>{tip}</title>
              <rect x={0} y={top} width={W} height={MTS_ROW_H} className="mts-row-bg" />
              {i < rows.length - 1 && (
                <line x1={0} x2={W} y1={top + MTS_ROW_H} y2={top + MTS_ROW_H} className="mts-row-rule" />
              )}
              <text x={8} y={cy + 4} className={`mts-label${r.stopped ? " is-stopped" : ""}`}>
                {truncate(r.med.medication_name, nameChars)}
                {r.stopped && <tspan> · stopped</tspan>}
              </text>
              {x !== null && !r.stopped && (
                <>
                  <rect
                    x={x}
                    y={cy - 3}
                    width={Math.max(2, asOfX - x)}
                    height={6}
                    rx={2}
                    className="mts-bar"
                  />
                  <circle cx={x} cy={cy} r={3.5} className="mts-start" />
                </>
              )}
              {x !== null && r.stopped && (
                <rect x={x - 3.5} y={cy - 3.5} width={7} height={7} className="mts-stop" />
              )}
              {x === null && (
                <text x={plotL + 4} y={cy + 4} className="mts-nodate">
                  no recorded date
                </text>
              )}
            </g>
          );
        })}
        <line x1={plotL} x2={plotR} y1={axisY} y2={axisY} className="lcc-axis-line" />
        {ticks.map((t, i) => (
          <text
            key={`t${i}`}
            x={xOf(t)}
            y={axisY + 16}
            textAnchor={i === 0 ? "start" : i === ticks.length - 1 ? "end" : "middle"}
            className="lcc-axis-text"
          >
            {fmtAxisDate(t, i === 0)}
          </text>
        ))}
      </svg>
    </div>
  );
}
