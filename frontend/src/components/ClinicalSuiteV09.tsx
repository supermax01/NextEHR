import "../styles/clinical.css";
import {
  useEffect,
  useMemo,
  useState,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import { ApiError } from "../api";
import {
  ClinicalScoresResponse,
  CodingPreviewResponse,
  CompiledChart,
  CompiledImmunization,
  CompiledMedication,
  CompiledServiceRequest,
  CreateServiceRequestsRequest,
  DiscontinuationHazard,
  DsiKind,
  HandoffSummaryResponse,
  Hti1DsiAttributesResponse,
  InBasketActionRequest,
  InBasketCategory,
  InBasketItem,
  InBasketListResponse,
  InBasketPriority,
  OrderSetDefinition,
  OrderSetMedCandidate,
  PatientAvs,
  PatientMessagesResponse,
  PriorAuthPacket,
  RecordImmunizationRequest,
  SendPatientMessageResponse,
  ServiceRequestOrderItemRequest,
  UpdateMedicationStatusRequest,
} from "../types";
import {
  CitedText,
  MED_STATUS_REASON_OPTIONS,
  Tone,
  extractDiscontinuationHazards,
} from "./ClinicalCards";
import { citationFor, trustTierLabel } from "./ClinicalCharts";
import { Check, Copy, Printer, RefreshCw, X } from "lucide-react";

// ---------------------------------------------------------------------------
// Internal formatting & citation helpers (zero raw HTML, zero inline hex)
// ---------------------------------------------------------------------------

const EVIDENCE_REF_RE = /^[A-Za-z]+\/[^#\s]+/;

function fmtDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? iso
    : d.toLocaleDateString(undefined, { day: "numeric", month: "short", year: "numeric" });
}

function fmtDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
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

function fmtRelativeAge(iso: string | null | undefined): string {
  if (!iso) return "";
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return "";
  const diffMin = Math.max(0, Math.floor((Date.now() - ms) / 60_000));
  if (diffMin < 1) return "just now";
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  return `${diffDay}d ago`;
}

function todayIsoDate(): string {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth() + 1).padStart(2, "0");
  const day = String(d.getDate()).padStart(2, "0");
  return `${y}-${m}-${day}`;
}

function humanizeToken(raw: string): string {
  if (!raw) return "";
  const clean = raw.replace(/[_-]+/g, " ");
  return clean[0].toUpperCase() + clean.slice(1);
}

function priorityRank(p: InBasketPriority): number {
  switch (p) {
    case "stat":
      return 3;
    case "urgent":
      return 2;
    case "routine":
      return 1;
  }
}

function priorityTone(p: string): Tone {
  if (p === "stat") return "critical";
  if (p === "urgent") return "watch";
  return "info";
}

function categoryLabel(cat: InBasketCategory): string {
  switch (cat) {
    case "lab_result":
      return "Lab result";
    case "rx_refill":
      return "Rx renewal";
    case "patient_message":
      return "Patient message";
  }
}

function SafeProse({
  text,
  onCiteClick,
}: {
  text: string;
  onCiteClick?: (citeRef: string) => void;
}) {
  if (!onCiteClick) {
    return <span>{text.replace(/\[cite:[^\]]+\]/g, "").trim()}</span>;
  }
  return <CitedText text={text} onCiteClick={onCiteClick} variant="superscript" />;
}

function EvidenceRefChips({
  refs,
  onCiteClick,
}: {
  refs: string[];
  onCiteClick?: (citeRef: string) => void;
}) {
  if (refs.length === 0) return null;
  return (
    <div className="v9-ref-row">
      {refs.map((ref, idx) =>
        onCiteClick && EVIDENCE_REF_RE.test(ref) ? (
          <button
            key={`${ref}-${idx}`}
            type="button"
            className="cite-chip"
            onClick={() => onCiteClick(ref)}
            title={`Inspect FHIR source ${ref}`}
          >
            {ref}
          </button>
        ) : (
          <span key={`${ref}-${idx}`} className="tag tag-mono">
            {ref}
          </span>
        )
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 1. InBasketView (§4.3.1)
// ---------------------------------------------------------------------------

export interface InBasketViewProps {
  data: InBasketListResponse | null;
  loading: boolean;
  error?: string | null;
  activePatientId?: string;
  onRefresh: () => void;
  onOpenPatient: (patientId: string) => void;
  onAction: (itemId: string, req: InBasketActionRequest) => Promise<void>;
  onCiteClick?: (citeRef: string) => void;
  readOnly?: boolean;
}

type InBasketFilter =
  | "all_open"
  | "stat_urgent"
  | "lab_result"
  | "rx_refill"
  | "patient_message"
  | "resolved";

const INBASKET_FILTERS: readonly { id: InBasketFilter; label: string }[] = [
  { id: "all_open", label: "All open" },
  { id: "stat_urgent", label: "Stat / Urgent" },
  { id: "lab_result", label: "Lab results" },
  { id: "rx_refill", label: "Rx refills" },
  { id: "patient_message", label: "Patient messages" },
  { id: "resolved", label: "Resolved" },
];

function buildGroundedReplySuggestion(item: InBasketItem): string {
  const citePart = item.lab_citation ? ` [cite:${item.lab_citation}]` : "";
  if (item.red_flag?.triggered) {
    return `We reviewed your message immediately. Because your symptoms triggered an urgent safety alert, please call 911 or seek emergency department care right away if symptoms are active or worsening. Our clinic team is also following up directly.`;
  }
  if (/blood pressure|bp|148/i.test(`${item.subject} ${item.body}`)) {
    return `Thank you for sharing your home blood pressure readings.${citePart} Please continue logging morning and evening cuff readings and schedule an in-clinic blood pressure and allergy documentation visit this week. Seek urgent care immediately for severe headache, chest pain, or shortness of breath.`;
  }
  return `Thank you for messaging your care team.${citePart} We have reviewed your note against your chart and documented next steps. Please let us know if symptoms change, and call 911 for any emergency concerns.`;
}

export function InBasketView({
  data,
  loading,
  error = null,
  activePatientId,
  onRefresh,
  onOpenPatient,
  onAction,
  onCiteClick,
  readOnly = false,
}: InBasketViewProps) {
  const [filter, setFilter] = useState<InBasketFilter>("all_open");
  const [scopeToPatient, setScopeToPatient] = useState(false);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [signOffNote, setSignOffNote] = useState("");
  const [replyDraft, setReplyDraft] = useState("");
  const [acting, setActing] = useState(false);
  const [actionErr, setActionErr] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const items = useMemo(() => {
    const raw = data?.items ?? [];
    const scoped =
      scopeToPatient && activePatientId ? raw.filter((it) => it.patient_id === activePatientId) : raw;
    const filtered = scoped.filter((it) => {
      if (filter === "resolved") return it.status === "resolved";
      if (it.status === "resolved") return false;
      if (filter === "stat_urgent") return it.priority === "stat" || it.priority === "urgent";
      if (filter === "lab_result") return it.category === "lab_result";
      if (filter === "rx_refill") return it.category === "rx_refill";
      if (filter === "patient_message") return it.category === "patient_message";
      return true;
    });
    return [...filtered].sort((a, b) => {
      const openA = a.status !== "resolved" ? 1 : 0;
      const openB = b.status !== "resolved" ? 1 : 0;
      if (openA !== openB) return openB - openA;
      const pr = priorityRank(b.priority) - priorityRank(a.priority);
      if (pr !== 0) return pr;
      return Date.parse(b.created_at) - Date.parse(a.created_at);
    });
  }, [data?.items, filter, scopeToPatient, activePatientId]);

  useEffect(() => {
    if (items.length === 0) {
      setSelectedId(null);
      return;
    }
    if (!selectedId || !items.some((it) => it.item_id === selectedId)) {
      setSelectedId(items[0].item_id);
    }
  }, [items, selectedId]);

  const selected = useMemo(
    () => items.find((it) => it.item_id === selectedId) ?? items[0] ?? null,
    [items, selectedId]
  );

  useEffect(() => {
    setActionErr(null);
    setActionNotice(null);
    setSignOffNote("");
    setReplyDraft("");
  }, [selected?.item_id]);

  const runAction = async (req: InBasketActionRequest, okMessage?: string) => {
    if (!selected || acting || readOnly) return;
    setActing(true);
    setActionErr(null);
    setActionNotice(null);
    try {
      await onAction(selected.item_id, req);
      if (req.action === "reply") setReplyDraft("");
      if (req.action === "resolve" || req.action === "acknowledge") setSignOffNote("");
      if (okMessage) setActionNotice(okMessage);
    } catch (e) {
      setActionErr(e instanceof Error ? e.message : String(e));
    } finally {
      setActing(false);
    }
  };

  const counts = data?.counts ?? { unread: 0, stat_unread: 0, total_open: 0 };
  const unreadStatLabNeedsNote =
    selected?.category === "lab_result" &&
    selected.priority === "stat" &&
    selected.status === "unread" &&
    signOffNote.trim().length < 4;

  return (
    <section className="card v9-scope v9-ib">
      <header className="card-header v9-head-wrap">
        <div>
          <span className="eyebrow">Clinician message center · AES-256-GCM DEK vault</span>
          <h3 className="section-title">In Basket</h3>
        </div>
        <div className="v9-toolbar">
          {counts.stat_unread > 0 && (
            <span className="status status-critical">{counts.stat_unread} stat unread</span>
          )}
          {counts.unread > 0 && <span className="status status-watch">{counts.unread} unread</span>}
          <span className="muted">{counts.total_open} open</span>
          <button type="button" className="btn btn-ghost btn-sm" disabled={loading} onClick={onRefresh}>
            <RefreshCw size={13} />
            Refresh
          </button>
        </div>
      </header>

      <div className="v9-filter-bar">
        <div className="v9-pills" role="tablist" aria-label="In Basket buckets">
          {INBASKET_FILTERS.map((f) => {
            const active = filter === f.id;
            return (
              <button
                key={f.id}
                type="button"
                role="tab"
                aria-selected={active}
                className={`pill${active ? " active" : ""}`}
                onClick={() => setFilter(f.id)}
              >
                {f.label}
              </button>
            );
          })}
        </div>
        {activePatientId && (
          <label className="v9-inline-check">
            <input
              type="checkbox"
              checked={scopeToPatient}
              onChange={(e) => setScopeToPatient(e.target.checked)}
            />
            <span>Selected patient only</span>
          </label>
        )}
      </div>

      {error && <div className="notice notice-critical">{error}</div>}

      {loading && !data ? (
        <p className="lcc-empty">Decrypting In Basket queue…</p>
      ) : items.length === 0 ? (
        <p className="lcc-empty">No In Basket items in this bucket.</p>
      ) : (
        <div className="v9-ib-split">
          <div className="v9-ib-list" role="listbox" aria-label="In Basket items">
            {items.map((it) => {
              const active = selected?.item_id === it.item_id;
              const unread = it.status === "unread";
              return (
                <button
                  key={it.item_id}
                  type="button"
                  role="option"
                  aria-selected={active}
                  className={`v9-ib-item${active ? " is-active" : ""}${unread ? " is-unread" : ""}`}
                  onClick={() => setSelectedId(it.item_id)}
                >
                  <div className="v9-ib-item-top">
                    <span className={`status status-${priorityTone(it.priority)}`}>
                      {humanizeToken(it.priority)}
                    </span>
                    <span className="tag">{categoryLabel(it.category)}</span>
                    {it.red_flag?.triggered && <span className="status status-critical">Red flag</span>}
                    <span className="v9-ib-age">{fmtRelativeAge(it.created_at)}</span>
                  </div>
                  <div className="v9-ib-subject">{it.subject}</div>
                  <div className="v9-ib-meta">
                    <span>{it.patient_name}</span>
                    <span>·</span>
                    <span>{humanizeToken(it.status)}</span>
                  </div>
                </button>
              );
            })}
          </div>

          {selected && (
            <article className="v9-ib-detail" aria-label="Selected In Basket item">
              <div className="v9-ib-context">
                <div className="v9-chip-row">
                  <strong className="v9-patient-chip">{selected.patient_name}</strong>
                  <span className={`status status-${priorityTone(selected.priority)}`}>
                    {humanizeToken(selected.priority)}
                  </span>
                  <span className="tag">{categoryLabel(selected.category)}</span>
                  <span className="tag">{humanizeToken(selected.status)}</span>
                  {selected.lexicon_version && (
                    <span className="tag tag-mono">{selected.lexicon_version}</span>
                  )}
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={() => onOpenPatient(selected.patient_id)}
                >
                  Open patient chart →
                </button>
              </div>

              <h4 className="v9-detail-title">{selected.subject}</h4>
              <div className="muted">
                Received {fmtDateTime(selected.created_at)}
                {selected.acknowledged_by ? ` · Acknowledged by ${selected.acknowledged_by}` : ""}
                {selected.resolved_by ? ` · Resolved by ${selected.resolved_by}` : ""}
              </div>

              {selected.red_flag?.triggered && (
                <div className="notice notice-critical">
                  <div className="v9-stack-xs">
                    <strong>
                      Deterministic Red-Flag Triage Escalation
                      {selected.red_flag.category ? ` (${selected.red_flag.category})` : ""}
                    </strong>
                    <span>{selected.red_flag.emergency_banner}</span>
                  </div>
                </div>
              )}

              <div className="v9-prose-box">
                <SafeProse text={selected.body} onCiteClick={onCiteClick} />
                {selected.lab_citation && (
                  <div className="v9-ref-row">
                    <span className="eyebrow">Source observation</span>
                    {onCiteClick ? (
                      <button
                        type="button"
                        className="cite-chip"
                        onClick={() => {
                          onOpenPatient(selected.patient_id);
                          onCiteClick(selected.lab_citation!);
                        }}
                      >
                        {selected.lab_citation}
                      </button>
                    ) : (
                      <span className="tag tag-mono">{selected.lab_citation}</span>
                    )}
                  </div>
                )}
              </div>

              {selected.refill_candidate && (
                <div className="v9-subcard">
                  <div className="v9-subcard-head">
                    <span className="eyebrow">Renewal candidate · two-phase Orders gate</span>
                    {selected.staged_proposal_id ? (
                      <span className="status status-info">Staged ({selected.staged_proposal_id})</span>
                    ) : (
                      <span className="tag">Unstaged</span>
                    )}
                  </div>
                  <div className="v9-med-headline">
                    <strong>{selected.refill_candidate.medication_name}</strong> —{" "}
                    <span>{selected.refill_candidate.sig}</span>
                    {selected.refill_candidate.rxnorm_code && (
                      <span className="tag tag-mono">RxNorm {selected.refill_candidate.rxnorm_code}</span>
                    )}
                  </div>
                  <p className="muted v9-no-margin">
                    Renewals never bypass clinical safety checks. Staging compiles the live patient chart and
                    evaluates renal, DDI, allergy, and PGx rules in the Orders write gate.
                  </p>
                </div>
              )}

              {selected.replies.length > 0 && (
                <div className="v9-thread">
                  <span className="eyebrow">Thread history ({selected.replies.length})</span>
                  {selected.replies.map((rep) => (
                    <div key={rep.reply_id} className="v9-reply-bubble">
                      <div className="v9-reply-head">
                        <strong>{rep.author_display}</strong>
                        <span className="tag">{humanizeToken(rep.author_kind)}</span>
                        <span className="muted">{fmtDateTime(rep.created_at)}</span>
                      </div>
                      <div className="v9-reply-body">
                        <SafeProse text={rep.body} onCiteClick={onCiteClick} />
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {actionNotice && <div className="notice notice-ok">{actionNotice}</div>}
              {actionErr && <div className="notice notice-critical">{actionErr}</div>}

              {!readOnly && selected.status !== "resolved" && (
                <div className="v9-ib-actions">
                  {selected.category === "lab_result" && (
                    <div className="v9-stack-sm">
                      <label className="field">
                        <span>
                          Clinical acknowledgment / sign-off note
                          {selected.priority === "stat" && selected.status === "unread"
                            ? " (required ≥4 chars to resolve unread Stat lab directly)"
                            : " (optional)"}
                        </span>
                        <input
                          type="text"
                          className="input input-sm"
                          maxLength={500}
                          placeholder="e.g. Reviewed K+ 5.2; holding ACEi / repeating BMP and contacting patient"
                          value={signOffNote}
                          onChange={(e) => setSignOffNote(e.target.value)}
                        />
                      </label>
                      <div className="v9-btn-row">
                        {selected.status === "unread" && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={acting}
                            onClick={() =>
                              void runAction(
                                { action: "acknowledge", note: signOffNote.trim() || null },
                                "Critical lab receipt acknowledged."
                              )
                            }
                          >
                            Acknowledge receipt
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={acting || Boolean(unreadStatLabNeedsNote)}
                          onClick={() =>
                            void runAction(
                              { action: "resolve", note: signOffNote.trim() || null },
                              "Lab result signed off and resolved."
                            )
                          }
                        >
                          Sign off &amp; resolve
                        </button>
                      </div>
                    </div>
                  )}

                  {selected.category === "rx_refill" && (
                    <div className="v9-btn-row">
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={acting}
                        onClick={() =>
                          void runAction(
                            { action: "stage_refill" },
                            "Renewal staged as pended draft order in the Orders safety gate."
                          )
                        }
                      >
                        Stage Renewal to Safety Gate
                      </button>
                      {selected.status === "unread" && (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={acting}
                          onClick={() =>
                            void runAction({ action: "acknowledge" }, "Renewal request acknowledged.")
                          }
                        >
                          Acknowledge
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn btn-ghost btn-sm"
                        disabled={acting}
                        onClick={() =>
                          void runAction(
                            { action: "resolve", note: "Reviewed in Orders gate" },
                            "Renewal item marked resolved."
                          )
                        }
                      >
                        Resolve
                      </button>
                    </div>
                  )}

                  {selected.category === "patient_message" && (
                    <div className="v9-stack-sm">
                      <div className="v9-reply-head">
                        <span className="eyebrow">Clinician reply composer · human review required</span>
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          disabled={acting}
                          onClick={() => setReplyDraft(buildGroundedReplySuggestion(selected))}
                        >
                          Draft grounded reply
                        </button>
                      </div>
                      <textarea
                        className="input"
                        rows={3}
                        maxLength={2000}
                        placeholder="Write or edit grounded reply to patient…"
                        value={replyDraft}
                        onChange={(e) => setReplyDraft(e.target.value)}
                      />
                      {replyDraft.includes("[cite:") && (
                        <div className="v9-draft-preview">
                          <span className="eyebrow">Grounded citation preview</span>
                          <div>
                            <SafeProse text={replyDraft} onCiteClick={onCiteClick} />
                          </div>
                        </div>
                      )}
                      <div className="v9-btn-row">
                        <button
                          type="button"
                          className="btn btn-primary btn-sm"
                          disabled={acting || replyDraft.trim().length < 2}
                          onClick={() =>
                            void runAction(
                              { action: "reply", reply_body: replyDraft.trim() },
                              "Encrypted reply delivered to Patient Vault."
                            )
                          }
                        >
                          Send reply
                        </button>
                        {selected.status === "unread" && (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={acting}
                            onClick={() => void runAction({ action: "acknowledge" })}
                          >
                            Acknowledge
                          </button>
                        )}
                        <button
                          type="button"
                          className="btn btn-ghost btn-sm"
                          disabled={acting}
                          onClick={() => void runAction({ action: "resolve" }, "Message marked resolved.")}
                        >
                          Mark resolved
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </article>
          )}
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------------------
// 2. MedicationReconciliationPanel (§4.3.2)
// ---------------------------------------------------------------------------

export interface MedicationReconciliationPanelProps {
  chart: CompiledChart;
  readOnly?: boolean;
  initialTarget?: { medResourceId: string; medicationName: string; action: "stopped" | "on-hold" } | null;
  onClearInitialTarget?: () => void;
  onUpdateStatus: (medResourceId: string, req: UpdateMedicationStatusRequest) => Promise<void>;
  onStageResumeProposal?: (med: CompiledMedication) => Promise<void>;
  onCiteClick: (citeRef: string) => void;
}

type ReconFilter = "all" | "verified_active" | "external_reported" | "held_stopped";

export function MedicationReconciliationPanel({
  chart,
  readOnly = false,
  initialTarget = null,
  onClearInitialTarget,
  onUpdateStatus,
  onStageResumeProposal,
  onCiteClick,
}: MedicationReconciliationPanelProps) {
  const [filter, setFilter] = useState<ReconFilter>("all");
  const [target, setTarget] = useState<{
    medResourceId: string;
    medicationName: string;
    action: "stopped" | "on-hold";
  } | null>(null);
  const [reasonCode, setReasonCode] = useState<string>(MED_STATUS_REASON_OPTIONS[0].code);
  const [reasonText, setReasonText] = useState<string>(MED_STATUS_REASON_OPTIONS[0].defaultReason);
  const [holdResumeDate, setHoldResumeDate] = useState<string>("");
  const [hazards, setHazards] = useState<DiscontinuationHazard[]>([]);
  const [ackRisk, setAckRisk] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [okMsg, setOkMsg] = useState<string | null>(null);

  const openLifecycleForm = (
    medResourceId: string,
    medicationName: string,
    action: "stopped" | "on-hold"
  ) => {
    const defOpt = action === "on-hold" ? MED_STATUS_REASON_OPTIONS[4] : MED_STATUS_REASON_OPTIONS[0];
    setTarget({ medResourceId, medicationName, action });
    setReasonCode(defOpt.code);
    setReasonText(defOpt.defaultReason);
    setHoldResumeDate("");
    setHazards([]);
    setAckRisk(false);
    setErrMsg(null);
  };

  useEffect(() => {
    if (!initialTarget || readOnly) return;
    openLifecycleForm(initialTarget.medResourceId, initialTarget.medicationName, initialTarget.action);
  }, [initialTarget, readOnly]);

  const closeLifecycleForm = () => {
    setTarget(null);
    setHazards([]);
    setAckRisk(false);
    setErrMsg(null);
    onClearInitialTarget?.();
  };

  const rows = useMemo(() => {
    const activeRows = chart.active_medications.map((med) => ({ med, bucket: "active" as const }));
    const stoppedRows = chart.stopped_medications.map((med) => ({ med, bucket: "stopped" as const }));
    const combined = [...activeRows, ...stoppedRows];
    return combined.filter(({ med, bucket }) => {
      if (filter === "verified_active") {
        return bucket === "active" && med.primary_trust_tier === "clinician_verified_ehr";
      }
      if (filter === "external_reported") {
        return bucket === "active" && med.primary_trust_tier !== "clinician_verified_ehr";
      }
      if (filter === "held_stopped") {
        return bucket === "stopped";
      }
      return true;
    });
  }, [chart.active_medications, chart.stopped_medications, filter]);

  const medContradictions = useMemo(
    () =>
      chart.contradiction_flags.filter(
        (cf) => cf.code === "ACTIVE_VS_STOPPED_MED" || /MED/i.test(cf.code)
      ),
    [chart.contradiction_flags]
  );

  const handleLifecycleSubmit = async (ev: FormEvent) => {
    ev.preventDefault();
    if (!target || busy || readOnly) return;
    const cleanReason = reasonText.trim();
    if (cleanReason.length < 4) {
      setErrMsg("Clinical rationale must be 4–300 characters.");
      return;
    }
    if (hazards.length > 0 && !ackRisk) {
      setErrMsg("Explicitly acknowledge the high-risk withdrawal hazard before confirming.");
      return;
    }
    setBusy(true);
    setErrMsg(null);
    setOkMsg(null);
    try {
      await onUpdateStatus(target.medResourceId, {
        status: target.action,
        reason: cleanReason,
        status_reason_code: reasonCode || null,
        hold_resume_date:
          target.action === "on-hold" && holdResumeDate.trim() ? holdResumeDate.trim() : null,
        expected_readset_sha256: chart.safety_readset_sha256,
        acknowledge_withdrawal_risk: hazards.length > 0 ? ackRisk : false,
      });
      setOkMsg(
        `${target.medicationName} marked ${
          target.action === "on-hold" ? "On-hold" : "Stopped"
        }. EHR read-set updated — transmit NCPDP CancelRx or contact dispensing pharmacy to halt automated refills.`
      );
      closeLifecycleForm();
    } catch (e) {
      const extracted = extractDiscontinuationHazards(e);
      if (extracted) {
        setHazards(extracted.hazards);
        setErrMsg(extracted.message);
      } else {
        setErrMsg(e instanceof Error ? e.message : String(e));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleResumeStage = async (med: CompiledMedication) => {
    if (!onStageResumeProposal || busy || readOnly) return;
    setBusy(true);
    setErrMsg(null);
    setOkMsg(null);
    try {
      await onStageResumeProposal(med);
      setOkMsg(
        `Staged ${med.medication_name} as a new draft order proposal in the two-phase Orders safety gate.`
      );
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };

  const verifiedActiveCount = chart.active_medications.filter(
    (m) => m.primary_trust_tier === "clinician_verified_ehr"
  ).length;
  const externalActiveCount = chart.active_medications.length - verifiedActiveCount;

  return (
    <section className="card v9-scope v9-recon">
      <header className="card-header v9-head-wrap">
        <div>
          <span className="eyebrow">Medication reconciliation · provenance &amp; lifecycle</span>
          <h3 className="section-title">Clinician EHR vs external &amp; discontinued</h3>
        </div>
        <div className="v9-pills" role="tablist" aria-label="Medication reconciliation views">
          {(
            [
              { id: "all", label: `All (${chart.active_medications.length + chart.stopped_medications.length})` },
              { id: "verified_active", label: `Clinician-verified (${verifiedActiveCount})` },
              { id: "external_reported", label: `External / reported (${externalActiveCount})` },
              { id: "held_stopped", label: `Held / stopped (${chart.stopped_medications.length})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={filter === tab.id}
              className={`pill${filter === tab.id ? " active" : ""}`}
              onClick={() => setFilter(tab.id)}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </header>

      {medContradictions.map((cf, idx) => (
        <div key={`${cf.code}-${idx}`} className="notice notice-watch">
          <div className="v9-stack-xs">
            <strong>Reconciliation discrepancy ({cf.code}):</strong>
            <span>{cf.summary}</span>
            <EvidenceRefChips refs={cf.references} onCiteClick={onCiteClick} />
          </div>
        </div>
      ))}

      {okMsg && <div className="notice notice-ok">{okMsg}</div>}
      {errMsg && !target && <div className="notice notice-critical">{errMsg}</div>}

      {target && !readOnly && (
        <form className="v9-lifecycle-box" onSubmit={handleLifecycleSubmit}>
          <div className="v9-subcard-head">
            <div>
              <span className="eyebrow">Optimistic read-set guarded lifecycle mutation</span>
              <h4 className="v9-subcard-title">
                {target.action === "on-hold" ? "Place medication on hold" : "Discontinue medication"}:{" "}
                {target.medicationName}
              </h4>
            </div>
            <div className="seg seg-sm" role="group" aria-label="Medication status target">
              <button
                type="button"
                className={`seg-btn${target.action === "on-hold" ? " is-active" : ""}`}
                onClick={() => setTarget({ ...target, action: "on-hold" })}
              >
                Hold (on-hold)
              </button>
              <button
                type="button"
                className={`seg-btn${target.action === "stopped" ? " is-active" : ""}`}
                onClick={() => setTarget({ ...target, action: "stopped" })}
              >
                Discontinue (stopped)
              </button>
            </div>
          </div>

          <div className="field-grid">
            <label className="field">
              <span>Coded clinical reason (SNOMED CT)</span>
              <select
                className="input input-sm"
                value={reasonCode}
                onChange={(e) => {
                  const code = e.target.value;
                  setReasonCode(code);
                  const opt = MED_STATUS_REASON_OPTIONS.find((o) => o.code === code);
                  if (opt) setReasonText(opt.defaultReason);
                }}
              >
                {MED_STATUS_REASON_OPTIONS.map((opt) => (
                  <option key={opt.code} value={opt.code}>
                    {opt.label} ({opt.code})
                  </option>
                ))}
                <option value="">Other clinical reason (specify below)</option>
              </select>
            </label>

            {target.action === "on-hold" && (
              <label className="field">
                <span>Expected resume / reassessment date (optional)</span>
                <input
                  type="date"
                  className="input input-sm"
                  min={todayIsoDate()}
                  value={holdResumeDate}
                  onChange={(e) => setHoldResumeDate(e.target.value)}
                />
              </label>
            )}

            <label className="field field-span-2">
              <span>Clinical rationale (required, 4–300 chars)</span>
              <input
                type="text"
                className="input input-sm"
                maxLength={300}
                value={reasonText}
                onChange={(e) => setReasonText(e.target.value)}
                placeholder="Document clinical rationale (e.g. Contraindicated at verified eGFR 28 mL/min/1.73m²)"
              />
            </label>
          </div>

          {hazards.length > 0 && (
            <div className="notice notice-critical">
              <div className="v9-stack-xs">
                <strong>High-risk withdrawal / discontinuation safety guard (HTTP 422)</strong>
                {hazards.map((h) => (
                  <div key={h.rule_id} className="v9-hazard-item">
                    <div>
                      <strong>{h.title}</strong> <span className="mono">[{h.rule_id}]</span> — {h.rationale}
                    </div>
                    <EvidenceRefChips refs={h.evidence_refs} onCiteClick={onCiteClick} />
                  </div>
                ))}
                <label className="psc-ack">
                  <input
                    type="checkbox"
                    checked={ackRisk}
                    onChange={(e) => setAckRisk(e.target.checked)}
                  />
                  <span>
                    I explicitly acknowledge the high-risk withdrawal / discontinuation hazard(s) above and
                    confirm replacement therapy or monitoring is in place.
                  </span>
                </label>
              </div>
            </div>
          )}

          {errMsg && hazards.length === 0 && <div className="notice notice-critical">{errMsg}</div>}

          <div className="v9-btn-row">
            <button
              type="submit"
              className={target.action === "stopped" ? "btn btn-danger btn-sm" : "btn btn-primary btn-sm"}
              disabled={busy || reasonText.trim().length < 4 || (hazards.length > 0 && !ackRisk)}
            >
              {busy
                ? "Updating chart…"
                : hazards.length > 0
                ? `Acknowledge & ${target.action === "on-hold" ? "hold" : "discontinue"}`
                : target.action === "on-hold"
                ? "Confirm medication hold"
                : "Confirm discontinuation"}
            </button>
            <button type="button" className="btn btn-sm" disabled={busy} onClick={closeLifecycleForm}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {rows.length === 0 ? (
        <p className="lcc-empty">No medications match this reconciliation filter.</p>
      ) : (
        <div className="v9-table-scroll">
          <table className="v9-table">
            <thead>
              <tr>
                <th>Medication &amp; sig</th>
                <th>Status &amp; lifecycle</th>
                <th>Source &amp; provenance</th>
                {!readOnly && <th className="v9-col-actions">Actions</th>}
              </tr>
            </thead>
            <tbody>
              {rows.map(({ med, bucket }, idx) => {
                const prov = med.provenances[0];
                const cite = prov ? citationFor(prov) : null;
                const medId = prov?.resource_id ?? null;
                const isHeld = med.status === "on-hold";
                const statusTone: Tone =
                  bucket === "active" ? "ok" : isHeld ? "watch" : "indeterminate";
                const tierUnverified = med.primary_trust_tier !== "clinician_verified_ehr";
                return (
                  <tr key={`${medId ?? med.medication_name}-${idx}`}>
                    <td>
                      <div className="v9-cell-title">
                        <span>{med.medication_name}</span>
                        {med.rxnorm_code && (
                          <span className="tag tag-mono">RxNorm {med.rxnorm_code}</span>
                        )}
                        {med.is_uncoded && <span className="tag">Uncoded</span>}
                      </div>
                      {med.sig_text && <div className="muted">{med.sig_text}</div>}
                    </td>
                    <td>
                      <span className={`status status-${statusTone}`}>
                        {isHeld ? "On-hold" : humanizeToken(med.status)}
                      </span>
                      {med.status_reason && <div className="v9-cell-note">{med.status_reason}</div>}
                      {med.hold_resume_date && (
                        <div className="muted">Resume: {fmtDate(med.hold_resume_date)}</div>
                      )}
                    </td>
                    <td>
                      <div className="v9-stack-xs">
                        <div>
                          <span className={tierUnverified ? "unverified-tag" : "tag"}>
                            {trustTierLabel(med.primary_trust_tier)}
                          </span>
                        </div>
                        {prov && cite ? (
                          <div>
                            <button
                              type="button"
                              className="cite-chip v9-wrap-chip"
                              onClick={() => onCiteClick(cite)}
                              title={`Inspect ${cite}`}
                            >
                              {prov.resource_type}/{prov.resource_id}#{prov.version_id}
                            </button>
                          </div>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </div>
                    </td>
                    {!readOnly && (
                      <td className="v9-col-actions">
                        {bucket === "active" && medId ? (
                          <div className="v9-btn-row-end">
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              disabled={busy}
                              onClick={() => openLifecycleForm(medId, med.medication_name, "on-hold")}
                            >
                              Hold
                            </button>
                            <button
                              type="button"
                              className="btn btn-ghost btn-sm"
                              disabled={busy}
                              onClick={() => openLifecycleForm(medId, med.medication_name, "stopped")}
                            >
                              Discontinue
                            </button>
                          </div>
                        ) : bucket === "stopped" && onStageResumeProposal ? (
                          <button
                            type="button"
                            className="btn btn-sm"
                            disabled={busy}
                            onClick={() => void handleResumeStage(med)}
                            title="Resuming a stopped or held medication routes through the two-phase safety write gate"
                          >
                            Stage re-order
                          </button>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    )}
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
// 3. OrderSetsAndOrdersView (§4.3.3)
// ---------------------------------------------------------------------------

export interface OrderSetsAndOrdersViewProps {
  chart: CompiledChart;
  orderSets: OrderSetDefinition[];
  loadingSets?: boolean;
  readOnly?: boolean;
  onSubmitServiceRequests: (req: CreateServiceRequestsRequest) => Promise<void>;
  onStageMedicationCandidate: (cand: OrderSetMedCandidate, orderSetTitle: string) => Promise<void>;
  onSimulateMedicationCandidate?: (cand: OrderSetMedCandidate) => void;
  onCiteClick: (citeRef: string) => void;
}

const ADHOC_PRESETS: readonly {
  label: string;
  category: string;
  code: string;
  code_system: string;
  display: string;
  priority: string;
  reason_text: string;
}[] = [
  {
    label: "BMP (LOINC 24321-2)",
    category: "laboratory",
    code: "24321-2",
    code_system: "http://loinc.org",
    display: "Basic metabolic panel (Blood)",
    priority: "routine",
    reason_text: "Renal function and electrolyte monitoring",
  },
  {
    label: "Urine ACR (LOINC 14959-1)",
    category: "laboratory",
    code: "14959-1",
    code_system: "http://loinc.org",
    display: "Microalbumin/Creatinine [Mass Ratio] in Urine",
    priority: "routine",
    reason_text: "KDIGO albuminuria staging",
  },
  {
    label: "PT / INR (LOINC 6301-6)",
    category: "laboratory",
    code: "6301-6",
    code_system: "http://loinc.org",
    display: "INR in Platelet poor plasma by Coagulation assay",
    priority: "urgent",
    reason_text: "Anticoagulation therapeutic monitoring",
  },
  {
    label: "12-Lead ECG (SNOMED 29303009)",
    category: "procedure",
    code: "29303009",
    code_system: "http://snomed.info/sct",
    display: "Electrocardiographic procedure (12-lead ECG)",
    priority: "routine",
    reason_text: "Rhythm and conduction assessment",
  },
  {
    label: "Nephrology Consult (SNOMED 306206005)",
    category: "referral",
    code: "306206005",
    code_system: "http://snomed.info/sct",
    display: "Referral to nephrology service",
    priority: "urgent",
    reason_text: "Advanced CKD specialist co-management",
  },
];

export function OrderSetsAndOrdersView({
  chart,
  orderSets,
  loadingSets = false,
  readOnly = false,
  onSubmitServiceRequests,
  onStageMedicationCandidate,
  onSimulateMedicationCandidate,
  onCiteClick,
}: OrderSetsAndOrdersViewProps) {
  const [selectedSetId, setSelectedSetId] = useState<string | null>(null);
  const [checkedServices, setCheckedServices] = useState<Record<string, boolean>>({});
  const [servicePriorities, setServicePriorities] = useState<Record<string, string>>({});
  const [checkedMeds, setCheckedMeds] = useState<Record<string, boolean>>({});
  const [allowDuplicate, setAllowDuplicate] = useState(false);
  const [dupConflict, setDupConflict] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [stagingMedId, setStagingMedId] = useState<string | null>(null);
  const [errMsg, setErrMsg] = useState<string | null>(null);
  const [okMsg, setOkMsg] = useState<string | null>(null);

  // Ad-hoc ServiceRequest composer state
  const [adhocCategory, setAdhocCategory] = useState("laboratory");
  const [adhocDisplay, setAdhocDisplay] = useState("");
  const [adhocCode, setAdhocCode] = useState("");
  const [adhocSystem, setAdhocSystem] = useState("http://loinc.org");
  const [adhocPriority, setAdhocPriority] = useState("routine");
  const [adhocReason, setAdhocReason] = useState("");

  useEffect(() => {
    if (orderSets.length === 0) return;
    if (!selectedSetId || !orderSets.some((s) => s.order_set_id === selectedSetId)) {
      setSelectedSetId(orderSets[0].order_set_id);
    }
  }, [orderSets, selectedSetId]);

  const activeSet = useMemo(
    () => orderSets.find((s) => s.order_set_id === selectedSetId) ?? orderSets[0] ?? null,
    [orderSets, selectedSetId]
  );

  useEffect(() => {
    if (!activeSet) return;
    const initChecked: Record<string, boolean> = {};
    const initPrio: Record<string, string> = {};
    for (const item of activeSet.service_items) {
      initChecked[item.item_id] = item.default_selected;
      initPrio[item.item_id] = item.default_priority || "routine";
    }
    // Medication candidates MUST ALWAYS initialize unchecked!
    const initMeds: Record<string, boolean> = {};
    for (const mc of activeSet.medication_candidates) {
      initMeds[mc.item_id] = false;
    }
    setCheckedServices(initChecked);
    setServicePriorities(initPrio);
    setCheckedMeds(initMeds);
    setAllowDuplicate(false);
    setDupConflict(null);
    setErrMsg(null);
  }, [activeSet]);

  const activeServiceRequests: CompiledServiceRequest[] = chart.service_requests ?? [];

  const selectedServiceOrders = useMemo<ServiceRequestOrderItemRequest[]>(() => {
    if (!activeSet) return [];
    return activeSet.service_items
      .filter((it) => checkedServices[it.item_id])
      .map((it) => ({
        category: it.category,
        code: it.code,
        code_system: it.code_system,
        display: it.display,
        priority: servicePriorities[it.item_id] ?? it.default_priority,
        reason_text: it.reason_text,
      }));
  }, [activeSet, checkedServices, servicePriorities]);

  const handlePlaceSmartSetServices = async () => {
    if (!activeSet || selectedServiceOrders.length === 0 || busy || readOnly) return;
    setBusy(true);
    setErrMsg(null);
    setOkMsg(null);
    try {
      await onSubmitServiceRequests({
        orders: selectedServiceOrders,
        order_set_id: activeSet.order_set_id,
        allow_duplicate: allowDuplicate,
      });
      setDupConflict(null);
      setAllowDuplicate(false);
      setOkMsg(
        `Committed ${selectedServiceOrders.length} US Core ServiceRequest order(s) from ${activeSet.title}.`
      );
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setDupConflict(e.message);
      } else {
        setErrMsg(e instanceof Error ? e.message : String(e));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleStageSingleMed = async (cand: OrderSetMedCandidate) => {
    if (!activeSet || stagingMedId || readOnly) return;
    setStagingMedId(cand.item_id);
    setErrMsg(null);
    setOkMsg(null);
    try {
      await onStageMedicationCandidate(cand, activeSet.title);
      setOkMsg(
        `Staged ${cand.medication_name} (${cand.sig}) into the two-phase Orders safety gate for clinician sign-off.`
      );
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setStagingMedId(null);
    }
  };

  const handleStageCheckedMeds = async () => {
    if (!activeSet || stagingMedId || readOnly) return;
    const chosen = activeSet.medication_candidates.filter((mc) => checkedMeds[mc.item_id]);
    if (chosen.length === 0) return;
    setStagingMedId("__batch__");
    setErrMsg(null);
    setOkMsg(null);
    try {
      for (const cand of chosen) {
        await onStageMedicationCandidate(cand, activeSet.title);
      }
      setOkMsg(`Staged ${chosen.length} medication candidate(s) into the Orders safety gate.`);
    } catch (e) {
      setErrMsg(e instanceof Error ? e.message : String(e));
    } finally {
      setStagingMedId(null);
    }
  };

  const handlePlaceAdhocOrder = async (ev: FormEvent) => {
    ev.preventDefault();
    if (busy || readOnly || adhocDisplay.trim().length < 2) return;
    setBusy(true);
    setErrMsg(null);
    setOkMsg(null);
    try {
      await onSubmitServiceRequests({
        orders: [
          {
            category: adhocCategory,
            code: adhocCode.trim() || null,
            code_system: adhocCode.trim() ? adhocSystem : null,
            display: adhocDisplay.trim(),
            priority: adhocPriority,
            reason_text: adhocReason.trim() || null,
          },
        ],
        allow_duplicate: allowDuplicate,
      });
      setOkMsg(`Ordered ${adhocDisplay.trim()} (${adhocCategory}).`);
      setAdhocDisplay("");
      setAdhocCode("");
      setAdhocReason("");
      setDupConflict(null);
      setAllowDuplicate(false);
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setDupConflict(e.message);
      } else {
        setErrMsg(e instanceof Error ? e.message : String(e));
      }
    } finally {
      setBusy(false);
    }
  };

  const checkedMedCount = activeSet
    ? activeSet.medication_candidates.filter((mc) => checkedMeds[mc.item_id]).length
    : 0;

  return (
    <div className="v9-stack">
      <section className="card v9-scope v9-ordersets">
        <header className="card-header v9-head-wrap">
          <div>
            <span className="eyebrow">Governed clinical pathways · US Core ServiceRequest CPOE</span>
            <h3 className="section-title">SmartSets &amp; order sets</h3>
          </div>
          <span className="tag">{orderSets.length} governed protocols</span>
        </header>

        {okMsg && <div className="notice notice-ok">{okMsg}</div>}
        {errMsg && <div className="notice notice-critical">{errMsg}</div>}
        {dupConflict && (
          <div className="notice notice-watch">
            <div className="v9-stack-xs">
              <strong>7-day duplicate order check (HTTP 409)</strong>
              <span>{dupConflict}</span>
              {!readOnly && (
                <label className="psc-ack">
                  <input
                    type="checkbox"
                    checked={allowDuplicate}
                    onChange={(e) => setAllowDuplicate(e.target.checked)}
                  />
                  <span>Override 7-day duplicate guard for clinically intentional repeat order</span>
                </label>
              )}
            </div>
          </div>
        )}

        {loadingSets && orderSets.length === 0 ? (
          <p className="lcc-empty">Loading governed SmartSets…</p>
        ) : orderSets.length === 0 ? (
          <p className="lcc-empty">No SmartSets available.</p>
        ) : (
          <div className="v9-os-layout">
            <div className="v9-os-nav" role="tablist" aria-label="Curated SmartSets">
              {orderSets.map((os) => {
                const active = activeSet?.order_set_id === os.order_set_id;
                return (
                  <button
                    key={os.order_set_id}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    className={`v9-os-tab${active ? " is-active" : ""}`}
                    onClick={() => setSelectedSetId(os.order_set_id)}
                  >
                    <span className="eyebrow">{os.specialty}</span>
                    <span className="v9-os-tab-title">{os.title}</span>
                    <span className="muted">
                      {os.service_items.length} orders · {os.medication_candidates.length} Rx candidates
                    </span>
                  </button>
                );
              })}
            </div>

            {activeSet && (
              <div className="v9-os-body">
                <div className="v9-gov-strip">
                  <div>
                    <h4 className="v9-detail-title">{activeSet.title}</h4>
                    <p className="muted v9-no-margin">{activeSet.description}</p>
                  </div>
                  <div className="v9-chip-row">
                    <span className="tag tag-mono">v{activeSet.version}</span>
                    <span className="tag">Owner: {activeSet.clinical_owner}</span>
                    <span className="tag">Reviewed {activeSet.last_reviewed}</span>
                    <span className="tag">Due {activeSet.review_due}</span>
                  </div>
                  <div className="v9-guideline-cite">{activeSet.guideline_citation}</div>
                </div>

                <div className="v9-subcard">
                  <div className="v9-subcard-head">
                    <span className="eyebrow">
                      Non-medication ServiceRequest orders (Labs, Imaging, Referrals)
                    </span>
                    <span className="muted">{selectedServiceOrders.length} selected</span>
                  </div>
                  <div className="v9-os-items">
                    {activeSet.service_items.map((item) => {
                      const checked = Boolean(checkedServices[item.item_id]);
                      const prio = servicePriorities[item.item_id] ?? item.default_priority;
                      const codeLabel = item.code_system.includes("loinc")
                        ? `LOINC ${item.code}`
                        : `SNOMED ${item.code}`;
                      return (
                        <div key={item.item_id} className="v9-os-item-row">
                          <label className="v9-os-check">
                            <input
                              type="checkbox"
                              disabled={readOnly}
                              checked={checked}
                              onChange={(e) =>
                                setCheckedServices((prev) => ({
                                  ...prev,
                                  [item.item_id]: e.target.checked,
                                }))
                              }
                            />
                            <div>
                              <div className="v9-cell-title">
                                <span>{item.display}</span>
                                <span className="tag">{humanizeToken(item.category)}</span>
                                <span className="tag tag-mono">{codeLabel}</span>
                              </div>
                              <div className="muted">{item.reason_text}</div>
                            </div>
                          </label>
                          <select
                            className="input input-sm v9-prio-select"
                            aria-label={`Priority for ${item.display}`}
                            disabled={readOnly || !checked}
                            value={prio}
                            onChange={(e) =>
                              setServicePriorities((prev) => ({
                                ...prev,
                                [item.item_id]: e.target.value,
                              }))
                            }
                          >
                            <option value="routine">Routine</option>
                            <option value="urgent">Urgent</option>
                            <option value="stat">Stat</option>
                          </select>
                        </div>
                      );
                    })}
                  </div>
                  {!readOnly && (
                    <div className="v9-btn-row">
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        disabled={busy || selectedServiceOrders.length === 0}
                        onClick={() => void handlePlaceSmartSetServices()}
                      >
                        {busy
                          ? "Placing orders…"
                          : `Place ${selectedServiceOrders.length} non-medication order${
                              selectedServiceOrders.length === 1 ? "" : "s"
                            }`}
                      </button>
                    </div>
                  )}
                </div>

                {activeSet.medication_candidates.length > 0 && (
                  <div className="v9-subcard">
                    <div className="v9-subcard-head">
                      <div>
                        <span className="eyebrow">
                          Medication candidates · unchecked by default · routes to Orders gate
                        </span>
                      </div>
                      <span className="tag">Two-phase safety gate enforced</span>
                    </div>
                    <div className="v9-os-items">
                      {activeSet.medication_candidates.map((cand) => {
                        const checked = Boolean(checkedMeds[cand.item_id]);
                        return (
                          <div key={cand.item_id} className="v9-os-item-row">
                            <label className="v9-os-check">
                              <input
                                type="checkbox"
                                disabled={readOnly}
                                checked={checked}
                                onChange={(e) =>
                                  setCheckedMeds((prev) => ({
                                    ...prev,
                                    [cand.item_id]: e.target.checked,
                                  }))
                                }
                              />
                              <div>
                                <div className="v9-cell-title">
                                  <span>{cand.medication_name}</span>
                                  <span className="muted">{cand.sig}</span>
                                  <span className="tag tag-mono">RxNorm {cand.rxnorm_code}</span>
                                </div>
                                <div className="muted">{cand.clinical_note}</div>
                              </div>
                            </label>
                            <div className="v9-btn-row-end">
                              {onSimulateMedicationCandidate && (
                                <button
                                  type="button"
                                  className="btn btn-ghost btn-sm"
                                  onClick={() => onSimulateMedicationCandidate(cand)}
                                >
                                  Simulate
                                </button>
                              )}
                              {!readOnly && (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={Boolean(stagingMedId)}
                                  onClick={() => void handleStageSingleMed(cand)}
                                >
                                  {stagingMedId === cand.item_id ? "Staging…" : "Stage to Orders Gate"}
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })}
                    </div>
                    {!readOnly && checkedMedCount > 0 && (
                      <div className="v9-btn-row">
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={Boolean(stagingMedId)}
                          onClick={() => void handleStageCheckedMeds()}
                        >
                          {stagingMedId === "__batch__"
                            ? "Staging selected…"
                            : `Stage ${checkedMedCount} checked medication${
                                checkedMedCount === 1 ? "" : "s"
                              } to Orders Gate`}
                        </button>
                      </div>
                    )}
                  </div>
                )}
              </div>
            )}
          </div>
        )}
      </section>

      {!readOnly && (
        <section className="card v9-scope v9-adhoc">
          <header className="card-header v9-head-wrap">
            <div>
              <span className="eyebrow">Ad-hoc non-medication CPOE</span>
              <h3 className="section-title">Quick lab, imaging &amp; referral composer</h3>
            </div>
          </header>
          <div className="v9-pills v9-mb-sm">
            {ADHOC_PRESETS.map((p) => (
              <button
                key={p.label}
                type="button"
                className="pill"
                onClick={() => {
                  setAdhocCategory(p.category);
                  setAdhocCode(p.code);
                  setAdhocSystem(p.code_system);
                  setAdhocDisplay(p.display);
                  setAdhocPriority(p.priority);
                  setAdhocReason(p.reason_text);
                }}
              >
                + {p.label}
              </button>
            ))}
          </div>
          <form className="field-grid" onSubmit={handlePlaceAdhocOrder}>
            <label className="field">
              <span>Category</span>
              <select
                className="input input-sm"
                value={adhocCategory}
                onChange={(e) => {
                  const cat = e.target.value;
                  setAdhocCategory(cat);
                  setAdhocSystem(cat === "laboratory" ? "http://loinc.org" : "http://snomed.info/sct");
                }}
              >
                <option value="laboratory">Laboratory</option>
                <option value="imaging">Imaging</option>
                <option value="referral">Referral / Consult</option>
                <option value="procedure">Diagnostic Procedure</option>
              </select>
            </label>
            <label className="field">
              <span>Priority</span>
              <select
                className="input input-sm"
                value={adhocPriority}
                onChange={(e) => setAdhocPriority(e.target.value)}
              >
                <option value="routine">Routine</option>
                <option value="urgent">Urgent</option>
                <option value="stat">Stat</option>
              </select>
            </label>
            <label className="field">
              <span>Order display name (required)</span>
              <input
                type="text"
                className="input input-sm"
                maxLength={160}
                placeholder="e.g. Basic metabolic panel, Transthoracic echocardiogram"
                value={adhocDisplay}
                onChange={(e) => setAdhocDisplay(e.target.value)}
              />
            </label>
            <label className="field">
              <span>LOINC / SNOMED code (optional)</span>
              <input
                type="text"
                className="input input-sm mono"
                placeholder="e.g. 24321-2 or 306206005"
                value={adhocCode}
                onChange={(e) => setAdhocCode(e.target.value)}
              />
            </label>
            <label className="field field-span-2">
              <span>Clinical indication / reason</span>
              <div className="v9-inline-submit">
                <input
                  type="text"
                  className="input input-sm"
                  maxLength={240}
                  placeholder="Clinical indication for lab, imaging, or specialist referral"
                  value={adhocReason}
                  onChange={(e) => setAdhocReason(e.target.value)}
                />
                <button
                  type="submit"
                  className="btn btn-primary btn-sm"
                  disabled={busy || adhocDisplay.trim().length < 2}
                >
                  Place ServiceRequest
                </button>
              </div>
            </label>
          </form>
        </section>
      )}

      <section className="card v9-scope v9-sr-ledger">
        <header className="card-header">
          <div>
            <span className="eyebrow">Compiled FHIR ServiceRequest ledger</span>
            <h3 className="section-title">Active labs, imaging &amp; referrals ({activeServiceRequests.length})</h3>
          </div>
        </header>
        {activeServiceRequests.length === 0 ? (
          <p className="lcc-empty">No ServiceRequest orders in this authorized chart snapshot.</p>
        ) : (
          <div className="v9-table-scroll">
            <table className="v9-table">
              <thead>
                <tr>
                  <th>Order &amp; code</th>
                  <th>Category</th>
                  <th>Status &amp; priority</th>
                  <th>Authored / source</th>
                </tr>
              </thead>
              <tbody>
                {activeServiceRequests.map((sr) => {
                  const cite = citationFor(sr.provenance);
                  return (
                    <tr key={sr.id}>
                      <td>
                        <div className="v9-cell-title">
                          <span>{sr.display}</span>
                          {sr.code && <span className="tag tag-mono">{sr.code}</span>}
                          {sr.order_set_id && <span className="tag">{sr.order_set_id}</span>}
                        </div>
                        {sr.reason_text && <div className="v9-cell-note">{sr.reason_text}</div>}
                        {sr.requester && <div className="muted">By {sr.requester}</div>}
                      </td>
                      <td>
                        <span className="tag">{humanizeToken(sr.category)}</span>
                      </td>
                      <td>
                        <div className="v9-stack-xs">
                          <span className={`status status-${priorityTone(sr.priority)}`}>
                            {humanizeToken(sr.priority)}
                          </span>
                          <span className="muted">{humanizeToken(sr.status)}</span>
                        </div>
                      </td>
                      <td>
                        <div className="v9-stack-xs">
                          <span>{fmtDate(sr.authored_on)}</span>
                          <div>
                            <button
                              type="button"
                              className="cite-chip v9-wrap-chip"
                              onClick={() => onCiteClick(cite)}
                              title={`Inspect ${cite}`}
                            >
                              {sr.provenance.resource_type}/{sr.provenance.resource_id}
                            </button>
                          </div>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 4. ClinicalScoresAndImmunizationsPanel (§4.3.4)
// ---------------------------------------------------------------------------

export interface ClinicalScoresAndImmunizationsPanelProps {
  chart: CompiledChart;
  scores: ClinicalScoresResponse | null;
  loadingScores: boolean;
  scoresError?: string | null;
  readOnly?: boolean;
  onRecordImmunization: (req: RecordImmunizationRequest) => Promise<void>;
  onOpenDsiInfo?: () => void;
  onCiteClick: (citeRef: string) => void;
}

const VACCINE_PRESETS: readonly { label: string; cvx: string; display: string }[] = [
  { label: "PCV20 (CVX 216)", cvx: "216", display: "Pneumococcal conjugate PCV20" },
  { label: "High-Dose Flu (CVX 197)", cvx: "197", display: "Influenza, high-dose seasonal" },
  { label: "Quadrivalent Flu (CVX 141)", cvx: "141", display: "Influenza, seasonal, injectable" },
  { label: "Shingrix RZV (CVX 187)", cvx: "187", display: "Recombinant zoster vaccine (RZV)" },
  { label: "Tdap (CVX 115)", cvx: "115", display: "Tdap (tetanus, diphtheria, acellular pertussis)" },
];

export function ClinicalScoresAndImmunizationsPanel({
  chart,
  scores,
  loadingScores,
  scoresError = null,
  readOnly = false,
  onRecordImmunization,
  onOpenDsiInfo,
  onCiteClick,
}: ClinicalScoresAndImmunizationsPanelProps) {
  const [showImmForm, setShowImmForm] = useState(false);
  const [vaccineDisplay, setVaccineDisplay] = useState(VACCINE_PRESETS[0].display);
  const [cvxCode, setCvxCode] = useState(VACCINE_PRESETS[0].cvx);
  const [occDate, setOccDate] = useState(todayIsoDate);
  const [lotNumber, setLotNumber] = useState("");
  const [recording, setRecording] = useState(false);
  const [immErr, setImmErr] = useState<string | null>(null);
  const [immOk, setImmOk] = useState<string | null>(null);

  const immunizations: CompiledImmunization[] = chart.immunizations ?? [];

  const submitVaccine = async (req: RecordImmunizationRequest) => {
    if (recording || readOnly) return;
    setRecording(true);
    setImmErr(null);
    setImmOk(null);
    try {
      await onRecordImmunization(req);
      setImmOk(`Recorded clinician-verified ${req.vaccine_display}${req.cvx_code ? ` (CVX ${req.cvx_code})` : ""}.`);
      setLotNumber("");
      setShowImmForm(false);
    } catch (e) {
      setImmErr(e instanceof Error ? e.message : String(e));
    } finally {
      setRecording(false);
    }
  };

  return (
    <div className="v9-stack">
      <section className="card v9-scope v9-scores">
        <header className="card-header v9-head-wrap">
          <div>
            <span className="eyebrow">Deterministic clinical risk calculators · asymmetric trust guard</span>
            <h3 className="section-title">Auto-populated scores &amp; organ staging</h3>
          </div>
          <div className="v9-toolbar">
            <span className="status status-ok">Clinician-verified inputs only</span>
            {onOpenDsiInfo && (
              <button type="button" className="btn btn-ghost btn-sm" onClick={onOpenDsiInfo}>
                HTI-1 DSI methodology
              </button>
            )}
          </div>
        </header>

        {scoresError && <div className="notice notice-critical">{scoresError}</div>}
        {scores?.restricted_records_notice && (
          <div className="notice notice-indeterminate">{scores.restricted_records_notice}</div>
        )}
        {scores?.unverified_exclusions_note && (
          <div className="notice notice-watch">{scores.unverified_exclusions_note}</div>
        )}

        {loadingScores && !scores ? (
          <p className="lcc-empty">Computing provenance-cited clinical risk scores…</p>
        ) : !scores ? (
          <p className="lcc-empty">Clinical calculators unavailable for this snapshot.</p>
        ) : (
          <div className="v9-calc-grid">
            {/* 1. CHA2DS2-VASc & 2024 ESC CHA2DS2-VA */}
            <article className="v9-calc-card">
              <div className="v9-subcard-head">
                <div>
                  <span className="eyebrow">Atrial fibrillation stroke risk</span>
                  <h4 className="v9-subcard-title">CHA₂DS₂-VASc &amp; 2024 ESC CHA₂DS₂-VA</h4>
                </div>
                <span className="tag">
                  {scores.cha2ds2_vasc.applicable ? "Active AFib / Flutter" : "Informational preview"}
                </span>
              </div>
              <div className="v9-score-pair">
                <div className="v9-score-stat">
                  <span className="v9-score-num">{scores.cha2ds2_vasc.cha2ds2_vasc_score}</span>
                  <span className="muted">CHA₂DS₂-VASc (ACC/AHA)</span>
                </div>
                <div className="v9-score-stat">
                  <span className="v9-score-num">{scores.cha2ds2_vasc.cha2ds2_va_score}</span>
                  <span className="muted">CHA₂DS₂-VA (2024 ESC sex-neutral)</span>
                </div>
                <span
                  className={`status status-${
                    scores.cha2ds2_vasc.risk_tier === "high"
                      ? "critical"
                      : scores.cha2ds2_vasc.risk_tier === "moderate"
                      ? "watch"
                      : "ok"
                  }`}
                >
                  {humanizeToken(scores.cha2ds2_vasc.risk_tier)} risk
                </span>
              </div>
              <p className="v9-calc-rec">{scores.cha2ds2_vasc.anticoagulation_recommendation}</p>
              <ul className="v9-comp-list">
                {scores.cha2ds2_vasc.components.map((c, idx) => (
                  <li key={`${c.label}-${idx}`} className="v9-comp-row">
                    <div className="v9-comp-main">
                      <span className={c.points > 0 ? "v9-pts is-scored" : "v9-pts"}>+{c.points}</span>
                      <span>{c.label}</span>
                      {c.detail && <span className="muted">· {c.detail}</span>}
                    </div>
                    <EvidenceRefChips refs={c.evidence_refs} onCiteClick={onCiteClick} />
                  </li>
                ))}
              </ul>
              {scores.cha2ds2_vasc.unscored_hints.map((hint, idx) => (
                <div key={idx} className="notice notice-watch v9-compact-notice">
                  {hint}
                </div>
              ))}
            </article>

            {/* 2. HAS-BLED */}
            <article className="v9-calc-card">
              <div className="v9-subcard-head">
                <div>
                  <span className="eyebrow">Anticoagulation bleeding risk · lower-bound honest</span>
                  <h4 className="v9-subcard-title">HAS-BLED</h4>
                </div>
                <span className={`status status-${scores.has_bled.high_bleeding_risk ? "watch" : "ok"}`}>
                  {scores.has_bled.high_bleeding_risk ? "High risk (≥3)" : "Standard (<3)"}
                </span>
              </div>
              <div className="v9-score-pair">
                <div className="v9-score-stat">
                  <span className="v9-score-num">{scores.has_bled.known_score}</span>
                  <span className="muted">Verified lower bound</span>
                </div>
                {scores.has_bled.max_possible_with_unknowns > scores.has_bled.known_score && (
                  <div className="v9-score-stat">
                    <span className="v9-score-num is-muted">
                      ≤{scores.has_bled.max_possible_with_unknowns}
                    </span>
                    <span className="muted">If unknown factors positive</span>
                  </div>
                )}
              </div>
              <ul className="v9-comp-list">
                {scores.has_bled.components.map((c, idx) => (
                  <li key={`${c.label}-${idx}`} className="v9-comp-row">
                    <div className="v9-comp-main">
                      <span
                        className={
                          c.status === "unknown"
                            ? "v9-pts is-unknown"
                            : c.points > 0
                            ? "v9-pts is-scored"
                            : "v9-pts"
                        }
                      >
                        {c.status === "unknown" ? "?" : `+${c.points}`}
                      </span>
                      <span>{c.label}</span>
                      {c.detail && <span className="muted">· {c.detail}</span>}
                    </div>
                    <EvidenceRefChips refs={c.evidence_refs} onCiteClick={onCiteClick} />
                  </li>
                ))}
              </ul>
              {scores.has_bled.unknown_components.length > 0 && (
                <div className="notice notice-indeterminate v9-compact-notice">
                  <div className="v9-stack-xs">
                    <strong>Unmeasured HAS-BLED inputs (never silently assumed 0):</strong>
                    <span>{scores.has_bled.unknown_components.join(" · ")}</span>
                  </div>
                </div>
              )}
            </article>

            {/* 3. KDIGO CKD Staging & Discordance */}
            <article className="v9-calc-card">
              <div className="v9-subcard-head">
                <div>
                  <span className="eyebrow">KDIGO 2024 CGA renal classification</span>
                  <h4 className="v9-subcard-title">CKD G/A Staging &amp; Concordance</h4>
                </div>
                <span
                  className={`status status-${
                    scores.kdigo_ckd.chronicity_confirmed ? "ok" : "indeterminate"
                  }`}
                >
                  {scores.kdigo_ckd.chronicity_confirmed ? "≥90d chronicity confirmed" : "Chronicity check"}
                </span>
              </div>
              <div className="v9-score-pair">
                <div className="v9-score-stat">
                  <span className="v9-score-num">
                    {scores.kdigo_ckd.g_stage ?? "—"} / {scores.kdigo_ckd.a_stage}
                  </span>
                  <span className="muted">
                    Verified eGFR{" "}
                    {scores.kdigo_ckd.verified_egfr !== null && scores.kdigo_ckd.verified_egfr !== undefined
                      ? `${scores.kdigo_ckd.verified_egfr.toFixed(1)} mL/min/1.73m²`
                      : "not on file"}
                  </span>
                </div>
              </div>
              <p className="muted v9-no-margin">{scores.kdigo_ckd.chronicity_note}</p>
              {scores.kdigo_ckd.problem_list_discordance && (
                <div className="notice notice-critical v9-compact-notice">
                  <div className="v9-stack-xs">
                    <strong>Problem-list staging discordance</strong>
                    <span>{scores.kdigo_ckd.problem_list_discordance}</span>
                  </div>
                </div>
              )}
              <EvidenceRefChips refs={scores.kdigo_ckd.evidence_refs} onCiteClick={onCiteClick} />
            </article>

            {/* 4. Cockcroft-Gault CrCl vs Race-Free CKD-EPI 2021 eGFR */}
            <article className="v9-calc-card">
              <div className="v9-subcard-head">
                <div>
                  <span className="eyebrow">FDA drug-label clearance vs staging eGFR</span>
                  <h4 className="v9-subcard-title">Cockcroft-Gault CrCl vs CKD-EPI 2021</h4>
                </div>
                <span
                  className={`status status-${
                    scores.renal_divergence.dosing_divergence_alert ? "watch" : "ok"
                  }`}
                >
                  {scores.renal_divergence.dosing_divergence_alert
                    ? "Threshold divergence"
                    : "Concordant"}
                </span>
              </div>
              <div className="v9-score-pair">
                <div className="v9-score-stat">
                  <span className="v9-score-num">
                    {scores.renal_divergence.ckd_epi_2021_egfr !== null &&
                    scores.renal_divergence.ckd_epi_2021_egfr !== undefined
                      ? scores.renal_divergence.ckd_epi_2021_egfr.toFixed(1)
                      : "—"}
                  </span>
                  <span className="muted">CKD-EPI 2021 eGFR (race-free)</span>
                </div>
                <div className="v9-score-stat">
                  <span className="v9-score-num">
                    {scores.renal_divergence.cockcroft_gault_crcl !== null &&
                    scores.renal_divergence.cockcroft_gault_crcl !== undefined
                      ? scores.renal_divergence.cockcroft_gault_crcl.toFixed(1)
                      : "—"}
                  </span>
                  <span className="muted">Cockcroft-Gault CrCl (mL/min)</span>
                </div>
                {scores.renal_divergence.divergence_ml_min !== null &&
                  scores.renal_divergence.divergence_ml_min !== undefined && (
                    <span className="tag tag-mono">
                      Δ {scores.renal_divergence.divergence_ml_min.toFixed(1)} mL/min
                    </span>
                  )}
              </div>
              <p className="v9-calc-rec">{scores.renal_divergence.clinical_note}</p>
              <div className="muted">Weight basis: {humanizeToken(scores.renal_divergence.weight_basis)}</div>
              <EvidenceRefChips refs={scores.renal_divergence.evidence_refs} onCiteClick={onCiteClick} />
            </article>

            {/* 5. 4-Pillar HFrEF GDMT */}
            <article className="v9-calc-card v9-calc-span-2">
              <div className="v9-subcard-head">
                <div>
                  <span className="eyebrow">2022 AHA/ACC/HFSA Heart Failure Guideline</span>
                  <h4 className="v9-subcard-title">4-Pillar HFrEF GDMT &amp; Target-Dose Tracker</h4>
                </div>
                <div className="v9-chip-row">
                  {scores.hfref_gdmt.verified_lvef_percent !== null &&
                    scores.hfref_gdmt.verified_lvef_percent !== undefined && (
                      <span className="tag">LVEF {scores.hfref_gdmt.verified_lvef_percent}%</span>
                    )}
                  <span
                    className={`status status-${
                      !scores.hfref_gdmt.applicable
                        ? "info"
                        : scores.hfref_gdmt.active_pillars >= 4
                        ? "ok"
                        : "watch"
                    }`}
                  >
                    {scores.hfref_gdmt.applicable
                      ? `${scores.hfref_gdmt.active_pillars} / ${scores.hfref_gdmt.total_pillars} pillars active`
                      : "Not applicable (no verified HFrEF)"}
                  </span>
                </div>
              </div>
              <p className="muted v9-no-margin">{scores.hfref_gdmt.summary}</p>
              <div className="v9-pillar-grid">
                {scores.hfref_gdmt.pillars.map((p) => {
                  const pct =
                    p.active &&
                    p.current_daily_dose_mg &&
                    p.target_daily_dose_mg &&
                    p.target_daily_dose_mg > 0
                      ? Math.min(100, Math.round((p.current_daily_dose_mg / p.target_daily_dose_mg) * 100))
                      : p.active
                      ? 50
                      : 0;
                  return (
                    <div
                      key={p.pillar_id}
                      className={`v9-pillar-cell${p.active ? " is-active" : " is-missing"}`}
                    >
                      <div className="v9-subcard-head">
                        <strong className="v9-pillar-name">{p.pillar_label}</strong>
                        <span className={`status status-${p.active ? (p.at_target_dose ? "ok" : "watch") : "critical"}`}>
                          {p.active ? (p.at_target_dose ? "At target" : "Sub-target") : "Missing"}
                        </span>
                      </div>
                      <div className="v9-pillar-med">
                        {p.active_medication ?? "No active agent on file"}
                      </div>
                      {p.current_daily_dose_mg !== null &&
                        p.current_daily_dose_mg !== undefined &&
                        p.target_daily_dose_mg !== null &&
                        p.target_daily_dose_mg !== undefined && (
                          <div className="muted">
                            {p.current_daily_dose_mg} mg/d of {p.target_daily_dose_mg} mg/d target ({pct}%)
                          </div>
                        )}
                      <div className="v9-meter" aria-hidden="true">
                        <span className="v9-meter-fill" style={{ width: `${pct}%` }} />
                      </div>
                      <div className="v9-cell-note">{p.eligibility_note}</div>
                      <EvidenceRefChips refs={p.evidence_refs} onCiteClick={onCiteClick} />
                    </div>
                  );
                })}
              </div>
            </article>
          </div>
        )}
      </section>

      {/* Immunization Registry & Preventive Advisories */}
      <section className="card v9-scope v9-immunizations">
        <header className="card-header v9-head-wrap">
          <div>
            <span className="eyebrow">CDC ACIP adult immunization schedule · CVX coded FHIR R4</span>
            <h3 className="section-title">Immunization registry &amp; preventive advisories</h3>
          </div>
          {!readOnly && (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setShowImmForm((v) => !v)}
              aria-expanded={showImmForm}
            >
              {showImmForm ? "Close form" : "+ Record vaccine"}
            </button>
          )}
        </header>

        {immOk && <div className="notice notice-ok">{immOk}</div>}
        {immErr && <div className="notice notice-critical">{immErr}</div>}

        {!readOnly && (
          <div className="v9-preset-strip">
            <span className="eyebrow">1-click ACIP presets:</span>
            {VACCINE_PRESETS.map((preset) => (
              <button
                key={preset.cvx}
                type="button"
                className="pill"
                disabled={recording}
                onClick={() => {
                  setVaccineDisplay(preset.display);
                  setCvxCode(preset.cvx);
                  setOccDate(todayIsoDate());
                  setShowImmForm(true);
                }}
              >
                + {preset.label}
              </button>
            ))}
          </div>
        )}

        {!readOnly && showImmForm && (
          <form
            className="v9-lifecycle-box"
            onSubmit={(ev) => {
              ev.preventDefault();
              if (vaccineDisplay.trim().length < 2) return;
              void submitVaccine({
                vaccine_display: vaccineDisplay.trim(),
                cvx_code: cvxCode.trim() || null,
                occurrence_date: occDate.trim() || null,
                lot_number: lotNumber.trim() || null,
              });
            }}
          >
            <div className="field-grid">
              <label className="field">
                <span>Vaccine display name (required)</span>
                <input
                  type="text"
                  className="input input-sm"
                  maxLength={160}
                  value={vaccineDisplay}
                  onChange={(e) => setVaccineDisplay(e.target.value)}
                />
              </label>
              <label className="field">
                <span>CVX code</span>
                <input
                  type="text"
                  inputMode="numeric"
                  className="input input-sm mono"
                  maxLength={5}
                  placeholder="e.g. 216, 197, 141"
                  value={cvxCode}
                  onChange={(e) => setCvxCode(e.target.value)}
                />
              </label>
              <label className="field">
                <span>Administration date</span>
                <input
                  type="date"
                  className="input input-sm"
                  max={todayIsoDate()}
                  value={occDate}
                  onChange={(e) => setOccDate(e.target.value)}
                />
              </label>
              <label className="field">
                <span>Lot number (optional)</span>
                <input
                  type="text"
                  className="input input-sm mono"
                  maxLength={40}
                  placeholder="e.g. LN-2026-PCV20"
                  value={lotNumber}
                  onChange={(e) => setLotNumber(e.target.value)}
                />
              </label>
            </div>
            <div className="v9-btn-row">
              <button
                type="submit"
                className="btn btn-primary btn-sm"
                disabled={recording || vaccineDisplay.trim().length < 2}
              >
                {recording ? "Recording…" : "Save clinician-verified immunization"}
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={recording}
                onClick={() => setShowImmForm(false)}
              >
                Cancel
              </button>
            </div>
          </form>
        )}

        {scores && scores.immunization_advisories.length > 0 && (
          <div className="v9-advisory-list">
            {scores.immunization_advisories.map((adv) => {
              const due = adv.status !== "up_to_date";
              return (
                <div key={adv.advisory_id} className="v9-advisory-row">
                  <div className="v9-stack-xs">
                    <div className="v9-chip-row">
                      <span className={`status status-${due ? "watch" : "ok"}`}>
                        {humanizeToken(adv.status)}
                      </span>
                      <strong>{adv.vaccine_group}</strong>
                      <span className="muted">{adv.guideline_source}</span>
                    </div>
                    <div>{adv.headline}</div>
                    <EvidenceRefChips refs={adv.evidence_refs} onCiteClick={onCiteClick} />
                  </div>
                  {!readOnly && due && adv.recommended_display && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      disabled={recording}
                      onClick={() =>
                        void submitVaccine({
                          vaccine_display: adv.recommended_display!,
                          cvx_code: adv.recommended_cvx ?? null,
                          occurrence_date: todayIsoDate(),
                        })
                      }
                    >
                      Record {adv.recommended_cvx ? `CVX ${adv.recommended_cvx}` : "vaccine"}
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        )}

        {immunizations.length === 0 ? (
          <p className="lcc-empty">No immunizations on file in this snapshot.</p>
        ) : (
          <div className="v9-table-scroll">
            <table className="v9-table">
              <thead>
                <tr>
                  <th>Vaccine &amp; CVX</th>
                  <th>Administered</th>
                  <th>Status &amp; lot</th>
                  <th>Source &amp; provenance</th>
                </tr>
              </thead>
              <tbody>
                {immunizations.map((imm) => {
                  const cite = citationFor(imm.provenance);
                  const unv = imm.trust_tier !== "clinician_verified_ehr";
                  return (
                    <tr key={imm.id}>
                      <td>
                        <div className="v9-cell-title">
                          <strong>{imm.vaccine_display}</strong>
                          {imm.cvx_code && <span className="tag tag-mono">CVX {imm.cvx_code}</span>}
                        </div>
                      </td>
                      <td>{fmtDate(imm.occurrence_time)}</td>
                      <td>
                        <div>{humanizeToken(imm.status)}</div>
                        {(imm.lot_number || imm.performer) && (
                          <div className="muted">
                            {[imm.lot_number ? `Lot ${imm.lot_number}` : null, imm.performer]
                              .filter(Boolean)
                              .join(" · ")}
                          </div>
                        )}
                      </td>
                      <td>
                        <div className="v9-stack-xs">
                          <div>
                            <span className={unv ? "unverified-tag" : "tag"}>
                              {trustTierLabel(imm.trust_tier)}
                            </span>
                          </div>
                          <div>
                            <button
                              type="button"
                              className="cite-chip v9-wrap-chip"
                              onClick={() => onCiteClick(cite)}
                              title={`Inspect ${cite}`}
                            >
                              {imm.provenance.resource_type}/{imm.provenance.resource_id}
                            </button>
                          </div>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 5. CodingAndPriorAuthPanel (§4.3.5)
// ---------------------------------------------------------------------------

export interface CodingAndPriorAuthPanelProps {
  preview: CodingPreviewResponse | null;
  loading: boolean;
  error?: string | null;
  onCiteClick: (citeRef: string) => void;
}

function formatPriorAuthPlainText(pkt: PriorAuthPacket): string {
  const lines: string[] = [
    `PRIOR AUTHORIZATION CLINICAL READINESS PACKET — ${pkt.medication_or_service} (${pkt.rxnorm_or_code})`,
    `Readiness Status: ${pkt.readiness_status.toUpperCase()}`,
    `Indication ICD-10-CM: ${pkt.indication_icd10.join(", ") || "See chart"}`,
    "",
    "CLINICAL JUSTIFICATION:",
    pkt.clinical_justification,
    "",
    "PAYER CRITERIA CHECKLIST:",
    ...pkt.criteria.map(
      (c) =>
        `- [${c.satisfied ? "MET" : "PENDING"}] ${c.label}: ${c.detail}${
          c.evidence_refs.length > 0 ? ` (${c.evidence_refs.join(", ")})` : ""
        }`
    ),
  ];
  if (pkt.missing_actions.length > 0) {
    lines.push("", "REQUIRED ACTIONS BEFORE SUBMISSION:");
    for (const act of pkt.missing_actions) {
      lines.push(`- ${act}`);
    }
  }
  lines.push("", "Generated by NextEHR Documentation Decision Support (Non-auto-billed; clinician attestation required).");
  return lines.join("\n");
}

export function CodingAndPriorAuthPanel({
  preview,
  loading,
  error = null,
  onCiteClick,
}: CodingAndPriorAuthPanelProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const copyPacket = async (pkt: PriorAuthPacket) => {
    try {
      await navigator.clipboard.writeText(formatPriorAuthPlainText(pkt));
      setCopiedId(pkt.packet_id);
      window.setTimeout(() => setCopiedId((cur) => (cur === pkt.packet_id ? null : cur)), 2500);
    } catch {
      // Clipboard API unavailable in non-secure test contexts.
    }
  };

  return (
    <div className="v9-stack">
      <section className="card v9-scope v9-coding">
        <header className="card-header v9-head-wrap">
          <div>
            <span className="eyebrow">2021+ AMA Outpatient E/M MDM (2-of-3 rule) · zero auto-billing</span>
            <h3 className="section-title">Documentation coding &amp; prior authorization preview</h3>
          </div>
          {preview && <span className="tag">Advisory only · clinician attestation required</span>}
        </header>

        {error && <div className="notice notice-critical">{error}</div>}

        {loading && !preview ? (
          <p className="lcc-empty">Evaluating 2021+ AMA MDM elements &amp; ICD-10-CM mappings…</p>
        ) : !preview ? (
          <p className="lcc-empty">Coding preview unavailable.</p>
        ) : (
          <div className="v9-stack">
            <div className="notice notice-info">
              <div className="v9-stack-xs">
                <strong>Non-Auto-Billing Clinical Documentation Support</strong>
                <span>{preview.non_billing_attestation_notice}</span>
                <span className="muted">{preview.mdm.compliance_disclaimer}</span>
              </div>
            </div>

            <div className="v9-mdm-hero">
              <div className="v9-mdm-cpt">
                <span className="eyebrow">Suggested E/M CPT</span>
                <span className="v9-score-num">{preview.mdm.suggested_cpt}</span>
                <span className="tag">{humanizeToken(preview.mdm.mdm_complexity)} MDM</span>
              </div>
              <div className="v9-mdm-meta">
                <div>
                  <span className="eyebrow">2024+ Total-Time Alternative</span>
                  <div>{preview.mdm.time_alternative_threshold}</div>
                </div>
                <div>
                  <div className="v9-chip-row">
                    <span className="eyebrow">HCPCS +G2211 Longitudinal Complexity</span>
                    <span
                      className={`status status-${
                        preview.mdm.g2211_complexity_eligible ? "ok" : "indeterminate"
                      }`}
                    >
                      {preview.mdm.g2211_complexity_eligible ? "G2211 eligible" : "Not eligible"}
                    </span>
                  </div>
                  <div className="muted">{preview.mdm.g2211_rationale}</div>
                </div>
              </div>
            </div>

            <div className="v9-mdm-grid">
              {preview.mdm.elements.map((el) => (
                <article key={el.element} className="v9-subcard">
                  <div className="v9-subcard-head">
                    <span className="eyebrow">{humanizeToken(el.element)}</span>
                    <span
                      className={`status status-${
                        el.level === "high"
                          ? "critical"
                          : el.level === "moderate"
                          ? "watch"
                          : "info"
                      }`}
                    >
                      {humanizeToken(el.level)}
                    </span>
                  </div>
                  <p className="v9-no-margin">{el.rationale}</p>
                  <EvidenceRefChips refs={el.evidence_refs} onCiteClick={onCiteClick} />
                </article>
              ))}
            </div>

            {/* ICD-10-CM Mapped Diagnoses */}
            <div className="v9-subcard">
              <div className="v9-subcard-head">
                <span className="eyebrow">Rule-aware SNOMED CT → ICD-10-CM diagnosis mapping</span>
                <span className="muted">{preview.diagnoses.length} active problem(s)</span>
              </div>
              {preview.diagnoses.length === 0 ? (
                <p className="muted v9-no-margin">No active verified diagnoses mapped.</p>
              ) : (
                <div className="v9-table-scroll">
                  <table className="v9-table">
                    <thead>
                      <tr>
                        <th>ICD-10-CM</th>
                        <th>Description &amp; mapping rule</th>
                        <th>Source condition</th>
                        <th>Provenance</th>
                      </tr>
                    </thead>
                    <tbody>
                      {preview.diagnoses.map((d, idx) => (
                        <tr key={`${d.icd10_code}-${idx}`}>
                          <td className="v9-nowrap">
                            <span className="tag tag-mono">{d.icd10_code}</span>
                          </td>
                          <td>
                            <div className="v9-cell-title">
                              <span>{d.icd10_description}</span>
                              {d.part2_tpo_consent_required && (
                                <span className="status status-critical">
                                  42 CFR Part 2 · TPO billing consent required
                                </span>
                              )}
                            </div>
                            <div className="muted">{d.mapping_rule}</div>
                            {d.coding_warning && (
                              <div className="notice notice-watch v9-compact-notice">{d.coding_warning}</div>
                            )}
                          </td>
                          <td>
                            <div>{d.condition_display}</div>
                            {d.snomed_code && <span className="mono muted">SNOMED {d.snomed_code}</span>}
                          </td>
                          <td>
                            <EvidenceRefChips refs={d.evidence_refs} onCiteClick={onCiteClick} />
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {preview.status_z_codes.length > 0 && (
                <div className="v9-zcodes">
                  <span className="eyebrow">High-risk therapy / status Z-codes</span>
                  <div className="v9-zcode-list">
                    {preview.status_z_codes.map((z, idx) => (
                      <div key={`${z.icd10_code}-${idx}`} className="v9-zcode-item">
                        <span className="tag tag-mono">{z.icd10_code}</span>
                        <span>{z.icd10_description}</span>
                        <EvidenceRefChips refs={z.evidence_refs} onCiteClick={onCiteClick} />
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>

            {/* Prior Auth Readiness Packets */}
            <div className="v9-stack-sm">
              <span className="eyebrow">
                Structured Prior Authorization Readiness Packets ({preview.prior_auth_packets.length})
              </span>
              {preview.prior_auth_packets.length === 0 ? (
                <p className="muted v9-no-margin">
                  No high-tier specialty / PGx / renal-adjusted prior authorization packets triggered for this
                  chart.
                </p>
              ) : (
                preview.prior_auth_packets.map((pkt) => {
                  const ready = pkt.readiness_status === "ready";
                  return (
                    <article key={pkt.packet_id} className="v9-subcard">
                      <div className="v9-subcard-head">
                        <div className="v9-chip-row">
                          <strong>{pkt.medication_or_service}</strong>
                          <span className="tag tag-mono">RxNorm {pkt.rxnorm_or_code}</span>
                          {pkt.indication_icd10.map((icd) => (
                            <span key={icd} className="tag tag-mono">
                              {icd}
                            </span>
                          ))}
                          <span className={`status status-${ready ? "ok" : "watch"}`}>
                            {ready ? "Ready for payer submission" : "Clinical action required"}
                          </span>
                        </div>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => void copyPacket(pkt)}
                        >
                          {copiedId === pkt.packet_id ? <Check size={13} /> : <Copy size={13} />}
                          {copiedId === pkt.packet_id ? "Copied packet" : "Copy PA packet"}
                        </button>
                      </div>

                      <p className="v9-no-margin">
                        <SafeProse text={pkt.clinical_justification} onCiteClick={onCiteClick} />
                      </p>

                      <ul className="v9-comp-list">
                        {pkt.criteria.map((c, ci) => (
                          <li key={`${c.label}-${ci}`} className="v9-comp-row">
                            <div className="v9-comp-main">
                              <span className={`status status-${c.satisfied ? "ok" : "watch"}`}>
                                {c.satisfied ? "Met" : "Pending"}
                              </span>
                              <strong>{c.label}:</strong>
                              <span>{c.detail}</span>
                            </div>
                            <EvidenceRefChips refs={c.evidence_refs} onCiteClick={onCiteClick} />
                          </li>
                        ))}
                      </ul>

                      {pkt.missing_actions.length > 0 && (
                        <div className="notice notice-watch v9-compact-notice">
                          <div className="v9-stack-xs">
                            <strong>Required before payer / pharmacy initiation:</strong>
                            {pkt.missing_actions.map((act, ai) => (
                              <span key={ai}>• {act}</span>
                            ))}
                          </div>
                        </div>
                      )}
                    </article>
                  );
                })
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}

// ---------------------------------------------------------------------------
// Shared Patient AVS Body Renderer (used by HandoffAndAvsDrawer & PatientPage)
// ---------------------------------------------------------------------------

function formatAvsPlainText(avs: PatientAvs): string {
  const lines: string[] = [
    "AFTER-VISIT SUMMARY (NEXTEHR)",
    "",
    avs.plain_language_overview.replace(/\[cite:[^\]]+\]/g, "").trim(),
    "",
    "CURRENT MEDICATIONS:",
    ...(avs.active_medications.length > 0
      ? avs.active_medications.map((m) => `- ${m.medication_name}: ${m.instructions}`)
      : ["- None listed"]),
  ];
  if (avs.changed_or_stopped_medications.length > 0) {
    lines.push("", "STOPPED OR HELD MEDICATIONS:");
    for (const m of avs.changed_or_stopped_medications) {
      lines.push(
        `- [${m.status.toUpperCase()}] ${m.medication_name}${m.change_note ? ` — ${m.change_note}` : ""}`
      );
    }
    if (avs.pharmacy_cancellation_notice) {
      lines.push(`NOTE: ${avs.pharmacy_cancellation_notice}`);
    }
  }
  if (avs.pending_tests_and_referrals.length > 0) {
    lines.push("", "PENDING TESTS & REFERRALS:");
    for (const o of avs.pending_tests_and_referrals) {
      lines.push(`- ${o.display} (${o.category}, ${o.priority})`);
    }
  }
  if (avs.patient_action_items.length > 0) {
    lines.push("", "NEXT STEPS:");
    for (const a of avs.patient_action_items) {
      lines.push(`- ${a.replace(/\[cite:[^\]]+\]/g, "").trim()}`);
    }
  }
  if (avs.return_precautions.length > 0) {
    lines.push("", "WHEN TO SEEK URGENT OR EMERGENCY CARE:");
    for (const r of avs.return_precautions) {
      lines.push(`- ${r}`);
    }
  }
  return lines.join("\n");
}

function AvsStructuredContent({
  avs,
  onCiteClick,
}: {
  avs: PatientAvs;
  onCiteClick?: (citeRef: string) => void;
}) {
  return (
    <div className="v9-stack">
      <div className="v9-prose-box">
        <span className="eyebrow">Visit overview</span>
        <p className="v9-avs-lead">
          <SafeProse text={avs.plain_language_overview} onCiteClick={onCiteClick} />
        </p>
      </div>

      {avs.pharmacy_cancellation_notice && (
        <div className="notice notice-watch">{avs.pharmacy_cancellation_notice}</div>
      )}

      <div className="v9-two-col">
        <div className="v9-subcard">
          <span className="eyebrow">Active medicines ({avs.active_medications.length})</span>
          {avs.active_medications.length === 0 ? (
            <p className="muted v9-no-margin">No active medicines listed.</p>
          ) : (
            <ul className="v9-clean-list">
              {avs.active_medications.map((m, idx) => (
                <li key={`${m.medication_name}-${idx}`} className="v9-clean-item">
                  <div className="v9-chip-row">
                    <strong>{m.medication_name}</strong>
                    <span className="status status-ok">Active</span>
                    {m.citation && onCiteClick && (
                      <button
                        type="button"
                        className="cite-chip"
                        onClick={() => onCiteClick(m.citation!)}
                      >
                        source
                      </button>
                    )}
                  </div>
                  <div className="muted">{m.instructions}</div>
                </li>
              ))}
            </ul>
          )}
        </div>

        <div className="v9-subcard">
          <span className="eyebrow">
            Stopped or held medicines ({avs.changed_or_stopped_medications.length})
          </span>
          {avs.changed_or_stopped_medications.length === 0 ? (
            <p className="muted v9-no-margin">No stopped or held medicines.</p>
          ) : (
            <ul className="v9-clean-list">
              {avs.changed_or_stopped_medications.map((m, idx) => (
                <li key={`${m.medication_name}-${idx}`} className="v9-clean-item">
                  <div className="v9-chip-row">
                    <strong>{m.medication_name}</strong>
                    <span
                      className={`status status-${m.status === "on-hold" ? "watch" : "indeterminate"}`}
                    >
                      {m.status === "on-hold" ? "On-hold" : "Do not take (stopped)"}
                    </span>
                    {m.citation && onCiteClick && (
                      <button
                        type="button"
                        className="cite-chip"
                        onClick={() => onCiteClick(m.citation!)}
                      >
                        source
                      </button>
                    )}
                  </div>
                  {m.change_note && <div className="v9-cell-note">{m.change_note}</div>}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>

      {(avs.pending_tests_and_referrals.length > 0 || avs.immunizations.length > 0) && (
        <div className="v9-two-col">
          <div className="v9-subcard">
            <span className="eyebrow">
              Pending tests &amp; referrals ({avs.pending_tests_and_referrals.length})
            </span>
            {avs.pending_tests_and_referrals.length === 0 ? (
              <p className="muted v9-no-margin">No pending tests or referrals.</p>
            ) : (
              <ul className="v9-clean-list">
                {avs.pending_tests_and_referrals.map((o, idx) => (
                  <li key={`${o.display}-${idx}`} className="v9-clean-item">
                    <div className="v9-chip-row">
                      <strong>{o.display}</strong>
                      <span className="tag">{humanizeToken(o.category)}</span>
                      <span className={`status status-${priorityTone(o.priority)}`}>
                        {humanizeToken(o.priority)}
                      </span>
                      {onCiteClick && EVIDENCE_REF_RE.test(o.citation) && (
                        <button
                          type="button"
                          className="cite-chip"
                          onClick={() => onCiteClick(o.citation)}
                        >
                          source
                        </button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="v9-subcard">
            <span className="eyebrow">Vaccines on file ({avs.immunizations.length})</span>
            {avs.immunizations.length === 0 ? (
              <p className="muted v9-no-margin">No vaccines recorded yet.</p>
            ) : (
              <ul className="v9-clean-list">
                {avs.immunizations.map((v, idx) => (
                  <li key={`${v.vaccine_display}-${idx}`} className="v9-clean-item">
                    <div className="v9-chip-row">
                      <strong>{v.vaccine_display}</strong>
                      <span className="muted">{v.date_display}</span>
                      {onCiteClick && EVIDENCE_REF_RE.test(v.citation) && (
                        <button
                          type="button"
                          className="cite-chip"
                          onClick={() => onCiteClick(v.citation)}
                        >
                          source
                        </button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      )}

      {avs.patient_action_items.length > 0 && (
        <div className="v9-subcard">
          <span className="eyebrow">Your next steps</span>
          <ul className="v9-bullet-list">
            {avs.patient_action_items.map((item, idx) => (
              <li key={idx}>
                <SafeProse text={item} onCiteClick={onCiteClick} />
              </li>
            ))}
          </ul>
        </div>
      )}

      {avs.return_precautions.length > 0 && (
        <div className="notice notice-critical">
          <div className="v9-stack-xs">
            <strong>When to seek urgent care or call 911</strong>
            <ul className="v9-bullet-list">
              {avs.return_precautions.map((rp, idx) => (
                <li key={idx}>{rp}</li>
              ))}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 6. HandoffAndAvsDrawer (§4.3.6)
// ---------------------------------------------------------------------------

export interface HandoffAndAvsDrawerProps {
  open: boolean;
  summary: HandoffSummaryResponse | null;
  loading: boolean;
  error?: string | null;
  onClose: () => void;
  onCiteClick?: (citeRef: string) => void;
}

export function HandoffAndAvsDrawer({
  open,
  summary,
  loading,
  error = null,
  onClose,
  onCiteClick,
}: HandoffAndAvsDrawerProps) {
  const [tab, setTab] = useState<"ipass" | "avs">("ipass");
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!summary) return;
    if (!summary.ipass && tab === "ipass") {
      setTab("avs");
    }
  }, [summary, tab]);

  useEffect(() => {
    if (!open) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        onClose();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  const ipass = summary?.ipass ?? null;
  const activeTab = ipass ? tab : "avs";

  const handleCopy = async () => {
    if (!summary) return;
    const text =
      activeTab === "ipass" && ipass
        ? [
            `I-PASS CLINICIAN HANDOFF (${summary.patient_id})`,
            `I — Illness Severity: ${ipass.illness_severity.toUpperCase()} — ${ipass.severity_rationale}`,
            `P — Patient Summary: ${ipass.patient_summary}`,
            "A — Action List:",
            ...ipass.action_list.map((a) => `- ${a}`),
            "S — Situation Awareness & Contingencies:",
            ...ipass.situation_awareness_and_contingencies.map((s) => `- ${s}`),
            `S — Synthesis Citations: ${ipass.synthesis_citations.join(", ")}`,
          ]
            .join("\n")
            .replace(/\[cite:[^\]]+\]/g, "")
        : formatAvsPlainText(summary.patient_avs);
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2200);
    } catch {
      // Ignore clipboard failures in headless browsers.
    }
  };

  return (
    <div
      className="drawer-backdrop"
      onMouseDown={(ev) => {
        if (ev.target === ev.currentTarget) onClose();
      }}
    >
      <aside
        className="drawer-panel is-wide"
        role="dialog"
        aria-modal="true"
        aria-labelledby="v9-handoff-drawer-title"
      >
        <header className="drawer-head">
          <div>
            <span className="eyebrow">Audience-authorized clinical synthesis</span>
            <h2 id="v9-handoff-drawer-title" className="section-title">
              I-PASS Clinician Handoff &amp; Patient AVS
            </h2>
          </div>
          <div className="v9-toolbar">
            {summary && (
              <>
                <button type="button" className="btn btn-sm" onClick={() => void handleCopy()}>
                  {copied ? <Check size={13} /> : <Copy size={13} />}
                  {copied ? "Copied" : "Copy"}
                </button>
                <button type="button" className="btn btn-sm" onClick={() => window.print()}>
                  <Printer size={13} />
                  Print
                </button>
              </>
            )}
            <button
              type="button"
              className="btn btn-ghost btn-sm btn-icon"
              aria-label="Close drawer"
              onClick={onClose}
            >
              <X size={16} />
            </button>
          </div>
        </header>

        <div className="drawer-body">
          {ipass && (
            <div className="seg" role="tablist" aria-label="Handoff and AVS views">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "ipass"}
                className={`seg-btn${activeTab === "ipass" ? " is-active" : ""}`}
                onClick={() => setTab("ipass")}
              >
                Clinician I-PASS handoff
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab === "avs"}
                className={`seg-btn${activeTab === "avs" ? " is-active" : ""}`}
                onClick={() => setTab("avs")}
              >
                Patient After-Visit Summary (AVS)
              </button>
            </div>
          )}

          {error && <div className="notice notice-critical">{error}</div>}
          {summary?.privacy_notice && (
            <div className="notice notice-indeterminate">{summary.privacy_notice}</div>
          )}

          {loading && !summary ? (
            <p className="lcc-empty">Compiling authorized handoff &amp; After-Visit Summary…</p>
          ) : !summary ? (
            <p className="lcc-empty">No summary loaded.</p>
          ) : activeTab === "ipass" && ipass ? (
            <div className="v9-stack">
              <div className="v9-subcard">
                <div className="v9-subcard-head">
                  <span className="eyebrow">I — Illness severity</span>
                  <span
                    className={`status status-${
                      ipass.illness_severity === "unstable"
                        ? "critical"
                        : ipass.illness_severity === "watcher"
                        ? "watch"
                        : "ok"
                    }`}
                  >
                    {humanizeToken(ipass.illness_severity)}
                  </span>
                </div>
                <p className="v9-no-margin">
                  <SafeProse text={ipass.severity_rationale} onCiteClick={onCiteClick} />
                </p>
              </div>

              <div className="v9-subcard">
                <span className="eyebrow">P — Patient summary</span>
                <p className="v9-no-margin">
                  <SafeProse text={ipass.patient_summary} onCiteClick={onCiteClick} />
                </p>
              </div>

              <div className="v9-subcard">
                <span className="eyebrow">A — Action list ({ipass.action_list.length})</span>
                <ul className="v9-bullet-list">
                  {ipass.action_list.map((act, idx) => (
                    <li key={idx}>
                      <SafeProse text={act} onCiteClick={onCiteClick} />
                    </li>
                  ))}
                </ul>
              </div>

              <div className="v9-subcard">
                <span className="eyebrow">S — Situation awareness &amp; contingency plans</span>
                <ul className="v9-bullet-list">
                  {ipass.situation_awareness_and_contingencies.map((item, idx) => (
                    <li key={idx}>
                      <SafeProse text={item} onCiteClick={onCiteClick} />
                    </li>
                  ))}
                </ul>
              </div>

              <div className="v9-subcard">
                <span className="eyebrow">
                  S — Synthesis provenance ({ipass.synthesis_citations.length} verified refs)
                </span>
                <EvidenceRefChips refs={ipass.synthesis_citations} onCiteClick={onCiteClick} />
              </div>
            </div>
          ) : (
            <AvsStructuredContent avs={summary.patient_avs} onCiteClick={onCiteClick} />
          )}
        </div>
      </aside>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 7 & 8. Hti1DsiPanel (+ Hti1DsiCards alias) & Hti1DsiDrawer (§4.3.7 & §4.3.8)
// ---------------------------------------------------------------------------

export interface Hti1DsiPanelProps {
  attributes?: Hti1DsiAttributesResponse | null;
  data?: Hti1DsiAttributesResponse | null;
  loading?: boolean;
  error?: string | null;
}

export type Hti1DsiCardsProps = Hti1DsiPanelProps;

export function Hti1DsiPanel({
  attributes = null,
  data = null,
  loading = false,
  error = null,
}: Hti1DsiPanelProps) {
  const resolved = attributes ?? data ?? null;
  const [kindFilter, setKindFilter] = useState<"all" | DsiKind>("all");

  const filteredInterventions = useMemo(() => {
    if (!resolved) return [];
    if (kindFilter === "all") return resolved.interventions;
    return resolved.interventions.filter((c) => c.kind === kindFilter);
  }, [resolved, kindFilter]);

  return (
    <section className="card v9-scope v9-dsi">
      <header className="card-header v9-head-wrap">
        <div>
          <span className="eyebrow">ONC HTI-1 · 45 CFR 170.315(b)(11) Transparency</span>
          <h3 className="section-title">Decision Support Intervention (DSI) Source Attributes</h3>
        </div>
        {resolved && (
          <div className="seg seg-sm" role="tablist" aria-label="DSI category filter">
            <button
              type="button"
              role="tab"
              aria-selected={kindFilter === "all"}
              className={`seg-btn${kindFilter === "all" ? " is-active" : ""}`}
              onClick={() => setKindFilter("all")}
            >
              All ({resolved.interventions.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={kindFilter === "evidence_based"}
              className={`seg-btn${kindFilter === "evidence_based" ? " is-active" : ""}`}
              onClick={() => setKindFilter("evidence_based")}
            >
              Evidence-based
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={kindFilter === "predictive_generative"}
              className={`seg-btn${kindFilter === "predictive_generative" ? " is-active" : ""}`}
              onClick={() => setKindFilter("predictive_generative")}
            >
              Predictive &amp; generative
            </button>
          </div>
        )}
      </header>

      {error && <div className="notice notice-critical">{error}</div>}

      {loading && !resolved ? (
        <p className="lcc-empty">Loading ONC HTI-1 §170.315(b)(11) source attributes…</p>
      ) : !resolved ? (
        <p className="lcc-empty">Sign in to inspect live ONC HTI-1 DSI source attributes.</p>
      ) : (
        <div className="v9-stack">
          <div className="notice notice-info">
            <div className="v9-stack-xs">
              <strong>{resolved.schema_statement}</strong>
              <span>{resolved.regulatory_note}</span>
            </div>
          </div>

          <div className="v9-dsi-meta-bar">
            <span className="tag tag-mono">Runtime v{resolved.runtime_version}</span>
            <span className="tag tag-mono">{resolved.policy_engine_version}</span>
            <span className="tag tag-mono">
              {resolved.terminology_manifest.pack_id} ({resolved.terminology_manifest.version}) · SHA{" "}
              {resolved.terminology_manifest.dataset_sha256.slice(0, 12)}…
            </span>
            <span className="tag">
              LLM: {resolved.active_llm_provider} ({resolved.llm_baa_eligible ? "BAA-eligible" : "Synthetic-only"})
            </span>
            <span className="tag">Data class: {resolved.data_class}</span>
          </div>

          {resolved.content_governance.length > 0 && (
            <div className="v9-subcard">
              <span className="eyebrow">Clinical content &amp; rule governance manifest</span>
              <div className="v9-table-scroll">
                <table className="v9-table">
                  <thead>
                    <tr>
                      <th>Artifact</th>
                      <th>Version</th>
                      <th>Clinical owner</th>
                      <th>Effective date</th>
                    </tr>
                  </thead>
                  <tbody>
                    {resolved.content_governance.map((cg) => (
                      <tr key={cg.artifact_id}>
                        <td>
                          <strong>{cg.title}</strong>{" "}
                          <span className="mono muted">({cg.artifact_id})</span>
                        </td>
                        <td>
                          <span className="tag tag-mono">{cg.version}</span>
                        </td>
                        <td>{cg.clinical_owner}</td>
                        <td className="v9-nowrap">{cg.source_effective_date}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          <div className="v9-dsi-grid">
            {filteredInterventions.map((card) => {
              const isPred = card.kind === "predictive_generative";
              return (
                <article key={card.dsi_id} className="v9-subcard v9-dsi-card">
                  <div className="v9-subcard-head">
                    <div className="v9-chip-row">
                      <span className={`status status-${isPred ? "watch" : "ok"}`}>
                        {isPred ? "Predictive / Generative DSI" : "Evidence-Based DSI"}
                      </span>
                      <span className="tag tag-mono">{card.dsi_id}</span>
                      <span className="tag tag-mono">v{card.version}</span>
                    </div>
                  </div>
                  <h4 className="v9-subcard-title">{card.title}</h4>
                  <div className="muted">{card.developer_and_funding}</div>

                  <dl className="v9-dsi-dl">
                    <dt>Intended use</dt>
                    <dd>{card.intended_use}</dd>
                    <dt>Target population</dt>
                    <dd>{card.target_population}</dd>
                    <dt>Input trust boundary</dt>
                    <dd>{card.input_data_and_trust_boundary}</dd>
                    <dt>FDA CDS &amp; output posture</dt>
                    <dd>{card.output_and_fda_cds_posture}</dd>
                  </dl>

                  <details className="v9-dsi-details">
                    <summary>
                      FAVES intervention risk management, cautions &amp; bibliography (
                      {card.bibliographic_citations.length})
                    </summary>
                    <div className="v9-stack-sm v9-pt-sm">
                      <dl className="v9-dsi-dl">
                        <dt>Validity &amp; testing</dt>
                        <dd>{card.risk_management.validity_and_testing}</dd>
                        <dt>Fairness &amp; equity</dt>
                        <dd>{card.risk_management.fairness_and_equity}</dd>
                        <dt>Safety &amp; human gate</dt>
                        <dd>{card.risk_management.safety_and_human_gate}</dd>
                        <dt>Security &amp; privacy</dt>
                        <dd>{card.risk_management.security_and_privacy}</dd>
                        <dt>Review cadence</dt>
                        <dd>{card.risk_management.governance_and_review_cadence}</dd>
                      </dl>
                      {card.out_of_scope_and_cautions.length > 0 && (
                        <div>
                          <span className="eyebrow">Out-of-scope cautions</span>
                          <ul className="v9-bullet-list">
                            {card.out_of_scope_and_cautions.map((c, idx) => (
                              <li key={idx}>{c}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {card.bibliographic_citations.length > 0 && (
                        <div>
                          <span className="eyebrow">Bibliographic &amp; guideline citations</span>
                          <ul className="v9-bullet-list">
                            {card.bibliographic_citations.map((b, idx) => (
                              <li key={idx}>{b}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  </details>
                </article>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
}

/** Alias exported for PilotPage / brief compatibility. */
export const Hti1DsiCards = Hti1DsiPanel;

export interface Hti1DsiDrawerProps {
  open: boolean;
  attributes: Hti1DsiAttributesResponse | null;
  loading: boolean;
  error?: string | null;
  onClose: () => void;
}

export function Hti1DsiDrawer({
  open,
  attributes,
  loading,
  error = null,
  onClose,
}: Hti1DsiDrawerProps) {
  useEffect(() => {
    if (!open) return;
    const onKey = (ev: KeyboardEvent) => {
      if (ev.key === "Escape") {
        ev.preventDefault();
        onClose();
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="drawer-backdrop"
      onMouseDown={(ev) => {
        if (ev.target === ev.currentTarget) onClose();
      }}
    >
      <aside
        className="drawer-panel is-wide"
        role="dialog"
        aria-modal="true"
        aria-labelledby="v9-dsi-drawer-title"
      >
        <header className="drawer-head">
          <div>
            <span className="eyebrow">Regulatory transparency · 45 CFR 170.315(b)(11)</span>
            <h2 id="v9-dsi-drawer-title" className="section-title">
              ONC HTI-1 DSI Source Attributes
            </h2>
          </div>
          <button
            type="button"
            className="btn btn-ghost btn-sm btn-icon"
            aria-label="Close HTI-1 DSI drawer"
            onClick={onClose}
          >
            <X size={16} />
          </button>
        </header>
        <div className="drawer-body">
          <Hti1DsiPanel attributes={attributes} loading={loading} error={error} />
        </div>
      </aside>
    </div>
  );
}

// ---------------------------------------------------------------------------
// 9. PatientAvsAndVaccinesPanel (§4.3.9 — PatientPage)
// ---------------------------------------------------------------------------

export interface PatientAvsAndVaccinesPanelProps {
  chart: CompiledChart;
  summary: HandoffSummaryResponse | null;
  loading: boolean;
  error?: string | null;
  onCiteClick: (citeRef: string) => void;
}

export function PatientAvsAndVaccinesPanel({
  chart,
  summary,
  loading,
  error = null,
  onCiteClick,
}: PatientAvsAndVaccinesPanelProps) {
  const [copied, setCopied] = useState(false);
  const immunizations = chart.immunizations ?? [];
  const orders = chart.service_requests ?? [];

  const handleCopy = async () => {
    if (!summary) return;
    try {
      await navigator.clipboard.writeText(formatAvsPlainText(summary.patient_avs));
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2200);
    } catch {
      // Ignore clipboard failures in headless contexts.
    }
  };

  return (
    <div className="v9-stack">
      <section className="card v9-scope v9-patient-avs">
        <header className="card-header v9-head-wrap">
          <div>
            <span className="eyebrow">Your plain-language care plan</span>
            <h3 className="section-title">After-Visit Summary</h3>
          </div>
          {summary && (
            <div className="v9-toolbar">
              <button type="button" className="btn btn-sm" onClick={() => void handleCopy()}>
                {copied ? <Check size={13} /> : <Copy size={13} />}
                {copied ? "Copied" : "Copy summary"}
              </button>
              <button type="button" className="btn btn-sm" onClick={() => window.print()}>
                <Printer size={13} />
                Print
              </button>
            </div>
          )}
        </header>

        {error && <div className="notice notice-critical">{error}</div>}
        {summary?.privacy_notice && (
          <div className="notice notice-indeterminate">{summary.privacy_notice}</div>
        )}

        {loading && !summary ? (
          <p className="lcc-empty">Preparing your After-Visit Summary…</p>
        ) : summary ? (
          <AvsStructuredContent avs={summary.patient_avs} onCiteClick={onCiteClick} />
        ) : (
          <p className="lcc-empty">After-Visit Summary unavailable.</p>
        )}
      </section>

      <section className="card v9-scope v9-patient-imm">
        <header className="card-header">
          <div>
            <span className="eyebrow">FHIR R4 Immunization records</span>
            <h3 className="section-title">Your immunizations ({immunizations.length})</h3>
          </div>
        </header>
        {immunizations.length === 0 ? (
          <p className="lcc-empty">No immunization records on file yet.</p>
        ) : (
          <div className="v9-table-scroll">
            <table className="v9-table">
              <thead>
                <tr>
                  <th>Vaccine</th>
                  <th>Date</th>
                  <th>Status</th>
                  <th>Source</th>
                  <th>Record</th>
                </tr>
              </thead>
              <tbody>
                {immunizations.map((imm) => {
                  const cite = citationFor(imm.provenance);
                  return (
                    <tr key={imm.id}>
                      <td>
                        <strong>{imm.vaccine_display}</strong>{" "}
                        {imm.cvx_code && <span className="tag tag-mono">CVX {imm.cvx_code}</span>}
                      </td>
                      <td className="v9-nowrap">{fmtDate(imm.occurrence_time)}</td>
                      <td>{humanizeToken(imm.status)}</td>
                      <td>
                        <span className="tag">{trustTierLabel(imm.trust_tier)}</span>
                      </td>
                      <td>
                        <button
                          type="button"
                          className="cite-chip"
                          onClick={() => onCiteClick(cite)}
                        >
                          {imm.provenance.resource_type}/{imm.provenance.resource_id}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {orders.length > 0 && (
        <section className="card v9-scope v9-patient-orders">
          <header className="card-header">
            <div>
              <span className="eyebrow">Ordered tests &amp; specialist referrals</span>
              <h3 className="section-title">Pending orders ({orders.length})</h3>
            </div>
          </header>
          <div className="v9-table-scroll">
            <table className="v9-table">
              <thead>
                <tr>
                  <th>Test or referral</th>
                  <th>Type</th>
                  <th>Priority</th>
                  <th>Ordered</th>
                  <th>Record</th>
                </tr>
              </thead>
              <tbody>
                {orders.map((sr) => {
                  const cite = citationFor(sr.provenance);
                  return (
                    <tr key={sr.id}>
                      <td>
                        <strong>{sr.display}</strong>
                        {sr.reason_text && <div className="muted">{sr.reason_text}</div>}
                      </td>
                      <td>
                        <span className="tag">{humanizeToken(sr.category)}</span>
                      </td>
                      <td>
                        <span className={`status status-${priorityTone(sr.priority)}`}>
                          {humanizeToken(sr.priority)}
                        </span>
                      </td>
                      <td className="v9-nowrap">{fmtDate(sr.authored_on)}</td>
                      <td>
                        <button
                          type="button"
                          className="cite-chip"
                          onClick={() => onCiteClick(cite)}
                        >
                          {sr.provenance.resource_type}/{sr.provenance.resource_id}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 10. PatientCareTeamMessagesPanel (§4.3.10 — PatientPage)
// ---------------------------------------------------------------------------

export interface PatientCareTeamMessagesPanelProps {
  data: PatientMessagesResponse | null;
  loading: boolean;
  sending: boolean;
  error?: string | null;
  onSend: (subject: string, body: string) => Promise<SendPatientMessageResponse | void>;
  onRefresh: () => void;
}

const MESSAGE_TOPIC_CHIPS: readonly { label: string; subject: string }[] = [
  { label: "Home BP readings", subject: "Home blood pressure readings check-in" },
  { label: "Medication question", subject: "Question about my current medications" },
  { label: "Lab / test follow-up", subject: "Follow-up question on recent lab tests" },
];

export function PatientCareTeamMessagesPanel({
  data,
  loading,
  sending,
  error = null,
  onSend,
  onRefresh,
}: PatientCareTeamMessagesPanelProps) {
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [localErr, setLocalErr] = useState<string | null>(null);
  const [sentNotice, setSentNotice] = useState<string | null>(null);
  const [triggeredRedFlag, setTriggeredRedFlag] = useState<string | null>(null);

  const handleSubmit = async (ev: FormEvent) => {
    ev.preventDefault();
    if (sending) return;
    const cleanSub = subject.trim();
    const cleanBody = body.trim();
    if (cleanSub.length < 2 || cleanBody.length < 2) {
      setLocalErr("Please enter both a subject and a message (at least 2 characters each).");
      return;
    }
    setLocalErr(null);
    setSentNotice(null);
    setTriggeredRedFlag(null);
    try {
      const res = await onSend(cleanSub, cleanBody);
      setSubject("");
      setBody("");
      if (res && res.red_flag?.triggered) {
        setTriggeredRedFlag(res.red_flag.emergency_banner);
      } else {
        setSentNotice("Your encrypted message was delivered to your clinician's In Basket.");
      }
    } catch (e) {
      setLocalErr(e instanceof Error ? e.message : String(e));
    }
  };

  const handleComposerKeyDown = (ev: ReactKeyboardEvent<HTMLTextAreaElement>) => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
      ev.preventDefault();
      if (subject.trim().length >= 2 && body.trim().length >= 2 && !sending) {
        void handleSubmit(ev as unknown as FormEvent);
      }
    }
  };

  const messages = data?.messages ?? [];
  const disclaimer =
    data?.emergency_disclaimer ||
    "Do not use portal messaging for medical emergencies. If you have chest pain, trouble breathing, stroke symptoms, severe bleeding, or thoughts of self-harm, call 911 or 988 immediately.";

  return (
    <div className="v9-stack">
      <section className="card v9-scope v9-patient-msg">
        <header className="card-header v9-head-wrap">
          <div>
            <span className="eyebrow">Encrypted care-team messaging · clinician In Basket</span>
            <h3 className="section-title">Message your care team</h3>
          </div>
          <button type="button" className="btn btn-ghost btn-sm" disabled={loading} onClick={onRefresh}>
            <RefreshCw size={13} />
            Refresh
          </button>
        </header>

        {/* Permanent non-emergency 911/988 banner ABOVE composer before typing */}
        <div className="notice notice-watch" role="note">
          <div className="v9-stack-xs">
            <strong>Non-Emergency Messaging Only (Call 911 / 988 for Emergencies)</strong>
            <span>{disclaimer}</span>
          </div>
        </div>

        {triggeredRedFlag && (
          <div className="notice notice-critical" role="alert">
            <div className="v9-stack-xs">
              <strong>Urgent Symptom Alert — Escalated to Stat Clinician Triage</strong>
              <span>{triggeredRedFlag}</span>
            </div>
          </div>
        )}

        {sentNotice && <div className="notice notice-ok">{sentNotice}</div>}
        {(error || localErr) && <div className="notice notice-critical">{error || localErr}</div>}

        <form className="v9-stack-sm" onSubmit={handleSubmit}>
          <div className="v9-pills">
            {MESSAGE_TOPIC_CHIPS.map((chip) => (
              <button
                key={chip.label}
                type="button"
                className="pill"
                onClick={() => setSubject(chip.subject)}
              >
                {chip.label}
              </button>
            ))}
          </div>
          <label className="field">
            <span>Subject (2–140 characters)</span>
            <input
              type="text"
              className="input"
              maxLength={140}
              placeholder="Brief topic (e.g. Home blood pressure readings)"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
            />
          </label>
          <label className="field">
            <span>Message to care team (2–2,000 characters)</span>
            <textarea
              className="input"
              rows={4}
              maxLength={2000}
              placeholder="Share non-urgent questions, home vitals, or follow-up notes…"
              value={body}
              onChange={(e) => setBody(e.target.value)}
              onKeyDown={handleComposerKeyDown}
            />
          </label>
          <div className="v9-btn-row">
            <button
              type="submit"
              className="btn btn-primary"
              disabled={sending || subject.trim().length < 2 || body.trim().length < 2}
            >
              {sending ? "Encrypting & sending…" : "Send to care team"}
            </button>
          </div>
        </form>
      </section>

      <section className="card v9-scope v9-patient-threads">
        <header className="card-header">
          <div>
            <span className="eyebrow">Vault message history</span>
            <h3 className="section-title">Your conversations ({messages.length})</h3>
          </div>
        </header>
        {loading && !data ? (
          <p className="lcc-empty">Loading your encrypted messages…</p>
        ) : messages.length === 0 ? (
          <p className="lcc-empty">No messages sent yet.</p>
        ) : (
          <div className="v9-stack-sm">
            {messages.map((msg) => (
              <article key={msg.item_id} className="v9-subcard">
                <div className="v9-subcard-head">
                  <div className="v9-chip-row">
                    <strong>{msg.subject}</strong>
                    {msg.priority === "stat" && (
                      <span className="status status-critical">Stat triage</span>
                    )}
                    <span className="tag">
                      {msg.status === "resolved"
                        ? "Resolved"
                        : msg.status === "acknowledged"
                        ? "Reviewed by clinic"
                        : "Sent to clinic"}
                    </span>
                  </div>
                  <span className="muted">{fmtDateTime(msg.created_at)}</span>
                </div>
                {msg.red_flag?.triggered && (
                  <div className="notice notice-critical v9-compact-notice">
                    {msg.red_flag.emergency_banner}
                  </div>
                )}
                <p className="v9-no-margin">{msg.body}</p>
                {msg.replies.length > 0 && (
                  <div className="v9-thread">
                    {msg.replies.map((rep) => (
                      <div key={rep.reply_id} className="v9-reply-bubble">
                        <div className="v9-reply-head">
                          <strong>{rep.author_display}</strong>
                          <span className="tag">{humanizeToken(rep.author_kind)}</span>
                          <span className="muted">{fmtDateTime(rep.created_at)}</span>
                        </div>
                        <div className="v9-reply-body">
                          {rep.body.replace(/\[cite:[^\]]+\]/g, "").trim()}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </article>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
