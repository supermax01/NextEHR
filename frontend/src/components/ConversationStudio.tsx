import "../styles/clinical_v11.css";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  AudioLines,
  CheckCircle2,
  FileCheck2,
  FileText,
  MessageSquare,
  Mic,
  MicOff,
  Play,
  Plus,
  RotateCcw,
  Save,
  Send,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Square,
  Trash2,
  Upload,
} from "lucide-react";
import { api, ApiError } from "../api";
import {
  AgendaItemStatus,
  ClaimVerificationStatus,
  ConsentMode,
  ConversationAnalysisResult,
  ConversationContextResponse,
  ConversationSafetyVerdict,
  ConversationUtterance,
  EncounterConversationRecord,
  LinkedSoapClaim,
  LinkedSoapNote,
  MedicationActionType,
  PatientVisitAgenda,
  PatientVisitSummary,
  PendedDraftOrderKind,
  RecordingConsentRecord,
  SensitivityTag,
  SimulatedEncounterScript,
  SpeakerRole,
  SpokenMedicationAlert,
  TeachBackItem,
  VisitAgendaItem,
  VisitAgendaItemInput,
} from "../types";
import { CitedText } from "./ClinicalCards";

// ============================================================================
// Exact Locked Exported Props Contracts (Stage 2B <-> Stage 2C)
// ============================================================================

export interface ClinicianConversationStudioProps {
  patientId: string;
  patientName: string;
  facilityId?: string;
  clinicianJwt?: string;
  clinicianId: string;
  readOnly?: boolean;
  replayMode?: boolean;
  canSignNote?: boolean;
  canPrescribe?: boolean;
  onCiteSelect?: (ref: string) => void;
  onStageOrder: (order: PendedDraftOrderKind, sourceReadsetSha256?: string) => Promise<void>;
  onStageNote: (
    note: { title: string; note_text: string; assessment_summary: string },
    sourceReadsetSha256?: string
  ) => Promise<void>;
}

export interface PatientConversationHubProps {
  patientId: string;
  patientJwt: string;
  onAskCompanion?: (prompt: string) => void;
  onMessageCareTeam?: () => void;
}

// ============================================================================
// Minimal Typed Browser Web Speech API Contracts (Zero `any`)
// ============================================================================

interface BrowserSpeechAlternative {
  readonly transcript: string;
  readonly confidence: number;
}

interface BrowserSpeechResult {
  readonly isFinal: boolean;
  readonly length: number;
  readonly [index: number]: BrowserSpeechAlternative;
}

interface BrowserSpeechResultList {
  readonly length: number;
  readonly [index: number]: BrowserSpeechResult;
}

interface BrowserSpeechRecognitionEvent {
  readonly resultIndex: number;
  readonly results: BrowserSpeechResultList;
}

interface BrowserSpeechRecognitionErrorEvent {
  readonly error: string;
  readonly message?: string;
}

interface BrowserSpeechRecognitionInstance {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  onresult: ((ev: BrowserSpeechRecognitionEvent) => void) | null;
  onerror: ((ev: BrowserSpeechRecognitionErrorEvent) => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
  abort: () => void;
}

type BrowserSpeechRecognitionConstructor = new () => BrowserSpeechRecognitionInstance;

function getSpeechRecognitionConstructor(): BrowserSpeechRecognitionConstructor | null {
  if (typeof window === "undefined") return null;
  const win = window as unknown as {
    SpeechRecognition?: BrowserSpeechRecognitionConstructor;
    webkitSpeechRecognition?: BrowserSpeechRecognitionConstructor;
  };
  return win.SpeechRecognition ?? win.webkitSpeechRecognition ?? null;
}

// ============================================================================
// Pure Formatting & Clinical Grounding Helpers
// ============================================================================

type RightStudioTab = "safety" | "soap" | "pvs";

const CONSENT_MODE_OPTIONS: readonly { value: ConsentMode; label: string }[] = [
  { value: "verbal_confirmed", label: "Verbal consent confirmed" },
  { value: "written_signed", label: "Written / e-signed consent" },
  { value: "transcript_only_no_audio", label: "Transcript only (no audio retained)" },
];

const SPEAKER_OPTIONS: readonly { value: SpeakerRole; label: string }[] = [
  { value: "clinician", label: "Clinician" },
  { value: "patient", label: "Patient" },
  { value: "caregiver", label: "Caregiver" },
];

const SOAP_SECTIONS: readonly string[] = ["Subjective", "Objective", "Assessment", "Plan"];

const AGENDA_CATEGORIES: readonly { value: string; label: string }[] = [
  { value: "medication", label: "Medication" },
  { value: "symptoms", label: "Symptoms" },
  { value: "labs", label: "Labs" },
  { value: "care_plan", label: "Care plan" },
];

function formatErrorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (
      err.parsedBody &&
      typeof err.parsedBody === "object" &&
      "message" in err.parsedBody &&
      typeof (err.parsedBody as { message?: unknown }).message === "string"
    ) {
      return (err.parsedBody as { message: string }).message;
    }
    if (
      err.parsedBody &&
      typeof err.parsedBody === "object" &&
      "error" in err.parsedBody &&
      typeof (err.parsedBody as { error?: unknown }).error === "string"
    ) {
      return (err.parsedBody as { error: string }).error;
    }
    return err.message;
  }
  if (err instanceof Error) {
    const trimmed = err.message.trim();
    if (trimmed.startsWith("{")) {
      try {
        const parsed = JSON.parse(trimmed) as { message?: string; error?: string };
        if (parsed.message) return parsed.message;
        if (parsed.error) return parsed.error;
      } catch {
        // Fallback to raw message
      }
    }
    return err.message;
  }
  return String(err);
}

function normalizeCiteRef(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith("[cite:") && trimmed.endsWith("]")) {
    return trimmed.slice(6, -1).trim();
  }
  return trimmed;
}

/**
 * Formats internal utterance IDs (`utt-1`, `U01`, etc.) as compact clinical badge labels (`U01`, `U02`)
 * while preserving the underlying `utterance_id` string untouched for backend linkage.
 */
function formatUtteranceLabel(utteranceId: string, fallbackIndex?: number): string {
  const m = /^(?:utt-|u)(\d+)$/i.exec(utteranceId.trim());
  if (m) {
    const num = Number.parseInt(m[1], 10);
    if (Number.isFinite(num) && num > 0) {
      return `U${String(num).padStart(2, "0")}`;
    }
  }
  if (fallbackIndex !== undefined) {
    return `U${String(fallbackIndex + 1).padStart(2, "0")}`;
  }
  return utteranceId.toUpperCase();
}

function formatMsTimestamp(ms: number): string {
  const safeSec = Math.max(0, Math.floor(ms / 1000));
  const mins = Math.floor(safeSec / 60);
  const secs = safeSec % 60;
  return `${String(mins).padStart(2, "0")}:${String(secs).padStart(2, "0")}`;
}

function formatIsoTimestamp(iso?: string | null): string {
  if (!iso) return "";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function formatSpeakerLabel(role: SpeakerRole): string {
  switch (role) {
    case "clinician":
      return "Clinician";
    case "patient":
      return "Patient";
    case "caregiver":
      return "Caregiver";
  }
}

function formatSensitivityLabel(tag: SensitivityTag): string {
  switch (tag) {
    case "substance_use_part2":
      return "42 CFR Part 2 · SUD";
    case "behavioral_health":
      return "Behavioral Health";
    case "reproductive_health":
      return "Reproductive Health";
    case "hiv_sti":
      return "HIV / STI";
    case "genetic":
      return "Genetic / PGx";
    case "unstructured_narrative":
      return "Sensitive Narrative";
  }
}

function formatVerdictLabel(verdict: ConversationSafetyVerdict): string {
  switch (verdict) {
    case "block":
      return "Block";
    case "withdrawal_risk":
      return "Withdrawal Risk";
    case "indeterminate":
      return "Indeterminate";
    case "warn":
      return "Warn";
    case "pass":
      return "Pass";
  }
}

function formatClaimStatusLabel(status: ClaimVerificationStatus): string {
  switch (status) {
    case "direct_transcript":
      return "DirectTranscript";
    case "chart_verified":
      return "ChartVerified";
    case "clinical_inference":
      return "ClinicalInference";
    case "unsupported_flag":
      return "UnsupportedFlag";
  }
}

function formatMedActionLabel(action: MedicationActionType): string {
  switch (action) {
    case "start":
      return "Start";
    case "adjust":
      return "Adjust";
    case "continue":
      return "Continue";
    case "hold":
      return "Hold";
    case "stop":
      return "Stop";
    case "avoid":
      return "Avoid";
  }
}

function formatAgendaStatusLabel(status: AgendaItemStatus): string {
  switch (status) {
    case "addressed":
      return "Addressed";
    case "deferred":
      return "Deferred";
    case "unaddressed":
      return "Unaddressed";
  }
}

function humanizeCategory(cat: string): string {
  if (!cat) return "general";
  return cat.replace(/_/g, " ");
}

/**
 * Renders a LinkedSoapNote into deterministic SOAP note text where `[cite:...]` provenance tokens
 * sit cleanly inside each sentence prior to the terminal period (satisfying `verify_grounding`).
 */
function renderSoapNoteForStaging(soap: LinkedSoapNote): {
  title: string;
  note_text: string;
  assessment_summary: string;
} {
  const blocks: string[] = [];
  const handledClaimIds = new Set<string>();

  const pushSection = (sectionLabel: string, secClaims: LinkedSoapClaim[]) => {
    if (secClaims.length === 0) return;
    const lines = secClaims.map((c) => {
      handledClaimIds.add(c.claim_id);
      const base = c.text.trim().replace(/\.+$/, "");
      const cites = c.evidence_chart_cites
        .map((cite) => `[cite:${normalizeCiteRef(cite)}]`)
        .join(" ");
      return cites ? `- ${base} ${cites}.` : `- ${base}.`;
    });
    blocks.push(`${sectionLabel}:\n${lines.join("\n")}`);
  };

  for (const sec of SOAP_SECTIONS) {
    const matching = soap.claims.filter((c) => c.section.toLowerCase() === sec.toLowerCase());
    pushSection(sec, matching);
  }

  const remaining = soap.claims.filter((c) => !handledClaimIds.has(c.claim_id));
  if (remaining.length > 0) {
    pushSection("Additional Clinical Notes", remaining);
  }

  const assessmentClaims = soap.claims.filter(
    (c) => c.section.toLowerCase() === "assessment" || c.section.toLowerCase() === "plan"
  );
  const assessmentSummary =
    assessmentClaims.length > 0
      ? assessmentClaims
          .slice(0, 3)
          .map((c) => c.text.trim())
          .join(" ")
      : soap.safety_banner_summary;

  return {
    title: soap.title || "Linked-Evidence Encounter SOAP Note",
    note_text: blocks.join("\n\n"),
    assessment_summary: assessmentSummary || "Linked-evidence encounter assessment.",
  };
}

function nextUtteranceId(existing: ConversationUtterance[]): string {
  let maxNum = 0;
  for (const u of existing) {
    const m = /^(?:utt-|u)(\d+)$/i.exec(u.utterance_id.trim());
    if (m) {
      const n = Number.parseInt(m[1], 10);
      if (Number.isFinite(n) && n > maxNum) maxNum = n;
    }
  }
  return `utt-${Math.max(maxNum, existing.length) + 1}`;
}

/**
 * Merges server-side sensitivity and red-flag annotations back onto local utterances by `utterance_id`
 * without dropping newer turns that may have arrived while an analysis request was in flight.
 */
function mergeUtteranceAnnotations(
  local: ConversationUtterance[],
  analyzed: ConversationUtterance[]
): ConversationUtterance[] {
  if (local.length === 0) return analyzed;
  const map = new Map<string, ConversationUtterance>();
  for (const u of analyzed) {
    map.set(u.utterance_id, u);
  }
  return local.map((item) => map.get(item.utterance_id) ?? item);
}

// ============================================================================
// 1. ClinicianConversationStudio
// ============================================================================

export function ClinicianConversationStudio({
  patientId,
  patientName,
  facilityId,
  clinicianJwt,
  clinicianId,
  readOnly = false,
  replayMode = false,
  canSignNote = true,
  canPrescribe = true,
  onCiteSelect,
  onStageOrder,
  onStageNote,
}: ClinicianConversationStudioProps) {
  const isLocked = Boolean(readOnly || replayMode);

  // Context & patient-scoped session state
  const [context, setContext] = useState<ConversationContextResponse | null>(null);
  const [contextLoading, setContextLoading] = useState<boolean>(false);
  const [contextError, setContextError] = useState<string | null>(null);

  // Recording Consent Bar state
  const [consentMode, setConsentMode] = useState<ConsentMode>("verbal_confirmed");
  const [consentProxyName, setConsentProxyName] = useState<string>(patientName);
  const [consentAcknowledged, setConsentAcknowledged] = useState<boolean>(false);
  const [stateNoticeAck, setStateNoticeAck] = useState<boolean>(false);
  const [consentAttestedAt, setConsentAttestedAt] = useState<string | null>(null);
  const [consentValidationError, setConsentValidationError] = useState<string | null>(null);

  // Encounter Transcript & Live Analysis state
  const [selectedScriptId, setSelectedScriptId] = useState<string>("");
  const [utterances, setUtterances] = useState<ConversationUtterance[]>([]);
  const [explicitUnredactIds, setExplicitUnredactIds] = useState<string[]>([]);
  const [analysis, setAnalysis] = useState<ConversationAnalysisResult | null>(null);
  const [analyzing, setAnalyzing] = useState<boolean>(false);
  const [analyzeError, setAnalyzeError] = useState<string | null>(null);

  // Simulation playback, Live Audio Recorder & Browser Dictation state
  const [isPlayingVisit, setIsPlayingVisit] = useState<boolean>(false);
  const [isMicListening, setIsMicListening] = useState<boolean>(false);
  const [micInterimText, setMicInterimText] = useState<string>("");
  const [isRecordingAudio, setIsRecordingAudio] = useState<boolean>(false);
  const [recordSeconds, setRecordSeconds] = useState<number>(0);
  const [streamChunks, setStreamChunks] = useState<boolean>(true);
  const [micLevelPct, setMicLevelPct] = useState<number>(0);
  const [audioBusy, setAudioBusy] = useState<boolean>(false);
  const [audioNotice, setAudioNotice] = useState<string | null>(null);
  const [activeSpeaker, setActiveSpeaker] = useState<SpeakerRole>("clinician");
  const [composerText, setComposerText] = useState<string>("");

  // Bidirectional Highlighting & Right Column Tab state
  const [rightTab, setRightTab] = useState<RightStudioTab>("safety");
  const [selectedUtteranceIds, setSelectedUtteranceIds] = useState<string[]>([]);
  const [activeSourceKey, setActiveSourceKey] = useState<string | null>(null);

  // Read-back confirmation & staged orders feedback
  const [readBackMap, setReadBackMap] = useState<Record<string, boolean>>({});
  const [stagingOrderMap, setStagingOrderMap] = useState<Record<string, boolean>>({});
  const [stagedOrderMap, setStagedOrderMap] = useState<Record<string, boolean>>({});
  const [orderActionError, setOrderActionError] = useState<string | null>(null);

  // Session Save, Note Staging & PVS Publish state
  const [savedConversationId, setSavedConversationId] = useState<string | null>(null);
  const [sessionDirtySinceSave, setSessionDirtySinceSave] = useState<boolean>(false);
  const [savingSession, setSavingSession] = useState<boolean>(false);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [stagingNote, setStagingNote] = useState<boolean>(false);
  const [stagedNoteNotice, setStagedNoteNotice] = useState<string | null>(null);
  const [soapActionError, setSoapActionError] = useState<string | null>(null);

  // Teach-Back & PVS Vault publication state
  const [teachBackOverrides, setTeachBackOverrides] = useState<Record<string, boolean>>({});
  const [publishingPvs, setPublishingPvs] = useState<boolean>(false);
  const [pvsPublished, setPvsPublished] = useState<boolean>(false);
  const [pvsPublishNotice, setPvsPublishNotice] = useState<string | null>(null);
  const [pvsError, setPvsError] = useState<string | null>(null);

  // Refs for timers, Web Speech API, MediaRecorder, in-flight request sequencing, and DOM scroll targets
  const playTimerRef = useRef<number | null>(null);
  const speechRecRef = useRef<BrowserSpeechRecognitionInstance | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const mediaStreamRef = useRef<MediaStream | null>(null);
  const recordChunksRef = useRef<Blob[]>([]);
  const recordTimerRef = useRef<number | null>(null);
  const chunkCycleTimerRef = useRef<number | null>(null);
  const chunkRotateActiveRef = useRef<boolean>(false);
  const streamChunksRef = useRef<boolean>(streamChunks);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const meterRafRef = useRef<number | null>(null);
  const audioUploadInputRef = useRef<HTMLInputElement | null>(null);
  const activeSpeakerRef = useRef<SpeakerRole>(activeSpeaker);
  const utterancesRef = useRef<ConversationUtterance[]>(utterances);
  const explicitUnredactRef = useRef<string[]>(explicitUnredactIds);
  const analyzeSeqRef = useRef<number>(0);
  const analyzeAbortRef = useRef<AbortController | null>(null);
  const utteranceDomRefs = useRef<Map<string, HTMLLIElement>>(new Map());

  useEffect(() => {
    activeSpeakerRef.current = activeSpeaker;
  }, [activeSpeaker]);

  useEffect(() => {
    utterancesRef.current = utterances;
  }, [utterances]);

  useEffect(() => {
    explicitUnredactRef.current = explicitUnredactIds;
  }, [explicitUnredactIds]);

  useEffect(() => {
    streamChunksRef.current = streamChunks;
  }, [streamChunks]);

  const speechSupported = useMemo(() => getSpeechRecognitionConstructor() !== null, []);
  const audioRecorderSupported = useMemo(
    () =>
      typeof navigator !== "undefined" &&
      Boolean(navigator.mediaDevices?.getUserMedia) &&
      typeof MediaRecorder !== "undefined",
    []
  );

  const stopPlayback = useCallback(() => {
    if (playTimerRef.current !== null) {
      window.clearInterval(playTimerRef.current);
      playTimerRef.current = null;
    }
    setIsPlayingVisit(false);
  }, []);

  const stopAudioStreamOnly = useCallback(() => {
    if (recordTimerRef.current !== null) {
      window.clearInterval(recordTimerRef.current);
      recordTimerRef.current = null;
    }
    if (chunkCycleTimerRef.current !== null) {
      window.clearInterval(chunkCycleTimerRef.current);
      chunkCycleTimerRef.current = null;
    }
    if (meterRafRef.current !== null) {
      window.cancelAnimationFrame(meterRafRef.current);
      meterRafRef.current = null;
    }
    if (audioCtxRef.current) {
      void audioCtxRef.current.close().catch(() => undefined);
      audioCtxRef.current = null;
    }
    if (mediaStreamRef.current) {
      for (const track of mediaStreamRef.current.getTracks()) {
        track.stop();
      }
      mediaStreamRef.current = null;
    }
    chunkRotateActiveRef.current = false;
    setMicLevelPct(0);
    setIsRecordingAudio(false);
    setRecordSeconds(0);
  }, []);

  const stopLiveMic = useCallback(() => {
    if (speechRecRef.current) {
      try {
        speechRecRef.current.onresult = null;
        speechRecRef.current.onerror = null;
        speechRecRef.current.onend = null;
        speechRecRef.current.abort();
      } catch {
        // Ignore teardown errors
      }
      speechRecRef.current = null;
    }
    if (mediaRecorderRef.current && mediaRecorderRef.current.state !== "inactive") {
      try {
        mediaRecorderRef.current.onstop = null;
        mediaRecorderRef.current.stop();
      } catch {
        // Ignore teardown errors
      }
    }
    mediaRecorderRef.current = null;
    stopAudioStreamOnly();
    setIsMicListening(false);
    setMicInterimText("");
  }, [stopAudioStreamOnly]);

  // Unmount cleanup
  useEffect(() => {
    return () => {
      if (playTimerRef.current !== null) {
        window.clearInterval(playTimerRef.current);
      }
      if (recordTimerRef.current !== null) {
        window.clearInterval(recordTimerRef.current);
      }
      if (chunkCycleTimerRef.current !== null) {
        window.clearInterval(chunkCycleTimerRef.current);
      }
      if (meterRafRef.current !== null) {
        window.cancelAnimationFrame(meterRafRef.current);
      }
      if (audioCtxRef.current) {
        void audioCtxRef.current.close().catch(() => undefined);
      }
      if (analyzeAbortRef.current) {
        analyzeAbortRef.current.abort();
      }
      if (speechRecRef.current) {
        try {
          speechRecRef.current.abort();
        } catch {
          // Ignore teardown errors
        }
      }
      if (mediaRecorderRef.current && mediaRecorderRef.current.state !== "inactive") {
        try {
          mediaRecorderRef.current.onstop = null;
          mediaRecorderRef.current.stop();
        } catch {
          // Ignore teardown errors
        }
      }
      if (mediaStreamRef.current) {
        for (const track of mediaStreamRef.current.getTracks()) {
          track.stop();
        }
      }
    };
  }, []);

  // Keep default patient/proxy name synced when patientName updates on an untouched form
  useEffect(() => {
    setConsentProxyName((prev) => (prev.trim() === "" ? patientName : prev));
  }, [patientName]);

  const isConsentValid =
    consentAcknowledged &&
    stateNoticeAck &&
    consentProxyName.trim().length > 0 &&
    clinicianId.trim().length > 0;

  useEffect(() => {
    if (isConsentValid && consentValidationError) {
      setConsentValidationError(null);
    }
  }, [isConsentValid, consentValidationError]);

  const buildConsentRecord = useCallback((): RecordingConsentRecord => {
    return {
      acknowledged: consentAcknowledged,
      mode: consentMode,
      state_notice_ack: stateNoticeAck,
      patient_or_proxy_name: consentProxyName.trim(),
      recorded_by_clinician_id: clinicianId.trim() || "clinician-session",
      attested_at: consentAttestedAt ?? new Date().toISOString(),
    };
  }, [
    clinicianId,
    consentAcknowledged,
    consentAttestedAt,
    consentMode,
    consentProxyName,
    stateNoticeAck,
  ]);

  // Reset ALL patient-specific encounter state & auto-load context on [patientId, facilityId, clinicianJwt]
  useEffect(() => {
    stopPlayback();
    stopLiveMic();
    if (analyzeAbortRef.current) {
      analyzeAbortRef.current.abort();
      analyzeAbortRef.current = null;
    }
    analyzeSeqRef.current += 1;
    utteranceDomRefs.current.clear();

    setContext(null);
    setContextError(null);
    setConsentMode("verbal_confirmed");
    setConsentProxyName(patientName);
    setConsentAcknowledged(false);
    setStateNoticeAck(false);
    setConsentAttestedAt(null);
    setConsentValidationError(null);

    setSelectedScriptId("");
    setUtterances([]);
    setExplicitUnredactIds([]);
    setAnalysis(null);
    setAnalyzing(false);
    setAnalyzeError(null);
    setActiveSpeaker("clinician");
    setComposerText("");

    setRightTab("safety");
    setSelectedUtteranceIds([]);
    setActiveSourceKey(null);

    setReadBackMap({});
    setStagingOrderMap({});
    setStagedOrderMap({});
    setOrderActionError(null);

    setSavedConversationId(null);
    setSessionDirtySinceSave(false);
    setSavingSession(false);
    setSaveNotice(null);
    setStagingNote(false);
    setStagedNoteNotice(null);
    setSoapActionError(null);

    setTeachBackOverrides({});
    setPublishingPvs(false);
    setPvsPublished(false);
    setPvsPublishNotice(null);
    setPvsError(null);

    if (!patientId || !clinicianJwt) {
      setContextLoading(false);
      return;
    }

    const controller = new AbortController();
    setContextLoading(true);

    api
      .getConversationContext(patientId, facilityId, clinicianJwt, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        setContext(res);
        if (res.patient_name) {
          setConsentProxyName(res.patient_name);
        }
        if (res.sample_scripts.length > 0) {
          setSelectedScriptId(res.sample_scripts[0].script_id);
          setConsentMode(res.sample_scripts[0].consent_mode);
        }
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setContextError(formatErrorMessage(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setContextLoading(false);
        }
      });

    return () => {
      controller.abort();
    };
    // Note: patientName intentionally omitted from deps so mid-chart banner hydration does not wipe active transcript
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [patientId, facilityId, clinicianJwt, stopLiveMic, stopPlayback]);

  const runLiveAnalysis = useCallback(
    async (
      nextUtterances: ConversationUtterance[],
      nextUnredactIds?: string[],
      convIdOverride?: string | null
    ) => {
      if (!patientId || !clinicianJwt || nextUtterances.length === 0) {
        if (nextUtterances.length === 0) {
          setAnalysis(null);
        }
        return null;
      }

      if (analyzeAbortRef.current) {
        analyzeAbortRef.current.abort();
      }
      const controller = new AbortController();
      analyzeAbortRef.current = controller;
      const seq = ++analyzeSeqRef.current;

      setAnalyzing(true);
      setAnalyzeError(null);

      const unredactList = nextUnredactIds ?? explicitUnredactRef.current;

      try {
        const res = await api.analyzeConversation(
          patientId,
          {
            conversation_id: convIdOverride ?? savedConversationId,
            patient_id: patientId,
            utterances: nextUtterances,
            agenda: context?.agenda ?? null,
            consent: isConsentValid ? buildConsentRecord() : null,
            allow_sensitive_in_pvs: unredactList.length > 0,
            explicit_unredact_utterance_ids: unredactList,
          },
          facilityId,
          clinicianJwt,
          controller.signal
        );

        if (controller.signal.aborted || seq !== analyzeSeqRef.current) {
          return null;
        }

        setAnalysis(res);
        setUtterances((curr) => mergeUtteranceAnnotations(curr, res.utterances));
        return res;
      } catch (err) {
        if (controller.signal.aborted || seq !== analyzeSeqRef.current) {
          return null;
        }
        setAnalyzeError(formatErrorMessage(err));
        return null;
      } finally {
        if (!controller.signal.aborted && seq === analyzeSeqRef.current) {
          setAnalyzing(false);
        }
      }
    },
    [
      buildConsentRecord,
      clinicianJwt,
      context?.agenda,
      facilityId,
      isConsentValid,
      patientId,
      savedConversationId,
    ]
  );

  // Bidirectional Scroll & Highlight helper
  const focusUtterances = useCallback((ids: string[], sourceKey?: string | null) => {
    setSelectedUtteranceIds(ids);
    setActiveSourceKey(sourceKey ?? null);
    if (ids.length > 0) {
      const targetEl = utteranceDomRefs.current.get(ids[0]);
      if (targetEl) {
        targetEl.scrollIntoView({ block: "nearest", behavior: "smooth" });
      }
    }
  }, []);

  const handleCiteClick = useCallback(
    (rawRef: string) => {
      if (!onCiteSelect) return;
      onCiteSelect(normalizeCiteRef(rawRef));
    },
    [onCiteSelect]
  );

  const selectedScript: SimulatedEncounterScript | null = useMemo(() => {
    const scripts = context?.sample_scripts ?? [];
    if (scripts.length === 0) return null;
    return scripts.find((s) => s.script_id === selectedScriptId) ?? scripts[0];
  }, [context?.sample_scripts, selectedScriptId]);

  // Load Full Realistic Visit Instantly
  const handleLoadFullVisit = useCallback(
    (scriptOverride?: SimulatedEncounterScript) => {
      const script = scriptOverride ?? selectedScript;
      if (!script) return;
      stopPlayback();
      stopLiveMic();

      const cloned = script.utterances.map((u) => ({ ...u }));
      setSelectedScriptId(script.script_id);
      if (!consentAcknowledged) {
        setConsentMode(script.consent_mode);
      }
      setUtterances(cloned);
      setExplicitUnredactIds([]);
      setSelectedUtteranceIds([]);
      setActiveSourceKey(null);
      setSavedConversationId(null);
      setSessionDirtySinceSave(true);
      setSaveNotice(null);
      setAudioNotice(null);
      setPvsPublished(false);
      setPvsPublishNotice(null);
      setPvsError(null);
      setTeachBackOverrides({});
      void runLiveAnalysis(cloned, [], null);
    },
    [consentAcknowledged, runLiveAnalysis, selectedScript, stopLiveMic, stopPlayback]
  );

  // Stream Realistic Visit Smoothly (~260ms per turn) with real-time safety interception
  const handlePlayRealisticVisit = useCallback(() => {
    if (!selectedScript) return;
    stopPlayback();
    stopLiveMic();

    const fullTurns = selectedScript.utterances.map((u) => ({ ...u }));
    if (fullTurns.length === 0) return;

    if (!consentAcknowledged) {
      setConsentMode(selectedScript.consent_mode);
    }
    setExplicitUnredactIds([]);
    setSelectedUtteranceIds([]);
    setActiveSourceKey(null);
    setSavedConversationId(null);
    setSessionDirtySinceSave(true);
    setSaveNotice(null);
    setPvsPublished(false);
    setPvsPublishNotice(null);
    setPvsError(null);
    setTeachBackOverrides({});

    const firstSlice = [fullTurns[0]];
    setUtterances(firstSlice);
    setIsPlayingVisit(true);
    void runLiveAnalysis(firstSlice, [], null);

    let nextIdx = 1;
    playTimerRef.current = window.setInterval(() => {
      if (nextIdx >= fullTurns.length) {
        if (playTimerRef.current !== null) {
          window.clearInterval(playTimerRef.current);
          playTimerRef.current = null;
        }
        setIsPlayingVisit(false);
        void runLiveAnalysis(fullTurns, [], null);
        return;
      }

      const slice = fullTurns.slice(0, nextIdx + 1);
      const latestTurn = fullTurns[nextIdx];
      nextIdx += 1;
      setUtterances(slice);

      // Scroll newest turn smoothly into view inside transcript container
      window.requestAnimationFrame(() => {
        const el = utteranceDomRefs.current.get(latestTurn.utterance_id);
        if (el) {
          el.scrollIntoView({ block: "nearest", behavior: "smooth" });
        }
      });

      // Analyze every 2nd turn and on final turn so real-time interception cards appear smoothly
      if (nextIdx % 2 === 0 || nextIdx >= fullTurns.length) {
        void runLiveAnalysis(slice, [], null);
      }
    }, 280);
  }, [consentAcknowledged, runLiveAnalysis, selectedScript, stopLiveMic, stopPlayback]);

  // Load a previously saved EncounterConversationRecord from context
  const handleLoadSavedSession = useCallback(
    (rec: EncounterConversationRecord) => {
      stopPlayback();
      stopLiveMic();

      setSavedConversationId(rec.conversation_id);
      setSessionDirtySinceSave(false);
      setConsentMode(rec.consent.mode);
      setConsentProxyName(rec.consent.patient_or_proxy_name || patientName);
      setConsentAcknowledged(rec.consent.acknowledged);
      setStateNoticeAck(rec.consent.state_notice_ack);
      setConsentAttestedAt(rec.consent.attested_at);
      setConsentValidationError(null);

      const unredacted = rec.utterances
        .filter((u) => u.sensitivity_hits.length > 0 && !u.redact_from_general_share)
        .map((u) => u.utterance_id);
      setExplicitUnredactIds(unredacted);
      setUtterances(rec.utterances.map((u) => ({ ...u })));
      setSelectedUtteranceIds([]);
      setActiveSourceKey(null);
      setPvsPublished(rec.pvs_published);
      setPvsPublishNotice(
        rec.pvs_published ? `Published summary active (${rec.conversation_id})` : null
      );
      setSaveNotice(`Loaded saved session ${rec.conversation_id}`);
      setTeachBackOverrides({});

      if (rec.analysis) {
        setAnalysis(rec.analysis);
      } else {
        void runLiveAnalysis(rec.utterances, unredacted, rec.conversation_id);
      }
    },
    [patientName, runLiveAnalysis, stopLiveMic, stopPlayback]
  );

  // Reset to clean blank encounter session
  const handleResetSession = useCallback(() => {
    stopPlayback();
    stopLiveMic();
    setUtterances([]);
    setExplicitUnredactIds([]);
    setAnalysis(null);
    setSelectedUtteranceIds([]);
    setActiveSourceKey(null);
    setSavedConversationId(null);
    setSessionDirtySinceSave(false);
    setSaveNotice(null);
    setAudioNotice(null);
    setStagedNoteNotice(null);
    setPvsPublished(false);
    setPvsPublishNotice(null);
    setPvsError(null);
    setReadBackMap({});
    setStagedOrderMap({});
    setTeachBackOverrides({});
  }, [stopLiveMic, stopPlayback]);

  // Append a spoken turn (from composer or Web Speech API)
  const appendSpokenTurn = useCallback(
    (speaker: SpeakerRole, rawText: string) => {
      const text = rawText.trim();
      if (!text) return;
      const current = utterancesRef.current;
      const lastEndMs = current.length > 0 ? current[current.length - 1].end_ms : 0;
      const startMs = current.length > 0 ? lastEndMs + 600 : 0;
      const newTurn: ConversationUtterance = {
        utterance_id: nextUtteranceId(current),
        speaker,
        start_ms: startMs,
        end_ms: startMs + 5200,
        text,
        redact_from_general_share: false,
        sensitivity_hits: [],
        red_flag_category: null,
      };
      const updated = [...current, newTurn];
      setUtterances(updated);
      setSessionDirtySinceSave(true);
      setPvsPublished(false);
      setPvsPublishNotice(null);
      void runLiveAnalysis(updated);

      window.requestAnimationFrame(() => {
        const el = utteranceDomRefs.current.get(newTurn.utterance_id);
        if (el) {
          el.scrollIntoView({ block: "nearest", behavior: "smooth" });
        }
      });
    },
    [runLiveAnalysis]
  );

  const handleComposerSubmit = useCallback(
    (e: React.FormEvent) => {
      e.preventDefault();
      if (isLocked || !composerText.trim()) return;
      appendSpokenTurn(activeSpeaker, composerText);
      setComposerText("");
    },
    [activeSpeaker, appendSpokenTurn, composerText, isLocked]
  );

  // Enforce consent check helper
  const requireValidConsent = useCallback(
    (actionLabel: string): boolean => {
      if (isConsentValid) {
        setConsentValidationError(null);
        return true;
      }
      const missing: string[] = [];
      if (!consentProxyName.trim()) {
        missing.push("enter patient/proxy name");
      }
      if (!consentAcknowledged || !stateNoticeAck) {
        missing.push("check the all-party state recording notice & consent attestation");
      }
      setConsentValidationError(
        `Recording consent required before ${actionLabel}: please ${missing.join(" and ")}.`
      );
      return false;
    },
    [consentAcknowledged, consentProxyName, isConsentValid, stateNoticeAck]
  );

  // Live Browser SpeechRecognition capture
  const handleToggleLiveMic = useCallback(() => {
    if (isLocked) return;
    if (isMicListening) {
      stopLiveMic();
      return;
    }
    if (!requireValidConsent("starting Live Mic capture")) {
      return;
    }
    const Ctor = getSpeechRecognitionConstructor();
    if (!Ctor) return;

    stopPlayback();
    try {
      const rec = new Ctor();
      rec.continuous = true;
      rec.interimResults = true;
      rec.lang = "en-US";

      rec.onresult = (ev: BrowserSpeechRecognitionEvent) => {
        let interim = "";
        for (let i = ev.resultIndex; i < ev.results.length; i += 1) {
          const result = ev.results[i];
          const chunk = result[0]?.transcript ?? "";
          if (result.isFinal) {
            appendSpokenTurn(activeSpeakerRef.current, chunk);
          } else {
            interim += chunk;
          }
        }
        setMicInterimText(interim.trim());
      };

      rec.onerror = (ev: BrowserSpeechRecognitionErrorEvent) => {
        setAnalyzeError(`Live microphone error: ${ev.error}`);
        stopLiveMic();
      };

      rec.onend = () => {
        setIsMicListening(false);
        setMicInterimText("");
        speechRecRef.current = null;
      };

      speechRecRef.current = rec;
      rec.start();
      setIsMicListening(true);
    } catch (err) {
      setAnalyzeError(`Unable to start browser SpeechRecognition: ${formatErrorMessage(err)}`);
      stopLiveMic();
    }
  }, [appendSpokenTurn, isLocked, isMicListening, requireValidConsent, stopLiveMic, stopPlayback]);

  const uploadAudioBlobToAsr = useCallback(
    async (blob: Blob, filename: string) => {
      if (!clinicianJwt || !patientId) return;
      if (!requireValidConsent("transcribing encounter audio")) return;

      setAudioBusy(true);
      setAnalyzeError(null);
      setAudioNotice(null);
      try {
        const fd = new FormData();
        fd.append("file", blob, filename);
        fd.append("speaker_role", activeSpeakerRef.current);
        fd.append("consent_mode", consentMode);
        fd.append("consent_acknowledged", "true");
        fd.append("state_notice_ack", "true");
        fd.append("patient_or_proxy_name", consentProxyName.trim() || patientName);
        if (utterancesRef.current.length > 0) {
          fd.append("existing_utterances_json", JSON.stringify(utterancesRef.current));
        }
        if (context?.agenda) {
          fd.append("agenda_json", JSON.stringify(context.agenda));
        }
        if (explicitUnredactRef.current.length > 0) {
          fd.append("explicit_unredact_utterance_ids", JSON.stringify(explicitUnredactRef.current));
        }

        const res = await api.transcribeConversationAudio(patientId, fd, facilityId, clinicianJwt);
        setUtterances(res.merged_utterances);
        setAnalysis(res.analysis);
        setSessionDirtySinceSave(true);
        setPvsPublished(false);
        setPvsPublishNotice(null);
        setAudioNotice(
          `Transcribed ${res.transcribed_utterances.length} turn(s) via ${res.transcription.provider} (${res.transcription.model}).`
        );
      } catch (err) {
        setAnalyzeError(`Live ASR transcription error: ${formatErrorMessage(err)}`);
      } finally {
        setAudioBusy(false);
      }
    },
    [
      clinicianJwt,
      consentMode,
      consentProxyName,
      context?.agenda,
      facilityId,
      patientId,
      patientName,
      requireValidConsent,
    ]
  );

  const handleToggleAudioRecording = useCallback(async () => {
    if (isLocked || audioBusy) return;
    if (isRecordingAudio && mediaRecorderRef.current) {
      chunkRotateActiveRef.current = false;
      try {
        mediaRecorderRef.current.stop();
      } catch {
        stopAudioStreamOnly();
      }
      return;
    }
    if (!requireValidConsent("recording live encounter audio")) return;
    if (!audioRecorderSupported) {
      setAnalyzeError("Browser MediaRecorder is unavailable; upload an audio or diarized text file.");
      return;
    }

    stopPlayback();
    stopLiveMic();
    setAnalyzeError(null);
    setAudioNotice(null);

    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      const preferredTypes = ["audio/webm;codecs=opus", "audio/webm", "audio/ogg;codecs=opus", "audio/mp4"];
      const chosenMime = preferredTypes.find(
        (mt) => typeof MediaRecorder.isTypeSupported === "function" && MediaRecorder.isTypeSupported(mt)
      );
      mediaStreamRef.current = stream;

      if (typeof window !== "undefined" && typeof window.AudioContext !== "undefined") {
        try {
          const ctx = new window.AudioContext();
          const source = ctx.createMediaStreamSource(stream);
          const analyser = ctx.createAnalyser();
          analyser.fftSize = 256;
          source.connect(analyser);
          audioCtxRef.current = ctx;
          const bins = new Uint8Array(analyser.frequencyBinCount);
          const tickMeter = () => {
            if (!audioCtxRef.current || !mediaStreamRef.current) return;
            analyser.getByteTimeDomainData(bins);
            let peak = 0;
            for (let i = 0; i < bins.length; i += 1) {
              const amp = Math.abs(bins[i] - 128);
              if (amp > peak) peak = amp;
            }
            setMicLevelPct(Math.min(100, Math.round((peak / 64) * 100)));
            meterRafRef.current = window.requestAnimationFrame(tickMeter);
          };
          meterRafRef.current = window.requestAnimationFrame(tickMeter);
        } catch {
          // AudioContext meter optional
        }
      }

      const startRecorderSegment = () => {
        if (!mediaStreamRef.current) return;
        const recorder = chosenMime
          ? new MediaRecorder(mediaStreamRef.current, { mimeType: chosenMime })
          : new MediaRecorder(mediaStreamRef.current);
        recordChunksRef.current = [];
        mediaRecorderRef.current = recorder;

        recorder.ondataavailable = (ev: BlobEvent) => {
          if (ev.data && ev.data.size > 0) {
            recordChunksRef.current.push(ev.data);
          }
        };

        recorder.onstop = () => {
          const mime = recorder.mimeType || chosenMime || "audio/webm";
          const ext = mime.includes("ogg") ? "ogg" : mime.includes("mp4") ? "m4a" : "webm";
          const chunks = recordChunksRef.current;
          recordChunksRef.current = [];
          mediaRecorderRef.current = null;
          const rotating = chunkRotateActiveRef.current && Boolean(mediaStreamRef.current);
          chunkRotateActiveRef.current = false;
          if (chunks.length > 0) {
            const blob = new Blob(chunks, { type: mime });
            void uploadAudioBlobToAsr(blob, `encounter-capture.${ext}`);
          }
          if (rotating) {
            startRecorderSegment();
          } else {
            stopAudioStreamOnly();
          }
        };

        recorder.start(500);
      };

      startRecorderSegment();
      setIsRecordingAudio(true);
      setRecordSeconds(0);
      recordTimerRef.current = window.setInterval(() => {
        setRecordSeconds((s) => s + 1);
      }, 1000);
      chunkCycleTimerRef.current = window.setInterval(() => {
        if (
          streamChunksRef.current &&
          mediaRecorderRef.current &&
          mediaRecorderRef.current.state === "recording"
        ) {
          chunkRotateActiveRef.current = true;
          try {
            mediaRecorderRef.current.stop();
          } catch {
            chunkRotateActiveRef.current = false;
          }
        }
      }, 6000);
    } catch (err) {
      stopAudioStreamOnly();
      setAnalyzeError(`Microphone access denied or unavailable: ${formatErrorMessage(err)}`);
    }
  }, [
    audioBusy,
    audioRecorderSupported,
    isLocked,
    isRecordingAudio,
    requireValidConsent,
    stopAudioStreamOnly,
    stopLiveMic,
    stopPlayback,
    uploadAudioBlobToAsr,
  ]);

  const handleAudioFilePicked = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const file = e.target.files?.[0];
      e.target.value = "";
      if (!file || isLocked || audioBusy) return;
      if (!requireValidConsent("transcribing uploaded encounter audio")) return;
      stopPlayback();
      const typedFile =
        file.type || !file.name.endsWith(".txt")
          ? file
          : new Blob([file], { type: "text/plain" });
      void uploadAudioBlobToAsr(typedFile, file.name);
    },
    [audioBusy, isLocked, requireValidConsent, stopPlayback, uploadAudioBlobToAsr]
  );

  // Toggle 42 CFR Part 2 / Sensitive Utterance Redaction Shield
  const handleToggleSensitiveRedaction = useCallback(
    (utterance: ConversationUtterance) => {
      if (isLocked) return;
      const currentlyUnredacted = explicitUnredactIds.includes(utterance.utterance_id);
      const nextUnredact = currentlyUnredacted
        ? explicitUnredactIds.filter((id) => id !== utterance.utterance_id)
        : [...explicitUnredactIds, utterance.utterance_id];

      setExplicitUnredactIds(nextUnredact);
      setSessionDirtySinceSave(true);
      setPvsPublished(false);
      setPvsPublishNotice(null);
      void runLiveAnalysis(utterances, nextUnredact);
    },
    [explicitUnredactIds, isLocked, runLiveAnalysis, utterances]
  );

  // Stage spoken medication order to safety-gated Orders drawer
  const handleStageAlertOrder = useCallback(
    async (alert: SpokenMedicationAlert) => {
      if (isLocked || !canPrescribe || alert.intent_kind !== "start_or_adjust") return;
      if (!readBackMap[alert.alert_id]) {
        setOrderActionError(
          `Confirm verbal read-back for ${alert.medication_name} before staging to safety-gated orders.`
        );
        return;
      }

      setOrderActionError(null);
      setStagingOrderMap((prev) => ({ ...prev, [alert.alert_id]: true }));
      try {
        await onStageOrder(
          {
            kind: "pended_draft_order",
            medication_name: alert.medication_name,
            rxnorm_code: alert.rxnorm_code ?? null,
            dose_mg: alert.dose_mg ?? null,
            daily_frequency: alert.daily_frequency ?? null,
            sig: alert.sig,
            fhir_status: "draft",
            transmitted_to_pharmacy: false,
          },
          analysis?.safety_readset_sha256 ?? context?.safety_readset_sha256
        );
        setStagedOrderMap((prev) => ({ ...prev, [alert.alert_id]: true }));
      } catch (err) {
        setOrderActionError(formatErrorMessage(err));
      } finally {
        setStagingOrderMap((prev) => ({ ...prev, [alert.alert_id]: false }));
      }
    },
    [
      analysis?.safety_readset_sha256,
      canPrescribe,
      context?.safety_readset_sha256,
      isLocked,
      onStageOrder,
      readBackMap,
    ]
  );

  // Save Encrypted Session helper (reused by both Save button and Publish PVS flow)
  const performSaveSession = useCallback(async (): Promise<EncounterConversationRecord | null> => {
    if (isLocked || !clinicianJwt) return null;
    if (!requireValidConsent("saving encrypted encounter session")) {
      return null;
    }
    if (utterances.length === 0) {
      setSoapActionError("Add or load encounter utterances before saving this session.");
      return null;
    }

    setSavingSession(true);
    setSoapActionError(null);
    try {
      const res = await api.saveConversation(
        patientId,
        {
          conversation_id: savedConversationId,
          consent: buildConsentRecord(),
          agenda_id: context?.agenda.agenda_id ?? null,
          agenda: context?.agenda ?? null,
          utterances,
          explicit_unredact_utterance_ids: explicitUnredactIds,
        },
        facilityId,
        clinicianJwt
      );

      const saved = res.conversation;
      setSavedConversationId(saved.conversation_id);
      setSessionDirtySinceSave(false);
      setSaveNotice(`Saved encrypted session (${saved.conversation_id})`);
      if (saved.analysis) {
        setAnalysis(saved.analysis);
        setUtterances((curr) => mergeUtteranceAnnotations(curr, saved.analysis!.utterances));
      }
      setContext((prev) => {
        if (!prev) return prev;
        const others = prev.conversations.filter((c) => c.conversation_id !== saved.conversation_id);
        return {
          ...prev,
          conversations: [saved, ...others],
        };
      });
      return saved;
    } catch (err) {
      const msg = formatErrorMessage(err);
      setSoapActionError(msg);
      return null;
    } finally {
      setSavingSession(false);
    }
  }, [
    buildConsentRecord,
    clinicianJwt,
    context?.agenda,
    explicitUnredactIds,
    facilityId,
    isLocked,
    patientId,
    requireValidConsent,
    savedConversationId,
    utterances,
  ]);

  // Stage Linked-Evidence SOAP Draft for Signature
  const handleStageSoapNote = useCallback(async () => {
    if (isLocked || !canSignNote || !analysis) return;
    setStagingNote(true);
    setSoapActionError(null);
    setStagedNoteNotice(null);
    try {
      const rendered = renderSoapNoteForStaging(analysis.linked_soap_note);
      await onStageNote(rendered, analysis.safety_readset_sha256);
      setStagedNoteNotice("SOAP draft staged to Orders & Sign-Off drawer.");
    } catch (err) {
      setSoapActionError(formatErrorMessage(err));
    } finally {
      setStagingNote(false);
    }
  }, [analysis, canSignNote, isLocked, onStageNote]);

  // Resolved Teach-Back items combining analysis defaults + interactive clinician overrides
  const resolvedTeachBackItems: TeachBackItem[] = useMemo(() => {
    const base = analysis?.patient_visit_summary.teach_back_items ?? [];
    return base.map((item) => ({
      ...item,
      confirmed: teachBackOverrides[item.item_id] ?? item.confirmed,
    }));
  }, [analysis?.patient_visit_summary.teach_back_items, teachBackOverrides]);

  // Publish Plain-Language Visit Summary to Patient Vault
  const handlePublishToPatientVault = useCallback(async () => {
    if (isLocked || !clinicianJwt || !analysis) return;
    setPvsError(null);
    setPvsPublishNotice(null);

    const unconfirmed = resolvedTeachBackItems.filter((tb) => !tb.confirmed);
    if (unconfirmed.length > 0) {
      setPvsError(
        `Teach-Back confirmation required: please verify and check all ${resolvedTeachBackItems.length} Teach-Back item(s) with the patient before publishing (` +
          `${unconfirmed.map((u) => u.topic).join(", ")}).`
      );
      return;
    }

    if (!requireValidConsent("publishing summary to the Patient Vault")) {
      setPvsError(
        "Recording consent attestation is required in the top bar before saving and publishing to the Patient Vault."
      );
      return;
    }

    setPublishingPvs(true);
    try {
      let targetConversationId = savedConversationId;
      if (!targetConversationId || sessionDirtySinceSave) {
        const saved = await performSaveSession();
        if (!saved) {
          setPvsError("Unable to save encrypted encounter session prior to publishing.");
          return;
        }
        targetConversationId = saved.conversation_id;
      }

      const confirmedIds = resolvedTeachBackItems
        .filter((tb) => tb.confirmed)
        .map((tb) => tb.item_id);

      const pubRes = await api.publishConversationPvs(
        patientId,
        targetConversationId,
        {
          teach_back_items: resolvedTeachBackItems,
          confirmed_teach_back_ids: confirmedIds,
          require_teach_back_confirm: true,
          allow_sensitive_disclosure: explicitUnredactIds.length > 0,
          confirm_sensitive_share: explicitUnredactIds.length > 0,
        },
        facilityId,
        clinicianJwt
      );

      setPvsPublished(true);
      setPvsPublishNotice(
        `Published live to Patient Vault (/patient) · Grade ${pubRes.summary.plain_language_grade.toFixed(1)} reading level.`
      );
      setAnalysis((prev) =>
        prev
          ? {
              ...prev,
              patient_visit_summary: pubRes.summary,
            }
          : prev
      );
      setContext((prev) => {
        if (!prev) return prev;
        const otherConvs = prev.conversations.filter(
          (c) => c.conversation_id !== pubRes.conversation.conversation_id
        );
        const otherSummaries = prev.published_summaries.filter(
          (s) => s.summary_id !== pubRes.summary.summary_id
        );
        return {
          ...prev,
          conversations: [pubRes.conversation, ...otherConvs],
          published_summaries: [pubRes.summary, ...otherSummaries],
        };
      });
    } catch (err) {
      setPvsError(formatErrorMessage(err));
    } finally {
      setPublishingPvs(false);
    }
  }, [
    analysis,
    clinicianJwt,
    explicitUnredactIds.length,
    facilityId,
    isLocked,
    patientId,
    performSaveSession,
    requireValidConsent,
    resolvedTeachBackItems,
    savedConversationId,
    sessionDirtySinceSave,
  ]);

  // Derived view models
  const activeReadsetSha =
    analysis?.safety_readset_sha256 ?? context?.safety_readset_sha256 ?? "";

  const effectiveAgenda: PatientVisitAgenda | null = context?.agenda ?? null;
  const effectiveAgendaItems: VisitAgendaItem[] =
    analysis?.agenda_coverage ?? effectiveAgenda?.items ?? [];

  const addressedAgendaCount = useMemo(
    () => effectiveAgendaItems.filter((item) => item.status === "addressed").length,
    [effectiveAgendaItems]
  );

  // Claim verification breakdown counts
  const soapClaimBreakdown = useMemo(() => {
    const counts: Record<ClaimVerificationStatus, number> = {
      direct_transcript: 0,
      chart_verified: 0,
      clinical_inference: 0,
      unsupported_flag: 0,
    };
    for (const c of analysis?.linked_soap_note.claims ?? []) {
      counts[c.verification_status] = (counts[c.verification_status] ?? 0) + 1;
    }
    return counts;
  }, [analysis?.linked_soap_note.claims]);

  // Lineage counts when an utterance is selected in the left column
  const selectedLineageSummary = useMemo(() => {
    if (selectedUtteranceIds.length === 0 || !analysis) return null;
    const idSet = new Set(selectedUtteranceIds);
    const soapMatches = analysis.linked_soap_note.claims.filter((c) =>
      c.evidence_utterance_ids.some((id) => idSet.has(id))
    ).length;
    const alertMatches = analysis.medication_alerts.filter((a) =>
      idSet.has(a.source_utterance_id)
    ).length;
    const agendaMatches = analysis.agenda_coverage.filter((ag) =>
      ag.addressed_by_utterance_ids.some((id) => idSet.has(id))
    ).length;
    const pvsMedMatches = analysis.patient_visit_summary.medication_actions.filter((m) =>
      m.source_utterance_ids.some((id) => idSet.has(id))
    ).length;

    return {
      labels: selectedUtteranceIds.map((id) => formatUtteranceLabel(id)).join(", "),
      soapMatches,
      alertMatches,
      agendaMatches,
      pvsMedMatches,
    };
  }, [analysis, selectedUtteranceIds]);

  const pvs = analysis?.patient_visit_summary ?? null;

  return (
    <div className="cs-studio" aria-label="Patient-Clinician Conversation Studio">
      {/* Studio Header Bar: Readset Hash, Prior Saved Sessions & Session Status */}
      <section className="cs-card">
        <div className="cs-head">
          <div className="cs-head-titles">
            <span className="eyebrow">Ambient Safety Kernel · Bidirectional Provenance</span>
            <h2 className="cs-title">
              Conversation Studio — {context?.patient_name || patientName}
            </h2>
            <p className="cs-desc">
              Real-time spoken medication &amp; LASA interception, automatic 42 CFR Part 2
              sensitivity shielding, linked-evidence SOAP claims, and plain-language Teach-Back.
            </p>
          </div>
          <div className="cs-toolbar">
            {context?.asr_status && (
              <span
                className={`tag${context.asr_status.live_audio_configured ? " tag-mono" : ""}`}
                title={
                  context.asr_status.live_audio_configured
                    ? `Live OpenAI-compatible ASR active (${context.asr_status.model})`
                    : "Browser SpeechRecognition + transcript upload ready; set NEXTEHR_ASR_BASE_URL or OPENAI_API_KEY for Whisper audio"
                }
              >
                {context.asr_status.live_audio_configured
                  ? `ASR: ${context.asr_status.provider} (${context.asr_status.model})`
                  : "ASR: Browser dictation · Whisper-ready"}
              </span>
            )}
            {activeReadsetSha && (
              <span
                className="tag tag-mono"
                title={`Compiled chart safety_readset_sha256: ${activeReadsetSha}`}
              >
                readset {activeReadsetSha.slice(0, 10)}
              </span>
            )}
            {savedConversationId && (
              <span className="status status-ok" title={savedConversationId}>
                Saved {savedConversationId}
              </span>
            )}
            {pvsPublished && <span className="status status-ok">Vault PVS Live</span>}
            {isLocked && (
              <span className="status status-watch">
                {replayMode ? "Historical replay (read-only)" : "Share view (read-only)"}
              </span>
            )}
          </div>
        </div>

        {contextLoading && (
          <div className="notice notice-info">Loading patient conversation context…</div>
        )}
        {contextError && (
          <div className="notice notice-critical">
            <AlertTriangle />
            <span>Failed to load conversation context: {contextError}</span>
          </div>
        )}

        {/* Prior Saved Sessions Quick Loader */}
        {context && context.conversations.length > 0 && (
          <div className="cs-toolbar">
            <span className="eyebrow">Prior saved sessions ({context.conversations.length}):</span>
            {context.conversations.slice(0, 4).map((rec) => {
              const isCurrent = savedConversationId === rec.conversation_id;
              return (
                <button
                  key={rec.conversation_id}
                  type="button"
                  className={`pill${isCurrent ? " active" : ""}`}
                  onClick={() => handleLoadSavedSession(rec)}
                >
                  {formatIsoTimestamp(rec.updated_at)} · {rec.utterances.length} turns
                  {rec.pvs_published ? " · Published" : ""}
                </button>
              );
            })}
          </div>
        )}
      </section>

      {/* 1. Cryptographic Recording Consent Bar */}
      <section
        className={`cs-consent-bar ${isConsentValid ? "is-verified" : "is-pending"}`}
        aria-label="Recording consent attestation"
      >
        <div className="cs-consent-row">
          <div className="cs-consent-controls">
            <label className="cs-consent-field">
              <span>Consent mode</span>
              <select
                className="input cs-consent-select"
                value={consentMode}
                disabled={isLocked}
                onChange={(e) => {
                  setConsentMode(e.target.value as ConsentMode);
                  setSessionDirtySinceSave(true);
                }}
              >
                {CONSENT_MODE_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </label>

            <label className="cs-consent-field">
              <span>Patient / proxy</span>
              <input
                type="text"
                className="input cs-consent-name-input"
                value={consentProxyName}
                disabled={isLocked}
                placeholder="Patient or proxy name"
                onChange={(e) => {
                  setConsentProxyName(e.target.value);
                  setSessionDirtySinceSave(true);
                }}
              />
            </label>

            <label className="cs-consent-check">
              <input
                type="checkbox"
                checked={consentAcknowledged && stateNoticeAck}
                disabled={isLocked}
                onChange={(e) => {
                  const checked = e.target.checked;
                  setConsentAcknowledged(checked);
                  setStateNoticeAck(checked);
                  setConsentAttestedAt(checked ? new Date().toISOString() : null);
                  setSessionDirtySinceSave(true);
                }}
              />
              <span>
                All-party state-law recording notice delivered &amp; patient/proxy consent attested
              </span>
            </label>
          </div>

          <span className={`cs-consent-badge${isConsentValid ? " is-verified" : ""}`}>
            {isConsentValid ? "Consent verified" : "Consent pending"}
          </span>
        </div>

        {consentValidationError && (
          <div className="notice notice-watch" role="alert">
            <ShieldAlert />
            <span>{consentValidationError}</span>
          </div>
        )}
      </section>

      {/* 2. Visit Simulation & Live Speech Capture Bar */}
      <section className="cs-script-bar" aria-label="Encounter simulation and live capture">
        <div className="cs-script-pills">
          <span className="eyebrow">Encounter scenario:</span>
          {(context?.sample_scripts ?? []).map((script) => {
            const active = selectedScript?.script_id === script.script_id;
            return (
              <button
                key={script.script_id}
                type="button"
                className={`pill${active ? " active" : ""}`}
                onClick={() => setSelectedScriptId(script.script_id)}
                title={script.summary}
              >
                <AudioLines size={13} />
                <span>{script.title}</span>
              </button>
            );
          })}
          {(context?.sample_scripts.length ?? 0) === 0 && !contextLoading && (
            <span className="muted">Use Live Mic or add spoken turns below</span>
          )}
        </div>

        <div className="cs-toolbar">
          {selectedScript && (
            <>
              {isPlayingVisit ? (
                <button
                  type="button"
                  className="btn btn-sm btn-accent"
                  onClick={() => handleLoadFullVisit(selectedScript)}
                  title="Finish streaming immediately and analyze complete visit"
                >
                  <Square />
                  <span>Complete playback ({utterances.length}/{selectedScript.utterances.length})</span>
                </button>
              ) : (
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={handlePlayRealisticVisit}
                  title="Stream multi-turn visit at ~280ms/turn with live safety interception"
                >
                  <Play />
                  <span>Play realistic visit</span>
                </button>
              )}

              <button
                type="button"
                className="btn btn-sm"
                onClick={() => handleLoadFullVisit(selectedScript)}
              >
                <Sparkles />
                <span>Load full visit</span>
              </button>
            </>
          )}

          <input
            ref={audioUploadInputRef}
            type="file"
            accept="audio/*,.wav,.mp3,.m4a,.webm,.ogg,.flac,.txt"
            style={{ display: "none" }}
            onChange={handleAudioFilePicked}
          />

          <button
            type="button"
            className={`btn btn-sm${isRecordingAudio ? " btn-danger" : ""}`}
            disabled={isLocked || (!isRecordingAudio && audioBusy) || !audioRecorderSupported}
            onClick={() => void handleToggleAudioRecording()}
            title={
              !audioRecorderSupported
                ? "MediaRecorder API unavailable; use Upload Audio or Dictate"
                : isRecordingAudio
                ? "Stop recording and transcribe audio with OpenAI/Whisper ASR"
                : "Record microphone audio and transcribe via Whisper-compatible ASR"
            }
          >
            {isRecordingAudio ? <Square /> : <AudioLines />}
            <span>
              {audioBusy && !isRecordingAudio
                ? "Transcribing…"
                : isRecordingAudio
                ? `Stop audio (${formatMsTimestamp(recordSeconds * 1000)})`
                : "Record Audio"}
            </span>
          </button>

          {audioRecorderSupported && (
            <label
              className="cs-consent-check"
              title="Automatically transcribe and analyze rolling 6-second audio segments while recording"
            >
              <input
                type="checkbox"
                checked={streamChunks}
                disabled={isLocked}
                onChange={(e) => setStreamChunks(e.target.checked)}
              />
              <span>Stream 6s chunks</span>
            </label>
          )}

          {isRecordingAudio && (
            <span className="tag tag-mono" title="Live microphone input level">
              Mic {micLevelPct}%
            </span>
          )}

          <button
            type="button"
            className="btn btn-sm"
            disabled={isLocked || audioBusy || isRecordingAudio}
            onClick={() => audioUploadInputRef.current?.click()}
            title="Upload .wav/.mp3/.m4a/.webm audio (requires Whisper ASR) or a diarized .txt transcript"
          >
            <Upload />
            <span>Upload Audio</span>
          </button>

          <button
            type="button"
            className={`btn btn-sm${isMicListening ? " btn-danger" : ""}`}
            disabled={isLocked || !speechSupported}
            onClick={handleToggleLiveMic}
            title={
              !speechSupported
                ? "Browser SpeechRecognition API is unavailable in this browser; use simulated visit, Record Audio, or text turn composer."
                : isMicListening
                ? "Stop live microphone dictation"
                : "Start live browser speech dictation (requires consent attestation)"
            }
          >
            {isMicListening ? <MicOff /> : <Mic />}
            <span>
              {!speechSupported
                ? "Dictate unsupported"
                : isMicListening
                ? `Dictating (${formatSpeakerLabel(activeSpeaker)})…`
                : "Dictate"}
            </span>
          </button>

          <button
            type="button"
            className="btn btn-sm"
            disabled={utterances.length === 0 || analyzing}
            onClick={() => void runLiveAnalysis(utterances)}
          >
            <Sparkles />
            <span>{analyzing ? "Analyzing…" : "Analyze live"}</span>
          </button>

          {utterances.length > 0 && (
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={handleResetSession}
              title="Clear current encounter session"
            >
              <RotateCcw />
              <span>Clear</span>
            </button>
          )}
        </div>
      </section>

      {/* 3. Pinned Pre-Visit Patient Agenda Strip */}
      {effectiveAgenda && (
        <section className="cs-agenda-strip" aria-label="Pinned pre-visit patient agenda">
          <div className="cs-agenda-head">
            <div className="cs-toolbar">
              <span className="eyebrow">Pre-Visit Patient Agenda</span>
              <span className="tag">Language: {effectiveAgenda.preferred_language || "English"}</span>
              <span
                className={`status ${
                  effectiveAgendaItems.length > 0 &&
                  addressedAgendaCount === effectiveAgendaItems.length
                    ? "status-ok"
                    : "status-watch"
                }`}
              >
                {addressedAgendaCount} / {effectiveAgendaItems.length} addressed
              </span>
            </div>
            <span className="muted">Click an addressed agenda pill to jump to transcript turns</span>
          </div>

          {effectiveAgenda.symptom_changes && (
            <p className="cs-agenda-meta">
              <strong>Reported symptom changes:</strong> {effectiveAgenda.symptom_changes}
            </p>
          )}
          {effectiveAgenda.caregiver_note && (
            <p className="cs-agenda-meta">
              <strong>Caregiver / family note:</strong> {effectiveAgenda.caregiver_note}
            </p>
          )}

          {effectiveAgendaItems.length > 0 && (
            <div className="cs-agenda-pills">
              {effectiveAgendaItems.map((item) => {
                const hasLinks = item.addressed_by_utterance_ids.length > 0;
                const isLinked =
                  activeSourceKey === item.item_id ||
                  item.addressed_by_utterance_ids.some((uid) =>
                    selectedUtteranceIds.includes(uid)
                  );
                return (
                  <button
                    key={item.item_id}
                    type="button"
                    className={`cs-agenda-pill is-${item.status}${isLinked ? " is-linked" : ""}`}
                    onClick={() => {
                      if (hasLinks) {
                        focusUtterances(item.addressed_by_utterance_ids, item.item_id);
                      }
                    }}
                    title={
                      hasLinks
                        ? `Jump to ${item.addressed_by_utterance_ids
                            .map((id) => formatUtteranceLabel(id))
                            .join(", ")}`
                        : "Not yet addressed in transcript"
                    }
                  >
                    <div>
                      <div className="cs-agenda-category">
                        {humanizeCategory(item.category)} · {formatAgendaStatusLabel(item.status)}
                        {hasLinks &&
                          ` [${item.addressed_by_utterance_ids
                            .map((id) => formatUtteranceLabel(id))
                            .join(", ")}]`}
                      </div>
                      <div>{item.prompt}</div>
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </section>
      )}

      {audioNotice && (
        <div className="notice notice-ok" role="status">
          <CheckCircle2 />
          <span>{audioNotice}</span>
        </div>
      )}

      {analyzeError && (
        <div className="notice notice-critical" role="alert">
          <AlertTriangle />
          <span>Conversation analysis error: {analyzeError}</span>
        </div>
      )}

      {/* 4. Two-Column Encounter Workspace (.cs-split) */}
      <div className="cs-split">
        {/* LEFT COLUMN: Diarized Encounter Transcript + Turn Composer */}
        <section className="cs-col-left cs-card" aria-label="Diarized Encounter Transcript">
          <div className="cs-head">
            <div className="cs-head-titles">
              <span className="eyebrow">Left Workspace · Provenance Source</span>
              <h3 className="cs-subtitle">Diarized Encounter Transcript</h3>
            </div>
            <div className="cs-toolbar">
              <span className="tag">{utterances.length} turns</span>
              {(analysis?.sensitive_utterance_count ?? 0) > 0 && (
                <span className="status status-watch">
                  {analysis?.sensitive_utterance_count} sensitive / Part 2
                </span>
              )}
              {selectedUtteranceIds.length > 0 && (
                <button
                  type="button"
                  className="btn btn-sm btn-ghost"
                  onClick={() => {
                    setSelectedUtteranceIds([]);
                    setActiveSourceKey(null);
                  }}
                >
                  Clear highlight
                </button>
              )}
            </div>
          </div>

          {selectedLineageSummary && (
            <div className="cs-subcard">
              <div className="cs-toolbar">
                <span className="tag tag-mono">Selected {selectedLineageSummary.labels}</span>
                <span className="muted">
                  Derived links: <strong>{selectedLineageSummary.alertMatches}</strong> safety
                  alert(s) · <strong>{selectedLineageSummary.soapMatches}</strong> SOAP claim(s) ·{" "}
                  <strong>{selectedLineageSummary.agendaMatches}</strong> agenda item(s) ·{" "}
                  <strong>{selectedLineageSummary.pvsMedMatches}</strong> PVS med action(s)
                </span>
              </div>
            </div>
          )}

          {utterances.length === 0 ? (
            <p className="cs-empty">
              No encounter turns recorded yet. Click <strong>Play realistic visit</strong> or{" "}
              <strong>Load full visit</strong> above, use <strong>Live Mic</strong>, or enter a
              spoken turn below.
            </p>
          ) : (
            <ul className="cs-transcript-list">
              {utterances.map((u, idx) => {
                const isLinked = selectedUtteranceIds.includes(u.utterance_id);
                const hasSensitivity =
                  u.sensitivity_hits.length > 0 ||
                  u.redact_from_general_share ||
                  explicitUnredactIds.includes(u.utterance_id);
                const label = formatUtteranceLabel(u.utterance_id, idx);

                return (
                  <li
                    key={u.utterance_id}
                    ref={(el) => {
                      if (el) {
                        utteranceDomRefs.current.set(u.utterance_id, el);
                      } else {
                        utteranceDomRefs.current.delete(u.utterance_id);
                      }
                    }}
                    data-speaker={u.speaker}
                    className={[
                      "cs-utterance",
                      `is-${u.speaker}`,
                      u.redact_from_general_share ? "is-redacted" : "",
                      u.red_flag_category ? "is-red-flag" : "",
                      isLinked ? "is-linked" : "",
                    ]
                      .filter(Boolean)
                      .join(" ")}
                    onClick={() => {
                      if (
                        selectedUtteranceIds.length === 1 &&
                        selectedUtteranceIds[0] === u.utterance_id
                      ) {
                        setSelectedUtteranceIds([]);
                        setActiveSourceKey(null);
                      } else {
                        setSelectedUtteranceIds([u.utterance_id]);
                        setActiveSourceKey(u.utterance_id);
                      }
                    }}
                  >
                    <div className="cs-utterance-head">
                      <div className="cs-utterance-meta">
                        <span className="cs-utterance-id" title={u.utterance_id}>
                          {label}
                        </span>
                        <span className={`cs-speaker-pill is-${u.speaker}`}>
                          {formatSpeakerLabel(u.speaker)}
                        </span>
                        <span className="cs-timestamp">
                          {formatMsTimestamp(u.start_ms)}–{formatMsTimestamp(u.end_ms)}
                        </span>
                      </div>

                      {u.red_flag_category && (
                        <span className="cs-red-flag-pill">
                          <AlertTriangle size={12} />
                          <span>Urgent Red Flag · {humanizeCategory(u.red_flag_category)}</span>
                        </span>
                      )}
                    </div>

                    <p className="cs-utterance-text">{u.text}</p>

                    {hasSensitivity && (
                      <div
                        className="cs-sensitivity-shield"
                        onClick={(e) => e.stopPropagation()}
                      >
                        <div className="cs-sensitivity-tags">
                          <ShieldAlert size={13} />
                          {u.sensitivity_hits.map((hit, hIdx) => (
                            <span
                              key={`${hit.tag}-${hit.matched_cue}-${hIdx}`}
                              className="cs-sensitivity-tag"
                            >
                              {formatSensitivityLabel(hit.tag)} ({hit.matched_cue})
                            </span>
                          ))}
                          <span>
                            {u.redact_from_general_share
                              ? "Withheld from general patient summary"
                              : "Explicitly included in patient summary"}
                          </span>
                        </div>

                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={isLocked}
                          onClick={() => handleToggleSensitiveRedaction(u)}
                        >
                          {u.redact_from_general_share
                            ? "Explicitly include"
                            : "Withhold from general summary"}
                        </button>
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}

          {micInterimText && (
            <div className="cs-subcard">
              <span className="eyebrow">
                Live dictation ({formatSpeakerLabel(activeSpeaker)})…
              </span>
              <p className="cs-desc">{micInterimText}</p>
            </div>
          )}

          {/* Inline Speaker Toggle & Add Turn Composer */}
          <form className="cs-turn-composer" onSubmit={handleComposerSubmit}>
            <div className="cs-toolbar">
              <span className="eyebrow">Active speaker (Mic &amp; Composer):</span>
              <div className="cs-right-tabs">
                <div className="seg" role="group" aria-label="Active speaker role">
                  {SPEAKER_OPTIONS.map((sp) => (
                    <button
                      key={sp.value}
                      type="button"
                      disabled={isLocked}
                      className={`cs-tab-btn${activeSpeaker === sp.value ? " is-active" : ""}`}
                      onClick={() => setActiveSpeaker(sp.value)}
                    >
                      {sp.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="cs-turn-composer-row">
              <select
                aria-label="Turn speaker"
                className="input cs-consent-select"
                value={activeSpeaker}
                disabled={isLocked}
                onChange={(e) => setActiveSpeaker(e.target.value as SpeakerRole)}
              >
                {SPEAKER_OPTIONS.map((sp) => (
                  <option key={sp.value} value={sp.value}>
                    {sp.label}
                  </option>
                ))}
              </select>

              <input
                type="text"
                className="input"
                disabled={isLocked}
                value={composerText}
                placeholder={`Add ${formatSpeakerLabel(
                  activeSpeaker
                ).toLowerCase()} turn (e.g. "Let's prescribe Ceftriaxone 1000 mg once daily")…`}
                onChange={(e) => setComposerText(e.target.value)}
              />

              <button
                type="submit"
                className="btn btn-primary"
                disabled={isLocked || !composerText.trim()}
              >
                <Plus />
                <span>Add turn</span>
              </button>
            </div>
          </form>
        </section>

        {/* RIGHT COLUMN: 3 Clean Tabs (Safety & Prompts | Linked-Evidence SOAP | PVS & Teach-Back) */}
        <section className="cs-col-right" aria-label="Real-time clinical analysis tabs">
          <div className="cs-card">
            <div className="cs-right-tabs">
              <div className="seg" role="tablist" aria-label="Conversation Studio outputs">
                <button
                  type="button"
                  role="tab"
                  aria-selected={rightTab === "safety"}
                  className={`cs-tab-btn${rightTab === "safety" ? " is-active" : ""}`}
                  onClick={() => setRightTab("safety")}
                >
                  <span>Live Safety &amp; Prompts</span>
                  {analysis && (
                    <span className="tag">
                      {analysis.medication_alerts.length + analysis.red_flag_alerts.length}
                    </span>
                  )}
                </button>

                <button
                  type="button"
                  role="tab"
                  aria-selected={rightTab === "soap"}
                  className={`cs-tab-btn${rightTab === "soap" ? " is-active" : ""}`}
                  onClick={() => setRightTab("soap")}
                >
                  <span>Linked-Evidence SOAP</span>
                  {analysis && (
                    <span className="tag">{analysis.linked_soap_note.claims.length}</span>
                  )}
                </button>

                <button
                  type="button"
                  role="tab"
                  aria-selected={rightTab === "pvs"}
                  className={`cs-tab-btn${rightTab === "pvs" ? " is-active" : ""}`}
                  onClick={() => setRightTab("pvs")}
                >
                  <span>Patient Summary &amp; Teach-Back</span>
                  {pvs && <span className="tag">Gr {pvs.plain_language_grade.toFixed(1)}</span>}
                </button>
              </div>

              {analysis && (
                <span className={`cs-verdict-pill is-${analysis.overall_verdict}`}>
                  Kernel: {formatVerdictLabel(analysis.overall_verdict)}
                </span>
              )}
            </div>

            {!analysis ? (
              <p className="cs-empty">
                Run or stream an encounter conversation to view live 4-valued safety
                interceptions, bidirectional linked-evidence SOAP claims, and plain-language
                Teach-Back summaries.
              </p>
            ) : (
              <>
                {/* TAB 1: LIVE SAFETY & PROMPTS */}
                {rightTab === "safety" && (
                  <div className="cs-stack">
                    {/* Emergency Spoken Red-Flag Banner */}
                    {(analysis.emergency_red_flag_triggered ||
                      analysis.red_flag_alerts.length > 0) && (
                      <div className="cs-emergency-banner" role="alert">
                        <AlertTriangle size={18} />
                        <div className="cs-emergency-body">
                          <p className="cs-emergency-title">
                            Acute Medical Red-Flag Detected in Patient / Caregiver Speech
                          </p>
                          <p className="cs-emergency-detail">
                            {analysis.emergency_banner ||
                              analysis.red_flag_alerts[0]?.emergency_banner ||
                              "Immediate clinical evaluation required."}
                          </p>
                          <div className="cs-toolbar">
                            {analysis.red_flag_alerts.map((rf, rfIdx) => (
                              <button
                                key={`${rf.utterance_id}-${rfIdx}`}
                                type="button"
                                className="cs-utt-chip"
                                onClick={() =>
                                  focusUtterances([rf.utterance_id], `rf-${rf.utterance_id}`)
                                }
                              >
                                Jump to [{formatUtteranceLabel(rf.utterance_id)}] ·{" "}
                                {humanizeCategory(rf.category)}
                              </button>
                            ))}
                          </div>
                        </div>
                      </div>
                    )}

                    {orderActionError && (
                      <div className="notice notice-critical" role="alert">
                        <AlertTriangle />
                        <span>{orderActionError}</span>
                      </div>
                    )}

                    {/* Spoken Medication Interception Cards */}
                    <div className="cs-stack-sm">
                      <span className="eyebrow">
                        Spoken Medication Safety Interceptions ({analysis.medication_alerts.length})
                      </span>

                      {analysis.medication_alerts.length === 0 ? (
                        <p className="cs-empty">
                          No spoken medication start, dose-change, or discontinuation intents
                          detected in current turns.
                        </p>
                      ) : (
                        <div className="cs-alert-list">
                          {analysis.medication_alerts.map((alert) => {
                            const isAlertLinked =
                              activeSourceKey === alert.alert_id ||
                              selectedUtteranceIds.includes(alert.source_utterance_id);
                            const isReadBackChecked = Boolean(readBackMap[alert.alert_id]);
                            const isStaging = Boolean(stagingOrderMap[alert.alert_id]);
                            const isStaged = Boolean(stagedOrderMap[alert.alert_id]);
                            const srcLabel = formatUtteranceLabel(alert.source_utterance_id);

                            return (
                              <article
                                key={alert.alert_id}
                                className={`cs-alert-card is-${alert.verdict}${
                                  isAlertLinked ? " is-linked" : ""
                                }`}
                              >
                                <div className="cs-alert-head">
                                  <div className="cs-alert-titles">
                                    <h4 className="cs-alert-med">
                                      {alert.medication_name}
                                      {alert.rxnorm_code ? (
                                        <span className="mono muted">
                                          {" "}
                                          · RxNorm {alert.rxnorm_code}
                                        </span>
                                      ) : null}
                                    </h4>
                                    <div className="cs-alert-sig">
                                      {alert.sig} ·{" "}
                                      <strong>
                                        {alert.intent_kind === "discontinue_or_hold"
                                          ? "Spoken Discontinue / Hold Intent"
                                          : "Spoken Start / Adjust Intent"}
                                      </strong>
                                    </div>
                                  </div>

                                  <div className="cs-alert-badges">
                                    <span className={`cs-verdict-pill is-${alert.verdict}`}>
                                      {formatVerdictLabel(alert.verdict)}
                                    </span>
                                    {alert.lasa_warnings.map((lw, lwIdx) => (
                                      <span
                                        key={`${lw.spoken_drug}-${lwIdx}`}
                                        className="cs-lasa-pill"
                                      >
                                        LASA {lw.tall_man_label}
                                      </span>
                                    ))}
                                    <button
                                      type="button"
                                      className={`cs-utt-chip${isAlertLinked ? " is-active" : ""}`}
                                      onClick={() =>
                                        focusUtterances(
                                          [alert.source_utterance_id],
                                          alert.alert_id
                                        )
                                      }
                                      title="Highlight source spoken turn"
                                    >
                                      [{srcLabel}]
                                    </button>
                                  </div>
                                </div>

                                <p className="cs-alert-headline">{alert.headline}</p>
                                <p className="cs-alert-detail">
                                  <CitedText
                                    text={alert.detail}
                                    onCiteClick={handleCiteClick}
                                    variant="inline"
                                  />
                                </p>

                                {/* LASA Phonetic Tall-Man Disambiguation Callouts */}
                                {alert.lasa_warnings.map((lw, lwIdx) => (
                                  <div
                                    key={`box-${lw.spoken_drug}-${lwIdx}`}
                                    className="cs-lasa-box"
                                  >
                                    <strong>
                                      ISMP LASA Phonetic Tall-Man Guard: {lw.tall_man_label}
                                    </strong>
                                    <span>{lw.clinical_distinction}</span>
                                  </div>
                                ))}

                                {/* Cited Rules & Chart Provenance Chips */}
                                {(alert.rule_ids.length > 0 || alert.citations.length > 0) && (
                                  <div className="cs-alert-rules">
                                    {alert.rule_ids.map((ruleId) => (
                                      <span key={ruleId} className="tag tag-mono">
                                        {ruleId}
                                      </span>
                                    ))}
                                    {alert.citations.map((cite) => {
                                      const cleanRef = normalizeCiteRef(cite);
                                      return (
                                        <button
                                          key={cleanRef}
                                          type="button"
                                          className="cite-chip"
                                          onClick={() => handleCiteClick(cleanRef)}
                                          title={`Inspect FHIR source ${cleanRef}`}
                                        >
                                          [cite:{cleanRef}]
                                        </button>
                                      );
                                    })}
                                  </div>
                                )}

                                {/* Mandatory Read-Back & Safety-Gated Order Staging vs Withdrawal Guard */}
                                {alert.intent_kind === "start_or_adjust" ? (
                                  <div className="cs-readback-box">
                                    <p className="cs-readback-summary">
                                      {alert.read_back_summary}
                                    </p>
                                    <label className="cs-readback-check">
                                      <input
                                        type="checkbox"
                                        checked={isReadBackChecked}
                                        disabled={isLocked}
                                        onChange={(e) => {
                                          const checked = e.target.checked;
                                          setReadBackMap((prev) => ({
                                            ...prev,
                                            [alert.alert_id]: checked,
                                          }));
                                          if (checked) setOrderActionError(null);
                                        }}
                                      />
                                      <span>
                                        Mandatory Read-Back Confirmed: verified drug name
                                        {alert.lasa_warnings.length > 0
                                          ? " (with Tall-Man LASA spelling)"
                                          : ""}
                                        , dose, frequency, and safety findings aloud.
                                      </span>
                                    </label>

                                    <div className="cs-alert-actions">
                                      {isStaged ? (
                                        <span className="status status-ok">
                                          <CheckCircle2 size={14} />
                                          <span>Staged to Safety-Gated Orders drawer</span>
                                        </span>
                                      ) : (
                                        <span className="muted">
                                          {alert.verdict === "block"
                                            ? "Blocked orders remain safety-gated in Orders drawer (override rationale + step-up required)."
                                            : "Pends draft MedicationRequest without pharmacy transmission."}
                                        </span>
                                      )}

                                      <button
                                        type="button"
                                        className="btn btn-sm btn-primary"
                                        disabled={
                                          isLocked ||
                                          !canPrescribe ||
                                          !isReadBackChecked ||
                                          isStaging
                                        }
                                        onClick={() => void handleStageAlertOrder(alert)}
                                      >
                                        <ShieldCheck />
                                        <span>
                                          {isStaging
                                            ? "Staging…"
                                            : isStaged
                                            ? "Stage again"
                                            : "Stage to Safety-Gated Orders"}
                                        </span>
                                      </button>
                                    </div>
                                  </div>
                                ) : (
                                  <div className="cs-readback-box">
                                    <p className="cs-readback-summary">
                                      {alert.read_back_summary}
                                    </p>
                                    <p className="cs-desc">
                                      <strong>Discontinuation / Hold Safety Guard:</strong> Spoken
                                      stop/hold request intercepted ({alert.headline}). Do not
                                      abruptly discontinue without clinician taper or transition
                                      plan in Medication Lifecycle.
                                    </p>
                                  </div>
                                )}
                              </article>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    {/* Unaddressed Care Gaps & Pre-Visit Agenda Prompts */}
                    <div className="cs-stack-sm">
                      <span className="eyebrow">
                        Care Gaps &amp; Unaddressed Agenda Prompts (
                        {analysis.unaddressed_care_gaps.length})
                      </span>

                      {effectiveAgendaItems
                        .filter((ag) => ag.status !== "addressed")
                        .map((ag) => (
                          <div key={ag.item_id} className="cs-caregap-card">
                            <div className="cs-head">
                              <strong>Patient Agenda ({humanizeCategory(ag.category)})</strong>
                              <span className="status status-watch">
                                {formatAgendaStatusLabel(ag.status)}
                              </span>
                            </div>
                            <p className="cs-desc">{ag.prompt}</p>
                          </div>
                        ))}

                      {analysis.unaddressed_care_gaps.length === 0 &&
                      effectiveAgendaItems.every((ag) => ag.status === "addressed") ? (
                        <div className="notice notice-ok">
                          <CheckCircle2 />
                          <span>
                            All pre-visit patient agenda items and active care-gap prompts have
                            been addressed in this encounter.
                          </span>
                        </div>
                      ) : (
                        analysis.unaddressed_care_gaps.map((gap) => (
                          <div
                            key={gap.gap_id}
                            className={`cs-caregap-card${
                              gap.priority === "critical" ? " is-critical" : ""
                            }`}
                          >
                            <div className="cs-head">
                              <strong>{gap.title}</strong>
                              <span
                                className={`status ${
                                  gap.addressed_in_conversation
                                    ? "status-ok"
                                    : gap.priority === "critical"
                                    ? "status-critical"
                                    : "status-watch"
                                }`}
                              >
                                {gap.addressed_in_conversation
                                  ? "Addressed in conversation"
                                  : `${gap.priority} · ${gap.action_label}`}
                              </span>
                            </div>
                            <p className="cs-desc">{gap.rationale}</p>
                            {gap.evidence_refs.length > 0 && (
                              <div className="cs-alert-rules">
                                {gap.evidence_refs.map((ref) => {
                                  const clean = normalizeCiteRef(ref);
                                  return (
                                    <button
                                      key={clean}
                                      type="button"
                                      className="cite-chip"
                                      onClick={() => handleCiteClick(clean)}
                                    >
                                      [cite:{clean}]
                                    </button>
                                  );
                                })}
                              </div>
                            )}
                          </div>
                        ))
                      )}
                    </div>
                  </div>
                )}

                {/* TAB 2: LINKED-EVIDENCE SOAP */}
                {rightTab === "soap" && (
                  <div className="cs-soap-note">
                    <div className="cs-soap-summary-bar">
                      <div className="cs-toolbar">
                        <span className="cs-verification-pill is-direct_transcript">
                          DirectTranscript: {soapClaimBreakdown.direct_transcript}
                        </span>
                        <span className="cs-verification-pill is-chart_verified">
                          ChartVerified: {soapClaimBreakdown.chart_verified}
                        </span>
                        <span className="cs-verification-pill is-clinical_inference">
                          ClinicalInference: {soapClaimBreakdown.clinical_inference}
                        </span>
                        <span className="cs-verification-pill is-unsupported_flag">
                          UnsupportedFlag: {soapClaimBreakdown.unsupported_flag}
                        </span>
                      </div>
                      <span className="muted">Click any claim to highlight source utterances</span>
                    </div>

                    <p className="cs-desc">{analysis.linked_soap_note.safety_banner_summary}</p>

                    {soapActionError && (
                      <div className="notice notice-critical" role="alert">
                        <AlertTriangle />
                        <span>{soapActionError}</span>
                      </div>
                    )}
                    {saveNotice && (
                      <div className="notice notice-ok">
                        <CheckCircle2 />
                        <span>{saveNotice}</span>
                      </div>
                    )}
                    {stagedNoteNotice && (
                      <div className="notice notice-ok">
                        <FileCheck2 />
                        <span>{stagedNoteNotice}</span>
                      </div>
                    )}

                    {SOAP_SECTIONS.map((sectionName) => {
                      const secClaims = analysis.linked_soap_note.claims.filter(
                        (c) => c.section.toLowerCase() === sectionName.toLowerCase()
                      );
                      return (
                        <div key={sectionName} className="cs-soap-section">
                          <div className="cs-soap-section-head">
                            <h4 className="cs-soap-section-title">{sectionName}</h4>
                            <span className="muted">{secClaims.length} claim(s)</span>
                          </div>

                          {secClaims.length === 0 ? (
                            <p className="cs-desc">
                              No {sectionName.toLowerCase()} claims extracted yet.
                            </p>
                          ) : (
                            <ul className="cs-soap-claims">
                              {secClaims.map((claim) => {
                                const isClaimLinked =
                                  activeSourceKey === claim.claim_id ||
                                  claim.evidence_utterance_ids.some((id) =>
                                    selectedUtteranceIds.includes(id)
                                  );

                                return (
                                  <li key={claim.claim_id}>
                                    <div
                                      role="button"
                                      tabIndex={0}
                                      className={[
                                        "cs-soap-claim",
                                        "is-clickable",
                                        `is-${claim.verification_status}`,
                                        isClaimLinked ? "is-linked" : "",
                                      ]
                                        .filter(Boolean)
                                        .join(" ")}
                                      onClick={() =>
                                        focusUtterances(
                                          claim.evidence_utterance_ids,
                                          claim.claim_id
                                        )
                                      }
                                      onKeyDown={(e) => {
                                        if (e.key === "Enter" || e.key === " ") {
                                          e.preventDefault();
                                          focusUtterances(
                                            claim.evidence_utterance_ids,
                                            claim.claim_id
                                          );
                                        }
                                      }}
                                    >
                                      <div className="cs-soap-claim-head">
                                        <span
                                          className={`cs-verification-pill is-${claim.verification_status}`}
                                        >
                                          {formatClaimStatusLabel(claim.verification_status)}
                                        </span>

                                        <div className="cs-soap-evidence">
                                          {claim.evidence_utterance_ids.map((uid) => (
                                            <button
                                              key={uid}
                                              type="button"
                                              className={`cs-utt-chip${
                                                selectedUtteranceIds.includes(uid)
                                                  ? " is-active"
                                                  : ""
                                              }`}
                                              onClick={(e) => {
                                                e.stopPropagation();
                                                focusUtterances([uid], claim.claim_id);
                                              }}
                                            >
                                              [{formatUtteranceLabel(uid)}]
                                            </button>
                                          ))}
                                        </div>
                                      </div>

                                      <p className="cs-soap-claim-text">
                                        <CitedText
                                          text={claim.text}
                                          onCiteClick={handleCiteClick}
                                          variant="inline"
                                        />
                                      </p>

                                      {claim.evidence_chart_cites.length > 0 && (
                                        <div
                                          className="cs-soap-evidence"
                                          onClick={(e) => e.stopPropagation()}
                                        >
                                          {claim.evidence_chart_cites.map((cite) => {
                                            const clean = normalizeCiteRef(cite);
                                            return (
                                              <button
                                                key={clean}
                                                type="button"
                                                className="cite-chip"
                                                onClick={() => handleCiteClick(clean)}
                                                title={`Inspect FHIR source ${clean}`}
                                              >
                                                [cite:{clean}]
                                              </button>
                                            );
                                          })}
                                        </div>
                                      )}
                                    </div>
                                  </li>
                                );
                              })}
                            </ul>
                          )}
                        </div>
                      );
                    })}

                    <div className="cs-alert-actions">
                      <button
                        type="button"
                        className="btn"
                        disabled={isLocked || savingSession || utterances.length === 0}
                        onClick={() => void performSaveSession()}
                      >
                        <Save />
                        <span>
                          {savingSession
                            ? "Saving encrypted session…"
                            : savedConversationId && !sessionDirtySinceSave
                            ? "Update Encrypted Session"
                            : "Save Encrypted Session"}
                        </span>
                      </button>

                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={isLocked || !canSignNote || stagingNote}
                        onClick={() => void handleStageSoapNote()}
                      >
                        <FileText />
                        <span>
                          {stagingNote ? "Staging SOAP draft…" : "Stage SOAP Draft for Signature"}
                        </span>
                      </button>
                    </div>
                  </div>
                )}

                {/* TAB 3: PATIENT SUMMARY & TEACH-BACK */}
                {rightTab === "pvs" && pvs && (
                  <div className="cs-pvs-panel">
                    <div className="cs-pvs-head">
                      <div className="cs-head-titles">
                        <span className="eyebrow">Plain-Language After-Visit Summary</span>
                        <h4 className="cs-subtitle">{pvs.title}</h4>
                        <span className="muted">Visit date: {pvs.visit_date}</span>
                      </div>

                      <div className="cs-toolbar">
                        {pvs.language && (
                          <span className="tag tag-mono">
                            {pvs.language.toUpperCase()}
                          </span>
                        )}
                        <span
                          className={`cs-grade-badge${
                            pvs.plain_language_grade > 8.0 ? " is-watch" : ""
                          }`}
                          title="Estimated Flesch-Kincaid Grade Level"
                        >
                          Grade {pvs.plain_language_grade.toFixed(1)}
                        </span>
                        {pvsPublished && (
                          <span className="status status-ok">Published in /patient</span>
                        )}
                      </div>
                    </div>

                    {pvs.redacted_sensitive_count > 0 && (
                      <div className="cs-redaction-notice">
                        <span>
                          <ShieldAlert size={14} />{" "}
                          <strong>{pvs.redacted_sensitive_count}</strong> sensitive / 42 CFR Part 2
                          turn(s) automatically withheld from general patient summary.
                        </span>
                        <span className="muted">
                          Use transcript shield toggles on the left to explicitly include turns.
                        </span>
                      </div>
                    )}

                    {pvsError && (
                      <div className="notice notice-watch" role="alert">
                        <AlertTriangle />
                        <span>{pvsError}</span>
                      </div>
                    )}
                    {pvsPublishNotice && (
                      <div className="notice notice-ok">
                        <CheckCircle2 />
                        <span>{pvsPublishNotice}</span>
                      </div>
                    )}

                    <div className="cs-pvs-grid">
                      {/* Your questions answered */}
                      <div className="cs-pvs-card">
                        <h5 className="cs-soap-section-title">Your questions answered</h5>
                        {pvs.questions_answered.length === 0 ? (
                          <p className="cs-desc">No pre-visit questions submitted.</p>
                        ) : (
                          <ul className="cs-pvs-med-list">
                            {pvs.questions_answered.map((qa) => (
                              <li key={qa.item_id} className="cs-pvs-med-row">
                                <div className="cs-pvs-med-head">
                                  <span className="tag">{humanizeCategory(qa.category)}</span>
                                  <span
                                    className={`status ${
                                      qa.status === "addressed" ? "status-ok" : "status-watch"
                                    }`}
                                  >
                                    {formatAgendaStatusLabel(qa.status)}
                                  </span>
                                </div>
                                <div className="cs-desc">{qa.prompt}</div>
                                {qa.addressed_by_utterance_ids.length > 0 && (
                                  <div className="cs-soap-evidence">
                                    {qa.addressed_by_utterance_ids.map((uid) => (
                                      <button
                                        key={uid}
                                        type="button"
                                        className="cs-utt-chip"
                                        onClick={() => focusUtterances([uid], qa.item_id)}
                                      >
                                        [{formatUtteranceLabel(uid)}]
                                      </button>
                                    ))}
                                  </div>
                                )}
                              </li>
                            ))}
                          </ul>
                        )}
                      </div>

                      {/* What we discussed */}
                      <div className="cs-pvs-card">
                        <h5 className="cs-soap-section-title">What we discussed</h5>
                        {pvs.discussed_points.length === 0 ? (
                          <p className="cs-desc">Summary points will appear as turns arrive.</p>
                        ) : (
                          <ul className="cs-pvs-list">
                            {pvs.discussed_points.map((pt, idx) => (
                              <li key={idx}>{pt}</li>
                            ))}
                          </ul>
                        )}

                        {pvs.next_steps.length > 0 && (
                          <>
                            <h5 className="cs-soap-section-title">Next steps</h5>
                            <ul className="cs-pvs-list">
                              {pvs.next_steps.map((step, idx) => (
                                <li key={idx}>{step}</li>
                              ))}
                            </ul>
                          </>
                        )}
                      </div>

                      {/* Color-coded Medication Action Plan */}
                      <div className="cs-pvs-card cs-pvs-span-full">
                        <h5 className="cs-soap-section-title">Medication Action Plan</h5>
                        {pvs.medication_actions.length === 0 ? (
                          <p className="cs-desc">No medication changes recorded.</p>
                        ) : (
                          <ul className="cs-pvs-med-list">
                            {pvs.medication_actions.map((med, mIdx) => {
                              const isMedLinked = med.source_utterance_ids.some((id) =>
                                selectedUtteranceIds.includes(id)
                              );
                              return (
                                <li
                                  key={`${med.medication_name}-${med.action}-${mIdx}`}
                                  className={`cs-pvs-med-row${
                                    med.action === "avoid" ? " is-avoid" : ""
                                  }`}
                                >
                                  <div className="cs-pvs-med-head">
                                    <span className="cs-pvs-med-name">{med.medication_name}</span>
                                    <div className="cs-toolbar">
                                      <span
                                        data-action={med.action}
                                        className={`cs-med-action-badge is-${med.action}`}
                                      >
                                        {formatMedActionLabel(med.action)}
                                      </span>
                                      {med.source_utterance_ids.map((uid) => (
                                        <button
                                          key={uid}
                                          type="button"
                                          className={`cs-utt-chip${
                                            isMedLinked ? " is-active" : ""
                                          }`}
                                          onClick={() =>
                                            focusUtterances([uid], `pvs-med-${mIdx}`)
                                          }
                                        >
                                          [{formatUtteranceLabel(uid)}]
                                        </button>
                                      ))}
                                    </div>
                                  </div>
                                  <div className="muted">{med.plain_purpose}</div>
                                  <div>{med.instructions}</div>
                                </li>
                              );
                            })}
                          </ul>
                        )}
                      </div>

                      {/* When to get urgent care */}
                      {pvs.urgent_care_signs.length > 0 && (
                        <div className="cs-pvs-card is-urgent cs-pvs-span-full">
                          <h5 className="cs-soap-section-title">When to get urgent care</h5>
                          <ul className="cs-pvs-list">
                            {pvs.urgent_care_signs.map((sign, idx) => (
                              <li key={idx}>{sign}</li>
                            ))}
                          </ul>
                        </div>
                      )}

                      {/* Interactive Teach-Back Verification */}
                      <div className="cs-pvs-card cs-pvs-span-full">
                        <div className="cs-head">
                          <h5 className="cs-soap-section-title">
                            Teach-Back Verification ({resolvedTeachBackItems.filter((t) => t.confirmed).length}/
                            {resolvedTeachBackItems.length} confirmed)
                          </h5>
                          <span className="muted">
                            All items must be verified before publishing to Patient Vault
                          </span>
                        </div>

                        {resolvedTeachBackItems.length === 0 ? (
                          <p className="cs-desc">No mandatory Teach-Back prompts generated.</p>
                        ) : (
                          <div className="cs-teachback-list">
                            {resolvedTeachBackItems.map((tb) => (
                              <label
                                key={tb.item_id}
                                className={`cs-teachback-item${
                                  tb.confirmed ? " is-confirmed" : ""
                                }`}
                              >
                                <input
                                  type="checkbox"
                                  checked={tb.confirmed}
                                  disabled={isLocked}
                                  onChange={(e) => {
                                    const checked = e.target.checked;
                                    setTeachBackOverrides((prev) => ({
                                      ...prev,
                                      [tb.item_id]: checked,
                                    }));
                                    if (checked) setPvsError(null);
                                  }}
                                />
                                <div className="cs-teachback-body">
                                  <span className="cs-teachback-topic">{tb.topic}</span>
                                  <p className="cs-teachback-prompt">
                                    &ldquo;{tb.question_prompt}&rdquo;
                                  </p>
                                  <p className="cs-teachback-expected">
                                    Expected confirmation: {tb.expected_teachback_point}
                                  </p>
                                </div>
                              </label>
                            ))}
                          </div>
                        )}
                      </div>
                    </div>

                    <div className="cs-alert-actions">
                      <span className="muted">
                        Saves encrypted encounter under current consent attestation, then publishes
                        plain-language summary to <code>/patient</code>.
                      </span>

                      <button
                        type="button"
                        className="btn btn-primary"
                        disabled={
                          isLocked ||
                          (!canSignNote && !canPrescribe) ||
                          publishingPvs ||
                          savingSession
                        }
                        onClick={() => void handlePublishToPatientVault()}
                      >
                        <Send />
                        <span>
                          {publishingPvs
                            ? "Publishing to Patient Vault…"
                            : pvsPublished
                            ? "Re-Publish to Patient Vault"
                            : "Publish to Patient Vault"}
                        </span>
                      </button>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}

// ============================================================================
// 2. PatientConversationHub (/patient Portal)
// ============================================================================

export function PatientConversationHub({
  patientId,
  patientJwt,
  onAskCompanion,
  onMessageCareTeam,
}: PatientConversationHubProps) {
  // Pre-visit agenda state
  const [agendaId, setAgendaId] = useState<string | null>(null);
  const [preferredLanguage, setPreferredLanguage] = useState<string>("English");
  const [symptomChanges, setSymptomChanges] = useState<string>("");
  const [caregiverNote, setCaregiverNote] = useState<string>("");
  const [agendaItems, setAgendaItems] = useState<VisitAgendaItemInput[]>([]);
  const [newItemCategory, setNewItemCategory] = useState<string>("medication");
  const [newItemPrompt, setNewItemPrompt] = useState<string>("");

  const [agendaLoading, setAgendaLoading] = useState<boolean>(false);
  const [agendaSaving, setAgendaSaving] = useState<boolean>(false);
  const [agendaSavedNotice, setAgendaSavedNotice] = useState<string | null>(null);
  const [agendaError, setAgendaError] = useState<string | null>(null);

  // Published plain-language visit summaries state
  const [includeSensitive, setIncludeSensitive] = useState<boolean>(false);
  const [summaries, setSummaries] = useState<PatientVisitSummary[]>([]);
  const [summariesLoading, setSummariesLoading] = useState<boolean>(false);
  const [summariesError, setSummariesError] = useState<string | null>(null);

  // Load Pre-Visit Agenda cleanly on [patientId, patientJwt]
  useEffect(() => {
    setAgendaId(null);
    setPreferredLanguage("English");
    setSymptomChanges("");
    setCaregiverNote("");
    setAgendaItems([]);
    setNewItemPrompt("");
    setAgendaSavedNotice(null);
    setAgendaError(null);

    if (!patientId || !patientJwt) return;
    const controller = new AbortController();
    setAgendaLoading(true);

    api
      .getPatientVisitAgenda(patientId, patientJwt, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        const ag = res.agenda;
        setAgendaId(ag.agenda_id);
        setPreferredLanguage(ag.preferred_language || "English");
        setSymptomChanges(ag.symptom_changes || "");
        setCaregiverNote(ag.caregiver_note ?? "");
        setAgendaItems(
          ag.items.map((item) => ({
            item_id: item.item_id,
            prompt: item.prompt,
            category: item.category,
            addressed_by_utterance_ids: item.addressed_by_utterance_ids,
            status: item.status,
          }))
        );
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setAgendaError(formatErrorMessage(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setAgendaLoading(false);
        }
      });

    return () => {
      controller.abort();
    };
  }, [patientId, patientJwt]);

  // Reset includeSensitive to false when switching patient
  useEffect(() => {
    setIncludeSensitive(false);
  }, [patientId]);

  // Load Published Visit Summaries cleanly on [patientId, patientJwt, includeSensitive]
  useEffect(() => {
    setSummariesError(null);
    if (!patientId || !patientJwt) {
      setSummaries([]);
      return;
    }

    const controller = new AbortController();
    setSummariesLoading(true);

    api
      .listPatientVisitSummaries(patientId, includeSensitive, patientJwt, controller.signal)
      .then((res) => {
        if (controller.signal.aborted) return;
        setSummaries(res.summaries ?? []);
      })
      .catch((err) => {
        if (controller.signal.aborted) return;
        setSummariesError(formatErrorMessage(err));
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setSummariesLoading(false);
        }
      });

    return () => {
      controller.abort();
    };
  }, [patientId, patientJwt, includeSensitive]);

  const handleAddAgendaItem = useCallback(() => {
    const trimmed = newItemPrompt.trim();
    if (!trimmed) return;
    const itemId = `ag-pt-${Date.now()}-${agendaItems.length + 1}`;
    setAgendaItems((prev) => [
      ...prev,
      {
        item_id: itemId,
        prompt: trimmed,
        category: newItemCategory,
        addressed_by_utterance_ids: [],
        status: "unaddressed",
      },
    ]);
    setNewItemPrompt("");
    setAgendaSavedNotice(null);
  }, [agendaItems.length, newItemCategory, newItemPrompt]);

  const handleRemoveAgendaItem = useCallback((idx: number) => {
    setAgendaItems((prev) => prev.filter((_, i) => i !== idx));
    setAgendaSavedNotice(null);
  }, []);

  const handleUpdateAgendaItem = useCallback(
    (idx: number, patch: Partial<VisitAgendaItemInput>) => {
      setAgendaItems((prev) =>
        prev.map((item, i) => (i === idx ? { ...item, ...patch } : item))
      );
      setAgendaSavedNotice(null);
    },
    []
  );

  const handleSaveAgenda = useCallback(
    async (e: React.FormEvent) => {
      e.preventDefault();
      if (!patientId || !patientJwt || agendaSaving) return;

      // Also include any pending typed question if user didn't click "Add question" first
      let itemsToSave = agendaItems;
      if (newItemPrompt.trim()) {
        itemsToSave = [
          ...agendaItems,
          {
            item_id: `ag-pt-${Date.now()}-${agendaItems.length + 1}`,
            prompt: newItemPrompt.trim(),
            category: newItemCategory,
            addressed_by_utterance_ids: [],
            status: "unaddressed",
          },
        ];
        setNewItemPrompt("");
      }

      setAgendaSaving(true);
      setAgendaError(null);
      setAgendaSavedNotice(null);

      try {
        const res = await api.savePatientVisitAgenda(
          patientId,
          {
            agenda_id: agendaId,
            patient_id: patientId,
            preferred_language: preferredLanguage.trim() || "English",
            symptom_changes: symptomChanges.trim(),
            caregiver_note: caregiverNote.trim() ? caregiverNote.trim() : null,
            items: itemsToSave,
          },
          patientJwt
        );
        const saved = res.agenda;
        setAgendaId(saved.agenda_id);
        setAgendaItems(
          saved.items.map((item) => ({
            item_id: item.item_id,
            prompt: item.prompt,
            category: item.category,
            addressed_by_utterance_ids: item.addressed_by_utterance_ids,
            status: item.status,
          }))
        );
        setAgendaSavedNotice(
          `Saved (${formatIsoTimestamp(saved.updated_at)}) — pinned to your clinician's Conversation Studio.`
        );
      } catch (err) {
        setAgendaError(formatErrorMessage(err));
      } finally {
        setAgendaSaving(false);
      }
    },
    [
      agendaId,
      agendaItems,
      agendaSaving,
      caregiverNote,
      newItemCategory,
      newItemPrompt,
      patientId,
      patientJwt,
      preferredLanguage,
      symptomChanges,
    ]
  );

  return (
    <div className="pvh-root" aria-label="Visit preparation and plain-language summaries">
      <div className="pvh-grid">
        {/* LEFT CARD: Pre-Visit Preparation Form */}
        <form className="pvh-agenda-form" onSubmit={handleSaveAgenda}>
          <div className="cs-head">
            <div className="cs-head-titles">
              <span className="eyebrow">Pre-Visit Agenda</span>
              <h3 className="cs-title">Prepare for my next visit</h3>
              <p className="cs-desc">
                Share your top questions, symptom updates, and family notes ahead of time so your
                care team addresses every priority during your appointment.
              </p>
            </div>
          </div>

          {agendaLoading && (
            <div className="notice notice-info">Loading your pre-visit agenda…</div>
          )}
          {agendaError && (
            <div className="notice notice-critical" role="alert">
              <AlertTriangle />
              <span>{agendaError}</span>
            </div>
          )}
          {agendaSavedNotice && (
            <div className="notice notice-ok">
              <CheckCircle2 />
              <span>{agendaSavedNotice}</span>
            </div>
          )}

          <label className="pvh-field">
            <span className="pvh-label">
              <span>Preferred language</span>
            </span>
            <input
              type="text"
              className="input"
              value={preferredLanguage}
              placeholder="e.g. English, Spanish / English bilingual"
              onChange={(e) => {
                setPreferredLanguage(e.target.value);
                setAgendaSavedNotice(null);
              }}
            />
          </label>

          <label className="pvh-field">
            <span className="pvh-label">
              <span>Symptom changes since last visit</span>
            </span>
            <textarea
              className="input"
              rows={3}
              value={symptomChanges}
              placeholder="Describe any new or changing symptoms, home readings, or side effects…"
              onChange={(e) => {
                setSymptomChanges(e.target.value);
                setAgendaSavedNotice(null);
              }}
            />
          </label>

          <label className="pvh-field">
            <span className="pvh-label">
              <span>Caregiver or family note</span>
              <span className="muted">Optional</span>
            </span>
            <input
              type="text"
              className="input"
              value={caregiverNote}
              placeholder="Questions from a family member or caregiver joining your visit…"
              onChange={(e) => {
                setCaregiverNote(e.target.value);
                setAgendaSavedNotice(null);
              }}
            />
          </label>

          <div className="pvh-field">
            <div className="pvh-label">
              <span>Questions for my clinician ({agendaItems.length})</span>
            </div>

            {agendaItems.length === 0 ? (
              <p className="cs-empty">
                No questions listed yet. Add a question below for your upcoming visit.
              </p>
            ) : (
              <ul className="pvh-item-list">
                {agendaItems.map((item, idx) => {
                  const catValue = item.category || "care_plan";
                  const hasPresetCat = AGENDA_CATEGORIES.some((c) => c.value === catValue);
                  return (
                    <li key={item.item_id ?? `row-${idx}`} className="pvh-item-row">
                      <div className="pvh-item-main">
                        <div className="cs-toolbar">
                          <select
                            aria-label="Question category"
                            className="input cs-consent-select"
                            value={catValue}
                            onChange={(e) =>
                              handleUpdateAgendaItem(idx, { category: e.target.value })
                            }
                          >
                            {!hasPresetCat && (
                              <option value={catValue}>{humanizeCategory(catValue)}</option>
                            )}
                            {AGENDA_CATEGORIES.map((cat) => (
                              <option key={cat.value} value={cat.value}>
                                {cat.label}
                              </option>
                            ))}
                          </select>

                          {item.status && (
                            <span
                              className={`status ${
                                item.status === "addressed" ? "status-ok" : "status-watch"
                              }`}
                            >
                              {formatAgendaStatusLabel(item.status)}
                            </span>
                          )}
                        </div>

                        <input
                          type="text"
                          className="input"
                          value={item.prompt}
                          placeholder="Question for your clinician"
                          onChange={(e) =>
                            handleUpdateAgendaItem(idx, { prompt: e.target.value })
                          }
                        />
                      </div>

                      <button
                        type="button"
                        className="btn btn-sm btn-ghost"
                        aria-label="Remove question"
                        title="Remove question"
                        onClick={() => handleRemoveAgendaItem(idx)}
                      >
                        <Trash2 />
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}

            {/* Add new agenda item composer */}
            <div className="cs-turn-composer">
              <span className="eyebrow">Add a question</span>
              <div className="cs-turn-composer-row">
                <select
                  aria-label="New question category"
                  className="input cs-consent-select"
                  value={newItemCategory}
                  onChange={(e) => setNewItemCategory(e.target.value)}
                >
                  {AGENDA_CATEGORIES.map((cat) => (
                    <option key={cat.value} value={cat.value}>
                      {cat.label}
                    </option>
                  ))}
                </select>

                <input
                  type="text"
                  className="input"
                  value={newItemPrompt}
                  placeholder="e.g. Are my current medicines safe with my latest kidney lab?"
                  onChange={(e) => setNewItemPrompt(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Enter") {
                      e.preventDefault();
                      handleAddAgendaItem();
                    }
                  }}
                />

                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!newItemPrompt.trim()}
                  onClick={handleAddAgendaItem}
                >
                  <Plus />
                  <span>Add</span>
                </button>
              </div>
            </div>
          </div>

          <div className="pvh-actions">
            <span className="muted">Shared directly with your care team before the visit</span>
            <button type="submit" className="btn btn-primary" disabled={agendaSaving}>
              <Save />
              <span>{agendaSaving ? "Saving…" : "Save pre-visit agenda"}</span>
            </button>
          </div>
        </form>

        {/* RIGHT COLUMN: Published Plain-Language Visit Summaries */}
        <section className="pvh-summary-list" aria-label="Published plain-language visit summaries">
          <div className="cs-card">
            <div className="cs-head">
              <div className="cs-head-titles">
                <span className="eyebrow">Teach-Back Verified · Plain Language</span>
                <h3 className="cs-title">After-visit conversations in plain language</h3>
                <p className="cs-desc">
                  Clear summaries of what you discussed, answers to your questions, and exact
                  medication steps reviewed with your clinician.
                </p>
              </div>
            </div>

            <div className="pvh-sensitive-toggle">
              <label className="cs-consent-check">
                <input
                  type="checkbox"
                  checked={includeSensitive}
                  onChange={(e) => setIncludeSensitive(e.target.checked)}
                />
                <span>Include my sensitive / 42 CFR Part 2 notes</span>
              </label>
              <span className="tag">
                {includeSensitive ? "Full personal view" : "Privacy-shielded default"}
              </span>
            </div>
          </div>

          {summariesLoading && (
            <div className="notice notice-info">Loading your after-visit summaries…</div>
          )}
          {summariesError && (
            <div className="notice notice-critical" role="alert">
              <AlertTriangle />
              <span>{summariesError}</span>
            </div>
          )}

          {!summariesLoading && summaries.length === 0 ? (
            <p className="pvh-empty">
              No published plain-language visit summaries yet. After your clinician reviews
              Teach-Back items with you in Conversation Studio and publishes your summary, it will
              appear here immediately.
            </p>
          ) : (
            summaries.map((sum) => (
              <article key={sum.summary_id} className="pvh-summary-card">
                <header className="pvh-summary-head">
                  <div className="cs-head-titles">
                    <h4 className="pvh-summary-title">{sum.title}</h4>
                    <div className="pvh-summary-meta">
                      <span>Visit date: {sum.visit_date}</span>
                      {sum.published_by_name && <span>· Clinician: {sum.published_by_name}</span>}
                      {sum.published_at && (
                        <span>· Published {formatIsoTimestamp(sum.published_at)}</span>
                      )}
                    </div>
                  </div>

                  <div className="cs-toolbar">
                    {sum.language && <span className="tag tag-mono">{sum.language.toUpperCase()}</span>}
                    <span
                      className={`cs-grade-badge${
                        sum.plain_language_grade > 8.0 ? " is-watch" : ""
                      }`}
                    >
                      Grade {sum.plain_language_grade.toFixed(1)} reading level
                    </span>
                  </div>
                </header>

                {sum.redacted_sensitive_count > 0 && (
                  <div className="cs-redaction-notice">
                    <span>
                      <ShieldAlert size={14} /> <strong>{sum.redacted_sensitive_count}</strong>{" "}
                      sensitive / 42 CFR Part 2 discussion item(s) hidden in standard view to
                      protect your privacy if viewing with family or caregivers.
                    </span>
                    {!includeSensitive && (
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setIncludeSensitive(true)}
                      >
                        Show my sensitive notes
                      </button>
                    )}
                  </div>
                )}

                {sum.discussed_points.length > 0 && (
                  <div className="pvh-section">
                    <h5 className="pvh-section-title">What we discussed</h5>
                    <ul className="pvh-list">
                      {sum.discussed_points.map((pt, idx) => (
                        <li key={idx}>{pt}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {sum.questions_answered.length > 0 && (
                  <div className="pvh-section">
                    <h5 className="pvh-section-title">Your questions answered</h5>
                    <ul className="cs-pvs-med-list">
                      {sum.questions_answered.map((qa) => (
                        <li key={qa.item_id} className="cs-pvs-med-row">
                          <div className="cs-pvs-med-head">
                            <span className="tag">{humanizeCategory(qa.category)}</span>
                            <span
                              className={`status ${
                                qa.status === "addressed" ? "status-ok" : "status-watch"
                              }`}
                            >
                              {formatAgendaStatusLabel(qa.status)}
                            </span>
                          </div>
                          <div>{qa.prompt}</div>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {sum.medication_actions.length > 0 && (
                  <div className="pvh-section">
                    <h5 className="pvh-section-title">Medication Action Grid</h5>
                    <ul className="cs-pvs-med-list">
                      {sum.medication_actions.map((med, mIdx) => (
                        <li
                          key={`${med.medication_name}-${med.action}-${mIdx}`}
                          className={`cs-pvs-med-row${med.action === "avoid" ? " is-avoid" : ""}`}
                        >
                          <div className="cs-pvs-med-head">
                            <span className="cs-pvs-med-name">{med.medication_name}</span>
                            <span
                              data-action={med.action}
                              className={`cs-med-action-badge is-${med.action}`}
                            >
                              {formatMedActionLabel(med.action)}
                            </span>
                          </div>
                          <div className="muted">{med.plain_purpose}</div>
                          <div>{med.instructions}</div>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}

                {sum.next_steps.length > 0 && (
                  <div className="pvh-section">
                    <h5 className="pvh-section-title">Next steps</h5>
                    <ul className="pvh-list">
                      {sum.next_steps.map((step, idx) => (
                        <li key={idx}>{step}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {sum.urgent_care_signs.length > 0 && (
                  <div className="pvh-urgent-box">
                    <h5 className="pvh-section-title">When to get urgent care</h5>
                    <ul className="pvh-list">
                      {sum.urgent_care_signs.map((sign, idx) => (
                        <li key={idx}>{sign}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="pvh-actions">
                  {onAskCompanion ? (
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      onClick={() =>
                        onAskCompanion(
                          `Can you explain my ${sum.visit_date} visit summary (${sum.title}) and my medication action plan in plain language?`
                        )
                      }
                    >
                      <Sparkles />
                      <span>Ask Health Companion about this visit</span>
                    </button>
                  ) : (
                    <span />
                  )}

                  {onMessageCareTeam && (
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() => onMessageCareTeam()}
                    >
                      <MessageSquare />
                      <span>Message Care Team</span>
                    </button>
                  )}
                </div>
              </article>
            ))
          )}
        </section>
      </div>
    </div>
  );
}
