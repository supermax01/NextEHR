import "../styles/clinical.css";
import { CompiledChart, ConsentGrant } from "../types";
import { MedicationTimelineStrip } from "./ClinicalCharts";
import { Lock, LockOpen } from "lucide-react";

export type PrivacySegmentId =
  | "substance_use_part2"
  | "behavioral_health"
  | "hiv_sti"
  | "reproductive_health"
  | "genetic"
  | "unstructured_narrative";

export interface PrivacySegment {
  id: PrivacySegmentId;
  label: string;
  hl7Codes: string[];
  description: string;
}

// HL7 codes listed are ONLY those the backend FHIR parser actually honors
// (ETH / SDV are intentionally absent: showing them would misrepresent enforcement).
export const PRIVACY_SEGMENTS: PrivacySegment[] = [
  { id: "substance_use_part2", label: "Substance Use (42 CFR Part 2)", hl7Codes: ["42CFRPART2", "SUD"], description: "SUD treatment records incl. inferred Part 2 medications" },
  { id: "behavioral_health", label: "Behavioral / Mental Health", hl7Codes: ["PSY", "BH"], description: "Psychiatric & psychotherapy records" },
  { id: "hiv_sti", label: "HIV / STI", hl7Codes: ["HIV", "STI"], description: "HIV status, viral load & STI records" },
  { id: "reproductive_health", label: "Reproductive Health", hl7Codes: ["REPRO", "PREG"], description: "Pregnancy & reproductive care" },
  { id: "genetic", label: "Genetic Data", hl7Codes: ["GDIS", "GEN"], description: "Genetic disease & genomic results" },
  { id: "unstructured_narrative", label: "Unstructured Clinical Notes", hl7Codes: ["UnstructuredNarrative"], description: "Free-text notes / DocumentReference attachments" },
];

export function isGrantActive(g: ConsentGrant, now: Date): boolean {
  return !g.revoked_at && new Date(g.expires_at) > now;
}

export function segmentShared(g: ConsentGrant, seg: PrivacySegmentId): boolean {
  if (seg === "unstructured_narrative") return g.allow_unstructured_notes;
  return g.allowed_sensitivities.includes(seg);
}

export interface ConsentMatrixProps {
  grants: ConsentGrant[];
  chart: CompiledChart | null;
  onCiteClick?: (citeRef: string) => void;
  onRevoke?: (grantId: string) => void;
  busy?: boolean;
}

function LockedCell({ segment, who, isDefault = false }: { segment: string; who: string; isDefault?: boolean }) {
  return (
    <td className={`cm-cell is-locked${isDefault ? " is-default" : ""}`} aria-label={`${segment}: locked for ${who}`}>
      <Lock size={12} aria-hidden="true" />
      Locked
    </td>
  );
}

function SharedCell({ segment, who }: { segment: string; who: string }) {
  return (
    <td className="cm-cell is-shared" aria-label={`${segment}: shared with ${who}`}>
      <LockOpen size={12} aria-hidden="true" />
      Shared
    </td>
  );
}

export function ConsentMatrix({ grants, chart, onCiteClick, onRevoke, busy = false }: ConsentMatrixProps) {
  const now = new Date();
  const active = grants.filter((g) => isGrantActive(g, now));
  const hidden = grants.length - active.length;

  return (
    <section className="card cm">
      <header className="card-header">
        <div>
          <span className="eyebrow">Default-deny</span>
          <h3 className="section-title">Privacy segment consent</h3>
        </div>
      </header>

      <div className="cm-scroll">
        <table className="cm-table">
          <thead>
            <tr>
              <th scope="col" className="cm-segment">
                Sensitive segment
              </th>
              <th scope="col" className="cm-col-default">
                Default (no grant)
              </th>
              {active.map((g) => (
                <th scope="col" key={g.grant_id}>
                  <div className="cm-client">{g.client_name}</div>
                  <div className="cm-expiry">expires {new Date(g.expires_at).toLocaleDateString()}</div>
                  {onRevoke && (
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      disabled={busy}
                      onClick={() => onRevoke(g.grant_id)}
                      aria-label={`Revoke grant for ${g.client_name}`}
                    >
                      Revoke
                    </button>
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {PRIVACY_SEGMENTS.map((seg) => (
              <tr key={seg.id}>
                <th scope="row" className="cm-segment">
                  <div className="cm-segment-label">{seg.label}</div>
                  <div className="cm-segment-desc">{seg.description}</div>
                  <div className="cm-codes">{seg.hl7Codes.join(" · ")}</div>
                </th>
                <LockedCell segment={seg.label} who="default (no grant)" isDefault />
                {active.map((g) =>
                  segmentShared(g, seg.id) ? (
                    <SharedCell key={g.grant_id} segment={seg.label} who={g.client_name} />
                  ) : (
                    <LockedCell key={g.grant_id} segment={seg.label} who={g.client_name} />
                  )
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="cm-footer">
        {hidden} revoked/expired grant(s) hidden · Default-deny: every segment stays locked unless you opt in per
        grant.
      </div>

      {chart && (
        <div className="cm-timeline">
          <h4 className="card-title">Medication timeline</h4>
          <MedicationTimelineStrip chart={chart} onCiteClick={onCiteClick} />
        </div>
      )}
    </section>
  );
}
