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

function LockedCell({ segment, who }: { segment: string; who: string }) {
  return (
    <td className="cm-cell cm-locked" aria-label={`${segment}: locked for ${who}`}>
      <Lock size={13} /> LOCKED
    </td>
  );
}

function SharedCell({ segment, who }: { segment: string; who: string }) {
  return (
    <td className="cm-cell cm-shared" aria-label={`${segment}: shared with ${who}`}>
      <LockOpen size={13} /> SHARED
    </td>
  );
}

export function ConsentMatrix({ grants, chart, onCiteClick, onRevoke, busy = false }: ConsentMatrixProps) {
  const now = new Date();
  const active = grants.filter((g) => isGrantActive(g, now));
  const hidden = grants.length - active.length;

  return (
    <div className="card">
      <div className="card-header">
        <h3 className="card-title">
          <Lock size={15} style={{ verticalAlign: "text-bottom", marginRight: 6 }} />
          Privacy Segment Consent Matrix
        </h3>
        <span className="badge badge-pass">Default-deny</span>
      </div>

      <div style={{ overflowX: "auto" }}>
        <table className="consent-matrix">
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
                  <div style={{ fontWeight: 650 }}>{g.client_name}</div>
                  <div className="muted" style={{ fontSize: 11.5, fontWeight: 400 }}>
                    expires {new Date(g.expires_at).toLocaleDateString()}
                  </div>
                  {onRevoke && (
                    <button
                      type="button"
                      className="btn btn-danger"
                      style={{ marginTop: 6, padding: "3px 10px", fontSize: 12 }}
                      disabled={busy}
                      onClick={() => onRevoke(g.grant_id)}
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
                  <div>{seg.label}</div>
                  <div className="muted" style={{ fontSize: 11.5, fontWeight: 400 }}>
                    {seg.description}
                  </div>
                  <span className="cm-codes">{seg.hl7Codes.join(" · ")}</span>
                </th>
                <LockedCell segment={seg.label} who="default (no grant)" />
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
        {hidden} revoked/expired grant(s) hidden • Default-deny: every segment stays LOCKED unless you opt in per
        grant.
      </div>

      {chart && (
        <div style={{ marginTop: 16 }}>
          <h4 className="card-title" style={{ fontSize: 14, marginBottom: 8 }}>
            Medication Timeline
          </h4>
          <MedicationTimelineStrip chart={chart} onCiteClick={onCiteClick} />
        </div>
      )}
    </div>
  );
}
