import { Link } from "react-router-dom";
import { Shield, Stethoscope, UserCheck } from "lucide-react";

export function HomePage() {
  return (
    <div className="container" style={{ paddingTop: 48 }}>
      <div style={{ maxWidth: 680, marginBottom: 32 }}>
        <span className="badge badge-info">Headless Clinical OS • Rust Kernel + MCP</span>
        <h1 style={{ fontSize: 36, letterSpacing: "-0.03em", margin: "12px 0 10px" }}>
          NextEHR
        </h1>
        <p className="muted" style={{ fontSize: 16, lineHeight: 1.6 }}>
          A patient-owned, consent-firewalled Personal Health Vault (App + Streamable HTTP MCP)
          bridged into a Visual Clinical Cockpit backed by a deterministic Rust write-gate.
        </p>
      </div>

      <div className="grid-2">
        <Link to="/patient" className="card" style={{ display: "block" }}>
          <div className="card-header">
            <h2 className="card-title" style={{ fontSize: 18 }}>
              <UserCheck size={18} style={{ verticalAlign: "text-bottom", marginRight: 8 }} />
              Patient Personal Health Vault
            </h2>
            <span className="badge badge-pass">App + MCP</span>
          </div>
          <p className="muted" style={{ lineHeight: 1.55 }}>
            Talk to a grounded non-SaMD health companion, mint scoped MCP tokens for Claude/ChatGPT,
            gate sensitive/Part 2 records off by default, inspect your HMAC-signed audit log, and
            create passcode-protected Doctor Share Links.
          </p>
        </Link>

        <Link to="/clinician" className="card" style={{ display: "block" }}>
          <div className="card-header">
            <h2 className="card-title" style={{ fontSize: 18 }}>
              <Stethoscope size={18} style={{ verticalAlign: "text-bottom", marginRight: 8 }} />
              Visual Clinical Cockpit
            </h2>
            <span className="badge badge-info">2-Phase Write Gate</span>
          </div>
          <p className="muted" style={{ lineHeight: 1.55 }}>
            Organ-system KPIs, longitudinal SVG lab, vital, and medication timelines with clickable
            FHIR provenance, a read-only pre-draft Safety Simulator, and unforgeable two-phase
            human sign-off.
          </p>
        </Link>
      </div>

      <div className="card" style={{ marginTop: 12 }}>
        <div className="card-header">
          <h3 className="card-title">
            <Shield size={16} style={{ verticalAlign: "text-bottom", marginRight: 8 }} />
            Rust Kernel Invariants Active
          </h3>
          <span className="badge badge-pass">14/14 Eval Gates (95/95 Checks)</span>
        </div>
        <div className="muted" style={{ lineHeight: 1.6 }}>
          Consent precedes compilation (<code>AuthorizedSnapshot</code>) • Asymmetric{" "}
          <code>TrustTier</code> union/clearance • 4-valued safety lattice (<code>Pass</code> /{" "}
          <code>Warn</code> / <code>Indeterminate</code> / <code>Block</code>) • Read-only{" "}
          <code>POST /api/v1/clinician/safety/simulate</code> • Chart-wide{" "}
          <code>safety_readset_sha256</code> TOCTOU lock • HMAC-chained zero-PHI audit ledger •
          Read-only Clinician MCP (<code>/mcp/clinician</code>) &amp; ES256 SMART Backend Services.
        </div>
      </div>
    </div>
  );
}
