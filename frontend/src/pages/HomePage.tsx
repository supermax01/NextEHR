import { Link } from "react-router-dom";

export function HomePage() {
  return (
    <div className="home">
      <div className="home-hero">
        <span className="eyebrow">Headless Clinical OS · Rust kernel + MCP</span>
        <h1 className="home-title">NextEHR</h1>
        <p className="home-lede">
          A patient-owned, consent-firewalled Personal Health Vault (App + Streamable HTTP MCP)
          bridged into a Visual Clinical Cockpit backed by a deterministic Rust write-gate.
        </p>
      </div>

      <div className="home-grid">
        <Link to="/patient" className="home-entry">
          <span className="eyebrow">Patient · App + MCP</span>
          <h2 className="home-entry-title">Patient Personal Health Vault</h2>
          <p>
            Talk to a grounded non-SaMD health companion, mint scoped MCP tokens for Claude/ChatGPT,
            gate sensitive/Part 2 records off by default, inspect your HMAC-signed audit log, and
            create passcode-protected Doctor Share Links.
          </p>
          <span className="link">Open vault</span>
        </Link>

        <Link to="/clinician" className="home-entry">
          <span className="eyebrow">Clinician · 2-phase write gate</span>
          <h2 className="home-entry-title">Visual Clinical Cockpit</h2>
          <p>
            Organ-system KPIs, longitudinal lab, vital, and medication timelines with clickable
            FHIR provenance, a read-only pre-draft Safety Simulator, and unforgeable two-phase
            human sign-off.
          </p>
          <span className="link">Open cockpit</span>
        </Link>
      </div>

      <dl className="home-proof" aria-label="Rust kernel invariants">
        <dt>Eval gates</dt>
        <dd>14/14 (95/95 checks)</dd>
        <dt>Consent</dt>
        <dd>
          precedes compilation (<code>AuthorizedSnapshot</code>)
        </dd>
        <dt>Trust</dt>
        <dd>
          asymmetric <code>TrustTier</code> union / clearance
        </dd>
        <dt>Safety lattice</dt>
        <dd>
          4-valued: <code>Pass</code> / <code>Warn</code> / <code>Indeterminate</code> /{" "}
          <code>Block</code>
        </dd>
        <dt>Simulator</dt>
        <dd>
          read-only <code>POST /api/v1/clinician/safety/simulate</code>
        </dd>
        <dt>TOCTOU lock</dt>
        <dd>
          chart-wide <code>safety_readset_sha256</code>
        </dd>
        <dt>Audit</dt>
        <dd>HMAC-chained, zero-PHI ledger</dd>
        <dt>Interop</dt>
        <dd>
          read-only Clinician MCP (<code>/mcp/clinician</code>) &amp; ES256 SMART Backend Services
        </dd>
      </dl>
    </div>
  );
}
