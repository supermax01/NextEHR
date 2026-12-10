import { Link } from "react-router-dom";

export function HomePage() {
  return (
    <div className="home">
      <div className="home-hero">
        <span className="eyebrow">Clinical OS · v1.0.0 · Rust kernel + MCP</span>
        <h1 className="home-title">NextEHR</h1>
        <p className="home-lede">
          A patient-owned, consent-firewalled Personal Health Vault (App + Streamable HTTP MCP)
          paired with a multi-role Standard EHR &amp; Visual Clinical Cockpit on a dual-engine
          PostgreSQL 16 + SQLite encrypted vault and deterministic Rust write-gate.
        </p>
      </div>

      <div className="home-grid">
        <Link to="/patient" className="home-entry">
          <span className="eyebrow">Patient · App + MCP</span>
          <h2 className="home-entry-title">Patient Personal Health Vault</h2>
          <p>
            Talk to a grounded non-SaMD health companion, request &amp; track clinic appointments,
            review your plain-language After-Visit Summary and immunizations, inspect resource
            version history &amp; submit ONC §170.315(d)(4) chart amendment requests, message your
            care team with red-flag triage, mint scoped MCP tokens, and create Doctor Share Links.
          </p>
          <span className="link">Open vault</span>
        </Link>

        <Link to="/clinician" className="home-entry">
          <span className="eyebrow">Clinician · 4-role RBAC &amp; 2-phase write gate</span>
          <h2 className="home-entry-title">Visual Clinical Cockpit</h2>
          <p>
            Multi-facility Clinic Schedule &amp; patient registration, USCDI demographics &amp;
            insurance coverage, In Basket triage, UCUM-normalized external results, HMAC-chained
            chart amendments, governed SmartSets &amp; CPOE, population Cohort Registry, Superbill
            &amp; ANSI X12 837P EDI preview, ONC HTI-1 DSI transparency, and two-phase sign-off.
          </p>
          <span className="link">Open cockpit</span>
        </Link>
      </div>

      <dl className="home-proof" aria-label="Rust kernel invariants">
        <dt>Eval gates</dt>
        <dd>17/17 verification gates (dual-engine SQLite + PostgreSQL 16)</dd>
        <dt>Storage &amp; RBAC</dt>
        <dd>
          per-patient AES-256-GCM DEKs · 4×14 staff RBAC + multi-facility ABAC (
          <code>X-Facility-Id</code>)
        </dd>
        <dt>Consent</dt>
        <dd>
          precedes compilation (<code>AuthorizedSnapshot</code>) + general-sensitivity search index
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
        <dt>Audit &amp; EDI</dt>
        <dd>
          HMAC-chained zero-PHI ledger, amendment chain &amp; X12 837P (<code>005010X222A1</code>)
        </dd>
        <dt>Interop</dt>
        <dd>
          audience-bound Clinician MCP (<code>/mcp/clinician</code>) &amp; ES256 SMART Backend
          Services
        </dd>
      </dl>
    </div>
  );
}
