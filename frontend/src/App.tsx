import { BrowserRouter, Link, Route, Routes, useLocation } from "react-router-dom";
import { HomePage } from "./pages/HomePage";
import { ClinicianPage } from "./pages/ClinicianPage";
import { PatientPage } from "./pages/PatientPage";
import { PilotPage } from "./pages/PilotPage";
import { OAuthConsentPage } from "./pages/OAuthConsentPage";

function TopBar() {
  const loc = useLocation();
  return (
    <header className="topbar">
      <Link to="/" className="brand">
        <span className="brand-dot" />
        <span>NextEHR</span>
        <span className="muted" style={{ fontWeight: 400 }}>
          Headless Clinical OS
        </span>
      </Link>
      <nav className="nav-pills">
        <Link to="/patient" className={`pill ${loc.pathname.startsWith("/patient") ? "active" : ""}`}>
          Patient Vault
        </Link>
        <Link
          to="/clinician"
          className={`pill ${loc.pathname.startsWith("/clinician") ? "active" : ""}`}
        >
          Clinician Sidecar
        </Link>
        <Link to="/pilot" className={`pill ${loc.pathname.startsWith("/pilot") ? "active" : ""}`}>
          Pilot & Validator
        </Link>
      </nav>
    </header>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <div className="app-shell">
        <TopBar />
        <Routes>
          <Route path="/" element={<HomePage />} />
          <Route path="/patient" element={<PatientPage />} />
          <Route path="/clinician" element={<ClinicianPage />} />
          <Route path="/share/:shareId" element={<ClinicianPage />} />
          <Route path="/oauth/consent" element={<OAuthConsentPage />} />
          <Route path="/pilot" element={<PilotPage />} />
        </Routes>
      </div>
    </BrowserRouter>
  );
}
export default App;
