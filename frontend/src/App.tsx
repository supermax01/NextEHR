import { BrowserRouter, Link, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { HomePage } from "./pages/HomePage";
import { ClinicianPage } from "./pages/ClinicianPage";
import { PatientPage } from "./pages/PatientPage";
import { PilotPage } from "./pages/PilotPage";
import { OAuthConsentPage } from "./pages/OAuthConsentPage";

function navClass(active: boolean): string {
  return `topnav-link${active ? " is-active" : ""}`;
}

function TopBar() {
  const { pathname } = useLocation();
  const onShare = pathname.startsWith("/share");
  return (
    <header className="topbar">
      <Link to="/" className="brand" aria-label="NextEHR home">
        <span className="brand-mark" aria-hidden="true" />
        <span className="brand-name">NextEHR</span>
        <span className="brand-sub">Headless Clinical OS</span>
      </Link>
      <nav className="topnav" aria-label="Primary">
        <NavLink to="/patient" className={({ isActive }) => navClass(isActive)}>
          Patient Vault
        </NavLink>
        <NavLink
          to="/clinician"
          className={({ isActive }) => navClass(isActive || onShare)}
        >
          Clinician
        </NavLink>
        <NavLink to="/pilot" className={({ isActive }) => navClass(isActive)}>
          Pilot &amp; Validator
        </NavLink>
      </nav>
    </header>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <div className="app-shell">
        <TopBar />
        <div className="app-main">
          <Routes>
            <Route path="/" element={<HomePage />} />
            <Route path="/patient" element={<PatientPage />} />
            <Route path="/clinician" element={<ClinicianPage />} />
            <Route path="/share/:shareId" element={<ClinicianPage />} />
            <Route path="/oauth/consent" element={<OAuthConsentPage />} />
            <Route path="/pilot" element={<PilotPage />} />
          </Routes>
        </div>
      </div>
    </BrowserRouter>
  );
}
export default App;
