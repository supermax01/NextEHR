import { Suspense, lazy } from "react";
import { BrowserRouter, Link, NavLink, Route, Routes, useLocation } from "react-router-dom";

const HomePage = lazy(() => import("./pages/HomePage").then((m) => ({ default: m.HomePage })));
const ClinicianPage = lazy(() =>
  import("./pages/ClinicianPage").then((m) => ({ default: m.ClinicianPage }))
);
const PatientPage = lazy(() =>
  import("./pages/PatientPage").then((m) => ({ default: m.PatientPage }))
);
const PilotPage = lazy(() => import("./pages/PilotPage").then((m) => ({ default: m.PilotPage })));
const OAuthConsentPage = lazy(() =>
  import("./pages/OAuthConsentPage").then((m) => ({ default: m.OAuthConsentPage }))
);

function navClass(active: boolean): string {
  return `topnav-link${active ? " is-active" : ""}`;
}

function TopBar() {
  const { pathname } = useLocation();
  const onShare = pathname.startsWith("/share");
  return (
    <header className="topbar">
      <Link to="/" className="brand" aria-label="NextEHR home">
        <span className="brand-name">NextEHR</span>
        <span className="brand-sub">Clinical OS</span>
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
          <Suspense fallback={<div className="container muted">Loading workspace…</div>}>
            <Routes>
              <Route path="/" element={<HomePage />} />
              <Route path="/patient" element={<PatientPage />} />
              <Route path="/clinician" element={<ClinicianPage />} />
              <Route path="/share/:shareId" element={<ClinicianPage />} />
              <Route path="/oauth/consent" element={<OAuthConsentPage />} />
              <Route path="/pilot" element={<PilotPage />} />
            </Routes>
          </Suspense>
        </div>
      </div>
    </BrowserRouter>
  );
}
export default App;
