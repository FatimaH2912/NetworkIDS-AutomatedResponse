import { Link, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { useAuth } from './lib/auth.jsx';
import Layout from './components/Layout.jsx';
import Login from './pages/Login.jsx';
import ResetPassword from './pages/ResetPassword.jsx';
import Overview from './pages/Overview.jsx';
import Incidents from './pages/Incidents.jsx';
import IncidentDetail from './pages/IncidentDetail.jsx';
import Analytics from './pages/Analytics.jsx';
import Response from './pages/Response.jsx';
import Reports from './pages/Reports.jsx';
import Rules from './pages/Rules.jsx';
import Users from './pages/Users.jsx';
import Audit from './pages/Audit.jsx';
import Wazuh from './pages/Wazuh.jsx';

function RequireAuth({ children }) {
  const { user } = useAuth();
  const loc = useLocation();
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  return children;
}

// Client-side guard for navigation only; the API enforces the real permission check.
function Guard({ perm, children }) {
  const { can } = useAuth();
  if (!can(perm)) {
    return (
      <div className="forbidden">
        <p className="eyebrow"><i aria-hidden="true" />403</p>
        <h1>Not available for your role</h1>
        <p>This page needs a permission your account doesn’t have. An administrator can change your role on the Users and roles page.</p>
        <Link className="link" to="/">Back to the board</Link>
      </div>
    );
  }
  return children;
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<Login />} />
      <Route path="/reset-password" element={<ResetPassword />} />
      <Route element={<RequireAuth><Layout /></RequireAuth>}>
        <Route index element={<Overview />} />
        <Route path="incidents" element={<Guard perm="incidents:view"><Incidents /></Guard>} />
        <Route path="incidents/:id" element={<Guard perm="incidents:view"><IncidentDetail /></Guard>} />
        <Route path="analytics" element={<Guard perm="stats:view"><Analytics /></Guard>} />
        <Route path="wazuh" element={<Guard perm="wazuh:view"><Wazuh /></Guard>} />
        <Route path="response" element={<Guard perm="responses:view"><Response /></Guard>} />
        <Route path="reports" element={<Guard perm="reports:generate"><Reports /></Guard>} />
        <Route path="rules" element={<Guard perm="rules:view"><Rules /></Guard>} />
        <Route path="users" element={<Guard perm="users:manage"><Users /></Guard>} />
        <Route path="audit" element={<Guard perm="audit:view"><Audit /></Guard>} />
        <Route path="*" element={<div className="forbidden"><p className="eyebrow"><i aria-hidden="true" />404</p><h1>Page not found</h1><p>Nothing is running at this address. Head back to the board.</p><Link className="link" to="/">Back to the board</Link></div>} />
      </Route>
    </Routes>
  );
}
