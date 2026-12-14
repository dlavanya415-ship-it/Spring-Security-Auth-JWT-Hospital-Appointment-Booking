import { useCallback, useEffect, useState } from 'react';
import { AuthPanel } from './components/AuthPanel';
import { RoleConsole } from './components/RoleConsole';
import { SecurityProbes } from './components/SecurityProbes';
import type { AuthSession, DoctorDirectoryEntry } from './types/api';

interface HealthStatus {
  status: string;
  service: string;
  keySource: string;
  issuer: string;
  audience: string;
}

export default function App() {
  const [activeTab, setActiveTab] = useState<'overview' | 'appointments' | 'probes'>('overview');
  const [adminClaimRequired, setAdminClaimRequired] = useState(true);
  const [registeredUsers, setRegisteredUsers] = useState(0);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [doctors, setDoctors] = useState<DoctorDirectoryEntry[]>([]);
  const [sessions, setSessions] = useState<AuthSession[]>([]);
  const [activeSession, setActiveSession] = useState<AuthSession | null>(null);

  const loadSystemState = useCallback(async () => {
    try {
      const [healthRes, setupRes, docsRes] = await Promise.all([
        fetch('/api/health'),
        fetch('/api/auth/setup-status'),
        fetch('/api/doctors/directory'),
      ]);
      if (healthRes.ok) setHealth(await healthRes.json());
      if (setupRes.ok) {
        const s = await setupRes.json();
        setAdminClaimRequired(s.adminClaimRequired);
        setRegisteredUsers(s.registeredUsers);
      }
      if (docsRes.ok) setDoctors(await docsRes.json());
    } catch {
      // keep existing state on transient error
    }
  }, []);

  useEffect(() => {
    loadSystemState();
  }, [loadSystemState]);

  function handleSessionAdded(session: AuthSession) {
    setSessions((prev) => {
      const filtered = prev.filter((p) => p.userId !== session.userId);
      return [...filtered, session];
    });
    setActiveSession(session);
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      {/* 3-Zone Top Bar Contract */}
      <header className="bg-white border-b border-slate-200 px-6 py-4">
        <div className="max-w-7xl mx-auto flex items-center justify-between gap-8">
          <a
            href="#overview"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('overview');
            }}
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            MedSecure Clinical API
          </a>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600">
            <button
              type="button"
              onClick={() => setActiveTab('overview')}
              className={`hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'overview' ? 'text-teal-800 underline underline-offset-8' : ''
              }`}
            >
              Identity &amp; JWT
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('appointments')}
              className={`hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'appointments' ? 'text-teal-800 underline underline-offset-8' : ''
              }`}
            >
              Clinical Workspace
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('probes')}
              className={`hover:text-slate-900 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'probes' ? 'text-teal-800 underline underline-offset-8' : ''
              }`}
            >
              Security Probes
            </button>
          </nav>

          <div className="shrink-0">
            <button
              type="button"
              onClick={() => setActiveTab('probes')}
              className="px-4 py-2 text-xs font-medium text-white bg-teal-700 hover:bg-teal-800 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Verify RBAC &amp; JWT
            </button>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-8 space-y-8">
        {/* Hero / Policy Summary Strip */}
        <section className="flex flex-col lg:flex-row lg:items-end justify-between gap-6 pb-6 border-b border-slate-200">
          <div className="max-w-2xl">
            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 [text-wrap:balance]">
              Stateless Hospital Appointment &amp; RBAC Security Console
            </h1>
            <p className="text-sm text-slate-600 mt-2">
              Live interactive workbench backed by HS256 JWT verification (issuer, audience, expiration, clock skew), strict CRLF/HTML input sanitization, and role-enforced clinical endpoints.
            </p>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-6 text-left shrink-0">
            <div>
              <div className="text-xs text-slate-500">Auth Policy</div>
              <div className="text-sm font-mono font-semibold text-slate-900 mt-0.5">Stateless HS256</div>
            </div>
            <div>
              <div className="text-xs text-slate-500">Key Source</div>
              <div className="text-sm font-mono font-semibold text-slate-900 mt-0.5">
                {health?.keySource || 'loading'}
              </div>
            </div>
            <div>
              <div className="text-xs text-slate-500">Registered Users</div>
              <div className="text-sm font-mono font-semibold text-slate-900 mt-0.5">{registeredUsers}</div>
            </div>
            <div>
              <div className="text-xs text-slate-500">Active Role</div>
              <div className="text-sm font-mono font-semibold text-teal-800 mt-0.5">
                {activeSession ? `ROLE_${activeSession.role}` : 'ANONYMOUS'}
              </div>
            </div>
          </div>
        </section>

        {activeTab === 'overview' && (
          <div className="space-y-8">
            <AuthPanel
              adminClaimRequired={adminClaimRequired}
              sessions={sessions}
              activeSession={activeSession}
              onSelectSession={setActiveSession}
              onSessionAdded={handleSessionAdded}
              onSetupChanged={loadSystemState}
            />
            <RoleConsole
              activeSession={activeSession}
              doctors={doctors}
              onRefreshDoctors={loadSystemState}
            />
          </div>
        )}

        {activeTab === 'appointments' && (
          <RoleConsole
            activeSession={activeSession}
            doctors={doctors}
            onRefreshDoctors={loadSystemState}
          />
        )}

        {activeTab === 'probes' && (
          <div className="space-y-8">
            <SecurityProbes activeSession={activeSession} doctorId={doctors[0]?.id || ''} />
            <section className="bg-white border border-slate-200 rounded-lg p-6">
              <h2 className="text-base font-semibold text-slate-900 mb-3">Endpoint Role Enforcement Matrix</h2>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2 pr-4">Route</th>
                      <th className="py-2 px-4">Required Authority</th>
                      <th className="py-2 pl-4">Enforcement</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 text-slate-700 font-mono">
                    <tr>
                      <td className="py-2.5 pr-4">POST /api/appointments</td>
                      <td className="py-2.5 px-4">ROLE_PATIENT</td>
                      <td className="py-2.5 pl-4 font-sans">Books slot with double-booking lock &amp; CRLF/HTML check</td>
                    </tr>
                    <tr>
                      <td className="py-2.5 pr-4">PATCH /api/appointments/:id/cancel-by-patient</td>
                      <td className="py-2.5 px-4">ROLE_PATIENT</td>
                      <td className="py-2.5 pl-4 font-sans">Verifies patient ownership before cancellation</td>
                    </tr>
                    <tr>
                      <td className="py-2.5 pr-4">PUT /api/doctor/availability</td>
                      <td className="py-2.5 px-4">ROLE_DOCTOR</td>
                      <td className="py-2.5 pl-4 font-sans">Updates clinician department &amp; availability windows</td>
                    </tr>
                    <tr>
                      <td className="py-2.5 pr-4">PATCH /api/appointments/:id/status</td>
                      <td className="py-2.5 px-4">ROLE_DOCTOR</td>
                      <td className="py-2.5 pl-4 font-sans">Verifies assigned doctorId before status transition</td>
                    </tr>
                    <tr>
                      <td className="py-2.5 pr-4">GET /api/admin/audit-logs &amp; /api/admin/timings</td>
                      <td className="py-2.5 px-4">ROLE_ADMIN</td>
                      <td className="py-2.5 pl-4 font-sans">Returns audit trail &amp; hrtime execution benchmarks</td>
                    </tr>
                    <tr>
                      <td className="py-2.5 pr-4">POST /api/admin/appointments/:id/force-cancel</td>
                      <td className="py-2.5 px-4">ROLE_ADMIN</td>
                      <td className="py-2.5 pl-4 font-sans">Administrative override cancellation with audit entry</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </section>
          </div>
        )}
      </main>

      <footer className="border-t border-slate-200 bg-white px-6 py-4 text-xs text-slate-500">
        <div className="max-w-7xl mx-auto flex flex-wrap items-center justify-between gap-4">
          <span>MedSecure Hospital Appointment API · Spring Boot 3.4 &amp; Node/Express Parity</span>
          <span>Stateless JWT · Role-Based Access Control</span>
        </div>
      </footer>
    </div>
  );
}
