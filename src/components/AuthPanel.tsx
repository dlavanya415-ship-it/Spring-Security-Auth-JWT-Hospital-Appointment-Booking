import React, { useState } from 'react';
import { KeyRound, UserPlus, ShieldCheck, LogOut } from 'lucide-react';
import type { AuthSession, Role } from '../types/api';

interface AuthPanelProps {
  adminClaimRequired: boolean;
  sessions: AuthSession[];
  activeSession: AuthSession | null;
  onSelectSession: (session: AuthSession | null) => void;
  onSessionAdded: (session: AuthSession) => void;
  onSetupChanged: () => void;
}

export const AuthPanel: React.FC<AuthPanelProps> = ({
  adminClaimRequired,
  sessions,
  activeSession,
  onSelectSession,
  onSessionAdded,
  onSetupChanged,
}) => {
  const [mode, setMode] = useState<'register' | 'login' | 'admin-claim'>(
    adminClaimRequired ? 'admin-claim' : 'register'
  );
  const [email, setEmail] = useState('');
  const [fullName, setFullName] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<'PATIENT' | 'DOCTOR'>('PATIENT');
  const [department, setDepartment] = useState('Cardiology');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    setSubmitting(true);

    try {
      let endpoint = '/api/auth/register';
      let payload: Record<string, unknown> = { email, fullName, password, role, department };

      if (mode === 'login') {
        endpoint = '/api/auth/login';
        payload = { email, password };
      } else if (mode === 'admin-claim') {
        endpoint = '/api/auth/admin-claim';
        payload = { email, fullName, password };
      }

      const res = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) {
        const fieldDetail =
          data.fieldErrors && Object.keys(data.fieldErrors).length > 0
            ? Object.values(data.fieldErrors).join(' ')
            : '';
        setErrorMsg(`${data.code || 'ERROR'}: ${fieldDetail || data.message}`);
        return;
      }

      onSessionAdded(data as AuthSession);
      onSetupChanged();
      setSuccessMsg(`Signed in as ${data.fullName} (${data.role}) with stateless HS256 JWT.`);
      setPassword('');
      if (mode === 'admin-claim') {
        setMode('register');
      }
    } catch {
      setErrorMsg('Network error communicating with authentication API.');
    } finally {
      setSubmitting(false);
    }
  }

  function decodeJwtPayload(token: string): Record<string, unknown> | null {
    try {
      const part = token.split('.')[1];
      if (!part) return null;
      const padded = part.replace(/-/g, '+').replace(/_/g, '/');
      return JSON.parse(atob(padded));
    } catch {
      return null;
    }
  }

  const decodedClaims = activeSession ? decodeJwtPayload(activeSession.accessToken) : null;

  return (
    <section className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
      <div className="lg:col-span-6 bg-white border border-slate-200 rounded-lg p-6 flex flex-col justify-between">
        <div>
          <div className="flex flex-wrap items-center justify-between gap-3 mb-5">
            <h2 className="text-base font-semibold text-slate-900">Identity &amp; JWT Issuance</h2>
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
              {adminClaimRequired && (
                <button
                  type="button"
                  onClick={() => {
                    setMode('admin-claim');
                    setErrorMsg(null);
                  }}
                  className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    mode === 'admin-claim'
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  Claim Admin
                </button>
              )}
              <button
                type="button"
                onClick={() => {
                  setMode('register');
                  setErrorMsg(null);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  mode === 'register'
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Register Role
              </button>
              <button
                type="button"
                onClick={() => {
                  setMode('login');
                  setErrorMsg(null);
                }}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  mode === 'login'
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Sign In
              </button>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Email Address</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="clinician@hospital.org"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-teal-700"
                />
              </div>

              {mode !== 'login' && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Full Name</label>
                  <input
                    type="text"
                    required
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                    placeholder={mode === 'admin-claim' ? 'Security Administrator' : 'Dr. Maya Lin'}
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-teal-700"
                  />
                </div>
              )}

              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">
                  Password {mode === 'admin-claim' ? '(min 12 chars)' : mode === 'register' ? '(min 10 chars)' : ''}
                </label>
                <input
                  type="password"
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter strong password"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-teal-700"
                />
              </div>

              {mode === 'register' && (
                <div>
                  <label className="block text-xs font-medium text-slate-700 mb-1">Clinical Role</label>
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value as 'PATIENT' | 'DOCTOR')}
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white focus:outline-none focus:ring-2 focus:ring-teal-700"
                  >
                    <option value="PATIENT">PATIENT (ROLE_PATIENT)</option>
                    <option value="DOCTOR">DOCTOR (ROLE_DOCTOR)</option>
                  </select>
                </div>
              )}

              {mode === 'register' && role === 'DOCTOR' && (
                <div className="sm:col-span-2">
                  <label className="block text-xs font-medium text-slate-700 mb-1">Clinical Department</label>
                  <input
                    type="text"
                    required
                    value={department}
                    onChange={(e) => setDepartment(e.target.value)}
                    placeholder="Cardiology"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md focus:outline-none focus:ring-2 focus:ring-teal-700"
                  />
                </div>
              )}
            </div>

            {errorMsg && (
              <div className="p-3 text-xs text-red-800 bg-red-50 border border-red-200 rounded-md">
                {errorMsg}
              </div>
            )}
            {successMsg && (
              <div className="p-3 text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-md">
                {successMsg}
              </div>
            )}

            <div className="flex items-center justify-between pt-2">
              <p className="text-xs text-slate-500">
                Tokens are held strictly in React memory (never persisted to localStorage).
              </p>
              <button
                type="submit"
                disabled={submitting}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-teal-700 hover:bg-teal-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {mode === 'admin-claim' ? (
                  <ShieldCheck className="w-4 h-4" />
                ) : mode === 'register' ? (
                  <UserPlus className="w-4 h-4" />
                ) : (
                  <KeyRound className="w-4 h-4" />
                )}
                <span>
                  {submitting
                    ? 'Issuing JWT...'
                    : mode === 'admin-claim'
                      ? 'Claim Initial Admin'
                      : mode === 'register'
                        ? 'Register & Issue JWT'
                        : 'Sign In'}
                </span>
              </button>
            </div>
          </form>
        </div>
      </div>

      <div className="lg:col-span-6 bg-white border border-slate-200 rounded-lg p-6 flex flex-col justify-between">
        <div>
          <div className="flex items-center justify-between gap-4 mb-4">
            <h2 className="text-base font-semibold text-slate-900">In-Memory Session &amp; Token Inspector</h2>
            {activeSession && (
              <button
                type="button"
                onClick={() => onSelectSession(null)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 hover:bg-slate-50 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                Clear Active Token
              </button>
            )}
          </div>

          {sessions.length > 0 && (
            <div className="mb-4">
              <div className="text-xs font-medium text-slate-600 mb-2">Switch Active Role Session</div>
              <div className="flex flex-wrap gap-2">
                {sessions.map((s) => {
                  const isActive = activeSession?.userId === s.userId;
                  return (
                    <button
                      key={s.userId}
                      type="button"
                      onClick={() => onSelectSession(s)}
                      className={`px-3 py-1.5 text-xs font-medium border rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        isActive
                          ? 'border-teal-700 bg-teal-50 text-teal-900'
                          : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                      }`}
                    >
                      {s.fullName} · {s.role}
                    </button>
                  );
                })}
              </div>
            </div>
          )}

          {activeSession && decodedClaims ? (
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-600">
                <span className="font-medium text-slate-900">{activeSession.fullName}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono">ROLE_{activeSession.role}</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono">jti:{activeSession.tokenId.slice(0, 8)}</span>
              </div>
              <pre className="p-3 bg-slate-950 text-slate-100 rounded-md text-xs font-mono overflow-x-auto leading-relaxed">
                {JSON.stringify(decodedClaims, null, 2)}
              </pre>
            </div>
          ) : (
            <div className="py-10 text-center border border-dashed border-slate-200 rounded-md">
              <p className="text-sm font-medium text-slate-700">No active JWT in memory</p>
              <p className="text-xs text-slate-500 mt-1">
                Claim the initial Admin or register a Doctor / Patient account on the left to test role-gated routes.
              </p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
