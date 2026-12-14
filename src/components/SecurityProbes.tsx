import React, { useState } from 'react';
import { ShieldAlert, Play, CheckCircle2, XCircle } from 'lucide-react';
import type { AuthSession } from '../types/api';

interface ProbeResult {
  id: string;
  name: string;
  endpoint: string;
  expectedStatus: number;
  actualStatus: number | null;
  code: string;
  message: string;
  passed: boolean | null;
  durationMs: number | null;
}

interface SecurityProbesProps {
  activeSession: AuthSession | null;
  doctorId: string;
}

export const SecurityProbes: React.FC<SecurityProbesProps> = ({ activeSession, doctorId }) => {
  const [results, setResults] = useState<ProbeResult[]>([
    {
      id: 'missing-token',
      name: 'Unauthenticated request rejected',
      endpoint: 'GET /api/appointments/my',
      expectedStatus: 401,
      actualStatus: null,
      code: '—',
      message: 'Pending execution',
      passed: null,
      durationMs: null,
    },
    {
      id: 'tampered-jwt',
      name: 'Tampered JWT signature rejected',
      endpoint: 'GET /api/appointments/my',
      expectedStatus: 401,
      actualStatus: null,
      code: '—',
      message: 'Pending execution',
      passed: null,
      durationMs: null,
    },
    {
      id: 'alg-none',
      name: 'Unsigned alg=none JWT rejected',
      endpoint: 'GET /api/admin/audit-logs',
      expectedStatus: 401,
      actualStatus: null,
      code: '—',
      message: 'Pending execution',
      passed: null,
      durationMs: null,
    },
    {
      id: 'crlf-injection',
      name: 'CRLF injection in booking reason rejected',
      endpoint: 'POST /api/appointments',
      expectedStatus: 400,
      actualStatus: null,
      code: '—',
      message: 'Requires active PATIENT token (or 401 if unsigned)',
      passed: null,
      durationMs: null,
    },
    {
      id: 'html-injection',
      name: 'HTML angle-bracket payload rejected',
      endpoint: 'POST /api/appointments',
      expectedStatus: 400,
      actualStatus: null,
      code: '—',
      message: 'Requires active PATIENT token (or 401 if unsigned)',
      passed: null,
      durationMs: null,
    },
    {
      id: 'self-admin-register',
      name: 'Public ADMIN role self-registration blocked',
      endpoint: 'POST /api/auth/register',
      expectedStatus: 400,
      actualStatus: null,
      code: '—',
      message: 'Pending execution',
      passed: null,
      durationMs: null,
    },
  ]);

  const [running, setRunning] = useState(false);

  async function runSingleProbe(
    id: string,
    url: string,
    init: RequestInit,
    expectedStatus: number
  ): Promise<Partial<ProbeResult>> {
    const start = performance.now();
    const res = await fetch(url, init);
    const durationMs = Math.round((performance.now() - start) * 100) / 100;
    const body = await res.json().catch(() => ({}));
    return {
      actualStatus: res.status,
      code: body.code || String(res.status),
      message: body.message || 'Completed',
      passed: res.status === expectedStatus,
      durationMs,
    };
  }

  async function runAllProbes() {
    setRunning(true);
    try {
      const futureSlot = new Date(Date.now() + 7200_000).toISOString();
      const targetDoc = doctorId || 'doc-probe';
      const tokenForInput = activeSession?.role === 'PATIENT' ? activeSession.accessToken : null;

      const algNoneHeader = btoa('{"alg":"none","typ":"JWT"}').replace(/=/g, '');
      const algNonePayload = btoa('{"sub":"usr-1","role":"ADMIN"}').replace(/=/g, '');

      const updates = await Promise.all([
        runSingleProbe('missing-token', '/api/appointments/my', {}, 401),
        runSingleProbe(
          'tampered-jwt',
          '/api/appointments/my',
          {
            headers: {
              Authorization: `Bearer ${activeSession?.accessToken || 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0'}.tampered`,
            },
          },
          401
        ),
        runSingleProbe(
          'alg-none',
          '/api/admin/audit-logs',
          {
            headers: {
              Authorization: `Bearer ${algNoneHeader}.${algNonePayload}.none`,
            },
          },
          401
        ),
        runSingleProbe(
          'crlf-injection',
          '/api/appointments',
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              ...(tokenForInput ? { Authorization: `Bearer ${tokenForInput}` } : {}),
            },
            body: JSON.stringify({
              doctorId: targetDoc,
              scheduledStart: futureSlot,
              durationMinutes: 30,
              reason: 'Routine visit\r\nX-Injected: true',
            }),
          },
          tokenForInput ? 400 : 401
        ),
        runSingleProbe(
          'html-injection',
          '/api/appointments',
          {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              ...(tokenForInput ? { Authorization: `Bearer ${tokenForInput}` } : {}),
            },
            body: JSON.stringify({
              doctorId: targetDoc,
              scheduledStart: futureSlot,
              durationMinutes: 30,
              reason: '<script>alert(1)</script>',
            }),
          },
          tokenForInput ? 400 : 401
        ),
        runSingleProbe(
          'self-admin-register',
          '/api/auth/register',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              email: 'escalate@medsecure.local',
              fullName: 'Privilege Test',
              password: 'LongTestPassword!99',
              role: 'ADMIN',
            }),
          },
          400
        ),
      ]);

      const ids = [
        'missing-token',
        'tampered-jwt',
        'alg-none',
        'crlf-injection',
        'html-injection',
        'self-admin-register',
      ];
      setResults((prev) =>
        prev.map((item) => {
          const idx = ids.indexOf(item.id);
          if (idx === -1) return item;
          const expected =
            (item.id === 'crlf-injection' || item.id === 'html-injection') && !tokenForInput
              ? 401
              : item.expectedStatus;
          return {
            ...item,
            expectedStatus: expected,
            ...updates[idx],
          };
        })
      );
    } finally {
      setRunning(false);
    }
  }

  return (
    <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
      <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900">Live Security &amp; Input Verification Probes</h2>
          <p className="text-sm text-slate-600">
            Executes live HTTP requests against the Express middleware to verify JWT rejection, CRLF/HTML blocking, and privilege boundaries.
          </p>
        </div>
        <button
          type="button"
          onClick={runAllProbes}
          disabled={running}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-teal-700 hover:bg-teal-800 disabled:opacity-50 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Play className="w-4 h-4" />
          <span>{running ? 'Running Probes...' : 'Run Security Probes'}</span>
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
              <th className="py-2.5 px-6">Check</th>
              <th className="py-2.5 px-4">Endpoint</th>
              <th className="py-2.5 px-4">Expected</th>
              <th className="py-2.5 px-4">Actual</th>
              <th className="py-2.5 px-4">Error Code</th>
              <th className="py-2.5 px-4 text-right">Latency</th>
              <th className="py-2.5 px-6 text-right">Outcome</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-200 text-sm">
            {results.map((row) => (
              <tr key={row.id} className="hover:bg-slate-50/70 transition-colors">
                <td className="py-3 px-6 font-medium text-slate-900">{row.name}</td>
                <td className="py-3 px-4 font-mono text-xs text-slate-600">{row.endpoint}</td>
                <td className="py-3 px-4 font-mono text-xs text-slate-700">{row.expectedStatus}</td>
                <td className="py-3 px-4 font-mono text-xs text-slate-900">
                  {row.actualStatus !== null ? row.actualStatus : '—'}
                </td>
                <td className="py-3 px-4 font-mono text-xs text-slate-700">{row.code}</td>
                <td className="py-3 px-4 font-mono text-xs text-slate-600 text-right">
                  {row.durationMs !== null ? `${row.durationMs.toFixed(2)} ms` : '—'}
                </td>
                <td className="py-3 px-6 text-right">
                  {row.passed === null ? (
                    <span className="text-xs text-slate-500">Not run</span>
                  ) : row.passed ? (
                    <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-700">
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Verified
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-xs font-medium text-red-700">
                      <XCircle className="w-3.5 h-3.5" />
                      Mismatch
                    </span>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {activeSession?.role !== 'PATIENT' && (
        <div className="px-6 py-3 bg-slate-50 border-t border-slate-200 flex items-center gap-2 text-xs text-slate-600">
          <ShieldAlert className="w-4 h-4 text-amber-700 shrink-0" />
          <span>
            Tip: Sign in with a Patient account to test CRLF and HTML input sanitization directly past the JWT filter (400 Bad Request); otherwise those probes confirm unauthenticated 401 rejection.
          </span>
        </div>
      )}
    </section>
  );
};
