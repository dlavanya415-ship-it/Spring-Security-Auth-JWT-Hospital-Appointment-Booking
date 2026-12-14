import React, { useEffect, useState } from 'react';
import { CalendarPlus, RefreshCw, Ban, CheckSquare } from 'lucide-react';
import type {
  Appointment,
  AppointmentStatus,
  AuditEvent,
  AuthSession,
  DoctorDirectoryEntry,
  TimingMetricsMap,
} from '../types/api';

interface RoleConsoleProps {
  activeSession: AuthSession | null;
  doctors: DoctorDirectoryEntry[];
  onRefreshDoctors: () => void;
}

export const RoleConsole: React.FC<RoleConsoleProps> = ({
  activeSession,
  doctors,
  onRefreshDoctors,
}) => {
  const [appointments, setAppointments] = useState<Appointment[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditEvent[]>([]);
  const [timings, setTimings] = useState<TimingMetricsMap | null>(null);
  const [loading, setLoading] = useState(false);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Patient booking form
  const [selectedDoctorId, setSelectedDoctorId] = useState('');
  const [scheduledStart, setScheduledStart] = useState(() => {
    const dt = new Date(Date.now() + 3600_000 * 3);
    dt.setMinutes(0, 0, 0);
    return dt.toISOString().slice(0, 16);
  });
  const [durationMinutes, setDurationMinutes] = useState(30);
  const [reason, setReason] = useState('');

  // Doctor availability form
  const [departmentInput, setDepartmentInput] = useState('Cardiology');
  const [windowsInput, setWindowsInput] = useState('09:00-12:00, 14:00-17:00');

  useEffect(() => {
    if (!selectedDoctorId && doctors.length > 0) {
      setSelectedDoctorId(doctors[0].id);
    }
  }, [doctors, selectedDoctorId]);

  useEffect(() => {
    loadRoleData();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeSession?.userId, activeSession?.role]);

  async function loadRoleData() {
    setErrorMsg(null);
    if (!activeSession) {
      setAppointments([]);
      setAuditLogs([]);
      setTimings(null);
      return;
    }

    setLoading(true);
    try {
      const headers = { Authorization: `Bearer ${activeSession.accessToken}` };
      if (activeSession.role === 'PATIENT') {
        const res = await fetch('/api/appointments/my', { headers });
        const data = await res.json();
        if (res.ok) setAppointments(data);
      } else if (activeSession.role === 'DOCTOR') {
        const res = await fetch('/api/doctor/schedule', { headers });
        const data = await res.json();
        if (res.ok) setAppointments(data);
      } else if (activeSession.role === 'ADMIN') {
        const [aptsRes, logsRes, timeRes] = await Promise.all([
          fetch('/api/admin/appointments', { headers }),
          fetch('/api/admin/audit-logs', { headers }),
          fetch('/api/admin/timings', { headers }),
        ]);
        if (aptsRes.ok) setAppointments(await aptsRes.json());
        if (logsRes.ok) setAuditLogs(await logsRes.json());
        if (timeRes.ok) setTimings(await timeRes.json());
      }
    } catch {
      setErrorMsg('Failed to load role workspace data.');
    } finally {
      setLoading(false);
    }
  }

  async function handleBookAppointment(e: React.FormEvent) {
    e.preventDefault();
    if (!activeSession) return;
    setErrorMsg(null);
    setActionMsg(null);

    const res = await fetch('/api/appointments', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${activeSession.accessToken}`,
      },
      body: JSON.stringify({
        doctorId: selectedDoctorId,
        scheduledStart: new Date(scheduledStart).toISOString(),
        durationMinutes: Number(durationMinutes),
        reason,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      const fieldDetail =
        data.fieldErrors && Object.keys(data.fieldErrors).length > 0
          ? Object.values(data.fieldErrors).join(' ')
          : '';
      setErrorMsg(`${data.code}: ${fieldDetail || data.message}`);
      return;
    }
    setReason('');
    setActionMsg(`Appointment ${data.id.slice(0, 12)} scheduled with ${data.doctorName}.`);
    await loadRoleData();
  }

  async function handlePatientCancel(id: string) {
    if (!activeSession) return;
    setErrorMsg(null);
    const res = await fetch(`/api/appointments/${id}/cancel-by-patient`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${activeSession.accessToken}` },
    });
    const data = await res.json();
    if (!res.ok) {
      setErrorMsg(`${data.code}: ${data.message}`);
      return;
    }
    setActionMsg(`Appointment ${id.slice(0, 12)} cancelled by patient.`);
    await loadRoleData();
  }

  async function handleDoctorAvailability(e: React.FormEvent) {
    e.preventDefault();
    if (!activeSession) return;
    setErrorMsg(null);
    const availableWindows = windowsInput
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    const res = await fetch('/api/doctor/availability', {
      method: 'PUT',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${activeSession.accessToken}`,
      },
      body: JSON.stringify({
        department: departmentInput,
        availableWindows,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setErrorMsg(`${data.code}: ${data.message}`);
      return;
    }
    setActionMsg(`Updated schedule availability for ${data.department}.`);
    onRefreshDoctors();
  }

  async function handleDoctorStatus(id: string, status: AppointmentStatus) {
    if (!activeSession) return;
    setErrorMsg(null);
    const res = await fetch(`/api/appointments/${id}/status`, {
      method: 'PATCH',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${activeSession.accessToken}`,
      },
      body: JSON.stringify({
        status,
        clinicalNotes: `Clinical state transitioned to ${status}.`,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setErrorMsg(`${data.code}: ${data.message}`);
      return;
    }
    setActionMsg(`Appointment ${id.slice(0, 12)} updated to ${status}.`);
    await loadRoleData();
  }

  async function handleAdminForceCancel(id: string) {
    if (!activeSession) return;
    setErrorMsg(null);
    const res = await fetch(`/api/admin/appointments/${id}/force-cancel`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${activeSession.accessToken}`,
      },
      body: JSON.stringify({
        reason: 'Administrative clinical schedule override',
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      setErrorMsg(`${data.code}: ${data.message}`);
      return;
    }
    setActionMsg(`Appointment ${id.slice(0, 12)} force-cancelled by admin.`);
    await loadRoleData();
  }

  if (!activeSession) {
    return (
      <section className="bg-white border border-slate-200 rounded-lg p-8 text-center">
        <h2 className="text-base font-semibold text-slate-900">Role-Gated Clinical Workspace</h2>
        <p className="text-sm text-slate-600 mt-1 max-w-xl mx-auto">
          Authenticate above as a Patient, Doctor, or Admin to unlock role-enforced appointment booking, schedule management, and audit logs.
        </p>
      </section>
    );
  }

  return (
    <div className="space-y-6">
      {errorMsg && (
        <div className="p-3 text-xs text-red-800 bg-red-50 border border-red-200 rounded-md">
          {errorMsg}
        </div>
      )}
      {actionMsg && (
        <div className="p-3 text-xs text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-md">
          {actionMsg}
        </div>
      )}

      {activeSession.role === 'PATIENT' && (
        <section className="bg-white border border-slate-200 rounded-lg p-6">
          <div className="flex items-center justify-between gap-4 mb-4">
            <h2 className="text-base font-semibold text-slate-900">Book Clinical Appointment (ROLE_PATIENT)</h2>
            <button
              type="button"
              onClick={onRefreshDoctors}
              className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh Doctors
            </button>
          </div>

          {doctors.length === 0 ? (
            <div className="p-4 border border-dashed border-slate-200 rounded-md text-xs text-slate-600">
              No doctors registered yet. Register a DOCTOR account in the panel above so patients can book clinical slots.
            </div>
          ) : (
            <form onSubmit={handleBookAppointment} className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
              <div className="md:col-span-3">
                <label className="block text-xs font-medium text-slate-700 mb-1">Attending Doctor</label>
                <select
                  value={selectedDoctorId}
                  onChange={(e) => setSelectedDoctorId(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white"
                >
                  {doctors.map((d) => (
                    <option key={d.id} value={d.id}>
                      {d.fullName} ({d.department})
                    </option>
                  ))}
                </select>
              </div>
              <div className="md:col-span-3">
                <label className="block text-xs font-medium text-slate-700 mb-1">Scheduled Start (UTC/Local)</label>
                <input
                  type="datetime-local"
                  required
                  value={scheduledStart}
                  onChange={(e) => setScheduledStart(e.target.value)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md font-mono"
                />
              </div>
              <div className="md:col-span-2">
                <label className="block text-xs font-medium text-slate-700 mb-1">Duration (min)</label>
                <select
                  value={durationMinutes}
                  onChange={(e) => setDurationMinutes(Number(e.target.value))}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md bg-white font-mono"
                >
                  <option value={15}>15 min</option>
                  <option value={30}>30 min</option>
                  <option value={45}>45 min</option>
                  <option value={60}>60 min</option>
                </select>
              </div>
              <div className="md:col-span-4 flex gap-2 items-end">
                <div className="flex-1">
                  <label className="block text-xs font-medium text-slate-700 mb-1">Visit Reason</label>
                  <input
                    type="text"
                    required
                    minLength={4}
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    placeholder="Cardiology consultation"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
                  />
                </div>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-teal-700 hover:bg-teal-800 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <CalendarPlus className="w-4 h-4" />
                  Book Slot
                </button>
              </div>
            </form>
          )}
        </section>
      )}

      {activeSession.role === 'DOCTOR' && (
        <section className="bg-white border border-slate-200 rounded-lg p-6">
          <h2 className="text-base font-semibold text-slate-900 mb-4">Doctor Availability Settings (ROLE_DOCTOR)</h2>
          <form onSubmit={handleDoctorAvailability} className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
            <div className="md:col-span-4">
              <label className="block text-xs font-medium text-slate-700 mb-1">Department</label>
              <input
                type="text"
                required
                value={departmentInput}
                onChange={(e) => setDepartmentInput(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <div className="md:col-span-6">
              <label className="block text-xs font-medium text-slate-700 mb-1">Available Windows (comma-separated)</label>
              <input
                type="text"
                required
                value={windowsInput}
                onChange={(e) => setWindowsInput(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-md font-mono"
              />
            </div>
            <div className="md:col-span-2">
              <button
                type="submit"
                className="w-full px-4 py-2 text-sm font-medium text-white bg-teal-700 hover:bg-teal-800 rounded-md whitespace-nowrap cursor-pointer"
              >
                Update Schedule
              </button>
            </div>
          </form>
        </section>
      )}

      {/* Appointments Table */}
      <section className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              {activeSession.role === 'PATIENT'
                ? 'My Appointments'
                : activeSession.role === 'DOCTOR'
                  ? 'Assigned Clinical Schedule'
                  : 'All Hospital Appointments (Admin Oversight)'}
            </h2>
            <p className="text-xs text-slate-500">
              Scoped by SecurityContext authority ROLE_{activeSession.role}
            </p>
          </div>
          <button
            type="button"
            onClick={loadRoleData}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>

        <div className="overflow-x-auto">
          {loading ? (
            <div className="p-6 text-sm text-slate-500">Loading appointments...</div>
          ) : appointments.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No appointments found in this scope yet.
            </div>
          ) : (
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th className="py-2.5 px-6">Scheduled Start</th>
                  <th className="py-2.5 px-4">Patient</th>
                  <th className="py-2.5 px-4">Doctor · Department</th>
                  <th className="py-2.5 px-4">Reason</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-6 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {appointments.map((apt) => (
                  <tr key={apt.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-6 font-mono text-xs text-slate-800 whitespace-nowrap">
                      {new Date(apt.scheduledStart).toLocaleString()} ({apt.durationMinutes}m)
                    </td>
                    <td className="py-3 px-4 text-slate-900">{apt.patientName}</td>
                    <td className="py-3 px-4 text-slate-700">
                      {apt.doctorName} · <span className="text-slate-500">{apt.department}</span>
                    </td>
                    <td className="py-3 px-4 text-slate-700 max-w-xs truncate">{apt.reason}</td>
                    <td className="py-3 px-4 font-mono text-xs font-medium text-slate-900">
                      {apt.status}
                    </td>
                    <td className="py-3 px-6 text-right whitespace-nowrap space-x-2">
                      {activeSession.role === 'PATIENT' &&
                        (apt.status === 'SCHEDULED' || apt.status === 'CONFIRMED') && (
                          <button
                            type="button"
                            onClick={() => handlePatientCancel(apt.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded cursor-pointer"
                          >
                            <Ban className="w-3 h-3" />
                            Cancel
                          </button>
                        )}
                      {activeSession.role === 'DOCTOR' &&
                        apt.status !== 'COMPLETED' &&
                        !apt.status.startsWith('CANCELLED') && (
                          <>
                            <button
                              type="button"
                              onClick={() => handleDoctorStatus(apt.id, 'CONFIRMED')}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-teal-800 border border-teal-200 hover:bg-teal-50 rounded cursor-pointer"
                            >
                              <CheckSquare className="w-3 h-3" />
                              Confirm
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDoctorStatus(apt.id, 'COMPLETED')}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-800 border border-slate-300 hover:bg-slate-50 rounded cursor-pointer"
                            >
                              Complete
                            </button>
                          </>
                        )}
                      {activeSession.role === 'ADMIN' && !apt.status.startsWith('CANCELLED') && (
                        <button
                          type="button"
                          onClick={() => handleAdminForceCancel(apt.id)}
                          className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-red-700 border border-red-200 hover:bg-red-50 rounded cursor-pointer"
                        >
                          <Ban className="w-3 h-3" />
                          Force Cancel
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </section>

      {activeSession.role === 'ADMIN' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200">
              <h2 className="text-base font-semibold text-slate-900">Runtime Timing Instrumentation</h2>
              <p className="text-xs text-slate-500">Live server-side hrtime measurements in milliseconds</p>
            </div>
            <div className="p-6">
              {timings ? (
                <table className="w-full text-left text-xs font-mono">
                  <thead>
                    <tr className="border-b border-slate-200 text-slate-500">
                      <th className="py-2">Stage</th>
                      <th className="py-2 text-right">Count</th>
                      <th className="py-2 text-right">Avg ms</th>
                      <th className="py-2 text-right">p95 ms</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 text-slate-800">
                    <tr>
                      <td className="py-2.5 font-sans font-medium">JWT Signing</td>
                      <td className="py-2.5 text-right">{timings.jwtSigning.count}</td>
                      <td className="py-2.5 text-right">{timings.jwtSigning.avgMs.toFixed(4)}</td>
                      <td className="py-2.5 text-right">{timings.jwtSigning.p95Ms.toFixed(4)}</td>
                    </tr>
                    <tr>
                      <td className="py-2.5 font-sans font-medium">JWT Verification</td>
                      <td className="py-2.5 text-right">{timings.jwtVerification.count}</td>
                      <td className="py-2.5 text-right">{timings.jwtVerification.avgMs.toFixed(4)}</td>
                      <td className="py-2.5 text-right">{timings.jwtVerification.p95Ms.toFixed(4)}</td>
                    </tr>
                    <tr>
                      <td className="py-2.5 font-sans font-medium">Auth Filter Middleware</td>
                      <td className="py-2.5 text-right">{timings.authFilter.count}</td>
                      <td className="py-2.5 text-right">{timings.authFilter.avgMs.toFixed(4)}</td>
                      <td className="py-2.5 text-right">{timings.authFilter.p95Ms.toFixed(4)}</td>
                    </tr>
                  </tbody>
                </table>
              ) : (
                <p className="text-xs text-slate-500">No timing samples collected yet.</p>
              )}
            </div>
          </section>

          <section className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200">
              <h2 className="text-base font-semibold text-slate-900">Immutable Security &amp; Clinical Audit Trail</h2>
              <p className="text-xs text-slate-500">Sanitized event history recorded across authentication and clinical actions</p>
            </div>
            <div className="max-h-72 overflow-y-auto divide-y divide-slate-200">
              {auditLogs.length === 0 ? (
                <div className="p-6 text-xs text-slate-500">No audit events recorded yet.</div>
              ) : (
                [...auditLogs].reverse().map((ev) => (
                  <div key={ev.id} className="px-6 py-3 text-xs flex flex-wrap items-baseline justify-between gap-2">
                    <div>
                      <span className="font-mono font-semibold text-slate-900">{ev.action}</span>
                      <span className="text-slate-500 mx-2">·</span>
                      <span className="text-slate-700">{ev.detail}</span>
                    </div>
                    <div className="font-mono text-slate-500">
                      {ev.actorRole} · {new Date(ev.timestamp).toLocaleTimeString()}
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        </div>
      )}
    </div>
  );
};
