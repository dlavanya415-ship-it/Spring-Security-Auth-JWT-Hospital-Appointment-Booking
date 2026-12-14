import crypto from 'node:crypto';
import type { RuntimeConfig } from './config.ts';
import { JwtService, type JwtUserPrincipal, type Role } from './jwt.ts';
import {
  assertSafeText,
  assertValidEmail,
  InputSecurityError,
  stripControlAndRejectHtml,
} from './sanitizer.ts';

export type AppointmentStatus =
  | 'SCHEDULED'
  | 'CONFIRMED'
  | 'IN_PROGRESS'
  | 'COMPLETED'
  | 'CANCELLED_BY_PATIENT'
  | 'CANCELLED_BY_DOCTOR'
  | 'CANCELLED_BY_ADMIN';

export interface UserAccount {
  id: string;
  email: string;
  fullName: string;
  passwordHash: string;
  role: Role;
  department: string;
  createdAt: string;
}

export interface DoctorDirectoryEntry {
  id: string;
  fullName: string;
  department: string;
  availableWindows: string[];
}

export interface Appointment {
  id: string;
  patientId: string;
  patientName: string;
  doctorId: string;
  doctorName: string;
  department: string;
  scheduledStart: string;
  durationMinutes: number;
  reason: string;
  clinicalNotes: string;
  status: AppointmentStatus;
  createdAt: string;
  updatedAt: string;
}

export interface AuditEvent {
  id: string;
  timestamp: string;
  actorId: string;
  actorRole: string;
  action: string;
  targetId: string;
  detail: string;
}

export class HttpDomainError extends Error {
  constructor(
    public readonly status: number,
    public readonly error: string,
    public readonly code: string,
    message: string,
    public readonly fieldErrors: Record<string, string> = {}
  ) {
    super(message);
  }
}

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password: string, storedHash: string): boolean {
  const [salt, keyHex] = storedHash.split(':');
  if (!salt || !keyHex) return false;
  const expected = Buffer.from(keyHex, 'hex');
  const actual = crypto.scryptSync(password, salt, 64);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

const VALID_DOCTOR_STATUSES: AppointmentStatus[] = [
  'SCHEDULED',
  'CONFIRMED',
  'IN_PROGRESS',
  'COMPLETED',
  'CANCELLED_BY_DOCTOR',
];

export class HospitalStore {
  private readonly usersByEmail = new Map<string, UserAccount>();
  private readonly usersById = new Map<string, UserAccount>();
  private readonly doctorWindows = new Map<string, string[]>();
  private readonly appointments = new Map<string, Appointment>();
  private readonly auditEvents: AuditEvent[] = [];

  constructor(
    private readonly config: RuntimeConfig,
    private readonly jwtService: JwtService
  ) {
    if (config.adminBootstrapPasscode) {
      const email = 'admin@medsecure.local';
      const id = 'usr-admin-env';
      const admin: UserAccount = {
        id,
        email,
        fullName: 'Hospital Security Administrator',
        passwordHash: hashPassword(config.adminBootstrapPasscode),
        role: 'ADMIN',
        department: 'Governance',
        createdAt: new Date().toISOString(),
      };
      this.usersByEmail.set(email, admin);
      this.usersById.set(id, admin);
    }
  }

  getSetupStatus(): { adminClaimRequired: boolean; registeredUsers: number } {
    const hasAdmin = Array.from(this.usersById.values()).some((u) => u.role === 'ADMIN');
    return {
      adminClaimRequired: !hasAdmin && !this.config.adminBootstrapPasscode,
      registeredUsers: this.usersById.size,
    };
  }

  claimInitialAdmin(body: Record<string, unknown>) {
    const hasAdmin = Array.from(this.usersById.values()).some((u) => u.role === 'ADMIN');
    if (hasAdmin || this.config.adminBootstrapPasscode) {
      throw new HttpDomainError(
        409,
        'Conflict',
        'ADMIN_ALREADY_CLAIMED',
        'Initial administrator account has already been configured.'
      );
    }

    const email = assertValidEmail(body.email, 'email');
    const fullName = assertSafeText(body.fullName, 'fullName', { minLength: 2, maxLength: 80 });
    const password = this.assertPassword(body.password, 12);

    if (this.usersByEmail.has(email)) {
      throw new HttpDomainError(409, 'Conflict', 'EMAIL_EXISTS', 'An account with this email already exists.');
    }

    const id = `usr-${crypto.randomUUID()}`;
    const admin: UserAccount = {
      id,
      email,
      fullName,
      passwordHash: hashPassword(password),
      role: 'ADMIN',
      department: 'Governance',
      createdAt: new Date().toISOString(),
    };
    this.usersByEmail.set(email, admin);
    this.usersById.set(id, admin);
    this.recordAudit(id, 'ADMIN', 'ADMIN_CLAIMED', id, 'Initial administrator claimed.');
    return this.buildAuthResponse(admin);
  }

  register(body: Record<string, unknown>) {
    const roleRaw = body.role;
    if (roleRaw === 'ADMIN') {
      throw new HttpDomainError(
        400,
        'Bad Request',
        'SELF_ADMIN_REGISTRATION_BLOCKED',
        'ADMIN role cannot be self-registered via the public registration endpoint.'
      );
    }
    if (roleRaw !== 'PATIENT' && roleRaw !== 'DOCTOR') {
      throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
        role: 'role must be PATIENT or DOCTOR.',
      });
    }

    const email = assertValidEmail(body.email, 'email');
    const fullName = assertSafeText(body.fullName, 'fullName', { minLength: 2, maxLength: 80 });
    const password = this.assertPassword(body.password, 10);
    const department =
      roleRaw === 'DOCTOR'
        ? assertSafeText(body.department ?? 'General Medicine', 'department', {
            required: false,
            minLength: 2,
            maxLength: 60,
          }) || 'General Medicine'
        : 'Outpatient';

    if (this.usersByEmail.has(email)) {
      throw new HttpDomainError(409, 'Conflict', 'EMAIL_EXISTS', 'An account with this email already exists.');
    }

    const id = `usr-${crypto.randomUUID()}`;
    const user: UserAccount = {
      id,
      email,
      fullName,
      passwordHash: hashPassword(password),
      role: roleRaw,
      department,
      createdAt: new Date().toISOString(),
    };
    this.usersByEmail.set(email, user);
    this.usersById.set(id, user);
    if (roleRaw === 'DOCTOR') {
      this.doctorWindows.set(id, ['09:00-12:00', '14:00-17:00']);
    }
    this.recordAudit(id, roleRaw, 'USER_REGISTERED', id, `Registered ${roleRaw} account.`);
    return this.buildAuthResponse(user);
  }

  login(body: Record<string, unknown>) {
    const email = assertValidEmail(body.email, 'email');
    if (typeof body.password !== 'string' || body.password.length === 0 || body.password.length > 128) {
      throw new HttpDomainError(401, 'Unauthorized', 'AUTHENTICATION_FAILED', 'Invalid email or password.');
    }
    const account = this.usersByEmail.get(email);
    if (!account || !verifyPassword(body.password, account.passwordHash)) {
      throw new HttpDomainError(401, 'Unauthorized', 'AUTHENTICATION_FAILED', 'Invalid email or password.');
    }
    this.recordAudit(account.id, account.role, 'USER_LOGIN', account.id, 'Issued stateless JWT.');
    return this.buildAuthResponse(account);
  }

  getDoctorDirectory(): DoctorDirectoryEntry[] {
    return Array.from(this.usersById.values())
      .filter((u) => u.role === 'DOCTOR')
      .map((d) => ({
        id: d.id,
        fullName: d.fullName,
        department: d.department,
        availableWindows: this.doctorWindows.get(d.id) ?? [],
      }));
  }

  bookAppointment(patient: JwtUserPrincipal, body: Record<string, unknown>): Appointment {
    const doctorId = assertSafeText(body.doctorId, 'doctorId', { minLength: 2, maxLength: 64 });
    const reason = assertSafeText(body.reason, 'reason', { minLength: 4, maxLength: 240 });

    const scheduledStartRaw = assertSafeText(body.scheduledStart, 'scheduledStart', { minLength: 10, maxLength: 40 });
    const parsedStartMs = Date.parse(scheduledStartRaw);
    if (!Number.isFinite(parsedStartMs)) {
      throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
        scheduledStart: 'scheduledStart must be a valid ISO-8601 timestamp.',
      });
    }
    if (parsedStartMs <= Date.now()) {
      throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
        scheduledStart: 'scheduledStart must be in the future.',
      });
    }

    const durationMinutes = Number(body.durationMinutes);
    if (!Number.isInteger(durationMinutes) || durationMinutes < 15 || durationMinutes > 120) {
      throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
        durationMinutes: 'durationMinutes must be an integer between 15 and 120.',
      });
    }

    const doctor = this.usersById.get(doctorId);
    if (!doctor || doctor.role !== 'DOCTOR') {
      throw new HttpDomainError(404, 'Not Found', 'NOT_FOUND', `Doctor not found: ${doctorId}`);
    }

    const requestedEndMs = parsedStartMs + durationMinutes * 60_000;
    const overlapping = Array.from(this.appointments.values()).some((a) => {
      if (a.doctorId !== doctor.id || !this.isActiveStatus(a.status)) return false;
      const existingStart = Date.parse(a.scheduledStart);
      const existingEnd = existingStart + a.durationMinutes * 60_000;
      return parsedStartMs < existingEnd && requestedEndMs > existingStart;
    });

    if (overlapping) {
      throw new HttpDomainError(
        409,
        'Conflict',
        'SLOT_CONFLICT',
        'The requested doctor time slot overlaps an existing booking.'
      );
    }

    const nowIso = new Date().toISOString();
    const created: Appointment = {
      id: `apt-${crypto.randomUUID()}`,
      patientId: patient.userId,
      patientName: patient.fullName,
      doctorId: doctor.id,
      doctorName: doctor.fullName,
      department: doctor.department,
      scheduledStart: new Date(parsedStartMs).toISOString(),
      durationMinutes,
      reason,
      clinicalNotes: '',
      status: 'SCHEDULED',
      createdAt: nowIso,
      updatedAt: nowIso,
    };
    this.appointments.set(created.id, created);
    this.recordAudit(
      patient.userId,
      patient.role,
      'APPOINTMENT_BOOKED',
      created.id,
      `Booked with doctor ${doctor.fullName}`
    );
    return created;
  }

  getPatientAppointments(patientId: string): Appointment[] {
    return Array.from(this.appointments.values())
      .filter((a) => a.patientId === patientId)
      .sort((a, b) => Date.parse(a.scheduledStart) - Date.parse(b.scheduledStart));
  }

  cancelByPatient(patient: JwtUserPrincipal, appointmentIdRaw: string): Appointment {
    const appointmentId = assertSafeText(appointmentIdRaw, 'appointmentId', { minLength: 4, maxLength: 80 });
    const existing = this.appointments.get(appointmentId);
    if (!existing) {
      throw new HttpDomainError(404, 'Not Found', 'NOT_FOUND', `Appointment not found: ${appointmentId}`);
    }
    if (existing.patientId !== patient.userId) {
      throw new HttpDomainError(
        403,
        'Forbidden',
        'FORBIDDEN_ACCESS',
        'Patients may only cancel their own appointments.'
      );
    }
    if (!this.isActiveStatus(existing.status)) {
      throw new HttpDomainError(
        409,
        'Conflict',
        'INVALID_STATUS_TRANSITION',
        'Appointment is already finalized or cancelled.'
      );
    }
    const updated: Appointment = {
      ...existing,
      status: 'CANCELLED_BY_PATIENT',
      updatedAt: new Date().toISOString(),
    };
    this.appointments.set(updated.id, updated);
    this.recordAudit(
      patient.userId,
      patient.role,
      'APPOINTMENT_CANCELLED_BY_PATIENT',
      updated.id,
      'Patient cancelled appointment.'
    );
    return updated;
  }

  getDoctorSchedule(doctorId: string): Appointment[] {
    return Array.from(this.appointments.values())
      .filter((a) => a.doctorId === doctorId)
      .sort((a, b) => Date.parse(a.scheduledStart) - Date.parse(b.scheduledStart));
  }

  updateDoctorAvailability(doctor: JwtUserPrincipal, body: Record<string, unknown>): DoctorDirectoryEntry {
    const department = assertSafeText(body.department, 'department', { minLength: 2, maxLength: 60 });
    if (!Array.isArray(body.availableWindows)) {
      throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
        availableWindows: 'availableWindows must be an array of time windows.',
      });
    }
    const windows = body.availableWindows.map((w, idx) =>
      assertSafeText(w, `availableWindows[${idx}]`, { minLength: 4, maxLength: 40 })
    );

    const existing = this.usersById.get(doctor.userId);
    if (!existing || existing.role !== 'DOCTOR') {
      throw new HttpDomainError(404, 'Not Found', 'NOT_FOUND', 'Doctor account not found.');
    }

    const updatedUser: UserAccount = { ...existing, department };
    this.usersById.set(existing.id, updatedUser);
    this.usersByEmail.set(existing.email, updatedUser);
    this.doctorWindows.set(existing.id, windows);
    this.recordAudit(
      doctor.userId,
      doctor.role,
      'DOCTOR_AVAILABILITY_UPDATED',
      doctor.userId,
      `Updated department to ${department}`
    );
    return {
      id: existing.id,
      fullName: existing.fullName,
      department,
      availableWindows: windows,
    };
  }

  updateStatusByDoctor(
    doctor: JwtUserPrincipal,
    appointmentIdRaw: string,
    body: Record<string, unknown>
  ): Appointment {
    const appointmentId = assertSafeText(appointmentIdRaw, 'appointmentId', { minLength: 4, maxLength: 80 });
    const existing = this.appointments.get(appointmentId);
    if (!existing) {
      throw new HttpDomainError(404, 'Not Found', 'NOT_FOUND', `Appointment not found: ${appointmentId}`);
    }
    if (existing.doctorId !== doctor.userId) {
      throw new HttpDomainError(
        403,
        'Forbidden',
        'FORBIDDEN_ACCESS',
        'Doctors may only update appointments assigned to them.'
      );
    }

    const statusRaw = body.status;
    if (typeof statusRaw !== 'string' || !VALID_DOCTOR_STATUSES.includes(statusRaw as AppointmentStatus)) {
      throw new HttpDomainError(
        400,
        'Bad Request',
        'INVALID_DOCTOR_STATUS',
        'Doctors may only transition appointments to SCHEDULED, CONFIRMED, IN_PROGRESS, COMPLETED, or CANCELLED_BY_DOCTOR.'
      );
    }

    const clinicalNotes =
      body.clinicalNotes === undefined || body.clinicalNotes === null
        ? existing.clinicalNotes
        : assertSafeText(body.clinicalNotes, 'clinicalNotes', { required: false, minLength: 0, maxLength: 400 });

    const updated: Appointment = {
      ...existing,
      status: statusRaw as AppointmentStatus,
      clinicalNotes,
      updatedAt: new Date().toISOString(),
    };
    this.appointments.set(updated.id, updated);
    this.recordAudit(
      doctor.userId,
      doctor.role,
      'APPOINTMENT_STATUS_UPDATED',
      updated.id,
      `Status changed to ${statusRaw}`
    );
    return updated;
  }

  getAllAppointmentsForAdmin(): Appointment[] {
    return Array.from(this.appointments.values()).sort(
      (a, b) => Date.parse(a.scheduledStart) - Date.parse(b.scheduledStart)
    );
  }

  forceCancelByAdmin(
    admin: JwtUserPrincipal,
    appointmentIdRaw: string,
    body: Record<string, unknown>
  ): Appointment {
    const appointmentId = assertSafeText(appointmentIdRaw, 'appointmentId', { minLength: 4, maxLength: 80 });
    const existing = this.appointments.get(appointmentId);
    if (!existing) {
      throw new HttpDomainError(404, 'Not Found', 'NOT_FOUND', `Appointment not found: ${appointmentId}`);
    }
    const reason = assertSafeText(body.reason, 'reason', { minLength: 4, maxLength: 200 });
    const updated: Appointment = {
      ...existing,
      clinicalNotes: reason,
      status: 'CANCELLED_BY_ADMIN',
      updatedAt: new Date().toISOString(),
    };
    this.appointments.set(updated.id, updated);
    this.recordAudit(
      admin.userId,
      admin.role,
      'APPOINTMENT_FORCE_CANCELLED',
      updated.id,
      `Admin force-cancelled: ${reason}`
    );
    return updated;
  }

  getAuditEvents(): AuditEvent[] {
    return [...this.auditEvents];
  }

  private recordAudit(
    actorId: string,
    actorRole: string,
    action: string,
    targetId: string,
    detail: string
  ): void {
    this.auditEvents.push({
      id: `aud-${crypto.randomUUID()}`,
      timestamp: new Date().toISOString(),
      actorId,
      actorRole,
      action,
      targetId,
      detail: stripControlAndRejectHtml(detail, 'detail'),
    });
  }

  private assertPassword(raw: unknown, minLen: number): string {
    if (typeof raw !== 'string' || raw.length < minLen || raw.length > 128) {
      throw new InputSecurityError('VALIDATION_FAILED', 'Request payload failed validation.', {
        password: `Password must be between ${minLen} and 128 characters.`,
      });
    }
    return raw;
  }

  private isActiveStatus(status: AppointmentStatus): boolean {
    return status === 'SCHEDULED' || status === 'CONFIRMED' || status === 'IN_PROGRESS';
  }

  private buildAuthResponse(account: UserAccount) {
    const issued = this.jwtService.issueToken(
      account.id,
      account.email,
      account.fullName,
      account.role
    );
    return {
      accessToken: issued.token,
      tokenType: 'Bearer',
      tokenId: issued.tokenId,
      expiresAt: issued.expiresAt,
      userId: account.id,
      email: account.email,
      fullName: account.fullName,
      role: account.role,
    };
  }
}
