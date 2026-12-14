export type Role = 'PATIENT' | 'DOCTOR' | 'ADMIN';

export type AppointmentStatus =
  | 'SCHEDULED'
  | 'CONFIRMED'
  | 'IN_PROGRESS'
  | 'COMPLETED'
  | 'CANCELLED_BY_PATIENT'
  | 'CANCELLED_BY_DOCTOR'
  | 'CANCELLED_BY_ADMIN';

export interface AuthSession {
  accessToken: string;
  tokenType: string;
  tokenId: string;
  expiresAt: string;
  userId: string;
  email: string;
  fullName: string;
  role: Role;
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

export interface TimingSnapshot {
  count: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  minMs: number;
  maxMs: number;
}

export interface TimingMetricsMap {
  jwtSigning: TimingSnapshot;
  jwtVerification: TimingSnapshot;
  authFilter: TimingSnapshot;
}

export interface ApiErrorBody {
  timestamp: string;
  status: number;
  error: string;
  code: string;
  message: string;
  path: string;
  correlationId: string;
  fieldErrors: Record<string, string>;
}
