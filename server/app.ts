import express, { type NextFunction, type Request, type Response } from 'express';
import { loadRuntimeConfig, type SecurityConfigOptions } from './config.ts';
import { JwtService } from './jwt.ts';
import { TimingMetricsRegistry } from './metrics.ts';
import { InputSecurityError } from './sanitizer.ts';
import {
  createJwtAuthFilter,
  requireRole,
  securityHeadersAndCors,
  sendError,
} from './securityMiddleware.ts';
import { HospitalStore, HttpDomainError } from './store.ts';

export function createHospitalApp(options: SecurityConfigOptions = {}) {
  const config = loadRuntimeConfig(options);
  const metrics = new TimingMetricsRegistry();
  const jwtService = new JwtService(config, metrics);
  const store = new HospitalStore(config, jwtService);

  const app = express();
  app.disable('x-powered-by');
  app.use(securityHeadersAndCors(config));
  app.use(express.json({ limit: '64kb' }));

  const jwtAuthFilter = createJwtAuthFilter(jwtService, metrics);
  app.use('/api', jwtAuthFilter);

  // Public Health & Directory
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'UP',
      service: 'medsecure-hospital-api',
      keySource: config.keySource,
      issuer: config.jwtIssuer,
      audience: config.jwtAudience,
      timestamp: new Date().toISOString(),
    });
  });

  app.get('/api/doctors/directory', (_req, res) => {
    res.json(store.getDoctorDirectory());
  });

  // Auth Endpoints
  app.get('/api/auth/setup-status', (_req, res) => {
    res.json(store.getSetupStatus());
  });

  app.post('/api/auth/admin-claim', (req, res) => {
    const auth = store.claimInitialAdmin(req.body ?? {});
    res.status(201).json(auth);
  });

  app.post('/api/auth/register', (req, res) => {
    const auth = store.register(req.body ?? {});
    res.status(201).json(auth);
  });

  app.post('/api/auth/login', (req, res) => {
    const auth = store.login(req.body ?? {});
    res.json(auth);
  });

  // Patient Role Endpoints
  app.post('/api/appointments', requireRole('PATIENT'), (req, res) => {
    const created = store.bookAppointment(req.principal!, req.body ?? {});
    res.status(201).json(created);
  });

  app.get('/api/appointments/my', requireRole('PATIENT'), (req, res) => {
    res.json(store.getPatientAppointments(req.principal!.userId));
  });

  app.patch('/api/appointments/:id/cancel-by-patient', requireRole('PATIENT'), (req, res) => {
    const updated = store.cancelByPatient(req.principal!, String(req.params.id));
    res.json(updated);
  });

  // Doctor Role Endpoints
  app.get('/api/doctor/schedule', requireRole('DOCTOR'), (req, res) => {
    res.json(store.getDoctorSchedule(req.principal!.userId));
  });

  app.put('/api/doctor/availability', requireRole('DOCTOR'), (req, res) => {
    const updated = store.updateDoctorAvailability(req.principal!, req.body ?? {});
    res.json(updated);
  });

  app.patch('/api/appointments/:id/status', requireRole('DOCTOR'), (req, res) => {
    const updated = store.updateStatusByDoctor(
      req.principal!,
      String(req.params.id),
      req.body ?? {}
    );
    res.json(updated);
  });

  // Admin Role Endpoints
  app.get('/api/admin/appointments', requireRole('ADMIN'), (_req, res) => {
    res.json(store.getAllAppointmentsForAdmin());
  });

  app.post('/api/admin/appointments/:id/force-cancel', requireRole('ADMIN'), (req, res) => {
    const updated = store.forceCancelByAdmin(
      req.principal!,
      String(req.params.id),
      req.body ?? {}
    );
    res.json(updated);
  });

  app.get('/api/admin/audit-logs', requireRole('ADMIN'), (_req, res) => {
    res.json(store.getAuditEvents());
  });

  app.get('/api/admin/timings', requireRole('ADMIN'), (_req, res) => {
    res.json(metrics.snapshotAll());
  });

  // API 404 fallback
  app.use('/api', (req, res) => {
    sendError(res, req, 404, 'Not Found', 'ENDPOINT_NOT_FOUND', `No endpoint matches ${req.method} ${req.path}`);
  });

  // Structured Error Handler
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof InputSecurityError) {
      sendError(res, req, 400, 'Bad Request', err.code, err.message, err.fieldErrors);
      return;
    }
    if (err instanceof HttpDomainError) {
      sendError(res, req, err.status, err.error, err.code, err.message, err.fieldErrors);
      return;
    }
    if (err instanceof SyntaxError && 'status' in err) {
      sendError(res, req, 400, 'Bad Request', 'MALFORMED_JSON', 'Malformed JSON request body.');
      return;
    }
    sendError(res, req, 500, 'Internal Server Error', 'INTERNAL_ERROR', 'An unexpected internal error occurred.');
  });

  return { app, store, config, metrics, jwtService };
}
