import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { after, before, describe, it } from 'node:test';
import { createHospitalApp } from '../server/app.ts';
import { loadRuntimeConfig, validateSigningKey } from '../server/config.ts';

function randomStrongKey(): string {
  return crypto.randomBytes(48).toString('base64');
}

function randomPassword(): string {
  return `Tst!${crypto.randomBytes(16).toString('base64url')}`;
}

describe('JWT Key Entropy & Config Validation', () => {
  it('rejects missing, blank, short, low-diversity, and weak-pattern signing keys', () => {
    assert.throws(() => validateSigningKey(undefined, 32), /missing/);
    assert.throws(() => validateSigningKey('   ', 32), /missing/);
    assert.throws(() => validateSigningKey('shortKey123!', 32), /too short/);
    assert.throws(() => validateSigningKey('A'.repeat(48), 32), /diversity entropy/);
    assert.throws(
      () => validateSigningKey('my-changeme-signing-key-with-extra-length-9876', 32),
      /disallowed placeholder/
    );
    assert.throws(
      () => loadRuntimeConfig({ jwtSigningKey: '', strictSecretValidation: true }),
      /missing/
    );
  });

  it('accepts a runtime-generated 384-bit high-entropy signing key', () => {
    const key = randomStrongKey();
    assert.doesNotThrow(() => validateSigningKey(key, 32));
    const cfg = loadRuntimeConfig({ jwtSigningKey: key, strictSecretValidation: true });
    assert.equal(cfg.keySource, 'environment');
  });
});

describe('Hospital Appointment Booking API — JWT, RBAC, and Input Security', () => {
  let baseUrl = '';
  let server: ReturnType<ReturnType<typeof createHospitalApp>['app']['listen']>;
  let runtimeKey = '';
  let pass = '';
  let jwtService: ReturnType<typeof createHospitalApp>['jwtService'];

  let adminToken = '';
  let doctorToken = '';
  let doctorId = '';
  let patientToken = '';
  let secondPatientToken = '';
  let appointmentId = '';

  before(async () => {
    runtimeKey = randomStrongKey();
    pass = randomPassword();
    const instance = createHospitalApp({
      jwtSigningKey: runtimeKey,
      strictSecretValidation: true,
      jwtIssuer: 'medsecure-test-issuer',
      jwtAudience: 'medsecure-test-audience',
      jwtClockSkewSeconds: 30,
      jwtExpirationSeconds: 900,
    });
    jwtService = instance.jwtService;

    await new Promise<void>((resolve) => {
      server = instance.app.listen(0, '127.0.0.1', () => {
        const addr = server.address() as AddressInfo;
        baseUrl = `http://127.0.0.1:${addr.port}`;
        resolve();
      });
    });
  });

  after(async () => {
    await new Promise<void>((resolve) => {
      server.close(() => resolve());
    });
  });

  async function api(path: string, init: RequestInit = {}) {
    const res = await fetch(`${baseUrl}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(init.headers || {}),
      },
    });
    const text = await res.text();
    const json = text ? JSON.parse(text) : null;
    return { status: res.status, json, headers: res.headers };
  }

  it('claims initial admin once, blocks second claim, and blocks public ADMIN registration', async () => {
    const setupBefore = await api('/api/auth/setup-status');
    assert.equal(setupBefore.status, 200);
    assert.equal(setupBefore.json.adminClaimRequired, true);

    const claim = await api('/api/auth/admin-claim', {
      method: 'POST',
      body: JSON.stringify({
        email: 'admin@medsecure.test',
        fullName: 'Chief Security Officer',
        password: pass,
      }),
    });
    assert.equal(claim.status, 201);
    assert.equal(claim.json.role, 'ADMIN');
    adminToken = claim.json.accessToken;

    const secondClaim = await api('/api/auth/admin-claim', {
      method: 'POST',
      body: JSON.stringify({
        email: 'admin2@medsecure.test',
        fullName: 'Second Admin',
        password: pass,
      }),
    });
    assert.equal(secondClaim.status, 409);
    assert.equal(secondClaim.json.code, 'ADMIN_ALREADY_CLAIMED');

    const selfAdmin = await api('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'escalate@medsecure.test',
        fullName: 'Privilege Escalator',
        password: pass,
        role: 'ADMIN',
      }),
    });
    assert.equal(selfAdmin.status, 400);
    assert.equal(selfAdmin.json.code, 'SELF_ADMIN_REGISTRATION_BLOCKED');
  });

  it('registers doctor and patients and enforces role-based access across endpoints', async () => {
    const doc = await api('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'dr.chen@medsecure.test',
        fullName: 'Dr. Elena Chen',
        password: pass,
        role: 'DOCTOR',
        department: 'Cardiology',
      }),
    });
    assert.equal(doc.status, 201);
    doctorToken = doc.json.accessToken;
    doctorId = doc.json.userId;

    const pat1 = await api('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'jordan@medsecure.test',
        fullName: 'Jordan Patel',
        password: pass,
        role: 'PATIENT',
      }),
    });
    assert.equal(pat1.status, 201);
    patientToken = pat1.json.accessToken;

    const pat2 = await api('/api/auth/register', {
      method: 'POST',
      body: JSON.stringify({
        email: 'sam@medsecure.test',
        fullName: 'Samira Diaz',
        password: pass,
        role: 'PATIENT',
      }),
    });
    assert.equal(pat2.status, 201);
    secondPatientToken = pat2.json.accessToken;

    // Patient books appointment -> 201
    const futureSlot = new Date(Date.now() + 3600_000 * 4).toISOString();
    const booked = await api('/api/appointments', {
      method: 'POST',
      headers: { Authorization: `Bearer ${patientToken}` },
      body: JSON.stringify({
        doctorId,
        scheduledStart: futureSlot,
        durationMinutes: 30,
        reason: 'Routine cardiac consultation',
      }),
    });
    assert.equal(booked.status, 201);
    assert.equal(booked.json.status, 'SCHEDULED');
    appointmentId = booked.json.id;

    // Overlapping slot booking -> 409
    const conflict = await api('/api/appointments', {
      method: 'POST',
      headers: { Authorization: `Bearer ${secondPatientToken}` },
      body: JSON.stringify({
        doctorId,
        scheduledStart: futureSlot,
        durationMinutes: 30,
        reason: 'Overlapping visit attempt',
      }),
    });
    assert.equal(conflict.status, 409);
    assert.equal(conflict.json.code, 'SLOT_CONFLICT');

    // Cross-role enforcement -> 403
    const patCallsDoc = await api('/api/doctor/schedule', {
      headers: { Authorization: `Bearer ${patientToken}` },
    });
    assert.equal(patCallsDoc.status, 403);
    assert.equal(patCallsDoc.json.code, 'FORBIDDEN_ROLE');

    const patCallsAdmin = await api('/api/admin/audit-logs', {
      headers: { Authorization: `Bearer ${patientToken}` },
    });
    assert.equal(patCallsAdmin.status, 403);

    const docCallsBook = await api('/api/appointments', {
      method: 'POST',
      headers: { Authorization: `Bearer ${doctorToken}` },
      body: JSON.stringify({
        doctorId,
        scheduledStart: new Date(Date.now() + 3600_000 * 8).toISOString(),
        durationMinutes: 30,
        reason: 'Doctor cannot book as patient',
      }),
    });
    assert.equal(docCallsBook.status, 403);

    // Cross-patient cancellation -> 403
    const otherPatCancel = await api(`/api/appointments/${appointmentId}/cancel-by-patient`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${secondPatientToken}` },
    });
    assert.equal(otherPatCancel.status, 403);

    // Doctor updates availability & appointment status -> 200
    const docAvail = await api('/api/doctor/availability', {
      method: 'PUT',
      headers: { Authorization: `Bearer ${doctorToken}` },
      body: JSON.stringify({
        department: 'Interventional Cardiology',
        availableWindows: ['08:00-11:30', '13:30-16:30'],
      }),
    });
    assert.equal(docAvail.status, 200);
    assert.equal(docAvail.json.department, 'Interventional Cardiology');

    const statusUpdate = await api(`/api/appointments/${appointmentId}/status`, {
      method: 'PATCH',
      headers: { Authorization: `Bearer ${doctorToken}` },
      body: JSON.stringify({
        status: 'CONFIRMED',
        clinicalNotes: 'Pre-visit vitals and ECG ordered.',
      }),
    });
    assert.equal(statusUpdate.status, 200);
    assert.equal(statusUpdate.json.status, 'CONFIRMED');

    // Admin reviews audit logs, timings, and force-cancels -> 200
    const logs = await api('/api/admin/audit-logs', {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(logs.status, 200);
    assert.ok(Array.isArray(logs.json) && logs.json.length >= 4);

    const timings = await api('/api/admin/timings', {
      headers: { Authorization: `Bearer ${adminToken}` },
    });
    assert.equal(timings.status, 200);
    assert.ok(timings.json.jwtSigning.count > 0);
    assert.ok(timings.json.jwtVerification.count > 0);
    assert.ok(timings.json.authFilter.count > 0);

    const forceCancel = await api(`/api/admin/appointments/${appointmentId}/force-cancel`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${adminToken}` },
      body: JSON.stringify({ reason: 'Clinic wing maintenance schedule' }),
    });
    assert.equal(forceCancel.status, 200);
    assert.equal(forceCancel.json.status, 'CANCELLED_BY_ADMIN');
  });

  it('rejects missing, malformed, tampered, expired, wrong-issuer/audience, and alg=none JWTs', async () => {
    const missing = await api('/api/appointments/my');
    assert.equal(missing.status, 401);

    const badScheme = await api('/api/appointments/my', {
      headers: { Authorization: 'Basic dXNlcjpwYXNz' },
    });
    assert.equal(badScheme.status, 401);
    assert.equal(badScheme.json.code, 'MALFORMED_AUTH_HEADER');

    const tampered = await api('/api/appointments/my', {
      headers: { Authorization: `Bearer ${patientToken}tampered` },
    });
    assert.equal(tampered.status, 401);
    assert.equal(tampered.json.code, 'INVALID_TOKEN');

    // Expired well beyond 30s clock skew
    const nowSec = Math.floor(Date.now() / 1000);
    const expired = jwtService.issueToken('usr-exp', 'e@test.local', 'Exp', 'PATIENT', nowSec - 600, nowSec - 120);
    const expiredRes = await api('/api/appointments/my', {
      headers: { Authorization: `Bearer ${expired.token}` },
    });
    assert.equal(expiredRes.status, 401);
    assert.equal(expiredRes.json.code, 'TOKEN_EXPIRED');

    // Within 30s clock skew tolerance (expired 5s ago) -> accepted
    const skewToken = jwtService.issueToken('usr-skew', 's@test.local', 'Skew', 'PATIENT', nowSec - 60, nowSec - 5);
    const skewRes = await api('/api/appointments/my', {
      headers: { Authorization: `Bearer ${skewToken.token}` },
    });
    assert.equal(skewRes.status, 200);

    // Wrong issuer
    const wrongIssHeader = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
    const wrongIssPayload = Buffer.from(
      JSON.stringify({
        jti: crypto.randomUUID(),
        sub: 'usr-1',
        iss: 'rogue-issuer',
        aud: 'medsecure-test-audience',
        iat: nowSec,
        exp: nowSec + 300,
        role: 'ADMIN',
      })
    ).toString('base64url');
    const wrongIssSig = crypto
      .createHmac('sha256', runtimeKey)
      .update(`${wrongIssHeader}.${wrongIssPayload}`)
      .digest('base64url');
    const wrongIssRes = await api('/api/admin/audit-logs', {
      headers: { Authorization: `Bearer ${wrongIssHeader}.${wrongIssPayload}.${wrongIssSig}` },
    });
    assert.equal(wrongIssRes.status, 401);

    // Wrong audience
    const wrongAudPayload = Buffer.from(
      JSON.stringify({
        jti: crypto.randomUUID(),
        sub: 'usr-1',
        iss: 'medsecure-test-issuer',
        aud: 'wrong-audience',
        iat: nowSec,
        exp: nowSec + 300,
        role: 'ADMIN',
      })
    ).toString('base64url');
    const wrongAudSig = crypto
      .createHmac('sha256', runtimeKey)
      .update(`${wrongIssHeader}.${wrongAudPayload}`)
      .digest('base64url');
    const wrongAudRes = await api('/api/admin/audit-logs', {
      headers: { Authorization: `Bearer ${wrongIssHeader}.${wrongAudPayload}.${wrongAudSig}` },
    });
    assert.equal(wrongAudRes.status, 401);

    // alg=none unsigned JWT
    const algNoneHeader = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const algNonePayload = Buffer.from(
      JSON.stringify({
        jti: crypto.randomUUID(),
        sub: 'usr-1',
        iss: 'medsecure-test-issuer',
        aud: 'medsecure-test-audience',
        iat: nowSec,
        exp: nowSec + 300,
        role: 'ADMIN',
      })
    ).toString('base64url');
    const algNoneRes = await api('/api/admin/audit-logs', {
      headers: { Authorization: `Bearer ${algNoneHeader}.${algNonePayload}.none` },
    });
    assert.equal(algNoneRes.status, 401);
  });

  it('rejects CRLF injection, HTML angle-bracket injection, and invalid appointment fields', async () => {
    const futureSlot = new Date(Date.now() + 3600_000 * 12).toISOString();

    const crlfRes = await api('/api/appointments', {
      method: 'POST',
      headers: { Authorization: `Bearer ${patientToken}` },
      body: JSON.stringify({
        doctorId,
        scheduledStart: futureSlot,
        durationMinutes: 30,
        reason: 'Follow-up\r\nX-Log-Forged: admin',
      }),
    });
    assert.equal(crlfRes.status, 400);
    assert.equal(crlfRes.json.code, 'VALIDATION_FAILED');
    assert.match(crlfRes.json.fieldErrors.reason, /control or CRLF/i);

    const htmlRes = await api('/api/appointments', {
      method: 'POST',
      headers: { Authorization: `Bearer ${patientToken}` },
      body: JSON.stringify({
        doctorId,
        scheduledStart: futureSlot,
        durationMinutes: 30,
        reason: '<script>alert(1)</script>',
      }),
    });
    assert.equal(htmlRes.status, 400);
    assert.equal(htmlRes.json.code, 'VALIDATION_FAILED');
    assert.match(htmlRes.json.fieldErrors.reason, /HTML angle brackets/i);

    const pastDateRes = await api('/api/appointments', {
      method: 'POST',
      headers: { Authorization: `Bearer ${patientToken}` },
      body: JSON.stringify({
        doctorId,
        scheduledStart: new Date(Date.now() - 600_000).toISOString(),
        durationMinutes: 30,
        reason: 'Past visit check',
      }),
    });
    assert.equal(pastDateRes.status, 400);
    assert.ok(pastDateRes.json.fieldErrors.scheduledStart);

    const badDurationRes = await api('/api/appointments', {
      method: 'POST',
      headers: { Authorization: `Bearer ${patientToken}` },
      body: JSON.stringify({
        doctorId,
        scheduledStart: futureSlot,
        durationMinutes: 5,
        reason: 'Short checkup',
      }),
    });
    assert.equal(badDurationRes.status, 400);
    assert.ok(badDurationRes.json.fieldErrors.durationMinutes);
  });
});
