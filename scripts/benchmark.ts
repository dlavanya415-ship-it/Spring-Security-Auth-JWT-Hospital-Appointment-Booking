import crypto from 'node:crypto';
import type { AddressInfo } from 'node:net';
import { createHospitalApp } from '../server/app.ts';

async function runBenchmark() {
  const runtimeKey = crypto.randomBytes(48).toString('base64');
  const runtimePass = `Bench!${crypto.randomBytes(16).toString('base64url')}`;

  const { app, metrics, jwtService } = createHospitalApp({
    jwtSigningKey: runtimeKey,
    strictSecretValidation: true,
    jwtIssuer: 'medsecure-bench',
    jwtAudience: 'medsecure-bench-clients',
  });

  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const addr = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    // 1. Microbenchmark: 1,000 JWT Sign + 1,000 JWT Verify iterations
    const issuedTokens: string[] = [];
    for (let i = 0; i < 1000; i++) {
      const issued = jwtService.issueToken(`usr-${i}`, `u${i}@medsecure.local`, `User ${i}`, 'PATIENT');
      issuedTokens.push(issued.token);
    }
    for (const token of issuedTokens) {
      jwtService.verifyAndExtract(token);
    }

    // 2. End-to-end HTTP Auth Filter + RBAC Middleware benchmark (250 authenticated requests)
    const claimRes = await fetch(`${baseUrl}/api/auth/admin-claim`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'bench-admin@medsecure.local',
        fullName: 'Bench Admin',
        password: runtimePass,
      }),
    });
    const adminAuth = (await claimRes.json()) as { accessToken: string };

    const patRes = await fetch(`${baseUrl}/api/auth/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        email: 'bench-patient@medsecure.local',
        fullName: 'Bench Patient',
        password: runtimePass,
        role: 'PATIENT',
      }),
    });
    const patAuth = (await patRes.json()) as { accessToken: string };

    const e2eStart = process.hrtime.bigint();
    for (let i = 0; i < 250; i++) {
      const res = await fetch(`${baseUrl}/api/appointments/my`, {
        headers: { Authorization: `Bearer ${patAuth.accessToken}` },
      });
      await res.arrayBuffer();
    }
    const e2eElapsedMs = Number(process.hrtime.bigint() - e2eStart) / 1_000_000;

    // Fetch server-side instrumented metrics
    const metricsRes = await fetch(`${baseUrl}/api/admin/timings`, {
      headers: { Authorization: `Bearer ${adminAuth.accessToken}` },
    });
    const snapshot = await metricsRes.json();

    console.log(
      JSON.stringify(
        {
          benchmarkDate: new Date().toISOString(),
          nodeVersion: process.version,
          platform: `${process.platform}/${process.arch}`,
          http250RequestsTotalMs: Math.round(e2eElapsedMs * 100) / 100,
          httpAvgPerRequestMs: Math.round((e2eElapsedMs / 250) * 1000) / 1000,
          timings: snapshot,
        },
        null,
        2
      )
    );
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
}

runBenchmark().catch((err) => {
  console.error(err);
  process.exit(1);
});
