import crypto from 'node:crypto';

export interface SecurityConfigOptions {
  jwtSigningKey?: string;
  jwtIssuer?: string;
  jwtAudience?: string;
  jwtExpirationSeconds?: number;
  jwtClockSkewSeconds?: number;
  strictSecretValidation?: boolean;
  adminBootstrapPasscode?: string;
  corsAllowedOrigins?: string[];
  minimumKeyBytes?: number;
}

export interface RuntimeConfig {
  jwtSigningKey: string;
  keySource: 'environment' | 'ephemeral-runtime';
  jwtIssuer: string;
  jwtAudience: string;
  jwtExpirationSeconds: number;
  jwtClockSkewSeconds: number;
  adminBootstrapPasscode: string;
  corsAllowedOrigins: string[];
}

const KNOWN_WEAK_TOKENS = [
  'secret',
  'changeme',
  'default',
  'password',
  'test-key',
  'jwt-secret',
  '123456',
];

export function validateSigningKey(candidateKey: string | undefined | null, minBytes = 32): void {
  if (!candidateKey || candidateKey.trim().length === 0) {
    throw new Error(
      `JWT_SIGNING_KEY is missing. Provide a high-entropy secret (>= ${minBytes} bytes) at runtime.`
    );
  }
  const byteLength = Buffer.byteLength(candidateKey, 'utf8');
  if (byteLength < minBytes) {
    throw new Error(
      `JWT_SIGNING_KEY is too short (${byteLength} bytes). Minimum required is ${minBytes} bytes (256 bits).`
    );
  }
  const lower = candidateKey.toLowerCase();
  for (const weak of KNOWN_WEAK_TOKENS) {
    if (lower.includes(weak)) {
      throw new Error('JWT_SIGNING_KEY contains a disallowed placeholder or weak pattern.');
    }
  }
  const uniqueChars = new Set(candidateKey.split(''));
  if (uniqueChars.size < 12) {
    throw new Error(
      'JWT_SIGNING_KEY fails minimum character diversity entropy (>= 12 unique characters required).'
    );
  }
}

export function loadRuntimeConfig(overrides: SecurityConfigOptions = {}): RuntimeConfig {
  const minBytes = overrides.minimumKeyBytes ?? 32;
  const strict =
    overrides.strictSecretValidation ?? process.env.STRICT_SECRET_VALIDATION === 'true';

  const rawEnvKey =
    overrides.jwtSigningKey !== undefined
      ? overrides.jwtSigningKey
      : process.env.JWT_SIGNING_KEY;

  let jwtSigningKey: string;
  let keySource: 'environment' | 'ephemeral-runtime';

  if (rawEnvKey && rawEnvKey.trim().length > 0) {
    validateSigningKey(rawEnvKey, minBytes);
    jwtSigningKey = rawEnvKey;
    keySource = 'environment';
  } else if (strict) {
    validateSigningKey(rawEnvKey, minBytes);
    throw new Error('Unreachable strict validation state');
  } else {
    jwtSigningKey = crypto.randomBytes(48).toString('base64');
    keySource = 'ephemeral-runtime';
  }

  const jwtIssuer =
    (overrides.jwtIssuer ?? process.env.JWT_ISSUER ?? 'medsecure-hospital-api').trim();
  const jwtAudience =
    (overrides.jwtAudience ?? process.env.JWT_AUDIENCE ?? 'medsecure-clinical-clients').trim();
  const jwtExpirationSeconds =
    overrides.jwtExpirationSeconds ??
    Number(process.env.JWT_EXPIRATION_SECONDS ?? 900);
  const jwtClockSkewSeconds =
    overrides.jwtClockSkewSeconds ??
    Number(process.env.JWT_CLOCK_SKEW_SECONDS ?? 30);

  if (!jwtIssuer) throw new Error('JWT_ISSUER must not be blank.');
  if (!jwtAudience) throw new Error('JWT_AUDIENCE must not be blank.');
  if (!Number.isFinite(jwtExpirationSeconds) || jwtExpirationSeconds < 60 || jwtExpirationSeconds > 86400) {
    throw new Error('JWT_EXPIRATION_SECONDS must be between 60 and 86400.');
  }
  if (!Number.isFinite(jwtClockSkewSeconds) || jwtClockSkewSeconds < 0 || jwtClockSkewSeconds > 120) {
    throw new Error('JWT_CLOCK_SKEW_SECONDS must be between 0 and 120.');
  }

  const adminBootstrapPasscode = (
    overrides.adminBootstrapPasscode ??
    process.env.ADMIN_BOOTSTRAP_PASSCODE ??
    ''
  ).trim();

  const corsRaw =
    overrides.corsAllowedOrigins ??
    (process.env.CORS_ALLOWED_ORIGINS ?? 'http://localhost:3000,http://127.0.0.1:3000')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && s !== '*');

  return {
    jwtSigningKey,
    keySource,
    jwtIssuer,
    jwtAudience,
    jwtExpirationSeconds,
    jwtClockSkewSeconds,
    adminBootstrapPasscode,
    corsAllowedOrigins: corsRaw,
  };
}
