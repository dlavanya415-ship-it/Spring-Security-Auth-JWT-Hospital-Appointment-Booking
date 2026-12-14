import crypto from 'node:crypto';
import type { RuntimeConfig } from './config.ts';
import type { TimingMetricsRegistry } from './metrics.ts';

export type Role = 'PATIENT' | 'DOCTOR' | 'ADMIN';

export interface JwtUserPrincipal {
  userId: string;
  email: string;
  fullName: string;
  role: Role;
  authorities: string[];
  tokenId: string;
}

export class JwtVerificationError extends Error {
  constructor(
    public readonly code: 'TOKEN_EXPIRED' | 'INVALID_TOKEN',
    message: string
  ) {
    super(message);
  }
}

export interface IssuedTokenResult {
  token: string;
  tokenId: string;
  expiresAt: string;
  role: Role;
}

function base64UrlEncode(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

function base64UrlDecodeToString(input: string): string {
  return Buffer.from(input, 'base64url').toString('utf8');
}

export class JwtService {
  constructor(
    private readonly config: RuntimeConfig,
    private readonly metrics: TimingMetricsRegistry
  ) {}

  issueToken(
    userId: string,
    email: string,
    fullName: string,
    role: Role,
    overrideNowSeconds?: number,
    overrideExpSeconds?: number
  ): IssuedTokenResult {
    const start = process.hrtime.bigint();
    try {
      const nowSec = overrideNowSeconds ?? Math.floor(Date.now() / 1000);
      const expSec = overrideExpSeconds ?? nowSec + this.config.jwtExpirationSeconds;
      const jti = crypto.randomUUID();

      const header = { alg: 'HS256', typ: 'JWT' };
      const payload = {
        jti,
        sub: userId,
        iss: this.config.jwtIssuer,
        aud: this.config.jwtAudience,
        iat: nowSec,
        nbf: nowSec,
        exp: expSec,
        email,
        name: fullName,
        role,
      };

      const encodedHeader = base64UrlEncode(JSON.stringify(header));
      const encodedPayload = base64UrlEncode(JSON.stringify(payload));
      const signingInput = `${encodedHeader}.${encodedPayload}`;
      const signature = crypto
        .createHmac('sha256', this.config.jwtSigningKey)
        .update(signingInput)
        .digest('base64url');

      return {
        token: `${signingInput}.${signature}`,
        tokenId: jti,
        expiresAt: new Date(expSec * 1000).toISOString(),
        role,
      };
    } finally {
      const elapsed = Number(process.hrtime.bigint() - start);
      this.metrics.recordTokenSign(elapsed);
    }
  }

  verifyAndExtract(token: string): JwtUserPrincipal {
    const start = process.hrtime.bigint();
    try {
      if (!token || typeof token !== 'string' || token.length > 4096) {
        throw new JwtVerificationError('INVALID_TOKEN', 'Token is missing or exceeds permitted size.');
      }

      const parts = token.split('.');
      if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
        throw new JwtVerificationError('INVALID_TOKEN', 'Malformed JWT structure.');
      }

      const [encodedHeader, encodedPayload, encodedSig] = parts;

      let header: Record<string, unknown>;
      let payload: Record<string, unknown>;
      try {
        header = JSON.parse(base64UrlDecodeToString(encodedHeader));
        payload = JSON.parse(base64UrlDecodeToString(encodedPayload));
      } catch {
        throw new JwtVerificationError('INVALID_TOKEN', 'JWT header or payload is not valid JSON.');
      }

      if (header.alg !== 'HS256') {
        throw new JwtVerificationError('INVALID_TOKEN', 'Unsupported or missing JWT signing algorithm.');
      }

      const signingInput = `${encodedHeader}.${encodedPayload}`;
      const expectedSig = crypto
        .createHmac('sha256', this.config.jwtSigningKey)
        .update(signingInput)
        .digest();

      let providedSig: Buffer;
      try {
        providedSig = Buffer.from(encodedSig, 'base64url');
      } catch {
        throw new JwtVerificationError('INVALID_TOKEN', 'Invalid JWT signature encoding.');
      }

      if (
        providedSig.length !== expectedSig.length ||
        !crypto.timingSafeEqual(providedSig, expectedSig)
      ) {
        throw new JwtVerificationError('INVALID_TOKEN', 'JWT signature verification failed.');
      }

      if (payload.iss !== this.config.jwtIssuer) {
        throw new JwtVerificationError('INVALID_TOKEN', 'JWT issuer claim mismatch.');
      }

      const aud = payload.aud;
      const audValid =
        aud === this.config.jwtAudience ||
        (Array.isArray(aud) && aud.includes(this.config.jwtAudience));
      if (!audValid) {
        throw new JwtVerificationError('INVALID_TOKEN', 'JWT audience claim mismatch.');
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const skew = this.config.jwtClockSkewSeconds;

      if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
        throw new JwtVerificationError('INVALID_TOKEN', 'JWT expiration claim is missing.');
      }
      if (nowSec - skew >= payload.exp) {
        throw new JwtVerificationError('TOKEN_EXPIRED', 'JWT has expired.');
      }

      if (typeof payload.nbf === 'number' && nowSec + skew < payload.nbf) {
        throw new JwtVerificationError('INVALID_TOKEN', 'JWT is not valid yet (nbf).');
      }

      const sub = typeof payload.sub === 'string' ? payload.sub : '';
      const email = typeof payload.email === 'string' ? payload.email : '';
      const fullName = typeof payload.name === 'string' ? payload.name : '';
      const jti = typeof payload.jti === 'string' ? payload.jti : '';
      const role = payload.role;

      if (
        !sub ||
        !jti ||
        (role !== 'PATIENT' && role !== 'DOCTOR' && role !== 'ADMIN')
      ) {
        throw new JwtVerificationError('INVALID_TOKEN', 'Required JWT identity or role claims are invalid.');
      }

      return {
        userId: sub,
        email,
        fullName,
        role,
        authorities: [`ROLE_${role}`],
        tokenId: jti,
      };
    } finally {
      const elapsed = Number(process.hrtime.bigint() - start);
      this.metrics.recordTokenVerify(elapsed);
    }
  }
}
