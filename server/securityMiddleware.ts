import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import type { RuntimeConfig } from './config.ts';
import { JwtService, JwtVerificationError, type JwtUserPrincipal, type Role } from './jwt.ts';
import type { TimingMetricsRegistry } from './metrics.ts';

declare global {
  namespace Express {
    interface Request {
      principal?: JwtUserPrincipal;
    }
  }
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

export function sendError(
  res: Response,
  req: Request,
  status: number,
  error: string,
  code: string,
  message: string,
  fieldErrors: Record<string, string> = {}
): void {
  const body: ApiErrorBody = {
    timestamp: new Date().toISOString(),
    status,
    error,
    code,
    message,
    path: req.originalUrl || req.path,
    correlationId: crypto.randomUUID(),
    fieldErrors,
  };
  res.status(status).json(body);
}

export function securityHeadersAndCors(config: RuntimeConfig) {
  return (req: Request, res: Response, next: NextFunction): void => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');

    if (req.path.startsWith('/api')) {
      res.setHeader('Cache-Control', 'no-store');
    }

    const origin = req.headers.origin;
    if (origin && config.corsAllowedOrigins.includes(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
    }

    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  };
}

export function createJwtAuthFilter(jwtService: JwtService, metrics: TimingMetricsRegistry) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const start = process.hrtime.bigint();
    let recorded = false;
    const finishTiming = () => {
      if (!recorded) {
        recorded = true;
        metrics.recordAuthFilter(Number(process.hrtime.bigint() - start));
      }
    };

    try {
      const authHeader = req.headers.authorization;
      if (!authHeader) {
        finishTiming();
        next();
        return;
      }

      if (!authHeader.startsWith('Bearer ') || authHeader.length <= 7) {
        finishTiming();
        sendError(
          res,
          req,
          401,
          'Unauthorized',
          'MALFORMED_AUTH_HEADER',
          'Authorization header must use the Bearer <token> scheme.'
        );
        return;
      }

      const token = authHeader.slice(7).trim();
      const principal = jwtService.verifyAndExtract(token);
      req.principal = principal;
      finishTiming();
      next();
    } catch (err) {
      finishTiming();
      if (err instanceof JwtVerificationError) {
        sendError(res, req, 401, 'Unauthorized', err.code, err.message);
        return;
      }
      sendError(
        res,
        req,
        401,
        'Unauthorized',
        'INVALID_TOKEN',
        'JWT signature, issuer, audience, or structure is invalid.'
      );
    }
  };
}

export function requireRole(...allowedRoles: Role[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.principal) {
      sendError(
        res,
        req,
        401,
        'Unauthorized',
        'UNAUTHORIZED',
        'Authentication is required to access this resource.'
      );
      return;
    }
    const expectedAuthority = `ROLE_${req.principal.role}`;
    if (
      !allowedRoles.includes(req.principal.role) ||
      !req.principal.authorities.includes(expectedAuthority)
    ) {
      sendError(
        res,
        req,
        403,
        'Forbidden',
        'FORBIDDEN_ROLE',
        'You do not have the required role authority to perform this operation.'
      );
      return;
    }
    next();
  };
}
