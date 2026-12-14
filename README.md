# MedSecure Hospital Appointment Booking API

Production-grade Hospital Appointment Booking backend API secured with stateless JSON Web Tokens (JWT) and Spring Security role-based middleware controls (`PATIENT`, `DOCTOR`, `ADMIN`).

The repository includes:
1. **Spring Boot 3.4 / Spring Security 6 (Java 21)** backend (`pom.xml`, `src/main/java/com/medsecure/hospital/...`, `src/test/java/...`, `Dockerfile`, `docker-compose.yml`).
2. **Live Node.js / Express / TypeScript Runtime & Interactive Clinical RBAC Console** (`server.ts`, `server/`, `tests/`, `src/`) implementing the identical REST API contract, HS256 JWT validation, `ROLE_*` middleware, input sanitization, and nanosecond timing instrumentation on port `3000`.

---

## One-Command Build, Test, and Run

### Spring Boot & Docker (JDK 21 / Maven / Docker hosts)

```bash
# 1. Generate a high-entropy 384-bit signing key in your shell (never commit secrets)
export JWT_SIGNING_KEY="$(openssl rand -base64 48)"

# 2. Run Spring Boot & MockMvc security integration tests in one command
mvn -B test

# 3. Build and run the hardened non-root read-only container bound to 127.0.0.1:8080
docker compose up --build
```

### Node.js / Express Parity Runtime & Interactive Workbench

```bash
# Run automated normal & edge-case tests (6 suites/cases)
npm test

# Run reproducible JWT signing, verification, and auth filter benchmarks
npm run bench

# Type-check and build frontend assets
npm run lint && npm run build

# Start live API + interactive RBAC console on port 3000
npm run dev
```

---

## Architecture & Design Notes

### 1. Stateless JWT & Role-Based Middleware
- **Token Issuance & Claims (`JwtTokenService.java` / `server/jwt.ts`)**: Signs HS256 tokens with `jti`, `sub`, `iss`, `aud`, `iat`, `nbf`, `exp`, `email`, `name`, and `role`.
- **Verification Invariants**:
  - Enforces `alg === "HS256"` (explicitly rejects `alg: none` and asymmetric/unexpected algorithm headers).
  - Validates `iss` (issuer) and `aud` (audience) against externalized runtime configuration.
  - Enforces `exp` and `nbf` with configurable `clockSkewSeconds` tolerance (default `30s`).
  - Rejects tokens exceeding `4096` bytes, missing identity/role claims, or failing constant-time HMAC verification.
- **Filter & `SecurityContext` (`JwtAuthenticationFilter.java` / `server/securityMiddleware.ts`)**:
  - Custom `OncePerRequestFilter` extracts `Authorization: Bearer <token>`, validates the token, populates `SecurityContextHolder` with `ROLE_PATIENT`, `ROLE_DOCTOR`, or `ROLE_ADMIN`, and records filter latency.
  - Invalid/expired tokens clear `SecurityContextHolder` and delegate to `RestAuthenticationEntryPoint` (`401 Unauthorized` JSON).
  - Role mismatches trigger `RestAccessDeniedHandler` (`403 Forbidden` JSON).

### 2. Endpoint Role Enforcement Matrix

| Method & Path | Authority | Responsibility & Ownership Checks |
| :--- | :--- | :--- |
| `GET /api/health`, `/api/doctors/directory` | Public | Health probe and public clinician availability directory |
| `GET /api/auth/setup-status`, `POST /api/auth/admin-claim` | Public (one-time) | First-run Admin account claim; locks permanently once claimed or when `ADMIN_BOOTSTRAP_PASSCODE` is set |
| `POST /api/auth/register`, `POST /api/auth/login` | Public | Registers `PATIENT` or `DOCTOR` (blocks self-registration of `ADMIN`) and issues JWT |
| `POST /api/appointments` | `ROLE_PATIENT` | Books appointment; prevents double-booking overlaps (`409 SLOT_CONFLICT`) |
| `GET /api/appointments/my` | `ROLE_PATIENT` | Lists only the authenticated patient's appointments |
| `PATCH /api/appointments/{id}/cancel-by-patient` | `ROLE_PATIENT` | Verifies `appointment.patientId == principal.userId` before cancelling |
| `GET /api/doctor/schedule`, `PUT /api/doctor/availability` | `ROLE_DOCTOR` | Views assigned appointments and updates department / time windows |
| `PATCH /api/appointments/{id}/status` | `ROLE_DOCTOR` | Verifies `appointment.doctorId == principal.userId`; transitions to `CONFIRMED`, `IN_PROGRESS`, `COMPLETED`, or `CANCELLED_BY_DOCTOR` |
| `GET /api/admin/appointments`, `/api/admin/audit-logs`, `/api/admin/timings` | `ROLE_ADMIN` | Global oversight, immutable audit trail, and live timing metrics |
| `POST /api/admin/appointments/{id}/force-cancel` | `ROLE_ADMIN` | Administrative cancellation with recorded audit event |

### 3. Structured Error Responses
All errors (400, 401, 403, 404, 409, 500) return a consistent `ApiErrorResponse` JSON contract without stack traces or internal implementation leaks:
```json
{
  "timestamp": "2026-12-14T14:44:00.000Z",
  "status": 400,
  "error": "Bad Request",
  "code": "VALIDATION_FAILED",
  "message": "Request payload failed validation.",
  "path": "/api/appointments",
  "correlationId": "a1b2c3d4-...",
  "fieldErrors": {
    "reason": "Field 'reason' contains prohibited control or CRLF characters."
  }
}
```

---

## Externalized Configuration

All secrets and environment settings live outside source code (see `.env.example` and `src/main/resources/application.yml`):

| Variable | Default (`application.yml` / `.env.example`) | Purpose |
| :--- | :--- | :--- |
| `JWT_SIGNING_KEY` | *(none — required at runtime)* | Minimum 32-byte (256-bit) high-entropy HMAC-SHA256 signing secret |
| `JWT_ISSUER` | `medsecure-hospital-api` | Expected `iss` claim |
| `JWT_AUDIENCE` | `medsecure-clinical-clients` | Expected `aud` claim |
| `JWT_EXPIRATION_SECONDS` | `900` | Short-lived 15-minute access token TTL |
| `JWT_CLOCK_SKEW_SECONDS` | `30` | Permitted clock skew window (`0`–`120`s) |
| `SERVER_PORT` / `PORT` | `8080` (Spring) / `3000` (Node) | HTTP listener port |
| `SERVER_BIND_ADDRESS` | `127.0.0.1` | Loopback-bound listener address |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:3000,http://127.0.0.1:3000` | Explicit origin allowlist (wildcards stripped) |
| `ADMIN_BOOTSTRAP_PASSCODE` | *(empty — uses one-time claim flow)* | Optional pre-provisioned admin bootstrap passcode |
| `STRICT_SECRET_VALIDATION` | `false` (Node preview) / always `true` (Spring) | Fails fast on startup if `JWT_SIGNING_KEY` is missing |

---

## Security Controls & Verification

1. **Zero Hardcoded Secrets**:
   - No passwords, bearer tokens, or signing keys exist in Java/TypeScript sources, `application.yml`, `application-test.yml`, or `.env.example`.
   - Spring Boot (`JwtProperties.validateSigningKey`) and Node (`validateSigningKey`) reject missing keys, keys under `32` bytes, low character diversity (`< 12` unique characters), and placeholder patterns (`secret`, `changeme`, `password`, etc.).
   - Tests generate ephemeral keys and passcodes at runtime via `SecureRandom` / `crypto.randomBytes`.
2. **Strict Input & Token Validation**:
   - `@SafeText` / `InputSanitizer` / `server/sanitizer.ts` reject `\r`, `\n`, `\x00-\x1F`, `\x7F` (CRLF/control injection) and `<` / `>` (HTML angle-bracket XSS payloads).
   - Malformed headers, `alg: none`, wrong issuer/audience, expired tokens, and tampered signatures return `401 Unauthorized`.
   - Passwords are hashed with BCrypt strength 12 (Spring) and `scrypt` + 16-byte random salt with `timingSafeEqual` (Node).
3. **Least-Privilege Runtime, Container, and CI**:
   - **Container**: Multi-stage `Dockerfile` runs as UID/GID `10001:10001`; `docker-compose.yml` enforces `read_only: true`, `tmpfs: /tmp` (`noexec,nosuid`), `cap_drop: [ALL]`, `no-new-privileges:true`, and loopback host binding `127.0.0.1:8080:8080`.
   - **CI (`.github/workflows/ci.yml`)**: Runs on every `push` and `pull_request` with top-level `permissions: contents: read`.

---

## Measured Execution Times

Measured directly on `Linux x86_64` (`Node.js v22.23.5`) via `npm test`, `npm run bench`, `npm run lint`, and `npm run build` on `2026-12-14`:

| Operation / Stage | Sample Size | Avg (ms) | p50 (ms) | p95 (ms) | Min (ms) | Max (ms) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **JWT Signing (`HS256`)** | 1,002 | 0.0226 | 0.0134 | 0.0445 | 0.0110 | 2.1410 |
| **JWT Verification (`HS256` + claims)** | 1,024 | 0.0327 | 0.0199 | 0.0769 | 0.0114 | 0.5954 |
| **Auth Filter Middleware (HTTP)** | 253 | 0.0978 | 0.0686 | 0.1757 | 0.0124 | 3.3918 |
| **250 Authenticated HTTP Requests (`127.0.0.1`)** | 250 | 1.6760 | — | — | — | 418.95 total |
| **Automated Test Suite (`npm test`)** | 6 tests / 2 suites | 1,327.80 total | — | — | — | — |
| **TypeScript Check (`npm run lint`)** | full project | 1,252.00 total | — | — | — | — |
| **Production Build (`npm run build`)** | 1,663 modules | 1,632.00 total | — | — | — | — |

> *Environment Note*: Because the interactive preview sandbox provides Node.js 22 without a JVM/Maven/Docker daemon, the timing benchmarks above were measured against the live Express parity service. The Spring Boot `mvn -B test` suite executes automatically on JDK 21 in `.github/workflows/ci.yml` and on any local JDK 21 + Maven host.

---

## Report: Trade-Offs, Limits, and Next Improvements

### Trade-Offs
1. **Symmetric HS256 vs. Asymmetric RS256/EdDSA**:
   - *Choice*: HS256 (`HMAC-SHA256`) with a >= 256-bit externalized shared secret.
   - *Trade-off*: Sub-0.05 ms signing and verification latency with minimal operational setup, at the cost of every verifying service needing the shared secret. If downstream microservices verify tokens independently, asymmetric RS256/ES256 with a public JWKS endpoint avoids distributing signing material.
2. **Stateless Access Tokens vs. Immediate Revocation**:
   - *Choice*: Pure stateless JWT verification with a short `900s` (15-minute) TTL and `30s` clock skew.
   - *Trade-off*: Zero database lookups inside `OncePerRequestFilter`, keeping p95 filter overhead under `0.18 ms`. However, compromised or logged-out tokens remain valid until `exp` unless paired with a `jti` revocation list.
3. **Thread-Safe In-Memory Store vs. External RDBMS**:
   - *Choice*: `ConcurrentHashMap` / `CopyOnWriteArrayList` (and synchronized slot-booking guards) for zero-dependency one-command startup and deterministic tests.
   - *Trade-off*: Ideal for self-contained verification and portable packaging, but state resets on container restart and does not coordinate across horizontally scaled replicas.

### Current Limits
- **Single-Instance Concurrency**: Double-booking checks synchronize within a single JVM/Node process; multi-replica deployments require a database unique exclusion constraint or distributed lock.
- **No Refresh Token Rotation**: Callers re-authenticate once the 15-minute access token expires.
- **No Per-Identity Rate Limiting**: `/api/auth/login` and `/api/auth/register` rely on upstream gateway rate limits rather than an in-app token bucket.

### What to Improve Next
1. **PostgreSQL + Flyway Persistence & Exclusion Constraints**: Persist users, clinical schedules, appointments, and audit events in PostgreSQL with a `tstzrange` `EXCLUDE USING gist` constraint to enforce overlap-free booking at the database layer.
2. **Asymmetric Key Rotation (JWKS) & Redis `jti` Denylist**: Rotate signing keys via `kid` headers and publish `/.well-known/jwks.json`, backed by a short-TTL Redis denylist keyed by `jti` for instant logout/admin revocation.
3. **Refresh Token Rotation & Login Throttling**: Add opaque HttpOnly refresh tokens with reuse detection and per-IP/per-email exponential backoff on failed logins.
4. **OpenTelemetry & Structured Audit Shipping**: Export OTel spans for `JwtAuthenticationFilter` and forward tamper-evident audit logs to an external SIEM.
