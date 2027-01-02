# auth-service

A minimal, single-application authentication backend written in Go with PostgreSQL, Argon2id password hashing, HS256 JWT access tokens, rotating opaque refresh tokens with reuse detection, and optional Google OAuth 2.0 login and optional TOTP MFA with recovery codes.

## Architecture

This service follows a clean architecture layout where dependencies point strictly inward:

```text
cmd/server/main.go             Composition root only; loads config and wires adapters into services & HTTP server
internal/
  config/                      Environment configuration and Argon2id parameter defaults
  domain/                      Entities, sentinel errors, auth method constants, and pure validation rules
  application/                 Use cases (AuthService, ProjectService) and ports (interfaces) implemented by adapters
  infrastructure/
    postgres/                  PostgreSQL repository & health-check adapters via jackc/pgx/v5
    googleoauth/               Google OAuth 2.0 HTTP client adapter
    mailer/                    Dev log/no-op mailer adapter for verification and password reset emails
    security/                  Argon2id password hasher, HS256 JWT service, opaque refresh token & UUID generators
  interfaces/
    httpapi/                   net/http handlers, middleware, routing, and request/response DTOs
migrations/                    Sequential SQL schema migrations
```

### Dependency Rule

Dependencies always point inward toward `domain`:

- `internal/domain` depends only on the Go standard library (no `application`, `infrastructure`, `interfaces`, `pgx`, or `net/http`).
- `internal/application` depends only on `internal/domain` and the Go standard library; it defines the ports that outer layers implement.
- `internal/infrastructure/*` implements `application` ports and may import `internal/domain` and `internal/application` (plus driver/crypto/HTTP client libraries).
- `internal/interfaces/httpapi` may import `internal/application` and `internal/domain`, never `internal/infrastructure`.
- `cmd/server` is the only package that imports concrete `infrastructure` adapters and wires them into `application` services and `interfaces/httpapi`.

### Where a New Feature Goes

1. **Migration** (`migrations/`): Add the next numbered SQL migration file if the schema changes.
2. **Domain** (`internal/domain/`): Add or update entities, value constants, sentinel errors, and pure validation rules.
3. **Application** (`internal/application/`): Add or extend port interfaces in `ports.go` and implement the use case in a service file.
4. **Infrastructure** (`internal/infrastructure/`): Implement the port adapter (e.g., repository queries in `postgres/`, external API client, or crypto helper).
5. **HTTP Interface** (`internal/interfaces/httpapi/`): Add request/response DTOs in `dto.go`, register routes in `server.go`, and add handler methods that call the application service and map domain errors to HTTP status codes.
6. **Wiring** (`cmd/server/main.go`): Connect any new concrete adapter or service in the composition root.
7. **Tests**: Add unit tests alongside domain rules (`internal/domain/*_test.go`), infrastructure adapters (`internal/infrastructure/*/*_test.go`), and HTTP handlers using fakes for application ports (`internal/interfaces/httpapi/*_test.go`).
8. **README** (`README.md`): Document any new endpoints, environment variables, or schema behavior.

## Setup

### 1. Create the database and run migrations

Run the migrations in order (`001_init.sql` through `007_totp_mfa.sql`):

```bash
createdb auth_service
psql "$DATABASE_URL" -f migrations/001_init.sql
psql "$DATABASE_URL" -f migrations/002_projects.sql
psql "$DATABASE_URL" -f migrations/003_api_keys.sql
psql "$DATABASE_URL" -f migrations/004_email_verification_and_password_reset.sql
psql "$DATABASE_URL" -f migrations/005_session_metadata.sql
psql "$DATABASE_URL" -f migrations/006_audit_log.sql
psql "$DATABASE_URL" -f migrations/007_totp_mfa.sql
```

### 2. Configure environment variables

Copy `.env.example` to `.env` (or export the variables directly):

```bash
cp .env.example .env
```

Required variables:
- `DATABASE_URL`: PostgreSQL connection string.
- `JWT_SECRET`: Secret key used to sign and verify HS256 access tokens.

Optional variables:
- `PORT` (default `8080`)
- `APP_BASE_URL` (default `http://localhost:<PORT>`; used to build verification and password reset links logged by the dev mailer)
- `ACCESS_TOKEN_TTL` (default `15m`)
- `REFRESH_TOKEN_TTL` (default `720h` / 30 days)
- `AUTH_RATE_LIMIT_REQUESTS` (default `30`) and `AUTH_RATE_LIMIT_WINDOW` (default `1m`)
- `LOGIN_MAX_FAILURES` (default `5`), `LOGIN_FAILURE_WINDOW` (default `15m`), and `LOGIN_LOCKOUT_DURATION` (default `15m`)
- `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REDIRECT_URL`

### 3. Run the server

```bash
set -a && source .env && set +a
go run ./cmd/server
```

## Endpoints

| Method | Path | Auth | Description |
| :--- | :--- | :--- | :--- |
| `POST` | `/auth/register` | None | Register with email and password (min 8 chars) |
| `POST` | `/auth/login` | None | Authenticate with email and password (returns an MFA challenge instead of tokens when MFA is enabled) |
| `POST` | `/auth/login/mfa` | None | Complete an MFA login challenge with a TOTP or recovery code |
| `GET` | `/auth/mfa` | Bearer <access_token> | Return the caller's MFA status |
| `POST` | `/auth/mfa/totp/enroll` | Bearer <access_token> | Start TOTP enrollment; returns the secret and otpauth URL once |
| `POST` | `/auth/mfa/totp/confirm` | Bearer <access_token> | Confirm enrollment with a TOTP code; returns recovery codes once |
| `POST` | `/auth/mfa/disable` | Bearer <access_token> | Disable MFA with password (local accounts) plus a TOTP or recovery code |
| `POST` | `/auth/refresh` | None | Rotate refresh token and issue a new token pair |
| `POST` | `/auth/logout` | None | Revoke the provided refresh token |
| `POST` | `/auth/verify-email` | None | Verify a user's email address using a single-use token (24h TTL) |
| `POST` | `/auth/resend-verification` | None | Request a new verification email (anti-enumeration generic `200`) |
| `POST` | `/auth/forgot-password` | None | Request a password reset email (1h TTL; anti-enumeration generic `200`) |
| `POST` | `/auth/reset-password` | None | Reset password with a single-use token and revoke all existing refresh tokens |
| `GET` | `/auth/google` | None | Redirect to Google OAuth 2.0 consent screen (`501` if unconfigured) |
| `GET` | `/auth/google/callback` | None | Exchange Google auth code and issue access + refresh tokens (`501` if unconfigured) |
| `GET` | `/auth/methods` | None | List selectable auth methods and whether each is currently available |
| `GET` | `/me` | Bearer JWT | Return the authenticated user's profile |
| `GET` | `/sessions` | Bearer JWT | List the authenticated user's active refresh-token sessions |
| `GET` | `/audit-log` | Bearer <access_token> | List the authenticated user's own audit events, newest first (`?limit=` up to 200) |
| `POST` | `/sessions/{id}/revoke` | Bearer JWT | Revoke one active session owned by the caller (`404` otherwise) |
| `POST` | `/sessions/revoke-others` | Bearer JWT | Revoke all other active sessions for the caller |
| `POST` | `/sessions/current/logout` | Bearer JWT | Logout (revoke) the caller's current session (`sid` claim) |
| `POST` | `/projects` | Bearer JWT | Create a project owned by the caller with selected auth methods (`201`) |
| `GET` | `/projects` | Bearer JWT | List projects owned by the caller |
| `GET` | `/projects/{id}` | Bearer JWT | Get a project owned by the caller, including selected `auth_methods` |
| `PATCH` | `/projects/{id}` | Bearer JWT | Update a project's `name` and/or `auth_methods` (owner only) |
| `DELETE` | `/projects/{id}` | Bearer JWT | Delete a project owned by the caller (`204 No Content`) |
| `POST` | `/projects/{id}/transfer` | Bearer JWT | Atomically transfer ownership to another existing user by email |
| `GET` | `/healthz` | None | Check service and PostgreSQL readiness |

All errors return `{ "error": "<message>" }`.

### Example Requests & Responses

**Register (`POST /auth/register`)**

```bash
curl -s -X POST http://localhost:8080/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery"}'
```

Response (`201 Created`):

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "refresh_token": "k9M3...",
  "token_type": "Bearer",
  "expires_in": 900,
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "email": "alice@example.com",
    "provider": "local",
    "email_verified_at": null,
    "created_at": "2026-12-16T17:45:00Z"
  }
}
```

**Login (`POST /auth/login`)**

```bash
curl -s -X POST http://localhost:8080/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com","password":"correct-horse-battery"}'
```

Response (`200 OK`): same token + user JSON payload. Invalid credentials return `401 Unauthorized` with `{"error":"invalid email or password"}`. When the account has MFA enabled, the response instead contains `{"mfa_required":true,"mfa_challenge_token":"...","mfa_expires_in":300}` and no session tokens; complete login via `POST /auth/login/mfa` (see TOTP MFA).

**Current User (`GET /me`)**

```bash
curl -s http://localhost:8080/me \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

Response (`200 OK`):

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "alice@example.com",
  "provider": "local",
  "email_verified_at": null,
  "created_at": "2026-12-16T17:45:00Z"
}
```

**Refresh (`POST /auth/refresh`)**

```bash
curl -s -X POST http://localhost:8080/auth/refresh \
  -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH_TOKEN\"}"
```

Response (`200 OK`): returns a new `access_token` and rotated `refresh_token`.

**Logout (`POST /auth/logout`)**

```bash
curl -s -X POST http://localhost:8080/auth/logout \
  -H 'Content-Type: application/json' \
  -d "{\"refresh_token\":\"$REFRESH_TOKEN\"}"
```

Response (`200 OK`):

```json
{
  "message": "logged out"
}
```

**List Active Sessions (`GET /sessions`)**

```bash
curl -s http://localhost:8080/sessions \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

Response (`200 OK`):

```json
{
  "sessions": [
    {
      "id": "b7f9c0d2-3e4a-5b6c-7d8e-9f0a1b2c3d4e",
      "device": "Chrome on macOS",
      "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ...",
      "ip_address": "203.0.113.10",
      "created_at": "2026-12-29T08:40:00Z",
      "last_used_at": "2026-12-29T08:45:00Z",
      "expires_at": "2027-01-28T08:45:00Z",
      "is_current": true
    }
  ]
}
```

- Session `id` is the refresh-token `family_id`. Token hashes and plaintext refresh tokens are never returned.
- `device`, `user_agent`, `ip_address`, and `last_used_at` are `null` when unavailable.
- `is_current` compares each session ID against the access token's `sid` claim.
- Login, registration, Google OAuth callback, and refresh record `user_agent`, `ip_address`, and `last_used_at`. On refresh, `session_created_at` is preserved and existing `user_agent`/`ip_address` values are retained if the refresh request omits them.

**Revoke One Session (`POST /sessions/{id}/revoke`)**

```bash
curl -s -X POST "http://localhost:8080/sessions/$SESSION_ID/revoke" \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

Response (`200 OK`):

```json
{
  "message": "session revoked"
}
```

Only the owning user can revoke a session. Invalid UUIDs, nonexistent sessions, expired/already-revoked sessions, and sessions belonging to another user all return `404 {"error":"session not found"}` to prevent enumeration.

**Revoke All Other Sessions (`POST /sessions/revoke-others`)**

```bash
curl -s -X POST http://localhost:8080/sessions/revoke-others \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

Response (`200 OK`):

```json
{
  "message": "other sessions revoked",
  "revoked_count": 2
}
```

Revokes all active sessions owned by the caller except the session identified by the access token's `sid` claim. Legacy access tokens without a `sid` claim return `400 Bad Request`.

**Logout Current Session (`POST /sessions/current/logout`)**

```bash
curl -s -X POST http://localhost:8080/sessions/current/logout \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

Response (`200 OK`, idempotent):

```json
{
  "message": "logged out"
}
```

Revokes the session matching the access token's `sid` claim without requiring the refresh token in the request body. Legacy access tokens without a `sid` claim return `400 Bad Request`.

**Verify Email (`POST /auth/verify-email`)**

```bash
curl -s -X POST http://localhost:8080/auth/verify-email \
  -H 'Content-Type: application/json' \
  -d "{\"token\":\"$VERIFICATION_TOKEN\"}"
```

Response (`200 OK`):

```json
{
  "message": "email verified",
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "email": "alice@example.com",
    "provider": "local",
    "email_verified_at": "2026-12-16T17:50:00Z",
    "created_at": "2026-12-16T17:45:00Z"
  }
}
```

Missing, invalid, already-used, or expired tokens return `400 Bad Request`.

**Resend Verification Email (`POST /auth/resend-verification`)**

```bash
curl -s -X POST http://localhost:8080/auth/resend-verification \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com"}'
```

Response (`200 OK`, identical for existing unverified, already-verified, and unknown emails):

```json
{
  "message": "if the account exists and is unverified, a verification email has been sent"
}
```

**Forgot Password (`POST /auth/forgot-password`)**

```bash
curl -s -X POST http://localhost:8080/auth/forgot-password \
  -H 'Content-Type: application/json' \
  -d '{"email":"alice@example.com"}'
```

Response (`200 OK`, identical for existing local, OAuth-only, and unknown emails):

```json
{
  "message": "if the account exists, a password reset email has been sent"
}
```

**Reset Password (`POST /auth/reset-password`)**

```bash
curl -s -X POST http://localhost:8080/auth/reset-password \
  -H 'Content-Type: application/json' \
  -d "{\"token\":\"$RESET_TOKEN\",\"password\":\"new-correct-horse-battery\"}"
```

Response (`200 OK`):

```json
{
  "message": "password reset successfully"
}
```

A successful reset hashes the new password with Argon2id, consumes the token, and revokes all existing refresh tokens for that user across all sessions. Weak passwords are rejected with `400 Bad Request` without consuming the token.

**Auth Methods Catalog (`GET /auth/methods`)**

```bash
curl -s http://localhost:8080/auth/methods
```

Response (`200 OK`):

```json
{
  "methods": [
    {
      "id": "email_password",
      "name": "Email & Password",
      "description": "Register and sign in with an email address and password.",
      "available": true
    },
    {
      "id": "google_oauth",
      "name": "Google OAuth 2.0",
      "description": "Sign in with a verified Google account via OAuth 2.0.",
      "available": false
    }
  ]
}
```

`available` truthfully reflects server configuration: `email_password` is always `true`, and `google_oauth` is `true` only when `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URL` are all set.

**Create Project (`POST /projects`)**

```bash
curl -s -X POST http://localhost:8080/projects \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"My App","auth_methods":["email_password","google_oauth"]}'
```

Response (`201 Created`):

```json
{
  "id": "8f1c2e3a-4b5d-6e7f-8a9b-0c1d2e3f4a5b",
  "owner_id": "550e8400-e29b-41d4-a716-446655440000",
  "name": "My App",
  "auth_methods": ["email_password", "google_oauth"],
  "created_at": "2026-12-21T00:30:00Z",
  "updated_at": "2026-12-21T00:30:00Z"
}
```

At least one supported auth method (`email_password` or `google_oauth`) is required; empty or unknown values return `400 Bad Request`. Duplicate selections are deduplicated and returned sorted. `google_oauth` may be selected on a project even when `available` is `false` on the current server instance.

**List Projects (`GET /projects`)**

```bash
curl -s http://localhost:8080/projects \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

Response (`200 OK`):

```json
{
  "projects": [
    {
      "id": "8f1c2e3a-4b5d-6e7f-8a9b-0c1d2e3f4a5b",
      "owner_id": "550e8400-e29b-41d4-a716-446655440000",
      "name": "My App",
      "auth_methods": ["email_password", "google_oauth"],
      "created_at": "2026-12-21T00:30:00Z",
      "updated_at": "2026-12-21T00:30:00Z"
    }
  ]
}
```

**Transfer Project Ownership (`POST /projects/{id}/transfer`)**

```bash
curl -s -X POST "http://localhost:8080/projects/$PROJECT_ID/transfer" \
  -H "Authorization: Bearer $ACCESS_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"new_owner_email":"bob@example.com"}'
```

Response (`200 OK`): returns the updated project JSON with `owner_id` set to the new owner's ID.

- Only the current owner can transfer a project; non-owners (or missing/invalid project IDs) receive `404 {"error":"project not found"}`.
- Unknown target emails return `404 {"error":"target owner not found"}` (checked only after confirming ownership).
- Transferring to yourself returns `400 {"error":"cannot transfer project to yourself"}`.
- `DELETE /projects/{id}` returns `204 No Content` on success and `404` if missing or not owned.

**Health Check (`GET /healthz`)**

```bash
curl -s http://localhost:8080/healthz
```

Response (`200 OK`):

```json
{
  "status": "ok"
}
```

## Projects, Ownership & Cascade Delete

- Each project is a dependent entity owned by a single user via `projects.owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE`. `owner_id` is never nullable.
- If an owner user row is deleted from `users`, PostgreSQL automatically deletes all projects owned by that user (and their `project_auth_methods` rows via `project_id REFERENCES projects(id) ON DELETE CASCADE`).
- Non-owners receive `404 {"error":"project not found"}` on `GET`, `PATCH`, `DELETE`, and `POST /transfer` so project existence is never leaked.
- Project creation with auth methods, updates replacing auth methods, and ownership transfers all execute inside PostgreSQL transactions. After an atomic transfer completes, the previous owner immediately loses access and the new owner gains access.

## Token Flow

1. **Access tokens** are short-lived (default 15 minutes) HS256 JWTs containing `sub`, `email`, `sid` (refresh-token session `family_id`), `iat`, `exp`, and `jti`. They are stateless and verified on each request to protected routes such as `GET /me` and `/sessions`.
2. **Refresh tokens** are 32-byte `crypto/rand` base64url strings with a 30-day default lifetime. Only their SHA-256 hex digest is stored in `refresh_tokens`, grouped by a session `family_id` along with sanitized optional metadata (`user_agent`, `ip_address`, `session_created_at`, `last_used_at`).
3. **Rotation**: Every `POST /auth/refresh` call atomically marks the presented refresh token as revoked (`revoked_at`) and issues a fresh refresh token in the same `family_id` along with a new access token retaining the same `sid`. `session_created_at` is preserved, `last_used_at` is updated, and `user_agent`/`ip_address` are updated when provided.
4. **Reuse detection**: If an already-revoked refresh token is submitted again (indicating token theft or replay), the server immediately revokes **all** tokens sharing that `family_id` and rejects the request with `401 Unauthorized`.
5. **Session revocation**: `POST /sessions/{id}/revoke`, `POST /sessions/revoke-others`, and `POST /sessions/current/logout` soft-revoke matching `refresh_tokens` rows by setting `revoked_at = NOW()`. Note that `X-Forwarded-For` / `X-Real-IP` headers should only be trusted when running behind a reverse proxy that sets/sanitizes them.

## Email Verification, Password Reset & Dev Mailer

- Verification tokens expire after **24 hours** and password reset tokens expire after **1 hour**.
- Tokens are generated as 32-byte `crypto/rand` base64url strings and stored in `auth_tokens` only as **SHA-256 hex digests**.
- Tokens are **single-use** and **type-scoped** (`email_verification` vs `password_reset`). Issuing a new token for a user atomically invalidates any previous unused tokens of the same type without affecting the other type.
- `POST /auth/register` creates a verification token and dispatches it through the `application.Mailer` port.
- `POST /auth/resend-verification` and `POST /auth/forgot-password` always return the same generic `200 OK` response body for valid email syntax so account existence and verification status are never leaked.
- `POST /auth/reset-password` enforces the domain password policy before consuming the token, hashes the new password with Argon2id, and atomically revokes all existing refresh tokens for the user.
- **Dev mailer behavior**: `internal/infrastructure/mailer.LogMailer` is wired in `cmd/server/main.go`. It sends no real SMTP traffic and requires no credentials; instead, it writes structured JSON log entries containing `to`, `token`, and `verify_url` / `reset_url` (built from `APP_BASE_URL`) so tokens can be copied directly during local development.

## Audit Log

Security-relevant account actions are recorded in the append-only `audit_events` table (migration `006_audit_log.sql`):

- Recorded events: `user.registered`, `auth.login_succeeded`, `auth.login_failed`, `auth.logout`, `auth.email_verified`, `auth.verification_email_resent`, `auth.password_reset_requested`, `auth.password_reset_completed`, `auth.refresh_token_reuse_detected`, `session.revoked`, `sessions.revoked_others`, `api_key.created`, `api_key.revoked`, `mfa.enabled`, `mfa.disabled`, `auth.mfa_challenge_succeeded`, and `auth.mfa_challenge_failed`.
- Each event stores the account (when resolved), normalized email, optional resource type/ID (session or API key), client IP address and user agent (sanitized like session metadata), a small metadata object, and a timestamp.
- **No secrets are ever recorded**: passwords, plaintext refresh/verification/reset tokens, API key plaintext, and hashes are never written. Metadata keys are restricted to a domain-layer allowlist (`provider`, `method`, `reason`, `revoked_count`, `project_id`, `key_prefix`, `key_last4`), so anything else a caller passes is dropped before persistence.
- Failed logins against unknown accounts are recorded without a user ID for investigation and never appear in any account's audit log; login responses stay generic, so this cannot be used to enumerate accounts.
- Recording is best-effort: an audit write failure never blocks or rolls back the auth action itself.
- `user_id` uses `ON DELETE SET NULL`, so the audit trail survives account deletion.

**List Own Audit Events (`GET /audit-log`)**

```bash
curl -s "http://localhost:8080/audit-log?limit=50" \
  -H "Authorization: Bearer $ACCESS_TOKEN"
```

Response (`200 OK`):

```json
{
  "events": [
    {
      "id": "c9f2c0d2-3e4a-5b6c-7d8e-9f0a1b2c3d4e",
      "event_type": "auth.login_succeeded",
      "email": "alice@example.com",
      "resource_type": null,
      "resource_id": null,
      "ip_address": "203.0.113.10",
      "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ...",
      "metadata": { "method": "email_password", "provider": "local" },
      "created_at": "2027-01-01T22:30:00Z"
    }
  ]
}
```

Only the caller's own events are returned, newest first. `limit` defaults to 50 and is capped at 200; a non-positive or non-integer limit returns `400 Bad Request`.

## TOTP MFA

Optional per-user TOTP MFA (RFC 6238: HMAC-SHA1, 30-second period, 6 digits, one time step of clock-skew tolerance either side), stored in migration `007_totp_mfa.sql`:

1. **Enroll**: `POST /auth/mfa/totp/enroll` (Bearer auth) generates a pending 160-bit base32 secret and returns it once with an `otpauth://` URL for authenticator apps. Starting again replaces the pending secret; login is not gated until enrollment is confirmed.
2. **Confirm**: `POST /auth/mfa/totp/confirm` with `{"code":"123456"}` verifies a code against the pending secret, enables MFA, and returns 10 single-use recovery codes. Recovery codes are shown only in this response; only their SHA-256 hashes are stored.
3. **Login**: when MFA is enabled, a successful password or Google first factor returns `mfa_required`, a single-use `mfa_challenge_token` (stored hashed, 5-minute TTL), and no session tokens. `POST /auth/login/mfa` with `{"challenge_token":"...","code":"123456"}` accepts a TOTP or recovery code and then issues the normal token pair. Users without MFA see no change.
4. **Replay and attempt limits**: the last accepted TOTP counter is persisted, so the same or an older code is rejected even inside its validity window. A challenge locks after 5 failed codes, and MFA endpoints are rate limited per client IP like other credential endpoints.
5. **Disable**: `POST /auth/mfa/disable` with `{"password":"...","code":"123456"}`. Local accounts must prove both password and a TOTP or recovery code; OAuth-only accounts prove a code. The presented code is consumed, and the secret, recovery codes, and open challenges are deleted.
6. **Status**: `GET /auth/mfa` returns `enabled`, `pending_enrollment`, and `recovery_codes_left` without exposing any secret.

MFA enable, disable, and challenge success/failure are audit-logged (`mfa.enabled`, `mfa.disabled`, `auth.mfa_challenge_succeeded`, `auth.mfa_challenge_failed`) with provider/method/reason metadata only; secrets, codes, and challenge tokens are never recorded.

> **Secret storage limitation**: TOTP secrets are stored as plaintext base32 in `user_mfa`. This service has no field-encryption key management yet, so a database leak would expose MFA secrets (recovery codes and challenge tokens are hashed and would not be exposed). Encrypting secrets at rest with a KMS-managed key is future work; protect database access accordingly.

## Rate Limiting & Login Lockout

- Credential and email endpoints (`POST /auth/register`, `POST /auth/login`, `POST /auth/login/mfa`, MFA enroll/confirm/disable, `POST /auth/verify-email`, `POST /auth/resend-verification`, `POST /auth/forgot-password`, `POST /auth/reset-password`) are rate limited per client IP per endpoint: by default at most `AUTH_RATE_LIMIT_REQUESTS` (30) requests per `AUTH_RATE_LIMIT_WINDOW` (1 minute). Excess requests return `429 Too Many Requests` with a `Retry-After` header (seconds) and the standard `{ "error": "..." }` body.
- Login lockout: `LOGIN_MAX_FAILURES` (5) failed logins for the same submitted email + client IP pair within `LOGIN_FAILURE_WINDOW` (15 minutes) lock that pair out for `LOGIN_LOCKOUT_DURATION` (15 minutes). While locked out, even a correct password returns `429` with `Retry-After`. A successful login clears the counted failures, and failures older than the window stop counting.
- Lockout is keyed by the submitted email whether or not the account exists, and failed logins still return the generic `401`, so neither response can be used to enumerate accounts. Keying by email + IP also means an attacker cannot lock a victim out from a different IP address.
- Client IP is taken from `X-Forwarded-For` / `X-Real-IP` when present, otherwise the connection address. Only trust those headers when deployed behind a reverse proxy that sets or sanitizes them; otherwise clients could spoof them to evade limits.
- Limiter state is **in-memory and per-process**: it resets on restart and is not shared between replicas. That is acceptable for this single-application service; a multi-instance deployment would need a shared store such as Redis or PostgreSQL.

## Google OAuth Setup

1. Create an OAuth 2.0 Client ID (Web application) in the Google Cloud Console.
2. Add your callback URL (e.g. `http://localhost:8080/auth/google/callback`) to **Authorized redirect URIs**.
3. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URL` in your environment.
4. Direct a browser to `GET /auth/google`. After consent, Google redirects to `GET /auth/google/callback`, which validates the CSRF `state` cookie, exchanges the code, fetches verified userinfo, finds or creates the user by email, and returns the standard access + refresh token JSON response.

If any of the three Google environment variables are unset, `GET /auth/google` and `GET /auth/google/callback` respond with `501 Not Implemented`.

## Security Notes

- Passwords are hashed with **Argon2id** (`64 MiB` memory, `3` iterations, `2` threads, 16-byte random per-user salt) and compared in constant time.
- Refresh, verification, and password reset tokens are never stored in plaintext; the database only holds SHA-256 digests.
- Login returns a generic `401` message for unknown emails, wrong passwords, and OAuth-only accounts to prevent user enumeration.
- Auth endpoints are rate limited per client IP, and repeated failed logins trigger a temporary email+IP lockout (see Rate Limiting & Login Lockout).
- Optional TOTP MFA with single-use recovery codes, replay prevention, and attempt-limited login challenges (see TOTP MFA; note the plaintext secret storage limitation there).
- Security-relevant actions are audit-logged without secrets, and each user can read only their own events via `GET /audit-log` (see Audit Log).
- Resend verification and forgot password return identical generic `200` responses regardless of whether the account exists or is already verified.
- JWT verification explicitly enforces the `HS256` algorithm and required `exp` claim.
- Google OAuth uses an `HttpOnly`, `SameSite=Lax` cookie for CSRF `state` validation.
- Always run behind TLS in production and use a high-entropy `JWT_SECRET` (at least 32 random bytes).

## Roadmap (Future Work)

- Encrypt TOTP secrets at rest (KMS-managed key)
- RBAC
- Webhooks
- Real SMTP mailer
