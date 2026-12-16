# auth-service

A minimal, single-application authentication backend written in Go with PostgreSQL, Argon2id password hashing, HS256 JWT access tokens, rotating opaque refresh tokens with reuse detection, and optional Google OAuth 2.0 login.

## Architecture

- [`cmd/server/main.go`](cmd/server/main.go): Loads configuration, connects to PostgreSQL, and runs the HTTP server with graceful shutdown.
- [`internal/config`](internal/config/config.go): Environment configuration and Argon2id parameter struct; fails fast if `DATABASE_URL` or `JWT_SECRET` is missing.
- [`internal/auth`](internal/auth): Pure authentication primitives — Argon2id hashing/verification, HS256 JWT issuing/verification, `crypto/rand` + SHA-256 refresh token helpers, and Google OAuth 2.0 client.
- [`internal/store`](internal/store): `Store` interface and PostgreSQL implementation via `jackc/pgx/v5`, including transactional refresh-token rotation and family-wide reuse revocation.
- [`internal/httpapi`](internal/httpapi): `net/http` handlers, Bearer auth middleware, and consistent `{ "error": "..." }` JSON error responses.

## Setup

### 1. Create the database and run migrations

```bash
createdb auth_service
psql "$DATABASE_URL" -f migrations/001_init.sql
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
- `ACCESS_TOKEN_TTL` (default `15m`)
- `REFRESH_TOKEN_TTL` (default `720h` / 30 days)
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
| `POST` | `/auth/login` | None | Authenticate with email and password |
| `POST` | `/auth/refresh` | None | Rotate refresh token and issue a new token pair |
| `POST` | `/auth/logout` | None | Revoke the provided refresh token |
| `GET` | `/auth/google` | None | Redirect to Google OAuth 2.0 consent screen (`501` if unconfigured) |
| `GET` | `/auth/google/callback` | None | Exchange Google auth code and issue access + refresh tokens (`501` if unconfigured) |
| `GET` | `/me` | Bearer JWT | Return the authenticated user's profile |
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

Response (`200 OK`): same token + user JSON payload. Invalid credentials return `401 Unauthorized` with `{"error":"invalid email or password"}`.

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

## Token Flow

1. **Access tokens** are short-lived (default 15 minutes) HS256 JWTs containing `sub`, `email`, `iat`, `exp`, and `jti`. They are stateless and verified on each request to protected routes such as `GET /me`.
2. **Refresh tokens** are 32-byte `crypto/rand` base64url strings with a 30-day default lifetime. Only their SHA-256 hex digest is stored in `refresh_tokens`, grouped by a session `family_id`.
3. **Rotation**: Every `POST /auth/refresh` call atomically marks the presented refresh token as revoked (`revoked_at`) and issues a fresh refresh token in the same `family_id` along with a new access token.
4. **Reuse detection**: If an already-revoked refresh token is submitted again (indicating token theft or replay), the server immediately revokes **all** tokens sharing that `family_id` and rejects the request with `401 Unauthorized`.

## Google OAuth Setup

1. Create an OAuth 2.0 Client ID (Web application) in the Google Cloud Console.
2. Add your callback URL (e.g. `http://localhost:8080/auth/google/callback`) to **Authorized redirect URIs**.
3. Set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URL` in your environment.
4. Direct a browser to `GET /auth/google`. After consent, Google redirects to `GET /auth/google/callback`, which validates the CSRF `state` cookie, exchanges the code, fetches verified userinfo, finds or creates the user by email, and returns the standard access + refresh token JSON response.

If any of the three Google environment variables are unset, `GET /auth/google` and `GET /auth/google/callback` respond with `501 Not Implemented`.

## Security Notes

- Passwords are hashed with **Argon2id** (`64 MiB` memory, `3` iterations, `2` threads, 16-byte random per-user salt) and compared in constant time.
- Refresh tokens are never stored in plaintext; the database only holds SHA-256 digests.
- Login returns a generic `401` message for unknown emails, wrong passwords, and OAuth-only accounts to prevent user enumeration.
- JWT verification explicitly enforces the `HS256` algorithm and required `exp` claim.
- Google OAuth uses an `HttpOnly`, `SameSite=Lax` cookie for CSRF `state` validation.
- Always run behind TLS in production and use a high-entropy `JWT_SECRET` (at least 32 random bytes).

## Roadmap (Future Work)

- Email verification on account registration
- Password reset flow via time-limited email tokens
- Per-IP and per-account rate limiting on auth endpoints
