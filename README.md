# auth-service

A minimal, single-application authentication backend written in Go with PostgreSQL, Argon2id password hashing, HS256 JWT access tokens, rotating opaque refresh tokens with reuse detection, and optional Google OAuth 2.0 login.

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

Run the migrations in order (`001_init.sql`, then `002_projects.sql`):

```bash
createdb auth_service
psql "$DATABASE_URL" -f migrations/001_init.sql
psql "$DATABASE_URL" -f migrations/002_projects.sql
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
| `GET` | `/auth/methods` | None | List selectable auth methods and whether each is currently available |
| `GET` | `/me` | Bearer JWT | Return the authenticated user's profile |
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
