-- TOTP MFA (RFC 6238) enrollment, recovery codes, and login challenges.
-- NOTE: user_mfa.secret / pending_secret are stored as plaintext base32.
-- This service has no field-encryption key management yet; a database leak
-- would expose TOTP secrets. Encrypting them at rest with a KMS-managed key
-- is future work. Recovery codes and challenge tokens are stored only as
-- SHA-256 hashes.
CREATE TABLE IF NOT EXISTS user_mfa (
    user_id           UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    pending_secret    TEXT,
    secret            TEXT,
    enabled_at        TIMESTAMPTZ,
    last_used_counter BIGINT NOT NULL DEFAULT -1,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (enabled_at IS NULL OR secret IS NOT NULL)
);

CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS mfa_login_challenges (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    provider   TEXT NOT NULL DEFAULT 'local',
    attempts   INT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_mfa_challenges_user
    ON mfa_login_challenges(user_id, created_at DESC);

-- Allow the new MFA audit event types.
ALTER TABLE audit_events DROP CONSTRAINT IF EXISTS audit_events_event_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_event_type_check
    CHECK (event_type IN (
        'user.registered',
        'auth.login_succeeded',
        'auth.login_failed',
        'auth.logout',
        'auth.email_verified',
        'auth.verification_email_resent',
        'auth.password_reset_requested',
        'auth.password_reset_completed',
        'auth.refresh_token_reuse_detected',
        'auth.mfa_challenge_succeeded',
        'auth.mfa_challenge_failed',
        'session.revoked',
        'sessions.revoked_others',
        'api_key.created',
        'api_key.revoked',
        'mfa.enabled',
        'mfa.disabled'
    ));
