-- Append-only audit log of security-relevant account actions.
-- Rows never contain passwords, plaintext tokens, API keys, or hashes:
-- metadata is restricted to an allowlist of safe keys in the domain layer.
-- user_id uses ON DELETE SET NULL so the audit trail survives account deletion;
-- email is retained for investigation of attempts against unknown accounts.
CREATE TABLE IF NOT EXISTS audit_events (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id       UUID REFERENCES users(id) ON DELETE SET NULL,
    email         TEXT,
    event_type    TEXT NOT NULL CHECK (event_type IN (
                      'user.registered',
                      'auth.login_succeeded',
                      'auth.login_failed',
                      'auth.logout',
                      'auth.email_verified',
                      'auth.verification_email_resent',
                      'auth.password_reset_requested',
                      'auth.password_reset_completed',
                      'auth.refresh_token_reuse_detected',
                      'session.revoked',
                      'sessions.revoked_others',
                      'api_key.created',
                      'api_key.revoked'
                  )),
    resource_type TEXT,
    resource_id   TEXT,
    ip_address    TEXT,
    user_agent    TEXT,
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_events_user_created
    ON audit_events(user_id, created_at DESC)
    WHERE user_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_audit_events_type_created
    ON audit_events(event_type, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_email_created
    ON audit_events(email, created_at DESC)
    WHERE email IS NOT NULL;
