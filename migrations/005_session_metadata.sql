ALTER TABLE refresh_tokens
    ADD COLUMN IF NOT EXISTS user_agent         TEXT,
    ADD COLUMN IF NOT EXISTS ip_address         TEXT,
    ADD COLUMN IF NOT EXISTS last_used_at       TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS session_created_at TIMESTAMPTZ;

UPDATE refresh_tokens
SET session_created_at = created_at
WHERE session_created_at IS NULL;

ALTER TABLE refresh_tokens
    ALTER COLUMN session_created_at SET DEFAULT NOW(),
    ALTER COLUMN session_created_at SET NOT NULL;

CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user_active
    ON refresh_tokens(user_id, last_used_at DESC NULLS LAST, created_at DESC)
    WHERE revoked_at IS NULL;
